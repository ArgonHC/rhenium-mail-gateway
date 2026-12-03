package tlsmgr

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/buildinfo"
)

// ACMEClient is a minimal RFC 8555 client for the HTTP-01 challenge with an
// ES256 account key.
type ACMEClient struct {
	Directory string
	HTTP      *http.Client
	Key       *ecdsa.PrivateKey
	KID       string // account URL once registered

	dir    acmeDirectory
	mu     sync.Mutex
	nonces []string
}

type acmeDirectory struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
	Meta       struct {
		TermsOfService string `json:"termsOfService"`
	} `json:"meta"`
}

// Problem is an RFC 7807 error from the ACME server.
type Problem struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
	Status int    `json:"status"`
}

func (p *Problem) Error() string {
	t := strings.TrimPrefix(p.Type, "urn:ietf:params:acme:error:")
	return fmt.Sprintf("ACME server error (%s): %s", t, p.Detail)
}

var b64 = base64.RawURLEncoding

func (c *ACMEClient) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

func (c *ACMEClient) discover(ctx context.Context) error {
	if c.dir.NewOrder != "" {
		return nil
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.Directory, nil)
	req.Header.Set("User-Agent", buildinfo.UserAgent())
	resp, err := c.client().Do(req)
	if err != nil {
		return fmt.Errorf("ACME directory not reachable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("ACME directory returned HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&c.dir); err != nil {
		return err
	}
	if c.dir.NewNonce == "" || c.dir.NewAccount == "" || c.dir.NewOrder == "" {
		return errors.New("ACME directory is incomplete")
	}
	return nil
}

func (c *ACMEClient) nonce(ctx context.Context) (string, error) {
	c.mu.Lock()
	if n := len(c.nonces); n > 0 {
		v := c.nonces[n-1]
		c.nonces = c.nonces[:n-1]
		c.mu.Unlock()
		return v, nil
	}
	c.mu.Unlock()
	req, _ := http.NewRequestWithContext(ctx, http.MethodHead, c.dir.NewNonce, nil)
	req.Header.Set("User-Agent", buildinfo.UserAgent())
	resp, err := c.client().Do(req)
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	n := resp.Header.Get("Replay-Nonce")
	if n == "" {
		return "", errors.New("ACME server returned no nonce")
	}
	return n, nil
}

func (c *ACMEClient) keepNonce(resp *http.Response) {
	if n := resp.Header.Get("Replay-Nonce"); n != "" {
		c.mu.Lock()
		c.nonces = append(c.nonces, n)
		c.mu.Unlock()
	}
}

// JWK returns the public JSON Web Key of the account key (RFC 7517).
func JWK(k *ecdsa.PublicKey) map[string]string {
	x, y := make([]byte, 32), make([]byte, 32)
	k.X.FillBytes(x)
	k.Y.FillBytes(y)
	return map[string]string{"crv": "P-256", "kty": "EC", "x": b64.EncodeToString(x), "y": b64.EncodeToString(y)}
}

// Thumbprint returns the RFC 7638 JWK thumbprint.
func Thumbprint(k *ecdsa.PublicKey) string {
	j := JWK(k)
	s := fmt.Sprintf(`{"crv":"%s","kty":"%s","x":"%s","y":"%s"}`, j["crv"], j["kty"], j["x"], j["y"])
	h := sha256.Sum256([]byte(s))
	return b64.EncodeToString(h[:])
}

// KeyAuthorization returns token.thumbprint for HTTP-01.
func (c *ACMEClient) KeyAuthorization(token string) string {
	return token + "." + Thumbprint(&c.Key.PublicKey)
}

func (c *ACMEClient) sign(url, nonce string, payload []byte, useJWK bool) ([]byte, error) {
	h := map[string]any{"alg": "ES256", "nonce": nonce, "url": url}
	if useJWK || c.KID == "" {
		h["jwk"] = JWK(&c.Key.PublicKey)
	} else {
		h["kid"] = c.KID
	}
	hb, _ := json.Marshal(h)
	prot := b64.EncodeToString(hb)
	pl := ""
	if payload != nil {
		pl = b64.EncodeToString(payload)
	}
	digest := sha256.Sum256([]byte(prot + "." + pl))
	r, s, err := ecdsa.Sign(rand.Reader, c.Key, digest[:])
	if err != nil {
		return nil, err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return json.Marshal(map[string]string{"protected": prot, "payload": pl, "signature": b64.EncodeToString(sig)})
}

// post sends a JWS POST (payload nil = POST-as-GET) and decodes JSON into out.
func (c *ACMEClient) post(ctx context.Context, url string, payload any, useJWK bool, out any) (*http.Response, []byte, error) {
	var pl []byte
	if payload != nil {
		var err error
		if pl, err = json.Marshal(payload); err != nil {
			return nil, nil, err
		}
	}
	for attempt := 0; ; attempt++ {
		n, err := c.nonce(ctx)
		if err != nil {
			return nil, nil, err
		}
		body, err := c.sign(url, n, pl, useJWK)
		if err != nil {
			return nil, nil, err
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/jose+json")
		req.Header.Set("User-Agent", buildinfo.UserAgent())
		resp, err := c.client().Do(req)
		if err != nil {
			return nil, nil, err
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		c.keepNonce(resp)
		if err != nil {
			return nil, nil, err
		}
		if resp.StatusCode >= 400 {
			p := &Problem{Status: resp.StatusCode}
			json.Unmarshal(data, p)
			if p.Type == "urn:ietf:params:acme:error:badNonce" && attempt < 3 {
				continue
			}
			if p.Detail == "" {
				p.Detail = http.StatusText(resp.StatusCode)
			}
			return resp, data, p
		}
		if out != nil && strings.Contains(resp.Header.Get("Content-Type"), "json") {
			if err := json.Unmarshal(data, out); err != nil {
				return resp, data, err
			}
		}
		return resp, data, nil
	}
}

// Register creates or looks up the account for the key.
func (c *ACMEClient) Register(ctx context.Context, email string) error {
	if err := c.discover(ctx); err != nil {
		return err
	}
	req := map[string]any{"termsOfServiceAgreed": true}
	if email != "" {
		req["contact"] = []string{"mailto:" + email}
	}
	resp, _, err := c.post(ctx, c.dir.NewAccount, req, true, nil)
	if err != nil {
		return err
	}
	kid := resp.Header.Get("Location")
	if kid == "" {
		return errors.New("ACME server returned no account URL")
	}
	c.KID = kid
	return nil
}

type acmeOrder struct {
	Status         string   `json:"status"`
	Authorizations []string `json:"authorizations"`
	Finalize       string   `json:"finalize"`
	Certificate    string   `json:"certificate"`
	Error          *Problem `json:"error"`
}

type acmeAuthz struct {
	Status     string `json:"status"`
	Identifier struct {
		Value string `json:"value"`
	} `json:"identifier"`
	Challenges []struct {
		Type   string   `json:"type"`
		URL    string   `json:"url"`
		Token  string   `json:"token"`
		Status string   `json:"status"`
		Error  *Problem `json:"error"`
	} `json:"challenges"`
}

// Solver publishes and withdraws HTTP-01 key authorizations.
type Solver interface {
	Present(token, keyAuth string)
	CleanUp(token string)
}

// Obtain orders a certificate for domains, solving HTTP-01 challenges, and
// returns the PEM chain and the new certificate key.
func (c *ACMEClient) Obtain(ctx context.Context, domains []string, solver Solver, poll time.Duration) (chainPEM []byte, key *ecdsa.PrivateKey, err error) {
	if err := c.discover(ctx); err != nil {
		return nil, nil, err
	}
	if c.KID == "" {
		return nil, nil, errors.New("ACME account is not registered")
	}
	if poll <= 0 {
		poll = 2 * time.Second
	}
	ids := make([]map[string]string, len(domains))
	for i, d := range domains {
		ids[i] = map[string]string{"type": "dns", "value": d}
	}
	var order acmeOrder
	resp, _, err := c.post(ctx, c.dir.NewOrder, map[string]any{"identifiers": ids}, false, &order)
	if err != nil {
		return nil, nil, err
	}
	orderURL := resp.Header.Get("Location")
	for _, au := range order.Authorizations {
		if err := c.authorize(ctx, au, solver, poll); err != nil {
			return nil, nil, err
		}
	}
	key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: domains[0]}, DNSNames: domains}, key)
	if err != nil {
		return nil, nil, err
	}
	if _, _, err := c.post(ctx, order.Finalize, map[string]string{"csr": b64.EncodeToString(csr)}, false, &order); err != nil {
		return nil, nil, err
	}
	deadline := time.Now().Add(5 * time.Minute)
	for order.Status != "valid" {
		if order.Status == "invalid" {
			if order.Error != nil {
				return nil, nil, order.Error
			}
			return nil, nil, errors.New("ACME order became invalid")
		}
		if time.Now().After(deadline) {
			return nil, nil, errors.New("timed out waiting for the certificate")
		}
		if err := sleep(ctx, poll); err != nil {
			return nil, nil, err
		}
		if orderURL == "" {
			return nil, nil, errors.New("ACME server returned no order URL")
		}
		if _, _, err := c.post(ctx, orderURL, nil, false, &order); err != nil {
			return nil, nil, err
		}
	}
	_, data, err := c.post(ctx, order.Certificate, nil, false, nil)
	if err != nil {
		return nil, nil, err
	}
	return data, key, nil
}

func (c *ACMEClient) authorize(ctx context.Context, url string, solver Solver, poll time.Duration) error {
	var az acmeAuthz
	if _, _, err := c.post(ctx, url, nil, false, &az); err != nil {
		return err
	}
	if az.Status == "valid" {
		return nil
	}
	idx := -1
	for i, ch := range az.Challenges {
		if ch.Type == "http-01" {
			idx = i
		}
	}
	if idx < 0 {
		return fmt.Errorf("the ACME server offers no http-01 challenge for %s", az.Identifier.Value)
	}
	ch := az.Challenges[idx]
	solver.Present(ch.Token, c.KeyAuthorization(ch.Token))
	defer solver.CleanUp(ch.Token)
	if _, _, err := c.post(ctx, ch.URL, map[string]any{}, false, nil); err != nil {
		return err
	}
	deadline := time.Now().Add(3 * time.Minute)
	for {
		if err := sleep(ctx, poll); err != nil {
			return err
		}
		if _, _, err := c.post(ctx, url, nil, false, &az); err != nil {
			return err
		}
		switch az.Status {
		case "valid":
			return nil
		case "invalid", "deactivated", "expired", "revoked":
			for _, x := range az.Challenges {
				if x.Type == "http-01" && x.Error != nil {
					return fmt.Errorf("validation of %s failed: %w", az.Identifier.Value, x.Error)
				}
			}
			return fmt.Errorf("validation of %s failed (%s)", az.Identifier.Value, az.Status)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out validating %s", az.Identifier.Value)
		}
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
