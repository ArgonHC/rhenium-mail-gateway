package tlsmgr

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/config"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/events"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/secrets"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/vault"
)

// ---------------------------------------------------------------- fake ACME server

type fakeACME struct {
	t         *testing.T
	srv       *httptest.Server
	challenge string // base URL of the HTTP-01 responder
	caKey     *ecdsa.PrivateKey
	caCert    *x509.Certificate
	caDER     []byte

	mu       sync.Mutex
	nonces   map[string]bool
	accounts map[string]*ecdsa.PublicKey
	token    string
	authz    string // pending | valid | invalid
	domains  []string
	order    string
	certPEM  []byte
	issued   int
}

func newFakeACME(t *testing.T) *fakeACME {
	f := &fakeACME{t: t, nonces: map[string]bool{}, accounts: map[string]*ecdsa.PublicKey{}}
	f.caKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test ACME CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	f.caDER, _ = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &f.caKey.PublicKey, f.caKey)
	f.caCert, _ = x509.ParseCertificate(f.caDER)
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	return f
}

func (f *fakeACME) newNonce(w http.ResponseWriter) {
	b := make([]byte, 12)
	rand.Read(b)
	n := b64.EncodeToString(b)
	f.nonces[n] = true
	w.Header().Set("Replay-Nonce", n)
}

func (f *fakeACME) problem(w http.ResponseWriter, code int, typ, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]any{"type": "urn:ietf:params:acme:error:" + typ, "detail": detail, "status": code})
}

func (f *fakeACME) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	base := f.srv.URL
	if r.URL.Path == "/dir" {
		json.NewEncoder(w).Encode(map[string]string{"newNonce": base + "/nonce", "newAccount": base + "/acct", "newOrder": base + "/order"})
		return
	}
	f.newNonce(w)
	if r.URL.Path == "/nonce" {
		return
	}
	// verify the JWS
	var jws struct{ Protected, Payload, Signature string }
	if err := json.NewDecoder(r.Body).Decode(&jws); err != nil || r.Header.Get("Content-Type") != "application/jose+json" {
		f.problem(w, 400, "malformed", "not a JWS")
		return
	}
	hb, _ := b64.DecodeString(jws.Protected)
	var h struct {
		Alg, Nonce, URL, Kid string
		JWK                  map[string]string
	}
	json.Unmarshal(hb, &h)
	if !f.nonces[h.Nonce] {
		f.problem(w, 400, "badNonce", "unknown nonce")
		return
	}
	delete(f.nonces, h.Nonce)
	if h.URL != base+r.URL.Path || h.Alg != "ES256" {
		f.problem(w, 400, "malformed", "url or alg mismatch")
		return
	}
	var pub *ecdsa.PublicKey
	if r.URL.Path == "/acct" {
		x, _ := b64.DecodeString(h.JWK["x"])
		y, _ := b64.DecodeString(h.JWK["y"])
		pub = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	} else {
		pub = f.accounts[h.Kid]
		if pub == nil || h.JWK != nil {
			f.problem(w, 400, "accountDoesNotExist", "unknown account")
			return
		}
	}
	sig, _ := b64.DecodeString(jws.Signature)
	d := sha256.Sum256([]byte(jws.Protected + "." + jws.Payload))
	if len(sig) != 64 || !ecdsa.Verify(pub, d[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		f.problem(w, 400, "malformed", "bad signature")
		return
	}
	payload, _ := b64.DecodeString(jws.Payload)
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/acct":
		kid := base + "/acct/" + Thumbprint(pub)[:8]
		f.accounts[kid] = pub
		w.Header().Set("Location", kid)
		w.WriteHeader(201)
		w.Write([]byte(`{"status":"valid"}`))
	case "/order":
		var req struct{ Identifiers []struct{ Value string } }
		json.Unmarshal(payload, &req)
		f.domains = nil
		for _, i := range req.Identifiers {
			f.domains = append(f.domains, i.Value)
		}
		tb := make([]byte, 16)
		rand.Read(tb)
		f.token, f.authz, f.order = b64.EncodeToString(tb), "pending", "pending"
		w.Header().Set("Location", base+"/order/1")
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]any{"status": "pending", "authorizations": []string{base + "/authz/1"}, "finalize": base + "/finalize/1"})
	case "/authz/1":
		json.NewEncoder(w).Encode(map[string]any{"status": f.authz, "identifier": map[string]string{"type": "dns", "value": f.domains[0]},
			"challenges": []map[string]any{{"type": "dns-01", "url": base + "/x", "token": "x"}, {"type": "http-01", "url": base + "/chall/1", "token": f.token, "status": f.authz}}})
	case "/chall/1":
		resp, err := http.Get(f.challenge + challengePrefix + f.token)
		f.authz = "invalid"
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(body) == f.token+"."+Thumbprint(pub) {
				f.authz = "valid"
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"type": "http-01", "status": "processing"})
	case "/finalize/1":
		var req struct{ CSR string }
		json.Unmarshal(payload, &req)
		der, _ := b64.DecodeString(req.CSR)
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil || f.authz != "valid" || strings.Join(csr.DNSNames, ",") != strings.Join(f.domains, ",") {
			f.problem(w, 403, "unauthorized", "order not ready")
			return
		}
		f.issued++
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(100 + f.issued)), Subject: pkix.Name{CommonName: f.domains[0]}, DNSNames: csr.DNSNames,
			NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(90 * 24 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			KeyUsage: x509.KeyUsageDigitalSignature}
		leaf, _ := x509.CreateCertificate(rand.Reader, tmpl, f.caCert, csr.PublicKey, f.caKey)
		f.certPEM = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.caDER})...)
		f.order = "processing" // becomes valid on the next poll
		json.NewEncoder(w).Encode(map[string]any{"status": "processing", "finalize": base + "/finalize/1"})
	case "/order/1":
		if f.order == "processing" {
			f.order = "valid"
		}
		json.NewEncoder(w).Encode(map[string]any{"status": f.order, "finalize": base + "/finalize/1", "certificate": base + "/cert/1"})
	case "/cert/1":
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		w.Write(f.certPEM)
	default:
		f.problem(w, 404, "malformed", "not found")
	}
}

// ---------------------------------------------------------------- helpers

func manager(t *testing.T) (*Manager, *store.DB) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.Migrate(ctx)
	enc, _ := vault.Generate()
	k, _ := vault.Parse(enc)
	v, _ := vault.New(k)
	cfg := config.Default()
	cfg.Instance.Hostname = "relay-01.corp.example.com"
	m := &Manager{Cfg: cfg, DB: db, Box: secrets.New(db, v), Bus: events.NewBus(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Settings: config.DefaultRuntime, ACMEPoll: 10 * time.Millisecond}
	return m, db
}

func leafPair(t *testing.T, cn string, notAfter time.Time) (certPEM, keyPEM []byte) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: cn}, DNSNames: []string{cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
}

// ---------------------------------------------------------------- tests

func TestSelfSignedUploadBind(t *testing.T) {
	ctx := context.Background()
	m, _ := manager(t)
	if err := m.Load(ctx); err != nil {
		t.Fatal(err)
	}
	web, _ := m.Current(Web)
	smtp, _ := m.Current(SMTP)
	if web.Source != "self-signed" || web.SANs[0] != "relay-01.corp.example.com" || web.Fingerprint != smtp.Fingerprint {
		t.Fatalf("self-signed %+v %+v", web, smtp)
	}
	// a restart reuses the stored certificate
	m.web.Store(nil)
	m.Load(ctx)
	if again, _ := m.Current(Web); again.Fingerprint != web.Fingerprint {
		t.Fatal("self-signed certificate regenerated on reload")
	}
	// TLS handshake with the served certificate (TLS 1.2 minimum)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = m.TLSConfig(Web)
	srv.StartTLS()
	defer srv.Close()
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS11})
	if err == nil {
		conn.Close()
		t.Fatal("TLS 1.1 accepted")
	}
	// upload, validation, binding
	if _, err := m.Upload(ctx, "", []byte("junk"), []byte("junk")); err == nil {
		t.Fatal("junk accepted")
	}
	expired, ekey := leafPair(t, "mail.example.com", time.Now().Add(-time.Minute))
	if _, err := m.Upload(ctx, "", expired, ekey); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired: %v", err)
	}
	c, k := leafPair(t, "mail.example.com", time.Now().Add(10*24*time.Hour))
	info, err := m.Upload(ctx, "", c, k)
	if err != nil || info.Name != "mail.example.com ("+time.Now().Add(10*24*time.Hour).UTC().Format("2006-01-02")+")" {
		t.Fatalf("upload %+v %v", info, err)
	}
	yes := true
	if err := m.Bind(ctx, info.ID, &yes, nil); err != nil {
		t.Fatal(err)
	}
	if cur, _ := m.Current(Web); cur.ID != info.ID {
		t.Fatalf("web not bound: %+v", cur)
	}
	if cur, _ := m.Current(SMTP); cur.Source != "self-signed" {
		t.Fatalf("smtp changed: %+v", cur)
	}
	if err := m.Delete(ctx, info.ID); err != ErrInUse {
		t.Fatalf("delete bound: %v", err)
	}
	// expiry warning (10 days left, threshold 21)
	sub, cancel := m.Bus.Subscribe(4)
	defer cancel()
	m.checkExpiry(ctx)
	m.checkExpiry(ctx) // once per day
	ev := <-sub
	if ev.Type != events.CertExpiring || ev.Data["days_left"] != 9 && ev.Data["days_left"] != 10 {
		t.Fatalf("event %+v", ev)
	}
	select {
	case ev := <-sub:
		t.Fatalf("duplicate warning %v", ev.Type)
	default:
	}
}

func TestACME(t *testing.T) {
	ctx := context.Background()
	f := newFakeACME(t)
	defer f.srv.Close()
	m, db := manager(t)
	ch := httptest.NewServer(m.ChallengeHandler())
	defer ch.Close()
	f.challenge = ch.URL
	m.Cfg.ACME = config.ACME{Enabled: true, DirectoryURL: f.srv.URL + "/dir", Email: "it-operations@example.com",
		Domains: []string{"relay-01.corp.example.com"}, HTTPAddress: "127.0.0.1:0"}
	m.ACMEHTTP = f.srv.Client()
	m.Load(ctx)
	if due, _ := m.renewalDue(ctx); !due {
		t.Fatal("renewal not due without a certificate")
	}
	if err := m.Renew(ctx); err != nil {
		t.Fatalf("renew: %v", err)
	}
	web, _ := m.Current(Web)
	smtp, _ := m.Current(SMTP)
	if web.Source != "acme" || smtp.Source != "acme" || web.Issuer != "CN=Test ACME CA" {
		t.Fatalf("not bound: %+v %+v", web, smtp)
	}
	if due, next := m.renewalDue(ctx); due || time.Until(next) < 50*24*time.Hour {
		t.Fatalf("due %v %v", due, next)
	}
	st := m.ACME()
	if st.LastSuccess == nil || st.LastError != "" || !strings.HasPrefix(st.Account, f.srv.URL+"/acct/") {
		t.Fatalf("status %+v", st)
	}
	// a second issuance reuses the account, inherits bindings, drops the old certificate
	if err := m.Renew(ctx); err != nil {
		t.Fatalf("renew 2: %v", err)
	}
	rows, _ := db.Certificates(ctx)
	acme := 0
	for _, r := range rows {
		if r.Source == "acme" {
			acme++
			if !r.BindWeb || !r.BindSMTP {
				t.Fatalf("bindings not inherited: %+v", r)
			}
		}
	}
	if acme != 1 || len(f.accounts) != 1 || f.issued != 2 {
		t.Fatalf("acme rows %d, accounts %d, issued %d", acme, len(f.accounts), f.issued)
	}
	// the server forgets the account: re-register transparently
	f.accounts = map[string]*ecdsa.PublicKey{}
	if err := m.Renew(ctx); err != nil {
		t.Fatalf("renew after account loss: %v", err)
	}
	// non-challenge requests on port 80 redirect to the web UI
	resp, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Get(ch.URL + "/queue")
	if err != nil || resp.StatusCode != 301 || resp.Header.Get("Location") != "https://relay-01.corp.example.com:8443/" {
		t.Fatalf("redirect %v %v", resp, err)
	}
	if fmt.Sprint(m.ACME().Domains) != "[relay-01.corp.example.com]" {
		t.Fatal("domains")
	}
}
