package tlsmgr

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/events"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
)

const challengePrefix = "/.well-known/acme-challenge/"

// Present implements Solver.
func (m *Manager) Present(token, keyAuth string) { m.challenges.Store(token, keyAuth) }

// CleanUp implements Solver.
func (m *Manager) CleanUp(token string) { m.challenges.Delete(token) }

// ChallengeHandler answers HTTP-01 challenges and redirects everything else
// to the HTTPS web UI.
func (m *Manager) ChallengeHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tok, ok := strings.CutPrefix(r.URL.Path, challengePrefix); ok {
			if v, ok := m.challenges.Load(tok); ok && r.Method == http.MethodGet {
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Write([]byte(v.(string)))
				return
			}
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, m.Cfg.BaseURL()+"/", http.StatusMovedPermanently)
	})
}

func (m *Manager) serveChallenges(ctx context.Context) {
	srv := &http.Server{Addr: m.Cfg.ACME.HTTPAddress, Handler: m.ChallengeHandler(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, MaxHeaderBytes: 8 << 10}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	m.Log.Info("ACME HTTP-01 listener started", "address", m.Cfg.ACME.HTTPAddress)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		m.Log.Error("ACME HTTP-01 listener failed", "address", m.Cfg.ACME.HTTPAddress, "error", err)
		m.setStatus(func(s *ACMEStatus) { s.LastError = "HTTP-01 listener: " + err.Error() })
	}
}

// ACME returns the state of automatic certificate management.
func (m *Manager) ACME() ACMEStatus {
	if s := m.acmeStatus.Load(); s != nil {
		return *s
	}
	return ACMEStatus{Enabled: m.Cfg.ACME.Enabled, Directory: m.Cfg.ACME.DirectoryURL, Domains: m.Cfg.ACME.Domains}
}

func (m *Manager) setStatus(f func(*ACMEStatus)) {
	cur := m.ACME()
	f(&cur)
	m.acmeStatus.Store(&cur)
}

func (m *Manager) acmeLoop(ctx context.Context) {
	wait := 10 * time.Second
	for {
		if err := sleep(ctx, wait); err != nil {
			return
		}
		due, next := m.renewalDue(ctx)
		if !due {
			m.setStatus(func(s *ACMEStatus) { s.NextRenewal = &next })
			wait = min(time.Until(next), 12*time.Hour)
			continue
		}
		if err := m.Renew(ctx); err != nil {
			wait = time.Hour
			continue
		}
		wait = 12 * time.Hour
	}
}

// renewalDue reports whether the newest ACME certificate for the configured
// domains is missing or in the last third of its lifetime (or within 30 days).
func (m *Manager) renewalDue(ctx context.Context) (bool, time.Time) {
	row := m.latestACME(ctx)
	if row == nil {
		return true, time.Now()
	}
	nb, na := time.UnixMilli(row.NotBefore), time.UnixMilli(row.NotAfter)
	at := na.Add(-(na.Sub(nb) / 3))
	if t := na.Add(-30 * 24 * time.Hour); t.Before(at) {
		at = t
	}
	return !time.Now().Before(at), at
}

func (m *Manager) latestACME(ctx context.Context) *store.TLSCertificate {
	rows, err := m.DB.Certificates(ctx) // ordered by not_after DESC
	if err != nil {
		return nil
	}
	want := append([]string{}, m.Cfg.ACME.Domains...)
	for i := range want {
		want[i] = strings.ToLower(want[i])
	}
	slices.Sort(want)
	for i := range rows {
		if rows[i].Source != "acme" {
			continue
		}
		var sans []string
		json.Unmarshal([]byte(rows[i].SANs), &sans)
		for j := range sans {
			sans[j] = strings.ToLower(sans[j])
		}
		slices.Sort(sans)
		if slices.Equal(sans, want) {
			return &rows[i]
		}
	}
	return nil
}

type acmeAccount struct {
	Directory   string `json:"directory"`
	KID         string `json:"kid"`
	KeySecretID string `json:"key_secret_id"`
}

func (m *Manager) acmeClient(ctx context.Context) (*ACMEClient, error) {
	hc := m.ACMEHTTP
	if hc == nil {
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if m.Cfg.ACME.CABundle != "" {
			b, err := os.ReadFile(m.Cfg.ACME.CABundle)
			if err != nil {
				return nil, fmt.Errorf("reading acme.ca_bundle: %w", err)
			}
			if !pool.AppendCertsFromPEM(b) {
				return nil, errors.New("acme.ca_bundle contains no PEM certificates")
			}
		}
		hc = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}}}
	}
	c := &ACMEClient{Directory: m.Cfg.ACME.DirectoryURL, HTTP: hc}
	var acct acmeAccount
	ok, err := m.DB.Setting(ctx, "acme.account", &acct)
	if err != nil {
		return nil, err
	}
	if ok {
		if pemKey, err := m.Box.Get(ctx, acct.KeySecretID); err == nil {
			if b, _ := pem.Decode(pemKey); b != nil {
				if k, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
					c.Key = k
				}
			}
		}
	}
	if c.Key == nil {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		der, _ := x509.MarshalECPrivateKey(k)
		pemKey := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
		err = m.DB.Tx(ctx, func(tx store.Tx) error {
			if ok && acct.KeySecretID != "" {
				m.DB.DeleteSecret(ctx, tx, acct.KeySecretID)
			}
			id, err := m.Box.Put(ctx, tx, "acme.account_key", pemKey)
			if err != nil {
				return err
			}
			acct = acmeAccount{Directory: c.Directory, KeySecretID: id}
			return m.DB.PutSetting(ctx, tx, "acme.account", acct, nil)
		})
		if err != nil {
			return nil, err
		}
		c.Key = k
	}
	if acct.Directory == c.Directory {
		c.KID = acct.KID
	}
	if c.KID == "" {
		if err := c.Register(ctx, m.Cfg.ACME.Email); err != nil {
			return nil, err
		}
		acct.Directory, acct.KID = c.Directory, c.KID
		if err := m.DB.PutSetting(ctx, m.DB.W, "acme.account", acct, nil); err != nil {
			return nil, err
		}
		m.Log.Info("ACME account registered", "directory", c.Directory, "account", c.KID)
	}
	return c, nil
}

// Renew obtains a new certificate for the configured domains now.
func (m *Manager) Renew(ctx context.Context) error {
	if !m.Cfg.ACME.Enabled {
		return errors.New("ACME is not enabled in rhenium.yaml")
	}
	if !m.acmeMu.TryLock() {
		return errors.New("a certificate request is already in progress")
	}
	defer m.acmeMu.Unlock()
	now := time.Now()
	m.setStatus(func(s *ACMEStatus) { s.LastAttempt = &now })
	err := m.renew(ctx)
	if err != nil {
		m.Log.Error("ACME certificate request failed", "domains", m.Cfg.ACME.Domains, "error", err)
		m.setStatus(func(s *ACMEStatus) { s.LastError = err.Error() })
		return err
	}
	done := time.Now()
	m.setStatus(func(s *ACMEStatus) { s.LastError, s.LastSuccess = "", &done })
	return nil
}

func (m *Manager) renew(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	c, err := m.acmeClient(ctx)
	if err != nil {
		return err
	}
	m.setStatus(func(s *ACMEStatus) { s.Account = c.KID })
	chain, key, err := c.Obtain(ctx, m.Cfg.ACME.Domains, m, m.ACMEPoll)
	var prob *Problem
	if errors.As(err, &prob) && strings.HasSuffix(prob.Type, ":accountDoesNotExist") {
		// The server forgot the account (e.g. an internal CA was reset).
		m.DB.DeleteSetting(ctx, m.DB.W, "acme.account")
		if c, err = m.acmeClient(ctx); err != nil {
			return err
		}
		chain, key, err = c.Obtain(ctx, m.Cfg.ACME.Domains, m, m.ACMEPoll)
	}
	if err != nil {
		return err
	}
	keyPEM, err := marshalKey(key)
	if err != nil {
		return err
	}
	leaf, normalized, err := ParseUpload(chain, keyPEM, time.Now())
	if err != nil {
		return fmt.Errorf("the ACME server returned an unusable certificate: %w", err)
	}
	idx := strings.Index(string(normalized), "-----BEGIN PRIVATE KEY-----")
	prev := m.latestACME(ctx)
	fp := infoOf(leaf, "acme").Fingerprint
	row := &store.TLSCertificate{Name: fmt.Sprintf("ACME %s (until %s, %s)", m.Cfg.ACME.Domains[0], leaf.NotAfter.UTC().Format("2006-01-02"), fp[:8]), Source: "acme"}
	if err := m.DB.Tx(ctx, func(tx store.Tx) error { return m.saveRow(ctx, tx, row, leaf, normalized[:idx], normalized[idx:]) }); err != nil {
		return err
	}
	// Inherit bindings from the previous ACME certificate, or take over from
	// the self-signed certificate on first issuance.
	var web, smtp *bool
	yes := true
	for _, u := range []Usage{Web, SMTP} {
		mode, _, _ := m.mode(u)
		if mode == "file" {
			continue
		}
		cur := m.slot(u).Load()
		bound := prev != nil && ((u == Web && prev.BindWeb) || (u == SMTP && prev.BindSMTP))
		if bound || cur == nil || cur.info.Source == "self-signed" {
			if u == Web {
				web = &yes
			} else {
				smtp = &yes
			}
		}
	}
	if web != nil || smtp != nil {
		if err := m.DB.BindCertificate(ctx, row.ID, web, smtp); err != nil {
			return err
		}
	}
	// Remove superseded ACME certificates that are no longer bound.
	if rows, err := m.DB.Certificates(ctx); err == nil {
		for _, r := range rows {
			if r.Source == "acme" && r.ID != row.ID && !r.BindWeb && !r.BindSMTP {
				m.DB.DeleteCertificate(ctx, r.ID)
			}
		}
	}
	if err := m.Load(ctx); err != nil {
		return err
	}
	m.Log.Info("ACME certificate issued", "domains", m.Cfg.ACME.Domains, "not_after", leaf.NotAfter, "issuer", leaf.Issuer.String())
	m.Bus.Publish(events.New("tls.certificate_renewed", events.Info, "cert:acme",
		fmt.Sprintf("A new TLS certificate for %s was issued, valid until %s.", strings.Join(m.Cfg.ACME.Domains, ", "), leaf.NotAfter.UTC().Format("2006-01-02")),
		map[string]any{"not_after": leaf.NotAfter.UTC()}))
	return nil
}
