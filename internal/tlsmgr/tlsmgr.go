// Package tlsmgr provides the TLS certificates for the web UI and the SMTP
// listeners. Each can use certificate files (reloaded when they change) or
// managed certificates: an uploaded certificate, one obtained through ACME
// (RFC 8555, HTTP-01) and renewed automatically, or, until one of those is
// bound, a self-signed certificate generated on first start so the web UI is
// served over HTTPS from the beginning. Private keys of managed certificates
// are sealed in the vault.
package tlsmgr

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/config"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/events"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/secrets"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
)

// Usage selects the web or SMTP certificate.
type Usage string

// Usages.
const (
	Web  Usage = "web"
	SMTP Usage = "smtp"
)

// Info describes a certificate in use or stored.
type Info struct {
	ID          int64     `json:"id,omitempty"`
	Name        string    `json:"name,omitempty"`
	Source      string    `json:"source"` // file | upload | acme | self-signed
	Subject     string    `json:"subject"`
	SANs        []string  `json:"sans"`
	Issuer      string    `json:"issuer"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	Fingerprint string    `json:"fingerprint_sha256"`
	KeyType     string    `json:"key_type"`
	BindWeb     bool      `json:"bind_web"`
	BindSMTP    bool      `json:"bind_smtp"`
	CertFile    string    `json:"cert_file,omitempty"`
}

type loaded struct {
	cert  *tls.Certificate
	info  Info
	mtime time.Time // file source
}

// Manager serves and maintains certificates.
type Manager struct {
	Cfg      *config.Config
	DB       *store.DB
	Box      *secrets.Box
	Bus      *events.Bus
	Log      *slog.Logger
	Settings func() config.Runtime
	// ACMEHTTP overrides the HTTP client for the ACME server (tests).
	ACMEHTTP *http.Client
	// ACMEPoll is the polling interval for order and authorization status.
	ACMEPoll time.Duration

	web, smtp  atomic.Pointer[loaded]
	challenges sync.Map // token -> key authorization
	acmeMu     sync.Mutex
	acmeStatus atomic.Pointer[ACMEStatus]
	warned     sync.Map // fingerprint -> day of last warning
}

// ACMEStatus is the state of automatic certificate management.
type ACMEStatus struct {
	Enabled     bool       `json:"enabled"`
	Directory   string     `json:"directory_url"`
	Domains     []string   `json:"domains"`
	Account     string     `json:"account_url,omitempty"`
	LastAttempt *time.Time `json:"last_attempt,omitempty"`
	LastSuccess *time.Time `json:"last_success,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	NextRenewal *time.Time `json:"next_renewal,omitempty"`
}

// Load selects the certificates to serve, generating the self-signed
// certificate if needed. It is called at start and after changes.
func (m *Manager) Load(ctx context.Context) error {
	for _, u := range []Usage{Web, SMTP} {
		l, err := m.resolve(ctx, u)
		if err != nil {
			return fmt.Errorf("%s certificate: %w", u, err)
		}
		m.slot(u).Store(l)
	}
	return nil
}

func (m *Manager) slot(u Usage) *atomic.Pointer[loaded] {
	if u == Web {
		return &m.web
	}
	return &m.smtp
}

func (m *Manager) mode(u Usage) (mode, certFile, keyFile string) {
	if u == Web {
		return m.Cfg.HTTP.Certificate, m.Cfg.HTTP.CertFile, m.Cfg.HTTP.KeyFile
	}
	return m.Cfg.SMTP.Certificate, m.Cfg.SMTP.CertFile, m.Cfg.SMTP.KeyFile
}

func (m *Manager) resolve(ctx context.Context, u Usage) (*loaded, error) {
	mode, cf, kf := m.mode(u)
	if mode == "file" {
		return loadFiles(cf, kf)
	}
	certs, err := m.DB.Certificates(ctx)
	if err != nil {
		return nil, err
	}
	var self *store.TLSCertificate
	for i := range certs {
		c := &certs[i]
		if (u == Web && c.BindWeb) || (u == SMTP && c.BindSMTP) {
			return m.fromRow(ctx, c)
		}
		if c.Source == "self-signed" && self == nil {
			self = c
		}
	}
	if self != nil && time.Until(time.UnixMilli(self.NotAfter)) > 30*24*time.Hour && m.selfSignedMatches(self) {
		return m.fromRow(ctx, self)
	}
	row, err := m.generateSelfSigned(ctx, self)
	if err != nil {
		return nil, err
	}
	return m.fromRow(ctx, row)
}

func (m *Manager) selfSignedMatches(c *store.TLSCertificate) bool {
	var sans []string
	json.Unmarshal([]byte(c.SANs), &sans)
	return len(sans) > 0 && strings.EqualFold(sans[0], m.Cfg.Instance.Hostname)
}

func loadFiles(cf, kf string) (*loaded, error) {
	st, err := os.Stat(cf)
	if err != nil {
		return nil, err
	}
	pair, err := tls.LoadX509KeyPair(cf, kf)
	if err != nil {
		return nil, err
	}
	info, err := describe(&pair, "file")
	if err != nil {
		return nil, err
	}
	info.CertFile = cf
	return &loaded{cert: &pair, info: info, mtime: st.ModTime()}, nil
}

func (m *Manager) fromRow(ctx context.Context, c *store.TLSCertificate) (*loaded, error) {
	key, err := m.Box.Get(ctx, c.KeySecretID)
	if err != nil {
		return nil, fmt.Errorf("decrypting the key of %s: %w", c.Name, err)
	}
	pair, err := tls.X509KeyPair([]byte(c.ChainPEM), key)
	if err != nil {
		return nil, err
	}
	info, err := describe(&pair, c.Source)
	if err != nil {
		return nil, err
	}
	info.ID, info.Name, info.BindWeb, info.BindSMTP = c.ID, c.Name, c.BindWeb, c.BindSMTP
	return &loaded{cert: &pair, info: info}, nil
}

func describe(pair *tls.Certificate, source string) (Info, error) {
	if len(pair.Certificate) == 0 {
		return Info{}, errors.New("empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return Info{}, err
	}
	pair.Leaf = leaf
	return infoOf(leaf, source), nil
}

func infoOf(leaf *x509.Certificate, source string) Info {
	sum := sha256.Sum256(leaf.Raw)
	sans := append([]string{}, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		sans = append(sans, ip.String())
	}
	return Info{Source: source, Subject: leaf.Subject.String(), SANs: sans, Issuer: leaf.Issuer.String(),
		NotBefore: leaf.NotBefore.UTC(), NotAfter: leaf.NotAfter.UTC(), Fingerprint: hex.EncodeToString(sum[:]), KeyType: keyType(leaf.PublicKey)}
}

func keyType(pub any) string {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return "unknown"
}

func marshalKey(k crypto.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func (m *Manager) generateSelfSigned(ctx context.Context, old *store.TLSCertificate) (*store.TLSCertificate, error) {
	host := m.Cfg.Instance.Hostname
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: host, Organization: []string{"Rhenium Mail Gateway"}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(397 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, DNSNames: []string{host}}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.DNSNames, tmpl.IPAddresses = nil, []net.IP{ip}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyPEM, err := marshalKey(key)
	if err != nil {
		return nil, err
	}
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	leaf, _ := x509.ParseCertificate(der)
	row := &store.TLSCertificate{Name: "Self-signed (" + host + ")", Source: "self-signed"}
	err = m.DB.Tx(ctx, func(tx store.Tx) error {
		if old != nil {
			if _, err := tx.ExecContext(ctx, "DELETE FROM tls_certificates WHERE id = ?", old.ID); err != nil {
				return err
			}
			if err := m.DB.DeleteSecret(ctx, tx, old.KeySecretID); err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
		}
		return m.saveRow(ctx, tx, row, leaf, chain, keyPEM)
	})
	if err != nil {
		return nil, err
	}
	m.Log.Info("generated self-signed certificate", "hostname", host, "fingerprint_sha256", hex.EncodeToString(sha256Bytes(der)))
	return row, nil
}

func sha256Bytes(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

func (m *Manager) saveRow(ctx context.Context, tx store.Tx, row *store.TLSCertificate, leaf *x509.Certificate, chain, keyPEM []byte) error {
	info := infoOf(leaf, row.Source)
	sans, _ := json.Marshal(info.SANs)
	kid, err := m.Box.Put(ctx, tx, "tls.private_key", keyPEM)
	if err != nil {
		return err
	}
	row.Subject, row.SANs, row.Issuer = info.Subject, string(sans), info.Issuer
	row.NotBefore, row.NotAfter = leaf.NotBefore.UnixMilli(), leaf.NotAfter.UnixMilli()
	row.FingerprintSHA256, row.ChainPEM, row.KeySecretID = info.Fingerprint, string(chain), kid
	return m.DB.SaveCertificate(ctx, tx, row)
}

// Current returns the certificate in use.
func (m *Manager) Current(u Usage) (Info, bool) {
	l := m.slot(u).Load()
	if l == nil {
		return Info{}, false
	}
	return l.info, true
}

// TLSConfig returns a server configuration (TLS 1.2+) that always serves
// the current certificate for the usage.
func (m *Manager) TLSConfig(u Usage) *tls.Config {
	slot := m.slot(u)
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// TLS 1.2 suites: forward secrecy and AEAD only.
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if l := slot.Load(); l != nil {
				return l.cert, nil
			}
			return nil, errors.New("no certificate loaded")
		},
	}
	if u == Web {
		cfg.NextProtos = []string{"h2", "http/1.1"}
	}
	return cfg
}

// ---------------------------------------------------------------- uploads

// ParseUpload validates a PEM certificate chain and private key.
func ParseUpload(chainPEM, keyPEM []byte, now time.Time) (*x509.Certificate, []byte, error) {
	pair, err := tls.X509KeyPair(chainPEM, keyPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("the certificate and key do not form a valid pair: %v", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, nil, err
	}
	if now.After(leaf.NotAfter) {
		return nil, nil, errors.New("the certificate has expired")
	}
	if leaf.IsCA {
		return nil, nil, errors.New("the first certificate is a CA certificate; put the server certificate first")
	}
	ok := len(leaf.ExtKeyUsage) == 0
	for _, eku := range leaf.ExtKeyUsage {
		if eku == x509.ExtKeyUsageServerAuth || eku == x509.ExtKeyUsageAny {
			ok = true
		}
	}
	if !ok {
		return nil, nil, errors.New("the certificate is not valid for TLS server authentication")
	}
	if _, ok := pair.PrivateKey.(*rsa.PrivateKey); ok && leaf.PublicKey.(*rsa.PublicKey).N.BitLen() < 2048 {
		return nil, nil, errors.New("RSA keys must have at least 2048 bits")
	}
	// Normalize: certificates only, in order.
	var chain bytes.Buffer
	for _, der := range pair.Certificate {
		pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	keyOut, err := marshalKey(pair.PrivateKey)
	if err != nil {
		return nil, nil, err
	}
	return leaf, append(chain.Bytes(), keyOut...), nil
}

// Upload stores a certificate and key. Binding is a separate step.
func (m *Manager) Upload(ctx context.Context, name string, chainPEM, keyPEM []byte) (Info, error) {
	leaf, combined, err := ParseUpload(chainPEM, keyPEM, time.Now())
	if err != nil {
		return Info{}, err
	}
	idx := bytes.Index(combined, []byte("-----BEGIN PRIVATE KEY-----"))
	chain, key := combined[:idx], combined[idx:]
	if strings.TrimSpace(name) == "" {
		name = leaf.Subject.CommonName
		if name == "" && len(leaf.DNSNames) > 0 {
			name = leaf.DNSNames[0]
		}
		name += " (" + leaf.NotAfter.UTC().Format("2006-01-02") + ")"
	}
	row := &store.TLSCertificate{Name: name, Source: "upload"}
	if err := m.DB.Tx(ctx, func(tx store.Tx) error { return m.saveRow(ctx, tx, row, leaf, chain, key) }); err != nil {
		return Info{}, err
	}
	info := infoOf(leaf, "upload")
	info.ID, info.Name = row.ID, row.Name
	return info, nil
}

// List returns stored certificates.
func (m *Manager) List(ctx context.Context) ([]Info, error) {
	rows, err := m.DB.Certificates(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Info, 0, len(rows))
	for _, r := range rows {
		block, _ := pem.Decode([]byte(r.ChainPEM))
		if block == nil {
			continue
		}
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		info := infoOf(leaf, r.Source)
		info.ID, info.Name, info.BindWeb, info.BindSMTP = r.ID, r.Name, r.BindWeb, r.BindSMTP
		out = append(out, info)
	}
	return out, nil
}

// Bind selects a stored certificate for the web UI and/or SMTP.
func (m *Manager) Bind(ctx context.Context, id int64, web, smtp *bool) error {
	if _, err := m.DB.Certificate(ctx, id); err != nil {
		return err
	}
	if err := m.DB.BindCertificate(ctx, id, web, smtp); err != nil {
		return err
	}
	return m.Load(ctx)
}

// ErrInUse is returned when deleting a bound certificate.
var ErrInUse = errors.New("the certificate is in use; bind another certificate first")

// Delete removes a stored certificate that is not bound.
func (m *Manager) Delete(ctx context.Context, id int64) error {
	c, err := m.DB.Certificate(ctx, id)
	if err != nil {
		return err
	}
	if c.BindWeb || c.BindSMTP {
		return ErrInUse
	}
	for _, u := range []Usage{Web, SMTP} {
		if l := m.slot(u).Load(); l != nil && l.info.ID == id {
			return ErrInUse
		}
	}
	return m.DB.DeleteCertificate(ctx, id)
}

// ---------------------------------------------------------------- maintenance

// Run reloads changed certificate files, renews ACME certificates, renews the
// self-signed certificate and publishes expiry warnings.
func (m *Manager) Run(ctx context.Context) {
	if m.Cfg.ACME.Enabled {
		m.acmeStatus.Store(&ACMEStatus{Enabled: true, Directory: m.Cfg.ACME.DirectoryURL, Domains: m.Cfg.ACME.Domains})
		go m.serveChallenges(ctx)
		go m.acmeLoop(ctx)
	}
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	m.checkExpiry(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.reloadFiles(ctx)
			m.checkExpiry(ctx)
		}
	}
}

func (m *Manager) reloadFiles(ctx context.Context) {
	for _, u := range []Usage{Web, SMTP} {
		mode, cf, kf := m.mode(u)
		cur := m.slot(u).Load()
		if cur == nil {
			continue
		}
		if mode != "file" {
			// renew the self-signed certificate when it nears expiry
			if cur.info.Source == "self-signed" && time.Until(cur.info.NotAfter) < 30*24*time.Hour {
				if l, err := m.resolve(ctx, u); err == nil {
					m.slot(u).Store(l)
				}
			}
			continue
		}
		st, err := os.Stat(cf)
		if err != nil || !st.ModTime().After(cur.mtime) {
			continue
		}
		l, err := loadFiles(cf, kf)
		if err != nil {
			m.Log.Error("reloading certificate files failed; keeping the current certificate", "usage", u, "cert_file", cf, "error", err)
			continue
		}
		m.slot(u).Store(l)
		m.Log.Info("certificate files reloaded", "usage", u, "cert_file", cf, "not_after", l.info.NotAfter)
	}
}

func (m *Manager) checkExpiry(ctx context.Context) {
	warnDays := m.Settings().Alerts.ExpiryWarnD
	if warnDays <= 0 {
		return
	}
	today := time.Now().UTC().Format("2006-01-02")
	seen := map[string]bool{}
	for _, u := range []Usage{Web, SMTP} {
		l := m.slot(u).Load()
		if l == nil || l.info.Source == "self-signed" || seen[l.info.Fingerprint] {
			continue
		}
		seen[l.info.Fingerprint] = true
		left := time.Until(l.info.NotAfter)
		if left > time.Duration(warnDays)*24*time.Hour {
			continue
		}
		if prev, ok := m.warned.Load(l.info.Fingerprint); ok && prev == today {
			continue
		}
		m.warned.Store(l.info.Fingerprint, today)
		days := int(left.Hours() / 24)
		sev := events.Warning
		if days < 7 {
			sev = events.Critical
		}
		what := "renew it or upload a replacement under Security & Audit"
		if l.info.Source == "acme" {
			what = "automatic renewal has not succeeded yet; check the ACME status under Security & Audit"
		} else if l.info.Source == "file" {
			what = "replace " + l.info.CertFile + "; Rhenium reloads it automatically"
		}
		name := strings.Join(l.info.SANs, ", ")
		m.Bus.Publish(events.New(events.CertExpiring, sev, "cert:"+l.info.Fingerprint,
			fmt.Sprintf("The TLS certificate for %s expires in %d days (%s); %s.", name, days, l.info.NotAfter.Format("2006-01-02"), what),
			map[string]any{"subject": l.info.Subject, "sans": l.info.SANs, "not_after": l.info.NotAfter, "days_left": days,
				"source": l.info.Source, "fingerprint_sha256": l.info.Fingerprint}))
	}
	_ = ctx
}
