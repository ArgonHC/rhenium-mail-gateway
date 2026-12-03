package smtpc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/smtpd"
)

type backend struct {
	mu   sync.Mutex
	got  []string
	auth bool
}

type sess struct {
	b  *backend
	ci *smtpd.ConnInfo
}

func (b *backend) Connect(ci *smtpd.ConnInfo) (smtpd.Session, *smtpd.Reply) { return &sess{b, ci}, nil }
func (s *sess) AuthAllowed() bool                                           { return s.ci.TLS != nil }
func (s *sess) Auth(u, p string) *smtpd.Reply {
	if u == "relay" && p == "pw" {
		return nil
	}
	return smtpd.R(535, "5.7.8", "Authentication credentials invalid")
}
func (s *sess) Mail(f string, n int64) *smtpd.Reply { return nil }
func (s *sess) Rcpt(t string) *smtpd.Reply {
	if strings.Contains(t, "full") {
		return smtpd.R(452, "4.2.2", "Mailbox full")
	}
	return nil
}
func (s *sess) Data(r io.Reader) *smtpd.Reply {
	b, _ := io.ReadAll(r)
	s.b.mu.Lock()
	s.b.got = append(s.b.got, string(b))
	s.b.mu.Unlock()
	return smtpd.R(250, "2.0.0", "OK queued")
}
func (s *sess) Reset() {}
func (s *sess) Close() {}

func cert() (tls.Certificate, *x509.Certificate) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "upstream.test"}, DNSNames: []string{"upstream.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	c, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, c
}

func TestDeliverOverSTARTTLS(t *testing.T) {
	tc, leaf := cert()
	b := &backend{}
	srv := &smtpd.Server{Hostname: "upstream.test", Backend: b, TLSConfig: &tls.Config{Certificates: []tls.Certificate{tc}}, MaxMessageBytes: 1 << 20}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	go srv.Serve(l, "t", false)
	defer srv.Shutdown(context.Background())
	port := l.Addr().(*net.TCPAddr).Port
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	opt := Options{Host: "127.0.0.1", Port: port, StartTLS: true, TLSConfig: &tls.Config{RootCAs: pool, ServerName: "upstream.test"}, HeloName: "relay.test", PinSHA256: SPKIPin(leaf)}
	c, err := Dial(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	if c.TLS() == nil {
		t.Fatal("no TLS")
	}
	if err := c.Auth("PLAIN", "relay", "wrong"); err == nil {
		t.Fatal("wrong password accepted")
	}
	if err := c.Auth("LOGIN", "relay", "pw"); err != nil {
		t.Fatal(err)
	}
	if r, err := c.Mail("alerts@example.com", 100); err != nil || r.Code != 250 || r.Enh != "2.1.0" {
		t.Fatalf("mail: %v %v", r, err)
	}
	if r, _ := c.Rcpt("full@example.com"); r.Code != 452 || r.Enh != "4.2.2" || r.Text != "Mailbox full" {
		t.Fatalf("rcpt: %+v", r)
	}
	c.Rcpt("ops@example.com")
	r, err := c.Data(strings.NewReader("Subject: x\r\n\r\n.dot line\r\nend\r\n"))
	if err != nil || r.Code != 250 {
		t.Fatalf("data: %v %v", r, err)
	}
	c.Quit()
	if b.got[0] != "Subject: x\r\n\r\n.dot line\r\nend\r\n" {
		t.Fatalf("payload %q", b.got[0])
	}
	opt.PinSHA256 = "AAAA"
	if _, err := Dial(context.Background(), opt); err == nil || !strings.Contains(err.Error(), "pin") {
		t.Fatalf("pin mismatch not detected: %v", err)
	}
	opt.PinSHA256 = ""
	opt.TLSConfig = &tls.Config{ServerName: "upstream.test"} // system roots: untrusted
	if _, err := Dial(context.Background(), opt); err == nil {
		t.Fatal("untrusted certificate accepted")
	}
}

func TestStartTLSRequired(t *testing.T) {
	b := &backend{}
	srv := &smtpd.Server{Hostname: "plain.test", Backend: b}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	go srv.Serve(l, "t", false)
	defer srv.Shutdown(context.Background())
	_, err := Dial(context.Background(), Options{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, StartTLS: true})
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("expected STARTTLS error, got %v", err)
	}
	c, err := Dial(context.Background(), Options{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Auth("PLAIN", "a", "b"); err == nil {
		t.Fatal("credentials sent without TLS")
	}
	c.Quit()
}
