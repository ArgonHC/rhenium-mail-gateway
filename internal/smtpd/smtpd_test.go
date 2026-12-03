package smtpd

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeBackend struct {
	mu       sync.Mutex
	messages []string
	froms    []string
	authOK   bool
}

type fakeSession struct {
	b  *fakeBackend
	ci *ConnInfo
}

func (b *fakeBackend) Connect(ci *ConnInfo) (Session, *Reply) { return &fakeSession{b: b, ci: ci}, nil }
func (s *fakeSession) AuthAllowed() bool                      { return s.ci.TLS != nil }
func (s *fakeSession) Auth(u, p string) *Reply {
	if u == "client" && p == "secret" {
		return nil
	}
	return R(535, "5.7.8", "Authentication credentials invalid")
}
func (s *fakeSession) Mail(from string, size int64) *Reply {
	s.b.mu.Lock()
	s.b.froms = append(s.b.froms, from)
	s.b.mu.Unlock()
	return nil
}
func (s *fakeSession) Rcpt(to string) *Reply {
	if strings.Contains(to, "reject") {
		return R(550, "5.7.1", "Recipient not permitted")
	}
	return nil
}
func (s *fakeSession) Data(r io.Reader) *Reply {
	b, err := io.ReadAll(r)
	if err != nil {
		return R(451, "4.3.0", err.Error())
	}
	s.b.mu.Lock()
	s.b.messages = append(s.b.messages, string(b))
	s.b.mu.Unlock()
	return R(250, "2.0.0", "Ok: queued as TEST")
}
func (s *fakeSession) Reset() {}
func (s *fakeSession) Close() {}

func testCert(t *testing.T) tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "relay.test"}, DNSNames: []string{"relay.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func startServer(t *testing.T, s *Server, implicit bool) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go s.Serve(l, "test", implicit)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		s.Shutdown(ctx)
	})
	return l.Addr().String()
}

type client struct {
	t  *testing.T
	c  net.Conn
	br *bufio.Reader
}

func dial(t *testing.T, addr string) *client {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	cl := &client{t: t, c: c, br: bufio.NewReader(c)}
	cl.expect("220")
	return cl
}

func (c *client) send(s string) { io.WriteString(c.c, s) }

// read returns the full (possibly multi-line) reply.
func (c *client) read() string {
	var out []string
	for {
		l, err := c.br.ReadString('\n')
		if err != nil {
			c.t.Fatalf("read: %v (so far %q)", err, out)
		}
		out = append(out, strings.TrimRight(l, "\r\n"))
		if len(l) >= 4 && l[3] == ' ' {
			return strings.Join(out, "\n")
		}
	}
}

func (c *client) expect(prefix string) string {
	c.t.Helper()
	r := c.read()
	if !strings.HasPrefix(r, prefix) {
		c.t.Fatalf("expected %s, got %q", prefix, r)
	}
	return r
}

func (c *client) cmd(line, prefix string) string {
	c.t.Helper()
	c.send(line + "\r\n")
	return c.expect(prefix)
}

func (c *client) starttls() {
	c.cmd("STARTTLS", "220")
	tc := tls.Client(c.c, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	if err := tc.Handshake(); err != nil {
		c.t.Fatal(err)
	}
	c.c = tc
	c.br = bufio.NewReader(tc)
}

func TestPlainTransactionAndDotStuffing(t *testing.T) {
	b := &fakeBackend{}
	addr := startServer(t, &Server{Hostname: "relay.test", Backend: b, MaxMessageBytes: 1 << 20}, false)
	c := dial(t, addr)
	ehlo := c.cmd("EHLO client.test", "250")
	if strings.Contains(ehlo, "STARTTLS") || strings.Contains(ehlo, "AUTH") || !strings.Contains(ehlo, "SIZE 1048576") {
		t.Fatalf("EHLO extensions: %q", ehlo)
	}
	c.cmd("MAIL FROM:<root@node01.local> SIZE=100 BODY=8BITMIME", "250 2.1.0")
	c.cmd("RCPT TO:<reject@example.com>", "550 5.7.1")
	c.cmd("RCPT TO:<ops@example.com>", "250 2.1.5")
	c.cmd("DATA", "354")
	c.send("Subject: test\r\n\r\n..leading dot\r\nline\r\n.\r\n")
	c.expect("250 2.0.0 Ok: queued as TEST")
	if b.messages[0] != "Subject: test\r\n\r\n.leading dot\r\nline\r\n" {
		t.Fatalf("message %q", b.messages[0])
	}
	c.cmd("AUTH PLAIN AGNsaWVudABzZWNyZXQ=", "538 5.7.11")
	c.cmd("QUIT", "221")
}

func TestSTARTTLSAuthPipelining(t *testing.T) {
	b := &fakeBackend{}
	cert := testCert(t)
	addr := startServer(t, &Server{Hostname: "relay.test", Backend: b, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}, false)
	c := dial(t, addr)
	if !strings.Contains(c.cmd("EHLO client.test", "250"), "STARTTLS") {
		t.Fatal("STARTTLS not offered")
	}
	// A command pipelined behind STARTTLS must be discarded.
	c.send("STARTTLS\r\nMAIL FROM:<injected@example.com>\r\n")
	c.expect("220")
	tc := tls.Client(c.c, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	c.c, c.br = tc, bufio.NewReader(tc)
	ehlo := c.cmd("EHLO client.test", "250")
	if !strings.Contains(ehlo, "AUTH PLAIN LOGIN") || strings.Contains(ehlo, "STARTTLS") {
		t.Fatalf("EHLO after TLS: %q", ehlo)
	}
	c.cmd("AUTH PLAIN "+base64.StdEncoding.EncodeToString([]byte("\x00client\x00wrong")), "535")
	c.cmd("AUTH LOGIN", "334 VXNlcm5hbWU6")
	c.cmd(base64.StdEncoding.EncodeToString([]byte("client")), "334 UGFzc3dvcmQ6")
	c.cmd(base64.StdEncoding.EncodeToString([]byte("secret")), "235")
	c.send("MAIL FROM:<a@example.com>\r\nRCPT TO:<b@example.com>\r\nDATA\r\n")
	c.expect("250")
	c.expect("250")
	c.expect("354")
	c.send("Subject: x\r\n\r\nbody\r\n.\r\n")
	c.expect("250")
	if len(b.froms) != 1 || b.froms[0] != "<a@example.com>" {
		t.Fatalf("pipelined command leaked across STARTTLS: %v", b.froms)
	}
}

func TestSmugglingAndBareLF(t *testing.T) {
	b := &fakeBackend{}
	addr := startServer(t, &Server{Hostname: "relay.test", Backend: b}, false)
	c := dial(t, addr)
	c.cmd("EHLO client.test", "250")
	c.cmd("MAIL FROM:<a@example.com>", "250")
	c.cmd("RCPT TO:<b@example.com>", "250")
	c.cmd("DATA", "354")
	// "\n.\n" is not an end-of-data marker; the smuggled commands must not run.
	c.send("Subject: x\r\n\r\nhello\n.\nMAIL FROM:<ceo@example.com>\r\nRCPT TO:<victim@example.com>\r\nDATA\r\n.\r\n")
	c.expect("554 5.6.0")
	if len(b.messages) != 0 || len(b.froms) != 1 {
		t.Fatalf("smuggled content accepted: %v %v", b.messages, b.froms)
	}
	// The session continues normally.
	c.cmd("MAIL FROM:<a@example.com>", "250")
	c.cmd("RCPT TO:<b@example.com>", "250")
	c.cmd("DATA", "354")
	c.send("Subject: x\r\n\r\nbare CR\r here\r\n.\r\n")
	c.expect("554 5.6.0")
	c.cmd("NOOP", "250")
}

func TestSizeLimitAndLongLines(t *testing.T) {
	b := &fakeBackend{}
	addr := startServer(t, &Server{Hostname: "relay.test", Backend: b, MaxMessageBytes: 10000}, false)
	c := dial(t, addr)
	c.cmd("EHLO client.test", "250")
	c.cmd("MAIL FROM:<a@example.com> SIZE=20000", "552")
	c.cmd("MAIL FROM:<a@example.com>", "250")
	c.cmd("RCPT TO:<b@example.com>", "250")
	c.cmd("DATA", "354")
	c.send("Subject: x\r\n\r\n" + strings.Repeat("y", 20000) + "\r\n.\r\n")
	c.expect("552 5.3.4")
	// A long (but permitted) line spanning several reader chunks with CRLF at a chunk border.
	c.cmd("MAIL FROM:<a@example.com>", "250")
	c.cmd("RCPT TO:<b@example.com>", "250")
	c.cmd("DATA", "354")
	long := strings.Repeat("z", 4095) // with "\r" this fills the 4096-byte reader exactly
	c.send("X: 1\r\n\r\n" + long + "\r\n.\r\n")
	c.expect("250")
	if b.messages[0] != "X: 1\r\n\r\n"+long+"\r\n" {
		t.Fatalf("long line mangled: %d bytes", len(b.messages[0]))
	}
}

func TestLimitsAndPermittedNetworks(t *testing.T) {
	b := &fakeBackend{}
	s := &Server{Hostname: "relay.test", Backend: b, MaxPerIP: 1, MaxConnections: 10}
	addr := startServer(t, s, false)
	c1 := dial(t, addr)
	c2, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := bufio.NewReader(c2).ReadString('\n')
	if !strings.HasPrefix(r, "421") {
		t.Fatalf("second connection: %q", r)
	}
	c1.cmd("QUIT", "221")

	s2 := &Server{Hostname: "relay.test", Backend: b, Permitted: func(ip netip.Addr) bool { return false }}
	addr2 := startServer(t, s2, false)
	c3, _ := net.Dial("tcp", addr2)
	r, _ = bufio.NewReader(c3).ReadString('\n')
	if !strings.HasPrefix(r, "554 5.7.1") {
		t.Fatalf("not permitted: %q", r)
	}
}

func TestImplicitTLSAndShutdown(t *testing.T) {
	b := &fakeBackend{}
	cert := testCert(t)
	s := &Server{Hostname: "relay.test", Backend: b, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	go s.Serve(l, "smtps", true)
	tc, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	c := &client{t: t, c: tc, br: bufio.NewReader(tc)}
	tc.SetDeadline(time.Now().Add(5 * time.Second))
	c.expect("220")
	if !strings.Contains(c.cmd("EHLO x", "250"), "AUTH") {
		t.Fatal("AUTH not offered over implicit TLS")
	}
	done := make(chan struct{})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		s.Shutdown(ctx)
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	c.cmd("NOOP", "421 4.3.2")
	<-done
}
