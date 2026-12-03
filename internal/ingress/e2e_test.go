package ingress_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/config"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/delivery"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/dkim"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/events"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/ingress"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/passwd"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/policy"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/protect"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/queue"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/secrets"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/smtpc"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/smtpd"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/spool"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/telemetry"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/vault"
)

// ---------------------------------------------------------------- fake upstream

type received struct {
	from  string
	rcpts []string
	data  string
}

type upstream struct {
	name     string
	mu       sync.Mutex
	got      []received
	failMail atomic.Bool // 421 at MAIL FROM
	reject   string      // recipients containing this get 550
}

type upSession struct {
	u     *upstream
	ci    *smtpd.ConnInfo
	from  string
	rcpts []string
}

func (u *upstream) Connect(ci *smtpd.ConnInfo) (smtpd.Session, *smtpd.Reply) {
	return &upSession{u: u, ci: ci}, nil
}
func (s *upSession) AuthAllowed() bool { return s.ci.TLS != nil }
func (s *upSession) Auth(user, pass string) *smtpd.Reply {
	if user == "relay-user" && pass == "relay-pass" {
		return nil
	}
	return smtpd.R(535, "5.7.8", "Authentication credentials invalid")
}
func (s *upSession) Mail(f string, n int64) *smtpd.Reply {
	if s.u.failMail.Load() {
		return smtpd.R(421, "4.3.2", "Service not available")
	}
	s.from = strings.Trim(f, "<>")
	return nil
}
func (s *upSession) Rcpt(t string) *smtpd.Reply {
	if s.u.reject != "" && strings.Contains(t, s.u.reject) {
		return smtpd.R(550, "5.1.1", "User unknown")
	}
	s.rcpts = append(s.rcpts, strings.Trim(t, "<>"))
	return nil
}
func (s *upSession) Data(r io.Reader) *smtpd.Reply {
	b, _ := io.ReadAll(r)
	s.u.mu.Lock()
	s.u.got = append(s.u.got, received{from: s.from, rcpts: s.rcpts, data: string(b)})
	s.u.mu.Unlock()
	return smtpd.R(250, "2.0.0", "OK "+s.u.name)
}
func (s *upSession) Reset() { s.from, s.rcpts = "", nil }
func (s *upSession) Close() {}

func (u *upstream) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.got)
}

func (u *upstream) last() received {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.got[len(u.got)-1]
}

// ---------------------------------------------------------------- environment

type env struct {
	t        *testing.T
	db       *store.DB
	box      *secrets.Box
	q        *queue.Queue
	prot     *protect.Engine
	addr     string
	primary  *upstream
	fallback *upstream
	dkimPub  string
	snap     atomic.Pointer[policy.Snapshot]
	runtime  config.Runtime
	clientCA *x509.CertPool
}

func cert(t *testing.T, names ...string) (tls.Certificate, *x509.Certificate) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, c
}

func ptr[T any](v T) *T { return &v }

func startUpstream(t *testing.T, name string, ctx context.Context, tc tls.Certificate) (*upstream, int) {
	u := &upstream{name: name}
	srv := &smtpd.Server{Hostname: name + ".test", Backend: u, TLSConfig: &tls.Config{Certificates: []tls.Certificate{tc}}}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(l, name, false)
	t.Cleanup(func() { srv.Shutdown(context.Background()) })
	return u, l.Addr().(*net.TCPAddr).Port
}

func newEnv(t *testing.T) *env {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db, err := store.Open(filepath.Join(dir, "rhenium.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	enc, _ := vault.Generate()
	key, _ := vault.Parse(enc)
	v, _ := vault.New(key)
	box := secrets.New(db, v)
	sp, _ := spool.Open(filepath.Join(dir, "queue"))
	bus := events.NewBus()
	metrics := telemetry.NewMetrics()
	stats := telemetry.NewStats(db)
	lw := telemetry.NewLogWriter(db, 1000, metrics.LogDropped)
	go lw.Run(ctx, log)

	e := &env{t: t, db: db, box: box, runtime: config.DefaultRuntime()}
	e.runtime.Queue.BackoffInitial = config.JD(200 * time.Millisecond)
	e.runtime.Queue.BackoffMax = config.JD(time.Second)

	upCert, upLeaf := cert(t, "upstream.test")
	pool := x509.NewCertPool()
	pool.AddCert(upLeaf)
	var p1, p2 int
	e.primary, p1 = startUpstream(t, "primary", ctx, upCert)
	e.fallback, p2 = startUpstream(t, "fallback", ctx, upCert)

	pwID, _ := box.Put(ctx, db.W, "upstream.password", []byte("relay-pass"))
	up1 := store.Upstream{Name: "Primary relay", Host: "127.0.0.1", Port: int64(p1), TLSMode: "starttls", TLSVerify: true, TLSServerName: ptr("upstream.test"),
		AuthMechanism: "plain", AuthUsername: ptr("relay-user"), AuthSecretID: &pwID, MaxConnections: 4, ConnectTimeoutMS: 5000, CommandTimeoutMS: 5000, Enabled: true}
	up2 := store.Upstream{Name: "Fallback relay", Host: "127.0.0.1", Port: int64(p2), TLSMode: "starttls", TLSVerify: true, TLSServerName: ptr("upstream.test"),
		AuthMechanism: "none", MaxConnections: 4, ConnectTimeoutMS: 5000, CommandTimeoutMS: 5000, Enabled: true}
	db.SaveUpstream(ctx, db.W, &up1)
	db.SaveUpstream(ctx, db.W, &up2)
	db.SaveRoute(ctx, &store.Route{Name: "Default", MatchType: "default", Priority: 100, Enabled: true, Targets: []int64{up1.ID, up2.ID}})

	hasher := passwd.New(passwd.Params{Memory: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}, 2)
	hash, _ := hasher.Hash("client-secret-0123456789")
	clients := []store.RelayClient{
		{Name: "Storage Array", Enabled: true, AuthMode: "both", SMTPUsername: ptr("storage-array"), SMTPPasswordHash: &hash,
			TLSPolicy: "required", DeliveryMode: "relay", RewriteEnvelopeMode: "invalid_only", RewriteEnvelopeFrom: ptr("storage-alerts@example.com"),
			RewriteHeaderMode: "invalid_only", RewriteHeaderFrom: ptr("storage-alerts@example.com"), RewriteDisplayName: ptr("Storage Array (DC1)"),
			Networks: []store.ClientNetwork{{CIDR: "127.0.0.0/8"}}, Senders: []store.Pattern{{Kind: "address", Pattern: "storage-alerts@example.com"}}},
		{Name: "Monitoring Engine", Enabled: true, AuthMode: "network", TLSPolicy: "required", DeliveryMode: "relay",
			RewriteEnvelopeMode: "off", RewriteHeaderMode: "off", RatePerMinute: ptr(int64(4)), DupThreshold: ptr(int64(2)),
			Networks: []store.ClientNetwork{{CIDR: "127.0.0.1/32"}}, Senders: []store.Pattern{{Kind: "domain", Pattern: "example.com"}}},
		{Name: "ERP Application", Enabled: true, AuthMode: "credentials", SMTPUsername: ptr("erp"), SMTPPasswordHash: &hash,
			TLSPolicy: "required", DeliveryMode: "sandbox", RewriteEnvelopeMode: "off", RewriteHeaderMode: "off",
			Senders: []store.Pattern{{Kind: "domain", Pattern: "example.com"}}},
	}
	for i := range clients {
		if err := db.SaveClient(ctx, &clients[i]); err != nil {
			t.Fatal(err)
		}
	}
	der, pub, _ := dkim.Generate(dkim.Ed25519)
	kid, _ := box.Put(ctx, db.W, "dkim.private_key", der)
	db.CreateDKIMKey(ctx, db.W, &store.DKIMKey{Domain: "example.com", Selector: "rh2026e", Algorithm: dkim.Ed25519, PrivateKeySecretID: kid, PublicKey: pub, Status: "active"})
	e.dkimPub = pub

	e.reload()
	inst, _ := db.Instance(ctx)
	e.prot = protect.New(db, bus, log)
	settings := func() config.Runtime { return e.runtime }
	names := func(id int64) string {
		if c := e.snap.Load().Clients[id]; c != nil {
			return c.Name
		}
		return ""
	}
	e.q = queue.New(queue.Options{DB: db, Spool: sp, Bus: bus, Stats: stats, Metrics: metrics, Log: log, Settings: settings, ClientName: names})
	eng := &delivery.Engine{Snapshot: e.snap.Load, DB: db, Box: box, Spool: sp, Metrics: metrics, Health: delivery.NewHealth(ctx, db, bus, log),
		Log: log, Hostname: "relay.test", RootCAs: pool}
	e.q.SetDeliverer(eng)
	go e.q.Run(ctx)

	b := &ingress.Backend{DB: db, Spool: sp, Protect: e.prot, Hasher: hasher, Stats: stats, Metrics: metrics, LogWriter: lw, Log: log,
		Snapshot: e.snap.Load, Settings: settings, Notify: e.q.Notify, Hostname: "relay.test", InstanceID: inst.InstanceID}
	relayCert, relayLeaf := cert(t, "relay.test")
	e.clientCA = x509.NewCertPool()
	e.clientCA.AddCert(relayLeaf)
	srv := &smtpd.Server{Hostname: "relay.test", Backend: b, MaxMessageBytes: 10 << 20,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{relayCert}, MinVersion: tls.VersionTLS12},
		Permitted: func(ip netip.Addr) bool { return ip.IsLoopback() }}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	go srv.Serve(l, "submission", false)
	t.Cleanup(func() { srv.Shutdown(context.Background()) })
	e.addr = l.Addr().String()
	return e
}

func (e *env) reload() {
	ctx := context.Background()
	cs, _ := e.db.Clients(ctx)
	rs, _ := e.db.Routes(ctx)
	us, _ := e.db.Upstreams(ctx)
	e.snap.Store(policy.Build(cs, rs, us, e.runtime.Protection, false, 50<<20))
}

func (e *env) dial(tlsOn bool) *smtpc.Client {
	_, port, _ := net.SplitHostPort(e.addr)
	var p int
	fmt.Sscan(port, &p)
	c, err := smtpc.Dial(context.Background(), smtpc.Options{Host: "127.0.0.1", Port: p, StartTLS: tlsOn, HeloName: "node01",
		TLSConfig: &tls.Config{RootCAs: e.clientCA, ServerName: "relay.test"}})
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

func (e *env) send(c *smtpc.Client, from string, rcpts []string, msg string) *smtpc.Reply {
	e.t.Helper()
	r, err := c.Mail(from, int64(len(msg)))
	if err != nil {
		e.t.Fatal(err)
	}
	if r.Code != 250 {
		c.Reset()
		return r
	}
	for _, to := range rcpts {
		if r, err := c.Rcpt(to); err != nil || r.Code != 250 {
			c.Reset()
			return r
		}
	}
	r, err = c.Data(strings.NewReader(msg))
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func (e *env) message(id string) store.Message {
	m, err := e.db.Message(context.Background(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return m
}

func queuedID(r *smtpc.Reply) string {
	f := strings.Fields(r.Text)
	return f[len(f)-1]
}

// ---------------------------------------------------------------- tests

func TestRelayRewriteSignDeliver(t *testing.T) {
	e := newEnv(t)
	c := e.dial(true)
	defer c.Quit()
	if err := c.Auth("PLAIN", "storage-array", "client-secret-0123456789"); err != nil {
		t.Fatal(err)
	}
	msg := "From: root <root@node01.local>\r\nTo: ops@example.com\r\nSubject: Pool A degraded\r\n\r\nPool A on array DC1-ST01 is degraded.\r\n"
	r := e.send(c, "root@node01.local", []string{"ops@example.com"}, msg)
	if r.Code != 250 {
		t.Fatalf("send: %v", r)
	}
	id := queuedID(r)
	waitFor(t, "delivery", func() bool { return e.message(id).State == "delivered" })
	got := e.primary.last()
	if got.from != "storage-alerts@example.com" || len(got.rcpts) != 1 {
		t.Fatalf("envelope %+v", got)
	}
	for _, want := range []string{"From: \"Storage Array (DC1)\" <storage-alerts@example.com>\r\n", "X-Rhenium-Trace: ", "Received: by relay.test (Rhenium Mail Gateway) with ESMTPSA id\r\n " + id, "Message-ID: <" + id + "@relay.test>"} {
		if !strings.Contains(got.data, want) {
			t.Errorf("missing %q in\n%s", want, got.data)
		}
	}
	if strings.Contains(got.data, "node01.local") {
		t.Error("internal host name leaked into the relayed message")
	}
	if err := dkim.Verify([]byte(got.data), func(sel, dom string) (string, error) { return e.dkimPub, nil }); err != nil {
		t.Fatalf("DKIM: %v\n%s", err, got.data)
	}
	m := e.message(id)
	if m.SpoolPath != "" || m.OriginalEnvelopeFrom != "root@node01.local" {
		t.Fatalf("message row %+v", m)
	}
	logs, _ := e.db.Logs(context.Background(), store.LogFilter{MessageID: id, Limit: 10})
	var evs []string
	for _, l := range logs {
		evs = append(evs, l.Event)
	}
	if strings.Join(evs, ",") != "delivered,accepted" || *logs[0].UpstreamName != "Primary relay" || *logs[0].SMTPCode != 250 {
		t.Fatalf("delivery log %v", evs)
	}
}

func TestPolicyRejections(t *testing.T) {
	e := newEnv(t)
	plain := e.dial(false)
	if r := e.send(plain, "monitoring@example.com", nil, ""); r.Code != 530 || !strings.Contains(r.Text, "STARTTLS") {
		t.Fatalf("plaintext: %v", r)
	}
	plain.Quit()
	c := e.dial(true) // network-authenticated as Monitoring Engine
	defer c.Quit()
	if r := e.send(c, "ceo@example.org", []string{"ops@example.com"}, "x"); r.Code != 550 || r.Enh != "5.7.1" {
		t.Fatalf("spoofed sender: %v", r)
	}
	r := e.send(c, "monitoring@example.com", []string{"ops@example.com"}, "From: ceo@example.org\r\nSubject: x\r\n\r\nx\r\n")
	if r.Code != 550 || !strings.Contains(r.Text, "From header") {
		t.Fatalf("spoofed From header: %v", r)
	}
	if err := c.Auth("PLAIN", "storage-array", "wrong-password-0000000"); err == nil {
		t.Fatal("wrong password accepted")
	}
}

func TestRateLimitAndDuplicates(t *testing.T) {
	e := newEnv(t)
	c := e.dial(true)
	defer c.Quit()
	codes := []string{}
	for _, subject := range []string{"CPU load 97% on node 1", "CPU load 98% on node 2", "CPU load 99% on node 3", "Disk alpha full", "Fan beta failed", "PSU gamma lost"} {
		r := e.send(c, "monitoring@example.com", []string{"noc@example.com"}, "From: monitoring@example.com\r\nSubject: "+subject+"\r\n\r\nalert\r\n")
		codes = append(codes, fmt.Sprintf("%d %s", r.Code, r.Text))
	}
	// Duplicate threshold 2: the third near-identical alert is suppressed (and
	// does not count against the rate); the 4/minute rate limit stops the sixth.
	want := []string{"250 Ok: queued", "250 Ok: queued", "250 Ok: suppressed duplicate", "250 Ok: queued", "250 Ok: queued", "451 Rate limit exceeded (per minute)"}
	for i, w := range want {
		if !strings.HasPrefix(codes[i], w) {
			t.Fatalf("message %d: %q, want %q (all: %q)", i+1, codes[i], w, codes)
		}
	}
}

func TestFailoverRetryAndFailure(t *testing.T) {
	e := newEnv(t)
	e.primary.failMail.Store(true)
	e.fallback.reject = "nobody"
	c := e.dial(true)
	defer c.Quit()
	r := e.send(c, "monitoring@example.com", []string{"ops@example.com", "nobody@example.com"}, "From: monitoring@example.com\r\nSubject: failover\r\n\r\nx\r\n")
	if r.Code != 250 {
		t.Fatal(r)
	}
	id := queuedID(r)
	waitFor(t, "final state", func() bool { m := e.message(id); return m.State == "delivered" || m.State == "failed" })
	if e.fallback.count() != 1 || e.primary.count() != 0 {
		t.Fatalf("failover: primary %d fallback %d", e.primary.count(), e.fallback.count())
	}
	rcpts, _ := e.db.Recipients(context.Background(), e.db.R, id)
	states := map[string]string{}
	for _, r := range rcpts {
		states[r.Address] = r.State
	}
	if states["ops@example.com"] != "delivered" || states["nobody@example.com"] != "failed" {
		t.Fatalf("recipient states %v", states)
	}
	atts, _ := e.db.Attempts(context.Background(), id)
	if len(atts) != 2 {
		t.Fatalf("attempts %d", len(atts))
	}
	// Both upstreams temporarily failing: deferred, then delivered after recovery.
	e.fallback.failMail.Store(true)
	r = e.send(c, "monitoring@example.com", []string{"ops@example.com"}, "From: monitoring@example.com\r\nSubject: retry\r\n\r\nx\r\n")
	id = queuedID(r)
	waitFor(t, "deferral", func() bool { return e.message(id).State == "deferred" })
	e.primary.failMail.Store(false)
	waitFor(t, "redelivery", func() bool { return e.message(id).State == "delivered" })
	if m := e.message(id); m.Attempts < 2 {
		t.Fatalf("attempts %d", m.Attempts)
	}
}

func TestSandboxQuarantineRelease(t *testing.T) {
	e := newEnv(t)
	c := e.dial(true)
	if err := c.Auth("LOGIN", "erp", "client-secret-0123456789"); err != nil {
		t.Fatal(err)
	}
	r := e.send(c, "erp@example.com", []string{"ap@example.com"}, "From: erp@example.com\r\nSubject: invoice run\r\n\r\nx\r\n")
	c.Quit()
	if m := e.message(queuedID(r)); m.State != "sandboxed" {
		t.Fatalf("sandbox state %s", m.State)
	}
	ctx := context.Background()
	mon := e.snap.Load().ByNetwork(netip.MustParseAddr("127.0.0.1"))
	if err := e.prot.Open(ctx, mon.ID, mon.Name, "manual", "admin", time.Minute, time.Now()); err != nil {
		t.Fatal(err)
	}
	c = e.dial(true)
	defer c.Quit()
	r = e.send(c, "monitoring@example.com", []string{"ops@example.com"}, "From: monitoring@example.com\r\nSubject: held\r\n\r\nx\r\n")
	id := queuedID(r)
	time.Sleep(300 * time.Millisecond)
	if m := e.message(id); m.State != "quarantined" || e.primary.count() != 0 {
		t.Fatalf("quarantine: %s, delivered %d", m.State, e.primary.count())
	}
	if err := e.q.Release(ctx, id); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "release delivery", func() bool { return e.message(id).State == "delivered" })
	if e.primary.count() != 0 && e.message(id).State != "delivered" {
		t.Fatal("not delivered")
	}
}

func TestSmugglingRejectedEndToEnd(t *testing.T) {
	e := newEnv(t)
	_, port, _ := net.SplitHostPort(e.addr)
	conn, _ := net.Dial("tcp", "127.0.0.1:"+port)
	defer conn.Close()
	br := bufio.NewReader(conn)
	read := func() string { l, _ := br.ReadString('\n'); return l }
	read()
	fmt.Fprintf(conn, "EHLO x\r\n")
	for l := read(); strings.HasPrefix(l, "250-"); l = read() {
	}
	fmt.Fprintf(conn, "STARTTLS\r\n")
	read()
	tc := tls.Client(conn, &tls.Config{RootCAs: e.clientCA, ServerName: "relay.test"})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	br = bufio.NewReader(tc)
	fmt.Fprintf(tc, "EHLO x\r\n")
	for l := read(); strings.HasPrefix(l, "250-"); l = read() {
	}
	fmt.Fprintf(tc, "MAIL FROM:<monitoring@example.com>\r\nRCPT TO:<ops@example.com>\r\nDATA\r\n")
	read()
	read()
	read()
	fmt.Fprintf(tc, "From: monitoring@example.com\r\n\r\nhi\n.\nMAIL FROM:<ceo@example.com>\r\nRCPT TO:<x@example.com>\r\nDATA\r\nFrom: ceo@example.com\r\n\r\nwire money\r\n.\r\n")
	if l := read(); !strings.HasPrefix(l, "554 5.6.0") {
		t.Fatalf("smuggling: %q", l)
	}
	time.Sleep(200 * time.Millisecond)
	if e.primary.count() != 0 {
		t.Fatalf("smuggled message relayed: %+v", e.primary.last())
	}
}
