package delivery

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/events"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/smtpc"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
)

// Health tracks upstream health from real deliveries (passive) and probes
// (active). One failure makes an upstream "degraded", three consecutive
// failures "down"; the first success makes it "up" again.
type Health struct {
	db  *store.DB
	bus *events.Bus
	log *slog.Logger
	mu  sync.Mutex
	m   map[int64]*store.UpstreamHealth
}

// NewHealth loads the stored health state.
func NewHealth(ctx context.Context, db *store.DB, bus *events.Bus, log *slog.Logger) *Health {
	h := &Health{db: db, bus: bus, log: log, m: map[int64]*store.UpstreamHealth{}}
	if rows, err := db.Health(ctx); err == nil {
		for id, r := range rows {
			r := r
			h.m[id] = &r
		}
	}
	return h
}

// State returns up, degraded, down or unknown.
func (h *Health) State(id int64) string {
	if h == nil {
		return "unknown"
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if r := h.m[id]; r != nil {
		return r.State
	}
	return "unknown"
}

// All returns a copy of all health rows.
func (h *Health) All() map[int64]store.UpstreamHealth {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[int64]store.UpstreamHealth{}
	for id, r := range h.m {
		out[id] = *r
	}
	return out
}

func (h *Health) row(id int64) *store.UpstreamHealth {
	r := h.m[id]
	if r == nil {
		r = &store.UpstreamHealth{UpstreamID: id, State: "unknown"}
		h.m[id] = r
	}
	return r
}

// Success records a successful interaction.
func (h *Health) Success(u store.Upstream) {
	if h == nil {
		return
	}
	now := store.Now()
	h.mu.Lock()
	r := h.row(u.ID)
	prev := r.State
	r.State, r.ConsecutiveFailures, r.LastSuccessAt, r.LastCheckedAt = "up", 0, &now, &now
	if prev != "up" {
		r.StateChangedAt = &now
	}
	cp := *r
	h.mu.Unlock()
	h.db.PutHealth(context.Background(), cp)
	if prev == "down" {
		h.log.Info("upstream recovered", "upstream", u.Name)
		h.bus.Publish(events.New(events.UpstreamRecovered, events.Info, fmt.Sprintf("upstream:%d", u.ID),
			fmt.Sprintf("Upstream %s is reachable again.", u.Name), map[string]any{"upstream": map[string]any{"id": u.ID, "name": u.Name}}))
	}
}

// Failure records a failed interaction (connection, TLS, protocol).
func (h *Health) Failure(u store.Upstream, err error) {
	if h == nil {
		return
	}
	now := store.Now()
	msg := err.Error()
	h.mu.Lock()
	r := h.row(u.ID)
	prev := r.State
	r.ConsecutiveFailures++
	r.LastFailureAt, r.LastCheckedAt, r.LastError = &now, &now, &msg
	r.State = "degraded"
	if r.ConsecutiveFailures >= 3 {
		r.State = "down"
	}
	if prev != r.State {
		r.StateChangedAt = &now
	}
	cp := *r
	h.mu.Unlock()
	h.db.PutHealth(context.Background(), cp)
	if cp.State == "down" && prev != "down" {
		h.log.Error("upstream down", "upstream", u.Name, "error", msg)
		h.bus.Publish(events.New(events.UpstreamDown, events.Critical, fmt.Sprintf("upstream:%d", u.ID),
			fmt.Sprintf("Upstream %s is unreachable: %s", u.Name, msg),
			map[string]any{"upstream": map[string]any{"id": u.ID, "name": u.Name, "host": u.Host, "port": u.Port}, "error": msg}))
	}
}

// Step is one step of a probe transcript.
type Step struct {
	Step    string `json:"step"`
	Result  string `json:"result"`
	Detail  string `json:"detail,omitempty"`
	Elapsed int64  `json:"elapsed_ms"`
}

// ProbeResult is an upstream check.
type ProbeResult struct {
	OK          bool      `json:"ok"`
	Steps       []Step    `json:"steps"`
	TLSVersion  string    `json:"tls_version,omitempty"`
	TLSCipher   string    `json:"tls_cipher,omitempty"`
	Certificate *CertInfo `json:"certificate,omitempty"`
	Extensions  []string  `json:"extensions,omitempty"`
}

// CertInfo describes the upstream's certificate.
type CertInfo struct {
	Subject  string    `json:"subject"`
	Issuer   string    `json:"issuer"`
	DNSNames []string  `json:"dns_names"`
	NotAfter time.Time `json:"not_after"`
	SPKIPin  string    `json:"spki_sha256"`
}

// Probe connects to an upstream (EHLO, TLS, optional AUTH, NOOP, QUIT)
// without sending mail.
func (e *Engine) Probe(ctx context.Context, u store.Upstream, withAuth bool) ProbeResult {
	start := time.Now()
	var res ProbeResult
	add := func(step, result, detail string) {
		res.Steps = append(res.Steps, Step{Step: step, Result: result, Detail: detail, Elapsed: time.Since(start).Milliseconds()})
	}
	c, err := e.dial(ctx, u)
	if err != nil {
		add("connect", "fail", describeErr(err))
		e.Health.Failure(u, err)
		return res
	}
	defer c.Quit()
	add("connect", "pass", fmt.Sprintf("%s:%d", u.Host, u.Port))
	if st := c.TLS(); st != nil {
		res.TLSVersion, res.TLSCipher = tls.VersionName(st.Version), tls.CipherSuiteName(st.CipherSuite)
		detail := res.TLSVersion + " " + res.TLSCipher
		if len(st.PeerCertificates) > 0 {
			res.Certificate = certInfo(st.PeerCertificates[0])
			detail += ", certificate " + res.Certificate.Subject
		}
		if !u.TLSVerify {
			detail += " (certificate NOT verified)"
		}
		add("tls", "pass", detail)
	} else {
		add("tls", "warn", "plaintext connection (tls_mode none)")
	}
	for k, v := range extensions(c) {
		res.Extensions = append(res.Extensions, k+v)
	}
	if withAuth && u.AuthMechanism != "none" && u.AuthUsername != nil && u.AuthSecretID != nil {
		pw, err := e.Box.Get(ctx, *u.AuthSecretID)
		if err == nil {
			err = c.Auth(u.AuthMechanism, *u.AuthUsername, string(pw))
		}
		if err != nil {
			add("auth", "fail", err.Error())
			e.Health.Failure(u, err)
			return res
		}
		add("auth", "pass", "AUTH "+u.AuthMechanism+" as "+*u.AuthUsername)
	}
	if err := c.Noop(); err != nil {
		add("noop", "fail", err.Error())
		e.Health.Failure(u, err)
		return res
	}
	add("noop", "pass", "")
	res.OK = true
	e.Health.Success(u)
	return res
}

func extensions(c *smtpc.Client) map[string]string {
	out := map[string]string{}
	for _, k := range []string{"SIZE", "8BITMIME", "PIPELINING", "STARTTLS", "AUTH", "SMTPUTF8", "ENHANCEDSTATUSCODES"} {
		if v, ok := c.Ext(k); ok {
			if v != "" {
				v = " " + v
			}
			out[k] = v
		}
	}
	return out
}

func certInfo(c *x509.Certificate) *CertInfo {
	return &CertInfo{Subject: c.Subject.String(), Issuer: c.Issuer.String(), DNSNames: c.DNSNames, NotAfter: c.NotAfter,
		SPKIPin: smtpc.SPKIPin(c)}
}

// RunProbes probes degraded and down upstreams every interval.
func (e *Engine) RunProbes(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		snap := e.Snapshot()
		for _, u := range snap.Upstreams {
			if !u.Enabled {
				continue
			}
			if st := e.Health.State(u.ID); st == "degraded" || st == "down" {
				pctx, cancel := context.WithTimeout(ctx, 60*time.Second)
				e.Probe(pctx, u, false)
				cancel()
			}
		}
	}
}
