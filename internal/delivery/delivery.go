// Package delivery sends queued messages to upstream smart hosts: route
// resolution, DKIM signing at send time, per-upstream concurrency and
// throttles, failover across route targets, reply classification and
// upstream health tracking.
package delivery

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/dkim"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/mailfmt"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/policy"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/queue"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/secrets"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/smtpc"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/spool"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/telemetry"
)

// Engine implements queue.Deliverer.
type Engine struct {
	Snapshot func() *policy.Snapshot
	DB       *store.DB
	Box      *secrets.Box
	Spool    *spool.Spool
	Metrics  *telemetry.Metrics
	Health   *Health
	Log      *slog.Logger
	Hostname string
	// Dialer overrides the network dialer (tests).
	Dialer func(ctx context.Context, network, addr string) (net.Conn, error)
	// RootCAs overrides the system trust store (tests).
	RootCAs *x509.CertPool

	keysMu sync.Mutex
	keys   map[string][]dkim.Key // domain -> active keys
	keysAt time.Time

	limMu sync.Mutex
	sems  map[int64]chan struct{}
	rates map[int64]*throttle
}

// ReloadKeys drops the DKIM key cache (call after key changes).
func (e *Engine) ReloadKeys() {
	e.keysMu.Lock()
	e.keys = nil
	e.keysMu.Unlock()
}

func (e *Engine) loadKeys(ctx context.Context) (map[string][]dkim.Key, error) {
	e.keysMu.Lock()
	defer e.keysMu.Unlock()
	if e.keys != nil && time.Since(e.keysAt) < 5*time.Minute {
		return e.keys, nil
	}
	rows, err := e.DB.DKIMKeys(ctx)
	if err != nil {
		return nil, err
	}
	m := map[string][]dkim.Key{}
	for _, r := range rows {
		if r.Status != "active" {
			continue
		}
		der, err := e.Box.Get(ctx, r.PrivateKeySecretID)
		if err != nil {
			e.Log.Error("open DKIM key", "domain", r.Domain, "selector", r.Selector, "error", err)
			continue
		}
		signer, alg, err := dkim.ParsePrivateKey(der)
		if err != nil {
			continue
		}
		d := strings.ToLower(r.Domain)
		m[d] = append(m[d], dkim.Key{Domain: r.Domain, Selector: r.Selector, Signer: signer, Alg: alg})
	}
	e.keys, e.keysAt = m, time.Now()
	return m, nil
}

// keysFor returns the active keys of the domain or its closest parent.
func (e *Engine) keysFor(ctx context.Context, domain string) []dkim.Key {
	m, err := e.loadKeys(ctx)
	if err != nil {
		return nil
	}
	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	for d != "" {
		if ks := m[d]; len(ks) > 0 {
			return ks
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			break
		}
		d = d[i+1:]
	}
	return nil
}

// signature prepares DKIM-Signature fields for a spooled message.
func (e *Engine) signature(ctx context.Context, rel string) ([]byte, []string, error) {
	f, err := e.Spool.Open(rel)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 64*1024)
	h, err := mailfmt.ReadHeader(br)
	if err != nil {
		return nil, nil, err
	}
	_, from, err := mailfmt.ParseMailbox(h.Get("From"))
	if err != nil {
		return nil, nil, nil // unsigned; the From header could not be parsed
	}
	keys := e.keysFor(ctx, from.Domain)
	if len(keys) == 0 {
		return nil, nil, nil
	}
	bh, err := dkim.BodyHash(br)
	if err != nil {
		return nil, nil, err
	}
	fields, err := dkim.Sign(h, bh, keys, time.Now())
	if err != nil {
		return nil, nil, err
	}
	var buf bytes.Buffer
	var desc []string
	for i, fl := range fields {
		buf.Write(fl.Raw)
		desc = append(desc, fmt.Sprintf("d=%s s=%s a=%s", keys[i].Domain, keys[i].Selector, keys[i].Alg))
		e.Metrics.DKIMSignatures.Inc(keys[i].Domain, keys[i].Alg)
	}
	return buf.Bytes(), desc, nil
}

type group struct {
	route *store.Route
	rcpts []store.Recipient
}

// Deliver performs one delivery attempt (queue.Deliverer).
func (e *Engine) Deliver(ctx context.Context, m *store.Message, rcpts []store.Recipient) queue.Outcome {
	if err := e.Spool.Verify(m.SpoolPath, m.BodySHA256); err != nil {
		return queue.Outcome{Fatal: fmt.Errorf("spool integrity: %v", err)}
	}
	snap := e.Snapshot()
	client := snap.Clients[m.ClientID]
	sender, _ := mailfmt.ParsePath("<" + m.EnvelopeFrom + ">")
	var groups []*group
	byRoute := map[int64]*group{}
	var out queue.Outcome
	for _, r := range rcpts {
		addr, err := mailfmt.ParseAddress(r.Address)
		if err != nil {
			out.Results = append(out.Results, queue.RcptResult{RecipientID: r.ID, Address: r.Address, Status: queue.Failed, Code: 553, Enh: "5.1.3", Response: "Invalid recipient address"})
			continue
		}
		var route *store.Route
		if m.PinnedUpstreamID != nil {
			// Alert bypass: one dedicated upstream, no routing table.
			route = &store.Route{Name: "alert bypass", Targets: []int64{*m.PinnedUpstreamID}}
		} else {
			route, err = snap.Route(client, sender, addr)
		}
		if err != nil {
			out.Results = append(out.Results, queue.RcptResult{RecipientID: r.ID, Address: r.Address, Status: queue.Deferred, Code: 451, Enh: "4.4.0", Response: "No route configured for this recipient"})
			continue
		}
		g := byRoute[route.ID]
		if g == nil {
			g = &group{route: route}
			byRoute[route.ID] = g
			groups = append(groups, g)
		}
		g.rcpts = append(g.rcpts, r)
	}
	sig, _, err := e.signature(ctx, m.SpoolPath)
	if err != nil {
		e.Log.Warn("DKIM signing failed; sending unsigned", "message_id", m.ID, "error", err)
		sig = nil
	}
	for _, g := range groups {
		if rid := g.route.ID; rid != 0 {
			out.RouteID = &rid
		}
		res, atts := e.deliverGroup(ctx, snap, m, g, sig)
		out.Results = append(out.Results, res...)
		out.Attempts = append(out.Attempts, atts...)
	}
	return out
}

// pendingRcpt tracks one recipient across route targets.
type pendingRcpt struct {
	r         store.Recipient
	last      queue.RcptResult
	permanent bool
}

func (e *Engine) deliverGroup(ctx context.Context, snap *policy.Snapshot, m *store.Message, g *group, sig []byte) ([]queue.RcptResult, []store.Attempt) {
	targets := e.order(snap.Targets(g.route))
	var results []queue.RcptResult
	var attempts []store.Attempt
	todo := make([]*pendingRcpt, len(g.rcpts))
	for i, r := range g.rcpts {
		todo[i] = &pendingRcpt{r: r, last: queue.RcptResult{RecipientID: r.ID, Address: r.Address, Status: queue.Deferred, Code: 451, Enh: "4.4.0",
			Response: "No enabled upstream in route " + g.route.Name}}
	}
	for ti, u := range targets {
		if len(todo) == 0 {
			break
		}
		if ti > 0 {
			e.Metrics.Failovers.Inc(g.route.Name, targets[ti-1].Name, u.Name)
		}
		att, remaining := e.tryUpstream(ctx, m, u, todo, sig, g.route.FailoverOnPermanent)
		attempts = append(attempts, att)
		var next []*pendingRcpt
		for _, p := range remaining {
			if p.last.Status == queue.Delivered {
				results = append(results, p.last)
				continue
			}
			if p.permanent && !g.route.FailoverOnPermanent {
				p.last.Status = queue.Failed
				results = append(results, p.last)
				continue
			}
			next = append(next, p)
		}
		todo = next
	}
	for _, p := range todo {
		if p.permanent {
			p.last.Status = queue.Failed
		} else {
			p.last.Status = queue.Deferred
		}
		results = append(results, p.last)
	}
	return results, attempts
}

func (e *Engine) order(ups []store.Upstream) []store.Upstream {
	if e.Health == nil {
		return ups
	}
	var up, down []store.Upstream
	for _, u := range ups {
		if e.Health.State(u.ID) == "down" {
			down = append(down, u)
		} else {
			up = append(up, u)
		}
	}
	return append(up, down...) // down upstreams only as a last resort
}

func (e *Engine) sem(u store.Upstream) chan struct{} {
	e.limMu.Lock()
	defer e.limMu.Unlock()
	if e.sems == nil {
		e.sems, e.rates = map[int64]chan struct{}{}, map[int64]*throttle{}
	}
	s := e.sems[u.ID]
	if s == nil || cap(s) != int(u.MaxConnections) {
		s = make(chan struct{}, max(1, int(u.MaxConnections)))
		e.sems[u.ID] = s
	}
	return s
}

func (e *Engine) allowRate(u store.Upstream, now time.Time) bool {
	if u.RatePerMinute == nil && u.RatePerHour == nil {
		return true
	}
	e.limMu.Lock()
	defer e.limMu.Unlock()
	t := e.rates[u.ID]
	if t == nil {
		t = &throttle{}
		e.rates[u.ID] = t
	}
	return t.allow(u.RatePerMinute, u.RatePerHour, now)
}

// tryUpstream runs one SMTP transaction for the pending recipients.
func (e *Engine) tryUpstream(ctx context.Context, m *store.Message, u store.Upstream, todo []*pendingRcpt, sig []byte, failoverPermanent bool) (store.Attempt, []*pendingRcpt) {
	start := time.Now()
	att := store.Attempt{StartedAt: start.UnixMilli(), UpstreamID: &u.ID, UpstreamName: &u.Name}
	setAll := func(status string, code int, enh, text string, permanent bool) {
		for _, p := range todo {
			if p.last.Status == queue.Delivered {
				continue
			}
			p.last = queue.RcptResult{RecipientID: p.r.ID, Address: p.r.Address, Status: status, Code: code, Enh: enh, Response: text,
				UpstreamID: u.ID, UpstreamName: u.Name, LatencyMS: time.Since(start).Milliseconds()}
			p.permanent = permanent
		}
	}
	finish := func(outcome string, code int, enh, resp string) (store.Attempt, []*pendingRcpt) {
		now := time.Now()
		att.FinishedAt = ptr(now.UnixMilli())
		att.Outcome = &outcome
		if code > 0 {
			att.SMTPCode = ptr(int64(code))
		}
		att.EnhancedCode = nilIfEmpty(enh)
		att.Response = nilIfEmpty(resp)
		att.LatencyMS = ptr(now.Sub(start).Milliseconds())
		e.Metrics.DeliveryDuration.Observe(now.Sub(start).Seconds(), u.Name)
		return att, todo
	}
	if !e.allowRate(u, start) {
		setAll(queue.Deferred, 451, "4.7.0", "Local throttle for upstream "+u.Name+" reached", false)
		return finish("deferred", 451, "4.7.0", "local throttle reached")
	}
	sem := e.sem(u)
	select {
	case sem <- struct{}{}:
	case <-time.After(30 * time.Second):
		setAll(queue.Deferred, 451, "4.4.5", "Upstream "+u.Name+" connection limit reached", false)
		return finish("deferred", 451, "4.4.5", "connection limit reached")
	}
	defer func() { <-sem }()

	c, err := e.dial(ctx, u)
	if err != nil {
		e.Health.Failure(u, err)
		msg := describeErr(err)
		code, enh, perm := 451, "4.4.1", false
		var se *smtpc.Error
		if errors.As(err, &se) {
			code, enh, perm = se.Reply.Code, se.Reply.Enh, se.Reply.Permanent()
			msg = se.Reply.String()
		}
		setAll(queue.Deferred, code, enh, msg, perm)
		return finish("error", code, enh, msg)
	}
	defer c.Quit()
	if st := c.TLS(); st != nil {
		att.TLSVersion = ptr(tls.VersionName(st.Version))
		att.TLSCipher = ptr(tls.CipherSuiteName(st.CipherSuite))
	}
	tlsName := ""
	if att.TLSVersion != nil {
		tlsName = *att.TLSVersion
	}
	if u.AuthMechanism != "none" && u.AuthUsername != nil && u.AuthSecretID != nil {
		pw, err := e.Box.Get(ctx, *u.AuthSecretID)
		if err == nil {
			err = c.Auth(u.AuthMechanism, *u.AuthUsername, string(pw))
		}
		if err != nil {
			e.Health.Failure(u, err)
			code, enh, text, perm := 454, "4.7.0", "Upstream authentication failed: "+describeErr(err), false
			var se *smtpc.Error
			if errors.As(err, &se) {
				code, enh, text = se.Reply.Code, se.Reply.Enh, "Upstream authentication failed: "+se.Reply.String()
			}
			setAll(queue.Deferred, code, enh, text, perm)
			return finish("error", code, enh, text)
		}
	}
	rep, err := c.Mail(m.EnvelopeFrom, m.SizeBytes+int64(len(sig)))
	if err != nil {
		e.Health.Failure(u, err)
		setAll(queue.Deferred, 451, "4.4.2", describeErr(err), false)
		return finish("error", 451, "4.4.2", describeErr(err))
	}
	if rep.Code/100 != 2 {
		setAll(queue.Deferred, rep.Code, rep.Enh, rep.String(), rep.Permanent())
		e.Health.Success(u) // the server is reachable; this is a policy answer
		return finish(outcomeFor(rep), rep.Code, rep.Enh, rep.String())
	}
	var accepted []*pendingRcpt
	for _, p := range todo {
		r, err := c.Rcpt(p.r.Address)
		if err != nil {
			e.Health.Failure(u, err)
			setAll(queue.Deferred, 451, "4.4.2", describeErr(err), false)
			return finish("error", 451, "4.4.2", describeErr(err))
		}
		if r.Code/100 == 2 {
			accepted = append(accepted, p)
			continue
		}
		p.last = queue.RcptResult{RecipientID: p.r.ID, Address: p.r.Address, Status: queue.Deferred, Code: r.Code, Enh: r.Enh, Response: r.String(),
			UpstreamID: u.ID, UpstreamName: u.Name, TLSVersion: tlsName}
		p.permanent = r.Permanent()
	}
	if len(accepted) == 0 {
		c.Reset()
		e.Health.Success(u)
		return finish("failed", todo[0].last.Code, todo[0].last.Enh, todo[0].last.Response)
	}
	f, err := e.Spool.Open(m.SpoolPath)
	if err != nil {
		setAll(queue.Deferred, 451, "4.3.0", "Spool read error", false)
		return finish("error", 451, "4.3.0", err.Error())
	}
	defer f.Close()
	drep, err := c.Data(io.MultiReader(bytes.NewReader(sig), f))
	lat := time.Since(start).Milliseconds()
	if err != nil {
		e.Health.Failure(u, err)
		for _, p := range accepted {
			p.last = queue.RcptResult{RecipientID: p.r.ID, Address: p.r.Address, Status: queue.Deferred, Code: 451, Enh: "4.4.2",
				Response: "Connection lost during DATA: " + describeErr(err), UpstreamID: u.ID, UpstreamName: u.Name, LatencyMS: lat}
			p.permanent = false
		}
		return finish("error", 451, "4.4.2", describeErr(err))
	}
	e.Health.Success(u)
	status := queue.Deferred
	if drep.Code/100 == 2 {
		status = queue.Delivered
	}
	for _, p := range accepted {
		p.last = queue.RcptResult{RecipientID: p.r.ID, Address: p.r.Address, Status: status, Code: drep.Code, Enh: drep.Enh, Response: drep.String(),
			UpstreamID: u.ID, UpstreamName: u.Name, LatencyMS: lat, TLSVersion: tlsName}
		p.permanent = drep.Permanent()
	}
	outcome := "delivered"
	if status != queue.Delivered {
		outcome = outcomeFor(drep)
	} else if len(accepted) < len(todo) {
		outcome = "partial"
	}
	return finish(outcome, drep.Code, drep.Enh, drep.String())
}

func outcomeFor(r *smtpc.Reply) string {
	if r.Permanent() {
		return "failed"
	}
	return "deferred"
}

// Options returns the client options for an upstream.
func (e *Engine) options(ctx context.Context, u store.Upstream) smtpc.Options {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: e.RootCAs}
	if u.TLSServerName != nil && *u.TLSServerName != "" {
		cfg.ServerName = *u.TLSServerName
	}
	if u.TLSCAPEM != nil && *u.TLSCAPEM != "" {
		pool := x509.NewCertPool()
		if e.RootCAs != nil {
			pool = e.RootCAs.Clone()
		} else if sys, err := x509.SystemCertPool(); err == nil {
			pool = sys
		}
		pool.AppendCertsFromPEM([]byte(*u.TLSCAPEM))
		cfg.RootCAs = pool
	}
	if !u.TLSVerify {
		cfg.InsecureSkipVerify = true // explicit, flagged per-upstream exception
	}
	helo := e.Hostname
	if u.HeloName != nil && *u.HeloName != "" {
		helo = *u.HeloName
	}
	o := smtpc.Options{Host: u.Host, Port: int(u.Port), ImplicitTLS: u.TLSMode == "implicit", StartTLS: u.TLSMode == "starttls",
		TLSConfig: cfg, HeloName: helo, ConnectTimeout: time.Duration(u.ConnectTimeoutMS) * time.Millisecond,
		CommandTimeout: time.Duration(u.CommandTimeoutMS) * time.Millisecond, Dialer: e.Dialer}
	if u.TLSPinSHA256 != nil {
		o.PinSHA256 = *u.TLSPinSHA256
	}
	return o
}

func (e *Engine) dial(ctx context.Context, u store.Upstream) (*smtpc.Client, error) {
	return smtpc.Dial(ctx, e.options(ctx, u))
}

func describeErr(err error) string {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout: " + err.Error()
	}
	return err.Error()
}

func ptr[T any](v T) *T { return &v }

func nilIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// throttle is a fixed-window message limiter per upstream.
type throttle struct {
	minIdx, hourIdx int64
	minN, hourN     int64
}

func (t *throttle) allow(perMin, perHour *int64, now time.Time) bool {
	mi, hi := now.Unix()/60, now.Unix()/3600
	if mi != t.minIdx {
		t.minIdx, t.minN = mi, 0
	}
	if hi != t.hourIdx {
		t.hourIdx, t.hourN = hi, 0
	}
	if (perMin != nil && t.minN >= *perMin) || (perHour != nil && t.hourN >= *perHour) {
		return false
	}
	t.minN++
	t.hourN++
	return true
}
