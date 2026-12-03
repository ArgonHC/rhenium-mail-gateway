// Package ingress implements the SMTP acceptance pipeline as an
// smtpd.Backend: client resolution, TLS policy, authentication, sender and
// recipient authorization, rate limits, circuit breaker, duplicate-storm
// suppression, header rewriting and the crash-safe commit to the queue.
package ingress

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/config"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/mailfmt"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/passwd"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/policy"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/protect"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/rewrite"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/smtpd"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/spool"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/telemetry"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/ulid"
)

// Backend is the acceptance pipeline.
type Backend struct {
	DB         *store.DB
	Spool      *spool.Spool
	Protect    *protect.Engine
	Hasher     *passwd.Hasher
	Stats      *telemetry.Stats
	Metrics    *telemetry.Metrics
	LogWriter  *telemetry.LogWriter
	Log        *slog.Logger
	Snapshot   func() *policy.Snapshot
	Settings   func() config.Runtime
	Notify     func()
	Hostname   string
	InstanceID string

	authMu   sync.Mutex
	authFail map[string]*failCounter
	noticeMu sync.Mutex
	notices  map[string]time.Time
}

type failCounter struct {
	n       int
	since   time.Time
	blocked time.Time
}

const (
	authWindow    = 15 * time.Minute
	authMaxFails  = 10
	authBlockTime = 15 * time.Minute
)

// Connect implements smtpd.Backend.
func (b *Backend) Connect(ci *smtpd.ConnInfo) (smtpd.Session, *smtpd.Reply) {
	s := b.Settings().Queue
	if b.Spool.FreeRatio()*100 < float64(s.SpoolFreePercent) {
		b.Metrics.Rejected.Inc("unknown", "disk_guard")
		b.notice("disk_guard", 0, map[string]any{"free_percent": b.Spool.FreeRatio() * 100})
		return nil, smtpd.R(421, "4.3.1", "Insufficient system storage, try again later")
	}
	b.Metrics.Sessions.Add(1, ci.Listener)
	return &session{b: b, ci: ci, ip: ci.Remote.Addr()}, nil
}

type session struct {
	b      *Backend
	ci     *smtpd.ConnInfo
	ip     netip.Addr
	authed *policy.Client
	user   string

	// transaction
	snap       *policy.Snapshot
	client     *policy.Client
	origFrom   mailfmt.Address
	envFrom    mailfmt.Address
	quarantine bool
	rcpts      []mailfmt.Address
}

func (s *session) AuthAllowed() bool {
	return s.ci.TLS != nil || s.b.Snapshot().PlaintextAllowed(s.ip)
}

func (s *session) Reset() {
	s.snap, s.client, s.rcpts, s.quarantine = nil, nil, nil, false
	s.origFrom, s.envFrom = mailfmt.Address{}, mailfmt.Address{}
}

func (s *session) Close() { s.b.Metrics.Sessions.Add(-1, s.ci.Listener) }

// ---------------------------------------------------------------- AUTH

func (b *Backend) authBlocked(keys []string, now time.Time) bool {
	b.authMu.Lock()
	defer b.authMu.Unlock()
	for _, k := range keys {
		if f := b.authFail[k]; f != nil && now.Before(f.blocked) {
			return true
		}
	}
	return false
}

func (b *Backend) authFailed(keys []string, now time.Time) {
	b.authMu.Lock()
	defer b.authMu.Unlock()
	if b.authFail == nil {
		b.authFail = map[string]*failCounter{}
	}
	if len(b.authFail) > 50000 {
		for k, f := range b.authFail {
			if now.Sub(f.since) > authWindow && now.After(f.blocked) {
				delete(b.authFail, k)
			}
		}
	}
	for _, k := range keys {
		f := b.authFail[k]
		if f == nil || now.Sub(f.since) > authWindow {
			f = &failCounter{since: now}
			b.authFail[k] = f
		}
		f.n++
		if f.n >= authMaxFails && now.After(f.blocked) {
			f.blocked = now.Add(authBlockTime)
			go b.DB.AddProtectionEvent(context.Background(), &store.ProtectionEvent{Kind: "auth_failed", Count: int64(f.n),
				Detail: mustJSON(map[string]any{"key": k, "blocked_minutes": int(authBlockTime.Minutes())})})
			b.Log.Warn("SMTP authentication blocked after repeated failures", "key", k)
		}
	}
}

func (b *Backend) authSucceeded(keys []string) {
	b.authMu.Lock()
	defer b.authMu.Unlock()
	for _, k := range keys {
		delete(b.authFail, k)
	}
}

func (s *session) Auth(user, pass string) *smtpd.Reply {
	b := s.b
	now := time.Now()
	keys := []string{"ip:" + s.ip.String(), "user:" + strings.ToLower(user)}
	if b.authBlocked(keys, now) {
		b.Metrics.Auth.Inc("throttled")
		return smtpd.R(454, "4.7.0", "Too many authentication failures, try again later")
	}
	snap := b.Snapshot()
	c := snap.ByUsername(user)
	fail := func(reason string) *smtpd.Reply {
		b.Metrics.Auth.Inc("failure")
		b.authFailed(keys, now)
		b.Log.Info("SMTP authentication failed", "session", s.ci.ID, "remote", s.ip.String(), "user", telemetry.Sanitize(user), "reason", reason)
		return smtpd.R(535, "5.7.8", "Authentication credentials invalid")
	}
	if c == nil || c.SMTPPasswordHash == nil || c.AuthMode == "network" {
		b.Hasher.Dummy(pass)
		return fail("unknown user")
	}
	if !b.Hasher.VerifyCached(fmt.Sprintf("client:%d", c.ID), *c.SMTPPasswordHash, pass) {
		return fail("wrong password")
	}
	if !c.Enabled {
		return fail("client disabled")
	}
	if c.AuthMode == "both" && !c.Nets.Contains(s.ip) {
		return fail("source address not in the client's networks")
	}
	if s.ci.TLS == nil && !snap.PlaintextOK(c, s.ip) {
		b.Metrics.Auth.Inc("failure")
		return smtpd.R(538, "5.7.11", "Encryption required for requested authentication mechanism")
	}
	b.authSucceeded(keys)
	b.Metrics.Auth.Inc("success")
	s.authed, s.user = c, user
	return nil
}

// ---------------------------------------------------------------- MAIL / RCPT

func (s *session) reject(r *smtpd.Reply, reason string, c *policy.Client, sender, rcpt string) *smtpd.Reply {
	b := s.b
	name, id := "unknown", int64(0)
	ev := &store.LogEvent{Event: "rejected", RemoteIP: ptr(s.ip.String()), SMTPCode: ptr(int64(r.Code)), EnhancedCode: ptr(r.Enh), Response: ptr(r.Text)}
	if c != nil {
		name, id = c.Name, c.ID
		ev.ClientID, ev.ClientName = &c.ID, &c.Name
	}
	if sender != "" {
		ev.Sender = ptr(sender)
	}
	if rcpt != "" {
		ev.Recipient = ptr(rcpt)
	}
	b.LogWriter.Write(ev)
	b.Stats.Add(id, telemetry.Rejected, 1, 0)
	b.Metrics.Rejected.Inc(name, reason)
	b.Log.Info("SMTP rejection", "session", s.ci.ID, "remote", s.ip.String(), "client", name, "reason", reason, "reply", r.Error())
	return r
}

func (s *session) Mail(from string, size int64) *smtpd.Reply {
	b := s.b
	now := time.Now()
	snap := b.Snapshot()
	var c *policy.Client
	if s.authed != nil {
		c = snap.Clients[s.authed.ID]
		if c == nil || !c.Enabled {
			return s.reject(smtpd.R(550, "5.7.1", "Relay client is disabled"), "client_disabled", s.authed, from, "")
		}
	} else {
		c = snap.ByNetwork(s.ip)
		if c == nil {
			return s.reject(smtpd.R(530, "5.7.0", "Authentication required"), "not_authorized", nil, from, "")
		}
	}
	if s.ci.TLS == nil && !snap.PlaintextOK(c, s.ip) {
		return s.reject(smtpd.R(530, "5.7.0", "Must issue a STARTTLS command first"), "tls_required", c, from, "")
	}
	if s.ci.TLS == nil {
		b.Metrics.Plaintext.Inc(c.Name)
		b.notice("plaintext_session", c.ID, map[string]any{"remote_ip": s.ip.String()})
	}
	switch br := b.Protect.Breaker(c.ID); br.State {
	case "open":
		switch c.Limits.BreakerAction {
		case "defer":
			return s.reject(smtpd.R(451, "4.7.0", "Temporarily throttled, try again later"), "breaker_open", c, from, "")
		case "reject":
			return s.reject(smtpd.R(554, "5.7.0", "Client suspended by policy"), "breaker_open", c, from, "")
		default:
			s.quarantine = true
		}
	case "half_open":
		if !b.Protect.AllowProbe(c.ID, b.Settings().Protection.HalfOpenPerMinute, now) {
			return s.reject(smtpd.R(451, "4.7.0", "Temporarily throttled, try again later"), "breaker_half_open", c, from, "")
		}
	}
	if ok, window := b.Protect.CheckRate(c.ID, c.Limits, now); !ok {
		b.Metrics.RateLimited.Inc(c.Name, window)
		return s.reject(smtpd.R(451, "4.7.1", "Rate limit exceeded (per "+window+"), try again later"), "rate_limit", c, from, "")
	}
	if size > c.Limits.MaxMessageBytes {
		return s.reject(smtpd.R(552, "5.3.4", "Message size exceeds the limit for this client"), "size", c, from, "")
	}
	orig, err := mailfmt.ParsePath(from)
	if err != nil {
		return s.reject(smtpd.R(553, "5.1.7", "Invalid sender address"), "sender_syntax", c, from, "")
	}
	rule := rewrite.Rule{Mode: c.RewriteEnvelopeMode, Target: deref(c.RewriteEnvelopeFrom)}
	eff, _ := rewrite.Envelope(rule, orig, c.SenderAllowed)
	if !eff.IsNull() && !c.SenderAllowed(eff) {
		return s.reject(smtpd.R(550, "5.7.1", "Sender <"+eff.String()+"> is not permitted for this client"), "sender_denied", c, orig.String(), "")
	}
	s.snap, s.client, s.origFrom, s.envFrom = snap, c, orig, eff
	return nil
}

func (s *session) Rcpt(to string) *smtpd.Reply {
	c := s.client
	addr, err := mailfmt.ParsePath(to)
	if err != nil || addr.IsNull() {
		return s.reject(smtpd.R(553, "5.1.3", "Invalid recipient address"), "recipient_syntax", c, s.envFrom.String(), to)
	}
	if !c.RecipientAllowed(addr) {
		return s.reject(smtpd.R(550, "5.7.1", "Recipient <"+addr.String()+"> is not permitted for this client"), "recipient_denied", c, s.envFrom.String(), addr.String())
	}
	if len(s.rcpts) >= c.Limits.MaxRecipients {
		return smtpd.R(452, "4.5.3", "Too many recipients")
	}
	if _, err := s.snap.Route(c, s.envFrom, addr); err != nil {
		return s.reject(smtpd.R(550, "5.4.4", "No route to destination"), "no_route", c, s.envFrom.String(), addr.String())
	}
	s.rcpts = append(s.rcpts, addr)
	return nil
}

// ---------------------------------------------------------------- DATA

func (s *session) Data(r io.Reader) *smtpd.Reply {
	b := s.b
	c := s.client
	now := time.Now()
	set := b.Settings()
	br := bufio.NewReaderSize(r, 64*1024)
	h, err := mailfmt.ReadHeader(br)
	if err != nil {
		return s.dataError(err, c)
	}
	id := ulid.New()
	opts := rewrite.Options{Hostname: b.Hostname, InstanceID: b.InstanceID, ReceivedMode: set.Privacy.ReceivedHeader,
		RemoteIP: s.ip.String(), Helo: s.ci.Helo, TLSVersion: s.ci.TLSVersion(), Authed: s.authed != nil, QueueID: id, Now: now,
		HeaderRule: rewrite.Rule{Mode: c.RewriteHeaderMode, Target: deref(c.RewriteHeaderFrom)}, DisplayName: deref(c.RewriteDisplayName),
		PreserveReplyTo: c.PreserveReplyTo}
	if s.ci.TLS != nil {
		opts.TLSCipher = tlsCipher(s.ci)
	}
	res, err := rewrite.Process(h, opts, c.SenderAllowed)
	switch {
	case errors.Is(err, rewrite.ErrLoop):
		b.notice("loop_detected", c.ID, map[string]any{"detail": err.Error()})
		return s.reject(smtpd.R(554, "5.4.6", "Routing loop detected"), "loop", c, s.envFrom.String(), "")
	case errors.Is(err, rewrite.ErrMultipleFrom):
		return s.reject(smtpd.R(550, "5.6.0", "Message has more than one From header"), "header", c, s.envFrom.String(), "")
	case err != nil:
		return s.reject(smtpd.R(550, "5.6.0", "Malformed message header"), "header", c, s.envFrom.String(), "")
	}
	if res.From.Domain == "" {
		if h.Get("From") != "" {
			return s.reject(smtpd.R(550, "5.6.0", "The From header cannot be parsed"), "header", c, s.envFrom.String(), "")
		}
		if s.envFrom.IsNull() {
			return s.reject(smtpd.R(550, "5.6.0", "Message has no From header"), "header", c, "", "")
		}
		h.Add("From", s.envFrom.String())
		res.From = s.envFrom
	}
	if !c.SenderAllowed(res.From) {
		return s.reject(smtpd.R(550, "5.7.1", "From header address <"+res.From.String()+"> is not permitted for this client"), "sender_denied", c, s.envFrom.String(), "")
	}
	rcpts := make([]string, len(s.rcpts))
	for i, a := range s.rcpts {
		rcpts[i] = a.String()
	}
	subject := res.Subject
	fp := protect.Fingerprint(c.ID, subject, rcpts)
	if b.Protect.ObserveDuplicate(c.ID, fp, subject, c.Limits, now) {
		switch c.Limits.DupAction {
		case "defer":
			return s.reject(smtpd.R(451, "4.7.1", "Duplicate message rate exceeded, try again later"), "duplicate", c, s.envFrom.String(), "")
		case "reject":
			return s.reject(smtpd.R(550, "5.7.1", "Duplicate message rejected"), "duplicate", c, s.envFrom.String(), "")
		}
		b.Stats.Add(c.ID, telemetry.Suppressed, 1, 0)
		b.Metrics.Suppressed.Inc(c.Name)
		ev := &store.LogEvent{Event: "suppressed", ClientID: &c.ID, ClientName: &c.Name, RemoteIP: ptr(s.ip.String()),
			Sender: ptr(s.envFrom.String()), OriginalSender: ptr(s.origFrom.String()), Recipient: ptr(strings.Join(rcpts, ", ")),
			Response: ptr("Duplicate suppressed (identical message seen more than " + fmt.Sprint(c.Limits.DupThreshold) + " times in " + c.Limits.DupWindow.String() + ")")}
		if set.Privacy.LogSubjects {
			ev.Subject = ptr(trim(subject, 256))
		}
		b.LogWriter.Write(ev)
		return smtpd.R(250, "2.0.0", "Ok: suppressed duplicate")
	}

	w, err := b.Spool.Create()
	if err != nil {
		b.Log.Error("spool create", "error", err)
		return smtpd.R(451, "4.3.0", "Temporary local error, try again later")
	}
	_, err = h.WriteTo(w)
	if err == nil {
		_, err = io.Copy(w, br)
	}
	if err != nil {
		w.Abort()
		return s.dataError(err, c)
	}
	if w.Size() > c.Limits.MaxMessageBytes {
		w.Abort()
		return s.reject(smtpd.R(552, "5.3.4", "Message size exceeds the limit for this client"), "size", c, s.envFrom.String(), "")
	}
	rel, sum, size, err := w.Commit(id)
	if err != nil {
		b.Log.Error("spool commit", "error", err)
		return smtpd.R(451, "4.3.0", "Temporary local error, try again later")
	}
	state, event := "queued", "accepted"
	var next *int64
	switch {
	case c.DeliveryMode == "sandbox":
		state, event = "sandboxed", "sandboxed"
	case s.quarantine:
		state, event = "quarantined", "quarantined"
	default:
		next = ptr(now.UnixMilli())
	}
	nowMS := now.UnixMilli()
	m := &store.Message{ID: id, ClientID: c.ID, State: state, ReceivedAt: nowMS, RemoteIP: s.ip.String(), EnvelopeFrom: s.envFrom.String(),
		OriginalEnvelopeFrom: s.origFrom.String(), HeaderFrom: ptr(res.From.String()), MessageIDHeader: ptr(trim(res.MessageID, 256)),
		SizeBytes: size, BodySHA256: sum, SpoolPath: rel, RcptTotal: int64(len(rcpts)), RcptPending: int64(len(rcpts)),
		NextAttemptAt: next, ExpiresAt: now.Add(set.Queue.TTL.D()).UnixMilli(), CreatedAt: nowMS, UpdatedAt: nowMS}
	if v := s.ci.TLSVersion(); v != "" {
		m.TLSVersion = &v
	}
	if set.Privacy.LogSubjects {
		m.Subject = ptr(trim(subject, 256))
	}
	if state == "sandboxed" {
		m.FinalizedAt = &nowMS
	}
	recs := make([]store.Recipient, len(rcpts))
	var logs []*store.LogEvent
	for i, a := range s.rcpts {
		recs[i] = store.Recipient{Address: a.String(), Domain: strings.ToLower(a.Domain)}
		logs = append(logs, &store.LogEvent{TS: nowMS, Event: event, MessageID: &m.ID, ClientID: &c.ID, ClientName: &c.Name,
			RemoteIP: &m.RemoteIP, Sender: &m.EnvelopeFrom, OriginalSender: &m.OriginalEnvelopeFrom, Recipient: ptr(a.String()),
			Subject: m.Subject, SizeBytes: &m.SizeBytes, TLSVersion: m.TLSVersion})
	}
	err = b.DB.Tx(context.Background(), func(tx store.Tx) error {
		if err := b.DB.InsertMessage(context.Background(), tx, m, recs); err != nil {
			return err
		}
		return b.DB.InsertLog(context.Background(), tx, logs...)
	})
	if err != nil {
		b.Spool.Remove(rel)
		b.Log.Error("queue commit", "error", err)
		return smtpd.R(451, "4.3.0", "Temporary local error, try again later")
	}
	b.Protect.RecordAccepted(c.ID, now)
	b.Stats.Add(c.ID, telemetry.Accepted, 1, size)
	b.Metrics.Accepted.Inc(c.Name)
	b.Metrics.MessageSize.Observe(float64(size), c.Name)
	b.Log.Info("message accepted", "message_id", id, "client", c.Name, "state", state, "sender", m.EnvelopeFrom,
		"original_sender", telemetry.Sanitize(m.OriginalEnvelopeFrom), "recipients", len(rcpts), "size", size, "tls", s.ci.TLSVersion())
	if state == "queued" && b.Notify != nil {
		b.Notify()
	}
	return smtpd.R(250, "2.0.0", "Ok: queued as "+id)
}

func (s *session) dataError(err error, c *policy.Client) *smtpd.Reply {
	switch {
	case errors.Is(err, smtpd.ErrBareLineEnding):
		return s.reject(smtpd.R(554, "5.6.0", "Message contains a bare CR or LF; use CRLF line endings"), "bare_line_ending", c, s.envFrom.String(), "")
	case errors.Is(err, smtpd.ErrMessageTooLarge):
		return s.reject(smtpd.R(552, "5.3.4", "Message size exceeds fixed maximum message size"), "size", c, s.envFrom.String(), "")
	case errors.Is(err, mailfmt.ErrHeaderTooLarge), errors.Is(err, mailfmt.ErrLineTooLong):
		return s.reject(smtpd.R(552, "5.3.4", err.Error()), "header", c, s.envFrom.String(), "")
	case errors.Is(err, mailfmt.ErrMalformedHeader):
		return s.reject(smtpd.R(550, "5.6.0", "Malformed message header"), "header", c, s.envFrom.String(), "")
	}
	s.b.Log.Warn("DATA read error", "session", s.ci.ID, "error", err)
	return smtpd.R(451, "4.3.0", "Temporary local error, try again later")
}

// notice records a protection event at most once per hour per kind and client.
func (b *Backend) notice(kind string, clientID int64, detail map[string]any) {
	key := fmt.Sprintf("%s:%d", kind, clientID)
	b.noticeMu.Lock()
	if b.notices == nil {
		b.notices = map[string]time.Time{}
	}
	if t, ok := b.notices[key]; ok && time.Since(t) < time.Hour {
		b.noticeMu.Unlock()
		return
	}
	b.notices[key] = time.Now()
	b.noticeMu.Unlock()
	ev := &store.ProtectionEvent{Kind: kind, Detail: mustJSON(detail)}
	if clientID > 0 {
		ev.ClientID = &clientID
	}
	go b.DB.AddProtectionEvent(context.Background(), ev)
}

func tlsCipher(ci *smtpd.ConnInfo) string { return tls.CipherSuiteName(ci.TLS.CipherSuite) }

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func ptr[T any](v T) *T { return &v }

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func trim(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
