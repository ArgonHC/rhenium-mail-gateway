package web

import (
	"context"
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/buildinfo"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/config"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/mailfmt"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/queue"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/rewrite"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/tlsmgr"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/ulid"
)

// Warnings lists configuration findings shown under System & Updates.
func (s *Server) Warnings() []string {
	cfg := s.App.Cfg
	var w []string
	if cfg.SMTP.AllowPlaintextExceptions {
		n := 0
		for _, c := range s.App.Snapshot().Clients {
			if c.TLSPolicy == "plaintext_allowed" {
				n++
			}
		}
		w = append(w, fmt.Sprintf("Plaintext exceptions are enabled (smtp.allow_plaintext_exceptions); %d client(s) use one.", n))
	}
	if info, ok := s.App.TLS.Current(tlsmgr.Web); ok && info.Source == "self-signed" {
		w = append(w, "The web UI uses the self-signed bootstrap certificate. Upload a certificate or enable ACME under Security & Audit.")
	}
	if info, ok := s.App.TLS.Current(tlsmgr.SMTP); ok && info.Source == "self-signed" {
		w = append(w, "The SMTP listeners use the self-signed bootstrap certificate; clients that verify certificates will refuse it.")
	}
	if !cfg.UpdateCheck.Enabled {
		w = append(w, "The release check is disabled (update_check.enabled).")
	}
	for _, p := range cfg.SMTP.PermittedNetworks {
		if pf, err := netip.ParsePrefix(p); err == nil && pf.Bits() == 0 {
			w = append(w, "smtp.permitted_networks contains "+p+": every address may open an SMTP session. Relaying still requires an authorized client.")
		}
	}
	snap := s.App.Snapshot()
	hasDefault := false
	for _, r := range snap.Routes {
		if r.MatchType == "default" && r.Enabled {
			hasDefault = true
		}
	}
	if !hasDefault {
		w = append(w, "No default route is configured; mail for unmatched recipients is rejected.")
	}
	if len(snap.Upstreams) == 0 {
		w = append(w, "No upstream is configured; accepted mail cannot be delivered.")
	}
	w = append(w, s.App.ConfigWarnings...)
	return w
}

func (s *Server) systemInfo(c *Ctx) error {
	a := s.App
	cfg := a.Cfg
	used, free := a.Spool.Usage()
	var listeners []map[string]any
	for _, l := range cfg.SMTP.Listeners {
		listeners = append(listeners, map[string]any{"name": l.Name, "address": l.Address, "tls": l.TLS, "protocol": "smtp"})
	}
	listeners = append(listeners, map[string]any{"name": "web", "address": cfg.HTTP.Address, "tls": "implicit", "protocol": "https"})
	if cfg.ACME.Enabled {
		listeners = append(listeners, map[string]any{"name": "acme-http-01", "address": cfg.ACME.HTTPAddress, "tls": "none", "protocol": "http"})
	}
	return c.JSON(200, map[string]any{
		"version": buildinfo.Version, "commit": buildinfo.Commit, "build_date": buildinfo.Date, "go_version": runtime.Version(),
		"os_arch": runtime.GOOS + "/" + runtime.GOARCH, "started_at": TS(a.Started.UnixMilli()), "uptime_seconds": int64(time.Since(a.Started).Seconds()),
		"instance":           map[string]any{"name": cfg.Instance.Name, "hostname": cfg.Instance.Hostname, "environment": cfg.Instance.Environment, "id": a.Instance.InstanceID},
		"database":           map[string]any{"path": a.DB.Path(), "size_bytes": a.DB.Size(), "schema_version": a.DB.SchemaVersion(c.R.Context())},
		"spool":              map[string]any{"path": a.Spool.Dir(), "size_bytes": used, "free_ratio": free},
		"config_path":        cfg.Path(),
		"master_key_id":      a.Vault.KeyID(),
		"listeners":          listeners,
		"permitted_networks": cfg.SMTP.PermittedNetworks,
		"base_url":           cfg.BaseURL(),
		"warnings":           s.Warnings(),
	})
}

type systemSettings struct {
	Queue     config.Queue     `json:"queue"`
	Retention config.Retention `json:"retention"`
	Privacy   config.Privacy   `json:"privacy"`
	Alerts    config.Alerts    `json:"alerts"`
}

func (s *Server) getSystemSettings(c *Ctx) error {
	r := s.App.Settings()
	return c.JSON(200, systemSettings{r.Queue, r.Retention, r.Privacy, r.Alerts})
}

func (s *Server) putSystemSettings(c *Ctx) error {
	r := s.App.Settings()
	before := systemSettings{r.Queue, r.Retention, r.Privacy, r.Alerts}
	in := before
	if err := c.Decode(&in); err != nil {
		return err
	}
	if in.Alerts.From != "" {
		if _, err := mailfmt.ParseAddress(in.Alerts.From); err != nil {
			return invalid("alerts.from", "Enter a sender address such as rhenium@example.com.")
		}
	}
	r.Queue, r.Retention, r.Privacy, r.Alerts = in.Queue, in.Retention, in.Privacy, in.Alerts
	if err := s.saveSettings(c, r); err != nil {
		return err
	}
	c.Target("settings", "system")
	c.Detail("changes", diffJSON(before, in))
	return s.getSystemSettings(c)
}

func (s *Server) updateStatus(c *Ctx) error {
	return c.JSON(200, s.App.Updates.Status(c.R.Context()))
}

func (s *Server) updateCheck(c *Ctx) error {
	if !s.App.Cfg.UpdateCheck.Enabled {
		return c.JSON(200, s.App.Updates.Status(c.R.Context()))
	}
	ctx, cancel := context.WithTimeout(c.R.Context(), 30*time.Second)
	defer cancel()
	st, _ := s.App.Updates.Check(ctx)
	return c.JSON(200, st)
}

// ---------------------------------------------------------------- test e-mail

type step struct {
	Step     string `json:"step"`
	Result   string `json:"result"`
	Detail   string `json:"detail,omitempty"`
	Upstream string `json:"upstream,omitempty"`
	TLS      string `json:"tls,omitempty"`
	Latency  *int64 `json:"latency_ms,omitempty"`
}

func (s *Server) testEmail(c *Ctx) error {
	var in struct {
		ClientID   int64  `json:"client_id"`
		From       string `json:"from"`
		To         string `json:"to"`
		Subject    string `json:"subject"`
		UpstreamID *int64 `json:"upstream_id"`
		DryRun     bool   `json:"dry_run"`
	}
	if err := c.Decode(&in); err != nil {
		return err
	}
	snap := s.App.Snapshot()
	v := &Validation{}
	cl := snap.Clients[in.ClientID]
	if cl == nil {
		v.Add("client_id", "not_found", "Select the relay client to send as.")
	}
	from, err := mailfmt.ParseAddress(strings.TrimSpace(in.From))
	if err != nil {
		v.Add("from", "invalid_address", "Enter a sender address.")
	}
	to, err := mailfmt.ParseAddress(strings.TrimSpace(in.To))
	if err != nil {
		v.Add("to", "invalid_address", "Enter a recipient address.")
	}
	subject, ok := cleanText(in.Subject, 200)
	if !ok {
		v.Add("subject", "invalid", "Use at most 200 characters on one line.")
	}
	if subject == "" {
		subject = "Rhenium diagnostic message"
	}
	if in.UpstreamID != nil {
		if _, ok := snap.Upstreams[*in.UpstreamID]; !ok {
			v.Add("upstream_id", "not_found", "Select an existing upstream or leave it empty to use routing.")
		}
	}
	if err := v.Err(); err != nil {
		return err
	}
	c.Target("relay_client", cl.ID)
	c.Detail("to", to.String())
	c.Detail("dry_run", in.DryRun)
	var steps []step
	done := func(outcome, msgID string) error {
		c.Detail("outcome", outcome)
		return c.JSON(200, map[string]any{"outcome": outcome, "message_id": nilIfEmptyStr(msgID), "steps": steps})
	}
	// policy
	if !cl.Enabled {
		steps = append(steps, step{Step: "policy", Result: "fail", Detail: "Client '" + cl.Name + "' is disabled"})
		return done("rejected", "")
	}
	rule := rewrite.Rule{Mode: cl.RewriteEnvelopeMode, Target: deref(cl.RewriteEnvelopeFrom)}
	envFrom, envRewritten := rewrite.Envelope(rule, from, cl.SenderAllowed)
	if !cl.SenderAllowed(envFrom) {
		steps = append(steps, step{Step: "policy", Result: "fail", Detail: fmt.Sprintf("Client '%s' may not send as %s", cl.Name, envFrom)})
		return done("rejected", "")
	}
	if !cl.RecipientAllowed(to) {
		steps = append(steps, step{Step: "policy", Result: "fail", Detail: fmt.Sprintf("Client '%s' may not send to %s", cl.Name, to)})
		return done("rejected", "")
	}
	steps = append(steps, step{Step: "policy", Result: "pass", Detail: fmt.Sprintf("Client '%s' may send as %s to %s", cl.Name, envFrom, to)})
	// message and header rewriting
	now := time.Now()
	id := ulid.New()
	h := &mailfmt.Header{}
	h.Add("From", mailfmt.FormatMailbox("", from))
	h.Add("To", to.String())
	h.Add("Subject", subject)
	h.Add("Date", now.Format(time.RFC1123Z))
	h.Add("Message-ID", fmt.Sprintf("<%s.test@%s>", strings.ToLower(id), s.App.Cfg.Instance.Hostname))
	h.Add("MIME-Version", "1.0")
	h.Add("Content-Type", "text/plain; charset=utf-8")
	h.Add("X-Rhenium-Test", "diagnostic")
	set := s.App.Settings()
	res, err := rewrite.Process(h, rewrite.Options{Hostname: s.App.Cfg.Instance.Hostname, InstanceID: s.App.Instance.InstanceID,
		ReceivedMode: set.Privacy.ReceivedHeader, RemoteIP: "127.0.0.1", Helo: "rhenium-diagnostic", Authed: true, QueueID: id, Now: now,
		HeaderRule: rewrite.Rule{Mode: cl.RewriteHeaderMode, Target: deref(cl.RewriteHeaderFrom)}, DisplayName: deref(cl.RewriteDisplayName),
		PreserveReplyTo: cl.PreserveReplyTo}, cl.SenderAllowed)
	if err != nil {
		steps = append(steps, step{Step: "rewrite", Result: "fail", Detail: err.Error()})
		return done("rejected", "")
	}
	var changes []string
	if envRewritten {
		changes = append(changes, "envelope sender "+from.String()+" → "+envFrom.String())
	}
	if res.FromRewritten {
		changes = append(changes, "header From → "+res.From.String())
	}
	if len(changes) == 0 {
		steps = append(steps, step{Step: "rewrite", Result: "unchanged"})
	} else {
		steps = append(steps, step{Step: "rewrite", Result: "rewritten", Detail: strings.Join(changes, "; ")})
	}
	// DKIM (as the delivery engine will sign: closest parent domain with active keys)
	keys, _ := s.App.DB.DKIMKeys(c.R.Context())
	dom := strings.ToLower(res.From.Domain)
	var sigs []string
	for d := dom; d != "" && len(sigs) == 0; {
		for _, k := range keys {
			if k.Status == "active" && strings.EqualFold(k.Domain, d) {
				alg := "rsa-sha256"
				if k.Algorithm == "ed25519" {
					alg = "ed25519-sha256"
				}
				sigs = append(sigs, fmt.Sprintf("d=%s s=%s a=%s", k.Domain, k.Selector, alg))
			}
		}
		_, rest, ok := strings.Cut(d, ".")
		if !ok || !strings.Contains(rest, ".") {
			break
		}
		d = rest
	}
	if len(sigs) == 0 {
		steps = append(steps, step{Step: "dkim", Result: "unsigned", Detail: "No active DKIM key for " + dom})
	} else {
		steps = append(steps, step{Step: "dkim", Result: "signed", Detail: strings.Join(sigs, "; ")})
	}
	// route
	var targets []string
	if in.UpstreamID != nil {
		u := snap.Upstreams[*in.UpstreamID]
		targets = append(targets, fmt.Sprintf("%s (%s)", u.Name, s.App.Health.State(u.ID)))
		steps = append(steps, step{Step: "route", Result: "Pinned upstream → " + strings.Join(targets, ", ")})
	} else {
		r, err := snap.Route(cl, envFrom, to)
		if err != nil {
			steps = append(steps, step{Step: "route", Result: "fail", Detail: "No route matches and no default route is enabled"})
			return done("rejected", "")
		}
		for _, u := range snap.Targets(r) {
			targets = append(targets, fmt.Sprintf("%s (%s)", u.Name, s.App.Health.State(u.ID)))
		}
		steps = append(steps, step{Step: "route", Result: r.Name + " → " + strings.Join(targets, ", ")})
	}
	if in.DryRun {
		steps = append(steps, step{Step: "deliver", Result: "skipped", Detail: "Dry run"})
		return done("dry_run", "")
	}
	body := fmt.Sprintf("This diagnostic message was sent by Rhenium Mail Gateway (%s) on behalf of the relay client %s.\r\n\r\n"+
		"Sent by: %s\r\nTime: %s\r\n", s.App.Cfg.Instance.Name, cl.Name, c.P.Actor().Name, now.UTC().Format(time.RFC1123))
	msg := append(h.Bytes(), []byte(body)...)
	mid, err := s.App.Queue.Submit(c.R.Context(), queue.Submission{From: envFrom, To: []mailfmt.Address{to}, Message: msg, Subject: subject,
		PinnedUpstreamID: in.UpstreamID, ClientID: cl.ID})
	if err != nil {
		return err
	}
	st, outcome, err := s.awaitDelivery(c, mid)
	if err != nil {
		return err
	}
	steps = append(steps, st)
	return done(outcome, mid)
}

// awaitDelivery waits up to 60 seconds for the first delivery result.
func (s *Server) awaitDelivery(c *Ctx, id string) (step, string, error) {
	ctx, cancel := context.WithTimeout(c.R.Context(), 60*time.Second)
	defer cancel()
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		m, err := s.App.DB.Message(ctx, id)
		if err != nil {
			return step{}, "", err
		}
		if m.Attempts > 0 && m.State != "delivering" && m.State != "queued" {
			atts, _ := s.App.DB.Attempts(ctx, id)
			st := step{Step: "deliver", Result: m.State}
			if n := len(atts); n > 0 {
				a := atts[n-1]
				st.Result = strings.TrimSpace(fmt.Sprintf("%s %s", str(a.SMTPCode), deref(a.Response)))
				if a.Response != nil && strings.HasPrefix(*a.Response, str(a.SMTPCode)) {
					st.Result = *a.Response
				}
				st.Upstream, st.Latency = deref(a.UpstreamName), a.LatencyMS
				st.TLS = strings.TrimSpace(deref(a.TLSVersion) + " " + deref(a.TLSCipher))
			} else if m.LastError != nil {
				st.Detail = *m.LastError
			}
			return st, m.State, nil
		}
		select {
		case <-ctx.Done():
			return step{Step: "deliver", Result: "pending", Detail: "No result within 60 seconds; follow the message in the Mail Queue."}, "pending", nil
		case <-t.C:
		}
	}
}

func nilIfEmptyStr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
