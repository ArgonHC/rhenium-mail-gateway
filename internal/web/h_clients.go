package web

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/config"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/mailfmt"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/netx"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/passwd"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
)

type netIn struct {
	CIDR string `json:"cidr"`
	Note string `json:"note"`
}

type patIn struct {
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
}

type rewriteIn struct {
	EnvelopeMode    string  `json:"envelope_mode"`
	EnvelopeFrom    *string `json:"envelope_from"`
	HeaderMode      string  `json:"header_mode"`
	HeaderFrom      *string `json:"header_from"`
	DisplayName     *string `json:"display_name"`
	PreserveReplyTo *bool   `json:"preserve_reply_to"`
}

type limitsIn struct {
	MaxMessageBytes *int64 `json:"max_message_bytes"`
	MaxRecipients   *int64 `json:"max_recipients"`
	PerMinute       *int64 `json:"per_minute"`
	PerHour         *int64 `json:"per_hour"`
	PerDay          *int64 `json:"per_day"`
}

type dupIn struct {
	Window    *string `json:"window"`
	Threshold *int64  `json:"threshold"`
	Action    *string `json:"action"`
}

type clientIn struct {
	Name              string    `json:"name"`
	Description       string    `json:"description"`
	Enabled           *bool     `json:"enabled"`
	AuthMode          string    `json:"auth_mode"`
	SMTPUsername      *string   `json:"smtp_username"`
	Password          *string   `json:"password,omitempty"`
	Networks          []netIn   `json:"networks"`
	TLSPolicy         string    `json:"tls_policy"`
	DeliveryMode      string    `json:"delivery_mode"`
	AllowedSenders    []patIn   `json:"allowed_senders"`
	AllowedRecipients []patIn   `json:"allowed_recipients"`
	Rewrite           rewriteIn `json:"rewrite"`
	Limits            limitsIn  `json:"limits"`
	Duplicates        dupIn     `json:"duplicates"`
	BreakerAction     *string   `json:"breaker_action"`
	RouteID           *int64    `json:"route_id"`
}

func clientToIn(c store.RelayClient) clientIn {
	in := clientIn{Name: c.Name, Description: c.Description, Enabled: &c.Enabled, AuthMode: c.AuthMode, SMTPUsername: c.SMTPUsername,
		TLSPolicy: c.TLSPolicy, DeliveryMode: c.DeliveryMode, BreakerAction: c.BreakerAction, RouteID: c.RouteID,
		Networks: []netIn{}, AllowedSenders: []patIn{}, AllowedRecipients: []patIn{},
		Rewrite: rewriteIn{EnvelopeMode: c.RewriteEnvelopeMode, EnvelopeFrom: c.RewriteEnvelopeFrom, HeaderMode: c.RewriteHeaderMode,
			HeaderFrom: c.RewriteHeaderFrom, DisplayName: c.RewriteDisplayName, PreserveReplyTo: &c.PreserveReplyTo},
		Limits: limitsIn{MaxMessageBytes: c.MaxMessageBytes, MaxRecipients: c.MaxRecipients, PerMinute: c.RatePerMinute, PerHour: c.RatePerHour,
			PerDay: c.RatePerDay},
		Duplicates: dupIn{Threshold: c.DupThreshold, Action: c.DupAction}}
	if c.DupWindowSeconds != nil {
		w := config.JD(time.Duration(*c.DupWindowSeconds) * time.Second).String()
		in.Duplicates.Window = &w
	}
	for _, n := range c.Networks {
		in.Networks = append(in.Networks, netIn{CIDR: n.CIDR, Note: n.Note})
	}
	for _, p := range c.Senders {
		in.AllowedSenders = append(in.AllowedSenders, patIn{p.Kind, p.Pattern})
	}
	for _, p := range c.Recipients {
		in.AllowedRecipients = append(in.AllowedRecipients, patIn{p.Kind, p.Pattern})
	}
	return in
}

var usernameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@+-]{1,63}$`)

func oneOf(v string, opts ...string) bool {
	for _, o := range opts {
		if v == o {
			return true
		}
	}
	return false
}

func cleanText(s string, max int) (string, bool) {
	s = strings.TrimSpace(s)
	return s, !strings.ContainsAny(s, "\r\n\x00") && len([]rune(s)) <= max
}

// toClient validates in and applies it to c.
func (s *Server) toClient(ctx context.Context, in clientIn, c *store.RelayClient) error {
	v := &Validation{}
	name, ok := cleanText(in.Name, 64)
	if !ok || name == "" {
		v.Add("name", "invalid", "Enter a name with 1 to 64 characters.")
	}
	desc, ok := cleanText(in.Description, 500)
	if !ok {
		v.Add("description", "invalid", "Use at most 500 characters on one line.")
	}
	c.Name, c.Description = name, desc
	c.Enabled = in.Enabled == nil || *in.Enabled
	if !oneOf(in.AuthMode, "credentials", "network", "both") {
		v.Add("auth_mode", "invalid", "Choose credentials, network or both.")
	}
	c.AuthMode = in.AuthMode
	c.SMTPUsername = nil
	if in.AuthMode == "credentials" || in.AuthMode == "both" {
		u := ""
		if in.SMTPUsername != nil {
			u = strings.TrimSpace(*in.SMTPUsername)
		}
		if !usernameRE.MatchString(u) {
			v.Add("smtp_username", "invalid", "Enter 2 to 64 characters: letters, digits and . _ @ + -")
		}
		c.SMTPUsername = &u
	}
	c.Networks = nil
	for i, n := range in.Networks {
		p, err := netx.ParsePrefix(strings.TrimSpace(n.CIDR))
		if err != nil {
			v.Add(fmt.Sprintf("networks[%d]", i), "invalid_cidr", "Enter a network in CIDR notation, for example 10.20.0.0/24.")
			continue
		}
		note, _ := cleanText(n.Note, 200)
		c.Networks = append(c.Networks, store.ClientNetwork{CIDR: p.String(), Note: note})
	}
	if (in.AuthMode == "network" || in.AuthMode == "both") && len(c.Networks) == 0 {
		v.Add("networks", "required", "Add at least one source network for this authentication mode.")
	}
	if !oneOf(in.TLSPolicy, "required", "plaintext_allowed") {
		v.Add("tls_policy", "invalid", "Choose required or plaintext_allowed.")
	}
	if in.TLSPolicy == "plaintext_allowed" {
		if !s.App.Cfg.SMTP.AllowPlaintextExceptions {
			v.Add("tls_policy", "not_permitted", "Plaintext exceptions are disabled. Set smtp.allow_plaintext_exceptions in rhenium.yaml to permit them.")
		} else if len(c.Networks) == 0 {
			v.Add("tls_policy", "requires_network", "A plaintext exception needs at least one source network.")
		}
	}
	c.TLSPolicy = in.TLSPolicy
	if !oneOf(in.DeliveryMode, "relay", "sandbox") {
		v.Add("delivery_mode", "invalid", "Choose relay or sandbox.")
	}
	c.DeliveryMode = in.DeliveryMode
	pats := func(field string, list []patIn) []store.Pattern {
		var out []store.Pattern
		for i, p := range list {
			norm, err := mailfmt.ValidatePattern(p.Kind, strings.TrimSpace(p.Pattern))
			if err != nil {
				v.Add(fmt.Sprintf("%s[%d].pattern", field, i), "invalid_pattern", err.Error())
				continue
			}
			out = append(out, store.Pattern{Kind: p.Kind, Pattern: norm})
		}
		return out
	}
	c.Senders = pats("allowed_senders", in.AllowedSenders)
	c.Recipients = pats("allowed_recipients", in.AllowedRecipients)
	senderRequired := len(in.AllowedSenders) == 0
	rw := in.Rewrite
	if rw.EnvelopeMode == "" {
		rw.EnvelopeMode = "off"
	}
	if rw.HeaderMode == "" {
		rw.HeaderMode = "off"
	}
	addr := func(field, mode string, a *string) *string {
		if !oneOf(mode, "off", "invalid_only", "always") {
			v.Add(field+"_mode", "invalid", "Choose off, invalid_only or always.")
			return nil
		}
		if a == nil || strings.TrimSpace(*a) == "" {
			if mode != "off" {
				v.Add(field+"_from", "required", "Enter the address to rewrite to.")
			}
			return nil
		}
		p, err := mailfmt.ParseAddress(strings.TrimSpace(*a))
		if err != nil {
			v.Add(field+"_from", "invalid_address", "Enter a single address such as alerts@example.com.")
			return nil
		}
		x := p.String()
		return &x
	}
	c.RewriteEnvelopeMode, c.RewriteHeaderMode = rw.EnvelopeMode, rw.HeaderMode
	c.RewriteEnvelopeFrom = addr("rewrite.envelope", rw.EnvelopeMode, rw.EnvelopeFrom)
	c.RewriteHeaderFrom = addr("rewrite.header", rw.HeaderMode, rw.HeaderFrom)
	c.RewriteDisplayName = nil
	if rw.DisplayName != nil && strings.TrimSpace(*rw.DisplayName) != "" {
		d, ok := cleanText(*rw.DisplayName, 128)
		if !ok {
			v.Add("rewrite.display_name", "invalid", "Use at most 128 characters on one line.")
		}
		c.RewriteDisplayName = &d
	}
	c.PreserveReplyTo = rw.PreserveReplyTo == nil || *rw.PreserveReplyTo
	// Sender authorization is default-deny: without an allowed sender or a
	// rewrite target every message would be rejected.
	if senderRequired && c.RewriteEnvelopeFrom == nil && c.RewriteHeaderFrom == nil {
		v.Add("allowed_senders", "required", "Add at least one allowed sender, or configure sender rewriting. Without either, the client cannot send.")
	}
	lim := in.Limits
	nonNeg := func(field string, p *int64, positive bool) *int64 {
		if p == nil {
			return nil
		}
		if *p < 0 || (positive && *p == 0) {
			if positive {
				v.Add(field, "invalid", "Enter a positive number or leave empty to inherit.")
			} else {
				v.Add(field, "invalid", "Enter 0 (unlimited), a positive number, or leave empty to inherit.")
			}
		}
		return p
	}
	c.MaxMessageBytes = nonNeg("limits.max_message_bytes", lim.MaxMessageBytes, true)
	if c.MaxMessageBytes != nil && *c.MaxMessageBytes > s.App.Cfg.SMTP.MaxMessageBytes {
		v.Add("limits.max_message_bytes", "too_large", fmt.Sprintf("The listener limit is %d bytes (smtp.max_message_bytes).", s.App.Cfg.SMTP.MaxMessageBytes))
	}
	c.MaxRecipients = nonNeg("limits.max_recipients", lim.MaxRecipients, true)
	c.RatePerMinute = nonNeg("limits.per_minute", lim.PerMinute, false)
	c.RatePerHour = nonNeg("limits.per_hour", lim.PerHour, false)
	c.RatePerDay = nonNeg("limits.per_day", lim.PerDay, false)
	d := in.Duplicates
	c.DupWindowSeconds = nil
	if d.Window != nil && *d.Window != "" {
		w, err := config.ParseDuration(*d.Window)
		if err != nil || w < time.Minute || w > 24*time.Hour {
			v.Add("duplicates.window", "invalid", "Enter a duration between 1m and 24h, for example 10m.")
		} else {
			sec := int64(w / time.Second)
			c.DupWindowSeconds = &sec
		}
	}
	c.DupThreshold = nonNeg("duplicates.threshold", d.Threshold, true)
	c.DupAction = nil
	if d.Action != nil && *d.Action != "" {
		if !oneOf(*d.Action, "suppress", "defer", "reject") {
			v.Add("duplicates.action", "invalid", "Choose suppress, defer or reject.")
		}
		c.DupAction = d.Action
	}
	c.BreakerAction = nil
	if in.BreakerAction != nil && *in.BreakerAction != "" {
		if !oneOf(*in.BreakerAction, "quarantine", "defer", "reject") {
			v.Add("breaker_action", "invalid", "Choose quarantine, defer or reject.")
		}
		c.BreakerAction = in.BreakerAction
	}
	c.RouteID = nil
	if in.RouteID != nil {
		found := false
		for _, r := range s.App.Snapshot().Routes {
			if r.ID == *in.RouteID {
				found = true
			}
		}
		if !found {
			v.Add("route_id", "not_found", "Select an existing route.")
		}
		c.RouteID = in.RouteID
	}
	// Two network-mode clients cannot claim the same network: the session
	// could not be attributed.
	if c.AuthMode == "network" {
		for id, other := range s.App.Snapshot().Clients {
			if id == c.ID || other.AuthMode != "network" {
				continue
			}
			for _, a := range other.Networks {
				for i, b := range c.Networks {
					if a.CIDR == b.CIDR {
						v.Add(fmt.Sprintf("networks[%d]", i), "duplicate_network", fmt.Sprintf("%s is already the network of %s.", b.CIDR, other.Name))
					}
				}
			}
		}
	}
	return v.Err()
}

func (s *Server) clientJSON(ctx context.Context, c store.RelayClient, stats map[int64]store.Stat) map[string]any {
	in := clientToIn(c)
	b, _ := json.Marshal(in)
	var out map[string]any
	json.Unmarshal(b, &out)
	out["id"] = c.ID
	out["password_configured"] = c.SMTPPasswordHash != nil
	out["credentials_rotated_at"] = TSp(c.CredentialsRotatedAt)
	out["created_at"], out["updated_at"] = TS(c.CreatedAt), TS(c.UpdatedAt)
	if pc := s.App.Snapshot().Clients[c.ID]; pc != nil {
		l := pc.Limits
		out["effective_limits"] = map[string]any{"max_message_bytes": l.MaxMessageBytes, "max_recipients": l.MaxRecipients, "per_minute": l.PerMinute,
			"per_hour": l.PerHour, "per_day": l.PerDay, "dup_window": config.JD(l.DupWindow).String(), "dup_threshold": l.DupThreshold,
			"dup_action": l.DupAction, "breaker_action": l.BreakerAction}
	}
	b2 := s.App.Protect.Breaker(c.ID)
	out["breaker"] = map[string]any{"state": b2.State, "reason": b2.Reason, "opened_at": TSp(b2.OpenedAt), "reopen_at": TSp(b2.ReopenAt), "trip_count": b2.TripCount}
	m, h, d := s.App.Protect.Usage(c.ID, time.Now())
	out["usage"] = map[string]any{"minute": m, "hour": h, "day": d}
	if stats != nil {
		st := stats[c.ID]
		out["last_24h"] = map[string]any{"accepted": st.Accepted, "delivered": st.Delivered, "deferred": st.Deferred, "failed": st.Failed,
			"rejected": st.Rejected, "suppressed": st.Suppressed, "bytes_in": st.BytesIn}
	}
	return out
}

func (s *Server) listClients(c *Ctx) error {
	ctx := c.R.Context()
	cs, err := s.App.DB.Clients(ctx)
	if err != nil {
		return err
	}
	stats, err := s.App.DB.ClientTotals(ctx, time.Now().Add(-24*time.Hour).Unix()/60)
	if err != nil {
		return err
	}
	items := make([]map[string]any, len(cs))
	for i, x := range cs {
		items[i] = s.clientJSON(ctx, x, stats)
	}
	return c.JSON(200, map[string]any{"items": items, "allow_plaintext_exceptions": s.App.Cfg.SMTP.AllowPlaintextExceptions})
}

func (s *Server) getClient(c *Ctx) error {
	id, err := c.PathInt("id")
	if err != nil {
		return err
	}
	ctx := c.R.Context()
	x, err := s.App.DB.Client(ctx, id)
	if err != nil {
		return err
	}
	stats, _ := s.App.DB.ClientTotals(ctx, time.Now().Add(-24*time.Hour).Unix()/60)
	return c.JSON(200, s.clientJSON(ctx, x, stats))
}

// setClientPassword hashes a supplied or generated password. It returns the
// generated password (empty when supplied).
func (s *Server) setClientPassword(c *store.RelayClient, pw *string) (string, error) {
	if c.AuthMode == "network" {
		c.SMTPPasswordHash = nil
		return "", nil
	}
	gen := ""
	if pw == nil || *pw == "" {
		if c.SMTPPasswordHash != nil {
			return "", nil // keep the existing password
		}
		gen = passwd.Generate(32)
		pw = &gen
	} else if err := passwd.CheckPolicy(*pw, deref(c.SMTPUsername), passwd.MinClientLength); err != nil {
		return "", invalid("password", strings.ToUpper(err.Error()[:1])+err.Error()[1:]+".")
	}
	h, err := s.App.Hasher.Hash(*pw)
	if err != nil {
		return "", err
	}
	now := store.Now()
	c.SMTPPasswordHash, c.CredentialsRotatedAt = &h, &now
	return gen, nil
}

func (s *Server) createClient(c *Ctx) error {
	var in clientIn
	if err := c.Decode(&in); err != nil {
		return err
	}
	if in.TLSPolicy == "" {
		in.TLSPolicy = "required"
	}
	if in.DeliveryMode == "" {
		in.DeliveryMode = "relay"
	}
	ctx := c.R.Context()
	var rc store.RelayClient
	if err := s.toClient(ctx, in, &rc); err != nil {
		return err
	}
	gen, err := s.setClientPassword(&rc, in.Password)
	if err != nil {
		return err
	}
	if err := s.App.DB.SaveClient(ctx, &rc); err != nil {
		return err
	}
	c.Target("relay_client", rc.ID)
	c.Detail("name", rc.Name)
	c.Detail("auth_mode", rc.AuthMode)
	c.Detail("tls_policy", rc.TLSPolicy)
	if err := s.App.Reload(ctx); err != nil {
		return err
	}
	rc, _ = s.App.DB.Client(ctx, rc.ID)
	out := s.clientJSON(ctx, rc, nil)
	if gen != "" {
		out["generated_password"] = gen
	}
	return c.JSON(201, out)
}

// mergePatch applies an RFC 7386 JSON merge patch.
func mergePatch(target map[string]any, patch map[string]any) map[string]any {
	for k, pv := range patch {
		if pv == nil {
			delete(target, k)
			continue
		}
		if pm, ok := pv.(map[string]any); ok {
			tm, _ := target[k].(map[string]any)
			if tm == nil {
				tm = map[string]any{}
			}
			target[k] = mergePatch(tm, pm)
			continue
		}
		target[k] = pv
	}
	return target
}

// patchInto merges a PATCH body into the current representation cur and
// decodes the result into out (unknown fields rejected).
func patchInto(c *Ctx, cur any, out any) (map[string]any, error) {
	var patch map[string]any
	if err := c.Decode(&patch); err != nil {
		return nil, err
	}
	b, _ := json.Marshal(cur)
	var base map[string]any
	json.Unmarshal(b, &base)
	merged := mergePatch(base, patch)
	mb, _ := json.Marshal(merged)
	dec := json.NewDecoder(strings.NewReader(string(mb)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return nil, badRequest("The request body does not match the resource: " + strings.TrimPrefix(err.Error(), "json: "))
	}
	return patch, nil
}

func (s *Server) checkIfMatch(c *Ctx, updatedAt int64) error {
	if m := c.R.Header.Get("If-Match"); m != "" && strings.Trim(m, `"`) != TS(updatedAt) {
		return &Problem{Status: 412, Type: "precondition-failed", Title: "Changed by someone else",
			Detail: "This item was changed after you loaded it. Reload and apply your change again."}
	}
	return nil
}

func (s *Server) updateClient(c *Ctx) error {
	id, err := c.PathInt("id")
	if err != nil {
		return err
	}
	ctx := c.R.Context()
	rc, err := s.App.DB.Client(ctx, id)
	if err != nil {
		return err
	}
	if err := s.checkIfMatch(c, rc.UpdatedAt); err != nil {
		return err
	}
	c.Target("relay_client", id)
	before := clientToIn(rc)
	var in clientIn
	patch, err := patchInto(c, before, &in)
	if err != nil {
		return err
	}
	if err := s.toClient(ctx, in, &rc); err != nil {
		return err
	}
	if before.AuthMode == "network" && rc.AuthMode != "network" {
		rc.SMTPPasswordHash = nil // a password must be set explicitly or generated
	}
	gen, err := s.setClientPassword(&rc, in.Password)
	if err != nil {
		return err
	}
	if err := s.App.DB.SaveClient(ctx, &rc); err != nil {
		return err
	}
	fields := []string{}
	for k := range patch {
		fields = append(fields, k)
	}
	c.Detail("name", rc.Name)
	c.Detail("fields", fields)
	if err := s.App.Reload(ctx); err != nil {
		return err
	}
	rc, _ = s.App.DB.Client(ctx, id)
	out := s.clientJSON(ctx, rc, nil)
	if gen != "" {
		out["generated_password"] = gen
	}
	return c.JSON(200, out)
}

func (s *Server) deleteClient(c *Ctx) error {
	id, err := c.PathInt("id")
	if err != nil {
		return err
	}
	ctx := c.R.Context()
	rc, err := s.App.DB.Client(ctx, id)
	if err != nil {
		return err
	}
	if err := s.checkIfMatch(c, rc.UpdatedAt); err != nil {
		return err
	}
	c.Target("relay_client", id)
	c.Detail("name", rc.Name)
	if err := s.App.DB.DeleteClient(ctx, id); err != nil {
		if p := problemOf(err); p.Status == 409 {
			return conflict("The client still has messages in the queue. Disable it instead, or purge its messages first.")
		}
		return err
	}
	return s.reloadNoContent(c)
}

func (s *Server) reloadNoContent(c *Ctx) error {
	if err := s.App.Reload(c.R.Context()); err != nil {
		return err
	}
	return c.NoContent()
}

func (s *Server) rotateClient(c *Ctx) error {
	id, err := c.PathInt("id")
	if err != nil {
		return err
	}
	ctx := c.R.Context()
	rc, err := s.App.DB.Client(ctx, id)
	if err != nil {
		return err
	}
	c.Target("relay_client", id)
	if rc.AuthMode == "network" {
		return conflict("This client authenticates by network and has no password.")
	}
	pw := passwd.Generate(32)
	h, err := s.App.Hasher.Hash(pw)
	if err != nil {
		return err
	}
	if err := s.App.DB.UpdateClientCredentials(ctx, id, h); err != nil {
		return err
	}
	s.App.Hasher.Forget("client:" + fmt.Sprint(id))
	if err := s.App.Reload(ctx); err != nil {
		return err
	}
	return c.JSON(200, map[string]any{"id": id, "smtp_username": rc.SMTPUsername, "generated_password": pw, "credentials_rotated_at": TS(store.Now())})
}

func (s *Server) testClientAuth(c *Ctx) error {
	id, err := c.PathInt("id")
	if err != nil {
		return err
	}
	var in struct {
		Password string `json:"password"`
	}
	if err := c.Decode(&in); err != nil {
		return err
	}
	rc, err := s.App.DB.Client(c.R.Context(), id)
	if err != nil {
		return err
	}
	c.Target("relay_client", id)
	if rc.SMTPPasswordHash == nil {
		return conflict("This client has no password.")
	}
	ok, _, err := s.App.Hasher.Verify(*rc.SMTPPasswordHash, in.Password)
	if err != nil {
		return err
	}
	c.Detail("valid", ok)
	return c.JSON(200, map[string]any{"valid": ok})
}

func (s *Server) clientStats(c *Ctx) error {
	if _, err := c.PathInt("id"); err != nil {
		return err
	}
	q := c.R.URL.Query()
	q.Set("client_id", c.R.PathValue("id"))
	if q.Get("metric") == "" {
		q.Set("metric", "throughput")
	}
	c.R.URL.RawQuery = q.Encode()
	return s.dashboardSeries(c)
}
