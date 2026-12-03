package web

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/dkim"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/mailfmt"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/policy"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
)

// ---------------------------------------------------------------- upstreams

type upstreamIn struct {
	Name             string  `json:"name"`
	Host             string  `json:"host"`
	Port             int64   `json:"port"`
	TLSMode          string  `json:"tls_mode"`
	TLSVerify        *bool   `json:"tls_verify"`
	TLSServerName    *string `json:"tls_server_name"`
	TLSCAPEM         *string `json:"tls_ca_pem"`
	TLSPinSHA256     *string `json:"tls_pin_sha256"`
	AuthMechanism    string  `json:"auth_mechanism"`
	AuthUsername     *string `json:"auth_username"`
	AuthPassword     *string `json:"auth_password,omitempty"`
	HeloName         *string `json:"helo_name"`
	MaxConnections   int64   `json:"max_connections"`
	RatePerMinute    *int64  `json:"rate_per_minute"`
	RatePerHour      *int64  `json:"rate_per_hour"`
	ConnectTimeoutMS int64   `json:"connect_timeout_ms"`
	CommandTimeoutMS int64   `json:"command_timeout_ms"`
	Enabled          *bool   `json:"enabled"`
}

func upstreamToIn(u store.Upstream) upstreamIn {
	return upstreamIn{Name: u.Name, Host: u.Host, Port: u.Port, TLSMode: u.TLSMode, TLSVerify: &u.TLSVerify, TLSServerName: u.TLSServerName,
		TLSCAPEM: u.TLSCAPEM, TLSPinSHA256: u.TLSPinSHA256, AuthMechanism: u.AuthMechanism, AuthUsername: u.AuthUsername, HeloName: u.HeloName,
		MaxConnections: u.MaxConnections, RatePerMinute: u.RatePerMinute, RatePerHour: u.RatePerHour, ConnectTimeoutMS: u.ConnectTimeoutMS,
		CommandTimeoutMS: u.CommandTimeoutMS, Enabled: &u.Enabled}
}

func optText(p *string) *string {
	if p == nil {
		return nil
	}
	v := strings.TrimSpace(*p)
	if v == "" {
		return nil
	}
	return &v
}

func validHost(h string) bool {
	if net.ParseIP(h) != nil {
		return true
	}
	return mailfmt.ValidDomain(h)
}

func (s *Server) toUpstream(in upstreamIn, u *store.Upstream) error {
	v := &Validation{}
	name, ok := cleanText(in.Name, 64)
	if !ok || name == "" {
		v.Add("name", "invalid", "Enter a name with 1 to 64 characters.")
	}
	u.Name = name
	u.Host = strings.TrimSpace(strings.TrimSuffix(in.Host, "."))
	if !validHost(u.Host) {
		v.Add("host", "invalid_host", "Enter a host name or an IP address.")
	}
	if in.Port < 1 || in.Port > 65535 {
		v.Add("port", "invalid", "Enter a port between 1 and 65535.")
	}
	u.Port = in.Port
	if !oneOf(in.TLSMode, "starttls", "implicit", "none") {
		v.Add("tls_mode", "invalid", "Choose starttls, implicit or none.")
	}
	u.TLSMode = in.TLSMode
	u.TLSVerify = in.TLSVerify == nil || *in.TLSVerify
	u.TLSServerName = optText(in.TLSServerName)
	if u.TLSServerName != nil && !validHost(*u.TLSServerName) {
		v.Add("tls_server_name", "invalid_host", "Enter the host name in the upstream's certificate.")
	}
	u.TLSCAPEM = optText(in.TLSCAPEM)
	if u.TLSCAPEM != nil {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(*u.TLSCAPEM)) {
			v.Add("tls_ca_pem", "invalid_pem", "Paste one or more PEM certificates (-----BEGIN CERTIFICATE-----).")
		}
	}
	u.TLSPinSHA256 = optText(in.TLSPinSHA256)
	if u.TLSPinSHA256 != nil {
		if b, err := base64.StdEncoding.DecodeString(*u.TLSPinSHA256); err != nil || len(b) != 32 {
			v.Add("tls_pin_sha256", "invalid_pin", "Enter the base64 SHA-256 of the certificate's public key (44 characters).")
		}
	}
	if !oneOf(in.AuthMechanism, "none", "plain", "login") {
		v.Add("auth_mechanism", "invalid", "Choose none, plain or login.")
	}
	u.AuthMechanism = in.AuthMechanism
	u.AuthUsername = optText(in.AuthUsername)
	if u.AuthMechanism != "none" {
		if u.TLSMode == "none" {
			v.Add("auth_mechanism", "requires_tls", "Credentials are never sent without TLS. Choose starttls or implicit.")
		}
		if u.AuthUsername == nil {
			v.Add("auth_username", "required", "Enter the user name for the upstream.")
		}
		if u.AuthSecretID == nil && (in.AuthPassword == nil || *in.AuthPassword == "") {
			v.Add("auth_password", "required", "Enter the password for the upstream.")
		}
	} else {
		u.AuthUsername = nil
	}
	u.HeloName = optText(in.HeloName)
	if u.HeloName != nil && !mailfmt.ValidDomain(*u.HeloName) {
		v.Add("helo_name", "invalid_host", "Enter a fully qualified host name.")
	}
	if in.MaxConnections == 0 {
		in.MaxConnections = 4
	}
	if in.MaxConnections < 1 || in.MaxConnections > 64 {
		v.Add("max_connections", "invalid", "Enter a value between 1 and 64.")
	}
	u.MaxConnections = in.MaxConnections
	for f, p := range map[string]*int64{"rate_per_minute": in.RatePerMinute, "rate_per_hour": in.RatePerHour} {
		if p != nil && *p <= 0 {
			v.Add(f, "invalid", "Enter a positive number or leave empty for no limit.")
		}
	}
	u.RatePerMinute, u.RatePerHour = in.RatePerMinute, in.RatePerHour
	if in.ConnectTimeoutMS == 0 {
		in.ConnectTimeoutMS = 15000
	}
	if in.CommandTimeoutMS == 0 {
		in.CommandTimeoutMS = 60000
	}
	if in.ConnectTimeoutMS < 1000 || in.ConnectTimeoutMS > 120000 {
		v.Add("connect_timeout_ms", "invalid", "Enter 1000 to 120000 milliseconds.")
	}
	if in.CommandTimeoutMS < 5000 || in.CommandTimeoutMS > 600000 {
		v.Add("command_timeout_ms", "invalid", "Enter 5000 to 600000 milliseconds.")
	}
	u.ConnectTimeoutMS, u.CommandTimeoutMS = in.ConnectTimeoutMS, in.CommandTimeoutMS
	u.Enabled = in.Enabled == nil || *in.Enabled
	return v.Err()
}

func (s *Server) upstreamJSON(u store.Upstream, health map[int64]store.UpstreamHealth) map[string]any {
	out := map[string]any{"id": u.ID, "name": u.Name, "host": u.Host, "port": u.Port, "tls_mode": u.TLSMode, "tls_verify": u.TLSVerify,
		"tls_server_name": u.TLSServerName, "tls_ca_pem": u.TLSCAPEM, "tls_pin_sha256": u.TLSPinSHA256, "auth_mechanism": u.AuthMechanism,
		"auth_username": u.AuthUsername, "password_configured": u.AuthSecretID != nil, "helo_name": u.HeloName,
		"max_connections": u.MaxConnections, "rate_per_minute": u.RatePerMinute, "rate_per_hour": u.RatePerHour,
		"connect_timeout_ms": u.ConnectTimeoutMS, "command_timeout_ms": u.CommandTimeoutMS, "enabled": u.Enabled,
		"created_at": TS(u.CreatedAt), "updated_at": TS(u.UpdatedAt)}
	h := health[u.ID]
	st := s.App.Health.State(u.ID)
	out["health"] = map[string]any{"state": st, "consecutive_failures": h.ConsecutiveFailures, "last_success_at": TSp(h.LastSuccessAt),
		"last_failure_at": TSp(h.LastFailureAt), "last_error": h.LastError, "last_checked_at": TSp(h.LastCheckedAt)}
	var routes []string
	for _, r := range s.App.Snapshot().Routes {
		for _, t := range r.Targets {
			if t == u.ID {
				routes = append(routes, r.Name)
			}
		}
	}
	out["routes"] = routes
	return out
}

func (s *Server) listUpstreams(c *Ctx) error {
	us, err := s.App.DB.Upstreams(c.R.Context())
	if err != nil {
		return err
	}
	health := s.App.Health.All()
	items := make([]map[string]any, len(us))
	for i, u := range us {
		items[i] = s.upstreamJSON(u, health)
	}
	return c.JSON(200, map[string]any{"items": items})
}

func (s *Server) getUpstream(c *Ctx) error {
	id, err := c.PathInt("id")
	if err != nil {
		return err
	}
	u, err := s.App.DB.Upstream(c.R.Context(), id)
	if err != nil {
		return err
	}
	return c.JSON(200, s.upstreamJSON(u, s.App.Health.All()))
}

// saveUpstream stores u, sealing a new password if one is supplied.
func (s *Server) saveUpstream(ctx context.Context, u *store.Upstream, pw *string) error {
	return s.App.DB.Tx(ctx, func(tx store.Tx) error {
		if u.AuthMechanism == "none" && u.AuthSecretID != nil {
			old := *u.AuthSecretID
			u.AuthSecretID = nil
			if err := s.App.DB.SaveUpstream(ctx, tx, u); err != nil {
				return err
			}
			return s.App.DB.DeleteSecret(ctx, tx, old)
		}
		if pw != nil && *pw != "" {
			if u.AuthSecretID != nil {
				if err := s.App.Box.Replace(ctx, tx, *u.AuthSecretID, "upstream.password", []byte(*pw)); err != nil {
					return err
				}
			} else {
				id, err := s.App.Box.Put(ctx, tx, "upstream.password", []byte(*pw))
				if err != nil {
					return err
				}
				u.AuthSecretID = &id
			}
		}
		return s.App.DB.SaveUpstream(ctx, tx, u)
	})
}

func (s *Server) createUpstream(c *Ctx) error {
	var in upstreamIn
	if err := c.Decode(&in); err != nil {
		return err
	}
	if in.TLSMode == "" {
		in.TLSMode = "starttls"
	}
	if in.AuthMechanism == "" {
		in.AuthMechanism = "none"
	}
	var u store.Upstream
	if err := s.toUpstream(in, &u); err != nil {
		return err
	}
	ctx := c.R.Context()
	if err := s.saveUpstream(ctx, &u, in.AuthPassword); err != nil {
		return err
	}
	c.Target("upstream", u.ID)
	c.Detail("name", u.Name)
	c.Detail("host", fmt.Sprintf("%s:%d", u.Host, u.Port))
	if err := s.App.Reload(ctx); err != nil {
		return err
	}
	return c.JSON(201, s.upstreamJSON(u, nil))
}

func (s *Server) updateUpstream(c *Ctx) error {
	id, err := c.PathInt("id")
	if err != nil {
		return err
	}
	ctx := c.R.Context()
	u, err := s.App.DB.Upstream(ctx, id)
	if err != nil {
		return err
	}
	if err := s.checkIfMatch(c, u.UpdatedAt); err != nil {
		return err
	}
	c.Target("upstream", id)
	var in upstreamIn
	patch, err := patchInto(c, upstreamToIn(u), &in)
	if err != nil {
		return err
	}
	// Credential changes require recent re-authentication.
	_, pwChange := patch["auth_password"]
	_, userChange := patch["auth_username"]
	if (pwChange || userChange) && c.P.TokenID == 0 && !c.P.StepUp {
		return &Problem{Status: 403, Type: "step-up-required", Title: "Confirmation required", Detail: "Confirm your password to change upstream credentials."}
	}
	if err := s.toUpstream(in, &u); err != nil {
		return err
	}
	if err := s.saveUpstream(ctx, &u, in.AuthPassword); err != nil {
		return err
	}
	c.Detail("name", u.Name)
	c.Detail("credentials_changed", pwChange)
	if err := s.App.Reload(ctx); err != nil {
		return err
	}
	u, _ = s.App.DB.Upstream(ctx, id)
	return c.JSON(200, s.upstreamJSON(u, s.App.Health.All()))
}

func (s *Server) deleteUpstream(c *Ctx) error {
	id, err := c.PathInt("id")
	if err != nil {
		return err
	}
	ctx := c.R.Context()
	u, err := s.App.DB.Upstream(ctx, id)
	if err != nil {
		return err
	}
	c.Target("upstream", id)
	c.Detail("name", u.Name)
	for _, r := range s.App.Snapshot().Routes {
		for _, t := range r.Targets {
			if t == id {
				return conflict(fmt.Sprintf("The upstream is a target of route %s. Remove it from the route first.", r.Name))
			}
		}
	}
	if err := s.App.DB.DeleteUpstream(ctx, id); err != nil {
		return err
	}
	return s.reloadNoContent(c)
}

func (s *Server) testUpstream(c *Ctx) error {
	id, err := c.PathInt("id")
	if err != nil {
		return err
	}
	u, err := s.App.DB.Upstream(c.R.Context(), id)
	if err != nil {
		return err
	}
	c.Target("upstream", id)
	ctx, cancel := context.WithTimeout(c.R.Context(), 60*time.Second)
	defer cancel()
	res := s.App.Delivery.Probe(ctx, u, true)
	c.Detail("ok", res.OK)
	return c.JSON(200, res)
}

// ---------------------------------------------------------------- routes

type routeIn struct {
	Name                string  `json:"name"`
	Priority            int64   `json:"priority"`
	MatchType           string  `json:"match_type"`
	MatchValue          *string `json:"match_value"`
	Targets             []int64 `json:"targets"`
	FailoverOnPermanent bool    `json:"failover_on_permanent"`
	Enabled             *bool   `json:"enabled"`
}

func routeToIn(r store.Route) routeIn {
	return routeIn{Name: r.Name, Priority: r.Priority, MatchType: r.MatchType, MatchValue: r.MatchValue, Targets: r.Targets,
		FailoverOnPermanent: r.FailoverOnPermanent, Enabled: &r.Enabled}
}

func (s *Server) toRoute(in routeIn, r *store.Route) error {
	v := &Validation{}
	name, ok := cleanText(in.Name, 64)
	if !ok || name == "" {
		v.Add("name", "invalid", "Enter a name with 1 to 64 characters.")
	}
	r.Name, r.Priority = name, in.Priority
	if r.MatchType == "default" && in.MatchType != "default" {
		v.Add("match_type", "default_route", "The default route keeps the match type default.")
	}
	r.MatchType = in.MatchType
	r.MatchValue = nil
	switch in.MatchType {
	case "default":
	case "recipient_domain", "sender_domain":
		mv := strings.ToLower(strings.TrimSpace(deref(in.MatchValue)))
		d := strings.TrimPrefix(mv, "*.")
		if !mailfmt.ValidDomain(d) {
			v.Add("match_value", "invalid_domain", "Enter a domain such as example.com or *.example.com.")
		}
		r.MatchValue = &mv
	case "client":
		mv := strings.TrimSpace(deref(in.MatchValue))
		found := false
		for _, c := range s.App.Snapshot().Clients {
			if strings.EqualFold(c.Name, mv) {
				found, mv = true, c.Name
			}
		}
		if !found {
			v.Add("match_value", "not_found", "Enter the name of an existing relay client.")
		}
		r.MatchValue = &mv
	default:
		v.Add("match_type", "invalid", "Choose recipient_domain, sender_domain or client.")
	}
	if len(in.Targets) == 0 {
		v.Add("targets", "required", "Select at least one upstream.")
	}
	seen := map[int64]bool{}
	for i, t := range in.Targets {
		if _, ok := s.App.Snapshot().Upstreams[t]; !ok {
			v.Add(fmt.Sprintf("targets[%d]", i), "not_found", "Select an existing upstream.")
		}
		if seen[t] {
			v.Add(fmt.Sprintf("targets[%d]", i), "duplicate", "Each upstream can appear once per route.")
		}
		seen[t] = true
	}
	r.Targets = in.Targets
	r.FailoverOnPermanent = in.FailoverOnPermanent
	r.Enabled = in.Enabled == nil || *in.Enabled
	if r.MatchType == "default" && !r.Enabled {
		v.Add("enabled", "default_route", "The default route cannot be disabled.")
	}
	return v.Err()
}

func (s *Server) routeJSON(r store.Route) map[string]any {
	snap := s.App.Snapshot()
	targets := []map[string]any{}
	for i, t := range r.Targets {
		u := snap.Upstreams[t]
		targets = append(targets, map[string]any{"position": i, "upstream_id": t, "name": u.Name, "enabled": u.Enabled, "health": s.App.Health.State(t)})
	}
	return map[string]any{"id": r.ID, "name": r.Name, "priority": r.Priority, "match_type": r.MatchType, "match_value": r.MatchValue,
		"targets": targets, "failover_on_permanent": r.FailoverOnPermanent, "enabled": r.Enabled, "created_at": TS(r.CreatedAt), "updated_at": TS(r.UpdatedAt)}
}

func (s *Server) listRoutes(c *Ctx) error {
	rs, err := s.App.DB.Routes(c.R.Context())
	if err != nil {
		return err
	}
	items := make([]map[string]any, len(rs))
	for i, r := range rs {
		items[i] = s.routeJSON(r)
	}
	return c.JSON(200, map[string]any{"items": items})
}

func (s *Server) findRoute(c *Ctx) (store.Route, error) {
	id, err := c.PathInt("id")
	if err != nil {
		return store.Route{}, err
	}
	rs, err := s.App.DB.Routes(c.R.Context())
	if err != nil {
		return store.Route{}, err
	}
	for _, r := range rs {
		if r.ID == id {
			return r, nil
		}
	}
	return store.Route{}, notFound()
}

func (s *Server) getRoute(c *Ctx) error {
	r, err := s.findRoute(c)
	if err != nil {
		return err
	}
	return c.JSON(200, s.routeJSON(r))
}

func (s *Server) createRoute(c *Ctx) error {
	var in routeIn
	if err := c.Decode(&in); err != nil {
		return err
	}
	if in.MatchType == "default" {
		for _, r := range s.App.Snapshot().Routes {
			if r.MatchType == "default" {
				return conflict("A default route exists already; edit it instead.")
			}
		}
	}
	var r store.Route
	if err := s.toRoute(in, &r); err != nil {
		return err
	}
	if err := s.App.DB.SaveRoute(c.R.Context(), &r); err != nil {
		return err
	}
	c.Target("route", r.ID)
	c.Detail("name", r.Name)
	if err := s.App.Reload(c.R.Context()); err != nil {
		return err
	}
	return c.JSON(201, s.routeJSON(r))
}

func (s *Server) updateRoute(c *Ctx) error {
	r, err := s.findRoute(c)
	if err != nil {
		return err
	}
	if err := s.checkIfMatch(c, r.UpdatedAt); err != nil {
		return err
	}
	c.Target("route", r.ID)
	var in routeIn
	if _, err := patchInto(c, routeToIn(r), &in); err != nil {
		return err
	}
	if err := s.toRoute(in, &r); err != nil {
		return err
	}
	if err := s.App.DB.SaveRoute(c.R.Context(), &r); err != nil {
		return err
	}
	c.Detail("name", r.Name)
	if err := s.App.Reload(c.R.Context()); err != nil {
		return err
	}
	r, _ = s.findRoute(c)
	return c.JSON(200, s.routeJSON(r))
}

func (s *Server) deleteRoute(c *Ctx) error {
	r, err := s.findRoute(c)
	if err != nil {
		return err
	}
	c.Target("route", r.ID)
	c.Detail("name", r.Name)
	if r.MatchType == "default" {
		return conflict("The default route cannot be deleted.")
	}
	for _, cl := range s.App.Snapshot().Clients {
		if cl.RouteID != nil && *cl.RouteID == r.ID {
			return conflict(fmt.Sprintf("Relay client %s is pinned to this route.", cl.Name))
		}
	}
	if err := s.App.DB.DeleteRoute(c.R.Context(), r.ID); err != nil {
		return err
	}
	return s.reloadNoContent(c)
}

func (s *Server) resolveRoute(c *Ctx) error {
	var in struct {
		ClientID  int64  `json:"client_id"`
		Sender    string `json:"sender"`
		Recipient string `json:"recipient"`
	}
	if err := c.Decode(&in); err != nil {
		return err
	}
	snap := s.App.Snapshot()
	var client *policy.Client
	if in.ClientID > 0 {
		client = snap.Clients[in.ClientID]
		if client == nil {
			return invalid("client_id", "Select an existing relay client.")
		}
	}
	sender, err := mailfmt.ParsePath("<" + in.Sender + ">")
	if err != nil {
		return invalid("sender", "Enter a valid sender address or leave it empty.")
	}
	rcpt, err := mailfmt.ParseAddress(in.Recipient)
	if err != nil {
		return invalid("recipient", "Enter a valid recipient address.")
	}
	r, err := snap.Route(client, sender, rcpt)
	if errors.Is(err, policy.ErrNoRoute) {
		return c.JSON(200, map[string]any{"route": nil, "reason": "No route matches and no default route is enabled."})
	}
	if err != nil {
		return err
	}
	reason := "Default route"
	switch {
	case client != nil && client.RouteID != nil && *client.RouteID == r.ID:
		reason = "The client is pinned to this route"
	case r.MatchType == "recipient_domain":
		reason = "Recipient domain matches " + deref(r.MatchValue)
	case r.MatchType == "sender_domain":
		reason = "Sender domain matches " + deref(r.MatchValue)
	case r.MatchType == "client":
		reason = "Client matches " + deref(r.MatchValue)
	}
	return c.JSON(200, map[string]any{"route": s.routeJSON(*r), "reason": reason})
}

// ---------------------------------------------------------------- DKIM

var selectorRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)

func (s *Server) dkimJSON(k store.DKIMKey) map[string]any {
	rec := dkim.DNSRecord(k.Selector, k.Domain, k.Algorithm, k.PublicKey)
	return map[string]any{"id": k.ID, "domain": k.Domain, "selector": k.Selector, "algorithm": k.Algorithm, "status": k.Status,
		"dns_verified_at": TSp(k.DNSVerifiedAt), "created_at": TS(k.CreatedAt), "activated_at": TSp(k.ActivatedAt), "retired_at": TSp(k.RetiredAt),
		"dns_record": map[string]any{"name": rec.Name, "type": rec.Type, "value": rec.Value, "zone_line": rec.ZoneLine}}
}

func (s *Server) listDKIM(c *Ctx) error {
	ks, err := s.App.DB.DKIMKeys(c.R.Context())
	if err != nil {
		return err
	}
	items := make([]map[string]any, len(ks))
	for i, k := range ks {
		items[i] = s.dkimJSON(k)
	}
	return c.JSON(200, map[string]any{"items": items})
}

func (s *Server) getDKIM(c *Ctx) error {
	id, err := c.PathInt("id")
	if err != nil {
		return err
	}
	k, err := s.App.DB.DKIMKey(c.R.Context(), id)
	if err != nil {
		return err
	}
	return c.JSON(200, s.dkimJSON(k))
}

func validateDKIMName(domain, selector string) (string, string, error) {
	v := &Validation{}
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	selector = strings.ToLower(strings.TrimSpace(selector))
	if !mailfmt.ValidDomain(domain) {
		v.Add("domain", "invalid_domain", "Enter a domain such as example.com.")
	}
	if !selectorRE.MatchString(selector) || len(selector) > 63 {
		v.Add("selector", "invalid_selector", "Use lower-case letters, digits and hyphens, for example rh2026a.")
	}
	return domain, selector, v.Err()
}

func (s *Server) storeDKIM(c *Ctx, domain, selector, alg string, der []byte, pub string) error {
	ctx := c.R.Context()
	k := store.DKIMKey{Domain: domain, Selector: selector, Algorithm: alg, PublicKey: pub, Status: "staged"}
	err := s.App.DB.Tx(ctx, func(tx store.Tx) error {
		id, err := s.App.Box.Put(ctx, tx, "dkim.private_key", der)
		if err != nil {
			return err
		}
		k.PrivateKeySecretID = id
		return s.App.DB.CreateDKIMKey(ctx, tx, &k)
	})
	if err != nil {
		if p := problemOf(err); p.Status == 409 {
			return invalid("selector", "This selector exists already for the domain.")
		}
		return err
	}
	c.Target("dkim_key", k.ID)
	c.Detail("domain", domain)
	c.Detail("selector", selector)
	c.Detail("algorithm", alg)
	return c.JSON(201, s.dkimJSON(k))
}

func (s *Server) createDKIM(c *Ctx) error {
	var in struct {
		Domain    string `json:"domain"`
		Selector  string `json:"selector"`
		Algorithm string `json:"algorithm"`
	}
	if err := c.Decode(&in); err != nil {
		return err
	}
	domain, selector, err := validateDKIMName(in.Domain, in.Selector)
	if err != nil {
		return err
	}
	if in.Algorithm != dkim.RSA2048 && in.Algorithm != dkim.Ed25519 {
		return invalid("algorithm", "Choose rsa-2048 or ed25519.")
	}
	der, pub, err := dkim.Generate(in.Algorithm)
	if err != nil {
		return err
	}
	return s.storeDKIM(c, domain, selector, in.Algorithm, der, pub)
}

func (s *Server) importDKIM(c *Ctx) error {
	var in struct {
		Domain   string `json:"domain"`
		Selector string `json:"selector"`
		KeyPEM   string `json:"private_key_pem"`
	}
	if err := c.Decode(&in); err != nil {
		return err
	}
	domain, selector, err := validateDKIMName(in.Domain, in.Selector)
	if err != nil {
		return err
	}
	block, _ := pem.Decode([]byte(in.KeyPEM))
	if block == nil || block.Type != "PRIVATE KEY" {
		return invalid("private_key_pem", "Paste a PKCS#8 private key (-----BEGIN PRIVATE KEY-----).")
	}
	signer, alg, err := dkim.ParsePrivateKey(block.Bytes)
	if err != nil {
		return invalid("private_key_pem", "The key is not an RSA (2048 bits or more) or Ed25519 key: "+err.Error())
	}
	pub, err := dkim.PublicValue(signer.Public())
	if err != nil {
		return err
	}
	return s.storeDKIM(c, domain, selector, alg, block.Bytes, pub)
}

func (s *Server) verifyDKIM(c *Ctx) error {
	id, err := c.PathInt("id")
	if err != nil {
		return err
	}
	ctx := c.R.Context()
	k, err := s.App.DB.DKIMKey(ctx, id)
	if err != nil {
		return err
	}
	c.Target("dkim_key", id)
	rec := dkim.DNSRecord(k.Selector, k.Domain, k.Algorithm, k.PublicKey)
	lctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	txts, err := net.DefaultResolver.LookupTXT(lctx, rec.Name)
	found := []string{}
	match := false
	for _, t := range txts {
		found = append(found, t)
		if dkimTXTMatches(t, k.PublicKey) {
			match = true
		}
	}
	out := map[string]any{"name": rec.Name, "found": found, "expected": rec.Value, "match": match}
	if err != nil {
		out["error"] = "DNS lookup failed: " + err.Error()
	}
	if match {
		now := store.Now()
		k.DNSVerifiedAt = &now
		if err := s.App.DB.UpdateDKIMKey(ctx, &k, "dns_verified_at"); err != nil {
			return err
		}
		out["dns_verified_at"] = TS(now)
	}
	c.Detail("match", match)
	return c.JSON(200, out)
}

// dkimTXTMatches compares the p= tag of a published record with the key.
func dkimTXTMatches(txt, pub string) bool {
	for _, tag := range strings.Split(txt, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(tag), "=")
		if ok && strings.TrimSpace(k) == "p" {
			return strings.Join(strings.Fields(v), "") == pub
		}
	}
	return false
}

func (s *Server) dkimStatus(status string) handler {
	return func(c *Ctx) error {
		id, err := c.PathInt("id")
		if err != nil {
			return err
		}
		ctx := c.R.Context()
		k, err := s.App.DB.DKIMKey(ctx, id)
		if err != nil {
			return err
		}
		c.Target("dkim_key", id)
		c.Detail("domain", k.Domain)
		c.Detail("selector", k.Selector)
		now := store.Now()
		switch status {
		case "active":
			if k.Status == "retired" {
				return conflict("A retired key cannot be activated again; generate a new key.")
			}
			k.Status, k.ActivatedAt = "active", &now
			err = s.App.DB.UpdateDKIMKey(ctx, &k, "status", "activated_at")
		case "retired":
			if k.Status != "active" {
				return conflict("Only active keys can be retired.")
			}
			k.Status, k.RetiredAt = "retired", &now
			err = s.App.DB.UpdateDKIMKey(ctx, &k, "status", "retired_at")
		}
		if err != nil {
			return err
		}
		s.App.Delivery.ReloadKeys()
		out := s.dkimJSON(k)
		if status == "active" && k.DNSVerifiedAt == nil {
			out["warning"] = "The DNS record has not been verified. Receivers will fail DKIM checks until it is published."
		}
		return c.JSON(200, out)
	}
}

func (s *Server) deleteDKIM(c *Ctx) error {
	id, err := c.PathInt("id")
	if err != nil {
		return err
	}
	ctx := c.R.Context()
	k, err := s.App.DB.DKIMKey(ctx, id)
	if err != nil {
		return err
	}
	c.Target("dkim_key", id)
	c.Detail("domain", k.Domain)
	c.Detail("selector", k.Selector)
	if k.Status == "active" {
		return conflict("Retire the key before deleting it.")
	}
	err = s.App.DB.Tx(ctx, func(tx store.Tx) error {
		if err := s.App.DB.DeleteDKIMKey(ctx, tx, id); err != nil {
			return err
		}
		return s.App.DB.DeleteSecret(ctx, tx, k.PrivateKeySecretID)
	})
	if err != nil {
		return err
	}
	s.App.Delivery.ReloadKeys()
	return c.NoContent()
}
