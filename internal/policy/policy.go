// Package policy holds an immutable snapshot of the relay configuration
// (clients, routes, upstreams, protection defaults) and answers the
// questions the SMTP pipeline asks: who is this session, may it send as this
// sender, to this recipient, and which upstreams carry the mail.
package policy

import (
	"errors"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/config"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/mailfmt"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/netx"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
)

// Limits are a client's effective limits (overrides merged with defaults).
// Rate limits of 0 mean unlimited.
type Limits struct {
	MaxMessageBytes int64         `json:"max_message_bytes"`
	MaxRecipients   int           `json:"max_recipients"`
	PerMinute       int           `json:"per_minute"`
	PerHour         int           `json:"per_hour"`
	PerDay          int           `json:"per_day"`
	DupWindow       time.Duration `json:"-"`
	DupThreshold    int           `json:"dup_threshold"`
	DupAction       string        `json:"dup_action"`
	BreakerAction   string        `json:"breaker_action"`
}

// Client is a relay client with resolved networks and limits.
type Client struct {
	store.RelayClient
	Nets   *netx.Set
	Limits Limits
}

// Snapshot is an immutable policy view.
type Snapshot struct {
	Clients        map[int64]*Client
	byUser         map[string]*Client
	Routes         []store.Route
	Upstreams      map[int64]store.Upstream
	Defaults       config.Protection
	AllowPlaintext bool
	GlobalMaxBytes int64
}

// Build creates a snapshot. Invalid stored networks are skipped (the API
// validates them on save).
func Build(clients []store.RelayClient, routes []store.Route, upstreams []store.Upstream, def config.Protection, allowPlaintext bool, globalMax int64) *Snapshot {
	s := &Snapshot{Clients: map[int64]*Client{}, byUser: map[string]*Client{}, Upstreams: map[int64]store.Upstream{},
		Defaults: def, AllowPlaintext: allowPlaintext, GlobalMaxBytes: globalMax}
	for _, rc := range clients {
		var cidrs []string
		for _, n := range rc.Networks {
			if _, err := netx.ParsePrefix(n.CIDR); err == nil {
				cidrs = append(cidrs, n.CIDR)
			}
		}
		set, _ := netx.NewSet(cidrs)
		c := &Client{RelayClient: rc, Nets: set, Limits: Effective(rc, def, globalMax)}
		s.Clients[rc.ID] = c
		if rc.SMTPUsername != nil {
			s.byUser[strings.ToLower(*rc.SMTPUsername)] = c
		}
	}
	for _, u := range upstreams {
		s.Upstreams[u.ID] = u
	}
	s.Routes = append(s.Routes, routes...)
	sort.SliceStable(s.Routes, func(i, j int) bool {
		a, b := s.Routes[i], s.Routes[j]
		if (a.MatchType == "default") != (b.MatchType == "default") {
			return b.MatchType == "default"
		}
		return a.Priority < b.Priority
	})
	return s
}

func or64(p *int64, d int64) int64 {
	if p != nil {
		return *p
	}
	return d
}

// Effective merges a client's overrides with the defaults.
func Effective(c store.RelayClient, d config.Protection, globalMax int64) Limits {
	l := Limits{
		MaxMessageBytes: or64(c.MaxMessageBytes, d.MaxMessageBytes),
		MaxRecipients:   int(or64(c.MaxRecipients, int64(d.MaxRecipients))),
		PerMinute:       int(or64(c.RatePerMinute, int64(d.PerMinute))),
		PerHour:         int(or64(c.RatePerHour, int64(d.PerHour))),
		PerDay:          int(or64(c.RatePerDay, int64(d.PerDay))),
		DupWindow:       time.Duration(or64(c.DupWindowSeconds, int64(d.DupWindow.D()/time.Second))) * time.Second,
		DupThreshold:    int(or64(c.DupThreshold, int64(d.DupThreshold))),
		DupAction:       d.DupAction,
		BreakerAction:   d.BreakerAction,
	}
	if c.DupAction != nil {
		l.DupAction = *c.DupAction
	}
	if c.BreakerAction != nil {
		l.BreakerAction = *c.BreakerAction
	}
	if globalMax > 0 && (l.MaxMessageBytes <= 0 || l.MaxMessageBytes > globalMax) {
		l.MaxMessageBytes = globalMax
	}
	return l
}

// ByUsername returns the client with this SMTP username.
func (s *Snapshot) ByUsername(u string) *Client { return s.byUser[strings.ToLower(u)] }

// ByNetwork returns the enabled network-authenticated client whose network
// most specifically contains ip.
func (s *Snapshot) ByNetwork(ip netip.Addr) *Client {
	var best *Client
	bestBits := -1
	for _, c := range s.Clients {
		if !c.Enabled || c.AuthMode != "network" {
			continue
		}
		if p, ok := c.Nets.Match(ip); ok && p.Bits() > bestBits {
			best, bestBits = c, p.Bits()
		}
	}
	return best
}

// PlaintextAllowed reports whether an unencrypted session from ip may be
// used: the config file allows exceptions and an enabled client with
// tls_policy plaintext_allowed has a network containing ip.
func (s *Snapshot) PlaintextAllowed(ip netip.Addr) bool {
	if !s.AllowPlaintext {
		return false
	}
	for _, c := range s.Clients {
		if c.Enabled && c.TLSPolicy == "plaintext_allowed" && c.Nets.Contains(ip) {
			return true
		}
	}
	return false
}

// PlaintextOK reports whether this client may use a plaintext session from ip.
func (s *Snapshot) PlaintextOK(c *Client, ip netip.Addr) bool {
	return s.AllowPlaintext && c.TLSPolicy == "plaintext_allowed" && c.Nets.Contains(ip)
}

// SenderAllowed reports whether the client may use addr as sender.
// rewriteTarget is the configured rewrite address (always allowed).
func (c *Client) SenderAllowed(addr mailfmt.Address) bool {
	for _, p := range c.Senders {
		if mailfmt.Match(p.Kind, p.Pattern, addr) {
			return true
		}
	}
	for _, t := range []*string{c.RewriteEnvelopeFrom, c.RewriteHeaderFrom} {
		if t != nil && strings.EqualFold(*t, addr.String()) {
			return true
		}
	}
	return false
}

// RecipientAllowed reports whether the client may send to addr. Without
// recipient restrictions every recipient is allowed.
func (c *Client) RecipientAllowed(addr mailfmt.Address) bool {
	if len(c.Recipients) == 0 {
		return true
	}
	for _, p := range c.Recipients {
		if mailfmt.Match(p.Kind, p.Pattern, addr) {
			return true
		}
	}
	return false
}

// ErrNoRoute is returned when no enabled route matches and no default exists.
var ErrNoRoute = errors.New("no route")

// Route resolves the route for a recipient (see docs/architecture.md):
// client-pinned route, then matching routes by priority, then default.
func (s *Snapshot) Route(c *Client, sender, rcpt mailfmt.Address) (*store.Route, error) {
	if c != nil && c.RouteID != nil {
		for i := range s.Routes {
			if s.Routes[i].ID == *c.RouteID && s.Routes[i].Enabled {
				return &s.Routes[i], nil
			}
		}
	}
	for i := range s.Routes {
		r := &s.Routes[i]
		if !r.Enabled || r.MatchType == "default" || r.MatchValue == nil {
			continue
		}
		v := *r.MatchValue
		switch r.MatchType {
		case "recipient_domain":
			if mailfmt.DomainMatches(v, rcpt.Domain) {
				return r, nil
			}
		case "sender_domain":
			if !sender.IsNull() && mailfmt.DomainMatches(v, sender.Domain) {
				return r, nil
			}
		case "client":
			if c != nil && strings.EqualFold(v, c.Name) {
				return r, nil
			}
		}
	}
	for i := range s.Routes {
		if s.Routes[i].MatchType == "default" && s.Routes[i].Enabled {
			return &s.Routes[i], nil
		}
	}
	return nil, ErrNoRoute
}

// Targets returns the enabled upstreams of a route in order.
func (s *Snapshot) Targets(r *store.Route) []store.Upstream {
	var out []store.Upstream
	for _, id := range r.Targets {
		if u, ok := s.Upstreams[id]; ok && u.Enabled {
			out = append(out, u)
		}
	}
	return out
}
