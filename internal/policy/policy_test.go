package policy

import (
	"net/netip"
	"testing"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/config"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/mailfmt"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
)

func ptr[T any](v T) *T { return &v }

func snapshot(allowPlain bool) *Snapshot {
	clients := []store.RelayClient{
		{ID: 1, Name: "Storage Array", Enabled: true, AuthMode: "both", SMTPUsername: ptr("Storage-Array"), TLSPolicy: "required",
			Networks: []store.ClientNetwork{{CIDR: "10.20.0.0/24"}}, Senders: []store.Pattern{{Kind: "domain", Pattern: "example.com"}},
			RatePerMinute: ptr(int64(10)), MaxMessageBytes: ptr(int64(1 << 30))},
		{ID: 2, Name: "Edge Firewall", Enabled: true, AuthMode: "network", TLSPolicy: "plaintext_allowed",
			Networks: []store.ClientNetwork{{CIDR: "10.99.0.1/32"}}, RewriteEnvelopeFrom: ptr("fw-alerts@example.com"),
			Recipients: []store.Pattern{{Kind: "subdomains", Pattern: "example.com"}}},
		{ID: 3, Name: "Monitoring Engine", Enabled: true, AuthMode: "network", TLSPolicy: "required",
			Networks: []store.ClientNetwork{{CIDR: "10.0.0.0/8"}}},
		{ID: 4, Name: "Disabled", Enabled: false, AuthMode: "network", TLSPolicy: "required", Networks: []store.ClientNetwork{{CIDR: "10.99.0.0/16"}}},
	}
	routes := []store.Route{
		{ID: 1, Name: "Default", MatchType: "default", Enabled: true, Targets: []int64{1}},
		{ID: 2, Name: "Partner", MatchType: "recipient_domain", MatchValue: ptr("*.partner.example"), Priority: 10, Enabled: true, Targets: []int64{2, 1}},
		{ID: 3, Name: "ERP", MatchType: "client", MatchValue: ptr("monitoring engine"), Priority: 20, Enabled: true, Targets: []int64{2}},
	}
	ups := []store.Upstream{{ID: 1, Name: "Primary", Enabled: true}, {ID: 2, Name: "Fallback", Enabled: true}}
	return Build(clients, routes, ups, config.DefaultRuntime().Protection, allowPlain, 50<<20)
}

func TestResolution(t *testing.T) {
	s := snapshot(true)
	if c := s.ByUsername("storage-array"); c == nil || c.ID != 1 {
		t.Fatal("username lookup is not case-insensitive")
	}
	if c := s.ByNetwork(netip.MustParseAddr("10.99.0.1")); c == nil || c.ID != 2 {
		t.Fatalf("most specific network: %+v", c)
	}
	if c := s.ByNetwork(netip.MustParseAddr("10.99.0.2")); c == nil || c.ID != 3 {
		t.Fatal("disabled client matched or fallback missing")
	}
	if c := s.ByNetwork(netip.MustParseAddr("10.20.0.5")); c == nil || c.ID != 3 {
		t.Fatal("client with auth_mode both must not authenticate by network alone")
	}
	if !s.PlaintextAllowed(netip.MustParseAddr("10.99.0.1")) || s.PlaintextAllowed(netip.MustParseAddr("10.20.0.5")) {
		t.Fatal("plaintext exception")
	}
	if snapshot(false).PlaintextAllowed(netip.MustParseAddr("10.99.0.1")) {
		t.Fatal("plaintext allowed although the config file forbids it")
	}
}

func TestLimitsAndPatterns(t *testing.T) {
	s := snapshot(false)
	c := s.Clients[1]
	if c.Limits.PerMinute != 10 || c.Limits.PerHour != 600 || c.Limits.MaxMessageBytes != 50<<20 {
		t.Fatalf("limits %+v", c.Limits)
	}
	if !c.SenderAllowed(mailfmt.Address{Local: "a", Domain: "Example.com"}) || c.SenderAllowed(mailfmt.Address{Local: "a", Domain: "evil.example"}) {
		t.Fatal("sender patterns")
	}
	fw := s.Clients[2]
	if !fw.SenderAllowed(mailfmt.Address{Local: "fw-alerts", Domain: "example.com"}) || fw.SenderAllowed(mailfmt.Address{Local: "x", Domain: "example.com"}) {
		t.Fatal("rewrite target must be the only allowed sender")
	}
	if !fw.RecipientAllowed(mailfmt.Address{Local: "a", Domain: "ops.example.com"}) || fw.RecipientAllowed(mailfmt.Address{Local: "a", Domain: "public.example"}) {
		t.Fatal("recipient restriction")
	}
}

func TestRoutes(t *testing.T) {
	s := snapshot(false)
	from := mailfmt.Address{Local: "a", Domain: "example.com"}
	r, _ := s.Route(s.Clients[1], from, mailfmt.Address{Local: "x", Domain: "mx.partner.example"})
	if r.ID != 2 || len(s.Targets(r)) != 2 {
		t.Fatalf("domain route %+v", r)
	}
	r, _ = s.Route(s.Clients[3], from, mailfmt.Address{Local: "x", Domain: "example.com"})
	if r.ID != 3 {
		t.Fatalf("client route %+v", r)
	}
	r, _ = s.Route(s.Clients[1], from, mailfmt.Address{Local: "x", Domain: "example.com"})
	if r.ID != 1 {
		t.Fatalf("default route %+v", r)
	}
	s.Clients[1].RouteID = ptr(int64(2))
	if r, _ = s.Route(s.Clients[1], from, mailfmt.Address{Local: "x", Domain: "example.com"}); r.ID != 2 {
		t.Fatal("pinned route ignored")
	}
}
