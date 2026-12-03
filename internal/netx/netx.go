// Package netx provides IP prefix sets and an outbound-connection guard
// against server-side request forgery.
package netx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// ParsePrefix parses a CIDR prefix or a single address (treated as /32 or
// /128). Host bits must be zero, so typos such as 10.0.0.1/24 are rejected
// instead of silently widened.
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%q is not an IP address or CIDR prefix", s)
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not a CIDR prefix", s)
	}
	if p.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("%q: use the plain IPv4 form", s)
	}
	if p.Masked() != p {
		return netip.Prefix{}, fmt.Errorf("%q has host bits set; did you mean %s?", s, p.Masked())
	}
	return p, nil
}

// Set is an immutable set of prefixes.
type Set struct{ prefixes []netip.Prefix }

// NewSet parses prefixes.
func NewSet(cidrs []string) (*Set, error) {
	s := &Set{}
	for _, c := range cidrs {
		p, err := ParsePrefix(c)
		if err != nil {
			return nil, err
		}
		s.prefixes = append(s.prefixes, p)
	}
	return s, nil
}

// Contains reports whether ip is inside any prefix.
func (s *Set) Contains(ip netip.Addr) bool {
	_, ok := s.Match(ip)
	return ok
}

// Match returns the most specific prefix containing ip.
func (s *Set) Match(ip netip.Addr) (netip.Prefix, bool) {
	ip = ip.Unmap()
	var best netip.Prefix
	found := false
	for _, p := range s.prefixes {
		if p.Contains(ip) && (!found || p.Bits() > best.Bits()) {
			best, found = p, true
		}
	}
	return best, found
}

// Prefixes returns the set's prefixes.
func (s *Set) Prefixes() []netip.Prefix { return append([]netip.Prefix(nil), s.prefixes...) }

// AddrFromNet converts a net.Addr (TCP) to a netip.Addr.
func AddrFromNet(a net.Addr) netip.Addr {
	if t, ok := a.(*net.TCPAddr); ok {
		ip, _ := netip.AddrFromSlice(t.IP)
		return ip.Unmap()
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

// Metadata endpoints of cloud platforms, blocked even when private ranges
// are allowed.
var metadata = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("100.100.100.200/32"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
}

// ErrBlocked is returned for destinations the guard refuses.
var ErrBlocked = errors.New("destination address is not allowed")

// Guard decides which destination addresses outbound HTTP may reach.
// Private (RFC 1918, ULA) addresses are allowed because internal receivers
// are normal for alert webhooks; loopback, link-local, unspecified,
// multicast and cloud metadata addresses are refused.
type Guard struct {
	AllowLoopback bool // tests only
}

// Check returns ErrBlocked if ip may not be contacted.
func (g Guard) Check(ip netip.Addr) error {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() {
		return fmt.Errorf("%w: %s", ErrBlocked, ip)
	}
	if ip.IsLoopback() && !g.AllowLoopback {
		return fmt.Errorf("%w: %s (loopback)", ErrBlocked, ip)
	}
	for _, p := range metadata {
		if p.Contains(ip) {
			return fmt.Errorf("%w: %s (metadata service)", ErrBlocked, ip)
		}
	}
	return nil
}

// HTTPClient returns a client that checks every connected address against
// the guard (at connect time, which defeats DNS rebinding), does not follow
// redirects and honours HTTPS_PROXY. When a proxy is used, the target host
// is resolved and checked before the request.
func (g Guard) HTTPClient(timeout time.Duration) *http.Client {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		return g.Check(ap.Addr())
	}}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           d.DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: &guardedRT{g: g, next: tr},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

type guardedRT struct {
	g    Guard
	next *http.Transport
}

func (rt *guardedRT) RoundTrip(r *http.Request) (*http.Response, error) {
	if p, _ := rt.next.Proxy(r); p != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", r.URL.Hostname())
		if err != nil {
			return nil, err
		}
		for _, ip := range ips {
			if err := rt.g.Check(ip); err != nil {
				return nil, err
			}
		}
	}
	return rt.next.RoundTrip(r)
}
