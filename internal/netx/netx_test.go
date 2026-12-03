package netx

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestParsePrefix(t *testing.T) {
	for in, want := range map[string]string{"10.20.0.0/24": "10.20.0.0/24", "10.99.0.1": "10.99.0.1/32", "fd00:10::/64": "fd00:10::/64", "::1": "::1/128"} {
		p, err := ParsePrefix(in)
		if err != nil || p.String() != want {
			t.Errorf("%s: %v %v", in, p, err)
		}
	}
	for _, bad := range []string{"10.0.0.1/24", "nonsense", "300.1.1.1", "::ffff:10.0.0.0/120"} {
		if _, err := ParsePrefix(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestSetMatch(t *testing.T) {
	s, err := NewSet([]string{"10.0.0.0/8", "10.20.0.0/24", "fd00::/8"})
	if err != nil {
		t.Fatal(err)
	}
	p, ok := s.Match(netip.MustParseAddr("10.20.0.7"))
	if !ok || p.Bits() != 24 {
		t.Fatalf("match %v %v", p, ok)
	}
	if !s.Contains(netip.MustParseAddr("::ffff:10.1.1.1")) {
		t.Fatal("v4-mapped address not matched")
	}
	if s.Contains(netip.MustParseAddr("192.168.1.1")) {
		t.Fatal("unexpected match")
	}
}

func TestGuard(t *testing.T) {
	g := Guard{}
	for ip, ok := range map[string]bool{"10.1.2.3": true, "192.168.1.1": true, "93.184.216.34": true, "127.0.0.1": false, "169.254.169.254": false, "0.0.0.0": false, "fe80::1": false, "fd00:ec2::254": false, "100.100.100.200": false} {
		if err := g.Check(netip.MustParseAddr(ip)); (err == nil) != ok {
			t.Errorf("%s: %v", ip, err)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		io.WriteString(w, "ok")
	}))
	defer srv.Close()
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("HTTP_PROXY", "")
	if _, err := g.HTTPClient(2 * time.Second).Get(srv.URL); err == nil {
		t.Fatal("loopback request allowed")
	}
	c := Guard{AllowLoopback: true}.HTTPClient(2 * time.Second)
	resp, err := c.Get(srv.URL + "/redirect")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("redirect followed: %d", resp.StatusCode)
	}
}
