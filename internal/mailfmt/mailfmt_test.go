package mailfmt

import (
	"bufio"
	"strings"
	"testing"
)

func TestParsePath(t *testing.T) {
	for in, want := range map[string]string{
		"<root@node01.local>":       "root@node01.local",
		"<>":                        "",
		"alerts@example.com":        "alerts@example.com",
		"<@relay.example:a@b.com>":  "a@b.com",
		`<"odd name"@example.com>`:  `"odd name"@example.com`,
		"<user@[10.0.0.1]>":         "user@[10.0.0.1]",
		"<user@[IPv6:2001:db8::1]>": "user@[IPv6:2001:db8::1]",
	} {
		a, err := ParsePath(in)
		if err != nil || a.String() != want {
			t.Errorf("%s: %q %v", in, a.String(), err)
		}
	}
	for _, bad := range []string{"<a@>", "<@b.com>", "<a..b@c.com>", "<.a@b.com>", "<a@b_.c d>", "<a@-b.com>", "<" + strings.Repeat("a", 65) + "@b.com>", "<a@b.com"} {
		if _, err := ParsePath(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestPublicDomain(t *testing.T) {
	for d, want := range map[string]bool{
		"example.com": true, "mail.example.co.uk": true, "node01.local": false, "localhost": false,
		"node01": false, "corp.internal": false, "host.home.arpa": false, "10.0.0.1": false, "[10.0.0.1]": false,
		"svc.lan": false, "example.c": false,
	} {
		if got := IsPublicDomain(d); got != want {
			t.Errorf("%s: %v", d, got)
		}
	}
}

func TestPatterns(t *testing.T) {
	a := Address{"alerts", "Mail.Example.com"}
	if !Match(KindSubdomains, "example.com", a) || Match(KindDomain, "example.com", a) || !Match(KindDomain, "mail.example.com", a) {
		t.Fatal("domain matching")
	}
	if !Match(KindAddress, "alerts@mail.example.com", a) {
		t.Fatal("address matching")
	}
	if p, err := ValidatePattern(KindSubdomains, "*.Example.COM."); err != nil || p != "example.com" {
		t.Fatalf("normalize: %q %v", p, err)
	}
	if !DomainMatches("*.example.com", "a.example.com") || DomainMatches("*.example.com", "example.com") || !DomainMatches("example.com", "EXAMPLE.com") {
		t.Fatal("route matching")
	}
}

func TestHeaderEdit(t *testing.T) {
	msg := "From: root@node01.local\r\nSubject: =?utf-8?q?Pool_A_degraded?=\r\nX-Long: a\r\n b\r\nReceived: one\r\nReceived: two\r\n\r\nbody\r\n"
	r := bufio.NewReader(strings.NewReader(msg))
	h, err := ReadHeader(r)
	if err != nil {
		t.Fatal(err)
	}
	if h.Get("x-long") != "a b" || DecodeText(h.Get("Subject")) != "Pool A degraded" || h.Count("received") != 2 {
		t.Fatalf("parse: %q %q", h.Get("x-long"), h.Get("Subject"))
	}
	h.Set("From", FormatMailbox("Storage Array (DC1)", Address{"storage-alerts", "example.com"}))
	h.Prepend("Received", "from x by y")
	h.Del("X-Long")
	rest, _ := r.ReadString(0)
	out := string(h.Bytes()) + rest
	want := "Received: from x by y\r\nFrom: \"Storage Array (DC1)\" <storage-alerts@example.com>\r\nSubject: =?utf-8?q?Pool_A_degraded?=\r\nReceived: one\r\nReceived: two\r\n\r\nbody\r\n"
	if out != want {
		t.Fatalf("got\n%q\nwant\n%q", out, want)
	}
	name, addr, err := ParseMailbox(h.Get("From"))
	if err != nil || name != "Storage Array (DC1)" || addr.String() != "storage-alerts@example.com" {
		t.Fatalf("mailbox: %q %v %v", name, addr, err)
	}
}

func TestHeaderLimits(t *testing.T) {
	long := "X: " + strings.Repeat("a", 1000) + "\r\n\r\n"
	if _, err := ReadHeader(bufio.NewReaderSize(strings.NewReader(long), 4096)); err != ErrLineTooLong {
		t.Fatalf("long line: %v", err)
	}
	if _, err := ReadHeader(bufio.NewReader(strings.NewReader("no colon here\r\n\r\n"))); err != ErrMalformedHeader {
		t.Fatalf("malformed: %v", err)
	}
	h, err := ReadHeader(bufio.NewReader(strings.NewReader("Subject: only\r\n")))
	if err != nil || !h.Bodyless || h.Get("subject") != "only" {
		t.Fatalf("bodyless: %v %v", h, err)
	}
	if f := Fold("Subject: " + strings.Repeat("word ", 30)); !strings.Contains(f, "\r\n ") {
		t.Fatal("not folded")
	}
}
