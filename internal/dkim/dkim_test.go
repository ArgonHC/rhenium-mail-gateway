package dkim

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/mailfmt"
)

// RFC 8463 Appendix A: the Ed25519 example key and signed message.
const rfcSeed = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A="
const rfcPub = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="

var rfcMessage = strings.ReplaceAll(`DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;
 d=football.example.com; i=@football.example.com;
 q=dns/txt; s=brisbane; t=1528637909; h=from : to :
 subject : date : message-id : from : subject : date;
 bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;
 b=/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11BusFa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==
From: Joe SixPack <joe@football.example.com>
To: Suzie Q <suzie@shopping.example.net>
Subject: Is dinner ready?
Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)
Message-ID: <20030712040037.46341.5F8J@football.example.com>

Hi.

We lost the game.  Are you hungry yet?

Joe.
`, "\n", "\r\n")

func TestRFC8463Vector(t *testing.T) {
	seed, _ := base64.StdEncoding.DecodeString(rfcSeed)
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if base64.StdEncoding.EncodeToString(pub) != rfcPub {
		t.Fatal("test vector key mismatch")
	}
	lookup := func(sel, dom string) (string, error) { return rfcPub, nil }
	if err := Verify([]byte(rfcMessage), lookup); err != nil {
		t.Fatalf("RFC 8463 example does not verify: %v", err)
	}
	// Body hash of the example body.
	_, body, _ := strings.Cut(rfcMessage, "\r\n\r\n")
	bh, _ := BodyHash(strings.NewReader(body))
	if base64.StdEncoding.EncodeToString(bh) != "2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=" {
		t.Fatal("body hash differs from RFC 8463")
	}
	tampered := strings.Replace(rfcMessage, "Is dinner ready?", "Is dinner ready!", 1)
	if err := Verify([]byte(tampered), lookup); err == nil {
		t.Fatal("tampered message verified")
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	msg := "From: \"Storage Array\" <storage-alerts@example.com>\r\nTo: ops@example.com\r\nSubject:   Pool  A\r\n\tdegraded\r\nDate: Tue, 01 Dec 2026 21:35:58 +0000\r\nMessage-ID: <x@relay.example.com>\r\n\r\nLine with trailing space   \r\n\r\n\r\n"
	var keys []Key
	pubs := map[string]string{}
	for _, alg := range []string{Ed25519, RSA2048} {
		der, p, err := Generate(alg)
		if err != nil {
			t.Fatal(err)
		}
		signer, got, err := ParsePrivateKey(der)
		if err != nil || got != alg {
			t.Fatalf("parse %s: %v", alg, err)
		}
		sel := "rh-" + alg
		keys = append(keys, Key{Domain: "example.com", Selector: sel, Signer: signer, Alg: alg})
		pubs[sel] = p
	}
	br := bufio.NewReader(strings.NewReader(msg))
	h, err := mailfmt.ReadHeader(br)
	if err != nil {
		t.Fatal(err)
	}
	bh, _ := BodyHash(br)
	fields, err := Sign(h, bh, keys, time.Unix(1764624958, 0))
	if err != nil || len(fields) != 2 {
		t.Fatalf("sign: %v", err)
	}
	var out bytes.Buffer
	for _, f := range fields {
		for _, line := range strings.Split(strings.TrimSuffix(string(f.Raw), "\r\n"), "\r\n") {
			if len(line) > 78 {
				t.Errorf("signature line too long (%d): %q", len(line), line)
			}
		}
		out.Write(f.Raw)
	}
	out.WriteString(msg)
	lookup := func(sel, dom string) (string, error) {
		if p, ok := pubs[sel]; ok && dom == "example.com" {
			return p, nil
		}
		return "", errors.New("no key")
	}
	if err := Verify(out.Bytes(), lookup); err != nil {
		t.Fatalf("own signature does not verify: %v\n%s", err, out.String())
	}
	// An added From header must break the signature (oversigning).
	injected := strings.Replace(out.String(), "From: \"Storage", "From: ceo@example.com\r\nFrom: \"Storage", 1)
	if Verify([]byte(injected), lookup) == nil {
		t.Fatal("injected From header not detected")
	}
}

func TestDNSRecord(t *testing.T) {
	_, p, _ := Generate(RSA2048)
	r := DNSRecord("rh2026a", "example.com", RSA2048, p)
	if r.Name != "rh2026a._domainkey.example.com" || !strings.HasPrefix(r.Value, "v=DKIM1; k=rsa; p=MII") {
		t.Fatalf("record %+v", r)
	}
	if !strings.Contains(r.ZoneLine, "( \"") || strings.Count(r.ZoneLine, "\"") < 4 {
		t.Fatalf("RSA value not split: %s", r.ZoneLine)
	}
	e := DNSRecord("rh2026e", "example.com", Ed25519, rfcPub)
	if e.ZoneLine != `rh2026e._domainkey.example.com. 3600 IN TXT "v=DKIM1; k=ed25519; p=`+rfcPub+`"` {
		t.Fatalf("ed25519 record %s", e.ZoneLine)
	}
}
