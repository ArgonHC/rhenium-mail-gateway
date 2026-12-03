package rewrite

import (
	"bufio"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/mailfmt"
)

func hdr(t *testing.T, s string) *mailfmt.Header {
	h, err := mailfmt.ReadHeader(bufio.NewReader(strings.NewReader(s)))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

var allowExample = func(a mailfmt.Address) bool { return strings.EqualFold(a.Domain, "example.com") }

func opts(mode string) Options {
	return Options{Hostname: "relay-01.example.com", InstanceID: "inst-1", ReceivedMode: "minimal", RemoteIP: "10.20.0.5", Helo: "node01",
		TLSVersion: "TLS 1.3", Authed: true, QueueID: "01JF3W2Q8Z4B6N0C9D5E7F1G2H", Now: time.Date(2026, 12, 1, 21, 0, 0, 0, time.UTC),
		HeaderRule: Rule{Mode: mode, Target: "storage-alerts@example.com"}, DisplayName: "Storage Array (DC1)", PreserveReplyTo: true}
}

func TestEnvelope(t *testing.T) {
	r := Rule{Mode: "invalid_only", Target: "storage-alerts@example.com"}
	a, rw := Envelope(r, mailfmt.Address{Local: "root", Domain: "node01.local"}, allowExample)
	if !rw || a.String() != "storage-alerts@example.com" {
		t.Fatal("invalid sender not rewritten")
	}
	a, rw = Envelope(r, mailfmt.Address{Local: "ops", Domain: "example.com"}, allowExample)
	if rw || a.String() != "ops@example.com" {
		t.Fatal("valid sender rewritten")
	}
	if a, rw = Envelope(r, mailfmt.Address{}, allowExample); !rw || a.IsNull() {
		t.Fatal("null sender not rewritten")
	}
	if _, rw = Envelope(Rule{Mode: "off", Target: "x@example.com"}, mailfmt.Address{Local: "root", Domain: "localhost"}, allowExample); rw {
		t.Fatal("off rewrote")
	}
}

func TestHeaderRewrite(t *testing.T) {
	h := hdr(t, "From: root <root@node01.local>\r\nSender: root@node01.local\r\nSubject: =?utf-8?q?Pool_A?=\r\nX-Rhenium-Trace: forged\r\nReturn-Path: <x@y>\r\n\r\n")
	res, err := Process(h, opts("invalid_only"), allowExample)
	if err != nil {
		t.Fatal(err)
	}
	if !res.FromRewritten || h.Get("From") != `"Storage Array (DC1)" <storage-alerts@example.com>` || h.Get("Sender") != "" {
		t.Fatalf("from: %q", h.Get("From"))
	}
	if h.Get("Reply-To") != "" {
		t.Fatal("internal address copied to Reply-To")
	}
	if res.Subject != "Pool A" || !strings.HasPrefix(res.MessageID, "<01JF3W2Q8Z4B6N0C9D5E7F1G2H@relay-01.example.com>") || h.Get("Date") == "" {
		t.Fatalf("repairs: %+v", res)
	}
	if h.Get(TraceHeader) != "inst-1" || h.Count(TraceHeader) != 1 || h.Get("Return-Path") != "" {
		t.Fatal("trace header")
	}
	if rcv := h.Fields[0].Value(); !strings.HasPrefix(rcv, "by relay-01.example.com (Rhenium Mail Gateway) with ESMTPSA id 01JF3W2Q8Z4B6N0C9D5E7F1G2H;") || strings.Contains(rcv, "10.20.0.5") {
		t.Fatalf("received (minimal): %q", rcv)
	}
}

func TestKeepValidFromAndReplyTo(t *testing.T) {
	h := hdr(t, "From: Ops <ops@example.com>\r\nMessage-ID: <abc@mail.example.com>\r\nDate: Tue, 1 Dec 2026 10:00:00 +0000\r\n\r\n")
	res, _ := Process(h, opts("invalid_only"), allowExample)
	if res.FromRewritten || res.From.String() != "ops@example.com" || res.MessageID != "<abc@mail.example.com>" {
		t.Fatalf("%+v", res)
	}
	h = hdr(t, "From: Partner <alerts@partner.example.com>\r\n\r\n")
	res, _ = Process(h, opts("always"), allowExample)
	if h.Get("Reply-To") != "alerts@partner.example.com" || res.From.String() != "storage-alerts@example.com" {
		t.Fatalf("always+reply-to: %q", h.Get("Reply-To"))
	}
}

func TestLoops(t *testing.T) {
	h := hdr(t, "X-Rhenium-Trace: inst-1\r\nFrom: a@example.com\r\n\r\n")
	if _, err := Process(h, opts("off"), allowExample); !errors.Is(err, ErrLoop) {
		t.Fatalf("own trace: %v", err)
	}
	h = hdr(t, strings.Repeat("Received: x\r\n", 31)+"\r\n")
	if _, err := Process(h, opts("off"), allowExample); !errors.Is(err, ErrLoop) {
		t.Fatalf("hops: %v", err)
	}
	h = hdr(t, "From: a@example.com\r\nFrom: b@example.com\r\n\r\n")
	if _, err := Process(h, opts("off"), allowExample); !errors.Is(err, ErrMultipleFrom) {
		t.Fatalf("multiple from: %v", err)
	}
}
