// Package rewrite processes the header block of accepted messages: sender
// rewriting for appliances with invalid senders, Message-ID and Date repair,
// trace fields and mail-loop detection. Bodies are never modified, so DKIM
// signatures added at delivery cover exactly what was accepted.
package rewrite

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/mailfmt"
)

// TraceHeader carries the instance ID for loop detection.
const TraceHeader = "X-Rhenium-Trace"

// MaxHops is the Received-header limit (RFC 5321 §6.3 suggests ≥ 100;
// internal relaying never needs more than a handful).
const MaxHops = 30

var (
	// ErrLoop is returned when a message has passed through this instance
	// before or has too many Received headers.
	ErrLoop = errors.New("routing loop detected")
	// ErrMultipleFrom is returned for messages with more than one From header.
	ErrMultipleFrom = errors.New("message has more than one From header")
)

// Rule is a rewrite rule for one address kind.
type Rule struct {
	Mode   string // off | invalid_only | always
	Target string // replacement address
}

// Envelope applies the envelope rule. allowed reports whether the client may
// use an address as sender.
func Envelope(r Rule, orig mailfmt.Address, allowed func(mailfmt.Address) bool) (mailfmt.Address, bool) {
	if r.Target == "" {
		return orig, false
	}
	t, err := mailfmt.ParseAddress(r.Target)
	if err != nil {
		return orig, false
	}
	switch r.Mode {
	case "always":
		return t, !strings.EqualFold(t.String(), orig.String())
	case "invalid_only":
		if orig.IsNull() || !mailfmt.IsPublicDomain(orig.Domain) || !allowed(orig) {
			return t, true
		}
	}
	return orig, false
}

// Options control header processing.
type Options struct {
	Hostname        string
	InstanceID      string
	ReceivedMode    string // full | minimal | none
	RemoteIP        string
	Helo            string
	TLSVersion      string
	TLSCipher       string
	Authed          bool
	QueueID         string
	Now             time.Time
	HeaderRule      Rule
	DisplayName     string
	PreserveReplyTo bool
}

// Result describes what was found and changed.
type Result struct {
	From          mailfmt.Address // effective From: address (zero if none)
	OriginalFrom  string          // original From: value
	FromRewritten bool
	Subject       string // decoded
	MessageID     string
	Added         []string
}

// Process edits h in place.
func Process(h *mailfmt.Header, o Options, allowed func(mailfmt.Address) bool) (Result, error) {
	var res Result
	if h.Count("Received") > MaxHops {
		return res, fmt.Errorf("%w (%d Received headers)", ErrLoop, h.Count("Received"))
	}
	for _, v := range h.Values(TraceHeader) {
		if strings.EqualFold(strings.TrimSpace(v), o.InstanceID) {
			return res, fmt.Errorf("%w (message already passed this gateway)", ErrLoop)
		}
	}
	// Internal markers are ours alone; Return-Path is added at final delivery.
	h.Del(TraceHeader)
	h.Del("Return-Path")

	froms := h.Values("From")
	if len(froms) > 1 && o.HeaderRule.Mode == "off" {
		return res, ErrMultipleFrom
	}
	var display string
	var fromAddr mailfmt.Address
	parsed := false
	if len(froms) >= 1 {
		res.OriginalFrom = froms[0]
		if d, a, err := mailfmt.ParseMailbox(froms[0]); err == nil {
			display, fromAddr, parsed = d, a, true
		}
	}
	rewrite := false
	switch o.HeaderRule.Mode {
	case "always":
		rewrite = true
	case "invalid_only":
		rewrite = len(froms) != 1 || !parsed || !mailfmt.IsPublicDomain(fromAddr.Domain) || !allowed(fromAddr)
	}
	if rewrite && o.HeaderRule.Target != "" {
		t, err := mailfmt.ParseAddress(o.HeaderRule.Target)
		if err == nil {
			name := o.DisplayName
			if name == "" {
				name = display
			}
			h.Set("From", mailfmt.FormatMailbox(name, t))
			h.Del("Sender")
			if o.PreserveReplyTo && parsed && mailfmt.IsPublicDomain(fromAddr.Domain) && h.Get("Reply-To") == "" &&
				!strings.EqualFold(fromAddr.String(), t.String()) {
				h.Add("Reply-To", fromAddr.String())
				res.Added = append(res.Added, "Reply-To")
			}
			res.From, res.FromRewritten = t, true
		}
	} else if parsed {
		res.From = fromAddr
	}

	mid := h.Get("Message-ID")
	if !validMessageID(mid) {
		mid = "<" + o.QueueID + "@" + o.Hostname + ">"
		h.Set("Message-ID", mid)
		res.Added = append(res.Added, "Message-ID")
	}
	res.MessageID = mid
	if h.Get("Date") == "" {
		h.Add("Date", o.Now.Format(time.RFC1123Z))
		res.Added = append(res.Added, "Date")
	}
	res.Subject = mailfmt.DecodeText(h.Get("Subject"))

	h.Prepend(TraceHeader, o.InstanceID)
	if rcv := received(o); rcv != "" {
		h.Prepend("Received", rcv)
	}
	return res, nil
}

func validMessageID(v string) bool {
	v = strings.TrimSpace(v)
	if !strings.HasPrefix(v, "<") || !strings.HasSuffix(v, ">") || strings.ContainsAny(v[1:len(v)-1], "<> \t") {
		return false
	}
	_, dom, ok := strings.Cut(v[1:len(v)-1], "@")
	return ok && mailfmt.IsPublicDomain(dom)
}

// received builds the trace field (RFC 5321 §4.4, RFC 3848 protocol types).
func received(o Options) string {
	proto := "ESMTP"
	if o.TLSVersion != "" {
		proto += "S"
	}
	if o.Authed {
		proto += "A"
	}
	date := o.Now.Format(time.RFC1123Z)
	switch o.ReceivedMode {
	case "full":
		helo := strings.Map(func(r rune) rune {
			if r < 33 || r > 126 || r == '(' || r == ')' || r == ';' {
				return -1
			}
			return r
		}, o.Helo)
		s := fmt.Sprintf("from %s ([%s]) by %s (Rhenium Mail Gateway) with %s id %s", helo, o.RemoteIP, o.Hostname, proto, o.QueueID)
		if o.TLSVersion != "" {
			s += fmt.Sprintf(" (version=%s cipher=%s)", o.TLSVersion, o.TLSCipher)
		}
		return s + "; " + date
	case "minimal":
		return fmt.Sprintf("by %s (Rhenium Mail Gateway) with %s id %s; %s", o.Hostname, proto, o.QueueID, date)
	}
	return ""
}
