// Package mailfmt implements the RFC 5321 / RFC 5322 syntax Rhenium needs:
// envelope paths, addresses, domains, sender patterns and a header block
// that can be edited without disturbing the message body.
package mailfmt

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Address is a mailbox (local part and domain). The zero value is the null
// reverse-path "<>".
type Address struct {
	Local  string
	Domain string
}

// IsNull reports whether a is the null reverse-path.
func (a Address) IsNull() bool { return a.Local == "" && a.Domain == "" }

func (a Address) String() string {
	if a.IsNull() {
		return ""
	}
	return a.Local + "@" + a.Domain
}

// Lower returns the address with a lower-case domain (local parts are case
// sensitive in theory, so they are kept).
func (a Address) Lower() Address { return Address{a.Local, strings.ToLower(a.Domain)} }

// MaxPathLength is the RFC 5321 limit for an address (local@domain).
const MaxPathLength = 254

var (
	// ErrSyntax is returned for malformed addresses.
	ErrSyntax = errors.New("address syntax error")
)

// ParsePath parses the argument of MAIL FROM or RCPT TO: "<local@domain>",
// "<>" or (leniently) a bare address. Source routes are ignored as RFC 5321
// requires.
func ParsePath(s string) (Address, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "<") {
		end := strings.LastIndexByte(s, '>')
		if end < 0 {
			return Address{}, ErrSyntax
		}
		s = s[1:end]
	}
	if s == "" {
		return Address{}, nil
	}
	if strings.HasPrefix(s, "@") {
		_, rest, ok := strings.Cut(s, ":")
		if !ok {
			return Address{}, ErrSyntax
		}
		s = rest
	}
	return ParseAddress(s)
}

// ParseAddress validates an addr-spec (dot-atom or quoted local part, domain
// or address literal).
func ParseAddress(s string) (Address, error) {
	if len(s) > MaxPathLength {
		return Address{}, fmt.Errorf("%w: longer than %d characters", ErrSyntax, MaxPathLength)
	}
	at := strings.LastIndexByte(s, '@')
	if at <= 0 || at == len(s)-1 {
		return Address{}, ErrSyntax
	}
	local, domain := s[:at], s[at+1:]
	if len(local) > 64 || !validLocal(local) {
		return Address{}, fmt.Errorf("%w: invalid local part", ErrSyntax)
	}
	if !ValidDomain(domain) && !validLiteral(domain) {
		return Address{}, fmt.Errorf("%w: invalid domain %q", ErrSyntax, domain)
	}
	return Address{Local: local, Domain: domain}, nil
}

const atext = "!#$%&'*+-/=?^_`{|}~"

func validLocal(l string) bool {
	if strings.HasPrefix(l, `"`) {
		if len(l) < 2 || !strings.HasSuffix(l, `"`) {
			return false
		}
		q := l[1 : len(l)-1]
		for i := 0; i < len(q); i++ {
			c := q[i]
			if c == '\\' {
				i++
				if i >= len(q) || q[i] < 32 || q[i] > 126 {
					return false
				}
				continue
			}
			if c < 32 || c > 126 || c == '"' {
				return false
			}
		}
		return true
	}
	if l == "" || l[0] == '.' || l[len(l)-1] == '.' || strings.Contains(l, "..") {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		if c == '.' || isAlnum(c) || strings.IndexByte(atext, c) >= 0 {
			continue
		}
		return false
	}
	return true
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// ValidDomain checks LDH syntax: labels of 1–63 letters, digits and hyphens,
// not starting or ending with a hyphen, 253 characters at most. Underscores
// are accepted because DKIM selectors and some internal names use them.
func ValidDomain(d string) bool {
	d = strings.TrimSuffix(d, ".")
	if d == "" || len(d) > 253 {
		return false
	}
	for _, l := range strings.Split(d, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			if !isAlnum(l[i]) && l[i] != '-' && l[i] != '_' {
				return false
			}
		}
	}
	return true
}

func validLiteral(d string) bool {
	if !strings.HasPrefix(d, "[") || !strings.HasSuffix(d, "]") {
		return false
	}
	in := strings.TrimPrefix(d[1:len(d)-1], "IPv6:")
	_, err := netip.ParseAddr(in)
	return err == nil
}

// internalSuffixes are names that never resolve on the public internet.
var internalSuffixes = []string{".local", ".localdomain", ".lan", ".internal", ".intranet", ".corp", ".home", ".home.arpa", ".localhost", ".invalid", ".test", ".example", ".private"}

// IsPublicDomain reports whether d looks like a routable public FQDN: valid
// syntax, at least two labels, not an address literal, not a reserved or
// conventional internal suffix, and a top-level label that is not numeric.
func IsPublicDomain(d string) bool {
	d = strings.ToLower(strings.TrimSuffix(d, "."))
	if !ValidDomain(d) || !strings.Contains(d, ".") {
		return false
	}
	for _, s := range internalSuffixes {
		if strings.HasSuffix(d, s) || d == s[1:] {
			return false
		}
	}
	tld := d[strings.LastIndexByte(d, '.')+1:]
	for i := 0; i < len(tld); i++ {
		if tld[i] < '0' || tld[i] > '9' {
			return len(tld) >= 2
		}
	}
	return false
}

// Pattern kinds for allowed senders and recipients.
const (
	KindAddress    = "address"
	KindDomain     = "domain"
	KindSubdomains = "subdomains"
)

// ValidatePattern checks a sender/recipient pattern and returns its
// normalized form.
func ValidatePattern(kind, pattern string) (string, error) {
	p := strings.TrimSpace(pattern)
	switch kind {
	case KindAddress:
		a, err := ParseAddress(p)
		if err != nil {
			return "", errors.New("enter a valid e-mail address, for example alerts@example.com")
		}
		return a.Lower().String(), nil
	case KindDomain, KindSubdomains:
		p = strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(p, "."), "*."))
		if !ValidDomain(p) || !strings.Contains(p, ".") {
			return "", errors.New("enter a domain such as example.com")
		}
		return p, nil
	}
	return "", fmt.Errorf("unknown pattern kind %q", kind)
}

// Match reports whether addr matches the pattern. "domain" matches the
// domain exactly; "subdomains" matches the domain and all its subdomains.
func Match(kind, pattern string, addr Address) bool {
	d := strings.ToLower(strings.TrimSuffix(addr.Domain, "."))
	p := strings.ToLower(pattern)
	switch kind {
	case KindAddress:
		return strings.EqualFold(addr.String(), p)
	case KindDomain:
		return d == p
	case KindSubdomains:
		return d == p || strings.HasSuffix(d, "."+p)
	}
	return false
}

// DomainMatches implements route domain matching: "example.com" matches
// exactly, "*.example.com" matches subdomains only.
func DomainMatches(pattern, domain string) bool {
	p := strings.ToLower(strings.TrimSuffix(pattern, "."))
	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	if strings.HasPrefix(p, "*.") {
		return strings.HasSuffix(d, p[1:])
	}
	return d == p
}
