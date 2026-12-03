// Package dkim signs messages with DKIM (RFC 6376) using RSA-SHA256 or
// Ed25519-SHA256 (RFC 8463), relaxed/relaxed canonicalization, and renders
// the DNS TXT records for the public keys. A verifier is included for
// self-checks and tests.
package dkim

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/mailfmt"
)

// Algorithms.
const (
	RSA2048 = "rsa-2048"
	Ed25519 = "ed25519"
)

// Generate creates a key pair. It returns the private key as PKCS#8 DER and
// the public key value for the DNS p= tag.
func Generate(alg string) (pkcs8 []byte, p string, err error) {
	var priv crypto.Signer
	switch alg {
	case RSA2048:
		priv, err = rsa.GenerateKey(rand.Reader, 2048)
	case Ed25519:
		_, priv, err = ed25519.GenerateKey(rand.Reader)
	default:
		return nil, "", fmt.Errorf("unsupported DKIM algorithm %q", alg)
	}
	if err != nil {
		return nil, "", err
	}
	pkcs8, err = x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, "", err
	}
	p, err = PublicValue(priv.Public())
	return pkcs8, p, err
}

// ParsePrivateKey parses PKCS#8 DER or a PEM block (PKCS#8 or PKCS#1 RSA)
// and returns the key with its algorithm.
func ParsePrivateKey(der []byte) (crypto.Signer, string, error) {
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		if rk, err2 := x509.ParsePKCS1PrivateKey(der); err2 == nil {
			k = rk
		} else {
			return nil, "", errors.New("the key is not a PKCS#8 or PKCS#1 private key")
		}
	}
	switch v := k.(type) {
	case *rsa.PrivateKey:
		if v.N.BitLen() < 2048 {
			return nil, "", fmt.Errorf("RSA keys must have at least 2048 bits (this one has %d)", v.N.BitLen())
		}
		return v, RSA2048, nil
	case ed25519.PrivateKey:
		return v, Ed25519, nil
	}
	return nil, "", errors.New("only RSA and Ed25519 keys are supported")
}

// PublicValue returns the base64 value of the p= tag: SubjectPublicKeyInfo
// for RSA, the raw 32-byte key for Ed25519 (RFC 8463 §4).
func PublicValue(pub crypto.PublicKey) (string, error) {
	switch k := pub.(type) {
	case ed25519.PublicKey:
		return base64.StdEncoding.EncodeToString(k), nil
	case *rsa.PublicKey:
		der, err := x509.MarshalPKIXPublicKey(k)
		if err != nil {
			return "", err
		}
		return base64.StdEncoding.EncodeToString(der), nil
	}
	return "", errors.New("unsupported public key type")
}

// Record is a DNS TXT record for a DKIM key.
type Record struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Value    string `json:"value"`
	ZoneLine string `json:"zone_line"`
}

// DNSRecord renders the TXT record. Long values are split into strings of
// at most 255 characters in the zone-file form.
func DNSRecord(selector, domain, alg, p string) Record {
	k := "rsa"
	if alg == Ed25519 {
		k = "ed25519"
	}
	name := selector + "._domainkey." + strings.TrimSuffix(domain, ".")
	value := "v=DKIM1; k=" + k + "; p=" + p
	var parts []string
	for s := value; len(s) > 0; {
		n := min(255, len(s))
		parts = append(parts, `"`+s[:n]+`"`)
		s = s[n:]
	}
	zone := name + ". 3600 IN TXT " + strings.Join(parts, " ")
	if len(parts) > 1 {
		zone = name + ". 3600 IN TXT ( " + strings.Join(parts, " ") + " )"
	}
	return Record{Name: name, Type: "TXT", Value: value, ZoneLine: zone}
}

// SignedHeaders are signed when present; From is additionally oversigned
// so that a second From header cannot be added without breaking the
// signature.
var SignedHeaders = []string{"from", "reply-to", "subject", "date", "message-id", "to", "cc", "mime-version", "content-type", "content-transfer-encoding", "in-reply-to", "references"}

// Key is a signing key for a domain.
type Key struct {
	Domain   string
	Selector string
	Signer   crypto.Signer
	Alg      string // RSA2048 or Ed25519
}

func (k Key) aTag() string {
	if k.Alg == Ed25519 {
		return "ed25519-sha256"
	}
	return "rsa-sha256"
}

// BodyHash computes the relaxed body hash.
func BodyHash(body io.Reader) ([]byte, error) {
	h := sha256.New()
	if err := canonBody(body, h); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

// Sign returns one DKIM-Signature field per key for the message with header
// h and the given body hash (from BodyHash).
func Sign(h *mailfmt.Header, bodyHash []byte, keys []Key, now time.Time) ([]mailfmt.Field, error) {
	var names []string
	var signed []mailfmt.Field
	for _, n := range SignedHeaders {
		// instances from the bottom up (RFC 6376 §5.4.2)
		for i := len(h.Fields) - 1; i >= 0; i-- {
			if strings.EqualFold(h.Fields[i].Name, n) {
				names = append(names, n)
				signed = append(signed, h.Fields[i])
			}
		}
	}
	names = append(names, "from")
	var out []mailfmt.Field
	for _, k := range keys {
		tags := []string{"v=1", "a=" + k.aTag(), "c=relaxed/relaxed", "d=" + k.Domain, "s=" + k.Selector,
			"t=" + strconv.FormatInt(now.Unix(), 10), "h=" + strings.Join(names, ":"), "bh=" + base64.StdEncoding.EncodeToString(bodyHash)}
		head, col := foldTags(tags)
		sig, err := signData(k, signed, head)
		if err != nil {
			return nil, err
		}
		out = append(out, mailfmt.Field{Name: "DKIM-Signature", Raw: []byte(head + foldValue(sig, col) + "\r\n")})
	}
	return out, nil
}

// signData signs the canonical signed headers followed by the canonical
// DKIM-Signature field with an empty b= value (exactly as emitted).
func signData(k Key, signed []mailfmt.Field, head string) (string, error) {
	var buf bytes.Buffer
	for _, f := range signed {
		buf.WriteString(canonHeader(f.Raw))
	}
	buf.WriteString(strings.TrimSuffix(canonHeader([]byte(head+"\r\n")), "\r\n"))
	digest := sha256.Sum256(buf.Bytes())
	var sig []byte
	var err error
	if k.Alg == Ed25519 {
		sig, err = k.Signer.Sign(rand.Reader, digest[:], crypto.Hash(0))
	} else {
		sig, err = k.Signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	}
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// foldTags renders "DKIM-Signature: t1; t2; ...; b=" folded at 76 columns
// between tags, and returns it with the current column.
func foldTags(tags []string) (string, int) {
	var b strings.Builder
	b.WriteString("DKIM-Signature:")
	col := b.Len()
	for _, t := range append(tags, "b=") {
		if t != "b=" {
			t += ";"
		}
		if col+1+len(t) > 76 && col > 1 {
			b.WriteString("\r\n")
			col = 0
		}
		b.WriteString(" " + t)
		col += 1 + len(t)
	}
	return b.String(), col
}

// foldValue continues a base64 value from column col, folding at 76.
func foldValue(v string, col int) string {
	var b strings.Builder
	for len(v) > 0 {
		room := 76 - col
		if room < 8 {
			b.WriteString("\r\n ")
			col, room = 1, 75
		}
		n := min(room, len(v))
		b.WriteString(v[:n])
		col += n
		v = v[n:]
	}
	return b.String()
}

// canonHeader applies relaxed header canonicalization to a raw field.
func canonHeader(raw []byte) string {
	name, value, _ := bytes.Cut(raw, []byte(":"))
	v := strings.ReplaceAll(string(value), "\r\n", "")
	v = collapseWSP(v)
	v = strings.TrimSpace(v)
	return strings.ToLower(strings.TrimRight(string(name), " \t")) + ":" + v + "\r\n"
}

func collapseWSP(s string) string {
	var b strings.Builder
	sp := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '\t' {
			sp = true
			continue
		}
		if sp {
			b.WriteByte(' ')
			sp = false
		}
		b.WriteByte(c)
	}
	if sp {
		b.WriteByte(' ')
	}
	return b.String()
}

// canonBody writes the relaxed canonical body to w.
func canonBody(r io.Reader, w io.Writer) error {
	br := bufio.NewReaderSize(r, 32*1024)
	empty := 0 // pending empty lines
	for {
		line, err := br.ReadString('\n')
		if len(line) > 0 {
			l := strings.TrimRight(line, "\r\n")
			l = strings.TrimRight(collapseWSP(l), " ")
			if l == "" {
				empty++
			} else {
				for ; empty > 0; empty-- {
					io.WriteString(w, "\r\n")
				}
				io.WriteString(w, l+"\r\n")
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------- verification

// LookupFunc returns the p= value for a selector and domain.
type LookupFunc func(selector, domain string) (string, error)

// Verify checks every DKIM-Signature of a message; it returns nil if all
// verify and at least one exists.
func Verify(msg []byte, lookup LookupFunc) error {
	br := bufio.NewReader(bytes.NewReader(msg))
	h, err := mailfmt.ReadHeader(br)
	if err != nil {
		return err
	}
	bh, err := BodyHash(br)
	if err != nil {
		return err
	}
	n := 0
	for _, f := range h.Fields {
		if !strings.EqualFold(f.Name, "DKIM-Signature") {
			continue
		}
		n++
		if err := verifyOne(h, f, bh, lookup); err != nil {
			return err
		}
	}
	if n == 0 {
		return errors.New("no DKIM-Signature")
	}
	return nil
}

func verifyOne(h *mailfmt.Header, sigField mailfmt.Field, bodyHash []byte, lookup LookupFunc) error {
	tags := map[string]string{}
	for _, t := range strings.Split(sigField.Value(), ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(t), "=")
		if ok {
			tags[k] = strings.Map(func(r rune) rune {
				if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
					return -1
				}
				return r
			}, v)
		}
	}
	if tags["c"] != "relaxed/relaxed" {
		return errors.New("verifier supports relaxed/relaxed only")
	}
	if tags["bh"] != base64.StdEncoding.EncodeToString(bodyHash) {
		return errors.New("body hash mismatch")
	}
	// headers, bottom-up per name
	used := map[string]int{}
	var buf bytes.Buffer
	for _, name := range strings.Split(tags["h"], ":") {
		name = strings.ToLower(strings.TrimSpace(name))
		seen := 0
		for i := len(h.Fields) - 1; i >= 0; i-- {
			if strings.EqualFold(h.Fields[i].Name, name) {
				if seen == used[name] {
					buf.WriteString(canonHeader(h.Fields[i].Raw))
					break
				}
				seen++
			}
		}
		used[name]++
	}
	// the signature field with an empty b=
	raw := string(sigField.Raw)
	bi := indexTag(raw, "b")
	if bi < 0 {
		return errors.New("no b= tag")
	}
	end := strings.IndexByte(raw[bi:], ';')
	stripped := raw[:bi+2]
	if end >= 0 {
		stripped += raw[bi+end:]
	} else {
		stripped += "\r\n"
	}
	buf.WriteString(strings.TrimSuffix(canonHeader([]byte(stripped)), "\r\n"))
	digest := sha256.Sum256(buf.Bytes())
	sig, err := base64.StdEncoding.DecodeString(tags["b"])
	if err != nil {
		return err
	}
	p, err := lookup(tags["s"], tags["d"])
	if err != nil {
		return err
	}
	pub, err := base64.StdEncoding.DecodeString(p)
	if err != nil {
		return err
	}
	switch tags["a"] {
	case "ed25519-sha256":
		if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, digest[:], sig) {
			return errors.New("ed25519 signature invalid")
		}
	case "rsa-sha256":
		k, err := x509.ParsePKIXPublicKey(pub)
		if err != nil {
			k2, err2 := x509.ParsePKCS1PublicKey(pub)
			if err2 != nil {
				return err
			}
			k = k2
		}
		rk, ok := k.(*rsa.PublicKey)
		if !ok {
			return errors.New("not an RSA key")
		}
		if err := rsa.VerifyPKCS1v15(rk, crypto.SHA256, digest[:], sig); err != nil {
			return errors.New("rsa signature invalid")
		}
	default:
		return fmt.Errorf("unsupported algorithm %q", tags["a"])
	}
	return nil
}

// indexTag finds "name=" as a tag (start of value or after ';').
func indexTag(s, name string) int {
	_, v, ok := strings.Cut(s, ":")
	if !ok {
		return -1
	}
	off := len(s) - len(v)
	for i := 0; i < len(v); {
		j := i
		for j < len(v) && (v[j] == ' ' || v[j] == '\t' || v[j] == '\r' || v[j] == '\n') {
			j++
		}
		if strings.HasPrefix(v[j:], name+"=") {
			return off + j
		}
		k := strings.IndexByte(v[j:], ';')
		if k < 0 {
			return -1
		}
		i = j + k + 1
	}
	return -1
}
