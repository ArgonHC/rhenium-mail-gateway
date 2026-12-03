package mailfmt

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"mime"
	"net/mail"
	"strings"
)

// Limits on the header block of accepted messages.
const (
	MaxHeaderBytes = 64 << 10
	MaxLineBytes   = 998
)

var (
	// ErrHeaderTooLarge is returned when the header block exceeds MaxHeaderBytes.
	ErrHeaderTooLarge = errors.New("message header exceeds 64 KiB")
	// ErrLineTooLong is returned for header lines longer than 998 octets.
	ErrLineTooLong = errors.New("message header line exceeds 998 octets")
	// ErrMalformedHeader is returned for lines that are neither fields nor continuations.
	ErrMalformedHeader = errors.New("malformed message header")
)

// Field is one header field as it appeared on the wire (name, colon, value,
// folded continuation lines and the final CRLF).
type Field struct {
	Name string
	Raw  []byte
}

// Value returns the unfolded field value with surrounding whitespace removed.
func (f Field) Value() string {
	_, v, _ := bytes.Cut(f.Raw, []byte(":"))
	s := strings.ReplaceAll(string(v), "\r\n", "")
	return strings.TrimSpace(s)
}

// Header is an ordered, editable header block.
type Header struct {
	Fields []Field
	// Bodyless is true when the message ended without the empty line that
	// separates header and body.
	Bodyless bool
}

// ReadHeader reads a header block terminated by an empty line. Lines must be
// CRLF-terminated (the SMTP layer has already rejected bare CR/LF).
func ReadHeader(r *bufio.Reader) (*Header, error) {
	h := &Header{}
	total := 0
	for {
		line, err := r.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			return nil, ErrLineTooLong
		}
		if err == io.EOF {
			if len(line) == 0 {
				h.Bodyless = true
				return h, nil
			}
			line = append(append([]byte(nil), line...), '\r', '\n')
			err = nil
			h.Bodyless = true
		}
		if err != nil {
			return nil, err
		}
		total += len(line)
		if total > MaxHeaderBytes {
			return nil, ErrHeaderTooLarge
		}
		if len(line) > MaxLineBytes+2 {
			return nil, ErrLineTooLong
		}
		if len(line) <= 2 && (string(line) == "\r\n" || string(line) == "\n") {
			return h, nil
		}
		if line[0] == ' ' || line[0] == '\t' {
			if len(h.Fields) == 0 {
				return nil, ErrMalformedHeader
			}
			f := &h.Fields[len(h.Fields)-1]
			f.Raw = append(f.Raw, line...)
			continue
		}
		colon := bytes.IndexByte(line, ':')
		if colon <= 0 || !validFieldName(line[:colon]) {
			return nil, ErrMalformedHeader
		}
		h.Fields = append(h.Fields, Field{Name: string(line[:colon]), Raw: append([]byte(nil), line...)})
		if h.Bodyless {
			return h, nil
		}
	}
}

func validFieldName(b []byte) bool {
	for _, c := range b {
		if c < 33 || c > 126 || c == ':' {
			return false
		}
	}
	return true
}

// Get returns the first value of name (case-insensitive) or "".
func (h *Header) Get(name string) string {
	for _, f := range h.Fields {
		if strings.EqualFold(f.Name, name) {
			return f.Value()
		}
	}
	return ""
}

// Values returns all values of name.
func (h *Header) Values(name string) []string {
	var out []string
	for _, f := range h.Fields {
		if strings.EqualFold(f.Name, name) {
			out = append(out, f.Value())
		}
	}
	return out
}

// Count returns the number of fields called name.
func (h *Header) Count(name string) int { return len(h.Values(name)) }

// Del removes all fields called name.
func (h *Header) Del(name string) {
	out := h.Fields[:0]
	for _, f := range h.Fields {
		if !strings.EqualFold(f.Name, name) {
			out = append(out, f)
		}
	}
	h.Fields = out
}

// NewField builds a correctly folded field. value must not contain CR or LF.
func NewField(name, value string) Field {
	value = strings.NewReplacer("\r", " ", "\n", " ").Replace(value)
	return Field{Name: name, Raw: []byte(Fold(name+": "+value) + "\r\n")}
}

// Fold wraps a header line at whitespace so that lines stay within 78
// characters where possible.
func Fold(line string) string {
	if len(line) <= 78 {
		return line
	}
	var b strings.Builder
	cur := 0
	words := strings.Split(line, " ")
	for i, w := range words {
		if i > 0 {
			if cur+1+len(w) > 78 && cur > 0 {
				b.WriteString("\r\n ")
				cur = 1
			} else {
				b.WriteByte(' ')
				cur++
			}
		}
		b.WriteString(w)
		cur += len(w)
	}
	return b.String()
}

// Set replaces the first field called name (keeping its position) and
// removes further occurrences; if absent, the field is appended.
func (h *Header) Set(name, value string) {
	nf := NewField(name, value)
	for i, f := range h.Fields {
		if strings.EqualFold(f.Name, name) {
			h.Fields[i] = nf
			rest := h.Fields[i+1:]
			out := h.Fields[:i+1]
			for _, g := range rest {
				if !strings.EqualFold(g.Name, name) {
					out = append(out, g)
				}
			}
			h.Fields = out
			return
		}
	}
	h.Fields = append(h.Fields, nf)
}

// Add appends a field.
func (h *Header) Add(name, value string) { h.Fields = append(h.Fields, NewField(name, value)) }

// Prepend inserts a field at the top (trace fields).
func (h *Header) Prepend(name, value string) {
	h.Fields = append([]Field{NewField(name, value)}, h.Fields...)
}

// PrependRaw inserts an already formatted field at the top.
func (h *Header) PrependRaw(f Field) { h.Fields = append([]Field{f}, h.Fields...) }

// WriteTo writes the header block including the separating empty line.
func (h *Header) WriteTo(w io.Writer) (int64, error) {
	var n int64
	for _, f := range h.Fields {
		m, err := w.Write(f.Raw)
		n += int64(m)
		if err != nil {
			return n, err
		}
	}
	m, err := io.WriteString(w, "\r\n")
	return n + int64(m), err
}

// Bytes returns the encoded header block.
func (h *Header) Bytes() []byte {
	var b bytes.Buffer
	h.WriteTo(&b)
	return b.Bytes()
}

var wordDecoder = mime.WordDecoder{CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
	return input, nil // best effort for display: pass non-UTF-8 charsets through
}}

// DecodeText decodes RFC 2047 encoded words for display.
func DecodeText(s string) string {
	d, err := wordDecoder.DecodeHeader(s)
	if err != nil {
		return s
	}
	return d
}

// ParseMailbox parses a From:-style mailbox, returning display name and
// address.
func ParseMailbox(v string) (string, Address, error) {
	p := mail.AddressParser{WordDecoder: &wordDecoder}
	a, err := p.Parse(v)
	if err != nil {
		return "", Address{}, err
	}
	addr, err := ParseAddress(a.Address)
	return a.Name, addr, err
}

// FormatMailbox renders a mailbox with an RFC 2047-encoded display name if
// needed.
func FormatMailbox(display string, addr Address) string {
	return (&mail.Address{Name: display, Address: addr.String()}).String()
}
