// Package yamlx parses the subset of YAML 1.2 used by rhenium.yaml and
// decodes it into Go structs with strict key checking.
//
// Supported: block mappings and sequences (indentation with spaces), flow
// sequences "[a, b]" and flow mappings "{k: v}" on one line, plain,
// single-quoted and double-quoted scalars, comments, and a leading "---".
// Rejected with a clear error: tabs in indentation, anchors, aliases, tags,
// block scalars (| and >), multi-line plain scalars, duplicate keys and
// multiple documents. Configuration never needs these, and refusing them
// keeps the parser small and predictable.
package yamlx

import (
	"encoding"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Kind of a node.
type Kind int

// Node kinds.
const (
	Null Kind = iota
	Scalar
	Map
	Seq
)

// Node is a parsed YAML value.
type Node struct {
	Kind   Kind
	Line   int
	Value  string // Scalar
	Quoted bool   // Scalar was quoted (never null)
	Keys   []string
	Map    map[string]*Node
	Items  []*Node
}

// Error carries a line number.
type Error struct {
	Line int
	Msg  string
}

func (e *Error) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("line %d: %s", e.Line, e.Msg)
	}
	return e.Msg
}

func errf(line int, f string, a ...any) error { return &Error{Line: line, Msg: fmt.Sprintf(f, a...)} }

type line struct {
	no     int
	indent int
	text   string // without indentation and comment, right-trimmed
}

type parser struct {
	lines []line
	pos   int
}

// Parse parses a document.
func Parse(src []byte) (*Node, error) {
	if !utf8.Valid(src) {
		return nil, errf(0, "file is not valid UTF-8")
	}
	s := strings.TrimPrefix(string(src), "\ufeff")
	p := &parser{}
	docs := 0
	for i, raw := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		no := i + 1
		ind := 0
		for ind < len(raw) && raw[ind] == ' ' {
			ind++
		}
		rest := raw[ind:]
		if strings.HasPrefix(rest, "\t") {
			return nil, errf(no, "tabs are not allowed for indentation; use spaces")
		}
		text, err := stripComment(rest, no)
		if err != nil {
			return nil, err
		}
		text = strings.TrimRight(text, " \t")
		if text == "" {
			continue
		}
		if ind == 0 && (text == "---" || strings.HasPrefix(text, "--- ")) {
			docs++
			if docs > 1 || len(p.lines) > 0 {
				return nil, errf(no, "multiple documents are not supported")
			}
			continue
		}
		if ind == 0 && text == "..." {
			break
		}
		if ind == 0 && strings.HasPrefix(text, "%") {
			return nil, errf(no, "directives are not supported")
		}
		p.lines = append(p.lines, line{no: no, indent: ind, text: text})
	}
	if len(p.lines) == 0 {
		return &Node{Kind: Null}, nil
	}
	if p.lines[0].indent != 0 {
		return nil, errf(p.lines[0].no, "the document must start at column 1")
	}
	n, err := p.block(0)
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.lines) {
		return nil, errf(p.lines[p.pos].no, "unexpected indentation")
	}
	return n, nil
}

// stripComment removes a trailing comment outside quotes.
func stripComment(s string, no int) (string, error) {
	inS, inD := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inD:
			if c == '\\' {
				i++
			} else if c == '"' {
				inD = false
			}
		case inS:
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
				} else {
					inS = false
				}
			}
		case c == '"' && (i == 0 || startOfValue(s[:i])):
			inD = true
		case c == '\'' && (i == 0 || startOfValue(s[:i])):
			inS = true
		case c == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t'):
			return s[:i], nil
		}
	}
	if inS || inD {
		return "", errf(no, "unterminated quoted string")
	}
	return s, nil
}

// startOfValue reports whether a quote at this point opens a quoted scalar
// (after "- ", ": ", "[", "{", ",").
func startOfValue(prefix string) bool {
	t := strings.TrimRight(prefix, " ")
	if t == "" {
		return true
	}
	switch t[len(t)-1] {
	case ':', '-', '[', '{', ',':
		return len(t) < len(prefix) || t[len(t)-1] == '[' || t[len(t)-1] == '{' || t[len(t)-1] == ','
	}
	return false
}

func (p *parser) block(indent int) (*Node, error) {
	l := p.lines[p.pos]
	if l.text == "-" || strings.HasPrefix(l.text, "- ") {
		return p.seq(indent)
	}
	return p.mapping(indent)
}

func (p *parser) seq(indent int) (*Node, error) {
	n := &Node{Kind: Seq, Line: p.lines[p.pos].no}
	for p.pos < len(p.lines) {
		l := p.lines[p.pos]
		if l.indent < indent {
			break
		}
		if l.indent > indent {
			return nil, errf(l.no, "unexpected indentation")
		}
		if l.text != "-" && !strings.HasPrefix(l.text, "- ") {
			break // end of a compact sequence under a key
		}
		rest := strings.TrimLeft(strings.TrimPrefix(l.text, "-"), " ")
		if rest == "" {
			p.pos++
			if p.pos < len(p.lines) && p.lines[p.pos].indent > indent {
				item, err := p.block(p.lines[p.pos].indent)
				if err != nil {
					return nil, err
				}
				n.Items = append(n.Items, item)
			} else {
				n.Items = append(n.Items, &Node{Kind: Null, Line: l.no})
			}
			continue
		}
		col := indent + (len(l.text) - len(rest))
		if isMappingLine(rest) {
			// "- key: value": the item is a mapping whose keys align at col.
			p.lines[p.pos] = line{no: l.no, indent: col, text: rest}
			item, err := p.mapping(col)
			if err != nil {
				return nil, err
			}
			n.Items = append(n.Items, item)
			continue
		}
		item, err := scalarOrFlow(rest, l.no)
		if err != nil {
			return nil, err
		}
		p.pos++
		if p.pos < len(p.lines) && p.lines[p.pos].indent > indent {
			return nil, errf(p.lines[p.pos].no, "multi-line values are not supported")
		}
		n.Items = append(n.Items, item)
	}
	return n, nil
}

// isMappingLine reports whether text starts with "key:" (followed by space
// or end of line), with key plain or quoted.
func isMappingLine(text string) bool {
	_, _, ok, _ := splitKey(text)
	return ok
}

func splitKey(text string) (key, rest string, ok bool, err error) {
	if text == "" || text[0] == '[' || text[0] == '{' {
		return "", "", false, nil
	}
	if text[0] == '"' || text[0] == '\'' {
		end := quotedEnd(text)
		if end < 0 {
			return "", "", false, nil
		}
		after := text[end+1:]
		if after == ":" || strings.HasPrefix(after, ": ") {
			k, err := unquote(text[:end+1])
			return k, strings.TrimSpace(strings.TrimPrefix(after, ":")), true, err
		}
		return "", "", false, nil
	}
	for i := 0; i < len(text); i++ {
		if text[i] == ':' && (i == len(text)-1 || text[i+1] == ' ') {
			return strings.TrimSpace(text[:i]), strings.TrimSpace(text[i+1:]), true, nil
		}
	}
	return "", "", false, nil
}

func quotedEnd(s string) int {
	q := s[0]
	for i := 1; i < len(s); i++ {
		if q == '"' && s[i] == '\\' {
			i++
			continue
		}
		if s[i] == q {
			if q == '\'' && i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			return i
		}
	}
	return -1
}

func (p *parser) mapping(indent int) (*Node, error) {
	n := &Node{Kind: Map, Line: p.lines[p.pos].no, Map: map[string]*Node{}}
	for p.pos < len(p.lines) {
		l := p.lines[p.pos]
		if l.indent < indent {
			break
		}
		if l.indent > indent {
			return nil, errf(l.no, "unexpected indentation")
		}
		key, rest, ok, err := splitKey(l.text)
		if err != nil {
			return nil, errf(l.no, "%v", err)
		}
		if !ok {
			if l.text == "-" || strings.HasPrefix(l.text, "- ") {
				return nil, errf(l.no, "list item where a key was expected (check the indentation)")
			}
			return nil, errf(l.no, "expected \"key: value\"")
		}
		if key == "" {
			return nil, errf(l.no, "empty key")
		}
		if _, dup := n.Map[key]; dup {
			return nil, errf(l.no, "duplicate key %q", key)
		}
		p.pos++
		var v *Node
		if rest == "" {
			if p.pos < len(p.lines) && p.lines[p.pos].indent > indent {
				v, err = p.block(p.lines[p.pos].indent)
			} else if p.pos < len(p.lines) && p.lines[p.pos].indent == indent &&
				(p.lines[p.pos].text == "-" || strings.HasPrefix(p.lines[p.pos].text, "- ")) {
				v, err = p.seq(indent) // compact sequence under a key
			} else {
				v = &Node{Kind: Null, Line: l.no}
			}
		} else {
			v, err = scalarOrFlow(rest, l.no)
			if err == nil && p.pos < len(p.lines) && p.lines[p.pos].indent > indent {
				err = errf(p.lines[p.pos].no, "multi-line values are not supported (quote the value on one line)")
			}
		}
		if err != nil {
			return nil, err
		}
		n.Keys = append(n.Keys, key)
		n.Map[key] = v
	}
	return n, nil
}

func scalarOrFlow(s string, no int) (*Node, error) {
	if s[0] == '[' || s[0] == '{' {
		f := &flow{s: s, no: no}
		n, err := f.value()
		if err != nil {
			return nil, err
		}
		f.skip()
		if f.i != len(f.s) {
			return nil, errf(no, "unexpected characters after %c...%c", s[0], closing(s[0]))
		}
		return n, nil
	}
	return scalar(s, no)
}

func closing(c byte) byte {
	if c == '[' {
		return ']'
	}
	return '}'
}

func scalar(s string, no int) (*Node, error) {
	switch s[0] {
	case '"', '\'':
		end := quotedEnd(s)
		if end != len(s)-1 {
			return nil, errf(no, "unexpected characters after a quoted string")
		}
		v, err := unquote(s)
		if err != nil {
			return nil, errf(no, "%v", err)
		}
		return &Node{Kind: Scalar, Line: no, Value: v, Quoted: true}, nil
	case '&', '*':
		return nil, errf(no, "anchors and aliases are not supported")
	case '!':
		return nil, errf(no, "tags are not supported")
	case '|', '>':
		return nil, errf(no, "block scalars (| and >) are not supported; quote the value on one line")
	case '@', '`', '%':
		return nil, errf(no, "a value may not start with %q; quote it", s[0])
	}
	if s == "~" || s == "null" || s == "Null" || s == "NULL" {
		return &Node{Kind: Null, Line: no}, nil
	}
	return &Node{Kind: Scalar, Line: no, Value: s}, nil
}

func unquote(s string) (string, error) {
	if s[0] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'"), nil
	}
	body := s[1 : len(s)-1]
	var b strings.Builder
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		i++
		if i >= len(body) {
			return "", fmt.Errorf("invalid escape at end of string")
		}
		switch body[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case '0':
			b.WriteByte(0)
		case '"', '\\', '/', ' ':
			b.WriteByte(body[i])
		case 'u', 'U', 'x':
			n := map[byte]int{'x': 2, 'u': 4, 'U': 8}[body[i]]
			if i+n >= len(body) {
				return "", fmt.Errorf("invalid \\%c escape", body[i])
			}
			r, err := strconv.ParseUint(body[i+1:i+1+n], 16, 32)
			if err != nil {
				return "", fmt.Errorf("invalid \\%c escape", body[i])
			}
			b.WriteRune(rune(r))
			i += n
		default:
			return "", fmt.Errorf("unknown escape \\%c", body[i])
		}
	}
	return b.String(), nil
}

type flow struct {
	s  string
	i  int
	no int
}

func (f *flow) skip() {
	for f.i < len(f.s) && f.s[f.i] == ' ' {
		f.i++
	}
}

func (f *flow) value() (*Node, error) {
	f.skip()
	if f.i >= len(f.s) {
		return nil, errf(f.no, "unexpected end of line in flow collection")
	}
	switch f.s[f.i] {
	case '[':
		f.i++
		n := &Node{Kind: Seq, Line: f.no}
		for {
			f.skip()
			if f.i < len(f.s) && f.s[f.i] == ']' {
				f.i++
				return n, nil
			}
			v, err := f.value()
			if err != nil {
				return nil, err
			}
			n.Items = append(n.Items, v)
			if err := f.sep(']'); err != nil {
				return nil, err
			}
		}
	case '{':
		f.i++
		n := &Node{Kind: Map, Line: f.no, Map: map[string]*Node{}}
		for {
			f.skip()
			if f.i < len(f.s) && f.s[f.i] == '}' {
				f.i++
				return n, nil
			}
			k, err := f.atom(true)
			if err != nil {
				return nil, err
			}
			f.skip()
			if f.i >= len(f.s) || f.s[f.i] != ':' {
				return nil, errf(f.no, "expected ':' after key %q", k.Value)
			}
			f.i++
			v, err := f.value()
			if err != nil {
				return nil, err
			}
			if _, dup := n.Map[k.Value]; dup {
				return nil, errf(f.no, "duplicate key %q", k.Value)
			}
			n.Keys = append(n.Keys, k.Value)
			n.Map[k.Value] = v
			if err := f.sep('}'); err != nil {
				return nil, err
			}
		}
	}
	return f.atom(false)
}

func (f *flow) sep(end byte) error {
	f.skip()
	if f.i < len(f.s) && f.s[f.i] == ',' {
		f.i++
		return nil
	}
	if f.i < len(f.s) && f.s[f.i] == end {
		return nil
	}
	return errf(f.no, "expected ',' or '%c'", end)
}

func (f *flow) atom(key bool) (*Node, error) {
	f.skip()
	if f.i < len(f.s) && (f.s[f.i] == '"' || f.s[f.i] == '\'') {
		end := quotedEnd(f.s[f.i:])
		if end < 0 {
			return nil, errf(f.no, "unterminated quoted string")
		}
		v, err := unquote(f.s[f.i : f.i+end+1])
		if err != nil {
			return nil, errf(f.no, "%v", err)
		}
		f.i += end + 1
		return &Node{Kind: Scalar, Line: f.no, Value: v, Quoted: true}, nil
	}
	start := f.i
	for f.i < len(f.s) {
		c := f.s[f.i]
		if c == ',' || c == ']' || c == '}' || c == '[' || c == '{' {
			break
		}
		if key && c == ':' {
			break
		}
		if !key && c == ':' && f.i+1 < len(f.s) && f.s[f.i+1] == ' ' {
			return nil, errf(f.no, "nested mappings must use {...} inside flow collections")
		}
		f.i++
	}
	v := strings.TrimSpace(f.s[start:f.i])
	if v == "" {
		if key {
			return nil, errf(f.no, "empty key in flow mapping")
		}
		return &Node{Kind: Null, Line: f.no}, nil
	}
	return scalar(v, f.no)
}

// ---------------------------------------------------------------- decoding

// Unmarshal parses src and decodes it into v (a pointer to a struct).
// Unknown keys are errors.
func Unmarshal(src []byte, v any) error {
	n, err := Parse(src)
	if err != nil {
		return err
	}
	return Decode(n, v)
}

// Decode decodes a node into v.
func Decode(n *Node, v any) error {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return fmt.Errorf("yamlx: Decode needs a non-nil pointer")
	}
	return decode(n, rv.Elem(), "")
}

var textUnmarshaler = reflect.TypeOf((*encoding.TextUnmarshaler)(nil)).Elem()

func describe(path string) string {
	if path == "" {
		return "the document"
	}
	return "\"" + path + "\""
}

func decode(n *Node, v reflect.Value, path string) error {
	if n.Kind == Null {
		return nil
	}
	if v.CanAddr() && v.Addr().Type().Implements(textUnmarshaler) {
		if n.Kind != Scalar {
			return errf(n.Line, "%s must be a single value", describe(path))
		}
		if err := v.Addr().Interface().(encoding.TextUnmarshaler).UnmarshalText([]byte(n.Value)); err != nil {
			return errf(n.Line, "%s: %v", describe(path), err)
		}
		return nil
	}
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		return decode(n, v.Elem(), path)
	case reflect.Struct:
		if n.Kind != Map {
			return errf(n.Line, "%s must be a mapping of keys and values", describe(path))
		}
		fields := map[string]int{}
		t := v.Type()
		for i := 0; i < t.NumField(); i++ {
			tag := strings.Split(t.Field(i).Tag.Get("yaml"), ",")[0]
			if tag != "" && tag != "-" {
				fields[tag] = i
			}
		}
		for _, k := range n.Keys {
			idx, ok := fields[k]
			child := n.Map[k]
			p := k
			if path != "" {
				p = path + "." + k
			}
			if !ok {
				return errf(child.Line, "unknown key %q%s", p, suggest(k, fields))
			}
			if err := decode(child, v.Field(idx), p); err != nil {
				return err
			}
		}
		return nil
	case reflect.Slice:
		if n.Kind != Seq {
			return errf(n.Line, "%s must be a list", describe(path))
		}
		s := reflect.MakeSlice(v.Type(), len(n.Items), len(n.Items))
		for i, item := range n.Items {
			if err := decode(item, s.Index(i), fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
		v.Set(s)
		return nil
	case reflect.Map:
		if n.Kind != Map || v.Type().Key().Kind() != reflect.String {
			return errf(n.Line, "%s must be a mapping", describe(path))
		}
		m := reflect.MakeMap(v.Type())
		for _, k := range n.Keys {
			e := reflect.New(v.Type().Elem()).Elem()
			if err := decode(n.Map[k], e, path+"."+k); err != nil {
				return err
			}
			m.SetMapIndex(reflect.ValueOf(k).Convert(v.Type().Key()), e)
		}
		v.Set(m)
		return nil
	}
	if n.Kind != Scalar {
		return errf(n.Line, "%s must be a single value, not a list or mapping", describe(path))
	}
	s := n.Value
	switch v.Kind() {
	case reflect.String:
		v.SetString(s)
	case reflect.Bool:
		switch s {
		case "true", "True", "TRUE":
			v.SetBool(true)
		case "false", "False", "FALSE":
			v.SetBool(false)
		default:
			return errf(n.Line, "%s must be true or false, not %q", describe(path), s)
		}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		i, err := strconv.ParseInt(s, 10, v.Type().Bits())
		if err != nil {
			return errf(n.Line, "%s must be a whole number, not %q", describe(path), s)
		}
		v.SetInt(i)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		i, err := strconv.ParseUint(s, 10, v.Type().Bits())
		if err != nil {
			return errf(n.Line, "%s must be a positive whole number, not %q", describe(path), s)
		}
		v.SetUint(i)
	case reflect.Float32, reflect.Float64:
		f, err := strconv.ParseFloat(s, v.Type().Bits())
		if err != nil {
			return errf(n.Line, "%s must be a number, not %q", describe(path), s)
		}
		v.SetFloat(f)
	default:
		return errf(n.Line, "%s: unsupported type %s", describe(path), v.Type())
	}
	return nil
}

func suggest(k string, fields map[string]int) string {
	best, bestD := "", 3
	for f := range fields {
		if d := distance(k, f); d < bestD {
			best, bestD = f, d
		}
	}
	if best == "" {
		return ""
	}
	return fmt.Sprintf(" (did you mean %q?)", best)
}

func distance(a, b string) int {
	if a == b {
		return 0
	}
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			c := 1
			if a[i-1] == b[j-1] {
				c = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+c)
		}
		prev = cur
	}
	return prev[len(b)]
}
