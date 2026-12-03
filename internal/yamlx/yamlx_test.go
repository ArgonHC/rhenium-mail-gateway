package yamlx

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// toPlain converts a node tree to JSON-like values (scalars stay strings).
func toPlain(n *Node) any {
	switch n.Kind {
	case Scalar:
		return n.Value
	case Map:
		m := map[string]any{}
		for _, k := range n.Keys {
			m[k] = toPlain(n.Map[k])
		}
		return m
	case Seq:
		out := []any{}
		for _, it := range n.Items {
			out = append(out, toPlain(it))
		}
		return out
	}
	return nil
}

func TestParse(t *testing.T) {
	src := `---
# comment
a: plain value   # trailing comment
b: "double # not a comment \u00e4 \"q\""
c: 'single ''quoted'' # kept'
d:
  - one
  - "two"
  -
    nested: yes
e:
- x: 1
  y: 2
- z: [3, "4, 5", {k: v, 'q': "w"}]
f: {name: submission, address: "0.0.0.0:587", tls: starttls}
g:
h: ~
url: https://example.com:8443/path#frag
it: it's fine
empty_list: []
`
	n, err := Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(toPlain(n))
	want := `{"a":"plain value","b":"double # not a comment ä \"q\"","c":"single 'quoted' # kept","d":["one","two",{"nested":"yes"}],"e":[{"x":"1","y":"2"},{"z":["3","4, 5",{"k":"v","q":"w"}]}],"empty_list":[],"f":{"address":"0.0.0.0:587","name":"submission","tls":"starttls"},"g":null,"h":null,"it":"it's fine","url":"https://example.com:8443/path#frag"}`
	if string(got) != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestRejects(t *testing.T) {
	for name, src := range map[string]string{
		"tab":        "a:\n\tb: 1\n",
		"anchor":     "a: &x 1\n",
		"alias":      "a: *x\n",
		"tag":        "a: !!str 1\n",
		"block":      "a: |\n  text\n",
		"multiline":  "a: one\n  two\n",
		"duplicate":  "a: 1\na: 2\n",
		"documents":  "a: 1\n---\nb: 2\n",
		"unbalanced": "a: [1, 2\n",
		"quote":      "a: \"open\n",
		"badindent":  "a: 1\n  b: 2\n",
	} {
		if _, err := Parse([]byte(src)); err == nil {
			t.Errorf("%s: accepted %q", name, src)
		}
	}
}

type dur time.Duration

func (d *dur) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	*d = dur(v)
	return err
}

type cfg struct {
	Name    string            `yaml:"name"`
	Port    int               `yaml:"port"`
	On      bool              `yaml:"on"`
	Ratio   float64           `yaml:"ratio"`
	Wait    dur               `yaml:"wait"`
	Tags    []string          `yaml:"tags"`
	Labels  map[string]string `yaml:"labels"`
	Servers []struct {
		Addr string `yaml:"addr"`
	} `yaml:"servers"`
	Nested *struct {
		Deep string `yaml:"deep"`
	} `yaml:"nested"`
}

func TestDecode(t *testing.T) {
	var c cfg
	err := Unmarshal([]byte("name: relay\nport: 587\non: true\nratio: 0.5\nwait: 90s\ntags: [a, b]\nlabels: {env: prod}\nservers:\n  - addr: x:1\n  - addr: y:2\nnested:\n  deep: v\n"), &c)
	if err != nil {
		t.Fatal(err)
	}
	if c.Name != "relay" || c.Port != 587 || !c.On || c.Ratio != 0.5 || time.Duration(c.Wait) != 90*time.Second ||
		len(c.Tags) != 2 || c.Labels["env"] != "prod" || len(c.Servers) != 2 || c.Servers[1].Addr != "y:2" || c.Nested.Deep != "v" {
		t.Fatalf("decoded %+v", c)
	}
	for src, msg := range map[string]string{
		"nmae: x\n":              `line 1: unknown key "nmae" (did you mean "name"?)`,
		"port: many\n":           `line 1: "port" must be a whole number, not "many"`,
		"on: yes\n":              `line 1: "on" must be true or false, not "yes"`,
		"tags: a\n":              `line 1: "tags" must be a list`,
		"servers:\n  - adr: 1\n": `line 2: unknown key "servers[0].adr" (did you mean "addr"?)`,
	} {
		var c cfg
		err := Unmarshal([]byte(src), &c)
		if err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%q: got %v, want %q", src, err, msg)
		}
	}
}
