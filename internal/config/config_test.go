package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExampleConfigIsValid(t *testing.T) {
	c, err := Load(filepath.Join("..", "..", "deploy", "config", "rhenium.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Instance.Hostname != "relay-01.corp.example.com" || len(c.SMTP.Listeners) != 2 || c.SMTP.Listeners[1].TLS != "implicit" ||
		c.UpdateCheck.Interval.D() != 24*time.Hour || c.SMTP.AllowPlaintextExceptions {
		t.Fatalf("unexpected values: %+v", c)
	}
	if c.BaseURL() != "https://relay-01.corp.example.com:8443" || !c.PrivilegedPorts() {
		t.Fatalf("base url %s", c.BaseURL())
	}
}

func TestValidationErrors(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.yaml")
	os.WriteFile(p, []byte(`instance: {name: r, hostname: "bad host"}
smtp:
  listeners: [{name: a, address: "0.0.0.0:587", tls: none}]
  permitted_networks: [0.0.0.0/0, 10.0.0.1/8]
acme: {enabled: true, email: nope}
`), 0o600)
	_, err := Load(p)
	if err == nil {
		t.Fatal("invalid config accepted")
	}
	for _, want := range []string{"instance.hostname", "tls must be starttls or implicit", "from everywhere", "host bits", "acme.email", "acme.domains"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in:\n%v", want, err)
		}
	}
}

func TestDefaultsApplyWhenOmitted(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.yaml")
	os.WriteFile(p, []byte("instance: {name: r, hostname: relay.example.com}\n"), 0o600)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.SMTP.Listeners) != 2 || len(c.SMTP.PermittedNetworks) != 6 || c.HTTP.Address != "0.0.0.0:8443" {
		t.Fatalf("defaults missing: %+v", c.SMTP)
	}
}

func TestRuntimeJSON(t *testing.T) {
	r := DefaultRuntime()
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(r.Queue)
	if !strings.Contains(string(b), `"ttl":"2d"`) || !strings.Contains(string(b), `"backoff_initial":"1m"`) {
		t.Fatalf("encoding: %s", b)
	}
	var q Queue
	if err := json.Unmarshal([]byte(`{"ttl":"36h","dlq_retention":"14d"}`), &q); err != nil || q.TTL.D() != 36*time.Hour || q.DLQRetention.D() != 14*24*time.Hour {
		t.Fatalf("decode: %v %+v", err, q)
	}
	r.Protection.DupAction = "drop"
	if r.Validate() == nil {
		t.Fatal("invalid dup_action accepted")
	}
	for in, want := range map[time.Duration]string{90 * time.Second: "1m30s", 15 * time.Minute: "15m", 36 * time.Hour: "36h", 2 * time.Hour: "2h"} {
		if got := JD(in).String(); got != want {
			t.Errorf("%v -> %s, want %s", in, got, want)
		}
	}
}
