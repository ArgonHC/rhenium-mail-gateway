package web

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/app"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/auth"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/config"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/vault"
	webui "github.com/ArgonHC/rhenium-mail-gateway/web"
)

const adminPW = "Graphite-Harbor-47-Lantern"

type client struct {
	t    *testing.T
	base string
	hc   *http.Client
	csrf string
	tok  string
}

func (c *client) do(method, path string, body any, hdr ...string) (int, map[string]any, http.Header) {
	c.t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.base+path, r)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.csrf != "" && method != "GET" {
		req.Header.Set("X-CSRF-Token", c.csrf)
		req.Header.Set("Origin", c.base)
	}
	if c.tok != "" {
		req.Header.Set("Authorization", "Bearer "+c.tok)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if len(raw) > 0 && strings.Contains(resp.Header.Get("Content-Type"), "json") {
		if err := json.Unmarshal(raw, &out); err != nil {
			c.t.Fatalf("%s %s: invalid JSON %q", method, path, raw)
		}
	} else {
		out = map[string]any{"_raw": string(raw)}
	}
	return resp.StatusCode, out, resp.Header
}

func (c *client) want(status int, method, path string, body any, hdr ...string) map[string]any {
	c.t.Helper()
	got, out, _ := c.do(method, path, body, hdr...)
	if got != status {
		c.t.Fatalf("%s %s: status %d, want %d: %v", method, path, got, status, out)
	}
	return out
}

func newServer(t *testing.T) (*app.App, *httptest.Server) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Instance.Name, cfg.Instance.Hostname = "relay-01", "relay-01.corp.example.com"
	cfg.Paths.DataDir, cfg.Paths.LogDir, cfg.Paths.MasterKey = dir, dir, dir+"/master.key"
	enc, _ := vault.Generate()
	key, _ := vault.Parse(enc)
	a, err := app.Open(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), app.Options{MasterKey: key})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	s, err := New(a, webui.FS())
	if err != nil {
		t.Fatal(err)
	}
	s.ready = func() bool { return true }
	srv := httptest.NewTLSServer(s.Handler())
	t.Cleanup(srv.Close)
	return a, srv
}

func TestAPI(t *testing.T) {
	a, srv := newServer(t)
	jar, _ := cookiejar.New(nil)
	hc := srv.Client()
	hc.Jar = jar
	c := &client{t: t, base: srv.URL, hc: hc}
	ctx := context.Background()

	// security headers and the UI shell
	code, out, h := c.do("GET", "/", nil)
	if code != 200 || !strings.Contains(out["_raw"].(string), "/js/main.js") || !strings.Contains(h.Get("Content-Security-Policy"), "script-src 'self'") ||
		h.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("UI shell: %d %v", code, h)
	}
	c.want(404, "GET", "/api/v1/does-not-exist", nil)

	// onboarding
	if out := c.want(200, "GET", "/api/v1/setup", nil); out["required"] != true {
		t.Fatal("setup not required")
	}
	c.want(422, "POST", "/api/v1/setup", map[string]string{"setup_token": "AAAAAA-BBBBBB-CCCCCC-DDDDDD", "username": "admin", "password": adminPW})
	tok, err := a.Auth.IssueSetupToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	weak := c.want(422, "POST", "/api/v1/setup", map[string]string{"setup_token": tok, "username": "admin", "password": "short"})
	if errs := weak["errors"].([]any); errs[0].(map[string]any)["field"] != "password" {
		t.Fatalf("weak password: %v", weak)
	}
	sess := c.want(200, "POST", "/api/v1/setup", map[string]string{"setup_token": tok, "username": "admin", "password": adminPW})
	c.csrf = sess["csrf_token"].(string)
	if sess["mfa_enrollment_required"] != true {
		t.Fatal("MFA enrollment not required")
	}
	if out := c.want(403, "GET", "/api/v1/clients", nil); !strings.HasSuffix(out["type"].(string), "action-required") {
		t.Fatalf("enrollment not enforced: %v", out)
	}
	// CSRF and Origin are enforced on session requests
	csrf := c.csrf
	c.csrf = ""
	c.want(403, "POST", "/api/v1/auth/totp/enroll", map[string]any{})
	c.csrf = csrf
	c.want(403, "POST", "/api/v1/auth/totp/enroll", map[string]any{}, "Origin", "https://attacker.example.net")
	en := c.want(200, "POST", "/api/v1/auth/totp/enroll", map[string]any{})
	secret := en["secret"].(string)
	if !strings.HasPrefix(en["qr_svg"].(string), "<svg") {
		t.Fatal("no QR code")
	}
	now := time.Now()
	code0, _ := auth.TOTPCode(secret, now.Unix()/30)
	c.want(422, "POST", "/api/v1/auth/totp/confirm", map[string]string{"code": "000000"})
	rec := c.want(200, "POST", "/api/v1/auth/totp/confirm", map[string]string{"code": code0})["recovery_codes"].([]any)
	if len(rec) != 10 {
		t.Fatal("recovery codes")
	}

	// configuration
	up := c.want(201, "POST", "/api/v1/upstreams", map[string]any{"name": "Primary Smart Host", "host": "smtp.example.com", "port": 587,
		"auth_mechanism": "plain", "auth_username": "relay", "auth_password": "upstream-secret-value"})
	if up["password_configured"] != true || up["auth_password"] != nil {
		t.Fatalf("upstream: %v", up)
	}
	c.want(422, "POST", "/api/v1/upstreams", map[string]any{"name": "Clear", "host": "smtp.example.com", "port": 25, "tls_mode": "none",
		"auth_mechanism": "plain", "auth_username": "relay", "auth_password": "x"})
	c.want(201, "POST", "/api/v1/routes", map[string]any{"name": "Default", "match_type": "default", "targets": []any{up["id"]}})
	c.want(409, "POST", "/api/v1/routes", map[string]any{"name": "Second default", "match_type": "default", "targets": []any{up["id"]}})
	noSender := c.want(422, "POST", "/api/v1/clients", map[string]any{"name": "Monitoring Engine", "auth_mode": "credentials", "smtp_username": "monitoring"})
	if !strings.Contains(fmtJSON(noSender), "allowed_senders") {
		t.Fatalf("sender requirement: %v", noSender)
	}
	cl := c.want(201, "POST", "/api/v1/clients", map[string]any{"name": "Monitoring Engine", "auth_mode": "credentials", "smtp_username": "monitoring",
		"allowed_senders": []any{map[string]string{"kind": "address", "pattern": "monitoring@example.com"}}, "limits": map[string]any{"per_minute": 30}})
	if len(cl["generated_password"].(string)) != 32 || cl["password_configured"] != true {
		t.Fatalf("client: %v", cl)
	}
	id := int(cl["id"].(float64))
	path := "/api/v1/clients/" + itoa(id)
	c.want(412, "PATCH", path, map[string]any{"description": "x"}, "If-Match", `"2000-01-01T00:00:00.000Z"`)
	upd := c.want(200, "PATCH", path, map[string]any{"limits": map[string]any{"per_minute": nil}, "description": "Infrastructure monitoring"}, "If-Match", `"`+cl["updated_at"].(string)+`"`)
	if upd["limits"].(map[string]any)["per_minute"] != nil || upd["effective_limits"].(map[string]any)["per_minute"].(float64) != 60 {
		t.Fatalf("merge patch: %v", upd["limits"])
	}
	c.want(400, "PATCH", path, map[string]any{"no_such_field": 1})
	if a.Snapshot().ByUsername("monitoring") == nil {
		t.Fatal("snapshot not reloaded")
	}

	// step-up and API tokens
	if out := c.want(403, "POST", "/api/v1/tokens", map[string]any{"name": "Prometheus", "scopes": []string{"metrics:read"}}); !strings.HasSuffix(out["type"].(string), "step-up-required") {
		t.Fatalf("step-up: %v", out)
	}
	c.want(401, "POST", "/api/v1/auth/step-up", map[string]string{"password": adminPW, "code": code0}) // TOTP step already used
	c.want(200, "POST", "/api/v1/auth/step-up", map[string]string{"password": adminPW, "code": rec[0].(string)})
	tk := c.want(201, "POST", "/api/v1/tokens", map[string]any{"name": "Prometheus", "scopes": []string{"metrics:read"}})
	bearer := tk["token"].(string)

	m := &client{t: t, base: srv.URL, hc: &http.Client{Transport: hc.Transport}}
	if code, _, h := m.do("GET", "/metrics", nil); code != 401 || h.Get("WWW-Authenticate") == "" {
		t.Fatalf("metrics without token: %d", code)
	}
	m.tok = bearer
	code, out, _ = m.do("GET", "/metrics", nil)
	if code != 200 || !strings.Contains(out["_raw"].(string), "rhenium_queue_messages{state=\"queued\"} 0") ||
		!strings.Contains(out["_raw"].(string), "rhenium_circuit_breaker_state{client=\"Monitoring Engine\"} 0") {
		t.Fatalf("metrics: %d %.400s", code, out["_raw"])
	}
	m.want(403, "GET", "/api/v1/clients", nil)
	m.tok = "rhn_" + strings.Repeat("A", 43)
	m.want(401, "GET", "/metrics", nil)

	// audit
	v := c.want(200, "GET", "/api/v1/audit/verify", nil)
	if v["valid"] != true || v["entries"].(float64) < 8 {
		t.Fatalf("audit: %v", v)
	}
	list := c.want(200, "GET", "/api/v1/audit?limit=200", nil)
	actions := map[string]bool{}
	for _, it := range list["items"].([]any) {
		e := it.(map[string]any)
		actions[e["action"].(string)+"/"+e["outcome"].(string)] = true
	}
	for _, want := range []string{"setup.complete/success", "auth.totp.enable/success", "client.create/success", "client.create/failure",
		"client.update/success", "token.create/success", "upstream.create/failure"} {
		if !actions[want] {
			t.Errorf("audit entry %s missing (have %v)", want, actions)
		}
	}
	if strings.Contains(fmtJSON(list), "upstream-secret-value") {
		t.Fatal("secret in audit log")
	}

	// sign-out ends the session
	c.want(204, "POST", "/api/v1/auth/logout", map[string]any{})
	c.want(401, "GET", "/api/v1/clients", nil)
}

func fmtJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }
