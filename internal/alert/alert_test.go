package alert

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/config"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/events"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/mailfmt"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/netx"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/queue"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/secrets"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/spool"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/telemetry"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/vault"
)

type receiver struct {
	mu   sync.Mutex
	reqs []*http.Request
	body [][]byte
	code int
}

func (r *receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	b, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	r.reqs = append(r.reqs, req)
	r.body = append(r.body, b)
	code := r.code
	r.mu.Unlock()
	if code == 0 {
		code = 200
	}
	w.WriteHeader(code)
}

func setup(t *testing.T) (*Dispatcher, *store.DB, *secrets.Box) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.Migrate(ctx)
	enc, _ := vault.Generate()
	k, _ := vault.Parse(enc)
	v, _ := vault.New(k)
	box := secrets.New(db, v)
	sp, _ := spool.Open(filepath.Join(dir, "queue"))
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	settings := func() config.Runtime { r := config.DefaultRuntime(); r.Alerts.MaxPerHour = 2; return r }
	q := queue.New(queue.Options{DB: db, Spool: sp, Log: log, Settings: settings, Metrics: telemetry.NewMetrics()})
	d := New(&Dispatcher{DB: db, Box: box, Queue: q, Bus: events.NewBus(), Metrics: telemetry.NewMetrics(), Log: log, Settings: settings,
		Instance: func() Instance {
			return Instance{Name: "relay-01", ID: "5b0d7c1e", Hostname: "relay-01.corp.example.com", BaseURL: "https://relay-01.corp.example.com:8443"}
		},
		HTTP: netx.Guard{AllowLoopback: true}.HTTPClient(5 * time.Second), Backoff: []time.Duration{time.Millisecond, time.Millisecond}})
	return d, db, box
}

func addHook(t *testing.T, db *store.DB, box *secrets.Box, kind, u string, signKey []byte) store.AlertChannel {
	ctx := context.Background()
	c := store.AlertChannel{Name: kind, Kind: kind, Events: `["circuit_breaker.opened","upstream.down"]`, MinIntervalSeconds: 900, Enabled: true}
	err := db.Tx(ctx, func(tx store.Tx) error {
		id, err := box.Put(ctx, tx, "webhook.url", []byte(u))
		if err != nil {
			return err
		}
		c.URLSecretID = &id
		if signKey != nil {
			sid, err := box.Put(ctx, tx, "webhook.signing_key", signKey)
			if err != nil {
				return err
			}
			c.SigningSecretID = &sid
		}
		return db.SaveAlertChannel(ctx, tx, &c)
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func breakerEvent() events.Event {
	return events.New(events.BreakerOpened, events.Critical, "client:7", "Circuit breaker opened for Monitoring Engine: duplicate storm.",
		map[string]any{"client": map[string]any{"id": 7, "name": "Monitoring Engine"}, "reason": "duplicate_storm", "opened_by": "system"})
}

func TestWebhooks(t *testing.T) {
	ctx := context.Background()
	d, db, box := setup(t)
	rx := &receiver{}
	srv := httptest.NewServer(rx)
	defer srv.Close()
	key := []byte("signing-key-signing-key-signing!")
	addHook(t, db, box, KindJSON, srv.URL+"/hooks/rhenium?token=abc", key)
	addHook(t, db, box, KindSlack, srv.URL+"/services/T000/B000/XXXX", nil)
	addHook(t, db, box, KindTeams, srv.URL+"/workflows/abc", nil)
	d.Reload(ctx)
	ev := breakerEvent()
	d.handle(ctx, ev)
	d.handle(ctx, breakerEvent()) // coalesced
	d.wg.Wait()
	if len(rx.reqs) != 3 {
		t.Fatalf("requests %d", len(rx.reqs))
	}
	for i, r := range rx.reqs {
		var v map[string]any
		if err := json.Unmarshal(rx.body[i], &v); err != nil {
			t.Fatalf("%s: %v", r.URL.Path, err)
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/hooks/"):
			sig := r.Header.Get("X-Rhenium-Signature")
			parts := map[string]string{}
			for _, p := range strings.Split(sig, ",") {
				k, val, _ := strings.Cut(p, "=")
				parts[k] = val
			}
			var tsec int64
			json.Unmarshal([]byte(parts["t"]), &tsec)
			if Sign(key, rx.body[i], time.Unix(tsec, 0)) != sig {
				t.Fatalf("signature mismatch: %s", sig)
			}
			if v["type"] != events.BreakerOpened || r.Header.Get("X-Rhenium-Delivery") != ev.ID || v["links"].(map[string]any)["ui"] != "https://relay-01.corp.example.com:8443/protection?client=7" {
				t.Fatalf("json payload %v", v)
			}
		case strings.HasPrefix(r.URL.Path, "/services/"):
			if !strings.Contains(v["text"].(string), "Circuit breaker opened") || len(v["blocks"].([]any)) != 5 {
				t.Fatalf("slack %v", v)
			}
		case strings.HasPrefix(r.URL.Path, "/workflows/"):
			att := v["attachments"].([]any)[0].(map[string]any)
			if att["contentType"] != "application/vnd.microsoft.card.adaptive" {
				t.Fatalf("teams %v", v)
			}
		}
	}
	// after the window, the next notification reports the suppressed one
	d.now = func() time.Time { return time.Now().Add(16 * time.Minute) }
	d.handle(ctx, breakerEvent())
	d.wg.Wait()
	if !strings.Contains(string(rx.body[3]), "and 1 similar event") {
		t.Fatalf("coalescing: %s", rx.body[3])
	}
	// failures are retried and recorded
	rx.code = 503
	d.now = func() time.Time { return time.Now().Add(40 * time.Minute) }
	ch, _ := db.AlertChannels(ctx)
	d.mu.Lock()
	d.channels = ch[:1]
	d.mu.Unlock()
	d.handle(ctx, breakerEvent())
	d.wg.Wait()
	dels, _ := db.AlertDeliveries(ctx, ch[0].ID, 10)
	failed := 0
	for _, x := range dels {
		if x.Status == "failed" {
			failed++
		}
	}
	if failed != 3 {
		t.Fatalf("expected 3 failed attempts, got %d", failed)
	}
	if res, err := d.Test(ctx, ch[0].ID); err != nil || res.Status != "failed" || res.HTTPStatus != 503 {
		t.Fatalf("test %+v %v", res, err)
	}
}

func TestEmailAlerts(t *testing.T) {
	ctx := context.Background()
	d, db, _ := setup(t)
	rcpts := `["it-operations@example.com"]`
	c := store.AlertChannel{Name: "Operations", Kind: KindEmail, EmailRecipients: &rcpts, Events: `["*"]`, MinIntervalSeconds: 60, Enabled: true}
	if err := db.SaveAlertChannel(ctx, db.W, &c); err != nil {
		t.Fatal(err)
	}
	d.Reload(ctx)
	for i := 0; i < 4; i++ {
		ev := events.New(events.UpstreamDown, events.Critical, "upstream:"+string(rune('1'+i)), "Upstream unreachable.", nil)
		d.handle(ctx, ev)
	}
	d.wg.Wait()
	ms, _ := db.Messages(ctx, store.MessageFilter{Limit: 10})
	if len(ms) != 2 { // global cap of 2 per hour
		t.Fatalf("messages %d", len(ms))
	}
	if !ms[0].IsSystem || ms[0].ClientID != 0 || ms[0].EnvelopeFrom != "rhenium@relay-01.corp.example.com" {
		t.Fatalf("message %+v", ms[0])
	}
	dels, _ := db.AlertDeliveries(ctx, c.ID, 10)
	limited := 0
	for _, x := range dels {
		if x.Status == "rate_limited" {
			limited++
		}
	}
	if limited != 2 {
		t.Fatalf("rate limited %d", limited)
	}
	msg, subj := Email(breakerEvent(), d.Instance(), mustAddr("rhenium@example.com"), nil, 0, time.Now())
	if !strings.HasPrefix(subj, "[CRITICAL] Circuit breaker opened") || !strings.Contains(string(msg), "Client:    Monitoring Engine\r\n") ||
		!strings.Contains(string(msg), "Auto-Submitted: auto-generated") {
		t.Fatalf("email:\n%s", msg)
	}
}

func TestValidateURL(t *testing.T) {
	for _, c := range []struct {
		kind, u  string
		ok, insc bool
	}{
		{KindSlack, "https://hooks.example.com/services/x", true, false},
		{KindSlack, "http://10.0.0.5/x", false, false},
		{KindJSON, "http://10.0.0.5/hook", true, true},
		{KindJSON, "http://hooks.example.com/hook", false, false},
		{KindJSON, "ftp://x/y", false, false},
		{KindJSON, "https://user:pw@hooks.example.com/", false, false},
	} {
		insc, err := ValidateURL(c.kind, c.u)
		if (err == nil) != c.ok || insc != c.insc {
			t.Errorf("%s %s: %v %v", c.kind, c.u, insc, err)
		}
	}
	if DisplayURL("https://hooks.example.com/services/T/B/secret") != "https://hooks.example.com/…" {
		t.Fatal("display")
	}
}

func mustAddr(s string) mailfmt.Address {
	a, err := mailfmt.ParseAddress(s)
	if err != nil {
		panic(err)
	}
	return a
}
