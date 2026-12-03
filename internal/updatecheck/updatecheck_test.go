package updatecheck

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/config"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/events"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
)

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		l, c string
		want bool
	}{
		{"v1.2.0", "v1.1.9", true},
		{"v1.2.0", "v1.2.0", false},
		{"v1.2.0", "v1.2.0-dev", true},
		{"v1.2.0-rc.1", "v1.2.0", false},
		{"v1.2.0", "v1.2.0-3-gabc1234", false},
		{"v2.0.0", "v10.0.0", false},
		{"garbage", "v1.0.0", false},
		{"v1.0.1+build.5", "v1.0.0", true},
	} {
		if got := Newer(c.l, c.c); got != c.want {
			t.Errorf("Newer(%s, %s) = %v", c.l, c.c, got)
		}
	}
}

func TestCheck(t *testing.T) {
	ctx := context.Background()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/repos/ArgonHC/rhenium-mail-gateway/releases/latest" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("If-None-Match") == `"abc"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"abc"`)
		io.WriteString(w, `{"tag_name":"v0.2.0","html_url":"https://github.com/ArgonHC/rhenium-mail-gateway/releases/tag/v0.2.0","published_at":"2026-12-01T10:00:00Z"}`)
	}))
	defer srv.Close()
	db, err := store.Open(filepath.Join(t.TempDir(), "u.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.Migrate(ctx)
	bus := events.NewBus()
	sub, cancel := bus.Subscribe(4)
	defer cancel()
	c := New(config.UpdateCheck{Enabled: true, Repository: "ArgonHC/rhenium-mail-gateway", Interval: config.Duration(24 * time.Hour)}, db, bus,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	c.API, c.Current = srv.URL, "v0.1.0"
	st, err := c.Check(ctx)
	if err != nil || !st.UpdateAvailable || st.LatestVersion != "v0.2.0" {
		t.Fatalf("%+v %v", st, err)
	}
	if ev := <-sub; ev.Type != events.UpdateAvailable {
		t.Fatal(ev.Type)
	}
	st, err = c.Check(ctx) // 304, still available, no second event
	if err != nil || !st.UpdateAvailable || calls != 2 {
		t.Fatalf("%+v %v %d", st, err, calls)
	}
	select {
	case ev := <-sub:
		t.Fatalf("duplicate event %s", ev.Type)
	default:
	}
}
