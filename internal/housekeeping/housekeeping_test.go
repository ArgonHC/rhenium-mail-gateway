package housekeeping

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/config"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/policy"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/protect"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/spool"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/ulid"
)

func TestRetention(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.Migrate(ctx)
	sp, _ := spool.Open(filepath.Join(dir, "queue"))
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	now := time.Now()
	add := func(state string, age time.Duration) string {
		w, _ := sp.Create()
		w.Write([]byte("Subject: x\r\n\r\nbody\r\n"))
		id := ulid.New()
		rel, sum, size, err := w.Commit(id)
		if err != nil {
			t.Fatal(err)
		}
		ts := now.Add(-age).UnixMilli()
		m := &store.Message{ID: id, State: state, IsSystem: true, ReceivedAt: ts, RemoteIP: "127.0.0.1", SizeBytes: size, BodySHA256: sum,
			SpoolPath: rel, RcptTotal: 1, RcptPending: 0, ExpiresAt: ts, CreatedAt: ts, UpdatedAt: ts, FinalizedAt: &ts}
		if state == "queued" {
			m.FinalizedAt, m.NextAttemptAt, m.RcptPending = nil, &ts, 1
		}
		if err := db.InsertMessage(ctx, db.W, m, []store.Recipient{{Address: "ops@example.com", Domain: "example.com"}}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	keep := []string{add("delivered", time.Hour), add("sandboxed", 2*24*time.Hour), add("dlq", 10*24*time.Hour), add("queued", 30*24*time.Hour)}
	drop := []string{add("delivered", 8*24*time.Hour), add("failed", 9*24*time.Hour), add("sandboxed", 8*24*time.Hour), add("dlq", 15*24*time.Hour)}
	h := &Housekeeper{DB: db, Spool: sp, Protect: protect.New(db, nil, log), Settings: config.DefaultRuntime, Log: log,
		Snapshot: func() *policy.Snapshot {
			return policy.Build(nil, nil, nil, config.DefaultRuntime().Protection, false, 0)
		}, now: time.Now}
	h.Retention(ctx)
	for _, id := range keep {
		if _, err := db.Message(ctx, id); err != nil {
			t.Fatalf("%s removed: %v", id, err)
		}
	}
	for _, id := range drop {
		if _, err := db.Message(ctx, id); err == nil {
			t.Fatalf("%s kept", id)
		}
	}
	paths, _ := db.SpoolPaths(ctx)
	orphans, missing, _ := sp.Reconcile(paths)
	if len(orphans) != 0 || len(missing) != 0 {
		t.Fatalf("spool out of sync: %v %v", orphans, missing)
	}
	h.Minute(ctx)
	samples, _ := db.QueueSamples(ctx, now.Unix()/60-1, now.Unix()/60+1)
	if len(samples) != 1 || samples[0].Queued != 1 || samples[0].DLQ != 1 || samples[0].OldestAgeS < 29*24*3600 {
		t.Fatalf("samples %+v", samples)
	}
	h.Hourly(ctx)
	h.Breakers(ctx)
}
