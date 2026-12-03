package protect

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/config"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/events"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/policy"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
)

func setup(t *testing.T) (*Engine, *store.DB, *policy.Snapshot) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.Migrate(ctx)
	c := store.RelayClient{Name: "Monitoring Engine", Enabled: true, AuthMode: "network", TLSPolicy: "required", DeliveryMode: "relay",
		RewriteEnvelopeMode: "off", RewriteHeaderMode: "off", Networks: []store.ClientNetwork{{CIDR: "10.0.0.0/8"}}}
	if err := db.SaveClient(ctx, &c); err != nil {
		t.Fatal(err)
	}
	p := config.DefaultRuntime().Protection
	p.PerMinute = 5
	snap := policy.Build([]store.RelayClient{c}, nil, nil, p, false, 50<<20)
	return New(db, events.NewBus(), slog.New(slog.NewTextHandler(io.Discard, nil))), db, snap
}

func TestSlidingWindow(t *testing.T) {
	e, _, snap := setup(t)
	l := snap.Clients[1].Limits
	now := time.Date(2026, 12, 1, 10, 0, 30, 0, time.UTC)
	for i := 0; i < 5; i++ {
		if ok, _ := e.CheckRate(1, l, now); !ok {
			t.Fatalf("message %d rejected", i)
		}
		e.RecordAccepted(1, now)
	}
	if ok, w := e.CheckRate(1, l, now); ok || w != "minute" {
		t.Fatal("limit not enforced")
	}
	// 45 s into the next minute, 25 % of the previous window still counts: 1.25 < 5.
	if ok, _ := e.CheckRate(1, l, now.Add(75*time.Second)); !ok {
		t.Fatal("sliding window too strict")
	}
}

func TestNormalizeAndDuplicates(t *testing.T) {
	if NormalizeSubject("Disk 3 failed at 2026-12-01 10:00:01 (id 9f8e7d6c5b4a)") != NormalizeSubject("Disk 4 failed at 2026-12-01 10:05:07 (id 0a1b2c3d4e5f)") {
		t.Fatal("near-identical subjects differ")
	}
	e, _, snap := setup(t)
	l := snap.Clients[1].Limits
	fp := Fingerprint(1, "Disk 3 failed", []string{"Ops@Example.com"})
	if fp != Fingerprint(1, "Disk 7 failed", []string{"ops@example.com"}) {
		t.Fatal("fingerprint not normalized")
	}
	now := time.Now()
	suppressed := 0
	for i := 0; i < 8; i++ {
		if e.ObserveDuplicate(1, fp, "Disk failed", l, now.Add(time.Duration(i)*time.Second)) {
			suppressed++
		}
	}
	if suppressed != 3 { // threshold 5
		t.Fatalf("suppressed %d", suppressed)
	}
	if s := e.SweepDuplicates(now.Add(20 * time.Minute)); len(s) != 1 || s[0].Suppressed != 3 {
		t.Fatalf("summary %+v", s)
	}
}

func TestBreakerLifecycle(t *testing.T) {
	ctx := context.Background()
	e, db, snap := setup(t)
	sub, cancel := e.bus.Subscribe(10)
	defer cancel()
	l := snap.Clients[1].Limits
	p := snap.Defaults
	now := time.Now()
	for i := 0; i < 100; i++ {
		e.CheckRate(1, l, now) // nothing recorded as accepted, so these pass...
		e.RecordAccepted(1, now)
	}
	for i := 0; i < 20; i++ {
		e.CheckRate(1, l, now) // ...and these are violations (>= 3 x 5 per minute)
	}
	e.Evaluate(ctx, snap, p, nil, now)
	if b := e.Breaker(1); b.State != "open" || *b.Reason != "rate_limit" {
		t.Fatalf("breaker %+v", b)
	}
	if ev := <-sub; ev.Type != events.BreakerOpened {
		t.Fatalf("event %s", ev.Type)
	}
	bs, _ := db.Breakers(ctx)
	if len(bs) != 1 || bs[0].State != "open" {
		t.Fatal("breaker not persisted")
	}
	later := now.Add(16 * time.Minute)
	e.Evaluate(ctx, snap, p, nil, later)
	if e.Breaker(1).State != "half_open" {
		t.Fatal("not half-open after cooldown")
	}
	if !e.AllowProbe(1, 2, later) || !e.AllowProbe(1, 2, later) || e.AllowProbe(1, 2, later) {
		t.Fatal("probe budget")
	}
	e.Evaluate(ctx, snap, p, nil, later.Add(6*time.Minute))
	if e.Breaker(1).State != "closed" {
		t.Fatal("not closed after clean probe window")
	}
	// A reloaded engine sees the persisted state.
	e2 := New(db, nil, e.log)
	if err := e2.Load(ctx, later); err != nil || e2.Breaker(1).State != "closed" {
		t.Fatal("load")
	}
	if err := e.Open(ctx, 1, "Monitoring Engine", "manual", "admin", time.Minute, later); err != nil || e.Breaker(1).ReopenAt != nil {
		t.Fatal("manual quarantine must not auto-reopen")
	}
	e.Evaluate(ctx, snap, p, map[int64][2]int64{1: {30, 10}}, later.Add(time.Hour))
	if e.Breaker(1).State != "open" {
		t.Fatal("manual breaker closed automatically")
	}
}
