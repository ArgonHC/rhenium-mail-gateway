package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"testing"
)

func open(t *testing.T) *DB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "rhenium.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return db
}

func ptr[T any](v T) *T { return &v }

func TestMigrateIdempotent(t *testing.T) {
	db := open(t)
	ctx := context.Background()
	again, err := db.Migrate(ctx)
	if err != nil || len(again) != 0 || db.SchemaVersion(ctx) != 1 {
		t.Fatalf("second migrate: %v %v %d", again, err, db.SchemaVersion(ctx))
	}
	in, err := db.Instance(ctx)
	if err != nil || len(in.InstanceID) != 36 {
		t.Fatalf("instance: %+v %v", in, err)
	}
	in2, _ := db.Instance(ctx)
	if in2.InstanceID != in.InstanceID {
		t.Fatal("instance id changed")
	}
	if err := db.Writable(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.Check(ctx); err != nil {
		t.Fatal(err)
	}
}

func seed(t *testing.T, db *DB) (RelayClient, Upstream) {
	ctx := context.Background()
	u := Upstream{Name: "Primary relay", Host: "smtp.example.net", Port: 587, TLSMode: "starttls", TLSVerify: true, AuthMechanism: "none", MaxConnections: 4, ConnectTimeoutMS: 15000, CommandTimeoutMS: 60000, Enabled: true}
	if err := db.SaveUpstream(ctx, db.W, &u); err != nil {
		t.Fatal(err)
	}
	r := Route{Name: "Default", Priority: 100, MatchType: "default", Enabled: true, Targets: []int64{u.ID}}
	if err := db.SaveRoute(ctx, &r); err != nil {
		t.Fatal(err)
	}
	c := RelayClient{Name: "Storage Array", Enabled: true, AuthMode: "both", SMTPUsername: ptr("storage-array"), SMTPPasswordHash: ptr("$argon2id$x"),
		TLSPolicy: "required", DeliveryMode: "relay", RewriteEnvelopeMode: "off", RewriteHeaderMode: "off", PreserveReplyTo: true,
		Networks: []ClientNetwork{{CIDR: "10.20.0.0/24", Note: "storage VLAN"}},
		Senders:  []Pattern{{Kind: "domain", Pattern: "example.com"}}}
	if err := db.SaveClient(ctx, &c); err != nil {
		t.Fatal(err)
	}
	return c, u
}

func TestClientsAndRoutes(t *testing.T) {
	db := open(t)
	ctx := context.Background()
	c, u := seed(t, db)
	got, err := db.Client(ctx, c.ID)
	if err != nil || len(got.Networks) != 1 || len(got.Senders) != 1 || *got.SMTPUsername != "storage-array" || !got.PreserveReplyTo {
		t.Fatalf("client: %+v %v", got, err)
	}
	got.Networks = append(got.Networks, ClientNetwork{CIDR: "10.21.0.0/24"})
	got.Senders = nil
	got.RatePerMinute = ptr(int64(30))
	if err := db.SaveClient(ctx, &got); err != nil {
		t.Fatal(err)
	}
	cs, _ := db.Clients(ctx)
	if len(cs) != 1 || len(cs[0].Networks) != 2 || len(cs[0].Senders) != 0 || *cs[0].RatePerMinute != 30 {
		t.Fatalf("clients: %+v", cs)
	}
	dup := RelayClient{Name: "storage array", AuthMode: "network", TLSPolicy: "required", DeliveryMode: "relay", RewriteEnvelopeMode: "off", RewriteHeaderMode: "off"}
	if err := db.SaveClient(ctx, &dup); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate name: %v", err)
	}
	rs, _ := db.Routes(ctx)
	if len(rs) != 1 || len(rs[0].Targets) != 1 || rs[0].Targets[0] != u.ID {
		t.Fatalf("routes: %+v", rs)
	}
	if err := db.DeleteUpstream(ctx, u.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("delete referenced upstream: %v", err)
	}
}

func TestQueueClaimAndLogs(t *testing.T) {
	db := open(t)
	ctx := context.Background()
	c, _ := seed(t, db)
	now := Now()
	sum := sha256.Sum256([]byte("x"))
	for i, id := range []string{"01A", "01B", "01C"} {
		m := &Message{ID: id, ClientID: c.ID, State: "queued", IsSystem: i == 2, ReceivedAt: now + int64(i), RemoteIP: "10.20.0.5",
			EnvelopeFrom: "alerts@example.com", OriginalEnvelopeFrom: "root@node01.local", SizeBytes: 100, BodySHA256: sum[:],
			SpoolPath: "aa/" + id + ".eml", RcptTotal: 1, RcptPending: 1, NextAttemptAt: ptr(now + int64(i)), ExpiresAt: now + 3600000, CreatedAt: now, UpdatedAt: now}
		err := db.Tx(ctx, func(tx Tx) error {
			if err := db.InsertMessage(ctx, tx, m, []Recipient{{Address: "ops@example.com", Domain: "example.com"}}); err != nil {
				return err
			}
			return db.InsertLog(ctx, tx, &LogEvent{Event: "accepted", MessageID: &m.ID, ClientID: &c.ID, Sender: &m.EnvelopeFrom,
				Recipient: ptr("ops@example.com"), Subject: ptr("Pool A degraded on array " + id)})
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	sys, err := db.ClaimDue(ctx, "w1", now+10, now+60000, 10, true)
	if err != nil || len(sys) != 1 || sys[0].ID != "01C" || sys[0].State != "delivering" || sys[0].Attempts != 1 {
		t.Fatalf("system lane: %+v %v", sys, err)
	}
	ms, err := db.ClaimDue(ctx, "w1", now+10, now+60000, 10, false)
	if err != nil || len(ms) != 2 {
		t.Fatalf("claim: %v %v", len(ms), err)
	}
	if again, _ := db.ClaimDue(ctx, "w2", now+10, now+60000, 10, false); len(again) != 0 {
		t.Fatal("claimed leased messages twice")
	}
	if n, _ := db.ReleaseExpiredLeases(ctx, now+70000); n != 3 {
		t.Fatalf("released %d", n)
	}
	counts, _ := db.QueueCounts(ctx)
	if counts["deferred"] != 3 {
		t.Fatalf("counts %v", counts)
	}
	if err := db.DeleteClient(ctx, c.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("delete client with queue: %v", err)
	}
	logs, err := db.Logs(ctx, LogFilter{Query: "degraded on array 01B", Limit: 10})
	if err != nil || len(logs) != 1 || *logs[0].MessageID != "01B" {
		t.Fatalf("fts: %v %v", logs, err)
	}
	page1, _ := db.Logs(ctx, LogFilter{Limit: 2})
	page2, _ := db.Logs(ctx, LogFilter{Limit: 2, BeforeTS: page1[1].TS, BeforeID: page1[1].ID})
	if len(page1) != 2 || len(page2) != 1 {
		t.Fatalf("pagination %d %d", len(page1), len(page2))
	}
	list, _ := db.Messages(ctx, MessageFilter{States: []string{"deferred"}, Query: "ops@example", Limit: 10})
	if len(list) != 3 {
		t.Fatalf("message search %d", len(list))
	}
	if n, _ := db.PruneLogs(ctx, Now()+1, 2); n != 3 {
		t.Fatalf("pruned %d", n)
	}
	if logs, _ := db.Logs(ctx, LogFilter{Query: "degraded", Limit: 10}); len(logs) != 0 {
		t.Fatal("fts index not pruned")
	}
}

func TestAuditAppendOnly(t *testing.T) {
	db := open(t)
	ctx := context.Background()
	e := &AuditEntry{TS: Now(), ActorType: "system", ActorName: "system", Action: "test", Outcome: "success", Detail: "{}", PrevMAC: make([]byte, 32), MAC: make([]byte, 32)}
	if err := db.InsertAudit(ctx, db.W, e); err != nil {
		t.Fatal(err)
	}
	if _, err := db.W.Exec("UPDATE audit_log SET action = 'x'"); err == nil {
		t.Fatal("audit update allowed")
	}
	if _, err := db.W.Exec("DELETE FROM audit_log"); err == nil {
		t.Fatal("audit delete allowed")
	}
	id, mac, err := db.LastAudit(ctx, db.W)
	if err != nil || id != e.ID || len(mac) != 32 {
		t.Fatalf("last audit %v %v", id, err)
	}
}

func TestStatsRollup(t *testing.T) {
	db := open(t)
	ctx := context.Background()
	c, _ := seed(t, db)
	base := int64(29_000_000) // a minute bucket at an hour boundary (divisible by 60)
	if err := db.AddStats(ctx, []Stat{{Bucket: base, ClientID: c.ID, Accepted: 5}, {Bucket: base + 1, ClientID: c.ID, Accepted: 7, Failed: 1}}); err != nil {
		t.Fatal(err)
	}
	db.AddStats(ctx, []Stat{{Bucket: base, ClientID: c.ID, Accepted: 1}})
	if err := db.RollupHours(ctx, base/60, base/60+1); err != nil {
		t.Fatal(err)
	}
	s, _ := db.StatSeries(ctx, true, base/60, base/60, 0)
	if len(s) != 1 || s[0].Accepted != 13 || s[0].Failed != 1 {
		t.Fatalf("rollup %+v", s)
	}
	db.RollupHours(ctx, base/60, base/60+1)
	s, _ = db.StatSeries(ctx, true, base/60, base/60, c.ID)
	if s[0].Accepted != 13 {
		t.Fatal("rollup not idempotent")
	}
}

func TestMigrateRefusesNewerSchema(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "n.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	db.W.Exec("INSERT INTO schema_migrations (version, name, applied_at) VALUES (9999, '9999_future.sql', 0)")
	if _, err := db.Migrate(ctx); !errors.Is(err, ErrSchemaNewer) {
		t.Fatalf("expected ErrSchemaNewer, got %v", err)
	}
}
