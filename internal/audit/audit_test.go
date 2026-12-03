package audit

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
)

func TestChain(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.Migrate(ctx)
	l := New(db, []byte("0123456789abcdef0123456789abcdef"), slog.New(slog.NewTextHandler(io.Discard, nil)))
	uid := int64(1)
	for i := 0; i < 5; i++ {
		if err := l.Record(ctx, Actor{Type: "user", ID: &uid, Name: "admin", IP: "10.0.0.5"}, "client.update", "relay_client", "3", "success",
			map[string]any{"name": "Storage Array", "smtp_password": "hunter2-hunter2", "url_display": "https://hooks.example.com/…"}); err != nil {
			t.Fatal(err)
		}
	}
	r, err := l.Verify(ctx)
	if err != nil || !r.Valid || r.Entries != 5 || r.HeadID != 5 {
		t.Fatalf("verify %+v %v", r, err)
	}
	es, _ := db.Audit(ctx, store.AuditFilter{Limit: 1})
	if es[0].Detail != `{"name":"Storage Array","smtp_password":"[redacted]","url_display":"https://hooks.example.com/…"}` {
		t.Fatalf("detail %s", es[0].Detail)
	}
	// Tamper with an entry behind the triggers' back (as a database-level attacker would).
	db.W.Exec("DROP TRIGGER audit_log_no_update")
	db.W.Exec("UPDATE audit_log SET actor_name = 'someone' WHERE id = 3")
	r, _ = l.Verify(ctx)
	if r.Valid || r.BrokenAt != 3 {
		t.Fatalf("tampering not detected: %+v", r)
	}
	// A verifier with another key rejects the whole chain.
	other := New(db, []byte("another-key-another-key-another-k"), l.log)
	if r, _ := other.Verify(ctx); r.Valid || r.BrokenAt != 1 {
		t.Fatalf("wrong key accepted: %+v", r)
	}
	if d := Diff(map[string]any{"a": 1, "b": "x"}, map[string]any{"a": 1, "b": "y", "c": true}); len(d) != 2 {
		t.Fatalf("diff %v", d)
	}
}
