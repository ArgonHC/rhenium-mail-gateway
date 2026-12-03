//go:build rhenium_devsqlite && cgo

package devsqlite

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	dsn := "file:" + filepath.Join(t.TempDir(), "t.db") + "?_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`-- comment
		CREATE TABLE t (id INTEGER PRIMARY KEY, s TEXT, b BLOB, f REAL) STRICT;
		CREATE INDEX ix ON t(s);`); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	r, err := tx.Exec("INSERT INTO t (s, b, f) VALUES (?, ?, ?)", "héllo", []byte{0, 1, 2}, 1.5)
	if err != nil {
		t.Fatal(err)
	}
	if id, _ := r.LastInsertId(); id != 1 {
		t.Fatalf("id %d", id)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var s string
	var b []byte
	var f float64
	var mode string
	if err := db.QueryRow("SELECT s, b, f FROM t WHERE id = ?", 1).Scan(&s, &b, &f); err != nil {
		t.Fatal(err)
	}
	if s != "héllo" || len(b) != 3 || f != 1.5 {
		t.Fatalf("got %q %v %v", s, b, f)
	}
	if err := db.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("journal mode %q %v", mode, err)
	}
	if _, err := db.Exec("INSERT INTO t (id, s) VALUES (1, 'x')"); err == nil {
		t.Fatal("expected constraint error")
	}
}
