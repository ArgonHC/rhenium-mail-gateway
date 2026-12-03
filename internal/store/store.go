// Package store is Rhenium's persistence layer on SQLite (WAL mode).
//
// A single writer connection serializes all writes (BEGIN IMMEDIATE), which
// avoids lock-upgrade deadlocks; a separate read-only pool serves queries.
// Every commit is durable before it returns (synchronous=FULL), so a message
// is on disk before the SMTP client receives "250".
//
// The store never decrypts anything: secret columns hold vault ciphertext.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

//go:embed migrations/*.sql
var migrations embed.FS

// DB holds the writer and reader pools.
type DB struct {
	W    *sql.DB
	R    *sql.DB
	path string
}

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("not found")

// ErrConflict wraps uniqueness and foreign-key violations.
var ErrConflict = errors.New("conflict")

// Now returns the current time in Unix milliseconds.
func Now() int64 { return time.Now().UnixMilli() }

// Time converts Unix milliseconds to time.Time (UTC).
func Time(ms int64) time.Time { return time.UnixMilli(ms).UTC() }

func dsn(path string, readOnly bool) string {
	q := url.Values{}
	for _, p := range []string{"busy_timeout(10000)", "journal_mode(WAL)", "synchronous(FULL)", "foreign_keys(1)", "temp_store(MEMORY)", "cache_size(-16000)"} {
		q.Add("_pragma", p)
	}
	if readOnly {
		q.Add("_pragma", "query_only(1)")
	} else {
		q.Set("_txlock", "immediate")
	}
	return "file:" + path + "?" + q.Encode()
}

// Open opens (creating if needed) the database at path with mode 0600.
func Open(path string) (*DB, error) {
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		f.Close()
	}
	w, err := sql.Open("sqlite", dsn(path, false))
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(1)
	w.SetMaxIdleConns(1)
	w.SetConnMaxIdleTime(0)
	if err := w.Ping(); err != nil {
		w.Close()
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	r, err := sql.Open("sqlite", dsn(path, true))
	if err != nil {
		w.Close()
		return nil, err
	}
	r.SetMaxOpenConns(8)
	r.SetMaxIdleConns(4)
	return &DB{W: w, R: r, path: path}, nil
}

// Path returns the database file path.
func (db *DB) Path() string { return db.path }

// Close closes both pools after a WAL checkpoint.
func (db *DB) Close() error {
	db.W.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	err1 := db.R.Close()
	err2 := db.W.Close()
	return errors.Join(err1, err2)
}

// Execer is satisfied by *sql.DB and *sql.Tx.
type Execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Tx is a write transaction.
type Tx = *sql.Tx

// Tx runs fn in a write transaction.
func (db *DB) Tx(ctx context.Context, fn func(tx Tx) error) error {
	tx, err := db.W.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return wrap(tx.Commit())
}

// wrap converts SQLite constraint errors into ErrConflict.
func wrap(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	m := err.Error()
	if strings.Contains(m, "UNIQUE constraint failed") || strings.Contains(m, "FOREIGN KEY constraint failed") {
		return fmt.Errorf("%w: %s", ErrConflict, constraintDetail(m))
	}
	return err
}

func constraintDetail(m string) string {
	if i := strings.Index(m, "constraint failed: "); i >= 0 {
		m = m[i+len("constraint failed: "):]
	}
	if i := strings.Index(m, " ("); i >= 0 {
		m = m[:i]
	}
	return m
}

// Migrate applies pending migrations, each in its own transaction.
func (db *DB) Migrate(ctx context.Context) (applied []string, err error) {
	if _, err := db.W.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at INTEGER NOT NULL) STRICT`); err != nil {
		return nil, err
	}
	done := map[int]bool{}
	rows, err := db.W.QueryContext(ctx, "SELECT version FROM schema_migrations")
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var v int
		rows.Scan(&v)
		done[v] = true
	}
	rows.Close()
	files, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	known := 0
	for _, f := range files {
		var v int
		fmt.Sscanf(filepath.Base(f), "%04d_", &v)
		known = max(known, v)
	}
	for v := range done {
		if v > known {
			return nil, fmt.Errorf("%w: the database has schema version %d, this release knows up to %d; install the newer release or restore the pre-update backup", ErrSchemaNewer, v, known)
		}
	}
	for _, f := range files {
		name := filepath.Base(f)
		var v int
		if _, err := fmt.Sscanf(name, "%04d_", &v); err != nil {
			return applied, fmt.Errorf("migration %s: bad name", name)
		}
		if done[v] {
			continue
		}
		body, _ := migrations.ReadFile(f)
		err := db.Tx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, string(body)); err != nil {
				return fmt.Errorf("migration %s: %w", name, err)
			}
			_, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)", v, name, Now())
			return err
		})
		if err != nil {
			return applied, err
		}
		applied = append(applied, name)
	}
	return applied, nil
}

// ErrSchemaNewer is returned when the database was migrated by a newer release.
var ErrSchemaNewer = errors.New("database schema is newer than this release")

// Pending returns migrations not yet applied (for 'rhenium migrate --dry-run').
func (db *DB) Pending(ctx context.Context) ([]string, error) {
	done := map[string]bool{}
	rows, err := db.R.QueryContext(ctx, "SELECT name FROM schema_migrations")
	if err == nil {
		for rows.Next() {
			var n string
			rows.Scan(&n)
			done[n] = true
		}
		rows.Close()
	}
	files, _ := fs.Glob(migrations, "migrations/*.sql")
	var out []string
	for _, f := range files {
		if !done[filepath.Base(f)] {
			out = append(out, filepath.Base(f))
		}
	}
	sort.Strings(out)
	return out, nil
}

// SchemaVersion returns the highest applied migration.
func (db *DB) SchemaVersion(ctx context.Context) int {
	var v sql.NullInt64
	db.R.QueryRowContext(ctx, "SELECT max(version) FROM schema_migrations").Scan(&v)
	return int(v.Int64)
}

// Backup writes a consistent snapshot of the database to dest (VACUUM INTO).
func (db *DB) Backup(ctx context.Context, dest string) error {
	if _, err := os.Stat(dest); err == nil {
		return fmt.Errorf("%s already exists", dest)
	}
	_, err := db.W.ExecContext(ctx, "VACUUM INTO ?", dest)
	if err != nil {
		return err
	}
	return os.Chmod(dest, 0o600)
}

// Check runs SQLite's integrity check.
func (db *DB) Check(ctx context.Context) error {
	var res string
	if err := db.R.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&res); err != nil {
		return err
	}
	if res != "ok" {
		return fmt.Errorf("integrity check: %s", res)
	}
	return nil
}

// Writable verifies that the writer can commit (readiness probe).
func (db *DB) Writable(ctx context.Context) error {
	_, err := db.W.ExecContext(ctx, "UPDATE instance SET id = id WHERE id = 1")
	return err
}

// Size returns the size of the database and WAL files in bytes.
func (db *DB) Size() int64 {
	var n int64
	for _, s := range []string{"", "-wal"} {
		if fi, err := os.Stat(db.path + s); err == nil {
			n += fi.Size()
		}
	}
	return n
}
