//go:build rhenium_devsqlite && cgo

// Package devsqlite is a minimal database/sql driver for the system SQLite
// library. It exists only for offline development and testing (build tag
// rhenium_devsqlite); release builds use the pure-Go modernc.org/sqlite driver.
// It accepts the same DSN syntax as modernc.org/sqlite for the parameters
// Rhenium uses: file:PATH?_pragma=NAME(VALUE)&_txlock=immediate.
package devsqlite

/*
#cgo LDFLAGS: -lsqlite3
#include <sqlite3.h>
#include <stdlib.h>

static int bind_text(sqlite3_stmt *s, int i, const char *p, int n) {
	return sqlite3_bind_text(s, i, p, n, SQLITE_TRANSIENT);
}
static int bind_blob(sqlite3_stmt *s, int i, const void *p, int n) {
	return sqlite3_bind_blob(s, i, p, n, SQLITE_TRANSIENT);
}
*/
import "C"

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"
	"unsafe"
)

func init() { sql.Register("sqlite", &Driver{}) }

// Driver implements driver.Driver.
type Driver struct{}

type conn struct {
	db     *C.sqlite3
	txlock string
}

// Error carries the SQLite result code.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return fmt.Sprintf("%s (%d)", e.Msg, e.Code) }

func (c *conn) err(rc C.int) error {
	return &Error{Code: int(rc), Msg: C.GoString(C.sqlite3_errmsg(c.db))}
}

// Open opens a connection.
func (d *Driver) Open(dsn string) (driver.Conn, error) {
	path, params := dsn, url.Values{}
	if i := strings.IndexByte(dsn, '?'); i >= 0 {
		path = dsn[:i]
		var err error
		if params, err = url.ParseQuery(dsn[i+1:]); err != nil {
			return nil, err
		}
	}
	path = strings.TrimPrefix(path, "file:")
	cpath := C.CString(path)
	defer C.free(unsafe.Pointer(cpath))
	var db *C.sqlite3
	flags := C.SQLITE_OPEN_READWRITE | C.SQLITE_OPEN_CREATE | C.SQLITE_OPEN_FULLMUTEX
	if rc := C.sqlite3_open_v2(cpath, &db, C.int(flags), nil); rc != C.SQLITE_OK {
		msg := "open failed"
		if db != nil {
			msg = C.GoString(C.sqlite3_errmsg(db))
			C.sqlite3_close_v2(db)
		}
		return nil, &Error{Code: int(rc), Msg: msg}
	}
	c := &conn{db: db, txlock: params.Get("_txlock")}
	for _, p := range params["_pragma"] {
		name, arg, ok := strings.Cut(p, "(")
		stmt := "PRAGMA " + name
		if ok {
			stmt += " = " + strings.TrimSuffix(arg, ")")
		}
		if _, err := c.ExecContext(context.Background(), stmt, nil); err != nil {
			c.Close()
			return nil, err
		}
	}
	return c, nil
}

func (c *conn) Close() error {
	if c.db != nil {
		C.sqlite3_close_v2(c.db)
		c.db = nil
	}
	return nil
}

func (c *conn) Prepare(query string) (driver.Stmt, error) {
	return c.prepare(query)
}

func (c *conn) prepare(query string) (*stmt, error) {
	cq := C.CString(query)
	defer C.free(unsafe.Pointer(cq))
	var s *C.sqlite3_stmt
	var tail *C.char
	if rc := C.sqlite3_prepare_v2(c.db, cq, -1, &s, &tail); rc != C.SQLITE_OK {
		return nil, c.err(rc)
	}
	rest := ""
	if tail != nil {
		rest = strings.TrimSpace(C.GoString(tail))
	}
	return &stmt{c: c, s: s, tail: rest}, nil
}

func (c *conn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *conn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	q := "BEGIN"
	switch strings.ToLower(c.txlock) {
	case "immediate":
		q = "BEGIN IMMEDIATE"
	case "exclusive":
		q = "BEGIN EXCLUSIVE"
	}
	if opts.ReadOnly {
		q = "BEGIN"
	}
	if _, err := c.ExecContext(ctx, q, nil); err != nil {
		return nil, err
	}
	return &tx{c: c}, nil
}

// ExecContext executes one or more statements. Arguments are bound to the
// statements in order, as modernc.org/sqlite does.
func (c *conn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	var res driver.Result = result{}
	for {
		query = strings.TrimSpace(query)
		if query == "" {
			return res, nil
		}
		s, err := c.prepare(query)
		if err != nil {
			return nil, err
		}
		if s.s == nil { // comment only
			query = s.tail
			continue
		}
		n := int(C.sqlite3_bind_parameter_count(s.s))
		if n > len(args) {
			s.Close()
			return nil, fmt.Errorf("devsqlite: statement needs %d arguments, have %d", n, len(args))
		}
		r, err := s.exec(args[:n])
		args = args[n:]
		s.Close()
		if err != nil {
			return nil, err
		}
		res = r
		query = s.tail
	}
}

func (c *conn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	s, err := c.prepare(query)
	if err != nil {
		return nil, err
	}
	if s.s == nil {
		return nil, errors.New("devsqlite: empty query")
	}
	s.closeWithRows = true
	return s.query(args)
}

type tx struct{ c *conn }

func (t *tx) Commit() error {
	_, err := t.c.ExecContext(context.Background(), "COMMIT", nil)
	if err != nil {
		t.c.ExecContext(context.Background(), "ROLLBACK", nil)
	}
	return err
}

func (t *tx) Rollback() error {
	_, err := t.c.ExecContext(context.Background(), "ROLLBACK", nil)
	return err
}

type stmt struct {
	c             *conn
	s             *C.sqlite3_stmt
	tail          string
	closeWithRows bool
}

func (s *stmt) Close() error {
	if s.s != nil {
		C.sqlite3_finalize(s.s)
		s.s = nil
	}
	return nil
}

func (s *stmt) NumInput() int { return int(C.sqlite3_bind_parameter_count(s.s)) }

func (s *stmt) Exec(args []driver.Value) (driver.Result, error) {
	return s.exec(named(args))
}

func (s *stmt) Query(args []driver.Value) (driver.Rows, error) {
	return s.query(named(args))
}

func (s *stmt) ExecContext(_ context.Context, args []driver.NamedValue) (driver.Result, error) {
	return s.exec(args)
}

func (s *stmt) QueryContext(_ context.Context, args []driver.NamedValue) (driver.Rows, error) {
	return s.query(args)
}

func named(args []driver.Value) []driver.NamedValue {
	out := make([]driver.NamedValue, len(args))
	for i, v := range args {
		out[i] = driver.NamedValue{Ordinal: i + 1, Value: v}
	}
	return out
}

func (s *stmt) bind(args []driver.NamedValue) error {
	C.sqlite3_reset(s.s)
	C.sqlite3_clear_bindings(s.s)
	for i, a := range args {
		idx := C.int(i + 1)
		var rc C.int
		switch v := a.Value.(type) {
		case nil:
			rc = C.sqlite3_bind_null(s.s, idx)
		case int64:
			rc = C.sqlite3_bind_int64(s.s, idx, C.sqlite3_int64(v))
		case float64:
			rc = C.sqlite3_bind_double(s.s, idx, C.double(v))
		case bool:
			b := 0
			if v {
				b = 1
			}
			rc = C.sqlite3_bind_int64(s.s, idx, C.sqlite3_int64(b))
		case string:
			cs := C.CString(v)
			rc = C.bind_text(s.s, idx, cs, C.int(len(v)))
			C.free(unsafe.Pointer(cs))
		case []byte:
			if len(v) == 0 {
				rc = C.sqlite3_bind_zeroblob(s.s, idx, 0)
			} else {
				rc = C.bind_blob(s.s, idx, unsafe.Pointer(&v[0]), C.int(len(v)))
			}
		case time.Time:
			ts := v.UTC().Format(time.RFC3339Nano)
			cs := C.CString(ts)
			rc = C.bind_text(s.s, idx, cs, C.int(len(ts)))
			C.free(unsafe.Pointer(cs))
		default:
			return fmt.Errorf("devsqlite: unsupported argument type %T", v)
		}
		if rc != C.SQLITE_OK {
			return s.c.err(rc)
		}
	}
	return nil
}

func (s *stmt) exec(args []driver.NamedValue) (driver.Result, error) {
	if err := s.bind(args); err != nil {
		return nil, err
	}
	for {
		rc := C.sqlite3_step(s.s)
		switch rc {
		case C.SQLITE_ROW:
			continue
		case C.SQLITE_DONE:
			return result{
				id:      int64(C.sqlite3_last_insert_rowid(s.c.db)),
				changes: int64(C.sqlite3_changes(s.c.db)),
			}, nil
		default:
			err := s.c.err(rc)
			C.sqlite3_reset(s.s)
			return nil, err
		}
	}
}

func (s *stmt) query(args []driver.NamedValue) (driver.Rows, error) {
	if err := s.bind(args); err != nil {
		if s.closeWithRows {
			s.Close()
		}
		return nil, err
	}
	n := int(C.sqlite3_column_count(s.s))
	cols := make([]string, n)
	for i := range cols {
		cols[i] = C.GoString(C.sqlite3_column_name(s.s, C.int(i)))
	}
	return &rows{s: s, cols: cols}, nil
}

type rows struct {
	s    *stmt
	cols []string
	done bool
}

func (r *rows) Columns() []string { return r.cols }

func (r *rows) Close() error {
	if r.s.closeWithRows {
		return r.s.Close()
	}
	C.sqlite3_reset(r.s.s)
	return nil
}

func (r *rows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	rc := C.sqlite3_step(r.s.s)
	switch rc {
	case C.SQLITE_DONE:
		r.done = true
		return io.EOF
	case C.SQLITE_ROW:
	default:
		return r.s.c.err(rc)
	}
	for i := range dest {
		ci := C.int(i)
		switch C.sqlite3_column_type(r.s.s, ci) {
		case C.SQLITE_NULL:
			dest[i] = nil
		case C.SQLITE_INTEGER:
			dest[i] = int64(C.sqlite3_column_int64(r.s.s, ci))
		case C.SQLITE_FLOAT:
			dest[i] = float64(C.sqlite3_column_double(r.s.s, ci))
		case C.SQLITE_TEXT:
			n := C.sqlite3_column_bytes(r.s.s, ci)
			dest[i] = C.GoStringN((*C.char)(unsafe.Pointer(C.sqlite3_column_text(r.s.s, ci))), n)
		default:
			n := C.sqlite3_column_bytes(r.s.s, ci)
			p := C.sqlite3_column_blob(r.s.s, ci)
			if n == 0 || p == nil {
				dest[i] = []byte{}
			} else {
				dest[i] = C.GoBytes(p, n)
			}
		}
	}
	return nil
}

type result struct{ id, changes int64 }

func (r result) LastInsertId() (int64, error) { return r.id, nil }
func (r result) RowsAffected() (int64, error) { return r.changes, nil }
