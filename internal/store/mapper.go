package store

import (
	"context"
	"database/sql"
	"fmt"
	"reflect"
	"strings"
	"sync"
)

// A tiny row mapper: struct fields tagged `db:"column"` are matched to result
// columns by name. Writes use explicit SQL generated from the same tags.
// The option `db:"column,zeronull"` maps an int64 zero value to SQL NULL.

type fieldMeta struct {
	cols     []string
	index    map[string]int
	zeroNull map[int]bool
}

// zeroNullScanner scans NULL into the zero value of an int64 field.
type zeroNullScanner struct{ v reflect.Value }

func (z zeroNullScanner) Scan(src any) error {
	switch x := src.(type) {
	case nil:
		z.v.SetInt(0)
	case int64:
		z.v.SetInt(x)
	default:
		return fmt.Errorf("store: cannot scan %T into int64", src)
	}
	return nil
}

func (m *fieldMeta) arg(rv reflect.Value, idx int) any {
	f := rv.Field(idx)
	if m.zeroNull[idx] && f.Int() == 0 {
		return nil
	}
	return f.Interface()
}

var metaCache sync.Map

func metaOf(t reflect.Type) *fieldMeta {
	if m, ok := metaCache.Load(t); ok {
		return m.(*fieldMeta)
	}
	m := &fieldMeta{index: map[string]int{}, zeroNull: map[int]bool{}}
	for i := 0; i < t.NumField(); i++ {
		tag := t.Field(i).Tag.Get("db")
		if tag == "" || tag == "-" {
			continue
		}
		name, opt, _ := strings.Cut(tag, ",")
		if opt == "zeronull" {
			m.zeroNull[i] = true
		}
		m.cols = append(m.cols, name)
		m.index[name] = i
	}
	metaCache.Store(t, m)
	return m
}

// columns returns the db columns of T, excluding skip.
func columns[T any](skip ...string) []string {
	var zero T
	m := metaOf(reflect.TypeOf(zero))
	var out []string
outer:
	for _, c := range m.cols {
		for _, s := range skip {
			if c == s {
				continue outer
			}
		}
		out = append(out, c)
	}
	return out
}

// selectList returns "a, b, c" for T, optionally prefixed with a table alias.
func selectList[T any](alias string) string {
	cols := columns[T]()
	if alias != "" {
		for i, c := range cols {
			cols[i] = alias + "." + c
		}
	}
	return strings.Join(cols, ", ")
}

func scanInto[T any](rows *sql.Rows) ([]T, error) {
	defer rows.Close()
	names, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var zero T
	t := reflect.TypeOf(zero)
	m := metaOf(t)
	var out []T
	var discard any
	for rows.Next() {
		var v T
		rv := reflect.ValueOf(&v).Elem()
		ptrs := make([]any, len(names))
		for i, n := range names {
			if idx, ok := m.index[n]; ok {
				if m.zeroNull[idx] {
					ptrs[i] = zeroNullScanner{rv.Field(idx)}
				} else {
					ptrs[i] = rv.Field(idx).Addr().Interface()
				}
			} else {
				ptrs[i] = &discard
			}
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// all runs a query and maps every row to T.
func all[T any](ctx context.Context, q Execer, query string, args ...any) ([]T, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	return scanInto[T](rows)
}

// one runs a query and maps the first row; ErrNotFound if there is none.
func one[T any](ctx context.Context, q Execer, query string, args ...any) (T, error) {
	var zero T
	rows, err := all[T](ctx, q, query, args...)
	if err != nil {
		return zero, err
	}
	if len(rows) == 0 {
		return zero, ErrNotFound
	}
	return rows[0], nil
}

// insert inserts v into table, skipping the given columns (typically the
// auto-increment id), and returns the new rowid.
func insert(ctx context.Context, q Execer, table string, v any, skip ...string) (int64, error) {
	rv := reflect.Indirect(reflect.ValueOf(v))
	m := metaOf(rv.Type())
	var cols []string
	var args []any
outer:
	for _, c := range m.cols {
		for _, s := range skip {
			if s == c {
				continue outer
			}
		}
		cols = append(cols, c)
		args = append(args, m.arg(rv, m.index[c]))
	}
	qs := strings.TrimSuffix(strings.Repeat("?, ", len(cols)), ", ")
	res, err := q.ExecContext(ctx, fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)", table, strings.Join(cols, ", "), qs), args...)
	if err != nil {
		return 0, wrap(err)
	}
	return res.LastInsertId()
}

// update sets the given columns of v in table where key = v.key.
func update(ctx context.Context, q Execer, table, key string, v any, cols ...string) error {
	rv := reflect.Indirect(reflect.ValueOf(v))
	m := metaOf(rv.Type())
	var sets []string
	var args []any
	for _, c := range cols {
		idx, ok := m.index[c]
		if !ok {
			return fmt.Errorf("store: unknown column %s", c)
		}
		sets = append(sets, c+" = ?")
		args = append(args, m.arg(rv, idx))
	}
	args = append(args, rv.Field(m.index[key]).Interface())
	res, err := q.ExecContext(ctx, fmt.Sprintf("UPDATE %s SET %s WHERE %s = ?", table, strings.Join(sets, ", "), key), args...)
	if err != nil {
		return wrap(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// exec runs a statement and maps constraint errors.
func exec(ctx context.Context, q Execer, query string, args ...any) (int64, error) {
	res, err := q.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, wrap(err)
	}
	return res.RowsAffected()
}

// scalar returns a single value.
func scalar[T any](ctx context.Context, q Execer, query string, args ...any) (T, error) {
	var v T
	err := q.QueryRowContext(ctx, query, args...).Scan(&v)
	return v, wrap(err)
}

func placeholders(n int) string { return strings.TrimSuffix(strings.Repeat("?, ", n), ", ") }
