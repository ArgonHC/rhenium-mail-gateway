package store

import (
	"context"
	"database/sql"
	"strings"
)

var logCols = selectList[LogEvent]("")

// InsertLog appends delivery-log events.
func (db *DB) InsertLog(ctx context.Context, q Execer, events ...*LogEvent) error {
	for _, e := range events {
		if e.TS == 0 {
			e.TS = Now()
		}
		id, err := insert(ctx, q, "delivery_log", e, "id")
		if err != nil {
			return err
		}
		e.ID = id
	}
	return nil
}

// LogFilter selects delivery-log events.
type LogFilter struct {
	From, To   int64
	Query      string
	Events     []string
	ClientIDs  []int64
	UpstreamID int64
	Sender     string
	Recipient  string
	MessageID  string
	CodeClass  int // 2, 4 or 5
	Code       int
	Limit      int
	BeforeTS   int64
	BeforeID   int64
}

func (f LogFilter) where() (string, []any) {
	var w []string
	var a []any
	add := func(cond string, args ...any) { w = append(w, cond); a = append(a, args...) }
	if f.From > 0 {
		add("ts >= ?", f.From)
	}
	if f.To > 0 {
		add("ts <= ?", f.To)
	}
	if f.Query != "" {
		add("id IN (SELECT rowid FROM delivery_log_fts WHERE delivery_log_fts MATCH ?)", `"`+strings.ReplaceAll(f.Query, `"`, `""`)+`"`)
	}
	if len(f.Events) > 0 {
		args := make([]any, len(f.Events))
		for i, e := range f.Events {
			args[i] = e
		}
		add("event IN ("+placeholders(len(args))+")", args...)
	}
	if len(f.ClientIDs) > 0 {
		args := make([]any, len(f.ClientIDs))
		for i, e := range f.ClientIDs {
			args[i] = e
		}
		add("client_id IN ("+placeholders(len(args))+")", args...)
	}
	if f.UpstreamID > 0 {
		add("upstream_id = ?", f.UpstreamID)
	}
	if f.Sender != "" {
		add("(sender = ? COLLATE NOCASE OR original_sender = ? COLLATE NOCASE)", f.Sender, f.Sender)
	}
	if f.Recipient != "" {
		add("recipient = ? COLLATE NOCASE", f.Recipient)
	}
	if f.MessageID != "" {
		add("message_id = ?", f.MessageID)
	}
	if f.Code > 0 {
		add("smtp_code = ?", f.Code)
	} else if f.CodeClass >= 2 && f.CodeClass <= 5 {
		add("smtp_code >= ? AND smtp_code < ?", f.CodeClass*100, f.CodeClass*100+100)
	}
	if f.BeforeTS > 0 {
		add("(ts < ? OR (ts = ? AND id < ?))", f.BeforeTS, f.BeforeTS, f.BeforeID)
	}
	if len(w) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(w, " AND "), a
}

// Logs searches the delivery log, newest first.
func (db *DB) Logs(ctx context.Context, f LogFilter) ([]LogEvent, error) {
	w, args := f.where()
	if f.Limit <= 0 {
		f.Limit = 50
	}
	return all[LogEvent](ctx, db.R, "SELECT "+logCols+" FROM delivery_log"+w+" ORDER BY ts DESC, id DESC LIMIT ?", append(args, f.Limit)...)
}

// Log loads one event.
func (db *DB) Log(ctx context.Context, id int64) (LogEvent, error) {
	return one[LogEvent](ctx, db.R, "SELECT "+logCols+" FROM delivery_log WHERE id = ?", id)
}

// EachLog streams matching events to fn (exports), newest first.
func (db *DB) EachLog(ctx context.Context, f LogFilter, max int, fn func(*LogEvent) error) error {
	w, args := f.where()
	rows, err := db.R.QueryContext(ctx, "SELECT "+logCols+" FROM delivery_log"+w+" ORDER BY ts DESC, id DESC LIMIT ?", append(args, max)...)
	if err != nil {
		return err
	}
	evs, err := scanInto[LogEvent](rows)
	if err != nil {
		return err
	}
	for i := range evs {
		if err := fn(&evs[i]); err != nil {
			return err
		}
	}
	return nil
}

// PruneLogs deletes events older than before in batches.
func (db *DB) PruneLogs(ctx context.Context, before int64, batch int) (int64, error) {
	var total int64
	for {
		n, err := exec(ctx, db.W, "DELETE FROM delivery_log WHERE id IN (SELECT id FROM delivery_log WHERE ts < ? LIMIT ?)", before, batch)
		if err != nil {
			return total, err
		}
		total += n
		if n < int64(batch) {
			return total, nil
		}
	}
}

// ---------------------------------------------------------------- protection

// Breakers lists circuit breakers.
func (db *DB) Breakers(ctx context.Context) ([]Breaker, error) {
	return all[Breaker](ctx, db.R, "SELECT "+selectList[Breaker]("")+" FROM circuit_breakers")
}

// PutBreaker upserts a breaker.
func (db *DB) PutBreaker(ctx context.Context, b *Breaker) error {
	b.UpdatedAt = Now()
	cols := columns[Breaker]()
	sets := make([]string, 0, len(cols))
	for _, c := range cols[1:] {
		sets = append(sets, c+" = excluded."+c)
	}
	_, err := exec(ctx, db.W, "INSERT INTO circuit_breakers ("+strings.Join(cols, ", ")+") VALUES ("+placeholders(len(cols))+
		") ON CONFLICT(client_id) DO UPDATE SET "+strings.Join(sets, ", "),
		b.ClientID, b.State, b.Reason, b.OpenedBy, b.OpenedAt, b.ReopenAt, b.HalfOpenAt, b.ClosedAt, b.TripCount, b.LastAlertAt, b.UpdatedAt)
	return err
}

// AddProtectionEvent records a protection decision.
func (db *DB) AddProtectionEvent(ctx context.Context, e *ProtectionEvent) error {
	if e.TS == 0 {
		e.TS = Now()
	}
	if e.Detail == "" {
		e.Detail = "{}"
	}
	if e.Count == 0 {
		e.Count = 1
	}
	_, err := insert(ctx, db.W, "protection_events", e, "id")
	return err
}

// ProtectionEvents lists events, newest first.
func (db *DB) ProtectionEvents(ctx context.Context, clientID int64, kind string, from, beforeID int64, limit int) ([]ProtectionEvent, error) {
	q := "SELECT " + selectList[ProtectionEvent]("") + " FROM protection_events WHERE ts >= ?"
	args := []any{from}
	if clientID > 0 {
		q += " AND client_id = ?"
		args = append(args, clientID)
	}
	if kind != "" {
		q += " AND kind = ?"
		args = append(args, kind)
	}
	if beforeID > 0 {
		q += " AND id < ?"
		args = append(args, beforeID)
	}
	return all[ProtectionEvent](ctx, db.R, q+" ORDER BY id DESC LIMIT ?", append(args, limit)...)
}

// ---------------------------------------------------------------- statistics

// AddStats adds counters to stats_minute rows.
func (db *DB) AddStats(ctx context.Context, rows []Stat) error {
	if len(rows) == 0 {
		return nil
	}
	return db.Tx(ctx, func(tx *sql.Tx) error {
		for _, s := range rows {
			if _, err := exec(ctx, tx, `INSERT INTO stats_minute (bucket, client_id, accepted, delivered, deferred, failed, rejected, suppressed, bytes_in)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(bucket, client_id) DO UPDATE SET
				accepted = accepted + excluded.accepted, delivered = delivered + excluded.delivered,
				deferred = deferred + excluded.deferred, failed = failed + excluded.failed,
				rejected = rejected + excluded.rejected, suppressed = suppressed + excluded.suppressed,
				bytes_in = bytes_in + excluded.bytes_in`,
				s.Bucket, s.ClientID, s.Accepted, s.Delivered, s.Deferred, s.Failed, s.Rejected, s.Suppressed, s.BytesIn); err != nil {
				return err
			}
		}
		return nil
	})
}

// RollupHours recomputes stats_hour for hours in [fromHour, toHour).
func (db *DB) RollupHours(ctx context.Context, fromHour, toHour int64) error {
	_, err := exec(ctx, db.W, `INSERT INTO stats_hour (bucket, client_id, accepted, delivered, deferred, failed, rejected, suppressed, bytes_in)
		SELECT bucket / 60, client_id, sum(accepted), sum(delivered), sum(deferred), sum(failed), sum(rejected), sum(suppressed), sum(bytes_in)
		FROM stats_minute WHERE bucket >= ? AND bucket < ? GROUP BY bucket / 60, client_id
		ON CONFLICT(bucket, client_id) DO UPDATE SET accepted = excluded.accepted, delivered = excluded.delivered,
		deferred = excluded.deferred, failed = excluded.failed, rejected = excluded.rejected,
		suppressed = excluded.suppressed, bytes_in = excluded.bytes_in`, fromHour*60, toHour*60)
	return err
}

// StatSeries returns per-bucket totals (all clients or one) from stats_minute
// (hourly=false) or stats_hour, for buckets in [from, to].
func (db *DB) StatSeries(ctx context.Context, hourly bool, from, to, clientID int64) ([]Stat, error) {
	table := "stats_minute"
	if hourly {
		table = "stats_hour"
	}
	q := "SELECT bucket, 0 AS client_id, sum(accepted) AS accepted, sum(delivered) AS delivered, sum(deferred) AS deferred, sum(failed) AS failed, sum(rejected) AS rejected, sum(suppressed) AS suppressed, sum(bytes_in) AS bytes_in FROM " + table + " WHERE bucket >= ? AND bucket <= ?"
	args := []any{from, to}
	if clientID > 0 {
		q += " AND client_id = ?"
		args = append(args, clientID)
	}
	return all[Stat](ctx, db.R, q+" GROUP BY bucket ORDER BY bucket", args...)
}

// ClientTotals sums counters per client since a minute bucket.
func (db *DB) ClientTotals(ctx context.Context, sinceMinute int64) (map[int64]Stat, error) {
	rows, err := all[Stat](ctx, db.R, `SELECT 0 AS bucket, client_id, sum(accepted) AS accepted, sum(delivered) AS delivered, sum(deferred) AS deferred,
		sum(failed) AS failed, sum(rejected) AS rejected, sum(suppressed) AS suppressed, sum(bytes_in) AS bytes_in
		FROM stats_minute WHERE bucket >= ? GROUP BY client_id`, sinceMinute)
	m := map[int64]Stat{}
	for _, r := range rows {
		m[r.ClientID] = r
	}
	return m, err
}

// AcceptedSince returns accepted counts per client since a minute bucket,
// from minute stats (and hour stats for older periods) — used to rebuild
// rate-limit windows after a restart.
func (db *DB) AcceptedSince(ctx context.Context, sinceMinute int64) (map[int64][]Stat, error) {
	rows, err := all[Stat](ctx, db.R, "SELECT bucket, client_id, accepted FROM stats_minute WHERE bucket >= ? AND accepted > 0 ORDER BY bucket", sinceMinute)
	m := map[int64][]Stat{}
	for _, r := range rows {
		m[r.ClientID] = append(m[r.ClientID], r)
	}
	return m, err
}

// PutQueueSample stores a queue sample.
func (db *DB) PutQueueSample(ctx context.Context, s QueueSample) error {
	_, err := exec(ctx, db.W, `INSERT INTO queue_samples (bucket, queued, delivering, deferred, quarantined, dlq, oldest_age_s, spool_bytes)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(bucket) DO UPDATE SET queued = excluded.queued, delivering = excluded.delivering,
		deferred = excluded.deferred, quarantined = excluded.quarantined, dlq = excluded.dlq, oldest_age_s = excluded.oldest_age_s,
		spool_bytes = excluded.spool_bytes`, s.Bucket, s.Queued, s.Delivering, s.Deferred, s.Quarantined, s.DLQ, s.OldestAgeS, s.SpoolBytes)
	return err
}

// QueueSamples returns samples in [from, to] (minute buckets).
func (db *DB) QueueSamples(ctx context.Context, from, to int64) ([]QueueSample, error) {
	return all[QueueSample](ctx, db.R, "SELECT "+selectList[QueueSample]("")+" FROM queue_samples WHERE bucket >= ? AND bucket <= ? ORDER BY bucket", from, to)
}

// Prune removes rows older than the given cutoffs (milliseconds or buckets).
func (db *DB) Prune(ctx context.Context, protectionBefore, minuteBucketBefore, hourBucketBefore, alertBefore int64) error {
	for _, s := range []struct {
		q string
		v int64
	}{
		{"DELETE FROM protection_events WHERE ts < ?", protectionBefore},
		{"DELETE FROM stats_minute WHERE bucket < ?", minuteBucketBefore},
		{"DELETE FROM queue_samples WHERE bucket < ?", minuteBucketBefore},
		{"DELETE FROM stats_hour WHERE bucket < ?", hourBucketBefore},
		{"DELETE FROM alert_deliveries WHERE ts < ?", alertBefore},
	} {
		if _, err := exec(ctx, db.W, s.q, s.v); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------- audit

// LastAudit returns the id and MAC of the newest audit entry (0, nil if none).
func (db *DB) LastAudit(ctx context.Context, q Execer) (int64, []byte, error) {
	var id int64
	var mac []byte
	err := q.QueryRowContext(ctx, "SELECT id, mac FROM audit_log ORDER BY id DESC LIMIT 1").Scan(&id, &mac)
	if err == sql.ErrNoRows {
		return 0, nil, nil
	}
	return id, mac, err
}

// InsertAudit appends an audit entry.
func (db *DB) InsertAudit(ctx context.Context, q Execer, e *AuditEntry) error {
	id, err := insert(ctx, q, "audit_log", e, "id")
	e.ID = id
	return err
}

// AuditFilter selects audit entries.
type AuditFilter struct {
	From, To   int64
	Actor      string
	Action     string
	TargetType string
	TargetID   string
	Outcome    string
	BeforeID   int64
	Limit      int
}

// Audit lists entries, newest first.
func (db *DB) Audit(ctx context.Context, f AuditFilter) ([]AuditEntry, error) {
	var w []string
	var a []any
	add := func(c string, v any) { w = append(w, c); a = append(a, v) }
	if f.From > 0 {
		add("ts >= ?", f.From)
	}
	if f.To > 0 {
		add("ts <= ?", f.To)
	}
	if f.Actor != "" {
		add("actor_name = ? COLLATE NOCASE", f.Actor)
	}
	if f.Action != "" {
		add("action LIKE ? ESCAPE '\\'", escapeLike(f.Action)+"%")
	}
	if f.TargetType != "" {
		add("target_type = ?", f.TargetType)
	}
	if f.TargetID != "" {
		add("target_id = ?", f.TargetID)
	}
	if f.Outcome != "" {
		add("outcome = ?", f.Outcome)
	}
	if f.BeforeID > 0 {
		add("id < ?", f.BeforeID)
	}
	q := "SELECT " + selectList[AuditEntry]("") + " FROM audit_log"
	if len(w) > 0 {
		q += " WHERE " + strings.Join(w, " AND ")
	}
	if f.Limit <= 0 {
		f.Limit = 50
	}
	return all[AuditEntry](ctx, db.R, q+" ORDER BY id DESC LIMIT ?", append(a, f.Limit)...)
}

// EachAudit streams all entries in ascending order.
func (db *DB) EachAudit(ctx context.Context, fn func(*AuditEntry) error) error {
	const page = 1000
	var after int64
	for {
		es, err := all[AuditEntry](ctx, db.R, "SELECT "+selectList[AuditEntry]("")+" FROM audit_log WHERE id > ? ORDER BY id LIMIT ?", after, page)
		if err != nil {
			return err
		}
		for i := range es {
			if err := fn(&es[i]); err != nil {
				return err
			}
			after = es[i].ID
		}
		if len(es) < page {
			return nil
		}
	}
}
