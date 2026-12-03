package store

import (
	"context"
	"database/sql"
	"strings"
)

var msgCols = selectList[Message]("")
var rcptCols = selectList[Recipient]("")

// InsertMessage stores a message, its recipients and log events in q
// (which must be a transaction).
func (db *DB) InsertMessage(ctx context.Context, q Execer, m *Message, rcpts []Recipient) error {
	if _, err := insert(ctx, q, "messages", m); err != nil {
		return err
	}
	for i := range rcpts {
		rcpts[i].MessageID = m.ID
		rcpts[i].UpdatedAt = m.CreatedAt
		if rcpts[i].State == "" {
			rcpts[i].State = "pending"
		}
		id, err := insert(ctx, q, "message_recipients", &rcpts[i], "id")
		if err != nil {
			return err
		}
		rcpts[i].ID = id
	}
	return nil
}

// Message loads a message.
func (db *DB) Message(ctx context.Context, id string) (Message, error) {
	return one[Message](ctx, db.W, "SELECT "+msgCols+" FROM messages WHERE id = ?", id)
}

// MessageTx loads a message within a transaction.
func (db *DB) MessageTx(ctx context.Context, q Execer, id string) (Message, error) {
	return one[Message](ctx, q, "SELECT "+msgCols+" FROM messages WHERE id = ?", id)
}

// UpdateMessage writes the given columns.
func (db *DB) UpdateMessage(ctx context.Context, q Execer, m *Message, cols ...string) error {
	m.UpdatedAt = Now()
	return update(ctx, q, "messages", "id", m, append(cols, "updated_at")...)
}

// Recipients loads a message's recipients.
func (db *DB) Recipients(ctx context.Context, q Execer, msgID string) ([]Recipient, error) {
	return all[Recipient](ctx, q, "SELECT "+rcptCols+" FROM message_recipients WHERE message_id = ? ORDER BY id", msgID)
}

// UpdateRecipient writes the given columns.
func (db *DB) UpdateRecipient(ctx context.Context, q Execer, r *Recipient, cols ...string) error {
	r.UpdatedAt = Now()
	return update(ctx, q, "message_recipients", "id", r, append(cols, "updated_at")...)
}

// InsertAttempt records a delivery attempt.
func (db *DB) InsertAttempt(ctx context.Context, q Execer, a *Attempt) error {
	id, err := insert(ctx, q, "delivery_attempts", a, "id")
	a.ID = id
	return err
}

// Attempts lists a message's attempts, newest first.
func (db *DB) Attempts(ctx context.Context, msgID string) ([]Attempt, error) {
	return all[Attempt](ctx, db.R, "SELECT "+selectList[Attempt]("")+" FROM delivery_attempts WHERE message_id = ? ORDER BY attempt DESC, id DESC LIMIT 50", msgID)
}

// ClaimDue leases up to limit due messages to owner. systemOnly restricts
// the claim to the system lane (administrator alerts, test messages).
func (db *DB) ClaimDue(ctx context.Context, owner string, now, leaseUntil int64, limit int, systemOnly bool) ([]Message, error) {
	var out []Message
	err := db.Tx(ctx, func(tx *sql.Tx) error {
		q := "SELECT id FROM messages WHERE next_attempt_at IS NOT NULL AND next_attempt_at <= ?"
		if systemOnly {
			q += " AND is_system = 1"
		}
		q += " ORDER BY next_attempt_at LIMIT ?"
		rows, err := tx.QueryContext(ctx, q, now, limit)
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			rows.Scan(&id)
			ids = append(ids, id)
		}
		rows.Close()
		for _, id := range ids {
			n, err := exec(ctx, tx, `UPDATE messages SET state = 'delivering', next_attempt_at = NULL, lease_owner = ?, lease_until = ?,
				attempts = attempts + 1, updated_at = ? WHERE id = ? AND state IN ('queued', 'deferred')`, owner, leaseUntil, now, id)
			if err != nil {
				return err
			}
			if n == 1 {
				m, err := one[Message](ctx, tx, "SELECT "+msgCols+" FROM messages WHERE id = ?", id)
				if err != nil {
					return err
				}
				out = append(out, m)
			}
		}
		return nil
	})
	return out, err
}

// RenewLease extends a lease held by owner.
func (db *DB) RenewLease(ctx context.Context, id, owner string, until int64) error {
	_, err := exec(ctx, db.W, "UPDATE messages SET lease_until = ? WHERE id = ? AND lease_owner = ? AND state = 'delivering'", until, id, owner)
	return err
}

// ReleaseExpiredLeases returns messages whose lease expired to the queue.
func (db *DB) ReleaseExpiredLeases(ctx context.Context, now int64) (int64, error) {
	return exec(ctx, db.W, `UPDATE messages SET state = 'deferred', next_attempt_at = ?, lease_owner = NULL, lease_until = NULL, updated_at = ?
		WHERE state = 'delivering' AND lease_until < ?`, now, now, now)
}

// ReleaseAllLeases returns every leased message to the queue (startup).
func (db *DB) ReleaseAllLeases(ctx context.Context, now int64) (int64, error) {
	return exec(ctx, db.W, `UPDATE messages SET state = 'deferred', next_attempt_at = ?, lease_owner = NULL, lease_until = NULL, updated_at = ?
		WHERE state = 'delivering'`, now, now)
}

// ExpireDue returns queued/deferred messages past their TTL.
func (db *DB) ExpireDue(ctx context.Context, now int64, limit int) ([]Message, error) {
	return all[Message](ctx, db.W, "SELECT "+msgCols+" FROM messages WHERE state IN ('queued', 'deferred') AND expires_at <= ? LIMIT ?", now, limit)
}

// MessageFilter selects queue entries.
type MessageFilter struct {
	States   []string
	ClientID int64
	Query    string
	Limit    int
	Before   *Cursor
}

// Cursor is a keyset pagination position (time, id).
type Cursor struct {
	TS int64
	ID string
}

// Messages lists queue entries, newest first.
func (db *DB) Messages(ctx context.Context, f MessageFilter) ([]Message, error) {
	var where []string
	var args []any
	if len(f.States) > 0 {
		where = append(where, "state IN ("+placeholders(len(f.States))+")")
		for _, s := range f.States {
			args = append(args, s)
		}
	}
	if f.ClientID > 0 {
		where = append(where, "client_id = ?")
		args = append(args, f.ClientID)
	}
	if f.Query != "" {
		where = append(where, "(id = ? OR envelope_from LIKE ? ESCAPE '\\' OR original_envelope_from LIKE ? ESCAPE '\\' OR subject LIKE ? ESCAPE '\\' OR id IN (SELECT message_id FROM message_recipients WHERE address LIKE ? ESCAPE '\\'))")
		like := "%" + escapeLike(f.Query) + "%"
		args = append(args, f.Query, like, like, like, like)
	}
	if f.Before != nil {
		where = append(where, "(received_at < ? OR (received_at = ? AND id < ?))")
		args = append(args, f.Before.TS, f.Before.TS, f.Before.ID)
	}
	q := "SELECT " + msgCols + " FROM messages"
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY received_at DESC, id DESC LIMIT ?"
	args = append(args, f.Limit)
	return all[Message](ctx, db.R, q, args...)
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// QueueCount is a count per state.
type QueueCount struct {
	State string `db:"state"`
	N     int64  `db:"n"`
}

// QueueCounts counts messages per non-final state.
func (db *DB) QueueCounts(ctx context.Context) (map[string]int64, error) {
	rows, err := all[QueueCount](ctx, db.R, "SELECT state, count(*) AS n FROM messages WHERE finalized_at IS NULL OR state IN ('dlq', 'failed') GROUP BY state")
	m := map[string]int64{}
	for _, r := range rows {
		m[r.State] = r.N
	}
	return m, err
}

// ClientQueueCounts counts pending messages per client.
func (db *DB) ClientQueueCounts(ctx context.Context) (map[int64]int64, error) {
	type row struct {
		ClientID int64 `db:"client_id"`
		N        int64 `db:"n"`
	}
	rows, err := all[row](ctx, db.R, "SELECT client_id, count(*) AS n FROM messages WHERE state IN ('queued', 'delivering', 'deferred', 'quarantined') GROUP BY client_id")
	m := map[int64]int64{}
	for _, r := range rows {
		m[r.ClientID] = r.N
	}
	return m, err
}

// OldestPending returns the received_at of the oldest undelivered message (0 if none).
func (db *DB) OldestPending(ctx context.Context) (int64, error) {
	v, err := scalar[sql.NullInt64](ctx, db.R, "SELECT min(received_at) FROM messages WHERE state IN ('queued', 'delivering', 'deferred')")
	return v.Int64, err
}

// SpoolPaths returns the spool paths of messages whose body is still kept.
func (db *DB) SpoolPaths(ctx context.Context) (map[string]string, error) {
	type row struct {
		ID   string `db:"id"`
		Path string `db:"spool_path"`
	}
	rows, err := all[row](ctx, db.R, "SELECT id, spool_path FROM messages WHERE spool_path <> ''")
	m := map[string]string{}
	for _, r := range rows {
		m[r.Path] = r.ID
	}
	return m, err
}

// FinalizedBefore returns messages finalized before ts in a final state whose
// spool file can be removed (delivered/failed: metadata kept, body dropped).
func (db *DB) FinalizedWithBody(ctx context.Context, states []string, before int64, limit int) ([]Message, error) {
	args := []any{}
	for _, s := range states {
		args = append(args, s)
	}
	args = append(args, before, limit)
	return all[Message](ctx, db.W, "SELECT "+msgCols+" FROM messages WHERE state IN ("+placeholders(len(states))+") AND spool_path <> '' AND finalized_at IS NOT NULL AND finalized_at < ? LIMIT ?", args...)
}

// DeleteMessages removes message rows (recipients and attempts cascade).
func (db *DB) DeleteMessages(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	_, err := exec(ctx, db.W, "DELETE FROM messages WHERE id IN ("+placeholders(len(ids))+")", args...)
	return err
}

// OldFinalMessages returns IDs of finalized messages older than before.
func (db *DB) OldFinalMessages(ctx context.Context, states []string, before int64, limit int) ([]Message, error) {
	args := []any{}
	for _, s := range states {
		args = append(args, s)
	}
	args = append(args, before, limit)
	return all[Message](ctx, db.W, "SELECT "+msgCols+" FROM messages WHERE state IN ("+placeholders(len(states))+") AND coalesce(finalized_at, received_at) < ? LIMIT ?", args...)
}

// RecentDeliveryStats returns, per client, attempts and permanent upstream
// rejections since ts (circuit-breaker input).
func (db *DB) RejectStats(ctx context.Context, since int64) (map[int64][2]int64, error) {
	type row struct {
		ClientID int64 `db:"client_id"`
		Total    int64 `db:"total"`
		Rejected int64 `db:"rejected"`
	}
	rows, err := all[row](ctx, db.R, `SELECT client_id, count(*) AS total, sum(event = 'failed' AND smtp_code >= 500) AS rejected
		FROM delivery_log WHERE ts >= ? AND event IN ('delivered', 'failed') AND client_id IS NOT NULL GROUP BY client_id`, since)
	m := map[int64][2]int64{}
	for _, r := range rows {
		m[r.ClientID] = [2]int64{r.Total, r.Rejected}
	}
	return m, err
}
