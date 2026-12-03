// Package audit writes the append-only administrative audit log as a keyed
// hash chain: every entry's MAC covers the previous entry's MAC and the
// entry's canonical JSON. The key is a data key sealed in the vault, so a
// party holding only the database cannot forge or re-chain entries; the
// chain head is written to the system log hourly as an external anchor.
package audit

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
)

// Actor identifies who performed an action.
type Actor struct {
	Type string // user | token | system
	ID   *int64
	Name string
	IP   string
}

// System is the actor for automatic actions.
var System = Actor{Type: "system", Name: "system"}

// Log appends and verifies audit entries.
type Log struct {
	db  *store.DB
	key []byte
	log *slog.Logger
	mu  sync.Mutex
}

// New returns an audit log.
func New(db *store.DB, key []byte, log *slog.Logger) *Log { return &Log{db: db, key: key, log: log} }

// sensitive key fragments are redacted from details.
var sensitive = []string{"password", "secret", "token", "private", "key_pem", "url"}

// Redact returns a copy of detail with sensitive values replaced.
func Redact(detail map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range detail {
		lk := strings.ToLower(k)
		red := false
		for _, s := range sensitive {
			if strings.Contains(lk, s) && !strings.HasSuffix(lk, "_display") && !strings.HasSuffix(lk, "_configured") && !strings.HasSuffix(lk, "_id") {
				red = true
				break
			}
		}
		switch {
		case red && v != nil && v != "":
			out[k] = "[redacted]"
		case !red:
			if m, ok := v.(map[string]any); ok {
				out[k] = Redact(m)
			} else {
				out[k] = v
			}
		default:
			out[k] = v
		}
	}
	return out
}

func canonical(e *store.AuditEntry) []byte {
	// Fixed field order; detail is already canonical JSON (sorted keys).
	type c struct {
		ID         int64           `json:"id"`
		TS         int64           `json:"ts"`
		ActorType  string          `json:"actor_type"`
		ActorID    *int64          `json:"actor_id"`
		ActorName  string          `json:"actor_name"`
		RemoteIP   *string         `json:"remote_ip"`
		Action     string          `json:"action"`
		TargetType *string         `json:"target_type"`
		TargetID   *string         `json:"target_id"`
		Outcome    string          `json:"outcome"`
		Detail     json.RawMessage `json:"detail"`
	}
	b, _ := json.Marshal(c{e.ID, e.TS, e.ActorType, e.ActorID, e.ActorName, e.RemoteIP, e.Action, e.TargetType, e.TargetID, e.Outcome, json.RawMessage(e.Detail)})
	return b
}

func (l *Log) mac(prev []byte, e *store.AuditEntry) []byte {
	m := hmac.New(sha256.New, l.key)
	m.Write(prev)
	m.Write(canonical(e))
	return m.Sum(nil)
}

func canonicalJSON(v map[string]any) string {
	// encoding/json sorts map keys, which makes map encoding canonical.
	if v == nil {
		return "{}"
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func nilIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// Record appends an entry. outcome is success, failure or denied.
func (l *Log) Record(ctx context.Context, a Actor, action, targetType, targetID, outcome string, detail map[string]any) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.db.Tx(ctx, func(tx store.Tx) error {
		lastID, prev, err := l.db.LastAudit(ctx, tx)
		if err != nil {
			return err
		}
		if prev == nil {
			prev = make([]byte, 32)
		}
		e := &store.AuditEntry{ID: lastID + 1, TS: store.Now(), ActorType: a.Type, ActorID: a.ID, ActorName: a.Name, RemoteIP: nilIfEmpty(a.IP),
			Action: action, TargetType: nilIfEmpty(targetType), TargetID: nilIfEmpty(targetID), Outcome: outcome,
			Detail: canonicalJSON(Redact(detail)), PrevMAC: prev}
		e.MAC = l.mac(prev, e)
		_, err = tx.ExecContext(ctx, `INSERT INTO audit_log (id, ts, actor_type, actor_id, actor_name, remote_ip, action, target_type, target_id, outcome, detail, prev_mac, mac)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, e.ID, e.TS, e.ActorType, e.ActorID, e.ActorName, e.RemoteIP, e.Action,
			e.TargetType, e.TargetID, e.Outcome, e.Detail, e.PrevMAC, e.MAC)
		return err
	})
}

// Result is a chain verification result.
type Result struct {
	Valid    bool   `json:"valid"`
	Entries  int64  `json:"entries"`
	HeadID   int64  `json:"head_id"`
	HeadMAC  string `json:"head_mac"`
	BrokenAt int64  `json:"broken_at,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// Verify recomputes the whole chain.
func (l *Log) Verify(ctx context.Context) (Result, error) {
	var r Result
	prev := make([]byte, 32)
	r.Valid = true
	err := l.db.EachAudit(ctx, func(e *store.AuditEntry) error {
		if !r.Valid {
			return nil
		}
		r.Entries++
		switch {
		case !hmac.Equal(e.PrevMAC, prev):
			r.Valid, r.BrokenAt, r.Reason = false, e.ID, "previous MAC does not match the preceding entry (entry removed or reordered)"
		case !hmac.Equal(e.MAC, l.mac(prev, e)):
			r.Valid, r.BrokenAt, r.Reason = false, e.ID, "entry MAC does not match its content (entry modified)"
		}
		prev = e.MAC
		r.HeadID, r.HeadMAC = e.ID, hex.EncodeToString(e.MAC)
		return nil
	})
	return r, err
}

// Anchor writes the chain head to the system log (journald).
func (l *Log) Anchor(ctx context.Context) {
	id, mac, err := l.db.LastAudit(ctx, l.db.R)
	if err != nil || id == 0 {
		return
	}
	l.log.Info("audit chain anchor", "audit_head_id", id, "audit_head_mac", hex.EncodeToString(mac))
}

// Diff returns the changed fields between two flat maps (for update entries).
func Diff(before, after map[string]any) map[string]any {
	out := map[string]any{}
	keys := map[string]bool{}
	for k := range before {
		keys[k] = true
	}
	for k := range after {
		keys[k] = true
	}
	ks := make([]string, 0, len(keys))
	for k := range keys {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	for _, k := range ks {
		b, a := fmt.Sprint(before[k]), fmt.Sprint(after[k])
		if b != a {
			out[k] = map[string]any{"from": before[k], "to": after[k]}
		}
	}
	return out
}
