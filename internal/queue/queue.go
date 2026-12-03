// Package queue owns the message state machine: acceptance into the
// crash-safe queue, scheduling with leases, exponential backoff with jitter,
// expiry into the dead-letter queue, quarantine and the administrator
// actions retry, release and purge.
package queue

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/config"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/events"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/spool"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/telemetry"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/ulid"
)

// Recipient outcome statuses.
const (
	Delivered = "delivered"
	Deferred  = "deferred"
	Failed    = "failed"
)

// RcptResult is the outcome for one recipient.
type RcptResult struct {
	RecipientID  int64
	Address      string
	Status       string
	Code         int
	Enh          string
	Response     string
	UpstreamID   int64
	UpstreamName string
	LatencyMS    int64
	TLSVersion   string
}

// Outcome is the result of one delivery attempt of a message.
type Outcome struct {
	Results  []RcptResult
	Attempts []store.Attempt
	RouteID  *int64
	// Fatal errors move the message to the dead-letter queue immediately
	// (spool file missing or corrupt).
	Fatal error
}

// Deliverer performs delivery attempts.
type Deliverer interface {
	Deliver(ctx context.Context, m *store.Message, rcpts []store.Recipient) Outcome
}

// Queue is the scheduler.
type Queue struct {
	db         *store.DB
	spool      *spool.Spool
	bus        *events.Bus
	stats      *telemetry.Stats
	metrics    *telemetry.Metrics
	log        *slog.Logger
	settings   func() config.Runtime
	deliver    Deliverer
	clientName func(int64) string

	owner     string
	wake      chan struct{}
	inflight  atomic.Int64
	wg        sync.WaitGroup
	saturated atomic.Bool
	now       func() time.Time
}

// Options configure a Queue.
type Options struct {
	DB         *store.DB
	Spool      *spool.Spool
	Bus        *events.Bus
	Stats      *telemetry.Stats
	Metrics    *telemetry.Metrics
	Log        *slog.Logger
	Settings   func() config.Runtime
	Deliverer  Deliverer
	ClientName func(int64) string
}

// New returns a queue.
func New(o Options) *Queue {
	q := &Queue{db: o.DB, spool: o.Spool, bus: o.Bus, stats: o.Stats, metrics: o.Metrics, log: o.Log, settings: o.Settings,
		deliver: o.Deliverer, clientName: o.ClientName, owner: ulid.New(), wake: make(chan struct{}, 1), now: time.Now}
	if q.clientName == nil {
		q.clientName = func(int64) string { return "" }
	}
	name := q.clientName
	q.clientName = func(id int64) string {
		if id == 0 {
			return SystemClientName
		}
		return name(id)
	}
	return q
}

// SetDeliverer sets the delivery engine (wired after construction).
func (q *Queue) SetDeliverer(d Deliverer) { q.deliver = d }

// Notify wakes the scheduler (a message became due).
func (q *Queue) Notify() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// Inflight returns the number of messages being delivered.
func (q *Queue) Inflight() int64 { return q.inflight.Load() }

// Recover prepares the queue after a start: leases are released, the tmp
// directory is cleaned and spool files are reconciled with the index.
func (q *Queue) Recover(ctx context.Context) error {
	now := q.now()
	if n, err := q.db.ReleaseAllLeases(ctx, now.UnixMilli()); err != nil {
		return err
	} else if n > 0 {
		q.log.Info("released message leases from the previous run", "messages", n)
	}
	if n, _ := q.spool.CleanTmp(); n > 0 {
		q.log.Info("removed unacknowledged spool files", "files", n)
	}
	known, err := q.db.SpoolPaths(ctx)
	if err != nil {
		return err
	}
	orphans, missing, err := q.spool.Reconcile(known)
	if err != nil {
		return err
	}
	for _, o := range orphans {
		q.log.Warn("spool file without queue entry moved to orphans/", "file", o)
	}
	for _, rel := range missing {
		id := known[rel]
		m, err := q.db.Message(ctx, id)
		if err != nil {
			continue
		}
		if m.State == "delivered" {
			continue
		}
		q.log.Error("queued message has no spool file", "message_id", id)
		q.toDLQ(ctx, &m, "spool file missing")
	}
	return nil
}

// Backoff returns the retry delay after attempt n (1-based).
func Backoff(s config.Queue, n int64, jitter float64) time.Duration {
	d := float64(s.BackoffInitial.D()) * math.Pow(s.BackoffFactor, float64(n-1))
	if max := float64(s.BackoffMax.D()); d > max {
		d = max
	}
	return time.Duration(d * (1 + s.Jitter*(2*jitter-1)))
}

// Run schedules deliveries until ctx ends, then waits for running
// deliveries to finish.
func (q *Queue) Run(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	maint := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	defer maint.Stop()
	q.maintain(ctx)
	for {
		select {
		case <-ctx.Done():
			q.wg.Wait()
			return
		case <-tick.C:
		case <-q.wake:
		case <-maint.C:
			q.maintain(ctx)
		}
		q.dispatch(ctx)
	}
}

func (q *Queue) dispatch(ctx context.Context) {
	s := q.settings().Queue
	for _, system := range []bool{true, false} {
		free := int64(s.Workers) - q.inflight.Load()
		if system {
			free++ // the system lane always gets a slot
		}
		if free <= 0 {
			return
		}
		now := q.now()
		ms, err := q.db.ClaimDue(ctx, q.owner, now.UnixMilli(), now.Add(5*time.Minute).UnixMilli(), int(free), system)
		if err != nil {
			if ctx.Err() == nil {
				q.log.Error("claim messages", "error", err)
			}
			return
		}
		for i := range ms {
			m := ms[i]
			q.inflight.Add(1)
			q.wg.Add(1)
			go func() {
				defer q.wg.Done()
				defer q.inflight.Add(-1)
				q.attempt(context.WithoutCancel(ctx), &m)
			}()
		}
	}
}

func (q *Queue) attempt(ctx context.Context, m *store.Message) {
	stop := make(chan struct{})
	go func() { // renew the lease while delivering
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				q.db.RenewLease(ctx, m.ID, q.owner, q.now().Add(5*time.Minute).UnixMilli())
			}
		}
	}()
	defer close(stop)
	rcpts, err := q.db.Recipients(ctx, q.db.W, m.ID)
	if err != nil {
		q.log.Error("load recipients", "message_id", m.ID, "error", err)
		return
	}
	var pending []store.Recipient
	for _, r := range rcpts {
		if r.State == "pending" || r.State == "deferred" {
			pending = append(pending, r)
		}
	}
	var out Outcome
	if len(pending) == 0 {
		out = Outcome{}
	} else if q.deliver == nil {
		out = Outcome{Fatal: errors.New("no delivery engine")}
	} else {
		out = q.deliver.Deliver(ctx, m, pending)
	}
	if err := q.complete(ctx, m, rcpts, out); err != nil {
		q.log.Error("record delivery outcome", "message_id", m.ID, "error", err)
	}
}

func ptr[T any](v T) *T { return &v }

// complete records an outcome and moves the message to its next state.
func (q *Queue) complete(ctx context.Context, m *store.Message, rcpts []store.Recipient, out Outcome) error {
	var dropPath string
	now := q.now()
	nowMS := now.UnixMilli()
	s := q.settings()
	if out.Fatal != nil {
		q.toDLQ(ctx, m, out.Fatal.Error())
		return nil
	}
	byID := map[int64]*store.Recipient{}
	for i := range rcpts {
		byID[rcpts[i].ID] = &rcpts[i]
	}
	clientName := q.clientName(m.ClientID)
	var logs []*store.LogEvent
	var lastErr *RcptResult
	err := q.db.Tx(ctx, func(tx store.Tx) error {
		for i := range out.Attempts {
			a := out.Attempts[i]
			a.MessageID, a.Attempt = m.ID, m.Attempts
			if err := q.db.InsertAttempt(ctx, tx, &a); err != nil {
				return err
			}
		}
		for i := range out.Results {
			res := out.Results[i]
			r := byID[res.RecipientID]
			if r == nil {
				continue
			}
			r.Attempts++
			r.State = res.Status
			if res.UpstreamID > 0 {
				r.UpstreamID = ptr(res.UpstreamID)
			}
			if res.Code > 0 {
				r.LastSMTPCode = ptr(int64(res.Code))
			}
			r.LastEnhancedCode = nilIfEmpty(res.Enh)
			r.LastResponse = nilIfEmpty(trim(res.Response, 1024))
			if res.Status == Delivered {
				r.DeliveredAt = ptr(nowMS)
			}
			if err := q.db.UpdateRecipient(ctx, tx, r, "state", "attempts", "upstream_id", "last_smtp_code", "last_enhanced_code", "last_response", "delivered_at"); err != nil {
				return err
			}
			if res.Status != Delivered {
				lastErr = &out.Results[i]
			}
			ev := &store.LogEvent{TS: nowMS, Event: res.Status, MessageID: &m.ID, ClientID: nilIfZero(m.ClientID), ClientName: nilIfEmpty(clientName),
				RemoteIP: &m.RemoteIP, Sender: &m.EnvelopeFrom, OriginalSender: &m.OriginalEnvelopeFrom, Recipient: ptr(r.Address),
				Subject: m.Subject, SizeBytes: &m.SizeBytes, Attempt: &m.Attempts, Response: r.LastResponse, EnhancedCode: r.LastEnhancedCode,
				TLSVersion: nilIfEmpty(res.TLSVersion)}
			if res.UpstreamID > 0 {
				ev.UpstreamID, ev.UpstreamName = ptr(res.UpstreamID), ptr(res.UpstreamName)
			}
			if res.Code > 0 {
				ev.SMTPCode = ptr(int64(res.Code))
			}
			if res.LatencyMS > 0 {
				ev.LatencyMS = ptr(res.LatencyMS)
			}
			logs = append(logs, ev)
		}
		pending, delivered := int64(0), 0
		for _, r := range rcpts {
			switch r.State {
			case "pending", "deferred":
				pending++
			case "delivered":
				delivered++
			}
		}
		m.RcptPending = pending
		m.RouteID = out.RouteID
		m.LeaseOwner, m.LeaseUntil = nil, nil
		if lastErr != nil {
			m.LastSMTPCode = nilIfZero(int64(lastErr.Code))
			m.LastEnhancedCode = nilIfEmpty(lastErr.Enh)
			m.LastError = nilIfEmpty(trim(lastErr.Response, 1024))
			if lastErr.UpstreamID > 0 {
				m.LastUpstreamID = ptr(lastErr.UpstreamID)
			}
		}
		switch {
		case pending == 0 && delivered > 0:
			m.State, m.NextAttemptAt, m.FinalizedAt = "delivered", nil, ptr(nowMS)
			// The body is not needed any more; the index forgets it in the
			// same transaction and the file is removed after the commit (a
			// crash in between leaves an orphan that start-up moves aside).
			dropPath, m.SpoolPath = m.SpoolPath, ""
		case pending == 0:
			m.State, m.NextAttemptAt, m.FinalizedAt = "failed", nil, ptr(nowMS)
		case nowMS >= m.ExpiresAt:
			m.State, m.NextAttemptAt, m.FinalizedAt = "dlq", nil, ptr(nowMS)
			for _, r := range rcpts {
				if r.State == "pending" || r.State == "deferred" {
					logs = append(logs, &store.LogEvent{TS: nowMS, Event: "expired", MessageID: &m.ID, ClientID: nilIfZero(m.ClientID),
						ClientName: nilIfEmpty(clientName), Sender: &m.EnvelopeFrom, Recipient: ptr(r.Address), Subject: m.Subject,
						Response: ptr("Queue lifetime exceeded; moved to the dead-letter queue")})
				}
			}
		default:
			next := nowMS + Backoff(s.Queue, m.Attempts, rand.Float64()).Milliseconds()
			if next > m.ExpiresAt {
				next = m.ExpiresAt
			}
			m.State, m.NextAttemptAt = "deferred", ptr(next)
		}
		if err := q.db.UpdateMessage(ctx, tx, m, "state", "rcpt_pending", "next_attempt_at", "lease_owner", "lease_until", "route_id",
			"last_smtp_code", "last_enhanced_code", "last_error", "last_upstream_id", "finalized_at", "spool_path"); err != nil {
			return err
		}
		return q.db.InsertLog(ctx, tx, logs...)
	})
	if err != nil {
		if dropPath != "" {
			m.SpoolPath = dropPath // rolled back: the body is still referenced
		}
		return err
	}
	for _, res := range out.Results {
		kind := map[string]int{Delivered: telemetry.Delivered, Deferred: telemetry.Deferred, Failed: telemetry.Failed}[res.Status]
		if m.ClientID != 0 {
			q.stats.Add(m.ClientID, kind, 1, 0)
		}
		up := res.UpstreamName
		if up == "" {
			up = "none"
		}
		q.metrics.Deliveries.Inc(up, res.Status)
	}
	switch m.State {
	case "delivered":
		if err := q.spool.Remove(dropPath); err != nil {
			q.log.Warn("remove spool file", "message_id", m.ID, "error", err)
		}
	case "dlq":
		q.deadLettered(m, "queue lifetime exceeded")
	}
	return nil
}

func (q *Queue) toDLQ(ctx context.Context, m *store.Message, reason string) {
	now := store.Now()
	m.State, m.NextAttemptAt, m.LeaseOwner, m.LeaseUntil, m.FinalizedAt = "dlq", nil, nil, nil, &now
	m.LastError = &reason
	if err := q.db.UpdateMessage(ctx, q.db.W, m, "state", "next_attempt_at", "lease_owner", "lease_until", "finalized_at", "last_error"); err != nil {
		q.log.Error("move message to DLQ", "message_id", m.ID, "error", err)
		return
	}
	q.db.InsertLog(ctx, q.db.W, &store.LogEvent{Event: "expired", MessageID: &m.ID, ClientID: nilIfZero(m.ClientID), Sender: &m.EnvelopeFrom,
		Subject: m.Subject, Response: ptr(reason)})
	q.deadLettered(m, reason)
}

func (q *Queue) deadLettered(m *store.Message, reason string) {
	q.log.Warn("message moved to the dead-letter queue", "message_id", m.ID, "reason", reason)
	if q.bus != nil && !m.IsSystem {
		q.bus.Publish(events.New(events.DeadLettered, events.Warning, "dlq",
			fmt.Sprintf("Message %s from %s moved to the dead-letter queue: %s.", m.ID, q.clientName(m.ClientID), reason),
			map[string]any{"message_id": m.ID, "client_id": m.ClientID, "reason": reason, "last_error": deref(m.LastError)}))
	}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// maintain releases expired leases, expires messages past their lifetime
// and evaluates queue saturation.
func (q *Queue) maintain(ctx context.Context) {
	now := q.now()
	if n, err := q.db.ReleaseExpiredLeases(ctx, now.UnixMilli()); err == nil && n > 0 {
		q.log.Warn("released expired leases", "messages", n)
	}
	for {
		ms, err := q.db.ExpireDue(ctx, now.UnixMilli(), 100)
		if err != nil || len(ms) == 0 {
			break
		}
		for i := range ms {
			q.toDLQ(ctx, &ms[i], "queue lifetime exceeded")
		}
	}
	s := q.settings().Queue
	counts, err := q.db.QueueCounts(ctx)
	if err != nil {
		return
	}
	depth := counts["queued"] + counts["deferred"] + counts["delivering"]
	oldest, _ := q.db.OldestPending(ctx)
	age := time.Duration(0)
	if oldest > 0 {
		age = now.Sub(time.UnixMilli(oldest))
	}
	free := q.spool.FreeRatio()
	sat := depth >= int64(s.SaturationDepth) || (oldest > 0 && age >= s.SaturationOldest.D()) || free*100 < float64(s.SpoolFreePercent)
	if sat && !q.saturated.Swap(true) {
		q.bus.Publish(events.New(events.QueueSaturation, events.Critical, "queue",
			fmt.Sprintf("Mail queue saturated: %d pending, oldest %s, %.0f%% spool space free.", depth, age.Round(time.Second), free*100),
			map[string]any{"depth": depth, "oldest_age_seconds": int64(age.Seconds()), "spool_free_ratio": free}))
		q.log.Warn("queue saturation", "depth", depth, "oldest", age, "free", free)
	} else if !sat && depth < int64(s.SaturationDepth)/2 && q.saturated.Swap(false) {
		q.bus.Publish(events.New(events.QueueRecovered, events.Info, "queue", "Mail queue recovered from saturation.",
			map[string]any{"depth": depth}))
	}
}

// Saturated reports the current saturation state.
func (q *Queue) Saturated() bool { return q.saturated.Load() }

// ---------------------------------------------------------------- administration

// ErrState is returned when an action does not apply to the message state.
var ErrState = errors.New("action not possible in the current state")

// Retry schedules a deferred, failed or dead-lettered message immediately.
func (q *Queue) Retry(ctx context.Context, id string) error {
	err := q.db.Tx(ctx, func(tx store.Tx) error {
		m, err := q.db.MessageTx(ctx, tx, id)
		if err != nil {
			return err
		}
		switch m.State {
		case "deferred", "failed", "dlq":
		default:
			return fmt.Errorf("%w: message is %s", ErrState, m.State)
		}
		if m.SpoolPath == "" {
			return fmt.Errorf("%w: the message body is no longer stored", ErrState)
		}
		rcpts, err := q.db.Recipients(ctx, tx, id)
		if err != nil {
			return err
		}
		pending := int64(0)
		for i := range rcpts {
			if rcpts[i].State != "delivered" {
				rcpts[i].State = "pending"
				if err := q.db.UpdateRecipient(ctx, tx, &rcpts[i], "state"); err != nil {
					return err
				}
				pending++
			}
		}
		now := q.now()
		m.State, m.NextAttemptAt, m.FinalizedAt, m.RcptPending = "queued", ptr(now.UnixMilli()), nil, pending
		if exp := now.Add(q.settings().Queue.TTL.D()).UnixMilli(); exp > m.ExpiresAt {
			m.ExpiresAt = exp
		}
		return q.db.UpdateMessage(ctx, tx, &m, "state", "next_attempt_at", "finalized_at", "rcpt_pending", "expires_at")
	})
	if err == nil {
		q.Notify()
	}
	return err
}

// Release re-queues a quarantined message.
func (q *Queue) Release(ctx context.Context, id string) error {
	err := q.db.Tx(ctx, func(tx store.Tx) error {
		m, err := q.db.MessageTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if m.State != "quarantined" {
			return fmt.Errorf("%w: message is %s", ErrState, m.State)
		}
		now := q.now()
		m.State, m.NextAttemptAt = "queued", ptr(now.UnixMilli())
		if exp := now.Add(q.settings().Queue.TTL.D()).UnixMilli(); exp > m.ExpiresAt {
			m.ExpiresAt = exp
		}
		if err := q.db.UpdateMessage(ctx, tx, &m, "state", "next_attempt_at", "expires_at"); err != nil {
			return err
		}
		return q.db.InsertLog(ctx, tx, &store.LogEvent{Event: "released", MessageID: &m.ID, ClientID: nilIfZero(m.ClientID), Sender: &m.EnvelopeFrom, Subject: m.Subject})
	})
	if err == nil {
		q.Notify()
	}
	return err
}

// Purge removes a message from the queue and the spool.
func (q *Queue) Purge(ctx context.Context, id string) error {
	var rel string
	err := q.db.Tx(ctx, func(tx store.Tx) error {
		m, err := q.db.MessageTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if m.State == "delivering" {
			return fmt.Errorf("%w: the message is being delivered right now", ErrState)
		}
		rel = m.SpoolPath
		rcpts, _ := q.db.Recipients(ctx, tx, id)
		for _, r := range rcpts {
			if r.State != "delivered" {
				if err := q.db.InsertLog(ctx, tx, &store.LogEvent{Event: "purged", MessageID: &m.ID, ClientID: nilIfZero(m.ClientID), Sender: &m.EnvelopeFrom,
					Recipient: ptr(r.Address), Subject: m.Subject}); err != nil {
					return err
				}
			}
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM messages WHERE id = ?", id)
		return err
	})
	if err == nil && rel != "" {
		q.spool.Remove(rel)
	}
	return err
}

func nilIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func nilIfZero(v int64) *int64 {
	if v == 0 {
		return nil
	}
	return &v
}

func trim(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}
