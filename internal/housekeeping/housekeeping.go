// Package housekeeping runs the periodic maintenance jobs: circuit-breaker
// evaluation, duplicate-storm summaries, queue samples, session expiry,
// retention (delivery log, sandbox, dead-letter queue, finished message
// metadata, statistics, protection events, alert deliveries), hourly
// statistics roll-ups and the hourly audit-chain anchor.
package housekeeping

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/audit"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/config"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/policy"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/protect"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/spool"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
)

// Housekeeper runs maintenance jobs.
type Housekeeper struct {
	DB       *store.DB
	Spool    *spool.Spool
	Protect  *protect.Engine
	Audit    *audit.Log
	Snapshot func() *policy.Snapshot
	Settings func() config.Runtime
	Log      *slog.Logger
	// OnDuplicateSummary is called for every finished duplicate storm.
	OnDuplicateSummary func(protect.DuplicateSummary)

	now func() time.Time
}

// Run blocks until ctx is cancelled.
func (h *Housekeeper) Run(ctx context.Context) {
	if h.now == nil {
		h.now = time.Now
	}
	breaker := time.NewTicker(10 * time.Second)
	minute := time.NewTicker(time.Minute)
	retention := time.NewTicker(10 * time.Minute)
	hourly := time.NewTicker(time.Hour)
	defer breaker.Stop()
	defer minute.Stop()
	defer retention.Stop()
	defer hourly.Stop()
	h.Minute(ctx)
	h.Retention(ctx)
	h.Hourly(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-breaker.C:
			h.Breakers(ctx)
		case <-minute.C:
			h.Minute(ctx)
		case <-retention.C:
			h.Retention(ctx)
		case <-hourly.C:
			h.Hourly(ctx)
		}
	}
}

// Breakers evaluates circuit breakers.
func (h *Housekeeper) Breakers(ctx context.Context) {
	now := h.now()
	rejects, err := h.DB.RejectStats(ctx, now.Add(-5*time.Minute).UnixMilli())
	if err != nil {
		h.Log.Warn("breaker evaluation: reading delivery statistics failed", "error", err)
		return
	}
	h.Protect.Evaluate(ctx, h.Snapshot(), h.Settings().Protection, rejects, now)
}

// Minute records a queue sample, expires sessions and summarizes finished
// duplicate storms.
func (h *Housekeeper) Minute(ctx context.Context) {
	now := h.now()
	counts, err := h.DB.QueueCounts(ctx)
	if err == nil {
		oldest, _ := h.DB.OldestPending(ctx)
		var age int64
		if oldest > 0 {
			age = max(0, (now.UnixMilli()-oldest)/1000)
		}
		used, _ := h.Spool.Usage()
		err = h.DB.PutQueueSample(ctx, store.QueueSample{Bucket: now.Unix() / 60, Queued: counts["queued"], Delivering: counts["delivering"],
			Deferred: counts["deferred"], Quarantined: counts["quarantined"], DLQ: counts["dlq"], OldestAgeS: age, SpoolBytes: used})
	}
	if err != nil {
		h.Log.Warn("queue sample failed", "error", err)
	}
	if n, err := h.DB.DeleteExpiredSessions(ctx, now.UnixMilli()); err == nil && n > 0 {
		h.Log.Debug("expired sessions removed", "count", n)
	}
	for _, d := range h.Protect.SweepDuplicates(now) {
		detail, _ := json.Marshal(map[string]any{"subject": d.Subject, "suppressed": d.Suppressed, "phase": "ended"})
		cid := d.ClientID
		h.DB.AddProtectionEvent(ctx, &store.ProtectionEvent{ClientID: &cid, Kind: "duplicate_storm", Count: int64(d.Suppressed), Detail: string(detail)})
		h.Log.Info("duplicate storm ended", "client_id", d.ClientID, "suppressed", d.Suppressed)
		if h.OnDuplicateSummary != nil {
			h.OnDuplicateSummary(d)
		}
	}
}

// Retention removes data past its retention period.
func (h *Housekeeper) Retention(ctx context.Context) {
	now := h.now()
	s := h.Settings()
	ms := func(d config.JDuration) int64 { return now.Add(-d.D()).UnixMilli() }
	start := time.Now()
	var total int64
	for {
		n, err := h.DB.PruneLogs(ctx, ms(s.Retention.DeliveryLog), 5000)
		if err != nil {
			h.Log.Warn("pruning the delivery log failed", "error", err)
			break
		}
		total += n
		if n < 5000 || ctx.Err() != nil {
			break
		}
	}
	removed := 0
	for _, job := range []struct {
		states []string
		before int64
	}{
		{[]string{"delivered", "failed"}, ms(s.Retention.Delivered)},
		{[]string{"sandboxed"}, ms(s.Retention.Sandbox)},
		{[]string{"dlq"}, ms(s.Queue.DLQRetention)},
	} {
		for ctx.Err() == nil {
			msgs, err := h.DB.OldFinalMessages(ctx, job.states, job.before, 500)
			if err != nil || len(msgs) == 0 {
				break
			}
			ids := make([]string, len(msgs))
			for i, m := range msgs {
				ids[i] = m.ID
			}
			// Rows first: a crash in between leaves orphan files, which the
			// start-up reconciliation moves aside, never a row without a body.
			if err := h.DB.DeleteMessages(ctx, ids); err != nil {
				h.Log.Warn("removing finished messages failed", "error", err)
				break
			}
			for _, m := range msgs {
				if m.SpoolPath != "" {
					h.Spool.Remove(m.SpoolPath)
				}
			}
			removed += len(msgs)
			if len(msgs) < 500 {
				break
			}
		}
	}
	nowMin := now.Unix() / 60
	if err := h.DB.Prune(ctx, ms(s.Retention.ProtectionEvents), nowMin-8*24*60, nowMin/60-400*24, now.Add(-90*24*time.Hour).UnixMilli()); err != nil {
		h.Log.Warn("pruning statistics failed", "error", err)
	}
	if total > 0 || removed > 0 {
		h.Log.Info("retention applied", "delivery_log_rows", total, "messages", removed, "duration", time.Since(start).Round(time.Millisecond))
	}
}

// Hourly rolls up statistics and anchors the audit chain.
func (h *Housekeeper) Hourly(ctx context.Context) {
	hour := h.now().Unix() / 3600
	if err := h.DB.RollupHours(ctx, hour-2, hour+1); err != nil {
		h.Log.Warn("statistics roll-up failed", "error", err)
	}
	if h.Audit != nil {
		h.Audit.Anchor(ctx)
	}
	h.DB.W.ExecContext(ctx, "PRAGMA optimize")
}
