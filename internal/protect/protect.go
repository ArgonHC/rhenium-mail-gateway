// Package protect implements the flood, loop and reputation protection
// engine: sliding-window rate limits per client, duplicate-storm detection
// and the per-client circuit breaker.
package protect

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/config"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/events"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/policy"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
)

// ---------------------------------------------------------------- sliding windows

// window is a sliding-window counter: the current fixed window plus the
// previous one weighted by the part of it still inside the sliding window.
type window struct {
	size      time.Duration
	idx       int64
	cur, prev int
}

func (w *window) roll(now time.Time) {
	i := now.UnixNano() / int64(w.size)
	switch {
	case i == w.idx:
	case i == w.idx+1:
		w.prev, w.cur, w.idx = w.cur, 0, i
	default:
		w.prev, w.cur, w.idx = 0, 0, i
	}
}

func (w *window) estimate(now time.Time) float64 {
	w.roll(now)
	elapsed := float64(now.UnixNano()%int64(w.size)) / float64(w.size)
	return float64(w.cur) + float64(w.prev)*(1-elapsed)
}

type windows struct{ minute, hour, day window }

func newWindows() *windows {
	return &windows{minute: window{size: time.Minute}, hour: window{size: time.Hour}, day: window{size: 24 * time.Hour}}
}

// ---------------------------------------------------------------- engine

type dupEntry struct {
	clientID   int64
	subject    string
	times      []time.Time
	suppressed int
	last       time.Time
	window     time.Duration
}

type violations struct {
	rate       map[int64]int // minute bucket -> rate-limit rejections
	suppressed map[int64]int // minute bucket -> suppressed duplicates
}

func (v *violations) sum(m map[int64]int, since int64) int {
	n := 0
	for b, c := range m {
		if b >= since {
			n += c
		}
	}
	return n
}

func (v *violations) prune(before int64) {
	for _, m := range []map[int64]int{v.rate, v.suppressed} {
		for b := range m {
			if b < before {
				delete(m, b)
			}
		}
	}
}

// Engine holds all protection state.
type Engine struct {
	db  *store.DB
	bus *events.Bus
	log *slog.Logger

	mu       sync.Mutex
	rate     map[int64]*windows
	dups     map[string]*dupEntry
	breakers map[int64]*store.Breaker
	viol     map[int64]*violations
	probes   map[int64]*window
}

// New returns an engine.
func New(db *store.DB, bus *events.Bus, log *slog.Logger) *Engine {
	return &Engine{db: db, bus: bus, log: log, rate: map[int64]*windows{}, dups: map[string]*dupEntry{},
		breakers: map[int64]*store.Breaker{}, viol: map[int64]*violations{}, probes: map[int64]*window{}}
}

// Load restores breakers and rebuilds rate windows from the per-minute
// statistics, so that a restart cannot reset a client's daily budget.
func (e *Engine) Load(ctx context.Context, now time.Time) error {
	bs, err := e.db.Breakers(ctx)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range bs {
		b := bs[i]
		e.breakers[b.ClientID] = &b
	}
	nowMin := now.Unix() / 60
	stats, err := e.db.AcceptedSince(ctx, nowMin-2*24*60)
	if err != nil {
		return err
	}
	for cid, rows := range stats {
		w := newWindows()
		for _, r := range rows {
			t := time.Unix(r.Bucket*60, 0)
			for _, win := range []*window{&w.minute, &w.hour, &w.day} {
				i := t.UnixNano() / int64(win.size)
				ni := now.UnixNano() / int64(win.size)
				switch i {
				case ni:
					win.cur += int(r.Accepted)
				case ni - 1:
					win.prev += int(r.Accepted)
				}
				win.idx = ni
			}
		}
		e.rate[cid] = w
	}
	return nil
}

func (e *Engine) windows(id int64) *windows {
	w := e.rate[id]
	if w == nil {
		w = newWindows()
		e.rate[id] = w
	}
	return w
}

// CheckRate reports whether the client is within its limits; window names
// the exhausted window ("minute", "hour", "day"). Limits of 0 are unlimited.
func (e *Engine) CheckRate(id int64, l policy.Limits, now time.Time) (bool, string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	w := e.windows(id)
	for _, c := range []struct {
		name  string
		w     *window
		limit int
	}{{"minute", &w.minute, l.PerMinute}, {"hour", &w.hour, l.PerHour}, {"day", &w.day, l.PerDay}} {
		if c.limit > 0 && c.w.estimate(now) >= float64(c.limit) {
			e.violation(id, now).rate[now.Unix()/60]++
			return false, c.name
		}
	}
	return true, ""
}

// RecordAccepted counts an accepted message.
func (e *Engine) RecordAccepted(id int64, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	w := e.windows(id)
	for _, win := range []*window{&w.minute, &w.hour, &w.day} {
		win.roll(now)
		win.cur++
	}
}

// Usage returns the current window estimates for a client (UI).
func (e *Engine) Usage(id int64, now time.Time) (minute, hour, day float64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	w := e.windows(id)
	return w.minute.estimate(now), w.hour.estimate(now), w.day.estimate(now)
}

func (e *Engine) violation(id int64, now time.Time) *violations {
	v := e.viol[id]
	if v == nil {
		v = &violations{rate: map[int64]int{}, suppressed: map[int64]int{}}
		e.viol[id] = v
	}
	return v
}

// ---------------------------------------------------------------- duplicates

var (
	reDigits = regexp.MustCompile(`[0-9]+`)
	reHex    = regexp.MustCompile(`(?i)\b[0-9a-f]{8,}\b|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	reSpace  = regexp.MustCompile(`\s+`)
)

// NormalizeSubject removes the parts of a subject that change between
// otherwise identical alerts (counters, timestamps, IDs).
func NormalizeSubject(s string) string {
	s = strings.ToLower(s)
	s = reHex.ReplaceAllString(s, "~")
	s = reDigits.ReplaceAllString(s, "#")
	return strings.TrimSpace(reSpace.ReplaceAllString(s, " "))
}

// Fingerprint identifies near-identical messages from one client.
func Fingerprint(clientID int64, subject string, rcpts []string) string {
	rs := make([]string, len(rcpts))
	for i, r := range rcpts {
		rs[i] = strings.ToLower(r)
	}
	sort.Strings(rs)
	sum := sha256.Sum256([]byte(strconv.FormatInt(clientID, 10) + "\x00" + NormalizeSubject(subject) + "\x00" + strings.Join(rs, ",")))
	return fmt.Sprintf("%x", sum[:16])
}

// ObserveDuplicate records a message and reports whether its fingerprint
// exceeded the threshold within the window.
func (e *Engine) ObserveDuplicate(id int64, fp, subject string, l policy.Limits, now time.Time) bool {
	if l.DupThreshold <= 0 || l.DupWindow <= 0 {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	d := e.dups[fp]
	if d == nil {
		d = &dupEntry{clientID: id, subject: subject}
		e.dups[fp] = d
	}
	d.window, d.last = l.DupWindow, now
	cut := now.Add(-l.DupWindow)
	keep := d.times[:0]
	for _, t := range d.times {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	d.times = append(keep, now)
	if len(d.times) > l.DupThreshold+1 {
		d.times = d.times[len(d.times)-(l.DupThreshold+1):]
	}
	if len(d.times) > l.DupThreshold {
		d.suppressed++
		e.violation(id, now).suppressed[now.Unix()/60]++
		return true
	}
	return false
}

// DuplicateSummary reports a finished duplicate storm.
type DuplicateSummary struct {
	ClientID   int64
	Subject    string
	Suppressed int
}

// SweepDuplicates removes idle fingerprints and returns summaries of storms
// whose window has closed.
func (e *Engine) SweepDuplicates(now time.Time) []DuplicateSummary {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []DuplicateSummary
	for fp, d := range e.dups {
		if now.Sub(d.last) > d.window {
			if d.suppressed > 0 {
				out = append(out, DuplicateSummary{ClientID: d.clientID, Subject: d.subject, Suppressed: d.suppressed})
			}
			delete(e.dups, fp)
		}
	}
	return out
}

// ---------------------------------------------------------------- circuit breaker

// Breaker returns a copy of the client's breaker (closed if none).
func (e *Engine) Breaker(id int64) store.Breaker {
	e.mu.Lock()
	defer e.mu.Unlock()
	if b := e.breakers[id]; b != nil {
		return *b
	}
	return store.Breaker{ClientID: id, State: "closed"}
}

// Breakers returns all non-closed breakers.
func (e *Engine) Breakers() []store.Breaker {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []store.Breaker
	for _, b := range e.breakers {
		if b.State != "closed" {
			out = append(out, *b)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ClientID < out[j].ClientID })
	return out
}

// AllowProbe enforces the half-open probe budget (messages per minute).
func (e *Engine) AllowProbe(id int64, perMinute int, now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	w := e.probes[id]
	if w == nil {
		w = &window{size: time.Minute}
		e.probes[id] = w
	}
	if w.estimate(now) >= float64(perMinute) {
		return false
	}
	w.cur++
	return true
}

func ms(t time.Time) *int64 { v := t.UnixMilli(); return &v }

// Open trips the breaker of a client.
func (e *Engine) Open(ctx context.Context, id int64, name, reason, by string, cooldown time.Duration, now time.Time) error {
	e.mu.Lock()
	b := e.breakers[id]
	if b == nil {
		b = &store.Breaker{ClientID: id, State: "closed"}
		e.breakers[id] = b
	}
	if b.State == "open" {
		e.mu.Unlock()
		return nil
	}
	b.TripCount++
	if reason != "manual" && b.TripCount > 1 && b.OpenedAt != nil && now.Sub(time.UnixMilli(*b.OpenedAt)) < 6*time.Hour {
		// repeated trips back off: cooldown doubles, capped at 6 h
		for i := int64(1); i < b.TripCount && cooldown < 6*time.Hour; i++ {
			cooldown *= 2
		}
	}
	if cooldown > 6*time.Hour {
		cooldown = 6 * time.Hour
	}
	b.State, b.Reason, b.OpenedBy = "open", &reason, &by
	b.OpenedAt, b.ReopenAt, b.HalfOpenAt = ms(now), ms(now.Add(cooldown)), nil
	if reason == "manual" {
		b.ReopenAt = nil // manual quarantine stays until reset
	}
	b.LastAlertAt = ms(now)
	cp := *b
	e.mu.Unlock()
	if err := e.db.PutBreaker(ctx, &cp); err != nil {
		return err
	}
	e.record(ctx, id, "breaker_opened", map[string]any{"reason": reason, "by": by, "cooldown": cooldown.String()})
	sev := events.Critical
	summary := fmt.Sprintf("Circuit breaker opened for %s: %s.", name, describe(reason))
	if reason == "manual" {
		sev = events.Warning
		summary = fmt.Sprintf("%s was quarantined by an administrator.", name)
	}
	data := map[string]any{"client": map[string]any{"id": id, "name": name}, "reason": reason, "opened_by": by}
	if cp.ReopenAt != nil {
		data["reopen_at"] = time.UnixMilli(*cp.ReopenAt).UTC()
	}
	e.publish(events.New(events.BreakerOpened, sev, fmt.Sprintf("client:%d", id), summary, data))
	e.log.Warn("circuit breaker opened", "client_id", id, "client", name, "reason", reason, "by", by)
	return nil
}

func describe(reason string) string {
	switch reason {
	case "rate_limit":
		return "sustained rate-limit violations"
	case "duplicate_storm":
		return "duplicate message storm"
	case "upstream_rejections":
		return "high share of upstream rejections"
	}
	return reason
}

// Reset closes a breaker.
func (e *Engine) Reset(ctx context.Context, id int64, name, by string, now time.Time) error {
	e.mu.Lock()
	b := e.breakers[id]
	if b == nil || b.State == "closed" {
		e.mu.Unlock()
		return nil
	}
	b.State, b.ClosedAt, b.ReopenAt, b.HalfOpenAt = "closed", ms(now), nil, nil
	if by == "admin" {
		b.TripCount = 0
	}
	cp := *b
	if v := e.viol[id]; v != nil {
		v.prune(now.Unix()/60 + 1)
	}
	e.mu.Unlock()
	if err := e.db.PutBreaker(ctx, &cp); err != nil {
		return err
	}
	e.record(ctx, id, "breaker_closed", map[string]any{"by": by})
	e.publish(events.New(events.BreakerClosed, events.Info, fmt.Sprintf("client:%d", id),
		fmt.Sprintf("Circuit breaker closed for %s.", name), map[string]any{"client": map[string]any{"id": id, "name": name}, "closed_by": by}))
	e.log.Info("circuit breaker closed", "client_id", id, "client", name, "by", by)
	return nil
}

func (e *Engine) halfOpen(ctx context.Context, id int64, name string, now time.Time) {
	e.mu.Lock()
	b := e.breakers[id]
	if b == nil || b.State != "open" {
		e.mu.Unlock()
		return
	}
	b.State, b.HalfOpenAt = "half_open", ms(now)
	cp := *b
	e.mu.Unlock()
	e.db.PutBreaker(ctx, &cp)
	e.record(ctx, id, "breaker_half_open", nil)
	e.publish(events.New(events.BreakerHalfOpen, events.Info, fmt.Sprintf("client:%d", id),
		fmt.Sprintf("Circuit breaker for %s is probing (half-open).", name), map[string]any{"client": map[string]any{"id": id, "name": name}}))
}

func (e *Engine) publish(ev events.Event) {
	if e.bus != nil {
		e.bus.Publish(ev)
	}
}

func (e *Engine) record(ctx context.Context, id int64, kind string, detail map[string]any) {
	b, _ := json.Marshal(detail)
	if detail == nil {
		b = []byte("{}")
	}
	cid := id
	e.db.AddProtectionEvent(ctx, &store.ProtectionEvent{ClientID: &cid, Kind: kind, Detail: string(b)})
}

// Evaluate runs the breaker state machine for every client. rejects maps a
// client to [attempts, permanent rejections] over the last 5 minutes.
func (e *Engine) Evaluate(ctx context.Context, snap *policy.Snapshot, p config.Protection, rejects map[int64][2]int64, now time.Time) {
	since := now.Add(-5*time.Minute).Unix() / 60
	type trip struct {
		id           int64
		name, reason string
	}
	var trips []trip
	var half []trip
	var closes []trip
	e.mu.Lock()
	for id, c := range snap.Clients {
		b := e.breakers[id]
		state := "closed"
		if b != nil {
			state = b.State
		}
		v := e.viol[id]
		reason := ""
		if v != nil {
			from := since
			if state == "half_open" && b.HalfOpenAt != nil {
				from = *b.HalfOpenAt / 60000
			}
			if c.Limits.PerMinute > 0 && v.sum(v.rate, from) >= p.TripRateMultiple*c.Limits.PerMinute {
				reason = "rate_limit"
			} else if v.sum(v.suppressed, from) >= p.TripDuplicates {
				reason = "duplicate_storm"
			}
		}
		if r, ok := rejects[id]; reason == "" && ok && r[0] >= int64(p.TripRejectMinimum) && float64(r[1])/float64(r[0]) >= p.TripRejectRatio {
			if state == "closed" {
				reason = "upstream_rejections"
			}
		}
		switch state {
		case "closed":
			if reason != "" {
				trips = append(trips, trip{id, c.Name, reason})
			}
		case "open":
			if b.ReopenAt != nil && now.UnixMilli() >= *b.ReopenAt {
				half = append(half, trip{id, c.Name, ""})
			}
		case "half_open":
			if reason != "" {
				b.State = "closed" // allow Open to re-trip with doubled cooldown
				trips = append(trips, trip{id, c.Name, reason})
			} else if b.HalfOpenAt != nil && now.Sub(time.UnixMilli(*b.HalfOpenAt)) >= p.HalfOpenProbeWindow.D() {
				closes = append(closes, trip{id, c.Name, ""})
			}
		}
		if v != nil {
			v.prune(now.Add(-15*time.Minute).Unix() / 60)
		}
	}
	e.mu.Unlock()
	for _, t := range trips {
		e.Open(ctx, t.id, t.name, t.reason, "auto", p.BreakerCooldown.D(), now)
	}
	for _, t := range half {
		e.halfOpen(ctx, t.id, t.name, now)
	}
	for _, t := range closes {
		e.Reset(ctx, t.id, t.name, "auto", now)
	}
}
