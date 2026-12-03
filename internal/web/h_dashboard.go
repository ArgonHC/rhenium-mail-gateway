package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/auth"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/buildinfo"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/events"
)

// ---------------------------------------------------------------- health

func (s *Server) livez(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Write([]byte(`{"status":"ok"}` + "\n"))
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	checks := s.App.Check(ctx)
	ok := s.App.Ready()
	for _, v := range checks {
		if v != "ok" {
			ok = false
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if ok {
		json.NewEncoder(w).Encode(map[string]string{"status": "ready", "version": buildinfo.Version})
		return
	}
	w.WriteHeader(http.StatusServiceUnavailable)
	json.NewEncoder(w).Encode(map[string]any{"status": "not_ready", "checks": checks})
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	c := &Ctx{W: w, R: r, S: s, IP: s.clientIP(r), route: &route{perm: auth.PermMetrics}}
	if err := s.authorize(c); err != nil {
		if p := problemOf(err); p.Status == 401 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="rhenium"`)
		}
		writeProblem(w, r, problemOf(err))
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	s.App.Metrics.Reg.WriteText(w)
}

// ---------------------------------------------------------------- dashboard

func (s *Server) summary(ctx context.Context) (map[string]any, error) {
	a := s.App
	now := time.Now()
	nowMin := now.Unix() / 60
	recent, err := a.DB.ClientTotals(ctx, nowMin-5)
	if err != nil {
		return nil, err
	}
	var acc, del int64
	for _, t := range recent {
		acc += t.Accepted
		del += t.Delivered
	}
	hour, err := a.DB.ClientTotals(ctx, nowMin-60)
	if err != nil {
		return nil, err
	}
	var failed, deferred, delivered, rejected int64
	for _, t := range hour {
		failed += t.Failed
		deferred += t.Deferred
		delivered += t.Delivered
		rejected += t.Rejected
	}
	attempted := failed + deferred + delivered
	rate := 0.0
	if attempted > 0 {
		rate = float64(failed) / float64(attempted)
	}
	counts, err := a.DB.QueueCounts(ctx)
	if err != nil {
		return nil, err
	}
	oldest, _ := a.DB.OldestPending(ctx)
	age := int64(0)
	if oldest > 0 {
		age = (now.UnixMilli() - oldest) / 1000
	}
	snap := a.Snapshot()
	breakers := []map[string]any{}
	for _, b := range a.Protect.Breakers() {
		if b.State == "closed" {
			continue
		}
		name := ""
		if c := snap.Clients[b.ClientID]; c != nil {
			name = c.Name
		}
		breakers = append(breakers, map[string]any{"client_id": b.ClientID, "client_name": name, "state": b.State, "reason": b.Reason,
			"opened_at": TSp(b.OpenedAt), "reopen_at": TSp(b.ReopenAt), "opened_by": b.OpenedBy})
	}
	ups := []map[string]any{}
	for id, u := range snap.Upstreams {
		st := a.Health.State(id)
		if !u.Enabled {
			st = "disabled"
		}
		ups = append(ups, map[string]any{"id": id, "name": u.Name, "state": st, "host": u.Host, "port": u.Port})
	}
	sort.Slice(ups, func(i, j int) bool { return ups[i]["id"].(int64) < ups[j]["id"].(int64) })
	used, free := a.Spool.Usage()
	upd := a.Updates.Status(ctx)
	return map[string]any{
		"generated_at": TS(now.UnixMilli()),
		"throughput":   map[string]any{"accepted_per_min": float64(acc) / 5, "delivered_per_min": float64(del) / 5, "window": "5m"},
		"queue": map[string]any{"queued": counts["queued"], "delivering": counts["delivering"], "deferred": counts["deferred"],
			"quarantined": counts["quarantined"], "dlq": counts["dlq"], "oldest_age_seconds": age, "spool_bytes": used, "spool_free_ratio": free,
			"saturated": a.Queue.Saturated()},
		"error_rate": map[string]any{"value": rate, "window": "1h", "failed": failed, "deferred": deferred, "attempted": attempted, "rejected": rejected},
		"breakers":   breakers,
		"upstreams":  ups,
		"update":     map[string]any{"available": upd.UpdateAvailable, "latest_version": upd.LatestVersion, "release_url": upd.ReleaseURL},
		"clients":    len(snap.Clients),
	}, nil
}

func (s *Server) dashboardSummary(c *Ctx) error {
	sum, err := s.summary(c.R.Context())
	if err != nil {
		return err
	}
	return c.JSON(200, sum)
}

func (s *Server) dashboardSeries(c *Ctx) error {
	q := c.R.URL.Query()
	ranges := map[string]time.Duration{"1h": time.Hour, "6h": 6 * time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour}
	rg := q.Get("range")
	if rg == "" {
		rg = "24h"
	}
	d, ok := ranges[rg]
	if !ok {
		return invalid("range", "Use 1h, 6h, 24h or 7d.")
	}
	metric := q.Get("metric")
	if metric == "" {
		metric = "throughput"
	}
	now := time.Now()
	ctx := c.R.Context()
	clientID := c.QueryInt("client_id")
	// bucket size: 1 minute up to 1h, 5 minutes up to 6h, 15 minutes for 24h, 1 hour for 7d
	step := map[string]int64{"1h": 1, "6h": 5, "24h": 15, "7d": 60}[rg]
	from := now.Add(-d).Unix() / 60
	to := now.Unix() / 60
	from -= from % step
	type point struct {
		T string  `json:"t"`
		V []int64 `json:"v"`
	}
	buckets := map[int64][]int64{}
	var series []string
	switch metric {
	case "throughput", "errors":
		hourly := rg == "7d"
		f, t := from, to
		if hourly {
			f, t = from/60, to/60
		}
		stats, err := s.App.DB.StatSeries(ctx, hourly, f, t, clientID)
		if err != nil {
			return err
		}
		if metric == "throughput" {
			series = []string{"accepted", "delivered"}
		} else {
			series = []string{"deferred", "failed", "rejected", "suppressed"}
		}
		for _, st := range stats {
			b := st.Bucket
			if hourly {
				b *= 60
			}
			b -= b % step
			v := buckets[b]
			if v == nil {
				v = make([]int64, len(series))
				buckets[b] = v
			}
			if metric == "throughput" {
				v[0] += st.Accepted
				v[1] += st.Delivered
			} else {
				v[0] += st.Deferred
				v[1] += st.Failed
				v[2] += st.Rejected
				v[3] += st.Suppressed
			}
		}
	case "queue_depth":
		series = []string{"queued", "deferred", "quarantined", "dlq"}
		samples, err := s.App.DB.QueueSamples(ctx, from, to)
		if err != nil {
			return err
		}
		for _, sm := range samples {
			b := sm.Bucket - sm.Bucket%step
			// keep the latest sample of the bucket
			buckets[b] = []int64{sm.Queued + sm.Delivering, sm.Deferred, sm.Quarantined, sm.DLQ}
		}
	default:
		return invalid("metric", "Use throughput, errors or queue_depth.")
	}
	points := []point{}
	for b := from; b <= to; b += step {
		v := buckets[b]
		if v == nil {
			v = make([]int64, len(series))
		}
		points = append(points, point{T: TS(b * 60000), V: v})
	}
	return c.JSON(200, map[string]any{"metric": metric, "range": rg, "step": fmt.Sprintf("%dm", step), "series": series, "points": points})
}

// ---------------------------------------------------------------- server-sent events

type sseEvent struct {
	id   int64
	name string
	data []byte
	at   time.Time
}

type hub struct {
	s      *Server
	mu     sync.Mutex
	nextID int64
	buf    []sseEvent
	subs   map[chan sseEvent]struct{}
	done   chan struct{}
	once   sync.Once
}

func newHub(s *Server) *hub {
	return &hub{s: s, subs: map[chan sseEvent]struct{}{}, done: make(chan struct{})}
}

func (h *hub) close() { h.once.Do(func() { close(h.done) }) }

func (h *hub) publish(name string, v any) {
	data, _ := json.Marshal(v)
	h.mu.Lock()
	h.nextID++
	ev := sseEvent{id: h.nextID, name: name, data: data, at: time.Now()}
	cut := 0
	for cut < len(h.buf) && time.Since(h.buf[cut].at) > 60*time.Second {
		cut++
	}
	h.buf = append(h.buf[cut:], ev)
	for ch := range h.subs {
		select {
		case ch <- ev:
		default: // slow client: it will resynchronize on the next tick
		}
	}
	h.mu.Unlock()
}

func (h *hub) subscribe(last int64) (chan sseEvent, []sseEvent, func()) {
	ch := make(chan sseEvent, 64)
	h.mu.Lock()
	var replay []sseEvent
	if last > 0 {
		for _, e := range h.buf {
			if e.id > last {
				replay = append(replay, e)
			}
		}
	}
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch, replay, func() {
		h.mu.Lock()
		delete(h.subs, ch)
		h.mu.Unlock()
	}
}

func (h *hub) active() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}

func (h *hub) run(ctx context.Context) {
	sub, cancel := h.s.App.Bus.Subscribe(256)
	defer cancel()
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-h.done:
			return
		case <-tick.C:
			if h.active() == 0 {
				continue
			}
			sctx, c := context.WithTimeout(ctx, 4*time.Second)
			sum, err := h.s.summary(sctx)
			c()
			if err == nil {
				h.publish("tick", map[string]any{"throughput": sum["throughput"], "queue": sum["queue"], "error_rate": sum["error_rate"],
					"breakers": sum["breakers"], "upstreams": sum["upstreams"], "generated_at": sum["generated_at"]})
			}
		case ev, ok := <-sub:
			if !ok {
				return
			}
			switch ev.Type {
			case events.BreakerOpened, events.BreakerClosed, events.BreakerHalfOpen:
				cl, _ := ev.Data["client"].(map[string]any)
				st := map[string]string{events.BreakerOpened: "open", events.BreakerClosed: "closed", events.BreakerHalfOpen: "half_open"}[ev.Type]
				h.publish("breaker", map[string]any{"client_id": cl["id"], "client_name": cl["name"], "state": st, "reason": ev.Data["reason"], "summary": ev.Summary})
			case events.UpstreamDown, events.UpstreamRecovered:
				u, _ := ev.Data["upstream"].(map[string]any)
				st := "up"
				if ev.Type == events.UpstreamDown {
					st = "down"
				}
				h.publish("upstream", map[string]any{"id": u["id"], "name": u["name"], "state": st, "summary": ev.Summary})
			case events.UpdateAvailable:
				h.publish("update", ev.Data)
			default:
				h.publish("notice", map[string]any{"type": ev.Type, "severity": ev.Severity, "summary": ev.Summary})
			}
		}
	}
}

func (s *Server) stream(c *Ctx) error {
	fl, ok := c.W.(http.Flusher)
	if !ok {
		return &Problem{Status: 500, Type: "internal", Title: "Streaming unsupported"}
	}
	last, _ := strconv.ParseInt(c.R.Header.Get("Last-Event-ID"), 10, 64)
	ch, replay, cancel := s.hub.subscribe(last)
	defer cancel()
	h := c.W.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	c.W.WriteHeader(200)
	write := func(e sseEvent) bool {
		_, err := fmt.Fprintf(c.W, "id: %d\nevent: %s\ndata: %s\n\n", e.id, e.name, e.data)
		return err == nil
	}
	fmt.Fprintf(c.W, "retry: 5000\n\n")
	for _, e := range replay {
		write(e)
	}
	fl.Flush()
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	// Re-validate the session periodically so revoked or expired sessions end the stream.
	recheck := time.NewTicker(30 * time.Second)
	defer recheck.Stop()
	ctx := c.R.Context()
	warned := false
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-s.hub.done:
			return nil
		case e := <-ch:
			if !write(e) {
				return nil
			}
			fl.Flush()
		case <-heartbeat.C:
			if _, err := fmt.Fprint(c.W, ": keep-alive\n\n"); err != nil {
				return nil
			}
			fl.Flush()
		case <-recheck.C:
			if c.P.Session == nil {
				continue
			}
			sess, err := s.App.DB.Session(ctx, c.P.Session.IDHash)
			now := time.Now().UnixMilli()
			if err != nil || now > sess.IdleExpiresAt || now > sess.AbsoluteExpiresAt {
				fmt.Fprint(c.W, "event: session\ndata: {\"state\":\"revoked\"}\n\n")
				fl.Flush()
				return nil
			}
			if left := min(sess.IdleExpiresAt, sess.AbsoluteExpiresAt) - now; left < 150_000 && !warned {
				warned = true
				fmt.Fprintf(c.W, "event: session\ndata: {\"state\":\"expiring\",\"expires_at\":%q}\n\n", TS(now+left))
				fl.Flush()
			} else if left >= 150_000 {
				warned = false
			}
		}
	}
}
