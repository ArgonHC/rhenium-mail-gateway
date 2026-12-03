package app

import (
	"context"
	"io"
	"runtime"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/buildinfo"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/telemetry"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/tlsmgr"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/updatecheck"
)

// registerCollectors adds gauges computed at scrape time.
func (a *App) registerCollectors() {
	L := telemetry.Labels
	a.Metrics.Reg.Collect(func(w io.Writer) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		telemetry.Family(w, "rhenium_build_info", "gauge", "Build information.",
			map[string]float64{L("version", buildinfo.Version, "commit", buildinfo.Commit, "goversion", runtime.Version()): 1})
		if counts, err := a.DB.QueueCounts(ctx); err == nil {
			m := map[string]float64{}
			for _, s := range []string{"queued", "delivering", "deferred", "quarantined", "dlq", "failed"} {
				m[L("state", s)] = float64(counts[s])
			}
			telemetry.Family(w, "rhenium_queue_messages", "gauge", "Messages in the queue by state.", m)
		}
		age := 0.0
		if oldest, err := a.DB.OldestPending(ctx); err == nil && oldest > 0 {
			age = time.Since(time.UnixMilli(oldest)).Seconds()
		}
		telemetry.Family(w, "rhenium_queue_oldest_message_age_seconds", "gauge", "Age of the oldest undelivered message.", map[string]float64{"": age})
		used, free := a.Spool.Usage()
		telemetry.Family(w, "rhenium_spool_bytes", "gauge", "Size of the message spool.", map[string]float64{"": float64(used)})
		telemetry.Family(w, "rhenium_spool_free_ratio", "gauge", "Free space on the spool file system (0-1).", map[string]float64{"": free})
		telemetry.Family(w, "rhenium_database_bytes", "gauge", "Size of the SQLite database including the WAL.", map[string]float64{"": float64(a.DB.Size())})

		snap := a.Snapshot()
		br := map[string]float64{}
		for id, c := range snap.Clients {
			v := 0.0
			switch a.Protect.Breaker(id).State {
			case "half_open":
				v = 1
			case "open":
				v = 2
			}
			br[L("client", c.Name)] = v
		}
		telemetry.Family(w, "rhenium_circuit_breaker_state", "gauge", "Circuit-breaker state per client (0 closed, 1 half-open, 2 open).", br)
		up := map[string]float64{}
		for id, u := range snap.Upstreams {
			v := 1.0
			switch a.Health.State(id) {
			case "degraded":
				v = 0.5
			case "down":
				v = 0
			}
			up[L("upstream", u.Name)] = v
		}
		telemetry.Family(w, "rhenium_upstream_up", "gauge", "Upstream health (1 up, 0.5 degraded, 0 down).", up)
		certs := map[string]float64{}
		for _, u := range []tlsmgr.Usage{tlsmgr.Web, tlsmgr.SMTP} {
			if info, ok := a.TLS.Current(u); ok {
				name := info.Name
				if name == "" {
					name = info.Subject
				}
				certs[L("name", name, "binding", string(u))] = float64(info.NotAfter.Unix())
			}
		}
		telemetry.Family(w, "rhenium_tls_certificate_expiry_timestamp_seconds", "gauge", "Expiry (notAfter) of the certificates in use.", certs)
		st := a.Updates.Status(ctx)
		avail := 0.0
		if st.UpdateAvailable && updatecheck.Newer(st.LatestVersion, buildinfo.Version) {
			avail = 1
		}
		telemetry.Family(w, "rhenium_update_available", "gauge", "1 when a newer release is known.", map[string]float64{"": avail})
		telemetry.Family(w, "rhenium_uptime_seconds", "gauge", "Seconds since the process started.", map[string]float64{"": time.Since(a.Started).Seconds()})
	})
}
