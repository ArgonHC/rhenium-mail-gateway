import { h, clear, get, panel, seg, lineChart, legend, pill, table, fmtNum, fmtAgo, fmtBytes, mono, sentence, button } from "../core.js";

export async function dashboardPage(root, ctx) {
  let range = "24h";
  const chartBody = h("div");
  const errBody = h("div");
  const queueBody = h("div");
  const side = h("div", { class: "grid" });
  const head = h("div", { class: "pagehead" }, h("h1", { text: "Dashboard" }), h("span", { class: "spacer" }),
    seg([["1h", "1 h"], ["6h", "6 h"], ["24h", "24 h"], ["7d", "7 d"]], range, (r) => { range = r; loadCharts(); }));
  const banners = h("div", { class: "grid" });
  root.append(head, banners,
    h("div", { class: "grid wide-left" },
      h("div", { class: "grid" },
        panel("Throughput", chartBody, { actions: legend([["Accepted", "var(--rh-arc)"], ["Delivered", "var(--rh-success)"]]) }),
        panel("Delivery problems", errBody, { actions: legend([["Deferred", "var(--rh-warning)"], ["Failed", "var(--rh-danger)"], ["Rejected at SMTP", "var(--rh-neutral)"], ["Suppressed", "var(--rh-quarantine)"]]) }),
        panel("Queue depth", queueBody, { actions: legend([["Queued", "var(--rh-neutral)"], ["Deferred", "var(--rh-warning)"], ["Quarantined", "var(--rh-quarantine)"], ["Dead letter", "var(--rh-danger)"]]) })),
      side));

  async function loadCharts() {
    const [t, e, q] = await Promise.all([
      get(`/dashboard/series?metric=throughput&range=${range}`),
      get(`/dashboard/series?metric=errors&range=${range}`),
      get(`/dashboard/series?metric=queue_depth&range=${range}`)]);
    const times = (s) => s.points.map((p) => p.t);
    const col = (s, i) => s.points.map((p) => p.v[i]);
    clear(chartBody).append(lineChart(times(t), [
      { name: "Accepted", color: "var(--rh-arc)", values: col(t, 0), area: true },
      { name: "Delivered", color: "var(--rh-success)", values: col(t, 1) }], { range, label: "Accepted and delivered messages per interval" }),
      h("p", { class: "small muted", style: { margin: "8px 0 0" }, text: `Messages per ${t.step.replace("m", " min")} interval.` }));
    clear(errBody).append(lineChart(times(e), [
      { name: "Deferred", color: "var(--rh-warning)", values: col(e, 0) },
      { name: "Failed", color: "var(--rh-danger)", values: col(e, 1) },
      { name: "Rejected", color: "var(--rh-neutral)", values: col(e, 2) },
      { name: "Suppressed", color: "var(--rh-quarantine)", values: col(e, 3) }], { range, height: 180, label: "Deferred, failed, rejected and suppressed messages" }));
    clear(queueBody).append(lineChart(times(q), [
      { name: "Queued", color: "var(--rh-neutral)", values: col(q, 0) },
      { name: "Deferred", color: "var(--rh-warning)", values: col(q, 1) },
      { name: "Quarantined", color: "var(--rh-quarantine)", values: col(q, 2) },
      { name: "Dead letter", color: "var(--rh-danger)", values: col(q, 3) }], { range, height: 180, stacked: true, label: "Queue depth by state" }));
  }

  async function loadSide() {
    const s = await get("/dashboard/summary");
    renderSide(s);
  }

  function renderSide(s) {
    clear(banners);
    if (s.queue.saturated) banners.append(h("div", { class: "banner hazard", style: { "--c": "var(--rh-danger)" } },
      h("strong", { text: "The mail queue is saturated." }), "New mail is deferred at SMTP time until the queue drains. Check upstream health and the dead-letter queue."));
    if (s.update.available) banners.append(h("div", { class: "banner info" }, h("strong", { text: `Rhenium ${s.update.latest_version} is available.` }),
      "See System & Updates for the release notes and the update command."));
    const q = s.queue;
    const breakers = s.breakers.length ? table([
      { label: "Client", cell: (b) => b.client_name },
      { label: "State", cell: (b) => pill(b.state) },
      { label: "Reason", cell: (b) => sentence(b.reason) },
      { label: "Reopens", cell: (b) => b.reopen_at ? fmtAgo(b.reopen_at) : "Manual" }], s.breakers, { onRow: () => ctx.navigate("/protection") })
      : h("div", { class: "empty" }, h("p", { text: "All circuit breakers are closed." }));
    const ups = table([
      { label: "Upstream", cell: (u) => u.name },
      { label: "Endpoint", cell: (u) => mono(`${u.host}:${u.port}`) },
      { label: "Health", cell: (u) => pill(u.state) }], s.upstreams,
      { empty: "No upstream is configured yet.", emptyAction: button("Add an upstream", () => ctx.navigate("/upstreams"), "primary"), onRow: () => ctx.navigate("/upstreams") });
    clear(side).append(
      panel("Queue", h("dl", { class: "kv" },
        ...[["Queued", q.queued], ["Delivering", q.delivering], ["Deferred", q.deferred], ["Quarantined", q.quarantined], ["Dead letter", q.dlq]]
          .flatMap(([k, v]) => [h("dt", { text: k }), h("dd", { class: "num", text: fmtNum(v) })]),
        h("dt", { text: "Oldest pending" }), h("dd", { class: "num", text: q.oldest_age_seconds ? fmtAgo(Date.now() - q.oldest_age_seconds * 1000) : "–" }),
        h("dt", { text: "Spool" }), h("dd", { class: "num", text: `${fmtBytes(q.spool_bytes)} · ${fmtNum(q.spool_free_ratio * 100, 0)} % free` })),
      { meta: "Live" }),
      panel("Circuit breakers", breakers, { flush: true }),
      panel("Upstream health", ups, { flush: true }),
      panel("Last hour", h("dl", { class: "kv" },
        h("dt", { text: "Delivery attempts" }), h("dd", { class: "num", text: fmtNum(s.error_rate.attempted) }),
        h("dt", { text: "Deferred" }), h("dd", { class: "num", text: fmtNum(s.error_rate.deferred) }),
        h("dt", { text: "Failed" }), h("dd", { class: "num", text: fmtNum(s.error_rate.failed) }),
        h("dt", { text: "Rejected at SMTP" }), h("dd", { class: "num", text: fmtNum(s.error_rate.rejected) }))));
  }

  const onTick = () => loadSide().catch(() => {});
  let n = 0;
  const onTickCharts = () => { if (++n % 12 === 0) loadCharts().catch(() => {}); };
  document.addEventListener("rhenium:tick", onTick);
  document.addEventListener("rhenium:tick", onTickCharts);
  await Promise.all([loadCharts(), loadSide()]);
  return () => { document.removeEventListener("rhenium:tick", onTick); document.removeEventListener("rhenium:tick", onTickCharts); };
}
