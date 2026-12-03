// Package alert delivers operational events to administrators: e-mail
// through the queue's system lane (optionally pinned to a dedicated bypass
// upstream), signed generic JSON webhooks, and Slack- and Teams-compatible
// chat webhooks. Notifications are coalesced per channel, event type and
// subject, and failed webhook deliveries are retried with backoff.
package alert

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/buildinfo"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/config"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/events"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/mailfmt"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/netx"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/queue"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/secrets"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/telemetry"
)

// Channel kinds.
const (
	KindEmail = "email"
	KindJSON  = "webhook_json"
	KindSlack = "webhook_slack"
	KindTeams = "webhook_teams"
)

// Instance describes this gateway in notifications.
type Instance struct {
	Name     string
	ID       string
	Hostname string
	BaseURL  string // https://host:8443
}

// Dispatcher routes events to alert channels.
type Dispatcher struct {
	DB       *store.DB
	Box      *secrets.Box
	Queue    *queue.Queue
	Bus      *events.Bus
	Metrics  *telemetry.Metrics
	Log      *slog.Logger
	Settings func() config.Runtime
	Instance func() Instance
	HTTP     *http.Client
	// Retry delays for failed webhook deliveries.
	Backoff []time.Duration

	mu       sync.Mutex
	channels []store.AlertChannel
	last     map[string]time.Time // channel|type|subject -> last sent
	pending  map[string]int       // suppressed since last sent
	emailLog []time.Time          // global e-mail cap window
	wg       sync.WaitGroup
	now      func() time.Time
}

// New returns a dispatcher with production defaults.
func New(d *Dispatcher) *Dispatcher {
	if d.HTTP == nil {
		d.HTTP = netx.Guard{}.HTTPClient(15 * time.Second)
	}
	if d.Backoff == nil {
		d.Backoff = []time.Duration{10 * time.Second, 60 * time.Second, 300 * time.Second}
	}
	d.last, d.pending, d.now = map[string]time.Time{}, map[string]int{}, time.Now
	return d
}

// Reload re-reads alert channels after a configuration change.
func (d *Dispatcher) Reload(ctx context.Context) error {
	cs, err := d.DB.AlertChannels(ctx)
	if err != nil {
		return err
	}
	d.mu.Lock()
	d.channels = cs
	d.mu.Unlock()
	return nil
}

// Run consumes events until ctx is cancelled, then waits for in-flight
// webhook deliveries (bounded by their own timeouts).
func (d *Dispatcher) Run(ctx context.Context) {
	if err := d.Reload(ctx); err != nil {
		d.Log.Error("loading alert channels failed", "error", err)
	}
	sub, cancel := d.Bus.Subscribe(256)
	defer cancel()
	for {
		select {
		case <-ctx.Done():
			d.wg.Wait()
			return
		case ev, ok := <-sub:
			if !ok {
				return
			}
			d.handle(ctx, ev)
		}
	}
}

func subscribed(c store.AlertChannel, typ string) bool {
	var ts []string
	json.Unmarshal([]byte(c.Events), &ts)
	for _, t := range ts {
		if t == typ || t == "*" {
			return true
		}
	}
	return false
}

func (d *Dispatcher) handle(ctx context.Context, ev events.Event) {
	d.mu.Lock()
	chans := append([]store.AlertChannel(nil), d.channels...)
	d.mu.Unlock()
	for _, c := range chans {
		if !c.Enabled || !subscribed(c, ev.Type) {
			continue
		}
		similar, ok := d.admit(c, ev)
		if !ok {
			continue
		}
		c := c
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			d.deliver(context.WithoutCancel(ctx), c, ev, similar, true)
		}()
	}
}

// admit applies the per-channel coalescing window. It returns the number of
// similar events suppressed since the last notification.
func (d *Dispatcher) admit(c store.AlertChannel, ev events.Event) (int, bool) {
	key := fmt.Sprintf("%d|%s|%s", c.ID, ev.Type, ev.Subject)
	now := d.now()
	d.mu.Lock()
	defer d.mu.Unlock()
	if t, ok := d.last[key]; ok && now.Sub(t) < time.Duration(c.MinIntervalSeconds)*time.Second {
		d.pending[key]++
		return 0, false
	}
	n := d.pending[key]
	d.last[key], d.pending[key] = now, 0
	// forget stale keys
	if len(d.last) > 4096 {
		for k, t := range d.last {
			if now.Sub(t) > 24*time.Hour {
				delete(d.last, k)
				delete(d.pending, k)
			}
		}
	}
	return n, true
}

// Result is the outcome of one notification.
type Result struct {
	Status     string `json:"status"` // sent | failed | rate_limited
	HTTPStatus int    `json:"http_status,omitempty"`
	Error      string `json:"error,omitempty"`
	MessageID  string `json:"message_id,omitempty"` // e-mail: queue id
}

// Test sends an alert.test event to one channel synchronously, without
// retries, and returns the receiver's response.
func (d *Dispatcher) Test(ctx context.Context, channelID int64) (Result, error) {
	c, err := d.DB.AlertChannel(ctx, channelID)
	if err != nil {
		return Result{}, err
	}
	in := d.Instance()
	ev := events.New(events.AlertTest, events.Info, "test",
		fmt.Sprintf("Test notification from %s. The alert channel %s is configured correctly.", in.Name, c.Name),
		map[string]any{"channel": map[string]any{"id": c.ID, "name": c.Name}})
	return d.deliver(ctx, c, ev, 0, false), nil
}

func (d *Dispatcher) deliver(ctx context.Context, c store.AlertChannel, ev events.Event, similar int, retry bool) Result {
	var r Result
	attempts := 1
	if retry && c.Kind != KindEmail {
		attempts += len(d.Backoff)
	}
	for i := 0; i < attempts; i++ {
		if i > 0 {
			t := time.NewTimer(d.Backoff[i-1])
			select {
			case <-t.C:
			case <-ctx.Done():
				t.Stop()
				return r
			}
		}
		if c.Kind == KindEmail {
			r = d.email(ctx, c, ev, similar)
		} else {
			r = d.webhook(ctx, c, ev, similar)
		}
		d.record(ctx, c, ev, r)
		if r.Status != "failed" {
			break
		}
	}
	return r
}

func (d *Dispatcher) record(ctx context.Context, c store.AlertChannel, ev events.Event, r Result) {
	del := &store.AlertDelivery{TS: store.Now(), ChannelID: c.ID, EventID: ev.ID, EventType: ev.Type, Status: r.Status}
	if r.HTTPStatus > 0 {
		v := int64(r.HTTPStatus)
		del.HTTPStatus = &v
	}
	if r.Error != "" {
		e := r.Error
		if len(e) > 500 {
			e = e[:500]
		}
		del.Error = &e
	}
	if err := d.DB.AddAlertDelivery(ctx, del); err != nil {
		d.Log.Warn("recording alert delivery failed", "error", err)
	}
	if d.Metrics != nil {
		d.Metrics.AlertsSent.Inc(c.Name, r.Status)
	}
	lvl := slog.LevelInfo
	if r.Status == "failed" {
		lvl = slog.LevelWarn
	}
	d.Log.Log(ctx, lvl, "alert notification", "channel", c.Name, "kind", c.Kind, "event", ev.Type, "event_id", ev.ID, "status", r.Status,
		"http_status", r.HTTPStatus, "error", r.Error)
}

// Link returns the UI path for an event.
func Link(ev events.Event) string {
	switch ev.Type {
	case events.BreakerOpened, events.BreakerClosed, events.BreakerHalfOpen:
		if c, ok := ev.Data["client"].(map[string]any); ok {
			return fmt.Sprintf("/protection?client=%v", c["id"])
		}
		return "/protection"
	case events.UpstreamDown, events.UpstreamRecovered:
		return "/upstreams"
	case events.QueueSaturation, events.QueueRecovered:
		return "/queue"
	case events.DeadLettered:
		if id, ok := ev.Data["message_id"].(string); ok {
			return "/queue?state=dlq&message=" + url.QueryEscape(id)
		}
		return "/queue?state=dlq"
	case events.CertExpiring, events.AdminLockout:
		return "/security"
	case events.UpdateAvailable:
		return "/system"
	}
	return "/"
}

func title(ev events.Event) string {
	t := map[string]string{
		events.BreakerOpened: "Circuit breaker opened", events.BreakerClosed: "Circuit breaker closed",
		events.BreakerHalfOpen: "Circuit breaker half-open", events.UpstreamDown: "Upstream unreachable",
		events.UpstreamRecovered: "Upstream recovered", events.QueueSaturation: "Mail queue saturated",
		events.QueueRecovered: "Mail queue recovered", events.DeadLettered: "Message dead-lettered",
		events.CertExpiring: "Certificate expiring", events.AdminLockout: "Administrator account locked",
		events.UpdateAvailable: "Update available", events.AlertTest: "Test notification",
	}[ev.Type]
	if t == "" {
		t = ev.Type
	}
	return t
}

func summary(ev events.Event, similar int) string {
	s := ev.Summary
	switch {
	case similar == 1:
		s += " (and 1 similar event since the last notification)"
	case similar > 1:
		s += fmt.Sprintf(" (and %d similar events since the last notification)", similar)
	}
	return s
}

// facts returns label/value pairs for chat cards and e-mail.
func facts(ev events.Event, in Instance) [][2]string {
	var out [][2]string
	if c, ok := ev.Data["client"].(map[string]any); ok {
		out = append(out, [2]string{"Client", fmt.Sprint(c["name"])})
	}
	if u, ok := ev.Data["upstream"].(map[string]any); ok {
		out = append(out, [2]string{"Upstream", fmt.Sprint(u["name"])})
	}
	keys := make([]string, 0, len(ev.Data))
	for k := range ev.Data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		switch k {
		case "client", "upstream", "channel":
			continue
		}
		v := ev.Data[k]
		switch x := v.(type) {
		case map[string]any, []any:
			continue
		case time.Time:
			v = x.UTC().Format(time.RFC3339)
		}
		label := strings.ToUpper(k[:1]) + strings.ReplaceAll(k[1:], "_", " ")
		out = append(out, [2]string{label, fmt.Sprint(v)})
	}
	out = append(out, [2]string{"Severity", ev.Severity}, [2]string{"Instance", in.Name})
	return out
}

// ---------------------------------------------------------------- webhooks

type payload struct {
	ID         string         `json:"id"`
	Type       string         `json:"type"`
	Severity   string         `json:"severity"`
	OccurredAt string         `json:"occurred_at"`
	Instance   map[string]any `json:"instance"`
	Summary    string         `json:"summary"`
	Similar    int            `json:"similar_suppressed,omitempty"`
	Data       map[string]any `json:"data"`
	Links      map[string]any `json:"links"`
}

// Sign returns the X-Rhenium-Signature header value.
func Sign(key, body []byte, t time.Time) string {
	ts := t.Unix()
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "%d.", ts)
	m.Write(body)
	return fmt.Sprintf("t=%d,v1=%s", ts, hex.EncodeToString(m.Sum(nil)))
}

// Body renders the request body for a webhook kind.
func Body(kind string, ev events.Event, in Instance, similar int) ([]byte, error) {
	link := strings.TrimSuffix(in.BaseURL, "/") + Link(ev)
	sum := summary(ev, similar)
	switch kind {
	case KindJSON:
		return json.Marshal(payload{ID: ev.ID, Type: ev.Type, Severity: ev.Severity, OccurredAt: ev.Time.UTC().Format("2006-01-02T15:04:05.000Z"),
			Instance: map[string]any{"name": in.Name, "id": in.ID, "version": buildinfo.Version}, Summary: sum, Similar: similar,
			Data: ev.Data, Links: map[string]any{"ui": link}})
	case KindSlack:
		var fields []map[string]any
		for _, f := range facts(ev, in) {
			fields = append(fields, map[string]any{"type": "mrkdwn", "text": "*" + slackEscape(f[0]) + "*\n" + slackEscape(f[1])})
		}
		if len(fields) > 10 { // Block Kit limit
			fields = fields[:10]
		}
		blocks := []map[string]any{
			{"type": "header", "text": map[string]any{"type": "plain_text", "text": title(ev)}},
			{"type": "section", "text": map[string]any{"type": "mrkdwn", "text": slackEscape(sum)}},
			{"type": "section", "fields": fields},
			{"type": "context", "elements": []map[string]any{{"type": "mrkdwn", "text": slackEscape(fmt.Sprintf("%s · %s", in.Name, ev.Time.UTC().Format(time.RFC1123)))}}},
		}
		if in.BaseURL != "" {
			blocks = append(blocks, map[string]any{"type": "actions", "elements": []map[string]any{{"type": "button",
				"text": map[string]any{"type": "plain_text", "text": "Open Rhenium"}, "url": link}}})
		}
		return json.Marshal(map[string]any{"text": title(ev) + ": " + sum, "blocks": blocks})
	case KindTeams:
		var fs []map[string]any
		for _, f := range facts(ev, in) {
			fs = append(fs, map[string]any{"title": f[0], "value": f[1]})
		}
		color := map[string]string{events.Critical: "Attention", events.Warning: "Warning"}[ev.Severity]
		if color == "" {
			color = "Good"
		}
		card := map[string]any{"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
			"body": []map[string]any{
				{"type": "TextBlock", "size": "Large", "weight": "Bolder", "text": title(ev), "color": color, "wrap": true},
				{"type": "TextBlock", "text": sum, "wrap": true},
				{"type": "FactSet", "facts": fs},
				{"type": "TextBlock", "text": ev.Time.UTC().Format(time.RFC1123), "isSubtle": true, "size": "Small"},
			}}
		if in.BaseURL != "" {
			card["actions"] = []map[string]any{{"type": "Action.OpenUrl", "title": "Open Rhenium", "url": link}}
		}
		return json.Marshal(map[string]any{"type": "message", "attachments": []map[string]any{
			{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": nil, "content": card}}})
	}
	return nil, fmt.Errorf("unknown webhook kind %q", kind)
}

func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func (d *Dispatcher) webhook(ctx context.Context, c store.AlertChannel, ev events.Event, similar int) Result {
	if c.URLSecretID == nil {
		return Result{Status: "failed", Error: "webhook URL is not configured"}
	}
	u, err := d.Box.Get(ctx, *c.URLSecretID)
	if err != nil {
		return Result{Status: "failed", Error: "webhook URL cannot be decrypted"}
	}
	body, err := Body(c.Kind, ev, d.Instance(), similar)
	if err != nil {
		return Result{Status: "failed", Error: err.Error()}
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, string(u), bytes.NewReader(body))
	if err != nil {
		return Result{Status: "failed", Error: "invalid webhook URL"}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", buildinfo.UserAgent())
	if c.Kind == KindJSON {
		req.Header.Set("X-Rhenium-Event", ev.Type)
		req.Header.Set("X-Rhenium-Delivery", ev.ID)
		if c.SigningSecretID != nil {
			key, err := d.Box.Get(ctx, *c.SigningSecretID)
			if err != nil {
				return Result{Status: "failed", Error: "signing key cannot be decrypted"}
			}
			req.Header.Set("X-Rhenium-Signature", Sign(key, body, d.now()))
		}
	}
	resp, err := d.HTTP.Do(req)
	if err != nil {
		return Result{Status: "failed", Error: redactURL(err.Error(), string(u))}
	}
	defer resp.Body.Close()
	snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return Result{Status: "failed", HTTPStatus: resp.StatusCode, Error: strings.TrimSpace("receiver answered " + resp.Status + ": " + string(snippet))}
	}
	return Result{Status: "sent", HTTPStatus: resp.StatusCode}
}

// redactURL removes the (token-bearing) webhook URL from error messages.
func redactURL(msg, u string) string {
	if u != "" {
		msg = strings.ReplaceAll(msg, u, DisplayURL(u))
	}
	return msg
}

// DisplayURL returns scheme://host/… for display; paths and queries of chat
// webhooks contain credentials.
func DisplayURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(invalid URL)"
	}
	return u.Scheme + "://" + u.Host + "/…"
}

// ValidateURL checks a webhook URL: https is required, except http to a
// private address literal for generic JSON receivers (flagged insecure).
func ValidateURL(kind, raw string) (insecure bool, err error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil {
		return false, errors.New("enter an absolute URL without credentials in the host part")
	}
	switch u.Scheme {
	case "https":
		return false, nil
	case "http":
		if kind != KindJSON {
			return false, errors.New("chat webhooks require https")
		}
		ip, err := netip.ParseAddr(u.Hostname())
		if err != nil || !ip.IsPrivate() {
			return false, errors.New("http is only accepted for private IP addresses; use https")
		}
		return true, nil
	}
	return false, errors.New("the URL must use https")
}

// ---------------------------------------------------------------- e-mail

func (d *Dispatcher) emailAllowed() bool {
	limit := d.Settings().Alerts.MaxPerHour
	now := d.now()
	d.mu.Lock()
	defer d.mu.Unlock()
	keep := d.emailLog[:0]
	for _, t := range d.emailLog {
		if now.Sub(t) < time.Hour {
			keep = append(keep, t)
		}
	}
	d.emailLog = keep
	if limit > 0 && len(d.emailLog) >= limit {
		return false
	}
	d.emailLog = append(d.emailLog, now)
	return true
}

// Sender returns the envelope and header sender for alert e-mail.
func (d *Dispatcher) Sender() (mailfmt.Address, error) {
	from := d.Settings().Alerts.From
	if from == "" {
		from = "rhenium@" + d.Instance().Hostname
	}
	return mailfmt.ParseAddress(from)
}

func (d *Dispatcher) email(ctx context.Context, c store.AlertChannel, ev events.Event, similar int) Result {
	if ev.Type != events.AlertTest && !d.emailAllowed() {
		return Result{Status: "rate_limited", Error: "global alert e-mail limit reached"}
	}
	var rcpts []string
	if c.EmailRecipients != nil {
		json.Unmarshal([]byte(*c.EmailRecipients), &rcpts)
	}
	var to []mailfmt.Address
	for _, r := range rcpts {
		a, err := mailfmt.ParseAddress(r)
		if err != nil {
			return Result{Status: "failed", Error: "invalid recipient " + r}
		}
		to = append(to, a)
	}
	from, err := d.Sender()
	if err != nil {
		return Result{Status: "failed", Error: "invalid alert sender address; set it under System & Updates"}
	}
	in := d.Instance()
	msg, subject := Email(ev, in, from, to, similar, d.now())
	id, err := d.Queue.Submit(ctx, queue.Submission{From: from, To: to, Message: msg, Subject: subject, PinnedUpstreamID: c.EmailUpstreamID})
	if err != nil {
		return Result{Status: "failed", Error: err.Error()}
	}
	return Result{Status: "sent", MessageID: id}
}

// Email renders a plain-text alert message.
func Email(ev events.Event, in Instance, from mailfmt.Address, to []mailfmt.Address, similar int, now time.Time) ([]byte, string) {
	prefix := map[string]string{events.Critical: "[CRITICAL] ", events.Warning: "[WARNING] "}[ev.Severity]
	subject := fmt.Sprintf("%s%s – %s", prefix, title(ev), in.Name)
	var b strings.Builder
	h := mailfmt.Header{}
	h.Add("From", mailfmt.FormatMailbox("Rhenium Mail Gateway", from))
	tos := make([]string, len(to))
	for i, a := range to {
		tos[i] = a.String()
	}
	h.Add("To", strings.Join(tos, ", "))
	h.Add("Subject", mime.QEncoding.Encode("utf-8", subject))
	h.Add("Date", now.Format(time.RFC1123Z))
	h.Add("Message-ID", fmt.Sprintf("<%s@%s>", strings.ToLower(ev.ID), from.Domain))
	h.Add("MIME-Version", "1.0")
	h.Add("Content-Type", "text/plain; charset=utf-8")
	h.Add("Content-Transfer-Encoding", "8bit")
	h.Add("Auto-Submitted", "auto-generated")
	h.Add("X-Rhenium-Event", ev.Type)
	b.WriteString(summary(ev, similar) + "\n\n")
	for _, f := range facts(ev, in) {
		fmt.Fprintf(&b, "%-10s %s\n", f[0]+":", f[1])
	}
	fmt.Fprintf(&b, "%-10s %s\n", "Time:", ev.Time.UTC().Format(time.RFC1123))
	fmt.Fprintf(&b, "%-10s %s\n", "Event ID:", ev.ID)
	if in.BaseURL != "" {
		fmt.Fprintf(&b, "\nOpen in Rhenium: %s%s\n", strings.TrimSuffix(in.BaseURL, "/"), Link(ev))
	}
	b.WriteString("\n-- \nThis notification was sent by Rhenium Mail Gateway. Manage alert channels under Security & Audit.\n")
	body := strings.ReplaceAll(strings.ReplaceAll(b.String(), "\r\n", "\n"), "\n", "\r\n")
	return append(h.Bytes(), []byte(body)...), subject
}
