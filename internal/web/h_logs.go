package web

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
)

// cursor is an opaque keyset pagination position.
type cursor struct {
	TS int64  `json:"ts"`
	ID string `json:"id"`
}

func encodeCursor(ts int64, id any) string {
	b, _ := json.Marshal(cursor{TS: ts, ID: fmt.Sprint(id)})
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor(s string) (*cursor, error) {
	if s == "" {
		return nil, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	var c cursor
	if err != nil || json.Unmarshal(b, &c) != nil || c.ID == "" {
		return nil, invalid("cursor", "The cursor is invalid; start again from the first page.")
	}
	return &c, nil
}

func logJSON(e store.LogEvent) map[string]any {
	m := map[string]any{"id": e.ID, "ts": TS(e.TS), "event": e.Event, "message_id": e.MessageID, "remote_ip": e.RemoteIP,
		"sender": e.Sender, "original_sender": e.OriginalSender, "recipient": e.Recipient, "subject": e.Subject, "size_bytes": e.SizeBytes,
		"attempt": e.Attempt, "smtp_code": e.SMTPCode, "enhanced_code": e.EnhancedCode, "response": e.Response, "latency_ms": e.LatencyMS,
		"tls_version": e.TLSVersion}
	if e.ClientID != nil || e.ClientName != nil {
		m["client"] = map[string]any{"id": e.ClientID, "name": e.ClientName}
	} else {
		m["client"] = nil
	}
	if e.UpstreamID != nil || e.UpstreamName != nil {
		m["upstream"] = map[string]any{"id": e.UpstreamID, "name": e.UpstreamName}
	} else {
		m["upstream"] = nil
	}
	return m
}

func (s *Server) logFilter(c *Ctx) (store.LogFilter, error) {
	q := c.R.URL.Query()
	v := &Validation{}
	f := store.LogFilter{Limit: c.Limit()}
	now := time.Now()
	f.From, f.To = now.Add(-24*time.Hour).UnixMilli(), now.UnixMilli()+1000
	if x := q.Get("from"); x != "" {
		t, err := parseTime(x)
		if err != nil {
			v.Add("from", "invalid_time", "Use RFC 3339, for example 2026-12-01T00:00:00Z.")
		}
		f.From = t
	}
	if x := q.Get("to"); x != "" {
		t, err := parseTime(x)
		if err != nil {
			v.Add("to", "invalid_time", "Use RFC 3339, for example 2026-12-01T23:59:59Z.")
		}
		f.To = t
	}
	if x := strings.TrimSpace(q.Get("q")); x != "" {
		if len([]rune(x)) < 3 {
			v.Add("q", "too_short", "Enter at least 3 characters.")
		}
		f.Query = x
	}
	for _, e := range q["event"] {
		f.Events = append(f.Events, e)
	}
	for _, id := range q["client_id"] {
		n, err := strconv.ParseInt(id, 10, 64)
		if err != nil {
			v.Add("client_id", "invalid", "Client IDs are numbers.")
			continue
		}
		f.ClientIDs = append(f.ClientIDs, n)
	}
	f.UpstreamID = c.QueryInt("upstream_id")
	f.Sender, f.Recipient, f.MessageID = q.Get("sender"), q.Get("recipient"), q.Get("message_id")
	if code := q.Get("smtp_code"); code != "" {
		if len(code) == 3 && strings.HasSuffix(code, "xx") && strings.ContainsAny(code[:1], "245") {
			f.CodeClass = int(code[0] - '0')
		} else if n, err := strconv.Atoi(code); err == nil && n >= 200 && n < 600 {
			f.Code = n
		} else {
			v.Add("smtp_code", "invalid", "Enter a code such as 550 or a class such as 4xx.")
		}
	}
	cur, err := decodeCursor(q.Get("cursor"))
	if err != nil {
		return f, err
	}
	if cur != nil {
		f.BeforeTS = cur.TS
		f.BeforeID, _ = strconv.ParseInt(cur.ID, 10, 64)
	}
	return f, v.Err()
}

func (s *Server) listLogs(c *Ctx) error {
	f, err := s.logFilter(c)
	if err != nil {
		return err
	}
	rows, err := s.App.DB.Logs(c.R.Context(), f)
	if err != nil {
		return err
	}
	items := make([]map[string]any, len(rows))
	for i, e := range rows {
		items[i] = logJSON(e)
	}
	out := map[string]any{"items": items}
	if len(rows) == f.Limit {
		last := rows[len(rows)-1]
		out["next_cursor"] = encodeCursor(last.TS, last.ID)
	}
	return c.JSON(200, out)
}

func (s *Server) getLog(c *Ctx) error {
	id, err := c.PathInt("id")
	if err != nil {
		return err
	}
	e, err := s.App.DB.Log(c.R.Context(), id)
	if err != nil {
		return err
	}
	out := logJSON(e)
	if e.MessageID != nil {
		related, err := s.App.DB.Logs(c.R.Context(), store.LogFilter{MessageID: *e.MessageID, Limit: 200, From: 0, To: time.Now().UnixMilli() + 1000})
		if err == nil {
			rel := make([]map[string]any, len(related))
			for i, r := range related {
				rel[i] = logJSON(r)
			}
			out["related"] = rel
		}
	}
	return c.JSON(200, out)
}

var exportCols = []string{"id", "ts", "event", "message_id", "client_id", "client_name", "remote_ip", "sender", "original_sender", "recipient",
	"subject", "size_bytes", "upstream_id", "upstream_name", "attempt", "smtp_code", "enhanced_code", "response", "latency_ms", "tls_version"}

func str[T any](p *T) string {
	if p == nil {
		return ""
	}
	return fmt.Sprint(*p)
}

// csvSafe neutralizes values a spreadsheet would interpret as formulas.
func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

func (s *Server) exportLogs(c *Ctx) error {
	f, err := s.logFilter(c)
	if err != nil {
		return err
	}
	format := c.R.URL.Query().Get("format")
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "ndjson" {
		return invalid("format", "Use csv or ndjson.")
	}
	f.Limit = 1_000_000
	name := fmt.Sprintf("rhenium-delivery-log-%s.%s", time.Now().UTC().Format("20060102-150405"), format)
	h := c.W.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	bw := bufio.NewWriterSize(c.W, 64<<10)
	defer bw.Flush()
	ctx, cancel := context.WithTimeout(c.R.Context(), 10*time.Minute)
	defer cancel()
	c.Detail("format", format)
	if format == "csv" {
		h.Set("Content-Type", "text/csv; charset=utf-8")
		cw := csv.NewWriter(bw)
		cw.Write(exportCols)
		err = s.App.DB.EachLog(ctx, f, 1_000_000, func(e *store.LogEvent) error {
			return cw.Write([]string{strconv.FormatInt(e.ID, 10), TS(e.TS), e.Event, str(e.MessageID), str(e.ClientID), csvSafe(str(e.ClientName)),
				str(e.RemoteIP), csvSafe(str(e.Sender)), csvSafe(str(e.OriginalSender)), csvSafe(str(e.Recipient)), csvSafe(str(e.Subject)),
				str(e.SizeBytes), str(e.UpstreamID), csvSafe(str(e.UpstreamName)), str(e.Attempt), str(e.SMTPCode), str(e.EnhancedCode),
				csvSafe(str(e.Response)), str(e.LatencyMS), str(e.TLSVersion)})
		})
		cw.Flush()
	} else {
		h.Set("Content-Type", "application/x-ndjson")
		enc := json.NewEncoder(bw)
		enc.SetEscapeHTML(false)
		err = s.App.DB.EachLog(ctx, f, 1_000_000, func(e *store.LogEvent) error { return enc.Encode(logJSON(*e)) })
	}
	if err != nil {
		s.Log.Warn("delivery log export ended early", "error", err)
	}
	return nil
}
