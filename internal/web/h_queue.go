package web

import (
	"bufio"
	"errors"
	"io"
	"strings"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/mailfmt"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/queue"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/ulid"
)

var queueStates = map[string]bool{"queued": true, "delivering": true, "deferred": true, "quarantined": true, "dlq": true, "failed": true,
	"sandboxed": true, "delivered": true}

func (s *Server) clientRef(id int64) any {
	if id == 0 {
		return map[string]any{"id": nil, "name": queue.SystemClientName}
	}
	return map[string]any{"id": id, "name": s.App.ClientName(id)}
}

func (s *Server) messageJSON(m store.Message) map[string]any {
	out := map[string]any{"id": m.ID, "state": m.State, "client": s.clientRef(m.ClientID), "is_system": m.IsSystem,
		"received_at": TS(m.ReceivedAt), "remote_ip": m.RemoteIP, "tls_version": m.TLSVersion, "envelope_from": m.EnvelopeFrom,
		"original_envelope_from": m.OriginalEnvelopeFrom, "header_from": m.HeaderFrom, "subject": m.Subject, "message_id_header": m.MessageIDHeader,
		"size_bytes": m.SizeBytes, "recipients_total": m.RcptTotal, "recipients_pending": m.RcptPending, "attempts": m.Attempts,
		"next_attempt_at": TSp(m.NextAttemptAt), "expires_at": TS(m.ExpiresAt), "finalized_at": TSp(m.FinalizedAt),
		"body_available": m.SpoolPath != ""}
	if m.LastSMTPCode != nil || m.LastError != nil {
		up := ""
		if m.LastUpstreamID != nil {
			if u, ok := s.App.Snapshot().Upstreams[*m.LastUpstreamID]; ok {
				up = u.Name
			}
		}
		out["last_error"] = map[string]any{"upstream": up, "smtp_code": m.LastSMTPCode, "enhanced_code": m.LastEnhancedCode, "response": m.LastError}
	} else {
		out["last_error"] = nil
	}
	return out
}

func (s *Server) queueFilter(c *Ctx) (store.MessageFilter, error) {
	q := c.R.URL.Query()
	f := store.MessageFilter{Limit: c.Limit(), ClientID: c.QueryInt("client_id"), Query: strings.TrimSpace(q.Get("q"))}
	for _, st := range q["state"] {
		if !queueStates[st] {
			return f, invalid("state", "Unknown state "+st+".")
		}
		f.States = append(f.States, st)
	}
	if len(f.States) == 0 {
		f.States = []string{"queued", "delivering", "deferred", "quarantined", "dlq"}
	}
	cur, err := decodeCursor(q.Get("cursor"))
	if err != nil {
		return f, err
	}
	if cur != nil {
		f.Before = &store.Cursor{TS: cur.TS, ID: cur.ID}
	}
	return f, nil
}

func (s *Server) listQueue(c *Ctx) error {
	f, err := s.queueFilter(c)
	if err != nil {
		return err
	}
	ms, err := s.App.DB.Messages(c.R.Context(), f)
	if err != nil {
		return err
	}
	items := make([]map[string]any, len(ms))
	for i, m := range ms {
		items[i] = s.messageJSON(m)
	}
	out := map[string]any{"items": items}
	if len(ms) == f.Limit {
		last := ms[len(ms)-1]
		out["next_cursor"] = encodeCursor(last.ReceivedAt, last.ID)
	}
	return c.JSON(200, out)
}

func (s *Server) queueStats(c *Ctx) error {
	ctx := c.R.Context()
	counts, err := s.App.DB.QueueCounts(ctx)
	if err != nil {
		return err
	}
	per, err := s.App.DB.ClientQueueCounts(ctx)
	if err != nil {
		return err
	}
	clients := []map[string]any{}
	for id, n := range per {
		clients = append(clients, map[string]any{"client": s.clientRef(id), "pending": n})
	}
	oldest, _ := s.App.DB.OldestPending(ctx)
	used, free := s.App.Spool.Usage()
	out := map[string]any{"states": counts, "clients": clients, "oldest_received_at": nil, "spool_bytes": used, "spool_free_ratio": free,
		"saturated": s.App.Queue.Saturated(), "inflight": s.App.Queue.Inflight()}
	if oldest > 0 {
		out["oldest_received_at"] = TS(oldest)
	}
	return c.JSON(200, out)
}

func (s *Server) message(c *Ctx) (store.Message, error) {
	id := c.R.PathValue("id")
	if !ulid.Valid(id) {
		return store.Message{}, notFound()
	}
	return s.App.DB.Message(c.R.Context(), id)
}

func (s *Server) getMessage(c *Ctx) error {
	m, err := s.message(c)
	if err != nil {
		return err
	}
	ctx := c.R.Context()
	rcpts, err := s.App.DB.Recipients(ctx, s.App.DB.R, m.ID)
	if err != nil {
		return err
	}
	atts, err := s.App.DB.Attempts(ctx, m.ID)
	if err != nil {
		return err
	}
	out := s.messageJSON(m)
	rs := make([]map[string]any, len(rcpts))
	for i, r := range rcpts {
		rs[i] = map[string]any{"address": r.Address, "state": r.State, "attempts": r.Attempts, "last_smtp_code": r.LastSMTPCode,
			"last_enhanced_code": r.LastEnhancedCode, "last_response": r.LastResponse, "delivered_at": TSp(r.DeliveredAt)}
	}
	as := make([]map[string]any, len(atts))
	for i, a := range atts {
		as[i] = map[string]any{"attempt": a.Attempt, "started_at": TS(a.StartedAt), "finished_at": TSp(a.FinishedAt), "upstream": a.UpstreamName,
			"outcome": a.Outcome, "smtp_code": a.SMTPCode, "enhanced_code": a.EnhancedCode, "response": a.Response, "latency_ms": a.LatencyMS,
			"tls_version": a.TLSVersion, "tls_cipher": a.TLSCipher}
	}
	out["recipients"], out["attempt_history"] = rs, as
	return c.JSON(200, out)
}

func (s *Server) messageHeaders(c *Ctx) error {
	m, err := s.message(c)
	if err != nil {
		return err
	}
	if m.SpoolPath == "" {
		return &Problem{Status: 410, Type: "gone", Title: "Message content removed", Detail: "The message content is no longer stored (delivered messages keep metadata only)."}
	}
	f, err := s.App.Spool.Open(m.SpoolPath)
	if err != nil {
		return err
	}
	defer f.Close()
	h, err := mailfmt.ReadHeader(bufio.NewReader(f))
	if err != nil {
		return err
	}
	out := make([]map[string]string, len(h.Fields))
	for i, fl := range h.Fields {
		out[i] = map[string]string{"name": fl.Name, "value": mailfmt.DecodeText(fl.Value())}
	}
	return c.JSON(200, map[string]any{"headers": out})
}

func (s *Server) messageBody(c *Ctx) error {
	m, err := s.message(c)
	if err != nil {
		return err
	}
	c.Target("message", m.ID)
	switch m.State {
	case "sandboxed", "quarantined", "dlq":
	default:
		return forbidden("Message content can be viewed for sandbox, quarantine and dead-letter messages only.")
	}
	if m.SpoolPath == "" {
		return &Problem{Status: 410, Type: "gone", Title: "Message content removed", Detail: "The message content is no longer stored."}
	}
	f, err := s.App.Spool.Open(m.SpoolPath)
	if err != nil {
		return err
	}
	defer f.Close()
	c.W.Header().Set("Content-Type", "message/rfc822")
	c.W.Header().Set("Cache-Control", "no-store")
	c.W.Header().Set("Content-Disposition", `attachment; filename="`+m.ID+`.eml"`)
	_, err = io.Copy(c.W, f)
	return err
}

func (s *Server) queueAction(action string) handler {
	return func(c *Ctx) error {
		id := c.R.PathValue("id")
		if !ulid.Valid(id) {
			return notFound()
		}
		c.Target("message", id)
		if err := s.doQueueAction(c, action, id); err != nil {
			return err
		}
		if action == "purge" {
			return c.NoContent()
		}
		m, err := s.App.DB.Message(c.R.Context(), id)
		if err != nil {
			return err
		}
		return c.JSON(200, s.messageJSON(m))
	}
}

func (s *Server) doQueueAction(c *Ctx, action, id string) error {
	ctx := c.R.Context()
	var err error
	switch action {
	case "retry":
		err = s.App.Queue.Retry(ctx, id)
	case "release":
		err = s.App.Queue.Release(ctx, id)
	case "purge":
		err = s.App.Queue.Purge(ctx, id)
	}
	if errors.Is(err, queue.ErrState) {
		return conflict(strings.ToUpper(err.Error()[:1]) + err.Error()[1:] + ".")
	}
	return err
}

func (s *Server) queueBulk(c *Ctx) error {
	var in struct {
		Action string   `json:"action"`
		IDs    []string `json:"ids"`
		Filter *struct {
			State    []string `json:"state"`
			ClientID int64    `json:"client_id"`
			Q        string   `json:"q"`
		} `json:"filter"`
	}
	if err := c.Decode(&in); err != nil {
		return err
	}
	switch in.Action {
	case "retry", "release", "purge":
	default:
		return invalid("action", "Use retry, release or purge.")
	}
	ids := in.IDs
	if len(ids) == 0 && in.Filter != nil {
		if len(in.Filter.State) == 0 {
			return invalid("filter.state", "Select at least one state for a bulk action.")
		}
		for _, st := range in.Filter.State {
			if !queueStates[st] {
				return invalid("filter.state", "Unknown state "+st+".")
			}
		}
		ms, err := s.App.DB.Messages(c.R.Context(), store.MessageFilter{States: in.Filter.State, ClientID: in.Filter.ClientID, Query: in.Filter.Q, Limit: 1000})
		if err != nil {
			return err
		}
		for _, m := range ms {
			ids = append(ids, m.ID)
		}
	}
	if len(ids) == 0 {
		return invalid("ids", "Select at least one message.")
	}
	if len(ids) > 1000 {
		return invalid("ids", "Select at most 1000 messages per bulk action.")
	}
	done, skipped := 0, 0
	var failures []map[string]string
	for _, id := range ids {
		if !ulid.Valid(id) {
			skipped++
			continue
		}
		if err := s.doQueueAction(c, in.Action, id); err != nil {
			if p := problemOf(err); p.Status == 409 || p.Status == 404 {
				skipped++
				continue
			}
			failures = append(failures, map[string]string{"id": id, "error": err.Error()})
			continue
		}
		done++
	}
	c.Detail("action", in.Action)
	c.Detail("requested", len(ids))
	c.Detail("done", done)
	return c.JSON(200, map[string]any{"action": in.Action, "requested": len(ids), "done": done, "skipped": skipped, "failed": failures})
}
