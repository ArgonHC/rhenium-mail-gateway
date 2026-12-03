package web

import (
	"encoding/json"
	"strconv"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/alert"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/config"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/events"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/mailfmt"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/passwd"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
)

// ---------------------------------------------------------------- protection

func (s *Server) getProtection(c *Ctx) error {
	return c.JSON(200, s.App.Settings().Protection)
}

func (s *Server) putProtection(c *Ctx) error {
	r := s.App.Settings()
	var p config.Protection
	if err := c.Decode(&p); err != nil {
		return err
	}
	before := r.Protection
	r.Protection = p
	if err := s.saveSettings(c, r); err != nil {
		return err
	}
	c.Target("settings", "protection.defaults")
	c.Detail("changes", diffJSON(before, p))
	return c.JSON(200, s.App.Settings().Protection)
}

// saveSettings stores runtime settings and maps validation errors to 422.
func (s *Server) saveSettings(c *Ctx, r config.Runtime) error {
	if err := r.Validate(); err != nil {
		return &Problem{Status: 422, Type: "validation", Title: "Validation failed", Detail: err.Error()}
	}
	uid := c.P.UserID
	var by *int64
	if uid != 0 {
		by = &uid
	}
	return s.App.SaveSettings(c.R.Context(), r, by)
}

// diffJSON reports changed top-level fields of two JSON-encodable values.
func diffJSON(before, after any) map[string]any {
	var b, a map[string]any
	bb, _ := json.Marshal(before)
	ab, _ := json.Marshal(after)
	json.Unmarshal(bb, &b)
	json.Unmarshal(ab, &a)
	out := map[string]any{}
	for k, av := range a {
		x, _ := json.Marshal(b[k])
		y, _ := json.Marshal(av)
		if string(x) != string(y) {
			out[k] = map[string]any{"from": b[k], "to": av}
		}
	}
	return out
}

func (s *Server) breakerJSON(b store.Breaker) map[string]any {
	return map[string]any{"client_id": b.ClientID, "client_name": s.App.ClientName(b.ClientID), "state": b.State, "reason": b.Reason,
		"opened_by": b.OpenedBy, "opened_at": TSp(b.OpenedAt), "reopen_at": TSp(b.ReopenAt), "half_open_at": TSp(b.HalfOpenAt),
		"closed_at": TSp(b.ClosedAt), "trip_count": b.TripCount}
}

func (s *Server) listBreakers(c *Ctx) error {
	items := []map[string]any{}
	for _, b := range s.App.Protect.Breakers() {
		if b.State != "closed" || c.R.URL.Query().Get("all") == "true" {
			items = append(items, s.breakerJSON(b))
		}
	}
	return c.JSON(200, map[string]any{"items": items})
}

func (s *Server) breakerClient(c *Ctx) (int64, string, error) {
	id, err := c.PathInt("client_id")
	if err != nil {
		return 0, "", err
	}
	cl := s.App.Snapshot().Clients[id]
	if cl == nil {
		return 0, "", notFound()
	}
	c.Target("relay_client", id)
	c.Detail("client", cl.Name)
	return id, cl.Name, nil
}

func (s *Server) resetBreaker(c *Ctx) error {
	id, name, err := s.breakerClient(c)
	if err != nil {
		return err
	}
	if err := s.App.Protect.Reset(c.R.Context(), id, name, "admin", time.Now()); err != nil {
		return err
	}
	q, _ := s.App.DB.Messages(c.R.Context(), store.MessageFilter{States: []string{"quarantined"}, ClientID: id, Limit: 1})
	return c.JSON(200, map[string]any{"breaker": s.breakerJSON(s.App.Protect.Breaker(id)), "quarantined_messages_remain": len(q) > 0})
}

func (s *Server) openBreaker(c *Ctx) error {
	id, name, err := s.breakerClient(c)
	if err != nil {
		return err
	}
	if err := s.App.Protect.Open(c.R.Context(), id, name, "manual", "admin", 0, time.Now()); err != nil {
		return err
	}
	return c.JSON(200, map[string]any{"breaker": s.breakerJSON(s.App.Protect.Breaker(id))})
}

func (s *Server) protectionEvents(c *Ctx) error {
	q := c.R.URL.Query()
	from := time.Now().Add(-7 * 24 * time.Hour).UnixMilli()
	if x := q.Get("from"); x != "" {
		t, err := parseTime(x)
		if err != nil {
			return invalid("from", "Use RFC 3339.")
		}
		from = t
	}
	var before int64
	if cur, err := decodeCursor(q.Get("cursor")); err != nil {
		return err
	} else if cur != nil {
		before, _ = strconv.ParseInt(cur.ID, 10, 64)
	}
	limit := c.Limit()
	evs, err := s.App.DB.ProtectionEvents(c.R.Context(), c.QueryInt("client_id"), q.Get("kind"), from, before, limit)
	if err != nil {
		return err
	}
	items := make([]map[string]any, len(evs))
	for i, e := range evs {
		var d any
		json.Unmarshal([]byte(e.Detail), &d)
		var client any
		if e.ClientID != nil {
			client = s.clientRef(*e.ClientID)
		}
		items[i] = map[string]any{"id": e.ID, "ts": TS(e.TS), "client": client, "kind": e.Kind, "count": e.Count, "detail": d}
	}
	out := map[string]any{"items": items}
	if len(evs) == limit {
		out["next_cursor"] = encodeCursor(evs[len(evs)-1].TS, evs[len(evs)-1].ID)
	}
	return c.JSON(200, out)
}

// ---------------------------------------------------------------- alert channels

type channelIn struct {
	Name               string   `json:"name"`
	Kind               string   `json:"kind"`
	EmailRecipients    []string `json:"email_recipients"`
	URL                *string  `json:"url,omitempty"`
	Events             []string `json:"events"`
	MinIntervalSeconds int64    `json:"min_interval_seconds"`
	EmailUpstreamID    *int64   `json:"email_upstream_id"`
	Enabled            *bool    `json:"enabled"`
}

func channelToIn(ch store.AlertChannel) channelIn {
	in := channelIn{Name: ch.Name, Kind: ch.Kind, MinIntervalSeconds: ch.MinIntervalSeconds, EmailUpstreamID: ch.EmailUpstreamID, Enabled: &ch.Enabled,
		EmailRecipients: []string{}, Events: []string{}}
	if ch.EmailRecipients != nil {
		json.Unmarshal([]byte(*ch.EmailRecipients), &in.EmailRecipients)
	}
	json.Unmarshal([]byte(ch.Events), &in.Events)
	return in
}

func (s *Server) channelJSON(ch store.AlertChannel) map[string]any {
	in := channelToIn(ch)
	return map[string]any{"id": ch.ID, "name": ch.Name, "kind": ch.Kind, "email_recipients": in.EmailRecipients, "url_display": ch.URLDisplay,
		"signing_key_configured": ch.SigningSecretID != nil, "events": in.Events, "min_interval_seconds": ch.MinIntervalSeconds,
		"email_upstream_id": ch.EmailUpstreamID, "enabled": ch.Enabled, "created_at": TS(ch.CreatedAt), "updated_at": TS(ch.UpdatedAt)}
}

func (s *Server) listChannels(c *Ctx) error {
	cs, err := s.App.DB.AlertChannels(c.R.Context())
	if err != nil {
		return err
	}
	items := make([]map[string]any, len(cs))
	for i, ch := range cs {
		items[i] = s.channelJSON(ch)
	}
	return c.JSON(200, map[string]any{"items": items, "event_types": events.AlertTypes})
}

// toChannel validates in; it returns the new URL to seal (nil if unchanged).
func (s *Server) toChannel(in channelIn, ch *store.AlertChannel, isNew bool) (*string, error) {
	v := &Validation{}
	name, ok := cleanText(in.Name, 64)
	if !ok || name == "" {
		v.Add("name", "invalid", "Enter a name with 1 to 64 characters.")
	}
	ch.Name = name
	if !isNew && in.Kind != ch.Kind {
		v.Add("kind", "immutable", "The kind of a channel cannot be changed; create a new channel.")
	}
	if !oneOf(in.Kind, alert.KindEmail, alert.KindJSON, alert.KindSlack, alert.KindTeams) {
		v.Add("kind", "invalid", "Choose email, webhook_json, webhook_slack or webhook_teams.")
	}
	ch.Kind = in.Kind
	var newURL *string
	ch.EmailRecipients, ch.EmailUpstreamID = nil, nil
	if in.Kind == alert.KindEmail {
		if len(in.EmailRecipients) == 0 || len(in.EmailRecipients) > 20 {
			v.Add("email_recipients", "required", "Enter 1 to 20 recipient addresses.")
		}
		var list []string
		for i, r := range in.EmailRecipients {
			a, err := mailfmt.ParseAddress(r)
			if err != nil {
				v.Add("email_recipients["+strconv.Itoa(i)+"]", "invalid_address", "Enter an address such as it-operations@example.com.")
				continue
			}
			list = append(list, a.String())
		}
		b, _ := json.Marshal(list)
		js := string(b)
		ch.EmailRecipients = &js
		if in.EmailUpstreamID != nil {
			if _, ok := s.App.Snapshot().Upstreams[*in.EmailUpstreamID]; !ok {
				v.Add("email_upstream_id", "not_found", "Select an existing upstream or none.")
			}
			ch.EmailUpstreamID = in.EmailUpstreamID
		}
	} else {
		if in.URL != nil && *in.URL != "" {
			if _, err := alert.ValidateURL(in.Kind, *in.URL); err != nil {
				v.Add("url", "invalid_url", err.Error())
			}
			newURL = in.URL
			d := alert.DisplayURL(*in.URL)
			ch.URLDisplay = &d
		} else if ch.URLSecretID == nil {
			v.Add("url", "required", "Enter the webhook URL.")
		}
	}
	valid := map[string]bool{"*": true}
	for _, t := range events.AlertTypes {
		valid[t] = true
	}
	if len(in.Events) == 0 {
		v.Add("events", "required", "Select at least one event type.")
	}
	for i, e := range in.Events {
		if !valid[e] {
			v.Add("events["+strconv.Itoa(i)+"]", "invalid", "Unknown event type "+e+".")
		}
	}
	evs, _ := json.Marshal(in.Events)
	ch.Events = string(evs)
	if in.MinIntervalSeconds == 0 {
		in.MinIntervalSeconds = 900
	}
	if in.MinIntervalSeconds < 60 || in.MinIntervalSeconds > 86400 {
		v.Add("min_interval_seconds", "invalid", "Enter 60 to 86400 seconds.")
	}
	ch.MinIntervalSeconds = in.MinIntervalSeconds
	ch.Enabled = in.Enabled == nil || *in.Enabled
	return newURL, v.Err()
}

func (s *Server) createChannel(c *Ctx) error {
	var in channelIn
	if err := c.Decode(&in); err != nil {
		return err
	}
	var ch store.AlertChannel
	newURL, err := s.toChannel(in, &ch, true)
	if err != nil {
		return err
	}
	ctx := c.R.Context()
	signing := ""
	err = s.App.DB.Tx(ctx, func(tx store.Tx) error {
		if newURL != nil {
			id, err := s.App.Box.Put(ctx, tx, "webhook.url", []byte(*newURL))
			if err != nil {
				return err
			}
			ch.URLSecretID = &id
		}
		if ch.Kind == alert.KindJSON {
			signing = passwd.Generate(40)
			id, err := s.App.Box.Put(ctx, tx, "webhook.signing_key", []byte(signing))
			if err != nil {
				return err
			}
			ch.SigningSecretID = &id
		}
		return s.App.DB.SaveAlertChannel(ctx, tx, &ch)
	})
	if err != nil {
		return err
	}
	c.Target("alert_channel", ch.ID)
	c.Detail("name", ch.Name)
	c.Detail("kind", ch.Kind)
	s.App.Alerts.Reload(ctx)
	out := s.channelJSON(ch)
	if signing != "" {
		out["signing_key"] = signing
	}
	return c.JSON(201, out)
}

func (s *Server) channel(c *Ctx) (store.AlertChannel, error) {
	id, err := c.PathInt("id")
	if err != nil {
		return store.AlertChannel{}, err
	}
	c.Target("alert_channel", id)
	return s.App.DB.AlertChannel(c.R.Context(), id)
}

func (s *Server) updateChannel(c *Ctx) error {
	ch, err := s.channel(c)
	if err != nil {
		return err
	}
	if err := s.checkIfMatch(c, ch.UpdatedAt); err != nil {
		return err
	}
	var in channelIn
	if _, err := patchInto(c, channelToIn(ch), &in); err != nil {
		return err
	}
	newURL, err := s.toChannel(in, &ch, false)
	if err != nil {
		return err
	}
	ctx := c.R.Context()
	err = s.App.DB.Tx(ctx, func(tx store.Tx) error {
		if newURL != nil {
			if ch.URLSecretID != nil {
				if err := s.App.Box.Replace(ctx, tx, *ch.URLSecretID, "webhook.url", []byte(*newURL)); err != nil {
					return err
				}
			} else {
				id, err := s.App.Box.Put(ctx, tx, "webhook.url", []byte(*newURL))
				if err != nil {
					return err
				}
				ch.URLSecretID = &id
			}
		}
		return s.App.DB.SaveAlertChannel(ctx, tx, &ch)
	})
	if err != nil {
		return err
	}
	c.Detail("name", ch.Name)
	c.Detail("url_changed", newURL != nil)
	s.App.Alerts.Reload(ctx)
	return c.JSON(200, s.channelJSON(ch))
}

func (s *Server) deleteChannel(c *Ctx) error {
	ch, err := s.channel(c)
	if err != nil {
		return err
	}
	c.Detail("name", ch.Name)
	ctx := c.R.Context()
	if err := s.App.DB.DeleteAlertChannel(ctx, ch.ID); err != nil {
		return err
	}
	for _, id := range []*string{ch.URLSecretID, ch.SigningSecretID} {
		if id != nil {
			s.App.DB.DeleteSecret(ctx, s.App.DB.W, *id)
		}
	}
	s.App.Alerts.Reload(ctx)
	return c.NoContent()
}

func (s *Server) testChannel(c *Ctx) error {
	ch, err := s.channel(c)
	if err != nil {
		return err
	}
	res, err := s.App.Alerts.Test(c.R.Context(), ch.ID)
	if err != nil {
		return err
	}
	c.Detail("status", res.Status)
	return c.JSON(200, res)
}

func (s *Server) channelDeliveries(c *Ctx) error {
	ch, err := s.channel(c)
	if err != nil {
		return err
	}
	ds, err := s.App.DB.AlertDeliveries(c.R.Context(), ch.ID, c.Limit())
	if err != nil {
		return err
	}
	items := make([]map[string]any, len(ds))
	for i, d := range ds {
		items[i] = map[string]any{"id": d.ID, "ts": TS(d.TS), "event_id": d.EventID, "event_type": d.EventType, "status": d.Status,
			"http_status": d.HTTPStatus, "error": d.Error}
	}
	return c.JSON(200, map[string]any{"items": items})
}
