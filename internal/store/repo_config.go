package store

import (
	"context"
	"database/sql"
	"errors"
)

// ---------------------------------------------------------------- relay clients

var clientCols = selectList[RelayClient]("")

func (db *DB) loadClientChildren(ctx context.Context, q Execer, cs []RelayClient) error {
	if len(cs) == 0 {
		return nil
	}
	idx := map[int64]int{}
	for i := range cs {
		idx[cs[i].ID] = i
	}
	nets, err := all[ClientNetwork](ctx, q, "SELECT id, client_id, cidr, note FROM relay_client_networks ORDER BY id")
	if err != nil {
		return err
	}
	for _, n := range nets {
		if i, ok := idx[n.ClientID]; ok {
			cs[i].Networks = append(cs[i].Networks, n)
		}
	}
	for table, set := range map[string]func(int, Pattern){
		"relay_client_senders":    func(i int, p Pattern) { cs[i].Senders = append(cs[i].Senders, p) },
		"relay_client_recipients": func(i int, p Pattern) { cs[i].Recipients = append(cs[i].Recipients, p) },
	} {
		ps, err := all[Pattern](ctx, q, "SELECT id, client_id, kind, pattern FROM "+table+" ORDER BY id")
		if err != nil {
			return err
		}
		for _, p := range ps {
			if i, ok := idx[p.ClientID]; ok {
				set(i, p)
			}
		}
	}
	return nil
}

// Clients lists relay clients with networks and patterns.
func (db *DB) Clients(ctx context.Context) ([]RelayClient, error) {
	cs, err := all[RelayClient](ctx, db.R, "SELECT "+clientCols+" FROM relay_clients ORDER BY name")
	if err != nil {
		return nil, err
	}
	return cs, db.loadClientChildren(ctx, db.R, cs)
}

// Client loads one relay client.
func (db *DB) Client(ctx context.Context, id int64) (RelayClient, error) {
	cs, err := all[RelayClient](ctx, db.W, "SELECT "+clientCols+" FROM relay_clients WHERE id = ?", id)
	if err != nil {
		return RelayClient{}, err
	}
	if len(cs) == 0 {
		return RelayClient{}, ErrNotFound
	}
	if err := db.loadClientChildren(ctx, db.W, cs); err != nil {
		return RelayClient{}, err
	}
	return cs[0], nil
}

// SaveClient inserts (ID == 0) or updates a client and replaces its
// networks and patterns, in one transaction.
func (db *DB) SaveClient(ctx context.Context, c *RelayClient) error {
	return db.Tx(ctx, func(tx *sql.Tx) error {
		now := Now()
		c.UpdatedAt = now
		if c.ID == 0 {
			c.CreatedAt = now
			id, err := insert(ctx, tx, "relay_clients", c, "id")
			if err != nil {
				return err
			}
			c.ID = id
		} else {
			cols := columns[RelayClient]("id", "created_at")
			if err := update(ctx, tx, "relay_clients", "id", c, cols...); err != nil {
				return err
			}
		}
		for _, t := range []string{"relay_client_networks", "relay_client_senders", "relay_client_recipients"} {
			if _, err := exec(ctx, tx, "DELETE FROM "+t+" WHERE client_id = ?", c.ID); err != nil {
				return err
			}
		}
		for i := range c.Networks {
			c.Networks[i].ClientID = c.ID
			id, err := insert(ctx, tx, "relay_client_networks", &c.Networks[i], "id")
			if err != nil {
				return err
			}
			c.Networks[i].ID = id
		}
		for table, ps := range map[string][]Pattern{"relay_client_senders": c.Senders, "relay_client_recipients": c.Recipients} {
			for i := range ps {
				ps[i].ClientID = c.ID
				id, err := insert(ctx, tx, table, &ps[i], "id")
				if err != nil {
					return err
				}
				ps[i].ID = id
			}
		}
		return nil
	})
}

// UpdateClientCredentials stores a new password hash.
func (db *DB) UpdateClientCredentials(ctx context.Context, id int64, hash string) error {
	n, err := exec(ctx, db.W, "UPDATE relay_clients SET smtp_password_hash = ?, credentials_rotated_at = ?, updated_at = ? WHERE id = ?", hash, Now(), Now(), id)
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

// DeleteClient removes a client; ErrConflict while it has queued messages.
func (db *DB) DeleteClient(ctx context.Context, id int64) error {
	n, err := exec(ctx, db.W, "DELETE FROM relay_clients WHERE id = ?", id)
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

// ---------------------------------------------------------------- upstreams

var upstreamCols = selectList[Upstream]("")

// Upstreams lists upstreams.
func (db *DB) Upstreams(ctx context.Context) ([]Upstream, error) {
	return all[Upstream](ctx, db.R, "SELECT "+upstreamCols+" FROM upstreams ORDER BY name")
}

// Upstream loads one upstream.
func (db *DB) Upstream(ctx context.Context, id int64) (Upstream, error) {
	return one[Upstream](ctx, db.W, "SELECT "+upstreamCols+" FROM upstreams WHERE id = ?", id)
}

// SaveUpstream inserts or updates an upstream.
func (db *DB) SaveUpstream(ctx context.Context, q Execer, u *Upstream) error {
	now := Now()
	u.UpdatedAt = now
	if u.ID == 0 {
		u.CreatedAt = now
		id, err := insert(ctx, q, "upstreams", u, "id")
		u.ID = id
		return err
	}
	return update(ctx, q, "upstreams", "id", u, columns[Upstream]("id", "created_at")...)
}

// DeleteUpstream removes an upstream; ErrConflict while a route uses it.
func (db *DB) DeleteUpstream(ctx context.Context, id int64) error {
	n, err := exec(ctx, db.W, "DELETE FROM upstreams WHERE id = ?", id)
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

// Health returns health rows keyed by upstream.
func (db *DB) Health(ctx context.Context) (map[int64]UpstreamHealth, error) {
	hs, err := all[UpstreamHealth](ctx, db.R, "SELECT "+selectList[UpstreamHealth]("")+" FROM upstream_health")
	m := map[int64]UpstreamHealth{}
	for _, h := range hs {
		m[h.UpstreamID] = h
	}
	return m, err
}

// PutHealth upserts a health row.
func (db *DB) PutHealth(ctx context.Context, h UpstreamHealth) error {
	_, err := exec(ctx, db.W, `INSERT INTO upstream_health (upstream_id, state, consecutive_failures, last_success_at, last_failure_at, last_error, last_checked_at, state_changed_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(upstream_id) DO UPDATE SET state = excluded.state,
		consecutive_failures = excluded.consecutive_failures, last_success_at = excluded.last_success_at,
		last_failure_at = excluded.last_failure_at, last_error = excluded.last_error,
		last_checked_at = excluded.last_checked_at, state_changed_at = excluded.state_changed_at`,
		h.UpstreamID, h.State, h.ConsecutiveFailures, h.LastSuccessAt, h.LastFailureAt, h.LastError, h.LastCheckedAt, h.StateChangedAt)
	if errors.Is(err, ErrConflict) {
		return nil // upstream deleted meanwhile
	}
	return err
}

// ---------------------------------------------------------------- routes

var routeCols = selectList[Route]("")

// Routes lists routes in evaluation order with their targets.
func (db *DB) Routes(ctx context.Context) ([]Route, error) {
	rs, err := all[Route](ctx, db.R, "SELECT "+routeCols+" FROM routes ORDER BY match_type = 'default', priority, name")
	if err != nil {
		return nil, err
	}
	type target struct {
		RouteID    int64 `db:"route_id"`
		Position   int64 `db:"position"`
		UpstreamID int64 `db:"upstream_id"`
	}
	ts, err := all[target](ctx, db.R, "SELECT route_id, position, upstream_id FROM route_targets ORDER BY route_id, position")
	if err != nil {
		return nil, err
	}
	idx := map[int64]int{}
	for i := range rs {
		idx[rs[i].ID] = i
	}
	for _, t := range ts {
		if i, ok := idx[t.RouteID]; ok {
			rs[i].Targets = append(rs[i].Targets, t.UpstreamID)
		}
	}
	return rs, nil
}

// SaveRoute inserts or updates a route and replaces its targets.
func (db *DB) SaveRoute(ctx context.Context, r *Route) error {
	return db.Tx(ctx, func(tx *sql.Tx) error {
		now := Now()
		r.UpdatedAt = now
		if r.ID == 0 {
			r.CreatedAt = now
			id, err := insert(ctx, tx, "routes", r, "id")
			if err != nil {
				return err
			}
			r.ID = id
		} else if err := update(ctx, tx, "routes", "id", r, columns[Route]("id", "created_at")...); err != nil {
			return err
		}
		if _, err := exec(ctx, tx, "DELETE FROM route_targets WHERE route_id = ?", r.ID); err != nil {
			return err
		}
		for i, u := range r.Targets {
			if _, err := exec(ctx, tx, "INSERT INTO route_targets (route_id, position, upstream_id) VALUES (?, ?, ?)", r.ID, i, u); err != nil {
				return err
			}
		}
		return nil
	})
}

// DeleteRoute removes a route.
func (db *DB) DeleteRoute(ctx context.Context, id int64) error {
	n, err := exec(ctx, db.W, "DELETE FROM routes WHERE id = ?", id)
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

// ---------------------------------------------------------------- DKIM keys

var dkimCols = selectList[DKIMKey]("")

// DKIMKeys lists DKIM keys.
func (db *DB) DKIMKeys(ctx context.Context) ([]DKIMKey, error) {
	return all[DKIMKey](ctx, db.R, "SELECT "+dkimCols+" FROM dkim_keys ORDER BY domain, selector")
}

// DKIMKey loads one key.
func (db *DB) DKIMKey(ctx context.Context, id int64) (DKIMKey, error) {
	return one[DKIMKey](ctx, db.W, "SELECT "+dkimCols+" FROM dkim_keys WHERE id = ?", id)
}

// CreateDKIMKey inserts a key.
func (db *DB) CreateDKIMKey(ctx context.Context, q Execer, k *DKIMKey) error {
	k.CreatedAt = Now()
	id, err := insert(ctx, q, "dkim_keys", k, "id")
	k.ID = id
	return err
}

// UpdateDKIMKey writes the given columns.
func (db *DB) UpdateDKIMKey(ctx context.Context, k *DKIMKey, cols ...string) error {
	return update(ctx, db.W, "dkim_keys", "id", k, cols...)
}

// DeleteDKIMKey removes a key row.
func (db *DB) DeleteDKIMKey(ctx context.Context, q Execer, id int64) error {
	_, err := exec(ctx, q, "DELETE FROM dkim_keys WHERE id = ?", id)
	return err
}

// ---------------------------------------------------------------- alert channels

var channelCols = selectList[AlertChannel]("")

// AlertChannels lists channels.
func (db *DB) AlertChannels(ctx context.Context) ([]AlertChannel, error) {
	return all[AlertChannel](ctx, db.R, "SELECT "+channelCols+" FROM alert_channels ORDER BY name")
}

// AlertChannel loads a channel.
func (db *DB) AlertChannel(ctx context.Context, id int64) (AlertChannel, error) {
	return one[AlertChannel](ctx, db.W, "SELECT "+channelCols+" FROM alert_channels WHERE id = ?", id)
}

// SaveAlertChannel inserts or updates a channel.
func (db *DB) SaveAlertChannel(ctx context.Context, q Execer, c *AlertChannel) error {
	now := Now()
	c.UpdatedAt = now
	if c.ID == 0 {
		c.CreatedAt = now
		id, err := insert(ctx, q, "alert_channels", c, "id")
		c.ID = id
		return err
	}
	return update(ctx, q, "alert_channels", "id", c, columns[AlertChannel]("id", "created_at")...)
}

// DeleteAlertChannel removes a channel.
func (db *DB) DeleteAlertChannel(ctx context.Context, id int64) error {
	n, err := exec(ctx, db.W, "DELETE FROM alert_channels WHERE id = ?", id)
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

// AddAlertDelivery records an alert notification.
func (db *DB) AddAlertDelivery(ctx context.Context, d *AlertDelivery) error {
	d.TS = Now()
	_, err := insert(ctx, db.W, "alert_deliveries", d, "id")
	return err
}

// AlertDeliveries lists the latest deliveries of a channel.
func (db *DB) AlertDeliveries(ctx context.Context, channelID int64, limit int) ([]AlertDelivery, error) {
	return all[AlertDelivery](ctx, db.R, "SELECT "+selectList[AlertDelivery]("")+" FROM alert_deliveries WHERE channel_id = ? ORDER BY ts DESC LIMIT ?", channelID, limit)
}

// ---------------------------------------------------------------- TLS certificates

var certCols = selectList[TLSCertificate]("")

// Certificates lists managed certificates.
func (db *DB) Certificates(ctx context.Context) ([]TLSCertificate, error) {
	return all[TLSCertificate](ctx, db.R, "SELECT "+certCols+" FROM tls_certificates ORDER BY not_after DESC")
}

// Certificate loads one certificate.
func (db *DB) Certificate(ctx context.Context, id int64) (TLSCertificate, error) {
	return one[TLSCertificate](ctx, db.W, "SELECT "+certCols+" FROM tls_certificates WHERE id = ?", id)
}

// SaveCertificate inserts or updates a certificate row.
func (db *DB) SaveCertificate(ctx context.Context, q Execer, c *TLSCertificate) error {
	if c.ID == 0 {
		c.CreatedAt = Now()
		id, err := insert(ctx, q, "tls_certificates", c, "id")
		c.ID = id
		return err
	}
	return update(ctx, q, "tls_certificates", "id", c, columns[TLSCertificate]("id", "created_at")...)
}

// BindCertificate makes id the only certificate bound to web or smtp.
func (db *DB) BindCertificate(ctx context.Context, id int64, web, smtp *bool) error {
	return db.Tx(ctx, func(tx *sql.Tx) error {
		if web != nil {
			if *web {
				if _, err := exec(ctx, tx, "UPDATE tls_certificates SET bind_web = 0"); err != nil {
					return err
				}
			}
			if _, err := exec(ctx, tx, "UPDATE tls_certificates SET bind_web = ? WHERE id = ?", *web, id); err != nil {
				return err
			}
		}
		if smtp != nil {
			if *smtp {
				if _, err := exec(ctx, tx, "UPDATE tls_certificates SET bind_smtp = 0"); err != nil {
					return err
				}
			}
			if _, err := exec(ctx, tx, "UPDATE tls_certificates SET bind_smtp = ? WHERE id = ?", *smtp, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// DeleteCertificate removes a certificate and its key secret.
func (db *DB) DeleteCertificate(ctx context.Context, id int64) error {
	return db.Tx(ctx, func(tx *sql.Tx) error {
		c, err := one[TLSCertificate](ctx, tx, "SELECT "+certCols+" FROM tls_certificates WHERE id = ?", id)
		if err != nil {
			return err
		}
		if _, err := exec(ctx, tx, "DELETE FROM tls_certificates WHERE id = ?", id); err != nil {
			return err
		}
		_, err = exec(ctx, tx, "DELETE FROM secrets WHERE id = ?", c.KeySecretID)
		return err
	})
}
