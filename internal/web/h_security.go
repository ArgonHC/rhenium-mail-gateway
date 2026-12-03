package web

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/auth"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/passwd"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/tlsmgr"
)

// ---------------------------------------------------------------- users

func userJSON(u store.AdminUser) map[string]any {
	return map[string]any{"id": u.ID, "username": u.Username, "display_name": u.DisplayName, "role": u.Role,
		"mfa_enabled": u.TOTPEnabledAt != nil, "must_change_password": u.MustChangePassword, "last_login_at": TSp(u.LastLoginAt),
		"last_login_ip": u.LastLoginIP, "disabled": u.DisabledAt != nil, "locked_until": TSp(u.LockedUntil),
		"password_changed_at": TS(u.PasswordChangedAt), "created_at": TS(u.CreatedAt), "updated_at": TS(u.UpdatedAt)}
}

func (s *Server) listUsers(c *Ctx) error {
	us, err := s.App.DB.Users(c.R.Context())
	if err != nil {
		return err
	}
	items := make([]map[string]any, len(us))
	for i, u := range us {
		items[i] = userJSON(u)
	}
	return c.JSON(200, map[string]any{"items": items})
}

func (s *Server) user(c *Ctx) (store.AdminUser, error) {
	id, err := c.PathInt("id")
	if err != nil {
		return store.AdminUser{}, err
	}
	c.Target("admin_user", id)
	return s.App.DB.User(c.R.Context(), id)
}

func (s *Server) getUser(c *Ctx) error {
	u, err := s.user(c)
	if err != nil {
		return err
	}
	return c.JSON(200, userJSON(u))
}

func validRole(r string) bool { return oneOf(r, auth.RoleAdmin, auth.RoleOperator, auth.RoleAuditor) }

// initialPassword returns a generated password that satisfies the policy.
func initialPassword(username string) string {
	for {
		pw := passwd.Generate(20)
		if passwd.CheckPolicy(pw, username, passwd.MinAdminLength) == nil {
			return pw
		}
	}
}

func (s *Server) createUser(c *Ctx) error {
	var in struct {
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Role        string `json:"role"`
	}
	if err := c.Decode(&in); err != nil {
		return err
	}
	v := &Validation{}
	if err := auth.ValidateUsername(in.Username); err != nil {
		v.Add("username", "invalid", strings.ToUpper(err.Error()[:1])+err.Error()[1:]+".")
	}
	if !validRole(in.Role) {
		v.Add("role", "invalid", "Choose admin, operator or auditor.")
	}
	dn, ok := cleanText(in.DisplayName, 100)
	if !ok {
		v.Add("display_name", "invalid", "Use at most 100 characters on one line.")
	}
	if dn == "" {
		dn = in.Username
	}
	if err := v.Err(); err != nil {
		return err
	}
	ctx := c.R.Context()
	pw := initialPassword(in.Username)
	h, err := s.App.Hasher.Hash(pw)
	if err != nil {
		return err
	}
	u := store.AdminUser{Username: in.Username, DisplayName: dn, Role: in.Role, PasswordHash: h, MustChangePassword: true}
	if err := s.App.DB.CreateUser(ctx, s.App.DB.W, &u); err != nil {
		if p := problemOf(err); p.Status == 409 {
			return invalid("username", "This user name is taken.")
		}
		return err
	}
	c.Target("admin_user", u.ID)
	c.Detail("username", u.Username)
	c.Detail("role", u.Role)
	out := userJSON(u)
	out["initial_password"] = pw
	return c.JSON(201, out)
}

func (s *Server) lastAdmin(c *Ctx, u store.AdminUser) (bool, error) {
	if u.Role != auth.RoleAdmin || u.DisabledAt != nil {
		return false, nil
	}
	us, err := s.App.DB.Users(c.R.Context())
	if err != nil {
		return false, err
	}
	n := 0
	for _, x := range us {
		if x.Role == auth.RoleAdmin && x.DisabledAt == nil {
			n++
		}
	}
	return n <= 1, nil
}

func (s *Server) updateUser(c *Ctx) error {
	u, err := s.user(c)
	if err != nil {
		return err
	}
	var in struct {
		DisplayName *string `json:"display_name"`
		Role        *string `json:"role"`
		Disabled    *bool   `json:"disabled"`
	}
	if err := c.Decode(&in); err != nil {
		return err
	}
	ctx := c.R.Context()
	cols := []string{}
	if in.DisplayName != nil {
		dn, ok := cleanText(*in.DisplayName, 100)
		if !ok || dn == "" {
			return invalid("display_name", "Enter 1 to 100 characters on one line.")
		}
		u.DisplayName = dn
		cols = append(cols, "display_name")
	}
	last, err := s.lastAdmin(c, u)
	if err != nil {
		return err
	}
	if in.Role != nil && *in.Role != u.Role {
		if !validRole(*in.Role) {
			return invalid("role", "Choose admin, operator or auditor.")
		}
		if u.ID == c.P.UserID {
			return conflict("You cannot change your own role. Ask another administrator.")
		}
		if last {
			return conflict("This is the last administrator. Promote another user first.")
		}
		c.Detail("role", map[string]string{"from": u.Role, "to": *in.Role})
		u.Role = *in.Role
		cols = append(cols, "role")
	}
	if in.Disabled != nil && *in.Disabled != (u.DisabledAt != nil) {
		if *in.Disabled {
			if u.ID == c.P.UserID {
				return conflict("You cannot disable your own account.")
			}
			if last {
				return conflict("This is the last administrator and cannot be disabled.")
			}
			now := store.Now()
			u.DisabledAt = &now
		} else {
			u.DisabledAt = nil
		}
		c.Detail("disabled", *in.Disabled)
		cols = append(cols, "disabled_at")
	}
	if len(cols) == 0 {
		return c.JSON(200, userJSON(u))
	}
	if err := s.App.DB.UpdateUser(ctx, s.App.DB.W, &u, cols...); err != nil {
		return err
	}
	if u.DisabledAt != nil || (in.Role != nil) {
		s.App.DB.DeleteUserSessions(ctx, s.App.DB.W, u.ID, nil)
	}
	return c.JSON(200, userJSON(u))
}

func (s *Server) deleteUser(c *Ctx) error {
	u, err := s.user(c)
	if err != nil {
		return err
	}
	c.Detail("username", u.Username)
	if u.ID == c.P.UserID {
		return conflict("You cannot delete your own account.")
	}
	if last, err := s.lastAdmin(c, u); err != nil {
		return err
	} else if last {
		return conflict("The last administrator cannot be deleted.")
	}
	ctx := c.R.Context()
	err = s.App.DB.Tx(ctx, func(tx store.Tx) error {
		if u.TOTPSecretID != nil {
			s.App.DB.DeleteSecret(ctx, tx, *u.TOTPSecretID)
		}
		return s.App.DB.DeleteUser(ctx, tx, u.ID)
	})
	if err != nil {
		return err
	}
	return c.NoContent()
}

func (s *Server) resetUserMFA(c *Ctx) error {
	u, err := s.user(c)
	if err != nil {
		return err
	}
	c.noAudit = true // DisableTOTP writes the audit entry
	if err := s.App.Auth.DisableTOTP(c.R.Context(), c.P.Actor(), u.ID); err != nil {
		return err
	}
	s.App.DB.DeleteUserSessions(c.R.Context(), s.App.DB.W, u.ID, nil)
	return c.NoContent()
}

func (s *Server) resetUserPassword(c *Ctx) error {
	u, err := s.user(c)
	if err != nil {
		return err
	}
	if u.ID == c.P.UserID {
		return conflict("Change your own password under your account settings.")
	}
	pw := initialPassword(u.Username)
	if err := s.App.Auth.SetPassword(c.R.Context(), &u, pw, true); err != nil {
		return err
	}
	s.App.DB.DeleteUserSessions(c.R.Context(), s.App.DB.W, u.ID, nil)
	c.Detail("username", u.Username)
	return c.JSON(200, map[string]any{"id": u.ID, "initial_password": pw, "must_change_password": true})
}

func (s *Server) revokeUserSessions(c *Ctx) error {
	u, err := s.user(c)
	if err != nil {
		return err
	}
	var keep []byte
	if u.ID == c.P.UserID && c.P.Session != nil {
		keep = c.P.Session.IDHash
	}
	if err := s.App.DB.DeleteUserSessions(c.R.Context(), s.App.DB.W, u.ID, keep); err != nil {
		return err
	}
	return c.NoContent()
}

// ---------------------------------------------------------------- API tokens

func (s *Server) tokenJSON(t store.APIToken, users map[int64]string) map[string]any {
	var scopes []string
	json.Unmarshal([]byte(t.Scopes), &scopes)
	var by any
	if t.CreatedBy != nil {
		by = users[*t.CreatedBy]
	}
	return map[string]any{"id": t.ID, "name": t.Name, "prefix": t.Prefix, "scopes": scopes, "created_by": by, "created_at": TS(t.CreatedAt),
		"expires_at": TSp(t.ExpiresAt), "last_used_at": TSp(t.LastUsedAt), "last_used_ip": t.LastUsedIP, "revoked_at": TSp(t.RevokedAt)}
}

func (s *Server) userNames(c *Ctx) map[int64]string {
	us, _ := s.App.DB.Users(c.R.Context())
	m := map[int64]string{}
	for _, u := range us {
		m[u.ID] = u.Username
	}
	return m
}

func (s *Server) listTokens(c *Ctx) error {
	ts, err := s.App.DB.Tokens(c.R.Context())
	if err != nil {
		return err
	}
	names := s.userNames(c)
	items := make([]map[string]any, len(ts))
	for i, t := range ts {
		items[i] = s.tokenJSON(t, names)
	}
	return c.JSON(200, map[string]any{"items": items})
}

func (s *Server) createToken(c *Ctx) error {
	var in struct {
		Name      string   `json:"name"`
		Scopes    []string `json:"scopes"`
		ExpiresAt *string  `json:"expires_at"`
	}
	if err := c.Decode(&in); err != nil {
		return err
	}
	name, ok := cleanText(in.Name, 64)
	if !ok || name == "" {
		return invalid("name", "Enter a name with 1 to 64 characters.")
	}
	var exp *int64
	if in.ExpiresAt != nil && *in.ExpiresAt != "" {
		t, err := parseTime(*in.ExpiresAt)
		if err != nil || t <= time.Now().UnixMilli() {
			return invalid("expires_at", "Enter a future date in RFC 3339 format or leave it empty.")
		}
		exp = &t
	}
	c.noAudit = true // NewAPIToken writes the audit entry
	tok, row, err := s.App.Auth.NewAPIToken(c.R.Context(), c.P, name, in.Scopes, exp)
	if err != nil {
		c.noAudit = false
		return invalid("scopes", strings.ToUpper(err.Error()[:1])+err.Error()[1:]+".")
	}
	out := s.tokenJSON(row, s.userNames(c))
	out["token"] = tok
	return c.JSON(201, out)
}

func (s *Server) revokeToken(c *Ctx) error {
	id, err := c.PathInt("id")
	if err != nil {
		return err
	}
	c.Target("api_token", id)
	t, err := s.App.DB.RevokeToken(c.R.Context(), id)
	if err != nil {
		return err
	}
	c.Detail("name", t.Name)
	return c.NoContent()
}

// ---------------------------------------------------------------- security settings

func (s *Server) getSecurity(c *Ctx) error {
	return c.JSON(200, s.App.Settings().Session)
}

func (s *Server) putSecurity(c *Ctx) error {
	r := s.App.Settings()
	before := r.Session
	if err := c.Decode(&r.Session); err != nil {
		return err
	}
	if r.Session.RequireMFA && !before.RequireMFA {
		u, err := s.App.DB.User(c.R.Context(), c.P.UserID)
		if err != nil {
			return err
		}
		if u.TOTPEnabledAt == nil {
			return invalid("require_mfa", "Enable two-factor authentication for your own account first.")
		}
	}
	if err := s.saveSettings(c, r); err != nil {
		return err
	}
	c.Target("settings", "security")
	c.Detail("changes", diffJSON(before, r.Session))
	return c.JSON(200, s.App.Settings().Session)
}

// ---------------------------------------------------------------- audit

func auditJSON(e *store.AuditEntry, macs bool) map[string]any {
	var d any
	json.Unmarshal([]byte(e.Detail), &d)
	out := map[string]any{"id": e.ID, "ts": TS(e.TS), "actor_type": e.ActorType, "actor_id": e.ActorID, "actor_name": e.ActorName,
		"remote_ip": e.RemoteIP, "action": e.Action, "target_type": e.TargetType, "target_id": e.TargetID, "outcome": e.Outcome, "detail": d}
	if macs {
		out["ts_ms"] = e.TS
		out["detail_raw"] = e.Detail
		out["prev_mac"] = hex.EncodeToString(e.PrevMAC)
		out["mac"] = hex.EncodeToString(e.MAC)
	}
	return out
}

func (s *Server) listAudit(c *Ctx) error {
	q := c.R.URL.Query()
	f := store.AuditFilter{Actor: q.Get("actor"), Action: q.Get("action"), TargetType: q.Get("target_type"), TargetID: q.Get("target_id"),
		Outcome: q.Get("outcome"), Limit: c.Limit()}
	for k, p := range map[string]*int64{"from": &f.From, "to": &f.To} {
		if x := q.Get(k); x != "" {
			t, err := parseTime(x)
			if err != nil {
				return invalid(k, "Use RFC 3339.")
			}
			*p = t
		}
	}
	if cur, err := decodeCursor(q.Get("cursor")); err != nil {
		return err
	} else if cur != nil {
		fmt.Sscan(cur.ID, &f.BeforeID)
	}
	es, err := s.App.DB.Audit(c.R.Context(), f)
	if err != nil {
		return err
	}
	items := make([]map[string]any, len(es))
	for i := range es {
		items[i] = auditJSON(&es[i], false)
	}
	out := map[string]any{"items": items}
	if len(es) == f.Limit {
		out["next_cursor"] = encodeCursor(es[len(es)-1].TS, es[len(es)-1].ID)
	}
	return c.JSON(200, out)
}

func (s *Server) verifyAudit(c *Ctx) error {
	r, err := s.App.Audit.Verify(c.R.Context())
	if err != nil {
		return err
	}
	return c.JSON(200, r)
}

func (s *Server) exportAudit(c *Ctx) error {
	h := c.W.Header()
	h.Set("Content-Type", "application/x-ndjson")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="rhenium-audit-%s.ndjson"`, time.Now().UTC().Format("20060102-150405")))
	bw := bufio.NewWriterSize(c.W, 64<<10)
	defer bw.Flush()
	enc := json.NewEncoder(bw)
	enc.SetEscapeHTML(false)
	s.App.Audit.Record(c.R.Context(), c.P.Actor(), "audit.export", "", "", "success", nil)
	return s.App.DB.EachAudit(c.R.Context(), func(e *store.AuditEntry) error { return enc.Encode(auditJSON(e, true)) })
}

// ---------------------------------------------------------------- TLS

func (s *Server) listCerts(c *Ctx) error {
	list, err := s.App.TLS.List(c.R.Context())
	if err != nil {
		return err
	}
	inUse := map[string]any{}
	for _, u := range []tlsmgr.Usage{tlsmgr.Web, tlsmgr.SMTP} {
		if info, ok := s.App.TLS.Current(u); ok {
			inUse[string(u)] = info
		}
	}
	return c.JSON(200, map[string]any{"items": list, "in_use": inUse,
		"modes": map[string]string{"web": s.App.Cfg.HTTP.Certificate, "smtp": s.App.Cfg.SMTP.Certificate}})
}

func (s *Server) uploadCert(c *Ctx) error {
	var in struct {
		Name     string `json:"name"`
		CertPEM  string `json:"certificate_pem"`
		KeyPEM   string `json:"private_key_pem"`
		BindWeb  bool   `json:"bind_web"`
		BindSMTP bool   `json:"bind_smtp"`
	}
	if err := c.Decode(&in); err != nil {
		return err
	}
	name, ok := cleanText(in.Name, 100)
	if !ok {
		return invalid("name", "Use at most 100 characters on one line.")
	}
	ctx := c.R.Context()
	info, err := s.App.TLS.Upload(ctx, name, []byte(in.CertPEM), []byte(in.KeyPEM))
	if err != nil {
		if p := problemOf(err); p.Status == 409 {
			return invalid("name", "A certificate with this name or fingerprint exists already.")
		}
		var pe *Problem
		if errors.As(err, &pe) {
			return err
		}
		return invalid("certificate_pem", strings.ToUpper(err.Error()[:1])+err.Error()[1:]+".")
	}
	c.Target("tls_certificate", info.ID)
	c.Detail("subject", info.Subject)
	c.Detail("fingerprint_sha256", info.Fingerprint)
	if in.BindWeb || in.BindSMTP {
		var w, m *bool
		if in.BindWeb {
			w = &in.BindWeb
		}
		if in.BindSMTP {
			m = &in.BindSMTP
		}
		if err := s.App.TLS.Bind(ctx, info.ID, w, m); err != nil {
			return err
		}
		info.BindWeb, info.BindSMTP = in.BindWeb, in.BindSMTP
	}
	return c.JSON(201, info)
}

func (s *Server) bindCert(c *Ctx) error {
	id, err := c.PathInt("id")
	if err != nil {
		return err
	}
	var in struct {
		BindWeb  *bool `json:"bind_web"`
		BindSMTP *bool `json:"bind_smtp"`
	}
	if err := c.Decode(&in); err != nil {
		return err
	}
	c.Target("tls_certificate", id)
	if in.BindWeb != nil {
		c.Detail("bind_web", *in.BindWeb)
	}
	if in.BindSMTP != nil {
		c.Detail("bind_smtp", *in.BindSMTP)
	}
	if err := s.App.TLS.Bind(c.R.Context(), id, in.BindWeb, in.BindSMTP); err != nil {
		return err
	}
	return s.listCerts(c)
}

func (s *Server) deleteCert(c *Ctx) error {
	id, err := c.PathInt("id")
	if err != nil {
		return err
	}
	c.Target("tls_certificate", id)
	if err := s.App.TLS.Delete(c.R.Context(), id); err != nil {
		if errors.Is(err, tlsmgr.ErrInUse) {
			return conflict("The certificate is in use. Bind another certificate first.")
		}
		return err
	}
	return c.NoContent()
}

func (s *Server) acmeStatus(c *Ctx) error { return c.JSON(200, s.App.TLS.ACME()) }

func (s *Server) acmeRenew(c *Ctx) error {
	if !s.App.Cfg.ACME.Enabled {
		return conflict("ACME is not enabled in rhenium.yaml.")
	}
	if err := s.App.TLS.Renew(c.R.Context()); err != nil {
		return &Problem{Status: 502, Type: "acme", Title: "Certificate request failed", Detail: err.Error()}
	}
	return c.JSON(200, s.App.TLS.ACME())
}
