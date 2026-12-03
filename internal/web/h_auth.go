package web

import (
	"encoding/hex"
	"errors"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/auth"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/buildinfo"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/passwd"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/qr"
)

func (s *Server) getSetup(c *Ctx) error {
	req, err := s.App.Auth.SetupRequired(c.R.Context())
	if err != nil {
		return err
	}
	return c.JSON(200, map[string]any{"required": req, "instance": s.instanceJSON(),
		"password_min_length": passwd.MinAdminLength})
}

func (s *Server) instanceJSON() map[string]any {
	cfg := s.App.Cfg
	return map[string]any{"name": cfg.Instance.Name, "hostname": cfg.Instance.Hostname, "environment": cfg.Instance.Environment,
		"version": buildinfo.Version}
}

func (s *Server) postSetup(c *Ctx) error {
	if !s.limit.allow("setup:"+c.IP, 10, 15*time.Minute) {
		return rateLimited(c.W, 15*time.Minute)
	}
	var in struct {
		SetupToken string `json:"setup_token"`
		Username   string `json:"username"`
		Password   string `json:"password"`
	}
	if err := c.Decode(&in); err != nil {
		return err
	}
	_, tok, err := s.App.Auth.CompleteSetup(c.R.Context(), in.SetupToken, in.Username, in.Password, c.IP, c.R.UserAgent())
	switch {
	case errors.Is(err, auth.ErrSetupDone):
		return conflict("Setup has already been completed. Sign in instead.")
	case errors.Is(err, auth.ErrSetupToken):
		return invalid("setup_token", "The setup token is invalid or has expired. Create a new one on the server with: sudo rhenium admin setup-token")
	case err != nil:
		return err
	}
	setSessionCookie(c.W, tok)
	return s.sessionFor(c, tok)
}

func (s *Server) login(c *Ctx) error {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := c.Decode(&in); err != nil {
		return err
	}
	if len(in.Username) > 64 || len(in.Password) > 1024 {
		return auth.ErrInvalid
	}
	res, err := s.App.Auth.Login(c.R.Context(), in.Username, in.Password, c.IP, c.R.UserAgent())
	if err != nil {
		return err
	}
	if res.MFARequired {
		return c.JSON(200, map[string]any{"mfa_required": true, "challenge": res.Challenge})
	}
	setSessionCookie(c.W, res.Token)
	return s.sessionFor(c, res.Token)
}

func (s *Server) mfa(c *Ctx) error {
	var in struct {
		Challenge string `json:"challenge"`
		Code      string `json:"code"`
	}
	if err := c.Decode(&in); err != nil {
		return err
	}
	tok, _, err := s.App.Auth.VerifyMFA(c.R.Context(), in.Challenge, in.Code, c.IP, c.R.UserAgent())
	if err != nil {
		if errors.Is(err, auth.ErrInvalid) {
			return &Problem{Status: 401, Type: "unauthenticated", Title: "Verification failed", Detail: "The code is not valid. Sign in again if the problem persists."}
		}
		return err
	}
	setSessionCookie(c.W, tok)
	return s.sessionFor(c, tok)
}

// sessionFor answers with the session document for a fresh token.
func (s *Server) sessionFor(c *Ctx, token string) error {
	p, err := s.App.Auth.Authenticate(c.R.Context(), token, c.IP)
	if err != nil {
		return err
	}
	c.P = p
	return s.session(c)
}

func (s *Server) logout(c *Ctx) error {
	s.App.Auth.Logout(c.R.Context(), c.P)
	clearCookie(c.W)
	return c.NoContent()
}

func (s *Server) session(c *Ctx) error {
	u, err := s.App.DB.User(c.R.Context(), c.P.UserID)
	if err != nil {
		return err
	}
	left, _ := s.App.DB.RecoveryCodesLeft(c.R.Context(), u.ID)
	sess := c.P.Session
	set := s.App.Settings().Session
	return c.JSON(200, map[string]any{
		"user": map[string]any{"id": u.ID, "username": u.Username, "display_name": u.DisplayName, "role": u.Role, "theme": u.Theme,
			"mfa_enabled": u.TOTPEnabledAt != nil, "recovery_codes_left": left, "must_change_password": u.MustChangePassword,
			"last_login_at": TSp(u.LastLoginAt), "last_login_ip": u.LastLoginIP},
		"csrf_token":              c.P.CSRF,
		"idle_expires_at":         TS(sess.IdleExpiresAt),
		"absolute_expires_at":     TS(sess.AbsoluteExpiresAt),
		"idle_timeout":            set.Idle.String(),
		"step_up_until":           TSp(sess.StepUpUntil),
		"mfa_enrollment_required": c.P.MustEnroll,
		"require_mfa":             set.RequireMFA,
		"permissions":             permissions(c.P),
		"instance":                s.instanceJSON(),
	})
}

func permissions(p *auth.Principal) map[string]bool {
	return map[string]bool{"view": p.Can(auth.PermView), "operate": p.Can(auth.PermOperate), "configure": p.Can(auth.PermConfigure),
		"admin": p.Can(auth.PermAdmin), "audit": p.Can(auth.PermAudit)}
}

func (s *Server) stepUp(c *Ctx) error {
	var in struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := c.Decode(&in); err != nil {
		return err
	}
	if err := s.App.Auth.StepUp(c.R.Context(), c.P, in.Password, in.Code); err != nil {
		if errors.Is(err, auth.ErrMFARequired) {
			return &Problem{Status: 401, Type: "mfa-required", Title: "Code required", Detail: "Enter the current code from your authenticator app."}
		}
		if errors.Is(err, auth.ErrInvalid) {
			return &Problem{Status: 401, Type: "unauthenticated", Title: "Confirmation failed", Detail: "The password is incorrect."}
		}
		return err
	}
	return c.JSON(200, map[string]any{"step_up_until": TSp(c.P.Session.StepUpUntil)})
}

func (s *Server) changePassword(c *Ctx) error {
	var in struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if err := c.Decode(&in); err != nil {
		return err
	}
	tok, err := s.App.Auth.ChangePassword(c.R.Context(), c.P, in.Current, in.New)
	if err != nil {
		if errors.Is(err, auth.ErrInvalid) {
			return invalid("current_password", "The current password is incorrect.")
		}
		return err
	}
	setSessionCookie(c.W, tok)
	return s.sessionFor(c, tok)
}

func (s *Server) totpEnroll(c *Ctx) error {
	en, err := s.App.Auth.BeginTOTP(c.R.Context(), c.P)
	if err != nil {
		return conflict(err.Error())
	}
	c.Target("admin_user", c.P.UserID)
	return c.JSON(200, map[string]any{"secret": en.Secret, "otpauth_uri": en.URI, "qr_svg": qr.SVGString(en.URI, 4)})
}

func (s *Server) totpConfirm(c *Ctx) error {
	var in struct {
		Code string `json:"code"`
	}
	if err := c.Decode(&in); err != nil {
		return err
	}
	codes, err := s.App.Auth.ConfirmTOTP(c.R.Context(), c.P, in.Code)
	if err != nil {
		return err
	}
	return c.JSON(200, map[string]any{"recovery_codes": codes})
}

func (s *Server) totpDisable(c *Ctx) error {
	if s.App.Settings().Session.RequireMFA {
		return conflict("Two-factor authentication is required for all administrators on this gateway.")
	}
	if err := s.App.Auth.DisableTOTP(c.R.Context(), c.P.Actor(), c.P.UserID); err != nil {
		return err
	}
	return c.NoContent()
}

func (s *Server) mySessions(c *Ctx) error {
	ss, err := s.App.DB.UserSessions(c.R.Context(), c.P.UserID)
	if err != nil {
		return err
	}
	out := []map[string]any{}
	for _, x := range ss {
		out = append(out, map[string]any{"id": hex.EncodeToString(x.IDHash[:8]), "created_at": TS(x.CreatedAt), "last_seen_at": TS(x.LastSeenAt),
			"remote_ip": x.RemoteIP, "user_agent": x.UserAgent, "current": string(x.IDHash) == string(c.P.Session.IDHash)})
	}
	return c.JSON(200, map[string]any{"items": out})
}

func (s *Server) revokeMySession(c *Ctx) error {
	id := c.R.PathValue("id")
	ss, err := s.App.DB.UserSessions(c.R.Context(), c.P.UserID)
	if err != nil {
		return err
	}
	for _, x := range ss {
		if hex.EncodeToString(x.IDHash[:8]) == id {
			c.Target("session", id)
			if err := s.App.DB.DeleteSession(c.R.Context(), x.IDHash); err != nil {
				return err
			}
			return c.NoContent()
		}
	}
	return notFound()
}

func (s *Server) preferences(c *Ctx) error {
	var in struct {
		Theme string `json:"theme"`
	}
	if err := c.Decode(&in); err != nil {
		return err
	}
	switch in.Theme {
	case "dark", "light", "system":
	default:
		return invalid("theme", "Choose dark, light or system.")
	}
	u, err := s.App.DB.User(c.R.Context(), c.P.UserID)
	if err != nil {
		return err
	}
	u.Theme = in.Theme
	if err := s.App.DB.UpdateUser(c.R.Context(), s.App.DB.W, &u, "theme"); err != nil {
		return err
	}
	return c.JSON(200, map[string]any{"theme": u.Theme})
}
