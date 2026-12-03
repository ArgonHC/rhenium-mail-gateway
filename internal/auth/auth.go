// Package auth implements administrator authentication: first-run setup
// with a host-issued token, password login with throttling, TOTP (RFC 6238)
// with replay protection and recovery codes, sessions with idle and absolute
// expiry, CSRF tokens bound to the session, step-up re-authentication, API
// tokens with scopes, and the role and permission model.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/audit"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/config"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/events"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/passwd"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/secrets"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/telemetry"
)

// Roles.
const (
	RoleAdmin    = "admin"
	RoleOperator = "operator"
	RoleAuditor  = "auditor"
)

// Permissions.
type Perm int

// Permission set.
const (
	PermView      Perm = iota // read configuration, logs, queue metadata
	PermOperate               // queue actions, breaker reset, test e-mail, message bodies
	PermConfigure             // clients, upstreams, routes, DKIM, protection, alerts
	PermAdmin                 // users, tokens, TLS, security and system settings
	PermAudit                 // read and export the audit log
	PermMetrics               // Prometheus endpoint
)

var rolePerms = map[string][]Perm{
	RoleAdmin:    {PermView, PermOperate, PermConfigure, PermAdmin, PermAudit, PermMetrics},
	RoleOperator: {PermView, PermOperate, PermMetrics},
	RoleAuditor:  {PermView, PermAudit, PermMetrics},
}

// Token scopes. No scope grants PermAdmin or PermAudit export.
var scopePerms = map[string][]Perm{
	"metrics:read": {PermMetrics},
	"read":         {PermView, PermMetrics},
	"operate":      {PermView, PermOperate, PermMetrics},
	"configure":    {PermView, PermOperate, PermConfigure, PermMetrics},
}

// ValidScope reports whether s is a token scope.
func ValidScope(s string) bool { _, ok := scopePerms[s]; return ok }

// Principal is an authenticated caller.
type Principal struct {
	UserID    int64
	Username  string
	Role      string
	TokenID   int64
	TokenName string
	Scopes    []string
	Session   *store.Session
	// MustEnroll is set when MFA is required but the user has not enrolled;
	// only enrollment endpoints are usable.
	MustEnroll     bool
	MustChangePass bool
	StepUp         bool
	IP             string
	// CSRF is the session's CSRF token (sessions only).
	CSRF string
}

// Can reports whether the principal holds a permission.
func (p *Principal) Can(perm Perm) bool {
	var ps []Perm
	if p.TokenID != 0 {
		for _, s := range p.Scopes {
			ps = append(ps, scopePerms[s]...)
		}
	} else {
		ps = rolePerms[p.Role]
	}
	for _, x := range ps {
		if x == perm {
			return true
		}
	}
	return false
}

// Actor returns the audit actor.
func (p *Principal) Actor() audit.Actor {
	if p == nil {
		return audit.System
	}
	if p.TokenID != 0 {
		id := p.TokenID
		return audit.Actor{Type: "token", ID: &id, Name: "token:" + p.TokenName, IP: p.IP}
	}
	id := p.UserID
	return audit.Actor{Type: "user", ID: &id, Name: p.Username, IP: p.IP}
}

// FieldError is a validation error for one input field.
type FieldError struct {
	Field string
	Msg   string
}

func (e *FieldError) Error() string { return e.Msg }

func fieldErr(field string, err error) error {
	if err == nil {
		return nil
	}
	m := err.Error()
	if m != "" {
		m = strings.ToUpper(m[:1]) + m[1:]
		if !strings.HasSuffix(m, ".") {
			m += "."
		}
	}
	return &FieldError{Field: field, Msg: m}
}

// Errors.
var (
	ErrInvalid     = errors.New("invalid credentials")
	ErrThrottled   = errors.New("too many failed attempts; try again later")
	ErrLocked      = errors.New("account temporarily locked after repeated failures")
	ErrSetupDone   = errors.New("setup has already been completed")
	ErrSetupToken  = errors.New("setup token is invalid or expired")
	ErrMFARequired = errors.New("a TOTP code is required")
)

// Service is the authentication service.
type Service struct {
	DB       *store.DB
	Box      *secrets.Box
	Hasher   *passwd.Hasher
	Audit    *audit.Log
	Bus      *events.Bus
	Metrics  *telemetry.Metrics
	Log      *slog.Logger
	Settings func() config.Runtime
	Issuer   string // TOTP issuer label

	recKey []byte
	sleep  func(context.Context, time.Duration) error
	mu     sync.Mutex
	chal   map[string]challenge
	ipFail map[string]*counter
	now    func() time.Time
}

type challenge struct {
	userID  int64
	ip, ua  string
	expires time.Time
}

type counter struct {
	n       int
	since   time.Time
	blocked time.Time
}

// Init loads the recovery-code key.
func (s *Service) Init(ctx context.Context) error {
	k, err := s.Box.DataKey(ctx, "recovery.hmac_key")
	if err != nil {
		return err
	}
	s.recKey, s.chal, s.ipFail, s.now = k, map[string]challenge{}, map[string]*counter{}, time.Now
	s.sleep = func(ctx context.Context, d time.Duration) error {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-t.C:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if s.Issuer == "" {
		s.Issuer = "Rhenium Mail Gateway"
	}
	return nil
}

// ---------------------------------------------------------------- tokens

func random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// RandomToken returns n random bytes, base64url encoded.
func RandomToken(n int) string { return base64.RawURLEncoding.EncodeToString(random(n)) }

// Hash returns SHA-256(s).
func Hash(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }

// CSRFFor derives the CSRF token from a session token.
func CSRFFor(sessionToken string) string {
	h := sha256.Sum256([]byte("rhenium-csrf\x00" + sessionToken))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// ---------------------------------------------------------------- setup

type setupToken struct {
	Hash    []byte `json:"hash"`
	Expires int64  `json:"expires_at"`
}

// SetupRequired reports whether no administrator exists.
func (s *Service) SetupRequired(ctx context.Context) (bool, error) {
	n, err := s.DB.UserCount(ctx, "")
	return n == 0, err
}

// IssueSetupToken creates a single-use onboarding token valid for 24 hours.
func (s *Service) IssueSetupToken(ctx context.Context) (string, error) {
	if req, err := s.SetupRequired(ctx); err != nil {
		return "", err
	} else if !req {
		return "", ErrSetupDone
	}
	raw := strings.ToUpper(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(random(15)))
	tok := raw[0:6] + "-" + raw[6:12] + "-" + raw[12:18] + "-" + raw[18:24]
	err := s.DB.PutSetting(ctx, s.DB.W, "setup.token", setupToken{Hash: Hash(normalizeSetup(tok)), Expires: time.Now().Add(24 * time.Hour).UnixMilli()}, nil)
	return tok, err
}

func normalizeSetup(t string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(t)))
}

// CompleteSetup creates the first administrator.
func (s *Service) CompleteSetup(ctx context.Context, token, username, password, ip, ua string) (*store.AdminUser, string, error) {
	if req, err := s.SetupRequired(ctx); err != nil {
		return nil, "", err
	} else if !req {
		return nil, "", ErrSetupDone
	}
	var st setupToken
	ok, err := s.DB.Setting(ctx, "setup.token", &st)
	if err != nil {
		return nil, "", err
	}
	if !ok || time.Now().UnixMilli() > st.Expires || subtle.ConstantTimeCompare(st.Hash, Hash(normalizeSetup(token))) != 1 {
		s.Audit.Record(ctx, audit.Actor{Type: "system", Name: "setup", IP: ip}, "setup.complete", "", "", "denied", map[string]any{"reason": "invalid setup token"})
		return nil, "", ErrSetupToken
	}
	if err := ValidateUsername(username); err != nil {
		return nil, "", fieldErr("username", err)
	}
	if err := passwd.CheckPolicy(password, username, passwd.MinAdminLength); err != nil {
		return nil, "", fieldErr("password", err)
	}
	hash, err := s.Hasher.Hash(password)
	if err != nil {
		return nil, "", err
	}
	u := &store.AdminUser{Username: username, DisplayName: username, Role: RoleAdmin, PasswordHash: hash}
	err = s.DB.Tx(ctx, func(tx store.Tx) error {
		if err := s.DB.CreateUser(ctx, tx, u); err != nil {
			return err
		}
		if err := s.DB.DeleteSetting(ctx, tx, "setup.token"); err != nil {
			return err
		}
		return s.DB.CompleteSetup(ctx, tx)
	})
	if err != nil {
		return nil, "", err
	}
	id := u.ID
	s.Audit.Record(ctx, audit.Actor{Type: "user", ID: &id, Name: username, IP: ip}, "setup.complete", "admin_user", fmt.Sprint(u.ID), "success", nil)
	tok, err := s.newSession(ctx, u, true, ip, ua)
	return u, tok, err
}

// ValidateUsername checks administrator names.
func ValidateUsername(u string) error {
	if len(u) < 2 || len(u) > 64 {
		return errors.New("user names have 2 to 64 characters")
	}
	for _, r := range u {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-@", r)) {
			return errors.New("user names may contain letters, digits and . _ - @")
		}
	}
	return nil
}

// ---------------------------------------------------------------- login

// LoginResult is the outcome of a password login.
type LoginResult struct {
	Token       string
	MFARequired bool
	Challenge   string
	User        *store.AdminUser
}

func (s *Service) ipBlocked(ip string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.ipFail[ip]
	return c != nil && now.Before(c.blocked)
}

func (s *Service) ipFailed(ip string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.ipFail[ip]
	if c == nil || now.Sub(c.since) > 15*time.Minute {
		c = &counter{since: now}
		s.ipFail[ip] = c
	}
	c.n++
	if c.n >= 10 {
		c.blocked = now.Add(15 * time.Minute)
	}
}

// Login verifies a password. With TOTP enrolled it returns a challenge.
func (s *Service) Login(ctx context.Context, username, password, ip, ua string) (LoginResult, error) {
	now := s.now()
	if s.ipBlocked(ip, now) {
		s.Metrics.AdminLogins.Inc("throttled")
		return LoginResult{}, ErrThrottled
	}
	fail := func(u *store.AdminUser, reason string) (LoginResult, error) {
		s.ipFailed(ip, now)
		s.Metrics.AdminLogins.Inc("failure")
		a := audit.Actor{Type: "user", Name: username, IP: ip}
		if u != nil {
			id := u.ID
			a.ID = &id
		}
		s.Audit.Record(ctx, a, "auth.login", "", "", "failure", map[string]any{"reason": reason})
		return LoginResult{}, ErrInvalid
	}
	u, err := s.DB.UserByName(ctx, username)
	if errors.Is(err, store.ErrNotFound) {
		s.Hasher.Dummy(password)
		return fail(nil, "unknown user")
	}
	if err != nil {
		return LoginResult{}, err
	}
	if u.LockedUntil != nil && now.UnixMilli() < *u.LockedUntil {
		s.Metrics.AdminLogins.Inc("locked")
		s.Hasher.Dummy(password)
		return LoginResult{}, ErrLocked
	}
	// Progressive delay after repeated failures (1, 2, 4, 8 s), on top of
	// the per-address throttle and the lockout after ten failures.
	if u.FailedLogins >= 5 {
		if err := s.sleep(ctx, time.Duration(1<<min(u.FailedLogins-5, 3))*time.Second); err != nil {
			return LoginResult{}, err
		}
	}
	ok, rehash, err := s.Hasher.Verify(u.PasswordHash, password)
	if err != nil || !ok || u.DisabledAt != nil {
		u.FailedLogins++
		cols := []string{"failed_logins"}
		if u.FailedLogins >= 10 {
			lock := now.Add(15 * time.Minute).UnixMilli()
			u.LockedUntil, u.FailedLogins = &lock, 0
			cols = append(cols, "locked_until")
			s.Bus.Publish(events.New(events.AdminLockout, events.Warning, "user:"+u.Username,
				fmt.Sprintf("Administrator account %s locked for 15 minutes after repeated failed logins (last from %s).", u.Username, ip),
				map[string]any{"username": u.Username, "remote_ip": ip}))
		}
		s.DB.UpdateUser(ctx, s.DB.W, &u, cols...)
		reason := "wrong password"
		if u.DisabledAt != nil {
			reason = "account disabled"
		}
		return fail(&u, reason)
	}
	u.FailedLogins, u.LockedUntil = 0, nil
	cols := []string{"failed_logins", "locked_until"}
	if rehash {
		if h, err := s.Hasher.Hash(password); err == nil {
			u.PasswordHash = h
			cols = append(cols, "password_hash")
		}
	}
	s.DB.UpdateUser(ctx, s.DB.W, &u, cols...)
	if u.TOTPEnabledAt != nil {
		c := RandomToken(24)
		s.mu.Lock()
		for k, v := range s.chal {
			if now.After(v.expires) {
				delete(s.chal, k)
			}
		}
		s.chal[c] = challenge{userID: u.ID, ip: ip, ua: ua, expires: now.Add(5 * time.Minute)}
		s.mu.Unlock()
		return LoginResult{MFARequired: true, Challenge: c, User: &u}, nil
	}
	tok, err := s.finishLogin(ctx, &u, ip, ua, "password")
	return LoginResult{Token: tok, User: &u}, err
}

func (s *Service) finishLogin(ctx context.Context, u *store.AdminUser, ip, ua, method string) (string, error) {
	now := s.now().UnixMilli()
	u.LastLoginAt, u.LastLoginIP = &now, &ip
	s.DB.UpdateUser(ctx, s.DB.W, u, "last_login_at", "last_login_ip")
	s.Metrics.AdminLogins.Inc("success")
	id := u.ID
	s.Audit.Record(ctx, audit.Actor{Type: "user", ID: &id, Name: u.Username, IP: ip}, "auth.login", "admin_user", fmt.Sprint(u.ID), "success", map[string]any{"method": method})
	return s.newSession(ctx, u, true, ip, ua)
}

// VerifyMFA completes a login with a TOTP or recovery code.
func (s *Service) VerifyMFA(ctx context.Context, chal, code, ip, ua string) (string, *store.AdminUser, error) {
	now := s.now()
	s.mu.Lock()
	c, ok := s.chal[chal]
	s.mu.Unlock()
	if !ok || now.After(c.expires) || c.ip != ip {
		return "", nil, ErrInvalid
	}
	if s.ipBlocked(ip, now) {
		return "", nil, ErrThrottled
	}
	u, err := s.DB.User(ctx, c.userID)
	if err != nil {
		return "", nil, ErrInvalid
	}
	method, ok, err := s.checkSecondFactor(ctx, &u, code)
	if err != nil {
		return "", nil, err
	}
	if !ok {
		s.ipFailed(ip, now)
		id := u.ID
		s.Audit.Record(ctx, audit.Actor{Type: "user", ID: &id, Name: u.Username, IP: ip}, "auth.mfa", "admin_user", fmt.Sprint(u.ID), "failure", nil)
		return "", nil, ErrInvalid
	}
	s.mu.Lock()
	delete(s.chal, chal)
	s.mu.Unlock()
	tok, err := s.finishLogin(ctx, &u, ip, ua, method)
	return tok, &u, err
}

// checkSecondFactor verifies a TOTP code (with replay protection) or a
// recovery code.
func (s *Service) checkSecondFactor(ctx context.Context, u *store.AdminUser, code string) (string, bool, error) {
	code = strings.TrimSpace(code)
	if u.TOTPSecretID == nil || u.TOTPEnabledAt == nil {
		return "", false, nil
	}
	if len(code) == 6 {
		secret, err := s.Box.Get(ctx, *u.TOTPSecretID)
		if err != nil {
			return "", false, err
		}
		last := int64(0)
		if u.TOTPLastStep != nil {
			last = *u.TOTPLastStep
		}
		step, ok := VerifyTOTP(string(secret), code, s.now(), last)
		if !ok {
			return "", false, nil
		}
		u.TOTPLastStep = &step
		s.DB.UpdateUser(ctx, s.DB.W, u, "totp_last_step")
		return "totp", true, nil
	}
	used, err := s.DB.UseRecoveryCode(ctx, u.ID, s.recoveryHash(code))
	if err != nil || !used {
		return "", false, err
	}
	return "recovery_code", true, nil
}

// ---------------------------------------------------------------- sessions

const sessionCookieTokenBytes = 32

func (s *Service) newSession(ctx context.Context, u *store.AdminUser, mfa bool, ip, ua string) (string, error) {
	set := s.Settings().Session
	tok := RandomToken(sessionCookieTokenBytes)
	now := s.now()
	if len(ua) > 256 {
		ua = ua[:256]
	}
	sess := &store.Session{IDHash: Hash(tok), UserID: u.ID, CSRFHash: Hash(CSRFFor(tok)), MFASatisfied: mfa,
		CreatedAt: now.UnixMilli(), LastSeenAt: now.UnixMilli(), IdleExpiresAt: now.Add(set.Idle.D()).UnixMilli(),
		AbsoluteExpiresAt: now.Add(set.Absolute.D()).UnixMilli(), RemoteIP: ip, UserAgent: ua}
	return tok, s.DB.CreateSession(ctx, sess)
}

// Authenticate resolves a session cookie token.
func (s *Service) Authenticate(ctx context.Context, token, ip string) (*Principal, error) {
	if token == "" {
		return nil, ErrInvalid
	}
	sess, err := s.DB.Session(ctx, Hash(token))
	if err != nil {
		return nil, ErrInvalid
	}
	now := s.now()
	nowMS := now.UnixMilli()
	if nowMS > sess.IdleExpiresAt || nowMS > sess.AbsoluteExpiresAt {
		s.DB.DeleteSession(ctx, sess.IDHash)
		return nil, ErrInvalid
	}
	u, err := s.DB.User(ctx, sess.UserID)
	if err != nil || u.DisabledAt != nil {
		s.DB.DeleteSession(ctx, sess.IDHash)
		return nil, ErrInvalid
	}
	if nowMS-sess.LastSeenAt > 30_000 { // refresh at most twice a minute
		sess.LastSeenAt = nowMS
		sess.IdleExpiresAt = min(sess.AbsoluteExpiresAt, now.Add(s.Settings().Session.Idle.D()).UnixMilli())
		s.DB.UpdateSession(ctx, &sess, "last_seen_at", "idle_expires_at")
	}
	p := &Principal{UserID: u.ID, Username: u.Username, Role: u.Role, Session: &sess, IP: ip, CSRF: CSRFFor(token),
		MustChangePass: u.MustChangePassword}
	p.StepUp = sess.StepUpUntil != nil && nowMS < *sess.StepUpUntil
	if s.Settings().Session.RequireMFA && u.TOTPEnabledAt == nil {
		p.MustEnroll = true
	}
	return p, nil
}

// Logout deletes a session.
func (s *Service) Logout(ctx context.Context, p *Principal) {
	if p.Session != nil {
		s.DB.DeleteSession(ctx, p.Session.IDHash)
		s.Audit.Record(ctx, p.Actor(), "auth.logout", "admin_user", fmt.Sprint(p.UserID), "success", nil)
	}
}

// StepUp re-authenticates the session's user for sensitive actions.
func (s *Service) StepUp(ctx context.Context, p *Principal, password, code string) error {
	if p.Session == nil {
		return errors.New("step-up applies to interactive sessions only")
	}
	u, err := s.DB.User(ctx, p.UserID)
	if err != nil {
		return err
	}
	if s.ipBlocked(p.IP, s.now()) {
		return ErrThrottled
	}
	ok, _, err := s.Hasher.Verify(u.PasswordHash, password)
	if err != nil || !ok {
		s.ipFailed(p.IP, s.now())
		s.Audit.Record(ctx, p.Actor(), "auth.step_up", "admin_user", fmt.Sprint(u.ID), "failure", nil)
		return ErrInvalid
	}
	if u.TOTPEnabledAt != nil {
		if _, ok, err := s.checkSecondFactor(ctx, &u, code); err != nil || !ok {
			s.ipFailed(p.IP, s.now())
			return ErrMFARequired
		}
	}
	until := s.now().Add(10 * time.Minute).UnixMilli()
	p.Session.StepUpUntil = &until
	p.StepUp = true
	s.Audit.Record(ctx, p.Actor(), "auth.step_up", "admin_user", fmt.Sprint(u.ID), "success", nil)
	return s.DB.UpdateSession(ctx, p.Session, "step_up_until")
}

// ChangePassword changes the caller's password and rotates the session.
func (s *Service) ChangePassword(ctx context.Context, p *Principal, current, next string) (string, error) {
	u, err := s.DB.User(ctx, p.UserID)
	if err != nil {
		return "", err
	}
	if ok, _, err := s.Hasher.Verify(u.PasswordHash, current); err != nil || !ok {
		s.Audit.Record(ctx, p.Actor(), "auth.password.change", "admin_user", fmt.Sprint(u.ID), "failure", map[string]any{"reason": "current password wrong"})
		return "", ErrInvalid
	}
	if err := passwd.CheckPolicy(next, u.Username, passwd.MinAdminLength); err != nil {
		return "", fieldErr("new_password", err)
	}
	if current == next {
		return "", &FieldError{Field: "new_password", Msg: "Choose a password different from the current one."}
	}
	if err := s.SetPassword(ctx, &u, next, false); err != nil {
		return "", err
	}
	s.DB.DeleteUserSessions(ctx, s.DB.W, u.ID, nil)
	s.Audit.Record(ctx, p.Actor(), "auth.password.change", "admin_user", fmt.Sprint(u.ID), "success", nil)
	return s.newSession(ctx, &u, true, p.IP, p.Session.UserAgent)
}

// SetPassword stores a new password hash.
func (s *Service) SetPassword(ctx context.Context, u *store.AdminUser, pw string, mustChange bool) error {
	h, err := s.Hasher.Hash(pw)
	if err != nil {
		return err
	}
	u.PasswordHash, u.PasswordChangedAt, u.MustChangePassword = h, s.now().UnixMilli(), mustChange
	u.FailedLogins, u.LockedUntil = 0, nil
	return s.DB.UpdateUser(ctx, s.DB.W, u, "password_hash", "password_changed_at", "must_change_password", "failed_logins", "locked_until")
}

// ---------------------------------------------------------------- TOTP

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// TOTPURI returns an otpauth:// URI for authenticator apps.
func TOTPURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{"secret": {secret}, "issuer": {issuer}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// TOTPCode computes the 6-digit code for a time step (RFC 6238, HMAC-SHA1).
func TOTPCode(secret string, step int64) (string, error) {
	key, err := b32.DecodeString(strings.ToUpper(strings.ReplaceAll(secret, " ", "")))
	if err != nil {
		return "", err
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := (uint32(sum[off])&0x7f)<<24 | uint32(sum[off+1])<<16 | uint32(sum[off+2])<<8 | uint32(sum[off+3])
	return fmt.Sprintf("%06d", v%1000000), nil
}

// VerifyTOTP checks code for now ±1 step; steps <= lastStep are rejected
// (replay). It returns the matched step.
func VerifyTOTP(secret, code string, now time.Time, lastStep int64) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return 0, false
	}
	cur := now.Unix() / 30
	for _, st := range []int64{cur - 1, cur, cur + 1} {
		if st <= lastStep {
			continue
		}
		c, err := TOTPCode(secret, st)
		if err == nil && subtle.ConstantTimeCompare([]byte(c), []byte(code)) == 1 {
			return st, true
		}
	}
	return 0, false
}

// Enrollment is returned when TOTP enrollment starts.
type Enrollment struct {
	Secret string `json:"secret"`
	URI    string `json:"otpauth_uri"`
}

// BeginTOTP generates a new secret for the user (not active until confirmed).
func (s *Service) BeginTOTP(ctx context.Context, p *Principal) (Enrollment, error) {
	u, err := s.DB.User(ctx, p.UserID)
	if err != nil {
		return Enrollment{}, err
	}
	if u.TOTPEnabledAt != nil {
		return Enrollment{}, errors.New("two-factor authentication is already enabled")
	}
	secret := b32.EncodeToString(random(20))
	err = s.DB.Tx(ctx, func(tx store.Tx) error {
		if u.TOTPSecretID != nil {
			s.DB.DeleteSecret(ctx, tx, *u.TOTPSecretID)
		}
		id, err := s.Box.Put(ctx, tx, "totp.seed", []byte(secret))
		if err != nil {
			return err
		}
		u.TOTPSecretID, u.TOTPLastStep = &id, nil
		return s.DB.UpdateUser(ctx, tx, &u, "totp_secret_id", "totp_last_step")
	})
	return Enrollment{Secret: secret, URI: TOTPURI(s.Issuer, u.Username, secret)}, err
}

// ConfirmTOTP activates TOTP after a valid code and returns recovery codes.
func (s *Service) ConfirmTOTP(ctx context.Context, p *Principal, code string) ([]string, error) {
	u, err := s.DB.User(ctx, p.UserID)
	if err != nil {
		return nil, err
	}
	if u.TOTPSecretID == nil || u.TOTPEnabledAt != nil {
		return nil, errors.New("start the enrollment first")
	}
	secret, err := s.Box.Get(ctx, *u.TOTPSecretID)
	if err != nil {
		return nil, err
	}
	step, ok := VerifyTOTP(string(secret), code, s.now(), 0)
	if !ok {
		return nil, &FieldError{Field: "code", Msg: "The code is not valid. Check the time on your device and try again."}
	}
	codes, hashes := s.newRecoveryCodes(10)
	now := s.now().UnixMilli()
	err = s.DB.Tx(ctx, func(tx store.Tx) error {
		u.TOTPEnabledAt, u.TOTPLastStep = &now, &step
		if err := s.DB.UpdateUser(ctx, tx, &u, "totp_enabled_at", "totp_last_step"); err != nil {
			return err
		}
		return s.DB.ReplaceRecoveryCodes(ctx, tx, u.ID, hashes)
	})
	if err == nil {
		p.MustEnroll = false
		s.Audit.Record(ctx, p.Actor(), "auth.totp.enable", "admin_user", fmt.Sprint(u.ID), "success", nil)
	}
	return codes, err
}

// DisableTOTP removes a user's TOTP enrollment.
func (s *Service) DisableTOTP(ctx context.Context, actor audit.Actor, userID int64) error {
	u, err := s.DB.User(ctx, userID)
	if err != nil {
		return err
	}
	err = s.DB.Tx(ctx, func(tx store.Tx) error {
		if u.TOTPSecretID != nil {
			if err := s.DB.DeleteSecret(ctx, tx, *u.TOTPSecretID); err != nil {
				return err
			}
		}
		u.TOTPSecretID, u.TOTPEnabledAt, u.TOTPLastStep = nil, nil, nil
		if err := s.DB.UpdateUser(ctx, tx, &u, "totp_secret_id", "totp_enabled_at", "totp_last_step"); err != nil {
			return err
		}
		return s.DB.ReplaceRecoveryCodes(ctx, tx, u.ID, nil)
	})
	if err == nil {
		s.Audit.Record(ctx, actor, "auth.totp.disable", "admin_user", fmt.Sprint(u.ID), "success", nil)
	}
	return err
}

func (s *Service) newRecoveryCodes(n int) (codes []string, hashes [][]byte) {
	const alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
	for i := 0; i < n; i++ {
		var b strings.Builder
		for j := 0; j < 10; j++ {
			v, _ := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
			b.WriteByte(alphabet[v.Int64()])
		}
		c := b.String()
		code := c[:5] + "-" + c[5:]
		codes = append(codes, code)
		hashes = append(hashes, s.recoveryHash(code))
	}
	return
}

func (s *Service) recoveryHash(code string) []byte {
	c := strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
	m := hmac.New(sha256.New, s.recKey)
	m.Write([]byte(c))
	return m.Sum(nil)
}

// ---------------------------------------------------------------- API tokens

// TokenPrefix marks Rhenium API tokens (enables secret scanning rules).
const TokenPrefix = "rhn_"

const base62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// NewAPIToken creates a token and returns its secret once.
func (s *Service) NewAPIToken(ctx context.Context, p *Principal, name string, scopes []string, expires *int64) (string, store.APIToken, error) {
	for _, sc := range scopes {
		if !ValidScope(sc) {
			return "", store.APIToken{}, fmt.Errorf("unknown scope %q", sc)
		}
	}
	if len(scopes) == 0 {
		return "", store.APIToken{}, errors.New("select at least one scope")
	}
	var b strings.Builder
	b.WriteString(TokenPrefix)
	for i := 0; i < 43; i++ {
		v, _ := rand.Int(rand.Reader, big.NewInt(62))
		b.WriteByte(base62[v.Int64()])
	}
	tok := b.String()
	sc, _ := json.Marshal(scopes)
	uid := p.UserID
	t := store.APIToken{Name: name, Prefix: tok[:12], TokenHash: Hash(tok), Scopes: string(sc), CreatedBy: &uid, ExpiresAt: expires}
	if err := s.DB.CreateToken(ctx, &t); err != nil {
		return "", t, err
	}
	s.Audit.Record(ctx, p.Actor(), "token.create", "api_token", fmt.Sprint(t.ID), "success", map[string]any{"name": name, "scopes": scopes})
	return tok, t, nil
}

// AuthenticateToken resolves a bearer token.
func (s *Service) AuthenticateToken(ctx context.Context, token, ip string) (*Principal, error) {
	if !strings.HasPrefix(token, TokenPrefix) || len(token) != len(TokenPrefix)+43 {
		return nil, ErrInvalid
	}
	t, err := s.DB.TokenByHash(ctx, Hash(token))
	if err != nil {
		return nil, ErrInvalid
	}
	if t.ExpiresAt != nil && s.now().UnixMilli() > *t.ExpiresAt {
		return nil, ErrInvalid
	}
	var scopes []string
	json.Unmarshal([]byte(t.Scopes), &scopes)
	if t.LastUsedAt == nil || s.now().UnixMilli()-*t.LastUsedAt > 60_000 {
		s.DB.TouchToken(ctx, t.ID, ip)
	}
	return &Principal{TokenID: t.ID, TokenName: t.Name, Scopes: scopes, IP: ip}, nil
}
