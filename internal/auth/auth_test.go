package auth

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/audit"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/config"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/events"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/passwd"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/secrets"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/telemetry"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/vault"
)

func service(t *testing.T) *Service {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.Migrate(ctx)
	enc, _ := vault.Generate()
	k, _ := vault.Parse(enc)
	v, _ := vault.New(k)
	box := secrets.New(db, v)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := &Service{DB: db, Box: box, Hasher: passwd.New(passwd.Params{Memory: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}, 2),
		Audit: audit.New(db, make([]byte, 32), log), Bus: events.NewBus(), Metrics: telemetry.NewMetrics(), Log: log,
		Settings: func() config.Runtime { return config.DefaultRuntime() }}
	if err := s.Init(ctx); err != nil {
		t.Fatal(err)
	}
	s.sleep = func(context.Context, time.Duration) error { return nil }
	return s
}

const pw = "Graphite-Harbor-47-Lantern"

func TestSetupLoginSession(t *testing.T) {
	ctx := context.Background()
	s := service(t)
	if req, _ := s.SetupRequired(ctx); !req {
		t.Fatal("setup not required")
	}
	tok, err := s.IssueSetupToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CompleteSetup(ctx, "WRONG-TOKEN", "admin", pw, "10.0.0.1", "test"); !errors.Is(err, ErrSetupToken) {
		t.Fatalf("wrong token: %v", err)
	}
	if _, _, err := s.CompleteSetup(ctx, tok, "admin", "short", "10.0.0.1", "test"); err == nil {
		t.Fatal("weak password accepted")
	}
	u, sess, err := s.CompleteSetup(ctx, tok, "admin", pw, "10.0.0.1", "test")
	if err != nil || u.Role != RoleAdmin || sess == "" {
		t.Fatalf("setup: %v", err)
	}
	if _, _, err := s.CompleteSetup(ctx, tok, "admin2", pw, "10.0.0.1", "test"); !errors.Is(err, ErrSetupDone) {
		t.Fatal("setup token reusable")
	}
	p, err := s.Authenticate(ctx, sess, "10.0.0.1")
	if err != nil || p.Username != "admin" || !p.Can(PermAdmin) || p.CSRF != CSRFFor(sess) {
		t.Fatalf("authenticate: %+v %v", p, err)
	}
	if _, err := s.Login(ctx, "admin", "wrong-password-xyz", "10.0.0.2", "t"); !errors.Is(err, ErrInvalid) {
		t.Fatal("wrong password")
	}
	if _, err := s.Login(ctx, "nobody", pw, "10.0.0.2", "t"); !errors.Is(err, ErrInvalid) {
		t.Fatal("unknown user")
	}
	res, err := s.Login(ctx, "ADMIN", pw, "10.0.0.2", "t")
	if err != nil || res.Token == "" || res.MFARequired {
		t.Fatalf("login: %+v %v", res, err)
	}
	s.Logout(ctx, p)
	if _, err := s.Authenticate(ctx, sess, "10.0.0.1"); err == nil {
		t.Fatal("session valid after logout")
	}
	r, _ := s.Audit.Verify(ctx)
	if !r.Valid || r.Entries < 5 {
		t.Fatalf("audit %+v", r)
	}
}

func TestTOTPAndRecovery(t *testing.T) {
	ctx := context.Background()
	s := service(t)
	tok, _ := s.IssueSetupToken(ctx)
	_, sess, _ := s.CompleteSetup(ctx, tok, "admin", pw, "10.0.0.1", "t")
	p, _ := s.Authenticate(ctx, sess, "10.0.0.1")
	en, err := s.BeginTOTP(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s.now = func() time.Time { return now }
	code, _ := TOTPCode(en.Secret, now.Unix()/30)
	codes, err := s.ConfirmTOTP(ctx, p, code)
	if err != nil || len(codes) != 10 {
		t.Fatalf("confirm: %v", err)
	}
	res, err := s.Login(ctx, "admin", pw, "10.0.0.9", "t")
	if err != nil || !res.MFARequired {
		t.Fatalf("expected MFA challenge: %+v %v", res, err)
	}
	if _, _, err := s.VerifyMFA(ctx, res.Challenge, code, "10.0.0.9", "t"); err == nil {
		t.Fatal("TOTP code replayed")
	}
	if _, _, err := s.VerifyMFA(ctx, res.Challenge, codes[0], "10.0.0.8", "t"); err == nil {
		t.Fatal("challenge accepted from another IP")
	}
	next, _ := TOTPCode(en.Secret, now.Unix()/30+1)
	if _, _, err := s.VerifyMFA(ctx, res.Challenge, next, "10.0.0.9", "t"); err != nil {
		t.Fatalf("next-step code: %v", err)
	}
	res, _ = s.Login(ctx, "admin", pw, "10.0.0.9", "t")
	if _, _, err := s.VerifyMFA(ctx, res.Challenge, codes[1], "10.0.0.9", "t"); err != nil {
		t.Fatalf("recovery code: %v", err)
	}
	res, _ = s.Login(ctx, "admin", pw, "10.0.0.9", "t")
	if _, _, err := s.VerifyMFA(ctx, res.Challenge, codes[1], "10.0.0.9", "t"); err == nil {
		t.Fatal("recovery code reused")
	}
	if err := s.StepUp(ctx, p, pw, ""); !errors.Is(err, ErrMFARequired) {
		t.Fatalf("step-up without TOTP: %v", err)
	}
	if err := s.StepUp(ctx, p, pw, next); err == nil {
		t.Fatal("step-up accepted a used TOTP step")
	}
	s.now = func() time.Time { return now.Add(60 * time.Second) }
	fresh, _ := TOTPCode(en.Secret, now.Unix()/30+2)
	if err := s.StepUp(ctx, p, pw, fresh); err != nil || !p.StepUp {
		t.Fatalf("step-up: %v", err)
	}
}

func TestLockoutAndTokens(t *testing.T) {
	ctx := context.Background()
	s := service(t)
	tok, _ := s.IssueSetupToken(ctx)
	_, sess, _ := s.CompleteSetup(ctx, tok, "admin", pw, "10.0.0.1", "t")
	sub, cancel := s.Bus.Subscribe(4)
	defer cancel()
	for i := 0; i < 10; i++ {
		s.Login(ctx, "admin", "wrong-password-xyz", "10.0.1."+string(rune('0'+i)), "t") // distinct IPs
	}
	if _, err := s.Login(ctx, "admin", pw, "10.0.2.1", "t"); !errors.Is(err, ErrLocked) {
		t.Fatalf("account not locked: %v", err)
	}
	if ev := <-sub; ev.Type != events.AdminLockout {
		t.Fatalf("event %s", ev.Type)
	}
	p, _ := s.Authenticate(ctx, sess, "10.0.0.1")
	secret, row, err := s.NewAPIToken(ctx, p, "Prometheus", []string{"metrics:read"}, nil)
	if err != nil || len(secret) != 47 || row.Prefix != secret[:12] {
		t.Fatalf("token: %v", err)
	}
	tp, err := s.AuthenticateToken(ctx, secret, "10.0.0.5")
	if err != nil || !tp.Can(PermMetrics) || tp.Can(PermView) || tp.Can(PermAdmin) {
		t.Fatalf("token principal %+v %v", tp, err)
	}
	if _, _, err := s.NewAPIToken(ctx, p, "x", []string{"admin"}, nil); err == nil {
		t.Fatal("admin scope accepted")
	}
	op := &Principal{Role: RoleOperator}
	if !op.Can(PermOperate) || op.Can(PermConfigure) || op.Can(PermAudit) {
		t.Fatal("operator permissions")
	}
}
