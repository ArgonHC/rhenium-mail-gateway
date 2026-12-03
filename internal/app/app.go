// Package app wires the gateway together: it opens the vault, database and
// spool, builds the mail pipeline (ingress, protection, queue, delivery),
// the administration services and the web server, and runs them with an
// orderly shutdown.
package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/alert"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/audit"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/auth"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/buildinfo"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/config"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/delivery"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/events"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/housekeeping"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/ingress"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/netx"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/passwd"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/policy"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/protect"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/queue"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/secrets"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/smtpd"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/spool"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/telemetry"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/tlsmgr"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/updatecheck"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/vault"
)

// App holds the running gateway.
type App struct {
	Cfg       *config.Config
	Log       *slog.Logger
	DB        *store.DB
	Vault     *vault.Vault
	Box       *secrets.Box
	Hasher    *passwd.Hasher
	Bus       *events.Bus
	Metrics   *telemetry.Metrics
	Stats     *telemetry.Stats
	LogWriter *telemetry.LogWriter
	Spool     *spool.Spool
	Protect   *protect.Engine
	Queue     *queue.Queue
	Delivery  *delivery.Engine
	Health    *delivery.Health
	Ingress   *ingress.Backend
	TLS       *tlsmgr.Manager
	Alerts    *alert.Dispatcher
	Auth      *auth.Service
	Audit     *audit.Log
	Updates   *updatecheck.Checker
	House     *housekeeping.Housekeeper
	Instance  store.Instance
	Started   time.Time
	Permitted *netx.Set

	runtime atomic.Pointer[config.Runtime]
	snap    atomic.Pointer[policy.Snapshot]
	smtp    *smtpd.Server
	smtpUp  atomic.Bool
	ready   atomic.Bool
	reload  sync.Mutex
	// ConfigWarnings are shown under System & Updates.
	ConfigWarnings []string
	// OnReady and OnStopping are called when the gateway starts serving and
	// when it begins to shut down (systemd notification).
	OnReady, OnStopping func()
}

// Options control how the application opens its state.
type Options struct {
	// CheckKeyPermissions enforces 0600 on the master key (off in tests).
	CheckKeyPermissions bool
	// MasterKey, if set, is used instead of reading the key file (tests).
	MasterKey []byte
}

// Open opens the vault, database and spool and builds all components. It
// does not start listeners.
func Open(ctx context.Context, cfg *config.Config, log *slog.Logger, o Options) (*App, error) {
	a := &App{Cfg: cfg, Log: log, Started: time.Now(), Bus: events.NewBus(), Metrics: telemetry.NewMetrics()}
	master := o.MasterKey
	if master == nil {
		k, src, err := vault.LoadKey(cfg.Paths.MasterKey, vault.LoadOptions{CheckPermissions: o.CheckKeyPermissions})
		if err != nil {
			return nil, err
		}
		master = k
		log.Debug("master key loaded", "source", src)
	}
	v, err := vault.New(master)
	if err != nil {
		return nil, err
	}
	a.Vault = v
	if err := os.MkdirAll(cfg.Paths.DataDir, 0o750); err != nil {
		return nil, err
	}
	a.DB, err = store.Open(filepath.Join(cfg.Paths.DataDir, "rhenium.db"))
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			a.DB.Close()
		}
	}()
	if n, err := a.DB.Migrate(ctx); err != nil {
		return nil, fmt.Errorf("database migration: %w", err)
	} else if len(n) > 0 {
		log.Info("database migrated", "applied", n)
	}
	a.Box = secrets.New(a.DB, v)
	if err := a.Box.CheckCanary(ctx); err != nil {
		return nil, fmt.Errorf("the master key does not match this database (%w); restore the matching %s", err, cfg.Paths.MasterKey)
	}
	if a.Instance, err = a.DB.Instance(ctx); err != nil {
		return nil, err
	}
	if err := a.loadRuntime(ctx); err != nil {
		return nil, err
	}
	conc := cfg.Security.Argon2Concurrency
	a.Hasher = passwd.New(passwd.Default, conc)
	if a.Spool, err = spool.Open(filepath.Join(cfg.Paths.DataDir, "queue")); err != nil {
		return nil, err
	}
	if a.Permitted, err = netx.NewSet(cfg.SMTP.PermittedNetworks); err != nil {
		return nil, err
	}
	auditKey, err := a.Box.DataKey(ctx, "audit.mac_key")
	if err != nil {
		return nil, err
	}
	a.Audit = audit.New(a.DB, auditKey, log)
	a.Stats = telemetry.NewStats(a.DB)
	a.LogWriter = telemetry.NewLogWriter(a.DB, 10000, a.Metrics.LogDropped)
	a.Protect = protect.New(a.DB, a.Bus, log)
	if err := a.Protect.Load(ctx, time.Now()); err != nil {
		return nil, err
	}
	if err := a.Reload(ctx); err != nil {
		return nil, err
	}
	a.Health = delivery.NewHealth(ctx, a.DB, a.Bus, log)
	a.Queue = queue.New(queue.Options{DB: a.DB, Spool: a.Spool, Bus: a.Bus, Stats: a.Stats, Metrics: a.Metrics, Log: log,
		Settings: a.Settings, ClientName: a.ClientName})
	a.Delivery = &delivery.Engine{Snapshot: a.snap.Load, DB: a.DB, Box: a.Box, Spool: a.Spool, Metrics: a.Metrics, Health: a.Health,
		Log: log, Hostname: cfg.Instance.Hostname}
	a.Queue.SetDeliverer(a.Delivery)
	a.Ingress = &ingress.Backend{DB: a.DB, Spool: a.Spool, Protect: a.Protect, Hasher: a.Hasher, Stats: a.Stats, Metrics: a.Metrics,
		LogWriter: a.LogWriter, Log: log, Snapshot: a.snap.Load, Settings: a.Settings, Notify: a.Queue.Notify,
		Hostname: cfg.Instance.Hostname, InstanceID: a.Instance.InstanceID}
	a.TLS = &tlsmgr.Manager{Cfg: cfg, DB: a.DB, Box: a.Box, Bus: a.Bus, Log: log, Settings: a.Settings}
	if err := a.TLS.Load(ctx); err != nil {
		return nil, err
	}
	a.Alerts = alert.New(&alert.Dispatcher{DB: a.DB, Box: a.Box, Queue: a.Queue, Bus: a.Bus, Metrics: a.Metrics, Log: log,
		Settings: a.Settings, Instance: a.alertInstance})
	a.Auth = &auth.Service{DB: a.DB, Box: a.Box, Hasher: a.Hasher, Audit: a.Audit, Bus: a.Bus, Metrics: a.Metrics, Log: log,
		Settings: a.Settings, Issuer: "Rhenium (" + cfg.Instance.Name + ")"}
	if err := a.Auth.Init(ctx); err != nil {
		return nil, err
	}
	a.Updates = updatecheck.New(cfg.UpdateCheck, a.DB, a.Bus, log)
	a.House = &housekeeping.Housekeeper{DB: a.DB, Spool: a.Spool, Protect: a.Protect, Audit: a.Audit, Snapshot: a.snap.Load,
		Settings: a.Settings, Log: log}
	a.registerCollectors()
	ok = true
	return a, nil
}

func (a *App) alertInstance() alert.Instance {
	return alert.Instance{Name: a.Cfg.Instance.Name, ID: a.Instance.InstanceID, Hostname: a.Cfg.Instance.Hostname, BaseURL: a.Cfg.BaseURL()}
}

// Close releases resources.
func (a *App) Close() error { return a.DB.Close() }

// ---------------------------------------------------------------- runtime settings

// runtimeKeys maps settings-table keys to sections of config.Runtime.
func runtimeSections(r *config.Runtime) map[string]any {
	return map[string]any{"runtime.queue": &r.Queue, "runtime.protection": &r.Protection, "runtime.retention": &r.Retention,
		"runtime.privacy": &r.Privacy, "runtime.security": &r.Session, "runtime.alerts": &r.Alerts}
}

func (a *App) loadRuntime(ctx context.Context) error {
	r := config.DefaultRuntime()
	for k, v := range runtimeSections(&r) {
		if _, err := a.DB.Setting(ctx, k, v); err != nil {
			return fmt.Errorf("reading setting %s: %w", k, err)
		}
	}
	if err := r.Validate(); err != nil {
		a.Log.Warn("stored settings are invalid; using defaults for invalid values", "error", err)
		def := config.DefaultRuntime()
		r = def
	}
	a.runtime.Store(&r)
	return nil
}

// Settings returns the current runtime settings.
func (a *App) Settings() config.Runtime { return *a.runtime.Load() }

// SaveSettings validates and stores runtime settings.
func (a *App) SaveSettings(ctx context.Context, r config.Runtime, by *int64) error {
	if err := r.Validate(); err != nil {
		return err
	}
	err := a.DB.Tx(ctx, func(tx store.Tx) error {
		for k, v := range runtimeSections(&r) {
			if err := a.DB.PutSetting(ctx, tx, k, v, by); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	a.runtime.Store(&r)
	return a.Reload(ctx)
}

// ---------------------------------------------------------------- policy snapshot

// Reload rebuilds the policy snapshot from the database. Call it after any
// change to clients, upstreams, routes or protection defaults.
func (a *App) Reload(ctx context.Context) error {
	a.reload.Lock()
	defer a.reload.Unlock()
	cs, err := a.DB.Clients(ctx)
	if err != nil {
		return err
	}
	rs, err := a.DB.Routes(ctx)
	if err != nil {
		return err
	}
	us, err := a.DB.Upstreams(ctx)
	if err != nil {
		return err
	}
	a.snap.Store(policy.Build(cs, rs, us, a.Settings().Protection, a.Cfg.SMTP.AllowPlaintextExceptions, a.Cfg.SMTP.MaxMessageBytes))
	if a.Delivery != nil {
		a.Delivery.ReloadKeys()
	}
	return nil
}

// Snapshot returns the current policy snapshot.
func (a *App) Snapshot() *policy.Snapshot { return a.snap.Load() }

// ClientName resolves a client ID for logs and events.
func (a *App) ClientName(id int64) string {
	if c := a.snap.Load().Clients[id]; c != nil {
		return c.Name
	}
	return ""
}

// ---------------------------------------------------------------- run

// Ready reports whether the gateway serves traffic.
func (a *App) Ready() bool { return a.ready.Load() }

// SMTPListening reports whether the SMTP listeners are bound.
func (a *App) SMTPListening() bool { return a.smtpUp.Load() }

// Run starts all services and the SMTP listeners and blocks until ctx is
// cancelled. web, if non-nil, is started alongside and shut down first.
func (a *App) Run(ctx context.Context, web func(ctx context.Context, tlsCfg *tls.Config) error) error {
	if err := a.Queue.Recover(ctx); err != nil {
		return fmt.Errorf("queue recovery: %w", err)
	}
	if err := a.Box.CheckCanary(ctx); err != nil {
		return err
	}
	// Listeners first, so a bind failure stops the start before any work.
	type bound struct {
		l    net.Listener
		name string
		impl bool
	}
	var ls []bound
	for _, l := range a.Cfg.SMTP.Listeners {
		nl, err := net.Listen("tcp", l.Address)
		if err != nil {
			for _, b := range ls {
				b.l.Close()
			}
			return fmt.Errorf("SMTP listener %s (%s): %w", l.Name, l.Address, err)
		}
		ls = append(ls, bound{nl, l.Name, l.TLS == "implicit"})
	}
	set := a.Settings()
	a.smtp = &smtpd.Server{Hostname: a.Cfg.Instance.Hostname, TLSConfig: a.TLS.TLSConfig(tlsmgr.SMTP), Backend: a.Ingress,
		MaxMessageBytes: a.Cfg.SMTP.MaxMessageBytes, MaxRecipients: max(set.Protection.MaxRecipients, 1000),
		MaxConnections: a.Cfg.SMTP.MaxConnections, MaxPerIP: a.Cfg.SMTP.MaxConnectionsPerIP, Logger: a.Log,
		Permitted:    func(ip netip.Addr) bool { return a.Permitted.Contains(ip) },
		OnConnection: func(listener, result string) { a.Metrics.Connections.Inc(listener, result) }}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	start := func(name string, f func(context.Context)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					a.Log.Error("background service crashed", "service", name, "panic", fmt.Sprint(r))
					cancel()
				}
			}()
			f(ctx)
		}()
	}
	// Services that write to the database stop after the mail pipeline.
	svcCtx, svcCancel := context.WithCancel(context.Background())
	var svcWG sync.WaitGroup
	svcWG.Add(2)
	go func() { defer svcWG.Done(); a.LogWriter.Run(svcCtx, a.Log) }()
	go func() { defer svcWG.Done(); a.Stats.Run(svcCtx, 10*time.Second, a.Log) }()

	start("queue", a.Queue.Run)
	start("alerts", a.Alerts.Run)
	start("tls", a.TLS.Run)
	start("updates", a.Updates.Run)
	start("housekeeping", a.House.Run)
	start("upstream-probes", func(c context.Context) { a.Delivery.RunProbes(c, time.Minute) })

	webErr := make(chan error, 1)
	if web != nil {
		go func() { webErr <- web(ctx, a.TLS.TLSConfig(tlsmgr.Web)) }()
	}
	for _, b := range ls {
		b := b
		go a.smtp.Serve(b.l, b.name, b.impl)
		a.Log.Info("SMTP listener started", "listener", b.name, "address", b.l.Addr().String(), "implicit_tls", b.impl)
	}
	a.smtpUp.Store(true)
	a.ready.Store(true)
	if a.OnReady != nil {
		a.OnReady()
	}
	a.Log.Info("Rhenium Mail Gateway started", "version", buildinfo.Version, "instance", a.Cfg.Instance.Name,
		"hostname", a.Cfg.Instance.Hostname, "web", a.Cfg.BaseURL())

	var runErr error
	select {
	case <-ctx.Done():
	case err := <-webErr:
		if err != nil {
			runErr = fmt.Errorf("web server: %w", err)
		}
		cancel()
	}
	a.ready.Store(false)
	if a.OnStopping != nil {
		a.OnStopping()
	}
	a.Log.Info("shutting down")
	sctx, scancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer scancel()
	if err := a.smtp.Shutdown(sctx); err != nil {
		a.Log.Warn("SMTP shutdown incomplete", "error", err)
	}
	a.smtpUp.Store(false)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-sctx.Done():
		a.Log.Warn("background services did not stop in time")
	}
	svcCancel()
	svcWG.Wait()
	a.Stats.Flush(context.Background())
	a.Audit.Anchor(context.Background())
	a.Log.Info("stopped")
	return runErr
}

// ErrNotReady is returned by health checks during start and shutdown.
var ErrNotReady = errors.New("not ready")

// Check runs readiness checks (database writable, spool writable, listeners).
func (a *App) Check(ctx context.Context) map[string]string {
	out := map[string]string{"database": "ok", "spool": "ok", "smtp_listeners": "ok"}
	if err := a.DB.Writable(ctx); err != nil {
		out["database"] = "failing"
	}
	if f, err := os.CreateTemp(filepath.Join(a.Spool.Dir(), "tmp"), "health-*"); err != nil {
		out["spool"] = "failing"
	} else {
		f.Close()
		os.Remove(f.Name())
	}
	if !a.smtpUp.Load() {
		out["smtp_listeners"] = "starting"
	}
	return out
}
