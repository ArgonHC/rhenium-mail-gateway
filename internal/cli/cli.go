// Package cli implements the rhenium command line.
package cli

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/app"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/audit"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/auth"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/buildinfo"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/config"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/passwd"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/secrets"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/telemetry"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/vault"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/web"
	webui "github.com/ArgonHC/rhenium-mail-gateway/web"
)

// ServiceUser is the account the service and its maintenance commands run as.
const ServiceUser = "rhenium"

const usage = `Rhenium Mail Gateway: outbound SMTP relay for internal systems

Usage: rhenium [--config FILE] <command> [arguments]

Service
  serve                          run the gateway (used by systemd)
  version                        print version information
  config validate                check rhenium.yaml and print the effective listeners
  config ports                   print the TCP ports of all listeners, one per line
  migrate                        apply database migrations (run by update.sh)
  healthcheck [--url URL]        query /healthz of the local instance

Administration (run with sudo; commands switch to the rhenium user)
  admin setup-token              create a one-time token for the first administrator
  admin reset-password USER      set a new temporary password (printed once)
  admin reset-mfa USER           remove the TOTP enrollment of a user
  admin unlock USER              clear a login lockout
  audit verify                   verify the audit-log hash chain
  backup FILE                    write a consistent database backup (online)

Keys
  keygen --out FILE              create a new master key file (mode 0600)
  key rotate --new FILE          re-encrypt all secrets with a new master key
                                 (stop the service first, then install FILE
                                 as the master key)

Global options
  --config FILE                  configuration file (default /etc/rhenium/rhenium.yaml)
`

// Main runs the command line and returns the exit code.
func Main(args []string) int {
	fs := flag.NewFlagSet("rhenium", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", envOr("RHENIUM_CONFIG", config.DefaultPath), "")
	if err := fs.Parse(args); err != nil {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	rest := fs.Args()
	if len(rest) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	cmd, rest := rest[0], rest[1:]
	var err error
	switch cmd {
	case "serve":
		err = serve(*cfgPath)
	case "version", "--version", "-v":
		fmt.Printf("Rhenium Mail Gateway %s (commit %s, built %s, %s)\n", buildinfo.Version, buildinfo.Commit, buildinfo.Date, buildinfo.GoVersion())
	case "config":
		switch {
		case len(rest) > 0 && (rest[0] == "validate" || rest[0] == "check"):
			err = validate(*cfgPath)
		case len(rest) > 0 && rest[0] == "ports":
			err = ports(*cfgPath)
		default:
			return fail(errors.New("usage: rhenium config validate | rhenium config ports"))
		}
	case "migrate":
		err = withApp(*cfgPath, args, func(ctx context.Context, a *app.App) error {
			v := a.DB.SchemaVersion(ctx)
			fmt.Printf("Database schema is at version %d.\n", v)
			return nil
		})
	case "healthcheck":
		err = healthcheck(*cfgPath, rest)
	case "admin":
		err = admin(*cfgPath, args, rest)
	case "audit":
		if len(rest) == 0 || rest[0] != "verify" {
			return fail(errors.New("usage: rhenium audit verify"))
		}
		err = withApp(*cfgPath, args, func(ctx context.Context, a *app.App) error {
			r, err := a.Audit.Verify(ctx)
			if err != nil {
				return err
			}
			if !r.Valid {
				return fmt.Errorf("audit chain broken at entry %d: %s", r.BrokenAt, r.Reason)
			}
			fmt.Printf("Audit chain valid: %d entries, head %d (%s)\n", r.Entries, r.HeadID, r.HeadMAC)
			return nil
		})
	case "backup":
		if len(rest) != 1 {
			return fail(errors.New("usage: rhenium backup FILE"))
		}
		err = backup(*cfgPath, args, rest[0])
	case "keygen":
		err = keygen(rest)
	case "key":
		if len(rest) == 0 || rest[0] != "rotate" {
			return fail(errors.New("usage: rhenium key rotate --new FILE"))
		}
		err = rotate(*cfgPath, args, rest[1:])
	case "help", "--help", "-h":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	if err != nil {
		return fail(err)
	}
	return 0
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "rhenium:", err)
	return 1
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

// asServiceUser re-executes the current command as the rhenium user when it
// is started as root, so files it creates keep the right owner. It returns
// (true, err) when it ran the child.
func asServiceUser(args []string) (bool, error) {
	if os.Geteuid() != 0 || os.Getenv("RHENIUM_ALLOW_ROOT") == "1" {
		return false, nil
	}
	if _, err := user.Lookup(ServiceUser); err != nil {
		return false, errors.New("run this command as the rhenium user; the account does not exist on this host")
	}
	runuser, err := exec.LookPath("runuser")
	if err != nil {
		return false, errors.New("run this command as the rhenium user (sudo -u rhenium rhenium ...)")
	}
	self, err := os.Executable()
	if err != nil {
		return false, err
	}
	cmd := exec.Command(runuser, append([]string{"-u", ServiceUser, "--", self}, args...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = append(os.Environ(), "RHENIUM_REEXEC=1")
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			os.Exit(ee.ExitCode())
		}
		return true, err
	}
	return true, nil
}

func loadConfig(path string) (*config.Config, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
}

// withApp opens the application state (no listeners) for a maintenance command.
func withApp(cfgPath string, args []string, f func(context.Context, *app.App) error) error {
	if ran, err := asServiceUser(args); ran || err != nil {
		if err == nil {
			os.Exit(0)
		}
		return err
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	ctx := context.Background()
	a, err := app.Open(ctx, cfg, quietLogger(), app.Options{CheckKeyPermissions: true})
	if err != nil {
		return err
	}
	defer a.Close()
	return f(ctx, a)
}

// ---------------------------------------------------------------- serve

func serve(cfgPath string) error {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	if os.Geteuid() == 0 && os.Getenv("RHENIUM_ALLOW_ROOT") != "1" {
		return errors.New("refusing to run as root; start the service with systemd (User=rhenium) or as the rhenium user")
	}
	lo := telemetry.LogOptions{Level: cfg.Logging.Level, Format: cfg.Logging.Format}
	if cfg.Logging.File.Enabled {
		lo.FilePath = filepath.Join(cfg.Paths.LogDir, "rhenium.log")
		lo.MaxBytes = int64(cfg.Logging.File.MaxSizeMB) << 20
		lo.MaxFiles = cfg.Logging.File.MaxFiles
	}
	log, closer, err := telemetry.NewLogger(lo)
	if err != nil {
		return err
	}
	defer closer.Close()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			log.Info("SIGHUP received: certificate files are reloaded automatically; changes to rhenium.yaml require a restart")
		}
	}()
	a, err := app.Open(ctx, cfg, log, app.Options{CheckKeyPermissions: true})
	if err != nil {
		log.Error("start failed", "error", err)
		return err
	}
	defer a.Close()
	if req, _ := a.Auth.SetupRequired(ctx); req {
		log.Warn("no administrator exists yet; create a setup token with 'sudo rhenium admin setup-token' and open " + cfg.BaseURL() + "/setup")
	}
	srv, err := web.New(a, webui.FS())
	if err != nil {
		return err
	}
	a.OnReady = func() { sdNotify("READY=1\nSTATUS=Serving") }
	a.OnStopping = func() { sdNotify("STOPPING=1") }
	return a.Run(ctx, srv.Serve)
}

// sdNotify sends a systemd notification when NOTIFY_SOCKET is set.
func sdNotify(state string) {
	sock := os.Getenv("NOTIFY_SOCKET")
	if sock == "" {
		return
	}
	if strings.HasPrefix(sock, "@") {
		sock = "\x00" + sock[1:]
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		return
	}
	defer c.Close()
	c.Write([]byte(state))
}

// ---------------------------------------------------------------- config

func validate(cfgPath string) error {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	fmt.Printf("%s is valid.\n\n", cfgPath)
	fmt.Printf("Instance        %s (%s)\n", cfg.Instance.Name, cfg.Instance.Hostname)
	for _, l := range cfg.SMTP.Listeners {
		fmt.Printf("SMTP listener   %-12s %-22s %s\n", l.Name, l.Address, l.TLS)
	}
	fmt.Printf("Web UI          %s (%s)\n", cfg.HTTP.Address, cfg.BaseURL())
	if cfg.ACME.Enabled {
		fmt.Printf("ACME            %s for %s (HTTP-01 on %s)\n", cfg.ACME.DirectoryURL, strings.Join(cfg.ACME.Domains, ", "), cfg.ACME.HTTPAddress)
	}
	fmt.Printf("Data directory  %s\n", cfg.Paths.DataDir)
	fmt.Printf("Master key      %s\n", cfg.Paths.MasterKey)
	if cfg.PrivilegedPorts() {
		fmt.Println("\nPorts below 1024 are configured: the service needs CAP_NET_BIND_SERVICE (installed by install.sh as a systemd drop-in).")
	}
	if cfg.SMTP.AllowPlaintextExceptions {
		fmt.Println("\nWarning: smtp.allow_plaintext_exceptions is enabled.")
	}
	return nil
}

// ports prints the TCP ports of all listeners, one per line (used by
// install.sh and update.sh for the firewall and the capability drop-in).
func ports(cfgPath string) error {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	seen := map[int]bool{}
	for _, p := range cfg.Ports() {
		if !seen[p] {
			seen[p] = true
			fmt.Println(p)
		}
	}
	return nil
}

// ---------------------------------------------------------------- healthcheck

func healthcheck(cfgPath string, args []string) error {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	u := fs.String("url", "", "")
	timeout := fs.Duration("timeout", 10*time.Second, "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *u == "" {
		cfg, err := loadConfig(cfgPath)
		if errors.Is(err, os.ErrPermission) {
			return fmt.Errorf("%w (run with sudo, or pass --url https://127.0.0.1:8443/healthz)", err)
		}
		if err != nil {
			return err
		}
		host, port, err := net.SplitHostPort(cfg.HTTP.Address)
		if err != nil {
			return err
		}
		if host == "" || host == "0.0.0.0" || host == "::" {
			host = "127.0.0.1"
		}
		*u = "https://" + net.JoinHostPort(host, port) + "/healthz"
	}
	// The local check talks to 127.0.0.1, whose name is not in the
	// certificate; it only reads the public readiness document.
	c := &http.Client{Timeout: *timeout, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := c.Get(*u)
	if err != nil {
		return fmt.Errorf("not reachable: %w", err)
	}
	defer resp.Body.Close()
	var body map[string]any
	json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&body)
	b, _ := json.Marshal(body)
	fmt.Println(string(b))
	if resp.StatusCode != 200 {
		return fmt.Errorf("not ready (HTTP %d)", resp.StatusCode)
	}
	return nil
}

// ---------------------------------------------------------------- admin

func admin(cfgPath string, args, rest []string) error {
	if len(rest) == 0 {
		return errors.New("usage: rhenium admin setup-token|reset-password USER|reset-mfa USER|unlock USER")
	}
	sub, rest := rest[0], rest[1:]
	needUser := func() (string, error) {
		if len(rest) != 1 {
			return "", fmt.Errorf("usage: rhenium admin %s USER", sub)
		}
		return rest[0], nil
	}
	system := audit.Actor{Type: "system", Name: "cli:" + currentUser()}
	switch sub {
	case "setup-token":
		return withApp(cfgPath, args, func(ctx context.Context, a *app.App) error {
			tok, err := a.Auth.IssueSetupToken(ctx)
			if errors.Is(err, auth.ErrSetupDone) {
				return errors.New("an administrator exists already; use 'rhenium admin reset-password USER' to regain access")
			}
			if err != nil {
				return err
			}
			a.Audit.Record(ctx, system, "setup.token.issue", "", "", "success", nil)
			fmt.Printf("Setup token (valid for 24 hours, single use):\n\n    %s\n\nOpen %s/setup and enter the token to create the first administrator.\n", tok, a.Cfg.BaseURL())
			return nil
		})
	case "reset-password":
		name, err := needUser()
		if err != nil {
			return err
		}
		return withApp(cfgPath, args, func(ctx context.Context, a *app.App) error {
			u, err := a.DB.UserByName(ctx, name)
			if err != nil {
				return fmt.Errorf("user %q not found", name)
			}
			var pw string
			for {
				pw = passwd.Generate(20)
				if passwd.CheckPolicy(pw, u.Username, passwd.MinAdminLength) == nil {
					break
				}
			}
			if err := a.Auth.SetPassword(ctx, &u, pw, true); err != nil {
				return err
			}
			a.DB.DeleteUserSessions(ctx, a.DB.W, u.ID, nil)
			a.Audit.Record(ctx, system, "user.reset_password", "admin_user", strconv.FormatInt(u.ID, 10), "success", map[string]any{"username": u.Username})
			fmt.Printf("Temporary password for %s (change required at next sign-in):\n\n    %s\n\n", u.Username, pw)
			return nil
		})
	case "reset-mfa":
		name, err := needUser()
		if err != nil {
			return err
		}
		return withApp(cfgPath, args, func(ctx context.Context, a *app.App) error {
			u, err := a.DB.UserByName(ctx, name)
			if err != nil {
				return fmt.Errorf("user %q not found", name)
			}
			if err := a.Auth.DisableTOTP(ctx, system, u.ID); err != nil {
				return err
			}
			a.DB.DeleteUserSessions(ctx, a.DB.W, u.ID, nil)
			fmt.Printf("Two-factor authentication removed for %s. The user enrolls again at the next sign-in if it is required.\n", u.Username)
			return nil
		})
	case "unlock":
		name, err := needUser()
		if err != nil {
			return err
		}
		return withApp(cfgPath, args, func(ctx context.Context, a *app.App) error {
			u, err := a.DB.UserByName(ctx, name)
			if err != nil {
				return fmt.Errorf("user %q not found", name)
			}
			u.FailedLogins, u.LockedUntil = 0, nil
			if err := a.DB.UpdateUser(ctx, a.DB.W, &u, "failed_logins", "locked_until"); err != nil {
				return err
			}
			a.Audit.Record(ctx, system, "user.unlock", "admin_user", strconv.FormatInt(u.ID, 10), "success", map[string]any{"username": u.Username})
			fmt.Printf("%s unlocked.\n", u.Username)
			return nil
		})
	}
	return fmt.Errorf("unknown admin command %q", sub)
}

func currentUser() string {
	if v := os.Getenv("SUDO_USER"); v != "" {
		return v
	}
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return "unknown"
}

// ---------------------------------------------------------------- backup and keys

func backup(cfgPath string, args []string, dest string) error {
	if !filepath.IsAbs(dest) {
		wd, _ := os.Getwd()
		dest = filepath.Join(wd, dest)
	}
	return withApp(cfgPath, args, func(ctx context.Context, a *app.App) error {
		if _, err := os.Stat(dest); err == nil {
			return fmt.Errorf("%s exists already", dest)
		}
		if err := a.DB.Backup(ctx, dest); err != nil {
			return err
		}
		os.Chmod(dest, 0o600)
		fmt.Printf("Database backup written to %s.\nKeep it together with a copy of the master key (%s); the backup cannot be decrypted without it.\n",
			dest, a.Cfg.Paths.MasterKey)
		return nil
	})
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", "", "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("usage: rhenium keygen --out FILE")
	}
	if err := vault.WriteNewKeyFile(*out); err != nil {
		return err
	}
	fmt.Printf("Master key written to %s (mode 0600). Back it up: without it, stored secrets cannot be decrypted.\n", *out)
	return nil
}

func rotate(cfgPath string, args, rest []string) error {
	fs := flag.NewFlagSet("key rotate", flag.ContinueOnError)
	newPath := fs.String("new", "", "")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if *newPath == "" {
		return errors.New("usage: rhenium key rotate --new FILE")
	}
	if ran, err := asServiceUser(args); ran || err != nil {
		if err == nil {
			os.Exit(0)
		}
		return err
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	if conn, err := net.DialTimeout("tcp", localAddr(cfg.HTTP.Address), time.Second); err == nil {
		conn.Close()
		return errors.New("the service appears to be running; stop it first (systemctl stop rhenium)")
	}
	curKey, _, err := vault.LoadKey(cfg.Paths.MasterKey, vault.LoadOptions{CheckPermissions: true})
	if err != nil {
		return err
	}
	nextKey, _, err := vault.LoadKey(*newPath, vault.LoadOptions{CheckPermissions: true})
	if err != nil {
		return err
	}
	cur, _ := vault.New(curKey)
	next, _ := vault.New(nextKey)
	ctx := context.Background()
	db, err := store.Open(filepath.Join(cfg.Paths.DataDir, "rhenium.db"))
	if err != nil {
		return err
	}
	defer db.Close()
	if err := secrets.New(db, cur).CheckCanary(ctx); err != nil {
		return fmt.Errorf("the current master key does not match the database: %w", err)
	}
	n, err := secrets.Rotate(ctx, db, cur, next)
	if err != nil {
		return err
	}
	fmt.Printf("%d secrets re-encrypted with key %s.\nNow replace %s with %s and start the service.\n", n, next.KeyID(), cfg.Paths.MasterKey, *newPath)
	return nil
}

func localAddr(a string) string {
	host, port, err := net.SplitHostPort(a)
	if err != nil {
		return a
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}
