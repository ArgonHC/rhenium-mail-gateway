// Package config loads and validates /etc/rhenium/rhenium.yaml, the
// root-owned bootstrap configuration. Operational policy (relay clients,
// upstreams, routes, limits) lives in the database and is edited through the
// web UI and API; see Runtime.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/mailfmt"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/netx"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/yamlx"
)

// DefaultPath is the configuration file location.
const DefaultPath = "/etc/rhenium/rhenium.yaml"

// Config is rhenium.yaml.
type Config struct {
	Instance    Instance    `yaml:"instance"`
	Paths       Paths       `yaml:"paths"`
	SMTP        SMTP        `yaml:"smtp"`
	HTTP        HTTP        `yaml:"http"`
	ACME        ACME        `yaml:"acme"`
	Logging     Logging     `yaml:"logging"`
	UpdateCheck UpdateCheck `yaml:"update_check"`
	Security    Security    `yaml:"security"`

	path string
}

// Instance identifies this installation.
type Instance struct {
	Name        string `yaml:"name"`        // shown in the UI header and in alerts
	Hostname    string `yaml:"hostname"`    // EHLO name, Received header, Message-ID domain
	Environment string `yaml:"environment"` // label: production, staging, test or empty
}

// Paths are filesystem locations.
type Paths struct {
	DataDir   string `yaml:"data_dir"`
	LogDir    string `yaml:"log_dir"`
	MasterKey string `yaml:"master_key"`
}

// SMTP configures the SMTP listeners.
type SMTP struct {
	Listeners                []Listener `yaml:"listeners"`
	PermittedNetworks        []string   `yaml:"permitted_networks"`
	AllowPlaintextExceptions bool       `yaml:"allow_plaintext_exceptions"`
	MaxConnections           int        `yaml:"max_connections"`
	MaxConnectionsPerIP      int        `yaml:"max_connections_per_ip"`
	MaxMessageBytes          int64      `yaml:"max_message_bytes"`
	Certificate              string     `yaml:"certificate"` // managed | file
	CertFile                 string     `yaml:"cert_file"`
	KeyFile                  string     `yaml:"key_file"`
}

// Listener is one SMTP listening socket.
type Listener struct {
	Name    string `yaml:"name"`
	Address string `yaml:"address"`
	TLS     string `yaml:"tls"` // starttls | implicit
}

// HTTP configures the web UI and API listener.
type HTTP struct {
	Address        string   `yaml:"address"`
	Certificate    string   `yaml:"certificate"`
	CertFile       string   `yaml:"cert_file"`
	KeyFile        string   `yaml:"key_file"`
	TrustedProxies []string `yaml:"trusted_proxies"`
	PublicURL      string   `yaml:"public_url"`
}

// ACME configures automatic certificates (RFC 8555, HTTP-01).
type ACME struct {
	Enabled      bool     `yaml:"enabled"`
	DirectoryURL string   `yaml:"directory_url"`
	Email        string   `yaml:"email"`
	Domains      []string `yaml:"domains"`
	HTTPAddress  string   `yaml:"http_address"`
	CABundle     string   `yaml:"ca_bundle"` // trust anchor for an internal ACME CA
}

// Logging configures logs.
type Logging struct {
	Level  string  `yaml:"level"`
	Format string  `yaml:"format"`
	File   LogFile `yaml:"file"`
}

// LogFile configures the optional JSON log file in log_dir.
type LogFile struct {
	Enabled   bool `yaml:"enabled"`
	MaxSizeMB int  `yaml:"max_size_mb"`
	MaxFiles  int  `yaml:"max_files"`
}

// UpdateCheck configures the release check.
type UpdateCheck struct {
	Enabled            bool     `yaml:"enabled"`
	Interval           Duration `yaml:"interval"`
	Repository         string   `yaml:"repository"`
	IncludePrereleases bool     `yaml:"include_prereleases"`
}

// Security holds process-level security settings.
type Security struct {
	Argon2Concurrency int `yaml:"argon2_concurrency"`
}

// Duration is a time.Duration that also accepts a "d" (days) suffix.
type Duration time.Duration

// ParseDuration parses Go durations and whole days ("14d").
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid duration %q (examples: 90s, 15m, 48h, 14d)", s)
	}
	return d, nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := ParseDuration(string(b))
	*d = Duration(v)
	return err
}

// D returns the time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// Default returns the built-in defaults.
func Default() *Config {
	host, _ := os.Hostname()
	return &Config{
		Instance: Instance{Name: shortName(host), Hostname: host},
		Paths:    Paths{DataDir: "/var/lib/rhenium", LogDir: "/var/log/rhenium", MasterKey: "/etc/rhenium/master.key"},
		SMTP: SMTP{
			Listeners: []Listener{
				{Name: "submission", Address: "0.0.0.0:587", TLS: "starttls"},
				{Name: "smtps", Address: "0.0.0.0:465", TLS: "implicit"},
			},
			PermittedNetworks:   []string{"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"},
			MaxConnections:      512,
			MaxConnectionsPerIP: 32,
			MaxMessageBytes:     50 << 20,
			Certificate:         "managed",
		},
		HTTP:        HTTP{Address: "0.0.0.0:8443", Certificate: "managed"},
		ACME:        ACME{DirectoryURL: "https://acme-v02.api.letsencrypt.org/directory", HTTPAddress: "0.0.0.0:80"},
		Logging:     Logging{Level: "info", Format: "json", File: LogFile{Enabled: true, MaxSizeMB: 100, MaxFiles: 5}},
		UpdateCheck: UpdateCheck{Enabled: true, Interval: Duration(24 * time.Hour), Repository: "ArgonHC/rhenium-mail-gateway"},
		Security:    Security{Argon2Concurrency: 4},
	}
}

func shortName(h string) string {
	if i := strings.IndexByte(h, '.'); i > 0 {
		return h[:i]
	}
	if h == "" {
		return "rhenium"
	}
	return h
}

// Load reads and validates a configuration file.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := Default()
	c.SMTP.Listeners = nil
	c.SMTP.PermittedNetworks = nil
	if err := yamlx.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	d := Default()
	if c.SMTP.Listeners == nil {
		c.SMTP.Listeners = d.SMTP.Listeners
	}
	if c.SMTP.PermittedNetworks == nil {
		c.SMTP.PermittedNetworks = d.SMTP.PermittedNetworks
	}
	c.path = path
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Path returns the file the configuration was loaded from.
func (c *Config) Path() string { return c.path }

// Validate checks the configuration and returns all problems at once.
func (c *Config) Validate() error {
	var errs []string
	add := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }

	if c.Instance.Name == "" || len(c.Instance.Name) > 64 {
		add("instance.name must be 1-64 characters")
	}
	if !mailfmt.ValidDomain(c.Instance.Hostname) {
		add("instance.hostname %q is not a valid host name (set the FQDN of this server)", c.Instance.Hostname)
	}
	switch c.Instance.Environment {
	case "", "production", "staging", "test":
	default:
		add("instance.environment must be production, staging, test or empty")
	}
	for k, p := range map[string]string{"paths.data_dir": c.Paths.DataDir, "paths.log_dir": c.Paths.LogDir, "paths.master_key": c.Paths.MasterKey} {
		if !strings.HasPrefix(p, "/") {
			add("%s must be an absolute path", k)
		}
	}
	if len(c.SMTP.Listeners) == 0 {
		add("smtp.listeners must contain at least one listener")
	}
	names, addrs := map[string]bool{}, map[string]bool{}
	for i, l := range c.SMTP.Listeners {
		if l.Name == "" || names[l.Name] {
			add("smtp.listeners[%d].name must be set and unique", i)
		}
		names[l.Name] = true
		if _, _, err := splitHostPort(l.Address); err != nil {
			add("smtp.listeners[%d].address: %v", i, err)
		}
		if addrs[l.Address] {
			add("smtp.listeners[%d].address %s is used twice", i, l.Address)
		}
		addrs[l.Address] = true
		if l.TLS != "starttls" && l.TLS != "implicit" {
			add("smtp.listeners[%d].tls must be starttls or implicit", i)
		}
	}
	if len(c.SMTP.PermittedNetworks) == 0 {
		add("smtp.permitted_networks must not be empty")
	}
	for _, n := range c.SMTP.PermittedNetworks {
		if p, err := netx.ParsePrefix(n); err != nil {
			add("smtp.permitted_networks: %v", err)
		} else if p.Bits() == 0 {
			add("smtp.permitted_networks: %s would accept connections from everywhere; list your internal networks", n)
		}
	}
	if c.SMTP.MaxConnections < 1 || c.SMTP.MaxConnectionsPerIP < 1 || c.SMTP.MaxConnectionsPerIP > c.SMTP.MaxConnections {
		add("smtp.max_connections and smtp.max_connections_per_ip must be positive, per-IP not above the total")
	}
	if c.SMTP.MaxMessageBytes < 1<<20 || c.SMTP.MaxMessageBytes > 1<<30 {
		add("smtp.max_message_bytes must be between 1 MiB and 1 GiB")
	}
	checkCert := func(prefix, mode, cert, key string) {
		switch mode {
		case "managed":
		case "file":
			if cert == "" || key == "" {
				add("%s.cert_file and %s.key_file are required when %s.certificate is file", prefix, prefix, prefix)
			}
		default:
			add("%s.certificate must be managed or file", prefix)
		}
	}
	checkCert("smtp", c.SMTP.Certificate, c.SMTP.CertFile, c.SMTP.KeyFile)
	checkCert("http", c.HTTP.Certificate, c.HTTP.CertFile, c.HTTP.KeyFile)
	if _, _, err := splitHostPort(c.HTTP.Address); err != nil {
		add("http.address: %v", err)
	}
	for _, p := range c.HTTP.TrustedProxies {
		if _, err := netx.ParsePrefix(p); err != nil {
			add("http.trusted_proxies: %v", err)
		}
	}
	if c.HTTP.PublicURL != "" {
		if u, err := url.Parse(c.HTTP.PublicURL); err != nil || u.Scheme != "https" || u.Host == "" {
			add("http.public_url must be an https:// URL")
		}
	}
	if c.ACME.Enabled {
		if u, err := url.Parse(c.ACME.DirectoryURL); err != nil || u.Scheme != "https" {
			add("acme.directory_url must be an https:// URL")
		}
		if _, err := mailfmt.ParseAddress(c.ACME.Email); err != nil {
			add("acme.email must be a valid address")
		}
		if len(c.ACME.Domains) == 0 {
			add("acme.domains must list at least one name")
		}
		for _, d := range c.ACME.Domains {
			if !mailfmt.ValidDomain(d) || strings.HasPrefix(d, "*") {
				add("acme.domains: %q is not a valid host name (wildcards need DNS-01, which is not supported)", d)
			}
		}
		if _, port, err := splitHostPort(c.ACME.HTTPAddress); err != nil || port != 80 {
			add("acme.http_address must listen on port 80 (HTTP-01 validation)")
		}
		if c.HTTP.Certificate == "file" && c.SMTP.Certificate == "file" {
			add("acme.enabled has no effect: both http and smtp use certificate files")
		}
	}
	switch c.Logging.Level {
	case "debug", "info", "warn", "error":
	default:
		add("logging.level must be debug, info, warn or error")
	}
	if c.Logging.Format != "json" && c.Logging.Format != "text" {
		add("logging.format must be json or text")
	}
	if c.Logging.File.Enabled && (c.Logging.File.MaxSizeMB < 1 || c.Logging.File.MaxFiles < 1) {
		add("logging.file.max_size_mb and max_files must be positive")
	}
	if c.UpdateCheck.Enabled {
		if c.UpdateCheck.Interval.D() < time.Hour {
			add("update_check.interval must be at least 1h")
		}
		if parts := strings.Split(c.UpdateCheck.Repository, "/"); len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			add("update_check.repository must be owner/name")
		}
	}
	if c.Security.Argon2Concurrency < 1 || c.Security.Argon2Concurrency > 64 {
		add("security.argon2_concurrency must be between 1 and 64")
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "\n  "))
	}
	return nil
}

func splitHostPort(addr string) (string, int, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, fmt.Errorf("%q must be host:port", addr)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return "", 0, fmt.Errorf("%q has an invalid port", addr)
	}
	return host, p, nil
}

// Ports returns the TCP ports the configuration listens on.
func (c *Config) Ports() []int {
	var out []int
	for _, l := range c.SMTP.Listeners {
		_, p, _ := splitHostPort(l.Address)
		out = append(out, p)
	}
	_, p, _ := splitHostPort(c.HTTP.Address)
	out = append(out, p)
	if c.ACME.Enabled {
		out = append(out, 80)
	}
	return out
}

// PrivilegedPorts reports whether any listener needs CAP_NET_BIND_SERVICE.
func (c *Config) PrivilegedPorts() bool {
	for _, p := range c.Ports() {
		if p < 1024 {
			return true
		}
	}
	return false
}

// BaseURL returns the URL of the web UI used in links (alerts, logs).
func (c *Config) BaseURL() string {
	if c.HTTP.PublicURL != "" {
		return strings.TrimSuffix(c.HTTP.PublicURL, "/")
	}
	_, p, _ := splitHostPort(c.HTTP.Address)
	if p == 443 {
		return "https://" + c.Instance.Hostname
	}
	return fmt.Sprintf("https://%s:%d", c.Instance.Hostname, p)
}
