// Package updatecheck polls the GitHub releases API for newer Rhenium
// releases. It only reads public release metadata (no telemetry is sent),
// honours ETags, can be disabled in rhenium.yaml, and publishes an
// update.available event once per new version.
package updatecheck

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/buildinfo"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/config"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/events"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
)

// Status is the state shown in System & Updates.
type Status struct {
	Enabled         bool       `json:"enabled"`
	Repository      string     `json:"repository"`
	CurrentVersion  string     `json:"current_version"`
	LatestVersion   string     `json:"latest_version,omitempty"`
	UpdateAvailable bool       `json:"update_available"`
	ReleaseURL      string     `json:"release_url,omitempty"`
	PublishedAt     *time.Time `json:"published_at,omitempty"`
	CheckedAt       *time.Time `json:"checked_at,omitempty"`
	LastError       string     `json:"last_error,omitempty"`
	UpdateCommand   string     `json:"update_command"`
}

// Checker polls GitHub.
type Checker struct {
	Config  config.UpdateCheck
	DB      *store.DB
	Bus     *events.Bus
	Log     *slog.Logger
	API     string // default https://api.github.com
	Client  *http.Client
	Current string

	mu       sync.Mutex
	notified string
}

// New returns a checker.
func New(cfg config.UpdateCheck, db *store.DB, bus *events.Bus, log *slog.Logger) *Checker {
	return &Checker{Config: cfg, DB: db, Bus: bus, Log: log, API: "https://api.github.com", Current: buildinfo.Version,
		Client: &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}}}
}

type release struct {
	Tag        string    `json:"tag_name"`
	URL        string    `json:"html_url"`
	Published  time.Time `json:"published_at"`
	Draft      bool      `json:"draft"`
	Prerelease bool      `json:"prerelease"`
}

// Run checks shortly after start and then at the configured interval.
func (c *Checker) Run(ctx context.Context) {
	if !c.Config.Enabled {
		return
	}
	t := time.NewTimer(2 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.Check(ctx)
			t.Reset(c.Config.Interval.D())
		}
	}
}

// Status returns the stored state.
func (c *Checker) Status(ctx context.Context) Status {
	st := Status{Enabled: c.Config.Enabled, Repository: c.Config.Repository, CurrentVersion: c.Current,
		UpdateCommand: "sudo /usr/local/lib/rhenium/update.sh"}
	u, err := c.DB.UpdateStatus(ctx)
	if err != nil {
		st.LastError = err.Error()
		return st
	}
	if u.LatestVersion != nil {
		st.LatestVersion = *u.LatestVersion
		st.UpdateAvailable = Newer(st.LatestVersion, c.Current)
	}
	if u.ReleaseURL != nil {
		st.ReleaseURL = *u.ReleaseURL
	}
	if u.PublishedAt != nil {
		t := time.UnixMilli(*u.PublishedAt).UTC()
		st.PublishedAt = &t
	}
	if u.CheckedAt != nil {
		t := time.UnixMilli(*u.CheckedAt).UTC()
		st.CheckedAt = &t
	}
	if u.LastError != nil {
		st.LastError = *u.LastError
	}
	return st
}

// Check queries GitHub now and stores the result.
func (c *Checker) Check(ctx context.Context) (Status, error) {
	if !c.Config.Enabled {
		return c.Status(ctx), errors.New("the update check is disabled in rhenium.yaml")
	}
	u, _ := c.DB.UpdateStatus(ctx)
	u.ID = 1
	now := store.Now()
	u.CheckedAt, u.CurrentVersion = &now, c.Current
	rel, etag, notModified, err := c.fetch(ctx, u.ETag)
	switch {
	case err != nil:
		msg := err.Error()
		u.LastError = &msg
		c.Log.Warn("update check failed", "error", msg)
	case notModified:
		u.LastError = nil
	default:
		u.LastError = nil
		u.LatestVersion, u.ReleaseURL = &rel.Tag, &rel.URL
		p := rel.Published.UnixMilli()
		u.PublishedAt = &p
		if etag != "" {
			u.ETag = &etag
		}
	}
	if perr := c.DB.PutUpdateStatus(ctx, u); perr != nil {
		return c.Status(ctx), perr
	}
	st := c.Status(ctx)
	if st.UpdateAvailable {
		c.mu.Lock()
		first := c.notified != st.LatestVersion
		c.notified = st.LatestVersion
		c.mu.Unlock()
		if first {
			c.Log.Info("update available", "current", c.Current, "latest", st.LatestVersion, "release", st.ReleaseURL)
			c.Bus.Publish(events.New(events.UpdateAvailable, events.Info, "update:"+st.LatestVersion,
				fmt.Sprintf("Rhenium Mail Gateway %s is available (installed: %s).", st.LatestVersion, c.Current),
				map[string]any{"latest_version": st.LatestVersion, "current_version": c.Current, "release_url": st.ReleaseURL,
					"update_command": st.UpdateCommand}))
		}
	}
	return st, err
}

func (c *Checker) fetch(ctx context.Context, etag *string) (release, string, bool, error) {
	var rel release
	path := "releases/latest"
	if c.Config.IncludePrereleases {
		path = "releases?per_page=10"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/repos/%s/%s", strings.TrimRight(c.API, "/"), c.Config.Repository, path), nil)
	if err != nil {
		return rel, "", false, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", buildinfo.UserAgent())
	if etag != nil && *etag != "" {
		req.Header.Set("If-None-Match", *etag)
	}
	resp, err := c.Client.Do(req)
	if err != nil {
		return rel, "", false, fmt.Errorf("GitHub is not reachable: %v", err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotModified:
		return rel, "", true, nil
	case resp.StatusCode == http.StatusNotFound:
		return rel, "", false, errors.New("no published release found")
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests:
		return rel, "", false, errors.New("GitHub API rate limit reached; the next scheduled check will retry")
	case resp.StatusCode >= 300:
		return rel, "", false, fmt.Errorf("GitHub returned HTTP %d", resp.StatusCode)
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, 2<<20))
	if c.Config.IncludePrereleases {
		var list []release
		if err := dec.Decode(&list); err != nil {
			return rel, "", false, err
		}
		found := false
		for _, r := range list {
			if r.Draft {
				continue
			}
			if _, _, ok := parse(r.Tag); ok && (!found || Newer(r.Tag, rel.Tag)) {
				rel, found = r, true
			}
		}
		if !found {
			return rel, "", false, errors.New("no published release found")
		}
	} else if err := dec.Decode(&rel); err != nil {
		return rel, "", false, err
	}
	if _, _, ok := parse(rel.Tag); !ok {
		return rel, "", false, fmt.Errorf("unexpected release tag %q", rel.Tag)
	}
	if !strings.HasPrefix(rel.URL, "https://github.com/") {
		rel.URL = "https://github.com/" + c.Config.Repository + "/releases/tag/" + rel.Tag
	}
	return rel, resp.Header.Get("ETag"), false, nil
}

// parse returns major, minor, patch and whether a pre-release suffix exists.
func parse(v string) ([3]int, bool, bool) {
	var out [3]int
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	v, _, _ = strings.Cut(v, "+") // build metadata
	core, suffix, hasSuffix := strings.Cut(v, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return out, false, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false, false
		}
		out[i] = n
	}
	// "v0.2.0-dev" and "v0.2.0-rc.1" are pre-releases; "v0.2.0-5-gabc1234"
	// (git describe) is a build after the tag.
	return out, hasSuffix && !isGitDescribe(suffix), true
}

func isGitDescribe(s string) bool {
	parts := strings.Split(s, "-")
	if len(parts) < 2 {
		return false
	}
	if _, err := strconv.Atoi(parts[0]); err != nil {
		return false
	}
	return strings.HasPrefix(parts[1], "g")
}

// Newer reports whether release tag latest is newer than current.
func Newer(latest, current string) bool {
	l, lpre, ok1 := parse(latest)
	c, cpre, ok2 := parse(current)
	if !ok1 || !ok2 {
		return false
	}
	for i := 0; i < 3; i++ {
		if l[i] != c[i] {
			return l[i] > c[i]
		}
	}
	return cpre && !lpre
}
