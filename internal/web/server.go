// Package web serves the REST API (/api/v1), the health and metrics
// endpoints and the embedded web UI over HTTPS. The UI is a client of the API
// and uses nothing else.
package web

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/app"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/auth"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/netx"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/ulid"
)

// SessionCookie is the session cookie name (__Host- prefix: Secure, Path=/,
// no Domain).
const SessionCookie = "__Host-rhenium_session"

// Server is the HTTPS server.
type Server struct {
	App *app.App
	UI  fs.FS
	Log *slog.Logger

	mux     *http.ServeMux
	trusted *netx.Set
	hub     *hub
	limit   *limiter
	ready   func() bool
}

// New builds the server and its routes.
func New(a *app.App, ui fs.FS) (*Server, error) {
	tp, err := netx.NewSet(a.Cfg.HTTP.TrustedProxies)
	if err != nil {
		return nil, err
	}
	s := &Server{App: a, UI: ui, Log: a.Log, mux: http.NewServeMux(), trusted: tp, limit: newLimiter(), ready: a.Ready}
	s.hub = newHub(s)
	s.routes()
	return s, nil
}

// Serve listens on the configured address until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, tlsCfg *tls.Config) error {
	l, err := net.Listen("tcp", s.App.Cfg.HTTP.Address)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: s.Handler(), TLSConfig: tlsCfg, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second,
		IdleTimeout: 120 * time.Second, MaxHeaderBytes: 32 << 10,
		ErrorLog: slog.NewLogLogger(s.Log.Handler(), slog.LevelDebug)}
	go s.hub.run(ctx)
	errc := make(chan error, 1)
	go func() { errc <- srv.ServeTLS(l, "", "") }()
	s.Log.Info("web server started", "address", l.Addr().String(), "url", s.App.Cfg.BaseURL())
	select {
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		s.hub.close()
		srv.Shutdown(sctx)
		return nil
	}
}

// Handler returns the root handler with security headers and recovery.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=63072000")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "+
			"connect-src 'self'; manifest-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				s.Log.Error("panic in HTTP handler", "path", r.URL.Path, "panic", fmt.Sprint(v), "stack", string(debug.Stack()))
				writeProblem(w, r, &Problem{Status: 500, Type: "internal", Title: "Internal error", Detail: "The request could not be completed."})
			}
		}()
		s.mux.ServeHTTP(w, r)
	})
}

// ---------------------------------------------------------------- request context

// Ctx carries one API request.
type Ctx struct {
	W     http.ResponseWriter
	R     *http.Request
	P     *auth.Principal
	S     *Server
	ID    string
	IP    string
	route *route

	targetType, targetID string
	detail               map[string]any
	noAudit              bool
}

// Target sets the audit target.
func (c *Ctx) Target(typ string, id any) { c.targetType, c.targetID = typ, fmt.Sprint(id) }

// Detail adds audit detail.
func (c *Ctx) Detail(k string, v any) {
	if c.detail == nil {
		c.detail = map[string]any{}
	}
	c.detail[k] = v
}

// JSON writes a JSON response.
func (c *Ctx) JSON(status int, v any) error {
	c.W.Header().Set("Content-Type", "application/json; charset=utf-8")
	c.W.Header().Set("Cache-Control", "no-store")
	c.W.WriteHeader(status)
	enc := json.NewEncoder(c.W)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// NoContent writes 204.
func (c *Ctx) NoContent() error {
	c.W.Header().Set("Cache-Control", "no-store")
	c.W.WriteHeader(http.StatusNoContent)
	return nil
}

// Decode reads a JSON body strictly (unknown fields rejected, 1 MiB limit).
func (c *Ctx) Decode(v any) error {
	ct := c.R.Header.Get("Content-Type")
	if ct != "" && !strings.HasPrefix(ct, "application/json") {
		return &Problem{Status: 415, Type: "bad-request", Title: "Unsupported media type", Detail: "Send application/json."}
	}
	dec := json.NewDecoder(http.MaxBytesReader(c.W, c.R.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			return badRequest("The request body is empty.")
		}
		return badRequest("The request body is not valid JSON: " + strings.TrimPrefix(err.Error(), "json: "))
	}
	if dec.More() {
		return badRequest("The request body contains more than one JSON value.")
	}
	return nil
}

// PathInt returns an integer path parameter.
func (c *Ctx) PathInt(name string) (int64, error) {
	v, err := strconv.ParseInt(c.R.PathValue(name), 10, 64)
	if err != nil || v <= 0 {
		return 0, &Problem{Status: 404, Type: "not-found", Title: "Not found", Detail: "Unknown resource."}
	}
	return v, nil
}

// QueryInt returns an integer query parameter (0 if absent).
func (c *Ctx) QueryInt(name string) int64 {
	v, _ := strconv.ParseInt(c.R.URL.Query().Get(name), 10, 64)
	return v
}

// Limit returns the page size (default 50, max 500).
func (c *Ctx) Limit() int {
	n := int(c.QueryInt("limit"))
	if n <= 0 {
		return 50
	}
	return min(n, 500)
}

// ---------------------------------------------------------------- routing

type route struct {
	perm        auth.Perm
	public      bool
	stepUp      bool
	sessionOnly bool // interactive administrators only (no API tokens)
	preAuth     bool // allowed while MFA enrollment or a password change is pending
	action      string
	raw         bool // handler writes its own response (streams)
}

type handler func(c *Ctx) error

type opt func(*route)

func perm(p auth.Perm) opt { return func(r *route) { r.perm = p } }
func public() opt          { return func(r *route) { r.public = true } }
func stepUp() opt          { return func(r *route) { r.stepUp = true } }
func sessionOnly() opt     { return func(r *route) { r.sessionOnly = true } }
func preAuth() opt         { return func(r *route) { r.preAuth = true } }
func audit(a string) opt   { return func(r *route) { r.action = a } }

func (s *Server) handle(pattern string, h handler, opts ...opt) {
	rt := &route{perm: auth.PermView}
	for _, o := range opts {
		o(rt)
	}
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		c := &Ctx{W: w, R: r, S: s, ID: ulid.New()[16:], IP: s.clientIP(r), route: rt}
		err := s.authorize(c)
		if err == nil {
			err = h(c)
		}
		s.finish(c, err)
	})
}

func (s *Server) finish(c *Ctx, err error) {
	method := c.R.Method
	if method != http.MethodGet && method != http.MethodHead && c.route.action != "" && !c.noAudit {
		outcome := "success"
		var p *Problem
		if err != nil {
			outcome = "failure"
			if errors.As(err, &p) && (p.Status == 401 || p.Status == 403) {
				outcome = "denied"
			}
			if c.detail == nil {
				c.detail = map[string]any{}
			}
			c.detail["error"] = problemOf(err).Detail
		}
		actor := c.P.Actor()
		if c.P == nil {
			actor.IP = c.IP
			actor.Type, actor.Name = "user", "anonymous"
		}
		if aerr := s.App.Audit.Record(context.WithoutCancel(c.R.Context()), actor, c.route.action, c.targetType, c.targetID, outcome, c.detail); aerr != nil {
			s.Log.Error("writing the audit log failed", "action", c.route.action, "error", aerr)
		}
	}
	if err != nil {
		p := problemOf(err)
		if p.Status >= 500 {
			s.Log.Error("API request failed", "method", method, "path", c.R.URL.Path, "request_id", c.ID, "error", err)
		}
		p.RequestID = c.ID
		writeProblem(c.W, c.R, p)
	}
}

// clientIP returns the client address, honouring X-Forwarded-For only from
// trusted proxies.
func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	ip = ip.Unmap()
	if s.trusted.Contains(ip) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				p, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
				if err != nil {
					break
				}
				if !s.trusted.Contains(p.Unmap()) {
					return p.Unmap().String()
				}
			}
		}
	}
	return ip.String()
}

// authorize authenticates the caller and enforces permissions, CSRF and step-up.
func (s *Server) authorize(c *Ctx) error {
	if !s.ready() && c.R.URL.Path != "/livez" {
		return &Problem{Status: 503, Type: "not-ready", Title: "Not ready", Detail: "The gateway is starting or shutting down."}
	}
	rt := c.route
	if rt.public {
		return nil
	}
	ctx := c.R.Context()
	if h := c.R.Header.Get("Authorization"); h != "" {
		tok, ok := strings.CutPrefix(h, "Bearer ")
		if !ok {
			return unauthenticated()
		}
		if !s.limit.allow("token:"+c.IP, 600, time.Minute) {
			return rateLimited(c.W, time.Minute)
		}
		p, err := s.App.Auth.AuthenticateToken(ctx, strings.TrimSpace(tok), c.IP)
		if err != nil {
			return unauthenticated()
		}
		c.P = p
		if rt.sessionOnly {
			return forbidden("This action requires an interactive administrator session.")
		}
	} else {
		ck, err := c.R.Cookie(SessionCookie)
		if err != nil {
			return unauthenticated()
		}
		p, err := s.App.Auth.Authenticate(ctx, ck.Value, c.IP)
		if err != nil {
			clearCookie(c.W)
			return unauthenticated()
		}
		c.P = p
		if m := c.R.Method; m != http.MethodGet && m != http.MethodHead {
			if err := s.checkCSRF(c); err != nil {
				return err
			}
		}
		if (p.MustEnroll || p.MustChangePass) && !rt.preAuth {
			reason := "Enroll two-factor authentication to continue."
			if p.MustChangePass {
				reason = "Change your password to continue."
			}
			return &Problem{Status: 403, Type: "action-required", Title: "Action required", Detail: reason}
		}
	}
	if !c.P.Can(rt.perm) {
		return forbidden("Your role does not permit this action.")
	}
	if rt.stepUp && c.P.TokenID == 0 && !c.P.StepUp {
		return &Problem{Status: 403, Type: "step-up-required", Title: "Confirmation required", Detail: "Confirm your password to continue."}
	}
	return nil
}

func (s *Server) checkCSRF(c *Ctx) error {
	tok := c.R.Header.Get("X-CSRF-Token")
	if tok == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(c.P.CSRF)) != 1 {
		return &Problem{Status: 403, Type: "csrf", Title: "Request rejected", Detail: "The CSRF token is missing or invalid. Reload the page."}
	}
	origin := c.R.Header.Get("Origin")
	if origin == "" {
		if c.R.Header.Get("Sec-Fetch-Site") == "same-origin" {
			return nil
		}
		return &Problem{Status: 403, Type: "csrf", Title: "Request rejected", Detail: "The request has no Origin header."}
	}
	u, err := url.Parse(origin)
	if err != nil || !s.sameOrigin(u, c.R) {
		return &Problem{Status: 403, Type: "csrf", Title: "Request rejected", Detail: "The request origin does not match this gateway."}
	}
	return nil
}

func (s *Server) sameOrigin(u *url.URL, r *http.Request) bool {
	if u.Scheme != "https" {
		return false
	}
	if strings.EqualFold(u.Host, r.Host) {
		return true
	}
	if pu, err := url.Parse(s.App.Cfg.BaseURL()); err == nil && strings.EqualFold(pu.Host, u.Host) {
		return true
	}
	return false
}

func setSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

// ---------------------------------------------------------------- problems

// FieldError is one validation error.
type FieldError struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Problem is an RFC 9457 problem detail.
type Problem struct {
	Status    int          `json:"status"`
	Type      string       `json:"type"`
	Title     string       `json:"title"`
	Detail    string       `json:"detail,omitempty"`
	Instance  string       `json:"instance,omitempty"`
	RequestID string       `json:"request_id,omitempty"`
	Errors    []FieldError `json:"errors,omitempty"`
	retry     time.Duration
}

func (p *Problem) Error() string { return p.Title + ": " + p.Detail }

func badRequest(d string) *Problem {
	return &Problem{Status: 400, Type: "bad-request", Title: "Bad request", Detail: d}
}
func unauthenticated() *Problem {
	return &Problem{Status: 401, Type: "unauthenticated", Title: "Sign-in required", Detail: "Sign in to continue."}
}
func forbidden(d string) *Problem {
	return &Problem{Status: 403, Type: "forbidden", Title: "Not permitted", Detail: d}
}
func notFound() *Problem {
	return &Problem{Status: 404, Type: "not-found", Title: "Not found", Detail: "Unknown resource."}
}
func conflict(d string) *Problem {
	return &Problem{Status: 409, Type: "conflict", Title: "Conflict", Detail: d}
}
func rateLimited(w http.ResponseWriter, d time.Duration) *Problem {
	return &Problem{Status: 429, Type: "rate-limited", Title: "Too many requests", Detail: "Try again later.", retry: d}
}

// Validation collects field errors.
type Validation struct{ Errors []FieldError }

// Add records an error.
func (v *Validation) Add(field, code, msg string) {
	v.Errors = append(v.Errors, FieldError{field, code, msg})
}

// Err returns a 422 problem or nil.
func (v *Validation) Err() error {
	if len(v.Errors) == 0 {
		return nil
	}
	d := "1 field is invalid."
	if len(v.Errors) > 1 {
		d = fmt.Sprintf("%d fields are invalid.", len(v.Errors))
	}
	return &Problem{Status: 422, Type: "validation", Title: "Validation failed", Detail: d, Errors: v.Errors}
}

func invalid(field, msg string) error {
	v := &Validation{}
	v.Add(field, "invalid", msg)
	return v.Err()
}

func problemOf(err error) *Problem {
	var p *Problem
	var fe *auth.FieldError
	switch {
	case errors.As(err, &p):
		return p
	case errors.As(err, &fe):
		return invalid(fe.Field, fe.Msg).(*Problem)
	case errors.Is(err, store.ErrNotFound):
		return notFound()
	case errors.Is(err, store.ErrConflict):
		d := "A resource with this name or value already exists."
		if s := err.Error(); strings.Contains(s, "FOREIGN KEY") || strings.Contains(s, "foreign key") {
			d = "The resource is still referenced by other configuration."
		}
		return conflict(d)
	case errors.Is(err, auth.ErrThrottled):
		return &Problem{Status: 429, Type: "rate-limited", Title: "Too many attempts", Detail: err.Error(), retry: 15 * time.Minute}
	case errors.Is(err, auth.ErrInvalid):
		return &Problem{Status: 401, Type: "unauthenticated", Title: "Sign-in failed", Detail: "The user name or password is incorrect."}
	case errors.Is(err, auth.ErrLocked):
		return &Problem{Status: 423, Type: "locked", Title: "Account locked", Detail: err.Error()}
	case errors.Is(err, context.DeadlineExceeded):
		return &Problem{Status: 504, Type: "timeout", Title: "Timed out", Detail: "The operation did not finish in time."}
	}
	return &Problem{Status: 500, Type: "internal", Title: "Internal error", Detail: "The request could not be completed."}
}

func writeProblem(w http.ResponseWriter, r *http.Request, p *Problem) {
	if p.Instance == "" {
		p.Instance = r.URL.Path
	}
	t := p.Type
	if !strings.HasPrefix(t, "urn:") {
		p.Type = "urn:rhenium:problem:" + t
	}
	if p.retry > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(p.retry.Seconds())))
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(p.Status)
	json.NewEncoder(w).Encode(p)
	p.Type = t
}

// ---------------------------------------------------------------- limiter

// limiter is a fixed-window counter keyed by string.
type limiter struct {
	mu sync.Mutex
	m  map[string]*window
}

type window struct {
	start time.Time
	n     int
}

func newLimiter() *limiter { return &limiter{m: map[string]*window{}} }

// allow counts one event for key and reports whether it is within n per d.
func (l *limiter) allow(key string, n int, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.m) > 10000 {
		for k, w := range l.m {
			if now.Sub(w.start) > time.Hour {
				delete(l.m, k)
			}
		}
	}
	w := l.m[key]
	if w == nil || now.Sub(w.start) > d {
		w = &window{start: now}
		l.m[key] = w
	}
	w.n++
	return w.n <= n
}

// ---------------------------------------------------------------- formatting

// TS formats Unix milliseconds as RFC 3339 UTC with milliseconds.
func TS(ms int64) string {
	return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z")
}

// TSp formats a nullable timestamp.
func TSp(ms *int64) *string {
	if ms == nil {
		return nil
	}
	s := TS(*ms)
	return &s
}

func parseTime(v string) (int64, error) {
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		return 0, err
	}
	return t.UnixMilli(), nil
}

func deref[T any](p *T) T {
	var z T
	if p == nil {
		return z
	}
	return *p
}
