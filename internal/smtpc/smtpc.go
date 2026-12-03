// Package smtpc is the SMTP client used to deliver mail to upstream smart
// hosts. It exposes every reply (code, enhanced code, text) so the delivery
// engine can record and classify per-recipient outcomes.
package smtpc

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strconv"
	"strings"
	"time"
)

// Reply is a server reply.
type Reply struct {
	Code int
	Enh  string
	Text string
}

func (r *Reply) String() string {
	if r == nil {
		return ""
	}
	if r.Enh != "" {
		return fmt.Sprintf("%d %s %s", r.Code, r.Enh, r.Text)
	}
	return fmt.Sprintf("%d %s", r.Code, r.Text)
}

// Error is a negative reply to a command.
type Error struct {
	Cmd   string
	Reply *Reply
}

func (e *Error) Error() string { return e.Cmd + ": " + e.Reply.String() }

// Permanent reports whether a reply is a permanent (5xx) failure.
func (r *Reply) Permanent() bool { return r != nil && r.Code >= 500 }

// Options configure a connection.
type Options struct {
	Host           string // DNS name or IP
	Port           int
	ImplicitTLS    bool
	StartTLS       bool // require STARTTLS (ignored with ImplicitTLS)
	TLSConfig      *tls.Config
	PinSHA256      string // base64 SHA-256 of the server's SubjectPublicKeyInfo
	HeloName       string
	ConnectTimeout time.Duration
	CommandTimeout time.Duration
	DataTimeout    time.Duration
	Dialer         func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Client is a connection to an SMTP server.
type Client struct {
	conn net.Conn
	tp   *textproto.Conn
	ext  map[string]string
	tls  *tls.ConnectionState
	opt  Options
}

// Dial connects, reads the greeting, sends EHLO and negotiates TLS as
// configured.
func Dial(ctx context.Context, o Options) (*Client, error) {
	if o.ConnectTimeout == 0 {
		o.ConnectTimeout = 15 * time.Second
	}
	if o.CommandTimeout == 0 {
		o.CommandTimeout = time.Minute
	}
	if o.DataTimeout == 0 {
		o.DataTimeout = 10 * time.Minute
	}
	addr := net.JoinHostPort(o.Host, strconv.Itoa(o.Port))
	dctx, cancel := context.WithTimeout(ctx, o.ConnectTimeout)
	defer cancel()
	dial := o.Dialer
	if dial == nil {
		d := &net.Dialer{}
		dial = d.DialContext
	}
	conn, err := dial(dctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	c := &Client{conn: conn, opt: o}
	if o.ImplicitTLS {
		if err := c.handshake(); err != nil {
			conn.Close()
			return nil, err
		}
	} else {
		c.tp = textproto.NewConn(conn)
	}
	greet, err := c.read()
	if err != nil {
		c.Close()
		return nil, err
	}
	if greet.Code != 220 {
		c.Close()
		return nil, &Error{Cmd: "greeting", Reply: greet}
	}
	if err := c.hello(); err != nil {
		c.Close()
		return nil, err
	}
	if !o.ImplicitTLS && o.StartTLS {
		if _, ok := c.ext["STARTTLS"]; !ok {
			c.Close()
			return nil, errors.New("server does not offer STARTTLS, which this upstream requires")
		}
		r, err := c.cmd("STARTTLS")
		if err != nil {
			c.Close()
			return nil, err
		}
		if r.Code != 220 {
			c.Close()
			return nil, &Error{Cmd: "STARTTLS", Reply: r}
		}
		if err := c.handshake(); err != nil {
			c.Close()
			return nil, err
		}
		if err := c.hello(); err != nil {
			c.Close()
			return nil, err
		}
	}
	return c, nil
}

func (c *Client) handshake() error {
	cfg := c.opt.TLSConfig
	if cfg == nil {
		cfg = &tls.Config{}
	}
	cfg = cfg.Clone()
	if cfg.ServerName == "" {
		cfg.ServerName = c.opt.Host
	}
	if cfg.MinVersion < tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}
	tc := tls.Client(c.conn, cfg)
	tc.SetDeadline(time.Now().Add(c.opt.ConnectTimeout))
	if err := tc.Handshake(); err != nil {
		return fmt.Errorf("TLS handshake: %w", err)
	}
	tc.SetDeadline(time.Time{})
	st := tc.ConnectionState()
	if c.opt.PinSHA256 != "" {
		if len(st.PeerCertificates) == 0 || SPKIPin(st.PeerCertificates[0]) != c.opt.PinSHA256 {
			return errors.New("TLS: server public key does not match the configured pin")
		}
	}
	c.tls = &st
	c.conn = tc
	c.tp = textproto.NewConn(tc)
	return nil
}

// SPKIPin returns the base64 SHA-256 of a certificate's public key info.
func SPKIPin(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(sum[:])
}

func (c *Client) hello() error {
	name := c.opt.HeloName
	if name == "" {
		name = "localhost"
	}
	r, err := c.cmd("EHLO " + name)
	if err != nil {
		return err
	}
	if r.Code != 250 {
		return &Error{Cmd: "EHLO", Reply: r}
	}
	c.ext = map[string]string{}
	lines := strings.Split(r.Text, "\n")
	for _, l := range lines[1:] {
		k, v, _ := strings.Cut(l, " ")
		c.ext[strings.ToUpper(k)] = v
	}
	return nil
}

func (c *Client) read() (*Reply, error) {
	c.conn.SetReadDeadline(time.Now().Add(c.opt.CommandTimeout))
	code, msg, err := c.tp.ReadResponse(0)
	if err != nil {
		var pe textproto.ProtocolError
		if errors.As(err, &pe) {
			return nil, err
		}
		var te *textproto.Error
		if !errors.As(err, &te) {
			return nil, err
		}
	}
	r := &Reply{Code: code, Text: msg}
	// Enhanced status code on the first line: "2.0.0 text".
	first, _, _ := strings.Cut(msg, "\n")
	if f := strings.Fields(first); len(f) > 0 && isEnhanced(f[0]) {
		r.Enh = f[0]
		r.Text = strings.TrimSpace(strings.TrimPrefix(msg, f[0]))
	}
	return r, nil
}

func isEnhanced(s string) bool {
	p := strings.Split(s, ".")
	if len(p) != 3 || (p[0] != "2" && p[0] != "4" && p[0] != "5") {
		return false
	}
	for _, x := range p[1:] {
		if _, err := strconv.Atoi(x); err != nil || len(x) > 3 {
			return false
		}
	}
	return true
}

func (c *Client) cmd(line string) (*Reply, error) {
	c.conn.SetWriteDeadline(time.Now().Add(c.opt.CommandTimeout))
	if err := c.tp.PrintfLine("%s", line); err != nil {
		return nil, err
	}
	return c.read()
}

// TLS returns the TLS state (nil for plaintext).
func (c *Client) TLS() *tls.ConnectionState { return c.tls }

// Ext returns an EHLO extension parameter.
func (c *Client) Ext(name string) (string, bool) {
	v, ok := c.ext[strings.ToUpper(name)]
	return v, ok
}

// Auth authenticates with PLAIN or LOGIN. It refuses to send credentials
// over a plaintext connection.
func (c *Client) Auth(mech, user, pass string) error {
	if c.tls == nil {
		return errors.New("refusing to send credentials without TLS")
	}
	mechs := strings.Fields(strings.ToUpper(c.ext["AUTH"]))
	has := func(m string) bool {
		for _, x := range mechs {
			if x == m {
				return true
			}
		}
		return false
	}
	switch strings.ToUpper(mech) {
	case "PLAIN":
		if len(mechs) > 0 && !has("PLAIN") {
			return fmt.Errorf("server does not offer AUTH PLAIN (offers %s)", strings.Join(mechs, " "))
		}
		r, err := c.cmd("AUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00"+user+"\x00"+pass)))
		if err != nil {
			return err
		}
		if r.Code != 235 {
			return &Error{Cmd: "AUTH", Reply: r}
		}
	case "LOGIN":
		if len(mechs) > 0 && !has("LOGIN") {
			return fmt.Errorf("server does not offer AUTH LOGIN (offers %s)", strings.Join(mechs, " "))
		}
		r, err := c.cmd("AUTH LOGIN")
		for _, step := range []string{user, pass} {
			if err != nil {
				return err
			}
			if r.Code != 334 {
				return &Error{Cmd: "AUTH", Reply: r}
			}
			r, err = c.cmd(base64.StdEncoding.EncodeToString([]byte(step)))
		}
		if err != nil {
			return err
		}
		if r.Code != 235 {
			return &Error{Cmd: "AUTH", Reply: r}
		}
	default:
		return fmt.Errorf("unsupported AUTH mechanism %q", mech)
	}
	return nil
}

// Mail sends MAIL FROM.
func (c *Client) Mail(from string, size int64) (*Reply, error) {
	line := "MAIL FROM:<" + from + ">"
	if _, ok := c.ext["SIZE"]; ok && size > 0 {
		line += " SIZE=" + strconv.FormatInt(size, 10)
	}
	if _, ok := c.ext["8BITMIME"]; ok {
		line += " BODY=8BITMIME"
	}
	return c.cmd(line)
}

// Rcpt sends RCPT TO.
func (c *Client) Rcpt(to string) (*Reply, error) { return c.cmd("RCPT TO:<" + to + ">") }

// Data sends the message (CRLF line endings) and returns the final reply.
func (c *Client) Data(r io.Reader) (*Reply, error) {
	rep, err := c.cmd("DATA")
	if err != nil {
		return nil, err
	}
	if rep.Code != 354 {
		return rep, nil
	}
	c.conn.SetWriteDeadline(time.Now().Add(c.opt.DataTimeout))
	w := c.tp.DotWriter()
	if _, err := io.Copy(w, r); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	c.conn.SetReadDeadline(time.Now().Add(c.opt.DataTimeout))
	return c.read()
}

// Reset sends RSET.
func (c *Client) Reset() error {
	r, err := c.cmd("RSET")
	if err == nil && r.Code != 250 {
		err = &Error{Cmd: "RSET", Reply: r}
	}
	return err
}

// Noop sends NOOP (health probes).
func (c *Client) Noop() error {
	r, err := c.cmd("NOOP")
	if err == nil && r.Code != 250 {
		err = &Error{Cmd: "NOOP", Reply: r}
	}
	return err
}

// Quit sends QUIT and closes the connection.
func (c *Client) Quit() {
	c.conn.SetDeadline(time.Now().Add(5 * time.Second))
	c.cmd("QUIT")
	c.conn.Close()
}

// Close closes the connection without QUIT.
func (c *Client) Close() error { return c.conn.Close() }
