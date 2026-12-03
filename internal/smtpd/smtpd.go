// Package smtpd is Rhenium's SMTP server protocol engine (RFC 5321) with
// STARTTLS (RFC 3207), implicit TLS (RFC 8314), AUTH PLAIN/LOGIN (RFC 4954),
// SIZE (RFC 1870), 8BITMIME, PIPELINING and ENHANCEDSTATUSCODES.
//
// Policy decisions are delegated to a Backend. The engine itself enforces
// protocol hygiene: command ordering, line and message size limits,
// timeouts, connection caps, discarding of pipelined input across STARTTLS,
// and strict CRLF handling in DATA. Only <CRLF>.<CRLF> ends a message, and a
// message containing a bare CR or LF is rejected, which defeats SMTP
// smuggling (end-of-data ambiguity between servers).
package smtpd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/netx"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/ulid"
)

// Reply is an SMTP reply. Text may contain several lines separated by "\n".
type Reply struct {
	Code int
	Enh  string
	Text string
}

func (r *Reply) Error() string { return fmt.Sprintf("%d %s %s", r.Code, r.Enh, r.Text) }

// R builds a reply.
func R(code int, enh, text string) *Reply { return &Reply{Code: code, Enh: enh, Text: text} }

// ConnInfo describes a connection; the server updates TLS and Helo.
type ConnInfo struct {
	ID          string
	Listener    string
	Remote      netip.AddrPort
	ImplicitTLS bool
	TLS         *tls.ConnectionState
	Helo        string
}

// TLSVersion returns "TLS1.3" etc., or "" for plaintext.
func (c *ConnInfo) TLSVersion() string {
	if c.TLS == nil {
		return ""
	}
	return tls.VersionName(c.TLS.Version)
}

// Backend creates sessions.
type Backend interface {
	// Connect is called for each accepted connection. A non-nil reply is
	// sent and the connection closed.
	Connect(ci *ConnInfo) (Session, *Reply)
}

// Session receives the SMTP transaction. A nil reply means success.
type Session interface {
	// AuthAllowed reports whether AUTH may be offered in the current state.
	AuthAllowed() bool
	Auth(username, password string) *Reply
	Mail(from string, size int64) *Reply
	Rcpt(to string) *Reply
	// Data consumes the message (CRLF line endings, dot-unstuffed). Read
	// errors ErrBareLineEnding and ErrMessageTooLarge abort the message.
	Data(r io.Reader) *Reply
	Reset()
	Close()
}

var (
	// ErrBareLineEnding reports a bare CR or LF in DATA.
	ErrBareLineEnding = errors.New("message contains a bare CR or LF")
	// ErrMessageTooLarge reports a message above the size limit.
	ErrMessageTooLarge = errors.New("message exceeds the size limit")
)

// Server is an SMTP server.
type Server struct {
	Hostname        string
	TLSConfig       *tls.Config
	Backend         Backend
	MaxMessageBytes int64
	MaxRecipients   int
	MaxConnections  int
	MaxPerIP        int
	CommandTimeout  time.Duration
	DataTimeout     time.Duration
	Logger          *slog.Logger
	// Permitted, if set, is consulted before the greeting; connections from
	// other addresses are closed with 554.
	Permitted func(netip.Addr) bool
	// OnConnection is called with the result of each accept ("accepted",
	// "refused_network", "refused_limit").
	OnConnection func(listener, result string)

	mu        sync.Mutex
	listeners []net.Listener
	perIP     map[netip.Addr]int
	conns     map[net.Conn]struct{}
	idle      map[*conn]struct{}
	total     int
	closing   atomic.Bool
	wg        sync.WaitGroup
}

func (s *Server) init() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.perIP == nil {
		s.perIP = map[netip.Addr]int{}
		s.conns = map[net.Conn]struct{}{}
		s.idle = map[*conn]struct{}{}
	}
	if s.CommandTimeout == 0 {
		s.CommandTimeout = 5 * time.Minute
	}
	if s.DataTimeout == 0 {
		s.DataTimeout = 10 * time.Minute
	}
	if s.MaxRecipients == 0 {
		s.MaxRecipients = 1000
	}
	if s.Logger == nil {
		s.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
}

// Active returns the number of open connections.
func (s *Server) Active() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.total
}

// Serve accepts connections on l until Shutdown.
func (s *Server) Serve(l net.Listener, name string, implicitTLS bool) error {
	s.init()
	s.mu.Lock()
	s.listeners = append(s.listeners, l)
	s.mu.Unlock()
	var delay time.Duration
	for {
		c, err := l.Accept()
		if err != nil {
			if s.closing.Load() {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				if delay == 0 {
					delay = 5 * time.Millisecond
				} else if delay *= 2; delay > time.Second {
					delay = time.Second
				}
				time.Sleep(delay)
				continue
			}
			return err
		}
		delay = 0
		ip := netx.AddrFromNet(c.RemoteAddr())
		if s.Permitted != nil && !s.Permitted(ip) {
			s.event(name, "refused_network")
			c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			io.WriteString(c, "554 5.7.1 Connections from your network are not accepted\r\n")
			c.Close()
			continue
		}
		if !s.admit(c, ip) {
			s.event(name, "refused_limit")
			c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			io.WriteString(c, "421 4.7.0 Too many connections, try again later\r\n")
			c.Close()
			continue
		}
		s.event(name, "accepted")
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.release(c, ip)
			s.handle(c, name, implicitTLS, ip)
		}()
	}
}

func (s *Server) event(listener, result string) {
	if s.OnConnection != nil {
		s.OnConnection(listener, result)
	}
}

func (s *Server) admit(c net.Conn, ip netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing.Load() || (s.MaxConnections > 0 && s.total >= s.MaxConnections) || (s.MaxPerIP > 0 && s.perIP[ip] >= s.MaxPerIP) {
		return false
	}
	s.total++
	s.perIP[ip]++
	s.conns[c] = struct{}{}
	return true
}

func (s *Server) release(c net.Conn, ip netip.Addr) {
	c.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total--
	if s.perIP[ip]--; s.perIP[ip] <= 0 {
		delete(s.perIP, ip)
	}
	delete(s.conns, c)
}

// Shutdown stops accepting, lets sessions finish their current command
// (new commands receive 421) and force-closes connections when ctx ends.
func (s *Server) Shutdown(ctx context.Context) error {
	s.init()
	s.closing.Store(true)
	s.mu.Lock()
	for _, l := range s.listeners {
		l.Close()
	}
	// Wake sessions that are waiting for a command; busy ones finish first.
	for cn := range s.idle {
		cn.c.SetReadDeadline(time.Now())
	}
	s.mu.Unlock()
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		s.mu.Lock()
		for c := range s.conns {
			c.Close()
		}
		s.mu.Unlock()
		<-done
		return ctx.Err()
	}
}

type conn struct {
	s       *Server
	c       net.Conn
	br      *bufio.Reader
	bw      *bufio.Writer
	ci      *ConnInfo
	sess    Session
	authed  bool
	inMail  bool
	rcpts   int
	badCmds int
	authErr int
}

func (s *Server) handle(c net.Conn, name string, implicitTLS bool, ip netip.Addr) {
	ap := netip.AddrPortFrom(ip, 0)
	if t, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		ap = netip.AddrPortFrom(ip, uint16(t.Port))
	}
	ci := &ConnInfo{ID: ulid.New(), Listener: name, Remote: ap, ImplicitTLS: implicitTLS}
	if implicitTLS {
		if s.TLSConfig == nil {
			return
		}
		tc := tls.Server(c, s.TLSConfig)
		tc.SetDeadline(time.Now().Add(30 * time.Second))
		if err := tc.Handshake(); err != nil {
			s.Logger.Debug("TLS handshake failed", "listener", name, "remote", ip.String(), "error", err)
			return
		}
		tc.SetDeadline(time.Time{})
		st := tc.ConnectionState()
		ci.TLS = &st
		c = tc
	}
	cn := &conn{s: s, c: c, br: bufio.NewReaderSize(c, 4096), bw: bufio.NewWriter(c), ci: ci}
	sess, rep := s.Backend.Connect(ci)
	if rep != nil {
		cn.reply(rep)
		cn.flush()
		return
	}
	cn.sess = sess
	defer sess.Close()
	cn.replyLine(220, "", s.Hostname+" ESMTP ready")
	cn.flush()
	cn.loop()
}

func (cn *conn) loop() {
	for {
		if cn.s.closing.Load() {
			cn.reply(R(421, "4.3.2", "Service shutting down, try again later"))
			cn.flush()
			return
		}
		cn.setIdle(true)
		cn.c.SetReadDeadline(time.Now().Add(cn.s.CommandTimeout))
		if cn.s.closing.Load() {
			cn.c.SetReadDeadline(time.Now())
		}
		line, err := cn.readLine(2048)
		cn.setIdle(false)
		if err != nil {
			if cn.s.closing.Load() {
				cn.reply(R(421, "4.3.2", "Service shutting down, try again later"))
				cn.flush()
				return
			}
			if errors.Is(err, errLineTooLong) {
				cn.reply(R(500, "5.5.2", "Line too long"))
				cn.flush()
				if cn.bad() {
					return
				}
				continue
			}
			return // EOF or timeout
		}
		if cn.s.closing.Load() {
			cn.reply(R(421, "4.3.2", "Service shutting down, try again later"))
			cn.flush()
			return
		}
		verb, arg, _ := strings.Cut(line, " ")
		verb = strings.ToUpper(verb)
		arg = strings.TrimSpace(arg)
		quit := cn.command(verb, arg)
		if cn.br.Buffered() == 0 || quit {
			cn.flush()
		}
		if quit {
			return
		}
	}
}

var errLineTooLong = errors.New("line too long")

func (cn *conn) setIdle(idle bool) {
	cn.s.mu.Lock()
	if idle {
		cn.s.idle[cn] = struct{}{}
	} else {
		delete(cn.s.idle, cn)
	}
	cn.s.mu.Unlock()
}

func (cn *conn) readLine(max int) (string, error) {
	var buf []byte
	for {
		chunk, err := cn.br.ReadSlice('\n')
		buf = append(buf, chunk...)
		if len(buf) > max {
			// discard the rest of the line
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = cn.br.ReadSlice('\n')
			}
			if err != nil {
				return "", err
			}
			return "", errLineTooLong
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(buf), "\r\n"), nil
	}
}

func (cn *conn) bad() bool {
	cn.badCmds++
	if cn.badCmds >= 10 {
		cn.reply(R(421, "4.7.0", "Too many errors, closing connection"))
		cn.flush()
		return true
	}
	return false
}

func (cn *conn) reply(r *Reply) {
	lines := strings.Split(r.Text, "\n")
	for i, l := range lines {
		sep := "-"
		if i == len(lines)-1 {
			sep = " "
		}
		if r.Enh != "" {
			fmt.Fprintf(cn.bw, "%d%s%s %s\r\n", r.Code, sep, r.Enh, l)
		} else {
			fmt.Fprintf(cn.bw, "%d%s%s\r\n", r.Code, sep, l)
		}
	}
}

func (cn *conn) replyLine(code int, enh, text string) { cn.reply(R(code, enh, text)) }

func (cn *conn) flush() {
	cn.c.SetWriteDeadline(time.Now().Add(time.Minute))
	cn.bw.Flush()
}

func (cn *conn) resetTxn() {
	cn.inMail = false
	cn.rcpts = 0
	cn.sess.Reset()
}

// command handles one command; it returns true when the connection ends.
func (cn *conn) command(verb, arg string) bool {
	switch verb {
	case "EHLO", "HELO":
		if arg == "" {
			cn.reply(R(501, "5.5.4", "Syntax: "+verb+" hostname"))
			return cn.bad()
		}
		cn.ci.Helo = arg
		cn.resetTxn()
		if verb == "HELO" {
			cn.replyLine(250, "", cn.s.Hostname)
			return false
		}
		ext := []string{cn.s.Hostname, "PIPELINING", "8BITMIME", "ENHANCEDSTATUSCODES"}
		if cn.s.MaxMessageBytes > 0 {
			ext = append(ext, "SIZE "+strconv.FormatInt(cn.s.MaxMessageBytes, 10))
		}
		if cn.ci.TLS == nil && cn.s.TLSConfig != nil {
			ext = append(ext, "STARTTLS")
		}
		if !cn.authed && cn.sess.AuthAllowed() {
			ext = append(ext, "AUTH PLAIN LOGIN")
		}
		cn.reply(R(250, "", strings.Join(ext, "\n")))
	case "STARTTLS":
		return cn.startTLS(arg)
	case "AUTH":
		return cn.auth(arg)
	case "MAIL":
		return cn.mail(arg)
	case "RCPT":
		if !cn.inMail {
			cn.reply(R(503, "5.5.1", "Send MAIL FROM first"))
			return cn.bad()
		}
		path, ok := cutPrefixFold(arg, "TO:")
		if !ok {
			cn.reply(R(501, "5.5.4", "Syntax: RCPT TO:<address>"))
			return cn.bad()
		}
		if cn.rcpts >= cn.s.MaxRecipients {
			cn.reply(R(452, "4.5.3", "Too many recipients"))
			return false
		}
		path, _ = splitParams(path)
		if r := cn.sess.Rcpt(path); r != nil {
			cn.reply(r)
			return false
		}
		cn.rcpts++
		cn.replyLine(250, "2.1.5", "Recipient OK")
	case "DATA":
		return cn.data(arg)
	case "RSET":
		cn.resetTxn()
		cn.replyLine(250, "2.0.0", "OK")
	case "NOOP":
		cn.replyLine(250, "2.0.0", "OK")
	case "QUIT":
		cn.replyLine(221, "2.0.0", "Bye")
		return true
	case "VRFY", "EXPN":
		cn.replyLine(252, "2.5.0", "Cannot verify user")
	case "HELP":
		cn.replyLine(214, "2.0.0", "Commands: EHLO HELO STARTTLS AUTH MAIL RCPT DATA RSET NOOP QUIT")
	case "BDAT":
		cn.reply(R(502, "5.5.1", "CHUNKING is not supported"))
		return cn.bad()
	default:
		cn.reply(R(500, "5.5.1", "Command not recognized"))
		return cn.bad()
	}
	return false
}

func cutPrefixFold(s, prefix string) (string, bool) {
	if len(s) < len(prefix) || !strings.EqualFold(s[:len(prefix)], prefix) {
		return "", false
	}
	return strings.TrimSpace(s[len(prefix):]), true
}

// splitParams separates "<path> PARAM=VALUE ..." into the path and params.
func splitParams(s string) (string, map[string]string) {
	params := map[string]string{}
	path := s
	if strings.HasPrefix(s, "<") {
		if end := strings.IndexByte(s, '>'); end >= 0 {
			path = s[:end+1]
			s = s[end+1:]
		} else {
			return s, params
		}
	} else {
		var rest string
		path, rest, _ = strings.Cut(s, " ")
		s = rest
	}
	for _, f := range strings.Fields(s) {
		k, v, _ := strings.Cut(f, "=")
		params[strings.ToUpper(k)] = v
	}
	return path, params
}

func (cn *conn) startTLS(arg string) bool {
	if cn.s.TLSConfig == nil || cn.ci.TLS != nil {
		cn.reply(R(503, "5.5.1", "TLS not available"))
		return cn.bad()
	}
	if arg != "" {
		cn.reply(R(501, "5.5.4", "Syntax: STARTTLS"))
		return cn.bad()
	}
	cn.replyLine(220, "2.0.0", "Ready to start TLS")
	cn.flush()
	tc := tls.Server(cn.c, cn.s.TLSConfig)
	tc.SetDeadline(time.Now().Add(30 * time.Second))
	if err := tc.Handshake(); err != nil {
		cn.s.Logger.Debug("STARTTLS handshake failed", "remote", cn.ci.Remote.Addr().String(), "error", err)
		return true
	}
	tc.SetDeadline(time.Time{})
	st := tc.ConnectionState()
	cn.ci.TLS = &st
	cn.ci.Helo = ""
	cn.c = tc
	// Discard anything pipelined before the handshake (CVE-2011-0411).
	cn.br = bufio.NewReaderSize(tc, 4096)
	cn.bw = bufio.NewWriter(tc)
	cn.authed = false
	cn.resetTxn()
	return false
}

func (cn *conn) auth(arg string) bool {
	if cn.ci.Helo == "" {
		cn.reply(R(503, "5.5.1", "Send EHLO first"))
		return cn.bad()
	}
	if cn.authed {
		cn.reply(R(503, "5.5.1", "Already authenticated"))
		return cn.bad()
	}
	if cn.inMail {
		cn.reply(R(503, "5.5.1", "AUTH not permitted during a mail transaction"))
		return cn.bad()
	}
	if !cn.sess.AuthAllowed() {
		if cn.ci.TLS == nil {
			cn.reply(R(538, "5.7.11", "Encryption required for requested authentication mechanism"))
		} else {
			cn.reply(R(503, "5.5.1", "Authentication not available"))
		}
		return cn.bad()
	}
	mech, initial, _ := strings.Cut(arg, " ")
	var user, pass string
	switch strings.ToUpper(mech) {
	case "PLAIN":
		resp := strings.TrimSpace(initial)
		if resp == "" {
			var ok bool
			if resp, ok = cn.challenge(""); !ok {
				return true
			}
		}
		if resp == "*" {
			cn.reply(R(501, "5.0.0", "Authentication cancelled"))
			return false
		}
		b, err := base64.StdEncoding.DecodeString(resp)
		parts := bytes.Split(b, []byte{0})
		if err != nil || len(parts) != 3 {
			cn.reply(R(501, "5.5.2", "Invalid PLAIN response"))
			return cn.bad()
		}
		user, pass = string(parts[1]), string(parts[2])
	case "LOGIN":
		u := strings.TrimSpace(initial)
		var ok bool
		if u == "" {
			if u, ok = cn.challenge("VXNlcm5hbWU6"); !ok {
				return true
			}
		}
		p, ok := cn.challenge("UGFzc3dvcmQ6")
		if !ok {
			return true
		}
		if u == "*" || p == "*" {
			cn.reply(R(501, "5.0.0", "Authentication cancelled"))
			return false
		}
		ub, err1 := base64.StdEncoding.DecodeString(u)
		pb, err2 := base64.StdEncoding.DecodeString(p)
		if err1 != nil || err2 != nil {
			cn.reply(R(501, "5.5.2", "Invalid LOGIN response"))
			return cn.bad()
		}
		user, pass = string(ub), string(pb)
	default:
		cn.reply(R(504, "5.5.4", "Unrecognized authentication mechanism"))
		return cn.bad()
	}
	if r := cn.sess.Auth(user, pass); r != nil {
		cn.reply(r)
		cn.authErr++
		if cn.authErr >= 3 {
			cn.reply(R(421, "4.7.0", "Too many authentication failures"))
			cn.flush()
			return true
		}
		return false
	}
	cn.authed = true
	cn.replyLine(235, "2.7.0", "Authentication successful")
	return false
}

func (cn *conn) challenge(prompt string) (string, bool) {
	cn.replyLine(334, "", prompt)
	cn.flush()
	cn.c.SetReadDeadline(time.Now().Add(cn.s.CommandTimeout))
	l, err := cn.readLine(4096)
	return strings.TrimSpace(l), err == nil
}

func (cn *conn) mail(arg string) bool {
	if cn.ci.Helo == "" {
		cn.reply(R(503, "5.5.1", "Send EHLO first"))
		return cn.bad()
	}
	if cn.inMail {
		cn.reply(R(503, "5.5.1", "Sender already specified"))
		return cn.bad()
	}
	rest, ok := cutPrefixFold(arg, "FROM:")
	if !ok {
		cn.reply(R(501, "5.5.4", "Syntax: MAIL FROM:<address>"))
		return cn.bad()
	}
	path, params := splitParams(rest)
	var size int64
	for k, v := range params {
		switch k {
		case "SIZE":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				cn.reply(R(501, "5.5.4", "Invalid SIZE parameter"))
				return cn.bad()
			}
			size = n
		case "BODY":
			if !strings.EqualFold(v, "7BIT") && !strings.EqualFold(v, "8BITMIME") {
				cn.reply(R(501, "5.5.4", "Invalid BODY parameter"))
				return cn.bad()
			}
		case "AUTH":
		default:
			cn.reply(R(555, "5.5.4", "Unsupported MAIL parameter "+k))
			return false
		}
	}
	if cn.s.MaxMessageBytes > 0 && size > cn.s.MaxMessageBytes {
		cn.reply(R(552, "5.3.4", "Message size exceeds fixed maximum message size"))
		return false
	}
	if r := cn.sess.Mail(path, size); r != nil {
		cn.reply(r)
		return false
	}
	cn.inMail = true
	cn.replyLine(250, "2.1.0", "Sender OK")
	return false
}

func (cn *conn) data(arg string) bool {
	if arg != "" {
		cn.reply(R(501, "5.5.4", "Syntax: DATA"))
		return cn.bad()
	}
	if !cn.inMail {
		cn.reply(R(503, "5.5.1", "Send MAIL FROM first"))
		return cn.bad()
	}
	if cn.rcpts == 0 {
		cn.reply(R(554, "5.5.1", "No valid recipients"))
		return false
	}
	cn.replyLine(354, "", "End data with <CR><LF>.<CR><LF>")
	cn.flush()
	dr := &dataReader{cn: cn, max: cn.s.MaxMessageBytes}
	r := cn.sess.Data(dr)
	if err := dr.drain(); err != nil {
		return true // connection lost
	}
	switch {
	case dr.err == ErrBareLineEnding:
		r = R(554, "5.6.0", "Message contains a bare CR or LF; use CRLF line endings")
	case dr.err == ErrMessageTooLarge:
		r = R(552, "5.3.4", "Message size exceeds fixed maximum message size")
	case r == nil:
		r = R(250, "2.0.0", "OK")
	}
	cn.reply(r)
	cn.resetTxn()
	return false
}

// dataReader yields the dot-unstuffed message, validating line endings.
type dataReader struct {
	cn        *conn
	max       int64
	n         int64
	buf       []byte
	midLine   bool  // previous chunk was a partial line
	pendingCR bool  // previous partial chunk ended with CR
	done      bool  // terminator seen
	err       error // protocol violation (draining)
	ioe       error // connection error
}

func (d *dataReader) Read(p []byte) (int, error) {
	for len(d.buf) == 0 {
		if d.err != nil {
			return 0, d.err
		}
		if d.ioe != nil {
			return 0, d.ioe
		}
		if d.done {
			return 0, io.EOF
		}
		d.next()
	}
	n := copy(p, d.buf)
	d.buf = d.buf[n:]
	return n, nil
}

// next reads one line (or a chunk of a long line) and appends its content
// to buf.
func (d *dataReader) next() {
	d.cn.c.SetReadDeadline(time.Now().Add(d.cn.s.DataTimeout))
	line, err := d.cn.br.ReadSlice('\n')
	full := errors.Is(err, bufio.ErrBufferFull)
	if err != nil && !full {
		d.ioe = err
		return
	}
	defer func() { d.midLine = full }()
	if !d.midLine && !full && string(line) == ".\r\n" {
		d.done = true
		return
	}
	if d.err != nil {
		return // draining
	}
	if d.pendingCR {
		d.pendingCR = false
		if line[0] != '\n' {
			d.err = ErrBareLineEnding
			return
		}
	} else if full {
		check := line
		if line[len(line)-1] == '\r' {
			d.pendingCR = true
			check = line[:len(line)-1]
		}
		if bytes.IndexByte(check, '\r') >= 0 {
			d.err = ErrBareLineEnding
			return
		}
	} else if len(line) < 2 || line[len(line)-2] != '\r' || bytes.IndexByte(line[:len(line)-2], '\r') >= 0 {
		d.err = ErrBareLineEnding
		return
	}
	if !d.midLine && line[0] == '.' {
		line = line[1:]
	}
	d.n += int64(len(line))
	if d.max > 0 && d.n > d.max {
		d.err = ErrMessageTooLarge
		return
	}
	d.buf = append(d.buf[:0], line...)
}

// drain consumes input up to the terminator.
func (d *dataReader) drain() error {
	for !d.done && d.ioe == nil {
		d.buf = nil
		d.next()
	}
	return d.ioe
}
