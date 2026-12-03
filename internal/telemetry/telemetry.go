package telemetry

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
)

// ---------------------------------------------------------------- logging

// RotatingFile is a size-rotated log file (name, name.1 … name.N).
type RotatingFile struct {
	mu    sync.Mutex
	path  string
	max   int64
	files int
	f     *os.File
	size  int64
}

// OpenRotating opens path for appending (mode 0640).
func OpenRotating(path string, maxBytes int64, files int) (*RotatingFile, error) {
	r := &RotatingFile{path: path, max: maxBytes, files: files}
	return r, r.open()
}

func (r *RotatingFile) open() error {
	f, err := os.OpenFile(r.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	if err != nil {
		return err
	}
	fi, _ := f.Stat()
	r.f, r.size = f, fi.Size()
	return nil
}

func (r *RotatingFile) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.size+int64(len(p)) > r.max && r.size > 0 {
		r.f.Close()
		for i := r.files - 1; i >= 1; i-- {
			os.Rename(fmt.Sprintf("%s.%d", r.path, i), fmt.Sprintf("%s.%d", r.path, i+1))
		}
		os.Rename(r.path, r.path+".1")
		os.Remove(fmt.Sprintf("%s.%d", r.path, r.files+1))
		if err := r.open(); err != nil {
			return 0, err
		}
	}
	n, err := r.f.Write(p)
	r.size += int64(n)
	return n, err
}

// Close closes the file.
func (r *RotatingFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.f.Close()
}

// LogOptions configure NewLogger.
type LogOptions struct {
	Level    string
	Format   string // json | text
	FilePath string // optional JSON log file
	MaxBytes int64
	MaxFiles int
}

// NewLogger builds the process logger: stdout (captured by journald) and an
// optional rotating JSON file.
func NewLogger(o LogOptions) (*slog.Logger, io.Closer, error) {
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(o.Level)); err != nil {
		lvl = slog.LevelInfo
	}
	hopts := &slog.HandlerOptions{Level: lvl}
	var h slog.Handler
	if o.Format == "text" {
		h = slog.NewTextHandler(os.Stdout, hopts)
	} else {
		h = slog.NewJSONHandler(os.Stdout, hopts)
	}
	var closer io.Closer = io.NopCloser(nil)
	if o.FilePath != "" {
		if err := os.MkdirAll(filepath.Dir(o.FilePath), 0o750); err == nil {
			rf, err := OpenRotating(o.FilePath, o.MaxBytes, o.MaxFiles)
			if err != nil {
				return nil, nil, err
			}
			closer = rf
			h = multiHandler{h, slog.NewJSONHandler(rf, hopts)}
		}
	}
	return slog.New(h), closer, nil
}

type multiHandler []slog.Handler

func (m multiHandler) Enabled(ctx context.Context, l slog.Level) bool {
	for _, h := range m {
		if h.Enabled(ctx, l) {
			return true
		}
	}
	return false
}

func (m multiHandler) Handle(ctx context.Context, r slog.Record) error {
	for _, h := range m {
		if h.Enabled(ctx, r.Level) {
			h.Handle(ctx, r.Clone())
		}
	}
	return nil
}

func (m multiHandler) WithAttrs(as []slog.Attr) slog.Handler {
	out := make(multiHandler, len(m))
	for i, h := range m {
		out[i] = h.WithAttrs(as)
	}
	return out
}

func (m multiHandler) WithGroup(n string) slog.Handler {
	out := make(multiHandler, len(m))
	for i, h := range m {
		out[i] = h.WithGroup(n)
	}
	return out
}

// Sanitize removes control characters from SMTP-derived values before
// they are logged.
func Sanitize(s string) string {
	if len(s) > 512 {
		s = s[:512]
	}
	b := []rune{}
	for _, r := range s {
		if r < 32 || r == 127 {
			r = '?'
		}
		b = append(b, r)
	}
	return string(b)
}

// ---------------------------------------------------------------- statistics

// Stats aggregates per-client counters per minute and flushes them.
type Stats struct {
	db  *store.DB
	mu  sync.Mutex
	cur map[[2]int64]*store.Stat
	now func() time.Time
}

// NewStats returns an aggregator.
func NewStats(db *store.DB) *Stats {
	return &Stats{db: db, cur: map[[2]int64]*store.Stat{}, now: time.Now}
}

// Kinds of counters.
const (
	Accepted = iota
	Delivered
	Deferred
	Failed
	Rejected
	Suppressed
)

// Add increments a counter for a client (0 = unknown client).
func (s *Stats) Add(clientID int64, kind int, n int64, bytes int64) {
	b := s.now().Unix() / 60
	s.mu.Lock()
	defer s.mu.Unlock()
	k := [2]int64{b, clientID}
	st := s.cur[k]
	if st == nil {
		st = &store.Stat{Bucket: b, ClientID: clientID}
		s.cur[k] = st
	}
	switch kind {
	case Accepted:
		st.Accepted += n
		st.BytesIn += bytes
	case Delivered:
		st.Delivered += n
	case Deferred:
		st.Deferred += n
	case Failed:
		st.Failed += n
	case Rejected:
		st.Rejected += n
	case Suppressed:
		st.Suppressed += n
	}
}

// Flush writes pending counters.
func (s *Stats) Flush(ctx context.Context) error {
	s.mu.Lock()
	rows := make([]store.Stat, 0, len(s.cur))
	for _, st := range s.cur {
		rows = append(rows, *st)
	}
	s.cur = map[[2]int64]*store.Stat{}
	s.mu.Unlock()
	return s.db.AddStats(ctx, rows)
}

// Run flushes every interval until ctx ends (with a final flush).
func (s *Stats) Run(ctx context.Context, interval time.Duration, log *slog.Logger) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			s.Flush(context.Background())
			return
		case <-t.C:
			if err := s.Flush(ctx); err != nil {
				log.Error("flush statistics", "error", err)
			}
		}
	}
}

// ---------------------------------------------------------------- delivery log writer

// LogWriter writes SMTP-time events (rejections, suppressions) to the
// delivery log asynchronously in batches, so a flood of rejected sessions
// cannot stall the writer connection. Events are dropped, and counted, when
// the buffer is full.
type LogWriter struct {
	db      *store.DB
	ch      chan *store.LogEvent
	dropped *Vec
	done    chan struct{}
}

// NewLogWriter returns a writer with a buffer of n events.
func NewLogWriter(db *store.DB, n int, dropped *Vec) *LogWriter {
	return &LogWriter{db: db, ch: make(chan *store.LogEvent, n), dropped: dropped, done: make(chan struct{})}
}

// Write queues an event.
func (w *LogWriter) Write(e *store.LogEvent) {
	if e.TS == 0 {
		e.TS = store.Now()
	}
	select {
	case w.ch <- e:
	default:
		if w.dropped != nil {
			w.dropped.Inc()
		}
	}
}

// Run writes batches until ctx ends, then drains the buffer.
func (w *LogWriter) Run(ctx context.Context, log *slog.Logger) {
	defer close(w.done)
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	var batch []*store.LogEvent
	flush := func() {
		if len(batch) == 0 {
			return
		}
		err := w.db.Tx(context.Background(), func(tx store.Tx) error { return w.db.InsertLog(context.Background(), tx, batch...) })
		if err != nil {
			log.Error("write delivery log", "error", err, "events", len(batch))
		}
		batch = batch[:0]
	}
	for {
		select {
		case e := <-w.ch:
			batch = append(batch, e)
			if len(batch) >= 500 {
				flush()
			}
		case <-t.C:
			flush()
		case <-ctx.Done():
			for {
				select {
				case e := <-w.ch:
					batch = append(batch, e)
				default:
					flush()
					return
				}
			}
		}
	}
}

// Wait blocks until Run has returned.
func (w *LogWriter) Wait() { <-w.done }
