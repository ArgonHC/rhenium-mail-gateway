// Package events is an in-process publish/subscribe bus for operational
// events (circuit-breaker transitions, upstream health, queue saturation,
// dead letters, certificate expiry, updates). The alert dispatcher and the
// web UI's live stream subscribe to it.
package events

import (
	"sync"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/ulid"
)

// Event types.
const (
	BreakerOpened     = "circuit_breaker.opened"
	BreakerClosed     = "circuit_breaker.closed"
	BreakerHalfOpen   = "circuit_breaker.half_open"
	UpstreamDown      = "upstream.down"
	UpstreamRecovered = "upstream.recovered"
	QueueSaturation   = "queue.saturation"
	QueueRecovered    = "queue.recovered"
	DeadLettered      = "message.dead_lettered"
	CertExpiring      = "tls.certificate_expiring"
	AdminLockout      = "security.admin_lockout"
	UpdateAvailable   = "update.available"
	AlertTest         = "alert.test"
)

// AlertTypes are the event types alert channels can subscribe to.
var AlertTypes = []string{BreakerOpened, BreakerClosed, UpstreamDown, UpstreamRecovered, QueueSaturation, QueueRecovered,
	DeadLettered, CertExpiring, AdminLockout, UpdateAvailable}

// Severity levels.
const (
	Info     = "info"
	Warning  = "warning"
	Critical = "critical"
)

// Event is something operators may need to know about.
type Event struct {
	ID       string         `json:"id"`
	Type     string         `json:"type"`
	Severity string         `json:"severity"`
	Time     time.Time      `json:"occurred_at"`
	Summary  string         `json:"summary"`
	Subject  string         `json:"-"` // deduplication key, e.g. "client:7"
	Data     map[string]any `json:"data"`
}

// New builds an event with a fresh ID and timestamp.
func New(typ, severity, subject, summary string, data map[string]any) Event {
	if data == nil {
		data = map[string]any{}
	}
	return Event{ID: "evt_" + ulid.New(), Type: typ, Severity: severity, Time: time.Now().UTC(), Subject: subject, Summary: summary, Data: data}
}

// Bus fans events out to subscribers. Slow subscribers miss events rather
// than blocking publishers.
type Bus struct {
	mu   sync.Mutex
	subs map[chan Event]struct{}
}

// NewBus returns a bus.
func NewBus() *Bus { return &Bus{subs: map[chan Event]struct{}{}} }

// Subscribe returns a channel of events and a cancel function.
func (b *Bus) Subscribe(buf int) (<-chan Event, func()) {
	ch := make(chan Event, buf)
	b.mu.Lock()
	b.subs[ch] = struct{}{}
	b.mu.Unlock()
	return ch, func() {
		b.mu.Lock()
		if _, ok := b.subs[ch]; ok {
			delete(b.subs, ch)
			close(ch)
		}
		b.mu.Unlock()
	}
}

// Publish delivers e to all subscribers without blocking.
func (b *Bus) Publish(e Event) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for ch := range b.subs {
		select {
		case ch <- e:
		default:
		}
	}
}
