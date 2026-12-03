package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/mailfmt"
)

// Runtime holds the operational settings stored in the database and edited
// in the web UI. Each section is stored as one JSON document in the
// settings table under its key.
type Runtime struct {
	Queue      Queue      `json:"queue"`
	Protection Protection `json:"protection"`
	Retention  Retention  `json:"retention"`
	Privacy    Privacy    `json:"privacy"`
	Session    Session    `json:"security"`
	Alerts     Alerts     `json:"alerts"`
}

// Queue settings.
type Queue struct {
	TTL              JDuration `json:"ttl"`
	BackoffInitial   JDuration `json:"backoff_initial"`
	BackoffFactor    float64   `json:"backoff_factor"`
	BackoffMax       JDuration `json:"backoff_max"`
	Jitter           float64   `json:"jitter"`
	DLQRetention     JDuration `json:"dlq_retention"`
	Workers          int       `json:"workers"`
	SaturationDepth  int       `json:"saturation_depth"`
	SaturationOldest JDuration `json:"saturation_oldest"`
	SpoolFreePercent int       `json:"spool_free_percent"`
}

// Protection holds the global defaults inherited by relay clients and the
// circuit-breaker trip thresholds.
type Protection struct {
	MaxMessageBytes     int64     `json:"max_message_bytes"`
	MaxRecipients       int       `json:"max_recipients"`
	PerMinute           int       `json:"per_minute"`
	PerHour             int       `json:"per_hour"`
	PerDay              int       `json:"per_day"`
	DupWindow           JDuration `json:"dup_window"`
	DupThreshold        int       `json:"dup_threshold"`
	DupAction           string    `json:"dup_action"`
	BreakerAction       string    `json:"breaker_action"`
	BreakerCooldown     JDuration `json:"breaker_cooldown"`
	TripRateMultiple    int       `json:"trip_rate_multiple"`     // rate-limit rejections >= multiple x per-minute limit in 5 min
	TripDuplicates      int       `json:"trip_duplicates"`        // suppressed duplicates in 5 min
	TripRejectRatio     float64   `json:"trip_reject_ratio"`      // upstream permanent rejections share
	TripRejectMinimum   int       `json:"trip_reject_minimum"`    // minimum attempts before the ratio applies
	HalfOpenPerMinute   int       `json:"half_open_per_minute"`   // probe budget
	HalfOpenProbeWindow JDuration `json:"half_open_probe_window"` // clean period before closing
}

// Retention settings.
type Retention struct {
	DeliveryLog      JDuration `json:"delivery_log"`
	Sandbox          JDuration `json:"sandbox"`
	ProtectionEvents JDuration `json:"protection_events"`
	Delivered        JDuration `json:"delivered_metadata"`
}

// Privacy settings.
type Privacy struct {
	LogSubjects    bool   `json:"log_subjects"`
	ReceivedHeader string `json:"received_header"` // full | minimal | none
}

// Session holds administrator session settings.
type Session struct {
	Idle       JDuration `json:"session_idle"`
	Absolute   JDuration `json:"session_absolute"`
	RequireMFA bool      `json:"require_mfa"`
}

// Alerts holds settings for administrator alert e-mail.
type Alerts struct {
	From        string `json:"from"`          // sender of alert e-mail; empty = rhenium@<hostname>
	MaxPerHour  int    `json:"max_per_hour"`  // global cap on alert e-mail
	ExpiryWarnD int    `json:"tls_warn_days"` // certificate expiry warning
}

// DefaultRuntime returns built-in runtime defaults.
func DefaultRuntime() Runtime {
	return Runtime{
		Queue: Queue{
			TTL: JD(48 * time.Hour), BackoffInitial: JD(time.Minute), BackoffFactor: 2, BackoffMax: JD(time.Hour),
			Jitter: 0.2, DLQRetention: JD(14 * 24 * time.Hour), Workers: 16,
			SaturationDepth: 10000, SaturationOldest: JD(30 * time.Minute), SpoolFreePercent: 10,
		},
		Protection: Protection{
			MaxMessageBytes: 25 << 20, MaxRecipients: 100, PerMinute: 60, PerHour: 600, PerDay: 5000,
			DupWindow: JD(10 * time.Minute), DupThreshold: 5, DupAction: "suppress",
			BreakerAction: "quarantine", BreakerCooldown: JD(15 * time.Minute),
			TripRateMultiple: 3, TripDuplicates: 50, TripRejectRatio: 0.2, TripRejectMinimum: 20,
			HalfOpenPerMinute: 10, HalfOpenProbeWindow: JD(5 * time.Minute),
		},
		Retention: Retention{DeliveryLog: JD(30 * 24 * time.Hour), Sandbox: JD(7 * 24 * time.Hour),
			ProtectionEvents: JD(90 * 24 * time.Hour), Delivered: JD(7 * 24 * time.Hour)},
		Privacy: Privacy{LogSubjects: true, ReceivedHeader: "minimal"},
		Session: Session{Idle: JD(30 * time.Minute), Absolute: JD(12 * time.Hour), RequireMFA: true},
		Alerts:  Alerts{MaxPerHour: 20, ExpiryWarnD: 21},
	}
}

// Validate checks runtime settings.
func (r *Runtime) Validate() error {
	var errs []string
	add := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	q := r.Queue
	if q.TTL.D() < 10*time.Minute || q.TTL.D() > 30*24*time.Hour {
		add("queue.ttl must be between 10m and 30d")
	}
	if q.BackoffInitial.D() < 10*time.Second || q.BackoffMax.D() < q.BackoffInitial.D() || q.BackoffMax.D() > 24*time.Hour {
		add("queue backoff: initial >= 10s and initial <= max <= 24h")
	}
	if q.BackoffFactor < 1 || q.BackoffFactor > 10 || q.Jitter < 0 || q.Jitter > 0.5 {
		add("queue.backoff_factor must be 1-10 and queue.jitter 0-0.5")
	}
	if q.Workers < 1 || q.Workers > 256 {
		add("queue.workers must be 1-256")
	}
	if q.SaturationDepth < 1 || q.SpoolFreePercent < 1 || q.SpoolFreePercent > 50 {
		add("queue saturation thresholds are out of range")
	}
	p := r.Protection
	if p.MaxMessageBytes < 1024 || p.MaxRecipients < 1 || p.MaxRecipients > 1000 {
		add("protection: max_message_bytes >= 1024 and max_recipients 1-1000")
	}
	if p.PerMinute < 0 || p.PerHour < 0 || p.PerDay < 0 {
		add("protection: rate limits must not be negative")
	}
	if p.DupWindow.D() < time.Minute || p.DupThreshold < 1 {
		add("protection: dup_window >= 1m and dup_threshold >= 1")
	}
	if !oneOf(p.DupAction, "suppress", "defer", "reject") || !oneOf(p.BreakerAction, "quarantine", "defer", "reject") {
		add("protection: invalid dup_action or breaker_action")
	}
	if p.BreakerCooldown.D() < time.Minute || p.TripRateMultiple < 1 || p.TripDuplicates < 1 ||
		p.TripRejectRatio <= 0 || p.TripRejectRatio > 1 || p.TripRejectMinimum < 1 || p.HalfOpenPerMinute < 1 {
		add("protection: circuit-breaker thresholds are out of range")
	}
	if r.Retention.DeliveryLog.D() < 24*time.Hour || r.Retention.Sandbox.D() < time.Hour || r.Retention.ProtectionEvents.D() < 24*time.Hour {
		add("retention periods are too short (delivery log >= 1d, sandbox >= 1h, protection events >= 1d)")
	}
	if !oneOf(r.Privacy.ReceivedHeader, "full", "minimal", "none") {
		add("privacy.received_header must be full, minimal or none")
	}
	if r.Session.Idle.D() < 5*time.Minute || r.Session.Absolute.D() < r.Session.Idle.D() || r.Session.Absolute.D() > 7*24*time.Hour {
		add("security: session_idle >= 5m and session_idle <= session_absolute <= 7d")
	}
	if r.Alerts.From != "" {
		if _, err := mailfmt.ParseAddress(r.Alerts.From); err != nil {
			add("alerts.from must be an e-mail address")
		}
	}
	if r.Alerts.MaxPerHour < 1 || r.Alerts.ExpiryWarnD < 1 {
		add("alerts: max_per_hour and tls_warn_days must be positive")
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func oneOf(s string, opts ...string) bool {
	for _, o := range opts {
		if s == o {
			return true
		}
	}
	return false
}

// JDuration is a duration encoded in JSON as a string ("15m", "48h", "14d").
type JDuration time.Duration

// JD converts a time.Duration.
func JD(d time.Duration) JDuration { return JDuration(d) }

// D returns the time.Duration.
func (d JDuration) D() time.Duration { return time.Duration(d) }

// String formats whole days as "Nd".
func (d JDuration) String() string {
	t := time.Duration(d)
	if t > 0 && t%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", t/(24*time.Hour))
	}
	s := t.String()
	if strings.HasSuffix(s, "m0s") {
		s = s[:len(s)-2]
	}
	if strings.HasSuffix(s, "h0m") {
		s = s[:len(s)-2]
	}
	return s
}

// MarshalJSON implements json.Marshaler.
func (d JDuration) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

// UnmarshalJSON implements json.Unmarshaler.
func (d *JDuration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New("durations are strings such as \"15m\", \"48h\" or \"14d\"")
	}
	v, err := ParseDuration(s)
	*d = JDuration(v)
	return err
}
