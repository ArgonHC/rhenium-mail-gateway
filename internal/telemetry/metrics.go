// Package telemetry provides structured logging, Prometheus metrics in the
// text exposition format, per-minute statistics and the asynchronous
// delivery-log writer.
package telemetry

import (
	"fmt"
	"io"
	"math"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Registry holds metric families.
type Registry struct {
	mu       sync.Mutex
	families map[string]*family
	funcs    []func(w io.Writer)
	start    time.Time
}

type family struct {
	name, help, typ string
	labels          []string
	buckets         []float64
	series          map[string]*series
}

type series struct {
	values []string
	value  float64
	counts []uint64
	sum    float64
	count  uint64
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{families: map[string]*family{}, start: time.Now()}
}

// Vec is a metric family handle.
type Vec struct {
	r *Registry
	f *family
}

func (r *Registry) add(name, help, typ string, buckets []float64, labels []string) *Vec {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.families[name]
	if !ok {
		f = &family{name: name, help: help, typ: typ, labels: labels, buckets: buckets, series: map[string]*series{}}
		r.families[name] = f
	}
	return &Vec{r: r, f: f}
}

// Counter registers a counter.
func (r *Registry) Counter(name, help string, labels ...string) *Vec {
	return r.add(name, help, "counter", nil, labels)
}

// Gauge registers a gauge.
func (r *Registry) Gauge(name, help string, labels ...string) *Vec {
	return r.add(name, help, "gauge", nil, labels)
}

// Histogram registers a histogram.
func (r *Registry) Histogram(name, help string, buckets []float64, labels ...string) *Vec {
	return r.add(name, help, "histogram", buckets, labels)
}

// Collect registers a function that writes computed families at scrape time.
func (r *Registry) Collect(fn func(w io.Writer)) {
	r.mu.Lock()
	r.funcs = append(r.funcs, fn)
	r.mu.Unlock()
}

func (v *Vec) get(lv []string) *series {
	key := strings.Join(lv, "\xff")
	s := v.f.series[key]
	if s == nil {
		s = &series{values: append([]string(nil), lv...)}
		if v.f.typ == "histogram" {
			s.counts = make([]uint64, len(v.f.buckets))
		}
		v.f.series[key] = s
	}
	return s
}

// Add adds d.
func (v *Vec) Add(d float64, lv ...string) {
	v.r.mu.Lock()
	v.get(lv).value += d
	v.r.mu.Unlock()
}

// Inc adds 1.
func (v *Vec) Inc(lv ...string) { v.Add(1, lv...) }

// Set sets a gauge.
func (v *Vec) Set(x float64, lv ...string) {
	v.r.mu.Lock()
	v.get(lv).value = x
	v.r.mu.Unlock()
}

// Reset removes all series (gauges rebuilt from state).
func (v *Vec) Reset() {
	v.r.mu.Lock()
	v.f.series = map[string]*series{}
	v.r.mu.Unlock()
}

// Observe records a histogram observation.
func (v *Vec) Observe(x float64, lv ...string) {
	v.r.mu.Lock()
	s := v.get(lv)
	for i, b := range v.f.buckets {
		if x <= b {
			s.counts[i]++
		}
	}
	s.sum += x
	s.count++
	v.r.mu.Unlock()
}

// Value returns the current value (tests, dashboards).
func (v *Vec) Value(lv ...string) float64 {
	v.r.mu.Lock()
	defer v.r.mu.Unlock()
	if s, ok := v.f.series[strings.Join(lv, "\xff")]; ok {
		return s.value
	}
	return 0
}

// Escape escapes a label value.
func Escape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}

func labelString(names, values []string, extra ...string) string {
	var parts []string
	for i, n := range names {
		parts = append(parts, n+`="`+Escape(values[i])+`"`)
	}
	for i := 0; i+1 < len(extra); i += 2 {
		parts = append(parts, extra[i]+`="`+extra[i+1]+`"`)
	}
	if len(parts) == 0 {
		return ""
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func num(f float64) string {
	if math.IsInf(f, 1) {
		return "+Inf"
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}

// WriteText writes all metrics in the Prometheus text format 0.0.4.
func (r *Registry) WriteText(w io.Writer) {
	r.mu.Lock()
	names := make([]string, 0, len(r.families))
	for n := range r.families {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		f := r.families[n]
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", f.name, f.help, f.name, f.typ)
		keys := make([]string, 0, len(f.series))
		for k := range f.series {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			s := f.series[k]
			if f.typ == "histogram" {
				for i, b := range f.buckets {
					fmt.Fprintf(w, "%s_bucket%s %d\n", f.name, labelString(f.labels, s.values, "le", num(b)), s.counts[i])
				}
				fmt.Fprintf(w, "%s_bucket%s %d\n", f.name, labelString(f.labels, s.values, "le", "+Inf"), s.count)
				fmt.Fprintf(w, "%s_sum%s %s\n", f.name, labelString(f.labels, s.values), num(s.sum))
				fmt.Fprintf(w, "%s_count%s %d\n", f.name, labelString(f.labels, s.values), s.count)
				continue
			}
			fmt.Fprintf(w, "%s%s %s\n", f.name, labelString(f.labels, s.values), num(s.value))
		}
	}
	funcs := append([]func(io.Writer){}, r.funcs...)
	r.mu.Unlock()
	for _, fn := range funcs {
		fn(w)
	}
	r.writeRuntime(w)
}

// Family writes one computed family (used by Collect functions).
func Family(w io.Writer, name, typ, help string, samples map[string]float64) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
	keys := make([]string, 0, len(samples))
	for k := range samples {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(w, "%s%s %s\n", name, k, num(samples[k]))
	}
}

func (r *Registry) writeRuntime(w io.Writer) {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	Family(w, "go_goroutines", "gauge", "Number of goroutines.", map[string]float64{"": float64(runtime.NumGoroutine())})
	Family(w, "go_memstats_heap_alloc_bytes", "gauge", "Heap bytes allocated and in use.", map[string]float64{"": float64(m.HeapAlloc)})
	Family(w, "go_memstats_sys_bytes", "gauge", "Bytes obtained from the system.", map[string]float64{"": float64(m.Sys)})
	Family(w, "go_gc_cycles_total", "counter", "Completed GC cycles.", map[string]float64{"": float64(m.NumGC)})
	Family(w, "process_start_time_seconds", "gauge", "Start time of the process since the Unix epoch in seconds.", map[string]float64{"": float64(r.start.Unix())})
	if b, err := os.ReadFile("/proc/self/statm"); err == nil {
		f := strings.Fields(string(b))
		if len(f) > 1 {
			pages, _ := strconv.ParseFloat(f[1], 64)
			Family(w, "process_resident_memory_bytes", "gauge", "Resident memory size in bytes.", map[string]float64{"": pages * float64(os.Getpagesize())})
		}
	}
	if es, err := os.ReadDir("/proc/self/fd"); err == nil {
		Family(w, "process_open_fds", "gauge", "Number of open file descriptors.", map[string]float64{"": float64(len(es))})
	}
}

// Labels builds a label string for Family samples: Labels("state", "queued").
func Labels(kv ...string) string {
	var parts []string
	for i := 0; i+1 < len(kv); i += 2 {
		parts = append(parts, kv[i]+`="`+Escape(kv[i+1])+`"`)
	}
	if len(parts) == 0 {
		return ""
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// Metrics is the set of Rhenium metrics.
type Metrics struct {
	Reg              *Registry
	Connections      *Vec
	Sessions         *Vec
	Auth             *Vec
	Plaintext        *Vec
	Accepted         *Vec
	Rejected         *Vec
	Suppressed       *Vec
	MessageSize      *Vec
	RateLimited      *Vec
	BreakerTrips     *Vec
	Deliveries       *Vec
	DeliveryDuration *Vec
	Failovers        *Vec
	DKIMSignatures   *Vec
	AlertsSent       *Vec
	AdminLogins      *Vec
	LogDropped       *Vec
}

// NewMetrics registers all metrics.
func NewMetrics() *Metrics {
	r := NewRegistry()
	return &Metrics{
		Reg:              r,
		Connections:      r.Counter("rhenium_smtp_connections_total", "Inbound SMTP connections by result.", "listener", "result"),
		Sessions:         r.Gauge("rhenium_smtp_sessions_active", "Open SMTP sessions.", "listener"),
		Auth:             r.Counter("rhenium_smtp_auth_total", "SMTP AUTH attempts by result.", "result"),
		Plaintext:        r.Counter("rhenium_smtp_plaintext_sessions_total", "Sessions accepted under a plaintext exception.", "client"),
		Accepted:         r.Counter("rhenium_messages_accepted_total", "Messages committed to the queue.", "client"),
		Rejected:         r.Counter("rhenium_messages_rejected_total", "Messages or sessions rejected during the SMTP transaction.", "client", "reason"),
		Suppressed:       r.Counter("rhenium_messages_suppressed_total", "Messages suppressed as duplicates.", "client"),
		MessageSize:      r.Histogram("rhenium_message_size_bytes", "Size of accepted messages.", []float64{4096, 16384, 65536, 262144, 1048576, 4194304, 16777216, 67108864}, "client"),
		RateLimited:      r.Counter("rhenium_rate_limited_total", "Rate-limit rejections by window.", "client", "window"),
		BreakerTrips:     r.Counter("rhenium_circuit_breaker_trips_total", "Circuit-breaker trips.", "client", "reason"),
		Deliveries:       r.Counter("rhenium_deliveries_total", "Per-recipient delivery outcomes.", "upstream", "result"),
		DeliveryDuration: r.Histogram("rhenium_delivery_duration_seconds", "Duration of upstream SMTP transactions.", []float64{0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60}, "upstream"),
		Failovers:        r.Counter("rhenium_upstream_failovers_total", "Failovers from one route target to the next.", "route", "from", "to"),
		DKIMSignatures:   r.Counter("rhenium_dkim_signatures_total", "DKIM signatures applied.", "domain", "algorithm"),
		AlertsSent:       r.Counter("rhenium_alerts_sent_total", "Alert notifications by channel and result.", "channel", "result"),
		AdminLogins:      r.Counter("rhenium_admin_logins_total", "Web UI login attempts by result.", "result"),
		LogDropped:       r.Counter("rhenium_delivery_log_dropped_total", "Delivery-log events dropped because the writer was saturated."),
	}
}
