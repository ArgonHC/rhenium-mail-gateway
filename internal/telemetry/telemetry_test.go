package telemetry

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExposition(t *testing.T) {
	m := NewMetrics()
	m.Accepted.Inc(`Storage "Array"`)
	m.Accepted.Add(2, `Storage "Array"`)
	m.DeliveryDuration.Observe(0.3, "Primary relay")
	m.Reg.Collect(func(w io.Writer) {
		Family(w, "rhenium_queue_messages", "gauge", "Queue depth.", map[string]float64{Labels("state", "queued"): 4})
	})
	var b bytes.Buffer
	m.Reg.WriteText(&b)
	out := b.String()
	for _, want := range []string{
		"# TYPE rhenium_messages_accepted_total counter",
		`rhenium_messages_accepted_total{client="Storage \"Array\""} 3`,
		`rhenium_delivery_duration_seconds_bucket{upstream="Primary relay",le="0.5"} 1`,
		`rhenium_delivery_duration_seconds_bucket{upstream="Primary relay",le="0.25"} 0`,
		`rhenium_delivery_duration_seconds_count{upstream="Primary relay"} 1`,
		"go_goroutines ",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestRotatingFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "rhenium.log")
	r, err := OpenRotating(p, 100, 2)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		r.Write([]byte(strings.Repeat("x", 40) + "\n"))
	}
	r.Close()
	for _, f := range []string{p, p + ".1", p + ".2"} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("%s missing", f)
		}
	}
	if _, err := os.Stat(p + ".3"); err == nil {
		t.Error("kept too many files")
	}
	if Sanitize("a\r\nb\x00") != "a??b?" {
		t.Fatal("sanitize")
	}
}
