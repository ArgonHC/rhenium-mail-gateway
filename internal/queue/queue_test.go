package queue

import (
	"testing"
	"time"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/config"
)

func TestBackoff(t *testing.T) {
	q := config.DefaultRuntime().Queue // 1m initial, x2, max 1h, jitter 0.2
	for n, want := range map[int64]time.Duration{1: time.Minute, 2: 2 * time.Minute, 4: 8 * time.Minute, 7: time.Hour, 12: time.Hour} {
		if got := Backoff(q, n, 0.5); got != want {
			t.Errorf("attempt %d: %v, want %v", n, got, want)
		}
	}
	if lo, hi := Backoff(q, 1, 0), Backoff(q, 1, 1); lo != 48*time.Second || hi != 72*time.Second {
		t.Fatalf("jitter bounds %v %v", lo, hi)
	}
}
