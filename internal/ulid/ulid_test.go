package ulid

import (
	"testing"
	"time"
)

func TestULID(t *testing.T) {
	ts := time.Date(2026, 12, 1, 21, 36, 0, 0, time.UTC)
	a, b := At(ts), At(ts)
	if len(a) != 26 || !Valid(a) || a >= b {
		t.Fatalf("ids %s %s", a, b)
	}
	if !Time(a).Equal(ts) {
		t.Fatalf("time %v", Time(a))
	}
	if New() <= a {
		t.Fatal("not sortable")
	}
	if Valid("not-a-ulid") || Valid("80000000000000000000000000") {
		t.Fatal("invalid accepted")
	}
}
