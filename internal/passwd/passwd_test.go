package passwd

import (
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var fast = Params{Memory: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}

func TestHashVerify(t *testing.T) {
	h := New(fast, 2)
	enc, err := h.Hash("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "$argon2id$v=19$m=64,t=1,p=1$") {
		t.Fatalf("encoding %q", enc)
	}
	if ok, rehash, err := h.Verify(enc, "correct horse battery staple"); !ok || rehash || err != nil {
		t.Fatalf("verify: %v %v %v", ok, rehash, err)
	}
	if ok, _, _ := h.Verify(enc, "wrong"); ok {
		t.Fatal("wrong password accepted")
	}
	stronger := New(Params{Memory: 128, Time: 2, Threads: 1, SaltLen: 16, KeyLen: 32}, 1)
	if _, rehash, _ := stronger.Verify(enc, "correct horse battery staple"); !rehash {
		t.Fatal("expected rehash for weaker parameters")
	}
	for _, bad := range []string{"", "$pbkdf2$x", "$argon2id$v=19$m=999999999,t=1,p=1$AAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA", "$argon2i$v=19$m=64,t=1,p=1$AAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA"} {
		if _, _, err := h.Verify(bad, "x"); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

// Known answer computed with an independent Argon2id implementation
// (Python cryptography, OpenSSL backend) for the PHC string below.
func TestKnownAnswer(t *testing.T) {
	h := New(fast, 1)
	const enc = "$argon2id$v=19$m=64,t=1,p=1$c29tZXNhbHRzb21lc2FsdA$M8IogCTsuC0/CxWdpovyU507We3YCBqrQpVZJrL2PaM"
	if ok, _, err := h.Verify(enc, "rhenium"); err != nil || !ok {
		t.Fatalf("known answer failed: %v %v", ok, err)
	}
}

func TestVerifyCached(t *testing.T) {
	h := New(fast, 1)
	enc, _ := h.Hash("client-secret-0123456789")
	var now atomic.Int64
	now.Store(time.Now().UnixNano())
	h.now = func() time.Time { return time.Unix(0, now.Load()) }
	if !h.VerifyCached("c1", enc, "client-secret-0123456789") {
		t.Fatal("first verify failed")
	}
	if len(h.cache) != 1 {
		t.Fatal("not cached")
	}
	if h.VerifyCached("c1", enc, "other") {
		t.Fatal("cache accepted a different secret")
	}
	if !h.VerifyCached("c1", enc, "client-secret-0123456789") {
		t.Fatal("cached verify failed")
	}
	h.Forget("c1")
	if len(h.cache) != 0 {
		t.Fatal("forget did not clear")
	}
}

func TestPolicy(t *testing.T) {
	for pw, ok := range map[string]bool{
		"short":                          false,
		"aaaaaaaaaaaaaaaaaaaa":           false,
		"abcdefghijklmnopq":              false,
		"passwordpassword":               false,
		"passwordpasswordpa":             false,
		"jdoe-is-the-best-admin":         false,
		"Graphite-Harbor-47-Lantern":     true,
		"correct horse battery staple 9": true,
	} {
		if err := CheckPolicy(pw, "jdoe", MinAdminLength); (err == nil) != ok {
			t.Errorf("%q: got %v, want ok=%v", pw, err, ok)
		}
	}
	if g := Generate(32); len(g) != 32 || CheckPolicy(g, "", MinClientLength) != nil {
		t.Fatalf("generated credential %q fails policy", g)
	}
}

func TestIndependentVectors(t *testing.T) {
	// Outputs from Python cryptography's Argon2id for multi-lane parameters.
	for _, c := range []struct {
		pw, salt string
		t, m     uint32
		p        uint8
		want     string
	}{
		{"correct horse", "0123456789abcdef", 3, 256, 4, "51211ec791a404f8bc89576f7326f09ac81c0651ff478db0bd7ce51ddfb7201d"},
		{"äöü-unicode", "saltsaltsaltsalt", 2, 1024, 2, "25953a4987ba1ee4bc58a7926a6d8da061d4123fc73b838f34f24867f939830e"},
	} {
		h := New(Params{Memory: c.m, Time: c.t, Threads: c.p, SaltLen: 16, KeyLen: 32}, 1)
		got := h.derive([]byte(c.pw), []byte(c.salt), h.p)
		if hexs := fmt.Sprintf("%x", got); hexs != c.want {
			t.Errorf("%q: got %s want %s", c.pw, hexs, c.want)
		}
	}
}
