// Package ulid generates lexicographically sortable identifiers (ULID:
// 48-bit millisecond timestamp and 80 random bits, Crockford base32). They
// name queued messages, spool files, secrets and events.
package ulid

import (
	"crypto/rand"
	"sync"
	"time"
)

const enc = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

var (
	mu       sync.Mutex
	lastMS   uint64
	lastRand [10]byte
)

// New returns a new ULID. IDs created in the same millisecond are strictly
// increasing.
func New() string { return At(time.Now()) }

// At returns a ULID for the given time.
func At(t time.Time) string {
	ms := uint64(t.UnixMilli())
	mu.Lock()
	var r [10]byte
	if ms == lastMS {
		r = lastRand
		for i := 9; i >= 0; i-- { // increment
			r[i]++
			if r[i] != 0 {
				break
			}
		}
	} else {
		rand.Read(r[:])
	}
	lastMS, lastRand = ms, r
	mu.Unlock()
	var b [16]byte
	for i := 0; i < 6; i++ {
		b[i] = byte(ms >> (40 - 8*i))
	}
	copy(b[6:], r[:])
	return encode(b)
}

func encode(b [16]byte) string {
	var out [26]byte
	// 128 bits -> 26 base32 characters (first character carries 3 bits).
	var acc uint64
	bits := 2 // 130 - 128 padding bits at the top
	j := 0
	for _, x := range b {
		acc = acc<<8 | uint64(x)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out[j] = enc[(acc>>uint(bits))&31]
			j++
		}
	}
	return string(out[:])
}

// Time extracts the timestamp of a ULID (zero time if malformed).
func Time(id string) time.Time {
	if len(id) != 26 {
		return time.Time{}
	}
	var v uint64
	for i := 0; i < 10; i++ {
		c := id[i]
		d := -1
		for k := 0; k < 32; k++ {
			if enc[k] == c {
				d = k
				break
			}
		}
		if d < 0 {
			return time.Time{}
		}
		v = v<<5 | uint64(d)
	}
	return time.UnixMilli(int64(v)).UTC()
}

// Valid reports whether s looks like a ULID.
func Valid(s string) bool {
	if len(s) != 26 || s[0] > '7' {
		return false
	}
	for i := 0; i < len(s); i++ {
		ok := false
		for k := 0; k < 32; k++ {
			if enc[k] == s[i] {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}
