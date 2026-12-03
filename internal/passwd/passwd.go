// Package passwd hashes and verifies passwords and SMTP client credentials
// with Argon2id (RFC 9106) in PHC string format.
//
// Verification is concurrency-bounded so that authentication floods cannot
// exhaust memory, and successful verifications of SMTP credentials can be
// cached briefly (as an HMAC of the presented secret under a per-process
// random key) so that busy appliances do not pay the full cost on every
// connection.
package passwd

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/xcrypto/argon2"
)

// Params are Argon2id cost parameters.
type Params struct {
	Memory  uint32 // KiB
	Time    uint32
	Threads uint8
	SaltLen int
	KeyLen  uint32
}

// Default is the second recommended option of RFC 9106 §4:
// m = 64 MiB, t = 3, p = 4, 128-bit salt, 256-bit tag.
var Default = Params{Memory: 64 * 1024, Time: 3, Threads: 4, SaltLen: 16, KeyLen: 32}

var b64 = base64.RawStdEncoding

// ErrFormat is returned for hashes that are not Argon2id PHC strings.
var ErrFormat = errors.New("passwd: unsupported hash format")

// Hasher hashes and verifies with bounded concurrency.
type Hasher struct {
	p     Params
	sem   chan struct{}
	ckey  []byte
	mu    sync.Mutex
	cache map[string]cacheEntry
	ttl   time.Duration
	now   func() time.Time
}

type cacheEntry struct {
	mac     []byte
	expires time.Time
}

// New returns a Hasher allowing at most concurrency simultaneous Argon2id
// computations (each needs p.Memory KiB of RAM).
func New(p Params, concurrency int) *Hasher {
	if concurrency < 1 {
		concurrency = 1
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return &Hasher{p: p, sem: make(chan struct{}, concurrency), ckey: k,
		cache: map[string]cacheEntry{}, ttl: 10 * time.Minute, now: time.Now}
}

// Params returns the hasher's cost parameters.
func (h *Hasher) Params() Params { return h.p }

func (h *Hasher) derive(pw, salt []byte, p Params) []byte {
	h.sem <- struct{}{}
	defer func() { <-h.sem }()
	return argon2.IDKey(pw, salt, p.Time, p.Memory, p.Threads, p.KeyLen)
}

// Hash returns the PHC encoding of a fresh Argon2id hash of pw.
func (h *Hasher) Hash(pw string) (string, error) {
	salt := make([]byte, h.p.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := h.derive([]byte(pw), salt, h.p)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version,
		h.p.Memory, h.p.Time, h.p.Threads, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

func decode(encoded string) (Params, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" {
		return Params{}, nil, nil, ErrFormat
	}
	var p Params
	for _, kv := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		n, err := strconv.ParseUint(v, 10, 32)
		if !ok || err != nil {
			return Params{}, nil, nil, ErrFormat
		}
		switch k {
		case "m":
			p.Memory = uint32(n)
		case "t":
			p.Time = uint32(n)
		case "p":
			if n > 255 {
				return Params{}, nil, nil, ErrFormat
			}
			p.Threads = uint8(n)
		default:
			return Params{}, nil, nil, ErrFormat
		}
	}
	// Refuse absurd parameters from a tampered database (memory exhaustion).
	if p.Memory < 8 || p.Memory > 1<<21 || p.Time < 1 || p.Time > 64 || p.Threads < 1 {
		return Params{}, nil, nil, ErrFormat
	}
	salt, err1 := b64.DecodeString(parts[4])
	key, err2 := b64.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(salt) < 8 || len(key) < 16 || len(key) > 64 {
		return Params{}, nil, nil, ErrFormat
	}
	p.SaltLen, p.KeyLen = len(salt), uint32(len(key))
	return p, salt, key, nil
}

// Verify reports whether pw matches encoded. needsRehash is true when the
// stored parameters are weaker than the hasher's current parameters.
func (h *Hasher) Verify(encoded, pw string) (ok, needsRehash bool, err error) {
	p, salt, want, err := decode(encoded)
	if err != nil {
		return false, false, err
	}
	got := h.derive([]byte(pw), salt, p)
	ok = subtle.ConstantTimeCompare(got, want) == 1
	needsRehash = p.Memory < h.p.Memory || p.Time < h.p.Time || p.Threads < h.p.Threads
	return ok, needsRehash, nil
}

// VerifyCached is Verify with a short-lived cache of successful
// verifications, keyed by cacheID and the stored hash (so rotating a
// credential invalidates the entry immediately).
func (h *Hasher) VerifyCached(cacheID, encoded, pw string) bool {
	mac := hmac.New(sha256.New, h.ckey)
	mac.Write([]byte(pw))
	sum := mac.Sum(nil)
	key := cacheID + "\x00" + encoded
	now := h.now()
	h.mu.Lock()
	e, hit := h.cache[key]
	h.mu.Unlock()
	if hit && now.Before(e.expires) && hmac.Equal(e.mac, sum) {
		return true
	}
	ok, _, err := h.Verify(encoded, pw)
	if err != nil || !ok {
		return false
	}
	h.mu.Lock()
	if len(h.cache) > 10000 {
		for k, v := range h.cache {
			if now.After(v.expires) {
				delete(h.cache, k)
			}
		}
	}
	h.cache[key] = cacheEntry{mac: sum, expires: now.Add(h.ttl)}
	h.mu.Unlock()
	return true
}

// Forget drops cached verifications for cacheID.
func (h *Hasher) Forget(cacheID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for k := range h.cache {
		if strings.HasPrefix(k, cacheID+"\x00") {
			delete(h.cache, k)
		}
	}
}

var dummyHash = "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// Dummy performs a verification against a fixed hash, so that a request
// for an unknown account takes as long as one for a known account.
func (h *Hasher) Dummy(pw string) { h.Verify(dummyHash, pw) }

const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// Generate returns a random credential of n characters from a 62-symbol
// alphabet (32 characters carry about 190 bits).
func Generate(n int) string {
	var sb strings.Builder
	max := big.NewInt(int64(len(alphabet)))
	for i := 0; i < n; i++ {
		v, err := rand.Int(rand.Reader, max)
		if err != nil {
			panic(err)
		}
		sb.WriteByte(alphabet[v.Int64()])
	}
	return sb.String()
}

// MinAdminLength is the minimum length of administrator passwords.
const MinAdminLength = 15

// MinClientLength is the minimum length of custom SMTP client passwords.
const MinClientLength = 16

// CheckPolicy validates a password: length limits, no username, no
// trivially repetitive or sequential strings, not a common password.
func CheckPolicy(pw, username string, minLen int) error {
	n := utf8.RuneCountInString(pw)
	if n < minLen {
		return fmt.Errorf("use at least %d characters", minLen)
	}
	if n > 256 {
		return errors.New("use at most 256 characters")
	}
	lower := strings.ToLower(pw)
	if u := strings.ToLower(strings.TrimSpace(username)); len(u) >= 3 && strings.Contains(lower, u) {
		return errors.New("the password must not contain the user name")
	}
	distinct := map[rune]bool{}
	for _, r := range lower {
		distinct[r] = true
	}
	if len(distinct) < 5 {
		return errors.New("the password repeats too few different characters")
	}
	if isSequence(lower) {
		return errors.New("the password is a keyboard or alphabet sequence")
	}
	if common[lower] || common[strings.TrimRight(lower, "0123456789!.")] {
		return errors.New("this password is too common")
	}
	for _, w := range commonParts {
		if strings.Repeat(w, 1+n/len(w))[:n] == lower {
			return errors.New("this password is too common")
		}
	}
	return nil
}

func isSequence(s string) bool {
	for _, seq := range []string{"abcdefghijklmnopqrstuvwxyz", "0123456789012345678901234567890", "qwertyuiopasdfghjklzxcvbnm", "qwertzuiopasdfghjklyxcvbnm", "1qaz2wsx3edc4rfv5tgb6yhn"} {
		if strings.Contains(seq, s) || strings.Contains(reverse(seq), s) {
			return true
		}
	}
	return false
}

func reverse(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

// Words that are often repeated to reach a length requirement.
var commonParts = []string{"password", "passwort", "qwerty", "admin", "letmein", "welcome", "secret", "changeme", "rhenium", "123456", "abc123"}

var common = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`
passwordpassword password1234567 password12345678 password123456789 1234567890123456
123456789012345 qwertyuiopasdfgh qwertyuiop123456 iloveyouiloveyou welcome12345678
welcometothejungle letmeinletmein administrator1 administrator123 changemechangeme
correcthorsebatterystaple trustno1trustno1 monkeymonkeymonkey dragondragondragon
superman123456789 baseball12345678 football12345678 starwarsstarwars mastermaster123
summer2024summer winter2024winter spring2025spring autumn2025autumn sommer2024sommer
passwort12345678 hallo123456789 geheim123456789 sonnenschein123 fussball12345678
changemenow12345 defaultpassword defaultpassword1 temporarypassword temppassword123
mailserver12345 smtprelay123456 postmaster12345 mailrelay123456 exchange12345678`) {
		m[w] = true
	}
	return m
}()
