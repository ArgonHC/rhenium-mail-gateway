package vault

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKeyFileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "master.key")
	if err := WriteNewKeyFile(p); err != nil {
		t.Fatal(err)
	}
	if err := WriteNewKeyFile(p); err == nil {
		t.Fatal("overwrote an existing key file")
	}
	k, _, err := LoadKey(p, LoadOptions{CheckPermissions: true})
	if err != nil || len(k) != KeySize {
		t.Fatalf("load: %v", err)
	}
	if err := os.Chmod(p, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadKey(p, LoadOptions{CheckPermissions: true}); err == nil || !strings.Contains(err.Error(), "0640") {
		t.Fatalf("expected permission error, got %v", err)
	}
	if _, err := Parse("garbage"); err == nil {
		t.Fatal("accepted garbage")
	}
}

func TestCredentialsDirectory(t *testing.T) {
	dir := t.TempDir()
	enc, _ := Generate()
	os.WriteFile(filepath.Join(dir, "master.key"), []byte(enc), 0o644) // systemd manages the directory
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	k, used, err := LoadKey("/nonexistent/master.key", LoadOptions{CheckPermissions: true})
	if err != nil || len(k) != KeySize || !strings.HasPrefix(used, dir) {
		t.Fatalf("credential not used: %v %s", err, used)
	}
}

func TestSealOpenBinding(t *testing.T) {
	k1, _ := Parse(mustGen(t))
	k2, _ := Parse(mustGen(t))
	v1, _ := New(k1)
	v2, _ := New(k2)
	if v1.KeyID() == v2.KeyID() || len(v1.KeyID()) != 16 {
		t.Fatalf("key ids %q %q", v1.KeyID(), v2.KeyID())
	}
	n, ct, err := v1.Seal("01ABC", "upstream.password", []byte("s3cret"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := v1.Open("01ABC", "upstream.password", n, ct)
	if err != nil || !bytes.Equal(pt, []byte("s3cret")) {
		t.Fatalf("open: %v", err)
	}
	for _, c := range []struct{ id, purpose string }{{"01ABD", "upstream.password"}, {"01ABC", "dkim.private_key"}} {
		if _, err := v1.Open(c.id, c.purpose, n, ct); err != ErrDecrypt {
			t.Fatalf("ciphertext moved to %v decrypted: %v", c, err)
		}
	}
	if _, err := v2.Open("01ABC", "upstream.password", n, ct); err != ErrDecrypt {
		t.Fatal("wrong key decrypted")
	}
	ct[0] ^= 1
	if _, err := v1.Open("01ABC", "upstream.password", n, ct); err != ErrDecrypt {
		t.Fatal("tampered ciphertext decrypted")
	}
}

func mustGen(t *testing.T) string {
	s, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	return s
}
