// Package vault seals secrets at rest with AES-256-GCM under a key-encryption
// key derived from the installation's master key.
//
// The master key is 32 random bytes stored as one line
// "rhenium-master-key:v1:<base64url>" in /etc/rhenium/master.key (mode 0600)
// or delivered by systemd as a credential. Subkeys are derived with
// HKDF-SHA256 using distinct info labels. Every sealed value is bound to its
// owner through the additional authenticated data "rhenium/v1/secret/<id>/<purpose>",
// so ciphertexts cannot be moved between rows.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	keyPrefix = "rhenium-master-key:v1:"
	// KeySize is the master key length in bytes.
	KeySize = 32
)

var (
	// ErrDecrypt is returned when a ciphertext does not authenticate (wrong
	// key, tampered data or a ciphertext belonging to another row).
	ErrDecrypt = errors.New("vault: ciphertext does not authenticate")
)

// Vault seals and opens secrets.
type Vault struct {
	aead  cipher.AEAD
	keyID string
}

// Generate returns a new random master key in its file encoding.
func Generate() (string, error) {
	k := make([]byte, KeySize)
	if _, err := rand.Read(k); err != nil {
		return "", err
	}
	return keyPrefix + base64.RawURLEncoding.EncodeToString(k) + "\n", nil
}

// WriteNewKeyFile creates path with a fresh master key (mode 0600). It never
// overwrites an existing file.
func WriteNewKeyFile(path string) error {
	enc, err := Generate()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(enc); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Parse decodes the file encoding of a master key.
func Parse(data string) ([]byte, error) {
	s := strings.TrimSpace(data)
	if !strings.HasPrefix(s, keyPrefix) {
		return nil, errors.New("vault: master key file has an unknown format (expected rhenium-master-key:v1:...)")
	}
	k, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, keyPrefix))
	if err != nil || len(k) != KeySize {
		return nil, errors.New("vault: master key is corrupt (expected 32 bytes, base64url)")
	}
	return k, nil
}

// LoadOptions controls key file permission checks.
type LoadOptions struct {
	// CheckPermissions rejects files readable by group or others and files
	// not owned by the current user. Disabled for systemd credentials, whose
	// directory systemd protects itself.
	CheckPermissions bool
}

// LoadKey reads a master key. If the environment variable
// CREDENTIALS_DIRECTORY is set and contains "master.key", that file is used
// instead of path (systemd LoadCredential=).
func LoadKey(path string, opt LoadOptions) ([]byte, string, error) {
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" {
		cred := filepath.Join(dir, "master.key")
		if _, err := os.Stat(cred); err == nil {
			path = cred
			opt.CheckPermissions = false
		}
	}
	fi, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, path, fmt.Errorf("vault: master key %s not found (create it with 'rhenium keygen --out %s')", path, path)
		}
		return nil, path, err
	}
	if !fi.Mode().IsRegular() {
		return nil, path, fmt.Errorf("vault: %s is not a regular file", path)
	}
	if opt.CheckPermissions {
		if fi.Mode().Perm()&0o077 != 0 {
			return nil, path, fmt.Errorf("vault: %s has mode %04o; it must not be accessible by group or others (chmod 0600)", path, fi.Mode().Perm())
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
			return nil, path, fmt.Errorf("vault: %s is owned by uid %d, expected the service user (uid %d)", path, st.Uid, os.Geteuid())
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, path, err
	}
	k, err := Parse(string(b))
	return k, path, err
}

// New derives the key-encryption key from a master key.
func New(master []byte) (*Vault, error) {
	if len(master) != KeySize {
		return nil, errors.New("vault: master key must be 32 bytes")
	}
	kek, err := hkdf.Key(sha256.New, master, nil, "rhenium/v1/kek", 32)
	if err != nil {
		return nil, err
	}
	id, err := hkdf.Key(sha256.New, master, nil, "rhenium/v1/key-id", 8)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Vault{aead: aead, keyID: hex.EncodeToString(id)}, nil
}

// KeyID is a short fingerprint of the master key (16 hex characters).
func (v *Vault) KeyID() string { return v.keyID }

// AAD returns the additional authenticated data binding a secret to its row.
func AAD(id, purpose string) []byte {
	return []byte("rhenium/v1/secret/" + id + "/" + purpose)
}

// Seal encrypts plaintext for the secret (id, purpose).
func (v *Vault) Seal(id, purpose string, plaintext []byte) (nonce, ciphertext []byte, err error) {
	nonce = make([]byte, v.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return nonce, v.aead.Seal(nil, nonce, plaintext, AAD(id, purpose)), nil
}

// Open decrypts a sealed secret.
func (v *Vault) Open(id, purpose string, nonce, ciphertext []byte) ([]byte, error) {
	if len(nonce) != v.aead.NonceSize() {
		return nil, ErrDecrypt
	}
	pt, err := v.aead.Open(nil, nonce, ciphertext, AAD(id, purpose))
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}
