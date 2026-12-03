// Package secrets stores sealed values in the database using the vault.
package secrets

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/ulid"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/vault"
)

// Box seals and opens secrets.
type Box struct {
	db *store.DB
	v  *vault.Vault
}

// New returns a Box.
func New(db *store.DB, v *vault.Vault) *Box { return &Box{db: db, v: v} }

// KeyID returns the master key fingerprint.
func (b *Box) KeyID() string { return b.v.KeyID() }

// Put seals plaintext as a new secret and returns its id.
func (b *Box) Put(ctx context.Context, q store.Execer, purpose string, plaintext []byte) (string, error) {
	id := ulid.New()
	nonce, ct, err := b.v.Seal(id, purpose, plaintext)
	if err != nil {
		return "", err
	}
	return id, b.db.PutSecret(ctx, q, &store.Secret{ID: id, Purpose: purpose, KeyID: b.v.KeyID(), Nonce: nonce, Ciphertext: ct, CreatedAt: store.Now()})
}

// Replace re-seals an existing secret with new plaintext.
func (b *Box) Replace(ctx context.Context, q store.Execer, id, purpose string, plaintext []byte) error {
	nonce, ct, err := b.v.Seal(id, purpose, plaintext)
	if err != nil {
		return err
	}
	now := store.Now()
	return b.db.PutSecret(ctx, q, &store.Secret{ID: id, Purpose: purpose, KeyID: b.v.KeyID(), Nonce: nonce, Ciphertext: ct, CreatedAt: now, RotatedAt: &now})
}

// Get opens a secret.
func (b *Box) Get(ctx context.Context, id string) ([]byte, error) {
	s, err := b.db.Secret(ctx, b.db.R, id)
	if err != nil {
		return nil, err
	}
	return b.v.Open(s.ID, s.Purpose, s.Nonce, s.Ciphertext)
}

const canaryText = "rhenium vault canary"

// CheckCanary verifies that the master key opens the database's secrets,
// creating the canary on first start.
func (b *Box) CheckCanary(ctx context.Context) error {
	ss, err := b.db.SecretsByPurpose(ctx, "vault.canary")
	if err != nil {
		return err
	}
	if len(ss) == 0 {
		_, err := b.Put(ctx, b.db.W, "vault.canary", []byte(canaryText))
		return err
	}
	pt, err := b.v.Open(ss[0].ID, ss[0].Purpose, ss[0].Nonce, ss[0].Ciphertext)
	if err != nil || string(pt) != canaryText {
		return fmt.Errorf("the master key does not match this database (key %s, database sealed with key %s); restore the matching master.key", b.v.KeyID(), ss[0].KeyID)
	}
	return nil
}

// DataKey returns a random 256-bit data key for purpose (audit.mac_key,
// recovery.hmac_key), creating it on first use. The secret id is kept in
// the settings table.
func (b *Box) DataKey(ctx context.Context, purpose string) ([]byte, error) {
	var ref struct {
		ID string `json:"secret_id"`
	}
	ok, err := b.db.Setting(ctx, "datakey."+purpose, &ref)
	if err != nil {
		return nil, err
	}
	if ok {
		return b.Get(ctx, ref.ID)
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	err = b.db.Tx(ctx, func(tx store.Tx) error {
		id, err := b.Put(ctx, tx, purpose, k)
		if err != nil {
			return err
		}
		ref.ID = id
		return b.db.PutSetting(ctx, tx, "datakey."+purpose, ref, nil)
	})
	return k, err
}

// Rotate re-seals every secret with next in one transaction.
func Rotate(ctx context.Context, db *store.DB, cur, next *vault.Vault) (int, error) {
	if cur.KeyID() == next.KeyID() {
		return 0, errors.New("the new key equals the current key")
	}
	n := 0
	err := db.Tx(ctx, func(tx store.Tx) error {
		all, err := db.AllSecrets(ctx, tx)
		if err != nil {
			return err
		}
		now := store.Now()
		for _, s := range all {
			pt, err := cur.Open(s.ID, s.Purpose, s.Nonce, s.Ciphertext)
			if err != nil {
				return fmt.Errorf("secret %s (%s): %w", s.ID, s.Purpose, err)
			}
			nonce, ct, err := next.Seal(s.ID, s.Purpose, pt)
			if err != nil {
				return err
			}
			s.Nonce, s.Ciphertext, s.KeyID, s.RotatedAt = nonce, ct, next.KeyID(), &now
			if err := db.PutSecret(ctx, tx, &s); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
}
