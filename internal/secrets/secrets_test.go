package secrets

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/store"
	"github.com/ArgonHC/rhenium-mail-gateway/internal/vault"
)

func newVault(t *testing.T) *vault.Vault {
	enc, _ := vault.Generate()
	k, _ := vault.Parse(enc)
	v, err := vault.New(k)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestBox(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.Migrate(ctx)
	v1 := newVault(t)
	b := New(db, v1)
	if err := b.CheckCanary(ctx); err != nil {
		t.Fatal(err)
	}
	if err := b.CheckCanary(ctx); err != nil {
		t.Fatal(err)
	}
	id, err := b.Put(ctx, db.W, "upstream.password", []byte("relay-pass"))
	if err != nil {
		t.Fatal(err)
	}
	k1, _ := b.DataKey(ctx, "audit.mac_key")
	k2, _ := b.DataKey(ctx, "audit.mac_key")
	if len(k1) != 32 || !bytes.Equal(k1, k2) {
		t.Fatal("data key not stable")
	}
	if err := New(db, newVault(t)).CheckCanary(ctx); err == nil {
		t.Fatal("wrong key accepted")
	}
	v2 := newVault(t)
	n, err := Rotate(ctx, db, v1, v2)
	if err != nil || n != 3 {
		t.Fatalf("rotate: %d %v", n, err)
	}
	b2 := New(db, v2)
	if err := b2.CheckCanary(ctx); err != nil {
		t.Fatal(err)
	}
	pt, err := b2.Get(ctx, id)
	if err != nil || string(pt) != "relay-pass" {
		t.Fatalf("after rotation: %q %v", pt, err)
	}
	k3, _ := b2.DataKey(ctx, "audit.mac_key")
	if !bytes.Equal(k1, k3) {
		t.Fatal("data key changed by rotation")
	}
}
