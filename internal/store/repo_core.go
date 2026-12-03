package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
)

// ---------------------------------------------------------------- instance

// Instance returns the installation row, creating it on first use.
func (db *DB) Instance(ctx context.Context) (Instance, error) {
	in, err := one[Instance](ctx, db.W, "SELECT "+selectList[Instance]("")+" FROM instance WHERE id = 1")
	if err == nil {
		return in, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return in, err
	}
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	in = Instance{ID: 1, InstanceID: h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], CreatedAt: Now()}
	if _, err := insert(ctx, db.W, "instance", &in); err != nil {
		return in, err
	}
	return in, nil
}

// CompleteSetup marks onboarding as finished.
func (db *DB) CompleteSetup(ctx context.Context, q Execer) error {
	_, err := exec(ctx, q, "UPDATE instance SET setup_completed_at = ? WHERE id = 1 AND setup_completed_at IS NULL", Now())
	return err
}

// ---------------------------------------------------------------- settings

// Setting loads a JSON setting into v. It returns false if the key is unset.
func (db *DB) Setting(ctx context.Context, key string, v any) (bool, error) {
	var raw string
	err := db.R.QueryRowContext(ctx, "SELECT value FROM settings WHERE key = ?", key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal([]byte(raw), v)
}

// PutSetting stores v as JSON.
func (db *DB) PutSetting(ctx context.Context, q Execer, key string, v any, by *int64) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = exec(ctx, q, `INSERT INTO settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
		key, string(b), Now(), by)
	return err
}

// DeleteSetting removes a setting.
func (db *DB) DeleteSetting(ctx context.Context, q Execer, key string) error {
	_, err := exec(ctx, q, "DELETE FROM settings WHERE key = ?", key)
	return err
}

// ---------------------------------------------------------------- secrets

// PutSecret inserts or replaces a sealed secret.
func (db *DB) PutSecret(ctx context.Context, q Execer, s *Secret) error {
	_, err := exec(ctx, q, `INSERT INTO secrets (id, purpose, key_id, nonce, ciphertext, created_at, rotated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET key_id = excluded.key_id, nonce = excluded.nonce, ciphertext = excluded.ciphertext, rotated_at = excluded.rotated_at`,
		s.ID, s.Purpose, s.KeyID, s.Nonce, s.Ciphertext, s.CreatedAt, s.RotatedAt)
	return err
}

// Secret loads a sealed secret.
func (db *DB) Secret(ctx context.Context, q Execer, id string) (Secret, error) {
	return one[Secret](ctx, q, "SELECT "+selectList[Secret]("")+" FROM secrets WHERE id = ?", id)
}

// SecretsByPurpose lists secrets of a purpose.
func (db *DB) SecretsByPurpose(ctx context.Context, purpose string) ([]Secret, error) {
	return all[Secret](ctx, db.R, "SELECT "+selectList[Secret]("")+" FROM secrets WHERE purpose = ? ORDER BY created_at", purpose)
}

// AllSecrets lists every secret (key rotation).
func (db *DB) AllSecrets(ctx context.Context, q Execer) ([]Secret, error) {
	return all[Secret](ctx, q, "SELECT "+selectList[Secret]("")+" FROM secrets ORDER BY id")
}

// DeleteSecret removes a secret. Referencing rows use ON DELETE SET NULL or
// RESTRICT as appropriate.
func (db *DB) DeleteSecret(ctx context.Context, q Execer, id string) error {
	_, err := exec(ctx, q, "DELETE FROM secrets WHERE id = ?", id)
	return err
}

// ---------------------------------------------------------------- update status

// UpdateStatus returns the release-check state.
func (db *DB) UpdateStatus(ctx context.Context) (UpdateStatus, error) {
	u, err := one[UpdateStatus](ctx, db.R, "SELECT "+selectList[UpdateStatus]("")+" FROM update_status WHERE id = 1")
	if errors.Is(err, ErrNotFound) {
		return UpdateStatus{ID: 1}, nil
	}
	return u, err
}

// PutUpdateStatus stores the release-check state.
func (db *DB) PutUpdateStatus(ctx context.Context, u UpdateStatus) error {
	u.ID = 1
	_, err := exec(ctx, db.W, `INSERT INTO update_status (id, checked_at, current_version, latest_version, release_url, published_at, etag, last_error)
		VALUES (1, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET checked_at = excluded.checked_at,
		current_version = excluded.current_version, latest_version = excluded.latest_version, release_url = excluded.release_url,
		published_at = excluded.published_at, etag = excluded.etag, last_error = excluded.last_error`,
		u.CheckedAt, u.CurrentVersion, u.LatestVersion, u.ReleaseURL, u.PublishedAt, u.ETag, u.LastError)
	return err
}
