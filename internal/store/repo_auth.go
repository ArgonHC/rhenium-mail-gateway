package store

import (
	"context"
)

var userCols = selectList[AdminUser]("")

// Users lists administrators.
func (db *DB) Users(ctx context.Context) ([]AdminUser, error) {
	return all[AdminUser](ctx, db.R, "SELECT "+userCols+" FROM admin_users ORDER BY username")
}

// UserCount counts enabled administrators with the given role ("" = all).
func (db *DB) UserCount(ctx context.Context, role string) (int64, error) {
	if role == "" {
		return scalar[int64](ctx, db.W, "SELECT count(*) FROM admin_users")
	}
	return scalar[int64](ctx, db.W, "SELECT count(*) FROM admin_users WHERE role = ? AND disabled_at IS NULL", role)
}

// User loads a user by id.
func (db *DB) User(ctx context.Context, id int64) (AdminUser, error) {
	return one[AdminUser](ctx, db.W, "SELECT "+userCols+" FROM admin_users WHERE id = ?", id)
}

// UserByName loads a user by name (case-insensitive).
func (db *DB) UserByName(ctx context.Context, name string) (AdminUser, error) {
	return one[AdminUser](ctx, db.W, "SELECT "+userCols+" FROM admin_users WHERE username = ?", name)
}

// CreateUser inserts a user.
func (db *DB) CreateUser(ctx context.Context, q Execer, u *AdminUser) error {
	now := Now()
	u.CreatedAt, u.UpdatedAt = now, now
	if u.PasswordChangedAt == 0 {
		u.PasswordChangedAt = now
	}
	if u.Theme == "" {
		u.Theme = "system"
	}
	id, err := insert(ctx, q, "admin_users", u, "id")
	u.ID = id
	return err
}

// UpdateUser writes the given columns.
func (db *DB) UpdateUser(ctx context.Context, q Execer, u *AdminUser, cols ...string) error {
	u.UpdatedAt = Now()
	return update(ctx, q, "admin_users", "id", u, append(cols, "updated_at")...)
}

// DeleteUser removes a user (sessions and recovery codes cascade).
func (db *DB) DeleteUser(ctx context.Context, q Execer, id int64) error {
	n, err := exec(ctx, q, "DELETE FROM admin_users WHERE id = ?", id)
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

// ReplaceRecoveryCodes stores fresh recovery codes for a user.
func (db *DB) ReplaceRecoveryCodes(ctx context.Context, q Execer, userID int64, hashes [][]byte) error {
	if _, err := exec(ctx, q, "DELETE FROM recovery_codes WHERE user_id = ?", userID); err != nil {
		return err
	}
	for _, h := range hashes {
		if _, err := insert(ctx, q, "recovery_codes", &RecoveryCode{UserID: userID, CodeHash: h, CreatedAt: Now()}, "id"); err != nil {
			return err
		}
	}
	return nil
}

// UseRecoveryCode marks a matching unused code as used; false if none matched.
func (db *DB) UseRecoveryCode(ctx context.Context, userID int64, hash []byte) (bool, error) {
	n, err := exec(ctx, db.W, "UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL", Now(), userID, hash)
	return n == 1, err
}

// RecoveryCodesLeft counts unused codes.
func (db *DB) RecoveryCodesLeft(ctx context.Context, userID int64) (int64, error) {
	return scalar[int64](ctx, db.R, "SELECT count(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL", userID)
}

// ---------------------------------------------------------------- sessions

var sessionCols = selectList[Session]("")

// CreateSession inserts a session.
func (db *DB) CreateSession(ctx context.Context, s *Session) error {
	_, err := insert(ctx, db.W, "sessions", s)
	return err
}

// Session loads a session by token hash.
func (db *DB) Session(ctx context.Context, idHash []byte) (Session, error) {
	return one[Session](ctx, db.W, "SELECT "+sessionCols+" FROM sessions WHERE id_hash = ?", idHash)
}

// UpdateSession writes the given columns.
func (db *DB) UpdateSession(ctx context.Context, s *Session, cols ...string) error {
	return update(ctx, db.W, "sessions", "id_hash", s, cols...)
}

// DeleteSession removes a session.
func (db *DB) DeleteSession(ctx context.Context, idHash []byte) error {
	_, err := exec(ctx, db.W, "DELETE FROM sessions WHERE id_hash = ?", idHash)
	return err
}

// UserSessions lists a user's sessions.
func (db *DB) UserSessions(ctx context.Context, userID int64) ([]Session, error) {
	return all[Session](ctx, db.W, "SELECT "+sessionCols+" FROM sessions WHERE user_id = ? ORDER BY last_seen_at DESC", userID)
}

// DeleteUserSessions removes all sessions of a user except keep (may be nil).
func (db *DB) DeleteUserSessions(ctx context.Context, q Execer, userID int64, keep []byte) error {
	if keep == nil {
		keep = []byte{}
	}
	_, err := exec(ctx, q, "DELETE FROM sessions WHERE user_id = ? AND id_hash <> ?", userID, keep)
	return err
}

// DeleteExpiredSessions removes expired sessions.
func (db *DB) DeleteExpiredSessions(ctx context.Context, now int64) (int64, error) {
	return exec(ctx, db.W, "DELETE FROM sessions WHERE absolute_expires_at < ? OR idle_expires_at < ?", now, now)
}

// ---------------------------------------------------------------- API tokens

var tokenCols = selectList[APIToken]("")

// Tokens lists API tokens.
func (db *DB) Tokens(ctx context.Context) ([]APIToken, error) {
	return all[APIToken](ctx, db.R, "SELECT "+tokenCols+" FROM api_tokens ORDER BY created_at DESC")
}

// TokenByHash loads an active token.
func (db *DB) TokenByHash(ctx context.Context, h []byte) (APIToken, error) {
	return one[APIToken](ctx, db.W, "SELECT "+tokenCols+" FROM api_tokens WHERE token_hash = ? AND revoked_at IS NULL", h)
}

// CreateToken inserts a token.
func (db *DB) CreateToken(ctx context.Context, t *APIToken) error {
	t.CreatedAt = Now()
	id, err := insert(ctx, db.W, "api_tokens", t, "id")
	t.ID = id
	return err
}

// TouchToken records token use.
func (db *DB) TouchToken(ctx context.Context, id int64, ip string) {
	exec(ctx, db.W, "UPDATE api_tokens SET last_used_at = ?, last_used_ip = ? WHERE id = ?", Now(), ip, id)
}

// RevokeToken revokes a token.
func (db *DB) RevokeToken(ctx context.Context, id int64) (APIToken, error) {
	t, err := one[APIToken](ctx, db.W, "SELECT "+tokenCols+" FROM api_tokens WHERE id = ?", id)
	if err != nil {
		return t, err
	}
	_, err = exec(ctx, db.W, "UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL", Now(), id)
	return t, err
}
