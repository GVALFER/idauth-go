// Package mysql implements the idauth storage contract for MySQL and MariaDB.
// Use UTC timestamps and a driver configured with parseTime=true.
package mysql

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/GVALFER/idauth-go"
)

type Store struct {
	db *sql.DB
	// Set Allow before serving requests to check application-specific account rules.
	Allow func(context.Context, idauth.Account) (bool, error)
}

func New(db *sql.DB) (*Store, error) {
	if db == nil {
		return nil, idauth.ErrConfig
	}
	return &Store{db: db}, nil
}

func (s *Store) Create(ctx context.Context, r idauth.Record) error {
	nullable := func(value string) sql.NullString {
		return sql.NullString{String: value, Valid: value != ""}
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO account_sessions
        (id,account_id,token_hash,agent,ip,platform,country,created_at,expires_at)
        VALUES (?,?,?,?,?,?,?,?,?)`,
		r.ID, r.AccountID, r.TokenHash, nullable(r.Agent), nullable(r.IP),
		nullable(r.Platform), nullable(r.Country), r.CreatedAt, r.ExpiresAt)
	return err
}

const columns = `s.id,s.account_id,COALESCE(s.agent,''),COALESCE(s.ip,''),COALESCE(s.platform,''),
    s.created_at,s.expires_at,s.updated_at,s.revoked_at`
const accountColumns = `a.id,a.email,u.id,u.name`
const userJoin = ` JOIN users u ON u.id=a.user_id `

func sessionFields(r *idauth.ActiveSession) []any {
	return []any{&r.ID, &r.AccountID, &r.Agent, &r.IP, &r.Platform, &r.CreatedAt, &r.ExpiresAt, &r.UpdatedAt, &r.RevokedAt}
}

func accountFields(a *idauth.Account) []any {
	return []any{&a.ID, &a.Email, &a.User.ID, &a.User.Name}
}

func (s *Store) access(ctx context.Context, a idauth.Account) (idauth.Access, error) {
	result := idauth.Access{Account: a, Allowed: true}
	if s.Allow != nil {
		var err error
		result.Allowed, err = s.Allow(ctx, a)
		if err != nil {
			return idauth.Access{}, err
		}
	}
	return result, nil
}

func (s *Store) FindToken(ctx context.Context, hash string) (*idauth.ActiveSession, idauth.Access, error) {
	var r idauth.ActiveSession
	var a idauth.Account
	err := s.db.QueryRowContext(ctx, `SELECT `+columns+","+accountColumns+`
        FROM account_sessions s JOIN user_accounts a ON a.id=s.account_id`+userJoin+`
        WHERE s.token_hash=?`, hash).Scan(append(sessionFields(&r), accountFields(&a)...)...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, idauth.Access{}, nil
	}
	if err != nil {
		return nil, idauth.Access{}, err
	}
	access, err := s.access(ctx, a)
	return &r, access, err
}

func (s *Store) Find(ctx context.Context, accountID, id string) (*idauth.ActiveSession, error) {
	var r idauth.ActiveSession
	err := s.db.QueryRowContext(ctx, `SELECT `+columns+` FROM account_sessions s
        WHERE s.account_id=? AND s.id=?`, accountID, id).Scan(sessionFields(&r)...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) FindActive(ctx context.Context, accountID string, now time.Time) ([]idauth.ActiveSession, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+columns+` FROM account_sessions s
        WHERE s.account_id=? AND s.revoked_at IS NULL AND s.expires_at>? ORDER BY s.created_at DESC`, accountID, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []idauth.ActiveSession
	for rows.Next() {
		var r idauth.ActiveSession
		if err := rows.Scan(sessionFields(&r)...); err != nil {
			return nil, err
		}
		result = append(result, r)
	}
	return result, rows.Err()
}

func (s *Store) UpdateExpiry(ctx context.Context, e idauth.Expiry) (bool, error) {
	result, err := s.db.ExecContext(ctx, `UPDATE account_sessions SET expires_at=?,updated_at=?
        WHERE id=? AND revoked_at IS NULL AND updated_at <=> ? AND expires_at>?`,
		e.ExpiresAt, e.UpdatedAt, e.ID, e.Expected, e.UpdatedAt)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count == 1, err
}

func (s *Store) Revoke(ctx context.Context, ids []string, now time.Time) error {
	if len(ids) == 0 {
		return nil
	}
	args := []any{now, now}
	for _, id := range ids {
		args = append(args, id)
	}
	placeholders := "?" + strings.Repeat(",?", len(ids)-1)
	_, err := s.db.ExecContext(ctx, `UPDATE account_sessions SET revoked_at=?, updated_at=?
        WHERE revoked_at IS NULL AND id IN (`+placeholders+")", args...)
	return err
}
