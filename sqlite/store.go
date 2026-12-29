// Package sqlite implements idauth storage using UTC Unix seconds.
// The application supplies the database and enables foreign keys on every connection.
package sqlite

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
	_, err := s.db.ExecContext(ctx, `INSERT INTO account_sessions
        (id,account_id,token_hash,agent,ip,platform,country,created_at,expires_at)
        VALUES (?,?,?,NULLIF(?,''),NULLIF(?,''),NULLIF(?,''),NULLIF(?,''),?,?)`,
		r.ID, r.AccountID, r.TokenHash, r.Agent, r.IP, r.Platform, r.Country, r.CreatedAt.Unix(), r.ExpiresAt.Unix())
	return err
}

const columns = `s.id,s.account_id,COALESCE(s.agent,''),COALESCE(s.ip,''),COALESCE(s.platform,''),
    s.created_at,s.expires_at,s.updated_at,s.revoked_at`
const accountColumns = `a.id,a.email,u.id,u.name`
const userJoin = ` JOIN users u ON u.id=a.user_id `

func accountFields(a *idauth.Account) []any {
	return []any{&a.ID, &a.Email, &a.User.ID, &a.User.Name}
}

func scanSession(row interface{ Scan(...any) error }, extra ...any) (*idauth.ActiveSession, error) {
	var r idauth.ActiveSession
	var created, expires int64
	var updated, revoked sql.NullInt64
	fields := []any{&r.ID, &r.AccountID, &r.Agent, &r.IP, &r.Platform, &created, &expires, &updated, &revoked}
	err := row.Scan(append(fields, extra...)...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.CreatedAt = time.Unix(created, 0).UTC()
	r.ExpiresAt = time.Unix(expires, 0).UTC()
	if updated.Valid {
		t := time.Unix(updated.Int64, 0).UTC()
		r.UpdatedAt = &t
	}
	if revoked.Valid {
		t := time.Unix(revoked.Int64, 0).UTC()
		r.RevokedAt = &t
	}
	return &r, nil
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
	var a idauth.Account
	row := s.db.QueryRowContext(ctx, `SELECT `+columns+","+accountColumns+`
        FROM account_sessions s JOIN user_accounts a ON a.id=s.account_id`+userJoin+`
        WHERE s.token_hash=?`, hash)
	r, err := scanSession(row, accountFields(&a)...)
	if err != nil || r == nil {
		return nil, idauth.Access{}, err
	}
	access, err := s.access(ctx, a)
	return r, access, err
}

func (s *Store) Find(ctx context.Context, accountID, id string) (*idauth.ActiveSession, error) {
	return scanSession(s.db.QueryRowContext(ctx, `SELECT `+columns+` FROM account_sessions s
        WHERE s.account_id=? AND s.id=?`, accountID, id))
}

func (s *Store) FindActive(ctx context.Context, accountID string, now time.Time) ([]idauth.ActiveSession, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+columns+` FROM account_sessions s
        WHERE s.account_id=? AND s.revoked_at IS NULL AND s.expires_at>? ORDER BY s.created_at DESC`, accountID, now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []idauth.ActiveSession
	for rows.Next() {
		r, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, *r)
	}
	return result, rows.Err()
}

func (s *Store) UpdateExpiry(ctx context.Context, e idauth.Expiry) (bool, error) {
	var expected any
	if e.Expected != nil {
		expected = e.Expected.Unix()
	}
	result, err := s.db.ExecContext(ctx, `UPDATE account_sessions SET expires_at=?,updated_at=?
        WHERE id=? AND revoked_at IS NULL AND updated_at IS ? AND expires_at>?`,
		e.ExpiresAt.Unix(), e.UpdatedAt.Unix(), e.ID, expected, e.UpdatedAt.Unix())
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
	args := []any{now.Unix(), now.Unix()}
	for _, id := range ids {
		args = append(args, id)
	}
	placeholders := "?" + strings.Repeat(",?", len(ids)-1)
	_, err := s.db.ExecContext(ctx, `UPDATE account_sessions SET revoked_at=?, updated_at=?
        WHERE revoked_at IS NULL AND id IN (`+placeholders+")", args...)
	return err
}
