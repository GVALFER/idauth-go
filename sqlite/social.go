package sqlite

import (
	"context"
	"database/sql"
	"errors"

	"github.com/GVALFER/idauth-go"
	"github.com/google/uuid"
)

func (s *Store) account(ctx context.Context, query string, args ...any) (*idauth.Access, error) {
	var a idauth.Account
	err := s.db.QueryRowContext(ctx, "SELECT "+accountColumns+" FROM user_accounts a"+userJoin+query, args...).Scan(accountFields(&a)...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	access, err := s.access(ctx, a)
	return &access, err
}

func (s *Store) FindAccount(ctx context.Context, id string) (*idauth.Access, error) {
	return s.account(ctx, "WHERE a.id=?", id)
}

func (s *Store) FindEmail(ctx context.Context, email string) (*idauth.Access, error) {
	return s.account(ctx, "WHERE a.email=?", email)
}

func (s *Store) FindSocial(ctx context.Context, provider, id string) (*idauth.Access, error) {
	return s.account(ctx, `JOIN social_accounts p ON p.account_id=a.id
        WHERE p.provider=? AND p.provider_id=?`, provider, id)
}

func (s *Store) CreateSocial(ctx context.Context, accountID, provider, id string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO social_accounts (id,account_id,provider,provider_id)
        VALUES (?,?,?,?)`, uuid.NewString(), accountID, provider, id)
	return err
}

func (s *Store) CreateAccount(ctx context.Context, email, name string) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	userID, accountID := uuid.NewString(), uuid.NewString()
	if _, err = tx.ExecContext(ctx, "INSERT INTO users (id,name) VALUES (?,?)", userID, name); err != nil {
		return "", err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO user_accounts (id,user_id,email) VALUES (?,?,?)", accountID, userID, email); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return accountID, nil
}
