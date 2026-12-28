package idauth

import (
	"context"
	"time"
)

type User struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Account struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	User  User   `json:"user"`
}

// Access is the current account and the application's access decision.
type Access struct {
	Account Account
	Allowed bool
}

type ActiveSession struct {
	ID        string `json:"id"`
	AccountID string `json:"account_id"`
	Client
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	UpdatedAt *time.Time `json:"updated_at"`
	RevokedAt *time.Time `json:"revoked_at"`
}

type Record struct {
	ActiveSession
	TokenHash string `json:"token_hash"`
	Country   string `json:"country,omitempty"`
}

type Expiry struct {
	ID                   string
	Expected             *time.Time
	UpdatedAt, ExpiresAt time.Time
}

// Store lookups return nil without an error for missing records. UpdateExpiry
// must compare the previous update time and refuse to update revoked rows.
type Store interface {
	Create(ctx context.Context, row Record) error
	Find(ctx context.Context, accountID, sessionID string) (*ActiveSession, error)
	FindActive(ctx context.Context, accountID string, now time.Time) ([]ActiveSession, error)
	FindToken(ctx context.Context, tokenHash string) (*ActiveSession, Access, error)
	Revoke(ctx context.Context, sessionIDs []string, revokedAt time.Time) error
	UpdateExpiry(ctx context.Context, update Expiry) (bool, error)
}

// Hide database details from error messages while preserving errors.Is/As.
type storeError struct{ cause error }

func (e storeError) Error() string     { return ErrDB.Error() }
func (e storeError) Unwrap() error     { return e.cause }
func (e storeError) Is(err error) bool { return err == ErrDB }

func dbError(err error) error {
	if err == nil {
		return nil
	}
	return storeError{err}
}
