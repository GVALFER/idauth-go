package idauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/GVALFER/idauth-go/internal/wire"
	"github.com/google/uuid"
)

type Sessions struct {
	config SessionConfig
	db     Store
	now    func() time.Time
}

type Session struct {
	ID        string    `json:"id"`
	AccountID string    `json:"account_id"`
	Client    Client    `json:"client"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	RenewAt   time.Time `json:"renew_at"`
}

type Resolved struct {
	Account Account `json:"account"`
	Session Session `json:"session"`
}

type Created struct {
	Resolved
	Token string `json:"-"`
}

type CreateSession struct {
	AccountID string
	Client    Client
	Country   string
}

type SessionInput struct {
	Token  string `json:"-"`
	Client Client
}

func tokenHash(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

func earlier(t, limit time.Time) time.Time {
	if t.Before(limit) {
		return t
	}
	return limit
}

func (s *Sessions) active(row *ActiveSession, now time.Time) bool {
	return row != nil && row.RevokedAt == nil && now.Before(row.ExpiresAt) && now.Before(row.CreatedAt.Add(s.config.MaxLifetime))
}

func (s *Sessions) resolve(row *ActiveSession, account Account) *Resolved {
	last := row.CreatedAt
	if row.UpdatedAt != nil {
		last = *row.UpdatedAt
	}
	limit := row.CreatedAt.Add(s.config.MaxLifetime)
	return &Resolved{
		Account: account,
		Session: Session{
			ID:        row.ID,
			AccountID: row.AccountID,
			Client:    row.Client,
			CreatedAt: row.CreatedAt,
			ExpiresAt: earlier(row.ExpiresAt, limit),
			RenewAt:   earlier(last.Add(s.config.RenewInterval), limit),
		},
	}
}

func (s *Sessions) Create(ctx context.Context, in CreateSession) (*Created, error) {
	client := in.Client.Normalize()
	if in.AccountID == "" || !client.Matches(client, s.config.Validation) {
		return nil, ErrData
	}
	now := s.now().UTC().Truncate(time.Second)
	token := wire.Token()
	row := Record{
		ActiveSession: ActiveSession{
			ID:        uuid.NewString(),
			AccountID: in.AccountID,
			Client:    client,
			CreatedAt: now,
			ExpiresAt: now.Add(s.config.TTL),
		},
		TokenHash: tokenHash(token),
		Country:   strings.ToUpper(strings.TrimSpace(in.Country)),
	}
	if err := s.db.Create(ctx, row); err != nil {
		return nil, dbError(err)
	}
	stored, access, err := s.db.FindToken(ctx, row.TokenHash)
	if err != nil {
		return nil, dbError(err)
	}
	if !s.active(stored, s.now()) || stored.ID != row.ID || stored.AccountID != in.AccountID ||
		!access.Allowed || access.Account.ID != in.AccountID {
		if err := s.db.Revoke(ctx, []string{row.ID}, now); err != nil {
			return nil, dbError(err)
		}
		return nil, ErrInvalid
	}
	return &Created{Resolved: *s.resolve(stored, access.Account), Token: token}, nil
}

func (s *Sessions) validate(ctx context.Context, in SessionInput) (*ActiveSession, Account, error) {
	if !wire.Valid(in.Token) {
		return nil, Account{}, nil
	}
	row, access, err := s.db.FindToken(ctx, tokenHash(in.Token))
	if err != nil {
		return nil, Account{}, dbError(err)
	}
	now := s.now().UTC()
	if !s.active(row, now) {
		return nil, Account{}, nil
	}
	allowed := access.Allowed && access.Account.ID == row.AccountID
	if !allowed || !in.Client.Normalize().Matches(row.Client, s.config.Validation) {
		if err := s.db.Revoke(ctx, []string{row.ID}, now); err != nil {
			return nil, Account{}, dbError(err)
		}
		if !allowed {
			return nil, Account{}, nil
		}
		return nil, Account{}, ErrClient
	}
	return row, access.Account, nil
}

// Resolve checks storage without extending the session. A missing or expired session returns nil, nil.
func (s *Sessions) Resolve(ctx context.Context, in SessionInput) (*Resolved, error) {
	row, account, err := s.validate(ctx, in)
	if err != nil || row == nil {
		return nil, err
	}
	return s.resolve(row, account), nil
}

// Renew returns the current session and whether this request extended it.
func (s *Sessions) Renew(ctx context.Context, in SessionInput) (*Resolved, bool, error) {
	row, account, err := s.validate(ctx, in)
	if err != nil || row == nil {
		return nil, false, err
	}
	value := s.resolve(row, account)
	now := s.now().UTC().Truncate(time.Second)
	if !now.Before(value.Session.ExpiresAt) {
		return nil, false, nil
	}
	if now.Before(value.Session.RenewAt) {
		return value, false, nil
	}
	update := Expiry{
		ID:        row.ID,
		Expected:  row.UpdatedAt,
		UpdatedAt: now,
		ExpiresAt: earlier(now.Add(s.config.TTL), row.CreatedAt.Add(s.config.MaxLifetime)),
	}
	ok, err := s.db.UpdateExpiry(ctx, update)
	if err != nil {
		return nil, false, dbError(err)
	}
	if !ok {
		latest, err := s.Resolve(ctx, in)
		return latest, false, err
	}
	updated := *row
	updated.UpdatedAt = &now
	updated.ExpiresAt = update.ExpiresAt
	return s.resolve(&updated, account), true, nil
}

func (s *Sessions) List(ctx context.Context, accountID string) ([]ActiveSession, error) {
	now := s.now().UTC()
	rows, err := s.db.FindActive(ctx, accountID, now)
	if err != nil {
		return nil, dbError(err)
	}
	active := make([]ActiveSession, 0, len(rows))
	for _, row := range rows {
		if row.AccountID == accountID && s.active(&row, now) {
			active = append(active, row)
		}
	}
	return active, nil
}

func (s *Sessions) revoke(ctx context.Context, ids []string) ([]string, error) {
	if len(ids) > 0 {
		if err := s.db.Revoke(ctx, ids, s.now().UTC()); err != nil {
			return nil, dbError(err)
		}
	}
	return ids, nil
}

func (s *Sessions) Revoke(ctx context.Context, accountID, id string) ([]string, error) {
	row, err := s.db.Find(ctx, accountID, id)
	if err != nil {
		return nil, dbError(err)
	}
	if row == nil || row.RevokedAt != nil || row.AccountID != accountID || row.ID != id {
		return nil, ErrNotFound
	}
	return s.revoke(ctx, []string{id})
}

func (s *Sessions) RevokeToken(ctx context.Context, token string) ([]string, error) {
	if !wire.Valid(token) {
		return nil, nil
	}
	row, _, err := s.db.FindToken(ctx, tokenHash(token))
	if err != nil {
		return nil, dbError(err)
	}
	if row == nil || row.RevokedAt != nil {
		return nil, nil
	}
	return s.revoke(ctx, []string{row.ID})
}

func (s *Sessions) RevokeAccount(ctx context.Context, accountID string) ([]string, error) {
	rows, err := s.List(ctx, accountID)
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(rows))
	for i, row := range rows {
		ids[i] = row.ID
	}
	return s.revoke(ctx, ids)
}
