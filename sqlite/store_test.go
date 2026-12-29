package sqlite

import (
	"context"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GVALFER/idauth-go"
	"github.com/GVALFER/idauth-go/social"
	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var schema string

var _ social.Store = (*Store)(nil)

func database(t *testing.T) (*Store, *idauth.Sessions, string) {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "auth.db") + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.ExecContext(t.Context(), "PRAGMA journal_mode=WAL;"+schema); err != nil {
		t.Fatal(err)
	}
	s, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.CreateAccount(t.Context(), "test@example.org", "João")
	if err != nil {
		t.Fatal(err)
	}
	auth, err := idauth.New(idauth.Config{DB: s})
	if err != nil {
		t.Fatal(err)
	}
	return s, auth.Session, id
}

func TestSessions(t *testing.T) {
	s, sessions, id := database(t)
	ctx := t.Context()
	if _, err := s.db.ExecContext(ctx, "DROP TABLE social_accounts"); err != nil {
		t.Fatal(err)
	}
	client := idauth.Client{Agent: "agent", IP: "::ffff:192.0.2.1"}
	v, err := sessions.Create(ctx, idauth.CreateSession{AccountID: id, Client: client, Country: "pt"})
	if err != nil {
		t.Fatal(err)
	}
	var hash, country string
	err = s.db.QueryRowContext(ctx, "SELECT token_hash,country FROM account_sessions WHERE id=?", v.Session.ID).Scan(&hash, &country)
	if err != nil || country != "PT" || hash != fmt.Sprintf("%x", sha256.Sum256([]byte(v.Token))) {
		t.Fatal("stored session", err)
	}
	if row, err := s.Find(ctx, "other", v.Session.ID); err != nil || row != nil {
		t.Fatal("cross-account lookup", err)
	}
	if rows, err := sessions.List(ctx, id); err != nil || len(rows) != 1 || rows[0].IP != "192.0.2.1" {
		t.Fatal("session list", err)
	}
	in := idauth.SessionInput{Token: v.Token, Client: client}
	if _, err := s.db.ExecContext(ctx, "UPDATE users SET name='Updated' WHERE id=?", v.Account.User.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := sessions.Resolve(ctx, in); err != nil || got == nil || got.Account.User.Name != "Updated" {
		t.Fatal("current user", err)
	}
	s.Allow = func(context.Context, idauth.Account) (bool, error) { return false, nil }
	if got, err := sessions.Resolve(ctx, in); err != nil || got != nil {
		t.Fatal("access denied", err)
	}
	row, err := s.Find(ctx, id, v.Session.ID)
	if err != nil || row == nil || row.RevokedAt == nil {
		t.Fatal("session was not revoked", err)
	}
}

func TestRenewal(t *testing.T) {
	s, sessions, id := database(t)
	ctx := t.Context()
	client := idauth.Client{Agent: "agent"}
	v, err := sessions.Create(ctx, idauth.CreateSession{AccountID: id, Client: client})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.db.ExecContext(ctx, "UPDATE account_sessions SET created_at=created_at-172800 WHERE id=?", v.Session.ID)
	if err != nil {
		t.Fatal(err)
	}
	var winners atomic.Int32
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			got, changed, err := sessions.Renew(ctx, idauth.SessionInput{Token: v.Token, Client: client})
			if err != nil || got == nil {
				t.Error("session renewal", err)
			}
			if changed {
				winners.Add(1)
			}
		})
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatal("renewal winners", winners.Load())
	}
}

func TestExpiry(t *testing.T) {
	s, _, id := database(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)
	r := idauth.Record{ActiveSession: idauth.ActiveSession{
		ID: "test", AccountID: id, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}, TokenHash: fmt.Sprintf("%x", sha256.Sum256([]byte("test")))}
	if err := s.Create(ctx, r); err != nil {
		t.Fatal(err)
	}
	if rows, err := s.FindActive(ctx, id, r.ExpiresAt); err != nil || len(rows) != 0 {
		t.Fatal("expiry boundary", err)
	}
	e := idauth.Expiry{ID: r.ID, UpdatedAt: r.ExpiresAt, ExpiresAt: now.Add(2 * time.Hour)}
	if ok, err := s.UpdateExpiry(ctx, e); err != nil || ok {
		t.Fatal("renewed expired session", err)
	}
	e.UpdatedAt = now.Add(time.Minute)
	if ok, err := s.UpdateExpiry(ctx, e); err != nil || !ok {
		t.Fatal("first renewal", err)
	}
	if ok, err := s.UpdateExpiry(ctx, e); err != nil || ok {
		t.Fatal("accepted stale renewal", err)
	}
	last := e.UpdatedAt
	e.Expected, e.UpdatedAt = &last, last.Add(time.Minute)
	if ok, err := s.UpdateExpiry(ctx, e); err != nil || !ok {
		t.Fatal("second renewal", err)
	}
	if err := s.Revoke(ctx, []string{r.ID}, e.UpdatedAt); err != nil {
		t.Fatal(err)
	}
	e.Expected = &e.UpdatedAt
	if ok, err := s.UpdateExpiry(ctx, e); err != nil || ok {
		t.Fatal("renewed revoked session", err)
	}
}

func TestAccounts(t *testing.T) {
	if _, err := New(nil); !errors.Is(err, idauth.ErrConfig) {
		t.Fatal("nil database", err)
	}
	s, _, id := database(t)
	ctx := t.Context()
	a, err := s.FindEmail(ctx, "test@example.org")
	if err != nil || a == nil || !a.Allowed || a.Account.ID != id {
		t.Fatal("account lookup", err)
	}
	if _, err := s.CreateAccount(ctx, a.Account.Email, "duplicate"); err == nil {
		t.Fatal("duplicate account")
	}
	var count int
	if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM users").Scan(&count); err != nil || count != 1 {
		t.Fatal("registration rollback", err)
	}
	if err := s.CreateSocial(ctx, id, "github", "123"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.FindSocial(ctx, "github", "123"); err != nil || got == nil || *got != *a {
		t.Fatal("linked account", err)
	}
	if err := s.CreateSocial(ctx, id, "github", "456"); err == nil {
		t.Fatal("duplicate provider")
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM users WHERE id=?", a.Account.User.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := s.FindAccount(ctx, id); err != nil || got != nil {
		t.Fatal("deleted account", err)
	}
}
