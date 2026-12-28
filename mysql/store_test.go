package mysql

import (
	"context"
	"database/sql"
	"os"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/GVALFER/idauth-go"
	_ "github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
)

func database(t *testing.T) (*Store, *idauth.Sessions, string) {
	t.Helper()
	dsn := os.Getenv("IDAUTH_TEST_DSN")
	if dsn == "" {
		t.Skip("set IDAUTH_TEST_DSN for a disposable database initialized with schema.sql")
	}
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	s, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.CreateAccount(t.Context(), uuid.NewString()+"@example.org", "João")
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.FindAccount(t.Context(), id)
	if err != nil || a == nil {
		t.Fatal("missing account", err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec("DELETE FROM users WHERE id=?", a.Account.User.ID); err != nil {
			t.Error(err)
		}
	})
	auth, err := idauth.New(idauth.Config{DB: s})
	if err != nil {
		t.Fatal(err)
	}
	return s, auth.Session, id
}

func makeDue(t *testing.T, s *Store, id string) {
	t.Helper()
	_, err := s.db.Exec("UPDATE account_sessions SET created_at=UTC_TIMESTAMP()-INTERVAL 2 DAY,expires_at=UTC_TIMESTAMP()+INTERVAL 1 DAY WHERE id=?", id)
	if err != nil {
		t.Fatal(err)
	}
}

func TestSQL(t *testing.T) {
	s, sessions, id := database(t)
	ctx := t.Context()
	a, err := s.FindAccount(ctx, id)
	if err != nil || a == nil || !a.Allowed {
		t.Fatal("account", err)
	}
	email := a.Account.Email
	if _, err := s.CreateAccount(ctx, email, "duplicate"); err == nil {
		t.Fatal("duplicate account")
	}
	if byEmail, err := s.FindEmail(ctx, email); err != nil || byEmail == nil || byEmail.Account.ID != id {
		t.Fatal("lookup", err)
	}
	if err := s.CreateSocial(ctx, id, "github", id); err != nil {
		t.Fatal(err)
	}
	if linked, err := s.FindSocial(ctx, "github", id); err != nil || linked == nil || linked.Account.ID != id {
		t.Fatal("social lookup", err)
	}
	client := idauth.Client{Agent: "agent", IP: "::ffff:192.0.2.1"}
	v, err := sessions.Create(ctx, idauth.CreateSession{AccountID: id, Client: client, Country: "pt"})
	if err != nil {
		t.Fatal(err)
	}
	if r, err := s.Find(ctx, id, v.Session.ID); err != nil || r == nil || r.IP != "192.0.2.1" {
		t.Fatal("session lookup", err)
	}
	if rows, err := sessions.List(ctx, id); err != nil || len(rows) != 1 {
		t.Fatal("session list", err)
	}
	makeDue(t, s, v.Session.ID)
	input := idauth.SessionInput{Token: v.Token, Client: client}
	var winners atomic.Int32
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			value, changed, err := sessions.Renew(ctx, input)
			if value == nil || err != nil {
				t.Error("renewal", err)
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
	s.Allow = func(context.Context, idauth.Account) (bool, error) { return false, nil }
	if value, err := sessions.Resolve(ctx, input); err != nil || value != nil {
		t.Fatal("account denied", err)
	}
	if rows, err := sessions.List(ctx, id); err != nil || len(rows) != 0 {
		t.Fatal("revocation", err)
	}
}
