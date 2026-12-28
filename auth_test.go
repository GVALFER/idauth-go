package idauth

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPasswords(t *testing.T) {
	for _, cfg := range []PasswordConfig{{MemoryCost: 8192, TimeCost: 1}, {Algorithm: "bcrypt", Rounds: 4, VerifyMaxBytes: 128}} {
		p, err := newPasswords(cfg)
		if err != nil {
			t.Fatal(err)
		}
		hash, err := p.Hash("páss")
		if err != nil {
			t.Fatal(err)
		}
		ok, err := p.Verify("páss", hash)
		if !ok || err != nil {
			t.Fatal("valid password rejected", err)
		}
		for _, value := range []string{
			"",
			hash,
			"$argon2id$v=19$m=9999999,t=3,p=4$YWJjZGVmZ2g$YWJjZGVmZ2hpamtsbW5vcA",
			"$2b$03$" + strings.Repeat("a", 53),
		} {
			if valid, err := p.Verify("wrong", value); valid || err != nil {
				t.Fatal("invalid credentials accepted", err)
			}
		}
		other, _ := newPasswords(PasswordConfig{Algorithm: "bcrypt", Rounds: 4})
		if cfg.Algorithm == "bcrypt" {
			other, _ = newPasswords(PasswordConfig{MemoryCost: 8192, TimeCost: 1})
		}
		if valid, err := other.Verify("páss", hash); valid || err != nil {
			t.Fatal("algorithm fallback")
		}
		if _, err := p.Hash(""); !errors.Is(err, ErrPassword) {
			t.Fatal("empty password")
		}
		if _, err := p.Verify(strings.Repeat("€", 1024), hash); !errors.Is(err, ErrPassword) {
			t.Fatal("byte limit")
		}
	}
	legacy, _ := newPasswords(PasswordConfig{Algorithm: "bcrypt", Rounds: 4, VerifyMaxBytes: 128})
	value := strings.Repeat("a", 72)
	h, _ := legacy.Hash(value)
	if _, err := legacy.Hash(value + "a"); err != ErrPassword {
		t.Fatal("oversized bcrypt hash")
	}
	if valid, err := legacy.Verify(value+"suffix", h); !valid || err != nil {
		t.Fatal("legacy verification", err)
	}
}

func TestConfig(t *testing.T) {
	if _, err := New(Config{}); !errors.Is(err, ErrConfig) {
		t.Fatal("missing DB")
	}
	for _, c := range []SessionConfig{
		{TTL: time.Second},
		{RenewInterval: time.Hour * 24 * 8},
		{TTL: time.Hour * 24 * 31},
		{Validation: []string{"other"}},
		{Validation: []string{"ip", "ip"}},
		{RenewInterval: time.Millisecond},
	} {
		if _, err := New(Config{DB: &memory{}, Session: c}); !errors.Is(err, ErrConfig) {
			t.Fatal(c)
		}
	}
	for _, c := range []PasswordConfig{
		{Algorithm: "scrypt"},
		{TimeCost: -1},
		{MemoryCost: 1},
		{Parallelism: 17},
		{HashLength: 12},
		{Algorithm: "bcrypt", MaxBytes: 73},
		{Algorithm: "bcrypt", Rounds: 3},
	} {
		if _, err := newPasswords(c); !errors.Is(err, ErrConfig) {
			t.Fatal(c)
		}
	}
	a, err := New(Config{DB: &memory{}})
	if err != nil {
		t.Fatal(err)
	}
	c := a.Session.Config()
	if c.TTL != 7*24*time.Hour || c.RenewInterval != 24*time.Hour || c.MaxLifetime != 30*24*time.Hour || c.Validation[0] != "agent" {
		t.Fatal(c)
	}
	c.Validation[0] = "ip"
	if a.Session.Config().Validation[0] != "agent" {
		t.Fatal("mutable configuration")
	}
}

func TestClient(t *testing.T) {
	for raw, want := range map[string]string{
		"::1":                      "127.0.0.1",
		"::ffff:192.0.2.10":        "192.0.2.10",
		"0:0:0:0:0:ffff:c000:020a": "192.0.2.10",
		"[2001:0DB8::1]":           "2001:db8::1",
		"192.168.001.001":          "",
		"fe80::1%lo0":              "",
		"bad":                      "",
	} {
		if got := (Client{IP: raw}).Normalize().IP; got != want {
			t.Errorf("%q: %q", raw, got)
		}
	}
	agent := strings.Repeat("a", 512) + "  "
	c := Client{Agent: agent, Platform: `"macOS"`}.Normalize()
	if c.Agent != agent || c.Platform != "macOS" || c.Matches(c, []string{"ip"}) {
		t.Fatal("client normalization")
	}
}

type memory struct {
	rows           []Record
	deny, conflict bool
	fail           error
}

func (m *memory) Create(_ context.Context, r Record) error { m.rows = append(m.rows, r); return nil }
func (m *memory) Find(_ context.Context, account, id string) (*ActiveSession, error) {
	for _, r := range m.rows {
		if r.ID == id && r.AccountID == account {
			return &r.ActiveSession, nil
		}
	}
	return nil, nil
}
func (m *memory) FindToken(_ context.Context, hash string) (*ActiveSession, Access, error) {
	if m.fail != nil {
		return nil, Access{}, m.fail
	}
	for _, r := range m.rows {
		if r.TokenHash == hash {
			return &r.ActiveSession, Access{Account: Account{ID: r.AccountID}, Allowed: !m.deny}, nil
		}
	}
	return nil, Access{}, nil
}
func (m *memory) FindActive(_ context.Context, _ string, _ time.Time) ([]ActiveSession, error) {
	var rows []ActiveSession
	for _, r := range m.rows {
		rows = append(rows, r.ActiveSession)
	}
	return rows, nil
}
func (m *memory) Revoke(_ context.Context, ids []string, now time.Time) error {
	for _, id := range ids {
		for i, r := range m.rows {
			if r.ID == id {
				m.rows[i].RevokedAt = &now
			}
		}
	}
	return nil
}
func (m *memory) UpdateExpiry(_ context.Context, e Expiry) (bool, error) {
	r := &m.rows[0]
	if m.conflict {
		r.RevokedAt = &e.UpdatedAt
		return false, nil
	}
	if r.ID != e.ID || r.UpdatedAt != e.Expected {
		return false, nil
	}
	r.UpdatedAt = &e.UpdatedAt
	r.ExpiresAt = e.ExpiresAt
	return true, nil
}

func TestSessionLifetime(t *testing.T) {
	ctx := t.Context()
	db := &memory{}
	a, err := New(Config{DB: db, Session: SessionConfig{TTL: time.Minute, RenewInterval: 30 * time.Second, MaxLifetime: 100 * time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Unix(1800000000, 0).UTC()
	now := start
	s := a.Session
	s.now = func() time.Time { return now }
	client := Client{Agent: "agent"}
	created, err := s.Create(ctx, CreateSession{AccountID: "a", Client: client, Country: " pt "})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(created)
	if len(created.Token) != 43 || strings.Contains(string(raw), created.Token) || len(db.rows[0].TokenHash) != 64 || db.rows[0].Country != "PT" {
		t.Fatal("session format")
	}
	in := SessionInput{Token: created.Token, Client: client}
	for _, tc := range []struct {
		at, expiry int
		changed    bool
	}{{29, 60, false}, {30, 90, true}, {60, 100, true}, {89, 100, false}} {
		now = start.Add(time.Duration(tc.at) * time.Second)
		got, changed, err := s.Renew(ctx, in)
		if err != nil || changed != tc.changed || got == nil || got.Session.ExpiresAt.Sub(start) != time.Duration(tc.expiry)*time.Second {
			t.Fatal(tc, err)
		}
	}
	db.rows[0].ExpiresAt = start.Add(time.Hour)
	now = start.Add(100 * time.Second)
	if v, err := s.Resolve(ctx, in); v != nil || err != nil {
		t.Fatal("absolute limit")
	}
	if list, err := s.List(ctx, "a"); len(list) != 0 || err != nil {
		t.Fatal("expired list")
	}
	_, err = s.Create(ctx, CreateSession{AccountID: "a", Client: client})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	if list, err := s.List(ctx, "a"); len(list) != 0 || err != nil {
		t.Fatal("idle limit")
	}
}

func TestSessionChecks(t *testing.T) {
	ctx := t.Context()
	db := &memory{}
	a, err := New(Config{DB: db, Session: SessionConfig{Validation: []string{"agent", "ip", "platform"}}})
	if err != nil {
		t.Fatal(err)
	}
	s := a.Session
	if _, err := s.Create(ctx, CreateSession{AccountID: "a"}); err != ErrData {
		t.Fatal(err)
	}
	c := Client{Agent: "Agent", IP: "::1", Platform: "x"}
	create := func() *Created {
		v, err := s.Create(ctx, CreateSession{AccountID: "a", Client: c})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, bad := range []Client{
		{Agent: "Agent ", IP: "::1", Platform: "x"},
		{Agent: "Agent", IP: "127.0.0.2", Platform: "x"},
		{Agent: "Agent", IP: "::1"},
	} {
		v := create()
		if _, err := s.Resolve(ctx, SessionInput{Token: v.Token, Client: bad}); err != ErrClient {
			t.Fatal(err)
		}
		if got, err := s.Resolve(ctx, SessionInput{Token: v.Token, Client: c}); got != nil || err != nil {
			t.Fatal("not revoked")
		}
	}
	v := create()
	db.fail = errors.New("private database detail")
	if _, err := s.Resolve(ctx, SessionInput{Token: v.Token, Client: c}); !errors.Is(err, ErrDB) || !errors.Is(err, db.fail) || strings.Contains(err.Error(), "private") {
		t.Fatal("DB error")
	}
	db.fail = nil
	db.deny = true
	if got, err := s.Resolve(ctx, SessionInput{Token: v.Token, Client: c}); got != nil || err != nil {
		t.Fatal("denied account")
	}
	if _, err := s.Create(ctx, CreateSession{AccountID: "a", Client: c}); err != ErrInvalid {
		t.Fatal(err)
	}
	db.deny = false
	v = create()
	other := create()
	if _, err := s.Revoke(ctx, "b", v.Session.ID); err != ErrNotFound {
		t.Fatal("cross-account revoke")
	}
	if ids, err := s.Revoke(ctx, "a", v.Session.ID); len(ids) != 1 || err != nil {
		t.Fatal(err)
	}
	if ids, err := s.RevokeToken(ctx, other.Token); len(ids) != 1 || err != nil {
		t.Fatal(err)
	}
	create()
	create()
	if ids, err := s.RevokeAccount(ctx, "a"); len(ids) != 2 || err != nil {
		t.Fatal(err)
	}
	db.rows = nil
	v = create()
	db.conflict = true
	s.now = func() time.Time { return v.Session.RenewAt }
	if got, renewed, err := s.Renew(ctx, SessionInput{Token: v.Token, Client: c}); got != nil || renewed || err != nil {
		t.Fatal("failed to recheck after concurrent revocation")
	}
}

func BenchmarkResolve(b *testing.B) {
	a, _ := New(Config{DB: &memory{}})
	client := Client{Agent: "Agent"}
	v, err := a.Session.Create(b.Context(), CreateSession{AccountID: "a", Client: client})
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if value, err := a.Session.Resolve(b.Context(), SessionInput{Token: v.Token, Client: client}); value == nil || err != nil {
			b.Fatal(err)
		}
	}
}
