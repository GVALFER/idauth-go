package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/GVALFER/idauth-go"
)

const secret = "interop-test-secret-0123456789abcdef"

type store struct {
	idauth.Store
	row   idauth.Record
	calls int
	fail  bool
}

func (s *store) Create(_ context.Context, row idauth.Record) error { s.row = row; return nil }
func (s *store) FindToken(_ context.Context, hash string) (*idauth.ActiveSession, idauth.Access, error) {
	s.calls++
	if s.fail {
		return nil, idauth.Access{}, errors.New("offline")
	}
	if hash != s.row.TokenHash {
		return nil, idauth.Access{}, nil
	}
	account := idauth.Account{
		ID:    "acct",
		Email: "test@example.org",
		User:  idauth.User{ID: "usr", Name: "João & A"},
	}
	return &s.row.ActiveSession, idauth.Access{Allowed: true, Account: account}, nil
}
func (s *store) Revoke(_ context.Context, _ []string, at time.Time) error {
	s.row.RevokedAt = &at
	return nil
}
func (s *store) UpdateExpiry(_ context.Context, e idauth.Expiry) (bool, error) {
	s.row.ExpiresAt = e.ExpiresAt
	s.row.UpdatedAt = &e.UpdatedAt
	return true, nil
}

func setup(t *testing.T, db *store, ttl time.Duration) *Middleware {
	t.Helper()
	a, err := idauth.New(idauth.Config{DB: db})
	if err != nil {
		t.Fatal(err)
	}
	m, err := New(a, Config{Secret: secret, CacheTTL: ttl, GetIP: func(*http.Request) string { return "::1" }})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func request(method string, cookies ...*http.Cookie) *http.Request {
	r := httptest.NewRequest(method, "https://example.org/", nil)
	r.Header.Set("User-Agent", "test agent")
	for _, c := range cookies {
		r.AddCookie(c)
	}
	return r
}

func login(t *testing.T, m *Middleware) []*http.Cookie {
	t.Helper()
	w := httptest.NewRecorder()
	if _, err := m.Create(w, request("POST"), "acct", ""); err != nil {
		t.Fatal(err)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 2 || cookies[0].Name != "__ses" || cookies[1].Name != "__ctx" {
		t.Fatal("cookie names")
	}
	for _, c := range cookies {
		if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Expires.IsZero() {
			t.Fatal("cookie flags")
		}
	}
	return cookies
}

func TestCache(t *testing.T) {
	db := &store{}
	m := setup(t, db, time.Minute)
	cookies := login(t, m)
	db.fail = true
	for _, method := range []string{"GET", "HEAD"} {
		w := httptest.NewRecorder()
		m.Require(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			if v, ok := Current(r); !ok || v.Account.ID != "acct" || v.Session.Client.IP != "127.0.0.1" {
				t.Fatal("request context")
			}
		})).ServeHTTP(w, request(method, cookies...))
		if w.Code != 200 || db.calls != 1 {
			t.Fatal("cache miss", method)
		}
	}
	for _, method := range []string{"POST", "PATCH", "DELETE", "PUT", "GET"} {
		r := request(method, cookies...)
		if method == "GET" {
			r.Header.Set("Upgrade", "websocket")
		}
		w := httptest.NewRecorder()
		m.Require(http.NotFoundHandler()).ServeHTTP(w, r)
		if w.Code != 500 || len(w.Result().Cookies()) != 0 {
			t.Fatal("DB unavailable", method)
		}
	}
	if _, err := m.Renew(httptest.NewRecorder(), request("POST", cookies...)); !errors.Is(err, idauth.ErrDB) {
		t.Fatal("cached renewal")
	}
	if _, err := m.Revoke(httptest.NewRecorder(), request("POST", cookies...)); !errors.Is(err, idauth.ErrDB) {
		t.Fatal("cached logout")
	}
	other := *cookies[0]
	other.Value = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if _, err := m.Resolve(httptest.NewRecorder(), request("GET", &other, cookies[1])); !errors.Is(err, idauth.ErrDB) {
		t.Fatal("token binding")
	}
	m.now = func() time.Time { return time.Now().Add(time.Minute) }
	if _, err := m.Resolve(httptest.NewRecorder(), request("GET", cookies...)); !errors.Is(err, idauth.ErrDB) {
		t.Fatal("expired cache")
	}
	db.fail = false
	w := httptest.NewRecorder()
	if _, err := m.Revoke(w, request("POST", cookies...)); err != nil || db.row.RevokedAt == nil || len(w.Result().Cookies()) != 2 {
		t.Fatal("logout", err)
	}
	for _, cookie := range w.Result().Cookies() {
		if cookie.MaxAge >= 0 {
			t.Fatal("cookie deletion")
		}
	}
}

func TestRecovery(t *testing.T) {
	db := &store{}
	m := setup(t, db, 0)
	cookies := login(t, m)
	for _, v := range []string{"", cookies[1].Value + "a", cookies[1].Value} {
		w := httptest.NewRecorder()
		r := request("GET", cookies[0], &http.Cookie{Name: "__ctx", Value: v})
		before := db.calls
		got, err := m.Resolve(w, r)
		if err != nil || got == nil || db.calls != before+1 {
			t.Fatal("recovery", err)
		}
		if v != cookies[1].Value && len(w.Result().Cookies()) != 2 {
			t.Fatal("missing replacement")
		}
	}
	db.row.CreatedAt = time.Now().Add(-48 * time.Hour)
	db.row.ExpiresAt = time.Now().Add(time.Hour)
	m.now = func() time.Time { return time.Now().Add(25 * time.Hour) }
	w := httptest.NewRecorder()
	_, err := m.Resolve(w, request("GET", cookies...))
	renewed := w.Result().Cookies()
	if err != nil || db.row.UpdatedAt == nil || len(renewed) != 2 || renewed[0].Value != cookies[0].Value {
		t.Fatal("inline renewal", err)
	}
	w = httptest.NewRecorder()
	if _, err := m.Renew(w, request("POST", cookies[0])); err != nil || len(w.Result().Cookies()) != 2 {
		t.Fatal("SSR renewal")
	}
	w = httptest.NewRecorder()
	m.Require(http.NotFoundHandler()).ServeHTTP(w, request("GET", cookies[1]))
	if w.Code != 401 {
		t.Fatal("context alone")
	}
	bad := request("GET", cookies...)
	bad.Header.Set("User-Agent", "different")
	if _, err := m.Resolve(httptest.NewRecorder(), bad); !errors.Is(err, idauth.ErrClient) || db.row.RevokedAt == nil {
		t.Fatal("client mismatch")
	}
}

func TestConfig(t *testing.T) {
	a, _ := idauth.New(idauth.Config{DB: &store{}})
	for _, cfg := range []Config{
		{Secret: "short"},
		{Secret: secret, CacheTTL: -1},
		{Secret: secret, SessionName: "__ctx"},
		{Secret: secret, ContextName: "invalid name"},
		{Secret: secret, Insecure: true, SameSite: http.SameSiteNoneMode},
		{Secret: secret, Domain: "example.org", SessionName: "__Host-session"},
		{Secret: secret, Path: "/x;bad"},
	} {
		if _, err := New(a, cfg); !errors.Is(err, idauth.ErrConfig) {
			t.Fatal("accepted invalid config")
		}
	}
	a, _ = idauth.New(idauth.Config{DB: &store{}, Session: idauth.SessionConfig{Validation: []string{"ip"}}})
	if _, err := New(a, Config{Secret: secret}); !errors.Is(err, idauth.ErrConfig) {
		t.Fatal("IP policy")
	}
}
