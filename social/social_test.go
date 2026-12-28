package social

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/GVALFER/idauth-go"
	"github.com/GVALFER/idauth-go/middleware"
)

type testDB struct {
	access *idauth.Access
	linked bool
}

func (d *testDB) FindAccount(context.Context, string) (*idauth.Access, error) { return d.access, nil }
func (d *testDB) FindEmail(context.Context, string) (*idauth.Access, error)   { return d.access, nil }
func (d *testDB) FindSocial(context.Context, string, string) (*idauth.Access, error) {
	if d.linked {
		return d.access, nil
	}
	return nil, nil
}
func (d *testDB) CreateAccount(_ context.Context, email, name string) (string, error) {
	d.access = &idauth.Access{Allowed: true, Account: idauth.Account{ID: "a", Email: email, User: idauth.User{ID: "u", Name: name}}}
	return "a", nil
}
func (d *testDB) CreateSocial(context.Context, string, string, string) error {
	d.linked = true
	return nil
}

func config(db *testDB) Config {
	return Config{
		DB:   db,
		HTTP: middleware.Config{Secret: "0123456789abcdef0123456789abcdef"},
		Providers: []Provider{{
			ID:          "google",
			CallbackURL: "https://example.org/callback",
			AuthorizationURL: func(state, challenge string) string {
				return "https://example.org/?state=" + state + "&challenge=" + challenge
			},
			Identity: func(context.Context, string, string) (Identity, error) {
				return Identity{Provider: "google", ProviderID: "123", Email: "a@example.org", Name: "Name"}, nil
			},
		}},
	}
}

func begin(t *testing.T, s *Service, extra string) *http.Request {
	t.Helper()
	r := httptest.NewRequest("GET", "/start?returnTo=/home&errorTo=/login"+extra, nil)
	r.SetPathValue("provider", "google")
	r.SetPathValue("action", "start")
	w := httptest.NewRecorder()
	if _, err := s.Handle(w, r); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(w.Header().Get("Location"))
	if err != nil || len(u.Query().Get("challenge")) != 43 {
		t.Fatal("start", err)
	}
	r = httptest.NewRequest("GET", "/callback?code=ok&state="+u.Query().Get("state")+"&returnTo=//invalid.example", nil)
	r.SetPathValue("provider", "google")
	r.SetPathValue("action", "callback")
	c := w.Result().Cookies()[0]
	if c.Name != "__soc" || !c.HttpOnly || !c.Secure {
		t.Fatal("transaction cookie")
	}
	r.AddCookie(c)
	return r
}

func TestState(t *testing.T) {
	for _, path := range []string{"", "//example.org", "https://example.org", "/\\evil", "/%2fevil", "/bad\npath"} {
		if local(path) {
			t.Errorf("accepted %q", path)
		}
	}
	cfg := config(&testDB{})
	cfg.HTTP.SameSite = http.SameSiteStrictMode
	if _, err := New(cfg); err == nil {
		t.Fatal("strict cookie")
	}
	cfg.HTTP.SameSite = 0
	cfg.CookieName = "__ses"
	if _, err := New(cfg); err == nil {
		t.Fatal("name collision")
	}
	cfg.CookieName = ""
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := begin(t, s, "")
	r.URL.RawQuery = "state=bad"
	if _, err := s.Handle(httptest.NewRecorder(), r); err != ErrState {
		t.Fatal("invalid state")
	}
	r = begin(t, s, "")
	r.Header.Set("Cookie", r.Header.Get("Cookie")+"a")
	if _, err := s.Handle(httptest.NewRecorder(), r); err != ErrState {
		t.Fatal("tampered cookie")
	}
	r = begin(t, s, "")
	s.now = func() time.Time { return time.Now().Add(10 * time.Minute) }
	if _, err := s.Handle(httptest.NewRecorder(), r); err != ErrState {
		t.Fatal("expired state")
	}
}

func TestLinkAndRegistration(t *testing.T) {
	db := &testDB{}
	cfg := config(db)
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	if got, err := s.Handle(w, begin(t, s, "&intent=register")); got != nil || err != nil || w.Header().Get("Location") != "/login?error=SOCIAL_ACCOUNT_NOT_FOUND" {
		t.Fatal("disabled registration", err)
	}
	cfg.Registration = &Registration{}
	s, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := s.Handle(httptest.NewRecorder(), begin(t, s, "&intent=register"))
	if err != nil || result == nil || !result.Registered || !db.linked || result.ReturnTo != "/home" {
		t.Fatal("registration", err)
	}
	db.linked = false
	result, err = s.Handle(httptest.NewRecorder(), begin(t, s, ""))
	if err != nil || result == nil || result.Registered || !db.linked {
		t.Fatal("link by email", err)
	}
	db.access.Account.Email = "other@example.org"
	w = httptest.NewRecorder()
	if got, err := s.Handle(w, begin(t, s, "")); got != nil || err != nil || w.Header().Get("Location") != "/login?error=SOCIAL_EMAIL_MISMATCH" {
		t.Fatal("mismatched email", err)
	}
	db.access.Allowed = false
	w = httptest.NewRecorder()
	if got, err := s.Handle(w, begin(t, s, "")); got != nil || err != nil || w.Header().Get("Location") != "/login?error=SOCIAL_ACCOUNT_INVALID" {
		t.Fatal("disabled account", err)
	}
}

func TestCustomRegistration(t *testing.T) {
	db := &testDB{}
	cfg := config(db)
	cfg.Registration = &Registration{CreateAccount: func(ctx context.Context, i Identity, data any) (string, error) {
		if data != "form" {
			t.Fatal("missing data")
		}
		return db.CreateAccount(ctx, i.Email, i.Name)
	}}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	got, err := s.Handle(w, begin(t, s, "&intent=register&registerTo=/profile"))
	if err != nil || got != nil || w.Header().Get("Location") != "/profile" {
		t.Fatal("registration redirect", err)
	}
	r := httptest.NewRequest("POST", "/profile", nil)
	r.AddCookie(w.Result().Cookies()[0])
	if i, err := s.GetRegistration(httptest.NewRecorder(), r); err != nil || i.Email != "a@example.org" {
		t.Fatal("missing pending identity", err)
	}
	got, err = s.CompleteRegistration(httptest.NewRecorder(), r, "form")
	if err != nil || got == nil || !got.Registered || !db.linked {
		t.Fatal("custom account", err)
	}
}
