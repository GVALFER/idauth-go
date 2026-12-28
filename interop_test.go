//go:build interop

package idauth_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/GVALFER/idauth-go"
	"github.com/GVALFER/idauth-go/middleware"
	"github.com/GVALFER/idauth-go/social"
)

type sessions = idauth.Store

type bridgeDB struct {
	sessions
	social.Store
	row     idauth.Record
	account idauth.Account
	calls   int
}

func (d *bridgeDB) Create(_ context.Context, row idauth.Record) error { d.row = row; return nil }
func (d *bridgeDB) FindToken(_ context.Context, hash string) (*idauth.ActiveSession, idauth.Access, error) {
	d.calls++
	if hash != d.row.TokenHash {
		return nil, idauth.Access{}, nil
	}
	return &d.row.ActiveSession, idauth.Access{Allowed: true, Account: d.account}, nil
}

func bridge(t *testing.T, input, output any) {
	t.Helper()
	data, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "node", "../idauth-js/specs/interop.mjs")
	cmd.Stdin = bytes.NewReader(data)
	cmd.Stderr = os.Stderr
	raw, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, output); err != nil {
		t.Fatal(err)
	}
}

func TestInterop(t *testing.T) {
	ctx := t.Context()
	const secret = "interop-test-secret-0123456789abcdef"
	const password = "valid UTF-8 €🔒"
	client := idauth.Client{Agent: "test agent", IP: "::1"}
	input := map[string]any{"secret": secret, "password": password, "client": client}
	var js struct {
		ArgonHash, BcryptHash, Token, Cookie, State, Social, Challenge string
		Row                                                            idauth.Record
		Account                                                        idauth.Account
	}
	bridge(t, input, &js)
	db := &bridgeDB{row: js.Row, account: js.Account}
	auth, err := idauth.New(idauth.Config{DB: db})
	if err != nil {
		t.Fatal(err)
	}
	bcrypt, err := idauth.New(idauth.Config{DB: db, Password: idauth.PasswordConfig{Algorithm: "bcrypt", Rounds: 4}})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := auth.Password.Verify(password, js.ArgonHash); !ok || err != nil {
		t.Fatal("JS Argon2id", err)
	}
	if ok, err := bcrypt.Password.Verify(password, js.BcryptHash); !ok || err != nil {
		t.Fatal("JS bcrypt", err)
	}
	resolved, err := auth.Session.Resolve(ctx, idauth.SessionInput{Token: js.Token, Client: client})
	if err != nil || resolved == nil || resolved.Session.ID != js.Row.ID {
		t.Fatal("JS session", err)
	}
	config := middleware.Config{Secret: secret, CacheTTL: time.Minute, GetIP: func(*http.Request) string { return client.IP }}
	m, err := middleware.New(auth, config)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("User-Agent", client.Agent)
	req.AddCookie(&http.Cookie{Name: "__ses", Value: js.Token})
	req.AddCookie(&http.Cookie{Name: "__ctx", Value: js.Cookie})
	hit, err := m.Resolve(httptest.NewRecorder(), req)
	if err != nil || hit == nil || db.calls != 1 || hit.Account != js.Account || hit.Session.Client != client.Normalize() {
		t.Fatal("JS cache", err)
	}
	var challenge string
	provider := social.Provider{
		ID:               "github",
		CallbackURL:      "https://example.org/callback",
		AuthorizationURL: func(state, pkce string) string { challenge = pkce; return "https://example.org/?state=" + state },
		Identity: func(_ context.Context, _, verifier string) (social.Identity, error) {
			digest := sha256.Sum256([]byte(verifier))
			challenge = base64.RawURLEncoding.EncodeToString(digest[:])
			return social.Identity{}, social.ErrProvider
		},
	}
	service, err := social.New(social.Config{DB: db, HTTP: config, Providers: []social.Provider{provider}})
	if err != nil {
		t.Fatal(err)
	}
	callback := httptest.NewRequest("GET", "/callback?code=code&state="+js.State, nil)
	callback.SetPathValue("provider", "github")
	callback.SetPathValue("action", "callback")
	callback.AddCookie(&http.Cookie{Name: "__soc", Value: js.Social})
	if _, err := service.Handle(httptest.NewRecorder(), callback); err != nil || challenge != js.Challenge {
		t.Fatal("JS PKCE", err)
	}
	start := httptest.NewRequest("GET", "/start?returnTo=/home&errorTo=/login", nil)
	start.SetPathValue("provider", "github")
	start.SetPathValue("action", "start")
	first := httptest.NewRecorder()
	if _, err := service.Handle(first, start); err != nil {
		t.Fatal(err)
	}
	location, err := url.Parse(first.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	created, err := m.Create(w, req, js.Account.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	cookies := w.Result().Cookies()
	argonHash, err := auth.Password.Hash(password)
	if err != nil {
		t.Fatal(err)
	}
	bcryptHash, err := bcrypt.Password.Hash(password)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := m.Renew(w, r); err != nil || r.Method != "POST" {
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(204)
	}))
	defer server.Close()
	input["renewUrl"] = server.URL
	input["fromGo"] = map[string]string{
		"argonHash": argonHash, "bcryptHash": bcryptHash,
		"token": cookies[0].Value, "cookie": cookies[1].Value,
		"state": location.Query().Get("state"), "social": first.Result().Cookies()[0].Value,
	}
	var result struct{ ID, Verifier string }
	bridge(t, input, &result)
	digest := sha256.Sum256([]byte(result.Verifier))
	if result.ID != created.Session.ID || base64.RawURLEncoding.EncodeToString(digest[:]) != challenge {
		t.Fatal("Go cookie or PKCE mismatch")
	}
}
