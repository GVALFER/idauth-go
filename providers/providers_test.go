package providers

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/GVALFER/idauth-go/social"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestProviders(t *testing.T) {
	cfg := Config{ClientID: "app", ClientSecret: "private", CallbackURL: "https://example.org/callback"}
	if _, err := Google(Config{}); err == nil {
		t.Fatal("empty credentials")
	}
	for _, tc := range []struct {
		id, scope, profile, name string
		create                   func(Config) (social.Provider, error)
	}{
		{"google", "openid email profile", `{"sub":"123","email":"TEST@EXAMPLE.ORG","email_verified":true,"name":"Google"}`, "Google", Google},
		{"github", "read:user user:email", `{"id":123,"login":"GitHub"}`, "GitHub", GitHub},
		{"x", "tweet.read users.read users.email", `{"data":{"id":"123","confirmed_email":"test@example.org","username":"X"}}`, "X", X},
	} {
		t.Run(tc.id, func(t *testing.T) {
			p, err := tc.create(cfg)
			if err != nil {
				t.Fatal(err)
			}
			u, err := url.Parse(p.AuthorizationURL("state", "challenge"))
			if err != nil {
				t.Fatal(err)
			}
			q := u.Query()
			if q.Get("code_challenge_method") != "S256" || q.Get("scope") != tc.scope || q.Get("state") != "state" || q.Get("code_challenge") != "challenge" || q.Has("client_secret") {
				t.Fatal("authorization")
			}
			previous := client.Transport
			t.Cleanup(func() { client.Transport = previous })
			verified := true
			client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
				body := tc.profile
				if r.Method == "POST" {
					if r.FormValue("code_verifier") != "verifier" || r.FormValue("code") != "code" || r.FormValue("redirect_uri") != cfg.CallbackURL {
						t.Fatal("exchange")
					}
					if tc.id == "x" {
						user, pass, ok := r.BasicAuth()
						if !ok || user != cfg.ClientID || pass != cfg.ClientSecret || r.Form.Has("client_secret") {
							t.Fatal("basic credentials")
						}
					} else if r.FormValue("client_secret") != cfg.ClientSecret {
						t.Fatal("client secret")
					}
					body = `{"access_token":"test"}`
				} else {
					if r.Header.Get("Authorization") != "Bearer test" {
						t.Fatal("missing bearer token")
					}
					if r.URL.Path == "/user/emails" {
						body = `[{"email":"alt@example.org","verified":true},{"email":"test@example.org","primary":true,"verified":true}]`
						if !verified {
							body = `[{"email":"test@example.org","primary":true,"verified":false}]`
						}
					} else if !verified && tc.id != "github" {
						body = `{"email":"test@example.org","email_verified":false}`
					}
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
			})
			run := func() (social.Identity, error) { return p.Identity(context.Background(), "code", "verifier") }
			got, err := run()
			if err != nil || got.Name != tc.name || got.Email != "test@example.org" || got.ProviderID != "123" || got.Provider != tc.id {
				t.Fatal("profile mapping", err)
			}
			verified = false
			if _, err := run(); err != social.ErrEmail {
				t.Fatal("unverified email", err)
			}
		})
	}
}
