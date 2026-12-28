// Package providers supplies OAuth providers for the idauth social package.
package providers

import (
	"cmp"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/GVALFER/idauth-go"
	"github.com/GVALFER/idauth-go/social"
)

type Config struct {
	ClientID, ClientSecret, CallbackURL string
}

type endpoints struct {
	id, authorize, token, profile, scope string
}

func Google(c Config) (social.Provider, error) {
	return provider(c, endpoints{
		id:        "google",
		authorize: "https://accounts.google.com/o/oauth2/v2/auth",
		token:     "https://oauth2.googleapis.com/token",
		profile:   "https://openidconnect.googleapis.com/v1/userinfo",
		scope:     "openid email profile",
	})
}

func GitHub(c Config) (social.Provider, error) {
	return provider(c, endpoints{
		id:        "github",
		authorize: "https://github.com/login/oauth/authorize",
		token:     "https://github.com/login/oauth/access_token",
		profile:   "https://api.github.com/user",
		scope:     "read:user user:email",
	})
}

func X(c Config) (social.Provider, error) {
	return provider(c, endpoints{
		id:        "x",
		authorize: "https://x.com/i/oauth2/authorize",
		token:     "https://api.x.com/2/oauth2/token",
		profile:   "https://api.x.com/2/users/me?user.fields=id,name,username,profile_image_url,confirmed_email",
		scope:     "tweet.read users.read users.email",
	})
}

func provider(c Config, e endpoints) (social.Provider, error) {
	u, err := url.Parse(c.CallbackURL)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") ||
		strings.TrimSpace(c.ClientID) == "" || strings.TrimSpace(c.ClientSecret) == "" {
		return social.Provider{}, idauth.ErrConfig
	}
	return social.Provider{
		ID:          e.id,
		CallbackURL: c.CallbackURL,
		AuthorizationURL: func(state, challenge string) string {
			query := url.Values{
				"response_type":         {"code"},
				"client_id":             {c.ClientID},
				"scope":                 {e.scope},
				"redirect_uri":          {c.CallbackURL},
				"state":                 {state},
				"code_challenge":        {challenge},
				"code_challenge_method": {"S256"},
			}
			return e.authorize + "?" + query.Encode()
		},
		Identity: func(ctx context.Context, code, verifier string) (social.Identity, error) {
			form := url.Values{
				"client_id":     {c.ClientID},
				"redirect_uri":  {c.CallbackURL},
				"code":          {code},
				"code_verifier": {verifier},
			}
			if e.id != "github" {
				form.Set("grant_type", "authorization_code")
			}
			if e.id != "x" {
				form.Set("client_secret", c.ClientSecret)
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.token, strings.NewReader(form.Encode()))
			if err != nil {
				return social.Identity{}, social.ErrProvider
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Accept", "application/json")
			if e.id == "x" {
				req.SetBasicAuth(c.ClientID, c.ClientSecret)
			}
			var result struct {
				Token string `json:"access_token"`
				Error string `json:"error"`
			}
			if err := request(req, &result); err != nil || result.Token == "" || result.Error != "" {
				return social.Identity{}, social.ErrProvider
			}
			return e.identity(ctx, result.Token)
		},
	}, nil
}

var client = &http.Client{
	Timeout:       10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func request(req *http.Request, result any) error {
	resp, err := client.Do(req)
	if err != nil {
		return social.ErrProvider
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return social.ErrProvider
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || json.Unmarshal(body, result) != nil {
		return social.ErrProvider
	}
	return nil
}

func optional(value string) *string {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	return &value
}

func (e endpoints) identity(ctx context.Context, token string) (social.Identity, error) {
	get := func(path string, dest any) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, path, nil)
		if err != nil {
			return social.ErrProvider
		}
		req.Header.Set("Authorization", "Bearer "+token)
		if e.id == "github" {
			req.Header.Set("Accept", "application/vnd.github+json")
			req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		}
		return request(req, dest)
	}
	var id, email, name, username, avatar string
	switch e.id {
	case "google":
		var profile struct {
			Sub, Name, Email, Picture string
			Verified                  bool `json:"email_verified"`
		}
		if err := get(e.profile, &profile); err != nil {
			return social.Identity{}, err
		}
		if !profile.Verified {
			return social.Identity{}, social.ErrEmail
		}
		id, email, name, avatar = profile.Sub, profile.Email, profile.Name, profile.Picture
	case "github":
		var profile struct {
			ID          json.Number
			Name, Login string
			Avatar      string `json:"avatar_url"`
		}
		if err := get(e.profile, &profile); err != nil {
			return social.Identity{}, err
		}
		var emails []struct {
			Email             string
			Primary, Verified bool
		}
		if err := get(e.profile+"/emails", &emails); err != nil {
			return social.Identity{}, err
		}
		for _, address := range emails {
			if address.Verified && (address.Primary || email == "") {
				email = address.Email
				if address.Primary {
					break
				}
			}
		}
		id, name, username, avatar = profile.ID.String(), profile.Name, profile.Login, profile.Avatar
	case "x":
		var profile struct {
			Data struct {
				ID, Name, Username string
				Avatar             string `json:"profile_image_url"`
				Email              string `json:"confirmed_email"`
			}
		}
		if err := get(e.profile, &profile); err != nil {
			return social.Identity{}, err
		}
		data := profile.Data
		id, email, name, username, avatar = data.ID, data.Email, data.Name, data.Username, data.Avatar
	}
	email = strings.ToLower(strings.TrimSpace(email))
	local, _, ok := strings.Cut(email, "@")
	if !ok || local == "" || strings.TrimSpace(id) == "" {
		return social.Identity{}, social.ErrEmail
	}
	return social.Identity{
		Provider:   e.id,
		ProviderID: strings.TrimSpace(id),
		Email:      email,
		Name:       cmp.Or(strings.TrimSpace(name), strings.TrimSpace(username), local),
		Username:   optional(username),
		AvatarURL:  optional(avatar),
	}, nil
}
