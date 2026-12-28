// Package middleware connects idauth sessions to net/http.
package middleware

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/GVALFER/idauth-go"
	"github.com/GVALFER/idauth-go/internal/wire"
)

type Config struct {
	Secret                                 string
	CacheTTL                               time.Duration
	SessionName, ContextName, Domain, Path string
	SameSite                               http.SameSite
	Insecure                               bool
	GetIP                                  func(*http.Request) string
}

type Middleware struct {
	cfg                      Config
	sessions                 *idauth.Sessions
	session                  idauth.SessionConfig
	tokenCookie, stateCookie http.Cookie
	now                      func() time.Time
}

func New(auth *idauth.Auth, c Config) (*Middleware, error) {
	if auth == nil || auth.Session == nil || len(c.Secret) < 32 {
		return nil, fmt.Errorf("%w: sessions and a secret of at least 32 bytes are required", idauth.ErrConfig)
	}
	s := auth.Session.Config()
	if slices.Contains(s.Validation, "ip") && c.GetIP == nil {
		return nil, fmt.Errorf("%w: IP validation requires GetIP", idauth.ErrConfig)
	}
	if c.CacheTTL < 0 || c.CacheTTL%time.Second != 0 || c.CacheTTL > s.TTL {
		return nil, fmt.Errorf("%w: invalid cache TTL", idauth.ErrConfig)
	}
	c.SessionName = cmp.Or(c.SessionName, "__ses")
	c.ContextName = cmp.Or(c.ContextName, "__ctx")
	token, ok := wire.Cookie(c.SessionName, c.Domain, c.Path, c.Insecure, c.SameSite)
	state, valid := wire.Cookie(c.ContextName, c.Domain, c.Path, c.Insecure, c.SameSite)
	if !ok || !valid || token.Name == state.Name {
		return nil, fmt.Errorf("%w: invalid session cookies", idauth.ErrConfig)
	}
	return &Middleware{cfg: c, sessions: auth.Session, session: s, tokenCookie: token, stateCookie: state, now: time.Now}, nil
}

func (m *Middleware) client(r *http.Request) idauth.Client {
	client := idauth.Client{Agent: r.UserAgent(), Platform: r.Header.Get("Sec-CH-UA-Platform")}
	if m.cfg.GetIP != nil {
		client.IP = m.cfg.GetIP(r)
	}
	return client
}

func (m *Middleware) Token(r *http.Request) string {
	token := wire.Value(r, m.tokenCookie)
	if !wire.Valid(token) {
		return ""
	}
	return token
}

func (m *Middleware) Clear(w http.ResponseWriter) {
	wire.Clear(w, m.tokenCookie)
	wire.Clear(w, m.stateCookie)
}

func (m *Middleware) write(w http.ResponseWriter, token string, v *idauth.Resolved, cache, both bool) error {
	value, err := m.encode(token, v, cache)
	if err != nil {
		return err
	}
	if both {
		wire.Set(w, m.tokenCookie, token, v.Session.ExpiresAt)
	}
	wire.Set(w, m.stateCookie, value, v.Session.ExpiresAt)
	return nil
}

// Create issues cookies after the application has authenticated the account.
func (m *Middleware) Create(w http.ResponseWriter, r *http.Request, accountID, country string) (*idauth.Resolved, error) {
	created, err := m.sessions.Create(r.Context(), idauth.CreateSession{AccountID: accountID, Client: m.client(r), Country: country})
	if err != nil {
		return nil, err
	}
	if err := m.write(w, created.Token, &created.Resolved, true, true); err != nil {
		return nil, err
	}
	return &created.Resolved, nil
}

func (m *Middleware) Resolve(w http.ResponseWriter, r *http.Request) (*idauth.Resolved, error) {
	return m.resolve(w, r, false)
}

// Renew checks the database even when a signed cache is present.
func (m *Middleware) Renew(w http.ResponseWriter, r *http.Request) (*idauth.Resolved, error) {
	return m.resolve(w, r, true)
}

func (m *Middleware) resolve(w http.ResponseWriter, r *http.Request, explicit bool) (*idauth.Resolved, error) {
	token := m.Token(r)
	if token == "" {
		m.Clear(w)
		return nil, idauth.ErrInvalid
	}
	input := idauth.SessionInput{Token: token, Client: m.client(r)}
	cache := (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.Header.Get("Upgrade") == ""
	renew := explicit
	if !explicit {
		cached, due := m.read(token, wire.Value(r, m.stateCookie), input.Client, cache)
		if cached != nil {
			return cached, nil
		}
		renew = due
	}
	var value *idauth.Resolved
	var err error
	if renew {
		value, _, err = m.sessions.Renew(r.Context(), input)
	} else {
		value, err = m.sessions.Resolve(r.Context(), input)
	}
	if err != nil {
		if errors.Is(err, idauth.ErrClient) {
			m.Clear(w)
		}
		return nil, err
	}
	if value == nil {
		m.Clear(w)
		return nil, idauth.ErrInvalid
	}
	if renew || m.cfg.CacheTTL > 0 {
		if err := m.write(w, token, value, explicit || cache, renew); err != nil {
			return nil, err
		}
	}
	return value, nil
}

func (m *Middleware) Revoke(w http.ResponseWriter, r *http.Request) ([]string, error) {
	ids, err := m.sessions.RevokeToken(r.Context(), m.Token(r))
	if err != nil {
		return nil, err
	}
	m.Clear(w)
	return ids, nil
}

type sessionKey struct{}

// Current returns the account and session established by Require.
func Current(r *http.Request) (*idauth.Resolved, bool) {
	value, ok := r.Context().Value(sessionKey{}).(*idauth.Resolved)
	return value, ok
}

func (m *Middleware) Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		value, err := m.Resolve(w, r)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, idauth.ErrInvalid) || errors.Is(err, idauth.ErrClient) {
				status = http.StatusUnauthorized
			}
			http.Error(w, http.StatusText(status), status)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionKey{}, value)))
	})
}
