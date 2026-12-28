// Package social handles OAuth login, account linking and optional registration.
// Applications decide when to issue a session after a successful callback.
package social

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/GVALFER/idauth-go"
	"github.com/GVALFER/idauth-go/internal/wire"
	"github.com/GVALFER/idauth-go/middleware"
)

var (
	ErrAccount      = errors.New("SOCIAL_ACCOUNT_INVALID")
	ErrNotFound     = errors.New("SOCIAL_ACCOUNT_NOT_FOUND")
	ErrEmail        = errors.New("SOCIAL_EMAIL_INVALID")
	ErrMismatch     = errors.New("SOCIAL_EMAIL_MISMATCH")
	ErrProvider     = errors.New("SOCIAL_PROVIDER_ERROR")
	ErrRegistration = errors.New("SOCIAL_REGISTRATION_INVALID")
	ErrState        = errors.New("SOCIAL_STATE_INVALID")
)

type Identity struct {
	Provider   string  `json:"provider"`
	ProviderID string  `json:"providerId"`
	Email      string  `json:"email"`
	Name       string  `json:"name"`
	Username   *string `json:"username"`
	AvatarURL  *string `json:"avatarUrl"`
}

// Provider must only return identities with verified email addresses.
type Provider struct {
	ID               string
	CallbackURL      string
	AuthorizationURL func(state, challenge string) string
	Identity         func(ctx context.Context, code, verifier string) (Identity, error)
}

type Store interface {
	FindAccount(ctx context.Context, accountID string) (*idauth.Access, error)
	FindEmail(ctx context.Context, email string) (*idauth.Access, error)
	FindSocial(ctx context.Context, provider, providerID string) (*idauth.Access, error)
	CreateSocial(ctx context.Context, accountID, provider, providerID string) error
	CreateAccount(ctx context.Context, email, name string) (string, error)
}

type Registration struct {
	CreateAccount func(ctx context.Context, identity Identity, data any) (string, error)
}

type Config struct {
	DB           Store
	HTTP         middleware.Config
	CookieName   string
	Providers    []Provider
	Registration *Registration
}

type Service struct {
	db           Store
	providers    map[string]Provider
	registration *Registration
	cookie       http.Cookie
	secret       string
	now          func() time.Time
}

type Authenticated struct {
	Account    idauth.Account
	Identity   Identity
	Registered bool
	ReturnTo   string
}

func New(c Config) (*Service, error) {
	h := c.HTTP
	name := cmp.Or(c.CookieName, "__soc")
	cookie, ok := wire.Cookie(name, h.Domain, h.Path, h.Insecure, h.SameSite)
	if !ok || h.SameSite == http.SameSiteStrictMode || len(h.Secret) < 32 || c.DB == nil || len(c.Providers) == 0 ||
		name == cmp.Or(h.SessionName, "__ses") || name == cmp.Or(h.ContextName, "__ctx") {
		return nil, idauth.ErrConfig
	}
	providers := make(map[string]Provider)
	for _, p := range c.Providers {
		u, err := url.Parse(p.CallbackURL)
		if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") ||
			(p.ID != "google" && p.ID != "github" && p.ID != "x") || providers[p.ID].ID != "" ||
			p.AuthorizationURL == nil || p.Identity == nil {
			return nil, idauth.ErrConfig
		}
		providers[p.ID] = p
	}
	if c.Registration != nil {
		registration := *c.Registration
		c.Registration = &registration
	}
	return &Service{
		db:           c.DB,
		providers:    providers,
		registration: c.Registration,
		cookie:       cookie,
		secret:       h.Secret,
		now:          time.Now,
	}, nil
}

var emailPattern = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)

func validIdentity(i Identity) bool {
	return i.ProviderID != "" && i.Name != "" && emailPattern.MatchString(i.Email)
}

func (s *Service) link(ctx context.Context, a *idauth.Access, i Identity, linked bool) (idauth.Account, error) {
	if a == nil || !a.Allowed || a.Account.ID == "" {
		return idauth.Account{}, ErrAccount
	}
	if !strings.EqualFold(strings.TrimSpace(a.Account.Email), i.Email) {
		return idauth.Account{}, ErrMismatch
	}
	if !linked {
		if err := s.db.CreateSocial(ctx, a.Account.ID, i.Provider, i.ProviderID); err != nil {
			return idauth.Account{}, idauth.ErrDB
		}
	}
	return a.Account, nil
}

func (s *Service) find(ctx context.Context, i Identity) (idauth.Account, error) {
	a, err := s.db.FindSocial(ctx, i.Provider, i.ProviderID)
	if err != nil {
		return idauth.Account{}, idauth.ErrDB
	}
	if a != nil {
		return s.link(ctx, a, i, true)
	}
	a, err = s.db.FindEmail(ctx, i.Email)
	if err != nil {
		return idauth.Account{}, idauth.ErrDB
	}
	if a == nil {
		return idauth.Account{}, ErrNotFound
	}
	return s.link(ctx, a, i, false)
}

func (s *Service) register(ctx context.Context, i Identity, data any) (idauth.Account, error) {
	if s.registration == nil {
		return idauth.Account{}, ErrNotFound
	}
	var id string
	var err error
	if create := s.registration.CreateAccount; create != nil {
		id, err = create(ctx, i, data)
		if err != nil {
			return idauth.Account{}, err
		}
	} else {
		id, err = s.db.CreateAccount(ctx, i.Email, i.Name)
		if err != nil {
			return idauth.Account{}, idauth.ErrDB
		}
	}
	if id == "" {
		return idauth.Account{}, ErrRegistration
	}
	a, err := s.db.FindAccount(ctx, id)
	if err != nil {
		return idauth.Account{}, idauth.ErrDB
	}
	if a != nil && a.Account.ID != id {
		return idauth.Account{}, ErrAccount
	}
	return s.link(ctx, a, i, false)
}
