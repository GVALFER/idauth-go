package social

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/GVALFER/idauth-go/internal/wire"
)

type transaction struct {
	Kind       string    `json:"kind"`
	Exp        int64     `json:"exp"`
	ReturnTo   string    `json:"returnTo"`
	ErrorTo    string    `json:"errorTo"`
	RegisterTo *string   `json:"registerTo"`
	Intent     string    `json:"intent,omitempty"`
	Provider   string    `json:"provider,omitempty"`
	State      string    `json:"state,omitempty"`
	Verifier   string    `json:"verifier,omitempty"`
	Identity   *Identity `json:"identity,omitempty"`
}

func local(path string) bool {
	if len(path) > 1024 || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "\\\r\n") {
		return false
	}
	u, err := url.Parse(path)
	if err != nil {
		return false
	}
	// Check decoded paths as well as the URL browsers will receive.
	return !u.IsAbs() && !strings.HasPrefix(u.Path, "//") && !strings.ContainsAny(u.Path, "\\\r\n") && u.Host == ""
}

func (tx transaction) validPaths() bool {
	return local(tx.ReturnTo) && local(tx.ErrorTo) && (tx.RegisterTo == nil || local(*tx.RegisterTo))
}

func (s *Service) set(w http.ResponseWriter, tx transaction) error {
	exp := s.now().Add(10 * time.Minute)
	tx.Exp = exp.UnixMilli()
	value, err := wire.Sign(s.secret, "auth/social", tx)
	if err != nil {
		return err
	}
	wire.Set(w, s.cookie, value, exp)
	return nil
}

func (s *Service) read(r *http.Request, kind string) (transaction, bool) {
	var tx transaction
	valid := wire.Read(s.secret, "auth/social", wire.Value(r, s.cookie), &tx) &&
		tx.Kind == kind && tx.Exp > s.now().UnixMilli() && tx.validPaths()
	return tx, valid
}

func (s *Service) start(w http.ResponseWriter, r *http.Request, p Provider) error {
	q := r.URL.Query()
	tx := transaction{
		Kind:     "oauth",
		ReturnTo: strings.TrimSpace(q.Get("returnTo")),
		ErrorTo:  strings.TrimSpace(q.Get("errorTo")),
		Intent:   "login",
		Provider: p.ID,
		State:    wire.Token(),
		Verifier: wire.Token(),
	}
	if q.Has("intent") {
		tx.Intent = q.Get("intent")
	}
	if q.Has("registerTo") {
		path := strings.TrimSpace(q.Get("registerTo"))
		tx.RegisterTo = &path
	}
	if !tx.validPaths() || (tx.Intent != "login" && tx.Intent != "register") {
		return ErrState
	}
	if err := s.set(w, tx); err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(tx.Verifier))
	redirect := p.AuthorizationURL(tx.State, base64.RawURLEncoding.EncodeToString(digest[:]))
	http.Redirect(w, r, redirect, http.StatusFound)
	return nil
}

// Handle serves GET routes ending in /{provider}/{action}. A nil result and
// nil error mean the response was already sent.
func (s *Service) Handle(w http.ResponseWriter, r *http.Request) (*Authenticated, error) {
	p, ok := s.providers[r.PathValue("provider")]
	if !ok {
		return nil, ErrProvider
	}
	switch r.PathValue("action") {
	case "start":
		return nil, s.start(w, r, p)
	case "callback":
	default:
		http.NotFound(w, r)
		return nil, nil
	}
	tx, ok := s.read(r, "oauth")
	q := r.URL.Query()
	state := q.Get("state")
	if !ok || tx.Provider != p.ID || !wire.Valid(state) || !wire.Valid(tx.Verifier) ||
		(tx.Intent != "login" && tx.Intent != "register") || !hmac.Equal([]byte(tx.State), []byte(state)) {
		wire.Clear(w, s.cookie)
		return nil, ErrState
	}
	result, err := s.authenticate(w, r, p, tx)
	if result == nil && err == nil {
		return nil, nil
	}
	wire.Clear(w, s.cookie)
	switch err {
	case ErrAccount, ErrNotFound, ErrEmail, ErrMismatch, ErrProvider, ErrRegistration, ErrState:
		u, _ := url.Parse(tx.ErrorTo)
		values := u.Query()
		values.Set("error", err.Error())
		u.RawQuery = values.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
		return nil, nil
	}
	return result, err
}

func (s *Service) authenticate(w http.ResponseWriter, r *http.Request, p Provider, tx transaction) (*Authenticated, error) {
	q := r.URL.Query()
	if q.Get("error") != "" || q.Get("code") == "" {
		return nil, ErrProvider
	}
	i, err := p.Identity(r.Context(), q.Get("code"), tx.Verifier)
	if err != nil {
		return nil, err
	}
	i.Email = strings.ToLower(strings.TrimSpace(i.Email))
	if i.Provider != p.ID || !validIdentity(i) {
		return nil, ErrEmail
	}
	account, err := s.find(r.Context(), i)
	registered := false
	if err == ErrNotFound && tx.Intent == "register" && s.registration != nil {
		if tx.RegisterTo != nil {
			if s.registration.CreateAccount == nil {
				return nil, ErrRegistration
			}
			pending := transaction{
				Kind:       "registration",
				Identity:   &i,
				ReturnTo:   tx.ReturnTo,
				ErrorTo:    tx.ErrorTo,
				RegisterTo: tx.RegisterTo,
			}
			if err := s.set(w, pending); err != nil {
				return nil, err
			}
			http.Redirect(w, r, *tx.RegisterTo, http.StatusFound)
			return nil, nil
		}
		account, err = s.register(r.Context(), i, nil)
		registered = true
	}
	if err != nil {
		return nil, err
	}
	return &Authenticated{Account: account, Identity: i, Registered: registered, ReturnTo: tx.ReturnTo}, nil
}

func (s *Service) pending(w http.ResponseWriter, r *http.Request) (transaction, error) {
	tx, ok := s.read(r, "registration")
	if !ok || s.registration == nil || s.registration.CreateAccount == nil || tx.Identity == nil ||
		s.providers[tx.Identity.Provider].ID == "" || !validIdentity(*tx.Identity) {
		wire.Clear(w, s.cookie)
		return transaction{}, ErrState
	}
	return tx, nil
}

func (s *Service) GetRegistration(w http.ResponseWriter, r *http.Request) (*Identity, error) {
	tx, err := s.pending(w, r)
	if err != nil {
		return nil, err
	}
	return tx.Identity, nil
}

func (s *Service) CompleteRegistration(w http.ResponseWriter, r *http.Request, data any) (*Authenticated, error) {
	tx, err := s.pending(w, r)
	if err != nil {
		return nil, err
	}
	a, err := s.register(r.Context(), *tx.Identity, data)
	if err != nil {
		return nil, err
	}
	wire.Clear(w, s.cookie)
	return &Authenticated{Account: a, Identity: *tx.Identity, Registered: true, ReturnTo: tx.ReturnTo}, nil
}
