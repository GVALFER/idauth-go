// Package idauth implements server-side password and opaque session authentication.
package idauth

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"time"
)

var (
	ErrConfig   = errors.New("AUTH_CONFIG_INVALID")
	ErrPassword = errors.New("PASSWORD_INPUT_INVALID")
	ErrClient   = errors.New("SESSION_CLIENT_MISMATCH")
	ErrData     = errors.New("SESSION_DATA_INVALID")
	ErrInvalid  = errors.New("SESSION_INVALID")
	ErrNotFound = errors.New("SESSION_NOT_FOUND")
	ErrDB       = errors.New("DB_UNAVAILABLE")
)

type Config struct {
	DB       Store
	Session  SessionConfig
	Password PasswordConfig
}

type SessionConfig struct {
	TTL, RenewInterval, MaxLifetime time.Duration
	// Nil requires the full User-Agent. An explicit empty slice disables client checks.
	Validation []string
}

type Auth struct {
	Password *Passwords
	Session  *Sessions
}

func New(c Config) (*Auth, error) {
	if c.DB == nil {
		return nil, fmt.Errorf("%w: missing session store", ErrConfig)
	}
	s := c.Session
	s.TTL = cmp.Or(s.TTL, 7*24*time.Hour)
	s.RenewInterval = cmp.Or(s.RenewInterval, 24*time.Hour)
	s.MaxLifetime = cmp.Or(s.MaxLifetime, 30*24*time.Hour)
	if s.TTL < time.Minute || s.TTL > s.MaxLifetime || s.MaxLifetime > 365*24*time.Hour ||
		s.RenewInterval < time.Second || s.RenewInterval >= s.TTL ||
		s.TTL%time.Second != 0 || s.MaxLifetime%time.Second != 0 || s.RenewInterval%time.Second != 0 {
		return nil, fmt.Errorf("%w: invalid session duration", ErrConfig)
	}
	if s.Validation == nil {
		s.Validation = []string{"agent"}
	}
	for i, key := range s.Validation {
		if (key != "agent" && key != "ip" && key != "platform") || slices.Contains(s.Validation[:i], key) {
			return nil, fmt.Errorf("%w: invalid session validation field", ErrConfig)
		}
	}
	s.Validation = slices.Clone(s.Validation)
	passwords, err := newPasswords(c.Password)
	if err != nil {
		return nil, err
	}
	return &Auth{
		Password: passwords,
		Session: &Sessions{
			db:     c.DB,
			config: s,
			now:    time.Now,
		},
	}, nil
}

func (s *Sessions) Config() SessionConfig {
	c := s.config
	c.Validation = slices.Clone(c.Validation)
	return c
}
