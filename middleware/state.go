package middleware

import (
	"time"

	"github.com/GVALFER/idauth-go"
	"github.com/GVALFER/idauth-go/internal/wire"
)

type state struct {
	Cache *cache `json:"cache"`
	Exp   int64  `json:"exp"`
	Renew int64  `json:"renew"`
}

type cache struct {
	Exp  int64 `json:"exp"`
	Data struct {
		Account idauth.Account `json:"account"`
		Session struct {
			ID      string `json:"id"`
			Created int64  `json:"created"`
			Client  struct {
				Agent    *string `json:"agent"`
				IP       *string `json:"ip"`
				Platform *string `json:"platform"`
			} `json:"client"`
		} `json:"session"`
	} `json:"data"`
}

func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func scope(token string) string { return "auth/session-context\x00" + token }

func (m *Middleware) encode(token string, v *idauth.Resolved, useCache bool) (string, error) {
	s := v.Session
	payload := state{Exp: s.ExpiresAt.Unix(), Renew: s.RenewAt.Unix()}
	if useCache && m.cfg.CacheTTL > 0 {
		c := &cache{Exp: min(m.now().Add(m.cfg.CacheTTL).Unix(), payload.Exp)}
		c.Data.Account = v.Account
		stored := &c.Data.Session
		stored.ID = s.ID
		stored.Created = s.CreatedAt.Unix()
		stored.Client.Agent = nullable(s.Client.Agent)
		stored.Client.IP = nullable(s.Client.IP)
		stored.Client.Platform = nullable(s.Client.Platform)
		payload.Cache = c
	}
	return wire.Sign(m.cfg.Secret, scope(token), payload)
}

func (m *Middleware) read(token, value string, client idauth.Client, allowCache bool) (*idauth.Resolved, bool) {
	var p state
	now := m.now().Unix()
	if !wire.Read(m.cfg.Secret, scope(token), value, &p) || p.Renew <= now || p.Renew > p.Exp || p.Exp > 253402300799 {
		return nil, true
	}
	c := p.Cache
	if !allowCache || m.cfg.CacheTTL == 0 || c == nil || c.Exp <= now || c.Exp > p.Exp ||
		c.Exp > now+int64(m.cfg.CacheTTL/time.Second) {
		return nil, false
	}
	a, s := c.Data.Account, c.Data.Session
	var stored idauth.Client
	if s.Client.Agent != nil {
		stored.Agent = *s.Client.Agent
	}
	if s.Client.IP != nil {
		stored.IP = *s.Client.IP
	}
	if s.Client.Platform != nil {
		stored.Platform = *s.Client.Platform
	}
	if a.ID == "" || a.Email == "" || a.User.ID == "" || s.ID == "" || s.Created <= 0 || s.Created > now ||
		p.Exp > s.Created+int64(m.session.MaxLifetime/time.Second) || !client.Normalize().Matches(stored, m.session.Validation) {
		return nil, false
	}
	return &idauth.Resolved{
		Account: a,
		Session: idauth.Session{
			ID:        s.ID,
			AccountID: a.ID,
			Client:    stored,
			CreatedAt: time.Unix(s.Created, 0).UTC(),
			ExpiresAt: time.Unix(p.Exp, 0).UTC(),
			RenewAt:   time.Unix(p.Renew, 0).UTC(),
		},
	}, false
}
