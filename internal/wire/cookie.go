package wire

import (
	"net/http"
	"strings"
	"time"
)

// Cookie returns a validated template. Callers copy it before each response.
func Cookie(name, domain, path string, insecure bool, sameSite http.SameSite) (http.Cookie, bool) {
	if path == "" {
		path = "/"
	}
	if sameSite == 0 {
		sameSite = http.SameSiteLaxMode
	}
	c := http.Cookie{Name: name, Domain: domain, Path: path, Secure: !insecure, HttpOnly: true, SameSite: sameSite}
	if c.Valid() != nil || !strings.HasPrefix(path, "/") || strings.Contains(path, "<") ||
		sameSite < http.SameSiteLaxMode || sameSite > http.SameSiteNoneMode ||
		(insecure && (sameSite == http.SameSiteNoneMode || strings.HasPrefix(name, "__Secure-"))) ||
		(strings.HasPrefix(name, "__Host-") && (insecure || path != "/" || domain != "")) {
		return http.Cookie{}, false
	}
	return c, true
}

func Value(r *http.Request, c http.Cookie) string {
	cookie, err := r.Cookie(c.Name)
	if err != nil {
		return ""
	}
	return cookie.Value
}

func Set(w http.ResponseWriter, c http.Cookie, value string, expiry time.Time) {
	c.Value = value
	c.Expires = expiry.UTC()
	http.SetCookie(w, &c)
}

func Clear(w http.ResponseWriter, c http.Cookie) {
	c.MaxAge = -1
	Set(w, c, "", time.Unix(0, 0))
}
