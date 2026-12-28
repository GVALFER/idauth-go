package examples

import (
	"errors"
	"net/http"

	"github.com/GVALFER/idauth-go/middleware"
	"github.com/GVALFER/idauth-go/providers"
	"github.com/GVALFER/idauth-go/social"
)

// MountSocial uses the same store and HTTP configuration as the session middleware.
func MountSocial(mux *http.ServeMux, db social.Store, sessions *middleware.Middleware, cfg middleware.Config, google providers.Config) error {
	provider, err := providers.Google(google)
	if err != nil {
		return err
	}
	login, err := social.New(social.Config{
		DB:        db,
		HTTP:      cfg,
		Providers: []social.Provider{provider},
	})
	if err != nil {
		return err
	}
	mux.HandleFunc("GET /auth/social/{provider}/{action}", func(w http.ResponseWriter, r *http.Request) {
		result, err := login.Handle(w, r)
		if errors.Is(err, social.ErrState) || errors.Is(err, social.ErrProvider) {
			http.Error(w, "Invalid sign-in request", http.StatusBadRequest)
			return
		}
		if err != nil {
			respond(w, err)
			return
		}
		if result == nil {
			return
		}
		if _, err := sessions.Create(w, r, result.Account.ID, ""); err != nil {
			respond(w, err)
			return
		}
		http.Redirect(w, r, result.ReturnTo, http.StatusSeeOther)
	})
	return nil
}
