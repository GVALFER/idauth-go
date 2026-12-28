// Package examples shows how an application can mount idauth on net/http.
// Configure TLS, request limits, CSRF protection and rate limiting in the application.
package examples

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/GVALFER/idauth-go"
	"github.com/GVALFER/idauth-go/middleware"
	"github.com/GVALFER/idauth-go/mysql"
)

func Routes(db *sql.DB, secret string) (http.Handler, error) {
	store, err := mysql.New(db)
	if err != nil {
		return nil, err
	}
	auth, err := idauth.New(idauth.Config{DB: store})
	if err != nil {
		return nil, err
	}
	sessions, err := middleware.New(auth, middleware.Config{Secret: secret})
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		var input struct{ Email, Password string }
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&input); err != nil {
			http.Error(w, "Invalid request", http.StatusBadRequest)
			return
		}
		var id string
		var hash sql.NullString
		err := db.QueryRowContext(r.Context(),
			"SELECT id, password_hash FROM user_accounts WHERE email=?", input.Email,
		).Scan(&id, &hash)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "Login unavailable", http.StatusServiceUnavailable)
			return
		}
		ok, err := auth.Password.Verify(input.Password, hash.String)
		if err != nil || !ok || id == "" {
			http.Error(w, "Invalid credentials", http.StatusUnauthorized)
			return
		}
		_, err = sessions.Create(w, r, id, "")
		respond(w, err)
	})
	mux.Handle("GET /me", sessions.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		current, _ := middleware.Current(r)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(current.Account)
	})))
	mux.HandleFunc("POST /renew", func(w http.ResponseWriter, r *http.Request) {
		_, err := sessions.Renew(w, r)
		respond(w, err)
	})
	mux.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) {
		_, err := sessions.Revoke(w, r)
		respond(w, err)
	})
	return mux, nil
}

func respond(w http.ResponseWriter, err error) {
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, idauth.ErrInvalid), errors.Is(err, idauth.ErrClient), errors.Is(err, idauth.ErrData):
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
	default:
		http.Error(w, "Authentication unavailable", http.StatusServiceUnavailable)
	}
}
