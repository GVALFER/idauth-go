package examples

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/GVALFER/idauth-go"
	"github.com/GVALFER/idauth-go/mysql"
	_ "github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
)

func TestRoutes(t *testing.T) {
	dsn := os.Getenv("IDAUTH_TEST_DSN")
	if dsn == "" {
		t.Skip("requires a disposable database initialized with mysql/schema.sql")
	}
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store, err := mysql.New(db)
	if err != nil {
		t.Fatal(err)
	}
	email := uuid.NewString() + "@example.org"
	id, err := store.CreateAccount(t.Context(), email, "Example")
	if err != nil {
		t.Fatal(err)
	}
	account, err := store.FindAccount(t.Context(), id)
	if err != nil || account == nil {
		t.Fatal("missing account", err)
	}
	defer func() {
		if _, err := db.Exec("DELETE FROM users WHERE id=?", account.Account.User.ID); err != nil {
			t.Error(err)
		}
	}()
	auth, err := idauth.New(idauth.Config{DB: store})
	if err != nil {
		t.Fatal(err)
	}
	hash, err := auth.Password.Hash("test-password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE user_accounts SET password_hash=? WHERE id=?", hash, id); err != nil {
		t.Fatal(err)
	}
	app, err := Routes(db, "test-server-only-0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, path, body string, status int, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("User-Agent", "example")
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s: got %d, want %d", method, path, w.Code, status)
		}
		return w
	}
	call("GET", "/me", "", 401)
	call("POST", "/login", `{"email":"`+email+`","password":"wrong"}`, 401)
	login := call("POST", "/login", `{"email":"`+email+`","password":"test-password"}`, 204)
	cookies := login.Result().Cookies()
	if len(cookies) != 2 {
		t.Fatal("missing cookies")
	}
	me := call("GET", "/me", "", 200, cookies...)
	var got idauth.Account
	if err := json.Unmarshal(me.Body.Bytes(), &got); err != nil || got != account.Account || strings.Contains(me.Body.String(), hash) {
		t.Fatal("unexpected public account")
	}
	renew := call("POST", "/renew", "", 204, cookies[0])
	if len(renew.Result().Cookies()) != 2 {
		t.Fatal("missing renewal cookies")
	}
	call("POST", "/logout", "", 204, cookies...)
	call("GET", "/me", "", 401, cookies...)
}
