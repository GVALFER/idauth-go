//go:build interop

package mysql

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"testing"

	"github.com/GVALFER/idauth-go"
	driver "github.com/go-sql-driver/mysql"
)

func TestDrizzleExchange(t *testing.T) {
	s, sessions, id := database(t)
	ctx := t.Context()
	cfg, err := driver.ParseDSN(os.Getenv("IDAUTH_TEST_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(cfg.Addr)
	if err != nil {
		t.Fatal(err)
	}
	client := idauth.Client{Agent: "interop", IP: "::1"}
	v, err := sessions.Create(ctx, idauth.CreateSession{AccountID: id, Client: client})
	if err != nil {
		t.Fatal(err)
	}
	makeDue(t, s, v.Session.ID)
	payload, err := json.Marshal(map[string]any{
		"connection": map[string]string{"user": cfg.User, "password": cfg.Passwd, "host": host, "port": port, "database": cfg.DBName},
		"account":    id, "token": v.Token, "client": client,
	})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "node", "../../idauth-js/specs/database.mjs")
	cmd.Stdin = bytes.NewReader(payload)
	cmd.Stderr = os.Stderr
	output, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var js struct{ Token, ID string }
	if err := json.Unmarshal(output, &js); err != nil {
		t.Fatal(err)
	}
	if got, err := sessions.Resolve(ctx, idauth.SessionInput{Token: v.Token, Client: client}); got != nil || err != nil {
		t.Fatal("JS revocation", err)
	}
	makeDue(t, s, js.ID)
	got, changed, err := sessions.Renew(ctx, idauth.SessionInput{Token: js.Token, Client: client})
	if err != nil || got == nil || got.Session.ID != js.ID || !changed {
		t.Fatal("Go renewal", err)
	}
	if ids, err := sessions.RevokeAccount(ctx, id); len(ids) != 1 || err != nil {
		t.Fatal("Go revocation", err)
	}
}
