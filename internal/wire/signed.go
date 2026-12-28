package wire

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
)

func signature(secret, scope, body string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(scope + "\x00" + body))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func Sign(secret, scope string, value any) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(raw)
	return body + "." + signature(secret, scope, body), nil
}

func Read(secret, scope, value string, out any) bool {
	body, sig, ok := strings.Cut(value, ".")
	if !ok || !Valid(sig) || !hmac.Equal([]byte(sig), []byte(signature(secret, scope, body))) {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(body)
	return err == nil && json.Unmarshal(raw, out) == nil
}
