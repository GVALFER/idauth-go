package wire

import (
	"crypto/rand"
	"encoding/base64"
	"regexp"
)

var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

func Valid(token string) bool { return tokenPattern.MatchString(token) }

func Token() string {
	var data [32]byte
	rand.Read(data[:])
	return base64.RawURLEncoding.EncodeToString(data[:])
}
