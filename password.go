package idauth

import (
	"cmp"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

type PasswordConfig struct {
	Algorithm                                     string
	MaxBytes                                      int
	MemoryCost, TimeCost, Parallelism, HashLength int
	Rounds, VerifyMaxBytes                        int
}

type Passwords struct{ config PasswordConfig }

func validCosts(memory, passes, lanes, length int) bool {
	return memory >= 8192 && memory <= 1048576 && passes >= 1 && passes <= 10 &&
		lanes >= 1 && lanes <= 16 && length >= 16 && length <= 64
}

func newPasswords(c PasswordConfig) (*Passwords, error) {
	c.Algorithm = cmp.Or(c.Algorithm, "argon2id")
	switch c.Algorithm {
	case "argon2id":
		c.MaxBytes = cmp.Or(c.MaxBytes, 1024)
		c.MemoryCost = cmp.Or(c.MemoryCost, 65536)
		c.TimeCost = cmp.Or(c.TimeCost, 3)
		c.Parallelism = cmp.Or(c.Parallelism, 4)
		c.HashLength = cmp.Or(c.HashLength, 32)
		if c.Rounds != 0 || c.VerifyMaxBytes != 0 || c.MaxBytes < 1 || c.MaxBytes > 1048576 ||
			!validCosts(c.MemoryCost, c.TimeCost, c.Parallelism, c.HashLength) {
			return nil, fmt.Errorf("%w: invalid Argon2id options", ErrConfig)
		}
		c.VerifyMaxBytes = c.MaxBytes
	case "bcrypt":
		c.MaxBytes = cmp.Or(c.MaxBytes, 72)
		c.VerifyMaxBytes = cmp.Or(c.VerifyMaxBytes, 72)
		c.Rounds = cmp.Or(c.Rounds, 12)
		if c.MemoryCost != 0 || c.TimeCost != 0 || c.Parallelism != 0 || c.HashLength != 0 ||
			c.MaxBytes < 1 || c.MaxBytes > 72 || c.VerifyMaxBytes < c.MaxBytes || c.VerifyMaxBytes > 1048576 ||
			c.Rounds < bcrypt.MinCost || c.Rounds > bcrypt.MaxCost {
			return nil, fmt.Errorf("%w: invalid bcrypt options", ErrConfig)
		}
	default:
		return nil, fmt.Errorf("%w: unknown password algorithm", ErrConfig)
	}
	return &Passwords{c}, nil
}

func (p *Passwords) Hash(password string) (string, error) {
	if len(password) == 0 || len(password) > p.config.MaxBytes {
		return "", ErrPassword
	}
	return p.hash([]byte(password))
}

func (p *Passwords) hash(password []byte) (string, error) {
	c := p.config
	if c.Algorithm == "bcrypt" {
		b, err := bcrypt.GenerateFromPassword(password, c.Rounds)
		return string(b), err
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	key := argon2.IDKey(password, salt, uint32(c.TimeCost), uint32(c.MemoryCost), uint8(c.Parallelism), uint32(c.HashLength))
	encode := base64.RawStdEncoding.EncodeToString
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, c.MemoryCost, c.TimeCost, c.Parallelism, encode(salt), encode(key)), nil
}

var bcryptFormat = regexp.MustCompile(`^\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}$`)
var argonFormat = regexp.MustCompile(`^\$argon2id\$v=19\$([mtp]=[0-9]{1,7}(?:,[mtp]=[0-9]{1,7}){2})\$([a-zA-Z0-9+/]{11,86})\$([a-zA-Z0-9+/]{22,86})$`)

// Verify accepts only the configured algorithm, including for previously stored hashes.
func (p *Passwords) Verify(password, storedHash string) (bool, error) {
	if len(password) == 0 || len(password) > p.config.VerifyMaxBytes {
		return false, ErrPassword
	}
	if p.config.Algorithm == "bcrypt" {
		// Legacy long inputs are only accepted when VerifyMaxBytes is explicitly raised.
		password = password[:min(len(password), 72)]
		if bcryptFormat.MatchString(storedHash) {
			err := bcrypt.CompareHashAndPassword([]byte(storedHash), []byte(password))
			if err == nil || err == bcrypt.ErrMismatchedHashAndPassword {
				return err == nil, nil
			}
		}
	} else if parts := argonFormat.FindStringSubmatch(storedHash); parts != nil {
		// PHC parameters can be emitted in a different order by Node.
		var memory, passes, lanes int
		for field := range strings.SplitSeq(parts[1], ",") {
			n, _ := strconv.Atoi(field[2:])
			switch field[0] {
			case 'm':
				memory = n
			case 't':
				passes = n
			case 'p':
				lanes = n
			}
		}
		decode := base64.RawStdEncoding.Strict().DecodeString
		salt, e1 := decode(parts[2])
		want, e2 := decode(parts[3])
		if e1 == nil && e2 == nil && validCosts(memory, passes, lanes, len(want)) {
			got := argon2.IDKey([]byte(password), salt, uint32(passes), uint32(memory), uint8(lanes), uint32(len(want)))
			return subtle.ConstantTimeCompare(got, want) == 1, nil
		}
	}
	// A missing user or unusable hash must still incur the configured password work.
	_, err := p.hash([]byte(password))
	return false, err
}
