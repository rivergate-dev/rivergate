package identity

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	passwordMemoryKiB = 19 * 1024
	passwordTime      = 2
	passwordThreads   = 1
	passwordKeyBytes  = 32
	passwordSaltBytes = 16
	passwordMinBytes  = 12
	passwordMaxBytes  = 1024
)

var passwordHashSlots = make(chan struct{}, 2)

func HashPassword(ctx context.Context, password string) (string, error) {
	if len(password) < passwordMinBytes || len(password) > passwordMaxBytes {
		return "", errors.New("password does not meet length requirements")
	}
	var salt [passwordSaltBytes]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return "", errors.New("generate password salt")
	}
	if err := acquirePasswordHashSlot(ctx); err != nil {
		return "", err
	}
	defer releasePasswordHashSlot()
	derived := argon2.IDKey([]byte(password), salt[:], passwordTime, passwordMemoryKiB, passwordThreads, passwordKeyBytes)
	defer clear(derived)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", passwordMemoryKiB, passwordTime, passwordThreads,
		base64.RawStdEncoding.EncodeToString(salt[:]), base64.RawStdEncoding.EncodeToString(derived)), nil
}

func VerifyPassword(ctx context.Context, encoded, password string) (bool, error) {
	parameters, salt, expected, err := parsePasswordHash(encoded)
	if err != nil || len(password) > passwordMaxBytes {
		return false, errors.New("stored password verifier is invalid")
	}
	if err := acquirePasswordHashSlot(ctx); err != nil {
		return false, err
	}
	defer releasePasswordHashSlot()
	actual := argon2.IDKey([]byte(password), salt, parameters.time, parameters.memory, parameters.threads, uint32(len(expected)))
	defer clear(actual)
	return subtle.ConstantTimeCompare(actual, expected) == 1, nil
}

type passwordParameters struct {
	memory  uint32
	time    uint32
	threads uint8
}

func parsePasswordHash(encoded string) (passwordParameters, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" {
		return passwordParameters{}, nil, nil, errors.New("unsupported password verifier")
	}
	var p passwordParameters
	for _, item := range strings.Split(parts[3], ",") {
		key, value, ok := strings.Cut(item, "=")
		if !ok {
			return passwordParameters{}, nil, nil, errors.New("invalid password parameters")
		}
		n, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return passwordParameters{}, nil, nil, errors.New("invalid password parameters")
		}
		switch key {
		case "m":
			p.memory = uint32(n)
		case "t":
			p.time = uint32(n)
		case "p":
			if n > 255 {
				return passwordParameters{}, nil, nil, errors.New("invalid password parallelism")
			}
			p.threads = uint8(n)
		default:
			return passwordParameters{}, nil, nil, errors.New("unsupported password parameter")
		}
	}
	if p.memory < passwordMemoryKiB || p.memory > 256*1024 || p.time < passwordTime || p.time > 10 || p.threads == 0 || p.threads > 8 {
		return passwordParameters{}, nil, nil, errors.New("password parameters outside accepted bounds")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < passwordSaltBytes || len(salt) > 64 {
		return passwordParameters{}, nil, nil, errors.New("invalid password salt")
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expected) != passwordKeyBytes {
		return passwordParameters{}, nil, nil, errors.New("invalid password digest")
	}
	return p, salt, expected, nil
}

func acquirePasswordHashSlot(ctx context.Context) error {
	select {
	case passwordHashSlots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func releasePasswordHashSlot() { <-passwordHashSlots }
