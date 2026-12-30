// Package auth implements authentication primitives for Upyard:
// Argon2id PHC password hashing/verification, in-memory sessions,
// login rate limiting, CSRF checks, and trusted-proxy verification.
package auth

import (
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
	// MaxPasswordBytes bounds password inputs to prevent CPU/memory DoS.
	MaxPasswordBytes = 1024

	minArgon2MemoryKiB  = 1024            // 1 MiB minimum accepted for verification
	maxArgon2MemoryKiB  = 4 * 1024 * 1024 // 4 GiB upper safety bound
	minArgon2Iterations = 1
	maxArgon2Iterations = 64
	minArgon2Threads    = 1
	maxArgon2Threads    = 255
	minSaltBytes        = 8
	maxSaltBytes        = 64
	minKeyBytes         = 16
	maxKeyBytes         = 128
)

// Argon2Params defines Argon2id cost and length parameters.
type Argon2Params struct {
	Memory      uint32 // KiB
	Iterations  uint32
	Parallelism uint8
	SaltLength  uint32
	KeyLength   uint32
}

// DefaultArgon2Params uses OWASP-recommended Argon2id parameters (64 MiB, t=3, p=4).
var DefaultArgon2Params = Argon2Params{
	Memory:      64 * 1024,
	Iterations:  3,
	Parallelism: 4,
	SaltLength:  16,
	KeyLength:   32,
}

type parsedPHC struct {
	memory      uint32
	iterations  uint32
	parallelism uint8
	salt        []byte
	key         []byte
}

// HashPassword hashes password with Argon2id using DefaultArgon2Params and
// returns a standard PHC string ($argon2id$v=19$m=...,t=...,p=...$<salt>$<hash>).
func HashPassword(password string) (string, error) {
	return HashPasswordWithParams(password, DefaultArgon2Params)
}

// HashPasswordWithParams hashes password with Argon2id using the supplied parameters.
func HashPasswordWithParams(password string, p Argon2Params) (string, error) {
	if password == "" {
		return "", errors.New("password must not be empty")
	}
	if len(password) > MaxPasswordBytes {
		return "", fmt.Errorf("password exceeds maximum length of %d bytes", MaxPasswordBytes)
	}
	if err := validateParams(p); err != nil {
		return "", err
	}

	salt := make([]byte, p.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}

	key := argon2.IDKey([]byte(password), salt, p.Iterations, p.Memory, p.Parallelism, p.KeyLength)

	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		p.Memory,
		p.Iterations,
		p.Parallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

// ValidatePHCHash checks that encoded is a well-formed Argon2id PHC hash string.
// Errors never include the hash contents.
func ValidatePHCHash(encoded string) error {
	_, err := parseArgon2idPHC(encoded)
	return err
}

// VerifyPassword verifies a plaintext password against an Argon2id PHC hash
// string in constant time.
func VerifyPassword(password, encodedHash string) (bool, error) {
	parsed, err := parseArgon2idPHC(encodedHash)
	if err != nil {
		return false, err
	}
	if password == "" || len(password) > MaxPasswordBytes {
		return false, nil
	}
	derived := argon2.IDKey(
		[]byte(password),
		parsed.salt,
		parsed.iterations,
		parsed.memory,
		parsed.parallelism,
		uint32(len(parsed.key)),
	)
	return subtle.ConstantTimeCompare(derived, parsed.key) == 1, nil
}

func validateParams(p Argon2Params) error {
	if p.Memory < minArgon2MemoryKiB || p.Memory > maxArgon2MemoryKiB {
		return errors.New("argon2id memory parameter out of allowed bounds")
	}
	if p.Iterations < minArgon2Iterations || p.Iterations > maxArgon2Iterations {
		return errors.New("argon2id time parameter out of allowed bounds")
	}
	if p.Parallelism < minArgon2Threads {
		return errors.New("argon2id parallelism parameter must be >= 1")
	}
	if p.SaltLength < minSaltBytes || p.SaltLength > maxSaltBytes {
		return errors.New("argon2id salt length out of allowed bounds")
	}
	if p.KeyLength < minKeyBytes || p.KeyLength > maxKeyBytes {
		return errors.New("argon2id key length out of allowed bounds")
	}
	return nil
}

func parseArgon2idPHC(encoded string) (parsedPHC, error) {
	trimmed := strings.TrimSpace(encoded)
	parts := strings.Split(trimmed, "$")
	if len(parts) != 6 || parts[0] != "" {
		return parsedPHC{}, errors.New("invalid argon2id PHC hash format")
	}
	if parts[1] != "argon2id" {
		return parsedPHC{}, errors.New("password hash algorithm must be argon2id")
	}
	if parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return parsedPHC{}, errors.New("unsupported argon2id version (expected v=19)")
	}

	var (
		hasM, hasT, hasP bool
		mem, iter        uint64
		par              uint64
	)
	for _, kv := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return parsedPHC{}, errors.New("invalid argon2id parameter syntax")
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return parsedPHC{}, errors.New("invalid argon2id numeric parameter")
		}
		switch k {
		case "m":
			if hasM {
				return parsedPHC{}, errors.New("duplicate argon2id memory parameter")
			}
			mem, hasM = n, true
		case "t":
			if hasT {
				return parsedPHC{}, errors.New("duplicate argon2id time parameter")
			}
			iter, hasT = n, true
		case "p":
			if hasP {
				return parsedPHC{}, errors.New("duplicate argon2id parallelism parameter")
			}
			par, hasP = n, true
		default:
			return parsedPHC{}, errors.New("unknown argon2id parameter")
		}
	}
	if !hasM || !hasT || !hasP {
		return parsedPHC{}, errors.New("missing required argon2id parameters (m, t, p)")
	}
	if mem < minArgon2MemoryKiB || mem > maxArgon2MemoryKiB {
		return parsedPHC{}, errors.New("argon2id memory parameter out of allowed bounds")
	}
	if iter < minArgon2Iterations || iter > maxArgon2Iterations {
		return parsedPHC{}, errors.New("argon2id time parameter out of allowed bounds")
	}
	if par < minArgon2Threads || par > maxArgon2Threads {
		return parsedPHC{}, errors.New("argon2id parallelism parameter out of allowed bounds")
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < minSaltBytes || len(salt) > maxSaltBytes {
		return parsedPHC{}, errors.New("invalid argon2id salt encoding or length")
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(key) < minKeyBytes || len(key) > maxKeyBytes {
		return parsedPHC{}, errors.New("invalid argon2id hash encoding or length")
	}

	return parsedPHC{
		memory:      uint32(mem),
		iterations:  uint32(iter),
		parallelism: uint8(par),
		salt:        salt,
		key:         key,
	}, nil
}
