package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	// RecoveryCodeCount is the number of one-time recovery codes generated per set.
	RecoveryCodeCount = 10
	// RecoveryCodeEntropyBytes is 10 bytes (80 bits >= 64 bits) per recovery code.
	RecoveryCodeEntropyBytes = 10
	// recoveryCodeChars is 16 Crockford Base32 characters (16 * 5 = 80 bits).
	recoveryCodeChars = 16
	// recoverySaltBytes is 16 bytes (128 bits) of per-code random salt.
	recoverySaltBytes = 16

	recoveryAlphabet   = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	recoveryHashDomain = "upyard-recovery-v1:"
)

// GenerateRecoveryCodes generates count (default RecoveryCodeCount) one-time
// recovery codes with 80 bits of cryptographic entropy each, formatted as
// XXXX-XXXX-XXXX-XXXX for readability, along with their salted SHA-256 hashes.
// Callers must display plaintexts once and store only hashes.
func GenerateRecoveryCodes(count int) (plaintexts []string, hashes []string, err error) {
	if count <= 0 {
		count = RecoveryCodeCount
	}
	plaintexts = make([]string, 0, count)
	hashes = make([]string, 0, count)
	seen := make(map[string]struct{}, count)

	for len(plaintexts) < count {
		code, err := generateSingleRecoveryCode()
		if err != nil {
			return nil, nil, err
		}
		if _, dup := seen[code]; dup {
			continue
		}
		seen[code] = struct{}{}

		hash, err := HashRecoveryCode(code)
		if err != nil {
			return nil, nil, err
		}
		plaintexts = append(plaintexts, code)
		hashes = append(hashes, hash)
	}
	return plaintexts, hashes, nil
}

func generateSingleRecoveryCode() (string, error) {
	raw := make([]byte, RecoveryCodeEntropyBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate recovery code: %w", err)
	}

	// Encode 80 bits (10 bytes) into 16 5-bit Crockford Base32 characters.
	var chars [recoveryCodeChars]byte
	bitBuf := uint32(0)
	bitCount := 0
	outIdx := 0
	for _, b := range raw {
		bitBuf = (bitBuf << 8) | uint32(b)
		bitCount += 8
		for bitCount >= 5 {
			bitCount -= 5
			idx := (bitBuf >> bitCount) & 0x1f
			chars[outIdx] = recoveryAlphabet[idx]
			outIdx++
		}
	}

	return fmt.Sprintf("%s-%s-%s-%s",
		string(chars[0:4]),
		string(chars[4:8]),
		string(chars[8:12]),
		string(chars[12:16]),
	), nil
}

// NormalizeRecoveryCode canonicalizes a user-entered recovery code by
// stripping whitespace and hyphens, uppercasing, and applying Crockford
// Base32 ambiguity mappings (O->0, I->1, L->1). Returns false if the code does
// not match the 16-character recovery code format.
func NormalizeRecoveryCode(input string) (string, bool) {
	var b strings.Builder
	b.Grow(recoveryCodeChars)
	for i := 0; i < len(input); i++ {
		c := input[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '-' {
			continue
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		switch c {
		case 'O':
			c = '0'
		case 'I', 'L':
			c = '1'
		}
		if strings.IndexByte(recoveryAlphabet, c) < 0 {
			return "", false
		}
		b.WriteByte(c)
		if b.Len() > recoveryCodeChars {
			return "", false
		}
	}
	if b.Len() != recoveryCodeChars {
		return "", false
	}
	return b.String(), true
}

// HashRecoveryCode computes a per-code salted SHA-256 hash of a normalized
// recovery code: "sha256$<base64url-salt>$<hex-digest>".
func HashRecoveryCode(code string) (string, error) {
	norm, ok := NormalizeRecoveryCode(code)
	if !ok {
		return "", errors.New("auth: invalid recovery code format")
	}
	salt := make([]byte, recoverySaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate recovery code salt: %w", err)
	}
	digest := computeRecoveryDigest(salt, norm)
	return "sha256$" + base64.RawURLEncoding.EncodeToString(salt) + "$" + hex.EncodeToString(digest[:]), nil
}

func computeRecoveryDigest(salt []byte, normalizedCode string) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(recoveryHashDomain))
	_, _ = h.Write(salt)
	_, _ = h.Write([]byte(":"))
	_, _ = h.Write([]byte(normalizedCode))
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

// VerifyRecoveryCode checks whether input matches storedHash in constant time.
func VerifyRecoveryCode(input, storedHash string) bool {
	norm, ok := NormalizeRecoveryCode(input)
	if !ok {
		return false
	}
	parts := strings.Split(strings.TrimSpace(storedHash), "$")
	if len(parts) != 3 || parts[0] != "sha256" {
		return false
	}
	salt, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return false
	}
	expectedDigest, err := hex.DecodeString(parts[2])
	if err != nil || len(expectedDigest) != sha256.Size {
		return false
	}
	actual := computeRecoveryDigest(salt, norm)
	return subtle.ConstantTimeCompare(actual[:], expectedDigest) == 1
}

// MatchRecoveryCodeIndex checks input against every hash in storedHashes
// without short-circuiting and returns the matching index, or -1 if none match.
func MatchRecoveryCodeIndex(input string, storedHashes []string) int {
	if _, ok := NormalizeRecoveryCode(input); !ok {
		return -1
	}
	matched := -1
	for i, h := range storedHashes {
		if VerifyRecoveryCode(input, h) && matched < 0 {
			matched = i
		}
	}
	return matched
}
