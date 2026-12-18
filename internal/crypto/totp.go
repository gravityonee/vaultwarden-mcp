package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// TOTPCode holds a generated TOTP code and its remaining validity in seconds.
type TOTPCode struct {
	Code             string `json:"code"`
	RemainingSeconds int    `json:"remaining_seconds"`
	Period           int    `json:"period"`
}

// GenerateTOTP computes an RFC 6238 TOTP code from a base32 secret or otpauth://totp/... URI.
func GenerateTOTP(secretOrURI string, now time.Time) (*TOTPCode, error) {
	secret := strings.TrimSpace(secretOrURI)
	if secret == "" {
		return nil, errors.New("totp secret is empty")
	}

	digits := 6
	period := 30
	algorithm := "SHA1"

	if strings.HasPrefix(strings.ToLower(secret), "otpauth://") {
		u, err := url.Parse(secret)
		if err != nil {
			return nil, fmt.Errorf("parse otpauth uri: %w", err)
		}
		q := u.Query()
		secret = q.Get("secret")
		if d := q.Get("digits"); d != "" {
			if parsed, err := strconv.Atoi(d); err == nil && (parsed == 6 || parsed == 8) {
				digits = parsed
			}
		}
		if p := q.Get("period"); p != "" {
			if parsed, err := strconv.Atoi(p); err == nil && parsed > 0 {
				period = parsed
			}
		}
		if alg := q.Get("algorithm"); alg != "" {
			algorithm = strings.ToUpper(alg)
		}
	}

	// Normalize base32 secret (strip spaces/hyphens, uppercase, pad to multiple of 8).
	clean := strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(secret))
	if rem := len(clean) % 8; rem != 0 {
		clean += strings.Repeat("=", 8-rem)
	}
	key, err := base32.StdEncoding.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("decode base32 secret: %w", err)
	}

	var hFn func() hash.Hash
	switch algorithm {
	case "SHA1", "":
		hFn = sha1.New
	case "SHA256":
		hFn = sha256.New
	case "SHA512":
		hFn = sha512.New
	default:
		return nil, fmt.Errorf("unsupported totp algorithm: %s", algorithm)
	}

	unixSec := now.Unix()
	counter := uint64(unixSec / int64(period))
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)

	mac := hmac.New(hFn, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	codeInt := (int(sum[offset]&0x7f) << 24) |
		(int(sum[offset+1]) << 16) |
		(int(sum[offset+2]) << 8) |
		int(sum[offset+3])

	mod := 1
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	code := fmt.Sprintf("%0*d", digits, codeInt%mod)
	remaining := period - int(unixSec%int64(period))

	return &TOTPCode{
		Code:             code,
		RemainingSeconds: remaining,
		Period:           period,
	}, nil
}

// GeneratePassword generates a cryptographically random password matching the requested character classes.
func GeneratePassword(length int, upper, lower, digits, symbols bool) (string, error) {
	if length < 4 || length > 256 {
		return "", errors.New("password length must be between 4 and 256")
	}

	const (
		upperSet  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
		lowerSet  = "abcdefghijklmnopqrstuvwxyz"
		digitSet  = "0123456789"
		symbolSet = "!@#$%^&*()-_=+[]{}|;:,.<>?"
	)

	var sets []string
	var all strings.Builder
	if upper {
		sets = append(sets, upperSet)
		all.WriteString(upperSet)
	}
	if lower {
		sets = append(sets, lowerSet)
		all.WriteString(lowerSet)
	}
	if digits {
		sets = append(sets, digitSet)
		all.WriteString(digitSet)
	}
	if symbols {
		sets = append(sets, symbolSet)
		all.WriteString(symbolSet)
	}
	if len(sets) == 0 {
		return "", errors.New("at least one character class must be enabled")
	}

	pool := all.String()
	out := make([]byte, length)

	// Guarantee at least one character from each selected class.
	for i, set := range sets {
		ch, err := randChar(set)
		if err != nil {
			return "", err
		}
		out[i] = ch
	}
	for i := len(sets); i < length; i++ {
		ch, err := randChar(pool)
		if err != nil {
			return "", err
		}
		out[i] = ch
	}

	// Fisher-Yates shuffle with crypto/rand so guaranteed classes aren't fixed at the front.
	for i := len(out) - 1; i > 0; i-- {
		jBig, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", err
		}
		j := int(jBig.Int64())
		out[i], out[j] = out[j], out[i]
	}

	return string(out), nil
}

func randChar(set string) (byte, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
	if err != nil {
		return 0, err
	}
	return set[n.Int64()], nil
}
