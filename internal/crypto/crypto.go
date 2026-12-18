package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/pbkdf2"
)

const (
	KDFPBKDF2SHA256 = 0
	KDFArgon2id     = 1

	EncTypeAesCbc256B64                     = 0
	EncTypeAesCbc256HmacSha256B64           = 2
	EncTypeRsa2048OaepSha256B64             = 3
	EncTypeRsa2048OaepSha1B64               = 4
	EncTypeRsa2048OaepSha256HmacSha256B64   = 5
	EncTypeRsa2048OaepSha1HmacSha256B64     = 6
)

// SymmetricKey holds the 32-byte encryption key and 32-byte MAC key.
type SymmetricKey struct {
	EncKey []byte
	MacKey []byte
}

// Zero overwrites key material in memory.
func (k *SymmetricKey) Zero() {
	if k == nil {
		return
	}
	ZeroBytes(k.EncKey)
	ZeroBytes(k.MacKey)
}

// ZeroBytes overwrites a byte slice with zeros.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// SplitSymmetricKey splits a 64-byte (or legacy 32-byte) key into EncKey and MacKey.
func SplitSymmetricKey(raw []byte) (*SymmetricKey, error) {
	switch len(raw) {
	case 64:
		enc := make([]byte, 32)
		mac := make([]byte, 32)
		copy(enc, raw[:32])
		copy(mac, raw[32:64])
		return &SymmetricKey{EncKey: enc, MacKey: mac}, nil
	case 32:
		enc := make([]byte, 32)
		copy(enc, raw)
		return &SymmetricKey{EncKey: enc}, nil
	default:
		return nil, fmt.Errorf("unexpected symmetric key length: %d", len(raw))
	}
}

// DeriveMasterKey derives the 32-byte Bitwarden master key using PBKDF2-SHA256 or Argon2id.
func DeriveMasterKey(password, email string, kdfType, iterations, memoryMB, parallelism int) ([]byte, error) {
	normEmail := strings.ToLower(strings.TrimSpace(email))
	if normEmail == "" || password == "" {
		return nil, errors.New("email and master password are required for key derivation")
	}

	switch kdfType {
	case KDFPBKDF2SHA256:
		if iterations < 1 || iterations > 10_000_000 {
			return nil, errors.New("PBKDF2 iterations must be between 1 and 10000000")
		}
		return pbkdf2.Key([]byte(password), []byte(normEmail), iterations, 32, sha256.New), nil
	case KDFArgon2id:
		if iterations < 1 || iterations > 100 || memoryMB < 1 || memoryMB > 2048 || parallelism < 1 || parallelism > 64 {
			return nil, errors.New("Argon2id parameters out of safe bounds")
		}
		salt := sha256.Sum256([]byte(normEmail))
		return argon2.IDKey([]byte(password), salt[:], uint32(iterations), uint32(memoryMB)*1024, uint8(parallelism), 32), nil
	default:
		return nil, fmt.Errorf("unsupported KDF type: %d", kdfType)
	}
}

// StretchKey expands a 32-byte master key into a 64-byte SymmetricKey via HKDF-Expand SHA-256.
func StretchKey(masterKey []byte) (*SymmetricKey, error) {
	if len(masterKey) != 32 {
		return nil, fmt.Errorf("master key must be 32 bytes, got %d", len(masterKey))
	}
	encKey := make([]byte, 32)
	macKey := make([]byte, 32)

	if _, err := io.ReadFull(hkdf.Expand(sha256.New, masterKey, []byte("enc")), encKey); err != nil {
		return nil, fmt.Errorf("hkdf expand enc: %w", err)
	}
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, masterKey, []byte("mac")), macKey); err != nil {
		ZeroBytes(encKey)
		return nil, fmt.Errorf("hkdf expand mac: %w", err)
	}
	return &SymmetricKey{EncKey: encKey, MacKey: macKey}, nil
}

// HashMasterPassword computes the base64 PBKDF2-SHA256(1 iter) hash sent to /identity/connect/token.
func HashMasterPassword(masterKey []byte, password string) string {
	hashed := pbkdf2.Key(masterKey, []byte(password), 1, 32, sha256.New)
	defer ZeroBytes(hashed)
	return base64.StdEncoding.EncodeToString(hashed)
}

// EncryptBytes encrypts plaintext into a Bitwarden Type-2 EncString ("2.<iv>|<ct>|<mac>").
func EncryptBytes(plaintext []byte, key *SymmetricKey) (string, error) {
	if key == nil || len(key.EncKey) != 32 || len(key.MacKey) != 32 {
		return "", errors.New("valid 64-byte symmetric key (enc+mac) is required for encryption")
	}

	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", fmt.Errorf("generate iv: %w", err)
	}

	padded := pkcs7Pad(plaintext, aes.BlockSize)
	block, err := aes.NewCipher(key.EncKey)
	if err != nil {
		return "", fmt.Errorf("aes cipher: %w", err)
	}
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, padded)

	mac := computeMAC(key.MacKey, iv, ct)
	return fmt.Sprintf("2.%s|%s|%s",
		base64.StdEncoding.EncodeToString(iv),
		base64.StdEncoding.EncodeToString(ct),
		base64.StdEncoding.EncodeToString(mac),
	), nil
}

// EncryptString encrypts a UTF-8 string; empty strings return empty string without encryption.
func EncryptString(s string, key *SymmetricKey) (string, error) {
	if s == "" {
		return "", nil
	}
	return EncryptBytes([]byte(s), key)
}

// DecryptBytes decrypts a symmetric Bitwarden EncString (Type 2 or legacy Type 0).
func DecryptBytes(encStr string, key *SymmetricKey) ([]byte, error) {
	if encStr == "" {
		return nil, nil
	}
	if key == nil || len(key.EncKey) == 0 {
		return nil, errors.New("symmetric key is required for decryption")
	}

	encType, parts, err := parseEncString(encStr)
	if err != nil {
		return nil, err
	}

	switch encType {
	case EncTypeAesCbc256HmacSha256B64:
		if len(parts) != 3 {
			return nil, errors.New("invalid type-2 encstring part count")
		}
		if len(key.MacKey) != 32 {
			return nil, errors.New("mac key is required for type-2 encstring")
		}
		iv, err := base64.StdEncoding.DecodeString(parts[0])
		if err != nil {
			return nil, fmt.Errorf("decode iv: %w", err)
		}
		ct, err := base64.StdEncoding.DecodeString(parts[1])
		if err != nil {
			return nil, fmt.Errorf("decode ct: %w", err)
		}
		mac, err := base64.StdEncoding.DecodeString(parts[2])
		if err != nil {
			return nil, fmt.Errorf("decode mac: %w", err)
		}
		// Verify Encrypt-then-MAC before decrypting to prevent padding-oracle attacks.
		expectedMAC := computeMAC(key.MacKey, iv, ct)
		if !hmac.Equal(mac, expectedMAC) {
			return nil, errors.New("mac verification failed")
		}
		return decryptAESCBC(key.EncKey, iv, ct)

	case EncTypeAesCbc256B64:
		if len(parts) != 2 {
			return nil, errors.New("invalid type-0 encstring part count")
		}
		iv, err := base64.StdEncoding.DecodeString(parts[0])
		if err != nil {
			return nil, fmt.Errorf("decode iv: %w", err)
		}
		ct, err := base64.StdEncoding.DecodeString(parts[1])
		if err != nil {
			return nil, fmt.Errorf("decode ct: %w", err)
		}
		return decryptAESCBC(key.EncKey, iv, ct)

	default:
		return nil, fmt.Errorf("unsupported symmetric encryption type: %d", encType)
	}
}

// DecryptString decrypts a symmetric Bitwarden EncString to a string.
func DecryptString(encStr string, key *SymmetricKey) (string, error) {
	if encStr == "" {
		return "", nil
	}
	b, err := DecryptBytes(encStr, key)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// DecryptRSA decrypts an asymmetric Bitwarden EncString (Types 3, 4, 5, 6) using the user's RSA private key.
func DecryptRSA(encStr string, privKey *rsa.PrivateKey) ([]byte, error) {
	if encStr == "" || privKey == nil {
		return nil, errors.New("encstring and rsa private key are required")
	}
	encType, parts, err := parseEncString(encStr)
	if err != nil {
		return nil, err
	}
	if len(parts) < 1 {
		return nil, errors.New("empty rsa encstring")
	}
	ct, err := base64.StdEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decode rsa ciphertext: %w", err)
	}

	switch encType {
	case EncTypeRsa2048OaepSha256B64, EncTypeRsa2048OaepSha256HmacSha256B64:
		return rsa.DecryptOAEP(sha256.New(), rand.Reader, privKey, ct, nil)
	case EncTypeRsa2048OaepSha1B64, EncTypeRsa2048OaepSha1HmacSha256B64:
		return rsa.DecryptOAEP(sha1.New(), rand.Reader, privKey, ct, nil)
	default:
		return nil, fmt.Errorf("unsupported RSA encryption type: %d", encType)
	}
}

// ParsePKCS8PrivateKey parses a DER-encoded PKCS#8 RSA private key.
func ParsePKCS8PrivateKey(der []byte) (*rsa.PrivateKey, error) {
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse pkcs8 private key: %w", err)
	}
	rsaKey, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("private key is not RSA")
	}
	return rsaKey, nil
}

func parseEncString(encStr string) (int, []string, error) {
	dotIdx := strings.IndexByte(encStr, '.')
	if dotIdx <= 0 {
		return 0, nil, errors.New("invalid encstring format: missing type prefix")
	}
	encType, err := strconv.Atoi(encStr[:dotIdx])
	if err != nil {
		return 0, nil, fmt.Errorf("invalid encstring type: %w", err)
	}
	parts := strings.Split(encStr[dotIdx+1:], "|")
	return encType, parts, nil
}

func computeMAC(macKey, iv, ct []byte) []byte {
	h := hmac.New(sha256.New, macKey)
	h.Write(iv)
	h.Write(ct)
	return h.Sum(nil)
}

func decryptAESCBC(encKey, iv, ct []byte) ([]byte, error) {
	if len(iv) != aes.BlockSize {
		return nil, fmt.Errorf("invalid iv length: %d", len(iv))
	}
	if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("invalid ciphertext length: %d", len(ct))
	}
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(pt, ct)
	return pkcs7Unpad(pt, aes.BlockSize)
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padLen := blockSize - (len(data) % blockSize)
	pad := bytes.Repeat([]byte{byte(padLen)}, padLen)
	return append(append([]byte{}, data...), pad...)
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, errors.New("invalid padded data length")
	}
	padLen := int(data[len(data)-1])
	if padLen == 0 || padLen > blockSize || padLen > len(data) {
		return nil, errors.New("invalid pkcs7 padding")
	}
	for i := len(data) - padLen; i < len(data); i++ {
		if data[i] != byte(padLen) {
			return nil, errors.New("invalid pkcs7 padding bytes")
		}
	}
	return data[:len(data)-padLen], nil
}
