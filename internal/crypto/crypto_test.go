package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestKDFStretchEncryptDecryptRoundTrip(t *testing.T) {
	masterKey, err := DeriveMasterKey("correct-horse-battery-staple", "Alice@Example.com", KDFPBKDF2SHA256, 1000, 0, 0)
	if err != nil {
		t.Fatalf("DeriveMasterKey PBKDF2: %v", err)
	}
	if len(masterKey) != 32 {
		t.Fatalf("expected 32-byte master key, got %d", len(masterKey))
	}

	stretched, err := StretchKey(masterKey)
	if err != nil {
		t.Fatalf("StretchKey: %v", err)
	}

	enc, err := EncryptString("super-secret-vault-value", stretched)
	if err != nil {
		t.Fatalf("EncryptString: %v", err)
	}
	if !strings.HasPrefix(enc, "2.") {
		t.Fatalf("expected type-2 encstring, got %q", enc)
	}

	dec, err := DecryptString(enc, stretched)
	if err != nil {
		t.Fatalf("DecryptString: %v", err)
	}
	if dec != "super-secret-vault-value" {
		t.Fatalf("mismatch: got %q", dec)
	}

	// Tampered ciphertext must fail MAC verification.
	parts := strings.Split(enc, "|")
	parts[1] = base64.StdEncoding.EncodeToString([]byte("tampered-ciphertext-block"))
	if _, err := DecryptString(strings.Join(parts, "|"), stretched); err == nil {
		t.Fatal("expected MAC verification error on tampered ciphertext")
	}
}

func TestArgon2idDeriveMasterKey(t *testing.T) {
	k1, err := DeriveMasterKey("pw", "user@example.com", KDFArgon2id, 2, 16, 1)
	if err != nil {
		t.Fatalf("DeriveMasterKey Argon2id: %v", err)
	}
	k2, err := DeriveMasterKey("pw", "USER@example.com", KDFArgon2id, 2, 16, 1)
	if err != nil {
		t.Fatalf("DeriveMasterKey Argon2id normalized: %v", err)
	}
	if string(k1) != string(k2) {
		t.Fatal("expected email normalization to produce identical Argon2id keys")
	}
}

func TestDecryptRSAAndPKCS8(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	parsed, err := ParsePKCS8PrivateKey(der)
	if err != nil {
		t.Fatalf("ParsePKCS8PrivateKey: %v", err)
	}

	orgKey := make([]byte, 64)
	if _, err := rand.Read(orgKey); err != nil {
		t.Fatal(err)
	}
	ct, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, &parsed.PublicKey, orgKey, nil)
	if err != nil {
		t.Fatalf("EncryptOAEP: %v", err)
	}
	encStr := "4." + base64.StdEncoding.EncodeToString(ct)

	dec, err := DecryptRSA(encStr, parsed)
	if err != nil {
		t.Fatalf("DecryptRSA: %v", err)
	}
	if string(dec) != string(orgKey) {
		t.Fatal("decrypted RSA org key mismatch")
	}
}

func TestGenerateTOTP_RFC6238Vector(t *testing.T) {
	// RFC 6238 SHA1 test vector: secret "12345678901234567890" -> base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
	// At t=59 (counter 1), 8-digit SHA1 TOTP is 94287082, 6-digit is 287082.
	uri := "otpauth://totp/Example:alice@google.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=6&period=30"
	got, err := GenerateTOTP(uri, time.Unix(59, 0))
	if err != nil {
		t.Fatalf("GenerateTOTP: %v", err)
	}
	if got.Code != "287082" {
		t.Fatalf("expected 287082, got %s", got.Code)
	}
}

func TestGeneratePassword(t *testing.T) {
	pw, err := GeneratePassword(20, true, true, true, true)
	if err != nil {
		t.Fatalf("GeneratePassword: %v", err)
	}
	if len(pw) != 20 {
		t.Fatalf("expected length 20, got %d", len(pw))
	}
}

func TestDeriveMasterKeyRejectsExtremeBounds(t *testing.T) {
	if _, err := DeriveMasterKey("pw", "a@b.com", KDFPBKDF2SHA256, 20_000_000, 0, 0); err == nil {
		t.Fatal("expected error for excessive PBKDF2 iterations")
	}
	if _, err := DeriveMasterKey("pw", "a@b.com", KDFArgon2id, 3, 4096, 1); err == nil {
		t.Fatal("expected error for excessive Argon2id memory")
	}
}
