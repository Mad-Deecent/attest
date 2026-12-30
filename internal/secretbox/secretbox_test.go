package secretbox

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestParseKeyFormatsAndValidation(t *testing.T) {
	raw := make([]byte, KeySize)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		in   string
	}{
		{"hex", hex.EncodeToString(raw)},
		{"base64_std", base64.StdEncoding.EncodeToString(raw)},
		{"base64_raw_std", base64.RawStdEncoding.EncodeToString(raw)},
		{"base64_url", base64.URLEncoding.EncodeToString(raw)},
		{"base64_raw_url", base64.RawURLEncoding.EncodeToString(raw)},
	} {
		got, err := ParseKey("  " + tc.in + "\n")
		if err != nil || len(got) != KeySize {
			t.Fatalf("%s: expected valid 32-byte key, got len=%d err=%v", tc.name, len(got), err)
		}
	}

	for _, bad := range []string{"", "short", hex.EncodeToString(raw[:16]), base64.StdEncoding.EncodeToString(append(raw, 1)), "not-valid-key!!!"} {
		if _, err := ParseKey(bad); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("expected ErrInvalidKey for %q, got %v", bad, err)
		}
	}
}

func TestSealOpenAndTamperDetection(t *testing.T) {
	key := make([]byte, KeySize)
	for i := range key {
		key[i] = byte(i + 1)
	}
	box, err := New(key)
	if err != nil {
		t.Fatal(err)
	}

	const secret = "super-secret-protect-key"
	const aad = "integration:unifi-protect:apiKey"

	env1, err := box.Seal(secret, aad)
	if err != nil {
		t.Fatal(err)
	}
	env2, err := box.Seal(secret, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !IsSealed(env1) || strings.Contains(env1, secret) {
		t.Fatalf("envelope leaked plaintext or missed prefix: %q", env1)
	}
	if env1 == env2 {
		t.Fatal("expected distinct random nonces across Seal calls")
	}

	got, err := box.Open(env1, aad)
	if err != nil || got != secret {
		t.Fatalf("Open mismatch: got=%q err=%v", got, err)
	}

	// Wrong AAD must fail (prevents cross-integration ciphertext transplant).
	if _, err := box.Open(env1, "integration:other:apiKey"); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed for wrong AAD, got %v", err)
	}

	// Wrong key must fail.
	otherKey := append([]byte(nil), key...)
	otherKey[0] ^= 0xff
	otherBox, _ := New(otherKey)
	if _, err := otherBox.Open(env1, aad); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed for wrong key, got %v", err)
	}

	// Tampered ciphertext byte must fail (flip an actual decoded byte, not base64 padding bits).
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(env1, Prefix))
	if err != nil {
		t.Fatal(err)
	}
	decoded[len(decoded)-1] ^= 0x01
	tampered := Prefix + base64.RawURLEncoding.EncodeToString(decoded)
	if _, err := box.Open(tampered, aad); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed for tampered ciphertext, got %v", err)
	}

	// Non-envelope input rejected.
	if IsSealed(secret) {
		t.Fatal("plaintext should not report IsSealed=true")
	}
	if _, err := box.Open(secret, aad); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("expected ErrInvalidEnvelope for plaintext, got %v", err)
	}
}
