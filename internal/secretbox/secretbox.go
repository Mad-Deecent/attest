// Package secretbox encrypts write-only integration credentials at rest with
// AES-256-GCM bound to per-field associated data (AAD), using an out-of-band
// 32-byte master key.
package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Prefix marks envelopes produced by Seal.
const Prefix = "enc:v1:"

const KeySize = 32

var (
	ErrInvalidKey      = errors.New("secretbox: key must decode to exactly 32 bytes (base64 or 64-char hex)")
	ErrInvalidEnvelope = errors.New("secretbox: invalid encrypted secret envelope")
	ErrDecryptFailed   = errors.New("secretbox: failed to decrypt secret (wrong key, wrong AAD, or tampered data)")
)

// Box encrypts and decrypts string secrets under a single AES-256-GCM key.
type Box struct {
	aead cipher.AEAD
}

// ParseKey decodes a 32-byte master key from base64 (standard, raw, or URL) or
// 64-character hexadecimal text.
func ParseKey(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, ErrInvalidKey
	}
	if len(s) == KeySize*2 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == KeySize {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == KeySize {
			return b, nil
		}
	}
	return nil, ErrInvalidKey
}

// New constructs a Box from a raw 32-byte key.
func New(key []byte) (*Box, error) {
	if len(key) != KeySize {
		return nil, ErrInvalidKey
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("secretbox: init cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("secretbox: init gcm: %w", err)
	}
	return &Box{aead: aead}, nil
}

// IsSealed reports whether s carries the enc:v1: envelope prefix.
func IsSealed(s string) bool {
	return strings.HasPrefix(s, Prefix)
}

// Seal encrypts plaintext with a fresh random nonce and authenticates aad.
func (b *Box) Seal(plaintext, aad string) (string, error) {
	if b == nil || b.aead == nil {
		return "", ErrInvalidKey
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("secretbox: generate nonce: %w", err)
	}
	sealed := b.aead.Seal(nonce, nonce, []byte(plaintext), []byte(aad))
	return Prefix + base64.RawURLEncoding.EncodeToString(sealed), nil
}

// Open verifies and decrypts an envelope produced by Seal using the exact aad
// passed when sealing.
func (b *Box) Open(envelope, aad string) (string, error) {
	if b == nil || b.aead == nil {
		return "", ErrInvalidKey
	}
	if !IsSealed(envelope) {
		return "", ErrInvalidEnvelope
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(envelope, Prefix))
	if err != nil || len(raw) < b.aead.NonceSize()+b.aead.Overhead() {
		return "", ErrInvalidEnvelope
	}
	ns := b.aead.NonceSize()
	pt, err := b.aead.Open(nil, raw[:ns], raw[ns:], []byte(aad))
	if err != nil {
		return "", ErrDecryptFailed
	}
	return string(pt), nil
}
