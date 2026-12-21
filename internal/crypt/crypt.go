// Package crypt provides the authenticated encryption and key-derivation
// primitives for the goks v2 file format (Argon2id + AES-256-GCM).
//
// Read-only decryption helpers for legacy v1 (AES-ECB) files are isolated in
// legacy_v1.go and exist solely to support one-time migration.
package crypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
)

const (
	SaltSize    = 16
	KeySize     = 32 // AES-256
	NonceSize   = 12 // Standard GCM nonce
	TagSize     = 16 // GCM auth tag
	GCMOverhead = NonceSize + TagSize

	DefaultTime    uint32 = 3
	DefaultMemory  uint32 = 64 * 1024 // 64 MiB (in KiB)
	DefaultThreads uint8  = 4

	MinKDFTime    uint32 = 1
	MaxKDFTime    uint32 = 100 // Upper bound defends Open against CPU-exhaustion headers.
	MinKDFMemory  uint32 = 8   // 8 KiB minimum required by Argon2id.
	MaxKDFMemory  uint32 = 1024 * 1024 // 1 GiB cap defends Open against OOM-inducing headers.
	MinKDFThreads uint8  = 1
)

var (
	ErrEmptyPasskey     = errors.New("passkey cannot be empty")
	ErrInvalidSaltSize  = errors.New("invalid salt size")
	ErrInvalidKDFParams = errors.New("invalid KDF parameters")
	ErrInvalidKeySize   = errors.New("invalid AES key size")
	ErrCiphertextShort  = errors.New("ciphertext is too short")
	ErrAuthFailed       = errors.New("authentication failed")
)

// KDFParams configures Argon2id key derivation. Memory is specified in KiB.
type KDFParams struct {
	Time    uint32
	Memory  uint32
	Threads uint8
}

// DefaultKDFParams returns the recommended Argon2id parameters for new files.
func DefaultKDFParams() KDFParams {
	return KDFParams{
		Time:    DefaultTime,
		Memory:  DefaultMemory,
		Threads: DefaultThreads,
	}
}

// ValidateKDFParams verifies that Argon2id parameters fall within safe bounds.
func ValidateKDFParams(p KDFParams) error {
	if p.Time < MinKDFTime || p.Time > MaxKDFTime {
		return fmt.Errorf("%w: time %d out of range [%d, %d]", ErrInvalidKDFParams, p.Time, MinKDFTime, MaxKDFTime)
	}
	if p.Memory < MinKDFMemory || p.Memory > MaxKDFMemory {
		return fmt.Errorf("%w: memory %d out of range [%d, %d]", ErrInvalidKDFParams, p.Memory, MinKDFMemory, MaxKDFMemory)
	}
	if p.Threads < MinKDFThreads {
		return fmt.Errorf("%w: threads %d must be >= %d", ErrInvalidKDFParams, p.Threads, MinKDFThreads)
	}
	return nil
}

// GenerateSalt returns a cryptographically random 16-byte per-file salt.
func GenerateSalt() ([SaltSize]byte, error) {
	var salt [SaltSize]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return salt, fmt.Errorf("failed to generate salt: %w", err)
	}
	return salt, nil
}

// DeriveKey derives a 32-byte AES-256 key from passkey and salt using Argon2id.
// It rejects empty passkeys, salts of incorrect length, and out-of-range params.
func DeriveKey(passkey string, salt []byte, p KDFParams) ([]byte, error) {
	if passkey == "" {
		return nil, ErrEmptyPasskey
	}
	if len(salt) != SaltSize {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrInvalidSaltSize, len(salt), SaltSize)
	}
	if err := ValidateKDFParams(p); err != nil {
		return nil, err
	}
	return argon2.IDKey([]byte(passkey), salt, p.Time, p.Memory, p.Threads, KeySize), nil
}

// EncryptAESGCM seals plaintext and authenticates aad under a 32-byte AES-256
// key using a fresh random 12-byte nonce. The returned slice is laid out as:
//
//	nonce (12 B) || ciphertext (len(plaintext) B) || tag (16 B)
func EncryptAESGCM(key, plaintext, aad []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrInvalidKeySize, len(key), KeySize)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("failed to generate nonce: %w", err)
	}

	out := make([]byte, NonceSize, NonceSize+len(plaintext)+TagSize)
	copy(out, nonce)
	return gcm.Seal(out, nonce, plaintext, aad), nil
}

// DecryptAESGCM verifies the GCM tag and aad before decrypting ciphertext laid
// out as nonce(12) || ciphertext || tag(16). For empty plaintexts it returns a
// non-nil empty slice.
func DecryptAESGCM(key, ciphertext, aad []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrInvalidKeySize, len(key), KeySize)
	}
	if len(ciphertext) < GCMOverhead {
		return nil, ErrCiphertextShort
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	nonce := ciphertext[:NonceSize]
	sealed := ciphertext[NonceSize:]

	plaintext, err := gcm.Open(nil, nonce, sealed, aad)
	if err != nil {
		return nil, ErrAuthFailed
	}
	if plaintext == nil {
		return []byte{}, nil
	}
	return plaintext, nil
}
