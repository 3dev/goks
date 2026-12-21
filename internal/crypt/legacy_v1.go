// Legacy v1 decryption routines (AES-128-ECB + PadAESKey).
//
// These functions exist strictly for one-time read-only migration from legacy
// v1 .goks files to v2 and must not be used for new writes.
package crypt

import (
	"crypto/aes"
	"errors"
	"fmt"
)

var (
	ErrLegacyInvalidPadding = errors.New("legacy v1 padding error: content may be corrupted")
	ErrLegacyInvalidBlock   = errors.New("legacy v1 ciphertext is not a valid AES block multiple")
)

// LegacyV1PadAESKey reproduces the historical v1 16-byte key derivation: keys
// longer than 16 bytes are truncated, and shorter keys are padded with
// byte(key[0] - key[len-1]). Unlike v1, it rejects empty keys and never
// mutates the caller's slice.
func LegacyV1PadAESKey(key []byte) ([]byte, error) {
	sz := len(key)
	if sz == 0 {
		return nil, ErrEmptyPasskey
	}

	out := make([]byte, 16)
	if sz >= 16 {
		copy(out, key[:16])
		return out, nil
	}

	copy(out, key)
	v := key[0] - key[sz-1]
	for i := sz; i < 16; i++ {
		out[i] = v
	}
	return out, nil
}

// LegacyV1CheckDigit computes the first 4 bytes of AES-ECB(v1Key, 0^16),
// matching the v1 header check digit.
func LegacyV1CheckDigit(passkey string) ([4]byte, error) {
	var check [4]byte
	key, err := LegacyV1PadAESKey([]byte(passkey))
	if err != nil {
		return check, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return check, fmt.Errorf("failed to create legacy v1 cipher: %w", err)
	}

	var src, dst [aes.BlockSize]byte
	block.Encrypt(dst[:], src[:])
	copy(check[:], dst[:4])
	return check, nil
}

// legacyPKCS7Unpad strips PKCS#7 padding while strictly enforcing 1 <= pad <= 16
// and verifying that every trailing padding byte matches pad.
func legacyPKCS7Unpad(data []byte) ([]byte, error) {
	length := len(data)
	if length == 0 || length%aes.BlockSize != 0 {
		return nil, ErrLegacyInvalidPadding
	}
	padding := int(data[length-1])
	if padding == 0 || padding > aes.BlockSize || padding > length {
		return nil, ErrLegacyInvalidPadding
	}
	for i := length - padding; i < length; i++ {
		if data[i] != byte(padding) {
			return nil, ErrLegacyInvalidPadding
		}
	}
	out := data[:length-padding]
	if len(out) == 0 {
		return []byte{}, nil
	}
	return out, nil
}

// LegacyV1DecryptAESECB decrypts legacy v1 AES-ECB PKCS#7 ciphertext for
// one-time migration to v2.
func LegacyV1DecryptAESECB(passkey string, ciphertext []byte) ([]byte, error) {
	key, err := LegacyV1PadAESKey([]byte(passkey))
	if err != nil {
		return nil, err
	}
	if len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, ErrLegacyInvalidBlock
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create legacy v1 cipher: %w", err)
	}

	plaintext := make([]byte, len(ciphertext))
	for i := 0; i < len(ciphertext); i += block.BlockSize() {
		block.Decrypt(plaintext[i:i+block.BlockSize()], ciphertext[i:i+block.BlockSize()])
	}

	return legacyPKCS7Unpad(plaintext)
}
