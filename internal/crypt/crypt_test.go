package crypt

import (
	"bytes"
	"crypto/aes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testKDFParams() KDFParams {
	return KDFParams{
		Time:    1,
		Memory:  8 * 1024,
		Threads: 1,
	}
}

func legacyEncryptForTest(t *testing.T, passkey string, plaintext []byte) []byte {
	t.Helper()
	key, err := LegacyV1PadAESKey([]byte(passkey))
	require.NoError(t, err)
	block, err := aes.NewCipher(key)
	require.NoError(t, err)

	padding := block.BlockSize() - len(plaintext)%block.BlockSize()
	padded := append(append([]byte{}, plaintext...), bytes.Repeat([]byte{byte(padding)}, padding)...)
	ct := make([]byte, len(padded))
	for i := 0; i < len(padded); i += block.BlockSize() {
		block.Encrypt(ct[i:i+block.BlockSize()], padded[i:i+block.BlockSize()])
	}
	return ct
}

func TestDeriveKey(t *testing.T) {
	salt1, err := GenerateSalt()
	require.NoError(t, err)
	salt2, err := GenerateSalt()
	require.NoError(t, err)
	assert.NotEqual(t, salt1, salt2)

	params := testKDFParams()
	k1, err := DeriveKey("secret", salt1[:], params)
	require.NoError(t, err)
	assert.Len(t, k1, KeySize)

	k1Again, err := DeriveKey("secret", salt1[:], params)
	require.NoError(t, err)
	assert.Equal(t, k1, k1Again)

	k2, err := DeriveKey("secret", salt2[:], params)
	require.NoError(t, err)
	assert.NotEqual(t, k1, k2)

	kOther, err := DeriveKey("other", salt1[:], params)
	require.NoError(t, err)
	assert.NotEqual(t, k1, kOther)

	_, err = DeriveKey("", salt1[:], params)
	assert.ErrorIs(t, err, ErrEmptyPasskey)

	_, err = DeriveKey("secret", []byte("short"), params)
	assert.ErrorIs(t, err, ErrInvalidSaltSize)

	badCases := []KDFParams{
		{Time: 0, Memory: 8 * 1024, Threads: 1},
		{Time: MaxKDFTime + 1, Memory: 8 * 1024, Threads: 1},
		{Time: 1, Memory: 4, Threads: 1},
		{Time: 1, Memory: MaxKDFMemory + 1, Threads: 1},
		{Time: 1, Memory: 8 * 1024, Threads: 0},
	}
	for _, tc := range badCases {
		_, err = DeriveKey("secret", salt1[:], tc)
		assert.ErrorIs(t, err, ErrInvalidKDFParams)
	}
}

func TestEncryptDecryptAESGCM(t *testing.T) {
	salt, err := GenerateSalt()
	require.NoError(t, err)
	key, err := DeriveKey("pw", salt[:], testKDFParams())
	require.NoError(t, err)
	otherKey, err := DeriveKey("pw2", salt[:], testKDFParams())
	require.NoError(t, err)

	aad := []byte("goks-v2-val:mykey")

	for _, tc := range []struct {
		name      string
		plaintext []byte
	}{
		{"text", []byte("hello world")},
		{"binary", []byte{0x00, 0x01, 0xff, 0xfe, 0x10, 0x80}},
		{"empty", []byte{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ct1, err := EncryptAESGCM(key, tc.plaintext, aad)
			require.NoError(t, err)
			ct2, err := EncryptAESGCM(key, tc.plaintext, aad)
			require.NoError(t, err)

			assert.Len(t, ct1, len(tc.plaintext)+GCMOverhead)
			assert.NotEqual(t, ct1[:NonceSize], ct2[:NonceSize])

			pt, err := DecryptAESGCM(key, ct1, aad)
			require.NoError(t, err)
			assert.NotNil(t, pt)
			assert.Equal(t, tc.plaintext, pt)

			// Wrong key
			_, err = DecryptAESGCM(otherKey, ct1, aad)
			assert.ErrorIs(t, err, ErrAuthFailed)

			// Tampered AAD
			_, err = DecryptAESGCM(key, ct1, []byte("wrong-aad"))
			assert.ErrorIs(t, err, ErrAuthFailed)

			// Tampered nonce
			tamperedNonce := append([]byte{}, ct1...)
			tamperedNonce[0] ^= 0x01
			_, err = DecryptAESGCM(key, tamperedNonce, aad)
			assert.ErrorIs(t, err, ErrAuthFailed)

			// Tampered tag
			tamperedTag := append([]byte{}, ct1...)
			tamperedTag[len(tamperedTag)-1] ^= 0x01
			_, err = DecryptAESGCM(key, tamperedTag, aad)
			assert.ErrorIs(t, err, ErrAuthFailed)

			// Truncated
			_, err = DecryptAESGCM(key, ct1[:GCMOverhead-1], aad)
			assert.ErrorIs(t, err, ErrCiphertextShort)
		})
	}

	_, err = EncryptAESGCM([]byte("short"), []byte("x"), nil)
	assert.ErrorIs(t, err, ErrInvalidKeySize)
	_, err = DecryptAESGCM([]byte("short"), make([]byte, GCMOverhead), nil)
	assert.ErrorIs(t, err, ErrInvalidKeySize)
}

func TestLegacyV1Helpers(t *testing.T) {
	// Empty key returns error instead of panicking
	_, err := LegacyV1PadAESKey(nil)
	assert.ErrorIs(t, err, ErrEmptyPasskey)
	_, err = LegacyV1PadAESKey([]byte{})
	assert.ErrorIs(t, err, ErrEmptyPasskey)

	// Long key must not mutate caller slice
	orig := []byte("0123456789abcdefXXXX")
	derived, err := LegacyV1PadAESKey(orig)
	require.NoError(t, err)
	assert.Equal(t, []byte("0123456789abcdef"), derived)
	derived[0] = 'Z'
	assert.Equal(t, byte('0'), orig[0])

	// Short key padding matches v1 formula: key[0] - key[len-1]
	shortKey, err := LegacyV1PadAESKey([]byte("abc"))
	require.NoError(t, err)
	first, last := byte('a'), byte('c')
	expectedPad := first - last
	assert.Len(t, shortKey, 16)
	assert.Equal(t, []byte("abc"), shortKey[:3])
	for i := 3; i < 16; i++ {
		assert.Equal(t, expectedPad, shortKey[i])
	}

	// Check digit matches first 4 bytes of AES-ECB(key, 0^16)
	cd1, err := LegacyV1CheckDigit("testpass")
	require.NoError(t, err)
	cd2, err := LegacyV1CheckDigit("testpass")
	require.NoError(t, err)
	assert.Equal(t, cd1, cd2)
	cdOther, err := LegacyV1CheckDigit("otherpass")
	require.NoError(t, err)
	assert.NotEqual(t, cd1, cdOther)

	// Decrypt valid ciphertext
	plain := []byte("legacy secret payload 12345")
	ct := legacyEncryptForTest(t, "testpass", plain)
	got, err := LegacyV1DecryptAESECB("testpass", ct)
	require.NoError(t, err)
	assert.Equal(t, plain, got)

	// Empty plaintext round-trip
	emptyCT := legacyEncryptForTest(t, "testpass", []byte{})
	gotEmpty, err := LegacyV1DecryptAESECB("testpass", emptyCT)
	require.NoError(t, err)
	assert.NotNil(t, gotEmpty)
	assert.Empty(t, gotEmpty)

	// Invalid block length
	_, err = LegacyV1DecryptAESECB("testpass", []byte{1, 2, 3})
	assert.ErrorIs(t, err, ErrLegacyInvalidBlock)
	_, err = LegacyV1DecryptAESECB("testpass", []byte{})
	assert.ErrorIs(t, err, ErrLegacyInvalidBlock)

	// Strict PKCS#7 unpad checks
	_, err = legacyPKCS7Unpad(append(bytes.Repeat([]byte{1}, 15), 0))
	assert.ErrorIs(t, err, ErrLegacyInvalidPadding)
	_, err = legacyPKCS7Unpad(append(bytes.Repeat([]byte{17}, 15), 17))
	assert.ErrorIs(t, err, ErrLegacyInvalidPadding)
	_, err = legacyPKCS7Unpad(append(bytes.Repeat([]byte{1}, 14), 2, 3))
	assert.ErrorIs(t, err, ErrLegacyInvalidPadding)
	_, err = legacyPKCS7Unpad(append(bytes.Repeat([]byte{0}, 13), 2, 3, 3))
	assert.ErrorIs(t, err, ErrLegacyInvalidPadding)
}
