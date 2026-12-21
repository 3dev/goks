package goks

import (
	"bytes"
	"crypto/aes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/3dev/goks/v2/internal/crypt"
	"github.com/3dev/goks/v2/internal/file"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func encryptV1Entry(t *testing.T, passkey string, plain []byte) []byte {
	t.Helper()
	key, err := crypt.LegacyV1PadAESKey([]byte(passkey))
	require.NoError(t, err)
	block, err := aes.NewCipher(key)
	require.NoError(t, err)

	padding := block.BlockSize() - len(plain)%block.BlockSize()
	padded := append(append([]byte{}, plain...), bytes.Repeat([]byte{byte(padding)}, padding)...)
	ct := make([]byte, len(padded))
	for i := 0; i < len(padded); i += block.BlockSize() {
		block.Encrypt(ct[i:i+block.BlockSize()], padded[i:i+block.BlockSize()])
	}
	return ct
}

func buildV1File(t *testing.T, path, passkey string, entries map[string][]byte, deleted map[string][]byte) {
	t.Helper()
	check, err := crypt.LegacyV1CheckDigit(passkey)
	require.NoError(t, err)

	hdr := make([]byte, file.V1HeaderSize)
	copy(hdr[0:4], check[:])

	var body []byte
	pos := uint32(file.V1HeaderSize)
	idx := 0

	writeEntry := func(key string, val []byte, avail byte) {
		ct := encryptV1Entry(t, passkey, val)
		off := 4 + idx*file.V1TocEntrySize
		hdr[off] = avail
		copy(hdr[off+1:off+33], []byte(key))
		binary.BigEndian.PutUint32(hdr[off+33:off+37], uint32(len(ct)))
		binary.BigEndian.PutUint32(hdr[off+37:off+41], uint32(len(ct)))
		binary.BigEndian.PutUint32(hdr[off+41:off+45], pos)
		body = append(body, ct...)
		pos += uint32(len(ct))
		idx++
	}

	for k, v := range entries {
		writeEntry(k, v, 1)
	}
	for k, v := range deleted {
		writeEntry(k, v, 0)
	}

	full := append(hdr, body...)
	require.NoError(t, os.WriteFile(path, full, 0644))
}

func TestMigrateV1InPlace(t *testing.T) {
	useFastKDF(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "legacy.goks")

	active := map[string][]byte{
		"alpha": []byte("alpha value"),
		"beta":  []byte("beta=value=with=equals"),
		"empty": {},
	}
	deleted := map[string][]byte{
		"gone": []byte("should not migrate"),
	}
	buildV1File(t, path, "oldpass", active, deleted)

	// Open rejects v1 directly
	_, err := Open(path, "oldpass")
	assert.ErrorIs(t, err, ErrInvalidFile)

	// Wrong passkey leaves v1 untouched
	origBytes, err := os.ReadFile(path)
	require.NoError(t, err)
	err = MigrateV1(path, "wrongpass")
	assert.ErrorIs(t, err, ErrInvalidPasskey)
	afterFailBytes, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, origBytes, afterFailBytes)

	// Valid migration succeeds in place
	require.NoError(t, MigrateV1(path, "oldpass"))

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())

	// Second migration reports ErrAlreadyV2
	assert.ErrorIs(t, MigrateV1(path, "oldpass"), ErrAlreadyV2)

	// Open and verify migrated entries
	ks, err := Open(path, "oldpass")
	require.NoError(t, err)
	defer ks.Close()

	assert.Equal(t, len(active), ks.Count())
	for k, want := range active {
		got, err := ks.Get(k)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}
	_, err = ks.Get("gone")
	assert.ErrorIs(t, err, ErrNotFound)
}

func TestMigrateV1To(t *testing.T) {
	useFastKDF(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "src.goks")
	dst := filepath.Join(dir, "dst.goks")

	buildV1File(t, src, "pass123", map[string][]byte{"k": []byte("v")}, nil)
	srcBefore, err := os.ReadFile(src)
	require.NoError(t, err)

	require.NoError(t, MigrateV1To(src, dst, "pass123"))

	// Source untouched
	srcAfter, err := os.ReadFile(src)
	require.NoError(t, err)
	assert.Equal(t, srcBefore, srcAfter)

	// Destination is valid v2
	ks, err := Open(dst, "pass123")
	require.NoError(t, err)
	defer ks.Close()
	got, err := ks.Get("k")
	require.NoError(t, err)
	assert.Equal(t, []byte("v"), got)
}

func TestMigrateV1CorruptAndTruncated(t *testing.T) {
	useFastKDF(t)
	dir := t.TempDir()

	// Truncated file
	trunc := filepath.Join(dir, "trunc.goks")
	require.NoError(t, os.WriteFile(trunc, []byte("short"), 0600))
	assert.ErrorIs(t, MigrateV1(trunc, "pw"), ErrInvalidFile)

	// Corrupt ciphertext in v1 file
	corrupt := filepath.Join(dir, "corrupt.goks")
	buildV1File(t, corrupt, "pw", map[string][]byte{"k": []byte("secret")}, nil)
	raw, err := os.ReadFile(corrupt)
	require.NoError(t, err)
	raw[len(raw)-1] ^= 0xFF
	require.NoError(t, os.WriteFile(corrupt, raw, 0600))

	err = MigrateV1(corrupt, "pw")
	assert.ErrorIs(t, err, ErrCorruptedData)

	// Original file preserved
	after, err := os.ReadFile(corrupt)
	require.NoError(t, err)
	assert.Equal(t, raw, after)
}
