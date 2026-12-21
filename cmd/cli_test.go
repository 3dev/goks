package main

import (
	"bytes"
	"crypto/aes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/3dev/goks/v2"
	"github.com/3dev/goks/v2/internal/crypt"
	"github.com/3dev/goks/v2/internal/file"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func runCLI(args ...string) (string, error) {
	cmd := newRootCmd()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetIn(bytes.NewReader(nil))
	cmd.SetArgs(args)
	err := cmd.Execute()
	return buf.String(), err
}

func makeLegacyV1File(t *testing.T, path, passkey, key string, val []byte) {
	t.Helper()
	check, err := crypt.LegacyV1CheckDigit(passkey)
	require.NoError(t, err)
	v1Key, err := crypt.LegacyV1PadAESKey([]byte(passkey))
	require.NoError(t, err)
	block, err := aes.NewCipher(v1Key)
	require.NoError(t, err)

	pad := block.BlockSize() - len(val)%block.BlockSize()
	padded := append(append([]byte{}, val...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	ct := make([]byte, len(padded))
	for i := 0; i < len(padded); i += block.BlockSize() {
		block.Encrypt(ct[i:i+block.BlockSize()], padded[i:i+block.BlockSize()])
	}

	hdr := make([]byte, file.V1HeaderSize)
	copy(hdr[0:4], check[:])
	off := 4
	hdr[off] = 1
	copy(hdr[off+1:off+33], []byte(key))
	binary.BigEndian.PutUint32(hdr[off+33:off+37], uint32(len(ct)))
	binary.BigEndian.PutUint32(hdr[off+37:off+41], uint32(len(ct)))
	binary.BigEndian.PutUint32(hdr[off+41:off+45], uint32(file.V1HeaderSize))

	require.NoError(t, os.WriteFile(path, append(hdr, ct...), 0644))
}

func TestCLIVersion(t *testing.T) {
	out, err := runCLI("version")
	require.NoError(t, err)
	assert.Contains(t, out, "goks version is '")
}

func TestCLIFullWorkflow(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "demo.goks")
	srcFile := filepath.Join(dir, "payload.txt")
	outFile := filepath.Join(dir, "fetched.txt")
	filePayload := []byte("file content with = sign\nsecond line")
	require.NoError(t, os.WriteFile(srcFile, filePayload, 0600))

	// Missing passkey (no flag, no env, non-TTY stdin) returns error
	t.Setenv(envPasskey, "")
	_, err := runCLI("create", "--file", storePath)
	assert.Error(t, err)

	// Use GOKS_PASS for the workflow
	t.Setenv(envPasskey, "cli-secret-pass")

	_, err = runCLI("create", "--file", storePath)
	require.NoError(t, err)

	// Creating again without --overwrite fails
	_, err = runCLI("create", "--file", storePath)
	assert.Error(t, err)

	// Add literal value containing '='
	dbURL := "postgres://user:pass@host:5432/db?sslmode=require"
	_, err = runCLI("add", "--file", storePath, "--key", "db_url", "--value", dbURL)
	require.NoError(t, err)

	// Add from file
	_, err = runCLI("add", "--file", storePath, "--key", "doc", "--from-file", srcFile)
	require.NoError(t, err)

	// Mutual exclusion validation on add
	_, err = runCLI("add", "--file", storePath, "--key", "bad1")
	assert.Error(t, err)
	_, err = runCLI("add", "--file", storePath, "--key", "bad2", "--value", "a", "--from-file", srcFile)
	assert.Error(t, err)

	// List returns sorted keys
	listOut, err := runCLI("list", "--file", storePath)
	require.NoError(t, err)
	assert.Equal(t, "db_url\ndoc\n", listOut)

	// Get to stdout
	gotURL, err := runCLI("get", "--file", storePath, "--key", "db_url")
	require.NoError(t, err)
	assert.Equal(t, dbURL, gotURL)

	// Get to --out file (0600)
	_, err = runCLI("get", "--file", storePath, "--key", "doc", "--out", outFile)
	require.NoError(t, err)
	gotFile, err := os.ReadFile(outFile)
	require.NoError(t, err)
	assert.Equal(t, filePayload, gotFile)
	outInfo, err := os.Stat(outFile)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), outInfo.Mode().Perm())

	// Stats & Hex
	statsOut, err := runCLI("stats", "--file", storePath)
	require.NoError(t, err)
	assert.Contains(t, statsOut, "number of items:\t2")

	keyStatsOut, err := runCLI("stats", "--file", storePath, "--key", "db_url")
	require.NoError(t, err)
	assert.Contains(t, keyStatsOut, "db_url")
	assert.NotContains(t, keyStatsOut, "index available")

	hexOut, err := runCLI("hex", "--file", storePath, "--key", "db_url")
	require.NoError(t, err)
	assert.Contains(t, hexOut, "data:")
	assert.Contains(t, hexOut, "postgres")

	// Missing key returns error
	_, err = runCLI("get", "--file", storePath, "--key", "nope")
	assert.Error(t, err)
	_, err = runCLI("stats", "--file", storePath, "--key", "nope")
	assert.Error(t, err)
	_, err = runCLI("hex", "--file", storePath, "--key", "nope")
	assert.Error(t, err)

	// Wrong passkey returns error
	_, err = runCLI("list", "--file", storePath, "--pass", "wrong")
	assert.Error(t, err)

	// Delete & Compact
	_, err = runCLI("delete", "--file", storePath, "--key", "doc")
	require.NoError(t, err)
	listAfter, err := runCLI("list", "--file", storePath)
	require.NoError(t, err)
	assert.Equal(t, "db_url\n", listAfter)

	compactOut, err := runCLI("compact", "--file", storePath)
	require.NoError(t, err)
	assert.Contains(t, compactOut, "compacted")
}

func TestCLIMigrate(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "v1.goks")
	dst := filepath.Join(dir, "v2.goks")
	makeLegacyV1File(t, src, "legacy-pass", "api_key", []byte("sk-12345=67890"))

	t.Setenv(envPasskey, "legacy-pass")

	// Migrate to separate destination
	_, err := runCLI("migrate", "--file", src, "--out", dst)
	require.NoError(t, err)

	got, err := runCLI("get", "--file", dst, "--key", "api_key")
	require.NoError(t, err)
	assert.Equal(t, "sk-12345=67890", got)

	// Refuses to overwrite existing --out without --overwrite
	_, err = runCLI("migrate", "--file", src, "--out", dst)
	assert.Error(t, err)

	// In-place migration
	_, err = runCLI("migrate", "--file", src)
	require.NoError(t, err)

	ks, err := goks.Open(src, "legacy-pass")
	require.NoError(t, err)
	defer ks.Close()
	val, err := ks.Get("api_key")
	require.NoError(t, err)
	assert.Equal(t, []byte("sk-12345=67890"), val)
}
