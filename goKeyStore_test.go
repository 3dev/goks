package goks

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/3dev/goks/v2/internal/crypt"
	"github.com/3dev/goks/v2/internal/file"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func useFastKDF(t *testing.T) {
	t.Helper()
	prev := defaultKDFParams
	defaultKDFParams = crypt.KDFParams{
		Time:    1,
		Memory:  8 * 1024,
		Threads: 1,
	}
	t.Cleanup(func() {
		defaultKDFParams = prev
	})
}

func TestDefaultKDFParams(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "prod_defaults")

	ks, err := New(path, "strong-passkey")
	require.NoError(t, err)
	assert.Equal(t, crypt.DefaultKDFParams(), ks.fileHeader.KDFParams)
	require.NoError(t, ks.Put("k", []byte("production-value")))
	require.NoError(t, ks.Close())

	ks2, err := Open(path, "strong-passkey")
	require.NoError(t, err)
	defer ks2.Close()

	val, err := ks2.Get("k")
	require.NoError(t, err)
	assert.Equal(t, []byte("production-value"), val)
}

func TestNewAndOpen(t *testing.T) {
	useFastKDF(t)
	dir := t.TempDir()

	// Empty passkey rejected
	ks, err := New(filepath.Join(dir, "empty"), "")
	assert.Nil(t, ks)
	assert.ErrorIs(t, err, ErrEmptyPasskey)

	ks, err = Open(filepath.Join(dir, "empty"), "")
	assert.Nil(t, ks)
	assert.ErrorIs(t, err, ErrEmptyPasskey)

	// Nonexistent file
	ks, err = Open(filepath.Join(dir, "missing"), "pass")
	assert.Nil(t, ks)
	assert.Error(t, err)

	// Auto .goks extension on both New and Open + 0600 permissions
	base := filepath.Join(dir, "store")
	ks, err = New(base, "testpass")
	require.NoError(t, err)
	assert.Equal(t, 0, ks.Count())
	require.NoError(t, ks.Close())

	info, err := os.Stat(base + ".goks")
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())

	ks, err = Open(base, "testpass")
	require.NoError(t, err)
	assert.Equal(t, 0, ks.Count())
	require.NoError(t, ks.Close())

	// Wrong passkey
	ks, err = Open(base, "wrongpass")
	assert.Nil(t, ks)
	assert.ErrorIs(t, err, ErrInvalidPasskey)

	// Truncated file
	truncPath := filepath.Join(dir, "trunc.goks")
	require.NoError(t, os.WriteFile(truncPath, []byte("GOKSshort"), 0600))
	ks, err = Open(truncPath, "testpass")
	assert.Nil(t, ks)
	assert.ErrorIs(t, err, ErrInvalidFile)

	// Non-v2 magic
	badPath := filepath.Join(dir, "bad.goks")
	require.NoError(t, os.WriteFile(badPath, bytes.Repeat([]byte{0x42}, file.HeaderSize), 0600))
	ks, err = Open(badPath, "testpass")
	assert.Nil(t, ks)
	assert.ErrorIs(t, err, ErrInvalidFile)
}

func TestPutGet(t *testing.T) {
	useFastKDF(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "putget.goks")

	ks, err := New(path, "pw")
	require.NoError(t, err)
	defer ks.Close()

	// Validation errors
	assert.ErrorIs(t, ks.Put("", []byte("v")), ErrEmptyKey)
	assert.ErrorIs(t, ks.Put(string(bytes.Repeat([]byte{'a'}, MaxKeyLen+1)), []byte("v")), ErrKeyTooLarge)

	exact32 := string(bytes.Repeat([]byte{'k'}, MaxKeyLen))
	binaryVal := []byte{0x00, 0x01, 0x02, 0xff, 0xfe, 0x7f}

	require.NoError(t, ks.Put("text", []byte("hello=world")))
	require.NoError(t, ks.Put("binary", binaryVal))
	require.NoError(t, ks.Put("empty", []byte{}))
	require.NoError(t, ks.Put(exact32, []byte("max-key-val")))
	assert.ErrorIs(t, ks.Put("text", []byte("dup")), ErrDuplicateKey)
	assert.Equal(t, 4, ks.Count())

	// Ensure plaintext key names are NOT stored unencrypted in file header
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.False(t, bytes.Contains(raw[:file.HeaderSize], []byte("text")))
	assert.False(t, bytes.Contains(raw[:file.HeaderSize], []byte(exact32)))

	gotText, err := ks.Get("text")
	require.NoError(t, err)
	assert.Equal(t, []byte("hello=world"), gotText)

	gotBin, err := ks.Get("binary")
	require.NoError(t, err)
	assert.Equal(t, binaryVal, gotBin)

	gotEmpty, err := ks.Get("empty")
	require.NoError(t, err)
	assert.NotNil(t, gotEmpty)
	assert.Empty(t, gotEmpty)

	got32, err := ks.Get(exact32)
	require.NoError(t, err)
	assert.Equal(t, []byte("max-key-val"), got32)

	_, err = ks.Get("nonexistent")
	assert.ErrorIs(t, err, ErrNotFound)
}

func TestDeleteCountKeysAndZeroing(t *testing.T) {
	useFastKDF(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "del.goks")

	ks, err := New(path, "pw")
	require.NoError(t, err)
	defer ks.Close()

	require.NoError(t, ks.Put("k1", []byte("value-one-secret")))
	require.NoError(t, ks.Put("k2", []byte("value-two-secret-payload")))
	require.NoError(t, ks.Put("k3", []byte("value-three-secret")))

	info2, err := ks.KeyInfo("k2")
	require.NoError(t, err)

	rawBefore, err := os.ReadFile(path)
	require.NoError(t, err)
	ctBefore := append([]byte{}, rawBefore[info2.Location:info2.Location+info2.AllocatedLength]...)
	assert.NotEqual(t, make([]byte, info2.AllocatedLength), ctBefore)

	require.NoError(t, ks.Delete("k2"))
	assert.ErrorIs(t, ks.Delete("k2"), ErrNotFound)

	assert.Equal(t, 2, ks.Count())
	assert.ElementsMatch(t, []string{"k1", "k3"}, ks.Keys())

	_, err = ks.Get("k2")
	assert.ErrorIs(t, err, ErrNotFound)

	// Verify deleted ciphertext region was zeroed on disk
	rawAfter, err := os.ReadFile(path)
	require.NoError(t, err)
	ctAfter := rawAfter[info2.Location : info2.Location+info2.AllocatedLength]
	assert.Equal(t, make([]byte, info2.AllocatedLength), ctAfter)
	assert.False(t, bytes.Contains(rawAfter, []byte("k2")))
}

func TestReuseDeletedSlotNoPanic(t *testing.T) {
	useFastKDF(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "reuse.goks")

	ks, err := New(path, "pw")
	require.NoError(t, err)
	require.NoError(t, ks.Put("Data_1", bytes.Repeat([]byte("1"), 128)))
	require.NoError(t, ks.Put("Data_2", bytes.Repeat([]byte("2"), 128)))
	require.NoError(t, ks.Put("Data_3", bytes.Repeat([]byte("3"), 128)))
	require.NoError(t, ks.Put("Data_4", bytes.Repeat([]byte("4"), 128)))
	require.NoError(t, ks.Delete("Data_2"))
	require.NoError(t, ks.Close())

	// Reopen and reuse deleted slot (previously caused index-out-of-range panic)
	ks, err = Open(path, "pw")
	require.NoError(t, err)
	defer ks.Close()
	assert.Equal(t, 3, ks.Count())

	newVal := []byte("SMALL_NEW_DATA")
	require.NoError(t, ks.Put("NEW_KEY", newVal))
	assert.Equal(t, 4, ks.Count())
	assert.ElementsMatch(t, []string{"Data_1", "NEW_KEY", "Data_3", "Data_4"}, ks.Keys())

	require.NoError(t, ks.Put("ANOTHER_KEY", []byte("extra")))
	assert.Equal(t, 5, ks.Count())

	got, err := ks.Get("NEW_KEY")
	require.NoError(t, err)
	assert.Equal(t, newVal, got)
}

func TestPutLargerThanDeletedSlotWhenAllSlotsUsed(t *testing.T) {
	useFastKDF(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "allslots.goks")

	ks, err := New(path, "pw")
	require.NoError(t, err)
	defer ks.Close()

	for i := 0; i < TblContentSize; i++ {
		require.NoError(t, ks.Put(fmt.Sprintf("k%04d", i), []byte("s")))
	}
	assert.Equal(t, TblContentSize, ks.Count())
	assert.ErrorIs(t, ks.Put("overflow", []byte("x")), ErrKeyStoreFull)

	require.NoError(t, ks.Delete("k0500"))
	assert.Equal(t, TblContentSize-1, ks.Count())

	// Insert much larger payload than deleted slot; must not be silently dropped
	bigVal := bytes.Repeat([]byte("B"), 512)
	require.NoError(t, ks.Put("replacement", bigVal))
	assert.Equal(t, TblContentSize, ks.Count())

	got, err := ks.Get("replacement")
	require.NoError(t, err)
	assert.Equal(t, bigVal, got)

	// Neighbors remain intact
	v499, err := ks.Get("k0499")
	require.NoError(t, err)
	assert.Equal(t, []byte("s"), v499)
	v501, err := ks.Get("k0501")
	require.NoError(t, err)
	assert.Equal(t, []byte("s"), v501)
}

func TestKeyInfo(t *testing.T) {
	useFastKDF(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "info.goks")

	ks, err := New(path, "pw")
	require.NoError(t, err)
	defer ks.Close()

	payload := []byte("metadata check payload")
	require.NoError(t, ks.Put("alpha", payload))

	ki, err := ks.KeyInfo("alpha")
	require.NoError(t, err)
	assert.Equal(t, "alpha", ki.Key)
	assert.Equal(t, uint64(len(payload)+crypt.GCMOverhead), ki.DataLength)
	assert.Equal(t, ki.DataLength, ki.AllocatedLength)
	assert.Equal(t, uint64(file.HeaderSize), ki.Location)

	_, err = ks.KeyInfo("missing")
	assert.ErrorIs(t, err, ErrNotFound)
}

func TestCompact(t *testing.T) {
	useFastKDF(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "compact.goks")

	ks, err := New(path, "pw")
	require.NoError(t, err)
	defer ks.Close()

	big := bytes.Repeat([]byte("X"), 16*1024)
	require.NoError(t, ks.Put("keep1", []byte("first")))
	for i := 0; i < 5; i++ {
		require.NoError(t, ks.Put(fmt.Sprintf("drop%d", i), big))
	}
	require.NoError(t, ks.Put("keep2", []byte("second")))

	for i := 0; i < 5; i++ {
		require.NoError(t, ks.Delete(fmt.Sprintf("drop%d", i)))
	}

	beforeInfo, err := os.Stat(path)
	require.NoError(t, err)

	require.NoError(t, ks.Compact())

	afterInfo, err := os.Stat(path)
	require.NoError(t, err)
	assert.Less(t, afterInfo.Size(), beforeInfo.Size())
	assert.Equal(t, os.FileMode(0600), afterInfo.Mode().Perm())

	assert.Equal(t, 2, ks.Count())
	assert.ElementsMatch(t, []string{"keep1", "keep2"}, ks.Keys())

	v1, err := ks.Get("keep1")
	require.NoError(t, err)
	assert.Equal(t, []byte("first"), v1)
	v2, err := ks.Get("keep2")
	require.NoError(t, err)
	assert.Equal(t, []byte("second"), v2)

	// Writes continue to work after compaction
	require.NoError(t, ks.Put("post", []byte("after-compact")))
	v3, err := ks.Get("post")
	require.NoError(t, err)
	assert.Equal(t, []byte("after-compact"), v3)
}

func TestTamperDetection(t *testing.T) {
	useFastKDF(t)
	dir := t.TempDir()

	makeStore := func(name string) (string, KeyInfo) {
		p := filepath.Join(dir, name)
		ks, err := New(p, "pw")
		require.NoError(t, err)
		require.NoError(t, ks.Put("secret", []byte("top secret value")))
		ki, err := ks.KeyInfo("secret")
		require.NoError(t, err)
		require.NoError(t, ks.Close())
		return p, ki
	}

	t.Run("header prefix", func(t *testing.T) {
		p, _ := makeStore("prefix.goks")
		raw, err := os.ReadFile(p)
		require.NoError(t, err)
		raw[15] ^= 0x01 // Reserved byte in PrefixBytes (covered by Verifier AAD)
		require.NoError(t, os.WriteFile(p, raw, 0600))

		_, err = Open(p, "pw")
		assert.ErrorIs(t, err, ErrInvalidPasskey)
	})

	t.Run("verifier", func(t *testing.T) {
		p, _ := makeStore("verifier.goks")
		raw, err := os.ReadFile(p)
		require.NoError(t, err)
		raw[file.PrefixSize+5] ^= 0x01
		require.NoError(t, os.WriteFile(p, raw, 0600))

		_, err = Open(p, "pw")
		assert.ErrorIs(t, err, ErrInvalidPasskey)
	})

	t.Run("toc metadata", func(t *testing.T) {
		p, _ := makeStore("toc.goks")
		raw, err := os.ReadFile(p)
		require.NoError(t, err)
		// Flip bit in DataLength of slot 0 (still <= AllocatedLength if we decrement)
		dlOff := int(file.TocOffset(0)) + 2 + file.MaxKeyCipherLen
		dl := binary.BigEndian.Uint64(raw[dlOff : dlOff+8])
		binary.BigEndian.PutUint64(raw[dlOff:dlOff+8], dl-1)
		require.NoError(t, os.WriteFile(p, raw, 0600))

		_, err = Open(p, "pw")
		assert.ErrorIs(t, err, ErrCorruptedData)
	})

	t.Run("entry ciphertext", func(t *testing.T) {
		p, ki := makeStore("entry.goks")
		raw, err := os.ReadFile(p)
		require.NoError(t, err)
		raw[ki.Location+ki.DataLength-1] ^= 0x01
		require.NoError(t, os.WriteFile(p, raw, 0600))

		ks, err := Open(p, "pw")
		require.NoError(t, err)
		defer ks.Close()
		_, err = ks.Get("secret")
		assert.ErrorIs(t, err, ErrCorruptedData)
	})
}

func TestUseAfterClose(t *testing.T) {
	useFastKDF(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "closed.goks")

	ks, err := New(path, "pw")
	require.NoError(t, err)
	require.NoError(t, ks.Close())
	require.NoError(t, ks.Close()) // idempotent

	assert.ErrorIs(t, ks.Put("k", []byte("v")), ErrClosed)
	_, err = ks.Get("k")
	assert.ErrorIs(t, err, ErrClosed)
	assert.ErrorIs(t, ks.Delete("k"), ErrClosed)
	_, err = ks.KeyInfo("k")
	assert.ErrorIs(t, err, ErrClosed)
	assert.ErrorIs(t, ks.Compact(), ErrClosed)
}

func TestConcurrency(t *testing.T) {
	useFastKDF(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "race.goks")

	ks, err := New(path, "pw")
	require.NoError(t, err)
	defer ks.Close()

	var wg sync.WaitGroup
	const workers = 8
	const perWorker = 10

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				key := fmt.Sprintf("w%d-k%d", id, i)
				val := []byte(fmt.Sprintf("val-%d-%d", id, i))
				assert.NoError(t, ks.Put(key, val))
				got, err := ks.Get(key)
				assert.NoError(t, err)
				assert.Equal(t, val, got)
				_ = ks.Count()
				_ = ks.Keys()
				if i%2 == 0 {
					assert.NoError(t, ks.Delete(key))
				}
			}
		}(w)
	}
	wg.Wait()

	assert.Equal(t, workers*(perWorker/2), ks.Count())
	assert.Len(t, ks.Keys(), ks.Count())
}
