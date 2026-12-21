// Package goks implements a password-protected, single-file encrypted key-value
// store (.goks v2 format).
//
// Each keystore derives a 256-bit master key from the passkey and a random
// per-file salt using Argon2id, and encrypts both key names and values with
// AES-256-GCM. Files are created with mode 0600, support up to TblContentSize
// (1,024) entries with keys up to MaxKeyLen (32) bytes, and auto-append ".goks"
// when a filename has no extension.
//
// Legacy v1 files are not opened directly by Open; use MigrateV1 or MigrateV1To
// to upgrade them atomically to v2.
package goks

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync"

	"github.com/3dev/goks/v2/internal/crypt"
	"github.com/3dev/goks/v2/internal/file"
)

const (
	// TblContentSize is the maximum number of active entries per keystore file.
	TblContentSize = file.TblContentSize
	// MaxKeyLen is the maximum length of a key name in bytes.
	MaxKeyLen = file.MaxKeyLen

	zeroBufSize = 32 * 1024
)

var (
	// ErrInvalidPasskey is returned when the passkey fails verifier authentication
	// (or when the unencrypted header prefix was tampered with).
	ErrInvalidPasskey = errors.New("invalid passkey")
	ErrEmptyPasskey   = errors.New("passkey cannot be empty")
	// ErrInvalidFile indicates a missing/invalid v2 magic, unsupported version,
	// truncated header, or out-of-range KDF parameters.
	ErrInvalidFile = errors.New("invalid keystore file")
	// ErrCorruptedData indicates failed ciphertext/metadata authentication or
	// inconsistent slot bounds after the header verifier succeeded.
	ErrCorruptedData      = errors.New("keystore data is corrupted")
	ErrFormattingKeyStore = errors.New("formatting keystore failed")
	ErrKeyStoreFull       = errors.New("keystore full")
	ErrKeyTooLarge        = errors.New("key is too large")
	ErrEmptyKey           = errors.New("key cannot be empty")
	ErrNotFound           = errors.New("key not found")
	ErrDuplicateKey       = errors.New("duplicate key")
	ErrClosed             = errors.New("keystore is closed")
	// ErrAlreadyV2 is returned by MigrateV1/MigrateV1To when the source file
	// already carries the v2 "GOKS" header magic.
	ErrAlreadyV2 = errors.New("keystore is already in v2 format")

	defaultKDFParams = crypt.DefaultKDFParams()
)

// KeyInfo describes on-disk metadata for an active keystore entry.
type KeyInfo struct {
	Key             string
	DataLength      uint64 // Encrypted payload length in bytes (plaintext + 28-byte GCM overhead).
	AllocatedLength uint64 // Reserved space in bytes at Location (may exceed DataLength after slot reuse).
	Location        uint64 // Absolute byte offset of the entry in the keystore file.
}

// KeyStore manages an encrypted v2 (.goks) key-value file.
// All exported methods are safe for concurrent use by multiple goroutines.
type KeyStore struct {
	mu           sync.Mutex
	keyStoreFile *os.File
	filename     string
	masterKey    []byte
	fileHeader   *file.FileHeader
	plainKeys    [file.TblContentSize]string
	itemCount    int
	closed       bool
}

func normalizeFilename(filename string) string {
	if filepath.Ext(filename) == "" {
		return filename + ".goks"
	}
	return filename
}

func valueAAD(key string) []byte {
	return []byte("goks-v2-val:" + key)
}

// New creates a new encrypted v2 keystore file with mode 0600.
// If filename has no extension, ".goks" is appended.
func New(filename string, passkey string) (*KeyStore, error) {
	if passkey == "" {
		return nil, ErrEmptyPasskey
	}
	return newAtExactPath(normalizeFilename(filename), passkey, defaultKDFParams)
}

// newAtExactPath creates a v2 keystore without applying ".goks" normalization
// so callers like Compact and MigrateV1 can initialize temporary files directly.
func newAtExactPath(exactPath string, passkey string, params crypt.KDFParams) (*KeyStore, error) {
	if passkey == "" {
		return nil, ErrEmptyPasskey
	}

	f, err := os.OpenFile(exactPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return nil, err
	}

	salt, err := crypt.GenerateSalt()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %v", ErrFormattingKeyStore, err)
	}

	masterKey, err := crypt.DeriveKey(passkey, salt[:], params)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %v", ErrFormattingKeyStore, err)
	}

	fh := &file.FileHeader{
		Magic:     file.Magic,
		Version:   file.FormatVersion,
		KDFParams: params,
		Salt:      salt,
	}

	// Seal an empty plaintext with PrefixBytes as AAD so neither the passkey
	// nor the master key is stored, while allowing Open to reject wrong
	// passkeys (even on empty stores) and tampered header prefixes.
	verifier, err := crypt.EncryptAESGCM(masterKey, []byte{}, fh.PrefixBytes())
	if err != nil {
		clear(masterKey)
		_ = f.Close()
		return nil, fmt.Errorf("%w: %v", ErrFormattingKeyStore, err)
	}
	copy(fh.Verifier[:], verifier)

	if _, err := f.WriteAt(fh.Bytes(), 0); err != nil {
		clear(masterKey)
		_ = f.Close()
		return nil, err
	}
	if err := f.Sync(); err != nil {
		clear(masterKey)
		_ = f.Close()
		return nil, err
	}

	return &KeyStore{
		keyStoreFile: f,
		filename:     exactPath,
		masterKey:    masterKey,
		fileHeader:   fh,
		itemCount:    0,
	}, nil
}

// Open opens an existing v2 keystore file and verifies its passkey and header.
// If filename has no extension, ".goks" is appended.
func Open(filename string, passkey string) (*KeyStore, error) {
	if passkey == "" {
		return nil, ErrEmptyPasskey
	}
	return openExactPath(normalizeFilename(filename), passkey)
}

// openExactPath opens a v2 keystore without applying ".goks" normalization.
func openExactPath(exactPath string, passkey string) (*KeyStore, error) {
	if passkey == "" {
		return nil, ErrEmptyPasskey
	}

	f, err := os.OpenFile(exactPath, os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}

	headerBytes := make([]byte, file.HeaderSize)
	if _, err := io.ReadFull(f, headerBytes); err != nil {
		_ = f.Close()
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, ErrInvalidFile
		}
		return nil, err
	}

	fh := &file.FileHeader{}
	if err := fh.Decode(headerBytes); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %v", ErrInvalidFile, err)
	}

	masterKey, err := crypt.DeriveKey(passkey, fh.Salt[:], fh.KDFParams)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %v", ErrInvalidFile, err)
	}

	if _, err := crypt.DecryptAESGCM(masterKey, fh.Verifier[:], fh.PrefixBytes()); err != nil {
		clear(masterKey)
		_ = f.Close()
		return nil, ErrInvalidPasskey
	}

	var plainKeys [file.TblContentSize]string
	seen := make(map[string]struct{})
	count := 0
	for i := 0; i < file.TblContentSize; i++ {
		entry := &fh.Index[i]
		if entry.InUse == 0 {
			continue
		}
		if entry.InUse != 1 {
			clear(masterKey)
			_ = f.Close()
			return nil, fmt.Errorf("%w: invalid slot state in slot %d", ErrCorruptedData, i)
		}
		if entry.KeyCipherLen < crypt.GCMOverhead || entry.KeyCipherLen > file.MaxKeyCipherLen {
			clear(masterKey)
			_ = f.Close()
			return nil, fmt.Errorf("%w: invalid key cipher length in slot %d", ErrCorruptedData, i)
		}
		if entry.Location < uint64(file.HeaderSize) || entry.DataLength > entry.AllocatedLength {
			clear(masterKey)
			_ = f.Close()
			return nil, fmt.Errorf("%w: invalid bounds in slot %d", ErrCorruptedData, i)
		}

		keyBytes, err := crypt.DecryptAESGCM(masterKey, entry.EncryptedKey[:entry.KeyCipherLen], entry.MetadataAAD(i))
		if err != nil {
			clear(masterKey)
			_ = f.Close()
			return nil, fmt.Errorf("%w: failed to authenticate slot %d", ErrCorruptedData, i)
		}
		key := string(keyBytes)
		if key == "" || len(key) > MaxKeyLen {
			clear(masterKey)
			_ = f.Close()
			return nil, fmt.Errorf("%w: invalid key length in slot %d", ErrCorruptedData, i)
		}
		if _, dup := seen[key]; dup {
			clear(masterKey)
			_ = f.Close()
			return nil, fmt.Errorf("%w: duplicate key in slot %d", ErrCorruptedData, i)
		}
		seen[key] = struct{}{}
		plainKeys[i] = key
		count++
	}

	return &KeyStore{
		keyStoreFile: f,
		filename:     exactPath,
		masterKey:    masterKey,
		fileHeader:   fh,
		plainKeys:    plainKeys,
		itemCount:    count,
	}, nil
}

// Close zeros the in-memory master key and closes the underlying file.
// Calling Close more than once is safe and returns nil.
func (ks *KeyStore) Close() error {
	ks.mu.Lock()
	defer ks.mu.Unlock()

	if ks.closed {
		return nil
	}
	ks.closed = true
	clear(ks.masterKey)
	ks.masterKey = nil
	return ks.keyStoreFile.Close()
}

// Count returns the number of active entries in the keystore.
func (ks *KeyStore) Count() int {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return ks.itemCount
}

// Keys returns the list of active keys currently stored in the keystore.
func (ks *KeyStore) Keys() []string {
	ks.mu.Lock()
	defer ks.mu.Unlock()

	keys := make([]string, 0, ks.itemCount)
	for i := 0; i < file.TblContentSize; i++ {
		if ks.fileHeader.Index[i].InUse == 1 {
			keys = append(keys, ks.plainKeys[i])
		}
	}
	return keys
}

func (ks *KeyStore) findSlotLocked(key string) int {
	for i := 0; i < file.TblContentSize; i++ {
		if ks.fileHeader.Index[i].InUse == 1 && ks.plainKeys[i] == key {
			return i
		}
	}
	return -1
}

func (ks *KeyStore) appendOffsetLocked() (uint64, error) {
	offset := uint64(file.HeaderSize)
	if info, err := ks.keyStoreFile.Stat(); err == nil && info.Size() > int64(offset) {
		offset = uint64(info.Size())
	} else if err != nil {
		return 0, err
	}

	for i := 0; i < file.TblContentSize; i++ {
		e := ks.fileHeader.Index[i]
		if e.AllocatedLength == 0 {
			continue
		}
		if e.Location > math.MaxUint64-e.AllocatedLength {
			return 0, fmt.Errorf("%w: offset overflow in slot %d", ErrCorruptedData, i)
		}
		end := e.Location + e.AllocatedLength
		if end > offset {
			offset = end
		}
	}
	return offset, nil
}

// Put encrypts and stores plainData under key, failing with ErrDuplicateKey
// if key already exists or ErrKeyStoreFull when all 1,024 slots are occupied.
// In-memory state is committed only after data, TOC entry, and Sync succeed.
func (ks *KeyStore) Put(key string, plainData []byte) error {
	ks.mu.Lock()
	defer ks.mu.Unlock()

	if ks.closed {
		return ErrClosed
	}
	if key == "" {
		return ErrEmptyKey
	}
	if len(key) > MaxKeyLen {
		return ErrKeyTooLarge
	}
	if ks.itemCount >= file.TblContentSize {
		return ErrKeyStoreFull
	}
	if ks.findSlotLocked(key) >= 0 {
		return ErrDuplicateKey
	}

	ct, err := crypt.EncryptAESGCM(ks.masterKey, plainData, valueAAD(key))
	if err != nil {
		return err
	}
	ctLen := uint64(len(ct))

	// Slot selection:
	// 1. Best-fit deleted slot (InUse == 0 && AllocatedLength >= ctLen)
	// 2. First never-used slot (InUse == 0 && AllocatedLength == 0)
	// 3. Fallback: first deleted slot (re-allocated at appendOffset)
	bestDeleted := -1
	var bestDeletedLen uint64
	firstUnused := -1
	firstDeleted := -1

	for i := 0; i < file.TblContentSize; i++ {
		e := ks.fileHeader.Index[i]
		if e.InUse != 0 {
			continue
		}
		if e.AllocatedLength == 0 {
			if firstUnused < 0 {
				firstUnused = i
			}
			continue
		}
		if firstDeleted < 0 {
			firstDeleted = i
		}
		if e.AllocatedLength >= ctLen && (bestDeleted < 0 || e.AllocatedLength < bestDeletedLen) {
			bestDeleted = i
			bestDeletedLen = e.AllocatedLength
		}
	}

	var slot int
	var loc, allocLen uint64

	switch {
	case bestDeleted >= 0:
		slot = bestDeleted
		loc = ks.fileHeader.Index[slot].Location
		allocLen = ks.fileHeader.Index[slot].AllocatedLength
	case firstUnused >= 0:
		slot = firstUnused
		loc, err = ks.appendOffsetLocked()
		if err != nil {
			return err
		}
		allocLen = ctLen
	case firstDeleted >= 0:
		slot = firstDeleted
		loc, err = ks.appendOffsetLocked()
		if err != nil {
			return err
		}
		allocLen = ctLen
	default:
		return ErrKeyStoreFull
	}

	if loc > math.MaxInt64 {
		return fmt.Errorf("%w: file offset exceeds int64", ErrCorruptedData)
	}

	entry := file.TableOfContent{
		InUse:           1,
		DataLength:      ctLen,
		AllocatedLength: allocLen,
		Location:        loc,
	}

	encKey, err := crypt.EncryptAESGCM(ks.masterKey, []byte(key), entry.MetadataAAD(slot))
	if err != nil {
		return err
	}
	entry.KeyCipherLen = uint8(len(encKey))
	copy(entry.EncryptedKey[:], encKey)

	if _, err := ks.keyStoreFile.WriteAt(ct, int64(entry.Location)); err != nil {
		return err
	}
	if _, err := ks.keyStoreFile.WriteAt(entry.Bytes(), file.TocOffset(slot)); err != nil {
		return err
	}
	if err := ks.keyStoreFile.Sync(); err != nil {
		return err
	}

	ks.fileHeader.Index[slot] = entry
	ks.plainKeys[slot] = key
	ks.itemCount++
	return nil
}

// Get reads, verifies, and decrypts the value stored under key.
func (ks *KeyStore) Get(key string) ([]byte, error) {
	ks.mu.Lock()
	defer ks.mu.Unlock()

	if ks.closed {
		return nil, ErrClosed
	}

	slot := ks.findSlotLocked(key)
	if slot < 0 {
		return nil, ErrNotFound
	}
	return ks.readEntryLocked(slot, key)
}

func (ks *KeyStore) readEntryLocked(slot int, key string) ([]byte, error) {
	entry := ks.fileHeader.Index[slot]
	if entry.Location < uint64(file.HeaderSize) || entry.Location > math.MaxInt64 || entry.DataLength > uint64(math.MaxInt) {
		return nil, ErrCorruptedData
	}

	ct := make([]byte, entry.DataLength)
	n, err := ks.keyStoreFile.ReadAt(ct, int64(entry.Location))
	if err != nil || uint64(n) != entry.DataLength {
		if err == nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, ErrCorruptedData
		}
		return nil, err
	}

	pt, err := crypt.DecryptAESGCM(ks.masterKey, ct, valueAAD(key))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorruptedData, err)
	}
	return pt, nil
}

func (ks *KeyStore) zeroRegionLocked(location, length uint64) error {
	if length == 0 {
		return nil
	}
	if location > math.MaxInt64 {
		return fmt.Errorf("%w: invalid delete offset", ErrCorruptedData)
	}
	var zeros [zeroBufSize]byte
	remaining := length
	offset := int64(location)
	for remaining > 0 {
		chunk := uint64(len(zeros))
		if remaining < chunk {
			chunk = remaining
		}
		if _, err := ks.keyStoreFile.WriteAt(zeros[:chunk], offset); err != nil {
			return err
		}
		offset += int64(chunk)
		remaining -= chunk
	}
	return nil
}

// Delete removes key from the keystore, zeros its encrypted data region on
// disk, and decrements Count. AllocatedLength and Location stay recorded in
// the cleared TOC entry so Put can reuse the hole until Compact reclaims it.
func (ks *KeyStore) Delete(key string) error {
	ks.mu.Lock()
	defer ks.mu.Unlock()

	if ks.closed {
		return ErrClosed
	}

	slot := ks.findSlotLocked(key)
	if slot < 0 {
		return ErrNotFound
	}

	old := ks.fileHeader.Index[slot]
	if err := ks.zeroRegionLocked(old.Location, old.AllocatedLength); err != nil {
		return err
	}

	cleared := file.TableOfContent{
		InUse:           0,
		AllocatedLength: old.AllocatedLength,
		Location:        old.Location,
	}
	if _, err := ks.keyStoreFile.WriteAt(cleared.Bytes(), file.TocOffset(slot)); err != nil {
		return err
	}
	if err := ks.keyStoreFile.Sync(); err != nil {
		return err
	}

	ks.fileHeader.Index[slot] = cleared
	ks.plainKeys[slot] = ""
	ks.itemCount--
	return nil
}

// KeyInfo returns metadata for the active entry stored under key.
func (ks *KeyStore) KeyInfo(key string) (KeyInfo, error) {
	ks.mu.Lock()
	defer ks.mu.Unlock()

	if ks.closed {
		return KeyInfo{}, ErrClosed
	}

	slot := ks.findSlotLocked(key)
	if slot < 0 {
		return KeyInfo{}, ErrNotFound
	}
	e := ks.fileHeader.Index[slot]
	return KeyInfo{
		Key:             key,
		DataLength:      e.DataLength,
		AllocatedLength: e.AllocatedLength,
		Location:        e.Location,
	}, nil
}

// Compact rewrites the keystore into a fresh temporary file with all active
// entries packed contiguously and re-encrypted with fresh nonces, then
// atomically replaces the keystore file on disk.
func (ks *KeyStore) Compact() error {
	ks.mu.Lock()
	defer ks.mu.Unlock()

	if ks.closed {
		return ErrClosed
	}

	dir := filepath.Dir(ks.filename)
	tmpFile, err := os.CreateTemp(dir, ".goks-compact-*")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0600); err != nil {
		return err
	}

	newHdr := file.FileHeader{
		Magic:     ks.fileHeader.Magic,
		Version:   ks.fileHeader.Version,
		KDFParams: ks.fileHeader.KDFParams,
		Reserved:  ks.fileHeader.Reserved,
		Salt:      ks.fileHeader.Salt,
		Verifier:  ks.fileHeader.Verifier,
	}
	var newPlainKeys [file.TblContentSize]string

	writePos := uint64(file.HeaderSize)
	newIdx := 0

	for i := 0; i < file.TblContentSize; i++ {
		if ks.fileHeader.Index[i].InUse != 1 {
			continue
		}
		key := ks.plainKeys[i]
		plain, err := ks.readEntryLocked(i, key)
		if err != nil {
			return err
		}

		ct, err := crypt.EncryptAESGCM(ks.masterKey, plain, valueAAD(key))
		if err != nil {
			return err
		}
		ctLen := uint64(len(ct))

		if _, err := tmpFile.WriteAt(ct, int64(writePos)); err != nil {
			return err
		}

		newEntry := file.TableOfContent{
			InUse:           1,
			DataLength:      ctLen,
			AllocatedLength: ctLen,
			Location:        writePos,
		}
		encKey, err := crypt.EncryptAESGCM(ks.masterKey, []byte(key), newEntry.MetadataAAD(newIdx))
		if err != nil {
			return err
		}
		newEntry.KeyCipherLen = uint8(len(encKey))
		copy(newEntry.EncryptedKey[:], encKey)

		newHdr.Index[newIdx] = newEntry
		newPlainKeys[newIdx] = key
		writePos += ctLen
		newIdx++
	}

	if _, err := tmpFile.WriteAt(newHdr.Bytes(), 0); err != nil {
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	cleanupTmp = false

	// Close current descriptor before atomic replace.
	if err := ks.keyStoreFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		ks.closed = true
		clear(ks.masterKey)
		ks.masterKey = nil
		return err
	}

	if err := os.Rename(tmpPath, ks.filename); err != nil {
		_ = os.Remove(tmpPath)
		// Best-effort reopen of the original file.
		if reopened, reopenErr := os.OpenFile(ks.filename, os.O_RDWR, 0600); reopenErr == nil {
			ks.keyStoreFile = reopened
		} else {
			ks.closed = true
			clear(ks.masterKey)
			ks.masterKey = nil
		}
		return err
	}

	reopened, err := os.OpenFile(ks.filename, os.O_RDWR, 0600)
	if err != nil {
		ks.closed = true
		clear(ks.masterKey)
		ks.masterKey = nil
		return err
	}

	ks.keyStoreFile = reopened
	ks.fileHeader = &newHdr
	ks.plainKeys = newPlainKeys
	ks.itemCount = newIdx
	return nil
}
