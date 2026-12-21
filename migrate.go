package goks

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"

	"github.com/3dev/goks/v2/internal/crypt"
	"github.com/3dev/goks/v2/internal/file"
)

type migratedEntry struct {
	key  string
	data []byte
}

// MigrateV1 atomically upgrades a legacy v1 keystore file to the authenticated
// v2 format (mode 0600) in place. It returns ErrAlreadyV2 if the file is
// already v2, and leaves the original file untouched if migration fails.
func MigrateV1(filename string, passkey string) error {
	path := normalizeFilename(filename)
	return migrateV1(path, path, passkey)
}

// MigrateV1To reads a legacy v1 keystore file from srcFilename and writes an
// upgraded v2 keystore (mode 0600) to dstFilename without modifying srcFilename.
// It returns ErrAlreadyV2 if srcFilename is already in v2 format.
func MigrateV1To(srcFilename, dstFilename, passkey string) error {
	return migrateV1(normalizeFilename(srcFilename), normalizeFilename(dstFilename), passkey)
}

func migrateV1(src, dst, passkey string) error {
	if passkey == "" {
		return ErrEmptyPasskey
	}

	srcFile, err := os.Open(src)
	if err != nil {
		return err
	}
	srcClosed := false
	defer func() {
		if !srcClosed {
			_ = srcFile.Close()
		}
	}()

	srcInfo, err := srcFile.Stat()
	if err != nil {
		return err
	}

	// Detect v2 files before requiring a full V1HeaderSize read or check digit.
	headerBytes := make([]byte, file.V1HeaderSize)
	n, err := io.ReadFull(srcFile, headerBytes)
	if n >= 4 && bytes.Equal(headerBytes[:4], file.Magic[:]) {
		return ErrAlreadyV2
	}
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return ErrInvalidFile
		}
		return err
	}

	v1Hdr, err := file.DecodeV1Header(headerBytes)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidFile, err)
	}

	expectedCheck, err := crypt.LegacyV1CheckDigit(passkey)
	if err != nil {
		return err
	}
	if v1Hdr.CheckDigit != expectedCheck {
		return ErrInvalidPasskey
	}

	fileSize := uint64(srcInfo.Size())
	var entries []migratedEntry
	seen := make(map[string]struct{})

	for i := 0; i < file.V1TblContentSize; i++ {
		e := v1Hdr.Index[i]
		if e.Available == 0 {
			continue
		}

		key := string(bytes.TrimRight(e.Key[:], "\x00"))
		if key == "" || len(key) > MaxKeyLen {
			return fmt.Errorf("%w: invalid key in v1 slot %d", ErrCorruptedData, i)
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("%w: duplicate key %q in v1 slot %d", ErrCorruptedData, key, i)
		}
		seen[key] = struct{}{}

		loc := uint64(e.Location)
		dataLen := uint64(e.DataLength)
		if loc < uint64(file.V1HeaderSize) || dataLen == 0 || loc > math.MaxInt64 {
			return fmt.Errorf("%w: invalid entry bounds in v1 slot %d", ErrCorruptedData, i)
		}
		if loc > fileSize || dataLen > fileSize-loc {
			return fmt.Errorf("%w: entry exceeds file size in v1 slot %d", ErrCorruptedData, i)
		}

		ct := make([]byte, dataLen)
		readN, err := srcFile.ReadAt(ct, int64(loc))
		if err != nil || uint64(readN) != dataLen {
			return fmt.Errorf("%w: unable to read v1 slot %d", ErrCorruptedData, i)
		}

		pt, err := crypt.LegacyV1DecryptAESECB(passkey, ct)
		if err != nil {
			return fmt.Errorf("%w: failed to decrypt v1 slot %d: %v", ErrCorruptedData, i, err)
		}

		entries = append(entries, migratedEntry{key: key, data: pt})
	}

	dstDir := filepath.Dir(dst)
	tmpFile, err := os.CreateTemp(dstDir, ".goks-migrate-*")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	_ = tmpFile.Close()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	newKS, err := newAtExactPath(tmpPath, passkey, defaultKDFParams)
	if err != nil {
		return err
	}

	for _, entry := range entries {
		if err := newKS.Put(entry.key, entry.data); err != nil {
			_ = newKS.Close()
			return err
		}
	}

	if err := newKS.Close(); err != nil {
		return err
	}

	// Close source before atomic rename in case src == dst.
	srcClosed = true
	if err := srcFile.Close(); err != nil {
		return err
	}

	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanupTmp = false
	return nil
}
