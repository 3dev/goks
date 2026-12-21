// Package file encodes and decodes the big-endian .goks v2 binary header and
// table of contents (TOC).
//
// On-disk v2 layout (HeaderSize = 88,125 bytes):
//
//	0..32       Prefix (33 B)   Magic(4) | Version(2) | Time(4) | Memory(4) | Threads(1) | Reserved(2) | Salt(16)
//	33..60      Verifier (28 B) Nonce(12) | Tag(16)   [AES-256-GCM(key, "", AAD=Prefix)]
//	61..88124   TOC (88,064 B)  1,024 fixed slots × 86 bytes each
//	88125..EOF  Data Region     Concatenated AES-256-GCM value blobs (nonce || ciphertext || tag)
//
// Legacy v1 header parsing is isolated in legacy_v1.go for migration only.
package file

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/3dev/goks/v2/internal/crypt"
)

const (
	FormatVersion   uint16 = 2
	MaxKeyLen              = 32
	MaxKeyCipherLen        = MaxKeyLen + crypt.GCMOverhead // 60
	TblContentSize         = 1024

	PrefixSize      = 4 + 2 + 4 + 4 + 1 + 2 + crypt.SaltSize // 33
	VerifierSize    = crypt.GCMOverhead                      // 28
	HeaderFixedSize = PrefixSize + VerifierSize              // 61
	TocEntrySize    = 1 + 1 + MaxKeyCipherLen + 8 + 8 + 8    // 86
	HeaderSize      = HeaderFixedSize + (TocEntrySize * TblContentSize)
)

var (
	Magic = [4]byte{'G', 'O', 'K', 'S'}

	ErrInvalidHeaderSize  = errors.New("invalid header size")
	ErrInvalidMagic       = errors.New("invalid keystore magic")
	ErrUnsupportedVersion = errors.New("unsupported keystore version")
)

// TableOfContent holds the fixed 86-byte on-disk descriptor for a single slot.
// InUse is 0 when free/deleted and 1 when active. Key names are stored
// AES-256-GCM encrypted in EncryptedKey[:KeyCipherLen], with slot metadata
// authenticated via MetadataAAD.
type TableOfContent struct {
	InUse           byte
	KeyCipherLen    uint8
	EncryptedKey    [MaxKeyCipherLen]byte
	DataLength      uint64 // Encrypted value byte length (plaintext + 28-byte GCM overhead).
	AllocatedLength uint64 // Reserved space at Location; preserved on Delete for slot reuse.
	Location        uint64 // Absolute file offset in the Data Region (>= HeaderSize).
}

// FileHeader represents the full 88,125-byte v2 keystore header.
type FileHeader struct {
	Magic     [4]byte
	Version   uint16
	KDFParams crypt.KDFParams
	Reserved  [2]byte
	Salt      [crypt.SaltSize]byte
	Verifier  [VerifierSize]byte
	Index     [TblContentSize]TableOfContent
}

// TocOffset returns the absolute file offset of TOC slotIndex.
func TocOffset(slotIndex int) int64 {
	return int64(HeaderFixedSize + slotIndex*TocEntrySize)
}

// PrefixBytes serializes the 33-byte unencrypted header prefix (bytes 0..32),
// which is passed as AAD when sealing and verifying FileHeader.Verifier.
func (h *FileHeader) PrefixBytes() []byte {
	buf := make([]byte, PrefixSize)
	copy(buf[0:4], h.Magic[:])
	binary.BigEndian.PutUint16(buf[4:6], h.Version)
	binary.BigEndian.PutUint32(buf[6:10], h.KDFParams.Time)
	binary.BigEndian.PutUint32(buf[10:14], h.KDFParams.Memory)
	buf[14] = h.KDFParams.Threads
	copy(buf[15:17], h.Reserved[:])
	copy(buf[17:33], h.Salt[:])
	return buf
}

// MetadataAAD returns the 39-byte authenticated context bound to slotIndex's
// EncryptedKey GCM tag, preventing slot-swapping and metadata tampering:
//
//	"goks-v2-toc:" (12 B) || slotIndex (2 B) || InUse (1 B) ||
//	DataLength (8 B) || AllocatedLength (8 B) || Location (8 B)
func (t *TableOfContent) MetadataAAD(slotIndex int) []byte {
	const prefix = "goks-v2-toc:"
	buf := make([]byte, len(prefix)+2+1+8+8+8)
	off := copy(buf, prefix)
	binary.BigEndian.PutUint16(buf[off:off+2], uint16(slotIndex))
	off += 2
	buf[off] = t.InUse
	off++
	binary.BigEndian.PutUint64(buf[off:off+8], t.DataLength)
	off += 8
	binary.BigEndian.PutUint64(buf[off:off+8], t.AllocatedLength)
	off += 8
	binary.BigEndian.PutUint64(buf[off:off+8], t.Location)
	return buf
}

// Bytes serializes the TOC entry into its fixed 86-byte big-endian layout.
func (t *TableOfContent) Bytes() []byte {
	buf := make([]byte, TocEntrySize)
	buf[0] = t.InUse
	buf[1] = t.KeyCipherLen
	off := 2
	copy(buf[off:off+MaxKeyCipherLen], t.EncryptedKey[:])
	off += MaxKeyCipherLen
	binary.BigEndian.PutUint64(buf[off:off+8], t.DataLength)
	off += 8
	binary.BigEndian.PutUint64(buf[off:off+8], t.AllocatedLength)
	off += 8
	binary.BigEndian.PutUint64(buf[off:off+8], t.Location)
	return buf
}

// Decode reads an exact 86-byte big-endian TOC entry from rd.
func (t *TableOfContent) Decode(rd *bytes.Reader) error {
	var raw [TocEntrySize]byte
	if _, err := io.ReadFull(rd, raw[:]); err != nil {
		return err
	}
	t.InUse = raw[0]
	t.KeyCipherLen = raw[1]
	off := 2
	copy(t.EncryptedKey[:], raw[off:off+MaxKeyCipherLen])
	off += MaxKeyCipherLen
	t.DataLength = binary.BigEndian.Uint64(raw[off : off+8])
	off += 8
	t.AllocatedLength = binary.BigEndian.Uint64(raw[off : off+8])
	off += 8
	t.Location = binary.BigEndian.Uint64(raw[off : off+8])
	return nil
}

// Bytes serializes the full 88,125-byte v2 header in big-endian byte order.
func (h *FileHeader) Bytes() []byte {
	buf := make([]byte, 0, HeaderSize)
	buf = append(buf, h.PrefixBytes()...)
	buf = append(buf, h.Verifier[:]...)
	for i := 0; i < TblContentSize; i++ {
		buf = append(buf, h.Index[i].Bytes()...)
	}
	return buf
}

// Decode parses and validates an exact HeaderSize-byte v2 header, checking
// magic, format version, and KDF parameter bounds before reading all TOC slots.
func (h *FileHeader) Decode(data []byte) error {
	if len(data) != HeaderSize {
		return fmt.Errorf("%w: got %d, want %d", ErrInvalidHeaderSize, len(data), HeaderSize)
	}

	rd := bytes.NewReader(data)
	var prefix [PrefixSize]byte
	if _, err := io.ReadFull(rd, prefix[:]); err != nil {
		return err
	}

	copy(h.Magic[:], prefix[0:4])
	if h.Magic != Magic {
		return ErrInvalidMagic
	}

	h.Version = binary.BigEndian.Uint16(prefix[4:6])
	if h.Version != FormatVersion {
		return fmt.Errorf("%w: %d", ErrUnsupportedVersion, h.Version)
	}

	h.KDFParams = crypt.KDFParams{
		Time:    binary.BigEndian.Uint32(prefix[6:10]),
		Memory:  binary.BigEndian.Uint32(prefix[10:14]),
		Threads: prefix[14],
	}
	if err := crypt.ValidateKDFParams(h.KDFParams); err != nil {
		return err
	}

	copy(h.Reserved[:], prefix[15:17])
	copy(h.Salt[:], prefix[17:33])

	if _, err := io.ReadFull(rd, h.Verifier[:]); err != nil {
		return err
	}

	for i := 0; i < TblContentSize; i++ {
		if err := h.Index[i].Decode(rd); err != nil {
			return err
		}
	}

	return nil
}
