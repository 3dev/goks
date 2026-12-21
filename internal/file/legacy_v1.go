package file

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
)

const (
	V1TblContentSize = 1024
	V1TocEntrySize   = 45
	V1HeaderSize     = 4 + (V1TocEntrySize * V1TblContentSize) // 46084
)

// V1TableOfContent represents a legacy v1 45-byte TOC entry (read-only for migration).
type V1TableOfContent struct {
	Available       byte // Inverted historical naming: 1 = active, 0 = free/deleted.
	Key             [32]byte
	DataLength      uint32
	AllocatedLength uint32
	Location        uint32
}

// V1FileHeader represents the 46,084-byte legacy v1 header (4-byte check digit
// followed by 1,024 × 45-byte TOC entries, with no magic bytes or version tag).
type V1FileHeader struct {
	CheckDigit [4]byte
	Index      [V1TblContentSize]V1TableOfContent
}

// DecodeV1Header parses an exact V1HeaderSize-byte legacy v1 header.
func DecodeV1Header(data []byte) (*V1FileHeader, error) {
	if len(data) != V1HeaderSize {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrInvalidHeaderSize, len(data), V1HeaderSize)
	}

	rd := bytes.NewReader(data)
	hdr := &V1FileHeader{}
	if _, err := io.ReadFull(rd, hdr.CheckDigit[:]); err != nil {
		return nil, err
	}

	var raw [V1TocEntrySize]byte
	for i := 0; i < V1TblContentSize; i++ {
		if _, err := io.ReadFull(rd, raw[:]); err != nil {
			return nil, err
		}
		hdr.Index[i] = V1TableOfContent{
			Available:       raw[0],
			DataLength:      binary.BigEndian.Uint32(raw[33:37]),
			AllocatedLength: binary.BigEndian.Uint32(raw[37:41]),
			Location:        binary.BigEndian.Uint32(raw[41:45]),
		}
		copy(hdr.Index[i].Key[:], raw[1:33])
	}

	return hdr, nil
}
