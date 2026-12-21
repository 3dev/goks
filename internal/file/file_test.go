package file

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/3dev/goks/v2/internal/crypt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHeaderConstants(t *testing.T) {
	assert.Equal(t, 33, PrefixSize)
	assert.Equal(t, 61, HeaderFixedSize)
	assert.Equal(t, 86, TocEntrySize)
	assert.Equal(t, 88125, HeaderSize)
	assert.Equal(t, 46084, V1HeaderSize)
	assert.Equal(t, int64(61), TocOffset(0))
	assert.Equal(t, int64(61+86*5), TocOffset(5))
}

func TestV2HeaderRoundTrip(t *testing.T) {
	salt, err := crypt.GenerateSalt()
	require.NoError(t, err)

	orig := FileHeader{
		Magic:     Magic,
		Version:   FormatVersion,
		KDFParams: crypt.DefaultKDFParams(),
		Reserved:  [2]byte{0x00, 0x01},
		Salt:      salt,
	}
	for i := range orig.Verifier {
		orig.Verifier[i] = byte(i + 1)
	}
	orig.Index[7] = TableOfContent{
		InUse:           1,
		KeyCipherLen:    35,
		DataLength:      123456789012,
		AllocatedLength: 234567890123,
		Location:        345678901234,
	}
	copy(orig.Index[7].EncryptedKey[:35], bytes.Repeat([]byte{0xAB}, 35))

	encoded := orig.Bytes()
	assert.Len(t, encoded, HeaderSize)
	assert.Equal(t, orig.PrefixBytes(), encoded[:PrefixSize])

	var decoded FileHeader
	err = decoded.Decode(encoded)
	require.NoError(t, err)
	assert.Equal(t, orig, decoded)

	// Ensure MetadataAAD changes with metadata fields and slot index
	aadA := decoded.Index[7].MetadataAAD(7)
	aadB := decoded.Index[7].MetadataAAD(8)
	assert.NotEqual(t, aadA, aadB)
}

func TestV2HeaderErrors(t *testing.T) {
	var h FileHeader
	err := h.Decode(make([]byte, 10))
	assert.ErrorIs(t, err, ErrInvalidHeaderSize)

	valid := FileHeader{
		Magic:     Magic,
		Version:   FormatVersion,
		KDFParams: crypt.DefaultKDFParams(),
	}
	raw := valid.Bytes()

	badMagic := append([]byte{}, raw...)
	badMagic[0] = 'X'
	err = h.Decode(badMagic)
	assert.ErrorIs(t, err, ErrInvalidMagic)

	badVer := append([]byte{}, raw...)
	binary.BigEndian.PutUint16(badVer[4:6], 99)
	err = h.Decode(badVer)
	assert.ErrorIs(t, err, ErrUnsupportedVersion)

	badKDF := append([]byte{}, raw...)
	binary.BigEndian.PutUint32(badKDF[6:10], 0)
	err = h.Decode(badKDF)
	assert.ErrorIs(t, err, crypt.ErrInvalidKDFParams)
}

func TestDecodeV1Header(t *testing.T) {
	_, err := DecodeV1Header(make([]byte, 10))
	assert.ErrorIs(t, err, ErrInvalidHeaderSize)

	raw := make([]byte, V1HeaderSize)
	copy(raw[0:4], []byte{0xDE, 0xAD, 0xBE, 0xEF})
	// Entry 2
	off := 4 + 2*V1TocEntrySize
	raw[off] = 1
	copy(raw[off+1:off+33], []byte("myKey"))
	binary.BigEndian.PutUint32(raw[off+33:off+37], 48)
	binary.BigEndian.PutUint32(raw[off+37:off+41], 64)
	binary.BigEndian.PutUint32(raw[off+41:off+45], V1HeaderSize+128)

	hdr, err := DecodeV1Header(raw)
	require.NoError(t, err)
	assert.Equal(t, [4]byte{0xDE, 0xAD, 0xBE, 0xEF}, hdr.CheckDigit)
	assert.Equal(t, byte(1), hdr.Index[2].Available)
	assert.Equal(t, []byte("myKey"), bytes.TrimRight(hdr.Index[2].Key[:], "\x00"))
	assert.Equal(t, uint32(48), hdr.Index[2].DataLength)
	assert.Equal(t, uint32(64), hdr.Index[2].AllocatedLength)
	assert.Equal(t, uint32(V1HeaderSize+128), hdr.Index[2].Location)
}
