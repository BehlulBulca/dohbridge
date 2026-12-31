package tray

import (
	"encoding/binary"
	"testing"
)

func TestIconHasTwoImages(t *testing.T) {
	b := iconBytes()
	le := binary.LittleEndian

	if len(b) < 6 {
		t.Fatalf("icon is %d bytes, too short", len(b))
	}
	if got := le.Uint16(b[0:]); got != 0 {
		t.Errorf("reserved = %d, want 0", got)
	}
	if got := le.Uint16(b[2:]); got != 1 {
		t.Errorf("type = %d, want 1 (icon)", got)
	}
	if got := le.Uint16(b[4:]); got != uint16(len(iconSizes)) {
		t.Errorf("image count = %d, want %d", got, len(iconSizes))
	}
}

func TestIconEntriesAreConsistent(t *testing.T) {
	b := iconBytes()
	le := binary.LittleEndian

	const entriesStart = 6
	expectedOffset := entriesStart + 16*len(iconSizes)

	for i, size := range iconSizes {
		entry := entriesStart + 16*i
		if b[entry] != byte(size) || b[entry+1] != byte(size) {
			t.Errorf("entry %d dimensions = %dx%d, want %dx%d",
				i, b[entry], b[entry+1], size, size)
		}
		if got := le.Uint16(b[entry+4:]); got != 1 {
			t.Errorf("entry %d planes = %d, want 1", i, got)
		}
		if got := le.Uint16(b[entry+6:]); got != 32 {
			t.Errorf("entry %d bit count = %d, want 32", i, got)
		}

		imgSize := le.Uint32(b[entry+8:])
		offset := le.Uint32(b[entry+12:])
		if int(offset) != expectedOffset {
			t.Errorf("entry %d offset = %d, want %d", i, offset, expectedOffset)
		}
		if expectedOffset+int(imgSize) > len(b) {
			t.Errorf("entry %d runs past the buffer", i)
		}

		// BITMAPINFOHEADER at the start of the image.
		if got := le.Uint32(b[offset:]); got != 40 {
			t.Errorf("entry %d biSize = %d, want 40", i, got)
		}
		if got := int32(le.Uint32(b[offset+4:])); got != int32(size) {
			t.Errorf("entry %d biWidth = %d, want %d", i, got, size)
		}
		if got := int32(le.Uint32(b[offset+8:])); got != int32(size*2) {
			t.Errorf("entry %d biHeight = %d, want %d", i, got, size*2)
		}

		expectedOffset += int(imgSize)
	}

	if expectedOffset != len(b) {
		t.Errorf("images end at %d, buffer is %d bytes", expectedOffset, len(b))
	}
}

func TestIconIsNotASolidSquare(t *testing.T) {
	// The comment claimed a flat tile before; the corners must now be
	// transparent so the icon reads as a globe.
	b := iconBytes()
	le := binary.LittleEndian

	imgSize := int(le.Uint32(b[14:]))
	offset := int(le.Uint32(b[18:]))
	if imgSize == 0 || offset <= 0 {
		t.Fatal("first image missing")
	}

	// First image is 16x16; its pixel data starts after the 40-byte header.
	size := iconSizes[0]
	px := offset + 40
	corner := b[px+3] // alpha of the top-left pixel
	if corner != 0 {
		t.Errorf("top-left alpha = %d, want 0 (transparent)", corner)
	}

	// The center pixel must be opaque.
	center := px + ((size*size/2)+size/2)*4
	if b[center+3] == 0 {
		t.Error("center pixel is transparent")
	}
}
