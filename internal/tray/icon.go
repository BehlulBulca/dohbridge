package tray

import (
	"bytes"
	"encoding/binary"
	"math"
)

// iconSizes are emitted into one multi-resolution ICO so Windows can pick the
// right one for the tray and for high-DPI scaling.
var iconSizes = []int{16, 32}

// IconBytes returns the tray icon as ICO data. It is exported so the build can
// embed the same image in the executable resource.
func IconBytes() []byte {
	return iconBytes()
}

// iconBytes builds an ICO in memory: a blue globe with white meridians. The
// binary therefore ships without an asset file.
func iconBytes() []byte {
	images := make([][]byte, len(iconSizes))
	for i, size := range iconSizes {
		images[i] = dib(size)
	}

	var b bytes.Buffer
	le := binary.LittleEndian

	// ICONDIR
	_ = binary.Write(&b, le, uint16(0))           // reserved
	_ = binary.Write(&b, le, uint16(1))           // type: icon
	_ = binary.Write(&b, le, uint16(len(images))) // number of images

	// ICONDIRENTRY, one per image
	offset := 6 + 16*len(images)
	for i, size := range iconSizes {
		img := images[i]
		b.WriteByte(byte(size))                    // width
		b.WriteByte(byte(size))                    // height
		b.WriteByte(0)                             // palette size
		b.WriteByte(0)                             // reserved
		_ = binary.Write(&b, le, uint16(1))        // color planes
		_ = binary.Write(&b, le, uint16(32))       // bits per pixel
		_ = binary.Write(&b, le, uint32(len(img))) // bytes in resource
		_ = binary.Write(&b, le, uint32(offset))   // offset to image
		offset += len(img)
	}

	for _, img := range images {
		b.Write(img)
	}
	return b.Bytes()
}

// dib renders one size: BITMAPINFOHEADER + bottom-up BGRA pixels + AND mask.
func dib(size int) []byte {
	const headerSize = 40

	var b bytes.Buffer
	le := binary.LittleEndian

	_ = binary.Write(&b, le, uint32(headerSize))
	_ = binary.Write(&b, le, int32(size))
	_ = binary.Write(&b, le, int32(size*2)) // XOR pixels + AND mask
	_ = binary.Write(&b, le, uint16(1))     // planes
	_ = binary.Write(&b, le, uint16(32))    // bits per pixel
	_ = binary.Write(&b, le, uint32(0))     // BI_RGB
	_ = binary.Write(&b, le, uint32(size*size*4))
	for i := 0; i < 4; i++ {
		_ = binary.Write(&b, le, int32(0))
	}

	center := float64(size-1) / 2
	radius := float64(size)/2 - 1

	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			dx := float64(x) - center
			dy := float64(y) - center
			distance := math.Hypot(dx, dy)

			if distance > radius+0.5 {
				// Transparent outside the globe.
				b.Write([]byte{0, 0, 0, 0})
				continue
			}

			alpha := 1.0
			if distance > radius-0.5 {
				alpha = math.Max(0, radius+0.5-distance)
			}

			white := false
			if math.Abs(dy) < 0.7 || math.Abs(dx) < 0.7 {
				white = true // equator and prime meridian
			}
			if distance > 0 {
				meridian := 0.55 * radius * math.Sqrt(math.Max(0, 1-(dy/radius)*(dy/radius)))
				if math.Abs(math.Abs(dx)-meridian) < 0.7 {
					white = true
				}
			}
			if distance > radius-1.2 {
				white = true // rim
			}

			r, g, bl := uint8(0x1E), uint8(0x88), uint8(0xE5)
			if white {
				r, g, bl = 0xFF, 0xFF, 0xFF
			}
			b.Write([]byte{bl, g, r, uint8(alpha * 255)})
		}
	}

	// AND mask: all opaque; the alpha channel supplies the shape.
	b.Write(make([]byte, size*size/8))
	return b.Bytes()
}
