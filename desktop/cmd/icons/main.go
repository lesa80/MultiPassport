// Generate application resources from the project's client mark.
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/png"
	"os"

	"github.com/fyne-io/oksvg"
	"github.com/srwiley/rasterx"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	icon, err := oksvg.ReadIcon("../macclient/assets/client.svg")
	check(err)
	sizes := []int{16, 24, 32, 48, 64, 128, 256}
	var table, pixels bytes.Buffer
	put := func(v any) { check(binary.Write(&table, binary.LittleEndian, v)) }
	put([3]uint16{0, 1, uint16(len(sizes))})
	for _, n := range sizes {
		img := image.NewRGBA(image.Rect(0, 0, n, n))
		icon.SetTarget(0, 0, float64(n), float64(n))
		icon.Draw(rasterx.NewDasher(n, n, rasterx.NewScannerGV(n, n, img, img.Bounds())), 1)
		var data bytes.Buffer
		check(png.Encode(&data, img))
		if n == 256 {
			check(os.WriteFile("client.png", data.Bytes(), 0644))
		}
		put([4]byte{byte(n), byte(n), 0, 0})
		put([2]uint16{1, 32})
		put(uint32(data.Len()))
		put(uint32(6 + 16*len(sizes) + pixels.Len()))
		pixels.Write(data.Bytes())
	}
	table.Write(pixels.Bytes())
	check(os.WriteFile("client.ico", table.Bytes(), 0644))
	fmt.Println("Generated Windows icons")
}
