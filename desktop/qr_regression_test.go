package main

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
)

// A synthetic invitation whose alignment patterns confuse the perspective
// detector even with a clean, square QR image and intact quiet zone.
func TestAlignedQRWithoutPerspective(t *testing.T) {
	// This fixed input exercises the straight-on decoder without storing a pairing code.
	pin := sha256.Sum256([]byte("QR test 28"))
	enc := base64.RawURLEncoding.EncodeToString
	code := "MP2." + enc([]byte("192.0.2.100:18784")) + "." + enc(pin[:]) + "." + enc(make([]byte, 24))
	qr, err := qrcode.NewQRCodeWriter().Encode(code, gozxing.BarcodeFormat_QR_CODE, 480, 480, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := decodeFrame(qr); err != nil || got != code {
		t.Fatal("valid invitation was rejected", err)
	}
}
