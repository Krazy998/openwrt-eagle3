package ash

import (
	"bytes"
	"testing"
)

func TestCRC16KnownVectors(t *testing.T) {
	// UG101 Section 2.3: RST frame is 0xC0 -> CRC = 0x38BC
	if got := CRC16([]byte{0xC0}); got != 0x38BC {
		t.Fatalf("CRC16(0xC0) = 0x%04X, want 0x38BC", got)
	}
	// UG101: RSTACK v2 resetCode 0x0B -> [0xC1, 0x02, 0x0B] -> CRC = 0x0A52
	if got := CRC16([]byte{0xC1, 0x02, 0x0B}); got != 0x0A52 {
		t.Fatalf("CRC16(RSTACK 02 0B) = 0x%04X, want 0x0A52", got)
	}
}

func TestRandomizeRoundTrip(t *testing.T) {
	orig := []byte{0x00, 0x00, 0x00, 0x04, 0x7E, 0x7D, 0x11, 0x13, 0x18, 0x1A}
	enc := make([]byte, len(orig))
	dec := make([]byte, len(orig))
	Randomize(enc, orig)
	if bytes.Equal(enc, orig) {
		t.Fatal("Randomize did not alter payload")
	}
	Randomize(dec, enc)
	if !bytes.Equal(dec, orig) {
		t.Fatalf("Randomize round-trip mismatch: got %x, want %x", dec, orig)
	}
}

func TestEncodeDecodeDataWithReservedBytes(t *testing.T) {
	payload := []byte{0x00, 0x00, 0x00, 0x08, FlagByte, EscByte, XonByte, XoffByte, SubByte, CanByte}
	wire := EncodeFrame(0x00, payload, false)
	if wire[len(wire)-1] != FlagByte {
		t.Fatal("missing trailing FLAG byte")
	}
	// Ensure no unescaped reserved bytes exist before trailing FLAG
	for i, b := range wire[:len(wire)-1] {
		if b == FlagByte || b == XonByte || b == XoffByte || b == SubByte || b == CanByte {
			t.Fatalf("unescaped reserved byte 0x%02X at index %d", b, i)
		}
	}
	ctrl, got, err := DecodeRawFrame(wire[:len(wire)-1])
	if err != nil {
		t.Fatalf("DecodeRawFrame failed: %v", err)
	}
	if ctrl != 0x00 {
		t.Fatalf("ctrl = 0x%02X, want 0x00", ctrl)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %x, want %x", got, payload)
	}
}

func TestEncodeRSTMatchesUG101(t *testing.T) {
	wire := EncodeFrame(ctrlRST, nil, true)
	// UG101: 1A C0 38 BC 7E
	want := []byte{0x1A, 0xC0, 0x38, 0xBC, 0x7E}
	if !bytes.Equal(wire, want) {
		t.Fatalf("RST wire = %x, want %x", wire, want)
	}
}
