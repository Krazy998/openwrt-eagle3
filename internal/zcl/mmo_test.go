package zcl

import (
	"encoding/hex"
	"testing"
)

func TestAESMMO128OfficialZigbeeVector(t *testing.T) {
	// Official Zigbee Smart Energy / Zigbee Pro spec test vector:
	// 16-byte install code + 2-byte CRC-16 = 83FED3407A939723A5C639B26916D505C3B5
	// Expected link key = 66B6900981E1EE3CA4206B6B861C02BB
	raw, _ := hex.DecodeString("83FED3407A939723A5C639B26916D505C3B5")
	key, err := DeriveInstallCodeLinkKey(raw)
	if err != nil {
		t.Fatalf("DeriveInstallCodeLinkKey failed: %v", err)
	}
	got := hex.EncodeToString(key[:])
	want := "66b6900981e1ee3ca4206b6b861c02bb"
	if got != want {
		t.Fatalf("MMO-128 mismatch: got %s, want %s", got, want)
	}
}

func TestParseMfgInstallCode(t *testing.T) {
	// Flags = 0x0006 (16-byte install code, bitmask (6>>1)&3 == 3) + official vector
	tok, _ := hex.DecodeString("060083FED3407A939723A5C639B26916D505C3B5")
	raw, formatted, err := ParseMfgInstallCode(tok)
	if err != nil {
		t.Fatalf("ParseMfgInstallCode failed: %v", err)
	}
	if formatted != "83FED3407A939723A5C639B26916D505C3B5" || len(raw) != 18 {
		t.Fatalf("unexpected formatted=%q len=%d", formatted, len(raw))
	}
}

func TestParseInstallCodeHex16Char(t *testing.T) {
	// 16-character hex (8 bytes, standard EAGLE-3 bottom sticker format)
	raw, norm, err := ParseInstallCodeHex("0123-4567-89ab-cdef")
	if err != nil {
		t.Fatalf("ParseInstallCodeHex failed: %v", err)
	}
	if norm != "0123456789ABCDEF" || len(raw) != 10 {
		t.Fatalf("unexpected norm=%q len=%d", norm, len(raw))
	}
	if _, err := DeriveInstallCodeLinkKey(raw); err != nil {
		t.Fatalf("DeriveInstallCodeLinkKey failed on auto-CRC code: %v", err)
	}
}
