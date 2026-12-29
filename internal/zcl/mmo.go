package zcl

import (
	"crypto/aes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
)

// AESMMO128 computes the Zigbee Matyas-Meyer-Oseas (MMO) 128-bit cryptographic hash
// (Zigbee Specification Annex B.6) used to derive Smart Energy Trust Center Link Keys
// from a device's factory Install Code.
func AESMMO128(data []byte) [16]byte {
	var hash [16]byte // H_0 = 0^128

	// Pad message: data || 0x80 || 0x00... || bitlen (uint16 BE for < 8192 bytes)
	bitLen := uint64(len(data)) * 8
	// Total length must be a multiple of 16 bytes, with at least 1 byte for 0x80 + 2 bytes for length
	padLen := 16 - ((len(data) + 3) % 16)
	if padLen == 16 {
		padLen = 0
	}
	msg := make([]byte, len(data)+1+padLen+2)
	copy(msg, data)
	msg[len(data)] = 0x80
	binary.BigEndian.PutUint16(msg[len(msg)-2:], uint16(bitLen))

	var enc [16]byte
	for off := 0; off < len(msg); off += 16 {
		block := msg[off : off+16]
		c, _ := aes.NewCipher(hash[:])
		c.Encrypt(enc[:], block)
		for i := 0; i < 16; i++ {
			hash[i] = enc[i] ^ block[i]
		}
	}
	return hash
}

// InstallCodeCRC16 computes the Zigbee reflected CRC-16-CCITT (poly 0x8408, init 0xFFFF, xorout 0xFFFF).
func InstallCodeCRC16(code []byte) uint16 {
	crc := uint16(0xFFFF)
	for _, b := range code {
		crc ^= uint16(b)
		for i := 0; i < 8; i++ {
			if (crc & 0x0001) != 0 {
				crc = (crc >> 1) ^ 0x8408
			} else {
				crc >>= 1
			}
		}
	}
	return ^crc
}

// ParseMfgInstallCode extracts the raw install code + 2-byte CRC from an EZSP
// EZSP_MFG_INSTALLATION_CODE token (2-byte flags LE + code + 2-byte CRC).
// Returns the raw bytes suitable for AESMMO128 and a formatted hex string.
func ParseMfgInstallCode(token []byte) ([]byte, string, error) {
	if len(token) < 10 {
		return nil, "", fmt.Errorf("short install code mfg token (%d bytes)", len(token))
	}
	flags := binary.LittleEndian.Uint16(token[0:2])
	// Flags bits 1..2 encode install code length: 0=6B, 2=8B, 4=12B, 6=16B
	codeLen := 16
	switch (flags >> 1) & 0x03 {
	case 0:
		codeLen = 6
	case 1:
		codeLen = 8
	case 2:
		codeLen = 12
	case 3:
		codeLen = 16
	}
	total := codeLen + 2 // code + 2-byte CRC
	if len(token) < 2+total {
		return nil, "", fmt.Errorf("truncated install code token (%d < %d)", len(token), 2+total)
	}
	raw := make([]byte, total)
	copy(raw, token[2:2+total])

	// Verify CRC-16
	wantCRC := binary.LittleEndian.Uint16(raw[codeLen : codeLen+2])
	gotCRC := InstallCodeCRC16(raw[:codeLen])
	if wantCRC != gotCRC {
		return nil, "", fmt.Errorf("install code CRC mismatch: token=0x%04x computed=0x%04x", wantCRC, gotCRC)
	}
	return raw, strings.ToUpper(hex.EncodeToString(raw)), nil
}

// ParseInstallCodeHex parses a user-supplied hex install code (e.g. 16 hex chars / 8 bytes
// from the EAGLE-3 sticker, or 12/24/32 hex chars without CRC, or 16/20/28/36 hex chars
// with CRC already appended). Returns raw bytes (code + 2-byte CRC) suitable for AESMMO128
// and the normalized uppercase hex string of the code itself (without CRC).
func ParseInstallCodeHex(input string) ([]byte, string, error) {
	cleaned := strings.NewReplacer(" ", "", "-", "", ":", "", "0x", "", "0X", "").Replace(strings.TrimSpace(input))
	if cleaned == "" {
		return nil, "", nil
	}
	b, err := hex.DecodeString(cleaned)
	if err != nil {
		return nil, "", fmt.Errorf("invalid hex install code: %w", err)
	}
	switch len(b) {
	case 6, 8, 12, 16:
		// Raw install code without CRC — append Zigbee CRC-16-CCITT (LE)
		crc := InstallCodeCRC16(b)
		raw := make([]byte, len(b)+2)
		copy(raw, b)
		binary.LittleEndian.PutUint16(raw[len(b):], crc)
		return raw, strings.ToUpper(hex.EncodeToString(b)), nil
	case 10, 14, 18:
		// Code + 2-byte CRC already included — verify CRC
		wantCRC := binary.LittleEndian.Uint16(b[len(b)-2:])
		gotCRC := InstallCodeCRC16(b[:len(b)-2])
		if wantCRC != gotCRC {
			return nil, "", fmt.Errorf("install code CRC mismatch: got 0x%04x, want 0x%04x", wantCRC, gotCRC)
		}
		return b, strings.ToUpper(hex.EncodeToString(b[:len(b)-2])), nil
	default:
		return nil, "", fmt.Errorf("install code must be 16 hex characters (8 bytes) — got %d hex characters", len(cleaned))
	}
}

// DeriveInstallCodeLinkKey derives the 16-byte Zigbee Smart Energy Preconfigured
// Trust Center Link Key from an install code (+ 2-byte CRC).
func DeriveInstallCodeLinkKey(installCodeWithCRC []byte) ([16]byte, error) {
	n := len(installCodeWithCRC)
	if n != 8 && n != 10 && n != 14 && n != 18 {
		return [16]byte{}, fmt.Errorf("invalid install code+CRC length %d (want 8, 10, 14, or 18)", n)
	}
	wantCRC := binary.LittleEndian.Uint16(installCodeWithCRC[n-2:])
	gotCRC := InstallCodeCRC16(installCodeWithCRC[:n-2])
	if wantCRC != gotCRC {
		return [16]byte{}, fmt.Errorf("install code CRC mismatch: got 0x%04x, want 0x%04x", wantCRC, gotCRC)
	}
	return AESMMO128(installCodeWithCRC), nil
}
