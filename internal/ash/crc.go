package ash

// CRC16 computes the CCITT CRC-16 (poly 0x1021, init 0xFFFF) used by ASHv2.
func CRC16(data []byte) uint16 {
	var crc uint16 = 0xFFFF
	for _, b := range data {
		crc ^= uint16(b) << 8
		for i := 0; i < 8; i++ {
			if crc&0x8000 != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

// Randomize applies (or reverses) the ASHv2 LFSR pseudo-random sequence (seed 0x42).
func Randomize(dst, src []byte) {
	var rand byte = 0x42
	for i, b := range src {
		dst[i] = b ^ rand
		if rand&1 == 0 {
			rand >>= 1
		} else {
			rand = (rand >> 1) ^ 0xB8
		}
	}
}
