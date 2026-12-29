package zcl

import (
	"encoding/binary"
	"fmt"
	"time"
)

const (
	ProfileSmartEnergy uint16 = 0x0109

	ClusterBasic            uint16 = 0x0000
	ClusterTime             uint16 = 0x000A
	ClusterPrice            uint16 = 0x0700
	ClusterSimpleMetering   uint16 = 0x0702
	ClusterKeyEstablishment uint16 = 0x0800

	CmdReadAttributes         byte = 0x00
	CmdReadAttributesResponse byte = 0x01
	CmdReportAttributes       byte = 0x0A
	CmdDefaultResponse        byte = 0x0B

	AttrSummationDelivered uint16 = 0x0000
	AttrSummationReceived  uint16 = 0x0001
	AttrUnitOfMeasure      uint16 = 0x0300
	AttrMultiplier         uint16 = 0x0301
	AttrDivisor            uint16 = 0x0302
	AttrSummationFormat    uint16 = 0x0303
	AttrDemandFormat       uint16 = 0x0304
	AttrInstantDemand      uint16 = 0x0400
)

// MeterState holds the latest decoded Simple Metering (0x0702) values.
type MeterState struct {
	Multiplier            uint32    `json:"multiplier"`
	Divisor               uint32    `json:"divisor"`
	UnitOfMeasure         byte      `json:"unit_of_measure"`
	RawDemand             int32     `json:"raw_demand"`
	RawSummationDelivered uint64    `json:"raw_summation_delivered"`
	RawSummationReceived  uint64    `json:"raw_summation_received"`
	DemandWatts           int64     `json:"demand_watts"`
	DeliveredKWh          float64   `json:"delivered_kwh"`
	ReceivedKWh           float64   `json:"received_kwh"`
	HasDemand             bool      `json:"has_demand"`
	HasSummation          bool      `json:"has_summation"`
	HasDelivered          bool      `json:"has_delivered"`
	HasReceived           bool      `json:"has_received"`
	HasFormatting         bool      `json:"has_formatting"`
	LastLQI               byte      `json:"lqi"`
	LastRSSI              int8      `json:"rssi"`
	LastUpdate            time.Time `json:"last_update"`
}

// BuildReadAttributes creates a profile-wide ZCL Read Attributes frame.
func BuildReadAttributes(seq byte, attrIDs ...uint16) []byte {
	b := make([]byte, 3+2*len(attrIDs))
	b[0] = 0x00 // profile-wide, client->server
	b[1] = seq
	b[2] = CmdReadAttributes
	for i, id := range attrIDs {
		binary.LittleEndian.PutUint16(b[3+2*i:5+2*i], id)
	}
	return b
}

// AttrValue represents a single decoded ZCL attribute from a Read/Report response.
type AttrValue struct {
	ID       uint16
	Status   byte
	DataType byte
	Raw      []byte
}

// ParseReadAttributesResponse decodes a ZCL Read Attributes Response (cmd 0x01)
// or Report Attributes (cmd 0x0A) frame.
func ParseReadAttributesResponse(zclFrame []byte) (cmd byte, attrs []AttrValue, err error) {
	if len(zclFrame) < 3 {
		return 0, nil, fmt.Errorf("short ZCL frame (%d bytes)", len(zclFrame))
	}
	fc := zclFrame[0]
	idx := 1
	if fc&0x04 != 0 { // manufacturer specific
		idx += 2
	}
	if len(zclFrame) < idx+2 {
		return 0, nil, fmt.Errorf("truncated ZCL header")
	}
	_ = zclFrame[idx] // seq
	cmd = zclFrame[idx+1]
	idx += 2

	if cmd != CmdReadAttributesResponse && cmd != CmdReportAttributes {
		return cmd, nil, nil
	}

	for idx+2 <= len(zclFrame) {
		id := binary.LittleEndian.Uint16(zclFrame[idx : idx+2])
		idx += 2

		var status byte
		if cmd == CmdReadAttributesResponse {
			if idx >= len(zclFrame) {
				break
			}
			status = zclFrame[idx]
			idx++
			if status != 0x00 {
				attrs = append(attrs, AttrValue{ID: id, Status: status})
				continue
			}
		}

		if idx >= len(zclFrame) {
			break
		}
		dt := zclFrame[idx]
		idx++

		vlen, ok := zclTypeSize(dt, zclFrame[idx:])
		if !ok || idx+vlen > len(zclFrame) {
			return cmd, attrs, fmt.Errorf("unsupported/truncated ZCL type 0x%02x for attr 0x%04x", dt, id)
		}
		raw := make([]byte, vlen)
		copy(raw, zclFrame[idx:idx+vlen])
		idx += vlen
		attrs = append(attrs, AttrValue{ID: id, Status: status, DataType: dt, Raw: raw})
	}
	return cmd, attrs, nil
}

func zclTypeSize(dt byte, rem []byte) (int, bool) {
	switch dt {
	case 0x08, 0x10, 0x18, 0x20, 0x28, 0x30: // 1-byte types
		return 1, true
	case 0x09, 0x19, 0x21, 0x29, 0x31: // 2-byte types
		return 2, true
	case 0x0A, 0x1A, 0x22, 0x2A: // 3-byte types (uint24, int24)
		return 3, true
	case 0x0B, 0x1B, 0x23, 0x2B, 0xE2: // 4-byte types (uint32, int32, UTCTime)
		return 4, true
	case 0x25, 0x2D: // 6-byte types (uint48, int48)
		return 6, true
	case 0x27, 0x2F, 0xF0: // 8-byte types (uint64, EUI64)
		return 8, true
	case 0x41, 0x42: // octet/char string (1-byte length prefix)
		if len(rem) < 1 {
			return 0, false
		}
		return 1 + int(rem[0]), true
	default:
		return 0, false
	}
}

// ApplyMeterAttrs updates MeterState with decoded Simple Metering (0x0702) attributes.
func (m *MeterState) ApplyMeterAttrs(attrs []AttrValue, now time.Time) bool {
	updated := false
	for _, a := range attrs {
		if a.Status != 0x00 {
			continue
		}
		switch a.ID {
		case AttrMultiplier:
			if len(a.Raw) == 3 {
				v := uint32(a.Raw[0]) | uint32(a.Raw[1])<<8 | uint32(a.Raw[2])<<16
				if v == 0xFFFFFF { // ZCL uint24 invalid/unknown sentinel
					continue
				}
				m.Multiplier = v
				if m.Multiplier == 0 {
					m.Multiplier = 1
				}
				m.HasFormatting = true
				updated = true
			}
		case AttrDivisor:
			if len(a.Raw) == 3 {
				v := uint32(a.Raw[0]) | uint32(a.Raw[1])<<8 | uint32(a.Raw[2])<<16
				if v == 0xFFFFFF { // ZCL uint24 invalid/unknown sentinel
					continue
				}
				m.Divisor = v
				if m.Divisor == 0 {
					m.Divisor = 1
				}
				m.HasFormatting = true
				updated = true
			}
		case AttrUnitOfMeasure:
			if len(a.Raw) == 1 {
				m.UnitOfMeasure = a.Raw[0]
				updated = true
			}
		case AttrInstantDemand:
			if len(a.Raw) == 3 {
				v := int32(uint32(a.Raw[0]) | uint32(a.Raw[1])<<8 | uint32(a.Raw[2])<<16)
				if v&0x00800000 != 0 { // sign-extend 24-bit signed int
					v |= ^0x00FFFFFF
				}
				if v == -8388608 { // 0x800000: ZCL int24 invalid/no-reading sentinel
					continue
				}
				m.RawDemand = v
				m.HasDemand = true
				updated = true
			}
		case AttrSummationDelivered:
			if len(a.Raw) == 6 {
				v := readUint48LE(a.Raw)
				if v == 0xFFFFFFFFFFFF { // ZCL uint48 invalid/unknown sentinel
					continue
				}
				m.RawSummationDelivered = v
				m.HasDelivered = true
				m.HasSummation = true
				updated = true
			}
		case AttrSummationReceived:
			if len(a.Raw) == 6 {
				v := readUint48LE(a.Raw)
				if v == 0xFFFFFFFFFFFF { // ZCL uint48 invalid/unknown sentinel
					continue
				}
				m.RawSummationReceived = v
				m.HasReceived = true
				m.HasSummation = true
				updated = true
			}
		}
	}

	if updated {
		m.recomputeScaled()
		m.LastUpdate = now
	}
	return updated
}

// ReadyToPublish returns true only once formatting, demand, and delivered summation
// have all been received from the meter, preventing false 0 kWh readings after restart.
func (m *MeterState) ReadyToPublish() bool {
	return m.HasFormatting && m.HasDemand && m.HasDelivered
}

func (m *MeterState) recomputeScaled() {
	mult := int64(m.Multiplier)
	div := int64(m.Divisor)
	if mult <= 0 {
		mult = 1
	}
	if div <= 0 {
		div = 1000 // Smart Energy default fallback if formatting not yet read
	}
	if m.HasDemand {
		// UnitOfMeasure 0x00 = kW -> multiply by 1000 for Watts
		m.DemandWatts = (int64(m.RawDemand) * mult * 1000) / div
	}
	if m.HasDelivered {
		m.DeliveredKWh = float64(m.RawSummationDelivered) * float64(mult) / float64(div)
	}
	if m.HasReceived {
		m.ReceivedKWh = float64(m.RawSummationReceived) * float64(mult) / float64(div)
	}
}

func readUint48LE(b []byte) uint64 {
	return uint64(b[0]) |
		uint64(b[1])<<8 |
		uint64(b[2])<<16 |
		uint64(b[3])<<24 |
		uint64(b[4])<<32 |
		uint64(b[5])<<40
}
