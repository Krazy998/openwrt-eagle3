package ezsp

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestAPSFrameRoundTrip(t *testing.T) {
	in := APSFrame{
		ProfileID:           0x0109,
		ClusterID:           0x0702,
		SourceEndpoint:      1,
		DestinationEndpoint: 1,
		Options:             0x0140,
		GroupID:             0x0000,
		Sequence:            0x42,
	}
	b := in.Marshal()
	if len(b) != 11 {
		t.Fatalf("Marshal len = %d, want 11", len(b))
	}
	got, err := UnmarshalAPSFrame(b)
	if err != nil {
		t.Fatalf("UnmarshalAPSFrame: %v", err)
	}
	if got != in {
		t.Fatalf("got %+v, want %+v", got, in)
	}
}

func TestParseIncomingMessage(t *testing.T) {
	aps := APSFrame{ProfileID: 0x0109, ClusterID: 0x0702, SourceEndpoint: 1, DestinationEndpoint: 1, Options: 0x0140}
	payload := []byte{0x18, 0x01, 0x01, 0x00, 0x04, 0x00, 0x2A, 0xE8, 0x03, 0x00}
	buf := make([]byte, 0, 32)
	buf = append(buf, 0x00) // UNICAST
	buf = append(buf, aps.Marshal()...)
	buf = append(buf, 255)       // LQI
	buf = append(buf, byte(200)) // RSSI (-56)
	buf = binary.LittleEndian.AppendUint16(buf, 0x0000)
	buf = append(buf, 0xFF, 0xFF, byte(len(payload)))
	buf = append(buf, payload...)

	msg, err := parseIncomingMessage(buf)
	if err != nil {
		t.Fatalf("parseIncomingMessage: %v", err)
	}
	if msg.APS.ClusterID != 0x0702 || msg.Sender != 0x0000 || msg.LastHopLQI != 255 || msg.LastHopRSSI != -56 {
		t.Fatalf("unexpected msg header: %+v", msg)
	}
	if !bytes.Equal(msg.Payload, payload) {
		t.Fatalf("payload mismatch: got %x, want %x", msg.Payload, payload)
	}
}
