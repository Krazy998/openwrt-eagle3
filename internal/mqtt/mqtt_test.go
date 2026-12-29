package mqtt

import (
	"bufio"
	"bytes"
	"testing"
)

func TestConnectPublishSubscribeRoundTrip(t *testing.T) {
	connPkt := EncodeConnect("eagle3", "user", "pass", "eagle3/status", "offline", 60)
	pType, _, _, err := ReadPacket(bufio.NewReader(bytes.NewReader(connPkt)))
	if err != nil || pType != 0x10 {
		t.Fatalf("CONNECT parse failed: type=0x%02x err=%v", pType, err)
	}

	pubPkt := EncodePublish("eagle3/meter", []byte(`{"demand_watts":512}`), true)
	pType, flags, body, err := ReadPacket(bufio.NewReader(bytes.NewReader(pubPkt)))
	if err != nil || pType != 0x30 || flags&0x01 == 0 {
		t.Fatalf("PUBLISH parse failed: type=0x%02x flags=0x%02x err=%v", pType, flags, err)
	}
	topic, msg, _, ok := DecodePublish(flags, body)
	if !ok || topic != "eagle3/meter" || string(msg) != `{"demand_watts":512}` {
		t.Fatalf("DecodePublish got topic=%q msg=%q ok=%v", topic, string(msg), ok)
	}

	subPkt := EncodeSubscribe(1, "eagle3/cmd/#")
	pType, _, _, err = ReadPacket(bufio.NewReader(bytes.NewReader(subPkt)))
	if err != nil || pType != 0x80 {
		t.Fatalf("SUBSCRIBE parse failed: type=0x%02x err=%v", pType, err)
	}
}
