package zcl

import (
	"context"
	"testing"
	"time"
)

func TestMeteringDecodeDemandAndSummation(t *testing.T) {
	// ZCL ReadAttributesResponse: Multiplier=1 (0x0301), Divisor=1000 (0x0302),
	// InstantaneousDemand = -450 (exporting 450W, 24-bit signed 0xFFFE3E -> 3E FE FF),
	// SummationDelivered = 12345678 (12345.678 kWh)
	frame := []byte{
		0x18, 0x05, CmdReadAttributesResponse,
		// Multiplier = 1
		0x01, 0x03, 0x00, 0x22, 0x01, 0x00, 0x00,
		// Divisor = 1000 (0x0003E8)
		0x02, 0x03, 0x00, 0x22, 0xE8, 0x03, 0x00,
		// InstantaneousDemand = -450 (0xFFFE3E)
		0x00, 0x04, 0x00, 0x2A, 0x3E, 0xFE, 0xFF,
		// SummationDelivered = 12345678 (0x000000BC614E)
		0x00, 0x00, 0x00, 0x25, 0x4E, 0x61, 0xBC, 0x00, 0x00, 0x00,
	}

	cmd, attrs, err := ParseReadAttributesResponse(frame)
	if err != nil {
		t.Fatalf("ParseReadAttributesResponse: %v", err)
	}
	if cmd != CmdReadAttributesResponse || len(attrs) != 4 {
		t.Fatalf("cmd=0x%02x len(attrs)=%d", cmd, len(attrs))
	}

	var ms MeterState
	if !ms.ApplyMeterAttrs(attrs, time.Now()) {
		t.Fatal("ApplyMeterAttrs returned false")
	}
	if ms.DemandWatts != -450 {
		t.Fatalf("DemandWatts = %d, want -450", ms.DemandWatts)
	}
	if ms.DeliveredKWh < 12345.677 || ms.DeliveredKWh > 12345.679 {
		t.Fatalf("DeliveredKWh = %.4f, want 12345.678", ms.DeliveredKWh)
	}
	if !ms.ReadyToPublish() {
		t.Fatal("expected ReadyToPublish() == true after formatting+demand+summation")
	}
}

func TestInvalidZCLSentinelsAndReadyToPublish(t *testing.T) {
	var ms MeterState
	// Formatting only -> must NOT be ReadyToPublish (prevents 0 kWh spike on restart)
	ms.ApplyMeterAttrs([]AttrValue{
		{ID: AttrMultiplier, Status: 0, Raw: []byte{0x01, 0x00, 0x00}},
		{ID: AttrDivisor, Status: 0, Raw: []byte{0xE8, 0x03, 0x00}},
	}, time.Now())
	if ms.ReadyToPublish() {
		t.Fatal("expected ReadyToPublish() == false before demand & summation arrive")
	}

	// ZCL invalid sentinels: 0x800000 (-8388608 W), 0xFFFFFFFFFFFF summation, 0xFFFFFF divisor
	updated := ms.ApplyMeterAttrs([]AttrValue{
		{ID: AttrDivisor, Status: 0, Raw: []byte{0xFF, 0xFF, 0xFF}},
		{ID: AttrInstantDemand, Status: 0, Raw: []byte{0x00, 0x00, 0x80}},
		{ID: AttrSummationDelivered, Status: 0, Raw: []byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}},
		{ID: AttrSummationReceived, Status: 0, Raw: []byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}},
	}, time.Now())
	if updated || ms.HasDemand || ms.HasSummation || ms.DemandWatts != 0 || ms.Divisor != 1000 {
		t.Fatalf("invalid ZCL sentinels were not ignored: updated=%v state=%+v", updated, ms)
	}
}

type mockCrypto struct {
	stored bool
}

func (m *mockCrypto) GetCertificate163k1(ctx context.Context) ([48]byte, error) {
	var c [48]byte
	c[0] = 0xAA
	return c, nil
}
func (m *mockCrypto) GenerateCbkeKeys163k1(ctx context.Context) ([22]byte, error) {
	var p [22]byte
	p[0] = 0xBB
	return p, nil
}
func (m *mockCrypto) CalculateSmacs163k1(ctx context.Context, amInit bool, cert [48]byte, pub [22]byte) ([16]byte, [16]byte, error) {
	var initS, respS [16]byte
	initS[0] = 0x11
	respS[0] = 0x22
	return initS, respS, nil
}
func (m *mockCrypto) ClearTemporaryDataMaybeStoreLinkKey(ctx context.Context, store bool) error {
	m.stored = store
	return nil
}

func TestCBKEInitiatorFlow(t *testing.T) {
	mc := &mockCrypto{}
	var sent [][]byte
	h := NewCBKEHandler(mc, func(ctx context.Context, dest uint16, dstEP byte, p []byte) error {
		cp := make([]byte, len(p))
		copy(cp, p)
		sent = append(sent, cp)
		return nil
	})
	ctx := context.Background()

	// Step 1: Start initiator
	if err := h.StartInitiator(ctx, 0x0000, 1); err != nil {
		t.Fatalf("StartInitiator: %v", err)
	}
	if len(sent) != 1 || sent[0][2] != CmdKEInitiate {
		t.Fatalf("expected Initiate request, got %d frames", len(sent))
	}

	// Step 2: Meter replies with InitiateResponse (server->client 0x09)
	var meterCert [48]byte
	meterCert[0] = 0xCC
	if err := h.HandleIncoming(ctx, 0x0000, 1, buildInitiatePayload(true, 1, meterCert)); err != nil {
		t.Fatalf("InitiateResponse: %v", err)
	}
	if len(sent) != 2 || sent[1][2] != CmdKEEphemeral {
		t.Fatalf("expected EphemeralData request")
	}

	// Step 3: Meter replies with EphemeralDataResponse
	ephResp := make([]byte, 3+22)
	ephResp[0] = 0x09
	ephResp[1] = 2
	ephResp[2] = CmdKEEphemeral
	if err := h.HandleIncoming(ctx, 0x0000, 1, ephResp); err != nil {
		t.Fatalf("EphemeralResponse: %v", err)
	}
	if len(sent) != 3 || sent[2][2] != CmdKEConfirm {
		t.Fatalf("expected ConfirmKeyData request")
	}

	// Step 3b: Stray frame from wrong sender (0x1234 != 0x0000) must be rejected without clearing handshake
	strayConf := make([]byte, 3+16)
	strayConf[0] = 0x09
	strayConf[1] = 3
	strayConf[2] = CmdKEConfirm
	if err := h.HandleIncoming(ctx, 0x1234, 1, strayConf); err == nil {
		t.Fatal("expected stray sender ConfirmKeyData to be rejected")
	}

	// Step 4: Meter replies with ConfirmKeyDataResponse containing expected responder SMAC (0x22...)
	confResp := make([]byte, 3+16)
	confResp[0] = 0x09
	confResp[1] = 3
	confResp[2] = CmdKEConfirm
	confResp[3] = 0x22
	if err := h.HandleIncoming(ctx, 0x0000, 1, confResp); err != nil {
		t.Fatalf("ConfirmResponse: %v", err)
	}
	if !mc.stored {
		t.Fatal("expected link key to be stored in NCP NVM")
	}
}
