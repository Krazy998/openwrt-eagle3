package zcl

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"sync"
)

const (
	CBKESuite163k1 uint16 = 0x0001

	CmdKEInitiate  byte = 0x00
	CmdKEEphemeral byte = 0x01
	CmdKEConfirm   byte = 0x02
	CmdKETerminate byte = 0x03
)

// CBKECrypto abstracts the Ember NCP's Certicom 163k1 ECC operations for unit testing & production.
type CBKECrypto interface {
	GetCertificate163k1(ctx context.Context) ([48]byte, error)
	GenerateCbkeKeys163k1(ctx context.Context) ([22]byte, error)
	CalculateSmacs163k1(ctx context.Context, amInitiator bool, partnerCert [48]byte, partnerPub [22]byte) ([16]byte, [16]byte, error)
	ClearTemporaryDataMaybeStoreLinkKey(ctx context.Context, store bool) error
}

// CBKESender sends a ZCL Cluster 0x0800 payload to the meter/Trust Center.
type CBKESender func(ctx context.Context, dest uint16, dstEP byte, zclPayload []byte) error

// CBKEHandler implements the 4-step Zigbee Smart Energy Cluster 0x0800 (CBKE 163k1)
// state machine for both responder (meter-initiated re-key) and initiator flows.
type CBKEHandler struct {
	crypto CBKECrypto
	send   CBKESender

	mu           sync.Mutex
	active       bool
	amInitiator  bool
	partnerNode  uint16
	partnerEP    byte
	partnerCert  [48]byte
	localPubKey  [22]byte
	expectedSMAC [16]byte
	ourSMAC      [16]byte
	seq          byte
}

func NewCBKEHandler(crypto CBKECrypto, send CBKESender) *CBKEHandler {
	return &CBKEHandler{crypto: crypto, send: send}
}

// HandleIncoming processes an incoming ZCL Cluster 0x0800 frame from the meter/Trust Center.
func (h *CBKEHandler) HandleIncoming(ctx context.Context, sender uint16, srcEP byte, zclFrame []byte) error {
	if len(zclFrame) < 3 {
		return errors.New("cbke: short ZCL frame")
	}
	fc := zclFrame[0]
	seq := zclFrame[1]
	cmd := zclFrame[2]
	body := zclFrame[3:]
	fromServer := (fc & 0x08) != 0

	switch cmd {
	case CmdKEInitiate:
		if len(body) < 52 {
			return fmt.Errorf("cbke: short InitiateKeyEstablishment (%d bytes)", len(body))
		}
		suite := binary.LittleEndian.Uint16(body[0:2])
		if suite != CBKESuite163k1 {
			log.Printf("cbke: unsupported suite 0x%04x from 0x%04x", suite, sender)
			return h.sendTerminate(ctx, sender, srcEP, !fromServer, seq, 0x06 /* BAD_KEY_ESTABLISHMENT_SUITE */)
		}
		var partnerCert [48]byte
		copy(partnerCert[:], body[4:52])

		if !fromServer {
			// Meter initiated CBKE towards us (we are responder)
			return h.onResponderInitiate(ctx, sender, srcEP, seq, partnerCert)
		}
		// Meter responded to our InitiateKeyEstablishmentRequest (we are initiator)
		return h.onInitiatorInitiateResp(ctx, sender, srcEP, seq, partnerCert)

	case CmdKEEphemeral:
		if len(body) < 22 {
			return fmt.Errorf("cbke: short EphemeralData (%d bytes)", len(body))
		}
		var partnerPub [22]byte
		copy(partnerPub[:], body[:22])
		return h.onEphemeralData(ctx, sender, srcEP, !fromServer, seq, partnerPub)

	case CmdKEConfirm:
		if len(body) < 16 {
			return fmt.Errorf("cbke: short ConfirmKeyData (%d bytes)", len(body))
		}
		var partnerSmac [16]byte
		copy(partnerSmac[:], body[:16])
		return h.onConfirmKeyData(ctx, sender, srcEP, !fromServer, seq, partnerSmac)

	case CmdKETerminate:
		h.mu.Lock()
		h.active = false
		h.mu.Unlock()
		_ = h.crypto.ClearTemporaryDataMaybeStoreLinkKey(ctx, false)
		if len(body) >= 4 {
			log.Printf("cbke: received TerminateKeyEstablishment status=0x%02x wait=%ds suite=0x%04x",
				body[0], body[1], binary.LittleEndian.Uint16(body[2:4]))
		}
		return nil
	}
	return nil
}

// StartInitiator begins a client-initiated CBKE 163k1 handshake with the meter (0x0000 EP 1).
func (h *CBKEHandler) StartInitiator(ctx context.Context, dest uint16, dstEP byte) error {
	cert, err := h.crypto.GetCertificate163k1(ctx)
	if err != nil {
		return fmt.Errorf("cbke get local cert: %w", err)
	}
	pub, err := h.crypto.GenerateCbkeKeys163k1(ctx)
	if err != nil {
		return fmt.Errorf("cbke generate keys: %w", err)
	}

	h.mu.Lock()
	h.active = true
	h.amInitiator = true
	h.partnerNode = dest
	h.partnerEP = dstEP
	h.localPubKey = pub
	h.seq++
	seq := h.seq
	h.mu.Unlock()

	payload := buildInitiatePayload(false, seq, cert)
	log.Printf("cbke: starting 163k1 key establishment with 0x%04x ep %d", dest, dstEP)
	return h.send(ctx, dest, dstEP, payload)
}

func (h *CBKEHandler) onResponderInitiate(ctx context.Context, sender uint16, srcEP, seq byte, partnerCert [48]byte) error {
	cert, err := h.crypto.GetCertificate163k1(ctx)
	if err != nil {
		return fmt.Errorf("cbke responder get cert: %w", err)
	}
	pub, err := h.crypto.GenerateCbkeKeys163k1(ctx)
	if err != nil {
		return fmt.Errorf("cbke responder gen keys: %w", err)
	}

	h.mu.Lock()
	h.active = true
	h.amInitiator = false
	h.partnerNode = sender
	h.partnerEP = srcEP
	h.partnerCert = partnerCert
	h.localPubKey = pub
	h.mu.Unlock()

	log.Printf("cbke: responding to meter-initiated 163k1 handshake from 0x%04x", sender)
	return h.send(ctx, sender, srcEP, buildInitiatePayload(true, seq, cert))
}

func (h *CBKEHandler) onInitiatorInitiateResp(ctx context.Context, sender uint16, srcEP, seq byte, partnerCert [48]byte) error {
	h.mu.Lock()
	if !h.active || !h.amInitiator || sender != h.partnerNode {
		h.mu.Unlock()
		return errors.New("cbke: unexpected InitiateResponse")
	}
	h.partnerCert = partnerCert
	localPub := h.localPubKey
	h.seq++
	nextSeq := h.seq
	h.mu.Unlock()

	payload := make([]byte, 3+22)
	payload[0] = 0x01 // cluster-specific, client->server
	payload[1] = nextSeq
	payload[2] = CmdKEEphemeral
	copy(payload[3:], localPub[:])
	return h.send(ctx, sender, srcEP, payload)
}

func (h *CBKEHandler) onEphemeralData(ctx context.Context, sender uint16, srcEP byte, asServer bool, seq byte, partnerPub [22]byte) error {
	h.mu.Lock()
	if !h.active || sender != h.partnerNode {
		h.mu.Unlock()
		return errors.New("cbke: EphemeralData without matching active handshake")
	}
	amInit := h.amInitiator
	partnerCert := h.partnerCert
	localPub := h.localPubKey
	h.mu.Unlock()

	initSmac, respSmac, err := h.crypto.CalculateSmacs163k1(ctx, amInit, partnerCert, partnerPub)
	if err != nil {
		_ = h.crypto.ClearTemporaryDataMaybeStoreLinkKey(ctx, false)
		return fmt.Errorf("cbke calculateSmacs: %w", err)
	}

	h.mu.Lock()
	if amInit {
		h.ourSMAC = initSmac
		h.expectedSMAC = respSmac
	} else {
		h.ourSMAC = respSmac
		h.expectedSMAC = initSmac
	}
	h.seq++
	nextSeq := h.seq
	h.mu.Unlock()

	if amInit {
		// Send ConfirmKeyDataRequest with our initiator SMAC
		payload := make([]byte, 3+16)
		payload[0] = 0x01
		payload[1] = nextSeq
		payload[2] = CmdKEConfirm
		copy(payload[3:], initSmac[:])
		return h.send(ctx, sender, srcEP, payload)
	}

	// Responder: send EphemeralDataResponse with our ephemeral public key
	payload := make([]byte, 3+22)
	payload[0] = 0x09 // cluster-specific, server->client
	payload[1] = seq
	payload[2] = CmdKEEphemeral
	copy(payload[3:], localPub[:])
	return h.send(ctx, sender, srcEP, payload)
}

func (h *CBKEHandler) onConfirmKeyData(ctx context.Context, sender uint16, srcEP byte, asServer bool, seq byte, partnerSmac [16]byte) error {
	h.mu.Lock()
	if !h.active || sender != h.partnerNode {
		h.mu.Unlock()
		return errors.New("cbke: ConfirmKeyData without matching active handshake")
	}
	amInit := h.amInitiator
	expected := h.expectedSMAC
	ourSmac := h.ourSMAC
	h.active = false
	h.mu.Unlock()

	if subtle.ConstantTimeCompare(partnerSmac[:], expected[:]) != 1 {
		_ = h.crypto.ClearTemporaryDataMaybeStoreLinkKey(ctx, false)
		log.Printf("cbke: SMAC mismatch from 0x%04x — discarding temporary key", sender)
		_ = h.sendTerminate(ctx, sender, srcEP, asServer, seq, 0x04 /* BAD_KEY_CONFIRM */)
		return errors.New("cbke: partner SMAC verification failed")
	}

	if err := h.crypto.ClearTemporaryDataMaybeStoreLinkKey(ctx, true); err != nil {
		return fmt.Errorf("cbke store link key: %w", err)
	}
	log.Printf("cbke: 163k1 link key verified and stored in NCP NVM!")

	if !amInit {
		// Responder sends ConfirmKeyDataResponse with our responder SMAC
		payload := make([]byte, 3+16)
		payload[0] = 0x09
		payload[1] = seq
		payload[2] = CmdKEConfirm
		copy(payload[3:], ourSmac[:])
		return h.send(ctx, sender, srcEP, payload)
	}
	return nil
}

func (h *CBKEHandler) sendTerminate(ctx context.Context, dest uint16, dstEP byte, asServer bool, seq, status byte) error {
	fc := byte(0x01)
	if asServer {
		fc = 0x09
	}
	p := []byte{fc, seq, CmdKETerminate, status, 0x0A, byte(CBKESuite163k1), byte(CBKESuite163k1 >> 8)}
	return h.send(ctx, dest, dstEP, p)
}

func buildInitiatePayload(asServer bool, seq byte, cert [48]byte) []byte {
	fc := byte(0x01)
	if asServer {
		fc = 0x09
	}
	p := make([]byte, 3+4+48)
	p[0] = fc
	p[1] = seq
	p[2] = CmdKEInitiate
	binary.LittleEndian.PutUint16(p[3:5], CBKESuite163k1)
	p[5] = 0x0B // EphemeralDataGenerateTime (11s)
	p[6] = 0x0E // ConfirmKeyGenerateTime (14s)
	copy(p[7:55], cert[:])
	return p
}
