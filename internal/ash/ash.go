package ash

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

const (
	FlagByte byte = 0x7E
	EscByte  byte = 0x7D
	XonByte  byte = 0x11
	XoffByte byte = 0x13
	SubByte  byte = 0x18
	CanByte  byte = 0x1A

	ctrlRST    byte = 0xC0
	ctrlRSTACK byte = 0xC1
	ctrlERROR  byte = 0xC2
	ctrlACK    byte = 0x80
	ctrlNAK    byte = 0xA0
)

func needsEscape(b byte) bool {
	return b == FlagByte || b == EscByte || b == XonByte || b == XoffByte || b == SubByte || b == CanByte
}

// EncodeFrame builds a stuffed ASHv2 wire frame (including CRC-16 and trailing FLAG).
// For DATA frames (ctrl & 0x80 == 0), payload is automatically LFSR-randomized.
func EncodeFrame(ctrl byte, payload []byte, prependCancel bool) []byte {
	raw := make([]byte, 1+len(payload)+2)
	raw[0] = ctrl
	if ctrl&0x80 == 0 && len(payload) > 0 {
		Randomize(raw[1:1+len(payload)], payload)
	} else if len(payload) > 0 {
		copy(raw[1:1+len(payload)], payload)
	}
	crc := CRC16(raw[:1+len(payload)])
	raw[1+len(payload)] = byte(crc >> 8)
	raw[2+len(payload)] = byte(crc & 0xFF)

	out := make([]byte, 0, len(raw)*2+2)
	if prependCancel {
		out = append(out, CanByte)
	}
	for _, b := range raw {
		if needsEscape(b) {
			out = append(out, EscByte, b^0x20)
		} else {
			out = append(out, b)
		}
	}
	out = append(out, FlagByte)
	return out
}

// DecodeRawFrame unstuffs and CRC-verifies an ASHv2 frame (without trailing FLAG).
// For DATA frames, the returned payload is de-randomized.
func DecodeRawFrame(stuffed []byte) (ctrl byte, payload []byte, err error) {
	raw := make([]byte, 0, len(stuffed))
	escaped := false
	for _, b := range stuffed {
		if b == XonByte || b == XoffByte {
			continue
		}
		if b == SubByte {
			return 0, nil, errors.New("ash: substitute byte in frame")
		}
		if escaped {
			raw = append(raw, b^0x20)
			escaped = false
			continue
		}
		if b == EscByte {
			escaped = true
			continue
		}
		raw = append(raw, b)
	}
	if escaped {
		return 0, nil, errors.New("ash: trailing escape byte")
	}
	if len(raw) < 3 {
		return 0, nil, fmt.Errorf("ash: short frame (%d bytes)", len(raw))
	}
	wantCRC := uint16(raw[len(raw)-2])<<8 | uint16(raw[len(raw)-1])
	gotCRC := CRC16(raw[:len(raw)-2])
	if wantCRC != gotCRC {
		return 0, nil, fmt.Errorf("ash: bad crc (got 0x%04x, want 0x%04x)", gotCRC, wantCRC)
	}
	ctrl = raw[0]
	body := raw[1 : len(raw)-2]
	if ctrl&0x80 == 0 && len(body) > 0 {
		out := make([]byte, len(body))
		Randomize(out, body)
		return ctrl, out, nil
	}
	out := make([]byte, len(body))
	copy(out, body)
	return ctrl, out, nil
}

// Transport manages an ASHv2 serial connection to a Silicon Labs Ember NCP.
type Transport struct {
	rw io.ReadWriteCloser

	ioMu    sync.Mutex // serializes all raw wire writes (DATA, ACK, NAK, RST)
	writeMu sync.Mutex // serializes in-flight DATA transactions
	frmNum  byte
	ackNum  atomic.Uint32 // next expected RX frame number (0..7)

	rstackCh chan [2]byte
	ackCh    chan byte
	nakCh    chan byte
	rxCh     chan []byte
	errCh    chan error

	closeOnce sync.Once
	done      chan struct{}
}

// NewTransport wraps an io.ReadWriteCloser with ASHv2 framing and starts the RX loop.
func NewTransport(rw io.ReadWriteCloser) *Transport {
	t := &Transport{
		rw:       rw,
		rstackCh: make(chan [2]byte, 4),
		ackCh:    make(chan byte, 16),
		nakCh:    make(chan byte, 16),
		rxCh:     make(chan []byte, 64),
		errCh:    make(chan error, 4),
		done:     make(chan struct{}),
	}
	go t.readLoop()
	return t
}

// Close closes the underlying transport and stops the reader goroutine.
func (t *Transport) Close() error {
	var err error
	t.closeOnce.Do(func() {
		close(t.done)
		err = t.rw.Close()
	})
	return err
}

// Incoming returns a channel delivering de-randomized EZSP DATA payloads.
func (t *Transport) Incoming() <-chan []byte {
	return t.rxCh
}

func (t *Transport) writeWire(b []byte) error {
	t.ioMu.Lock()
	defer t.ioMu.Unlock()
	_, err := t.rw.Write(b)
	return err
}

// Reset sends an ASHv2 RST frame and waits for RSTACK.
func (t *Transport) Reset(ctx context.Context) (version byte, resetCode byte, err error) {
	t.writeMu.Lock()
	t.frmNum = 0
	t.ackNum.Store(0)
	// Drain stale RSTACK/ACK/NAK notifications
	for len(t.rstackCh) > 0 {
		<-t.rstackCh
	}
	for len(t.ackCh) > 0 {
		<-t.ackCh
	}
	for len(t.nakCh) > 0 {
		<-t.nakCh
	}
	frame := EncodeFrame(ctrlRST, nil, true)
	err = t.writeWire(frame)
	t.writeMu.Unlock()
	if err != nil {
		return 0, 0, fmt.Errorf("ash write RST: %w", err)
	}

	select {
	case rs := <-t.rstackCh:
		return rs[0], rs[1], nil
	case err := <-t.errCh:
		return 0, 0, err
	case <-ctx.Done():
		return 0, 0, fmt.Errorf("ash waiting for RSTACK: %w", ctx.Err())
	}
}

// SendData transmits an EZSP frame inside an ASHv2 DATA frame and waits for ACK (with retries).
func (t *Transport) SendData(ctx context.Context, ezspFrame []byte) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()

	frm := t.frmNum & 0x07
	expectAck := (frm + 1) & 0x07

	// Drain any stale ACK/NAK before starting this DATA transaction
	for len(t.ackCh) > 0 {
		<-t.ackCh
	}
	for len(t.nakCh) > 0 {
		<-t.nakCh
	}

	for attempt := 0; attempt < 4; attempt++ {
		reTx := byte(0)
		if attempt > 0 {
			reTx = 1
		}
		ctrl := (frm << 4) | (reTx << 3) | byte(t.ackNum.Load()&0x07)
		wire := EncodeFrame(ctrl, ezspFrame, false)
		if err := t.writeWire(wire); err != nil {
			return fmt.Errorf("ash write DATA: %w", err)
		}

		timer := time.NewTimer(1600 * time.Millisecond)
		for {
			select {
			case ack := <-t.ackCh:
				if ack == expectAck {
					timer.Stop()
					t.frmNum = expectAck
					return nil
				}
			case <-t.nakCh:
				timer.Stop()
				goto retry
			case err := <-t.errCh:
				timer.Stop()
				return err
			case <-timer.C:
				goto retry
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			}
		}
	retry:
	}
	return errors.New("ash: DATA frame not acknowledged after retries")
}

func (t *Transport) sendAck(ackNum byte) {
	wire := EncodeFrame(ctrlACK|(ackNum&0x07), nil, false)
	_ = t.writeWire(wire)
}

func (t *Transport) sendNak(ackNum byte) {
	wire := EncodeFrame(ctrlNAK|(ackNum&0x07), nil, false)
	_ = t.writeWire(wire)
}

func (t *Transport) readLoop() {
	defer close(t.rxCh)
	buf := make([]byte, 256)
	frame := make([]byte, 0, 256)
	discard := false

	for {
		n, err := t.rw.Read(buf)
		if err != nil {
			select {
			case <-t.done:
			case t.errCh <- err:
			default:
			}
			return
		}
		for i := 0; i < n; i++ {
			b := buf[i]
			switch b {
			case CanByte:
				frame = frame[:0]
				discard = false
			case SubByte:
				frame = frame[:0]
				discard = true
			case FlagByte:
				if !discard && len(frame) > 0 {
					t.handleFrame(frame)
				}
				frame = frame[:0]
				discard = false
			default:
				if !discard {
					if len(frame) < 512 {
						frame = append(frame, b)
					} else {
						discard = true
					}
				}
			}
		}
	}
}

func (t *Transport) handleFrame(stuffed []byte) {
	ctrl, payload, err := DecodeRawFrame(stuffed)
	if err != nil {
		t.sendNak(byte(t.ackNum.Load() & 0x07))
		return
	}

	switch {
	case ctrl&0x80 == 0: // DATA
		rxFrm := (ctrl >> 4) & 0x07
		rxAck := ctrl & 0x07
		select {
		case t.ackCh <- rxAck:
		default:
		}
		expected := byte(t.ackNum.Load() & 0x07)
		if rxFrm == expected {
			nextAck := (rxFrm + 1) & 0x07
			t.ackNum.Store(uint32(nextAck))
			t.sendAck(nextAck)
			select {
			case t.rxCh <- payload:
			default:
			}
		} else {
			// Duplicate retransmit: re-ACK expected frame without duplicating upper-layer delivery
			t.sendAck(expected)
		}

	case ctrl&0xE0 == ctrlACK: // ACK
		rxAck := ctrl & 0x07
		select {
		case t.ackCh <- rxAck:
		default:
		}

	case ctrl&0xE0 == ctrlNAK: // NAK
		rxAck := ctrl & 0x07
		select {
		case t.nakCh <- rxAck:
		default:
		}

	case ctrl == ctrlRSTACK:
		if len(payload) >= 2 {
			select {
			case t.rstackCh <- [2]byte{payload[0], payload[1]}:
			default:
			}
		}

	case ctrl == ctrlERROR:
		if len(payload) >= 2 {
			select {
			case t.errCh <- fmt.Errorf("ash NCP ERROR: version=0x%02x code=0x%02x", payload[0], payload[1]):
			default:
			}
		}
	}
}
