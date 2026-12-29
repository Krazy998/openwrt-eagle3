package main

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"time"

	"eagle3-bridge/internal/ash"
)

// Strictly read-only EZSP probe:
// NEVER calls LeaveNetwork, ClearKeyTable, EraseKeyTableEntry, or JoinNetwork.
func main() {
	dev := flag.String("device", "/dev/ttyS1", "serial device path")
	baud := flag.Int("baud", 115200, "serial baud rate")
	xonxoff := flag.Bool("xonxoff", true, "enable XON/XOFF software flow control")
	flag.Parse()

	f, err := ash.OpenSerial(*dev, *baud, *xonxoff)
	if err != nil {
		log.Fatalf("open serial: %v", err)
	}
	tr := ash.NewTransport(f)
	defer tr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	log.Printf("Sending ASHv2 RST to %s (%d baud, xonxoff=%v)...", *dev, *baud, *xonxoff)
	ashVer, resetCode, err := tr.Reset(ctx)
	if err != nil {
		log.Fatalf("ASHv2 Reset failed: %v", err)
	}
	log.Printf("ASHv2 RSTACK: version=0x%02x resetCode=0x%02x", ashVer, resetCode)

	var seq byte
	callLegacy := func(frameID byte, params ...byte) ([]byte, error) {
		req := append([]byte{seq, 0x00, frameID}, params...)
		seq++
		if err := tr.SendData(ctx, req); err != nil {
			return nil, err
		}
		for {
			select {
			case resp := <-tr.Incoming():
				if len(resp) >= 3 && resp[2] == frameID {
					return resp[3:], nil
				}
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}

	callExtV8 := func(frameID uint16, params ...byte) ([]byte, error) {
		req := make([]byte, 5+len(params))
		req[0] = seq
		req[1] = 0x00
		req[2] = 0x01 // EZSP v8 extended frame format
		binary.LittleEndian.PutUint16(req[3:5], frameID)
		copy(req[5:], params)
		seq++
		if err := tr.SendData(ctx, req); err != nil {
			return nil, err
		}
		for {
			select {
			case resp := <-tr.Incoming():
				if len(resp) >= 5 && binary.LittleEndian.Uint16(resp[3:5]) == frameID {
					return resp[5:], nil
				}
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}

	// 1. Initial ezspVersion(4) ALWAYS uses legacy 3-byte header
	resp, err := callLegacy(0x00, 0x04)
	if err != nil || len(resp) < 4 {
		log.Fatalf("ezspVersion(4) failed: %v (resp=%x)", err, resp)
	}
	protoVer := resp[0]
	stackType := resp[1]
	stackVer := binary.LittleEndian.Uint16(resp[2:4])
	log.Printf("NCP EZSP protocolVersion=%d stackType=0x%02x stackVersion=0x%04x (%d.%d.%d.%d)",
		protoVer, stackType, stackVer,
		(stackVer>>12)&0xF, (stackVer>>8)&0xF, (stackVer>>4)&0xF, stackVer&0xF)

	call := func(frameID uint16, params ...byte) ([]byte, error) {
		if protoVer >= 8 {
			return callExtV8(frameID, params...)
		}
		return callLegacy(byte(frameID), params...)
	}

	// 2. Negotiate actual EZSP version if > 4
	if protoVer > 4 {
		resp, err = call(0x0000, protoVer)
		if err != nil || len(resp) < 4 {
			log.Fatalf("ezspVersion(%d) failed: %v (resp=%x)", protoVer, err, resp)
		}
		log.Printf("Negotiated EZSP v%d OK (stackVersion=0x%04x)", resp[0], binary.LittleEndian.Uint16(resp[2:4]))
	}

	// 3. Get EUI64 (0x0026)
	if r, err := call(0x0026); err == nil && len(r) >= 8 {
		log.Printf("NCP EUI64 (LE bytes): %s", hex.EncodeToString(r[:8]))
	} else {
		log.Printf("ezspGetEui64 err=%v resp=%x", err, r)
	}

	// 4. Resume existing paired network from NCP NVM (ezspNetworkInit 0x0017)
	var netInitResp []byte
	if protoVer >= 8 {
		netInitResp, err = call(0x0017, 0x00, 0x00) // EmberNetworkInitStruct bitmask = 0
	} else {
		netInitResp, err = call(0x0017)
	}
	log.Printf("ezspNetworkInit: err=%v resp=%x", err, netInitResp)

	// 5. Network state (0x0018) & parameters (0x0028)
	if r, err := call(0x0018); err == nil && len(r) >= 1 {
		log.Printf("ezspNetworkState: 0x%02x (0x02=JOINED_NETWORK)", r[0])
	}
	if r, err := call(0x0028); err == nil && len(r) >= 16 {
		status := r[0]
		nodeType := r[1]
		extPan := r[2:10]
		panID := binary.LittleEndian.Uint16(r[10:12])
		radioTxPower := int8(r[12])
		radioChannel := r[13]
		log.Printf("ezspGetNetworkParameters: status=0x%02x nodeType=%d panID=0x%04x channel=%d txPower=%d extPanID(LE)=%s",
			status, nodeType, panID, radioChannel, radioTxPower, hex.EncodeToString(extPan))
	} else {
		log.Printf("ezspGetNetworkParameters: err=%v resp=%x", err, r)
	}

	// 6. Check CBKE 163k1 (0x00A5) and CBKE 283k1 (0x00EC) certificates (read-only)
	if r, err := call(0x00A5); err == nil && len(r) >= 1 {
		fmt.Printf("CBKE 163k1 (ezspGetCertificate): status=0x%02x len=%d\n", r[0], len(r)-1)
	} else {
		fmt.Printf("CBKE 163k1: err=%v\n", err)
	}
	if r, err := call(0x00EC); err == nil && len(r) >= 1 {
		fmt.Printf("CBKE 283k1 (ezspGetCertificate283k1): status=0x%02x len=%d\n", r[0], len(r)-1)
	} else {
		fmt.Printf("CBKE 283k1: err=%v\n", err)
	}
}
