package ezsp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"eagle3-bridge/internal/ash"
)

// EZSP v8 Frame IDs (Smart Energy metering, CBKE 163k1, NO_NETWORK auto-join, and explicit unpair).
const (
	FrameVersion                         uint16 = 0x0000
	FrameAddEndpoint                     uint16 = 0x0002
	FrameNop                             uint16 = 0x0005
	FrameGetMfgToken                     uint16 = 0x000B
	FrameNetworkInit                     uint16 = 0x0017
	FrameNetworkState                    uint16 = 0x0018
	FrameStackStatusHandler              uint16 = 0x0019
	FrameStartScan                       uint16 = 0x001A // ONLY invoked when NCP is in EMBER_NO_NETWORK
	FrameNetworkFoundHandler             uint16 = 0x001B
	FrameScanCompleteHandler             uint16 = 0x001C
	FrameJoinNetwork                     uint16 = 0x001F // ONLY invoked when NCP is in EMBER_NO_NETWORK
	FrameLeaveNetwork                    uint16 = 0x0020 // ONLY invoked via explicit user-confirmed unpair
	FrameFindAndRejoinNetwork            uint16 = 0x0021
	FrameGetEui64                        uint16 = 0x0026
	FrameGetNodeID                       uint16 = 0x0027
	FrameGetNetworkParameters            uint16 = 0x0028
	FrameSendUnicast                     uint16 = 0x0034
	FrameMessageSentHandler              uint16 = 0x003F
	FrameIncomingMessageHandler          uint16 = 0x0045
	FrameSetConfigurationValue           uint16 = 0x0053
	FrameSetPolicy                       uint16 = 0x0055
	FrameSetInitialSecurityState         uint16 = 0x0068 // ONLY invoked when NCP is in EMBER_NO_NETWORK
	FrameGenerateCbkeKeysHandler         uint16 = 0x009E
	FrameCalculateSmacs                  uint16 = 0x009F
	FrameCalculateSmacsHandler           uint16 = 0x00A0
	FrameClearTempDataMaybeStoreLinkKey  uint16 = 0x00A1
	FrameGenerateCbkeKeys                uint16 = 0x00A4
	FrameGetCertificate                  uint16 = 0x00A5
	FrameClearKeyTable                   uint16 = 0x00B1 // ONLY invoked via explicit user-confirmed unpair
)

// EZSP Manufacturing Token IDs (Silicon Labs UG100 EzspMfgTokenId)
const (
	MfgTokenInstallationCode byte = 0x0A
)

// Zigbee Channel Mask for channels 11..26
const AllZigbeeChannels uint32 = 0x07FFF800

// EZSP Config IDs
const (
	CfgPacketBufferCount              byte = 0x01
	CfgApsUnicastMessageCount         byte = 0x03
	CfgAddressTableSize               byte = 0x05
	CfgStackProfile                   byte = 0x0C
	CfgSecurityLevel                  byte = 0x0D
	CfgTrustCenterAddressCacheSize    byte = 0x19
	CfgKeyTableSize                   byte = 0x1E
	CfgCertificateTableSize           byte = 0x29
	CfgApplicationZdoFlags            byte = 0x2A
)

// EZSP Policy IDs & Decisions
const (
	PolicyTrustCenter    byte = 0x00
	PolicyTcKeyRequest   byte = 0x05
	PolicyAppKeyRequest  byte = 0x06

	DecisionAllowTcKeyRequestsAndSendCurrentKey byte = 0x51
	DecisionDenyAppKeyRequests                  byte = 0x60
)

// EmberStatus codes
const (
	StatusSuccess          byte = 0x00
	StatusNetworkUp        byte = 0x90
	StatusNetworkDown      byte = 0x91
	StatusNotJoined        byte = 0x93
	StatusOperationInProg  byte = 0xAB
)

// APSFrame matches EmberApsFrame wire layout (12 bytes LE).
type APSFrame struct {
	ProfileID           uint16
	ClusterID           uint16
	SourceEndpoint      byte
	DestinationEndpoint byte
	Options             uint16
	GroupID             uint16
	Sequence            byte
}

func (a APSFrame) Marshal() []byte {
	b := make([]byte, 11)
	binary.LittleEndian.PutUint16(b[0:2], a.ProfileID)
	binary.LittleEndian.PutUint16(b[2:4], a.ClusterID)
	b[4] = a.SourceEndpoint
	b[5] = a.DestinationEndpoint
	binary.LittleEndian.PutUint16(b[6:8], a.Options)
	binary.LittleEndian.PutUint16(b[8:10], a.GroupID)
	b[10] = a.Sequence
	return b
}

func UnmarshalAPSFrame(b []byte) (APSFrame, error) {
	if len(b) < 11 {
		return APSFrame{}, fmt.Errorf("short APSFrame (%d bytes)", len(b))
	}
	return APSFrame{
		ProfileID:           binary.LittleEndian.Uint16(b[0:2]),
		ClusterID:           binary.LittleEndian.Uint16(b[2:4]),
		SourceEndpoint:      b[4],
		DestinationEndpoint: b[5],
		Options:             binary.LittleEndian.Uint16(b[6:8]),
		GroupID:             binary.LittleEndian.Uint16(b[8:10]),
		Sequence:            b[10],
	}, nil
}

// IncomingMessage represents an ezspIncomingMessageHandler callback payload.
type IncomingMessage struct {
	Type              byte
	APS               APSFrame
	LastHopLQI        byte
	LastHopRSSI       int8
	Sender            uint16
	BindingIndex      byte
	AddressIndex      byte
	Payload           []byte
}

// NetworkParams holds parsed ezspGetNetworkParameters output.
type NetworkParams struct {
	Status       byte
	NodeType     byte
	ExtPanID     [8]byte
	PanID        uint16
	RadioTxPower int8
	RadioChannel byte
}

type cbkeKeysResult struct {
	status byte
	pubKey [22]byte
}

type cbkeSmacsResult struct {
	status        byte
	initiatorSmac [16]byte
	responderSmac [16]byte
}

// FoundNetwork represents a Zigbee network beacon discovered during an active scan.
type FoundNetwork struct {
	Channel      byte
	PanID        uint16
	ExtPanID     [8]byte
	AllowingJoin bool
	StackProfile byte
	NwkUpdateID  byte
	LQI          byte
	RSSI         int8
}

// Client is a thread-safe EZSP v8 host client over ASHv2.
type Client struct {
	tr       *ash.Transport
	protoVer byte
	stackVer uint16

	callMu   sync.Mutex
	seq      byte
	respMu   sync.Mutex
	waitID   uint16
	waitSeq  byte
	waitCh   chan []byte

	cbkeKeysCh   chan cbkeKeysResult
	cbkeSmacsCh  chan cbkeSmacsResult
	scanFoundCh  chan FoundNetwork
	scanDoneCh   chan byte

	cbMu          sync.RWMutex
	onIncoming    func(IncomingMessage)
	onStackStatus func(byte)

	closeOnce sync.Once
	done      chan struct{}
}

// NewClient wraps an ASHv2 transport and starts the EZSP frame demultiplexer.
func NewClient(tr *ash.Transport) *Client {
	c := &Client{
		tr:          tr,
		cbkeKeysCh:  make(chan cbkeKeysResult, 2),
		cbkeSmacsCh: make(chan cbkeSmacsResult, 2),
		scanFoundCh: make(chan FoundNetwork, 32),
		scanDoneCh:  make(chan byte, 2),
		done:        make(chan struct{}),
	}
	go c.rxLoop()
	return c
}

func (c *Client) SetIncomingHandler(fn func(IncomingMessage)) {
	c.cbMu.Lock()
	c.onIncoming = fn
	c.cbMu.Unlock()
}

func (c *Client) SetStackStatusHandler(fn func(byte)) {
	c.cbMu.Lock()
	c.onStackStatus = fn
	c.cbMu.Unlock()
}

func (c *Client) ProtocolVersion() byte { return c.protoVer }
func (c *Client) StackVersion() uint16  { return c.stackVer }

func (c *Client) Close() error {
	c.closeOnce.Do(func() { close(c.done) })
	return c.tr.Close()
}

func (c *Client) rxLoop() {
	defer c.closeOnce.Do(func() { close(c.done) })
	for {
		select {
		case <-c.done:
			return
		case frame, ok := <-c.tr.Incoming():
			if !ok {
				return
			}
			c.dispatchFrame(frame)
		}
	}
}

func (c *Client) dispatchFrame(frame []byte) {
	if len(frame) < 3 {
		return
	}
	seq := frame[0]
	var frameID uint16
	var body []byte

	// Determine legacy (3-byte) vs EZSP v8 extended (5-byte) frame header.
	if c.protoVer >= 8 && len(frame) >= 5 && (frame[2]&0x03) == 0x01 {
		frameID = binary.LittleEndian.Uint16(frame[3:5])
		body = frame[5:]
	} else {
		frameID = uint16(frame[2])
		body = frame[3:]
	}

	// Check if this matches a pending synchronous RPC response
	c.respMu.Lock()
	if c.waitCh != nil && frameID == c.waitID && seq == c.waitSeq {
		ch := c.waitCh
		c.waitCh = nil
		c.respMu.Unlock()
		ch <- body
		return
	}
	c.respMu.Unlock()

	// Async callbacks from NCP
	switch frameID {
	case FrameIncomingMessageHandler:
		c.cbMu.RLock()
		fn := c.onIncoming
		c.cbMu.RUnlock()
		if msg, err := parseIncomingMessage(body); err == nil && fn != nil {
			fn(msg)
		}
	case FrameStackStatusHandler:
		c.cbMu.RLock()
		fn := c.onStackStatus
		c.cbMu.RUnlock()
		if len(body) >= 1 && fn != nil {
			fn(body[0])
		}
	case FrameGenerateCbkeKeysHandler:
		if len(body) >= 23 {
			var res cbkeKeysResult
			res.status = body[0]
			copy(res.pubKey[:], body[1:23])
			select {
			case c.cbkeKeysCh <- res:
			default:
			}
		}
	case FrameCalculateSmacsHandler:
		if len(body) >= 33 {
			var res cbkeSmacsResult
			res.status = body[0]
			copy(res.initiatorSmac[:], body[1:17])
			copy(res.responderSmac[:], body[17:33])
			select {
			case c.cbkeSmacsCh <- res:
			default:
			}
		}
	case FrameNetworkFoundHandler:
		if len(body) >= 16 {
			var fn FoundNetwork
			fn.Channel = body[0]
			fn.PanID = binary.LittleEndian.Uint16(body[1:3])
			copy(fn.ExtPanID[:], body[3:11])
			fn.AllowingJoin = body[11] != 0
			fn.StackProfile = body[12]
			fn.NwkUpdateID = body[13]
			fn.LQI = body[14]
			fn.RSSI = int8(body[15])
			select {
			case c.scanFoundCh <- fn:
			default:
			}
		}
	case FrameScanCompleteHandler:
		if len(body) >= 2 {
			select {
			case c.scanDoneCh <- body[1]:
			default:
			}
		}
	case FrameMessageSentHandler:
		// Delivery confirmation; ignored unless debugging
	}
}

func parseIncomingMessage(b []byte) (IncomingMessage, error) {
	// type(1) + apsFrame(11) + lqi(1) + rssi(1) + sender(2) + bindingIdx(1) + addrIdx(1) + msgLen(1) + msg(...)
	if len(b) < 19 {
		return IncomingMessage{}, fmt.Errorf("short IncomingMessageHandler (%d bytes)", len(b))
	}
	aps, err := UnmarshalAPSFrame(b[1:12])
	if err != nil {
		return IncomingMessage{}, err
	}
	msgLen := int(b[18])
	if len(b) < 19+msgLen {
		return IncomingMessage{}, fmt.Errorf("truncated IncomingMessageHandler payload (%d < %d)", len(b)-19, msgLen)
	}
	payload := make([]byte, msgLen)
	copy(payload, b[19:19+msgLen])
	return IncomingMessage{
		Type:         b[0],
		APS:          aps,
		LastHopLQI:   b[12],
		LastHopRSSI:  int8(b[13]),
		Sender:       binary.LittleEndian.Uint16(b[14:16]),
		BindingIndex: b[16],
		AddressIndex: b[17],
		Payload:      payload,
	}, nil
}

// Call executes a synchronous EZSP command and waits for its matching response.
func (c *Client) Call(ctx context.Context, frameID uint16, params ...byte) ([]byte, error) {
	return c.callInternal(ctx, frameID, c.protoVer >= 8, params...)
}

func (c *Client) callInternal(ctx context.Context, frameID uint16, useExtV8 bool, params ...byte) ([]byte, error) {
	c.callMu.Lock()
	defer c.callMu.Unlock()

	seq := c.seq
	c.seq++

	var req []byte
	if useExtV8 {
		req = make([]byte, 5+len(params))
		req[0] = seq
		req[1] = 0x00
		req[2] = 0x01
		binary.LittleEndian.PutUint16(req[3:5], frameID)
		copy(req[5:], params)
	} else {
		req = make([]byte, 3+len(params))
		req[0] = seq
		req[1] = 0x00
		req[2] = byte(frameID)
		copy(req[3:], params)
	}

	ch := make(chan []byte, 1)
	c.respMu.Lock()
	c.waitID = frameID
	c.waitSeq = seq
	c.waitCh = ch
	c.respMu.Unlock()

	if err := c.tr.SendData(ctx, req); err != nil {
		c.respMu.Lock()
		c.waitCh = nil
		c.respMu.Unlock()
		return nil, err
	}

	select {
	case resp := <-ch:
		return resp, nil
	case <-c.done:
		c.respMu.Lock()
		c.waitCh = nil
		c.respMu.Unlock()
		return nil, fmt.Errorf("ezsp call 0x%04x: transport closed", frameID)
	case <-ctx.Done():
		c.respMu.Lock()
		c.waitCh = nil
		c.respMu.Unlock()
		return nil, fmt.Errorf("ezsp call 0x%04x: %w", frameID, ctx.Err())
	}
}

// InitSmartEnergy performs ASHv2 reset, EZSP v8 negotiation, Smart Energy config/endpoint setup,
// and safe ezspNetworkInit() (resume existing paired network from NCP NVM).
func (c *Client) InitSmartEnergy(ctx context.Context) error {
	if _, _, err := c.tr.Reset(ctx); err != nil {
		return fmt.Errorf("ash reset: %w", err)
	}

	// Step 1: Initial version probe uses legacy 3-byte header
	resp, err := c.callInternal(ctx, FrameVersion, false, 0x04)
	if err != nil || len(resp) < 4 {
		return fmt.Errorf("ezspVersion(4) failed: %v", err)
	}
	c.protoVer = resp[0]
	c.stackVer = binary.LittleEndian.Uint16(resp[2:4])

	// Step 2: Negotiate actual version (v8 uses extended header)
	if c.protoVer > 4 {
		resp, err = c.callInternal(ctx, FrameVersion, c.protoVer >= 8, c.protoVer)
		if err != nil || len(resp) < 4 {
			return fmt.Errorf("ezspVersion(%d) failed: %v", c.protoVer, err)
		}
	}

	// Step 3: Set Smart Energy EZSP configuration values (packet buffers LAST)
	cfgs := []struct {
		id  byte
		val uint16
	}{
		{CfgStackProfile, 2},                // ZigBee Pro / Smart Energy
		{CfgSecurityLevel, 5},               // Standard SE security level
		{CfgAddressTableSize, 8},            // Meter + Trust Center entries
		{CfgTrustCenterAddressCacheSize, 2}, // TC cache
		{CfgKeyTableSize, 6},                // Link key table
		{CfgCertificateTableSize, 1},        // Certicom SE certificate
		{CfgApsUnicastMessageCount, 10},     // In-flight unicasts
		{CfgApplicationZdoFlags, 0x00},      // Let stack handle ZDO
		{CfgPacketBufferCount, 0x00FF},      // Allocate remaining RAM to packet buffers
	}
	for _, cfg := range cfgs {
		var p [3]byte
		p[0] = cfg.id
		binary.LittleEndian.PutUint16(p[1:3], cfg.val)
		if r, err := c.Call(ctx, FrameSetConfigurationValue, p[:]...); err != nil {
			return fmt.Errorf("setConfig 0x%02x: %w", cfg.id, err)
		} else if len(r) > 0 && r[0] != StatusSuccess {
			log.Printf("ezsp: setConfig(0x%02x=%d) returned status 0x%02x (continuing)", cfg.id, cfg.val, r[0])
		}
	}

	// Step 4: Set SE policies
	_, _ = c.Call(ctx, FrameSetPolicy, PolicyTcKeyRequest, DecisionAllowTcKeyRequestsAndSendCurrentKey)
	_, _ = c.Call(ctx, FrameSetPolicy, PolicyAppKeyRequest, DecisionDenyAppKeyRequests)

	// Step 5: Register Smart Energy Endpoint 1 (Profile 0x0109, In-Premise Display 0x0501)
	inClusters := []uint16{0x0000, 0x0800}
	outClusters := []uint16{0x0000, 0x000A, 0x0700, 0x0702, 0x0703, 0x0800}
	ep := make([]byte, 0, 8+2*(len(inClusters)+len(outClusters)))
	ep = append(ep, 1) // endpoint 1
	ep = binary.LittleEndian.AppendUint16(ep, 0x0109)
	ep = binary.LittleEndian.AppendUint16(ep, 0x0501)
	ep = append(ep, 0x00, byte(len(inClusters)), byte(len(outClusters)))
	for _, cl := range inClusters {
		ep = binary.LittleEndian.AppendUint16(ep, cl)
	}
	for _, cl := range outClusters {
		ep = binary.LittleEndian.AppendUint16(ep, cl)
	}
	if r, err := c.Call(ctx, FrameAddEndpoint, ep...); err != nil {
		return fmt.Errorf("addEndpoint: %w", err)
	} else if len(r) > 0 && r[0] != StatusSuccess {
		log.Printf("ezsp: addEndpoint(1) status=0x%02x", r[0])
	}

	// Step 6: Resume paired network from NCP NVM (NEVER leave or join!)
	var initResp []byte
	if c.protoVer >= 8 {
		// Bit 0 = EMBER_NETWORK_INIT_PARENT_INFO_IN_TOKEN
		initResp, err = c.Call(ctx, FrameNetworkInit, 0x01, 0x00)
		if err == nil && len(initResp) > 0 && initResp[0] != StatusSuccess {
			// Fallback to bitmask 0x0000
			initResp, err = c.Call(ctx, FrameNetworkInit, 0x00, 0x00)
		}
	} else {
		initResp, err = c.Call(ctx, FrameNetworkInit)
	}
	if err != nil {
		return fmt.Errorf("networkInit: %w", err)
	}
	if len(initResp) > 0 && initResp[0] != StatusSuccess && initResp[0] != StatusNotJoined {
		return fmt.Errorf("networkInit returned status 0x%02x", initResp[0])
	}
	if len(initResp) > 0 && initResp[0] == StatusNotJoined {
		log.Printf("ezsp: networkInit returned NOT_JOINED (0x93) — NCP is unpaired")
	}
	return nil
}

// GetMfgToken reads a manufacturing token from the Ember NCP (e.g. MfgTokenInstallationCode).
func (c *Client) GetMfgToken(ctx context.Context, tokenID byte) ([]byte, error) {
	r, err := c.Call(ctx, FrameGetMfgToken, tokenID)
	if err != nil {
		return nil, err
	}
	if len(r) < 1 {
		return nil, errors.New("empty getMfgToken response")
	}
	n := int(r[0])
	if len(r) < 1+n {
		return nil, fmt.Errorf("truncated getMfgToken (%d < %d)", len(r)-1, n)
	}
	out := make([]byte, n)
	copy(out, r[1:1+n])
	return out, nil
}

// SetInitialSecurityState loads the Smart Energy Preconfigured Trust Center Link Key
// prior to joining a new meter network (ONLY called when NCP is in EMBER_NO_NETWORK).
func (c *Client) SetInitialSecurityState(ctx context.Context, preconfiguredLinkKey [16]byte) error {
	// Safety check: refuse if already joined to a network
	if st, err := c.NetworkState(ctx); err == nil && st != 0x00 {
		return fmt.Errorf("refusing SetInitialSecurityState: NCP state=0x%02x (not NO_NETWORK)", st)
	}
	var p [43]byte
	// EMBER_HAVE_PRECONFIGURED_KEY(0x0100) | EMBER_REQUIRE_ENCRYPTED_KEY(0x0800) | EMBER_TRUST_CENTER_USES_HASHED_LINK_KEY(0x0004)
	binary.LittleEndian.PutUint16(p[0:2], 0x0904)
	copy(p[2:18], preconfiguredLinkKey[:])
	// p[18:34] networkKey = zeros; p[34] seq = 0; p[35:43] trustCenterEui64 = zeros (any)
	r, err := c.Call(ctx, FrameSetInitialSecurityState, p[:]...)
	if err != nil {
		return err
	}
	if len(r) < 1 || r[0] != StatusSuccess {
		return fmt.Errorf("setInitialSecurityState status=0x%02x", r[0])
	}
	return nil
}

// ScanActiveNetworks scans Zigbee channels 11..26 for open networks (ONLY when NO_NETWORK).
func (c *Client) ScanActiveNetworks(ctx context.Context, channelMask uint32) ([]FoundNetwork, error) {
	// Drain stale scan events
	for len(c.scanFoundCh) > 0 {
		<-c.scanFoundCh
	}
	for len(c.scanDoneCh) > 0 {
		<-c.scanDoneCh
	}

	var p [6]byte
	p[0] = 0x01 // EZSP_ACTIVE_SCAN
	binary.LittleEndian.PutUint32(p[1:5], channelMask)
	p[5] = 3 // duration (~150ms per channel)
	r, err := c.Call(ctx, FrameStartScan, p[:]...)
	if err != nil {
		return nil, err
	}
	if len(r) < 1 || r[0] != StatusSuccess {
		return nil, fmt.Errorf("startScan status=0x%02x", r[0])
	}

	var found []FoundNetwork
	scanCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for {
		select {
		case fn := <-c.scanFoundCh:
			found = append(found, fn)
		case <-c.scanDoneCh:
			for len(c.scanFoundCh) > 0 {
				found = append(found, <-c.scanFoundCh)
			}
			return found, nil
		case <-scanCtx.Done():
			return found, scanCtx.Err()
		}
	}
}

// JoinNetwork joins an open Smart Energy meter PAN as an EMBER_END_DEVICE (0x03).
// Strictly refuses to run if the NCP is not in EMBER_NO_NETWORK (0x00).
func (c *Client) JoinNetwork(ctx context.Context, target FoundNetwork) error {
	if st, err := c.NetworkState(ctx); err == nil && st != 0x00 {
		return fmt.Errorf("refusing JoinNetwork: NCP state=0x%02x (not NO_NETWORK)", st)
	}
	var p [21]byte
	p[0] = 0x03 // EMBER_END_DEVICE
	copy(p[1:9], target.ExtPanID[:])
	binary.LittleEndian.PutUint16(p[9:11], target.PanID)
	p[11] = byte(int8(8)) // +8 dBm radio TX power
	p[12] = target.Channel
	p[13] = 0x00 // EMBER_USE_MAC_ASSOCIATION
	// p[14:16] nwkManagerId = 0x0000
	p[16] = target.NwkUpdateID
	binary.LittleEndian.PutUint32(p[17:21], AllZigbeeChannels)
	r, err := c.Call(ctx, FrameJoinNetwork, p[:]...)
	if err != nil {
		return err
	}
	if len(r) < 1 || r[0] != StatusSuccess {
		return fmt.Errorf("joinNetwork status=0x%02x", r[0])
	}
	return nil
}

func (c *Client) GetEui64(ctx context.Context) ([8]byte, error) {
	var eui [8]byte
	r, err := c.Call(ctx, FrameGetEui64)
	if err != nil {
		return eui, err
	}
	if len(r) < 8 {
		return eui, errors.New("short getEui64 response")
	}
	copy(eui[:], r[:8])
	return eui, nil
}

func (c *Client) GetNodeID(ctx context.Context) (uint16, error) {
	r, err := c.Call(ctx, FrameGetNodeID)
	if err != nil || len(r) < 2 {
		return 0xFFFF, err
	}
	return binary.LittleEndian.Uint16(r[:2]), nil
}

func (c *Client) NetworkState(ctx context.Context) (byte, error) {
	r, err := c.Call(ctx, FrameNetworkState)
	if err != nil || len(r) < 1 {
		return 0, err
	}
	return r[0], nil
}

func (c *Client) GetNetworkParameters(ctx context.Context) (NetworkParams, error) {
	r, err := c.Call(ctx, FrameGetNetworkParameters)
	if err != nil || len(r) < 14 {
		return NetworkParams{}, fmt.Errorf("getNetworkParameters: %v", err)
	}
	var np NetworkParams
	np.Status = r[0]
	np.NodeType = r[1]
	copy(np.ExtPanID[:], r[2:10])
	np.PanID = binary.LittleEndian.Uint16(r[10:12])
	np.RadioTxPower = int8(r[12])
	np.RadioChannel = r[13]
	return np, nil
}

func (c *Client) Nop(ctx context.Context) error {
	_, err := c.Call(ctx, FrameNop)
	return err
}

// FindAndRejoinNetwork performs a secure Zigbee rejoin using the existing network key in NVM
// when the NCP reports EMBER_JOINED_NETWORK_NO_PARENT (0x03). Never leaves or clears keys.
func (c *Client) FindAndRejoinNetwork(ctx context.Context, haveCurrentNetworkKey bool, channelMask uint32) error {
	var p [5]byte
	if haveCurrentNetworkKey {
		p[0] = 1
	}
	binary.LittleEndian.PutUint32(p[1:5], channelMask)
	r, err := c.Call(ctx, FrameFindAndRejoinNetwork, p[:]...)
	if err != nil {
		return err
	}
	if len(r) < 1 || r[0] != StatusSuccess {
		return fmt.Errorf("findAndRejoinNetwork status=0x%02x", r[0])
	}
	return nil
}

// SendUnicast sends a ZCL payload to a Zigbee short address (e.g. 0x0000 for meter coordinator).
func (c *Client) SendUnicast(ctx context.Context, dest uint16, aps APSFrame, tag byte, payload []byte) (byte, error) {
	params := make([]byte, 0, 1+2+11+2+len(payload))
	params = append(params, 0x00) // EMBER_OUTGOING_DIRECT
	params = binary.LittleEndian.AppendUint16(params, dest)
	params = append(params, aps.Marshal()...)
	params = append(params, tag, byte(len(payload)))
	params = append(params, payload...)
	r, err := c.Call(ctx, FrameSendUnicast, params...)
	if err != nil {
		return 0xFF, err
	}
	if len(r) < 1 {
		return 0xFF, errors.New("empty sendUnicast response")
	}
	return r[0], nil
}

// GetCertificate163k1 retrieves the NCP's 48-byte Certicom 163k1 certificate.
func (c *Client) GetCertificate163k1(ctx context.Context) ([48]byte, error) {
	var cert [48]byte
	r, err := c.Call(ctx, FrameGetCertificate)
	if err != nil {
		return cert, err
	}
	if len(r) < 49 || r[0] != StatusSuccess {
		return cert, fmt.Errorf("ezspGetCertificate failed: status=0x%02x len=%d", r[0], len(r))
	}
	copy(cert[:], r[1:49])
	return cert, nil
}

// GenerateCbkeKeys163k1 asks the NCP to generate an ephemeral 163k1 keypair and waits for the async handler.
func (c *Client) GenerateCbkeKeys163k1(ctx context.Context) ([22]byte, error) {
	var pub [22]byte
	r, err := c.Call(ctx, FrameGenerateCbkeKeys)
	if err != nil {
		return pub, err
	}
	if len(r) < 1 || (r[0] != StatusSuccess && r[0] != StatusOperationInProg) {
		return pub, fmt.Errorf("ezspGenerateCbkeKeys status=0x%02x", r[0])
	}
	waitCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	select {
	case res := <-c.cbkeKeysCh:
		if res.status != StatusSuccess {
			return pub, fmt.Errorf("generateCbkeKeysHandler status=0x%02x", res.status)
		}
		return res.pubKey, nil
	case <-waitCtx.Done():
		return pub, fmt.Errorf("waiting for generateCbkeKeysHandler: %w", waitCtx.Err())
	}
}

// CalculateSmacs163k1 delegates CBKE 163k1 shared-secret + SMAC derivation to the NCP.
func (c *Client) CalculateSmacs163k1(ctx context.Context, amInitiator bool, partnerCert [48]byte, partnerPub [22]byte) ([16]byte, [16]byte, error) {
	var initSmac, respSmac [16]byte
	params := make([]byte, 0, 71)
	if amInitiator {
		params = append(params, 1)
	} else {
		params = append(params, 0)
	}
	params = append(params, partnerCert[:]...)
	params = append(params, partnerPub[:]...)

	r, err := c.Call(ctx, FrameCalculateSmacs, params...)
	if err != nil {
		return initSmac, respSmac, err
	}
	if len(r) < 1 || (r[0] != StatusSuccess && r[0] != StatusOperationInProg) {
		return initSmac, respSmac, fmt.Errorf("ezspCalculateSmacs status=0x%02x", r[0])
	}
	waitCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	select {
	case res := <-c.cbkeSmacsCh:
		if res.status != StatusSuccess {
			return initSmac, respSmac, fmt.Errorf("calculateSmacsHandler status=0x%02x", res.status)
		}
		return res.initiatorSmac, res.responderSmac, nil
	case <-waitCtx.Done():
		return initSmac, respSmac, fmt.Errorf("waiting for calculateSmacsHandler: %w", waitCtx.Err())
	}
}

// ClearTemporaryDataMaybeStoreLinkKey commits (store=true) or discards (store=false) the CBKE link key in NCP NVM.
func (c *Client) ClearTemporaryDataMaybeStoreLinkKey(ctx context.Context, store bool) error {
	flag := byte(0)
	if store {
		flag = 1
	}
	r, err := c.Call(ctx, FrameClearTempDataMaybeStoreLinkKey, flag)
	if err != nil {
		return err
	}
	if len(r) < 1 || r[0] != StatusSuccess {
		return fmt.Errorf("clearTempDataMaybeStoreLinkKey status=0x%02x", r[0])
	}
	return nil
}

// LeaveAndClearKeys explicitly leaves the Zigbee network and clears the NCP link key table.
// ONLY called when the user explicitly confirms a destructive Zigbee unpair in the System UI.
func (c *Client) LeaveAndClearKeys(ctx context.Context) error {
	if r, err := c.Call(ctx, FrameLeaveNetwork); err != nil {
		return fmt.Errorf("ezspLeaveNetwork: %w", err)
	} else if len(r) > 0 && r[0] != StatusSuccess && r[0] != StatusNotJoined {
		return fmt.Errorf("ezspLeaveNetwork status=0x%02x", r[0])
	}
	if r, err := c.Call(ctx, FrameClearKeyTable); err != nil {
		return fmt.Errorf("ezspClearKeyTable: %w", err)
	} else if len(r) > 0 && r[0] != StatusSuccess {
		return fmt.Errorf("ezspClearKeyTable status=0x%02x", r[0])
	}
	return nil
}
