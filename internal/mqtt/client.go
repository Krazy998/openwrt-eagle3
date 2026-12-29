package mqtt

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"
)

// Config holds MQTT 3.1.1 connection settings.
type Config struct {
	Broker                string `json:"broker"`  // e.g. "192.168.1.10" or "192.168.1.10:8883"
	UseTLS                bool   `json:"use_tls"` // true for port 8883
	TLSInsecureSkipVerify bool   `json:"tls_insecure_skip_verify"`
	DisableMeterEntities  bool   `json:"disable_meter_entities"` // hide power/energy MQTT entities when using legacy HA integration
	Username              string `json:"username"`
	Password              string `json:"password"`
	ClientID              string `json:"client_id"`
	BaseTopic             string `json:"base_topic"`  // e.g. "eagle3"
	KeepAliveS            uint16 `json:"keepalive_s"` // default 60
}

// MessageHandler is invoked when a subscribed MQTT PUBLISH packet arrives.
// retained is true when the broker delivered a retained message (PUBLISH flags bit 0).
type MessageHandler func(topic string, payload []byte, retained bool)

// Client is a minimal, zero-dependency MQTT 3.1.1 client with LWT and auto-reconnect.
type Client struct {
	cfg       Config
	onConnect func(*Client)
	onMessage MessageHandler

	mu        sync.Mutex
	conn      net.Conn
	connected bool
	lastErr   string
	pktID     uint16
}

func (c *Client) BaseTopic() string {
	return c.cfg.BaseTopic
}

func (c *Client) Status() (bool, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.connected, c.lastErr
}

func NewClient(cfg Config, onConnect func(*Client), onMessage MessageHandler) *Client {
	if cfg.ClientID == "" {
		cfg.ClientID = "eagle3-bridge"
	}
	if cfg.BaseTopic == "" {
		cfg.BaseTopic = "eagle3"
	}
	if cfg.KeepAliveS == 0 {
		cfg.KeepAliveS = 60
	}
	return &Client{
		cfg:       cfg,
		onConnect: onConnect,
		onMessage: onMessage,
	}
}

// Run maintains the MQTT connection until ctx is canceled.
func (c *Client) Run(ctx context.Context) {
	backoff := 2 * time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		started := time.Now()
		err := c.connectAndServe(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) > 30*time.Second {
			backoff = 2 * time.Second
		}
		c.mu.Lock()
		c.lastErr = err.Error()
		c.mu.Unlock()
		log.Printf("mqtt: disconnected (%v), reconnecting in %s", err, backoff)
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			return
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

func (c *Client) brokerAddr() string {
	addr := c.cfg.Broker
	if _, _, err := net.SplitHostPort(addr); err != nil {
		if c.cfg.UseTLS {
			return net.JoinHostPort(addr, "8883")
		}
		return net.JoinHostPort(addr, "1883")
	}
	return addr
}

func (c *Client) connectAndServe(ctx context.Context) error {
	addr := c.brokerAddr()
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var conn net.Conn
	var err error
	if c.cfg.UseTLS {
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: c.cfg.TLSInsecureSkipVerify,
			},
		}
		conn, err = tlsDialer.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("dial %s: %w", addr, err)
	}
	defer func() {
		c.mu.Lock()
		c.connected = false
		c.conn = nil
		c.mu.Unlock()
		_ = conn.Close()
	}()

	availTopic := c.cfg.BaseTopic + "/status"
	pkt := EncodeConnect(c.cfg.ClientID, c.cfg.Username, c.cfg.Password, availTopic, "offline", c.cfg.KeepAliveS)
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(pkt); err != nil {
		return fmt.Errorf("write CONNECT: %w", err)
	}

	br := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	pType, _, payload, err := ReadPacket(br)
	if err != nil {
		return fmt.Errorf("read CONNACK: %w", err)
	}
	if pType != 0x20 || len(payload) < 2 || payload[1] != 0x00 {
		return fmt.Errorf("CONNACK rejected (type=0x%02x payload=%x)", pType, payload)
	}

	c.mu.Lock()
	c.conn = conn
	c.connected = true
	c.lastErr = ""
	c.mu.Unlock()
	log.Printf("mqtt: connected to %s as %s", addr, c.cfg.ClientID)

	_ = c.Publish(availTopic, []byte("online"), true)
	if c.onConnect != nil {
		c.onConnect(c)
	}

	// Keepalive ticker
	pingDone := make(chan struct{})
	go func() {
		t := time.NewTicker(time.Duration(c.cfg.KeepAliveS/2) * time.Second)
		defer t.Stop()
		for {
			select {
			case <-pingDone:
				return
			case <-ctx.Done():
				_ = conn.Close()
				return
			case <-t.C:
				if err := c.writeRaw([]byte{0xC0, 0x00}); err != nil {
					_ = conn.Close()
					return
				}
			}
		}
	}()
	defer close(pingDone)

	for {
		_ = conn.SetReadDeadline(time.Now().Add(time.Duration(c.cfg.KeepAliveS*2) * time.Second))
		pType, flags, body, err := ReadPacket(br)
		if err != nil {
			return err
		}
		switch pType {
		case 0x30: // PUBLISH
			topic, msg, pktID, ok := DecodePublish(flags, body)
			if ok {
				if (flags>>1)&0x03 == 1 && pktID != 0 {
					_ = c.writeRaw([]byte{0x40, 0x02, byte(pktID >> 8), byte(pktID)}) // PUBACK
				}
				if c.onMessage != nil {
					c.onMessage(topic, msg, (flags&0x01) != 0)
				}
			}
		case 0xD0: // PINGRESP
		}
	}
}

func (c *Client) writeRaw(b []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.connected || c.conn == nil {
		return errors.New("mqtt: not connected")
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := c.conn.Write(b)
	return err
}

func (c *Client) Publish(topic string, payload []byte, retain bool) error {
	return c.writeRaw(EncodePublish(topic, payload, retain))
}

func (c *Client) Subscribe(topic string) error {
	c.mu.Lock()
	c.pktID++
	if c.pktID == 0 {
		c.pktID = 1
	}
	id := c.pktID
	c.mu.Unlock()
	return c.writeRaw(EncodeSubscribe(id, topic))
}

// --- Wire codec helpers ---

func encodeString(s string) []byte {
	b := make([]byte, 2+len(s))
	binary.BigEndian.PutUint16(b[:2], uint16(len(s)))
	copy(b[2:], s)
	return b
}

func encodeRemainingLength(n int) []byte {
	var out []byte
	for {
		d := byte(n % 128)
		n /= 128
		if n > 0 {
			d |= 0x80
		}
		out = append(out, d)
		if n == 0 {
			break
		}
	}
	return out
}

func EncodeConnect(clientID, user, pass, willTopic, willMsg string, keepAlive uint16) []byte {
	var vh []byte
	vh = append(vh, encodeString("MQTT")...)
	vh = append(vh, 0x04) // MQTT 3.1.1

	flags := byte(0x02) // CleanSession
	if willTopic != "" {
		flags |= 0x04 | 0x20 // WillFlag | WillRetain
	}
	if user != "" {
		flags |= 0x80
	}
	if pass != "" {
		flags |= 0x40
	}
	vh = append(vh, flags)
	vh = binary.BigEndian.AppendUint16(vh, keepAlive)

	var pl []byte
	pl = append(pl, encodeString(clientID)...)
	if willTopic != "" {
		pl = append(pl, encodeString(willTopic)...)
		pl = append(pl, encodeString(willMsg)...)
	}
	if user != "" {
		pl = append(pl, encodeString(user)...)
	}
	if pass != "" {
		pl = append(pl, encodeString(pass)...)
	}

	body := append(vh, pl...)
	out := []byte{0x10}
	out = append(out, encodeRemainingLength(len(body))...)
	return append(out, body...)
}

func EncodePublish(topic string, payload []byte, retain bool) []byte {
	hdr := byte(0x30)
	if retain {
		hdr |= 0x01
	}
	body := append(encodeString(topic), payload...)
	out := []byte{hdr}
	out = append(out, encodeRemainingLength(len(body))...)
	return append(out, body...)
}

func EncodeSubscribe(pktID uint16, topic string) []byte {
	var body []byte
	body = binary.BigEndian.AppendUint16(body, pktID)
	body = append(body, encodeString(topic)...)
	body = append(body, 0x00) // QoS 0
	out := []byte{0x82}
	out = append(out, encodeRemainingLength(len(body))...)
	return append(out, body...)
}

func ReadPacket(r *bufio.Reader) (pType byte, flags byte, payload []byte, err error) {
	b0, err := r.ReadByte()
	if err != nil {
		return 0, 0, nil, err
	}
	pType = b0 & 0xF0
	flags = b0 & 0x0F

	mult := 1
	remLen := 0
	for i := 0; i < 4; i++ {
		b, err := r.ReadByte()
		if err != nil {
			return 0, 0, nil, err
		}
		remLen += int(b&0x7F) * mult
		if b&0x80 == 0 {
			break
		}
		if i == 3 {
			return 0, 0, nil, errors.New("mqtt: malformed remaining length")
		}
		mult *= 128
	}
	if remLen > 64<<10 {
		return 0, 0, nil, errors.New("mqtt: packet too large")
	}
	payload = make([]byte, remLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, 0, nil, err
	}
	return pType, flags, payload, nil
}

func DecodePublish(flags byte, body []byte) (topic string, payload []byte, pktID uint16, ok bool) {
	if len(body) < 2 {
		return "", nil, 0, false
	}
	tLen := int(binary.BigEndian.Uint16(body[:2]))
	idx := 2 + tLen
	if len(body) < idx {
		return "", nil, 0, false
	}
	topic = string(body[2:idx])
	qos := (flags >> 1) & 0x03
	if qos > 0 {
		if len(body) < idx+2 {
			return "", nil, 0, false
		}
		pktID = binary.BigEndian.Uint16(body[idx : idx+2])
		idx += 2
	}
	return topic, body[idx:], pktID, true
}
