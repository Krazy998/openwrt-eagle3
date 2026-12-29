package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"eagle3-bridge/internal/ash"
	"eagle3-bridge/internal/ezsp"
	"eagle3-bridge/internal/httpapi"
	"eagle3-bridge/internal/mqtt"
	"eagle3-bridge/internal/sysmon"
	"eagle3-bridge/internal/zcl"
)

const version = "0.7.0"

type Config struct {
	SerialDevice     string             `json:"serial_device"`
	BaudRate         int                `json:"baud_rate"`
	XonXoff          bool               `json:"xon_xoff"`
	HTTPListen       string             `json:"http_listen"`
	HTTPSListen      string             `json:"https_listen"`
	TLSCertPath      string             `json:"tls_cert_path"`
	TLSKeyPath       string             `json:"tls_key_path"`
	InstallCode      string             `json:"install_code,omitempty"`
	DemandPollSec    int                `json:"demand_poll_sec"`
	SummationPollSec int                `json:"summation_poll_sec"`
	FormatPollSec    int                `json:"format_poll_sec"`
	SystemPollSec    int                `json:"system_poll_sec"`
	Auth             httpapi.AuthConfig `json:"auth"`
	MQTT             mqtt.Config        `json:"mqtt"`
}

func defaultConfig() Config {
	return Config{
		SerialDevice:     "/dev/ttyS1",
		BaudRate:         115200,
		XonXoff:          true,
		HTTPListen:       ":80",
		HTTPSListen:      ":443",
		TLSCertPath:      "/etc/eagle3-tls.crt",
		TLSKeyPath:       "/etc/eagle3-tls.key",
		DemandPollSec:    8,
		SummationPollSec: 60,
		FormatPollSec:    120,
		SystemPollSec:    30,
		MQTT: mqtt.Config{
			ClientID:   "eagle3-bridge",
			BaseTopic:  "eagle3",
			KeepAliveS: 60,
		},
	}
}

func formatEUI64BE(le [8]byte) string {
	return fmt.Sprintf("0x%02x%02x%02x%02x%02x%02x%02x%02x",
		le[7], le[6], le[5], le[4], le[3], le[2], le[1], le[0])
}

// Bridge coordinates the Ember NCP session, MQTT client, system telemetry, and HTTP/HTTPS console.
type Bridge struct {
	cfgPath string
	cfgMu   sync.Mutex
	cfg     Config

	stateMu     sync.RWMutex
	devMAC      string
	meterMAC    string
	ezspVer     byte
	stackVerStr string
	channel     byte
	panID       uint16
	ncpReady    bool
	ncpErrStr   string
	autoJoining bool
	installCode string
	meterState  zcl.MeterState
	sysStats    sysmon.Stats

	sysMon     *sysmon.Monitor
	authMgr    *httpapi.AuthManager
	mqttPtr    atomic.Pointer[mqtt.Client]
	ncpPtr     atomic.Pointer[ezsp.Client]
	mqttMu     sync.Mutex
	mqttCancel context.CancelFunc
	mqttOnce   sync.Once
}

func newBridge(cfgPath string, cfg Config) *Bridge {
	b := &Bridge{
		cfgPath:     cfgPath,
		cfg:         cfg,
		installCode: cfg.InstallCode,
		sysMon:      sysmon.NewMonitor(),
	}
	b.sysStats = b.sysMon.Sample()
	b.authMgr = httpapi.NewAuthManager(cfg.Auth, func(next httpapi.AuthConfig) error {
		b.cfgMu.Lock()
		b.cfg.Auth = next
		err := b.persistConfigLocked()
		b.cfgMu.Unlock()
		return err
	})
	return b
}

func (b *Bridge) persistConfigLocked() error {
	if b.cfgPath == "" {
		return nil
	}
	raw, err := json.MarshalIndent(b.cfg, "", "  ")
	if err != nil {
		return err
	}
	return sysmon.WriteFileAtomic(b.cfgPath, raw, 0600)
}

func (b *Bridge) snapshot() httpapi.Snapshot {
	b.stateMu.RLock()
	defer b.stateMu.RUnlock()
	b.cfgMu.Lock()
	broker := b.cfg.MQTT.Broker
	b.cfgMu.Unlock()
	var mqUp bool
	var mqErr string
	if mc := b.mqttPtr.Load(); mc != nil {
		mqUp, mqErr = mc.Status()
	}
	return httpapi.Snapshot{
		Version:       version,
		DeviceMAC:     b.devMAC,
		MeterMAC:      b.meterMAC,
		EZSPVer:       b.ezspVer,
		StackVer:      b.stackVerStr,
		Channel:       b.channel,
		PanID:         fmt.Sprintf("0x%04x", b.panID),
		NCPReady:      b.ncpReady,
		NCPError:      b.ncpErrStr,
		AutoJoining:   b.autoJoining,
		InstallCode:   b.installCode,
		MQTTBroker:    broker,
		MQTTConnected: mqUp,
		MQTTError:     mqErr,
		StealthLED:    b.sysMon.IsStealth(),
		Meter:         b.meterState,
		System:        b.sysStats,
	}
}

func (b *Bridge) isZigbeeOnline() bool {
	b.stateMu.RLock()
	defer b.stateMu.RUnlock()
	return b.ncpReady && !b.meterState.LastUpdate.IsZero() && time.Since(b.meterState.LastUpdate) < 90*time.Second
}

func (b *Bridge) setStealthLED(on bool) error {
	if err := b.sysMon.SetStealth(on); err != nil {
		return err
	}
	if !on {
		b.sysMon.SyncAutoLEDs(b.isZigbeeOnline())
	}
	return nil
}

func (b *Bridge) handleMQTTCommand(baseTopic, topic string, payload []byte, retained bool) {
	cmd := strings.TrimPrefix(topic, baseTopic+"/cmd/")
	val := strings.TrimSpace(string(payload))
	switch {
	case cmd == "led/stealth":
		on := strings.EqualFold(val, "ON") || val == "1" || strings.EqualFold(val, "true")
		if err := b.setStealthLED(on); err != nil {
			log.Printf("mqtt stealth led error: %v", err)
			return
		}
		b.publishSystemStats()
	case strings.HasPrefix(cmd, "led/"):
		ledName := strings.TrimPrefix(cmd, "led/")
		on := strings.EqualFold(val, "ON") || val == "1" || strings.EqualFold(val, "true")
		if err := b.sysMon.SetLED(ledName, on); err != nil {
			log.Printf("mqtt led %s error: %v", ledName, err)
			return
		}
		b.publishSystemStats()
	case cmd == "reboot" && strings.EqualFold(val, "PRESS"):
		if retained {
			log.Printf("mqtt: ignoring retained reboot command to prevent reboot loop")
			return
		}
		log.Printf("mqtt: reboot requested via Home Assistant")
		go func() {
			time.Sleep(500 * time.Millisecond)
			_ = sysmon.Reboot()
		}()
	}
}

func (b *Bridge) publishSystemStats() {
	st := b.sysMon.Sample()
	b.stateMu.Lock()
	b.sysStats = st
	b.stateMu.Unlock()
	if mc := b.mqttPtr.Load(); mc != nil {
		if raw, err := json.Marshal(st); err == nil {
			_ = mc.Publish(mc.BaseTopic()+"/system", raw, true)
		}
	}
}

func (b *Bridge) reloadMQTT(ctx context.Context) {
	b.mqttMu.Lock()
	defer b.mqttMu.Unlock()
	if b.mqttCancel != nil {
		b.mqttCancel()
		b.mqttCancel = nil
	}
	b.mqttPtr.Store(nil)

	b.cfgMu.Lock()
	mCfg := b.cfg.MQTT
	b.cfgMu.Unlock()
	if mCfg.Broker == "" {
		return
	}

	b.stateMu.RLock()
	dMAC := b.devMAC
	b.stateMu.RUnlock()
	if dMAC == "" {
		dMAC = "eagle3"
	}
	devID := "eagle3_" + strings.TrimPrefix(dMAC, "0x")
	mctx, cancel := context.WithCancel(ctx)
	b.mqttCancel = cancel

	mc := mqtt.NewClient(
		mCfg,
		func(c *mqtt.Client) {
			mqtt.PublishHADiscovery(c, devID, version)
			_ = c.Subscribe(c.BaseTopic() + "/cmd/#")
		},
		func(topic string, payload []byte, retained bool) {
			b.handleMQTTCommand(mCfg.BaseTopic, topic, payload, retained)
		},
	)
	b.mqttPtr.Store(mc)
	go mc.Run(mctx)
}

func (b *Bridge) getConfigPayload() httpapi.ConfigPayload {
	netCfg := sysmon.ReadNetworkConfig()
	b.cfgMu.Lock()
	mqttCopy := b.cfg.MQTT
	icCopy := b.cfg.InstallCode
	b.cfgMu.Unlock()
	mqttCopy.Password = ""
	ac := b.authMgr.Config()
	return httpapi.ConfigPayload{
		Network:     &netCfg,
		MQTT:        &mqttCopy,
		LegacyAPI:   &httpapi.LegacyAPIConfig{User: ac.LegacyAPIUser},
		InstallCode: &icCopy,
	}
}

func (b *Bridge) saveConfigPayload(ctx context.Context, p httpapi.ConfigPayload) error {
	if p.InstallCode != nil {
		_, norm, err := zcl.ParseInstallCodeHex(*p.InstallCode)
		if err != nil {
			return err
		}
		b.cfgMu.Lock()
		b.cfg.InstallCode = norm
		err = b.persistConfigLocked()
		b.cfgMu.Unlock()
		if err != nil {
			return err
		}
		b.stateMu.Lock()
		b.installCode = norm
		b.stateMu.Unlock()
	}
	if p.Network != nil {
		if err := sysmon.ApplyNetworkConfig(*p.Network); err != nil {
			return err
		}
	}
	if p.MQTT != nil {
		b.cfgMu.Lock()
		b.cfg.MQTT.Broker = strings.TrimSpace(p.MQTT.Broker)
		b.cfg.MQTT.UseTLS = p.MQTT.UseTLS
		b.cfg.MQTT.TLSInsecureSkipVerify = p.MQTT.TLSInsecureSkipVerify
		b.cfg.MQTT.DisableMeterEntities = p.MQTT.DisableMeterEntities
		b.cfg.MQTT.Username = strings.TrimSpace(p.MQTT.Username)
		if p.MQTT.Password != "" {
			b.cfg.MQTT.Password = p.MQTT.Password
		}
		if p.MQTT.BaseTopic != "" {
			b.cfg.MQTT.BaseTopic = strings.TrimSpace(p.MQTT.BaseTopic)
		}
		err := b.persistConfigLocked()
		b.cfgMu.Unlock()
		if err != nil {
			return err
		}
		b.reloadMQTT(ctx)
	}
	return nil
}

func (b *Bridge) runTelemetryLoop(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			b.stateMu.RLock()
			zbUp := b.ncpReady && !b.meterState.LastUpdate.IsZero() && time.Since(b.meterState.LastUpdate) < 90*time.Second
			b.stateMu.RUnlock()
			b.sysMon.SyncAutoLEDs(zbUp)
			b.publishSystemStats()
		}
	}
}

func (b *Bridge) runNCPSession(ctx context.Context) error {
	ser, err := ash.OpenSerial(b.cfg.SerialDevice, b.cfg.BaudRate, b.cfg.XonXoff)
	if err != nil {
		return fmt.Errorf("open serial: %w", err)
	}
	tr := ash.NewTransport(ser)
	ncp := ezsp.NewClient(tr)
	b.ncpPtr.Store(ncp)
	defer func() {
		b.ncpPtr.CompareAndSwap(ncp, nil)
		_ = ncp.Close()
	}()

	initCtx, initCancel := context.WithTimeout(ctx, 20*time.Second)
	err = ncp.InitSmartEnergy(initCtx)
	if err != nil {
		initCancel()
		return fmt.Errorf("InitSmartEnergy: %w", err)
	}
	eui, _ := ncp.GetEui64(initCtx)
	netState, _ := ncp.NetworkState(initCtx)
	netParams, _ := ncp.GetNetworkParameters(initCtx)

	var factoryICRaw []byte
	var icHex string
	b.stateMu.RLock()
	savedIC := b.installCode
	b.stateMu.RUnlock()
	if savedIC != "" {
		if _, norm, perr := zcl.ParseInstallCodeHex(savedIC); perr == nil {
			icHex = norm
		}
	} else if tok, err := ncp.GetMfgToken(initCtx, ezsp.MfgTokenInstallationCode); err == nil {
		if raw, formatted, perr := zcl.ParseMfgInstallCode(tok); perr == nil {
			factoryICRaw = raw
			icHex = formatted
			log.Printf("ezsp: factory install code loaded (%d bytes)", len(raw))
		}
	}
	initCancel()

	sv := ncp.StackVersion()
	dMAC := formatEUI64BE(eui)
	mMAC := formatEUI64BE(netParams.ExtPanID)
	svStr := fmt.Sprintf("%d.%d.%d.%d", (sv>>12)&0xF, (sv>>8)&0xF, (sv>>4)&0xF, sv&0xF)
	isUnpaired := netState == 0x00

	b.stateMu.Lock()
	b.devMAC = dMAC
	b.meterMAC = mMAC
	b.ezspVer = ncp.ProtocolVersion()
	b.stackVerStr = svStr
	b.channel = netParams.RadioChannel
	b.panID = netParams.PanID
	b.ncpReady = !isUnpaired
	b.autoJoining = isUnpaired
	b.installCode = icHex
	b.ncpErrStr = ""
	b.stateMu.Unlock()

	if isUnpaired {
		log.Printf("NCP ready (UNPAIRED / NO_NETWORK): EZSP v%d stack=%s dev=%s — auto-join scan active",
			ncp.ProtocolVersion(), svStr, dMAC)
	} else {
		log.Printf("NCP ready: EZSP v%d stack=%s dev=%s meter=%s ch=%d pan=0x%04x",
			ncp.ProtocolVersion(), svStr, dMAC, mMAC, netParams.RadioChannel, netParams.PanID)
	}

	b.mqttOnce.Do(func() { b.reloadMQTT(ctx) })

	cbke := zcl.NewCBKEHandler(ncp, func(cctx context.Context, dest uint16, dstEP byte, payload []byte) error {
		aps := ezsp.APSFrame{
			ProfileID:           zcl.ProfileSmartEnergy,
			ClusterID:           zcl.ClusterKeyEstablishment,
			SourceEndpoint:      1,
			DestinationEndpoint: dstEP,
			Options:             0x0140,
		}
		_, err := ncp.SendUnicast(cctx, dest, aps, 0xCB, payload)
		return err
	})

	var loggedFirstMeter atomic.Bool
	ncp.SetIncomingHandler(func(msg ezsp.IncomingMessage) {
		switch msg.APS.ClusterID {
		case zcl.ClusterSimpleMetering:
			_, attrs, err := zcl.ParseReadAttributesResponse(msg.Payload)
			if err != nil {
				log.Printf("zcl 0x0702 parse err: %v", err)
				return
			}
			b.stateMu.Lock()
			b.meterState.LastLQI = msg.LastHopLQI
			b.meterState.LastRSSI = msg.LastHopRSSI
			updated := b.meterState.ApplyMeterAttrs(attrs, time.Now())
			msCopy := b.meterState
			b.stateMu.Unlock()
			if updated {
				b.sysMon.SyncAutoLEDs(true)
				if msCopy.ReadyToPublish() {
					if loggedFirstMeter.CompareAndSwap(false, true) {
						log.Printf("meter online: demand=%dW delivered=%.3fkWh received=%.3fkWh lqi=%d rssi=%ddBm",
							msCopy.DemandWatts, msCopy.DeliveredKWh, msCopy.ReceivedKWh, msCopy.LastLQI, msCopy.LastRSSI)
					}
					if mc := b.mqttPtr.Load(); mc != nil {
						if raw, err := json.Marshal(msCopy); err == nil {
							_ = mc.Publish(mc.BaseTopic()+"/meter", raw, true)
						}
					}
				}
			}

		case zcl.ClusterKeyEstablishment:
			go func() {
				cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
				defer cancel()
				if err := cbke.HandleIncoming(cctx, msg.Sender, msg.APS.SourceEndpoint, msg.Payload); err != nil {
					log.Printf("cbke handle error: %v", err)
				}
			}()
		}
	})

	ncp.SetStackStatusHandler(func(st byte) {
		log.Printf("ezsp: stackStatusHandler status=0x%02x", st)
		if st == ezsp.StatusNetworkUp {
			b.stateMu.RLock()
			wasJoining := b.autoJoining
			b.stateMu.RUnlock()
			if wasJoining {
				go func() {
					jctx, cancel := context.WithTimeout(ctx, 30*time.Second)
					defer cancel()
					if np, err := ncp.GetNetworkParameters(jctx); err == nil {
						b.stateMu.Lock()
						b.meterMAC = formatEUI64BE(np.ExtPanID)
						b.channel = np.RadioChannel
						b.panID = np.PanID
						b.ncpReady = true
						b.autoJoining = false
						b.stateMu.Unlock()
						log.Printf("zigbee: joined smart meter ch=%d pan=0x%04x meter=%s — starting CBKE 163k1",
							np.RadioChannel, np.PanID, formatEUI64BE(np.ExtPanID))
					}
					if err := cbke.StartInitiator(jctx, 0x0000, 1); err != nil {
						log.Printf("zigbee: post-join CBKE initiator error: %v", err)
					}
				}()
			}
		}
	})

	var zclSeq byte
	var consecutiveErrs int
	readMeterAttrs := func(attrIDs ...uint16) error {
		b.stateMu.RLock()
		joining := b.autoJoining
		b.stateMu.RUnlock()
		if joining {
			return nil
		}
		zclSeq++
		payload := zcl.BuildReadAttributes(zclSeq, attrIDs...)
		aps := ezsp.APSFrame{
			ProfileID:           zcl.ProfileSmartEnergy,
			ClusterID:           zcl.ClusterSimpleMetering,
			SourceEndpoint:      1,
			DestinationEndpoint: 1,
			Options:             0x0160,
		}
		pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		st, err := ncp.SendUnicast(pctx, 0x0000, aps, zclSeq, payload)
		if err != nil {
			consecutiveErrs++
			log.Printf("poll meter err (%d/5): %v", consecutiveErrs, err)
			if consecutiveErrs >= 5 {
				return fmt.Errorf("5 consecutive NCP TX errors: %w", err)
			}
			return nil
		}
		if st != ezsp.StatusSuccess {
			log.Printf("poll meter sendUnicast status=0x%02x", st)
		}
		consecutiveErrs = 0
		return nil
	}

	tryAutoJoin := func() {
		var rawCode []byte
		b.stateMu.RLock()
		saved := b.installCode
		b.stateMu.RUnlock()
		if saved != "" {
			if r, _, err := zcl.ParseInstallCodeHex(saved); err == nil {
				rawCode = r
			}
		}
		if len(rawCode) == 0 {
			rawCode = factoryICRaw
		}
		if len(rawCode) == 0 {
			log.Printf("auto-join: no Install Code configured (enter 16-char hex in System -> Zigbee Pairing Info)")
			return
		}
		jctx, jcancel := context.WithTimeout(ctx, 25*time.Second)
		defer jcancel()
		ns, err := ncp.NetworkState(jctx)
		if err != nil || ns != 0x00 {
			return
		}
		linkKey, err := zcl.DeriveInstallCodeLinkKey(rawCode)
		if err != nil {
			log.Printf("auto-join: link key derivation failed: %v", err)
			return
		}
		if err := ncp.SetInitialSecurityState(jctx, linkKey); err != nil {
			log.Printf("auto-join: setInitialSecurityState failed: %v", err)
			return
		}
		nets, err := ncp.ScanActiveNetworks(jctx, ezsp.AllZigbeeChannels)
		if err != nil {
			log.Printf("auto-join: active scan err: %v", err)
			return
		}
		var best *ezsp.FoundNetwork
		for i := range nets {
			n := &nets[i]
			if !n.AllowingJoin {
				continue
			}
			if best == nil || n.RSSI > best.RSSI {
				best = n
			}
		}
		if best == nil {
			log.Printf("auto-join: scanned %d networks, none allowing join (waiting for utility pairing window)", len(nets))
			return
		}
		log.Printf("auto-join: found open network ch=%d pan=0x%04x rssi=%ddBm — joining...", best.Channel, best.PanID, best.RSSI)
		if err := ncp.JoinNetwork(jctx, *best); err != nil {
			log.Printf("auto-join: joinNetwork failed: %v", err)
		}
	}

	if isUnpaired {
		go func() {
			time.Sleep(3 * time.Second)
			tryAutoJoin()
		}()
	} else {
		_ = readMeterAttrs(zcl.AttrUnitOfMeasure, zcl.AttrMultiplier, zcl.AttrDivisor)
		time.Sleep(500 * time.Millisecond)
		_ = readMeterAttrs(zcl.AttrInstantDemand)
		time.Sleep(500 * time.Millisecond)
		_ = readMeterAttrs(zcl.AttrSummationDelivered, zcl.AttrSummationReceived)
	}

	demandTick := time.NewTicker(time.Duration(b.cfg.DemandPollSec) * time.Second)
	summTick := time.NewTicker(time.Duration(b.cfg.SummationPollSec) * time.Second)
	fmtTick := time.NewTicker(time.Duration(b.cfg.FormatPollSec) * time.Second)
	wdTick := time.NewTicker(45 * time.Second)
	defer demandTick.Stop()
	defer summTick.Stop()
	defer fmtTick.Stop()
	defer wdTick.Stop()

	sessionStart := time.Now()
	var lastRejoin, lastCbke time.Time
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-demandTick.C:
			if err := readMeterAttrs(zcl.AttrInstantDemand); err != nil {
				return err
			}
		case <-summTick.C:
			if err := readMeterAttrs(zcl.AttrSummationDelivered, zcl.AttrSummationReceived); err != nil {
				return err
			}
		case <-fmtTick.C:
			if err := readMeterAttrs(zcl.AttrUnitOfMeasure, zcl.AttrMultiplier, zcl.AttrDivisor); err != nil {
				return err
			}
		case <-wdTick.C:
			wdCtx, wdCancel := context.WithTimeout(ctx, 10*time.Second)
			ns, nsErr := ncp.NetworkState(wdCtx)
			b.stateMu.RLock()
			last := b.meterState.LastUpdate
			b.stateMu.RUnlock()
			ref := last
			if ref.IsZero() {
				ref = sessionStart
			}

			if nsErr == nil && ns == 0x00 {
				wdCancel()
				b.stateMu.Lock()
				b.autoJoining = true
				b.ncpReady = false
				b.stateMu.Unlock()
				go tryAutoJoin()
				continue
			}

			if nsErr == nil && ns == 0x03 && time.Since(lastRejoin) > 2*time.Minute {
				lastRejoin = time.Now()
				log.Printf("watchdog: joined with no parent (state=0x03) — triggering secure rejoin")
				if err := ncp.FindAndRejoinNetwork(wdCtx, true, 0); err != nil {
					log.Printf("watchdog: secure rejoin error: %v", err)
				}
			} else if nsErr == nil && ns == 0x02 && time.Since(ref) > 2*time.Minute && time.Since(lastCbke) > 10*time.Minute {
				lastCbke = time.Now()
				log.Printf("watchdog: no meter data for %s while joined — initiating CBKE 163k1 re-key", time.Since(ref).Round(time.Second))
				go func() {
					cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
					defer cancel()
					if err := cbke.StartInitiator(cctx, 0x0000, 1); err != nil {
						log.Printf("watchdog: CBKE initiator error: %v", err)
					}
				}()
			}
			wdCancel()

			if time.Since(ref) > 5*time.Minute {
				return fmt.Errorf("watchdog: no meter update for %s", time.Since(ref).Round(time.Second))
			}
		}
	}
}

func main() {
	log.SetOutput(os.Stdout)
	debug.SetMemoryLimit(8 << 20)

	cfgPath := flag.String("config", "/etc/eagle3-bridge.json", "path to JSON config file")
	httpAddr := flag.String("http", "", "override HTTP listen address (e.g. :80)")
	devPath := flag.String("device", "", "override serial device (default /dev/ttyS1)")
	flag.Parse()

	cfg := defaultConfig()
	if *cfgPath != "" {
		if raw, err := os.ReadFile(*cfgPath); err == nil {
			if err := json.Unmarshal(raw, &cfg); err != nil {
				log.Fatalf("parse config %s: %v", *cfgPath, err)
			}
		} else if !os.IsNotExist(err) {
			log.Fatalf("read config %s: %v", *cfgPath, err)
		}
	}
	if *httpAddr != "" {
		cfg.HTTPListen = *httpAddr
	}
	if *devPath != "" {
		cfg.SerialDevice = *devPath
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log.Printf("eagle3-bridge v%s starting (device=%s baud=%d http=%s https=%s)", version, cfg.SerialDevice, cfg.BaudRate, cfg.HTTPListen, cfg.HTTPSListen)

	bridge := newBridge(*cfgPath, cfg)
	bridge.sysMon.SyncAutoLEDs(false)

	apiSrv := httpapi.NewServer(bridge.authMgr, bridge.snapshot, bridge.sysMon.SetLED, bridge.setStealthLED, sysmon.Reboot)
	apiSrv.SetConfigHandlers(
		bridge.getConfigPayload,
		func(p httpapi.ConfigPayload) error { return bridge.saveConfigPayload(ctx, p) },
	)
	apiSrv.SetServiceHandlers(
		func() {
			log.Printf("service restart requested via Web Console (procd will respawn)")
			stop()
		},
		func() error {
			c := bridge.ncpPtr.Load()
			if c == nil {
				return fmt.Errorf("NCP not connected")
			}
			log.Printf("WARNING: explicit Zigbee unpair confirmed by user — leaving network & clearing keys")
			uctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			if err := c.LeaveAndClearKeys(uctx); err != nil {
				return err
			}
			bridge.stateMu.Lock()
			bridge.ncpReady = false
			bridge.autoJoining = true
			bridge.meterState = zcl.MeterState{}
			bridge.stateMu.Unlock()
			bridge.sysMon.SyncAutoLEDs(false)
			return nil
		},
	)

	mainHandler := apiSrv.Handler()
	httpHandler := mainHandler
	if cfg.HTTPSListen != "" {
		tlsCert, err := httpapi.EnsureSelfSignedCert(cfg.TLSCertPath, cfg.TLSKeyPath, bridge.sysStats.Hostname)
		if err != nil {
			log.Printf("tls: cert init failed (%v); falling back to HTTP only", err)
		} else {
			httpsServer := &http.Server{
				Addr:              cfg.HTTPSListen,
				Handler:           mainHandler,
				ReadHeaderTimeout: 5 * time.Second,
				ReadTimeout:       15 * time.Second,
				WriteTimeout:      15 * time.Second,
				IdleTimeout:       60 * time.Second,
				TLSConfig: &tls.Config{
					MinVersion:   tls.VersionTLS12,
					Certificates: []tls.Certificate{tlsCert},
				},
			}
			httpHandler = httpapi.HTTPToHTTPSHandler(cfg.HTTPSListen, mainHandler)
			go func() {
				log.Printf("https: listening on %s (self-signed ECDSA P-256)", cfg.HTTPSListen)
				if err := httpsServer.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
					log.Printf("https server error: %v", err)
				}
			}()
			defer func() {
				sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = httpsServer.Shutdown(sctx)
			}()
		}
	}

	httpServer := &http.Server{
		Addr:              cfg.HTTPListen,
		Handler:           httpHandler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("http server error: %v", err)
		}
	}()
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(sctx)
	}()

	go bridge.runTelemetryLoop(ctx)

	for ctx.Err() == nil {
		err := bridge.runNCPSession(ctx)
		if ctx.Err() != nil {
			break
		}
		bridge.stateMu.Lock()
		bridge.ncpReady = false
		if err != nil {
			bridge.ncpErrStr = err.Error()
		}
		bridge.stateMu.Unlock()
		bridge.sysMon.SyncAutoLEDs(false)
		log.Printf("NCP session ended (%v); reconnecting in 5s...", err)
		select {
		case <-time.After(5 * time.Second):
		case <-ctx.Done():
		}
	}
	log.Printf("eagle3-bridge shutting down cleanly")
}
