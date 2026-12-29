package httpapi

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"eagle3-bridge/internal/mqtt"
	"eagle3-bridge/internal/sysmon"
	"eagle3-bridge/internal/zcl"
)

//go:embed ui.html
var uiHTML []byte

// Snapshot is returned by GET /api/status and used to render legacy XML.
type Snapshot struct {
	Version       string         `json:"version"`
	DeviceMAC     string         `json:"device_mac"`
	MeterMAC      string         `json:"meter_mac"`
	EZSPVer       byte           `json:"ezsp_version"`
	StackVer      string         `json:"stack_version"`
	Channel       byte           `json:"channel"`
	PanID         string         `json:"pan_id"`
	NCPReady      bool           `json:"ncp_ready"`
	NCPError      string         `json:"ncp_error,omitempty"`
	AutoJoining   bool           `json:"auto_joining"`
	InstallCode   string         `json:"install_code,omitempty"`
	MQTTBroker    string         `json:"mqtt_broker,omitempty"`
	MQTTConnected bool           `json:"mqtt_connected"`
	MQTTError     string         `json:"mqtt_error,omitempty"`
	StealthLED    bool           `json:"stealth_led"`
	Meter         zcl.MeterState `json:"meter"`
	System        sysmon.Stats   `json:"system"`
}

// LegacyAPIConfig exposes non-secret Legacy XML API auth settings to the UI.
type LegacyAPIConfig struct {
	User string `json:"user"`
	Pass string `json:"pass,omitempty"` // write-only
}

// ConfigPayload is exchanged on GET/POST /api/config.
type ConfigPayload struct {
	Network     *sysmon.NetworkConfig `json:"network,omitempty"`
	MQTT        *mqtt.Config          `json:"mqtt,omitempty"`
	LegacyAPI   *LegacyAPIConfig      `json:"legacy_api,omitempty"`
	InstallCode *string               `json:"install_code,omitempty"`
}

// Server serves Web UI, authenticated JSON/config/SSH-key APIs, and backwards-compatible Rainforest XML.
type Server struct {
	auth            *AuthManager
	getSnap         func() Snapshot
	setLED          func(name string, on bool) error
	setStealth      func(stealth bool) error
	onReboot        func() error
	onRestart       func()
	onUnpair        func() error
	getConfig       func() ConfigPayload
	saveConfig      func(ConfigPayload) error
	sshKeyPath      string
	fwMu            sync.Mutex
	fwPath          string
	fwState         stagedFirmware
	sysupgradeTest  func(string) (string, error)
	sysupgradeApply func(string, bool) error
	memAvailFn      func() (int64, error)
}

func NewServer(
	auth *AuthManager,
	getSnap func() Snapshot,
	setLED func(name string, on bool) error,
	setStealth func(stealth bool) error,
	onReboot func() error,
) *Server {
	return &Server{
		auth:       auth,
		getSnap:    getSnap,
		setLED:     setLED,
		setStealth: setStealth,
		onReboot:   onReboot,
	}
}

func (s *Server) SetConfigHandlers(get func() ConfigPayload, save func(ConfigPayload) error) {
	s.getConfig = get
	s.saveConfig = save
}

func (s *Server) SetServiceHandlers(onRestart func(), onUnpair func() error) {
	s.onRestart = onRestart
	s.onUnpair = onUnpair
}

func (s *Server) SetSSHKeyPath(path string) { s.sshKeyPath = path }

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleUI)
	mux.HandleFunc("/api/auth/me", s.handleAuthMe)
	mux.HandleFunc("/api/auth/login", s.handleLogin)
	mux.HandleFunc("/api/auth/logout", s.handleLogout)
	mux.HandleFunc("/api/auth/password", s.requireAuth(false, s.handleChangePassword))
	mux.HandleFunc("/api/status", s.requireAuth(false, s.handleStatus))
	mux.HandleFunc("/api/config", s.requireAuth(true, s.handleConfig))
	mux.HandleFunc("/api/led", s.requireAuth(true, s.handleLED))
	mux.HandleFunc("/api/ssh-keys", s.requireAuth(true, s.handleSSHKeys))
	mux.HandleFunc("/api/restart", s.requireAuth(true, s.handleRestart))
	mux.HandleFunc("/api/reboot", s.requireAuth(true, s.handleReboot))
	mux.HandleFunc("/api/zigbee/unpair", s.requireAuth(true, s.handleZigbeeUnpair))
	mux.HandleFunc("/api/sysupgrade/upload", s.requireAuth(true, s.handleSysupgradeUpload))
	mux.HandleFunc("/api/sysupgrade/cancel", s.requireAuth(true, s.handleSysupgradeCancel))
	mux.HandleFunc("/api/sysupgrade/apply", s.requireAuth(true, s.handleSysupgradeApply))
	mux.HandleFunc("/cgi-bin/post_manager", s.handlePostManager)
	return mux
}

func (s *Server) requireAuth(blockIfMustChange bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
			http.Error(w, "cross-site POST rejected", http.StatusForbidden)
			return
		}
		if s.auth != nil {
			if _, ok := s.auth.Authenticate(r); !ok {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if blockIfMustChange && s.auth.MustChange() {
				http.Error(w, "password change required before modifying device settings", http.StatusForbidden)
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(uiHTML)
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if s.auth == nil {
		_ = json.NewEncoder(w).Encode(map[string]any{"authenticated": true, "user": "admin", "must_change_password": false})
		return
	}
	u, ok := s.auth.Authenticate(r)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"authenticated":        ok,
		"user":                 u,
		"must_change_password": s.auth.MustChange(),
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
		http.Error(w, "cross-site POST rejected", http.StatusForbidden)
		return
	}
	if s.auth != nil && !s.auth.AllowLoginAttempt(r.RemoteAddr) {
		http.Error(w, "too many failed login attempts, wait 1 minute", http.StatusTooManyRequests)
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if s.auth != nil && !s.auth.CheckLogin(req.Username, req.Password) {
		s.auth.RecordLoginFailure(r.RemoteAddr)
		http.Error(w, "invalid username or password", http.StatusUnauthorized)
		return
	}
	if s.auth != nil {
		s.auth.IssueSessionCookie(w, r, req.Username)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":                   true,
		"must_change_password": s.auth != nil && s.auth.MustChange(),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
		http.Error(w, "cross-site POST rejected", http.StatusForbidden)
		return
	}
	if s.auth != nil {
		s.auth.ClearSessionCookie(w, r)
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}` + "\n"))
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if s.auth != nil {
		if err := s.auth.ChangePassword(req.CurrentPassword, req.NewPassword); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}` + "\n"))
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.getSnap())
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if s.getConfig == nil {
			http.Error(w, "config not enabled", http.StatusNotImplemented)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.getConfig())
	case http.MethodPost:
		if s.saveConfig == nil {
			http.Error(w, "config not enabled", http.StatusNotImplemented)
			return
		}
		var req ConfigPayload
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if req.LegacyAPI != nil && s.auth != nil {
			if err := s.auth.SetLegacyAuth(req.LegacyAPI.User, req.LegacyAPI.Pass); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
		if err := s.saveConfig(req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}` + "\n"))
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleSSHKeys(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"keys": sysmon.ReadSSHKeys(s.sshKeyPath),
		})
	case http.MethodPost:
		var req struct {
			Keys string `json:"keys"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if err := sysmon.WriteSSHKeys(s.sshKeyPath, req.Keys); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}` + "\n"))
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleLED(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Name    string `json:"name"`
		On      bool   `json:"on"`
		Stealth *bool  `json:"stealth"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	var err error
	if req.Stealth != nil && s.setStealth != nil {
		err = s.setStealth(*req.Stealth)
	} else {
		err = s.setLED(req.Name, req.On)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}` + "\n"))
}

func (s *Server) handleRestart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true,"restarting":true}` + "\n"))
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	if s.onRestart != nil {
		go func() {
			time.Sleep(300 * time.Millisecond)
			s.onRestart()
		}()
	}
}

func (s *Server) handleZigbeeUnpair(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Confirm string `json:"confirm"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 512)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if req.Confirm != "RESET" {
		http.Error(w, `confirmation required: type exact "RESET"`, http.StatusBadRequest)
		return
	}
	if s.onUnpair == nil {
		http.Error(w, "unpair handler not configured", http.StatusNotImplemented)
		return
	}
	if err := s.onUnpair(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true,"unpaired":true}` + "\n"))
}

func (s *Server) handleReboot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true,"rebooting":true}` + "\n"))
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	if s.onReboot != nil {
		go func() {
			time.Sleep(500 * time.Millisecond)
			_ = s.onReboot()
		}()
	}
}

// handlePostManager implements the Rainforest EAGLE Local API XML subset used by
// Home Assistant's built-in rainforest_eagle integration.
func (s *Server) handlePostManager(w http.ResponseWriter, r *http.Request) {
	if s.auth != nil && !s.auth.CheckLegacyRequest(r) {
		w.Header().Set("WWW-Authenticate", `Basic realm="EAGLE-3 Local API"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
	body := string(bodyBytes)
	snap := s.getSnap()

	// Zigbee epoch is 2000-01-01 00:00:00 UTC (946684800 Unix)
	zbNow := uint32(0)
	if t := snap.Meter.LastUpdate; !t.IsZero() && t.Unix() > 946684800 {
		zbNow = uint32(t.Unix() - 946684800)
	}
	mult := snap.Meter.Multiplier
	if mult == 0 {
		mult = 1
	}
	div := snap.Meter.Divisor
	if div == 0 {
		div = 1000
	}
	connStatus := "Connected"
	if !snap.NCPReady || snap.Meter.LastUpdate.IsZero() || time.Since(snap.Meter.LastUpdate) > 90*time.Second {
		connStatus = "Disconnected"
	}

	w.Header().Set("Content-Type", "text/xml")
	switch {
	case strings.Contains(body, "device_list"):
		fmt.Fprintf(w, `<DeviceList><Device><DeviceDetails><Name>Electric Meter</Name><HardwareAddress>%s</HardwareAddress><NetworkInterface>0x0000000000000000</NetworkInterface><Protocol>Zigbee</Protocol><NetworkAddress>0x0000</NetworkAddress><Manufacturer>Utility</Manufacturer><ModelId>electric_meter</ModelId><LastContact>0x%08x</LastContact><ConnectionStatus>%s</ConnectionStatus></DeviceDetails></Device></DeviceList>`,
			snap.MeterMAC, zbNow, connStatus)

	case strings.Contains(body, "device_query"):
		var vars strings.Builder
		if snap.Meter.HasFormatting && snap.Meter.HasDemand {
			fmt.Fprintf(&vars, `<Variable><Name>zigbee:InstantaneousDemand</Name><Value>%.3f</Value><Units>kW</Units></Variable>`,
				float64(snap.Meter.DemandWatts)/1000.0)
		}
		if snap.Meter.HasFormatting && snap.Meter.HasDelivered {
			fmt.Fprintf(&vars, `<Variable><Name>zigbee:CurrentSummationDelivered</Name><Value>%.3f</Value><Units>kWh</Units></Variable>`,
				snap.Meter.DeliveredKWh)
		}
		if snap.Meter.HasFormatting && snap.Meter.HasReceived {
			fmt.Fprintf(&vars, `<Variable><Name>zigbee:CurrentSummationReceived</Name><Value>%.3f</Value><Units>kWh</Units></Variable>`,
				snap.Meter.ReceivedKWh)
		}
		fmt.Fprintf(w, `<Device><DeviceDetails><Name>Electric Meter</Name><HardwareAddress>%s</HardwareAddress><ConnectionStatus>%s</ConnectionStatus></DeviceDetails><Components><Component><Name>Main</Name><Variables>%s</Variables></Component></Components></Device>`,
			snap.MeterMAC, connStatus, vars.String())

	case strings.Contains(body, "get_instantaneous_demand"):
		if !snap.Meter.HasFormatting || !snap.Meter.HasDemand {
			http.Error(w, "meter demand not ready", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintf(w, `<InstantaneousDemand><DeviceMacId>%s</DeviceMacId><MeterMacId>%s</MeterMacId><TimeStamp>0x%08x</TimeStamp><Demand>0x%06x</Demand><Multiplier>0x%08x</Multiplier><Divisor>0x%08x</Divisor><DigitsRight>0x03</DigitsRight><DigitsLeft>0x06</DigitsLeft><SuppressLeadingZero>Y</SuppressLeadingZero></InstantaneousDemand>`,
			snap.DeviceMAC, snap.MeterMAC, zbNow, uint32(snap.Meter.RawDemand)&0xFFFFFF, mult, div)

	case strings.Contains(body, "get_current_summation"):
		if !snap.Meter.HasFormatting || !snap.Meter.HasDelivered {
			http.Error(w, "meter summation not ready", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintf(w, `<CurrentSummationDelivered><DeviceMacId>%s</DeviceMacId><MeterMacId>%s</MeterMacId><TimeStamp>0x%08x</TimeStamp><SummationDelivered>0x%012x</SummationDelivered><SummationReceived>0x%012x</SummationReceived><Multiplier>0x%08x</Multiplier><Divisor>0x%08x</Divisor><DigitsRight>0x03</DigitsRight><DigitsLeft>0x06</DigitsLeft><SuppressLeadingZero>Y</SuppressLeadingZero></CurrentSummationDelivered>`,
			snap.DeviceMAC, snap.MeterMAC, zbNow, snap.Meter.RawSummationDelivered, snap.Meter.RawSummationReceived, mult, div)

	default:
		fmt.Fprintf(w, `<NetworkInfo><DeviceMacId>%s</DeviceMacId><CoordMacId>%s</CoordMacId><Status>%s</Status><Channel>%d</Channel><ShortAddr>0x0000</ShortAddr><LinkStrength>0x%02x</LinkStrength></NetworkInfo>`,
			snap.DeviceMAC, snap.MeterMAC, connStatus, snap.Channel, snap.Meter.LastLQI)
	}
}
