package sysmon

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// Stats holds Linux host diagnostic metrics for Home Assistant.
type Stats struct {
	Hostname     string          `json:"hostname"`
	IPAddress    string          `json:"ip_address"`
	UptimeSec    uint64          `json:"uptime_sec"`
	CPUPercent   float64         `json:"cpu_percent"`
	Load1m       float64         `json:"load_1m"`
	MemTotalKB   uint64          `json:"mem_total_kb"`
	MemAvailKB   uint64          `json:"mem_avail_kb"`
	MemUsedPct   float64         `json:"mem_used_pct"`
	OverlayFreeB uint64          `json:"overlay_free_bytes"`
	DataFreeB    uint64          `json:"data_free_bytes"`
	StealthLED   bool            `json:"stealth_led"`
	LEDs         map[string]bool `json:"leds"`
}

// Monitor samples /proc and /sys metrics and controls EAGLE-3 GPIO LEDs & reboot.
type Monitor struct {
	ledBase  string
	ledNames []string

	mu        sync.Mutex
	prevTotal uint64
	prevIdle  uint64
	stealth   bool
	lastLED   map[string]bool
}

func NewMonitor() *Monitor {
	return &Monitor{
		ledBase:  "/sys/class/leds",
		ledNames: []string{"pwrled", "errled", "zigbee"},
		lastLED:  make(map[string]bool, 3),
	}
}

func (m *Monitor) Sample() Stats {
	host, _ := os.Hostname()
	s := Stats{
		Hostname:     host,
		IPAddress:    primaryIPv4(),
		UptimeSec:    readUptime(),
		CPUPercent:   m.readCPUPercent(),
		Load1m:       readLoad1m(),
		OverlayFreeB: diskFree("/overlay"),
		DataFreeB:    diskFree("/data"),
		StealthLED:   m.IsStealth(),
		LEDs:         make(map[string]bool, len(m.ledNames)),
	}
	s.MemTotalKB, s.MemAvailKB = readMemInfo()
	if s.MemTotalKB > 0 {
		used := s.MemTotalKB - s.MemAvailKB
		s.MemUsedPct = float64(used*1000/s.MemTotalKB) / 10.0
	}
	for _, name := range m.ledNames {
		s.LEDs[name] = m.GetLED(name)
	}
	return s
}

func (m *Monitor) GetLED(name string) bool {
	b, err := os.ReadFile(filepath.Join(m.ledBase, name, "brightness"))
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(b)) != "0"
}

func (m *Monitor) SetLED(name string, on bool) error {
	allowed := false
	for _, n := range m.ledNames {
		if n == name {
			allowed = true
			break
		}
	}
	if !allowed {
		return fmt.Errorf("unknown LED %q", name)
	}
	// Disable trigger (e.g. heartbeat on pwrled) before manual brightness control
	_ = os.WriteFile(filepath.Join(m.ledBase, name, "trigger"), []byte("none\n"), 0644)
	val := "0\n"
	if on {
		val = "1\n"
	}
	if err := os.WriteFile(filepath.Join(m.ledBase, name, "brightness"), []byte(val), 0644); err != nil {
		return err
	}
	m.mu.Lock()
	m.lastLED[name] = on
	m.mu.Unlock()
	return nil
}

func (m *Monitor) setLEDIfChanged(name string, on bool) {
	m.mu.Lock()
	prev, known := m.lastLED[name]
	m.mu.Unlock()
	if known && prev == on {
		return
	}
	_ = m.SetLED(name, on)
}

func (m *Monitor) SetAllLEDs(on bool) error {
	m.mu.Lock()
	m.stealth = !on
	m.mu.Unlock()
	var firstErr error
	for _, n := range m.ledNames {
		if err := m.SetLED(n, on); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (m *Monitor) SetStealth(stealth bool) error {
	m.mu.Lock()
	m.stealth = stealth
	m.mu.Unlock()
	if stealth {
		return m.SetAllLEDs(false)
	}
	return nil
}

func (m *Monitor) IsStealth() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stealth
}

// SyncAutoLEDs drives the 3 EAGLE-3 front-panel LEDs automatically (unless stealth mode is enabled):
//   - pwrled (gpio4): solid ON when device is running
//   - errled (gpio5): Network LED — solid ON when Ethernet or Wi-Fi has an IPv4 address (isolated-LAN friendly)
//   - zigbee (gpio19): Red Zigbee LED — solid ON when connected to the Zigbee smart meter
func (m *Monitor) SyncAutoLEDs(zigbeeConnected bool) {
	if m.IsStealth() {
		return
	}
	m.setLEDIfChanged("pwrled", true)
	m.setLEDIfChanged("errled", HasNetworkIP())
	m.setLEDIfChanged("zigbee", zigbeeConnected)
}

// HasNetworkIP returns true if any non-loopback network interface is UP and has an IPv4 address.
func HasNetworkIP() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok {
				if v4 := ipnet.IP.To4(); v4 != nil && !v4.IsLoopback() && !v4.IsLinkLocalUnicast() {
					return true
				}
			}
		}
	}
	return false
}

// Reboot triggers a clean OpenWrt procd reboot so services stop and JFFS2 /overlay unmounts cleanly.
func Reboot() error {
	syscall.Sync()
	if err := exec.Command("/sbin/reboot").Run(); err == nil {
		return nil
	}
	return syscall.Reboot(syscall.LINUX_REBOOT_CMD_RESTART)
}

func (m *Monitor) readCPUPercent() float64 {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0
	}
	line := strings.SplitN(string(b), "\n", 2)[0]
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0
	}
	var total, idle uint64
	for i := 1; i < len(fields); i++ {
		v, _ := strconv.ParseUint(fields[i], 10, 64)
		total += v
		if i == 4 || i == 5 { // idle + iowait
			idle += v
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.prevTotal == 0 || total <= m.prevTotal {
		m.prevTotal, m.prevIdle = total, idle
		return 0
	}
	dTotal := total - m.prevTotal
	dIdle := idle - m.prevIdle
	m.prevTotal, m.prevIdle = total, idle
	if dTotal == 0 {
		return 0
	}
	return float64((dTotal-dIdle)*1000/dTotal) / 10.0
}

func readMemInfo() (totalKB, availKB uint64) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	var freeKB, bufKB, cachedKB uint64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		v, _ := strconv.ParseUint(fields[1], 10, 64)
		switch fields[0] {
		case "MemTotal:":
			totalKB = v
		case "MemAvailable:":
			availKB = v
		case "MemFree:":
			freeKB = v
		case "Buffers:":
			bufKB = v
		case "Cached:":
			cachedKB = v
		}
	}
	if availKB == 0 {
		availKB = freeKB + bufKB + cachedKB
	}
	return totalKB, availKB
}

func readUptime() uint64 {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return 0
	}
	f, _ := strconv.ParseFloat(fields[0], 64)
	return uint64(f)
}

func readLoad1m() float64 {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return 0
	}
	f, _ := strconv.ParseFloat(fields[0], 64)
	return f
}

func diskFree(path string) uint64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0
	}
	return st.Bavail * uint64(st.Bsize)
}

func primaryIPv4() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
			if v4 := ipnet.IP.To4(); v4 != nil && !v4.IsLinkLocalUnicast() {
				return v4.String()
			}
		}
	}
	return ""
}
