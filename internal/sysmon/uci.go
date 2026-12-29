package sysmon

import (
	"fmt"
	"net"
	"os/exec"
	"strings"
)

// NetworkConfig represents editable OpenWrt UCI network, DNS, NTP, and Wi-Fi settings.
type NetworkConfig struct {
	Hostname     string `json:"hostname"`
	Proto        string `json:"proto"` // "dhcp" or "static"
	IPAddr       string `json:"ipaddr"`
	Netmask      string `json:"netmask"`
	Gateway      string `json:"gateway"`
	DNS          string `json:"dns"`          // space-separated IPs
	NTPServers   string `json:"ntp_servers"`  // space-separated hosts/IPs
	WifiDisabled bool   `json:"wifi_disabled"`
	WifiSSID     string `json:"wifi_ssid"`
	WifiKey      string `json:"wifi_key,omitempty"` // write-only; never echoed back
}

func uciGet(key string) string {
	out, err := exec.Command("uci", "-q", "get", key).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func uciSet(key, val string) error {
	return exec.Command("uci", "set", fmt.Sprintf("%s=%s", key, val)).Run()
}

func uciDel(key string) {
	_ = exec.Command("uci", "-q", "delete", key).Run()
}

func uciAddList(key, val string) error {
	return exec.Command("uci", "add_list", fmt.Sprintf("%s=%s", key, val)).Run()
}

func validHostToken(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '.' || r == ':') {
			return false
		}
	}
	return true
}

func validIPv4(s string) bool {
	ip := net.ParseIP(strings.TrimSpace(s))
	return ip != nil && ip.To4() != nil
}

// ReadNetworkConfig reads current UCI LAN, DNS, NTP, and Wi-Fi settings.
func ReadNetworkConfig() NetworkConfig {
	cfg := NetworkConfig{
		Hostname:     uciGet("system.@system[0].hostname"),
		Proto:        uciGet("network.lan.proto"),
		IPAddr:       uciGet("network.lan.ipaddr"),
		Netmask:      uciGet("network.lan.netmask"),
		Gateway:      uciGet("network.lan.gateway"),
		DNS:          uciGet("network.lan.dns"),
		NTPServers:   uciGet("system.ntp.server"),
		WifiDisabled: uciGet("wireless.radio0.disabled") != "0",
		WifiSSID:     uciGet("wireless.default_radio0.ssid"),
	}
	if cfg.Proto == "" {
		cfg.Proto = "dhcp"
	}
	return cfg
}

// ApplyNetworkConfig validates and applies UCI network/DNS/NTP/Wi-Fi settings, then reloads services.
func ApplyNetworkConfig(cfg NetworkConfig) error {
	if cfg.Proto != "dhcp" && cfg.Proto != "static" {
		return fmt.Errorf("invalid proto %q (must be dhcp or static)", cfg.Proto)
	}
	if cfg.Proto == "static" {
		if !validIPv4(cfg.IPAddr) {
			return fmt.Errorf("invalid static IPv4 address %q", cfg.IPAddr)
		}
		if !validIPv4(cfg.Netmask) {
			return fmt.Errorf("invalid netmask %q", cfg.Netmask)
		}
		if gw := strings.TrimSpace(cfg.Gateway); gw != "" && !validIPv4(gw) {
			return fmt.Errorf("invalid gateway %q", gw)
		}
	}
	for _, d := range strings.Fields(cfg.DNS) {
		if !validIPv4(d) {
			return fmt.Errorf("invalid DNS IP %q", d)
		}
	}
	for _, s := range strings.Fields(cfg.NTPServers) {
		if !validHostToken(s) {
			return fmt.Errorf("invalid NTP server %q", s)
		}
	}
	if h := strings.TrimSpace(cfg.Hostname); h != "" {
		if !validHostToken(h) {
			return fmt.Errorf("invalid hostname %q", h)
		}
		if err := uciSet("system.@system[0].hostname", h); err != nil {
			return err
		}
	}

	// LAN interface
	if err := uciSet("network.lan.proto", cfg.Proto); err != nil {
		return err
	}
	if cfg.Proto == "static" {
		_ = uciSet("network.lan.ipaddr", strings.TrimSpace(cfg.IPAddr))
		_ = uciSet("network.lan.netmask", strings.TrimSpace(cfg.Netmask))
		if gw := strings.TrimSpace(cfg.Gateway); gw != "" {
			_ = uciSet("network.lan.gateway", gw)
		} else {
			uciDel("network.lan.gateway")
		}
	} else {
		uciDel("network.lan.ipaddr")
		uciDel("network.lan.netmask")
		uciDel("network.lan.gateway")
	}

	uciDel("network.lan.dns")
	for _, d := range strings.Fields(cfg.DNS) {
		_ = uciAddList("network.lan.dns", d)
	}

	// NTP servers
	if strings.TrimSpace(cfg.NTPServers) != "" {
		uciDel("system.ntp.server")
		for _, s := range strings.Fields(cfg.NTPServers) {
			_ = uciAddList("system.ntp.server", s)
		}
	}

	// Wi-Fi toggle (client mode) — stops wpad when disabled to save ~5 MB RAM
	if cfg.WifiDisabled {
		_ = uciSet("wireless.radio0.disabled", "1")
		_ = uciSet("wireless.default_radio0.disabled", "1")
	} else {
		_ = uciSet("wireless.radio0.disabled", "0")
		_ = uciSet("wireless.default_radio0.disabled", "0")
		_ = uciSet("wireless.default_radio0.mode", "sta")
		if ssid := strings.TrimSpace(cfg.WifiSSID); ssid != "" {
			_ = uciSet("wireless.default_radio0.ssid", ssid)
		}
		if key := strings.TrimSpace(cfg.WifiKey); key != "" {
			_ = uciSet("wireless.default_radio0.encryption", "psk2")
			_ = uciSet("wireless.default_radio0.key", key)
		}
	}

	if err := exec.Command("uci", "commit").Run(); err != nil {
		return fmt.Errorf("uci commit: %w", err)
	}

	// Reload services asynchronously so the HTTP response finishes cleanly
	go func() {
		_ = exec.Command("/etc/init.d/system", "reload").Run()
		_ = exec.Command("/etc/init.d/sysntpd", "restart").Run()
		if cfg.WifiDisabled {
			_ = exec.Command("/etc/init.d/wpad", "stop").Run()
			_ = exec.Command("/etc/init.d/wpad", "disable").Run()
		} else {
			_ = exec.Command("/etc/init.d/wpad", "enable").Run()
			_ = exec.Command("/etc/init.d/wpad", "start").Run()
		}
		_ = exec.Command("/etc/init.d/network", "reload").Run()
		_ = exec.Command("wifi", "reload").Run()
	}()
	return nil
}
