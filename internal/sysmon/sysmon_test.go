package sysmon

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSampleAndLEDs(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"pwrled", "errled", "zigbee"} {
		if err := os.MkdirAll(filepath.Join(dir, n), 0755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(dir, n, "brightness"), []byte("0\n"), 0644)
		_ = os.WriteFile(filepath.Join(dir, n, "trigger"), []byte("heartbeat\n"), 0644)
	}

	m := NewMonitor()
	m.ledBase = dir
	if err := m.SetLED("zigbee", true); err != nil {
		t.Fatalf("SetLED: %v", err)
	}
	if !m.GetLED("zigbee") {
		t.Fatal("expected zigbee LED to be on")
	}
	s := m.Sample()
	if s.MemTotalKB == 0 {
		t.Fatal("expected non-zero MemTotalKB")
	}
	if !s.LEDs["zigbee"] || s.LEDs["errled"] {
		t.Fatalf("unexpected LED map: %+v", s.LEDs)
	}
}

func TestValidateNetworkConfig(t *testing.T) {
	// Valid DHCP + disabled Wi-Fi
	if err := ValidateNetworkConfig(NetworkConfig{Proto: "dhcp", WifiDisabled: true}); err != nil {
		t.Fatalf("expected valid dhcp config: %v", err)
	}
	// Enabled Wi-Fi with short WPA2 key (< 8 chars) must fail
	if err := ValidateNetworkConfig(NetworkConfig{Proto: "dhcp", WifiDisabled: false, WifiSSID: "HomeNet", WifiKey: "short"}); err == nil {
		t.Fatal("expected error for <8 char WPA2 key")
	}
	// Enabled Wi-Fi with newline in SSID must fail
	if err := ValidateNetworkConfig(NetworkConfig{Proto: "dhcp", WifiDisabled: false, WifiSSID: "Bad\nSSID", WifiKey: "validpass123"}); err == nil {
		t.Fatal("expected error for control char in SSID")
	}
	// Valid enabled Wi-Fi
	if err := ValidateNetworkConfig(NetworkConfig{Proto: "dhcp", WifiDisabled: false, WifiSSID: "HomeNet", WifiKey: "validpass123"}); err != nil {
		t.Fatalf("expected valid wifi config: %v", err)
	}
}
