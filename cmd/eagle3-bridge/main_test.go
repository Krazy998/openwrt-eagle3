package main

import (
	"context"
	"path/filepath"
	"testing"

	"eagle3-bridge/internal/httpapi"
)

func TestBridgeConfigInstallCodeAndRetainedRebootIgnored(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "eagle3-bridge.json")
	b := newBridge(cfgPath, defaultConfig())

	// Saving a valid 16-char Install Code persists and updates Snapshot
	ic := "0123-4567-89ab-cdef"
	if err := b.saveConfigPayload(context.Background(), httpapi.ConfigPayload{InstallCode: &ic}); err != nil {
		t.Fatalf("saveConfigPayload install code failed: %v", err)
	}
	if snap := b.snapshot(); snap.InstallCode != "0123456789ABCDEF" {
		t.Fatalf("expected normalized install code in snapshot, got %q", snap.InstallCode)
	}

	// Retained reboot command must be ignored (returns cleanly without calling Reboot)
	b.handleMQTTCommand("eagle3", "eagle3/cmd/reboot", []byte("PRESS"), true)

	// Stealth LED command updates sysMon stealth flag
	b.handleMQTTCommand("eagle3", "eagle3/cmd/led/stealth", []byte("ON"), false)
	if !b.snapshot().StealthLED {
		t.Fatalf("expected StealthLED == true after MQTT ON command")
	}
	b.handleMQTTCommand("eagle3", "eagle3/cmd/led/stealth", []byte("OFF"), false)
	if b.snapshot().StealthLED {
		t.Fatalf("expected StealthLED == false after MQTT OFF command")
	}
}
