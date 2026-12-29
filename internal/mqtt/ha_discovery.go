package mqtt

import (
	"encoding/json"
	"fmt"
)

type haDevice struct {
	Identifiers  []string `json:"identifiers"`
	Name         string   `json:"name"`
	Manufacturer string   `json:"manufacturer"`
	Model        string   `json:"model"`
	SWVersion    string   `json:"sw_version"`
}

// PublishHADiscovery publishes Home Assistant MQTT Auto-Discovery configs for
// all meter sensors, device diagnostics, LED controls, and the reboot button.
func PublishHADiscovery(c *Client, deviceID, swVersion string) {
	base := c.cfg.BaseTopic
	dev := haDevice{
		Identifiers:  []string{deviceID},
		Name:         "EAGLE-3 Energy Bridge",
		Manufacturer: "Rainforest Automation (Clean OS)",
		Model:        "EAGLE-3",
		SWVersion:    swVersion,
	}
	avail := base + "/status"

	pubCfg := func(component, objID string, cfg map[string]any) {
		cfg["unique_id"] = deviceID + "_" + objID
		cfg["availability_topic"] = avail
		cfg["device"] = dev
		b, err := json.Marshal(cfg)
		if err != nil {
			return
		}
		topic := fmt.Sprintf("homeassistant/%s/%s/%s/config", component, deviceID, objID)
		_ = c.Publish(topic, b, true)
	}

	// --- Energy Meter Sensors (optional; publish empty retained config to remove if disabled) ---
	if c.cfg.DisableMeterEntities {
		for _, objID := range []string{"demand", "delivered", "received"} {
			topic := fmt.Sprintf("homeassistant/sensor/%s/%s/config", deviceID, objID)
			_ = c.Publish(topic, nil, true)
		}
	} else {
		pubCfg("sensor", "demand", map[string]any{
			"name":                "Meter Power Demand",
			"state_topic":         base + "/meter",
			"value_template":      "{{ value_json.demand_watts }}",
			"unit_of_measurement": "W",
			"device_class":        "power",
			"state_class":         "measurement",
		})
		pubCfg("sensor", "delivered", map[string]any{
			"name":                "Meter Energy Imported",
			"state_topic":         base + "/meter",
			"value_template":      "{{ value_json.delivered_kwh | round(3) }}",
			"unit_of_measurement": "kWh",
			"device_class":        "energy",
			"state_class":         "total_increasing",
		})
		pubCfg("sensor", "received", map[string]any{
			"name":                "Meter Energy Exported",
			"state_topic":         base + "/meter",
			"value_template":      "{{ value_json.received_kwh | round(3) }}",
			"unit_of_measurement": "kWh",
			"device_class":        "energy",
			"state_class":         "total_increasing",
		})
	}
	pubCfg("sensor", "zigbee_lqi", map[string]any{
		"name":            "Zigbee LQI",
		"state_topic":     base + "/meter",
		"value_template":  "{{ value_json.lqi }}",
		"entity_category": "diagnostic",
	})
	pubCfg("sensor", "zigbee_rssi", map[string]any{
		"name":                "Zigbee RSSI",
		"state_topic":         base + "/meter",
		"value_template":      "{{ value_json.rssi }}",
		"unit_of_measurement": "dBm",
		"device_class":        "signal_strength",
		"entity_category":     "diagnostic",
	})

	// --- Device Diagnostic Sensors ---
	pubCfg("sensor", "cpu", map[string]any{
		"name":                "CPU Usage",
		"state_topic":         base + "/system",
		"value_template":      "{{ value_json.cpu_percent }}",
		"unit_of_measurement": "%",
		"entity_category":     "diagnostic",
	})
	pubCfg("sensor", "ram", map[string]any{
		"name":                "Memory Used",
		"state_topic":         base + "/system",
		"value_template":      "{{ value_json.mem_used_pct }}",
		"unit_of_measurement": "%",
		"entity_category":     "diagnostic",
	})
	pubCfg("sensor", "uptime", map[string]any{
		"name":                "Uptime",
		"state_topic":         base + "/system",
		"value_template":      "{{ value_json.uptime_sec }}",
		"unit_of_measurement": "s",
		"device_class":        "duration",
		"entity_category":     "diagnostic",
	})
	pubCfg("sensor", "ip", map[string]any{
		"name":            "IP Address",
		"state_topic":     base + "/system",
		"value_template":  "{{ value_json.ip_address }}",
		"entity_category": "diagnostic",
	})

	// --- Device Controls: LEDs, Stealth Mode & Reboot ---
	for _, led := range []struct {
		id   string
		name string
	}{
		{"pwrled", "Power LED"},
		{"errled", "Network LED"},
		{"zigbee", "Zigbee LED"},
	} {
		pubCfg("switch", "led_"+led.id, map[string]any{
			"name":            led.name,
			"state_topic":     base + "/system",
			"value_template":  fmt.Sprintf("{{ 'ON' if value_json.leds.%s else 'OFF' }}", led.id),
			"command_topic":   base + "/cmd/led/" + led.id,
			"payload_on":      "ON",
			"payload_off":     "OFF",
			"entity_category": "config",
		})
	}

	pubCfg("switch", "stealth_led", map[string]any{
		"name":            "Stealth LED Mode",
		"state_topic":     base + "/system",
		"value_template":  "{{ 'ON' if value_json.stealth_led else 'OFF' }}",
		"command_topic":   base + "/cmd/led/stealth",
		"payload_on":      "ON",
		"payload_off":     "OFF",
		"entity_category": "config",
	})

	pubCfg("button", "reboot", map[string]any{
		"name":            "Reboot Device",
		"command_topic":   base + "/cmd/reboot",
		"payload_press":   "PRESS",
		"device_class":    "restart",
		"entity_category": "config",
	})
}
