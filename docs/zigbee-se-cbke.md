# Zigbee Smart Energy (SEP 1.x), EZSP v8 & CBKE 163k1 Architecture

Technical reference for how the **EAGLE-3** hardware's Silicon Labs Ember Zigbee NCP (`/dev/ttyS1`) communicates with a Zigbee Smart Energy Profile 1.x (`0x0109`) utility smart meter, and how our open-source `eagle3-bridge` daemon drives it cleanly.

---

## 1. Open-Source Architecture (`eagle3-bridge`)

```text
[Utility Smart Meter]
        │  Zigbee Smart Energy Profile 1.x (Profile 0x0109)
        ▼
[Silicon Labs Ember NCP]  (/dev/ttyS1 @ 115200 8N1, XON/XOFF)
        │  ASHv2 + EZSP v8 serial protocol (EmberZNet 6.10.3.0)
        │  (Network key, APS Link Key, & Certicom 163k1 cert live in NCP NVM)
        ▼
[eagle3-bridge]           (Zero-dependency Go static binary, ~6 MB RSS)
        ├──► Home Assistant (MQTT 3.1.1 Auto-Discovery — optional meter/diagnostics)
        ├──► Home Assistant (Backwards-compatible local XML /cgi-bin/post_manager)
        └──► Local Web Console & JSON API (http://<device-ip>/)
```

---

## 2. Where Zigbee Keys & Certificates Live

- **Inside the Silicon Labs Ember NCP chip (`/dev/ttyS1`) NVM / manufacturing tokens:**
  - Utility-trusted Certicom Smart Energy `163k1` device certificate (48 bytes)
  - Device ECC private key & onboard Certicom ECC crypto engine
  - Active Zigbee network parameters (channel, PAN ID, Extended PAN ID / meter EUI64), Network Key, and APS Link Key
- **Not stored on Linux flash:**
  - Flashing OpenWrt to the MT7628AN SPI NOR flash (`mtd3`) does **not** erase or alter the Ember NCP's non-volatile memory.
  - On startup, `eagle3-bridge` sends only `ezspVersion()` → Smart Energy config/endpoint setup → `ezspNetworkInit()` to safely resume the existing paired network.

---

## 3. Standard Smart Energy Clusters (`Profile 0x0109`, Endpoint `1`)

Meter Coordinator (`0x0000`), **Endpoint `1`**, **Profile `0x0109` (Zigbee Smart Energy)**:

| Cluster ID | Name | Purpose |
|---|---|---|
| `0x0000` | Basic | Device metadata |
| `0x000A` | Time | Meter time sync |
| `0x0700` | Price | Tariff / scheduled prices |
| `0x0702` | **Simple Metering** | **Instantaneous Demand (`0x0400`), Summation Delivered (`0x0000`), Summation Received (`0x0001`), Multiplier (`0x0301`), Divisor (`0x0302`), Unit of Measure (`0x0300`)** |
| `0x0800` | **Key Establishment (CBKE)** | **4-step `163k1` APS Link Key establishment / refresh** |

---

## 4. Standard CBKE `163k1` Key Establishment Flow (`Cluster 0x0800`)

Because the Ember NCP performs all Certicom ECC math internally via EZSP, the host drives the standard 4-step **ZCL Cluster `0x0800`** state machine (supporting both meter-initiated responder refreshes and host-initiated re-keying):

1. **Initiate (`cmd 0x00`):**
   - Retrieve local 48-byte Certicom `163k1` certificate from NCP (`ezspGetCertificate`, `0x00A5`).
   - Generate ephemeral ECC keypair on NCP (`ezspGenerateCbkeKeys`, `0x00A4` → `generateCbkeKeysHandler`, `0x009E`).
   - Exchange `InitiateKeyEstablishment` frames carrying Suite `0x0001` (`163k1`) and 48-byte certificates.
2. **Ephemeral Data (`cmd 0x01`):**
   - Exchange 22-byte ephemeral public keys (`EphemeralDataRequest` / `Response`).
   - Delegate shared-secret & SMAC calculation to the NCP (`ezspCalculateSmacs`, `0x009F` → `calculateSmacsHandler`, `0x00A0`).
3. **Confirm Key Data (`cmd 0x02`):**
   - Exchange 16-byte SMACs (`ConfirmKeyDataRequest` / `Response`).
   - Verify the partner's SMAC matches the NCP-computed value.
4. **Commit Link Key:**
   - Call `ezspClearTemporaryDataMaybeStoreLinkKey(store=true)` (`0x00A1`) to persist the new APS Link Key in NCP NVM (or `store=false` on mismatch/abort).

---

## 5. Self-Healing Watchdog & Pairing Safety

- **Parent-loss recovery:** If `ezspNetworkState()` reports `EMBER_JOINED_NETWORK_NO_PARENT` (`0x03`), `eagle3-bridge` triggers `ezspFindAndRejoinNetwork(haveCurrentNetworkKey=true)` (secure rejoin using the existing NVM network key).
- **Link-key expiry recovery:** If the NCP is joined (`0x02`) but receives no metering replies for >2 minutes, `eagle3-bridge` proactively initiates a CBKE `163k1` handshake (rate-limited to once per 10 minutes).
- **Zero automatic unpairing:** `eagle3-bridge` never calls `ezspLeaveNetwork` or `ezspClearKeyTable` automatically; unpairing is only possible via an explicit user-confirmed action in the Web Console (`System → Danger Zone`, typing `RESET`).
