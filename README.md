# EAGLE-3 Clean OpenWrt OS & Local Smart Energy Bridge

> [!IMPORTANT]
> **Unofficial Community Project:** This is an **independent, unofficial open-source firmware** for the Rainforest Automation EAGLE-3 hardware. It is **not affiliated with, endorsed by, or supported by Rainforest Automation** and contains **no proprietary vendor code, binaries, or firmware dumps**.

A **100% open-source, cloudless, internetless** OpenWrt `25.12.7` firmware and standalone Zigbee Smart Energy meter bridge (`eagle3-bridge`) for the **Rainforest Automation EAGLE-3** smart energy gateway.

**Purpose & Scope:** This project exists for one job only — **local, offline-capable Zigbee Smart Energy (SEP 1.x) power metering** to Home Assistant (MQTT Auto-Discovery + backwards-compatible local XML API). **No cloud call-home, no remote access, no OpenVPN, no OTA auto-updaters, no proprietary daemons.**

![Eagle Console Dashboard](docs/images/dashboard.svg)

---

## Supported Hardware (Exact Model)

| Property | Supported Hardware |
|---|---|
| **Device Model** | **Rainforest Automation EAGLE-3** |
| **SoC / RAM** | MediaTek **MT7628AN** (`ramips/mt76x8`, MIPS 24KEc 580 MHz), **64 MiB DDR2** |
| **SPI NOR Flash** | **Winbond `w25q512`** — **64 MiB** (64 KiB erase blocks, `mtd3` `firmware` @ `0x50000`, size `0x1bb0000`) |
| **Zigbee Meter Radio** | Silicon Labs **Ember NCP** on `/dev/ttyS1` (`115200 8N1`, XON/XOFF, **EZSP v8**, EmberZNet `6.10.3.0`, **CBKE 163k1**) |
| **Connectivity** | Ethernet (`eth0`, primary) + 2.4 GHz Wi-Fi (`mt7603`, disabled by default to save RAM) |

> [!WARNING]
> **Only the EAGLE-3 (`MT7628AN` + Winbond `w25q512` 64 MiB SPI NOR) is supported.** Do **not** flash this image onto an EAGLE-1 or EAGLE-200 — their SoC, flash layout, and GPIO wiring differ. Always verify `/proc/mtd` and back up your raw flash partitions before flashing.

---

## Why This Project Exists

The stock EAGLE-3 firmware ships with an outdated, bloated, cloud-tethered software stack:

- **End-of-Life OS & Unpatched CVEs:**
  - **OpenWrt `19.07-SNAPSHOT`** (Feb 2022 build) — official 19.07 branch reached **End-of-Life in April 2022** with no upstream security updates.
  - **Linux Kernel `4.14.267`** — Linux 4.14 LTS reached **End-of-Life in January 2024** (`4.14.336`).
  - **`glibc 2.27`** — legacy C library affected by stack buffer overflows such as **`CVE-2022-23218`** / **`CVE-2022-23219`** (and proprietary daemons were observed segfaulting repeatedly in `libc-2.27.so`).
  - **Legacy SSH (`Dropbear` / `OpenSSH` from 2022)** — vulnerable to **`CVE-2023-48795`** (Terrapin prefix truncation) and lacking modern strict KEX.
  - **Legacy `dnsmasq` (<2.83)** — affected by **DNSpooq (`CVE-2020-25681`–`25687`)** DNS cache poisoning and heap overflow flaws.
  - **Python `2.7`** — reached **End-of-Life in January 2020**.
- **Cloud & Remote-Access Removal:** Replaces cloud-tethered services, OpenVPN remote access, OTA auto-updaters, and unused router services with a minimal local-only OpenWrt `25.12.7` build.
- **What This Clean OS Provides Instead:**
  - **OpenWrt `25.12.7`** (`Linux 6.12`, `musl`, `apk`, `firewall4`, modern `dropbear`, zero router bloat — `dnsmasq`, `odhcpd`, `ppp`, `uhttpd`, `luci`, and `openvpn` are all excluded).
  - **A single zero-dependency Go binary (`eagle3-bridge`, ~6 MB RSS)** talking directly to `/dev/ttyS1` over ASHv2 + EZSP v8, with built-in CBKE `163k1` re-keying, Home Assistant MQTT Auto-Discovery (optional meter entities), backwards-compatible `/cgi-bin/post_manager` XML, and an embedded local Web Console.
  - **Works 100% on isolated / air-gapped VLANs** with zero internet access required.

---

## Features

- **Preserves Utility Meter Pairing (and Supports New/Replacement Meters):** All Zigbee Smart Energy pairing state, network keys, and Certicom certificates live inside the Ember NCP's own non-volatile memory (`/dev/ttyS1`), untouched by Linux OS flashing. When already paired, `eagle3-bridge` strictly uses safe resume-only `ezspNetworkInit()` and `FindAndRejoinNetwork()`. If the NCP is unpaired (`NO_NETWORK`, e.g., a brand-new EAGLE-3 or replacement meter), it automatically scans channels 11–26 using the NCP's factory Install Code (`AES-MMO-128`) and joins once your utility enables pairing.
- **Automatic NCP Watchdog:** Automatically detects serial glitches, parent loss, or stalled meter polls (triggering CBKE `163k1` re-keying or safe `/dev/ttyS1` re-init) without losing pairing.
- **Home Assistant Integration (Both Modern & Legacy):**
  - **MQTT / MQTTS (TLS) Auto-Discovery:** Supports both plain TCP (`:1883`) and **TLS (`:8883`)** with CA verification (plus optional skip-verify for self-signed LAN brokers). Publishes energy demand (W), imported/exported energy (kWh), Zigbee LQI/RSSI, CPU %, RAM %, uptime, IP address, LED switches, and reboot button (with a toggle to disable duplicate meter entities when also using the legacy XML integration).
  - **Backwards-Compatible Local XML (`POST /cgi-bin/post_manager` on HTTP `:80`):** Works out of the box with Home Assistant's built-in `rainforest_eagle` integration (with optional Basic Auth).
- **HTTPS Local Web Console (`https://<device-ip>/`):**
  - Auto-generates a persistent self-signed **ECDSA P-256** TLS certificate on first boot (HTTP `:80` redirects Web UI browsers to HTTPS `:443`, while keeping `/cgi-bin/post_manager` on `:80` for Home Assistant).
  - First-boot default login **`admin` / `eagle3`** with **forced password change** before any settings unlock (**PBKDF2-HMAC-SHA256** password hashing + `HttpOnly; Secure` HMAC session cookies + login brute-force rate limiting).
  - Manage Ethernet (DHCP / Static IP / Gateway / DNS), NTP servers, Wi-Fi (disabled by default; stops `wpad` to save ~5 MB RAM), MQTT/MQTTS broker, Legacy API auth, LEDs, **Web Console Firmware Updates (`sysupgrade`)**, and **SSH Public Keys** (`/etc/dropbear/authorized_keys`, key-only SSH).
- **Accurate Front-Panel LEDs (Isolated-LAN Safe):**
  - **Power LED:** Solid ON when powered on.
  - **Network LED:** Solid ON when Ethernet or Wi-Fi has a valid IPv4 address (no cloud/internet check).
  - **Zigbee LED (Red):** Solid ON when actively receiving meter data, OFF when disconnected.
  - Optional **Stealth Mode (All LEDs Off)** toggle in Web UI and Home Assistant.

---

## Building From Source

All code is 100% open source and verifiable — **zero third-party Go dependencies** (`go.mod` uses the Go standard library only) and **zero proprietary binaries** in this repository.

### Prerequisites
- Linux x86_64 host with **Go 1.23+**, `git`, `make`, `gcc`, `g++`, `gawk`, `libncurses-dev`, `zlib1g-dev`, `libssl-dev`, `unzip`, `rsync`, `python3`, `file`, `zstd`.

### 1. Test & Cross-Compile `eagle3-bridge`
```bash
go test -v -race ./...
mkdir -p build
CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat \
  go build -trimpath -ldflags="-s -w" -o build/eagle3-bridge ./cmd/eagle3-bridge
```

### 2. Build the Clean OpenWrt `25.12.7` Firmware Image
```bash
./scripts/build_openwrt_phase3.sh
```
This clones upstream OpenWrt `v25.12.7`, applies our EAGLE-3 DTS (`openwrt-target/dts/mt7628an_rainforest_eagle-3.dts`), minimal package seed, and `eagle3-bridge` overlay, and outputs:
```text
build/openwrt-25.12.7-ramips-mt76x8-rainforest_eagle-3-squashfs-sysupgrade.bin
```
*(No SSH keys are pre-baked in public builds; add your SSH public key in the Web Console under **Security → SSH Public Keys** after first boot.)*

---

## Physical Buttons & Warnings

The EAGLE-3 has **two** physical buttons:

| Button | Location | GPIO | Behavior on Stock Firmware | Behavior on This Clean OpenWrt OS |
|---|---|---|---|---|
| **Top Button** | Top of enclosure | `gpio2` (`BTN_1` / `wps`) | Short press: Wi-Fi setup; hold ~21s: factory-reset Wi-Fi into AP mode. | **Hold at power-on (5–8s):** enters **U-Boot HTTP Recovery** (`http://192.168.0.3/`).<br>**Tap during Linux boot:** enters **OpenWrt Failsafe** (`192.168.1.1`). |
| **Back Pinhole Button** | Rear next to ports | `gpio3` (`BTN_0` / `pair`) | **DANGER — Hold ~6s:** factory-resets and **UNPAIRS the Zigbee smart meter radio**. | **Safe / No Zigbee reset:** never triggers `LeaveNetwork` or clears NCP keys; cannot unpair your smart meter. |

> [!CAUTION]
> **DO NOT press or hold the Back Pinhole Reset Button while running stock firmware!**
> Holding the rear pinhole button for ~6 seconds on stock Rainforest firmware erases/unpairs your Zigbee Smart Energy meter link, requiring your electricity utility/retailer to re-provision your EAGLE-3 before it can read your meter again.
>
> Always use the **Top Button** (never the rear pinhole) for U-Boot HTTP recovery or OpenWrt Failsafe.

---

## Backup & Flashing Guide

### Option A — Out-of-the-Box EAGLE-3 (U-Boot HTTP Recovery, No UART / No SSH)
1. Unplug power from the EAGLE-3 and connect its Ethernet port directly to a PC/laptop configured with static IP **`192.168.0.2/24`** (no gateway needed).
2. Press and **hold the Top Button** while plugging in power; keep holding for **~5–8 seconds**.
3. Open **`http://192.168.0.3/`** in your browser (U-Boot HTTP recovery page).
4. Upload `openwrt-25.12.7-ramips-mt76x8-rainforest_eagle-3-squashfs-sysupgrade.bin` into the **`firmware`** field and click **Update firmware**.
   - **Never** upload anything to the `uboot` or `art` fields.
   - Wait ~3–4 minutes for flashing, reboot, and first-boot JFFS2 overlay formatting, then plug the EAGLE-3 into your LAN.

> [!WARNING]
> **Option A skips backing up stock `mtd3`.** While `u-boot`, `factory`, `data`, and the Ember NCP's meter pairing remain untouched, flashing directly from U-Boot means you will not have a backup of the stock firmware if you ever want to revert or sell the device. Use **Option B** or **Option C** if you want a full reversible flash backup first.

### Option B — Existing SSH Access on Stock OS (Recommended for Full Backup)
1. **Back up all raw flash partitions first (zero risk):**
   ```bash
   ./scripts/backup_phase1.sh root@<your-eagle3-ip>
   ```
   Saves SHA-256 verified dumps of `mtd0`–`mtd7` and a reconstructed `full_flash_64MiB.bin` into `backups/` (gitignored).
2. **Flash `firmware` (`mtd3` only — never overwrite `u-boot` or `factory`):**
   ```bash
   scp -O build/openwrt-25.12.7-ramips-mt76x8-rainforest_eagle-3-squashfs-sysupgrade.bin root@<your-eagle3-ip>:/tmp/fw.bin
   ssh root@<your-eagle3-ip> "/sbin/mtd -r write /tmp/fw.bin firmware"
   ```
   *(Wait ~60–90 seconds on first boot for JFFS2 overlay formatting.)*

### Option C — 3.3V Serial UART (`ttyS0` @ `57600 8N1`)
If you want a full stock backup without existing SSH or ever need low-level recovery, open the case and connect a **3.3V TTL** USB-to-UART adapter (`GND`, `TX`, `RX` — never 5V, never connect `VCC`) at **`57600 8N1`**, flow control OFF. This provides both the stock root shell and the `MT7628 #` U-Boot console. See [docs/hardware-layout.md](docs/hardware-layout.md).

### First-Boot Setup
1. Open **`https://<your-eagle3-ip>/`** (or `http://<your-eagle3-ip>/`, which automatically redirects to HTTPS; accept the self-signed device certificate). DHCP assigns an IP automatically using the hardware MAC from `factory`.
2. Sign in with default **`admin` / `eagle3`** — you will be prompted immediately to set a new Admin password (min 8 chars).
3. Configure your **NTP server**, optional **MQTT/MQTTS broker**, and paste your **SSH public key** under **Security → SSH Public Keys**.
4. **Recommended — Back up your Install Code:** Enter the 16-character hex **Install Code** from the sticker on the bottom of your EAGLE-3 under **System → Zigbee Pairing Info** and click **Save Install Code**. It will stay backed up on your **Meter** tab alongside your Zigbee MAC and will be used automatically for `NO_NETWORK` pairing if your utility ever replaces your smart meter.

---

## Upgrading Firmware

Once your EAGLE-3 is running this clean OpenWrt OS, you can upgrade to newer releases via the **Web Console** (`v0.5.0+`) or **over SSH**.

> [!NOTE]
> All upgrade methods below only update the Linux OS / `eagle3-bridge` daemon on SPI NOR flash — they **never touch the Ember Zigbee NCP radio**, so your utility smart meter pairing is preserved.

### Option 1 — Web Console (`v0.5.0+`, Easiest)
1. Download the new `.bin` and `.sha256` from the GitHub Releases page.
2. Open **`http://<your-eagle3-ip>/`** → **System** → **Firmware Update (`sysupgrade`)**.
3. Select the `.bin` file and click **Upload & Verify**. The device streams it directly to `/tmp/fw.bin`, validates it with `sysupgrade -T`, and displays its **SHA-256** checksum.
4. Confirm the SHA-256 matches the release `.sha256` file, choose whether to **Keep current settings** (checked by default), and click **Flash & Reboot**. Do not unplug power during flashing (~3–4 minutes).

### Option 2 — Over SSH (`sysupgrade`)
Use this from any version (including `v0.4.x`) once your SSH public key is added under **Security → SSH Public Keys**:

1. **Copy the new firmware image to `/tmp` on the EAGLE-3** (use `scp -O` for OpenWrt's minimal Dropbear SSH server):
   ```bash
   scp -O openwrt-25.12.7-ramips-mt76x8-rainforest_eagle-3-squashfs-sysupgrade.bin root@<your-eagle3-ip>:/tmp/fw.bin
   ```
2. **SSH in, verify the SHA-256 checksum against the release `.sha256` file, and run `sysupgrade`:**
   ```bash
   ssh root@<your-eagle3-ip>
   sha256sum /tmp/fw.bin
   grep -qxF '/etc/eagle3-bridge.json' /etc/sysupgrade.conf || echo '/etc/eagle3-bridge.json' >> /etc/sysupgrade.conf
   sysupgrade -v /tmp/fw.bin
   ```
   - On `v0.4.3+`, `/lib/upgrade/keep.d/eagle3-bridge` preserves `/etc/eagle3-bridge.json` automatically; the `sysupgrade.conf` line above is only needed when upgrading from `v0.4.2`.
   - Your SSH session will disconnect as the device flashes `mtd3`, formats the JFFS2 overlay, and reboots (**~3–4 minutes**). Do not unplug power during flashing.
   - To perform a clean OS settings reset instead (resets Web Console login to `admin` / `eagle3`, DHCP, etc. — still preserves Zigbee meter pairing), pass `-n`:
     ```bash
     sysupgrade -n -v /tmp/fw.bin
     ```

### Updating `eagle3-bridge` Only (No Full Reflash)
If you built a newer `eagle3-bridge` binary and do not need an OpenWrt OS/kernel update, you can swap the daemon in place without rebooting:

```bash
scp -O build/eagle3-bridge root@<your-eagle3-ip>:/tmp/eagle3-bridge.new
ssh root@<your-eagle3-ip> "/etc/init.d/eagle3-bridge stop && mv /tmp/eagle3-bridge.new /usr/bin/eagle3-bridge && chmod 755 /usr/bin/eagle3-bridge && /etc/init.d/eagle3-bridge start"
```
Check that the daemon started and resumed meter polling:
```bash
ssh root@<your-eagle3-ip> "logread | tail -n 20"
```

---

## Documentation

- [docs/hardware-layout.md](docs/hardware-layout.md) — Hardware specs, 64 MiB SPI NOR MTD map, U-Boot recovery, UARTs, and Zigbee power/reset GPIOs.
- [docs/zigbee-se-cbke.md](docs/zigbee-se-cbke.md) — Zigbee Smart Energy (SEP 1.x), EZSP v8, Simple Metering (`0x0702`), and CBKE `163k1` (`0x0800`) architecture.

---

## License & Disclaimer

`eagle3-bridge`, build scripts, and documentation are released under the [GNU General Public License v3.0 (GPLv3)](LICENSE). OpenWrt device tree and target integration files under `openwrt-target/` are licensed under **GPL-2.0-only** to match upstream Linux/OpenWrt.

This is an independent, community open-source project and is not affiliated with or endorsed by Rainforest Automation. Flashing custom firmware is done at your own risk — always back up your flash first.
