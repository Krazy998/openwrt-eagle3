# EAGLE-3 Hardware Layout & Platform Reference

Hardware specifications and platform layout for the **Rainforest Automation EAGLE-3** (`MT7628AN` gateway), used to build the custom OpenWrt `25.12.7` Device Tree ([mt7628an_rainforest_eagle-3.dts](../openwrt-target/dts/mt7628an_rainforest_eagle-3.dts)).

---

## 1. Board & SoC Identity

| Property | Value |
|---|---|
| Hardware Platform | MediaTek **MT7628AN** (`ramips/mt76x8`, `mipsel_24kc`), MIPS 24KEc @ **580 MHz** |
| RAM | **64 MiB DDR2** (`0x00000000`–`0x04000000`, ~58.5 MiB usable by Linux) |
| SPI NOR Flash | **Winbond `w25q512`** — **64 MiB** (`65536 KiB`, 64 KiB erase block, 4-byte addressing, `spi-max-frequency = 10 MHz`) |
| Ethernet | `mtk_soc_eth` (`10100000.ethernet`) + `mt7628-esw` (`10110000.esw`), single port on `eth0`, MAC in `factory` @ `0x28` |
| Wi-Fi | `mt76_wmac` (`10300000.wmac`, `kmod-mt7603`, 2.4 GHz), EEPROM/ART in `factory` @ `0x00` |
| Zigbee Radio #1 | Silicon Labs Ember NCP on `/dev/ttyS1` (`115200 8N1`, XON/XOFF, EZSP v8, CBKE `163k1`) |
| Zigbee Radio #2 | Silicon Labs Ember NCP on `/dev/ttyS2` (`115200 8N1`) |

---

## 2. SPI NOR Flash & MTD Partition Map (64 MiB)

Fixed SPI NOR partitions defined in the OpenWrt DTS:

| MTD | Offset | Size (Hex) | Size (Human) | Label | Notes |
|---|---|---|---|---|---|
| `mtd0` | `0x00000000` | `0x00030000` | 192 KiB | `u-boot` | `read-only` — Bootloader (**never overwrite**) |
| `mtd1` | `0x00030000` | `0x00010000` | 64 KiB | `u-boot-env` | `read-only` — Bootloader environment |
| `mtd2` | `0x00040000` | `0x00010000` | 64 KiB | `factory` | `read-only` — Wi-Fi calibration EEPROM (`0x00`) + Ethernet MAC (`0x28`) (**never overwrite**) |
| `mtd3` | `0x00050000` | `0x01bb0000` | 27.69 MiB | `firmware` | `compatible = "denx,uimage"` — OpenWrt kernel + SquashFS + JFFS2 overlay |
| `mtd7` | `0x01c00000` | `0x02400000` | 36.00 MiB | `data` | Auxiliary 36 MiB flash partition (left untouched) |

- **Total non-overlapping flash:** `0x04000000` (**64 MiB / 67,108,864 bytes**).
- **`factory` (`mtd2`) layout:**
  - `0x0000`: MT7628 EEPROM (`0x400` bytes, `nvmem-cells` → `&wmac`)
  - `0x0028`: 6-byte Ethernet MAC address (`nvmem-cells` → `&ethernet`)

---

## 3. Bootloader & Recovery Interfaces

- **Serial Console:** `/dev/ttyS0` at **`57600 8N1`** (3.3V TTL, no flow control).
- **U-Boot HTTP Recovery:** Hold the **Top Button** (`gpio2`) while powering on with a PC connected via Ethernet on static IP `192.168.0.2/24`, then open `http://192.168.0.3/` to upload a `firmware` image (`mtd3` only — never upload to `uboot` or `art`).
- **OpenWrt Failsafe:** Tap the **Top Button** during Linux boot to enter OpenWrt Failsafe on `192.168.1.1`.

---

## 4. UARTs, GPIOs, LEDs & Buttons

### UART Mapping (`ns16550a`, 40 MHz clock)

| Device | DTS Node | MMIO | IRQ | Pinctrl | Function | Baud |
|---|---|---|---|---|---|---|
| `/dev/ttyS0` | `uartlite@c00` | `0x10000c00` | 28 | `uart0` | Serial Console | **57600 8N1** |
| `/dev/ttyS1` | `uart1@d00` | `0x10000d00` | 29 | `uart1` | Smart Energy Meter Ember NCP | **115200 8N1** |
| `/dev/ttyS2` | `uart2@e00` | `0x10000e00` | 30 | `uart2` | Secondary Ember NCP | **115200 8N1** |

### Zigbee Radio Power, Reset & Wake GPIOs

Both Ember Zigbee NCPs require their power rails enabled and reset de-asserted before serial communication works. Our OpenWrt `25.12.7` DTS configures `ephy-digital` + `state_default` pinmux and sets these 4 lines `output-high` via kernel `gpio-hog` nodes:

| GPIO | Direction / State | Hardware Role |
|---|---|---|
| `gpio40` | `out`, `HIGH` | Zigbee Power LDO enable #1 |
| `gpio17` | `out`, `HIGH` | Zigbee Power LDO enable #2 (`spis` pin group → GPIO) |
| `gpio37` | `out`, `HIGH` | Zigbee NCP `RESET` (active-low; `HIGH` = out of reset) |
| `gpio1` | `out`, `HIGH` | Zigbee NCP `WAKE` (`i2s` pin group → GPIO) |

### Front-Panel LEDs & Physical Buttons (`GPIO_ACTIVE_LOW`)

| Type | Label | GPIO | Function |
|---|---|---|---|
| LED | `pwrled` | `gpio4` | Power indicator (solid ON when running) |
| LED | `errled` | `gpio5` | Network indicator (solid ON when Ethernet or Wi-Fi has an IPv4 address) |
| LED | `zigbee` | `gpio19` | Zigbee Meter indicator (Red; solid ON when receiving meter data) |
| Button | `BTN_1` (`wps`) | `gpio2` | **Top Button** — U-Boot HTTP recovery (hold at power-on) / OpenWrt Failsafe (tap at boot) |
| Button | `BTN_0` (`pair`) | `gpio3` | **Back Pinhole Button** — Unused / safe on Clean OpenWrt OS (never unpairs Zigbee) |

---

## 5. Serial UART Connection Guide (Optional Recovery)

1. **Adapter:** Use a **3.3V TTL** USB-to-UART adapter (never 5V).
2. **Wiring:** Connect `GND ↔ GND`, `TX ↔ RX`, `RX ↔ TX` on the `ttyS0` header (do **not** connect `VCC`).
3. **Terminal:**
   ```bash
   picocom -b 57600 --flow n /dev/ttyUSB0
   ```
