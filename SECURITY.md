# Security Policy

## Supported Versions

Only the latest release branch of this firmware and `eagle3-bridge` receives security updates:

| Version | Supported |
|---|---|
| OpenWrt `25.12.x` / `eagle3-bridge` `0.6.x` (latest) | Yes |
| Older builds | No |

---

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Private Vulnerability Reporting**:

- https://github.com/Krazy998/openwrt-eagle3/security/advisories/new

Please include:
- A clear description of the vulnerability and its potential impact.
- Steps to reproduce or a proof-of-concept.
- Affected component (`eagle3-bridge`, OpenWrt configuration/DTS, or build scripts).

You can expect an initial acknowledgement within **7 days**, and we will coordinate disclosure once a fix is ready.

---

## Security Architecture & Deployment Guidelines

This firmware is designed specifically for **local and isolated/air-gapped LANs**:

- **Do not expose to the public internet:** Never port-forward HTTP (`80`) or SSH (`22`) to the WAN.
- **Zero cloud / zero remote access:** No outbound cloud agents, telemetry, OpenVPN, or automatic OTA updaters are included.
- **First-boot Admin security:** Public images ship with default Web Console credentials (`admin` / `eagle3`) and **enforce a mandatory password change** before any configuration or control endpoints unlock. Passwords are stored as salted SHA-256 hashes, sessions use `HttpOnly; SameSite=Lax` HMAC-SHA256 cookies, and login attempts are rate-limited per IP.
- **Key-only SSH:** Public images ship with **no pre-baked SSH keys** and password SSH authentication disabled (`dropbear`). Add your OpenSSH public key via **Eagle Console → Security → SSH Public Keys**.
- **Legacy `/cgi-bin/post_manager` API:** Backwards-compatible with Home Assistant's `rainforest_eagle` integration; optionally configure Basic Auth credentials in **Home Assistant → Backwards-Compatible HA XML API** on shared LANs.
- **Zero third-party Go dependencies:** `eagle3-bridge` is built strictly from the Go standard library for a minimal, easily auditable supply chain.
- **Verifiable releases:** Always verify the `.sha256` checksum before flashing, or build directly from source using `./scripts/build_openwrt_phase3.sh`.

---

## Out of Scope

- Vulnerabilities in stock vendor firmware (this is an independent, unofficial community project).
- Risks resulting from exposing the device's HTTP or SSH ports directly to the public internet.
- Physical attacks (an attacker with physical access can use UART or U-Boot recovery).
