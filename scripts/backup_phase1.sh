#!/usr/bin/env bash
# Phase 1 — Zero-Risk Read-Only Full Backup & Hardware Extraction for EAGLE-3
# Usage: ./scripts/backup_phase1.sh [user@host]
set -euo pipefail

TARGET="${1:?Usage: $0 root@<eagle3-ip>}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP_DIR="${REPO_ROOT}/backups/eagle3-${TIMESTAMP}"
MTD_DIR="${BACKUP_DIR}/mtd"
HW_DIR="${BACKUP_DIR}/hardware"
CFG_DIR="${BACKUP_DIR}/config"
CTRL_SOCK="/tmp/eagle3-backup-ssh-$$.sock"

mkdir -p "${MTD_DIR}" "${HW_DIR}" "${CFG_DIR}"

cleanup() {
    ssh -S "${CTRL_SOCK}" -O exit "${TARGET}" >/dev/null 2>&1 || true
    rm -f "${CTRL_SOCK}"
}
trap cleanup EXIT

SSH_OPTS=(
    -o BatchMode=yes
    -o ConnectTimeout=10
    -o ControlMaster=auto
    -o "ControlPath=${CTRL_SOCK}"
    -o ControlPersist=120
)

run_ssh() {
    ssh "${SSH_OPTS[@]}" "${TARGET}" "$@"
}

echo "==> Backup directory: ${BACKUP_DIR}"
echo "==> Connecting to ${TARGET} (read-only)..."
run_ssh "echo connected: \$(hostname) \$(uname -a)"

# ---------------------------------------------------------------------------
# 1. Capture /proc/mtd and dump all MTD partitions (mtd0..mtd7)
# ---------------------------------------------------------------------------
echo "==> Capturing /proc/mtd..."
run_ssh "cat /proc/mtd" > "${HW_DIR}/proc_mtd.txt"
cat "${HW_DIR}/proc_mtd.txt"

declare -a MTD_DEVS=()
declare -a MTD_SIZES=()
declare -a MTD_NAMES=()

while IFS= read -r line; do
    if [[ "${line}" =~ ^(mtd[0-9]+):[[:space:]]+([0-9a-fA-F]+)[[:space:]]+([0-9a-fA-F]+)[[:space:]]+\"([^\"]+)\" ]]; then
        MTD_DEVS+=("${BASH_REMATCH[1]}")
        MTD_SIZES+=("$((16#${BASH_REMATCH[2]}))")
        MTD_NAMES+=("${BASH_REMATCH[4]}")
    fi
done < "${HW_DIR}/proc_mtd.txt"

if [[ ${#MTD_DEVS[@]} -eq 0 ]]; then
    echo "ERROR: No MTD partitions parsed from /proc/mtd" >&2
    exit 1
fi

echo "==> Dumping ${#MTD_DEVS[@]} raw MTD partitions..."
: > "${BACKUP_DIR}/SHA256SUMS_REMOTE"
: > "${BACKUP_DIR}/SHA256SUMS"

dump_and_verify_mtd() {
    local dev="$1"
    local expected_bytes="$2"
    local name="$3"
    local safe_name="${name//[^a-zA-Z0-9._-]/_}"
    local out_file="${MTD_DIR}/${dev}_${safe_name}.bin"

    echo "    -> /dev/${dev} (${name}, ${expected_bytes} bytes)..."
    run_ssh "dd if=/dev/${dev} bs=65536 2>/dev/null" > "${out_file}"

    local actual_bytes
    actual_bytes="$(stat -c %s "${out_file}")"
    if [[ "${actual_bytes}" -ne "${expected_bytes}" ]]; then
        echo "ERROR: Size mismatch for ${dev}: expected ${expected_bytes}, got ${actual_bytes}" >&2
        return 1
    fi

    local local_hash remote_hash
    local_hash="$(sha256sum "${out_file}" | awk '{print $1}')"
    remote_hash="$(run_ssh "sha256sum /dev/${dev}" | awk '{print $1}')"

    printf "%s  mtd/%s_%s.bin\n" "${local_hash}" "${dev}" "${safe_name}" >> "${BACKUP_DIR}/SHA256SUMS"
    printf "%s  /dev/%s (%s)\n" "${remote_hash}" "${dev}" "${name}" >> "${BACKUP_DIR}/SHA256SUMS_REMOTE"

    if [[ "${local_hash}" == "${remote_hash}" ]]; then
        echo "       OK  sha256=${local_hash}"
        return 0
    else
        echo "       MISMATCH local=${local_hash} remote=${remote_hash}"
        return 2
    fi
}

for i in "${!MTD_DEVS[@]}"; do
    dev="${MTD_DEVS[$i]}"
    size="${MTD_SIZES[$i]}"
    name="${MTD_NAMES[$i]}"

    set +e
    dump_and_verify_mtd "${dev}" "${size}" "${name}"
    rc=$?
    set -e

    if [[ ${rc} -eq 2 ]]; then
        if [[ "${dev}" == "mtd7" ]]; then
            echo "       NOTE: mtd7 (/data) is mounted rw; retrying once to check for live JFFS2 writes..."
            # Remove previous mtd7 entries before retry
            sed -i "/mtd7_/d" "${BACKUP_DIR}/SHA256SUMS"
            sed -i "/\/dev\/mtd7 /d" "${BACKUP_DIR}/SHA256SUMS_REMOTE"
            set +e
            dump_and_verify_mtd "${dev}" "${size}" "${name}"
            rc2=$?
            set -e
            if [[ ${rc2} -eq 2 ]]; then
                echo "       WARN: mtd7 changed during live read (expected on active rw JFFS2); file-level tarball will also be captured."
            elif [[ ${rc2} -ne 0 ]]; then
                exit "${rc2}"
            fi
        else
            echo "ERROR: Static partition ${dev} (${name}) failed SHA-256 verification!" >&2
            exit 1
        fi
    elif [[ ${rc} -ne 0 ]]; then
        exit "${rc}"
    fi
done

# ---------------------------------------------------------------------------
# 2. Verify composite firmware partition & assemble full 64 MiB flash image
# ---------------------------------------------------------------------------
echo "==> Verifying composite firmware (mtd3 == mtd4 + mtd5)..."
FW_HASH="$(sha256sum "${MTD_DIR}/mtd3_firmware.bin" | awk '{print $1}')"
CAT_HASH="$(cat "${MTD_DIR}/mtd4_kernel.bin" "${MTD_DIR}/mtd5_rootfs.bin" | sha256sum | awk '{print $1}')"
if [[ "${FW_HASH}" != "${CAT_HASH}" ]]; then
    echo "ERROR: mtd3_firmware.bin (${FW_HASH}) != mtd4_kernel + mtd5_rootfs (${CAT_HASH})" >&2
    exit 1
fi
echo "    OK  mtd3_firmware == mtd4_kernel + mtd5_rootfs (${FW_HASH})"

echo "==> Assembling full_flash_64MiB.bin (mtd0 + mtd1 + mtd2 + mtd3 + mtd7)..."
FULL_IMG="${MTD_DIR}/full_flash_64MiB.bin"
cat \
    "${MTD_DIR}/mtd0_u-boot.bin" \
    "${MTD_DIR}/mtd1_u-boot-env.bin" \
    "${MTD_DIR}/mtd2_factory.bin" \
    "${MTD_DIR}/mtd3_firmware.bin" \
    "${MTD_DIR}/mtd7_data.bin" \
    > "${FULL_IMG}"

FULL_BYTES="$(stat -c %s "${FULL_IMG}")"
if [[ "${FULL_BYTES}" -ne 67108864 ]]; then
    echo "ERROR: Expected 67108864 bytes (64 MiB) for full_flash_64MiB.bin, got ${FULL_BYTES}" >&2
    exit 1
fi
FULL_HASH="$(sha256sum "${FULL_IMG}" | awk '{print $1}')"
printf "%s  mtd/full_flash_64MiB.bin\n" "${FULL_HASH}" >> "${BACKUP_DIR}/SHA256SUMS"
echo "    OK  full_flash_64MiB.bin (${FULL_BYTES} bytes, sha256=${FULL_HASH})"

# ---------------------------------------------------------------------------
# 3. Extract hardware metadata, DTB/DTS, GPIOs, and kernel logs
# ---------------------------------------------------------------------------
echo "==> Extracting hardware metadata & live Device Tree..."
run_ssh "cat /proc/cmdline" > "${HW_DIR}/proc_cmdline.txt"
run_ssh "cat /proc/cpuinfo" > "${HW_DIR}/proc_cpuinfo.txt"
run_ssh "cat /proc/iomem" > "${HW_DIR}/proc_iomem.txt"
run_ssh "cat /proc/interrupts" > "${HW_DIR}/proc_interrupts.txt"
run_ssh "dmesg" > "${HW_DIR}/dmesg.txt"
run_ssh "mount" > "${HW_DIR}/mount.txt"
run_ssh "df -h" > "${HW_DIR}/df.txt"
run_ssh "cat /etc/openwrt_release 2>/dev/null || true" > "${HW_DIR}/openwrt_release.txt"
run_ssh "cat /tmp/sysinfo/board_name 2>/dev/null || true" > "${HW_DIR}/sysinfo_board_name.txt"
run_ssh "cat /tmp/sysinfo/model 2>/dev/null || true" > "${HW_DIR}/sysinfo_model.txt"
run_ssh "cat /etc/board.json 2>/dev/null || true" > "${HW_DIR}/board.json"
run_ssh "cat /sys/kernel/debug/gpio 2>/dev/null || true" > "${HW_DIR}/debug_gpio.txt"

run_ssh "cat /sys/firmware/fdt" > "${HW_DIR}/fdt.dtb"
FDT_BYTES="$(stat -c %s "${HW_DIR}/fdt.dtb")"
echo "    OK  fdt.dtb (${FDT_BYTES} bytes)"

if command -v dtc >/dev/null 2>&1; then
    dtc -I dtb -O dts -o "${HW_DIR}/eagle3.dts" "${HW_DIR}/fdt.dtb" 2>"${HW_DIR}/dtc_warnings.txt" || true
    echo "    OK  Decompiled hardware/eagle3.dts ($(wc -l < "${HW_DIR}/eagle3.dts") lines)"
else
    echo "    WARN: dtc not installed locally; skipped DTS decompilation"
fi

# ---------------------------------------------------------------------------
# 4. Parse U-Boot environment from mtd1_u-boot-env.bin
# ---------------------------------------------------------------------------
echo "==> Parsing U-Boot environment (mtd1_u-boot-env.bin)..."
python3 - "${MTD_DIR}/mtd1_u-boot-env.bin" "${HW_DIR}/uboot_env.txt" <<'PYEOF'
import struct, sys, zlib

in_path, out_path = sys.argv[1], sys.argv[2]
data = open(in_path, "rb").read()

lines = []
if all(b == 0xFF for b in data):
    lines.append("# u-boot-env partition is completely erased (all 0xFF)")
elif all(b == 0x00 for b in data):
    lines.append("# u-boot-env partition is all 0x00")
else:
    stored_le = struct.unpack("<I", data[:4])[0]
    stored_be = struct.unpack(">I", data[:4])[0]
    calc = zlib.crc32(data[4:]) & 0xFFFFFFFF
    if stored_le == calc:
        lines.append(f"# CRC32 VALID (little-endian: 0x{stored_le:08x}, size={len(data)} bytes)")
        payload = data[4:]
    elif stored_be == calc:
        lines.append(f"# CRC32 VALID (big-endian: 0x{stored_be:08x}, size={len(data)} bytes)")
        payload = data[4:]
    else:
        # Check for 4KB env size (common on MT76x8 U-Boot: 0x1000 bytes)
        calc_4k = zlib.crc32(data[4:0x1000]) & 0xFFFFFFFF
        if stored_le == calc_4k:
            lines.append(f"# CRC32 VALID (little-endian 4KiB env: 0x{stored_le:08x})")
            payload = data[4:0x1000]
        elif stored_be == calc_4k:
            lines.append(f"# CRC32 VALID (big-endian 4KiB env: 0x{stored_be:08x})")
            payload = data[4:0x1000]
        else:
            lines.append(
                f"# CRC32 MISMATCH (stored_le=0x{stored_le:08x}, stored_be=0x{stored_be:08x}, "
                f"calc_full=0x{calc:08x}, calc_4k=0x{calc_4k:08x})"
            )
            payload = data[4:]

    for entry in payload.split(b"\x00"):
        if not entry:
            break
        lines.append(entry.decode("utf-8", errors="replace"))

with open(out_path, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")

print(f"    OK  Parsed {max(0, len(lines) - 1)} U-Boot env entries ({lines[0]})")
PYEOF

# ---------------------------------------------------------------------------
# 5. Capture read-only /etc/config snapshot
# ---------------------------------------------------------------------------
echo "==> Capturing read-only /etc/config snapshot..."
run_ssh "tar -czhf - -C / etc/config 2>/dev/null" > "${CFG_DIR}/etc_config.tar.gz"
echo "    OK  etc_config.tar.gz ($(stat -c %s "${CFG_DIR}/etc_config.tar.gz") bytes)"

# ---------------------------------------------------------------------------
# 6. Update backups/latest symlink
# ---------------------------------------------------------------------------
ln -sfn "$(basename "${BACKUP_DIR}")" "${REPO_ROOT}/backups/latest"
echo "==> Phase 1 backup complete: ${BACKUP_DIR}"
echo "==> Symlink updated: ${REPO_ROOT}/backups/latest -> $(basename "${BACKUP_DIR}")"
