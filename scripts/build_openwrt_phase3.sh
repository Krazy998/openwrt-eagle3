#!/usr/bin/env bash
# Phase 3 — Reproducible OpenWrt 25.12.7 Build Script for Rainforest EAGLE-3
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# OpenWrt's Makefile rejects paths containing spaces (e.g. "Code Projects"), so build in /tmp by default
OWRT_DIR="${OWRT_DIR:-/tmp/eagle3-openwrt}"
TARGET_SRC="${REPO_ROOT}/openwrt-target"
OUT_BIN="${REPO_ROOT}/build/openwrt-25.12.7-ramips-mt76x8-rainforest_eagle-3-squashfs-sysupgrade.bin"

if [[ ! -d "${OWRT_DIR}" ]]; then
    echo "==> Cloning OpenWrt v25.12.7..."
    git clone --depth 1 --branch v25.12.7 https://github.com/openwrt/openwrt.git "${OWRT_DIR}"
fi

if [[ ! -x "${REPO_ROOT}/build/eagle3-bridge" ]]; then
    echo "ERROR: build/eagle3-bridge missing. Build it with Go first." >&2
    exit 1
fi

echo "==> Installing EAGLE-3 DTS, target recipe, and 02_network board entry..."
cp "${TARGET_SRC}/dts/mt7628an_rainforest_eagle-3.dts" \
   "${OWRT_DIR}/target/linux/ramips/dts/mt7628an_rainforest_eagle-3.dts"

MK_FILE="${OWRT_DIR}/target/linux/ramips/image/mt76x8.mk"
if ! grep -q "rainforest_eagle-3" "${MK_FILE}"; then
    cat "${TARGET_SRC}/mt76x8-eagle3.mk" >> "${MK_FILE}"
fi

NET_FILE="${OWRT_DIR}/target/linux/ramips/mt76x8/base-files/etc/board.d/02_network"
if ! grep -q "rainforest,eagle-3" "${NET_FILE}"; then
    sed -i 's/mediatek,linkit-smart-7688|\\$/mediatek,linkit-smart-7688|\\\n\trainforest,eagle-3|\\/' "${NET_FILE}"
fi

echo "==> Assembling OpenWrt files/ rootfs overlay..."
rm -rf "${OWRT_DIR}/files"
mkdir -p "${OWRT_DIR}/files/usr/bin" \
         "${OWRT_DIR}/files/etc/init.d" \
         "${OWRT_DIR}/files/etc/uci-defaults" \
         "${OWRT_DIR}/files/etc/dropbear" \
         "${OWRT_DIR}/files/lib/upgrade/keep.d"
chmod 0755 "${OWRT_DIR}/files" "${OWRT_DIR}/files/usr" "${OWRT_DIR}/files/usr/bin" \
           "${OWRT_DIR}/files/etc" "${OWRT_DIR}/files/etc/init.d" "${OWRT_DIR}/files/etc/uci-defaults" \
           "${OWRT_DIR}/files/lib" "${OWRT_DIR}/files/lib/upgrade" "${OWRT_DIR}/files/lib/upgrade/keep.d"
chmod 0700 "${OWRT_DIR}/files/etc/dropbear"

cp "${REPO_ROOT}/build/eagle3-bridge" "${OWRT_DIR}/files/usr/bin/eagle3-bridge"
chmod 0755 "${OWRT_DIR}/files/usr/bin/eagle3-bridge"

cp "${TARGET_SRC}/files/etc/init.d/eagle3-bridge" "${OWRT_DIR}/files/etc/init.d/eagle3-bridge"
chmod 0755 "${OWRT_DIR}/files/etc/init.d/eagle3-bridge"

cp "${TARGET_SRC}/files/etc/uci-defaults/99-eagle3-defaults" "${OWRT_DIR}/files/etc/uci-defaults/99-eagle3-defaults"
chmod 0755 "${OWRT_DIR}/files/etc/uci-defaults/99-eagle3-defaults"

cp "${TARGET_SRC}/files/etc/eagle3-bridge.json" "${OWRT_DIR}/files/etc/eagle3-bridge.json"
chmod 0600 "${OWRT_DIR}/files/etc/eagle3-bridge.json"

cp "${TARGET_SRC}/files/lib/upgrade/keep.d/eagle3-bridge" "${OWRT_DIR}/files/lib/upgrade/keep.d/eagle3-bridge"
chmod 0644 "${OWRT_DIR}/files/lib/upgrade/keep.d/eagle3-bridge"

if [[ "${INCLUDE_LOCAL_SSH_KEYS:-0}" == "1" && -f "${REPO_ROOT}/backups/latest/config/authorized_keys" ]]; then
    cp "${REPO_ROOT}/backups/latest/config/authorized_keys" "${OWRT_DIR}/files/etc/dropbear/authorized_keys"
    chmod 0600 "${OWRT_DIR}/files/etc/dropbear/authorized_keys"
    echo "    Included pre-baked SSH authorized_keys (INCLUDE_LOCAL_SSH_KEYS=1)"
else
    echo "    Public release mode: no SSH keys pre-baked (add keys via Eagle Console -> Security tab)"
fi

echo "==> Applying minimal config.seed and running make defconfig..."
cp "${TARGET_SRC}/config.seed" "${OWRT_DIR}/.config"
make -C "${OWRT_DIR}" defconfig

echo "==> Building OpenWrt 25.12.7 for rainforest_eagle-3 with $(nproc) cores..."
make -C "${OWRT_DIR}" -j"$(nproc)"

BUILT_IMG="${OWRT_DIR}/bin/targets/ramips/mt76x8/openwrt-25.12.7-ramips-mt76x8-rainforest_eagle-3-squashfs-sysupgrade.bin"
if [[ ! -f "${BUILT_IMG}" ]]; then
    # Fallback glob in case version string differs slightly
    BUILT_IMG="$(ls "${OWRT_DIR}"/bin/targets/ramips/mt76x8/*rainforest_eagle-3*sysupgrade.bin | head -n 1)"
fi

mkdir -p "${REPO_ROOT}/build"
cp "${BUILT_IMG}" "${OUT_BIN}"
(cd "${REPO_ROOT}/build" && sha256sum "$(basename "${OUT_BIN}")") | tee "${OUT_BIN}.sha256"
ls -lh "${OUT_BIN}"
echo "==> Build complete: ${OUT_BIN}"
