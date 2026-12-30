#!/usr/bin/env bash
# Build lean mainline Linux 6.18.67-r28s kernel strictly for NanoPi R28S (RK3528A)
# Includes binderfs/zram/squashfs/overlayfs/nftables/WireGuard + optional OOT modules:
#   - amneziawg.ko + awg/awg-quick (best-effort)
#   - aic8800 SDIO Wi-Fi 6 driver + firmware (best-effort)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

cos_ensure_dirs
START_TS="$(date +%s)"
log "=== [2/5] Building lean Linux ${OS_KVER} kernel for NanoPi R28S ==="

LINUX_TAR="$(find_or_fetch "${LINUX_TARBALL}" "${LINUX_SHA256}" "${LINUX_URL}" "${LINUX_URL_ALT}")"

K_SRC="${COS_SRC_DIR}/linux-${KVER_NUM}"
rm -rf "${K_SRC}"
mkdir -p "${K_SRC}"
tar -xJf "${LINUX_TAR}" -C "${K_SRC}" --strip-components=1
cd "${K_SRC}"

# Apply Rockchip/R28S patches (reused verbatim from parent repo)
apply_patch_crlf_safe "${REPO_ROOT}/ipfire-assets/src/patches/linux/aarch64/0001-mmc-core-set-initial-signal-voltage-on-power-off.patch" 1
apply_patch_crlf_safe "${REPO_ROOT}/ipfire-assets/src/patches/linux/aarch64/0002-pcie-rockchip-host-try-again-if-training-fail.patch" 1
apply_patch_crlf_safe "${REPO_ROOT}/patches/linux/0009-rockchip-rk3528-nanopi-r28s.patch" 1
apply_patch_crlf_safe "${COS_DIR}/config/kernel/patches/0010-r28s-usb-host-mode.patch" 1
apply_patch_crlf_safe "${COS_DIR}/config/kernel/patches/0011-r28s-gmac1-phy-reset.patch" 1

# Generate lean R28S config from arm64 defconfig + fragment
FRAG="${COS_DIR}/config/kernel/r28s-router.fragment"
[ -f "${FRAG}" ] || die "Missing kernel fragment: ${FRAG}"

make ARCH=arm64 CROSS_COMPILE="${OS_CROSS_COMPILE}" defconfig
./scripts/kconfig/merge_config.sh -m .config "${FRAG}"
make ARCH=arm64 CROSS_COMPILE="${OS_CROSS_COMPILE}" olddefconfig

# Assert critical symbols are enabled and major bloat is disabled
assert_sym() {
    local expr="$1"
    grep -qE "^${expr}$" .config || die "Kernel config assertion failed: expected '${expr}'"
}
assert_off() {
    local sym="$1"
    if grep -qE "^${sym}=[ym]$" .config; then
        die "Kernel config bloat assertion failed: expected ${sym} disabled"
    fi
}

assert_sym 'CONFIG_ARCH_ROCKCHIP=y'
assert_sym 'CONFIG_MMC_SDHCI_OF_DWCMSHC=y'
assert_sym 'CONFIG_BLK_DEV_INITRD=y'
assert_sym 'CONFIG_RESET_GPIO=y'
assert_sym 'CONFIG_DWMAC_ROCKCHIP=y'
assert_sym 'CONFIG_R8169=y'
assert_sym 'CONFIG_EXT4_FS=y'
assert_sym 'CONFIG_VFAT_FS=y'
assert_sym 'CONFIG_ANDROID_BINDER_IPC=y'
assert_sym 'CONFIG_ANDROID_BINDERFS=y'
assert_sym 'CONFIG_ZRAM=y'
assert_sym 'CONFIG_NF_TABLES=y'
assert_sym 'CONFIG_WIREGUARD=y'
assert_sym 'CONFIG_SQUASHFS=y'
assert_sym 'CONFIG_OVERLAY_FS=y'
assert_sym 'CONFIG_PSI=y'
assert_sym 'CONFIG_USB_DWC3_HOST=y'
assert_sym 'CONFIG_USB_ANNOUNCE_NEW_DEVICES=y'
assert_sym 'CONFIG_USB_DEFAULT_PERSIST=y'
assert_sym 'CONFIG_USB_HID=y'
assert_sym 'CONFIG_SYN_COOKIES=y'
assert_sym 'CONFIG_NF_LOG_SYSLOG=y'
assert_sym 'CONFIG_MMC_DW_ROCKCHIP=y'
assert_sym 'CONFIG_PWRSEQ_SIMPLE=y'
assert_sym 'CONFIG_CFG80211=[ym]'
assert_sym 'CONFIG_RFKILL=[ym]'
assert_sym 'CONFIG_BPF_SYSCALL=y'
assert_sym 'CONFIG_CGROUP_BPF=y'
assert_sym 'CONFIG_NETFILTER_XTABLES=y'
assert_sym 'CONFIG_NETFILTER_XTABLES_LEGACY=y'
assert_sym 'CONFIG_IP_NF_IPTABLES_LEGACY=y'
assert_sym 'CONFIG_IP_NF_FILTER=y'
assert_sym 'CONFIG_IP_NF_NAT=y'
assert_sym 'CONFIG_IP_NF_RAW=y'
assert_sym 'CONFIG_IP_NF_TARGET_MASQUERADE=y'
assert_sym 'CONFIG_NF_CONNTRACK_MARK=y'
assert_sym 'CONFIG_NETFILTER_XT_MATCH_PHYSDEV=y'
assert_sym 'CONFIG_NETFILTER_XT_TARGET_TCPMSS=y'
assert_sym 'CONFIG_NETFILTER_XT_TARGET_REDIRECT=y'
assert_sym 'CONFIG_IP_NF_TARGET_REDIRECT=y'
assert_sym 'CONFIG_FW_LOADER_COMPRESS=y'
assert_sym 'CONFIG_FW_LOADER_COMPRESS_ZSTD=y'
assert_sym 'CONFIG_NFT_COMPAT=y'
assert_off 'CONFIG_USB_OTG_DISABLE_EXTERNAL_HUB'
assert_off 'CONFIG_DRM'
assert_off 'CONFIG_SOUND'
assert_off 'CONFIG_MEDIA_SUPPORT'
assert_off 'CONFIG_ATA'
assert_off 'CONFIG_KVM'
assert_off 'CONFIG_NET_VENDOR_INTEL'
assert_off 'CONFIG_NET_VENDOR_MELLANOX'

EN_COUNT="$(grep -cE '^CONFIG_[A-Z0-9_]+=[ym]$' .config || true)"
MOD_COUNT="$(grep -cE '^CONFIG_[A-Z0-9_]+=m$' .config || true)"
log "Lean kernel config validated: ${EN_COUNT} enabled symbols (${MOD_COUNT} modules)"

# Compile kernel Image, DTBs, and modules
make ARCH=arm64 CROSS_COMPILE="${OS_CROSS_COMPILE}" -j"${JOBS}" \
    Image rockchip/rk3528-nanopi-r28s.dtb rockchip/rk3528-nanopi-zero2.dtb modules

K_ART="${COS_ART_DIR}/kernel"
rm -rf "${K_ART}"
mkdir -p "${K_ART}/boot/dtbs/rockchip" "${K_ART}/modules" "${K_ART}/oot-bin" "${K_ART}/firmware"

cp -f arch/arm64/boot/Image "${K_ART}/boot/Image"
cp -f arch/arm64/boot/dts/rockchip/rk3528-nanopi-r28s.dtb "${K_ART}/boot/dtbs/rockchip/"
cp -f arch/arm64/boot/dts/rockchip/rk3528-nanopi-zero2.dtb "${K_ART}/boot/dtbs/rockchip/"
cp -f .config "${K_ART}/kernel.config"

make ARCH=arm64 CROSS_COMPILE="${OS_CROSS_COMPILE}" \
    INSTALL_MOD_PATH="${K_ART}/modules" \
    INSTALL_MOD_STRIP=1 \
    modules_install

ACTUAL_KREL="$(make -s ARCH=arm64 CROSS_COMPILE="${OS_CROSS_COMPILE}" kernelrelease)"
log "Kernel release string: ${ACTUAL_KREL}"
printf '%s\n' "${ACTUAL_KREL}" > "${K_ART}/kernelrelease.txt"

OOT_LOG="${K_ART}/oot-modules.txt"
: > "${OOT_LOG}"

# ---------------------------------------------------------------------------
# Best-effort out-of-tree module 1: AmneziaWG (amneziawg.ko + awg/awg-quick)
# ---------------------------------------------------------------------------
if [ "${BUILD_AMNEZIAWG}" = "1" ]; then
    log "Attempting out-of-tree AmneziaWG build against Linux ${ACTUAL_KREL} ..."
    AWG_DIR="${COS_SRC_DIR}/amneziawg-kmod"
    AWG_TOOLS_DIR="${COS_SRC_DIR}/amneziawg-tools"
    rm -rf "${AWG_DIR}" "${AWG_TOOLS_DIR}"
    if git clone --depth 1 https://github.com/amnezia-vpn/amneziawg-linux-kernel-module.git "${AWG_DIR}" 2>&1 \
        && make -C "${K_SRC}" M="${AWG_DIR}/src" ARCH=arm64 CROSS_COMPILE="${OS_CROSS_COMPILE}" -j"${JOBS}" modules 2>&1; then
        mkdir -p "${K_ART}/modules/lib/modules/${ACTUAL_KREL}/extra"
        find "${AWG_DIR}/src" -name 'amneziawg.ko' -exec cp -f {} "${K_ART}/modules/lib/modules/${ACTUAL_KREL}/extra/" \;
        echo "amneziawg.ko: BUILT" >> "${OOT_LOG}"
        if git clone --depth 1 https://github.com/amnezia-vpn/amneziawg-tools.git "${AWG_TOOLS_DIR}" 2>&1 \
            && make -C "${AWG_TOOLS_DIR}/src" CC="${OS_CROSS_COMPILE}gcc" LDFLAGS="-static" -j"${JOBS}" 2>&1; then
            cp -f "${AWG_TOOLS_DIR}/src/wg" "${K_ART}/oot-bin/awg"
            cp -f "${AWG_TOOLS_DIR}/src/wg-quick/linux.bash" "${K_ART}/oot-bin/awg-quick"
            chmod 0755 "${K_ART}/oot-bin/awg" "${K_ART}/oot-bin/awg-quick"
            file "${K_ART}/oot-bin/awg" | grep -qi 'statically linked' \
                || die "Expected statically linked awg binary for Alpine/musl compatibility"
            echo "amneziawg-tools: BUILT (static)" >> "${OOT_LOG}"
        else
            warn "amneziawg-tools build failed (non-fatal)"
            echo "amneziawg-tools: FAILED" >> "${OOT_LOG}"
        fi
    else
        warn "amneziawg.ko build failed against ${ACTUAL_KREL} (non-fatal; WireGuard + sing-box remain available)"
        echo "amneziawg.ko: FAILED" >> "${OOT_LOG}"
    fi
else
    echo "amneziawg: SKIPPED" >> "${OOT_LOG}"
fi

# ---------------------------------------------------------------------------
# Out-of-tree module 2: AIC8800D80 SDIO Wi-Fi 6 driver + firmware (radxa-pkg)
# ---------------------------------------------------------------------------
if [ "${BUILD_AIC8800}" = "1" ]; then
    AIC8800_REF="5.0+git20260123.5f7be68d-12"
    log "Building out-of-tree AIC8800 SDIO Wi-Fi 6 (${AIC8800_REF}) against Linux ${ACTUAL_KREL} ..."
    AIC_DIR="${COS_SRC_DIR}/aic8800"
    rm -rf "${AIC_DIR}"
    git clone --depth 1 --branch "${AIC8800_REF}" https://github.com/radxa-pkg/aic8800.git "${AIC_DIR}" 2>&1 \
        || die "Failed to clone radxa-pkg/aic8800 (${AIC8800_REF})"

    # Apply Debian quilt compatibility patches (Linux 6.1-6.19+, firmware path, fallthrough, etc.)
    # Upstream aic8800 mixes CRLF/LF across .c/.h files while debian/patches are mostly LF
    # (and fix-aic_btusb-use-bluez-by-default.patch uses CRLF), which breaks GNU patch 2.7.6
    # on Ubuntu with "(different line endings)". Normalize both sides to LF before patching.
    [ -f "${AIC_DIR}/debian/patches/series" ] || die "Missing debian/patches/series in aic8800 repo"
    find "${AIC_DIR}/src" -type f \( -name '*.c' -o -name '*.h' -o -name 'Makefile' \) -exec sed -i 's/\r$//' {} +
    find "${AIC_DIR}/debian/patches" -type f -name '*.patch' -exec sed -i 's/\r$//' {} +
    while IFS= read -r p; do
        p="${p%%#*}"
        p="$(printf '%s' "${p}" | xargs)"
        [ -n "${p}" ] || continue
        log "Applying aic8800 patch: ${p}"
        patch -d "${AIC_DIR}" -N -p1 --batch -f < "${AIC_DIR}/debian/patches/${p}" \
            || die "Failed to apply aic8800 patch: ${p}"
    done < "${AIC_DIR}/debian/patches/series"

    AIC_SDIO_SRC="${AIC_DIR}/src/SDIO/driver_fw/driver/aic8800"
    AIC_FW_SRC="${AIC_DIR}/src/SDIO/driver_fw/fw"
    [ -d "${AIC_SDIO_SRC}" ] || die "Missing SDIO driver source dir: ${AIC_SDIO_SRC}"

    # Mainline Linux uses mmc-pwrseq-simple; keep CONFIG_PLATFORM_ROCKCHIP=n (Makefile default)
    # and CONFIG_PLATFORM_UBUNTU=y so vendor-only <linux/rfkill-wlan.h> is not included.
    make -C "${K_SRC}" M="${AIC_SDIO_SRC}" \
        ARCH=arm64 CROSS_COMPILE="${OS_CROSS_COMPILE}" \
        -j"${JOBS}" modules 2>&1 \
        || die "aic8800 SDIO module build failed against ${ACTUAL_KREL}"

    for ko in \
        "${AIC_SDIO_SRC}/aic8800_bsp/aic8800_bsp.ko" \
        "${AIC_SDIO_SRC}/aic8800_fdrv/aic8800_fdrv.ko" \
        "${AIC_SDIO_SRC}/aic8800_btlpm/aic8800_btlpm.ko"; do
        [ -s "${ko}" ] || die "Expected AIC8800 module missing or empty: ${ko}"
    done

    mkdir -p "${K_ART}/modules/lib/modules/${ACTUAL_KREL}/extra/aic8800"
    cp -f \
        "${AIC_SDIO_SRC}/aic8800_bsp/aic8800_bsp.ko" \
        "${AIC_SDIO_SRC}/aic8800_fdrv/aic8800_fdrv.ko" \
        "${AIC_SDIO_SRC}/aic8800_btlpm/aic8800_btlpm.ko" \
        "${K_ART}/modules/lib/modules/${ACTUAL_KREL}/extra/aic8800/"

    # Match fix-sdio-firmware-path.patch + fix-sdio-per-chip-firmware-path.patch:
    # /lib/firmware/aic8800_fw/SDIO/<chip>/
    mkdir -p "${K_ART}/firmware/aic8800_fw/SDIO"
    for fwdir in aic8800 aic8800D80 aic8800D80N aic8800D80X2 aic8800DC; do
        if [ -d "${AIC_FW_SRC}/${fwdir}" ]; then
            cp -a "${AIC_FW_SRC}/${fwdir}" "${K_ART}/firmware/aic8800_fw/SDIO/"
        fi
    done
    [ -s "${K_ART}/firmware/aic8800_fw/SDIO/aic8800D80/fmacfw_8800d80_u02.bin" ] \
        || die "Missing AIC8800D80 firmware blob after copy"

    echo "aic8800-sdio: BUILT (${AIC8800_REF})" >> "${OOT_LOG}"
else
    echo "aic8800-sdio: SKIPPED" >> "${OOT_LOG}"
fi

# Strip extra OOT modules cleanly (not signed)
find "${K_ART}/modules/lib/modules/${ACTUAL_KREL}" -name '*.ko' -exec "${OS_CROSS_COMPILE}strip" --strip-debug {} + 2>/dev/null || true

MOD_BUILT="$(find "${K_ART}/modules/lib/modules/${ACTUAL_KREL}" -name '*.ko' | wc -l | tr -d ' ')"
MOD_SIZE="$(du -sh "${K_ART}/modules/lib/modules/${ACTUAL_KREL}" | awk '{print $1}')"
log "Kernel modules installed: ${MOD_BUILT} files (${MOD_SIZE})"
cat "${OOT_LOG}"

if [ "${CLEAN_SRC}" -eq 1 ]; then
    cd /
    rm -rf "${K_SRC}" "${COS_SRC_DIR}/amneziawg-kmod" "${COS_SRC_DIR}/amneziawg-tools" "${COS_SRC_DIR}/aic8800"
fi

log "Lean Linux ${ACTUAL_KREL} build COMPLETE in $(( $(date +%s) - START_TS ))s -> ${K_ART}"
