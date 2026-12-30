#!/usr/bin/env bash
# Read-only 11-point verification of the produced R28S-OS disk image.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

IMG="${1:-${COS_OUT_DIR}/${DEFAULT_OS_IMG_NAME}}"
[ "$(id -u)" -eq 0 ] || die "Must run as root (use sudo)"
[ -s "${IMG}" ] || die "Image not found: ${IMG}"

UB_BIN="${COS_ART_DIR}/uboot/u-boot-rockchip.bin"
K_CFG="${COS_ART_DIR}/kernel/kernel.config"
PASS=0
FAIL=0

ok()   { printf '[PASS] %s\n' "$*"; PASS=$((PASS + 1)); }
bad()  { printf '[FAIL] %s\n' "$*"; FAIL=$((FAIL + 1)); }

MNT="$(mktemp -d "${COS_WORK_DIR}/mnt-verify.XXXXXX")"
cleanup() {
    set +e
    mountpoint -q "${MNT}/boot" 2>/dev/null && umount "${MNT}/boot"
    mountpoint -q "${MNT}" 2>/dev/null && umount "${MNT}"
    rmdir "${MNT}" 2>/dev/null || true
}
trap cleanup EXIT

echo "=== Verifying R28S-OS image: ${IMG} ==="

# 1. Partition layout check (p1 start >= 32768)
PART_INFO="$(sfdisk -J "${IMG}" | python3 -c '
import json, sys
p = json.load(sys.stdin)["partitiontable"]["partitions"]
for i in range(2):
    print(p[i]["start"], p[i]["size"])
')"
read -r P1_START P1_SIZE < <(printf '%s\n' "${PART_INFO}" | sed -n '1p')
read -r P2_START P2_SIZE < <(printf '%s\n' "${PART_INFO}" | sed -n '2p')
if [ "${P1_START}" -ge 32768 ]; then
    ok "1/11 Partition layout valid (p1 start=${P1_START} >= 32768, p2 start=${P2_START})"
else
    bad "1/11 Partition p1 overlaps U-Boot area (start=${P1_START})"
fi

# 2. U-Boot @ 32 KiB magic & byte-exact match
MAGIC="$(dd if="${IMG}" bs=1 skip=32768 count=4 status=none | tr -cd 'A-Z')"
if [ -s "${UB_BIN}" ]; then
    USIZE="$(stat -c '%s' "${UB_BIN}")"
    if [ "${MAGIC}" = "RKNS" ] && dd if="${IMG}" bs=1 skip=32768 count="${USIZE}" status=none | cmp -s - "${UB_BIN}"; then
        ok "2/11 U-Boot @32 KiB matches artifact (${USIZE} B, magic=${MAGIC})"
    else
        bad "2/11 U-Boot @32 KiB mismatch (magic=${MAGIC})"
    fi
else
    bad "2/11 U-Boot artifact missing for comparison"
fi

mount -o "ro,loop,offset=$(( P2_START * 512 )),sizelimit=$(( P2_SIZE * 512 ))" "${IMG}" "${MNT}"
mount -o "ro,loop,offset=$(( P1_START * 512 )),sizelimit=$(( P1_SIZE * 512 ))" "${IMG}" "${MNT}/boot"

# 3. Kernel Image ARM64 magic ("ARMd" at offset 56)
KM="$(dd if="${MNT}/boot/Image" bs=1 skip=56 count=4 status=none 2>/dev/null | od -An -tx1 | tr -d ' \n' || true)"
[ "${KM}" = "41524d64" ] && ok "3/11 Kernel Image ARMd magic OK" || bad "3/11 Kernel Image magic=${KM}"

# 4. R28S DTB FDT magic (d00dfeed)
DM="$(dd if="${MNT}/boot/dtbs/rockchip/rk3528-nanopi-r28s.dtb" bs=1 count=4 status=none 2>/dev/null | od -An -tx1 | tr -d ' \n' || true)"
[ "${DM}" = "d00dfeed" ] && ok "4/11 DTB rk3528-nanopi-r28s.dtb FDT magic OK" || bad "4/11 DTB magic=${DM}"

# 5. boot.scr/uInit/initrd.img magic + extlinux.conf LABEL=R28SROOT check
SM="$(dd if="${MNT}/boot/boot.scr" bs=1 count=4 status=none 2>/dev/null | od -An -tx1 | tr -d ' \n' || true)"
UM="$(dd if="${MNT}/boot/uInit" bs=1 count=4 status=none 2>/dev/null | od -An -tx1 | tr -d ' \n' || true)"
IM="$(dd if="${MNT}/boot/initrd.img" bs=1 count=2 status=none 2>/dev/null | od -An -tx1 | tr -d ' \n' || true)"
if [ "${SM}" = "27051956" ] && [ "${UM}" = "27051956" ] && [ "${IM}" = "1f8b" ] \
    && grep -q 'INITRD /initrd.img' "${MNT}/boot/extlinux/extlinux.conf" 2>/dev/null \
    && grep -q 'root=LABEL=R28SROOT' "${MNT}/boot/extlinux/extlinux.conf" 2>/dev/null; then
    ok "5/11 boot.scr/uInit/initrd.img/extlinux.conf valid (LABEL=R28SROOT)"
else
    bad "5/11 Boot metadata mismatch (boot.scr=${SM}, uInit=${UM}, initrd=${IM})"
fi

# 6. Lean kernel config assertions (initrd/reset-gpio/binder/zram/nftables ON; DRM/SOUND/MEDIA OFF)
if [ -s "${K_CFG}" ] \
    && grep -q '^CONFIG_BLK_DEV_INITRD=y$' "${K_CFG}" \
    && grep -q '^CONFIG_RESET_GPIO=y$' "${K_CFG}" \
    && grep -q '^CONFIG_ANDROID_BINDER_IPC=y$' "${K_CFG}" \
    && grep -q '^CONFIG_ANDROID_BINDERFS=y$' "${K_CFG}" \
    && grep -q '^CONFIG_ZRAM=y$' "${K_CFG}" \
    && grep -q '^CONFIG_NF_TABLES=y$' "${K_CFG}" \
    && grep -q '^CONFIG_SYN_COOKIES=y$' "${K_CFG}" \
    && grep -q '^CONFIG_NF_LOG_SYSLOG=y$' "${K_CFG}" \
    && grep -q '^CONFIG_USB_DWC3_HOST=y$' "${K_CFG}" \
    && grep -q '^CONFIG_CGROUP_BPF=y$' "${K_CFG}" \
    && grep -q '^CONFIG_NETFILTER_XTABLES_LEGACY=y$' "${K_CFG}" \
    && grep -q '^CONFIG_IP_NF_RAW=y$' "${K_CFG}" \
    && grep -q '^CONFIG_NF_CONNTRACK_MARK=y$' "${K_CFG}" \
    && grep -q '^CONFIG_NETFILTER_XT_MATCH_PHYSDEV=y$' "${K_CFG}" \
    && grep -q '^CONFIG_NETFILTER_XT_TARGET_TCPMSS=y$' "${K_CFG}" \
    && grep -q '^CONFIG_NETFILTER_XT_TARGET_REDIRECT=y$' "${K_CFG}" \
    && grep -q '^CONFIG_IP_NF_TARGET_REDIRECT=y$' "${K_CFG}" \
    && grep -q '^CONFIG_FW_LOADER_COMPRESS=y$' "${K_CFG}" \
    && grep -q '^CONFIG_FW_LOADER_COMPRESS_ZSTD=y$' "${K_CFG}" \
    && ! grep -qE '^CONFIG_(DRM|SOUND|MEDIA_SUPPORT)=[ym]$' "${K_CFG}"; then
    ok "6/11 Kernel config verified (initrd/reset-gpio/binderfs/zram/nftables ON; DRM/SOUND/MEDIA OFF)"
else
    bad "6/11 Kernel config check failed"
fi

# 7. r28s-webui binary present & AArch64 ELF
if [ -x "${MNT}/usr/local/bin/r28s-webui" ] && file "${MNT}/usr/local/bin/r28s-webui" | grep -q 'ARM aarch64'; then
    ok "7/11 r28s-webui ARM64 binary present and executable"
else
    bad "7/11 r28s-webui missing or wrong arch"
fi

# 8. Key Alpine router/container binaries present
MISSING_BINS=""
for b in nft dnsmasq docker adb sing-box openconnect wg jq hostapd iw lsusb; do
    found=0
    for d in bin sbin usr/bin usr/sbin usr/local/bin usr/local/sbin; do
        if [ -x "${MNT}/${d}/${b}" ] || [ -L "${MNT}/${d}/${b}" ]; then
            found=1
            break
        fi
    done
    [ "${found}" -eq 1 ] || MISSING_BINS="${MISSING_BINS} ${b}"
done
[ -z "${MISSING_BINS}" ] && ok "8/11 Key router/VPN/Android binaries present" || bad "8/11 Missing binaries:${MISSING_BINS}"

# 9. OpenRC runlevel links (resolved inside ${MNT}, not on host), configs, autologin & libbrotlienc
MISSING_RC=""
check_in_mnt() {
    local rel="$1"
    local full="${MNT}/${rel}"
    if [ -L "${full}" ]; then
        local tgt
        tgt="$(readlink "${full}")"
        case "${tgt}" in
            /*) [ -e "${MNT}${tgt}" ] || return 1 ;;
            *)  [ -e "$(dirname "${full}")/${tgt}" ] || return 1 ;;
        esac
        return 0
    fi
    [ -e "${full}" ]
}
for l in etc/network/interfaces etc/docker/daemon.json etc/conf.d/dnsmasq etc/amnezia/amneziawg etc/openconnect usr/local/sbin/r28s-autologin usr/local/sbin/r28s-dockerctl usr/local/sbin/r28s-udhcpc-script usr/local/sbin/r28s-ifmap usr/lib/libbrotlienc.so.1 etc/runlevels/sysinit/cgroups etc/runlevels/boot/networking etc/runlevels/boot/r28s-zram etc/runlevels/boot/r28s-firstboot etc/runlevels/boot/r28s-network etc/runlevels/boot/r28s-firewall etc/runlevels/default/containerd etc/runlevels/default/docker etc/runlevels/default/r28s-webui etc/runlevels/default/r28s-vpn-watch etc/runlevels/default/dnsmasq etc/runlevels/default/sshd; do
    check_in_mnt "${l}" || MISSING_RC="${MISSING_RC} ${l}"
done
if grep -q '^rc_need=' "${MNT}/etc/conf.d/dnsmasq" 2>/dev/null; then
    MISSING_RC="${MISSING_RC} dnsmasq-rc_need-deadlock"
fi
if grep -q 'parted.*---pretend-input-tty' "${MNT}/etc/init.d/r28s-firstboot" 2>/dev/null; then
    MISSING_RC="${MISSING_RC} firstboot-parted-hang"
fi
if grep -q '^[^#]*wps_state=' "${MNT}/usr/local/sbin/r28s-netapply" 2>/dev/null; then
    MISSING_RC="${MISSING_RC} hostapd-wps_state-unsupported"
fi
if [ -x "${MNT}/usr/local/bin/awg" ] && ! file "${MNT}/usr/local/bin/awg" | grep -qi 'statically linked'; then
    MISSING_RC="${MISSING_RC} awg-not-static"
fi
[ -x "${MNT}/usr/local/sbin/r28s-autologin" ] || MISSING_RC="${MISSING_RC} r28s-autologin-not-exec"
[ -x "${MNT}/usr/local/sbin/r28s-udhcpc-script" ] || MISSING_RC="${MISSING_RC} r28s-udhcpc-script-not-exec"
[ -x "${MNT}/usr/local/sbin/r28s-ifmap" ] || MISSING_RC="${MISSING_RC} r28s-ifmap-not-exec"
[ -z "${MISSING_RC}" ] && ok "9/11 OpenRC runlevels, autologin, and libbrotlienc OK" || bad "9/11 Missing runlevel links/files:${MISSING_RC}"

# 10. Overlay scripts are pure LF and executable
BAD_SCRIPTS=""
for f in "${MNT}/etc/init.d/"r28s-* "${MNT}/usr/local/sbin/"r28s-*; do
    [ -x "${f}" ] || BAD_SCRIPTS="${BAD_SCRIPTS} not-exec:$(basename "${f}")"
    if python3 -c 'import sys; sys.exit(1 if b"\r" in open(sys.argv[1],"rb").read() else 0)' "${f}"; then
        :
    else
        BAD_SCRIPTS="${BAD_SCRIPTS} crlf:$(basename "${f}")"
    fi
done
[ -z "${BAD_SCRIPTS}" ] && ok "10/11 Overlay scripts LF-only and executable" || bad "10/11 Script issues:${BAD_SCRIPTS}"

# 11. AIC8800D80 SDIO Wi-Fi 6 modules, modules.dep, firmware & /etc/modules autoload
if grep -q '^aic8800-sdio: SKIPPED' "${MNT}/etc/r28s/oot-modules.txt" 2>/dev/null; then
    ok "11/11 AIC8800 SDIO check skipped (aic8800-sdio: SKIPPED)"
else
    AIC_ERR=""
    grep -q '^aic8800-sdio: BUILT' "${MNT}/etc/r28s/oot-modules.txt" 2>/dev/null || AIC_ERR="${AIC_ERR} not-built"
    ls "${MNT}"/lib/modules/*/extra/aic8800/aic8800_bsp.ko >/dev/null 2>&1 || AIC_ERR="${AIC_ERR} missing-bsp-ko"
    ls "${MNT}"/lib/modules/*/extra/aic8800/aic8800_fdrv.ko >/dev/null 2>&1 || AIC_ERR="${AIC_ERR} missing-fdrv-ko"
    grep -q 'aic8800_fdrv\.ko' "${MNT}"/lib/modules/*/modules.dep 2>/dev/null || AIC_ERR="${AIC_ERR} missing-modules-dep"
    [ -s "${MNT}/lib/firmware/aic8800_fw/SDIO/aic8800D80/fmacfw_8800d80_u02.bin" ] || AIC_ERR="${AIC_ERR} missing-d80-fw"
    grep -qx 'aic8800_fdrv' "${MNT}/etc/modules" 2>/dev/null || AIC_ERR="${AIC_ERR} missing-etc-modules"
    [ -z "${AIC_ERR}" ] && ok "11/11 AIC8800D80 SDIO modules, modules.dep, firmware, and /etc/modules OK" || bad "11/11 AIC8800 SDIO issues:${AIC_ERR}"
fi

echo "=== Summary: ${PASS} PASS, ${FAIL} FAIL ==="
[ "${FAIL}" -eq 0 ]
