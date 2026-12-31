#!/bin/sh
# SPDX-License-Identifier: MIT
#
# nikkic NPU direct-TUN offload control (ZTE ZX279133 / ZX279132).
#
# Mirrors the prism-rs approach: tell the kernel NPU driver (/dev/nnp, fallback
# /dev/zx279133-ctl) which TUN device carries proxied flows (Fake-IP ranges) and
# which destinations may bypass the CPU/TUN path (RFC reserved ranges, optional
# China mainland CIDR bypass). Only active in TUN dataplane mode; any failure
# leaves nikki-concord running on its normal CPU TUN path.
#
# Usage: npu.sh apply|disable|status [--json]

NPU_BIN="${NIKKIC_NPU_BIN:-/usr/libexec/nikkic/nikkic-npu}"
SH_DIR="${SH_DIR:-/etc/nikkic/scripts}"
. "$SH_DIR/include.sh" 2>/dev/null || :
TEMP_DIR="${TEMP_DIR:-/var/run/nikkic}"
RUN_PROFILE_PATH="${RUN_PROFILE_PATH:-/etc/nikkic/run/config.yaml}"

npu_log() {
	if command -v log >/dev/null 2>&1; then
		log "NPU" "$*"
	else
		logger -t nikkic-npu "$*" 2>/dev/null || :
	fi
}

npu_disable() {
	[ -x "$NPU_BIN" ] || return 0
	"$NPU_BIN" tun-disable >/dev/null 2>&1 || :
	return 0
}

# Print "<fwmark> <lan_ifname>" resolved from UCI.
resolve_lan_dev() {
	local dev=""
	dev=$(uci -q get network.lan.device 2>/dev/null || :)
	[ -n "$dev" ] || dev=$(uci -q get network.lan.ifname 2>/dev/null || :)
	# multi-value device lists: take the first bridge/interface token
	dev=${dev%% *}
	[ -n "$dev" ] || dev=br-lan
	printf '%s\n' "$dev"
}

npu_apply() {
	[ "${NIKKIC_NPU_DISABLE:-0}" = 1 ] && { npu_disable; return 0; }
	[ -x "$NPU_BIN" ] || return 0
	[ -e /dev/nnp ] || [ -e /dev/zx279133-ctl ] || return 0

	local npu_offload tun_enable ipv6 proxy_ipv6 bypass_cn
	config_load nikkic 2>/dev/null || :
	config_get_bool npu_offload "routing" "npu_offload" 1
	if [ "$npu_offload" = 0 ]; then
		npu_disable
		return 0
	fi

	# Only when the TUN dataplane is actually up and recorded.
	local tun_device
	tun_device=$(cat "$TEMP_DIR/tun-device" 2>/dev/null || :)
	if [ -z "$tun_device" ] && [ -f "$RUN_PROFILE_PATH" ]; then
		tun_device=$(yq -M -r '(.tun | select(.enable == true) | .device) // ""' "$RUN_PROFILE_PATH" 2>/dev/null || :)
	fi
	[ -n "$tun_device" ] || return 0
	ip link show dev "$tun_device" >/dev/null 2>&1 || return 0

	local dns_mode fake_ip4 fake_ip6
	dns_mode=$(yq -M -r '.dns."enhanced-mode" // ""' "$RUN_PROFILE_PATH" 2>/dev/null || :)
	if [ "$dns_mode" != "fake-ip" ]; then
		npu_log "Skipping NPU offload: DNS enhanced-mode is not fake-ip."
		return 1
	fi
	fake_ip4=$(yq -M -r '.dns."fake-ip-range" // ""' "$RUN_PROFILE_PATH" 2>/dev/null || :)
	[ -n "$fake_ip4" ] || fake_ip4="198.18.0.1/16"
	fake_ip6=$(yq -M -r '.dns."fake-ip-range6" // ""' "$RUN_PROFILE_PATH" 2>/dev/null || :)

	config_get tun_fw_mark "routing" "tun_fw_mark" "0x81"
	config_get_bool ipv6 "proxy" "ipv6_proxy" 1
	config_get_bool bypass_cn "proxy" "bypass_china_mainland_ip" 0

	local lan_dev cn_dir
	lan_dev=$(resolve_lan_dev)
	cn_dir=""
	if [ -x "$SH_DIR/cn-bypass.sh" ]; then
		cn_dir=$("$SH_DIR/cn-bypass.sh" path 2>/dev/null || :)
	fi
	[ -n "$cn_dir" ] || cn_dir=/usr/share/nikkic/cn-bypass

	"$NPU_BIN" tun-sync \
		--dev "$tun_device" \
		--lan "$lan_dev" \
		--fwmark "$tun_fw_mark" \
		--fake4 "$fake_ip4" \
		--fake6 "$fake_ip6" \
		--dataplane tun \
		--dport-mode all \
		--bypass-cn "$bypass_cn" \
		--ipv6 "$ipv6" \
		--cn4-file "$cn_dir/geoip_cn.nft" \
		--cn6-file "$cn_dir/geoip6_cn.nft" \
		--wan-acl-mode disabled \
		--lan-acl-mode disabled \
		--ppu-dport 1 \
		--dl-direct 1 \
		--route-fib 1 || {
		npu_log "NPU direct-TUN offload failed for dev=$tun_device lan=$lan_dev; keeping CPU TUN path."
		return 1
	}
	npu_log "NPU direct-TUN offload armed: dev=$tun_device lan=$lan_dev fake4=$fake_ip4 fwmark=$tun_fw_mark bypass_cn=$bypass_cn ipv6=$ipv6."
	return 0
}

case "${1:-}" in
	apply) npu_apply ;;
	disable) npu_disable ;;
	status)
		[ -x "$NPU_BIN" ] || { echo "nikkic-npu not installed" >&2; exit 1; }
		if [ "${2:-}" = "--json" ]; then "$NPU_BIN" tun-stat --json; else "$NPU_BIN" tun-stat; fi ;;
	*) echo "Usage: $0 {apply|disable|status [--json]}" >&2; exit 2 ;;
esac
