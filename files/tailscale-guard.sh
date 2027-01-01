#!/bin/sh
# SPDX-License-Identifier: MIT
#
# When nikki-concord's built-in Tailscale mesh is enabled in the running
# profile, disable and stop the firmware's system Tailscale service. Both
# daemons would otherwise compete for routes, DNS and the same tailnet node.
# If the built-in mesh is off, leave the system service untouched.

profile="${1:-/etc/nikkic/run/config.yaml}"
[ -f "$profile" ] || exit 0
command -v yq >/dev/null 2>&1 || exit 0

# Keep only POSIX/busybox-safe pipelines: BusyBox tr on ZWRT mishandles
# `tr -d '[:space:]'` (it can corrupt "true" into "trl"), so strip the
# trailing newline via command substitution and lowercase ASCII only.
enabled=$(yq -M -r '.mesh.tailscale.enable // false' "$profile" 2>/dev/null |
    tr 'A-Z' 'a-z') || exit 0
case "$enabled" in
    true|yes|on|1) ;;
    *) exit 0 ;;
esac

[ -x /etc/init.d/tailscale ] || exit 0

changed=0
if /etc/init.d/tailscale enabled >/dev/null 2>&1; then
    /etc/init.d/tailscale disable >/dev/null 2>&1 || :
    changed=1
fi
if pidof tailscaled >/dev/null 2>&1 || pgrep -x tailscaled >/dev/null 2>&1; then
    /etc/init.d/tailscale stop >/dev/null 2>&1 || :
    changed=1
fi

if [ "$changed" = 1 ]; then
    if command -v log >/dev/null 2>&1; then
        log "Tailscale" "Disabled system Tailscale because nikkic built-in mesh.tailscale is enabled."
    else
        logger -t nikkic "disabled system Tailscale: built-in mesh.tailscale is enabled" 2>/dev/null || :
    fi
fi
exit 0
