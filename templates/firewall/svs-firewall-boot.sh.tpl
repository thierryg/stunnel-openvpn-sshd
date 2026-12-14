#!/bin/sh
# Managed by stunnel-vpn-ssh — boot-time loader of the framework's firewall objects only.
# Backend: {{FW_BACKEND_NAME}} ; rules: {{FW_RULES_FILE}}
set -eu
RULES="{{FW_RULES_FILE}}"
[ -r "$RULES" ] || { echo "svs-firewall: $RULES missing" >&2; exit 1; }
case "{{FW_BACKEND_NAME}}" in
    nftables)
        nft -f "$RULES" ;;
    iptables)
        # file = sections "#@ipv4" / "#@ipv6" of iptables-restore input (own chains only)
        awk '/^#@ipv4/{f=1;next} /^#@ipv6/{f=0} f' "$RULES" | iptables-restore --noflush
        iptables -C INPUT -j SVS-INPUT 2>/dev/null || iptables -I INPUT 1 -j SVS-INPUT
        iptables -C FORWARD -j SVS-FORWARD 2>/dev/null || iptables -I FORWARD 1 -j SVS-FORWARD
        if iptables -t nat -S SVS-POSTROUTING >/dev/null 2>&1; then
            iptables -t nat -C POSTROUTING -j SVS-POSTROUTING 2>/dev/null || iptables -t nat -I POSTROUTING 1 -j SVS-POSTROUTING
        fi
        if command -v ip6tables >/dev/null 2>&1; then
            awk '/^#@ipv6/{f=1;next} /^#@ipv4/{f=0} f' "$RULES" | ip6tables-restore --noflush
            ip6tables -C INPUT -j SVS-INPUT 2>/dev/null || ip6tables -I INPUT 1 -j SVS-INPUT
            ip6tables -C FORWARD -j SVS-FORWARD 2>/dev/null || ip6tables -I FORWARD 1 -j SVS-FORWARD
        fi ;;
    *) echo "svs-firewall: unsupported backend" >&2; exit 1 ;;
esac
