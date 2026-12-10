#!/usr/bin/env bash
# src/firewall/fw.sh — firewall manager detection and backend dispatch (ADR-005).
#
#   fw_detect          -> firewalld | ufw | nftables | iptables-nft | iptables-legacy | none
#                         (the manager that currently owns the policy)
#   fw_conflicts       -> lists other active managers (warns: only ONE is modified)
#   fw_backend_load B  -> sources src/firewall/backends/<B>.sh which must define:
#        fw_<b>_render PROFILE OUTFILE   render the ruleset/commands for the profile
#        fw_<b>_validate FILE            syntax validation (no change)
#        fw_<b>_save OUTFILE             save current state for rollback
#        fw_<b>_apply FILE               apply
#        fw_<b>_restore FILE             restore a saved state
#        fw_<b>_postcheck                emit pc_* lines
#        fw_<b>_remove                   remove only the framework's objects
# Backends are implemented in src/firewall/backends/.

fw_detect() {
    if [[ -n ${SVS_FW_BACKEND:-} ]]; then echo "$SVS_FW_BACKEND"; return; fi
    if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then echo firewalld; return; fi
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then echo ufw; return; fi
    if command -v nft >/dev/null 2>&1 && nft list tables 2>/dev/null | grep -qvE 'table (ip|ip6) (filter|nat|mangle|raw|security)$'; then
        # native nft tables other than iptables-nft compatibility tables
        if nft list tables 2>/dev/null | grep -q .; then echo nftables; return; fi
    fi
    if command -v iptables >/dev/null 2>&1; then
        if iptables -V 2>/dev/null | grep -q nf_tables; then echo iptables-nft; else echo iptables-legacy; fi
        return
    fi
    if command -v nft >/dev/null 2>&1; then echo nftables; return; fi
    echo none
}

fw_conflicts() {
    local active=()
    command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1 && active+=(firewalld)
    command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active' && active+=(ufw)
    command -v iptables-legacy-save >/dev/null 2>&1 && iptables-legacy-save 2>/dev/null | grep -q '^-A' && active+=(iptables-legacy-rules)
    command -v docker >/dev/null 2>&1 && pgrep -x dockerd >/dev/null 2>&1 && active+=(docker)
    ((${#active[@]})) && printf '%s\n' "${active[@]}"
    return 0
}

fw_backend_load() {
    local b="$1"
    case "$b" in
        nftables|iptables-nft|iptables-legacy|firewalld|ufw) ;;
        *) log_error "unknown firewall backend" "backend=$b"; return 1 ;;
    esac
    [[ $b == iptables-* ]] && b=iptables
    if [[ ! -r $SVS_ROOT/src/firewall/backends/$b.sh ]]; then
        log_error "firewall backend not implemented" "backend=$b"
        return "$SVS_E_UNSUPPORTED"
    fi
    # shellcheck source=/dev/null
    source "$SVS_ROOT/src/firewall/backends/$b.sh"
}
