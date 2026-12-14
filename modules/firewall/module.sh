#!/usr/bin/env bash
# modules/firewall/module.sh — firewall profiles through ONE manager, with anti-lockout (ADR-005).
#
# The engine lives in src/firewall (fw.sh + backends/*.sh); this module wires it to the standard
# interface. Every live change goes through fw_apply_safe: validation by the real tool, critical
# confirmation, saved state, automatic rollback unless confirmed from a NEW session.
# Extra entry points for the CLI: firewall_confirm OP_ID, firewall_pending.

firewall_profile() {
    local p
    p=$(cfg_get FIREWALL_PROFILE "")
    [[ -n $p ]] || p=$(cfg_get FW_PROFILE standard)
    printf '%s' "$p"
}

firewall_describe() {
    cat <<'TXT'
firewall — host firewall profiles (minimal | standard | strict | high | custom)
  one manager only (nftables table inet svs, iptables SVS-* chains, firewalld svs zones, UFW 'svs' rules);
  SSH reachable only from the VPN (+ FW_MANAGEMENT_CIDRS), transport port(s) only for the tunnel;
  validated with the real tool, applied atomically, rolled back automatically unless confirmed
  from a new session within FW_ROLLBACK_TIMEOUT seconds
TXT
}

firewall_preflight() {
    local rc=0 detected backend others profile
    profile=$(firewall_profile)
    pc_begin "firewall preflight"
    detected=$(fw_detect)
    pc_info "active firewall manager: $detected"
    others=$(fw_conflicts | paste -sd, - || true)
    [[ -n $others ]] && pc_warn "other firewall users active: $others" "only one manager is modified; the others are left untouched" "nft list tables ; iptables -S"
    if backend=$(fw_resolve_backend 2>/dev/null); then pc_ok "backend: $backend"
    else pc_fail "no usable firewall backend" "FW_BACKEND refused or no tool installed" "configure.sh --module firewall --plan"; rc=1; fi
    if fw_prepare "$profile"; then pc_ok "profile $profile: configuration valid"
    else pc_fail "profile $profile: invalid configuration" "see log" "config/firewall.conf"; rc=1; fi
    if ((rc == 0)); then
        if fw_session_check; then pc_ok "current SSH session stays allowed"
        else pc_fail "the current SSH session would be cut" "source outside VPN and FW_MANAGEMENT_CIDRS" "echo \$SSH_CONNECTION"; rc=1; fi
        [[ $FWM_NAT == yes ]] && [[ $(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null) != 1 ]] && \
            pc_warn "FW_NAT=yes but net.ipv4.ip_forward=0" "the VPN modules enable forwarding" "sysctl net.ipv4.ip_forward"
    fi
    pc_end || rc=1
    return "$rc"
}

firewall_plan() {
    local backend profile out
    profile=$(firewall_profile)
    backend=$(fw_resolve_backend) || return
    fw_backend_load "$backend" || return
    out=$(tmp_make)
    "fw_${backend}_render" "$profile" "$out" || return "$SVS_E_VALIDATION"
    printf 'Firewall plan: backend %s, profile %s, rollback after %ss without confirmation\n' \
        "$backend" "$profile" "$(cfg_get FW_ROLLBACK_TIMEOUT 90)"
    cat "$out"
    if [[ $EUID -eq 0 ]]; then
        if "fw_${backend}_validate" "$out"; then echo "validation: OK ($backend tool)"; else echo "validation: FAILED"; return "$SVS_E_VALIDATION"; fi
    else
        echo "validation: skipped (needs root)"
    fi
}

_fw_tool_logical() { case "$1" in nftables) echo nftables ;; iptables) echo iptables ;; firewalld) echo firewalld ;; ufw) echo ufw ;; esac; }
_fw_tool_bin() { case "$1" in nftables) echo nft ;; iptables) echo iptables-restore ;; firewalld) echo firewall-offline-cmd ;; ufw) echo ufw ;; esac; }

firewall_install() {
    local backend
    backend=$(fw_resolve_backend) || return
    if ! command -v "$(_fw_tool_bin "$backend")" >/dev/null 2>&1; then
        pkg_install "$(_fw_tool_logical "$backend")" || return "$SVS_E_APPLY"
    fi
    firewall_configure || return
    firewall_postcheck || return "$SVS_E_POSTCHECK"
}

firewall_configure() { fw_apply_safe "$(firewall_profile)"; }

firewall_confirm() { fw_confirm "$1"; }
firewall_pending() { fw_pending; }

# _fw_probe SRC_CIDR DST_PORT -> open | closed | filtered (TCP, from a temporary netns)
# The netns is connected to the host by a veth pair on 198.18.255.0/30 (RFC 2544 range).
_fw_probe_setup() {
    local ns="$1"
    ip netns add "$ns" || return 1
    ip link add svsfwp0 type veth peer name svsfwp1 || { ip netns del "$ns"; return 1; }
    ip link set svsfwp1 netns "$ns"
    ip addr add 198.18.255.1/30 dev svsfwp0 && ip link set svsfwp0 up
    ip -n "$ns" addr add 198.18.255.2/30 dev svsfwp1 && ip -n "$ns" link set svsfwp1 up && ip -n "$ns" link set lo up
}
_fw_probe_teardown() { ip link del svsfwp0 2>/dev/null || true; ip netns del "$1" 2>/dev/null || true; }
_fw_probe() {
    local ns="$1" port="$2" rc=0
    # shellcheck disable=SC2016 # expanded by the inner shell
    ip netns exec "$ns" timeout 3 bash -c 'exec 3<>"/dev/tcp/198.18.255.1/$1"' _ "$port" 2>/dev/null || rc=$?
    case "$rc" in 0) echo open ;; 124) echo filtered ;; *) echo closed ;; esac
}

firewall_postcheck() {
    local rc=0 backend profile last fp ns r lvl p
    profile=$(firewall_profile)
    pc_begin "firewall"
    if [[ $SVS_DRY_RUN == 1 ]]; then pc_info "dry-run: live firewall post-checks skipped"; pc_end; return 0; fi
    backend=$(fw_resolve_backend 2>/dev/null) || { pc_fail "no usable backend" "" ""; pc_end; return 1; }
    fw_backend_load "$backend" || { pc_end; return 1; }
    fw_prepare "$profile" >/dev/null 2>&1 || true
    "fw_${backend}_postcheck" || rc=1
    [[ -n $(fw_pending) ]] && { pc_warn "unconfirmed firewall change pending: $(fw_pending | paste -sd, -)" "rollback timer running" "sudo touch $(fw_ops_dir)/<op>/confirm"; }
    last=$(find "$(fw_ops_dir)" -mindepth 2 -maxdepth 2 -name result -printf '%T@ %h\n' 2>/dev/null | sort -n | tail -n1 | cut -d' ' -f2-)
    if [[ -n $last && -f $last/foreign.before && $(cat "$last/backend") == "$backend" ]]; then
        fp=$("fw_${backend}_foreign_fingerprint")
        if [[ $fp == "$(cat "$last/foreign.before")" ]]; then pc_ok "rules of other managers unchanged since operation ${last##*/}"
        else pc_warn "rules of other managers changed since operation ${last##*/}" "changed by another tool (never by this framework)" "nft list ruleset ; iptables-save"; fi
    fi
    # live flows from a temporary netns (public source, not in the VPN)
    if [[ $backend =~ ^(nftables|iptables)$ ]] && command -v ip >/dev/null 2>&1 && [[ $(to_bool "${SVS_FW_PROBE:-yes}") == yes ]]; then
        ns="svsfwp$$"
        if _fw_probe_setup "$ns" 2>/dev/null; then
            lvl=$(fw_strictness "$profile")
            for p in "${FWM_TCP[@]}"; do
                r=$(_fw_probe "$ns" "$p")
                if ((lvl >= 2)) && ((${#FWM_CLIENTS4[@]})) && ! _fw_ip_in_list 198.18.255.2 "${FWM_CLIENTS4[@]}"; then
                    if [[ $r == filtered ]]; then pc_ok "TCP $p filtered for a source outside FW_CLIENT_SOURCE_CIDRS"
                    else pc_fail "TCP $p answers a source outside FW_CLIENT_SOURCE_CIDRS ($r)" "" "nft list table inet svs"; rc=1; fi
                elif [[ $r == filtered ]]; then pc_fail "transport TCP $p filtered from a public source" "rule missing" "nft list table inet svs ; iptables -S SVS-INPUT"; rc=1
                else pc_ok "transport TCP $p reachable from a public source ($r)"; fi
            done
            if _fw_ip_in_list 198.18.255.2 "${FWM_MGMT4[@]}" "${FWM_VPN4[@]}"; then
                pc_info "probe source belongs to an SSH-allowed network: SSH filtering not probed"
            else
                r=$(_fw_probe "$ns" "$FWM_SSH_PORT")
                if [[ $r == filtered ]]; then pc_ok "SSH ($FWM_SSH_PORT) filtered from a non-VPN source"
                else pc_fail "SSH ($FWM_SSH_PORT) answers a non-VPN source ($r)" "rule order or foreign rule" "nft list ruleset ; iptables -S"; rc=1; fi
            fi
            _fw_probe_teardown "$ns"
        else
            pc_info "netns probe unavailable (no CAP_SYS_ADMIN / ip netns): flows not probed"
        fi
    fi
    pc_end || rc=1
    return "$rc"
}

firewall_status() {
    local backend
    echo "  active manager: $(fw_detect)"
    backend=$(FW_BACKEND=${FW_BACKEND:-} fw_resolve_backend 2>/dev/null) || { echo "  backend: none usable"; return 0; }
    echo "  backend: $backend, profile: $(firewall_profile)"
    local p; p=$(fw_pending | paste -sd, -)
    [[ -n $p ]] && echo "  PENDING confirmation: $p"
    return 0
}

firewall_uninstall() {
    local backend
    backend=$(fw_resolve_backend) || return
    fw_backend_load "$backend" || return
    if [[ $SVS_DRY_RUN != 1 ]]; then
        require_root
        confirm_critical "Remove every firewall object of the framework ($backend)? Other rules stay; check that the host remains protected." \
            || return "$SVS_E_ABORTED"
    fi
    "fw_${backend}_remove" || return "$SVS_E_APPLY"
    fw_unpersist
}
