#!/usr/bin/env bash
# src/firewall/backends/firewalld.sh — firewalld objects owned by the framework.
#
# Objects: zone svs (external interface, target DROP), zone svs-vpn (VPN interfaces, target
# DROP), services svs-transport / svs-ssh, policies svs-vpn-out (VPN -> allowed routes) and
# svs-vpn-nat (VPN -> Internet, masquerade, FW_NAT=yes).
# The rendered file holds one firewall-cmd command per line, arguments separated by TABs, and is
# applied to the PERMANENT configuration followed by a reload (firewalld cannot create zones in
# the runtime configuration only); validation replays it with firewall-offline-cmd against a
# private copy of /etc/firewalld (--system-config), so nothing live is touched.
# Limits (documented): firewalld has no per-source rate limit nor connlimit — the "high" profile
# uses a global rich-rule limit; use the nftables backend for per-source limits.

FWD_ETC="${SVS_FW_FIREWALLD_ETC:-/etc/firewalld}"
FWD_ZONE=svs FWD_VZONE=svs-vpn FWD_POLICY=svs-vpn-out FWD_NATPOL=svs-vpn-nat

_fwd_running() { command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; }

# _fwd_cmd ARG... — permanent configuration (live daemon or offline)
_fwd_cmd() {
    if [[ -n ${_FWD_SYSCONF:-} ]]; then firewall-offline-cmd --system-config "$_FWD_SYSCONF" "$@"
    elif _fwd_running; then firewall-cmd --permanent "$@"
    else firewall-offline-cmd "$@"; fi
}

# _fwd_zone_of IFACE -> zone name, or "-" when the interface is bound to no zone
_fwd_zone_of() {
    local z
    z=$(_fwd_cmd --get-zone-of-interface="$1" 2>/dev/null) || z=-
    [[ $z =~ ^[A-Za-z0-9_-]+$ ]] || z=-
    printf '%s' "$z"
}

_fwd_line() { local IFS=$'\t'; printf '%s\n' "$*"; }

_fwd_rich() {  # _fwd_rich ZONE RULE
    _fwd_line "--zone=$1" "--add-rich-rule=$2"
}

_fwd_family() { if _fw_is_v6 "$1"; then echo ipv6; else echo ipv4; fi; }

fw_firewalld_render() {
    local profile="$1" out="$2" lvl p c a proto port src limit="" lograte
    fw_prepare "$profile" || return 1
    lvl=$(fw_strictness "$profile")
    [[ -n $FWM_EXT_IFACE ]] || { log_error "firewalld backend needs EXTERNAL_INTERFACE (no default route found)"; return 1; }
    if [[ $FWM_NAT == yes && $FWM_NAT_OUT != "$FWM_EXT_IFACE" ]]; then
        log_error "firewalld backend: FW_NAT_OUT_INTERFACE must be the external interface (zone svs)" "nat_out=$FWM_NAT_OUT" "external=$FWM_EXT_IFACE"; return 1
    fi
    lograte=${FWM_LOG_RATE/second/s}; lograte=${lograte/minute/m}; lograte=${lograte/hour/h}
    ((lvl >= 3)) && limit=" limit value=\"${FWM_HIGH_RATE}/m\""
    {
        printf '# Managed by stunnel-vpn-ssh — firewall profile %s (op %s). Do not edit.\n' "$profile" "$SVS_OP_ID"
        printf '# One firewall-cmd --permanent command per line, TAB-separated arguments.\n'
        _fwd_line "--new-service=svs-transport"
        for p in "${FWM_TCP[@]}"; do _fwd_line "--service=svs-transport" "--add-port=$p/tcp"; done
        for p in "${FWM_UDP[@]}"; do _fwd_line "--service=svs-transport" "--add-port=$p/udp"; done
        _fwd_line "--new-service=svs-ssh"
        _fwd_line "--service=svs-ssh" "--add-port=$FWM_SSH_PORT/tcp"
        _fwd_line "--new-zone=$FWD_ZONE"
        _fwd_line "--zone=$FWD_ZONE" "--set-target=DROP"
        _fwd_line "--zone=$FWD_ZONE" "--add-interface=$FWM_EXT_IFACE"
        if [[ $FWM_IPV6 == drop-all ]]; then _fwd_rich "$FWD_ZONE" 'rule priority="-32000" family="ipv6" drop'; fi
        for c in "${FWM_CUSTOM_DENY4[@]}" "${FWM_CUSTOM_DENY6[@]}"; do
            _fwd_rich "$FWD_ZONE" "rule priority=\"-1000\" family=\"$(_fwd_family "$c")\" source address=\"$c\" drop"
        done
        if ((lvl == 0)); then
            _fwd_rich "$FWD_ZONE" 'rule icmp-type name="echo-request" accept'
        else
            _fwd_rich "$FWD_ZONE" 'rule icmp-type name="echo-request" accept limit value="5/s"'
        fi
        if ((lvl >= 2)) && ((${#FWM_CLIENTS4[@]} + ${#FWM_CLIENTS6[@]})); then
            for c in "${FWM_CLIENTS4[@]}" "${FWM_CLIENTS6[@]}"; do
                _fwd_rich "$FWD_ZONE" "rule family=\"$(_fwd_family "$c")\" source address=\"$c\" service name=\"svs-transport\" accept$limit"
            done
        elif ((lvl >= 3)); then
            _fwd_rich "$FWD_ZONE" "rule service name=\"svs-transport\" accept$limit"
        else
            _fwd_line "--zone=$FWD_ZONE" "--add-service=svs-transport"
        fi
        for c in "${FWM_MGMT4[@]}" "${FWM_MGMT6[@]}"; do
            _fwd_rich "$FWD_ZONE" "rule family=\"$(_fwd_family "$c")\" source address=\"$c\" service name=\"svs-ssh\" accept"
        done
        for a in "${FWM_CUSTOM_ALLOW[@]}"; do
            read -r proto port src <<< "$a"
            if [[ $src == any ]]; then _fwd_line "--zone=$FWD_ZONE" "--add-port=$port/$proto"
            else _fwd_rich "$FWD_ZONE" "rule family=\"$(_fwd_family "$src")\" source address=\"$src\" port port=\"$port\" protocol=\"$proto\" accept"; fi
        done
        ((lvl >= 1)) && _fwd_rich "$FWD_ZONE" "rule priority=\"32000\" log prefix=\"svs-input-drop: \" level=\"info\" limit value=\"$lograte\""
        if ((${#FWM_VPN_IFACES[@]})); then
            _fwd_line "--new-zone=$FWD_VZONE"
            _fwd_line "--zone=$FWD_VZONE" "--set-target=DROP"
            for c in "${FWM_VPN_IFACES[@]}"; do _fwd_line "--zone=$FWD_VZONE" "--add-interface=$c"; done
            for c in "${FWM_VPN4[@]}" "${FWM_VPN6[@]}"; do
                [[ $FWM_IPV6 == drop-all ]] && _fw_is_v6 "$c" && continue
                _fwd_rich "$FWD_VZONE" "rule family=\"$(_fwd_family "$c")\" source address=\"$c\" service name=\"svs-ssh\" accept"
            done
            if ((${#FWM_ROUTES4[@]} + ${#FWM_ROUTES6[@]})); then
                _fwd_line "--new-policy=$FWD_POLICY"
                _fwd_line "--policy=$FWD_POLICY" "--add-ingress-zone=$FWD_VZONE"
                _fwd_line "--policy=$FWD_POLICY" "--add-egress-zone=ANY"
                _fwd_line "--policy=$FWD_POLICY" "--set-target=DROP"
                for c in "${FWM_ROUTES4[@]}" "${FWM_ROUTES6[@]}"; do
                    _fwd_line "--policy=$FWD_POLICY" "--add-rich-rule=rule family=\"$(_fwd_family "$c")\" destination address=\"$c\" accept"
                done
            fi
            if [[ $FWM_NAT == yes ]]; then
                # VPN clients -> Internet through the external interface (zone svs), masqueraded;
                # evaluated before svs-vpn-out (lower priority value)
                _fwd_line "--new-policy=$FWD_NATPOL"
                _fwd_line "--policy=$FWD_NATPOL" "--set-priority=-10"
                _fwd_line "--policy=$FWD_NATPOL" "--add-ingress-zone=$FWD_VZONE"
                _fwd_line "--policy=$FWD_NATPOL" "--add-egress-zone=$FWD_ZONE"
                _fwd_line "--policy=$FWD_NATPOL" "--set-target=ACCEPT"
                _fwd_line "--policy=$FWD_NATPOL" "--add-masquerade"
            fi
        fi
    } > "$out"
    ((lvl >= 3)) && log_warn "firewalld: per-source rate limit and connlimit are not available; a global limit is used" "profile=$profile"
    return 0
}

# allowed option names in a rendered file (anything else is refused before execution)
_FWD_OPTS='^--(new-service|service|new-zone|zone|new-policy|policy|add-port|add-service|add-interface|set-target|add-rich-rule|add-ingress-zone|add-egress-zone|add-masquerade|set-priority)(=.*)?$'

# _fwd_replay FILE — run every line through _fwd_cmd
_fwd_replay() {
    local line args a n=0
    while IFS= read -r line || [[ -n $line ]]; do
        n=$((n + 1))
        [[ -z $line || $line == \#* ]] && continue
        IFS=$'\t' read -r -a args <<< "$line"
        for a in "${args[@]}"; do
            [[ $a =~ $_FWD_OPTS ]] || { log_error "firewalld: refused option in rendered file" "line=$n"; return 1; }
        done
        _fwd_cmd "${args[@]}" >/dev/null || { log_error "firewalld command failed" "line=$n" "cmd=${args[*]}"; return 1; }
    done < "$1"
}

# _fwd_delete_own — remove svs zones/services/policy from the permanent configuration
_fwd_delete_own() {
    local o
    for o in "$FWD_NATPOL" "$FWD_POLICY"; do
        _fwd_cmd --get-policies 2>/dev/null | tr ' ' '\n' | grep -qx "$o" && { _fwd_cmd --delete-policy="$o" >/dev/null || return 1; }
    done
    for o in "$FWD_VZONE" "$FWD_ZONE"; do
        _fwd_cmd --get-zones 2>/dev/null | tr ' ' '\n' | grep -qx "$o" && { _fwd_cmd --delete-zone="$o" >/dev/null || return 1; }
    done
    for o in svs-transport svs-ssh; do
        _fwd_cmd --get-services 2>/dev/null | tr ' ' '\n' | grep -qx "$o" && { _fwd_cmd --delete-service="$o" >/dev/null || return 1; }
    done
    return 0
}

fw_firewalld_validate() {
    local tmp rc=0
    command -v firewall-offline-cmd >/dev/null 2>&1 || { log_error "firewall-offline-cmd not found"; return 1; }
    tmp=$(tmp_make dir)
    if [[ -d $FWD_ETC ]]; then cp -a "$FWD_ETC/." "$tmp/"; fi
    _FWD_SYSCONF=$tmp _fwd_delete_own || rc=1
    ((rc == 0)) && { _FWD_SYSCONF=$tmp _fwd_replay "$1" || rc=1; }
    ((rc == 0)) && { firewall-offline-cmd --system-config "$tmp" --check-config >/dev/null || rc=1; }
    rm -rf -- "$tmp"
    return "$rc"
}

# save: the svs XML files and the zone of every interface the profile binds
fw_firewalld_save() {
    local dir="$1" d f i
    mkdir -p "$dir/firewalld"
    for d in zones services policies; do
        for f in "$FWD_ETC/$d"/svs*.xml; do
            [[ -f $f ]] || continue
            mkdir -p "$dir/firewalld/$d" && cp -p "$f" "$dir/firewalld/$d/" || return 1
        done
    done
    : > "$dir/firewalld/ifaces"
    for i in "$FWM_EXT_IFACE" "${FWM_VPN_IFACES[@]}"; do
        [[ -n $i ]] || continue
        printf '%s %s\n' "$i" "$(_fwd_zone_of "$i")" >> "$dir/firewalld/ifaces"
    done
    # the first binding seen is kept for fw_firewalld_remove
    [[ -f $SVS_STATE/firewall/firewalld.prev-zones ]] || install -m 0600 "$dir/firewalld/ifaces" "$SVS_STATE/firewall/firewalld.prev-zones"
}

_fwd_reload() { if _fwd_running; then firewall-cmd --reload >/dev/null; fi; }

fw_firewalld_apply() {
    _fwd_delete_own && _fwd_replay "$1" && _fwd_reload
}

_fwd_rebind() {  # _fwd_rebind FILE — "iface zone" lines
    local i z
    [[ -f $1 ]] || return 0
    while read -r i z; do
        [[ -n $i ]] || continue
        if [[ $z == - || $z == svs* ]]; then
            z=$(_fwd_zone_of "$i")
            if [[ $z != - ]]; then _fwd_cmd --zone="$z" --remove-interface="$i" >/dev/null || return 1; fi
        else
            _fwd_cmd --zone="$z" --change-interface="$i" >/dev/null || return 1
        fi
    done < "$1"
}

fw_firewalld_restore() {
    local dir="$1" d f
    _fwd_delete_own || return 1
    for d in zones services policies; do
        for f in "$dir/firewalld/$d"/svs*.xml; do
            [[ -f $f ]] || continue
            cp -p "$f" "$FWD_ETC/$d/" || return 1
        done
    done
    _fwd_rebind "$dir/firewalld/ifaces" || return 1
    _fwd_reload
}

fw_firewalld_commit() { return 0; }   # already permanent

fw_firewalld_remove() {
    if [[ $SVS_DRY_RUN == 1 ]]; then log_info "dry-run: would delete firewalld zones svs/svs-vpn, services svs-*, policies svs-vpn-*"; return 0; fi
    _fwd_delete_own || return 1
    _fwd_rebind "$SVS_STATE/firewall/firewalld.prev-zones" || return 1
    rm -f -- "$SVS_STATE/firewall/firewalld.prev-zones"
    _fwd_reload
    log_info "firewalld objects removed"
}

# semantic view of every non-svs zone/policy/service (interface bindings excluded: moving an
# interface into zone svs is an expected change, restored by remove/rollback)
fw_firewalld_foreign_fingerprint() {
    local z
    {
        for z in $(_fwd_cmd --get-zones 2>/dev/null); do
            [[ $z == svs* ]] && continue
            _fwd_cmd --info-zone="$z" 2>/dev/null | grep -v '^[[:space:]]*interfaces:'
        done
        for z in $(_fwd_cmd --get-policies 2>/dev/null); do
            [[ $z == svs* ]] || _fwd_cmd --info-policy="$z" 2>/dev/null
        done
        _fwd_cmd --get-services 2>/dev/null | tr ' ' '\n' | grep -v '^svs-'
    } | sed 's/ (active)$//; s/ (default)$//' | sha256sum | awk '{print $1}'
}

fw_firewalld_postcheck() {
    local rc=0 z
    for z in $FWD_ZONE; do
        if _fwd_cmd --get-zones 2>/dev/null | tr ' ' '\n' | grep -qx "$z"; then pc_ok "firewalld zone $z present"
        else pc_fail "firewalld zone $z missing" "" "firewall-cmd --permanent --get-zones"; rc=1; continue; fi
        if [[ $(_fwd_cmd --zone="$z" --get-target 2>/dev/null) == DROP ]]; then pc_ok "firewalld zone $z target DROP"
        else pc_fail "firewalld zone $z target is not DROP" "" ""; rc=1; fi
    done
    _fwd_running || pc_warn "firewalld is not running: configuration is permanent only" "" "systemctl start firewalld"
    return "$rc"
}
