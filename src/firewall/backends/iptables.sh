#!/usr/bin/env bash
# src/firewall/backends/iptables.sh — own chains only, IPv4 + IPv6, legacy and nft variants.
#
# Objects: filter/SVS-INPUT jumped from INPUT at position 1, filter/SVS-FORWARD jumped from
# FORWARD at position 1, nat/SVS-POSTROUTING jumped from POSTROUTING (FW_NAT=yes, IPv4).
# The rendered file has two sections, "#@ipv4" and "#@ipv6", each an iptables-restore input that
# only declares (hence flushes) the SVS-* chains; it is loaded with --noflush so no other chain
# or table is touched. SVS-INPUT ends with DROP (the effective INPUT policy); built-in chain
# policies are never changed. The command variant is chosen with SVS_FW_IPTABLES /
# SVS_FW_IP6TABLES (default: iptables / ip6tables as selected by the distribution).

_ipt4() { "${SVS_FW_IPTABLES:-iptables}" -w "$@"; }
_ipt6() { "${SVS_FW_IP6TABLES:-ip6tables}" -w "$@"; }
_ipt_bin() {  # _ipt_bin 4|6 [suffix] -> command name
    local b
    if [[ $1 == 4 ]]; then b=${SVS_FW_IPTABLES:-iptables}; else b=${SVS_FW_IP6TABLES:-ip6tables}; fi
    printf '%s%s' "$b" "${2:-}"
}
_ipt_has6() { command -v "$(_ipt_bin 6)" >/dev/null 2>&1; }

_ipt_ports() { local IFS=,; printf '%s' "$*"; }

# _ipt_section FAMILY(4|6) LEVEL — print one iptables-restore section
_ipt_section() {
    local fam="$1" lvl="$2" vpn=() mgmt=() clients=() routes=() deny=() mask c i proto ports a port src
    local logl="-m limit --limit $FWM_LOG_RATE -j LOG --log-level 6 --log-prefix"
    if [[ $fam == 4 ]]; then
        vpn=("${FWM_VPN4[@]}") mgmt=("${FWM_MGMT4[@]}") clients=("${FWM_CLIENTS4[@]}") routes=("${FWM_ROUTES4[@]}")
        deny=("${FWM_CUSTOM_DENY4[@]}") mask=32
    else
        vpn=("${FWM_VPN6[@]}") mgmt=("${FWM_MGMT6[@]}") clients=("${FWM_CLIENTS6[@]}") routes=("${FWM_ROUTES6[@]}")
        deny=("${FWM_CUSTOM_DENY6[@]}") mask=128
    fi
    printf '*filter\n:SVS-INPUT - [0:0]\n'
    ((${#FWM_VPN_IFACES[@]})) && printf ':SVS-FORWARD - [0:0]\n'
    printf -- '-A SVS-INPUT -i lo -j ACCEPT\n'
    for i in "${FWM_TRUSTED[@]}"; do printf -- '-A SVS-INPUT -i %s -j RETURN\n' "$i"; done
    if [[ $fam == 6 && $FWM_IPV6 == drop-all ]]; then
        printf -- '-A SVS-INPUT -j DROP\n'
    else
        for c in "${deny[@]}"; do printf -- '-A SVS-INPUT -s %s -j DROP\n' "$c"; done
        if ((lvl >= 3)); then printf -- '-A SVS-INPUT -m conntrack --ctstate INVALID %s "svs-invalid: "\n' "$logl"; fi
        printf -- '-A SVS-INPUT -m conntrack --ctstate INVALID -j DROP\n'
        printf -- '-A SVS-INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n'
        if [[ $fam == 4 ]]; then
            for c in destination-unreachable time-exceeded parameter-problem; do printf -- '-A SVS-INPUT -p icmp --icmp-type %s -j ACCEPT\n' "$c"; done
            if ((lvl == 0)); then printf -- '-A SVS-INPUT -p icmp --icmp-type echo-request -j ACCEPT\n'
            else printf -- '-A SVS-INPUT -p icmp --icmp-type echo-request -m limit --limit 5/second --limit-burst 10 -j ACCEPT\n'; fi
        else
            for c in destination-unreachable packet-too-big time-exceeded parameter-problem router-solicitation \
                     router-advertisement neighbour-solicitation neighbour-advertisement; do
                printf -- '-A SVS-INPUT -p ipv6-icmp --icmpv6-type %s -j ACCEPT\n' "$c"
            done
            if ((lvl == 0)); then printf -- '-A SVS-INPUT -p ipv6-icmp --icmpv6-type echo-request -j ACCEPT\n'
            else printf -- '-A SVS-INPUT -p ipv6-icmp --icmpv6-type echo-request -m limit --limit 5/second --limit-burst 10 -j ACCEPT\n'; fi
        fi
        for proto in tcp udp; do
            if [[ $proto == tcp ]]; then ports=$(_ipt_ports "${FWM_TCP[@]}"); else ports=$(_ipt_ports "${FWM_UDP[@]}"); fi
            [[ -n $ports ]] || continue
            if ((lvl >= 3)); then
                printf -- '-A SVS-INPUT -p %s -m multiport --dports %s -m conntrack --ctstate NEW -m connlimit --connlimit-above %d --connlimit-mask %d %s "svs-connlimit: "\n' "$proto" "$ports" "$FWM_HIGH_CONN" "$mask" "$logl"
                printf -- '-A SVS-INPUT -p %s -m multiport --dports %s -m conntrack --ctstate NEW -m connlimit --connlimit-above %d --connlimit-mask %d -j DROP\n' "$proto" "$ports" "$FWM_HIGH_CONN" "$mask"
                printf -- '-A SVS-INPUT -p %s -m multiport --dports %s -m conntrack --ctstate NEW -m hashlimit --hashlimit-above %d/minute --hashlimit-burst 10 --hashlimit-mode srcip --hashlimit-name svs-%s%s -j DROP\n' "$proto" "$ports" "$FWM_HIGH_RATE" "$proto" "$fam"
            fi
            if ((lvl >= 2)) && ((${#FWM_CLIENTS4[@]} + ${#FWM_CLIENTS6[@]})); then
                for c in "${clients[@]}"; do printf -- '-A SVS-INPUT -s %s -p %s -m multiport --dports %s -j ACCEPT\n' "$c" "$proto" "$ports"; done
            else
                printf -- '-A SVS-INPUT -p %s -m multiport --dports %s -j ACCEPT\n' "$proto" "$ports"
            fi
        done
        for c in "${vpn[@]}"; do printf -- '-A SVS-INPUT -s %s -p tcp --dport %s -j ACCEPT\n' "$c" "$FWM_SSH_PORT"; done
        for c in "${mgmt[@]}"; do printf -- '-A SVS-INPUT -s %s -p tcp --dport %s -j ACCEPT\n' "$c" "$FWM_SSH_PORT"; done
        for a in "${FWM_CUSTOM_ALLOW[@]}"; do
            read -r proto port src <<< "$a"
            if [[ $src == any ]]; then printf -- '-A SVS-INPUT -p %s --dport %s -j ACCEPT\n' "$proto" "$port"
            elif { [[ $fam == 6 ]] && _fw_is_v6 "$src"; } || { [[ $fam == 4 ]] && ! _fw_is_v6 "$src"; }; then
                printf -- '-A SVS-INPUT -s %s -p %s --dport %s -j ACCEPT\n' "$src" "$proto" "$port"
            fi
        done
        ((lvl >= 1)) && printf -- '-A SVS-INPUT %s "svs-input-drop: "\n' "$logl"
        printf -- '-A SVS-INPUT -j DROP\n'
    fi
    if ((${#FWM_VPN_IFACES[@]})); then
        for i in "${FWM_VPN_IFACES[@]}"; do
            for c in "${FWM_VPN_IFACES[@]}"; do printf -- '-A SVS-FORWARD -i %s -o %s -j DROP\n' "$i" "$c"; done
        done
        for i in "${FWM_VPN_IFACES[@]}"; do
            printf -- '-A SVS-FORWARD -o %s -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n' "$i"
            ((lvl >= 2)) && printf -- '-A SVS-FORWARD -o %s %s "svs-fwd-in-drop: "\n' "$i" "$logl"
            printf -- '-A SVS-FORWARD -o %s -j DROP\n' "$i"
            if ! [[ $fam == 6 && $FWM_IPV6 == drop-all ]]; then
                for c in "${routes[@]}"; do printf -- '-A SVS-FORWARD -i %s -d %s -j ACCEPT\n' "$i" "$c"; done
                [[ $FWM_NAT == yes && $fam == 4 ]] && printf -- '-A SVS-FORWARD -i %s -o %s -j ACCEPT\n' "$i" "$FWM_NAT_OUT"
            fi
            ((lvl >= 2)) && printf -- '-A SVS-FORWARD -i %s %s "svs-fwd-out-drop: "\n' "$i" "$logl"
            printf -- '-A SVS-FORWARD -i %s -j DROP\n' "$i"
        done
    fi
    printf 'COMMIT\n'
    if [[ $FWM_NAT == yes && $fam == 4 ]]; then
        printf '*nat\n:SVS-POSTROUTING - [0:0]\n'
        for c in "${vpn[@]}"; do printf -- '-A SVS-POSTROUTING -s %s -o %s -j MASQUERADE\n' "$c" "$FWM_NAT_OUT"; done
        printf 'COMMIT\n'
    fi
}

fw_iptables_render() {
    local profile="$1" out="$2" lvl
    fw_prepare "$profile" || return 1
    lvl=$(fw_strictness "$profile")
    {
        printf '# Managed by stunnel-vpn-ssh — firewall profile %s (op %s). Do not edit.\n' "$profile" "$SVS_OP_ID"
        printf '# Load each section with iptables-restore --noflush: only SVS-* chains are declared.\n'
        printf '#@ipv4\n'; _ipt_section 4 "$lvl"
        printf '#@ipv6\n'; _ipt_section 6 "$lvl"
    } > "$out"
}

_ipt_part() {  # _ipt_part FILE 4|6
    awk -v want="#@ipv$2" '/^#@ipv[46]$/ { f = ($0 == want); next } f' "$1"
}

fw_iptables_validate() {
    "$(_ipt_bin 4 -restore)" --test --noflush < <(_ipt_part "$1" 4) || return 1
    if _ipt_has6; then "$(_ipt_bin 6 -restore)" --test --noflush < <(_ipt_part "$1" 6) || return 1; fi
}

# _ipt_hook FAM TABLE BUILTIN CHAIN add|del
_ipt_hook() {
    local fam="$1" t="$2" b="$3" c="$4" op="$5" f=_ipt4
    [[ $fam == 6 ]] && f=_ipt6
    "$f" -t "$t" -S "$c" >/dev/null 2>&1 || return 0
    if [[ $op == add ]]; then
        # keep exactly one jump, at position 1
        while "$f" -t "$t" -C "$b" -j "$c" 2>/dev/null; do "$f" -t "$t" -D "$b" -j "$c"; done
        "$f" -t "$t" -I "$b" 1 -j "$c"
    else
        while "$f" -t "$t" -C "$b" -j "$c" 2>/dev/null; do "$f" -t "$t" -D "$b" -j "$c"; done
    fi
}

# _ipt_drop_chain FAM TABLE BUILTIN CHAIN
_ipt_drop_chain() {
    local f=_ipt4
    [[ $1 == 6 ]] && f=_ipt6
    "$f" -t "$2" -S "$4" >/dev/null 2>&1 || return 0
    _ipt_hook "$1" "$2" "$3" "$4" del
    "$f" -t "$2" -F "$4" && "$f" -t "$2" -X "$4"
}

_ipt_hooks_all() {  # _ipt_hooks_all FAM add|del
    _ipt_hook "$1" filter INPUT SVS-INPUT "$2" && _ipt_hook "$1" filter FORWARD SVS-FORWARD "$2" \
        && _ipt_hook "$1" nat POSTROUTING SVS-POSTROUTING "$2"
}

# chains declared in a restore input, as "table chain"
_ipt_declared() { awk '/^\*/ { t = substr($0, 2) } /^:SVS-/ { print t, substr($1, 2) }' "$1"; }

# _ipt_load FAM FILE — load a section, add the jumps, delete SVS chains the file does not declare
_ipt_load() {
    local fam="$1" f="$2" fn=_ipt4 t c b
    [[ $fam == 6 ]] && fn=_ipt6
    "$(_ipt_bin "$fam" -restore)" --noflush < "$f" || return 1
    _ipt_hooks_all "$fam" add || return 1
    for t in "filter INPUT SVS-INPUT" "filter FORWARD SVS-FORWARD" "nat POSTROUTING SVS-POSTROUTING"; do
        read -r t b c <<< "$t"
        grep -qx "$t $c" < <(_ipt_declared "$f") && continue
        "$fn" -t "$t" -S "$c" >/dev/null 2>&1 && { _ipt_drop_chain "$fam" "$t" "$b" "$c" || return 1; }
    done
    return 0
}

fw_iptables_apply() {
    local p4 p6
    p4=$(tmp_make) p6=$(tmp_make)
    _ipt_part "$1" 4 > "$p4"; _ipt_part "$1" 6 > "$p6"
    _ipt_load 4 "$p4" || return 1
    if _ipt_has6; then _ipt_load 6 "$p6" || return 1; fi
}

# _ipt_own_dump FAM — restore input reproducing the current SVS-* chains (empty if none)
_ipt_own_dump() {
    local fam="$1"
    "$(_ipt_bin "$fam" -save)" 2>/dev/null | awk '
        /^\*/ { t = $0; n = 0; delete buf; next }
        /^:SVS-/ { sub(/\[[0-9]+:[0-9]+\]/, "[0:0]"); buf[++n] = $0; next }
        /^-A SVS-/ { buf[++n] = $0; next }
        /^COMMIT/ { if (n) { print t; for (i = 1; i <= n; i++) print buf[i]; print "COMMIT" } n = 0 }'
}

fw_iptables_save() {
    local dir="$1"
    _ipt_own_dump 4 > "$dir/saved.v4" || return 1
    if _ipt_has6; then _ipt_own_dump 6 > "$dir/saved.v6" || return 1; else : > "$dir/saved.v6"; fi
}

fw_iptables_restore() {
    local dir="$1" fam rc=0 c
    for fam in 4 6; do
        [[ $fam == 6 ]] && ! _ipt_has6 && continue
        if [[ -s $dir/saved.v$fam ]]; then
            _ipt_load "$fam" "$dir/saved.v$fam" || rc=1
        else
            for c in "filter INPUT SVS-INPUT" "filter FORWARD SVS-FORWARD" "nat POSTROUTING SVS-POSTROUTING"; do
                # shellcheck disable=SC2086 # "table builtin chain" must split
                _ipt_drop_chain "$fam" $c || rc=1
            done
        fi
    done
    return "$rc"
}

fw_iptables_commit() { fw_persist iptables "$1"; }

fw_iptables_remove() {
    local fam c
    if [[ $SVS_DRY_RUN == 1 ]]; then log_info "dry-run: would delete chains SVS-INPUT, SVS-FORWARD, SVS-POSTROUTING"; return 0; fi
    for fam in 4 6; do
        [[ $fam == 6 ]] && ! _ipt_has6 && continue
        for c in "filter INPUT SVS-INPUT" "filter FORWARD SVS-FORWARD" "nat POSTROUTING SVS-POSTROUTING"; do
            # shellcheck disable=SC2086
            _ipt_drop_chain "$fam" $c || return 1
        done
    done
    log_info "iptables objects removed" "chains=SVS-INPUT,SVS-FORWARD,SVS-POSTROUTING"
}

fw_iptables_foreign_fingerprint() {
    local fam
    for fam in 4 6; do
        [[ $fam == 6 ]] && ! _ipt_has6 && continue
        "$(_ipt_bin "$fam" -save)" 2>/dev/null \
            | grep -v -e '^#' -e 'SVS-' | sed -E 's/\[[0-9]+:[0-9]+\]/[0:0]/'
    done | sha256sum | awk '{print $1}'
}

fw_iptables_postcheck() {
    local fam rc=0 first last
    for fam in 4 6; do
        [[ $fam == 6 ]] && ! _ipt_has6 && continue
        local f=_ipt4; [[ $fam == 6 ]] && f=_ipt6
        if ! "$f" -S SVS-INPUT >/dev/null 2>&1; then
            pc_fail "IPv$fam chain SVS-INPUT missing" "not applied or removed" "$(_ipt_bin "$fam") -S SVS-INPUT"; rc=1; continue
        fi
        first=$("$f" -S INPUT | awk '/^-A INPUT/ { print; exit }')
        if [[ $first == "-A INPUT -j SVS-INPUT" ]]; then pc_ok "IPv$fam INPUT jumps to SVS-INPUT first"
        else pc_fail "IPv$fam SVS-INPUT is not the first INPUT rule" "another tool inserted rules before it" "$(_ipt_bin "$fam") -S INPUT"; rc=1; fi
        last=$("$f" -S SVS-INPUT | tail -n1)
        if [[ $last == "-A SVS-INPUT -j DROP" ]]; then pc_ok "IPv$fam SVS-INPUT ends with DROP (default deny)"
        else pc_fail "IPv$fam SVS-INPUT does not end with DROP" "" "$(_ipt_bin "$fam") -S SVS-INPUT"; rc=1; fi
    done
    return "$rc"
}
