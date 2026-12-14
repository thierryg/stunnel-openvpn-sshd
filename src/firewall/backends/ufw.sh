#!/usr/bin/env bash
# src/firewall/backends/ufw.sh — UFW rules commented 'svs'; nothing else is changed.
#
# The rendered file holds one ufw rule per line (without the comment, added at apply time).
# Default policies, before.rules and other rules are never modified, therefore:
#   * the default incoming policy must already be deny/reject (checked, never changed);
#   * FW_NAT=yes is refused (masquerading needs before.rules edits: use nftables/iptables);
#   * an existing foreign rule that opens SSH to everyone is reported, not deleted;
#   * per-source limits use "ufw limit" (6 new connections / 30 s per source, fixed by UFW).

_ufw() { ufw "$@"; }

# allowed tokens in a rendered/saved rule
_ufw_token_ok() { [[ $1 =~ ^(allow|deny|reject|limit|route|in|out|on|log|proto|tcp|udp|ipv6-icmp|icmp|from|to|any|port|[0-9]{1,5}|[0-9]{1,5}/(tcp|udp)|[0-9A-Fa-f:./]+|[A-Za-z0-9_.-]{1,15})$ ]]; }

_ufw_args() {  # _ufw_args LINE ARRAYNAME — split and whitelist
    local -n _out="$2"
    local t
    read -r -a _out <<< "$1"
    for t in "${_out[@]}"; do _ufw_token_ok "$t" || { log_error "ufw: refused token in rule" "token=$t"; return 1; }; done
}

fw_ufw_render() {
    local profile="$1" out="$2" lvl proto port c a src v4any=any p verb=allow logkw=""
    fw_prepare "$profile" || return 1
    lvl=$(fw_strictness "$profile")
    if [[ $FWM_NAT == yes ]]; then log_error "ufw backend: FW_NAT=yes is not supported (needs before.rules); use nftables or iptables"; return 1; fi
    [[ $FWM_IPV6 == drop-all ]] && v4any=0.0.0.0/0
    ((lvl >= 1)) && logkw=" log"
    ((lvl >= 3)) && verb=limit
    {
        printf '# Managed by stunnel-vpn-ssh — firewall profile %s (op %s). One ufw rule per line.\n' "$profile" "$SVS_OP_ID"
        for c in "${FWM_CUSTOM_DENY4[@]}" "${FWM_CUSTOM_DENY6[@]}"; do printf 'deny from %s\n' "$c"; done
        for proto in tcp udp; do
            local ports=("${FWM_TCP[@]}")
            [[ $proto == udp ]] && ports=("${FWM_UDP[@]}")
            for p in "${ports[@]}"; do
                if ((lvl >= 2)) && ((${#FWM_CLIENTS4[@]} + ${#FWM_CLIENTS6[@]})); then
                    for c in "${FWM_CLIENTS4[@]}" "${FWM_CLIENTS6[@]}"; do
                        [[ $FWM_IPV6 == drop-all ]] && _fw_is_v6 "$c" && continue
                        printf '%s%s proto %s from %s to any port %s\n' "$verb" "$logkw" "$proto" "$c" "$p"
                    done
                else
                    printf '%s%s proto %s from %s to any port %s\n' "$verb" "$logkw" "$proto" "$v4any" "$p"
                fi
            done
        done
        for c in "${FWM_VPN4[@]}" "${FWM_VPN6[@]}" "${FWM_MGMT4[@]}" "${FWM_MGMT6[@]}"; do
            [[ $FWM_IPV6 == drop-all ]] && _fw_is_v6 "$c" && continue
            printf 'allow proto tcp from %s to any port %s\n' "$c" "$FWM_SSH_PORT"
        done
        for a in "${FWM_CUSTOM_ALLOW[@]}"; do
            read -r proto port src <<< "$a"
            [[ $src == any ]] && src=$v4any
            printf 'allow proto %s from %s to any port %s\n' "$proto" "$src" "$port"
        done
        printf 'deny%s proto tcp from %s to any port %s\n' "$logkw" "$v4any" "$FWM_SSH_PORT"
        for c in "${FWM_VPN_IFACES[@]}"; do
            for a in "${FWM_ROUTES4[@]}" "${FWM_ROUTES6[@]}"; do printf 'route allow in on %s to %s\n' "$c" "$a"; done
        done
    } > "$out"
}

_ufw_each() {  # _ufw_each FILE FN — call FN with the whitelisted args of every rule
    local line args n=0
    while IFS= read -r line || [[ -n $line ]]; do
        n=$((n + 1))
        [[ -z $line || $line == \#* ]] && continue
        _ufw_args "$line" args || { log_error "ufw: invalid rule" "line=$n"; return 1; }
        "$2" "${args[@]}" || { log_error "ufw command failed" "line=$n" "rule=$line"; return 1; }
    done < "$1"
}

_ufw_dry() { _ufw --dry-run "$@" comment svs >/dev/null; }
_ufw_add() { _ufw "$@" comment svs >/dev/null; }
_ufw_del() {
    if [[ $1 == route ]]; then _ufw --force route delete "${@:2}" >/dev/null; else _ufw --force delete "$@" >/dev/null; fi
}

_ufw_default_input() { awk -F= '/^DEFAULT_INPUT_POLICY=/ { gsub(/"/, "", $2); print $2 }' "${SVS_FW_UFW_DEFAULTS:-/etc/default/ufw}" 2>/dev/null; }

fw_ufw_validate() {
    command -v ufw >/dev/null 2>&1 || { log_error "ufw not found"; return 1; }
    case "$(_ufw_default_input)" in
        DROP|REJECT) ;;
        *) log_error "ufw default incoming policy is not deny: set it yourself ('ufw default deny incoming') — it is never changed silently"; return 1 ;;
    esac
    _ufw_each "$1" _ufw_dry
}

# own rules, as ufw rule lines (without "ufw " and the comment)
_ufw_own() {
    _ufw show added 2>/dev/null | sed -n "s/^ufw \(.*\) comment 'svs'\$/\1/p"
}

fw_ufw_save() { _ufw_own > "$1/saved.ufw"; }

_ufw_delete_own() {
    local f
    f=$(tmp_make)
    _ufw_own > "$f"
    _ufw_each "$f" _ufw_del
}

fw_ufw_apply() { _ufw_delete_own && _ufw_each "$1" _ufw_add; }

# "ufw show added" lists IPv4 rules before IPv6-only ones, which loses the order between
# families: replay in the order the renderer uses (deny-from, allow/limit/route, other denies).
_ufw_order() {
    awk '/^deny from [^ ]+$/ { print "1 " NR " " $0; next }
         /^(deny|reject)/    { print "3 " NR " " $0; next }
                             { print "2 " NR " " $0 }' "$1" | sort -k1,1n -k2,2n | cut -d' ' -f3-
}

fw_ufw_restore() {
    local f
    f=$(tmp_make)
    _ufw_order "$1/saved.ufw" > "$f"
    _ufw_delete_own && _ufw_each "$f" _ufw_add
}

fw_ufw_commit() { return 0; }   # UFW persists its own rules

fw_ufw_remove() {
    if [[ $SVS_DRY_RUN == 1 ]]; then log_info "dry-run: would delete every UFW rule commented 'svs'"; return 0; fi
    _ufw_delete_own && log_info "ufw objects removed"
}

fw_ufw_foreign_fingerprint() {
    _ufw show added 2>/dev/null | grep -v "comment 'svs'\$" | sha256sum | awk '{print $1}'
}

fw_ufw_postcheck() {
    local rc=0 own
    own=$(_ufw_own | grep -c . || true)
    if ((own > 0)); then pc_ok "ufw: $own rules commented 'svs'"; else pc_fail "ufw: no rule commented 'svs'" "" "ufw show added"; rc=1; fi
    if _ufw status 2>/dev/null | grep -q 'Status: active'; then pc_ok "ufw active"
    else pc_warn "ufw inactive: rules are stored but not enforced" "" "ufw enable"; fi
    if _ufw show added 2>/dev/null | grep -v "comment 'svs'" | grep -Eq "^ufw allow .*(\\b${FWM_SSH_PORT:-22}(/tcp)?\$|OpenSSH|port ${FWM_SSH_PORT:-22}\\b)"; then
        pc_warn "a foreign UFW rule opens SSH to every source (left untouched)" "rule added outside the framework" "ufw show added"
    fi
    return "$rc"
}
