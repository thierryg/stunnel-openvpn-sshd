#!/usr/bin/env bash
# src/firewall/backends/nftables.sh — table `inet svs` only; the rest of the ruleset is never touched.
#
# Every base chain of every table sees the packet: a drop in `inet svs` is final, an accept only
# ends evaluation in this table. Our input chain (policy drop) is therefore the effective policy
# for the host, while other tables (Docker, libvirt, firewalld) keep working. Interfaces listed
# in FW_TRUSTED_INTERFACES are accepted here and left to their own manager.
# The rendered file is idempotent and atomic: "table / delete table / table { ... }" in one
# nft transaction.

FW_NFT_TABLE="inet svs"

_nft_elems() {  # _nft_elems ITEM... -> "a, b, c"
    local IFS=,
    local s="$*"
    printf '%s' "${s//,/, }"
}

_nft_set() {  # _nft_set NAME TYPE ITEM...
    local name="$1" type="$2"; shift 2
    if (($#)); then
        printf '    set %s { type %s; flags interval; auto-merge; elements = { %s } }\n' "$name" "$type" "$(_nft_elems "$@")"
    else
        printf '    set %s { type %s; flags interval; }\n' "$name" "$type"
    fi
}

_nft_quote_ifaces() {  # "a" , "b"
    local i q=()
    for i in "$@"; do q+=("\"$i\""); done
    _nft_elems "${q[@]}"
}

fw_nftables_render() {
    local profile="$1" out="$2" lvl tcp udp vpnifs a proto port src
    fw_prepare "$profile" || return 1
    lvl=$(fw_strictness "$profile")
    tcp=$(_nft_elems "${FWM_TCP[@]}") udp=$(_nft_elems "${FWM_UDP[@]}")
    vpnifs=$(_nft_quote_ifaces "${FWM_VPN_IFACES[@]}")
    {
        printf '# Managed by stunnel-vpn-ssh — firewall profile %s (op %s). Do not edit.\n' "$profile" "$SVS_OP_ID"
        printf '# Only table %s is created/replaced; no other table is flushed.\n' "$FW_NFT_TABLE"
        printf 'table %s\ndelete table %s\ntable %s {\n' "$FW_NFT_TABLE" "$FW_NFT_TABLE" "$FW_NFT_TABLE"
        _nft_set vpn4 ipv4_addr "${FWM_VPN4[@]}"
        _nft_set vpn6 ipv6_addr "${FWM_VPN6[@]}"
        _nft_set mgmt4 ipv4_addr "${FWM_MGMT4[@]}"
        _nft_set mgmt6 ipv6_addr "${FWM_MGMT6[@]}"
        _nft_set clients4 ipv4_addr "${FWM_CLIENTS4[@]}"
        _nft_set clients6 ipv6_addr "${FWM_CLIENTS6[@]}"
        _nft_set routes4 ipv4_addr "${FWM_ROUTES4[@]}"
        _nft_set routes6 ipv6_addr "${FWM_ROUTES6[@]}"
        _nft_set deny4 ipv4_addr "${FWM_CUSTOM_DENY4[@]}"
        _nft_set deny6 ipv6_addr "${FWM_CUSTOM_DENY6[@]}"
        if ((lvl >= 3)); then
            printf '    set ratelimit4 { type ipv4_addr; flags dynamic; timeout 2m; size 65536; }\n'
            printf '    set ratelimit6 { type ipv6_addr; flags dynamic; timeout 2m; size 65536; }\n'
            printf '    set connlimit4 { type ipv4_addr; flags dynamic; size 65536; }\n'
            printf '    set connlimit6 { type ipv6_addr; flags dynamic; size 65536; }\n'
        fi
        printf '\n    chain input {\n        type filter hook input priority filter; policy drop;\n'
        printf '        iif "lo" accept\n'
        ((${#FWM_TRUSTED[@]})) && printf '        iifname { %s } accept comment "left to other managers"\n' "$(_nft_quote_ifaces "${FWM_TRUSTED[@]}")"
        [[ $FWM_IPV6 == drop-all ]] && printf '        meta nfproto ipv6 drop comment "FW_IPV6_POLICY=drop-all"\n'
        printf '        ip saddr @deny4 drop\n        ip6 saddr @deny6 drop\n'
        printf '        ct state invalid %sdrop\n' "$( ((lvl >= 3)) && printf 'counter ')"
        printf '        ct state established,related accept\n'
        printf '        meta l4proto ipv6-icmp icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert, packet-too-big, destination-unreachable, time-exceeded, parameter-problem } accept\n'
        printf '        meta l4proto icmp icmp type { destination-unreachable, time-exceeded, parameter-problem } accept\n'
        if ((lvl == 0)); then
            printf '        icmp type echo-request accept\n        icmpv6 type echo-request accept\n'
        else
            printf '        icmp type echo-request limit rate 5/second burst 10 packets accept\n'
            printf '        icmpv6 type echo-request limit rate 5/second burst 10 packets accept\n'
        fi
        for proto in tcp udp; do
            local ports=$tcp
            [[ $proto == udp ]] && ports=$udp
            [[ -n $ports ]] || continue
            if ((lvl >= 3)); then
                printf '        %s dport { %s } ct state new add @connlimit4 { ip saddr ct count over %d } counter drop\n' "$proto" "$ports" "$FWM_HIGH_CONN"
                printf '        %s dport { %s } ct state new add @connlimit6 { ip6 saddr ct count over %d } counter drop\n' "$proto" "$ports" "$FWM_HIGH_CONN"
                printf '        %s dport { %s } ct state new add @ratelimit4 { ip saddr limit rate over %d/minute burst 10 packets } counter drop\n' "$proto" "$ports" "$FWM_HIGH_RATE"
                printf '        %s dport { %s } ct state new add @ratelimit6 { ip6 saddr limit rate over %d/minute burst 10 packets } counter drop\n' "$proto" "$ports" "$FWM_HIGH_RATE"
            fi
            if ((lvl >= 2)) && ((${#FWM_CLIENTS4[@]} + ${#FWM_CLIENTS6[@]})); then
                printf '        ip saddr @clients4 %s dport { %s } accept\n' "$proto" "$ports"
                printf '        ip6 saddr @clients6 %s dport { %s } accept\n' "$proto" "$ports"
            else
                printf '        %s dport { %s } accept comment "VPN/TLS transport"\n' "$proto" "$ports"
            fi
        done
        printf '        ip saddr @vpn4 tcp dport %s accept comment "SSH from the VPN"\n' "$FWM_SSH_PORT"
        printf '        ip6 saddr @vpn6 tcp dport %s accept comment "SSH from the VPN"\n' "$FWM_SSH_PORT"
        printf '        ip saddr @mgmt4 tcp dport %s accept comment "SSH break-glass"\n' "$FWM_SSH_PORT"
        printf '        ip6 saddr @mgmt6 tcp dport %s accept comment "SSH break-glass"\n' "$FWM_SSH_PORT"
        for a in "${FWM_CUSTOM_ALLOW[@]}"; do
            read -r proto port src <<< "$a"
            if [[ $src == any ]]; then printf '        %s dport %s accept comment "custom"\n' "$proto" "$port"
            elif _fw_is_v6 "$src"; then printf '        ip6 saddr %s %s dport %s accept comment "custom"\n' "$src" "$proto" "$port"
            else printf '        ip saddr %s %s dport %s accept comment "custom"\n' "$src" "$proto" "$port"; fi
        done
        ((lvl >= 1)) && printf '        limit rate %s log prefix "svs-input-drop: " level info\n' "$FWM_LOG_RATE"
        printf '    }\n'
        if ((${#FWM_VPN_IFACES[@]})); then
            printf '\n    chain forward {\n        type filter hook forward priority filter; policy accept;\n'
            printf '        iifname { %s } oifname { %s } drop comment "no client-to-client"\n' "$vpnifs" "$vpnifs"
            printf '        oifname { %s } ct state established,related accept\n' "$vpnifs"
            ((lvl >= 2)) && printf '        oifname { %s } limit rate %s log prefix "svs-fwd-in-drop: " level info\n' "$vpnifs" "$FWM_LOG_RATE"
            printf '        oifname { %s } drop comment "nothing new towards VPN clients"\n' "$vpnifs"
            printf '        iifname { %s } ip daddr @routes4 accept\n' "$vpnifs"
            printf '        iifname { %s } ip6 daddr @routes6 accept\n' "$vpnifs"
            [[ $FWM_NAT == yes ]] && printf '        iifname { %s } oifname "%s" accept comment "NAT egress"\n' "$vpnifs" "$FWM_NAT_OUT"
            ((lvl >= 2)) && printf '        iifname { %s } limit rate %s log prefix "svs-fwd-out-drop: " level info\n' "$vpnifs" "$FWM_LOG_RATE"
            printf '        iifname { %s } drop comment "VPN clients reach only allowed routes"\n' "$vpnifs"
            printf '    }\n'
        fi
        if [[ $FWM_NAT == yes ]]; then
            printf '\n    chain postrouting {\n        type nat hook postrouting priority srcnat; policy accept;\n'
            printf '        ip saddr @vpn4 oifname "%s" masquerade\n    }\n' "$FWM_NAT_OUT"
        fi
        printf '}\n'
    } > "$out"
}

fw_nftables_validate() { nft -c -f "$1"; }

fw_nftables_save() {
    local dir="$1"
    if nft list table "$FW_NFT_TABLE" >/dev/null 2>&1; then
        nft list table "$FW_NFT_TABLE" > "$dir/saved.nft"
    else
        : > "$dir/saved.absent"
    fi
}

fw_nftables_apply() { nft -f "$1"; }

fw_nftables_restore() {
    local dir="$1"
    if [[ -f $dir/saved.absent ]]; then
        nft list table "$FW_NFT_TABLE" >/dev/null 2>&1 || return 0
        nft delete table "$FW_NFT_TABLE"
    else
        { printf 'table %s\ndelete table %s\n' "$FW_NFT_TABLE" "$FW_NFT_TABLE"; cat "$dir/saved.nft"; } | nft -f -
    fi
}

fw_nftables_commit() { fw_persist nftables "$1"; }

fw_nftables_remove() {
    if [[ $SVS_DRY_RUN == 1 ]]; then log_info "dry-run: would delete table $FW_NFT_TABLE"; return 0; fi
    if nft list table "$FW_NFT_TABLE" >/dev/null 2>&1; then nft delete table "$FW_NFT_TABLE"; fi
    log_info "nftables objects removed" "table=$FW_NFT_TABLE"
}

# every table except ours, stateless (no counters), hashed
fw_nftables_foreign_fingerprint() {
    local t
    nft list tables 2>/dev/null | sed 's/^table //' | grep -vx 'inet svs' | sort | while read -r t; do
        # shellcheck disable=SC2086 # "family name" must split
        nft -s list table $t 2>/dev/null
    done | sha256sum | awk '{print $1}'
}

fw_nftables_postcheck() {
    local rc=0 r
    if ! r=$(nft list table "$FW_NFT_TABLE" 2>/dev/null); then
        pc_fail "nftables table $FW_NFT_TABLE missing" "not applied or removed" "nft list table $FW_NFT_TABLE"; return 1
    fi
    pc_ok "nftables table $FW_NFT_TABLE present"
    if grep -q 'hook input priority filter; policy drop;' <<< "$r"; then pc_ok "input chain: default policy drop"
    else pc_fail "input chain is not policy drop" "" "nft list chain $FW_NFT_TABLE input"; rc=1; fi
    if grep -q 'ct state established,related accept' <<< "$r"; then pc_ok "stateful rules present"
    else pc_fail "stateful rule missing" "" ""; rc=1; fi
    return "$rc"
}
