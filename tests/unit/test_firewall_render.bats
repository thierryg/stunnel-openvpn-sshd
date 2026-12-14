#!/usr/bin/env bats
# Firewall rendering: every backend x every profile, without root and without touching the host.
load helpers

setup() {
    svs_setup
    export SVS_EXTERNAL_INTERFACE=eth0 SVS_FW_MANAGEMENT_CIDRS="192.0.2.0/24, 2001:db8:1::/48"
    export SVS_FW_CLIENT_SOURCE_CIDRS=203.0.113.0/24 SVS_FW_VPN_ROUTES=10.20.0.0/16
    unset SVS_SSH_CONNECTION SSH_CONNECTION
    printf 'allow tcp 8443 from 198.51.100.7\nallow udp 500\ndeny from 198.51.100.0/24 # noisy\n' > "$BATS_TEST_TMPDIR/custom.rules"
    export SVS_FW_CUSTOM_RULES="$BATS_TEST_TMPDIR/custom.rules"
    OUT="$BATS_TEST_TMPDIR/out"
}

render() {  # render BACKEND PROFILE
    fw_backend_load "$1" && "fw_$1_render" "$2" "$OUT"
}

@test "model: openvpn behind stunnel exposes only TCP 443, SSH port 22, VPN 10.99.0.0/24" {
    fw_prepare standard
    [ "${FWM_TCP[*]}" = 443 ]
    [ "${#FWM_UDP[@]}" -eq 0 ]
    [ "${FWM_VPN4[*]}" = 10.99.0.0/24 ]
    [ "${FWM_VPN6[*]}" = fd99::/64 ]
    [ "${FWM_MGMT4[*]}" = 192.0.2.0/24 ]
    [ "${FWM_MGMT6[*]}" = 2001:db8:1::/48 ]
}

@test "model: architecture D (OpenVPN UDP native) exposes the UDP port" {
    SVS_OPENVPN_PROTO=udp SVS_STUNNEL_ENABLED=no fw_prepare standard
    [ "${FWM_UDP[*]}" = 1194 ]
    [ "${#FWM_TCP[@]}" -eq 0 ]
}

@test "model: wireguard native exposes its UDP port and network" {
    SVS_VPN_TYPE=wireguard SVS_STUNNEL_ENABLED=no fw_prepare standard
    [ "${FWM_UDP[*]}" = 51820 ]
    [ "${FWM_VPN4[*]}" = 10.98.0.0/24 ]
    [ "${FWM_VPN_IFACES[*]}" = wg0 ]
}

@test "model: minimal drops the management networks" {
    fw_prepare minimal
    [ "${#FWM_MGMT4[@]}" -eq 0 ]
}

@test "model: SSH reachable from nowhere is refused" {
    export SVS_VPN_TYPE=none SVS_FW_MANAGEMENT_CIDRS=
    refute fw_prepare standard
}

@test "model: invalid inputs are refused" {
    SVS_FW_MANAGEMENT_CIDRS='10.0.0.0/33' run fw_prepare standard; [ "$status" -ne 0 ]
    SVS_FW_LOG_RATE='10/fortnight' run fw_prepare standard; [ "$status" -ne 0 ]
    SVS_FW_IPV6_POLICY=open run fw_prepare standard; [ "$status" -ne 0 ]
    SVS_FW_TRUSTED_INTERFACES='eth0;rm' run fw_prepare standard; [ "$status" -ne 0 ]
    run fw_prepare permissive; [ "$status" -ne 0 ]
}

@test "model: host bits are cleared" {
    [ "$(_fw_network 10.99.0.17/24)" = 10.99.0.0/24 ]
    [ "$(_fw_network 192.0.2.5)" = 192.0.2.5/32 ]
    [ "$(_fw_network fd98::1/64)" = fd98::/64 ]
    [ "$(_fw_mask_to_prefix 255.255.252.0)" = 22 ]
}

@test "custom rules: whitelisted grammar only" {
    fw_prepare custom
    [ "${FWM_CUSTOM_ALLOW[*]}" = "tcp 8443 198.51.100.7/32 udp 500 any" ]
    [ "${FWM_CUSTOM_DENY4[*]}" = 198.51.100.0/24 ]
    printf 'allow tcp 22; nft flush ruleset\n' > "$SVS_FW_CUSTOM_RULES"
    refute fw_prepare custom
    printf 'accept everything\n' > "$SVS_FW_CUSTOM_RULES"
    refute fw_prepare custom
    printf 'allow tcp 70000\n' > "$SVS_FW_CUSTOM_RULES"
    refute fw_prepare custom
}

@test "anti-lockout: an SSH session from outside the allowed networks is refused" {
    fw_prepare standard
    SSH_CONNECTION="198.51.100.9 50000 203.0.113.1 22" run fw_session_check
    [ "$status" -ne 0 ]
    SSH_CONNECTION="10.99.0.6 50000 10.99.0.1 22" fw_session_check
    SSH_CONNECTION="192.0.2.77 50000 203.0.113.1 22" fw_session_check
}

@test "nftables: every profile renders only table inet svs, never a flush" {
    local p
    for p in minimal standard strict high custom; do
        render nftables "$p"
        grep -q '^table inet svs {' "$OUT"
        grep -q '^delete table inet svs$' "$OUT"
        refute grep -Eq 'flush ruleset|^table (ip|ip6|inet) (filter|nat)' "$OUT"
        grep -q 'policy drop;' "$OUT"
        grep -q 'ip saddr @vpn4 tcp dport 22 accept' "$OUT"
    done
}

@test "nftables: profile specifics" {
    render nftables minimal;  refute grep -q 'log prefix' "$OUT"; grep -q 'tcp dport { 443 } accept' "$OUT"
    render nftables standard; grep -q 'limit rate 10/minute log prefix "svs-input-drop: "' "$OUT"
    grep -q 'elements = { 192.0.2.0/24 }' "$OUT"
    render nftables strict;   grep -q 'ip saddr @clients4 tcp dport { 443 } accept' "$OUT"; refute grep -q 'tcp dport { 443 } accept comment' "$OUT"
    grep -q 'iifname { "tun0" } ip daddr @routes4 accept' "$OUT"
    render nftables high;     grep -q 'ct count over 20' "$OUT"; grep -q 'limit rate over 30/minute' "$OUT"; grep -q 'ct state invalid counter drop' "$OUT"
    render nftables custom;   grep -q 'ip saddr 198.51.100.7/32 tcp dport 8443 accept' "$OUT"; grep -q 'elements = { 198.51.100.0/24 }' "$OUT"
}

@test "nftables: NAT and IPv6 drop-all" {
    SVS_FW_NAT=yes SVS_FW_NAT_OUT_INTERFACE=eth0 render nftables standard
    grep -q 'type nat hook postrouting priority srcnat' "$OUT"
    grep -q 'ip saddr @vpn4 oifname "eth0" masquerade' "$OUT"
    SVS_FW_IPV6_POLICY=drop-all render nftables standard
    grep -q 'meta nfproto ipv6 drop' "$OUT"
}

@test "iptables: own chains only, both families, ends with DROP" {
    local p
    for p in minimal standard strict high custom; do
        render iptables "$p"
        [ "$(grep -c '^#@ipv[46]$' "$OUT")" -eq 2 ]
        refute grep -Eq '^:(INPUT|FORWARD|OUTPUT|POSTROUTING) ' "$OUT"
        refute grep -Eq '^-[AIDF] (INPUT|FORWARD|OUTPUT)' "$OUT"
        [ "$(grep -c '^-A SVS-INPUT -j DROP$' "$OUT")" -eq 2 ]
        grep -q -- '-A SVS-INPUT -s 10.99.0.0/24 -p tcp --dport 22 -j ACCEPT' "$OUT"
        grep -q -- '-A SVS-INPUT -s fd99::/64 -p tcp --dport 22 -j ACCEPT' "$OUT"
    done
    render iptables high
    grep -q -- '--connlimit-above 20 --connlimit-mask 32' "$OUT"
    grep -q -- '--connlimit-above 20 --connlimit-mask 128' "$OUT"
    grep -q -- '--hashlimit-above 30/minute' "$OUT"
}

@test "iptables: NAT chain only with FW_NAT=yes" {
    render iptables standard; refute grep -q SVS-POSTROUTING "$OUT"
    SVS_FW_NAT=yes SVS_FW_NAT_OUT_INTERFACE=eth0 render iptables standard
    grep -q -- '-A SVS-POSTROUTING -s 10.99.0.0/24 -o eth0 -j MASQUERADE' "$OUT"
}

@test "firewalld: whitelisted commands, svs objects only" {
    local p
    for p in minimal standard strict high custom; do
        render firewalld "$p"
        grep -q $'^--zone=svs\t--set-target=DROP$' "$OUT"
        grep -q $'^--zone=svs\t--add-interface=eth0$' "$OUT"
        grep -q $'^--zone=svs-vpn\t--add-interface=tun0$' "$OUT"
        refute grep -Eq -- '--zone=(public|trusted|drop|block|dmz|external|internal|home|work)\b' "$OUT"
        while IFS= read -r line; do
            [[ -z $line || $line == \#* ]] && continue
            IFS=$'\t' read -r -a a <<< "$line"
            for x in "${a[@]}"; do [[ $x =~ $_FWD_OPTS ]]; done
        done < "$OUT"
    done
}

@test "ufw: rules without default-policy changes, NAT refused" {
    local p
    for p in minimal standard strict high custom; do
        render ufw "$p"
        refute grep -Eq '^(default|enable|disable|reset)' "$OUT"
        grep -q '^allow proto tcp from 10.99.0.0/24 to any port 22$' "$OUT"
        grep -Eq '^deny( log)? proto tcp from any to any port 22$' "$OUT"
    done
    render ufw high; grep -q '^limit log proto tcp from 203.0.113.0/24 to any port 443$' "$OUT"
    SVS_FW_NAT=yes SVS_FW_NAT_OUT_INTERFACE=eth0 run render ufw standard
    [ "$status" -ne 0 ]
}

@test "backend resolution: FW_BACKEND different from the active manager needs critical confirmation" {
    export SVS_FW_DETECTED=firewalld SVS_FW_BACKEND=nftables SVS_ASSUME_YES=1
    unset SVS_CONFIRM_CRITICAL
    run fw_resolve_backend
    [ "$status" -ne 0 ]
    SVS_CONFIRM_CRITICAL=$SVS_OP_ID run fw_resolve_backend
    [ "$status" -eq 0 ]; [ "${lines[-1]}" = nftables ]
    SVS_FW_BACKEND=auto run fw_resolve_backend
    [ "${lines[-1]}" = firewalld ]
    _fw_iptables_in_use() { return 0; }
    SVS_FW_DETECTED=iptables-legacy SVS_FW_BACKEND=auto run fw_resolve_backend
    [ "${lines[-1]}" = iptables ]
    # an iptables binary that holds no rule owns nothing: native nftables is preferred
    _fw_iptables_in_use() { return 1; }
    nft() { :; }
    SVS_FW_DETECTED=iptables-nft SVS_FW_BACKEND=auto run fw_resolve_backend
    [ "${lines[-1]}" = nftables ]
}

@test "ufw: saved rules are replayed in the renderer's order (deny-from, allows, denies)" {
    fw_backend_load ufw
    mkdir -p "$BATS_TEST_TMPDIR/op"
    printf '%s\n' 'allow log 443/tcp' 'deny log 22/tcp' 'deny from 198.51.100.0/24' 'allow from fd99::/64 to any port 22 proto tcp' > "$BATS_TEST_TMPDIR/op/saved.ufw"
    run _ufw_order "$BATS_TEST_TMPDIR/op/saved.ufw"
    [ "${lines[0]}" = 'deny from 198.51.100.0/24' ]
    [ "${lines[1]}" = 'allow log 443/tcp' ]
    [ "${lines[2]}" = 'allow from fd99::/64 to any port 22 proto tcp' ]
    [ "${lines[3]}" = 'deny log 22/tcp' ]
}

@test "ufw/firewalld: tokens outside the whitelist are refused" {
    fw_backend_load ufw
    refute _ufw_args 'allow 22/tcp; reboot' a
    refute _ufw_args 'default allow incoming $(id)' a
    _ufw_args 'route allow in on tun0 to 10.20.0.0/16' a
    fw_backend_load firewalld
    [[ '--remove-service=ssh' =~ $_FWD_OPTS ]] && return 1
    [[ '--direct' =~ $_FWD_OPTS ]] && return 1
    [[ '--add-rich-rule=rule family="ipv4" accept' =~ $_FWD_OPTS ]]
}

@test "rollback watcher restores when no confirmation arrives (fake backend)" {
    d="$BATS_TEST_TMPDIR/op"; mkdir -p "$d"
    echo fake > "$d/backend"; echo x > "$d/foreign.before"; : > "$d/rendered"
    mkdir -p "$BATS_TEST_TMPDIR/root/src/firewall/backends"
    cp -r "$SVS_ROOT/src" "$SVS_ROOT/config" "$BATS_TEST_TMPDIR/root/" 2>/dev/null
    cat > "$BATS_TEST_TMPDIR/root/src/firewall/backends/fake.sh" <<'FAKE'
fw_fake_restore() { echo restored > "$1/fake.restored"; }
fw_fake_commit() { echo committed > "$2/fake.committed"; }
fw_fake_foreign_fingerprint() { echo x; }
FAKE
    sed -i 's/nftables|iptables|iptables-nft|iptables-legacy|firewalld|ufw) ;;/nftables|iptables|iptables-nft|iptables-legacy|firewalld|ufw|fake) ;;/' "$BATS_TEST_TMPDIR/root/src/firewall/fw.sh"
    SVS_ROOT="$BATS_TEST_TMPDIR/root" run bash "$BATS_TEST_TMPDIR/root/src/firewall/rollback-watcher.sh" "$d" 1
    [ "$status" -eq 0 ]
    [ "$(cat "$d/result")" = rolled-back ]
    [ -f "$d/fake.restored" ]
    rm -f "$d/result" "$d/fake.restored"; touch "$d/confirm"
    SVS_ROOT="$BATS_TEST_TMPDIR/root" run bash "$BATS_TEST_TMPDIR/root/src/firewall/rollback-watcher.sh" "$d" 5
    [ "$(cat "$d/result")" = kept ]
    [ -f "$d/fake.committed" ]
    [ ! -f "$d/fake.restored" ]
}

@test "fw_confirm only accepts a pending operation" {
    mkdir -p "$(fw_ops_dir)/op1" "$(fw_ops_dir)/op2"; echo kept > "$(fw_ops_dir)/op2/result"
    fw_confirm op1; [ -f "$(fw_ops_dir)/op1/confirm" ]
    refute fw_confirm op2
    refute fw_confirm '../../etc'
    [ "$(fw_pending)" = op1 ]
}
