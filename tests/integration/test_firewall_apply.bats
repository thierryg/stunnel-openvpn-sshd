#!/usr/bin/env bats
# Firewall backends against the real kernel, INSIDE THE CONTAINER ONLY (root, NET_ADMIN,
# SYS_ADMIN for network namespaces). Topology built per test:
#   netns svspub  198.51.100.2 --veth-- 198.51.100.1 svspub0   (public client)
#   netns svsvpn  10.99.0.2    --veth-- 10.99.0.1    tun0      (stands for the VPN interface)
# TCP listeners (socat) on 443 (transport) and 22 (SSH) in the container's namespace.

teardown_file() {
    # leave no compatibility table behind (empty iptables-nft tables are harmless but noisy)
    for b in iptables-nft ip6tables-nft; do command -v "$b" >/dev/null && "$b" -F 2>/dev/null; done
    true
}

setup_file() {
    [ "$(id -u)" -eq 0 ] || skip "requires root (container)"
    [ -f /.dockerenv ] || skip "refusing to change a firewall outside a container"
    ip netns add svsprobe-check 2>/dev/null || skip "network namespaces unavailable (needs CAP_SYS_ADMIN)"
    ip netns del svsprobe-check
}

setup() {
    export SVS_ROOT=/src SVS_QUIET=1 SVS_STATE=/tmp/svsfw/state SVS_ETC=/tmp/svsfw/etc SVS_LOG_DIR=/tmp/svsfw/logs
    export SVS_BACKUP_DIR=/tmp/svsfw/backup SVS_FW_LIB_DIR=/tmp/svsfw/lib SVS_INIT=none
    export SVS_ASSUME_YES=1 SVS_FW_MIN_TIMEOUT=3 SVS_FW_ROLLBACK_TIMEOUT=6 SVS_EXTERNAL_INTERFACE=svspub0
    export SVS_FW_MANAGEMENT_CIDRS= SVS_FW_CLIENT_SOURCE_CIDRS= SVS_FW_PROBE=no
    unset SSH_CONNECTION
    mkdir -p /tmp/svsfw
    ns_up
}

teardown() {
    nft delete table inet svs 2>/dev/null || true
    nft delete table ip foreign 2>/dev/null || true
    # IPv4 and IPv6, both variants: leftovers would make the next test file (or the full
    # installation test) detect iptables as the active manager instead of nftables
    for b in iptables iptables-legacy ip6tables ip6tables-legacy; do
        command -v "$b" >/dev/null || continue
        for c in "filter INPUT SVS-INPUT" "filter FORWARD SVS-FORWARD" "nat POSTROUTING SVS-POSTROUTING"; do
            set -- $c
            while "$b" -t "$1" -D "$2" -j "$3" 2>/dev/null; do :; done
            "$b" -t "$1" -F "$3" 2>/dev/null; "$b" -t "$1" -X "$3" 2>/dev/null
        done
        [[ $b == ip6* ]] || "$b" -D INPUT -s 192.0.2.99 -j ACCEPT 2>/dev/null || true
    done
    pkill -f 'socat TCP-LISTEN' 2>/dev/null || true
    ip netns del svspub 2>/dev/null; ip netns del svsvpn 2>/dev/null
    ip link del svspub0 2>/dev/null; ip link del tun0 2>/dev/null
    pkill -f rollback-watcher.sh 2>/dev/null || true
    rm -rf /tmp/svsfw
}

# lib FN ARGS... — run framework functions in a fresh shell
lib() { bash -c 'source /src/src/core/bootstrap.sh; source /src/modules/firewall/module.sh; set +e; "$@"' _ "$@"; }

ns_up() {
    ip netns add svspub; ip netns add svsvpn
    ip link add svspub0 type veth peer name eth0 netns svspub
    ip link add tun0 type veth peer name eth0 netns svsvpn
    ip addr add 198.51.100.1/24 dev svspub0; ip link set svspub0 up
    ip addr add 10.99.0.1/24 dev tun0; ip link set tun0 up
    ip -n svspub addr add 198.51.100.2/24 dev eth0; ip -n svspub link set eth0 up; ip -n svspub link set lo up
    ip -n svsvpn addr add 10.99.0.2/24 dev eth0; ip -n svsvpn link set eth0 up; ip -n svsvpn link set lo up
    for p in 443 22; do (socat TCP-LISTEN:$p,reuseaddr,fork EXEC:/bin/true </dev/null >/dev/null 2>&1 &); done
    for _ in 1 2 3 4 5 6 7 8 9 10; do ss -ltn | grep -q ':22 ' && ss -ltn | grep -q ':443 ' && break; sleep 0.2; done
}

# probe NS DST PORT -> open | filtered | closed
probe() {
    local rc=0
    ip netns exec "$1" timeout 2 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$2" "$3" 2>/dev/null || rc=$?
    case $rc in 0) echo open ;; 124) echo filtered ;; *) echo closed ;; esac
}

apply_profile() {  # apply_profile BACKEND PROFILE confirm|noconfirm [OPID]
    local op=${4:-op-$1-$2-$RANDOM}
    if [[ $3 == confirm ]]; then
        ( for _ in $(seq 1 40); do [ -d "$SVS_STATE/firewall/ops/$op" ] && [ -f "$SVS_STATE/firewall/ops/$op/watcher.pid" ] && break; sleep 0.25; done
          sleep 1; touch "$SVS_STATE/firewall/ops/$op/confirm" ) &
    fi
    SVS_OP_ID=$op SVS_CONFIRM_CRITICAL=$op SVS_FW_BACKEND=$1 SVS_FW_DETECTED=$1 run lib fw_apply_safe "$2"
    wait || true
}

foreign_nft() {
    nft -f - <<'NFT'
table ip foreign {
    chain c { type filter hook input priority 10; policy accept; ip saddr 192.0.2.99 counter accept; }
}
NFT
}

flows_ok() {  # flows_ok PROFILE
    [ "$(probe svspub 198.51.100.1 443)" = open ]
    [ "$(probe svspub 198.51.100.1 22)" = filtered ]
    [ "$(probe svsvpn 10.99.0.1 22)" = open ]
}

@test "nftables: every profile applies, flows match, foreign table untouched, confirmation keeps it" {
    foreign_nft
    before=$(nft -s list table ip foreign | sha256sum)
    printf 'allow tcp 8443\n' > /tmp/svsfw/custom.rules
    for p in minimal standard strict high custom; do
        SVS_FW_CUSTOM_RULES=/tmp/svsfw/custom.rules apply_profile nftables "$p" confirm
        echo "$output" >&3
        [ "$status" -eq 0 ]
        nft list table inet svs | grep -q 'policy drop'
        flows_ok
    done
    [ "$(nft -s list table ip foreign | sha256sum)" = "$before" ]
    [ "$(grep -l kept /tmp/svsfw/state/firewall/ops/*/result | wc -l)" -eq 5 ]
    [ -f /tmp/svsfw/etc/firewall/svs.nftables ]
}

@test "nftables: strict with FW_CLIENT_SOURCE_CIDRS filters other sources" {
    SVS_FW_CLIENT_SOURCE_CIDRS=203.0.113.0/24 apply_profile nftables strict confirm
    [ "$status" -eq 0 ]
    [ "$(probe svspub 198.51.100.1 443)" = filtered ]
    [ "$(probe svsvpn 10.99.0.1 22)" = open ]
}

@test "nftables: no confirmation -> previous svs table restored automatically" {
    apply_profile nftables minimal confirm
    [ "$status" -eq 0 ]
    saved=$(nft -s list table inet svs)
    apply_profile nftables high noconfirm
    [ "$status" -eq 70 ]
    [ "$(nft -s list table inet svs)" = "$saved" ]
    grep -q rolled-back /tmp/svsfw/state/firewall/ops/*/result
}

@test "nftables: first apply not confirmed -> table removed again" {
    apply_profile nftables standard noconfirm
    [ "$status" -eq 70 ]
    refute_nft=$(nft list tables | grep -c 'inet svs' || true)
    [ "$refute_nft" -eq 0 ]
    [ "$(probe svspub 198.51.100.1 22)" = open ]
}

@test "nftables: postcheck (netns probe) passes, remove leaves no svs object" {
    apply_profile nftables standard confirm
    [ "$status" -eq 0 ]
    SVS_FW_BACKEND=nftables SVS_FW_DETECTED=nftables SVS_FW_PROBE=yes run lib firewall_postcheck
    echo "$output" >&3
    [ "$status" -eq 0 ]
    [[ $output == *"SSH (22) filtered from a non-VPN source"* ]]
    [[ $output == *"transport TCP 443 reachable"* ]]
    SVS_OP_ID=rm SVS_CONFIRM_CRITICAL=rm SVS_FW_BACKEND=nftables SVS_FW_DETECTED=nftables run lib firewall_uninstall
    [ "$status" -eq 0 ]
    [ "$(nft list tables | grep -c svs || true)" -eq 0 ]
    [ ! -e /tmp/svsfw/etc/firewall/svs.nftables ]
}

@test "nftables: dry-run prints the ruleset and changes nothing" {
    SVS_DRY_RUN=1 SVS_FW_BACKEND=nftables SVS_FW_DETECTED=nftables run lib fw_apply_safe standard
    [ "$status" -eq 0 ]
    [[ $output == *"table inet svs {"* ]]
    [ "$(nft list tables | grep -c svs || true)" -eq 0 ]
}

@test "nftables: an SSH session that would be cut is refused before any change" {
    SSH_CONNECTION="198.51.100.2 5000 198.51.100.1 22" apply_profile nftables standard noconfirm
    [ "$status" -eq 66 ]
    [ "$(nft list tables | grep -c svs || true)" -eq 0 ]
}

ipt_variant_test() {  # ipt_variant_test iptables|iptables-legacy
    local v4=$1 v6=${1/iptables/ip6tables}
    "$v4" -S >/dev/null 2>&1 || skip "$v4 unusable in this kernel/container"
    export SVS_FW_IPTABLES=$v4 SVS_FW_IP6TABLES=$v6
    "$v4" -A INPUT -s 192.0.2.99 -j ACCEPT
    before=$("$v4-save" | grep -v '^#' | grep -v SVS- | sed -E 's/\[[0-9]+:[0-9]+\]//' | sha256sum)
    for p in minimal standard strict high; do
        apply_profile iptables "$p" confirm
        echo "$output" >&3
        [ "$status" -eq 0 ]
        [ "$("$v4" -S INPUT | sed -n 2p)" = "-A INPUT -j SVS-INPUT" ]
        [ "$("$v4" -S INPUT | grep -c 'SVS-INPUT')" -eq 1 ]
        flows_ok
    done
    [ "$("$v4-save" | grep -v '^#' | grep -v SVS- | sed -E 's/\[[0-9]+:[0-9]+\]//' | sha256sum)" = "$before" ]
    saved=$("$v4" -S SVS-INPUT)
    apply_profile iptables minimal noconfirm
    [ "$status" -eq 70 ]
    [ "$("$v4" -S SVS-INPUT)" = "$saved" ]
    SVS_OP_ID=rm SVS_CONFIRM_CRITICAL=rm SVS_FW_BACKEND=iptables SVS_FW_DETECTED=iptables run lib firewall_uninstall
    [ "$status" -eq 0 ]
    [ "$("$v4-save" | grep -c SVS- || true)" -eq 0 ]
    [ "$("$v6-save" | grep -c SVS- || true)" -eq 0 ]
    "$v4" -C INPUT -s 192.0.2.99 -j ACCEPT
}

@test "iptables (nf_tables variant): profiles, flows, foreign rules, rollback, remove" { ipt_variant_test iptables-nft; }
@test "iptables (legacy variant): profiles, flows, foreign rules, rollback, remove" { ipt_variant_test iptables-legacy; }

@test "iptables: NAT chain created and removed with the profile" {
    export SVS_FW_IPTABLES=iptables-nft SVS_FW_IP6TABLES=ip6tables-nft
    SVS_FW_NAT=yes SVS_FW_NAT_OUT_INTERFACE=svspub0 apply_profile iptables standard confirm
    [ "$status" -eq 0 ]
    iptables-nft -t nat -C POSTROUTING -j SVS-POSTROUTING
    apply_profile iptables standard confirm
    [ "$status" -eq 0 ]
    refute_nat=$(iptables-nft -t nat -S | grep -c SVS-POSTROUTING || true)
    [ "$refute_nat" -eq 0 ]
}
