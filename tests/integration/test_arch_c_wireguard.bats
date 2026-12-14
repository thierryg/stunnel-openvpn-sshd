#!/usr/bin/env bats
# Architecture C (native WireGuard) end to end, inside the container only
# (run with: tests/run-in-container.sh --root --privileged-net).
# The container cannot create network namespaces (no CAP_SYS_ADMIN), so each client runs in
# a VRF of the same namespace: its tunnel addresses and routes live in a separate routing
# table, so traffic really crosses the WireGuard tunnels (encrypted UDP on 127.0.0.1); the
# transfer counters of the server peers are checked to prove it.

setup_file() {
    [ "$(id -u)" -eq 0 ] || skip "requires root (container)"
    [ -f /.dockerenv ] || skip "refusing to create interfaces on a non-container host"
    ip link add svs-probe type wireguard 2>/dev/null || skip "wireguard kernel module unavailable"
    ip link del svs-probe
    export SVS_ROOT=/src SVS_QUIET=1 SVS_STATE=/var/lib/svs-wgtest SVS_LOG_DIR=/tmp/svs-wgtest-logs
    export SVS_PUBLIC_ADDRESS=127.0.0.1 SVS_VPN_TYPE=wireguard SVS_ASSUME_YES=1 SVS_INIT=none
    # standard VRF setup: consult the VRF tables before the local table, otherwise the server
    # address 10.98.0.1 would be delivered locally without crossing the client's tunnel
    ip rule show | grep -q '^32765:.*lookup local' || { ip rule add pref 32765 table local; ip rule del pref 0; }
}

teardown_file() {
    wg-quick down wg0 >/dev/null 2>&1 || true
    for i in wgc-alice wgc-carol vrf-alice vrf-carol; do ip link del "$i" 2>/dev/null || true; done
}

lib() { bash -c 'source /src/src/core/bootstrap.sh; source /src/modules/wireguard/module.sh; set +e; "$@"' _ "$@"; }

# client_up NAME TABLE — bring up a client from its EXPORTED profile, in its own VRF
client_up() {
    local n="$1" t="$2" a
    ip link add "vrf-$n" type vrf table "$t"; ip link set "vrf-$n" up
    ip link add "wgc-$n" type wireguard
    wg-quick strip "/tmp/wgtest/$n.conf" > "/tmp/wgtest/$n.stripped"
    wg setconf "wgc-$n" "/tmp/wgtest/$n.stripped"
    a=$(awk -F' = ' '$1 == "Address" {split($2, x, ", "); print x[1]}' "/tmp/wgtest/$n.conf")
    ip link set "wgc-$n" master "vrf-$n"
    ip addr add "$a" dev "wgc-$n"
    ip link set "wgc-$n" up
    ip route add 10.98.0.0/24 dev "wgc-$n" table "$t"
}
tunnel_ping() { ping -I "vrf-$1" -c 2 -i 0.3 -W 2 10.98.0.1 >/dev/null 2>&1; }

@test "server installed from the registry; exported client profile completes a handshake" {
    mkdir -p /tmp/wgtest; chmod 700 /tmp/wgtest
    lib wg_server_init >/dev/null 2>&1
    lib wg_peer_create alice >/dev/null 2>&1
    run lib wireguard_install
    echo "$output"
    [ "$status" -eq 0 ]
    [ "$(stat -c %a /etc/wireguard/wg0.conf)" = 600 ]
    [ "$(wg show wg0 listen-port)" = 51820 ]
    lib wireguard_export_client alice /tmp/wgtest/alice.conf
    [ "$(stat -c %a /tmp/wgtest/alice.conf)" = 600 ]
    client_up alice 101
    tunnel_ping alice
    pub=$(cat /var/lib/svs-wgtest/wireguard/peers/alice.pub)
    [ "$(wg show wg0 latest-handshakes | awk -v k="$pub" '$1 == k {print $2}')" -gt 0 ]
    # transfer counters prove traffic crossed the tunnel
    [ "$(wg show wg0 transfer | awk -v k="$pub" '$1 == k {print $2}')" -gt 0 ]
    run lib wireguard_postcheck; echo "$output"; [ "$status" -eq 0 ]
}

@test "peer added live through the identity lifecycle, then revoked: its traffic stops, others continue" {
    run lib id_create_client carol --vpn wireguard
    echo "$output"
    [ "$status" -eq 0 ]
    pub=$(cat /var/lib/svs-wgtest/wireguard/peers/carol.pub)
    wg show wg0 peers | grep -qxF "$pub"                       # applied live (no restart)
    grep -q '^# peer: carol' /etc/wireguard/wg0.conf          # and persisted
    lib wireguard_export_client carol /tmp/wgtest/carol.conf
    client_up carol 102
    tunnel_ping carol
    [ "$(wg show wg0 transfer | awk -v k="$pub" '$1 == k {print $2}')" -gt 0 ]
    run lib id_revoke_client carol
    echo "$output"
    [ "$status" -eq 0 ]
    run wg show wg0 peers; [[ $output != *"$pub"* ]]
    run grep -q 'peer: carol' /etc/wireguard/wg0.conf; [ "$status" -ne 0 ]
    run tunnel_ping carol; [ "$status" -ne 0 ]                # removed peer: no traffic
    tunnel_ping alice                                         # other peers unaffected
    [[ ! -e /var/lib/svs-wgtest/wireguard/peers/carol.psk ]]
    run lib wireguard_export_client carol /tmp/wgtest/carol2.conf; [ "$status" -ne 0 ]
}

@test "the running interface stays in sync with the registry after a re-install" {
    run lib wireguard_install; [ "$status" -eq 0 ]
    [ "$(wg show wg0 peers | wc -l)" -eq "$(find /var/lib/svs-wgtest/wireguard/peers -name '*.pub' | wc -l)" ]
    tunnel_ping alice
}
