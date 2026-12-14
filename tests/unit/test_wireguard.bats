#!/usr/bin/env bats
# Unit tests: wireguard module rendering, client export, Architecture B guard.
load helpers
setup() {
    svs_setup
    T=$BATS_TEST_TMPDIR
    export SVS_WG_CONF_DIR="$T/wg" SVS_PUBLIC_ADDRESS=vpn.example.org SVS_WG_IPV6=yes
    source "$SVS_ROOT/modules/wireguard/module.sh"
    wg_server_init >/dev/null 2>&1
    wg_peer_create alice >/dev/null 2>&1                        # key generated server-side
    CLIENT_PRIV=$(wg genkey); CLIENT_PUB=$(wg pubkey <<< "$CLIENT_PRIV")
    wg_peer_create bob "$CLIENT_PUB" >/dev/null 2>&1           # key generated on the client
}

@test "wireguard: interface config from the registry (0600, server key, peers with PSK, /32 + /128)" {
    wireguard_render "$T/wg0.conf"
    [ "$(stat -c %a "$T/wg0.conf")" = 600 ]
    c=$(cat "$T/wg0.conf")
    [[ $c == *"Address = 10.98.0.1/24, fd98::1/64"* && $c == *"ListenPort = 51820"* && $c == *"MTU = 1420"* ]]
    [[ $c == *"SaveConfig = false"* ]]
    [[ $c != *PostUp* && $c != *PostDown* ]]
    [ "$(grep -c '^PrivateKey = ' "$T/wg0.conf")" -eq 1 ]
    grep -qxF "PrivateKey = $(cat "$(wg_dir)/server/private.key")" "$T/wg0.conf"
    [ "$(grep -c '^\[Peer\]' "$T/wg0.conf")" -eq 2 ]
    grep -qxF "PublicKey = $CLIENT_PUB" "$T/wg0.conf"
    grep -qx 'AllowedIPs = 10.98.0.2/32,fd98::2/128' "$T/wg0.conf"
    grep -qx 'AllowedIPs = 10.98.0.3/32,fd98::3/128' "$T/wg0.conf"
    [ "$(grep -c '^PresharedKey = ' "$T/wg0.conf")" -eq 2 ]
    # the server private key of a peer never appears in the server configuration
    refute grep -qF "$(cat "$(wg_dir)/private/alice.key")" "$T/wg0.conf"
}

@test "wireguard: IPv4-only and invalid settings" {
    SVS_WG_ADDRESS6='' wireguard_render "$T/c4"
    grep -qx 'AllowedIPs = 10.98.0.2/32' "$T/c4"
    grep -qx 'Address = 10.98.0.1/24' "$T/c4"
    SVS_WG_MTU=9000 run wireguard_render "$T/x"; [ "$status" -ne 0 ]
    SVS_WG_PORT=0 run wireguard_render "$T/x"; [ "$status" -ne 0 ]
    SVS_WG_INTERFACE='wg0;x' run wireguard_render "$T/x"; [ "$status" -ne 0 ]
}

@test "wireguard: client export with a server-generated key (0600, own private key, PSK, endpoint, routes)" {
    SVS_WG_CLIENT_ROUTES=192.168.50.0/24 wireguard_export_client alice "$T/alice.conf"
    [ "$(stat -c %a "$T/alice.conf")" = 600 ]
    grep -qxF "PrivateKey = $(cat "$(wg_dir)/private/alice.key")" "$T/alice.conf"
    refute grep -qF "$(cat "$(wg_dir)/server/private.key")" "$T/alice.conf"
    grep -qxF "PublicKey = $(cat "$(wg_dir)/server/public.key")" "$T/alice.conf"
    grep -qxF "PresharedKey = $(cat "$(wg_dir)/peers/alice.psk")" "$T/alice.conf"
    grep -qx 'Endpoint = vpn.example.org:51820' "$T/alice.conf"
    grep -qx 'Address = 10.98.0.2/32, fd98::2/128' "$T/alice.conf"
    grep -qx 'AllowedIPs = 10.98.0.0/24,fd98::/64,192.168.50.0/24' "$T/alice.conf"
    grep -qx 'PersistentKeepalive = 25' "$T/alice.conf"
    # PresharedKey belongs to [Peer]: after the [Peer] header
    [ "$(grep -n '^\[Peer\]' "$T/alice.conf" | cut -d: -f1)" -lt "$(grep -n '^PresharedKey' "$T/alice.conf" | cut -d: -f1)" ]
}

@test "wireguard: client export without a server-side key carries no PrivateKey" {
    SVS_PUBLIC_ADDRESS=2001:db8::1 wireguard_export_client bob "$T/bob.conf"
    refute grep -q '^PrivateKey' "$T/bob.conf"
    grep -q '^# PrivateKey: the key pair was generated on the client' "$T/bob.conf"
    grep -qx 'Endpoint = \[2001:db8::1\]:51820' "$T/bob.conf"
}

@test "wireguard: export refusals (no endpoint, existing file, unknown peer, bad route, relative path)" {
    SVS_PUBLIC_ADDRESS='' run wireguard_export_client alice "$T/a1.conf"; [ "$status" -ne 0 ]; [[ ! -e $T/a1.conf ]]
    touch "$T/exists.conf"; run wireguard_export_client alice "$T/exists.conf"; [ "$status" -ne 0 ]; [[ ! -s $T/exists.conf ]]
    run wireguard_export_client nobody "$T/n.conf"; [ "$status" -ne 0 ]
    SVS_WG_CLIENT_ROUTES='0.0.0.0/0;x' run wireguard_export_client alice "$T/r.conf"; [ "$status" -ne 0 ]; [[ ! -e $T/r.conf ]]
    run wireguard_export_client alice relative.conf; [ "$status" -ne 0 ]
    SVS_WG_KEEPALIVE=0 wireguard_export_client alice "$T/k.conf"
    refute grep -q PersistentKeepalive "$T/k.conf"
}

@test "wireguard: revoked peer disappears from the rendered configuration" {
    wg_peer_revoke alice >/dev/null 2>&1
    wireguard_render "$T/after.conf"
    [ "$(grep -c '^\[Peer\]' "$T/after.conf")" -eq 1 ]
    refute grep -q 'peer: alice' "$T/after.conf"
    run wireguard_export_client alice "$T/a.conf"; [ "$status" -ne 0 ]
}

@test "wireguard: Architecture B refused unless experimental AND binaries matching the pinned manifest" {
    wireguard_check_transport
    SVS_WG_TRANSPORT=uot-tls run wireguard_check_transport; [ "$status" -eq 65 ]
    export SVS_WG_TRANSPORT=uot-tls SVS_ALLOW_EXPERIMENTAL=yes SVS_UOT_BIN_DIR="$T/bin" SVS_UOT_MANIFEST="$T/MANIFEST"
    mkdir -p "$T/bin"
    run wireguard_check_transport; [ "$status" -eq 65 ]                       # no manifest
    printf '#!/bin/sh\necho t\n' > "$T/bin/tcp2udp"; printf '#!/bin/sh\necho u\n' > "$T/bin/udp2tcp"; chmod +x "$T/bin/"*
    { echo 'UOT_TAG=v0.5.0'; echo "UOT_TCP2UDP_SHA256=$(sha256sum "$T/bin/tcp2udp" | cut -d' ' -f1)"
      echo "UOT_UDP2TCP_SHA256=$(sha256sum "$T/bin/udp2tcp" | cut -d' ' -f1)"; } > "$T/MANIFEST"
    run wireguard_check_transport; [ "$status" -eq 0 ]
    echo '# tampered' >> "$T/bin/udp2tcp"
    run wireguard_check_transport; [ "$status" -eq 67 ]                       # hash mismatch
    [[ $(cat "$SVS_LOG_DIR/svs.log") == *build.sh* ]]
    rm "$T/bin/udp2tcp"
    run wireguard_check_transport; [ "$status" -eq 65 ]                       # not installed
    # shellcheck disable=SC2016 # literal command substitution: must be treated as data
    echo 'UOT_TCP2UDP_SHA256=$(id)' > "$T/MANIFEST"
    run wireguard_check_transport; [ "$status" -ne 0 ]                        # malformed manifest
    # the repository manifest is well-formed (64-hex hashes for both binaries)
    for k in UOT_TCP2UDP_SHA256 UOT_UDP2TCP_SHA256; do
        [[ $(_wg_manifest_get "$SVS_ROOT/third_party/udp-over-tcp/MANIFEST" $k) =~ ^[0-9a-f]{64}$ ]]
    done
    SVS_WG_TRANSPORT=tcp run wireguard_check_transport; [ "$status" -ne 0 ]
}

@test "wireguard: WG_IPV6=no (or auto on a host without IPv6) renders IPv4 only" {
    SVS_WG_IPV6=no wireguard_render "$T/n"
    grep -qx 'Address = 10.98.0.1/24' "$T/n"
    refute grep -q fd98 "$T/n"
    SVS_WG_IPV6=no wireguard_export_client alice "$T/a4.conf"
    refute grep -q fd98 "$T/a4.conf"
    SVS_WG_IPV6=maybe run wireguard_render "$T/x"; [ "$status" -ne 0 ]
}
