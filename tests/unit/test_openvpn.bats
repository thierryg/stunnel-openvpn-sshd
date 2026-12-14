#!/usr/bin/env bats
# Unit tests of the openvpn module: validation, rendering, profile export (no daemon started).
load helpers
setup() {
    svs_setup
    export SVS_PUBLIC_ADDRESS=203.0.113.10 SVS_INIT=systemd SVS_OPENVPN_IPV6=yes
    source "$SVS_ROOT/modules/openvpn/module.sh"
    O="$BATS_TEST_TMPDIR/ov"; mkdir -p "$O"
}
init_pki() { pki_init >/dev/null 2>&1; }

@test "default configuration validates (Architecture A)" {
    openvpn_validate_config
    [ "$(_ov_arch)" = A ]
    [ "$(_ov_listen)" = 127.0.0.1 ]
}
@test "validation: UDP and public listener refused behind stunnel, allowed in Architecture D" {
    SVS_OPENVPN_PROTO=udp refute openvpn_validate_config
    SVS_OPENVPN_LISTEN=0.0.0.0 refute openvpn_validate_config
    SVS_STUNNEL_ENABLED=no SVS_OPENVPN_PROTO=udp openvpn_validate_config
    [ "$(SVS_STUNNEL_ENABLED=no _ov_listen)" = 0.0.0.0 ]
}
@test "validation: TLS < 1.2, non-AEAD ciphers, bad routes, DNS, masks, timers refused" {
    SVS_OPENVPN_TLS_VERSION_MIN=1.1 refute openvpn_validate_config
    SVS_OPENVPN_TLS_VERSION_MIN=1.0 refute openvpn_validate_config
    SVS_OPENVPN_DATA_CIPHERS=AES-256-GCM:BF-CBC refute openvpn_validate_config
    SVS_OPENVPN_DATA_CIPHERS=AES-256-CBC refute openvpn_validate_config
    SVS_OPENVPN_PUSH_ROUTES='10.0.0.0/8 10.1.2.3' refute openvpn_validate_config
    SVS_OPENVPN_PUSH_ROUTES='10.0.0.0/33' refute openvpn_validate_config
    SVS_OPENVPN_DNS='8.8.8.8;x' refute openvpn_validate_config
    SVS_OPENVPN_NETMASK4=255.0.0.0 refute openvpn_validate_config
    SVS_OPENVPN_DEV=eth0 refute openvpn_validate_config
    SVS_OPENVPN_PORT=99999 refute openvpn_validate_config
    SVS_OPENVPN_PING_RESTART=15 refute openvpn_validate_config
    SVS_OPENVPN_MAX_CLIENTS=0 refute openvpn_validate_config
    SVS_OPENVPN_PROTO=sctp refute openvpn_validate_config
}
@test "server configuration (A): hardened TLS, CRL, tls-crypt, unprivileged, management, access trail" {
    openvpn_render_server "$O"
    c="$O/svs.conf"
    grep -qx 'local 127.0.0.1' "$c"
    grep -qx 'proto tcp-server' "$c"
    grep -qx 'tls-version-min 1.2' "$c"
    grep -qx 'data-ciphers AES-256-GCM:CHACHA20-POLY1305:AES-128-GCM' "$c"
    grep -qx 'tls-crypt /etc/openvpn/server/tls-crypt.key' "$c"
    grep -qx 'crl-verify /etc/openvpn/server/crl.pem' "$c"
    grep -qx 'remote-cert-tls client' "$c"
    grep -qx 'verify-client-cert require' "$c"
    grep -qx "user $(_ov_user)" "$c"
    grep -qx "group $(_ov_group)" "$c"
    grep -qx 'persist-key' "$c"
    grep -qx 'management /run/openvpn-server/svs-mgmt.sock unix' "$c"
    grep -qx 'management-client-user root' "$c"
    grep -qx 'server-ipv6 fd99::/64' "$c"
    grep -qx 'config /etc/openvpn/server/accesstrail.conf' "$c"
    refute grep -q 'client-to-client' "$c"
    refute grep -qE '^(cipher|comp-lzo|compress|duplicate-cn)' "$c"
    refute grep -q 'explicit-exit-notify' "$c"
    refute grep -q '{{' "$c"
    refute grep -q 'redirect-gateway' "$O/push.conf"
    grep -q '^client-connect "/usr/bin/python3 -I .*/svs-access hook --spool /var/spool/stunnel-vpn-ssh/access"$' "$O/accesstrail.conf"
    grep -qx 'script-security 2' "$O/accesstrail.conf"
}
@test "server configuration (D): UDP on all addresses, exit notification" {
    SVS_STUNNEL_ENABLED=no SVS_OPENVPN_PROTO=udp openvpn_render_server "$O"
    grep -qx 'local 0.0.0.0' "$O/svs.conf"
    grep -qx 'proto udp' "$O/svs.conf"
    grep -qx 'explicit-exit-notify 1' "$O/svs.conf"
}
@test "access trail disabled: no hook; fail-closed flag passed through" {
    SVS_ACCESS_ENABLED=no openvpn_render_server "$O"
    [ ! -e "$O/accesstrail.conf" ]
    refute grep -q accesstrail "$O/svs.conf"
    SVS_ACCESS_HOOK_FAIL_CLOSED=yes openvpn_render_server "$O"
    grep -q -- '--fail-closed"$' "$O/accesstrail.conf"
}
@test "pushed routes, DNS and redirect-gateway; IPv6 disabled" {
    SVS_OPENVPN_PUSH_ROUTES='10.10.0.0/16, 192.168.1.0/24 fd00:1::/48' SVS_OPENVPN_DNS='10.10.0.53' \
    SVS_OPENVPN_REDIRECT_GATEWAY=yes openvpn_render_server "$O"
    grep -qx 'push "route 10.10.0.0 255.255.0.0"' "$O/push.conf"
    grep -qx 'push "route 192.168.1.0 255.255.255.0"' "$O/push.conf"
    grep -qx 'push "route-ipv6 fd00:1::/48"' "$O/push.conf"
    grep -qx 'push "dhcp-option DNS 10.10.0.53"' "$O/push.conf"
    grep -qx 'push "redirect-gateway def1 bypass-dhcp"' "$O/push.conf"
    SVS_OPENVPN_IPV6=no openvpn_render_server "$O"
    refute grep -q server-ipv6 "$O/svs.conf"
}
@test "netmask conversion" {
    [ "$(_ov_cidr_mask 8)" = 255.0.0.0 ]
    [ "$(_ov_cidr_mask 20)" = 255.255.240.0 ]
    [ "$(_ov_cidr_mask 32)" = 255.255.255.255 ]
    [ "$(_ov_cidr_mask 0)" = 0.0.0.0 ]
}
@test "tls-crypt key: generated once, 0600" {
    _ov_ensure_tls_crypt
    k="$SVS_STATE/openvpn/tls-crypt.key"
    [ "$(stat -c %a "$k")" = 600 ]
    grep -q 'BEGIN OpenVPN Static key V1' "$k"
    before=$(sha256sum "$k"); _ov_ensure_tls_crypt; [ "$(sha256sum "$k")" = "$before" ]
}
@test "profile export (A): stunnel transport, inline material, peer info, 0600, nothing secret printed" {
    init_pki; _ov_ensure_tls_crypt
    pki_issue alice openvpn_client >/dev/null 2>&1
    run openvpn_export_client alice "$BATS_TEST_TMPDIR/exp/alice.ovpn" alice-laptop
    [ "$status" -eq 0 ]
    refute grep -qE 'PRIVATE KEY|Static key' <<< "$output"
    f="$BATS_TEST_TMPDIR/exp/alice.ovpn"
    [ "$(stat -c %a "$f")" = 600 ]
    grep -qx 'proto tcp-client' "$f"
    grep -qx 'remote 127.0.0.1 11194' "$f"
    grep -qx 'route 203.0.113.10 255.255.255.255 net_gateway' "$f"
    grep -qx 'remote-cert-tls server' "$f"
    grep -qx 'verify-x509-name svs-openvpn-server name' "$f"
    grep -qx 'push-peer-info' "$f"
    grep -qx 'setenv UV_HOSTNAME alice-laptop' "$f"
    for t in ca cert key tls-crypt; do grep -qx "<$t>" "$f"; grep -qx "</$t>" "$f"; done
    [ "$(sed -n '/<tls-crypt>/,/<\/tls-crypt>/p' "$f" | grep -c 'Static key')" = 2 ]
    refute grep -q '^#.*[0-9a-f]\{32\}' "$f"
    [ "$(ls "$BATS_TEST_TMPDIR/exp")" = alice.ovpn ]   # stunnel files: stunnel_export_client
}
@test "profile export (D): native UDP remote; existing file not overwritten without confirmation" {
    init_pki; _ov_ensure_tls_crypt
    pki_issue bob openvpn_client >/dev/null 2>&1
    SVS_STUNNEL_ENABLED=no SVS_OPENVPN_PROTO=udp openvpn_export_client bob "$BATS_TEST_TMPDIR/bob.ovpn" >/dev/null 2>&1
    grep -qx 'proto udp' "$BATS_TEST_TMPDIR/bob.ovpn"
    grep -qx 'remote 203.0.113.10 1194' "$BATS_TEST_TMPDIR/bob.ovpn"
    refute grep -q net_gateway "$BATS_TEST_TMPDIR/bob.ovpn"
    echo keep > "$BATS_TEST_TMPDIR/x.ovpn"
    SVS_ASSUME_YES=0 run openvpn_export_client bob "$BATS_TEST_TMPDIR/x.ovpn" < /dev/null
    [ "$status" -ne 0 ]
    [ "$(cat "$BATS_TEST_TMPDIR/x.ovpn")" = keep ]
}
@test "profile export refused for revoked, server, unknown clients and bad hostnames" {
    init_pki; _ov_ensure_tls_crypt
    pki_issue carol openvpn_client >/dev/null 2>&1
    run openvpn_export_client carol "$BATS_TEST_TMPDIR/c.ovpn" 'bad host;rm'
    [ "$status" -eq 64 ]
    pki_revoke carol >/dev/null 2>&1
    run openvpn_export_client carol "$BATS_TEST_TMPDIR/c.ovpn"
    [ "$status" -ne 0 ]; [ ! -e "$BATS_TEST_TMPDIR/c.ovpn" ]
    SVS_SAN=IP:203.0.113.10 pki_issue srvx openvpn_server >/dev/null 2>&1
    run openvpn_export_client srvx "$BATS_TEST_TMPDIR/s.ovpn"
    [ "$status" -ne 0 ]
    SVS_PUBLIC_ADDRESS=vpn.example.org run openvpn_export_client nobody-here "$BATS_TEST_TMPDIR/n.ovpn"
    [ "$status" -ne 0 ]
}
@test "Architecture A profile needs an IPv4 PUBLIC_ADDRESS (net_gateway host route)" {
    init_pki; _ov_ensure_tls_crypt
    pki_issue dave openvpn_client >/dev/null 2>&1
    SVS_PUBLIC_ADDRESS=vpn.example.org run openvpn_export_client dave "$BATS_TEST_TMPDIR/d.ovpn"
    [ "$status" -eq 67 ]
}
@test "kill and CRL hooks are no-ops when OpenVPN is not installed" {
    SVS_OPENVPN_DIR="$BATS_TEST_TMPDIR/none" run openvpn_kill_client alice
    [ "$status" -eq 0 ]
    SVS_OPENVPN_DIR="$BATS_TEST_TMPDIR/none" run openvpn_reload_crl
    [ "$status" -eq 0 ]
    run openvpn_kill_client 'a b'
    [ "$status" -eq 64 ]
}
@test "service name: distribution unit when present, own unit otherwise" {
    SVS_INIT=sysvinit; [ "$(_ov_service)" = openvpn-svs ]
}
