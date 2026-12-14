#!/usr/bin/env bats
# Unit tests of the stunnel module: validation, rendering, client export (no daemon started).
load helpers
setup() {
    svs_setup
    export SVS_PUBLIC_ADDRESS=203.0.113.10 SVS_INIT=systemd
    source "$SVS_ROOT/modules/stunnel/module.sh"
    P="$SVS_STATE/pki"
}
init_pki() { pki_init >/dev/null 2>&1; }

@test "default configuration validates" {
    stunnel_validate_config
}
@test "validation refuses STUNNEL_VERIFY other than chain" {
    for v in none optional peer 1; do SVS_STUNNEL_VERIFY=$v refute stunnel_validate_config; done
}
@test "validation refuses TLS below 1.2" {
    for v in TLSv1 TLSv1.1 SSLv3 tls1.2; do SVS_STUNNEL_TLS_MIN=$v refute stunnel_validate_config; done
    SVS_STUNNEL_TLS_MIN=TLSv1.3 stunnel_validate_config
}
@test "validation refuses UDP OpenVPN behind stunnel and WireGuard as VPN_TYPE" {
    SVS_OPENVPN_PROTO=udp refute stunnel_validate_config
    SVS_VPN_TYPE=wireguard refute stunnel_validate_config
}
@test "validation refuses bad ports, addresses, cipher injection, OCSP, short idle timeout" {
    SVS_STUNNEL_ACCEPT_PORT=70000 refute stunnel_validate_config
    SVS_STUNNEL_ACCEPT_PORT=0 refute stunnel_validate_config
    SVS_STUNNEL_ACCEPT_ADDR=999.1.1.1 refute stunnel_validate_config
    SVS_STUNNEL_CIPHERS='HIGH accept = 0.0.0.0:23' refute stunnel_validate_config
    SVS_STUNNEL_CIPHERSUITES='TLS_AES_256_GCM_SHA384;x' refute stunnel_validate_config
    SVS_STUNNEL_OCSP=yes refute stunnel_validate_config
    SVS_STUNNEL_TIMEOUT_IDLE=20 refute stunnel_validate_config
    SVS_PUBLIC_ADDRESS='' refute stunnel_validate_config
    SVS_PUBLIC_ADDRESS='bad host!' refute stunnel_validate_config
    SVS_PUBLIC_ADDRESS=vpn.example.org stunnel_validate_config
}
@test "server configuration (systemd): mutual TLS, CRL, TLS minimum, loopback backend, level 5" {
    out="$BATS_TEST_TMPDIR/s.conf"
    stunnel_render_server "$out"
    grep -qx 'requireCert = yes' "$out"
    grep -qx 'verifyChain = yes' "$out"
    grep -qx 'CRLfile = /etc/stunnel/svs/crl.pem' "$out"
    grep -qx 'CAfile = /etc/stunnel/svs/ca-chain.pem' "$out"
    grep -qx 'sslVersionMin = TLSv1.2' "$out"
    grep -qx 'accept = 0.0.0.0:443' "$out"
    grep -qx 'connect = 127.0.0.1:1194' "$out"
    grep -qx 'debug = 5' "$out"
    grep -qx 'options = NO_RENEGOTIATION' "$out"
    grep -qx 'setuid = svs-stunnel' "$out"
    grep -qx 'foreground = quiet' "$out"
    grep -qx 'pid =' "$out"
    grep -qx 'syslog = yes' "$out"
    refute grep -q '{{' "$out"
    refute grep -qiE '^(verify|verifyPeer) *= *(0|1|no)' "$out"
}
@test "server configuration (sysvinit): daemon with a PID file; file logging when configured" {
    out="$BATS_TEST_TMPDIR/s.conf"
    SVS_INIT=sysvinit SVS_STUNNEL_LOG_FILE=/var/log/stunnel-svs.log stunnel_render_server "$out"
    grep -qx 'foreground = no' "$out"
    grep -qx 'pid = /run/stunnel-svs/stunnel.pid' "$out"
    grep -qx 'syslog = no' "$out"
    grep -qx 'output = /var/log/stunnel-svs.log' "$out"
}
@test "systemd unit and generic init scripts render and pass sh -n" {
    # shellcheck disable=SC2034 # template variables
    local ST_BIN=/usr/bin/stunnel4 ST_CONF=/etc/stunnel/svs/stunnel.conf ST_USER=svs-stunnel \
          SVC_NAME=stunnel-svs SVC_DESC="d" SVC_BIN=/usr/bin/stunnel4 SVC_ARGS=/etc/stunnel/svs/stunnel.conf \
          SVC_PIDFILE=/run/stunnel-svs/stunnel.pid SVC_RUNDIR=/run/stunnel-svs SVC_RUN_OWNER_USER=svs-stunnel \
          SVC_RUN_OWNER_GROUP=svs-stunnel
    t="$SVS_ROOT/templates/stunnel"
    tpl_render "$t/stunnel-svs.service.tpl" "$BATS_TEST_TMPDIR/u" ST_BIN ST_CONF ST_USER
    grep -qx 'ExecStart=/usr/bin/stunnel4 /etc/stunnel/svs/stunnel.conf' "$BATS_TEST_TMPDIR/u"
    grep -qx 'NoNewPrivileges=yes' "$BATS_TEST_TMPDIR/u"
    if command -v systemd-analyze >/dev/null 2>&1; then
        cp "$BATS_TEST_TMPDIR/u" "$BATS_TEST_TMPDIR/stunnel-svs.service"
        run systemd-analyze verify "$BATS_TEST_TMPDIR/stunnel-svs.service"
        refute grep -qi 'unknown key\|invalid' <<< "$output"
    fi
    tpl_render "$t/init/sysv.tpl" "$BATS_TEST_TMPDIR/sysv" SVC_NAME SVC_DESC SVC_BIN SVC_ARGS SVC_PIDFILE SVC_RUNDIR \
        SVC_RUN_OWNER_USER SVC_RUN_OWNER_GROUP
    sh -n "$BATS_TEST_TMPDIR/sysv"
    tpl_render "$t/init/openrc.tpl" "$BATS_TEST_TMPDIR/openrc" SVC_DESC SVC_BIN SVC_ARGS SVC_PIDFILE SVC_RUNDIR \
        SVC_RUN_OWNER_USER SVC_RUN_OWNER_GROUP
    sh -n "$BATS_TEST_TMPDIR/openrc"
    tpl_render "$t/init/runit-run.tpl" "$BATS_TEST_TMPDIR/run" SVC_BIN SVC_ARGS SVC_RUNDIR SVC_RUN_OWNER_USER SVC_RUN_OWNER_GROUP
    sh -n "$BATS_TEST_TMPDIR/run"
    if command -v shellcheck >/dev/null 2>&1; then shellcheck -s sh "$BATS_TEST_TMPDIR/sysv" "$BATS_TEST_TMPDIR/run"; fi
}
@test "client export: private files 0600, checkIP, no key material on stdout" {
    init_pki
    pki_issue alice stunnel_client >/dev/null 2>&1
    run stunnel_export_client alice "$BATS_TEST_TMPDIR/out"
    [ "$status" -eq 0 ]
    refute grep -q 'PRIVATE KEY' <<< "$output"
    c="$BATS_TEST_TMPDIR/out/stunnel-svs-client.conf"
    grep -qx 'client = yes' "$c"
    grep -qx 'accept = 127.0.0.1:11194' "$c"
    grep -qx 'connect = 203.0.113.10:443' "$c"
    grep -qx 'checkIP = 203.0.113.10' "$c"
    grep -qx 'verifyChain = yes' "$c"
    grep -qx 'key = /etc/stunnel/svs-client/alice.key' "$c"
    for f in "$BATS_TEST_TMPDIR"/out/*; do [ "$(stat -c %a "$f")" = 600 ]; done
    [ "$(stat -c %a "$BATS_TEST_TMPDIR/out")" = 700 ]
    cmp "$BATS_TEST_TMPDIR/out/alice.key" "$P/issued/alice/key.pem"
    openssl verify -CAfile "$BATS_TEST_TMPDIR/out/ca-chain.pem" "$BATS_TEST_TMPDIR/out/alice.crt"
}
@test "client export: DNS name gives checkHost; revoked or unknown client refused" {
    init_pki
    pki_issue bob openvpn_client >/dev/null 2>&1
    SVS_PUBLIC_ADDRESS=vpn.example.org stunnel_export_client bob "$BATS_TEST_TMPDIR/o1" >/dev/null 2>&1
    grep -qx 'checkHost = vpn.example.org' "$BATS_TEST_TMPDIR/o1/stunnel-svs-client.conf"
    pki_revoke bob keyCompromise >/dev/null 2>&1
    run stunnel_export_client bob "$BATS_TEST_TMPDIR/o2"
    [ "$status" -ne 0 ]
    [ ! -e "$BATS_TEST_TMPDIR/o2/bob.key" ]
    run stunnel_export_client nobody-here "$BATS_TEST_TMPDIR/o3"
    [ "$status" -ne 0 ]
    run stunnel_export_client '../etc' "$BATS_TEST_TMPDIR/o4"
    [ "$status" -eq 64 ]
}
@test "server certificate SAN comes from PUBLIC_ADDRESS" {
    [ "$(_st_san)" = "IP:203.0.113.10" ]
    [ "$(SVS_PUBLIC_ADDRESS=vpn.example.org _st_san)" = "DNS:vpn.example.org" ]
}
@test "reload hook is a no-op when stunnel is not installed" {
    SVS_STUNNEL_DIR="$BATS_TEST_TMPDIR/none" run stunnel_reload_crl
    [ "$status" -eq 0 ]
}
