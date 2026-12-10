#!/usr/bin/env bats
# Root-in-container integration test of the accesstrail module (never run on the host:
# it writes to /etc, /usr/local and /var). Requires the svs-test image (tests/run-in-container.sh --root).

setup_file() {
    [ "$(id -u)" -eq 0 ] || skip "requires root (container)"
    [ -f /.dockerenv ] || skip "refusing to modify a non-container host"
}

setup() {
    export SVS_ROOT=/src SVS_INIT=sysvinit SVS_ASSUME_YES=1 SVS_QUIET=1
    export SVS_STATE=/var/lib/stunnel-vpn-ssh SVS_ETC=/etc/stunnel-vpn-ssh SVS_LOG_DIR=/src/logs
    export SVS_ACCESS_SOURCES=files SVS_ACCESS_LOG_FILES=/var/log/auth.log
    mkdir -p /etc/cron.d /etc/logrotate.d
    T0=$(date -u +%Y-%m-%dT%H:%M:%S+00:00)
}

drive() { bash -c 'source /src/src/core/bootstrap.sh; module_call accesstrail "$@"' _ "$@"; }

@test "install renders units, creates private state and passes post-checks" {
    : > /var/log/auth.log
    run drive install
    echo "$output"
    [ "$status" -eq 0 ]
    [[ $output == *"[OK]   collector run succeeded"* ]]
    [[ $output == *"[OK]   database permissions 0600"* ]]
    [[ $output == *"[WARN] no GeoIP city database"* ]]
    [ -x /usr/local/lib/stunnel-vpn-ssh/accesstrail/svs-access ]
    [ "$(stat -c %a /var/lib/stunnel-vpn-ssh/access)" = 700 ]
    [ "$(stat -c '%a %G' /var/spool/stunnel-vpn-ssh/access)" = "1730 nogroup" ]
    grep -q -- '--file /var/log/auth.log --spool /var/spool/stunnel-vpn-ssh/access' /etc/cron.d/svs-access
    [ "$(stat -c %a /var/lib/stunnel-vpn-ssh)" = 700 ]
    grep -q -- 'prune --days 180' /etc/cron.d/svs-access
    run grep -c '{{' /etc/cron.d/svs-access
    [ "$output" = 0 ]
    python3 -c 'import json; d=json.load(open("/etc/stunnel-vpn-ssh/accesstrail-rules.json")); assert d["bruteforce_count"] == 10'
}

@test "collector traces an SSH session from auth.log and the CLI finds it" {
    printf '%s %s sshd[10]: Accepted publickey for alice from 81.10.1.2 port 5555 ssh2: ED25519-CERT SHA256:k ID alice@ws-42 (serial 7) CA ED25519 SHA256:c\n' "$T0" "$(hostname)" >> /var/log/auth.log
    run /src/bin/access.sh collect
    [ "$status" -eq 0 ]
    run /src/bin/access.sh search --user alice --format json
    [[ $output == *'"client_hostname": "ws-42"'* ]]
    [[ $output == *'"cert_serial": "7"'* ]]
    run /src/bin/access.sh active
    [[ $output == *alice* && $output == *active* ]]
}

@test "hook spool is writable by the OpenVPN group but not readable" {
    run su -s /bin/sh nobody -c 'ls /var/spool/stunnel-vpn-ssh/access'
    [ "$status" -ne 0 ]
    run su -s /bin/sh nobody -c 'script_type=client-connect common_name=bob trusted_ip=81.10.3.3 trusted_port=999 \
        IV_PLAT=linux UV_HOSTNAME=bob-pc python3 -I /usr/local/lib/stunnel-vpn-ssh/accesstrail/svs-access hook \
        --spool /var/spool/stunnel-vpn-ssh/access --fail-closed'
    [ "$status" -eq 0 ]
    run /src/bin/access.sh collect
    run /src/bin/access.sh search --service openvpn --format json
    [[ $output == *'"client_hostname": "bob-pc"'* && $output == *'"client_os": "linux"'* ]]
}

@test "uninstall removes engine and schedules, keeps the evidence database" {
    run drive uninstall
    [ "$status" -eq 0 ]
    [ ! -e /etc/cron.d/svs-access ]
    [ ! -e /usr/local/lib/stunnel-vpn-ssh/accesstrail/svs-access ]
    [ -f /var/lib/stunnel-vpn-ssh/access/access.db ]
}

@test "configure.sh: plan only, refusal without confirmation, full run with --yes" {
    run /src/bin/configure.sh --module accesstrail --plan
    [ "$status" -eq 0 ]; [[ $output == *"Plan — accesstrail"* ]]
    run env SVS_ASSUME_YES=0 /src/bin/configure.sh --module accesstrail < /dev/null
    [ "$status" -eq 71 ]
    run /src/bin/configure.sh --module accesstrail --yes < /dev/null
    [ "$status" -eq 0 ]; [[ $output == *"Report: "* ]]
    report=$(printf '%s\n' "$output" | sed -n 's/^Report: //p')
    grep -q '\[OK\]   collector run succeeded' "$report"
    run /src/bin/configure.sh --create-client c1
    [ "$status" -eq 65 ]
}
