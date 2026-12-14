#!/usr/bin/env bats
# Full orchestration (container only, needs --netns): bin/install.sh installs Architecture C
# end to end — certificates, users (+ administrator), wireguard, openssh (anti-lockout probe),
# firewall (confirmed from a new session), security, accesstrail — then client lifecycle,
# healthcheck, uninstall and rollback of the uninstall.
# Runs in file order: each test builds on the previous one.

load ../unit/helpers

setup_file() {
    [ "$(id -u)" -eq 0 ] || skip "requires root (container)"
    [ -f /.dockerenv ] || skip "container only"
    ip netns add svs-probe-check 2>/dev/null || skip "network namespaces unavailable (run-in-container.sh --netns)"
    ip netns del svs-probe-check
    # this file asserts the nftables backend: earlier test files must have left no iptables rule
    if iptables-save 2>/dev/null | grep -q '^-A' || ip6tables-save 2>/dev/null | grep -q '^-A'; then
        echo "iptables rules left by an earlier test file: isolation bug" >&2; return 1
    fi
}

setup() {
    export SVS_ROOT=/src SVS_LOG_DIR=/var/log/svs-full SVS_QUIET=1
    B=/src/bin
}

@test "install.sh: Architecture C, every module, firewall confirmed from a new session" {
    mkdir -p /run/sshd /tmp/adm
    [ -f /tmp/adm/id_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -f /tmp/adm/id_ed25519 -C alice@ws
    pgrep -x sshd >/dev/null || /usr/sbin/sshd
    export SVS_OP_ID=full-1 SVS_CONFIRM_CRITICAL=full-1 SVS_SSH_SELFTEST_USER=alice
    "$B/install.sh" --mode server --vpn wireguard --public-address 198.51.100.10 --firewall-profile standard \
        --admin alice --admin-ssh-pubkey /tmp/adm/id_ed25519.pub --yes > /tmp/full-install.out 2>&1 &
    pid=$!
    confirmed=0
    for _ in $(seq 150); do
        if [ -n "$("$B/configure.sh" --list-pending-firewall 2>/dev/null)" ]; then
            "$B/configure.sh" --confirm-firewall full-1 && confirmed=1; break
        fi
        kill -0 "$pid" 2>/dev/null || break
        sleep 1
    done
    wait "$pid"; rc=$?
    cat /tmp/full-install.out
    [ "$rc" -eq 0 ]
    [ "$confirmed" -eq 1 ]
    run cut -d' ' -f1 /var/lib/stunnel-vpn-ssh/installed-modules
    [ "$output" = "$(printf '%s\n' certificates users wireguard openssh firewall security accesstrail)" ]
    grep -qx 'VPN_TYPE=wireguard' /etc/stunnel-vpn-ssh/install.conf
    refute grep -q '^\[FAIL\]' /tmp/full-install.out
}

@test "deployed state: sshd on the VPN address only, nftables default drop, wg0 up" {
    run sshd -T
    [[ $output == *"listenaddress 10.98.0.1:22"* ]]
    [[ $output == *"passwordauthentication no"* ]]
    refute grep -q 'listenaddress 0.0.0.0' <<< "$output"
    nft list chain inet svs input | grep -q 'policy drop'
    ip -br addr show wg0 | grep -q '10.98.0.1/24'
}

@test "client lifecycle through the persisted architecture: create, export, revoke" {
    run "$B/configure.sh" --create-client bob --vpn wireguard --yes
    [ "$status" -eq 0 ]
    wg show wg0 peers | grep -q .
    run "$B/configure.sh" --export-client bob --out /tmp/bob-bundle
    [ "$status" -eq 0 ]
    [ -f /tmp/bob-bundle/wg-bob.conf ]
    [ ! -e /tmp/bob-bundle/bob.ovpn ]             # wireguard deployment: no OpenVPN profile
    [ "$(stat -c %a /tmp/bob-bundle/wg-bob.conf)" = 600 ]
    grep -q 'Endpoint = 198.51.100.10:51820' /tmp/bob-bundle/wg-bob.conf
    run "$B/configure.sh" --revoke-client bob --reason superseded --yes
    [ "$status" -eq 0 ]
    [ -z "$(wg show wg0 peers)" ]
}

@test "healthcheck and status report every installed module" {
    run "$B/healthcheck.sh" --all
    echo "$output"
    [ "$status" -le 1 ]                            # warnings allowed (GeoIP, cron daemon), no failure
    for m in certificates users wireguard openssh firewall security accesstrail; do
        [[ $output == *"Post-checks: $m"* ]]
    done
    run "$B/status.sh" --services
    [[ $output == *"-- firewall"* ]]
}

@test "uninstall reverts in reverse order; rollback of the uninstall restores the files" {
    export SVS_OP_ID=full-un SVS_CONFIRM_CRITICAL=full-un
    run "$B/uninstall.sh" --yes
    echo "$output"
    [ "$status" -eq 0 ]
    [ ! -s /var/lib/stunnel-vpn-ssh/installed-modules ]
    [ ! -e /etc/ssh/sshd_config.d/10-svs.conf ]
    refute nft list table inet svs
    [ -s /var/lib/stunnel-vpn-ssh/pki/issuing/private/ca.key ]   # PKI kept
    run "$B/restore.sh" --rollback full-un --yes
    [ "$status" -eq 0 ]
    [ -f /etc/ssh/sshd_config.d/10-svs.conf ]
}
