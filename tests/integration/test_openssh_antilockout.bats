#!/usr/bin/env bats
# openssh module against a REAL sshd (container only, started without systemd):
#   1. a good configuration is applied, self-tested over a new connection and committed;
#   2. a lockout configuration (operator not in AllowGroups) fails the self-test and is rolled
#      back immediately — an SSH session opened before the change keeps working;
#   3. if the installer dies during the self-test, the detached timer rolls back on its own;
#   4. openssh_reload_krl: a revoked certificate is refused at the next connection.

setup_file() {
    [ "$(id -u)" -eq 0 ] || skip "requires root (container)"
    [ -f /.dockerenv ] || skip "refusing to modify sshd on a non-container host"
    export SVS_ROOT=/src SVS_QUIET=1 SVS_STATE=/var/lib/svs-ossh SVS_LOG_DIR=/tmp/svs-ossh-logs SVS_ASSUME_YES=1
    export SVS_SSH_LISTEN=127.0.0.1 SVS_SSH_PORT=2222 SVS_SSH_SELFTEST_USER=tester SVS_SSH_SELFTEST_TIMEOUT=10
    W=/tmp/ossh; mkdir -p "$W" /run/sshd; chmod 711 "$W"
    groupadd -f svs-admins; usermod -aG svs-admins tester; usermod -p '*' tester
    id decoy >/dev/null 2>&1 || useradd -m decoy; groupadd -f svs-other; usermod -aG svs-other decoy
    lib sshca_init >/dev/null 2>&1
    ssh-keygen -q -t ed25519 -N '' -C tester -f "$W/tester"
    cp "$(lib sshca_sign_user tester "$W/tester.pub" tester +1h ws-1 2>/dev/null)" "$W/tester-cert.pub"
    chown tester "$W/tester" "$W/tester.pub" "$W/tester-cert.pub"
    /usr/sbin/sshd            # distribution configuration (port 22, all addresses), daemon mode
    for _ in $(seq 50); do ss -ltnH 'sport = :22' | grep -q . && break; sleep 0.1; done
}

teardown_file() {
    pkill -f 'ssh -F /dev/null' 2>/dev/null || true
    [ -f /run/sshd.pid ] && kill "$(cat /run/sshd.pid)" 2>/dev/null || true
}

lib() { bash -c 'source /src/src/core/bootstrap.sh; source /src/modules/openssh/module.sh; set +e; "$@"' _ "$@"; }
install_op() {  # install_op OPID [ENV=VAL...] — run openssh_install with a critical confirmation for OPID
    local op="$1"; shift
    env SVS_OP_ID="$op" SVS_CONFIRM_CRITICAL="$op" "$@" bash -c 'source /src/src/core/bootstrap.sh; source /src/modules/openssh/module.sh; set +e; openssh_install'
}
ssh_tester() {  # ssh_tester COMMAND — new connection as tester with its certificate
    echo "@cert-authority * $(cat "$(lib sshca_dir)/host_ca.pub")" > "$W/known_hosts"; chmod 644 "$W/known_hosts"
    su -s /bin/sh tester -c "ssh -F /dev/null -p 2222 -i $W/tester -o CertificateFile=$W/tester-cert.pub \
        -o UserKnownHostsFile=$W/known_hosts -o StrictHostKeyChecking=yes -o BatchMode=yes \
        -o ConnectTimeout=5 tester@127.0.0.1 '$1'"
}
W=/tmp/ossh

@test "good configuration: validated, reloaded, self-tested with a probe certificate, committed" {
    run install_op it-good
    echo "$output"
    [ "$status" -eq 0 ]
    [[ -f /etc/ssh/sshd_config.d/10-svs.conf ]]
    [[ -f /var/lib/svs-ossh/openssh/pending-it-good/committed ]]
    [[ ! -f /var/lib/svs-ossh/openssh/pending-it-good/rolledback ]]
    ss -ltnH 'sport = :2222' | grep -q '127.0.0.1:2222'
    refute_listen_all=$(ss -ltnH | awk '{print $4}' | grep -cE '^(0\.0\.0\.0|\[::\]|\*):22$' || true)
    [ "$refute_listen_all" -eq 0 ]
    # effective values on the running daemon
    eff=$(/usr/sbin/sshd -T -C user=tester,host=x,addr=127.0.0.1)
    grep -qx 'passwordauthentication no' <<< "$eff"
    grep -qx 'loglevel VERBOSE' <<< "$eff"
    grep -q '^kexalgorithms mlkem768x25519-sha256' <<< "$eff"
    # host certificate issued and served
    ssh-keygen -Lf /etc/ssh/ssh_host_ed25519_key-cert.pub | grep -q 'host certificate'
    run ssh_tester 'echo SSH_OK'; [[ $output == *SSH_OK* ]]
    # the timer was disarmed: no rollback after its deadline
    pid=$(cat /var/lib/svs-ossh/openssh/pending-it-good/timer.pid)
    refute_alive=0; kill -0 "$pid" 2>/dev/null && refute_alive=1
    [ "$refute_alive" -eq 0 ]
    # the self-test identity was revoked right after use
    grep -q 'svs-selftest' "$(lib sshca_dir)/issued.tsv"
    cmp "$(lib sshca_dir)/krl" /etc/ssh/svs/revoked_keys.krl
    # re-running is idempotent
    run install_op it-good-2; [ "$status" -eq 0 ]
    [[ ! -d /var/lib/svs-ossh/openssh/pending-it-good-2 ]]
}

@test "lockout configuration: self-test fails, immediate rollback, existing session survives" {
    cp /etc/ssh/sshd_config.d/10-svs.conf "$W/before.conf"
    # long-lived session opened BEFORE the change
    ssh_tester 'while sleep 0.5; do echo tick; done' > "$W/session.out" 2>&1 &
    sess=$!
    for _ in $(seq 40); do grep -q tick "$W/session.out" 2>/dev/null && break; sleep 0.25; done
    grep -q tick "$W/session.out"
    # AllowGroups that does not contain the operator: passes sshd -t / sshd -T, locks tester out
    run install_op it-lockout SVS_SSH_ALLOW_GROUPS=svs-other
    echo "$output"
    [ "$status" -eq 70 ]
    [[ -f /var/lib/svs-ossh/openssh/pending-it-lockout/rolledback ]]
    cmp "$W/before.conf" /etc/ssh/sshd_config.d/10-svs.conf
    grep -qx 'AllowGroups svs-admins' /etc/ssh/sshd_config.d/10-svs.conf
    # the pre-existing session is still alive and producing output
    n1=$(grep -c tick "$W/session.out"); sleep 2; n2=$(grep -c tick "$W/session.out")
    kill -0 "$sess"
    [ "$n2" -gt "$n1" ]
    # and new connections work again with the restored configuration
    run ssh_tester 'echo SSH_OK'; [[ $output == *SSH_OK* ]]
    kill "$sess" 2>/dev/null || true
}

@test "installer killed during the self-test: the detached timer restores the previous configuration" {
    cp /etc/ssh/sshd_config.d/10-svs.conf "$W/before.conf"
    # confirm-file mode: the installer waits for an operator confirmation that never comes;
    # it is killed (-9) as a lost terminal would: only the background timer remains.
    env SVS_OP_ID=it-timer SVS_CONFIRM_CRITICAL=it-timer SVS_SSH_SELFTEST_MODE=confirm-file \
        SVS_SSH_CONFIRM_FILE_NONINTERACTIVE=1 SVS_SSH_MAX_AUTH_TRIES=2 \
        bash -c 'source /src/src/core/bootstrap.sh; source /src/modules/openssh/module.sh; openssh_install' \
        > "$W/timer.out" 2>&1 &
    inst=$!
    for _ in $(seq 60); do grep -q 'MaxAuthTries 2' /etc/ssh/sshd_config.d/10-svs.conf && break; sleep 0.25; done
    grep -qx 'MaxAuthTries 2' /etc/ssh/sshd_config.d/10-svs.conf      # new configuration live
    kill -9 "$inst"
    p=/var/lib/svs-ossh/openssh/pending-it-timer
    [[ ! -f $p/committed ]]
    # timer deadline = timeout (10 s) + 30 s
    for _ in $(seq 60); do [[ -f $p/rolledback ]] && break; sleep 1; done
    [[ -f $p/rolledback ]]
    cmp "$W/before.conf" /etc/ssh/sshd_config.d/10-svs.conf
    grep -q 'self-test not confirmed' "$p/rollback.log"
    sleep 1
    [ "$(/usr/sbin/sshd -T -C user=tester,host=x,addr=127.0.0.1 | awk '$1=="maxauthtries"{print $2}')" = 3 ]
    run ssh_tester 'echo SSH_OK'; [[ $output == *SSH_OK* ]]
}

@test "confirm-file self-test: operator confirmation commits the change" {
    p=/var/lib/svs-ossh/openssh/pending-it-confirm
    ( for _ in $(seq 80); do [[ -d $p ]] && grep -q 'MaxSessions 3' /etc/ssh/sshd_config.d/10-svs.conf 2>/dev/null && break; sleep 0.25; done
      ssh_tester 'echo SSH_OK' | grep -q SSH_OK && touch "$p/confirm" ) &
    run install_op it-confirm SVS_SSH_SELFTEST_MODE=confirm-file SVS_SSH_CONFIRM_FILE_NONINTERACTIVE=1 SVS_SSH_MAX_SESSIONS=3
    echo "$output"
    [ "$status" -eq 0 ]
    [[ -f $p/committed ]]
    grep -qx 'MaxSessions 3' /etc/ssh/sshd_config.d/10-svs.conf
}

@test "openssh_reload_krl: a revoked certificate is refused at the next connection" {
    run ssh_tester 'echo SSH_OK'; [[ $output == *SSH_OK* ]]
    lib sshca_revoke tester >/dev/null 2>&1
    run lib openssh_reload_krl
    [ "$status" -eq 0 ]
    cmp "$(lib sshca_dir)/krl" /etc/ssh/svs/revoked_keys.krl
    run ssh_tester 'echo SSH_OK'
    [ "$status" -ne 0 ]
    [[ $output != *SSH_OK* ]]
}

@test "refusals: missing Include, empty AllowGroups" {
    cp /etc/ssh/sshd_config "$W/main.bak"
    grep -v '^Include' "$W/main.bak" > /etc/ssh/sshd_config
    run install_op it-noinc
    cp "$W/main.bak" /etc/ssh/sshd_config
    [ "$status" -eq 66 ]
    [[ ! -d /var/lib/svs-ossh/openssh/pending-it-noinc ]]
    groupadd -f svs-empty
    run install_op it-empty SVS_SSH_ALLOW_GROUPS=svs-empty
    [ "$status" -eq 66 ]
    [[ ! -d /var/lib/svs-ossh/openssh/pending-it-empty ]]
}
