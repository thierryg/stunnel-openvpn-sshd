#!/usr/bin/env bats
# Real OpenSSH server (inside the container only): user certificates signed by the
# framework's SSH CA are accepted, host certificates are trusted by the client, a
# revocation through the KRL locks the user out at the next attempt, and the log
# line produced by sshd is understood by the access trail parser.

setup_file() {
    [ "$(id -u)" -eq 0 ] || skip "requires root (container)"
    [ -f /.dockerenv ] || skip "refusing to start sshd on a non-container host"
}

setup() {
    export SVS_ROOT=/src SVS_QUIET=1 SVS_STATE=/var/lib/svs-sshtest SVS_LOG_DIR=/tmp/svs-sshtest-logs
    W=/tmp/sshtest; mkdir -p "$W" /run/sshd
    lib() { bash -c 'source /src/src/core/bootstrap.sh; source /src/modules/certificates/module.sh; set +e; "$@"' _ "$@"; }
}

start_sshd() {
    D=$(lib sshca_dir)
    [ -f "$W/hostkey" ] || ssh-keygen -q -t ed25519 -N '' -f "$W/hostkey"
    lib sshca_sign_host "$W/hostkey.pub" localhost,127.0.0.1 > "$W/hostkey-cert.pub"
    cat > "$W/sshd_config" <<CFG
Port 2222
ListenAddress 127.0.0.1
HostKey $W/hostkey
HostCertificate $W/hostkey-cert.pub
TrustedUserCAKeys $D/user_ca.pub
RevokedKeys $D/krl
AuthorizedKeysFile none
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
LogLevel VERBOSE
PidFile $W/sshd.pid
CFG
    /usr/sbin/sshd -t -f "$W/sshd_config"
    /usr/sbin/sshd -D -e -f "$W/sshd_config" 2>>"$W/sshd.log" &
    for _ in $(seq 50); do ss -ltnH 'sport = :2222' | grep -q . && break; sleep 0.1; done
}
stop_sshd() { [ -f "$W/sshd.pid" ] && kill "$(cat "$W/sshd.pid")" 2>/dev/null; sleep 0.3; rm -f "$W/sshd.pid"; }

ssh_tester() {
    echo "@cert-authority localhost,127.0.0.1 $(cat "$(lib sshca_dir)/host_ca.pub")" > "$W/known_hosts"
    su -s /bin/sh tester -c "ssh -F /dev/null -p 2222 -i $W/tester -o CertificateFile=$W/tester-cert.pub \
        -o UserKnownHostsFile=$W/known_hosts -o StrictHostKeyChecking=yes -o BatchMode=yes \
        -o ConnectTimeout=5 tester@localhost 'echo SSH_OK'"
}

@test "certificate login works, host is authenticated by the host CA, revocation locks out" {
    lib sshca_init >/dev/null 2>&1
    # Certificate-only accounts must have "*" (no password, NOT locked): with "!" sshd refuses
    # the user ("account is locked") even with a valid certificate when PAM is not used.
    usermod -p '*' tester
    ssh-keygen -q -t ed25519 -N '' -C tester -f "$W/tester"
    cp "$(lib sshca_sign_user tester "$W/tester.pub" tester +1h ws-42 2>/dev/null)" "$W/tester-cert.pub"
    chown tester "$W/tester" "$W/tester.pub" "$W/tester-cert.pub"; chmod 711 "$W"
    start_sshd
    run ssh_tester
    echo "$output"
    [ "$status" -eq 0 ]; [[ $output == *SSH_OK* ]]

    lib sshca_revoke tester >/dev/null 2>&1
    run ssh_tester
    stop_sshd
    [ "$status" -ne 0 ]
    grep -qiE 'revoked|Authentication key .* revoked' "$W/sshd.log"
}

@test "the real sshd log line is parsed by the access trail (key id and serial)" {
    line=$(grep -m1 'Accepted publickey for tester' "$W/sshd.log")
    [ -n "$line" ]
    python3 - "$line" <<'PY'
import sys
sys.path.insert(0, "/src/modules/accesstrail")
from svsaccess import parsers
msg = sys.argv[1].split(": ", 1)[-1] if not sys.argv[1].startswith("Accepted") else sys.argv[1]
ev = parsers.parse_message(0, "h", "sshd", "1", msg)
assert ev and ev["kind"] == "accept", (msg, ev)
assert ev["key_id"] == "tester@ws-42" and ev["client_hostname"] == "ws-42" and ev["cert_serial"], ev
print(ev)
PY
}
