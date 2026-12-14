#!/usr/bin/env bats
# Architecture A end to end, as root in a disposable container (never on the host: it writes
# to /etc, /var and starts daemons). Run with:
#   tests/run-in-container.sh --root --privileged-net -- bats tests/integration/test_arch_a_stunnel_openvpn.bats
#
# Server: modules certificates (PKI), accesstrail, openvpn, stunnel installed through their
# module functions with SVS_INIT=sysvinit (the generated /etc/init.d scripts start the daemons;
# the container has no systemd). Client: the exported stunnel configuration + .ovpn profile.
#
# The container has a single network namespace (no CAP_SYS_ADMIN for "ip netns"), so the client
# keeps its tunnel address unconfigured (--ifconfig-noexec): the ICMP echo is written to and read
# from the client tun device with a packet socket. It therefore crosses the real path
#   client tun -> OpenVPN client -> stunnel client -> TLS :443 -> stunnel -> OpenVPN server -> server kernel
# and back, without the kernel short-circuiting a local destination.

setup_file() {
    [ "$(id -u)" -eq 0 ] || skip "requires root (container)"
    [ -f /.dockerenv ] || skip "refusing to modify a non-container host"
    [ -c /dev/net/tun ] || skip "requires /dev/net/tun (tests/run-in-container.sh --privileged-net)"
    export SVS_ROOT=/src SVS_INIT=sysvinit SVS_ASSUME_YES=1 SVS_QUIET=1
    export SVS_STATE=/var/lib/stunnel-vpn-ssh SVS_ETC=/etc/stunnel-vpn-ssh SVS_LOG_DIR=/src/logs
    export SVS_ACCESS_SOURCES=files SVS_ACCESS_LOG_FILES=/var/log/syslog SVS_OPENVPN_IPV6=no
    SVS_PUBLIC_ADDRESS=$(ip -4 -o addr show dev eth0 | awk '{print $4}' | cut -d/ -f1 | head -n1)
    export SVS_PUBLIC_ADDRESS
    export W="$BATS_FILE_TMPDIR"
    mkdir -p /etc/cron.d /etc/logrotate.d
    write_helpers
    # syslog receiver on /dev/log (the container has no syslog daemon): RFC 3339 lines with host
    python3 -I "$W/syslogd.py" /var/log/syslog 3>&- &
    echo $! > "$W/syslogd.pid"
    for _ in $(seq 50); do [ -S /dev/log ] && break; sleep 0.1; done
}

teardown_file() {
    [ -n "${W:-}" ] || return 0
    for p in "$W"/*.pid /etc/stunnel/svs-client/stunnel-svs-client.pid; do
        [ -f "$p" ] && kill "$(cat "$p")" 2>/dev/null
    done
    /etc/init.d/stunnel-svs stop >/dev/null 2>&1 || true
    /etc/init.d/openvpn-svs stop >/dev/null 2>&1 || true
    true
}

write_helpers() {
    cat > "$W/syslogd.py" <<'PY'
import datetime, os, re, socket, sys
out = sys.argv[1]
try: os.unlink("/dev/log")
except FileNotFoundError: pass
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); s.bind("/dev/log"); os.chmod("/dev/log", 0o666)
host = socket.gethostname()
rx = re.compile(rb"^<\d+>(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d )?(.*)$", re.S)
with open(out, "ab", buffering=0) as f:
    while True:
        m = rx.match(s.recv(65535))
        if m:
            ts = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds").encode()
            f.write(ts + b" " + host.encode() + b" " + m.group(1).rstrip(b"\n") + b"\n")
PY
    # icmp.py IFACE SRC DST — one echo request written on IFACE, wait for the reply on IFACE
    cat > "$W/icmp.py" <<'PY'
import os, select, socket, struct, sys, time
ifc, src, dst = sys.argv[1:4]
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b)); s = (s >> 16) + (s & 0xFFFF); s += s >> 16
    return ~s & 0xFFFF
ident = os.getpid() & 0xFFFF
payload = b"svs-arch-test" * 4
icmp = struct.pack("!BBHHH", 8, 0, 0, ident, 1) + payload
icmp = icmp[:2] + struct.pack("!H", csum(icmp)) + icmp[4:]
hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), ident, 0, 64, 1, 0, socket.inet_aton(src), socket.inet_aton(dst))
hdr = hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:]
s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
s.bind((ifc, 0x0800))
s.sendto(hdr + icmp, (ifc, 0x0800))
end = time.time() + 8
while time.time() < end:
    if not select.select([s], [], [], 0.5)[0]: continue
    pkt, addr = s.recvfrom(65535)
    if addr[2] == socket.PACKET_OUTGOING or len(pkt) < 28: continue
    ihl = (pkt[0] & 0xF) * 4
    if pkt[9] == 1 and pkt[12:16] == socket.inet_aton(dst) and pkt[ihl] == 0 and struct.unpack("!H", pkt[ihl+4:ihl+6])[0] == ident:
        print("echo reply from", dst, "via", ifc); sys.exit(0)
print("no echo reply"); sys.exit(1)
PY
}

lib() {
    bash -c 'source /src/src/core/bootstrap.sh; source /src/modules/openvpn/module.sh; set +e; "$@"' _ "$@" 3>&-
}
# 3>&- : daemons started by the init scripts must not inherit the bats output descriptor
drive() { bash -c 'source /src/src/core/bootstrap.sh; module_call "$@"' _ "$@" 3>&-; }

# wait_for SECONDS CMD... — poll until CMD succeeds
wait_for() {
    local n=$(( $1 * 5 )); shift
    while ((n-- > 0)); do "$@" && return 0; sleep 0.2; done
    return 1
}
client_up() { grep -q 'Initialization Sequence Completed' "$W/alice-client.log"; }
mgmt_has() { lib _ov_mgmt_cmd status 2 | grep -q "^CLIENT_LIST,$1,"; }
mgmt_lacks() { ! mgmt_has "$1"; }
client_gone() { ! kill -0 "$(cat "$W/ovpn-client.pid")" 2>/dev/null; }
refute_grep() { if grep -q "$@"; then echo "unexpected match: $*" >&2; return 1; fi; }

@test "PKI and access trail installed" {
    run lib pki_init
    [ "$status" -eq 0 ]
    run drive accesstrail install
    echo "$output"
    [ "$status" -eq 0 ]
    [ -x /usr/local/lib/stunnel-vpn-ssh/accesstrail/svs-access ]
}

@test "openvpn module installs Architecture A server and passes post-checks" {
    run drive openvpn install
    echo "$output"
    [ "$status" -eq 0 ]
    [[ $output == *"[OK]   OpenVPN bound to loopback only"* ]]
    [[ $output == *"[OK]   management interface answers"* ]]
    [[ $output == *"[OK]   running unprivileged (nobody"* ]]
    [ "$(stat -c %a /etc/openvpn/server/server.key)" = 600 ]
    [ "$(stat -c %a /etc/openvpn/server/tls-crypt.key)" = 600 ]
    [ "$(stat -c %a /var/lib/stunnel-vpn-ssh/openvpn/tls-crypt.key)" = 600 ]
    grep -qx 'config /etc/openvpn/server/accesstrail.conf' /etc/openvpn/server/svs.conf
    run ss -ltnH 'sport = :1194'
    [[ $output == *"127.0.0.1:1194"* ]]
    # the management interface is root-only
    run su -s /bin/sh nobody -c 'echo version | socat - UNIX-CONNECT:/run/openvpn-server/svs-mgmt.sock'
    [ "$status" -ne 0 ]
    [[ $output != *"OpenVPN Version"* ]]
}

@test "stunnel module installs the TLS entry point and passes post-checks" {
    run drive stunnel install
    echo "$output"
    [ "$status" -eq 0 ]
    [[ $output == *"[OK]   TLS 1.3 without client certificate refused"* ]]
    [[ $output == *"[OK]   TLS 1.1 refused"* ]]
    [[ $output == *"[OK]   listener presents the expected certificate"* ]]
    [[ $output == *"[OK]   backend 127.0.0.1:1194 reachable"* ]]
    [ "$(stat -c '%a %U %G' /etc/stunnel/svs/server.key)" = "640 root svs-stunnel" ]
    [ "$(ps -o user= -p "$(cat /run/stunnel-svs/stunnel.pid)")" = svs-stunnel ]
    grep -q 'stunnel: LOG5\[ui\]: Configuration successful' /var/log/syslog
}

@test "a server certificate is refused as client identity (clientAuth required)" {
    p=/var/lib/stunnel-vpn-ssh/pki/issued/svs-openvpn-server
    run bash -c "echo | timeout 5 openssl s_client -connect $SVS_PUBLIC_ADDRESS:443 -cert $p/cert.pem -key $p/key.pem -CAfile /etc/stunnel/svs/ca-chain.pem -quiet 2>&1"
    [[ $output == *alert* || $output == *error* ]]
}

@test "clients exported, tunnel comes up through stunnel, ICMP crosses it" {
    lib id_create_client alice >/dev/null
    lib id_create_client bob >/dev/null
    run lib openvpn_export_client alice "$W/export/alice.ovpn" alice-laptop
    echo "$output"
    [ "$status" -eq 0 ]
    [[ $output != *"PRIVATE KEY"* ]]
    [ "$(stat -c %a "$W/export/alice.ovpn")" = 600 ]
    run lib stunnel_export_client alice "$W/export/stunnel"
    [ "$status" -eq 0 ]
    [[ $output != *"PRIVATE KEY"* ]]
    # client side installation of the stunnel files
    install -d -m 0700 /etc/stunnel/svs-client
    install -m 0600 "$W"/export/stunnel/* /etc/stunnel/svs-client/
    stunnel4 /etc/stunnel/svs-client/stunnel-svs-client.conf 3>&-
    wait_for 5 ss -ltnH 'sport = :11194' >/dev/null
    openvpn --config "$W/export/alice.ovpn" --dev tun1 --disable-dco --ifconfig-noexec --route-noexec \
        --daemon svs-test-client --log "$W/alice-client.log" --writepid "$W/ovpn-client.pid" 3>&-
    wait_for 30 client_up || { cat "$W/alice-client.log"; false; }
    grep -q "net_gateway\|route $SVS_PUBLIC_ADDRESS" "$W/export/alice.ovpn"
    vip=$(grep -oE 'ifconfig 10\.99\.0\.[0-9]+' "$W/alice-client.log" | tail -n1 | awk '{print $2}')
    [ -n "$vip" ]
    echo "$vip" > "$W/alice.vip"
    ip link set tun1 up
    run python3 -I "$W/icmp.py" tun1 "$vip" 10.99.0.1
    echo "$output"
    [ "$status" -eq 0 ]
    mgmt_has alice
    # the server sees the TCP connection from stunnel on loopback, never from the client directly
    lib _ov_mgmt_cmd status 2 | grep "^CLIENT_LIST,alice," | grep -q ',127.0.0.1:'
}

@test "access trail: OpenVPN session recorded and correlated to the stunnel source address" {
    run /src/bin/access.sh collect
    echo "$output"
    [ "$status" -eq 0 ]
    run /src/bin/access.sh search --user alice --service openvpn --format json
    echo "$output"
    [[ $output == *'"client_hostname": "alice-laptop"'* ]]
    [[ $output == *"\"origin_ip\": \"$SVS_PUBLIC_ADDRESS\""* ]]
    run /src/bin/access.sh search --user alice --service stunnel --format json
    echo "$output"
    [[ $output == *"\"src_ip\": \"$SVS_PUBLIC_ADDRESS\""* ]]
}

@test "revocation: hooks reload stunnel CRL and disconnect the client; reconnection refused" {
    before=$(cat /run/stunnel-svs/stunnel.pid)
    run lib id_revoke_client alice keyCompromise
    echo "$output"
    [ "$status" -eq 0 ]
    [[ $output == *"[OK]   stunnel reloaded with the new CRL"* ]]
    [[ $output == *"[OK]   active OpenVPN session(s) of alice closed"* ]]
    [ "$(cat /run/stunnel-svs/stunnel.pid)" = "$before" ]   # reloaded (HUP), not restarted
    cmp /etc/stunnel/svs/crl.pem /var/lib/stunnel-vpn-ssh/pki/crl-bundle.pem
    cmp /etc/openvpn/server/crl.pem /var/lib/stunnel-vpn-ssh/pki/crl-bundle.pem
    wait_for 10 mgmt_lacks alice
    # the client received HALT and stopped
    wait_for 15 client_gone || { tail -20 "$W/alice-client.log"; false; }
    # a new attempt with the same profile is refused by stunnel (CRL) and never reaches OpenVPN
    openvpn --config "$W/export/alice.ovpn" --dev tun1 --disable-dco --ifconfig-noexec --route-noexec \
        --daemon svs-test-client --log "$W/alice-retry.log" --writepid "$W/ovpn-retry.pid" 3>&-
    # stunnel 5.74 logs "CERT: Pre-verification error: certificate revoked" (older: "Verification error")
    wait_for 40 grep -qE 'stunnel: LOG.\[[0-9]+\]: CERT: (Pre-v|V)erification error: certificate revoked' /var/log/syslog \
        || { tail -25 "$W/alice-retry.log"; tail -15 /var/log/syslog; false; }
    sleep 5
    mgmt_lacks alice
    refute_grep 'Initialization Sequence Completed' "$W/alice-retry.log"
    # direct TLS attempt with the revoked certificate
    p=/var/lib/stunnel-vpn-ssh/pki/issued/alice
    run bash -c "echo | timeout 5 openssl s_client -connect $SVS_PUBLIC_ADDRESS:443 -cert $p/cert.pem -key $p/key.pem -CAfile /etc/stunnel/svs/ca-chain.pem -quiet 2>&1"
    [[ $output == *"certificate revoked"* ]]
    # another client is unaffected
    p=/var/lib/stunnel-vpn-ssh/pki/issued/bob
    run bash -c "echo | timeout 5 openssl s_client -connect $SVS_PUBLIC_ADDRESS:443 -cert $p/cert.pem -key $p/key.pem -CAfile /etc/stunnel/svs/ca-chain.pem -brief 2>&1"
    [[ $output == *"CONNECTION ESTABLISHED"* ]]
    [[ $output != *"certificate revoked"* ]]
}

@test "access trail: disconnect and revoked TLS attempts recorded" {
    run /src/bin/access.sh collect
    [ "$status" -eq 0 ]
    run /src/bin/access.sh search --user alice --service openvpn --format json
    echo "$output"
    [[ $output == *'"end_ts": '[0-9]* ]]
    run /src/bin/access.sh search --service stunnel --format json
    echo "$output"
    # refused TLS attempts are recorded as failed stunnel sessions from the client address,
    # with the specific reason (stunnel 5.74 "Pre-verification error") and the refused CN
    [[ $output == *'"status": "failed"'* ]]
    [[ $output == *'"reason": "certificate revoked"'* ]]
    [[ $output == *'"identity": "alice"'* ]]
}

@test "export refused for the revoked client" {
    run lib openvpn_export_client alice "$W/export/alice2.ovpn"
    [ "$status" -ne 0 ]
    [ ! -e "$W/export/alice2.ovpn" ]
}

@test "uninstall stops the daemons and removes the managed files (backups kept)" {
    kill "$(cat "$W/ovpn-client.pid")" "$(cat "$W/ovpn-retry.pid")" 2>/dev/null || true
    run drive stunnel uninstall
    echo "$output"
    [ "$status" -eq 0 ]
    run drive openvpn uninstall
    echo "$output"
    [ "$status" -eq 0 ]
    [ ! -e /etc/stunnel/svs/stunnel.conf ]
    [ ! -e /etc/openvpn/server/svs.conf ]
    [ ! -e /etc/openvpn/server/server.key ]
    [ ! -e /etc/init.d/stunnel-svs ]
    run ss -ltnH 'sport = :443'
    [ -z "$output" ]
    run ss -ltnH 'sport = :1194'
    [ -z "$output" ]
    [ -f /var/lib/stunnel-vpn-ssh/pki/issued/svs-stunnel-server/cert.pem ]
    ls /var/backups/stunnel-vpn-ssh/*/files/etc/openvpn/server/svs.conf
}
