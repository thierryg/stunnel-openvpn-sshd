#!/usr/bin/env bats
# Architecture D end to end (native OpenVPN over UDP, no stunnel), as root in a disposable
# container. Run with:
#   tests/run-in-container.sh --root --privileged-net -- bats tests/integration/test_arch_d_openvpn_udp.bats
# Same single-namespace technique as test_arch_a_stunnel_openvpn.bats (packet socket on the
# client tun device). Run each architecture test in its own container.

setup_file() {
    [ "$(id -u)" -eq 0 ] || skip "requires root (container)"
    [ -f /.dockerenv ] || skip "refusing to modify a non-container host"
    [ -c /dev/net/tun ] || skip "requires /dev/net/tun (tests/run-in-container.sh --privileged-net)"
    export SVS_ROOT=/src SVS_INIT=sysvinit SVS_ASSUME_YES=1 SVS_QUIET=1
    export SVS_STATE=/var/lib/stunnel-vpn-ssh SVS_ETC=/etc/stunnel-vpn-ssh SVS_LOG_DIR=/src/logs
    export SVS_ACCESS_SOURCES=files SVS_ACCESS_LOG_FILES=/var/log/syslog SVS_OPENVPN_IPV6=no
    export SVS_STUNNEL_ENABLED=no SVS_OPENVPN_PROTO=udp SVS_OPENVPN_PORT=1194
    SVS_PUBLIC_ADDRESS=$(ip -4 -o addr show dev eth0 | awk '{print $4}' | cut -d/ -f1 | head -n1)
    export SVS_PUBLIC_ADDRESS
    export W="$BATS_FILE_TMPDIR"
    mkdir -p /etc/cron.d /etc/logrotate.d
    write_helpers
    python3 -I "$W/syslogd.py" /var/log/syslog 3>&- &
    echo $! > "$W/syslogd.pid"
    for _ in $(seq 50); do [ -S /dev/log ] && break; sleep 0.1; done
}

teardown_file() {
    [ -n "${W:-}" ] || return 0
    for p in "$W"/*.pid; do [ -f "$p" ] && kill "$(cat "$p")" 2>/dev/null; done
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
client_up() { grep -q 'Initialization Sequence Completed' "$W/carol-client.log"; }
mgmt_has() { lib _ov_mgmt_cmd status 2 | grep -q "^CLIENT_LIST,$1,"; }
mgmt_lacks() { ! mgmt_has "$1"; }
client_gone() { ! kill -0 "$(cat "$W/ovpn-client.pid")" 2>/dev/null; }
refute_grep() { if grep -q "$@"; then echo "unexpected match: $*" >&2; return 1; fi; }

@test "PKI, access trail and native UDP OpenVPN installed; post-checks pass" {
    run lib pki_init
    [ "$status" -eq 0 ]
    run drive accesstrail install
    [ "$status" -eq 0 ]
    run drive openvpn install
    echo "$output"
    [ "$status" -eq 0 ]
    [[ $output == *"[OK]   listening on udp 0.0.0.0:1194"* ]]
    [[ $output == *"[OK]   management interface answers"* ]]
    grep -qx 'proto udp' /etc/openvpn/server/svs.conf
    grep -qx 'local 0.0.0.0' /etc/openvpn/server/svs.conf
    [ ! -e /etc/stunnel/svs/stunnel.conf ]
}

@test "stunnel module refuses to run in this configuration (VPN over UDP)" {
    run env SVS_STUNNEL_ENABLED=yes bash -c 'source /src/src/core/bootstrap.sh; source /src/modules/stunnel/module.sh; stunnel_validate_config'
    [ "$status" -ne 0 ]
    [[ $output == *"UDP behind a TCP stunnel listener is forbidden"* ]]
}

@test "client connects with the exported native profile and ICMP crosses the tunnel" {
    lib id_create_client carol >/dev/null
    run lib openvpn_export_client carol "$W/carol.ovpn" carol-pc
    [ "$status" -eq 0 ]
    grep -qx 'proto udp' "$W/carol.ovpn"
    grep -qx "remote $SVS_PUBLIC_ADDRESS 1194" "$W/carol.ovpn"
    openvpn --config "$W/carol.ovpn" --dev tun1 --disable-dco --ifconfig-noexec --route-noexec \
        --daemon svs-test-client --log "$W/carol-client.log" --writepid "$W/ovpn-client.pid" 3>&-
    wait_for 30 client_up || { cat "$W/carol-client.log"; false; }
    vip=$(grep -oE 'ifconfig 10\.99\.0\.[0-9]+' "$W/carol-client.log" | tail -n1 | awk '{print $2}')
    [ -n "$vip" ]
    echo "$vip" > "$W/carol.vip"
    ip link set tun1 up
    run python3 -I "$W/icmp.py" tun1 "$vip" 10.99.0.1
    echo "$output"
    [ "$status" -eq 0 ]
    mgmt_has carol
    lib _ov_mgmt_cmd status 2 | grep "^CLIENT_LIST,carol," | grep -q ",$SVS_PUBLIC_ADDRESS:"
}

@test "access trail records the native session with the client address" {
    run /src/bin/access.sh collect
    [ "$status" -eq 0 ]
    run /src/bin/access.sh search --user carol --service openvpn --format json
    echo "$output"
    [[ $output == *'"client_hostname": "carol-pc"'* ]]
    [[ $output == *"\"src_ip\": \"$SVS_PUBLIC_ADDRESS\""* ]]
}

@test "revocation disconnects the client and OpenVPN crl-verify refuses the reconnection" {
    run lib id_revoke_client carol keyCompromise
    echo "$output"
    [ "$status" -eq 0 ]
    [[ $output == *"[OK]   active OpenVPN session(s) of carol closed"* ]]
    [[ $output != *"[FAIL]"* ]]
    cmp /etc/openvpn/server/crl.pem /var/lib/stunnel-vpn-ssh/pki/crl-bundle.pem
    wait_for 10 mgmt_lacks carol
    wait_for 15 client_gone || { tail -20 "$W/carol-client.log"; false; }
    # a new attempt with the same profile is refused by OpenVPN crl-verify
    openvpn --config "$W/carol.ovpn" --dev tun1 --disable-dco --ifconfig-noexec --route-noexec \
        --daemon svs-test-client --log "$W/carol-retry.log" --writepid "$W/ovpn-retry.pid" 3>&-
    wait_for 40 grep -qE 'openvpn-svs.*VERIFY ERROR.*(certificate revoked|error=23)' /var/log/syslog \
        || { tail -25 "$W/carol-retry.log"; tail -15 /var/log/syslog; false; }
    sleep 3
    mgmt_lacks carol
    refute_grep 'Initialization Sequence Completed' "$W/carol-retry.log"
}

@test "uninstall removes the configuration" {
    kill "$(cat "$W/ovpn-client.pid")" "$(cat "$W/ovpn-retry.pid")" 2>/dev/null || true
    run drive openvpn uninstall
    [ "$status" -eq 0 ]
    [ ! -e /etc/openvpn/server/svs.conf ]
    run ss -lunH 'sport = :1194'
    [ -z "$output" ]
}
