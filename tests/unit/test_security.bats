#!/usr/bin/env bats
# Unit tests: security module rendering (nothing is applied to the host).
load helpers
setup() {
    svs_setup
    T=$BATS_TEST_TMPDIR
    source "$SVS_ROOT/modules/security/module.sh"
}

@test "security: sysctl drop-in hardening values; ip_forward absent by default and never forced to 0" {
    SVS_SECURITY_RP_FILTER=1 security_render_sysctl "$T/s"
    for kv in 'net.ipv4.conf.all.rp_filter = 1' 'net.ipv4.conf.all.accept_redirects = 0' \
              'net.ipv4.conf.all.send_redirects = 0' 'net.ipv6.conf.all.accept_redirects = 0' \
              'net.ipv4.tcp_syncookies = 1' 'kernel.kptr_restrict = 2' 'kernel.dmesg_restrict = 1' \
              'net.ipv4.conf.all.accept_source_route = 0'; do
        grep -qxF "$kv" "$T/s"
    done
    refute grep -q ip_forward "$T/s"
    SVS_SECURITY_IP_FORWARD=yes security_render_sysctl "$T/f"
    grep -qx 'net.ipv4.ip_forward = 1' "$T/f"
    SVS_SECURITY_RP_FILTER=2 security_render_sysctl "$T/l"
    grep -qx 'net.ipv4.conf.all.rp_filter = 2' "$T/l"
}

@test "security: invalid options refused" {
    SVS_SECURITY_RP_FILTER=0 run security_render_sysctl "$T/x"; [ "$status" -ne 0 ]
    SVS_SECURITY_IP_FORWARD=maybe run security_render_sysctl "$T/x"; [ "$status" -ne 0 ]
    SVS_SECURITY_FAIL2BAN_BANTIME='1h; rm' run security_render_jail "$T/j"; [ "$status" -ne 0 ]
    SVS_SECURITY_FAIL2BAN_IGNOREIP='10.0.0.0/8,evil' run security_render_jail "$T/j"; [ "$status" -ne 0 ]
}

@test "security: fail2ban jail for sshd on the configured port" {
    SVS_SSH_PORT=2222 SVS_SECURITY_FAIL2BAN_IGNOREIP=10.99.0.0/24 SVS_INIT=openrc security_render_jail "$T/j"
    grep -qx '\[sshd\]' "$T/j"
    grep -qx 'enabled  = true' "$T/j"
    grep -qx 'port     = 2222' "$T/j"
    grep -qx 'backend  = auto' "$T/j"
    grep -qx 'ignoreip = 127.0.0.1/8 ::1 10.99.0.0/24' "$T/j"
    SVS_INIT=systemd security_render_jail "$T/j2"
    grep -qx 'backend  = systemd' "$T/j2"
    SVS_FW_DETECTED=nftables security_render_jail "$T/j3"
    grep -qx 'banaction = nftables-multiport' "$T/j3"
    # the rendered jail parses (fail2ban test mode on a private copy of the configuration)
    if command -v fail2ban-client >/dev/null; then
        cp -r /etc/fail2ban "$T/f2b"; cp "$T/j" "$T/f2b/jail.d/svs-sshd.local"
        fail2ban-client -c "$T/f2b" -t >/dev/null 2>&1 || fail2ban-client -c "$T/f2b" -t
    fi
}

@test "security: audit rules watch only existing framework paths, never immutable" {
    mkdir -p "$SVS_ETC" "$SVS_STATE"
    _sec_audit_rules "$T/r"
    grep -qx -- "-w $SVS_ETC -p wa -k svs-config" "$T/r"
    grep -qx -- "-w $SVS_STATE -p wa -k svs-state" "$T/r"
    refute grep -q -- '^-e 2' "$T/r"
    while read -r _ p _; do [[ -e $p ]]; done < <(grep '^-w' "$T/r")
}

@test "security: live value read-back reports mismatches" {
    v=$(sysctl -n kernel.pid_max)
    echo "kernel.pid_max = $v" > "$T/ok.conf"
    [ -z "$(_sec_live_mismatches "$T/ok.conf")" ]
    echo "kernel.pid_max = $((v - 1))" > "$T/bad.conf"
    [[ $(_sec_live_mismatches "$T/bad.conf") == "kernel.pid_max=$v (expected $((v - 1)))" ]]
    echo "net.nonexistent.key = 1" > "$T/na.conf"
    [[ $(_sec_live_mismatches "$T/na.conf") == *unavailable* ]]
}
