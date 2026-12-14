#!/usr/bin/env bash
# bin/audit.sh — security audit of the deployment (read-only).
#
# Usage: audit.sh [--quick | --full] [--target ADDR] [--openscap]
#   --quick      local checks: permissions, effective SSH/TLS settings, listeners, firewall, PKI
#   --full       quick + ssh-audit, TLS protocol scan, nmap, lynis (when installed)
#   --target     address scanned by the network checks (default: PUBLIC_ADDRESS, else 127.0.0.1)
#   --openscap   also run an OpenSCAP evaluation when oscap and SCAP Security Guide content exist
# Writes logs/audit-report-<date>.txt. Exit: 0 no failure, 1 warnings, 2 failures.
SVS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=src/core/bootstrap.sh
source "$SVS_ROOT/src/core/bootstrap.sh"
log_context audit

usage() { sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; }
level=quick target="" oscap=0
while (($#)); do
    case "$1" in
        --quick) level=quick ;;
        --full) level=full ;;
        --target) target="${2:-}"; shift ;;
        --openscap) oscap=1 ;;
        -h|--help) usage; exit 0 ;;
        *) log_error "unknown argument" "arg=$1"; exit "$SVS_E_USAGE" ;;
    esac
    shift
done
export SVS_DRY_RUN=0
os_detect
target=${target:-$(cfg_get PUBLIC_ADDRESS "")}; target=${target:-127.0.0.1}
val_ip "$target" || val_hostname "$target" || { log_error "invalid --target"; exit "$SVS_E_USAGE"; }
have() { command -v "$1" >/dev/null 2>&1; }

audit_files() {
    local f m
    pc_begin "files and secrets"
    for f in "$SVS_STATE" "$SVS_STATE/pki" "$SVS_STATE/ssh-ca" "$SVS_STATE/wireguard" "$SVS_BACKUP_DIR" "$SVS_LOG_DIR"; do
        [[ -d $f ]] || continue
        m=$(stat -c %a "$f")
        if [[ $m == 700 ]]; then pc_ok "$f 0700"; else pc_fail "$f is $m" "private material readable by other users" "chmod 700 $f"; fi
    done
    while IFS= read -r -d '' f; do
        m=$(stat -c %a "$f")
        [[ $m == 600 || $m == 400 ]] || pc_fail "private key $f has mode $m" "" "chmod 600 $f"
    done < <(find "$SVS_STATE" /etc/stunnel /etc/openvpn /etc/wireguard \( -name '*.key' -o -name 'key.pem' -o -name '*_ca' -o -name '*.psk' -o -name 'wg*.conf' \) -type f -print0 2>/dev/null)
    pc_ok "private key permission scan done"
    if git -C "$SVS_ROOT" ls-files 2>/dev/null | grep -qE '\.(key|p12|pfx|age|mmdb)$|(^|/)key\.pem$'; then
        pc_fail "private material tracked by Git" "" "git -C $SVS_ROOT ls-files"
    else pc_ok "no private material tracked in the repository"; fi
    if grep -qE 'BEGIN [A-Z ]*PRIVATE KEY' "$SVS_LOG_DIR"/*.log "$SVS_LOG_DIR"/*.txt 2>/dev/null; then
        pc_fail "private key material found in logs" "" "grep -l 'PRIVATE KEY' $SVS_LOG_DIR/*"
    else pc_ok "no private key material in logs"; fi
    pc_end || true
}

audit_ssh() {
    local t v
    pc_begin "OpenSSH effective configuration"
    if ! have sshd; then pc_info "OpenSSH server not installed"; pc_end; return 0; fi
    t=$(tmp_make)
    if ! sshd -T > "$t" 2>/dev/null; then pc_fail "sshd -T failed (invalid configuration?)" "" "sshd -t"; pc_end; return 0; fi
    chk() {  # chk KEY EXPECTED_REGEX LABEL [warn]
        v=$(awk -v k="$1" '$1==k {$1=""; sub(/^ /, ""); print; exit}' "$t")
        if [[ $v =~ $2 ]]; then pc_ok "$3 ($1 $v)"
        elif [[ ${4:-} == warn ]]; then pc_warn "$3: $1 is '${v:-unset}'" "" "sshd -T | grep -i ^$1"
        else pc_fail "$3: $1 is '${v:-unset}'" "" "sshd -T | grep -i ^$1"; fi
    }
    chk passwordauthentication '^no$' "password authentication disabled"
    chk kbdinteractiveauthentication '^no$' "keyboard-interactive disabled"
    chk permitrootlogin '^(no|prohibit-password|without-password)$' "root login restricted"
    chk permitemptypasswords '^no$' "empty passwords refused"
    chk x11forwarding '^no$' "X11 forwarding disabled" warn
    chk allowtcpforwarding '^no$' "TCP forwarding disabled" warn
    chk allowagentforwarding '^no$' "agent forwarding disabled" warn
    chk loglevel '^(VERBOSE|DEBUG)' "access trail can read certificate key IDs" warn
    chk trustedusercakeys '^/' "SSH CA trusted" warn
    chk revokedkeys '^/' "KRL configured" warn
    chk maxauthtries '^[1-4]$' "MaxAuthTries <= 4" warn
    if grep -qE '^listenaddress (0\.0\.0\.0|\[::\]|::):' "$t"; then
        pc_warn "sshd listens on all addresses" "SSH reachable outside the VPN unless the firewall blocks it" "sshd -T | grep listenaddress"
    else pc_ok "sshd bound to specific addresses ($(grep '^listenaddress' "$t" | awk '{print $2}' | paste -sd' ' -))"; fi
    if grep -qiE '^ciphers .*(cbc|arcfour)|^macs .*(md5|sha1[^-])|^kexalgorithms .*(diffie-hellman-group1|group14-sha1)' "$t"; then
        pc_fail "weak SSH algorithms enabled" "" "sshd -T | grep -E '^(ciphers|macs|kexalgorithms)'"
    else pc_ok "no weak SSH algorithm enabled"; fi
    if [[ $level == full ]] && have ssh-audit; then
        local addr port rc=0
        addr=$(grep -m1 '^listenaddress' "$t" | awk '{print $2}')
        port=${addr##*:}; addr=${addr%:*}; addr=${addr#[}; addr=${addr%]}
        [[ $addr == 0.0.0.0 || $addr == :: ]] && addr=127.0.0.1
        ssh-audit -n -l warn "$addr" -p "$port" > "$t.sa" 2>&1 || rc=$?
        case $rc in
            0) pc_ok "ssh-audit: no warning ($addr:$port)" ;;
            1|2) pc_warn "ssh-audit reported warnings ($addr:$port)" "see report" "ssh-audit $addr -p $port" ;;
            3) pc_fail "ssh-audit reported failures ($addr:$port)" "" "ssh-audit $addr -p $port" ;;
            *) pc_warn "ssh-audit could not connect to $addr:$port" "" "" ;;
        esac
        sed 's/^/       /' "$t.sa" | head -n 40 >> "$SVS_LOG_DIR/audit-ssh-audit.txt"
    fi
    pc_end || true
}

audit_tls() {
    local port host p out
    pc_begin "TLS entry point (stunnel)"
    port=$(cfg_get STUNNEL_ACCEPT_PORT 443)
    host=$target
    if ! net_tcp_connect "$host" "$port" 3; then pc_info "nothing listening on $host:$port (stunnel not deployed or filtered)"; pc_end; return 0; fi
    for p in tls1 tls1_1; do
        if timeout 8 openssl s_client -connect "$host:$port" "-$p" -servername "$host" </dev/null >/dev/null 2>&1; then
            pc_fail "legacy protocol accepted: $p" "" "openssl s_client -connect $host:$port -$p"
        else pc_ok "legacy protocol refused: $p"; fi
    done
    out=$(timeout 8 openssl s_client -connect "$host:$port" -tls1_3 -servername "$host" </dev/null 2>&1 || true)
    if grep -qE 'Protocol *: TLSv1.3|TLSv1.3' <<< "$out"; then pc_ok "TLS 1.3 offered"; else pc_warn "TLS 1.3 not negotiated" "" "openssl s_client -tls1_3"; fi
    out=$(printf 'x\n' | timeout 8 openssl s_client -connect "$host:$port" -tls1_2 -servername "$host" 2>&1 || true)
    if grep -qiE 'alert (handshake failure|certificate required)|peer did not return a certificate|tlsv13 alert certificate required|ssl handshake failure' <<< "$out"; then
        pc_ok "client certificate required (mutual TLS enforced)"
    else pc_fail "connection accepted without a client certificate" "verify/requireCert not enforced" "openssl s_client -connect $host:$port"; fi
    pc_end || true
}

audit_network() {
    local t
    pc_begin "listeners and exposure"
    t=$(tmp_make)
    ss -H -lntup 2>/dev/null > "$t" || true
    pc_info "listening sockets: $(wc -l < "$t")"
    while read -r proto _ _ local _ proc; do
        case "$local" in
            127.*|\[::1\]*|10.98.*|10.99.*|\[fd9[89]:*) continue ;;
        esac
        pc_info "public listener: $proto $local ${proc:-}"
    done < "$t"
    if [[ $level == full ]] && have nmap; then
        nmap -Pn -sT --top-ports 200 -oG - "$target" 2>/dev/null | grep -oE '[0-9]+/open/[a-z]+//[^/]*' > "$t.nmap" || true
        pc_info "nmap $target (TCP top 200, from this host — the local firewall view may differ from the Internet view):"
        while read -r l; do pc_info "  open: $l"; done < "$t.nmap"
        if grep -qE "^$(cfg_get SSH_PORT 22)/open" "$t.nmap" && [[ $target != 127.0.0.1 ]]; then
            pc_warn "SSH port open on $target" "check that the firewall restricts it to VPN/management networks" "nft list table inet svs"
        else pc_ok "SSH not exposed on $target (from local view)"; fi
    fi
    case "$(fw_detect)" in
        nftables|iptables-nft)
            if nft list table inet svs >/dev/null 2>&1 || iptables -S SVS-INPUT >/dev/null 2>&1; then pc_ok "framework firewall rules present"
            else pc_warn "framework firewall rules not found" "firewall module not installed" "configure.sh --module firewall"; fi ;;
        iptables-legacy)
            if iptables -S SVS-INPUT >/dev/null 2>&1; then pc_ok "framework firewall rules present"; else pc_warn "framework firewall rules not found" "" ""; fi ;;
        firewalld|ufw) pc_info "firewall manager $(fw_detect): see healthcheck.sh --module firewall" ;;
        none) pc_fail "no firewall manager detected" "" "configure.sh --module firewall" ;;
    esac
    pc_end || true
}

audit_pki() {
    pc_begin "PKI"
    if [[ -f $SVS_STATE/pki/issuing/crl.pem ]]; then
        # shellcheck source=modules/certificates/module.sh
        source "$SVS_ROOT/modules/certificates/module.sh"
        local d; d=$(pki_crl_days_left)
        if (( d < 0 )); then pc_fail "issuing CRL expired" "" "configure.sh --refresh-crl"
        elif (( d < 7 )); then pc_warn "issuing CRL expires in $d day(s)" "" "configure.sh --refresh-crl"
        else pc_ok "CRL valid for $d days"; fi
        if [[ -f $SVS_STATE/pki/root/private/ca.key ]]; then pc_warn "root CA private key is online" "recommended: keep it offline" "pki_root_offline"
        else pc_ok "root CA key offline"; fi
        pc_info "valid certificates: $(awk -F'\t' '$1=="V"' "$SVS_STATE/pki/issuing/index.txt" | wc -l), revoked: $(awk -F'\t' '$1=="R"' "$SVS_STATE/pki/issuing/index.txt" | wc -l)"
    else pc_info "PKI not initialized"; fi
    pc_end || true
}

audit_host() {
    local mac
    pc_begin "host hardening"
    mac=$(os_mac_status | paste -sd' ' -)
    case "$mac" in
        *enforcing*|*apparmor:enabled*) pc_ok "mandatory access control active ($mac)" ;;
        *) pc_warn "no enforcing MAC ($mac)" "SELinux/AppArmor disabled or permissive" "getenforce / aa-status" ;;
    esac
    if [[ $(sysctl -n net.ipv4.conf.all.accept_redirects 2>/dev/null) == 0 ]]; then pc_ok "ICMP redirects ignored"
    else pc_warn "ICMP redirects accepted" "" "sysctl net.ipv4.conf.all.accept_redirects"; fi
    if [[ $(sysctl -n net.ipv4.tcp_syncookies 2>/dev/null) == 1 ]]; then pc_ok "TCP SYN cookies on"
    else pc_warn "TCP SYN cookies off" "" "sysctl net.ipv4.tcp_syncookies"; fi
    if [[ $level == full ]] && have lynis; then
        local t idx
        t=$(tmp_make)
        lynis audit system --quick --no-colors --no-log --report-file "$t" >/dev/null 2>&1 || true
        idx=$(awk -F= '/^hardening_index=/ {print $2}' "$t")
        if [[ -n $idx ]]; then
            if (( idx >= 75 )); then pc_ok "lynis hardening index $idx"; else pc_warn "lynis hardening index $idx (< 75)" "" "lynis audit system"; fi
            grep -E '^warning\[\]=' "$t" | head -n 10 | sed 's/^warning\[\]=/lynis warning: /' | while read -r l; do pc_info "$l"; done
        else pc_warn "lynis produced no report" "" "lynis audit system"; fi
    fi
    if ((oscap)); then
        local ds f
        ds=""
        for f in /usr/share/xml/scap/ssg/content/ssg-*-ds.xml; do
            [[ -f $f && ${f,,} == *"${OS_ID,,}"* ]] && { ds=$f; break; }
        done
        if have oscap && [[ -n $ds ]]; then
            if oscap xccdf eval --profile "$(cfg_get OPENSCAP_PROFILE xccdf_org.ssgproject.content_profile_standard)" \
                --report "$SVS_LOG_DIR/openscap-$(date +%Y%m%d-%H%M%S).html" "$ds" >/dev/null 2>&1; then
                pc_ok "OpenSCAP evaluation passed"
            else pc_warn "OpenSCAP reported failing rules" "" "see $SVS_LOG_DIR/openscap-*.html"; fi
        else pc_warn "OpenSCAP not available (oscap or SCAP Security Guide content missing)" "" "install openscap-scanner + ssg"; fi
    fi
    pc_end || true
}

audit_access() {
    pc_begin "access trail"
    if [[ -f $SVS_STATE/access/access.db ]]; then
        local n
        n=$(python3 -I "$SVS_ROOT/modules/accesstrail/svs-access" --db "$SVS_STATE/access/access.db" alerts --since 7d --format jsonl 2>/dev/null | wc -l)
        if (( n > 0 )); then pc_warn "$n access alert(s) in the last 7 days" "" "access.sh alerts --since 7d"
        else pc_ok "no access alert in the last 7 days"; fi
    else pc_info "access trail not installed"; fi
    pc_end || true
}

echo "=== Security audit ($level) — $(hostname) — $OS_PRETTY_NAME — target $target"
audit_files; audit_ssh; audit_tls; audit_network; audit_pki; audit_host; audit_access
report=$(report_write "Security audit report ($level)")
mv -f "$report" "${report/installation-report/audit-report}" 2>/dev/null && report=${report/installation-report/audit-report}
echo "Summary: $_PC_ALL_OKS OK, $_PC_ALL_WARNS WARN, $_PC_ALL_FAILS FAIL — report: $report"
((_PC_ALL_FAILS > 0)) && exit 2
((_PC_ALL_WARNS > 0)) && exit 1
exit 0
