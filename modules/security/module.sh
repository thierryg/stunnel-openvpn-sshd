#!/usr/bin/env bash
# modules/security/module.sh — host hardening: sysctl drop-in, optional fail2ban jail for sshd,
# optional auditd watches on the framework's files. SELinux/AppArmor are never disabled or
# relaxed; their state is recorded before and verified after every change.
#
# Files: /etc/sysctl.d/90-svs.conf, /etc/fail2ban/jail.d/svs-sshd.local,
#        /etc/audit/rules.d/90-svs.rules. The values that were live before the sysctl drop-in
#        are saved in $SVS_STATE/security/sysctl.before and restored by uninstall.

SEC_SYSCTL_DIR="${SVS_SYSCTL_DIR:-/etc/sysctl.d}"
SEC_SYSCTL_FILE="$SEC_SYSCTL_DIR/90-svs.conf"
SEC_F2B_JAIL="${SVS_F2B_JAIL_DIR:-/etc/fail2ban/jail.d}/svs-sshd.local"
SEC_AUDIT_RULES="${SVS_AUDIT_RULES_DIR:-/etc/audit/rules.d}/90-svs.rules"

security_describe() {
    cat <<'TXT'
security — host hardening
  sysctl drop-in (rp_filter, no redirects / source routing, syncookies, kptr/dmesg restrict,
  ip_forward only when VPN routing needs it); optional fail2ban sshd jail; optional auditd
  watches on the framework's configuration; SELinux/AppArmor never disabled
TXT
}

_sec_rp_filter() {
    local v rules
    v=$(cfg_get SECURITY_RP_FILTER auto)
    case "$v" in
        1|2) printf '%s' "$v" ;;
        auto)
            rules=$(ip rule show 2>/dev/null | grep -cvE '^(0|32766|32767):' || true)
            if (( $(ip route show default 2>/dev/null | wc -l) > 1 || rules > 0 )); then printf 2; else printf 1; fi ;;
        *) log_error "invalid SECURITY_RP_FILTER" "value=$v"; return 1 ;;
    esac
}

# security_render_sysctl OUT
# shellcheck disable=SC2034 # template variables are consumed by tpl_render (indirection)
security_render_sysctl() {
    local RP_FILTER IP_FORWARD
    RP_FILTER=$(_sec_rp_filter) || return 1
    val_choice "$(cfg_get SECURITY_IP_FORWARD no)" yes no || { log_error "SECURITY_IP_FORWARD must be yes|no"; return 1; }
    IP_FORWARD=$(cfg_get SECURITY_IP_FORWARD no)
    tpl_render "$SVS_ROOT/templates/security/90-svs.sysctl.tpl" "$1" RP_FILTER IP_FORWARD
}

_sec_sysctl_keys() { awk -F' *= *' '/^[a-z]/ {print $1}' "$1"; }

# _sec_overrides FILE — sysctl files loaded after FILE that set one of its keys differently
_sec_overrides() {
    local file="$1" f key want got base
    base=$(basename "$file")
    while IFS=' = ' read -r key want; do
        for f in /etc/sysctl.d/*.conf /run/sysctl.d/*.conf /usr/lib/sysctl.d/*.conf /etc/sysctl.conf; do
            [[ -f $f && $f != "$file" ]] || continue
            [[ $f == /etc/sysctl.conf || $(basename "$f") > "$base" ]] || continue
            [[ $f != /etc/sysctl.conf && -f /etc/sysctl.d/$(basename "$f") && $f != /etc/sysctl.d/* ]] && continue
            got=$(awk -F' *= *' -v k="$key" '$1 == k {v = $2} END {print v}' "$f")
            [[ -n $got && $got != "$want" ]] && printf '%s=%s in %s\n' "$key" "$got" "$f"
        done
    done < <(awk -F' *= *' '/^[a-z]/ {print $1 " = " $2}' "$file")
    return 0
}

# _sec_live_mismatches FILE — keys whose running value differs from FILE
_sec_live_mismatches() {
    local key want got
    while IFS=' = ' read -r key want; do
        got=$(sysctl -n "$key" 2>/dev/null) || { printf '%s (unavailable)\n' "$key"; continue; }
        [[ $got == "$want" ]] || printf '%s=%s (expected %s)\n' "$key" "$got" "$want"
    done < <(awk -F' *= *' '/^[a-z]/ {print $1 " = " $2}' "$1")
    return 0
}

security_preflight() {
    local rc=0
    pc_begin "security preflight"
    if command -v sysctl >/dev/null 2>&1; then pc_ok "sysctl available"; else pc_fail "sysctl missing" "" "install procps"; rc=1; fi
    pc_info "mandatory access control: $(os_mac_status | paste -sd' ' -) (never modified)"
    if [[ $(cfg_get SECURITY_FAIL2BAN no) == yes ]]; then
        if command -v fail2ban-client >/dev/null 2>&1; then pc_ok "fail2ban installed"
        else pc_fail "SECURITY_FAIL2BAN=yes but fail2ban is not installed" "" "install fail2ban"; rc=1; fi
    fi
    if [[ $(cfg_get SECURITY_AUDITD no) == yes ]]; then
        if command -v auditctl >/dev/null 2>&1; then pc_ok "auditd tools installed"
        else pc_fail "SECURITY_AUDITD=yes but auditd is not installed" "" "install auditd/audit"; rc=1; fi
        if command -v auditctl >/dev/null 2>&1 && auditctl -s 2>/dev/null | grep -q '^enabled 2'; then
            pc_warn "audit rules are immutable (enabled 2): new rules load at next boot only" "" "auditctl -s"
        fi
    fi
    if [[ $(cfg_get SECURITY_IP_FORWARD no) == no && $(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null) == 1 ]]; then
        pc_info "ip_forward is already 1 on this host: left untouched (the framework never disables it)"
    fi
    pc_end || rc=1
    return "$rc"
}

security_plan() {
    local w
    w=$(tmp_make dir)
    echo "Plan — security"
    if [[ $(cfg_get SECURITY_SYSCTL yes) == yes ]]; then
        security_render_sysctl "$w/s" && { echo "  sysctl         -> $SEC_SYSCTL_FILE (rp_filter=$(_sec_rp_filter), ip_forward=$(cfg_get SECURITY_IP_FORWARD no))"; cfg_diff "$w/s" "$SEC_SYSCTL_FILE" | sed 's/^/  /'; }
    else echo "  sysctl         -> disabled (SECURITY_SYSCTL=no)"; fi
    echo "  fail2ban       -> $(cfg_get SECURITY_FAIL2BAN no) ($SEC_F2B_JAIL)"
    echo "  auditd         -> $(cfg_get SECURITY_AUDITD no) ($SEC_AUDIT_RULES)"
    echo "  SELinux/AppArmor: $(os_mac_status | paste -sd' ' -) — unchanged"
}

_sec_apply_sysctl() {
    local w bad st
    w=$(tmp_make dir)
    security_render_sysctl "$w/s" || return 1
    st="$SVS_STATE/security"; (umask 077; mkdir -p "$st")
    if [[ ! -f $st/sysctl.before && $SVS_DRY_RUN != 1 ]]; then
        # values in force before the framework touched them (restored by uninstall)
        while read -r k; do printf '%s = %s\n' "$k" "$(sysctl -n "$k" 2>/dev/null || echo '?')"; done < <(_sec_sysctl_keys "$w/s") > "$st/sysctl.before"
        chmod 0600 "$st/sysctl.before"
    fi
    cfg_install_file "$w/s" "$SEC_SYSCTL_FILE" 0644 root:root || return 1
    [[ $SVS_DRY_RUN == 1 ]] && return 0
    if ! sysctl -q -p "$SEC_SYSCTL_FILE" >"$w/err" 2>&1; then
        log_warn "some sysctl values could not be applied live" "detail=$(tr '\n' ' ' < "$w/err" | cut -c1-300)"
    fi
    bad=$(_sec_live_mismatches "$SEC_SYSCTL_FILE")
    [[ -z $bad ]] || log_warn "sysctl values not effective" "keys=$(paste -sd' ' - <<< "$bad")"
    return 0
}

_sec_f2b_backend() { [[ $(svc_detect_init) == systemd ]] && echo systemd || echo auto; }

# shellcheck disable=SC2034 # template variables are consumed by tpl_render (indirection)
security_render_jail() {  # security_render_jail OUT
    local out="$1" ign r
    local SSH_PORT F2B_BACKEND F2B_MAXRETRY F2B_FINDTIME F2B_BANTIME F2B_IGNOREIP HAS_BANACTION=no F2B_BANACTION="" F2B_BANACTION_ALL=""
    SSH_PORT=$(cfg_get SSH_PORT 22) F2B_BACKEND=$(_sec_f2b_backend)
    F2B_MAXRETRY=$(cfg_get SECURITY_FAIL2BAN_MAXRETRY 5) F2B_FINDTIME=$(cfg_get SECURITY_FAIL2BAN_FINDTIME 10m) F2B_BANTIME=$(cfg_get SECURITY_FAIL2BAN_BANTIME 1h)
    val_int "$F2B_MAXRETRY" || { log_error "invalid SECURITY_FAIL2BAN_MAXRETRY"; return 1; }
    for r in "$F2B_FINDTIME" "$F2B_BANTIME"; do [[ $r =~ ^[0-9]+[smhdw]?$ ]] || { log_error "invalid fail2ban duration" "value=$r"; return 1; }; done
    ign="127.0.0.1/8 ::1"
    if [[ -n $(cfg_get SECURITY_FAIL2BAN_IGNOREIP "") ]]; then
        IFS=, read -r -a il <<< "$(cfg_get SECURITY_FAIL2BAN_IGNOREIP)"
        for r in "${il[@]}"; do val_cidr "$r" || val_ip "$r" || { log_error "invalid SECURITY_FAIL2BAN_IGNOREIP entry" "value=$r"; return 1; }; ign+=" $r"; done
    fi
    F2B_IGNOREIP=$ign
    if declare -F fw_detect >/dev/null; then
        case "$(fw_detect)" in
            nftables|iptables-nft) HAS_BANACTION=yes F2B_BANACTION=nftables-multiport F2B_BANACTION_ALL=nftables-allports ;;
            firewalld) HAS_BANACTION=yes F2B_BANACTION=firewallcmd-rich-rules F2B_BANACTION_ALL=firewallcmd-allports ;;
            ufw) HAS_BANACTION=yes F2B_BANACTION=ufw F2B_BANACTION_ALL=ufw ;;
        esac
    fi
    val_port "$SSH_PORT" || { log_error "invalid SSH_PORT"; return 1; }
    tpl_render "$SVS_ROOT/templates/security/svs-sshd.jail.tpl" "$out" SSH_PORT F2B_BACKEND F2B_MAXRETRY F2B_FINDTIME \
        F2B_BANTIME F2B_IGNOREIP HAS_BANACTION F2B_BANACTION F2B_BANACTION_ALL
}

_sec_apply_fail2ban() {
    local w f
    w=$(tmp_make dir)
    security_render_jail "$w/jail" || return 1
    for f in "$(dirname "$SEC_F2B_JAIL")"/*.conf "$(dirname "$SEC_F2B_JAIL")"/*.local /etc/fail2ban/jail.local; do
        [[ -f $f && $f != "$SEC_F2B_JAIL" ]] && grep -q '^\[sshd\]' "$f" \
            && log_warn "another fail2ban file also configures [sshd]: settings are merged in load order" "file=$f"
    done
    mkdir -p "$(dirname "$SEC_F2B_JAIL")"
    cfg_install_file "$w/jail" "$SEC_F2B_JAIL" 0644 root:root || return 1
    [[ $SVS_DRY_RUN == 1 ]] && return 0
    if ! fail2ban-client -t >"$w/t" 2>&1; then
        log_error "fail2ban rejects the configuration: removing the jail" "detail=$(tail -n3 "$w/t" | tr '\n' ' ')"
        cfg_remove_file "$SEC_F2B_JAIL"; return 1
    fi
    if svc_is_active fail2ban; then svc_reload fail2ban || svc_restart fail2ban; else svc_enable fail2ban; svc_start fail2ban; fi
}

# _sec_audit_rules OUT — watches on the framework's files (only paths that exist)
_sec_audit_rules() {
    local p k out="$1"
    {
        echo "# Managed by stunnel-vpn-ssh (security module): watch the framework's files."
        echo "# Search: ausearch -k svs-config | svs-state | svs-sshd | svs-vpn | svs-tls | svs-sysctl"
        while read -r p k; do
            [[ -e $p ]] && printf -- '-w %s -p wa -k %s\n' "$p" "$k"
        done <<EOF
$SVS_ETC svs-config
$SVS_STATE svs-state
/etc/ssh/sshd_config svs-sshd
/etc/ssh/sshd_config.d svs-sshd
/etc/ssh/svs svs-sshd
/etc/wireguard svs-vpn
/etc/openvpn svs-vpn
/etc/stunnel svs-tls
$SEC_SYSCTL_FILE svs-sysctl
/etc/sudoers svs-priv
/etc/sudoers.d svs-priv
EOF
    } > "$out"
}

_sec_apply_auditd() {
    local w
    w=$(tmp_make dir)
    _sec_audit_rules "$w/r"
    mkdir -p "$(dirname "$SEC_AUDIT_RULES")"
    cfg_install_file "$w/r" "$SEC_AUDIT_RULES" 0640 root:root || return 1
    [[ $SVS_DRY_RUN == 1 ]] && return 0
    if command -v augenrules >/dev/null 2>&1; then augenrules --load >/dev/null 2>&1 || log_warn "augenrules --load failed (rules load at next boot)"
    else auditctl -R "$SEC_AUDIT_RULES" >/dev/null 2>&1 || log_warn "auditctl -R failed"; fi
}

security_install() {
    require_root
    security_preflight || return "$SVS_E_PRECHECK"
    local mac_before rc=0
    mac_before=$(os_mac_status)
    if [[ $(cfg_get SECURITY_SYSCTL yes) == yes ]]; then _sec_apply_sysctl || rc=1; fi
    if [[ $(cfg_get SECURITY_FAIL2BAN no) == yes ]]; then _sec_apply_fail2ban || rc=1; fi
    if [[ $(cfg_get SECURITY_AUDITD no) == yes ]]; then _sec_apply_auditd || rc=1; fi
    [[ $(os_mac_status) == "$mac_before" ]] || { log_error "MAC state changed during installation: investigate"; rc=1; }
    ((rc == 0)) || return "$SVS_E_APPLY"
    security_postcheck
}
security_configure() { security_install "$@"; }

security_postcheck() {
    local rc=0 bad over n
    pc_begin "security"
    [[ $SVS_DRY_RUN == 1 ]] && { pc_info "dry-run"; pc_end; return 0; }
    if [[ $(cfg_get SECURITY_SYSCTL yes) == yes ]]; then
        if [[ -f $SEC_SYSCTL_FILE ]]; then
            bad=$(_sec_live_mismatches "$SEC_SYSCTL_FILE")
            if [[ -z $bad ]]; then pc_ok "sysctl values read back: all $(grep -c '^[a-z]' "$SEC_SYSCTL_FILE") effective"
            else pc_fail "sysctl values not effective: $(paste -sd' ' - <<< "$bad")" \
                    "read-only /proc/sys (container) or overridden at runtime" "sysctl -p $SEC_SYSCTL_FILE"; rc=1; fi
            over=$(_sec_overrides "$SEC_SYSCTL_FILE")
            [[ -z $over ]] || pc_warn "overridden at boot by a later file: $(paste -sd' ' - <<< "$over")" "" "sysctl --system"
        else pc_fail "$SEC_SYSCTL_FILE missing" "" ""; rc=1; fi
        if [[ $(cfg_get SECURITY_IP_FORWARD no) == yes && $(sysctl -n net.ipv4.ip_forward 2>/dev/null) != 1 ]]; then
            pc_fail "ip_forward requested but 0" "" "sysctl net.ipv4.ip_forward"; rc=1
        fi
    fi
    if [[ $(cfg_get SECURITY_FAIL2BAN no) == yes ]]; then
        if fail2ban-client status sshd >/dev/null 2>&1; then pc_ok "fail2ban jail sshd active"
        else pc_fail "fail2ban jail sshd not active" "" "fail2ban-client status sshd"; rc=1; fi
    fi
    if [[ $(cfg_get SECURITY_AUDITD no) == yes ]]; then
        n=$(auditctl -l 2>/dev/null | grep -c 'key=svs-' || true)
        if ((n > 0)); then pc_ok "audit watches loaded ($n)"
        else pc_fail "no svs audit rule loaded" "auditd not running or rules immutable" "auditctl -l"; rc=1; fi
    fi
    pc_info "mandatory access control: $(os_mac_status | paste -sd' ' -) (unchanged by the framework)"
    pc_end || rc=1
    return "$rc"
}

security_status() {
    echo "  sysctl:   $([[ -f $SEC_SYSCTL_FILE ]] && echo installed || echo absent)"
    echo "  fail2ban: $([[ -f $SEC_F2B_JAIL ]] && echo installed || echo absent)"
    echo "  auditd:   $([[ -f $SEC_AUDIT_RULES ]] && echo installed || echo absent)"
}

security_uninstall() {
    require_root
    local before="$SVS_STATE/security/sysctl.before" k v
    confirm "Remove the security hardening files (previous sysctl values are restored)?" || return "$SVS_E_ABORTED"
    [[ $SVS_DRY_RUN == 1 ]] && return 0
    if [[ -f $SEC_SYSCTL_FILE ]]; then
        cfg_remove_file "$SEC_SYSCTL_FILE"
        if [[ -f $before ]]; then
            while IFS=' = ' read -r k v; do
                [[ $k =~ ^[a-z0-9_.]+$ && $v =~ ^-?[0-9]+$ ]] || continue
                sysctl -q -w "$k=$v" >/dev/null 2>&1 || log_warn "cannot restore sysctl" "key=$k"
            done < "$before"
        fi
    fi
    if [[ -f $SEC_F2B_JAIL ]]; then cfg_remove_file "$SEC_F2B_JAIL"; svc_is_active fail2ban && svc_reload fail2ban; fi
    if [[ -f $SEC_AUDIT_RULES ]]; then cfg_remove_file "$SEC_AUDIT_RULES"; command -v augenrules >/dev/null 2>&1 && augenrules --load >/dev/null 2>&1; fi
    log_info "security hardening removed"
}
