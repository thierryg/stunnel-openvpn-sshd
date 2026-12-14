#!/usr/bin/env bash
# src/service/svc.sh — init system abstraction (ADR-007).
#
#   svc_detect_init               -> systemd | openrc | sysvinit | runit | s6 | unknown
#   svc_exists NAME               -> 0 if the service is known to the init system
#   svc_is_active NAME / svc_is_enabled NAME
#   svc_start|svc_stop|svc_restart|svc_reload|svc_enable|svc_disable NAME
#   svc_status NAME               -> human status (read-only)
#
# Mutating calls honour SVS_DRY_RUN. s6 and unknown init systems are reported
# as unsupported: no service files are generated for them.
# Test override: SVS_INIT forces the detected init system.

svc_detect_init() {
    if [[ -n ${SVS_INIT:-} ]]; then echo "$SVS_INIT"; return; fi
    local comm=""
    comm=$(cat /proc/1/comm 2>/dev/null || true)
    if [[ -d /run/systemd/system ]]; then echo systemd
    elif [[ $comm == runit || -d /run/runit || ( -d /etc/runit && -x /sbin/runit ) ]]; then echo runit
    elif [[ $comm == s6-svscan || -d /run/s6 ]]; then echo s6
    elif command -v openrc >/dev/null 2>&1 || [[ -d /run/openrc ]]; then echo openrc
    elif [[ $comm == init && -d /etc/init.d ]]; then echo sysvinit
    else echo unknown; fi
}

_svc_runit_dir() {
    local d
    for d in /var/service /etc/service /run/runit/service; do [[ -d $d ]] && { echo "$d"; return; }; done
    echo /var/service
}

_svc_do() {  # _svc_do ACTION NAME — mutating action
    local action="$1" name="$2" init
    [[ $name =~ ^[A-Za-z0-9@_.:-]+$ ]] || { log_error "invalid service name" "service=$name"; return 1; }
    init=$(svc_detect_init)
    if [[ $SVS_DRY_RUN == 1 ]]; then log_info "dry-run: would $action service" "service=$name" "init=$init"; return 0; fi
    log_info "service $action" "service=$name" "init=$init"
    case "$init" in
        systemd)
            case "$action" in
                enable)  systemctl enable "$name" ;;
                disable) systemctl disable "$name" ;;
                *)       systemctl "$action" "$name" ;;
            esac ;;
        openrc)
            case "$action" in
                enable)  rc-update add "$name" default ;;
                disable) rc-update del "$name" default ;;
                *)       rc-service "$name" "$action" ;;
            esac ;;
        sysvinit)
            case "$action" in
                enable)  if command -v update-rc.d >/dev/null; then update-rc.d "$name" defaults
                         elif command -v chkconfig >/dev/null; then chkconfig "$name" on
                         else log_error "no tool to enable SysV services"; return 1; fi ;;
                disable) if command -v update-rc.d >/dev/null; then update-rc.d "$name" disable
                         elif command -v chkconfig >/dev/null; then chkconfig "$name" off; fi ;;
                *)       "/etc/init.d/$name" "$action" ;;
            esac ;;
        runit)
            local sv; sv=$(_svc_runit_dir)
            case "$action" in
                enable)  [[ -e $sv/$name ]] || ln -s "/etc/sv/$name" "$sv/$name" ;;
                disable) rm -f "$sv/$name" ;;
                start)   sv up "$name" ;;
                stop)    sv down "$name" ;;
                restart) sv restart "$name" ;;
                reload)  sv hup "$name" ;;
            esac ;;
        *)
            log_error "service management not supported for this init system" "init=$init"
            return "$SVS_E_UNSUPPORTED" ;;
    esac
}

svc_start()   { _svc_do start "$1"; }
svc_stop()    { _svc_do stop "$1"; }
svc_restart() { _svc_do restart "$1"; }
svc_reload()  { _svc_do reload "$1"; }
svc_enable()  { _svc_do enable "$1"; }
svc_disable() { _svc_do disable "$1"; }

svc_is_active() {
    case "$(svc_detect_init)" in
        systemd)  systemctl is-active --quiet "$1" ;;
        openrc)   rc-service "$1" status >/dev/null 2>&1 ;;
        sysvinit) "/etc/init.d/$1" status >/dev/null 2>&1 ;;
        runit)    sv status "$1" 2>/dev/null | grep -q '^run:' ;;
        *)        return 1 ;;
    esac
}

svc_is_enabled() {
    case "$(svc_detect_init)" in
        systemd)  systemctl is-enabled --quiet "$1" 2>/dev/null ;;
        openrc)   rc-update show default 2>/dev/null | grep -qw "$1" ;;
        sysvinit) compgen -G "/etc/rc[2345].d/S*$1" >/dev/null ;;
        runit)    [[ -e $(_svc_runit_dir)/$1 ]] ;;
        *)        return 1 ;;
    esac
}

svc_exists() {
    case "$(svc_detect_init)" in
        systemd)  systemctl list-unit-files --no-legend "$1.service" "$1" 2>/dev/null | grep -q . ;;
        openrc|sysvinit) [[ -x /etc/init.d/$1 ]] ;;
        runit)    [[ -d /etc/sv/$1 ]] ;;
        *)        return 1 ;;
    esac
}

svc_status() {
    local s="$1"
    printf '%-24s active=%-3s enabled=%s\n' "$s" \
        "$(svc_is_active "$s" && echo yes || echo no)" "$(svc_is_enabled "$s" && echo yes || echo no)"
}

# svc_unit_name LOGICAL [INSTANCE] — distribution-specific unit/service names
svc_unit_name() {
    local logical="$1" inst="${2:-}" init fam="${OS_FAMILY:-}"
    init=$(svc_detect_init)
    case "$logical" in
        sshd)    if [[ $fam == debian ]]; then echo ssh; else echo sshd; fi ;;
        # the stunnel and openvpn modules install their own services on non-systemd hosts
        stunnel) echo "stunnel-svs" ;;
        openvpn-server)
            # systemd: distribution template unit (the openvpn module falls back to its own
            # openvpn-svs unit when the template is absent: use openvpn_unit when loaded)
            if [[ $init == systemd ]]; then echo "openvpn-server@${inst:-svs}"; else echo openvpn-svs; fi ;;
        openvpn-client)
            if [[ $init == systemd ]]; then echo "openvpn-client@${inst:-svs}"; else echo openvpn; fi ;;
        wireguard) if [[ $init == systemd ]]; then echo "wg-quick@${inst:-wg0}"; else echo "wg-quick.${inst:-wg0}"; fi ;;
        *) echo "$logical" ;;
    esac
}
