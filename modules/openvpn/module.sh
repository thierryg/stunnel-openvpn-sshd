#!/usr/bin/env bash
# modules/openvpn/module.sh — OpenVPN server.
#
#   Architecture A (STUNNEL_ENABLED=yes): proto tcp-server on 127.0.0.1 only, reached through stunnel.
#   Architecture D (STUNNEL_ENABLED=no):  native OpenVPN (UDP recommended, TCP allowed) on OPENVPN_LISTEN.
#
# Files (own names, never an existing server.conf):
#   $OPENVPN_DIR/svs.conf (+ push.conf, accesstrail.conf), server.crt, server.key (0600),
#   ca-chain.pem, crl.pem (issuing + root CRL, re-read by OpenVPN at each new connection),
#   tls-crypt.key (0600, master copy in $SVS_STATE/openvpn)
# Service: openvpn-server@svs (systemd, distribution unit) or openvpn-svs (own unit/init script).
# Hooks: openvpn_kill_client NAME (configure.sh --revoke-client), openvpn_reload_crl (--refresh-crl).
# Export: openvpn_export_client NAME OUTFILE [CLIENT_HOSTNAME].

if ! declare -F pki_dir >/dev/null; then
    # shellcheck source=modules/certificates/module.sh
    source "$SVS_ROOT/modules/certificates/module.sh"
fi
if ! declare -F _svs_install_secret >/dev/null; then
    # shared helper (_svs_install_secret); no side effect when sourced
    # shellcheck source=modules/stunnel/module.sh
    source "$SVS_ROOT/modules/stunnel/module.sh"
fi

OPENVPN_SERVER_CERT=svs-openvpn-server

openvpn_bin() { command -v openvpn 2>/dev/null || true; }
_ov_dir() { cfg_get OPENVPN_DIR /etc/openvpn/server; }
_ov_conf() { printf '%s/svs.conf' "$(_ov_dir)"; }
_ov_state() { printf '%s/openvpn' "$SVS_STATE"; }
_ov_mgmt() { cfg_get OPENVPN_MGMT_SOCKET /run/openvpn-server/svs-mgmt.sock; }
_ov_status_file() { cfg_get OPENVPN_STATUS_FILE /run/openvpn-server/svs-status.log; }
_ov_via_stunnel() { [[ $(cfg_get STUNNEL_ENABLED yes) == yes ]]; }
_ov_arch() { if _ov_via_stunnel; then echo A; else echo D; fi; }

_ov_listen() {
    local l
    l=$(cfg_get OPENVPN_LISTEN auto)
    if [[ $l == auto ]]; then
        if _ov_via_stunnel; then echo 127.0.0.1; else echo 0.0.0.0; fi
    else echo "$l"; fi
}

# _ov_user / _ov_group — unprivileged identity after start (openvpn account where the package creates it)
_ov_user() {
    if getent passwd openvpn >/dev/null 2>&1; then echo openvpn; else echo nobody; fi
}
_ov_group() {
    local g
    for g in openvpn nogroup nobody; do getent group "$g" >/dev/null 2>&1 && { echo "$g"; return; }; done
    echo nobody
}

# _ov_service — service name for the detected init system
_ov_service() {
    if [[ $(svc_detect_init) == systemd ]]; then
        if _ov_has_dist_unit; then svc_unit_name openvpn-server svs; else echo openvpn-svs; fi
    else echo openvpn-svs; fi
}
_ov_has_dist_unit() {
    local d
    for d in /usr/lib/systemd/system /lib/systemd/system /etc/systemd/system; do
        [[ -f $d/openvpn-server@.service ]] && grep -q 'openvpn-server' "$d/openvpn-server@.service" && return 0
    done
    return 1
}

_ov_ipv6_enabled() {
    case "$(cfg_get OPENVPN_IPV6 auto)" in
        yes) return 0 ;;
        no) return 1 ;;
        *) [[ -f /proc/net/if_inet6 && $(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo 1) == 0 ]] ;;
    esac
}

# _ov_cidr_mask PREFIX — IPv4 netmask in dotted notation
_ov_cidr_mask() {
    local p="$1" m=() i b
    for i in 0 1 2 3; do
        b=$(( p >= 8 ? 8 : (p > 0 ? p : 0) ))
        m+=( $(( (0xFF << (8 - b)) & 0xFF )) )
        p=$(( p - 8 ))
    done
    local IFS=.; echo "${m[*]}"
}

# _ov_split LIST — split a comma/space separated list into lines
_ov_split() { tr -s ', ' '\n' <<< "$1" | sed '/^$/d'; }

openvpn_validate_config() {
    local err=0 v k r
    v=$(cfg_get OPENVPN_PROTO tcp)
    val_choice "$v" tcp udp || { log_error "OPENVPN_PROTO must be tcp or udp" "value=$v"; err=1; }
    if _ov_via_stunnel; then
        [[ $v == tcp ]] || { log_error "OPENVPN_PROTO=udp is forbidden behind stunnel (UDP inside a TCP/TLS stream); use tcp or disable stunnel (Architecture D)"; err=1; }
        [[ $(_ov_listen) == 127.0.0.1 || $(_ov_listen) == ::1 ]] \
            || { log_error "behind stunnel OpenVPN must listen on loopback only (it would otherwise bypass mutual TLS)" "listen=$(_ov_listen)"; err=1; }
    fi
    val_ip "$(_ov_listen)" || { log_error "invalid OPENVPN_LISTEN" "value=$(_ov_listen)"; err=1; }
    val_port "$(cfg_get OPENVPN_PORT 1194)" || { log_error "invalid OPENVPN_PORT"; err=1; }
    val_ifname "$(cfg_get OPENVPN_DEV tun0)" && [[ $(cfg_get OPENVPN_DEV tun0) == tun* ]] \
        || { log_error "OPENVPN_DEV must be a tun interface name (tunN)"; err=1; }
    val_ipv4 "$(cfg_get OPENVPN_NETWORK4 10.99.0.0)" || { log_error "invalid OPENVPN_NETWORK4"; err=1; }
    v=$(cfg_get OPENVPN_NETMASK4 255.255.255.0)
    [[ $v =~ ^255\.255\.(255|254|252|248|240|224|192|128|0)\.(0|128|192|224|240|248|252)$ ]] \
        || { log_error "OPENVPN_NETMASK4 must be a netmask between /16 and /29" "value=$v"; err=1; }
    v=$(cfg_get OPENVPN_NETWORK6 fd99::/64)
    [[ -z $v ]] || val_cidr "$v" || { log_error "invalid OPENVPN_NETWORK6" "value=$v"; err=1; }
    val_choice "$(cfg_get OPENVPN_IPV6 auto)" auto yes no || { log_error "OPENVPN_IPV6 must be auto, yes or no"; err=1; }
    v=$(cfg_get OPENVPN_TLS_VERSION_MIN 1.2)
    val_choice "$v" 1.2 1.3 || { log_error "OPENVPN_TLS_VERSION_MIN must be 1.2 or 1.3" "value=$v"; err=1; }
    v=$(cfg_get OPENVPN_DATA_CIPHERS AES-256-GCM:CHACHA20-POLY1305:AES-128-GCM)
    for k in ${v//:/ }; do
        val_choice "$k" AES-256-GCM AES-128-GCM AES-192-GCM CHACHA20-POLY1305 \
            || { log_error "OPENVPN_DATA_CIPHERS accepts AEAD ciphers only" "cipher=$k"; err=1; }
    done
    for k in OPENVPN_CLIENT_TO_CLIENT OPENVPN_REDIRECT_GATEWAY; do
        val_bool "$(cfg_get "$k" no)" || { log_error "invalid boolean" "key=$k"; err=1; }
    done
    for k in OPENVPN_MAX_CLIENTS OPENVPN_PING OPENVPN_PING_RESTART; do
        if ! val_int "$(cfg_get "$k" 1)" || (( $(cfg_get "$k" 1) < 1 )); then log_error "invalid positive integer" "key=$k"; err=1; fi
    done
    (( $(cfg_get OPENVPN_PING_RESTART 60) > 2 * $(cfg_get OPENVPN_PING 10) )) \
        || { log_error "OPENVPN_PING_RESTART must exceed 2 x OPENVPN_PING"; err=1; }
    while read -r r; do
        [[ -z $r ]] && continue
        val_cidr "$r" || { log_error "invalid route in OPENVPN_PUSH_ROUTES" "route=$r"; err=1; }
    done < <(_ov_split "$(cfg_get OPENVPN_PUSH_ROUTES "")")
    while read -r r; do
        [[ -z $r ]] && continue
        val_ip "$r" || { log_error "invalid DNS server in OPENVPN_DNS" "dns=$r"; err=1; }
    done < <(_ov_split "$(cfg_get OPENVPN_DNS "")")
    for k in OPENVPN_MGMT_SOCKET OPENVPN_STATUS_FILE OPENVPN_DIR; do
        val_abs_path "$(cfg_get "$k" /x)" || { log_error "invalid path" "key=$k"; err=1; }
    done
    v=$(cfg_get PUBLIC_ADDRESS "")
    { [[ -n $v ]] && { val_ip "$v" || val_hostname "$v"; }; } \
        || { log_error "PUBLIC_ADDRESS (address or DNS name used by clients) is required" "value=$v"; err=1; }
    return "$err"
}

openvpn_describe() {
    cat <<'TXT'
openvpn — OpenVPN server (2.5+)
  Architecture A: TCP on 127.0.0.1, only reachable through stunnel (mutual TLS 443).
  Architecture D: native OpenVPN (UDP recommended) without stunnel.
  TLS >= 1.2, AEAD data ciphers, tls-crypt, client certificates checked against the CRL,
  unprivileged after start, root-only management socket (revoked clients are disconnected).
TXT
}

openvpn_preflight() {
    local rc=0 b v
    pc_begin "openvpn preflight"
    b=$(openvpn_bin)
    if [[ -n $b ]]; then
        v=$("$b" --version 2>/dev/null | head -n1 | grep -oE 'OpenVPN [0-9]+\.[0-9]+(\.[0-9]+)?' | awk '{print $2}')
        if [[ -n $v && $(printf '%s\n2.5\n' "$v" | sort -V | head -n1) == 2.5 ]]; then pc_ok "OpenVPN $v (>= 2.5: data-ciphers, tls-crypt, tls-ciphersuites)"
        else pc_fail "OpenVPN >= 2.5 required (found ${v:-unknown})" "" "openvpn --version"; rc=1; fi
    else pc_warn "openvpn not installed yet" "installed by the module" ""; fi
    if openvpn_validate_config; then pc_ok "configuration values valid (Architecture $(_ov_arch))"
    else pc_fail "invalid configuration values" "see log" ""; rc=1; fi
    if pki_is_initialized; then pc_ok "PKI initialized"; else pc_fail "PKI not initialized" "" "configure.sh --module certificates"; rc=1; fi
    if [[ -c /dev/net/tun ]]; then pc_ok "/dev/net/tun available"
    else pc_fail "/dev/net/tun missing" "tun module not loaded or container without the device" "modprobe tun"; rc=1; fi
    case "$(svc_detect_init)" in
        systemd|openrc|sysvinit|runit) pc_ok "init system: $(svc_detect_init)" ;;
        *) pc_fail "unsupported init system: $(svc_detect_init)" "no service integration for it" ""; rc=1 ;;
    esac
    if net_port_in_use "$(cfg_get OPENVPN_PROTO tcp)" "$(cfg_get OPENVPN_PORT 1194)" && ! _ov_running; then
        pc_fail "$(cfg_get OPENVPN_PROTO) port $(cfg_get OPENVPN_PORT) already used" "another OpenVPN instance?" "ss -lntup"; rc=1
    fi
    if ip -o addr show 2>/dev/null | awk '{print $4}' | grep -q "^$(cfg_get OPENVPN_NETWORK4 10.99.0.0 | cut -d. -f1-3)\." && ! _ov_running; then
        pc_warn "an interface already uses an address in $(cfg_get OPENVPN_NETWORK4)" "address conflict" "ip -o addr"
    fi
    pc_end || rc=1
    return "$rc"
}

openvpn_plan() {
    cat <<TXT
Plan — OpenVPN (Architecture $(_ov_arch))
  package        -> $(pkg_name openvpn 2>/dev/null || echo openvpn) (if missing)
  certificate    -> $OPENVPN_SERVER_CERT (profile openvpn_server) $( [[ -f $(pki_dir)/issued/$OPENVPN_SERVER_CERT/cert.pem ]] && echo "(exists: reused)")
  tls-crypt key  -> $(_ov_state)/tls-crypt.key $( [[ -f $(_ov_state)/tls-crypt.key ]] && echo "(exists: reused)" || echo "(generated)")
  configuration  -> $(_ov_conf) (proto $(cfg_get OPENVPN_PROTO) $(_ov_listen):$(cfg_get OPENVPN_PORT), $(cfg_get OPENVPN_DEV), $(cfg_get OPENVPN_NETWORK4)/$(cfg_get OPENVPN_NETMASK4))
  runs as        -> $(_ov_user):$(_ov_group) after start
  management     -> $(_ov_mgmt) (unix socket, root only)
  access trail   -> $( _ov_accesstrail_enabled && echo "client-connect/disconnect hook" || echo disabled)
  service        -> $(_ov_service) ($(svc_detect_init))
  existing files -> backed up in $SVS_BACKUP_DIR/$SVS_OP_ID before any change
TXT
}

_ov_accesstrail_enabled() { [[ $(cfg_get ACCESS_ENABLED yes) == yes ]]; }

_ov_ensure_cert() {
    local c san p
    c="$(pki_dir)/issued/$OPENVPN_SERVER_CERT/cert.pem"
    [[ -f $c ]] && pki_verify "$c" sslserver && return 0
    p=$(cfg_get PUBLIC_ADDRESS)
    if val_ip "$p"; then san="IP:$p"; else san="DNS:$p"; fi
    SVS_SAN="$san" pki_issue "$OPENVPN_SERVER_CERT" openvpn_server
}

_ov_ensure_tls_crypt() {
    local s
    s=$(_ov_state)
    [[ -s $s/tls-crypt.key ]] && return 0
    if [[ $SVS_DRY_RUN == 1 ]]; then log_info "dry-run: would generate the tls-crypt key"; return 0; fi
    (umask 077; mkdir -p "$s" && openvpn --genkey secret "$s/tls-crypt.key") >/dev/null 2>&1 \
        || { log_error "tls-crypt key generation failed"; return 1; }
    chmod 0600 "$s/tls-crypt.key"
    log_info "tls-crypt key generated" "file=$s/tls-crypt.key"
}

# openvpn_render_server OUT_DIR — render svs.conf, push.conf and accesstrail.conf into OUT_DIR
# shellcheck disable=SC2034 # locals are template variables read by tpl_render
openvpn_render_server() {
    local out="$1" r net pfx
    local OV_ARCH_LABEL OV_LISTEN OV_PROTO OV_DIR OV_USER OV_GROUP OV_IPV6 OV_C2C OV_ACCESSTRAIL OV_UDP \
          OPENVPN_PORT OPENVPN_DEV OPENVPN_NETWORK4 OPENVPN_NETMASK4 OPENVPN_NETWORK6 OPENVPN_MAX_CLIENTS \
          OPENVPN_PING OPENVPN_PING_RESTART OPENVPN_TLS_VERSION_MIN OPENVPN_DATA_CIPHERS OPENVPN_MGMT_SOCKET \
          OPENVPN_STATUS_FILE ACCESS_INSTALL_DIR ACCESS_SPOOL_DIR ACCESS_HOOK_FLAGS
    if _ov_via_stunnel; then
        OV_ARCH_LABEL="Architecture A: reached only through stunnel (mutual TLS) — TCP on loopback"
        OV_PROTO=tcp-server
    else
        OV_ARCH_LABEL="Architecture D: native OpenVPN without stunnel"
        OV_PROTO=$(cfg_get OPENVPN_PROTO udp)
        [[ $OV_PROTO == tcp ]] && OV_PROTO=tcp-server
    fi
    OV_LISTEN=$(_ov_listen) OV_DIR=$(_ov_dir) OV_USER=$(_ov_user) OV_GROUP=$(_ov_group)
    OV_IPV6=no; _ov_ipv6_enabled && [[ -n $(cfg_get OPENVPN_NETWORK6 "") ]] && OV_IPV6=yes
    OV_C2C=$(cfg_get OPENVPN_CLIENT_TO_CLIENT no)
    OV_ACCESSTRAIL=no; _ov_accesstrail_enabled && OV_ACCESSTRAIL=yes
    OV_UDP=no; [[ $OV_PROTO == udp* ]] && OV_UDP=yes
    OPENVPN_PORT=$(cfg_get OPENVPN_PORT 1194) OPENVPN_DEV=$(cfg_get OPENVPN_DEV tun0)
    OPENVPN_NETWORK4=$(cfg_get OPENVPN_NETWORK4 10.99.0.0) OPENVPN_NETMASK4=$(cfg_get OPENVPN_NETMASK4 255.255.255.0)
    OPENVPN_NETWORK6=$(cfg_get OPENVPN_NETWORK6 fd99::/64) OPENVPN_MAX_CLIENTS=$(cfg_get OPENVPN_MAX_CLIENTS 32)
    OPENVPN_PING=$(cfg_get OPENVPN_PING 10) OPENVPN_PING_RESTART=$(cfg_get OPENVPN_PING_RESTART 60)
    OPENVPN_TLS_VERSION_MIN=$(cfg_get OPENVPN_TLS_VERSION_MIN 1.2)
    OPENVPN_DATA_CIPHERS=$(cfg_get OPENVPN_DATA_CIPHERS AES-256-GCM:CHACHA20-POLY1305:AES-128-GCM)
    OPENVPN_MGMT_SOCKET=$(_ov_mgmt) OPENVPN_STATUS_FILE=$(_ov_status_file)
    tpl_render "$SVS_ROOT/templates/openvpn/server.conf.tpl" "$out/svs.conf" OV_ARCH_LABEL OV_LISTEN OV_PROTO \
        OV_DIR OV_USER OV_GROUP OV_IPV6 OV_C2C OV_ACCESSTRAIL OV_UDP OPENVPN_PORT OPENVPN_DEV OPENVPN_NETWORK4 \
        OPENVPN_NETMASK4 OPENVPN_NETWORK6 OPENVPN_MAX_CLIENTS OPENVPN_PING OPENVPN_PING_RESTART \
        OPENVPN_TLS_VERSION_MIN OPENVPN_DATA_CIPHERS OPENVPN_MGMT_SOCKET OPENVPN_STATUS_FILE || return 1
    {
        echo "# Managed by stunnel-vpn-ssh (openvpn module): routes and DNS pushed to clients"
        while read -r r; do
            [[ -z $r ]] && continue
            if [[ $r == *:* ]]; then printf 'push "route-ipv6 %s"\n' "$r"
            else net=${r%/*} pfx=${r#*/}; printf 'push "route %s %s"\n' "$net" "$(_ov_cidr_mask "$pfx")"; fi
        done < <(_ov_split "$(cfg_get OPENVPN_PUSH_ROUTES "")")
        while read -r r; do
            [[ -n $r ]] && printf 'push "dhcp-option DNS %s"\n' "$r"
        done < <(_ov_split "$(cfg_get OPENVPN_DNS "")")
        if [[ $(cfg_get OPENVPN_REDIRECT_GATEWAY no) == yes ]]; then
            echo 'push "redirect-gateway def1 bypass-dhcp"'
            [[ $OV_IPV6 == yes ]] && echo 'push "redirect-gateway ipv6"'
        fi
    } > "$out/push.conf"
    if [[ $OV_ACCESSTRAIL == yes ]]; then
        ACCESS_INSTALL_DIR=$(cfg_get ACCESS_INSTALL_DIR /usr/local/lib/stunnel-vpn-ssh/accesstrail)
        ACCESS_SPOOL_DIR=$(cfg_get ACCESS_SPOOL_DIR /var/spool/stunnel-vpn-ssh/access)
        ACCESS_HOOK_FLAGS=""
        [[ $(cfg_get ACCESS_HOOK_FAIL_CLOSED no) == yes ]] && ACCESS_HOOK_FLAGS=" --fail-closed"
        if ! val_abs_path "$ACCESS_INSTALL_DIR" || ! val_abs_path "$ACCESS_SPOOL_DIR"; then
            log_error "invalid ACCESS_INSTALL_DIR/ACCESS_SPOOL_DIR"; return 1
        fi
        tpl_render "$SVS_ROOT/templates/openvpn/accesstrail.fragment.tpl" "$out/accesstrail.conf" \
            ACCESS_INSTALL_DIR ACCESS_SPOOL_DIR ACCESS_HOOK_FLAGS || return 1
    fi
}

# shellcheck disable=SC2034 # locals are template variables read by tpl_render
_ov_render_init() {
    local init out bin svc rundir
    init=$(svc_detect_init) out=$(tmp_make) bin=$(openvpn_bin) svc=$(_ov_service)
    bin=${bin:-/usr/sbin/openvpn}
    rundir=$(dirname "$(_ov_mgmt)")
    local OV_BIN="$bin" OV_CONF OPENVPN_DIR SVC_NAME="$svc" SVC_DESC="OpenVPN server (stunnel-vpn-ssh)" SVC_BIN="$bin" \
          SVC_ARGS SVC_PIDFILE="$rundir/svs.pid" SVC_RUNDIR="$rundir" SVC_RUN_OWNER_USER=root SVC_RUN_OWNER_GROUP
    OV_CONF=$(_ov_conf) OPENVPN_DIR=$(_ov_dir) SVC_RUN_OWNER_GROUP=$(id -gn root 2>/dev/null || echo root)
    case "$init" in
        systemd)
            if _ov_has_dist_unit; then return 0; fi   # distribution unit openvpn-server@.service (config svs.conf)
            tpl_render "$SVS_ROOT/templates/openvpn/openvpn-svs.service.tpl" "$out" OV_BIN OV_CONF OPENVPN_DIR
            cfg_install_file "$out" "/etc/systemd/system/openvpn-svs.service" 0644 root:root
            [[ $SVS_DRY_RUN == 1 ]] || systemctl daemon-reload ;;
        openrc|sysvinit)
            SVC_ARGS="--daemon openvpn-svs --writepid $SVC_PIDFILE --cd $(_ov_dir) --config $(_ov_conf)"
            if [[ $init == openrc ]]; then
                tpl_render "$SVS_ROOT/templates/stunnel/init/openrc.tpl" "$out" SVC_DESC SVC_BIN SVC_ARGS SVC_PIDFILE \
                    SVC_RUNDIR SVC_RUN_OWNER_USER SVC_RUN_OWNER_GROUP
            else
                tpl_render "$SVS_ROOT/templates/stunnel/init/sysv.tpl" "$out" SVC_NAME SVC_DESC SVC_BIN SVC_ARGS \
                    SVC_PIDFILE SVC_RUNDIR SVC_RUN_OWNER_USER SVC_RUN_OWNER_GROUP
            fi
            cfg_install_file "$out" "/etc/init.d/openvpn-svs" 0755 root:root ;;
        runit)
            SVC_ARGS="--cd $(_ov_dir) --config $(_ov_conf)"
            tpl_render "$SVS_ROOT/templates/stunnel/init/runit-run.tpl" "$out" SVC_BIN SVC_ARGS SVC_RUNDIR \
                SVC_RUN_OWNER_USER SVC_RUN_OWNER_GROUP
            cfg_install_file "$out" "/etc/sv/openvpn-svs/run" 0755 root:root ;;
        *) log_error "unsupported init system" "init=$init"; return "$SVS_E_UNSUPPORTED" ;;
    esac
}

_ov_running() {
    svc_is_active "$(_ov_service)" 2>/dev/null && return 0
    pgrep -f -- "openvpn.*--config $(_ov_conf)" >/dev/null 2>&1 || pgrep -f -- "openvpn.*--config svs.conf" >/dev/null 2>&1
}

_ov_install_material() {
    local d p t
    d=$(_ov_dir) p=$(pki_dir) t=$(tmp_make)
    [[ $SVS_DRY_RUN == 1 ]] || install -d -m 0755 -o root -g root "$d"
    cat "$p/issued/$OPENVPN_SERVER_CERT/cert.pem" "$p/issuing/ca.crt" > "$t"
    cfg_install_file "$t" "$d/server.crt" 0644 root:root
    _svs_install_secret "$p/issued/$OPENVPN_SERVER_CERT/key.pem" "$d/server.key" 0600 root:root
    cfg_install_file "$p/ca-chain.pem" "$d/ca-chain.pem" 0644 root:root
    # read after the privilege drop at each new connection: world-readable (public data)
    cfg_install_file "$p/crl-bundle.pem" "$d/crl.pem" 0644 root:root
    if [[ -s $(_ov_state)/tls-crypt.key ]]; then _svs_install_secret "$(_ov_state)/tls-crypt.key" "$d/tls-crypt.key" 0600 root:root
    else log_info "dry-run: would install the generated tls-crypt key" "file=$d/tls-crypt.key"; fi
}

openvpn_install() {
    require_root
    local was_active=0 out f svc
    openvpn_preflight || return "$SVS_E_PRECHECK"
    pkg_install openvpn || return "$SVS_E_APPLY"
    _ov_running && was_active=1
    _ov_ensure_cert || return "$SVS_E_APPLY"
    _ov_ensure_tls_crypt || return "$SVS_E_APPLY"
    _ov_install_material || return "$SVS_E_APPLY"
    out=$(tmp_make dir)
    openvpn_render_server "$out" || return "$SVS_E_VALIDATION"
    for f in svs.conf push.conf accesstrail.conf; do
        [[ -f $out/$f ]] && { cfg_install_file "$out/$f" "$(_ov_dir)/$f" 0644 root:root || return "$SVS_E_APPLY"; }
    done
    [[ -f $out/accesstrail.conf ]] || cfg_remove_file "$(_ov_dir)/accesstrail.conf"
    _ov_render_init || return "$SVS_E_APPLY"
    if [[ $SVS_DRY_RUN == 1 ]]; then log_info "dry-run: service not restarted"; return 0; fi
    svc=$(_ov_service)
    svc_enable "$svc" || return "$SVS_E_APPLY"
    if ((was_active)); then svc_restart "$svc"; else svc_start "$svc"; fi || true
    sleep 2
    if ! openvpn_postcheck; then
        if [[ $(cfg_get AUTO_ROLLBACK yes) == yes ]]; then
            log_error "post-checks failed: rolling back this operation" "op=$SVS_OP_ID"
            # stop first: the rollback may remove the init script that stops the service
            ((was_active)) || svc_stop "$svc" || true
            bk_rollback "$SVS_OP_ID"
            if ((was_active)); then svc_restart "$svc" || true; fi
            return "$SVS_E_ROLLEDBACK"
        fi
        return "$SVS_E_POSTCHECK"
    fi
}

openvpn_configure() { openvpn_install "$@"; }

# _ov_mgmt_cmd COMMAND... — send one command to the management socket, print the reply lines.
# Uses python3 (no socat dependency); the command is passed as argv, never interpolated as code.
_ov_mgmt_cmd() {
    local sock
    sock=$(_ov_mgmt)
    [[ -S $sock ]] || { log_error "management socket missing" "socket=$sock"; return 1; }
    python3 -I - "$sock" "$*" <<'PY'
import socket, sys
sock, cmd = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(5)
s.connect(sock)
f = s.makefile("rwb", buffering=0)
f.readline()                                   # >INFO greeting
f.write(cmd.encode() + b"\n")
out = []
while True:
    line = f.readline().decode(errors="replace").rstrip("\r\n")
    if not line:
        break
    if line.startswith(">"):                    # asynchronous notification
        continue
    out.append(line)
    if line.startswith(("SUCCESS:", "ERROR:")) or line == "END":
        break
f.write(b"quit\n")
print("\n".join(out))
sys.exit(0 if out and not out[-1].startswith("ERROR:") else 1)
PY
}

openvpn_postcheck() {
    local rc=0 d port proto listen mode out
    d=$(_ov_dir) port=$(cfg_get OPENVPN_PORT 1194) proto=$(cfg_get OPENVPN_PROTO tcp) listen=$(_ov_listen)
    pc_begin "openvpn (Architecture $(_ov_arch))"
    if [[ $SVS_DRY_RUN == 1 ]]; then pc_info "dry-run: post-checks of the live service skipped"; pc_end; return 0; fi
    if _ov_running; then pc_ok "service $(_ov_service) running"
    else pc_fail "OpenVPN not running" "configuration rejected" "openvpn --cd $d --config $(_ov_conf) --verb 4"; rc=1; fi
    if net_port_in_use "$proto" "$port"; then pc_ok "listening on $proto $listen:$port"
    else pc_fail "nothing listens on $proto port $port" "" "ss -lntup"; rc=1; fi
    if _ov_via_stunnel; then
        out=$(ss -ltnH "sport = :$port" 2>/dev/null | awk '{print $4}' | grep -vE '^(127\.0\.0\.1|\[::1\]):' || true)
        if [[ -z $out ]]; then pc_ok "OpenVPN bound to loopback only (not reachable without stunnel)"
        else pc_fail "OpenVPN reachable on a non-loopback address: $out" "mutual TLS bypass" "ss -ltn 'sport = :$port'"; rc=1; fi
    fi
    if ip link show "$(cfg_get OPENVPN_DEV tun0)" >/dev/null 2>&1; then pc_ok "interface $(cfg_get OPENVPN_DEV tun0) up"
    else pc_fail "interface $(cfg_get OPENVPN_DEV tun0) missing" "" "ip link"; rc=1; fi
    if [[ $(openssl x509 -in "$d/server.crt" -noout -pubkey 2>/dev/null) == "$(openssl pkey -in "$d/server.key" -pubout 2>/dev/null)" ]]; then
        pc_ok "server certificate matches its private key"
    else pc_fail "server certificate and key do not match" "" ""; rc=1; fi
    if openssl verify -CAfile "$d/ca-chain.pem" -CRLfile "$d/crl.pem" -crl_check_all -purpose sslserver \
            <(openssl x509 -in "$d/server.crt") >/dev/null 2>&1; then pc_ok "server certificate valid (chain, CRL, serverAuth)"
    else pc_fail "server certificate does not verify" "expired or revoked" ""; rc=1; fi
    if cmp -s "$d/crl.pem" "$(pki_dir)/crl-bundle.pem"; then pc_ok "crl-verify file is the current CRL bundle"
    else pc_fail "installed CRL differs from the PKI CRL" "revocations not applied" "configure.sh --refresh-crl"; rc=1; fi
    for f in server.key tls-crypt.key; do
        mode=$(stat -c '%a' "$d/$f" 2>/dev/null)
        if [[ $mode == 600 ]]; then pc_ok "$f mode 0600"; else pc_fail "$f mode ${mode:-missing}" "" "ls -l $d/$f"; rc=1; fi
    done
    if [[ -S $(_ov_mgmt) ]]; then
        # OpenVPN binds the socket with umask 0 (mode 0777) and enforces access itself with
        # management-client-user (peer credentials); the directory must keep others out.
        local dmode sdir
        sdir=$(dirname "$(_ov_mgmt)") dmode=$(stat -c '%a %U %G' "$sdir")
        if grep -qx 'management-client-user root' "$(_ov_conf)" && [[ ${dmode#* } == "root root" ]] \
                && (( (8#${dmode%% *} & 8#007) == 0 )); then
            pc_ok "management socket root-only (management-client-user root, directory $sdir ${dmode%% *} root:root)"
        else pc_fail "management socket reachable by non-root users" "directory $sdir is ${dmode}" "ls -ld $sdir"; rc=1; fi
        if out=$(_ov_mgmt_cmd version 2>/dev/null) && grep -q 'OpenVPN Version' <<< "$out"; then pc_ok "management interface answers"
        else pc_fail "management interface does not answer" "revoked clients cannot be disconnected" ""; rc=1; fi
    else pc_fail "management socket missing" "revoked clients cannot be disconnected" "ls -l $(dirname "$(_ov_mgmt)")"; rc=1; fi
    out=$(ps -o user= -C openvpn 2>/dev/null | sort -u | tr '\n' ' ')
    if [[ -n $out && $out != *root* ]]; then pc_ok "running unprivileged ($out)"
    else pc_warn "OpenVPN process user: ${out:-unknown}" "expected $(_ov_user)" "ps -o user,cmd -C openvpn"; fi
    if _ov_accesstrail_enabled; then
        if [[ -f $(cfg_get ACCESS_INSTALL_DIR /usr/local/lib/stunnel-vpn-ssh/accesstrail)/svs-access ]]; then pc_ok "access trail hook installed"
        else pc_warn "access trail hook not installed: connections are refused only if fail-closed" "" "configure.sh --module accesstrail"; fi
    fi
    if [[ $(cfg_get OPENVPN_REDIRECT_GATEWAY no) == yes || -n $(cfg_get OPENVPN_PUSH_ROUTES "") ]] \
            && [[ $(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null) != 1 ]]; then
        pc_warn "net.ipv4.ip_forward=0: pushed routes will not be forwarded" "" "configure.sh --module firewall"
    fi
    pc_end || rc=1
    return "$rc"
}

# openvpn_reload_crl — hook: install the current CRL bundle for crl-verify (re-read by OpenVPN
# at every new connection: no restart needed)
openvpn_reload_crl() {
    if [[ ! -f $(_ov_conf) ]]; then log_info "OpenVPN not installed: no CRL to install"; return 0; fi
    cfg_install_file "$(pki_dir)/crl-bundle.pem" "$(_ov_dir)/crl.pem" 0644 root:root \
        || { pc_fail "CRL not installed for OpenVPN" "" ""; return 1; }
    pc_ok "OpenVPN crl-verify updated (checked at every new connection)"
}

# _ov_client_ids NAME — management client IDs of the active sessions of common name NAME
_ov_client_ids() {
    _ov_mgmt_cmd status 2 | awk -F, -v cn="$1" '
        $1 == "HEADER" && $2 == "CLIENT_LIST" { for (i = 3; i <= NF; i++) if ($i == "Client ID") col = i - 1 }
        $1 == "CLIENT_LIST" && $2 == cn && col { print $col }'
}

# openvpn_kill_client NAME — hook: install the new CRL (crl-verify) and disconnect NAME.
# Each session receives "HALT" (client-kill): the client stops instead of retrying; a client
# that reconnects anyway is refused by the CRL (stunnel in Architecture A, crl-verify in D).
openvpn_kill_client() {
    local name="$1" out ids id n=0 fail=0
    val_name "$name" || { log_error "invalid client name" "name=$name"; return "$SVS_E_USAGE"; }
    if [[ ! -f $(_ov_conf) ]]; then log_info "OpenVPN not installed: nothing to disconnect"; return 0; fi
    openvpn_reload_crl || return 1
    [[ $SVS_DRY_RUN == 1 ]] && return 0
    if ! _ov_running; then pc_info "OpenVPN not running: no session to close"; return 0; fi
    if ! ids=$(_ov_client_ids "$name"); then
        pc_fail "could not list OpenVPN sessions" "management interface error" "ls -ld $(dirname "$(_ov_mgmt)")"; return 1
    fi
    for id in $ids; do
        [[ $id =~ ^[0-9]+$ ]] || continue
        if out=$(_ov_mgmt_cmd client-kill "$id" HALT 2>&1) && [[ $out == *SUCCESS:* ]]; then n=$((n + 1)); else fail=1; fi
    done
    # sessions without a client ID (should not happen with OpenVPN >= 2.5): kill by common name
    out=$(_ov_mgmt_cmd kill "$name" 2>&1) && [[ $out == *SUCCESS:* ]] && n=$((n + 1))
    if ((fail)); then pc_fail "could not disconnect every session of $name" "management interface error" ""; return 1; fi
    if ((n)); then pc_ok "active OpenVPN session(s) of $name closed (HALT sent)"
    else pc_info "no active OpenVPN session for $name"; fi
}

# openvpn_export_client NAME OUTFILE [CLIENT_HOSTNAME] — single .ovpn profile (0600). In
# Architecture A the stunnel client files come from stunnel_export_client (configure.sh calls both).
# shellcheck disable=SC2034 # locals are template variables read by tpl_render
openvpn_export_client() {
    local name="$1" outfile="$2" chost="${3:-$1}" p cert key tmp
    val_name "$name" || { log_error "invalid client name" "name=$name"; return "$SVS_E_USAGE"; }
    [[ $chost =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$ ]] || { log_error "invalid client hostname" "hostname=$chost"; return "$SVS_E_USAGE"; }
    [[ -n $outfile && $outfile != */ ]] || { log_error "output file required"; return "$SVS_E_USAGE"; }
    openvpn_validate_config || return "$SVS_E_VALIDATION"
    p=$(pki_dir) cert="$p/issued/$name/cert.pem" key="$p/issued/$name/key.pem"
    [[ -f $cert ]] || { log_error "no certificate for this client" "name=$name"; return 1; }
    pki_verify "$cert" sslclient || { log_error "client certificate is revoked, expired or not a client certificate" "name=$name"; return 1; }
    [[ -s $(_ov_state)/tls-crypt.key ]] || { log_error "tls-crypt key missing: install the openvpn module first"; return 1; }
    if [[ -e $outfile ]] && ! confirm "Overwrite the existing profile $outfile?"; then
        log_error "profile exists: not overwritten" "file=$outfile"; return "$SVS_E_ABORTED"
    fi
    local CLIENT_NAME="$name" GENERATED OV_ARCH_LABEL OV_VIA_STUNNEL=no OV_NATIVE=no OV_CLIENT_PROTO="" PUBLIC_ADDRESS \
          STUNNEL_CLIENT_LOCAL_PORT OPENVPN_PORT OV_SERVER_CN="$OPENVPN_SERVER_CERT" OPENVPN_TLS_VERSION_MIN \
          OPENVPN_DATA_CIPHERS CLIENT_HOSTNAME="$chost"
    GENERATED=$(date -u +%FT%TZ) PUBLIC_ADDRESS=$(cfg_get PUBLIC_ADDRESS)
    STUNNEL_CLIENT_LOCAL_PORT=$(cfg_get STUNNEL_CLIENT_LOCAL_PORT 11194) OPENVPN_PORT=$(cfg_get OPENVPN_PORT 1194)
    OPENVPN_TLS_VERSION_MIN=$(cfg_get OPENVPN_TLS_VERSION_MIN 1.2)
    OPENVPN_DATA_CIPHERS=$(cfg_get OPENVPN_DATA_CIPHERS AES-256-GCM:CHACHA20-POLY1305:AES-128-GCM)
    if _ov_via_stunnel; then
        OV_VIA_STUNNEL=yes OV_ARCH_LABEL="Architecture A: OpenVPN over the local stunnel client (TLS 443 to $PUBLIC_ADDRESS)"
        if ! val_ipv4 "$PUBLIC_ADDRESS"; then
            log_error "Architecture A profiles need PUBLIC_ADDRESS as an IPv4 address (route ... net_gateway keeps the TLS transport outside the tunnel)" \
                "value=$PUBLIC_ADDRESS"
            return "$SVS_E_VALIDATION"
        fi
    else
        OV_NATIVE=yes OV_ARCH_LABEL="Architecture D: native OpenVPN"
        OV_CLIENT_PROTO=$(cfg_get OPENVPN_PROTO udp); [[ $OV_CLIENT_PROTO == tcp ]] && OV_CLIENT_PROTO=tcp-client
    fi
    tmp=$(tmp_make dir)
    (
        umask 077
        tpl_render "$SVS_ROOT/templates/openvpn/client.ovpn.tpl" "$tmp/body" CLIENT_NAME GENERATED OV_ARCH_LABEL \
            OV_VIA_STUNNEL OV_NATIVE OV_CLIENT_PROTO PUBLIC_ADDRESS STUNNEL_CLIENT_LOCAL_PORT OPENVPN_PORT OV_SERVER_CN \
            OPENVPN_TLS_VERSION_MIN OPENVPN_DATA_CIPHERS || exit 1
        tpl_render "$SVS_ROOT/templates/openvpn/client-peer-info.fragment.tpl" "$tmp/peer" CLIENT_HOSTNAME || exit 1
        {
            cat "$tmp/body" "$tmp/peer"
            printf '<ca>\n'; cat "$p/ca-chain.pem"; printf '</ca>\n'
            printf '<cert>\n'; openssl x509 -in "$cert"; printf '</cert>\n'
            if [[ -f $key ]]; then printf '<key>\n'; cat "$key"; printf '</key>\n'
            else printf '# private key generated on the client (CSR): keep it next to this profile\nkey %s.key\n' "$name"; fi
            printf '<tls-crypt>\n'; sed -n '/BEGIN OpenVPN Static key/,/END OpenVPN Static key/p' "$(_ov_state)/tls-crypt.key"; printf '</tls-crypt>\n'
        } > "$tmp/profile.ovpn"
        mkdir -p "$(dirname "$outfile")"
        install -m 0600 "$tmp/profile.ovpn" "$outfile"
    ) || { log_error "profile export failed" "name=$name"; return 1; }
    log_info "OpenVPN client profile exported" "name=$name" "file=$outfile" "arch=$(_ov_arch)"
}

openvpn_status() {
    local f n
    printf '  '; svc_status "$(_ov_service)" 2>/dev/null || echo "openvpn: unknown"
    f=$(_ov_status_file)
    if [[ -r $f ]]; then
        n=$(grep -c '^CLIENT_LIST' "$f" || true)
        echo "  connected clients: $n"
        awk -F'\t' '$1 == "CLIENT_LIST" { printf "    %-24s %-22s %s\n", $2, $3, $4 }' "$f"
    fi
}

openvpn_uninstall() {
    require_root
    local f svc
    svc=$(_ov_service)
    if [[ $SVS_DRY_RUN != 1 ]]; then
        svc_stop "$svc" 2>/dev/null || true
        svc_disable "$svc" 2>/dev/null || true
    fi
    for f in svs.conf push.conf accesstrail.conf server.crt server.key ca-chain.pem crl.pem tls-crypt.key; do
        cfg_remove_file "$(_ov_dir)/$f"
    done
    for f in /etc/systemd/system/openvpn-svs.service /etc/init.d/openvpn-svs /etc/sv/openvpn-svs/run; do
        cfg_remove_file "$f"
    done
    if [[ $SVS_DRY_RUN != 1 ]]; then
        rmdir /etc/sv/openvpn-svs 2>/dev/null || true
        [[ $(svc_detect_init) == systemd ]] && systemctl daemon-reload
    fi
    log_info "OpenVPN configuration removed (package, PKI and tls-crypt master key kept; rollback: $SVS_OP_ID)"
}
