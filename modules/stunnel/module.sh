#!/usr/bin/env bash
# modules/stunnel/module.sh — TLS entry point (Architecture A).
#
#   client ──TLS ≥1.2, mutual auth, CRL (TCP 443)──▶ stunnel ──TCP──▶ OpenVPN 127.0.0.1:1194
#
# Files (own namespace, never the distribution's /etc/stunnel/*.conf):
#   $STUNNEL_DIR/stunnel.conf, server.crt (leaf + issuing CA), server.key (0640 root:svs-stunnel),
#   ca-chain.pem, crl.pem (issuing + root CRL)
# Service: stunnel-svs (systemd unit, OpenRC/SysV script or runit service generated here).
# Hooks: stunnel_reload_crl (called by configure.sh --revoke-client).
# Export: stunnel_export_client NAME OUTDIR [CLIENT_DIR].

if ! declare -F pki_dir >/dev/null; then
    # shellcheck source=modules/certificates/module.sh
    source "$SVS_ROOT/modules/certificates/module.sh"
fi

STUNNEL_SERVICE=stunnel-svs
STUNNEL_SERVER_CERT=svs-stunnel-server

# _svs_install_secret SRC DEST MODE OWNER — cfg_install_file for private material: in dry-run
# only report the change (cfg_install_file would print a diff of the key).
_svs_install_secret() {
    if [[ $SVS_DRY_RUN == 1 ]]; then
        if [[ -e $2 ]] && cmp -s "$1" "$2"; then return 0; fi
        log_info "dry-run: would install private file (content not shown)" "file=$2" "mode=$3" "owner=$4"
        return 0
    fi
    cfg_install_file "$@"
}

stunnel_bin() { command -v stunnel4 2>/dev/null || command -v stunnel 2>/dev/null || true; }
_st_dir() { cfg_get STUNNEL_DIR /etc/stunnel/svs; }
_st_conf() { printf '%s/stunnel.conf' "$(_st_dir)"; }
_st_user() { cfg_get STUNNEL_USER svs-stunnel; }
_st_init() { svc_detect_init; }
_st_pidfile() { printf '/run/%s/stunnel.pid' "$STUNNEL_SERVICE"; }

# _st_check_target — address used by local post-checks to reach the listener
_st_check_target() {
    local a
    a=$(cfg_get STUNNEL_ACCEPT_ADDR 0.0.0.0)
    case "$a" in 0.0.0.0|"") echo 127.0.0.1 ;; ::|"[::]") echo ::1 ;; *) echo "$a" ;; esac
}

# _st_san — subjectAltName for the server certificate from PUBLIC_ADDRESS
_st_san() {
    local p
    p=$(cfg_get PUBLIC_ADDRESS "")
    if val_ip "$p"; then printf 'IP:%s' "$p"; else printf 'DNS:%s' "$p"; fi
}

stunnel_validate_config() {
    local err=0 v k
    v=$(cfg_get STUNNEL_TLS_MIN TLSv1.2)
    val_tls_version "$v" || { log_error "STUNNEL_TLS_MIN must be TLSv1.2 or TLSv1.3" "value=$v"; err=1; }
    v=$(cfg_get STUNNEL_VERIFY chain)
    [[ $v == chain ]] || { log_error "STUNNEL_VERIFY must be 'chain' (mutual TLS is mandatory)" "value=$v"; err=1; }
    v=$(cfg_get STUNNEL_OCSP no)
    [[ $v == no ]] || { log_error "STUNNEL_OCSP=yes is not supported: this PKI publishes CRLs, not an OCSP responder"; err=1; }
    for k in STUNNEL_ACCEPT_PORT OPENVPN_PORT STUNNEL_CLIENT_LOCAL_PORT; do
        val_port "$(cfg_get "$k" "")" || { log_error "invalid port" "key=$k"; err=1; }
    done
    v=$(cfg_get STUNNEL_ACCEPT_ADDR 0.0.0.0)
    val_ip "$v" || { log_error "invalid STUNNEL_ACCEPT_ADDR" "value=$v"; err=1; }
    for k in STUNNEL_CIPHERS STUNNEL_CIPHERSUITES; do
        [[ $(cfg_get "$k" "") =~ ^[A-Za-z0-9:_+-]+$ ]] || { log_error "invalid cipher list" "key=$k"; err=1; }
    done
    v=$(cfg_get STUNNEL_TIMEOUT_IDLE 600)
    if ! val_int "$v" || (( v < 3 * $(cfg_get OPENVPN_PING 10) )); then
        log_error "STUNNEL_TIMEOUT_IDLE must be an integer >= 3 x OPENVPN_PING" "value=$v"; err=1
    fi
    v=$(cfg_get PUBLIC_ADDRESS "")
    { [[ -n $v ]] && { val_ip "$v" || val_hostname "$v"; }; } \
        || { log_error "PUBLIC_ADDRESS (server address or DNS name used by clients) is required" "value=$v"; err=1; }
    v=$(cfg_get VPN_TYPE openvpn)
    if [[ $v != openvpn ]]; then
        log_error "Architecture A carries OpenVPN only; WireGuard over stunnel is Architecture B (experimental, separate module)" "VPN_TYPE=$v"
        err=1
    fi
    v=$(cfg_get OPENVPN_PROTO tcp)
    [[ $v == tcp ]] || { log_error "OPENVPN_PROTO must be tcp behind stunnel: UDP behind a TCP stunnel listener is forbidden" "value=$v"; err=1; }
    v=$(cfg_get STUNNEL_LOG_FILE "")
    [[ -z $v ]] || val_abs_path "$v" || { log_error "invalid STUNNEL_LOG_FILE" "value=$v"; err=1; }
    val_username "$(_st_user)" || { log_error "invalid STUNNEL_USER"; err=1; }
    val_abs_path "$(_st_dir)" || { log_error "invalid STUNNEL_DIR"; err=1; }
    return "$err"
}

stunnel_describe() {
    cat <<'TXT'
stunnel — TLS entry point of Architecture A
  TCP 443, TLS 1.2/1.3, mutual authentication (client certificates from the issuing CA),
  chain + CRL verification, forwards to OpenVPN (TCP) on 127.0.0.1. Logs at level 5 for the
  access trail. Revocation hook: stunnel_reload_crl.
TXT
}

stunnel_preflight() {
    local rc=0 b v
    pc_begin "stunnel preflight"
    b=$(stunnel_bin)
    if [[ -n $b ]]; then
        v=$("$b" -version 2>&1 | grep -m1 -oE 'stunnel [0-9.]+' | awk '{print $2}')
        if [[ -n $v && $(printf '%s\n5.56\n' "$v" | sort -V | head -n1) == 5.56 ]]; then pc_ok "stunnel $v (>= 5.56: sslVersionMin, ciphersuites, curves)"
        else pc_fail "stunnel >= 5.56 required (found ${v:-unknown})" "" "$b -version"; rc=1; fi
    else
        pc_warn "stunnel not installed yet" "installed by the module" ""
    fi
    if stunnel_validate_config; then pc_ok "configuration values valid"; else pc_fail "invalid configuration values" "see log" ""; rc=1; fi
    if [[ -n $(cfg_get STUNNEL_LOG_FILE "") && $(cfg_get ACCESS_ENABLED yes) == yes ]]; then
        pc_warn "STUNNEL_LOG_FILE set: the access trail parses syslog/journald only" "stunnel sessions will not be traced" \
            "leave STUNNEL_LOG_FILE empty"
    fi
    if pki_is_initialized; then pc_ok "PKI initialized"; else pc_fail "PKI not initialized" "" "configure.sh --module certificates"; rc=1; fi
    case "$(_st_init)" in
        systemd|openrc|sysvinit|runit) pc_ok "init system: $(_st_init)" ;;
        *) pc_fail "unsupported init system: $(_st_init)" "no service integration for it" ""; rc=1 ;;
    esac
    if net_port_in_use tcp "$(cfg_get STUNNEL_ACCEPT_PORT 443)" && ! _st_running; then
        pc_fail "TCP port $(cfg_get STUNNEL_ACCEPT_PORT 443) already used by another service" "port conflict" \
            "ss -ltnp 'sport = :$(cfg_get STUNNEL_ACCEPT_PORT 443)'"
        rc=1
    fi
    pc_end || rc=1
    return "$rc"
}

stunnel_plan() {
    cat <<TXT
Plan — stunnel (Architecture A)
  package          -> $(pkg_name stunnel 2>/dev/null || echo stunnel) (if missing)
  account          -> $(_st_user) (system account, no shell, no home)
  certificate      -> $STUNNEL_SERVER_CERT, profile stunnel_server, SAN $(_st_san) $( [[ -f $(pki_dir)/issued/$STUNNEL_SERVER_CERT/cert.pem ]] && echo "(exists: reused)")
  configuration    -> $(_st_conf) (accept $(cfg_get STUNNEL_ACCEPT_ADDR):$(cfg_get STUNNEL_ACCEPT_PORT) -> 127.0.0.1:$(cfg_get OPENVPN_PORT), $(cfg_get STUNNEL_TLS_MIN)+, mutual TLS, CRL)
  service          -> $STUNNEL_SERVICE ($(_st_init))
  existing files   -> backed up in $SVS_BACKUP_DIR/$SVS_OP_ID before any change
TXT
}

_st_ensure_cert() {
    local c
    c="$(pki_dir)/issued/$STUNNEL_SERVER_CERT/cert.pem"
    if [[ -f $c ]] && pki_verify "$c" sslserver; then
        if ! openssl x509 -in "$c" -noout -ext subjectAltName 2>/dev/null | grep -q "$(cfg_get PUBLIC_ADDRESS)"; then
            log_warn "server certificate SAN does not contain PUBLIC_ADDRESS: revoke $STUNNEL_SERVER_CERT to reissue" \
                "public=$(cfg_get PUBLIC_ADDRESS)"
        fi
        return 0
    fi
    SVS_SAN="$(_st_san)" pki_issue "$STUNNEL_SERVER_CERT" stunnel_server
}

_st_ensure_user() {
    local u
    u=$(_st_user)
    getent passwd "$u" >/dev/null 2>&1 && return 0
    if [[ $SVS_DRY_RUN == 1 ]]; then log_info "dry-run: would create system account" "user=$u"; return 0; fi
    local nologin
    nologin=$(command -v nologin || echo /sbin/nologin)
    if command -v useradd >/dev/null 2>&1; then useradd --system --no-create-home --home-dir /nonexistent --shell "$nologin" "$u"
    elif command -v adduser >/dev/null 2>&1; then adduser -S -D -H -s "$nologin" "$u"   # BusyBox (Alpine)
    else log_error "cannot create system account (no useradd/adduser)"; return 1; fi
    (umask 077; mkdir -p "$SVS_STATE/stunnel"; echo "$u" > "$SVS_STATE/stunnel/created-user")
    log_info "system account created" "user=$u"
}

_st_group() { id -gn "$(_st_user)" 2>/dev/null || _st_user; }

# stunnel_render_server OUT — render the server configuration for the detected init system
# shellcheck disable=SC2034 # locals are template variables read by tpl_render
stunnel_render_server() {
    local out="$1" init logf
    init=$(_st_init) logf=$(cfg_get STUNNEL_LOG_FILE "")
    local ST_FOREGROUND ST_PID_LINE ST_USER ST_GROUP ST_SYSLOG ST_OUTPUT_LINE ST_DIR \
          STUNNEL_ACCEPT_ADDR STUNNEL_ACCEPT_PORT OPENVPN_PORT STUNNEL_TLS_MIN STUNNEL_CIPHERS \
          STUNNEL_CIPHERSUITES STUNNEL_TIMEOUT_IDLE
    case "$init" in
        systemd|runit) ST_FOREGROUND=quiet ST_PID_LINE="pid =" ;;
        *)             ST_FOREGROUND=no    ST_PID_LINE="pid = $(_st_pidfile)" ;;
    esac
    ST_USER=$(_st_user) ST_GROUP=$(_st_group) ST_DIR=$(_st_dir)
    if [[ -n $logf ]]; then ST_SYSLOG=no ST_OUTPUT_LINE="output = $logf"
    else ST_SYSLOG=yes ST_OUTPUT_LINE="; output: syslog (journald), parsed by the access trail"; fi
    STUNNEL_ACCEPT_ADDR=$(cfg_get STUNNEL_ACCEPT_ADDR 0.0.0.0) STUNNEL_ACCEPT_PORT=$(cfg_get STUNNEL_ACCEPT_PORT 443)
    OPENVPN_PORT=$(cfg_get OPENVPN_PORT 1194) STUNNEL_TLS_MIN=$(cfg_get STUNNEL_TLS_MIN TLSv1.2)
    STUNNEL_CIPHERS=$(cfg_get STUNNEL_CIPHERS) STUNNEL_CIPHERSUITES=$(cfg_get STUNNEL_CIPHERSUITES)
    STUNNEL_TIMEOUT_IDLE=$(cfg_get STUNNEL_TIMEOUT_IDLE 600)
    tpl_render "$SVS_ROOT/templates/stunnel/server.conf.tpl" "$out" ST_FOREGROUND ST_PID_LINE ST_USER ST_GROUP \
        ST_SYSLOG ST_OUTPUT_LINE ST_DIR STUNNEL_ACCEPT_ADDR STUNNEL_ACCEPT_PORT OPENVPN_PORT STUNNEL_TLS_MIN \
        STUNNEL_CIPHERS STUNNEL_CIPHERSUITES STUNNEL_TIMEOUT_IDLE
}

# _st_render_init — install the service integration for the detected init system
# shellcheck disable=SC2034 # locals are template variables read by tpl_render
_st_render_init() {
    local init out bin
    init=$(_st_init) out=$(tmp_make) bin=$(stunnel_bin)
    [[ -n $bin || $SVS_DRY_RUN == 1 ]] || { log_error "stunnel binary not found"; return 1; }
    bin=${bin:-/usr/bin/stunnel}
    local ST_BIN="$bin" ST_CONF ST_USER SVC_NAME="$STUNNEL_SERVICE" SVC_DESC="stunnel TLS entry point (stunnel-vpn-ssh)" \
          SVC_BIN="$bin" SVC_ARGS SVC_PIDFILE SVC_RUNDIR SVC_RUN_OWNER_USER SVC_RUN_OWNER_GROUP
    ST_CONF=$(_st_conf) ST_USER=$(_st_user) SVC_ARGS=$(_st_conf) SVC_PIDFILE=$(_st_pidfile)
    SVC_RUNDIR=$(dirname "$SVC_PIDFILE") SVC_RUN_OWNER_USER=$(_st_user) SVC_RUN_OWNER_GROUP=$(_st_group)
    case "$init" in
        systemd)
            tpl_render "$SVS_ROOT/templates/stunnel/stunnel-svs.service.tpl" "$out" ST_BIN ST_CONF ST_USER
            cfg_install_file "$out" "/etc/systemd/system/$STUNNEL_SERVICE.service" 0644 root:root
            [[ $SVS_DRY_RUN == 1 ]] || systemctl daemon-reload ;;
        openrc)
            tpl_render "$SVS_ROOT/templates/stunnel/init/openrc.tpl" "$out" SVC_DESC SVC_BIN SVC_ARGS SVC_PIDFILE SVC_RUNDIR \
                SVC_RUN_OWNER_USER SVC_RUN_OWNER_GROUP
            cfg_install_file "$out" "/etc/init.d/$STUNNEL_SERVICE" 0755 root:root ;;
        sysvinit)
            tpl_render "$SVS_ROOT/templates/stunnel/init/sysv.tpl" "$out" SVC_NAME SVC_DESC SVC_BIN SVC_ARGS SVC_PIDFILE \
                SVC_RUNDIR SVC_RUN_OWNER_USER SVC_RUN_OWNER_GROUP
            cfg_install_file "$out" "/etc/init.d/$STUNNEL_SERVICE" 0755 root:root ;;
        runit)
            tpl_render "$SVS_ROOT/templates/stunnel/init/runit-run.tpl" "$out" SVC_BIN SVC_ARGS SVC_RUNDIR \
                SVC_RUN_OWNER_USER SVC_RUN_OWNER_GROUP
            cfg_install_file "$out" "/etc/sv/$STUNNEL_SERVICE/run" 0755 root:root ;;
        *) log_error "unsupported init system" "init=$init"; return "$SVS_E_UNSUPPORTED" ;;
    esac
}

_st_running() {
    if svc_is_active "$STUNNEL_SERVICE" 2>/dev/null; then return 0; fi
    pgrep -f -- "stunnel.* $(_st_conf)\$" >/dev/null 2>&1
}

# _st_install_material — certificate, key, chain, CRL into the stunnel directory
_st_install_material() {
    local d p t g
    d=$(_st_dir) p=$(pki_dir) g=$(_st_group) t=$(tmp_make)
    if [[ $SVS_DRY_RUN != 1 ]]; then install -d -m 0750 -o root -g "$g" "$d"; fi
    cat "$p/issued/$STUNNEL_SERVER_CERT/cert.pem" "$p/issuing/ca.crt" > "$t"
    cfg_install_file "$t" "$d/server.crt" 0644 root:root
    _svs_install_secret "$p/issued/$STUNNEL_SERVER_CERT/key.pem" "$d/server.key" 0640 "root:$g"
    cfg_install_file "$p/ca-chain.pem" "$d/ca-chain.pem" 0644 root:root
    cfg_install_file "$p/crl-bundle.pem" "$d/crl.pem" 0644 root:root
}

stunnel_install() {
    require_root
    local was_active=0 conf
    stunnel_preflight || return "$SVS_E_PRECHECK"
    pkg_install stunnel || return "$SVS_E_APPLY"
    _st_running && was_active=1
    _st_ensure_user || return "$SVS_E_APPLY"
    _st_ensure_cert || return "$SVS_E_APPLY"
    _st_install_material || return "$SVS_E_APPLY"
    conf=$(tmp_make)
    stunnel_render_server "$conf" || return "$SVS_E_VALIDATION"
    cfg_install_file "$conf" "$(_st_conf)" 0644 root:root || return "$SVS_E_APPLY"
    _st_render_init || return "$SVS_E_APPLY"
    if [[ $SVS_DRY_RUN == 1 ]]; then log_info "dry-run: service not restarted"; return 0; fi
    svc_enable "$STUNNEL_SERVICE" || return "$SVS_E_APPLY"
    if ((was_active)); then svc_restart "$STUNNEL_SERVICE"; else svc_start "$STUNNEL_SERVICE"; fi || true
    sleep 1
    if ! stunnel_postcheck; then
        if [[ $(cfg_get AUTO_ROLLBACK yes) == yes ]]; then
            log_error "post-checks failed: rolling back this operation" "op=$SVS_OP_ID"
            # stop first: the rollback may remove the init script that stops the service
            ((was_active)) || svc_stop "$STUNNEL_SERVICE" || true
            bk_rollback "$SVS_OP_ID"
            if ((was_active)); then svc_restart "$STUNNEL_SERVICE" || true; fi
            return "$SVS_E_ROLLEDBACK"
        fi
        return "$SVS_E_POSTCHECK"
    fi
}

stunnel_configure() { stunnel_install "$@"; }

# _st_tls_probe ARGS... — run openssl s_client against the local listener, print its output
_st_tls_probe() {
    echo | timeout 5 openssl s_client -connect "$(_st_check_target):$(cfg_get STUNNEL_ACCEPT_PORT 443)" "$@" 2>&1
}

stunnel_postcheck() {
    local rc=0 d out fp_srv fp_cfg days
    d=$(_st_dir)
    pc_begin "stunnel"
    if [[ $SVS_DRY_RUN == 1 ]]; then pc_info "dry-run: post-checks of the live service skipped"; pc_end; return 0; fi
    if _st_running; then pc_ok "service $STUNNEL_SERVICE running"
    else pc_fail "service $STUNNEL_SERVICE not running" "configuration rejected or port in use" \
            "$(stunnel_bin) $(_st_conf) ; journalctl -u $STUNNEL_SERVICE -n 50"; rc=1; fi
    if net_port_in_use tcp "$(cfg_get STUNNEL_ACCEPT_PORT 443)"; then pc_ok "listening on TCP $(cfg_get STUNNEL_ACCEPT_PORT 443)"
    else pc_fail "nothing listens on TCP $(cfg_get STUNNEL_ACCEPT_PORT 443)" "" "ss -ltnp"; rc=1; fi
    if [[ $(openssl x509 -in "$d/server.crt" -noout -pubkey 2>/dev/null) == "$(openssl pkey -in "$d/server.key" -pubout 2>/dev/null)" ]]; then
        pc_ok "server certificate matches its private key"
    else pc_fail "server certificate and key do not match" "" "openssl x509 -noout -pubkey -in $d/server.crt"; rc=1; fi
    if openssl verify -CAfile "$d/ca-chain.pem" -CRLfile "$d/crl.pem" -crl_check_all -purpose sslserver \
            <(openssl x509 -in "$d/server.crt") >/dev/null 2>&1; then
        pc_ok "server certificate valid (chain, CRL, serverAuth)"
    else pc_fail "server certificate does not verify" "expired or revoked" "openssl verify -CAfile $d/ca-chain.pem $d/server.crt"; rc=1; fi
    if openssl x509 -in "$d/server.crt" -noout -ext subjectAltName 2>/dev/null | grep -q "$(cfg_get PUBLIC_ADDRESS)"; then
        pc_ok "certificate SAN contains $(cfg_get PUBLIC_ADDRESS)"
    else pc_warn "certificate SAN does not contain PUBLIC_ADDRESS" "clients with checkHost/checkIP will refuse it" ""; fi
    if cmp -s "$d/crl.pem" "$(pki_dir)/crl-bundle.pem"; then
        days=$(pki_crl_days_left)
        if (( days > $(cfg_get PKI_CRL_WARN_DAYS 7) )); then pc_ok "CRL installed and current ($days days left)"
        else pc_warn "CRL expires in $days day(s)" "" "configure.sh --refresh-crl"; fi
    else pc_fail "installed CRL differs from the PKI CRL" "revocations not applied" "configure.sh --refresh-crl"; rc=1; fi
    if [[ $(stat -c '%a' "$d/server.key") == 640 ]]; then pc_ok "private key mode 0640 (root:$(_st_group))"
    else pc_fail "private key mode $(stat -c %a "$d/server.key")" "" "ls -l $d/server.key"; rc=1; fi
    if _st_running; then
        fp_cfg=$(openssl x509 -in "$d/server.crt" -noout -fingerprint -sha256 | cut -d= -f2)
        fp_srv=$(_st_tls_probe -showcerts | openssl x509 -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2)
        if [[ -n $fp_srv && $fp_srv == "$fp_cfg" ]]; then pc_ok "listener presents the expected certificate"
        else pc_fail "listener presents another certificate (or no TLS)" "" "openssl s_client -connect $(_st_check_target):$(cfg_get STUNNEL_ACCEPT_PORT)"; rc=1; fi
        out=$(_st_tls_probe -tls1_3 -quiet)
        if grep -qiE 'certificate required|alert number 116|handshake failure' <<< "$out"; then
            pc_ok "TLS 1.3 without client certificate refused (mutual TLS enforced)"
        else pc_fail "TLS without client certificate was not refused" "requireCert not effective" "openssl s_client -tls1_3 ..."; rc=1; fi
        out=$(_st_tls_probe -tls1_2 -quiet)
        if grep -qiE 'handshake failure|alert number 40|certificate required' <<< "$out" || [[ $(cfg_get STUNNEL_TLS_MIN) == TLSv1.3 ]]; then
            pc_ok "TLS 1.2 without client certificate refused"
        else pc_fail "TLS 1.2 without client certificate not refused" "" ""; rc=1; fi
        out=$(_st_tls_probe -tls1_1 -cipher 'DEFAULT@SECLEVEL=0' -quiet)
        if grep -qiE 'no protocols available|unsupported protocol|alert|wrong version|handshake failure|errno' <<< "$out" \
                && ! grep -q 'Protocol *: TLSv1.1' <<< "$out"; then
            pc_ok "TLS 1.1 refused"
        else pc_fail "TLS 1.1 handshake was not refused" "" "openssl s_client -tls1_1 ..."; rc=1; fi
    fi
    if net_port_in_use tcp "$(cfg_get OPENVPN_PORT 1194)"; then pc_ok "backend 127.0.0.1:$(cfg_get OPENVPN_PORT) reachable"
    else pc_warn "backend OpenVPN 127.0.0.1:$(cfg_get OPENVPN_PORT) not listening" "openvpn module not installed or stopped" "configure.sh --module openvpn"; fi
    if grep -q '^debug = 5' "$(_st_conf)"; then pc_ok "log level 5 (access trail)"; else pc_warn "log level below 5: access trail incomplete" "" ""; fi
    pc_end || rc=1
    return "$rc"
}

# stunnel_reload_crl — hook: install the current CRL bundle and reload stunnel
stunnel_reload_crl() {
    local d
    d=$(_st_dir)
    if [[ ! -f $(_st_conf) ]]; then log_info "stunnel not installed: nothing to reload"; return 0; fi
    cfg_install_file "$(pki_dir)/crl-bundle.pem" "$d/crl.pem" 0644 root:root || { pc_fail "CRL not installed for stunnel" "" ""; return 1; }
    [[ $SVS_DRY_RUN == 1 ]] && return 0
    if ! _st_running; then pc_warn "stunnel not running: new CRL will be used at next start" "" ""; return 0; fi
    svc_reload "$STUNNEL_SERVICE" || { pc_fail "stunnel reload failed" "" "journalctl -u $STUNNEL_SERVICE"; return 1; }
    sleep 1
    if _st_running && cmp -s "$d/crl.pem" "$(pki_dir)/crl-bundle.pem"; then pc_ok "stunnel reloaded with the new CRL"
    else pc_fail "stunnel not running after reload" "" "journalctl -u $STUNNEL_SERVICE"; return 1; fi
}

# stunnel_export_client NAME OUTDIR [CLIENT_DIR] — stunnel client configuration + files (0600)
# shellcheck disable=SC2034 # locals are template variables read by tpl_render
stunnel_export_client() {
    local name="$1" outdir="$2" cdir="${3:-$(cfg_get STUNNEL_CLIENT_DIR /etc/stunnel/svs-client)}" p cert f
    val_name "$name" || { log_error "invalid client name" "name=$name"; return "$SVS_E_USAGE"; }
    val_abs_path "$cdir" || { log_error "invalid client directory" "dir=$cdir"; return "$SVS_E_USAGE"; }
    stunnel_validate_config || return "$SVS_E_VALIDATION"
    p=$(pki_dir) cert="$p/issued/$name/cert.pem"
    [[ -f $cert ]] || { log_error "no certificate for this client" "name=$name"; return 1; }
    pki_verify "$cert" sslclient || { log_error "client certificate is revoked, expired or not a client certificate" "name=$name"; return 1; }
    (umask 077; mkdir -p "$outdir")
    local CLIENT_NAME="$name" CLIENT_DIR="$cdir" GENERATED PUBLIC_ADDRESS STUNNEL_ACCEPT_PORT STUNNEL_CLIENT_LOCAL_PORT \
          STUNNEL_TLS_MIN STUNNEL_CIPHERS STUNNEL_CIPHERSUITES STUNNEL_TIMEOUT_IDLE CLIENT_CHECK_LINE
    GENERATED=$(date -u +%FT%TZ) PUBLIC_ADDRESS=$(cfg_get PUBLIC_ADDRESS)
    STUNNEL_ACCEPT_PORT=$(cfg_get STUNNEL_ACCEPT_PORT 443) STUNNEL_CLIENT_LOCAL_PORT=$(cfg_get STUNNEL_CLIENT_LOCAL_PORT 11194)
    STUNNEL_TLS_MIN=$(cfg_get STUNNEL_TLS_MIN TLSv1.2) STUNNEL_CIPHERS=$(cfg_get STUNNEL_CIPHERS)
    STUNNEL_CIPHERSUITES=$(cfg_get STUNNEL_CIPHERSUITES) STUNNEL_TIMEOUT_IDLE=$(cfg_get STUNNEL_TIMEOUT_IDLE 600)
    if val_ip "$PUBLIC_ADDRESS"; then CLIENT_CHECK_LINE="checkIP = $PUBLIC_ADDRESS"; else CLIENT_CHECK_LINE="checkHost = $PUBLIC_ADDRESS"; fi
    (
        umask 077
        tpl_render "$SVS_ROOT/templates/stunnel/client.conf.tpl" "$outdir/stunnel-svs-client.conf" CLIENT_NAME CLIENT_DIR \
            GENERATED PUBLIC_ADDRESS STUNNEL_ACCEPT_PORT STUNNEL_CLIENT_LOCAL_PORT STUNNEL_TLS_MIN STUNNEL_CIPHERS \
            STUNNEL_CIPHERSUITES STUNNEL_TIMEOUT_IDLE CLIENT_CHECK_LINE
        cp "$cert" "$outdir/$name.crt"
        cp "$p/ca-chain.pem" "$outdir/ca-chain.pem"
        if [[ -f $p/issued/$name/key.pem ]]; then cp "$p/issued/$name/key.pem" "$outdir/$name.key"
        else printf 'The private key of %s was generated on the client: install it as %s/%s.key\n' "$name" "$cdir" "$name" > "$outdir/KEY-NOT-INCLUDED.txt"; fi
    ) || return 1
    for f in stunnel-svs-client.conf "$name.crt" ca-chain.pem "$name.key" KEY-NOT-INCLUDED.txt; do
        [[ -f $outdir/$f ]] && chmod 0600 "$outdir/$f"
    done
    log_info "stunnel client configuration exported" "name=$name" "dir=$outdir"
}

stunnel_status() {
    printf '  '; svc_status "$STUNNEL_SERVICE" 2>/dev/null || echo "$STUNNEL_SERVICE: unknown"
    [[ -f $(_st_conf) ]] && echo "  configuration: $(_st_conf)"
}

stunnel_uninstall() {
    require_root
    local f u
    if [[ $SVS_DRY_RUN != 1 ]]; then
        svc_stop "$STUNNEL_SERVICE" 2>/dev/null || true
        svc_disable "$STUNNEL_SERVICE" 2>/dev/null || true
    fi
    for f in "$(_st_conf)" "$(_st_dir)/server.crt" "$(_st_dir)/server.key" "$(_st_dir)/ca-chain.pem" "$(_st_dir)/crl.pem" \
             "/etc/systemd/system/$STUNNEL_SERVICE.service" "/etc/init.d/$STUNNEL_SERVICE" "/etc/sv/$STUNNEL_SERVICE/run"; do
        cfg_remove_file "$f"
    done
    if [[ $SVS_DRY_RUN != 1 ]]; then
        rmdir "$(_st_dir)" "/etc/sv/$STUNNEL_SERVICE" 2>/dev/null || true
        [[ $(svc_detect_init) == systemd ]] && systemctl daemon-reload
        if [[ -f $SVS_STATE/stunnel/created-user ]]; then
            u=$(cat "$SVS_STATE/stunnel/created-user")
            userdel "$u" 2>/dev/null || deluser "$u" 2>/dev/null || true
            rm -f "$SVS_STATE/stunnel/created-user"
        fi
    fi
    log_info "stunnel configuration removed (package and PKI certificates kept; rollback: $SVS_OP_ID)"
}
