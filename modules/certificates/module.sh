#!/usr/bin/env bash
# modules/certificates/module.sh — PKI module: X.509 CA, SSH CA, WireGuard identities,
# and the identity lifecycle (create / revoke / list) used by configure.sh.

# shellcheck source=modules/certificates/pki.sh
source "$SVS_ROOT/modules/certificates/pki.sh"
# shellcheck source=modules/certificates/sshca.sh
source "$SVS_ROOT/modules/certificates/sshca.sh"
# shellcheck source=modules/certificates/wgid.sh
source "$SVS_ROOT/modules/certificates/wgid.sh"

certificates_describe() {
    cat <<'TXT'
certificates — identities for every layer
  X.509 two-tier CA (openssl ca): stunnel/OpenVPN server and client certificates, CRL bundle
  SSH CA: short-lived user certificates (key ID name@host), host certificates, KRL
  WireGuard: server key, peer keys + preshared keys, address allocation (keys are not certificates)
TXT
}

certificates_preflight() {
    local rc=0 v
    pc_begin "certificates preflight"
    v=$(openssl version 2>/dev/null | awk '{print $2}')
    if [[ -n $v && $(printf '%s\n1.1.1\n' "$v" | sort -V | head -n1) == 1.1.1 ]]; then pc_ok "OpenSSL $v (>= 1.1.1)"
    else pc_fail "OpenSSL >= 1.1.1 required (found: ${v:-none})" "" "openssl version"; rc=1; fi
    if command -v ssh-keygen >/dev/null 2>&1; then pc_ok "ssh-keygen available"
    else pc_fail "ssh-keygen missing" "openssh-client not installed" "command -v ssh-keygen"; rc=1; fi
    if [[ $(cfg_get VPN_TYPE openvpn) == wireguard ]]; then
        if command -v wg >/dev/null 2>&1; then pc_ok "wg available"; else pc_fail "wg missing" "wireguard-tools not installed" ""; rc=1; fi
    fi
    pc_end || rc=1
    return "$rc"
}

certificates_plan() {
    cat <<TXT
Plan — certificates
  X.509 PKI     -> $(pki_dir) (0700): $(pki_is_initialized && echo "already initialized (unchanged)" || echo "create root CA ($(cfg_get PKI_CA_CURVE), $(cfg_get PKI_ROOT_DAYS) d) + issuing CA ($(cfg_get PKI_ISSUING_DAYS) d), CRLs")
  SSH CA        -> $(sshca_dir) (0700): $(sshca_is_initialized && echo "already initialized (unchanged)" || echo "create user CA + host CA ($(cfg_get SSH_CA_KEY_TYPE)), empty KRL")
  WireGuard     -> $(wg_dir): $([[ $(cfg_get VPN_TYPE) == wireguard ]] && echo "server key" || echo "skipped (VPN_TYPE=$(cfg_get VPN_TYPE))")
  Existing CA material is never overwritten.
TXT
}

certificates_install() {
    require_root
    certificates_preflight || return "$SVS_E_PRECHECK"
    if [[ $SVS_DRY_RUN != 1 ]]; then (umask 077; mkdir -p "$SVS_STATE"); chmod 0700 "$SVS_STATE"; fi
    pki_init || return "$SVS_E_APPLY"
    sshca_init || return "$SVS_E_APPLY"
    if [[ $(cfg_get VPN_TYPE openvpn) == wireguard ]]; then wg_server_init || return "$SVS_E_APPLY"; fi
    _cert_install_crl_refresh || return "$SVS_E_APPLY"
    certificates_postcheck
}

# Scheduled CRL refresh: an expired CRL makes stunnel/OpenVPN refuse every client.
_cert_crl_units=(/etc/systemd/system/svs-crl-refresh.service /etc/systemd/system/svs-crl-refresh.timer /etc/cron.d/svs-crl-refresh)
_cert_render() {  # _cert_render TEMPLATE DEST
    local out
    out=$(tmp_make)
    # consumed by tpl_render through indirection
    # shellcheck disable=SC2034
    local SVS_DOC_DIR="$SVS_ROOT/docs" PKI_CRL_DAYS
    # shellcheck disable=SC2034
    PKI_CRL_DAYS=$(cfg_get PKI_CRL_DAYS 30)
    tpl_render "$SVS_ROOT/templates/certificates/$1" "$out" SVS_STATE SVS_ROOT SVS_DOC_DIR PKI_CRL_DAYS || return 1
    cfg_install_file "$out" "$2" 0644 root:root
}
_cert_install_crl_refresh() {
    case "$(svc_detect_init)" in
        systemd)
            _cert_render svs-crl-refresh.service.tpl /etc/systemd/system/svs-crl-refresh.service || return 1
            _cert_render svs-crl-refresh.timer.tpl /etc/systemd/system/svs-crl-refresh.timer || return 1
            if [[ $SVS_DRY_RUN != 1 ]]; then systemctl daemon-reload && systemctl enable --now svs-crl-refresh.timer; fi ;;
        *)
            if [[ -d $(sysroot /etc/cron.d) ]]; then _cert_render svs-crl-refresh.cron.tpl /etc/cron.d/svs-crl-refresh || return 1
            else log_warn "no systemd and no /etc/cron.d: schedule 'configure.sh --refresh-crl' daily yourself"; fi ;;
    esac
}

certificates_configure() { certificates_install "$@"; }

_cert_mode_check() {  # _cert_mode_check PATH EXPECTED LABEL
    local m
    m=$(stat -c %a "$1" 2>/dev/null || echo missing)
    if [[ $m == "$2" ]]; then pc_ok "$3 mode $2"; else pc_fail "$3 mode is $m (expected $2)" "" "ls -l $1"; return 1; fi
}

certificates_postcheck() {
    local rc=0 d days
    pc_begin "certificates"
    if [[ $SVS_DRY_RUN == 1 ]]; then pc_info "dry-run: post-checks skipped"; pc_end; return 0; fi
    d=$(pki_dir)
    _cert_mode_check "$d" 700 "PKI directory" || rc=1
    _cert_mode_check "$d/issuing/private/ca.key" 400 "issuing CA key" || rc=1
    if [[ -f $d/root/private/ca.key ]]; then _cert_mode_check "$d/root/private/ca.key" 400 "root CA key" || rc=1
    else pc_warn "root CA key is offline" "moved with pki_root_offline" "root CRL refresh needs the key"; fi
    if openssl verify -CAfile "$d/root/ca.crt" "$d/issuing/ca.crt" >/dev/null 2>&1; then pc_ok "issuing CA chains to root CA"
    else pc_fail "issuing CA does not verify against the root" "" "openssl verify -CAfile $d/root/ca.crt $d/issuing/ca.crt"; rc=1; fi
    if openssl x509 -in "$d/issuing/ca.crt" -noout -text | grep -q 'CA:TRUE, pathlen:0'; then pc_ok "issuing CA constrained (pathlen:0)"
    else pc_fail "issuing CA lacks pathlen:0" "" ""; rc=1; fi
    if openssl crl -in "$d/crl-bundle.pem" -noout >/dev/null 2>&1; then
        days=$(pki_crl_days_left)
        if (( days < 0 )); then pc_fail "issuing CRL expired" "CRL not refreshed" "configure.sh --refresh-crl"; rc=1
        elif (( days <= $(cfg_get PKI_CRL_WARN_DAYS 7) )); then pc_warn "issuing CRL expires in $days day(s)" "" "configure.sh --refresh-crl"
        else pc_ok "CRL bundle valid ($days days left)"; fi
    else pc_fail "CRL bundle missing or invalid" "" "ls -l $d/crl-bundle.pem"; rc=1; fi
    if sshca_is_initialized; then
        _cert_mode_check "$(sshca_dir)/user_ca" 600 "SSH user CA key" || rc=1
        if ssh-keygen -Q -f "$(sshca_dir)/krl" "$(sshca_dir)/host_ca.pub" >/dev/null 2>&1; then pc_ok "KRL readable"
        else pc_fail "KRL unreadable" "" "ssh-keygen -Q -f $(sshca_dir)/krl <pubkey>"; rc=1; fi
    fi
    case "$(svc_detect_init)" in
        systemd)
            if systemctl is-enabled svs-crl-refresh.timer >/dev/null 2>&1; then pc_ok "CRL refresh timer enabled"
            else pc_fail "CRL refresh timer not enabled" "CRL will expire" "systemctl status svs-crl-refresh.timer"; rc=1; fi ;;
        *)
            if [[ -f $(sysroot /etc/cron.d/svs-crl-refresh) ]]; then pc_ok "CRL refresh cron job present"
            else pc_warn "no scheduled CRL refresh" "" "configure.sh --refresh-crl must run before the CRL expires"; fi ;;
    esac
    if [[ -s $(wg_dir)/server/private.key ]]; then _cert_mode_check "$(wg_dir)/server/private.key" 600 "WireGuard server key" || rc=1; fi
    if git -C "$SVS_ROOT" rev-parse >/dev/null 2>&1 && [[ $(realpath "$SVS_STATE") == "$(realpath "$SVS_ROOT")"/* ]]; then
        pc_fail "state directory is inside the Git repository" "private keys would be exposed" "set SVS_STATE outside $SVS_ROOT"; rc=1
    else pc_ok "private material stored outside the repository"; fi
    pc_end || rc=1
    return "$rc"
}

certificates_status() {
    pki_is_initialized && echo "  X.509 PKI: initialized ($(awk -F'\t' '$1=="V"' "$(pki_dir)/issuing/index.txt" | wc -l) valid certificates, CRL $(pki_crl_days_left) days left)" \
        || echo "  X.509 PKI: not initialized"
    sshca_is_initialized && echo "  SSH CA: initialized ($(wc -l < "$(sshca_dir)/issued.tsv") certificates issued)" || echo "  SSH CA: not initialized"
}

certificates_uninstall() {
    local f
    if [[ $(svc_detect_init) == systemd && $SVS_DRY_RUN != 1 ]]; then systemctl disable --now svs-crl-refresh.timer 2>/dev/null || true; fi
    for f in "${_cert_crl_units[@]}"; do [[ -e $f ]] && cfg_remove_file "$f"; done
    [[ $(svc_detect_init) == systemd && $SVS_DRY_RUN != 1 ]] && systemctl daemon-reload
    log_warn "the PKI is never removed automatically (revocation history and CA keys are evidence)." \
        "pki=$(pki_dir)" "sshca=$(sshca_dir)"
    return 0
}

# ------------------------------------------------------------------ identity lifecycle

# _id_apply_live HOOK ARGS — call a running-service hook if the service module is loaded
_id_apply_live() {
    local hook="$1"; shift
    if declare -F "$hook" >/dev/null; then "$hook" "$@"
    else pc_warn "$hook not applied to running services" "service module not installed yet" "redeploy the service module"; fi
}

# id_create_client NAME [options] — see configure.sh --help
id_create_client() {
    local name="$1"; shift
    local vpn csr="" wgpub="" sshpub="" principals="" validity="" chost="unknown" src="" rc=0
    vpn=$(cfg_get VPN_TYPE openvpn)
    while (($#)); do
        case "$1" in
            --vpn) vpn="${2:-}"; shift ;;
            --csr) csr="${2:-}"; shift ;;
            --wg-pubkey) wgpub="${2:-}"; shift ;;
            --ssh-pubkey) sshpub="${2:-}"; shift ;;
            --principals) principals="${2:-}"; shift ;;
            --validity) validity="${2:-}"; shift ;;
            --client-host) chost="${2:-}"; shift ;;
            --source-address) src="${2:-}"; shift ;;
            *) log_error "unknown option for --create-client" "option=$1"; return "$SVS_E_USAGE" ;;
        esac
        shift
    done
    val_name "$name" || { log_error "invalid client name" "name=$name"; return "$SVS_E_USAGE"; }
    val_choice "$vpn" openvpn wireguard none || { log_error "invalid --vpn" "vpn=$vpn"; return "$SVS_E_USAGE"; }
    pc_begin "create client $name"
    case "$vpn" in
        openvpn)
            if pki_issue "$name" openvpn_client "$csr"; then
                if [[ $SVS_DRY_RUN == 1 ]]; then pc_info "dry-run"
                elif pki_verify "$(pki_dir)/issued/$name/cert.pem" sslclient; then pc_ok "X.509 client certificate verifies (chain, CRL, clientAuth)"
                else pc_fail "issued certificate does not verify" "" "openssl verify ..."; rc=1; fi
            else pc_fail "X.509 certificate not issued" "see log" ""; rc=1; fi ;;
        wireguard)
            [[ -s $(wg_dir)/server/public.key ]] || wg_server_init || rc=1
            if wg_peer_create "$name" "$wgpub"; then pc_ok "WireGuard peer registered ($(cat "$(wg_dir)/peers/$name.addr" 2>/dev/null))"
                _id_apply_live wireguard_add_peer "$name"
            else pc_fail "WireGuard peer not created" "see log" ""; rc=1; fi ;;
    esac
    if [[ -n $sshpub ]]; then
        if sshca_sign_user "$name" "$sshpub" "$principals" "$validity" "$chost" "$src" >/dev/null; then pc_ok "SSH user certificate signed"
        else pc_fail "SSH certificate not signed" "see log" ""; rc=1; fi
    fi
    pc_end || rc=1
    return "$rc"
}

# id_revoke_client NAME [REASON] — revoke EVERY credential of NAME, then verify
id_revoke_client() {
    local name="$1" reason="${2:-unspecified}" any=0 rc=0 r
    val_name "$name" || { log_error "invalid client name" "name=$name"; return "$SVS_E_USAGE"; }
    pc_begin "revoke client $name"
    if pki_is_initialized; then
        pki_revoke "$name" "$reason"; r=$?
        case $r in
            0) any=1
               if [[ $SVS_DRY_RUN != 1 ]]; then
                   if [[ -f $(pki_dir)/issued/$name/cert.pem ]] && ! pki_verify "$(pki_dir)/issued/$name/cert.pem"; then
                       pc_ok "X.509 certificate rejected by chain+CRL verification"
                   else pc_fail "revoked certificate still verifies" "" ""; rc=1; fi
               fi
               _id_apply_live stunnel_reload_crl
               _id_apply_live openvpn_kill_client "$name" ;;
            2) pc_info "no active X.509 certificate" ;;
            *) pc_fail "X.509 revocation failed" "" ""; rc=1 ;;
        esac
    fi
    if sshca_is_initialized; then
        sshca_revoke "$name"; r=$?
        case $r in
            0) any=1
               local c
               for c in "$(sshca_dir)/issued/$name"/*-cert.pub; do
                   [[ -f $c && $SVS_DRY_RUN != 1 ]] || continue
                   if sshca_key_revoked "$c"; then pc_ok "SSH certificate $(basename "$c") in KRL"
                   else pc_fail "SSH certificate $(basename "$c") not in KRL" "" ""; rc=1; fi
               done
               _id_apply_live openssh_reload_krl ;;
            2) pc_info "no SSH certificate" ;;
            *) pc_fail "SSH revocation failed" "" ""; rc=1 ;;
        esac
    fi
    wg_peer_revoke "$name"; r=$?
    case $r in
        0) any=1; pc_ok "WireGuard peer removed from the registry"; _id_apply_live wireguard_remove_peer "$name" ;;
        2) pc_info "no WireGuard peer" ;;
        *) pc_fail "WireGuard revocation failed" "" ""; rc=1 ;;
    esac
    ((any)) || { pc_fail "nothing to revoke for $name" "unknown identity" "configure.sh --list-certificates"; rc=1; }
    pc_end || rc=1
    return "$rc"
}

id_list() {
    echo "== X.509 certificates"
    if pki_is_initialized; then pki_list --all; else echo "  (PKI not initialized)"; fi
    echo; echo "== SSH certificates"
    if sshca_is_initialized; then sshca_list; else echo "  (SSH CA not initialized)"; fi
    echo; echo "== WireGuard peers"
    wg_peer_list
}
