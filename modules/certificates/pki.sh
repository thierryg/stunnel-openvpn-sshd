#!/usr/bin/env bash
# modules/certificates/pki.sh — X.509 PKI on `openssl ca` (ADR-003).
#
# Layout ($SVS_PKI_DIR, default $SVS_STATE/pki, 0700):
#   root/      ca.crt, private/ca.key (0400), index.txt, serial, crlnumber, crl.pem, openssl.cnf
#   issuing/   same layout, signed by root (pathlen:0)
#   ca-chain.pem          issuing + root certificates
#   crl-bundle.pem        issuing CRL + root CRL (stunnel CRLfile / OpenVPN crl-verify, CRL_CHECK_ALL)
#   issued/<name>/        cert.pem, key.pem (0600, only when generated here), chain.pem,
#                         profile, pubkey.sha256
#   pubkeys.sha256        "<sha256 of SubjectPublicKeyInfo> <name>" — every key ever certified
#
# Profiles: stunnel_server openvpn_server stunnel_client openvpn_client
# Private keys never leave this tree unless exported explicitly; they never reach the logs.
# Optional protection of the root key: SVS_PKI_ROOT_PASSFILE=<file> (passphrase read from a
# file, never from the command line). The root key can be moved offline after initialization
# (pki_root_offline); the issuing CA keeps working, root CRL refreshes then need the key back.

PKI_PROFILES=(stunnel_server openvpn_server stunnel_client openvpn_client)

pki_dir() { printf '%s' "${SVS_PKI_DIR:-$SVS_STATE/pki}"; }

_pki_cnf() { printf '%s/%s/openssl.cnf' "$(pki_dir)" "$1"; }

# _pki_ossl ARGS... — openssl with SVS_SAN always defined (config expansion) and a private umask
_pki_ossl() { (umask 077; SVS_SAN="${SVS_SAN:-DNS:unused.invalid}" openssl "$@"); }

_pki_root_pass_args() {
    if [[ -n ${SVS_PKI_ROOT_PASSFILE:-} ]]; then
        [[ -r $SVS_PKI_ROOT_PASSFILE ]] || { log_error "root passphrase file not readable"; return 1; }
        printf '%s\n' "-passin" "file:$SVS_PKI_ROOT_PASSFILE"
    fi
}

_pki_ca_layout() {  # _pki_ca_layout NAME LABEL LEAF_DAYS CRL_DAYS
    local name="$1" d
    d="$(pki_dir)/$name"
    (umask 077; mkdir -p "$d/private" "$d/newcerts")
    chmod 0700 "$d" "$d/private"
    [[ -f $d/index.txt ]] || : > "$d/index.txt"
    [[ -f $d/index.txt.attr ]] || echo "unique_subject = no" > "$d/index.txt.attr"
    [[ -f $d/serial ]] || openssl rand -hex 16 > "$d/serial"
    [[ -f $d/crlnumber ]] || echo 1000 > "$d/crlnumber"
    # shellcheck disable=SC2034 # template variables
    local CA_LABEL="$2" CA_DIR="$d" CA_MD LEAF_DAYS="$3" CRL_DAYS="$4"
    CA_MD=$(cfg_get PKI_CA_MD sha384)
    val_choice "$CA_MD" sha256 sha384 sha512 || { log_error "invalid PKI_CA_MD"; return 1; }
    tpl_render "$SVS_ROOT/pki/openssl-ca.cnf.tpl" "$d/openssl.cnf" CA_LABEL CA_DIR CA_MD LEAF_DAYS CRL_DAYS
}

pki_is_initialized() { [[ -s $(pki_dir)/issuing/ca.crt && -s $(pki_dir)/root/ca.crt ]]; }

_pki_subject() {  # _pki_subject CN
    local org
    org=$(cfg_get PKI_ORG STUNNEL-VPN-SSH)
    [[ $org =~ ^[A-Za-z0-9\ ._-]{1,64}$ ]] || { log_error "invalid PKI_ORG"; return 1; }
    printf '/O=%s/CN=%s' "$org" "$1"
}

_pki_spki_sha256() {  # _pki_spki_sha256 CERT_OR_KEY_OR_CSR TYPE(cert|csr|pubkey)
    case "$2" in
        cert) openssl x509 -in "$1" -noout -pubkey ;;
        csr) openssl req -in "$1" -noout -pubkey ;;
        pubkey) cat "$1" ;;
    esac | openssl pkey -pubin -outform DER 2>/dev/null | openssl dgst -sha256 -r | awk '{print $1}'
}

# pki_init — create the root and issuing CAs (idempotent: refuses to overwrite an existing PKI)
pki_init() {
    local root issuing curve pass_args=()
    if pki_is_initialized; then
        log_info "PKI already initialized" "dir=$(pki_dir)"
        return 0
    fi
    if [[ -e $(pki_dir)/root/private/ca.key || -e $(pki_dir)/issuing/private/ca.key ]]; then
        log_error "partial PKI found: refusing to overwrite CA keys; inspect manually" "dir=$(pki_dir)"
        return 1
    fi
    if [[ $SVS_DRY_RUN == 1 ]]; then log_info "dry-run: would create root and issuing CAs" "dir=$(pki_dir)"; return 0; fi
    root="$(pki_dir)/root" issuing="$(pki_dir)/issuing"
    (umask 077; mkdir -p "$(pki_dir)/issued"); chmod 0700 "$(pki_dir)"
    curve=$(cfg_get PKI_CA_CURVE secp384r1)
    val_choice "$curve" secp384r1 prime256v1 secp521r1 || { log_error "invalid PKI_CA_CURVE"; return 1; }
    _pki_ca_layout root "Root CA" "$(cfg_get PKI_ISSUING_DAYS 1825)" "$(cfg_get PKI_ROOT_CRL_DAYS 365)" || return 1
    _pki_ca_layout issuing "Issuing CA" "$(cfg_get PKI_CLIENT_DAYS 365)" "$(cfg_get PKI_CRL_DAYS 30)" || return 1

    # Root CA
    if [[ -n ${SVS_PKI_ROOT_PASSFILE:-} ]]; then
        _pki_ossl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:$curve" -aes256 \
            -pass "file:$SVS_PKI_ROOT_PASSFILE" -out "$root/private/ca.key"
    else
        _pki_ossl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:$curve" -out "$root/private/ca.key"
    fi
    chmod 0400 "$root/private/ca.key"
    mapfile -t pass_args < <(_pki_root_pass_args)
    _pki_ossl req -config "$root/openssl.cnf" -new -x509 -key "$root/private/ca.key" "${pass_args[@]}" \
        -subj "$(_pki_subject "$(cfg_get PKI_ORG STUNNEL-VPN-SSH) Root CA")" -days "$(cfg_get PKI_ROOT_DAYS 3650)" \
        -extensions v3_root_ca -set_serial "0x$(openssl rand -hex 16)" -out "$root/ca.crt" 2>/dev/null \
        || { log_error "root CA creation failed"; return 1; }

    # Issuing CA
    _pki_ossl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:$curve" -out "$issuing/private/ca.key"
    chmod 0400 "$issuing/private/ca.key"
    _pki_ossl req -config "$issuing/openssl.cnf" -new -key "$issuing/private/ca.key" \
        -subj "$(_pki_subject "$(cfg_get PKI_ORG STUNNEL-VPN-SSH) Issuing CA")" -out "$issuing/ca.csr" 2>/dev/null
    _pki_ossl ca -batch -config "$root/openssl.cnf" "${pass_args[@]}" -extensions v3_issuing_ca -notext -rand_serial \
        -days "$(cfg_get PKI_ISSUING_DAYS 1825)" -in "$issuing/ca.csr" -out "$issuing/ca.crt" 2>/dev/null \
        || { log_error "issuing CA signature failed"; return 1; }
    rm -f "$issuing/ca.csr"
    cat "$issuing/ca.crt" "$root/ca.crt" > "$(pki_dir)/ca-chain.pem"
    chmod 0644 "$root/ca.crt" "$issuing/ca.crt" "$(pki_dir)/ca-chain.pem"
    pki_gen_crl all || return 1
    log_info "PKI initialized" "dir=$(pki_dir)" "root=$(openssl x509 -in "$root/ca.crt" -noout -fingerprint -sha256 | cut -d= -f2)"
}

# pki_gen_crl [issuing|all] — regenerate CRLs and the bundle
pki_gen_crl() {
    local which="${1:-issuing}" d pass_args=()
    d=$(pki_dir)
    if [[ $which == all ]]; then
        if [[ ! -r $d/root/private/ca.key ]]; then
            log_warn "root key offline: root CRL not regenerated" "crl=$d/root/crl.pem"
        else
            mapfile -t pass_args < <(_pki_root_pass_args)
            _pki_ossl ca -config "$d/root/openssl.cnf" "${pass_args[@]}" -gencrl -out "$d/root/crl.pem" 2>/dev/null \
                || { log_error "root CRL generation failed"; return 1; }
        fi
    fi
    _pki_ossl ca -config "$d/issuing/openssl.cnf" -gencrl -out "$d/issuing/crl.pem" 2>/dev/null \
        || { log_error "issuing CRL generation failed"; return 1; }
    cat "$d/issuing/crl.pem" "$d/root/crl.pem" > "$d/crl-bundle.pem.tmp"
    chmod 0644 "$d/crl-bundle.pem.tmp" "$d/issuing/crl.pem" "$d/root/crl.pem"
    mv -f "$d/crl-bundle.pem.tmp" "$d/crl-bundle.pem"
    log_info "CRL regenerated" "scope=$which" "next_update=$(openssl crl -in "$d/issuing/crl.pem" -noout -nextupdate | cut -d= -f2)"
}

_pki_require() { pki_is_initialized || { log_error "PKI not initialized (run: configure.sh --module certificates)"; return 1; }; }

_pki_profile_days() {
    case "$1" in
        *_server) cfg_get PKI_SERVER_DAYS 397 ;;
        *) cfg_get PKI_CLIENT_DAYS 365 ;;
    esac
}

# _pki_active_serials NAME — serials of valid (not revoked, not expired) certificates for CN=NAME
_pki_active_serials() {
    local now
    now=$(date -u +%y%m%d%H%M%S)
    # the CA policy may reorder the DN (/CN=x/O=y): extract CN wherever it is
    awk -F'\t' -v cn="$1" -v now="$now" '
        function getcn(dn) { if (match(dn, /\/CN=[^\/]*/)) return substr(dn, RSTART + 4, RLENGTH - 4); return "" }
        $1 == "V" { e = $2; sub(/Z$/, "", e); if (length(e) == 14) e = substr(e, 3)
                    if (getcn($6) == cn && e "" > now "") print $4 }' \
        "$(pki_dir)/issuing/index.txt"
}

_pki_check_key_reuse() {  # _pki_check_key_reuse SHA NAME
    local reg
    reg="$(pki_dir)/pubkeys.sha256"
    if [[ -f $reg ]] && grep -q "^$1 " "$reg"; then
        log_error "public key already certified for another identity or earlier certificate: refusing reuse" \
            "name=$2" "previous=$(grep "^$1 " "$reg" | head -n1 | cut -d' ' -f2)"
        return 1
    fi
}

# pki_issue NAME PROFILE [CSR_FILE] — issue a certificate.
#   Without CSR: a new P-256 key is generated here (0600). With CSR: the key stays with the
#   requester; the CSR signature, key type/size and key uniqueness are verified.
#   Server profiles need SVS_SAN (e.g. "DNS:vpn.example.com,IP:203.0.113.10").
pki_issue() {
    local name="$1" profile="$2" csr="${3:-}" d out key_generated=0 spki curve days bits algo
    _pki_require || return 1
    val_name "$name" || { log_error "invalid identity name" "name=$name"; return "$SVS_E_USAGE"; }
    val_choice "$profile" "${PKI_PROFILES[@]}" || { log_error "invalid profile" "profile=$profile"; return "$SVS_E_USAGE"; }
    if [[ $profile == *_server ]]; then
        [[ ${SVS_SAN:-} =~ ^((DNS:[A-Za-z0-9.-]+|IP:[0-9A-Fa-f:.]+),?)+$ && ${SVS_SAN} != *, ]] \
            || { log_error "server certificates need SVS_SAN=DNS:name[,IP:addr...]" "name=$name"; return "$SVS_E_USAGE"; }
    fi
    if [[ -n $(_pki_active_serials "$name") ]]; then
        log_error "an active certificate already exists for this name (revoke it first or use another name)" "name=$name"
        return 1
    fi
    d=$(pki_dir) out="$(pki_dir)/issued/$name"
    if [[ $SVS_DRY_RUN == 1 ]]; then log_info "dry-run: would issue certificate" "name=$name" "profile=$profile"; return 0; fi
    local work; work=$(tmp_make dir)
    if [[ -z $csr ]]; then
        curve=$(cfg_get PKI_LEAF_CURVE prime256v1)
        val_choice "$curve" prime256v1 secp384r1 || { log_error "invalid PKI_LEAF_CURVE"; return 1; }
        _pki_ossl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:$curve" -out "$work/key.pem"
        _pki_ossl req -config "$d/issuing/openssl.cnf" -new -key "$work/key.pem" -subj "$(_pki_subject "$name")" \
            -out "$work/req.csr" 2>/dev/null
        key_generated=1
    else
        [[ -r $csr ]] || { log_error "CSR not readable" "csr=$csr"; return 1; }
        openssl req -in "$csr" -noout -verify >/dev/null 2>&1 || { log_error "CSR signature invalid" "csr=$csr"; return 1; }
        algo=$(openssl req -in "$csr" -noout -text 2>/dev/null | awk -F': ' '/Public Key Algorithm/ {print $2; exit}')
        case "$algo" in
            id-ecPublicKey)
                openssl req -in "$csr" -noout -text | grep -qE 'NIST CURVE: P-(256|384|521)|prime256v1|secp384r1|secp521r1' \
                    || { log_error "CSR uses an unsupported elliptic curve"; return 1; } ;;
            rsaEncryption)
                bits=$(openssl req -in "$csr" -noout -text | sed -nE 's/.*Public-Key: \(([0-9]+) bit\).*/\1/p' | head -n1)
                (( bits >= $(cfg_get PKI_CSR_MIN_RSA_BITS 3072) )) || { log_error "RSA key too small" "bits=$bits"; return 1; } ;;
            ED25519) ;;
            *) log_error "unsupported CSR key algorithm" "algo=$algo"; return 1 ;;
        esac
        cp "$csr" "$work/req.csr"
    fi
    spki=$(_pki_spki_sha256 "$work/req.csr" csr)
    [[ ${#spki} -eq 64 ]] || { log_error "cannot fingerprint the public key"; return 1; }
    _pki_check_key_reuse "$spki" "$name" || return 1
    days=$(_pki_profile_days "$profile")
    # -subj forces the subject: the requester cannot choose another CN or O
    _pki_ossl ca -batch -config "$d/issuing/openssl.cnf" -extensions "$profile" -notext -rand_serial -days "$days" \
        -subj "$(_pki_subject "$name")" -in "$work/req.csr" -out "$work/cert.pem" 2>"$work/ca.err" \
        || { log_error "signature failed" "name=$name" "detail=$(tr '\n' ' ' < "$work/ca.err" | cut -c1-200)"; return 1; }
    (umask 077; mkdir -p "$out")
    chmod 0700 "$out"
    if ((key_generated)); then install -m 0600 "$work/key.pem" "$out/key.pem"; else rm -f "$out/key.pem"; fi
    install -m 0644 "$work/cert.pem" "$out/cert.pem"
    install -m 0644 "$d/ca-chain.pem" "$out/chain.pem"
    printf '%s\n' "$profile" > "$out/profile"
    printf '%s\n' "$spki" > "$out/pubkey.sha256"
    printf '%s %s\n' "$spki" "$name" >> "$d/pubkeys.sha256"
    log_info "certificate issued" "name=$name" "profile=$profile" "days=$days" \
        "serial=$(openssl x509 -in "$out/cert.pem" -noout -serial | cut -d= -f2)" "key_generated_here=$key_generated"
}

# pki_revoke NAME [REASON] — revoke every active certificate of NAME, regenerate CRLs
pki_revoke() {
    local name="$1" reason="${2:-unspecified}" serial d n=0
    _pki_require || return 1
    val_name "$name" || { log_error "invalid identity name" "name=$name"; return "$SVS_E_USAGE"; }
    val_choice "$reason" unspecified keyCompromise CACompromise affiliationChanged superseded cessationOfOperation \
        certificateHold || { log_error "invalid revocation reason" "reason=$reason"; return "$SVS_E_USAGE"; }
    d=$(pki_dir)
    if [[ $SVS_DRY_RUN == 1 ]]; then log_info "dry-run: would revoke" "name=$name" "serials=$(_pki_active_serials "$name" | paste -sd, -)"; return 0; fi
    while read -r serial; do
        [[ -n $serial ]] || continue
        _pki_ossl ca -config "$d/issuing/openssl.cnf" -revoke "$d/issuing/newcerts/$serial.pem" -crl_reason "$reason" 2>/dev/null \
            || { log_error "revocation failed" "name=$name" "serial=$serial"; return 1; }
        log_info "certificate revoked" "name=$name" "serial=$serial" "reason=$reason"
        n=$((n + 1))
    done < <(_pki_active_serials "$name")
    if ((n == 0)); then log_warn "no active certificate to revoke" "name=$name"; return 2; fi
    pki_gen_crl issuing
}

# pki_list [--all] — table of certificates issued by the issuing CA
pki_list() {
    local all="${1:-}"
    _pki_require || return 1
    printf '%-6s %-24s %-16s %-14s %-34s\n' STATUS NAME PROFILE EXPIRES SERIAL
    awk -F'\t' -v all="$all" '
        function fmt(t) { if (length(t) == 13) t = "20" t; return substr(t,1,4) "-" substr(t,5,2) "-" substr(t,7,2) }
        function getcn(dn) { if (match(dn, /\/CN=[^\/]*/)) return substr(dn, RSTART + 4, RLENGTH - 4); return "" }
        { cn = getcn($6); st = ($1 == "V" ? "valid" : ($1 == "R" ? "REVOKED" : "expired"))
          if (all == "--all" || $1 == "V") printf "%-6s %-24s %-16s %-14s %-34s\n", st, cn, "-", fmt($2), $4 }' \
        "$(pki_dir)/issuing/index.txt" | while read -r st cn _ exp serial; do
            local prof=""
            [[ -f $(pki_dir)/issued/$cn/profile ]] && prof=$(cat "$(pki_dir)/issued/$cn/profile")
            printf '%-6s %-24s %-16s %-14s %-34s\n' "$st" "$cn" "${prof:--}" "$exp" "$serial"
        done
}

# pki_verify CERT [PURPOSE] — chain + CRL (all levels) verification
pki_verify() {
    local cert="$1" purpose="${2:-}" args=()
    [[ -n $purpose ]] && args=(-purpose "$purpose")
    openssl verify -CAfile "$(pki_dir)/ca-chain.pem" -CRLfile "$(pki_dir)/crl-bundle.pem" -crl_check_all \
        "${args[@]}" "$cert" >/dev/null 2>&1
}

# pki_crl_days_left — days before the issuing CRL expires (negative if expired)
pki_crl_days_left() {
    local next
    next=$(openssl crl -in "$(pki_dir)/issuing/crl.pem" -noout -nextupdate 2>/dev/null | cut -d= -f2) || return 1
    echo $(( ($(date -d "$next" +%s) - $(date +%s)) / 86400 ))
}

# pki_root_offline DEST_DIR — move the root private key out of the server (e.g. to removable media)
pki_root_offline() {
    local dest="$1" key
    key="$(pki_dir)/root/private/ca.key"
    val_abs_path "$dest" || { log_error "invalid destination" "dest=$dest"; return 1; }
    [[ -f $key ]] || { log_error "root key already offline"; return 1; }
    pki_gen_crl all || return 1
    confirm "Move the root CA private key to $dest? Root CRL refresh will need it back." || return 1
    (umask 077; mkdir -p "$dest")
    if ! { cp -p "$key" "$dest/root-ca.key" && cmp -s "$key" "$dest/root-ca.key"; }; then
        log_error "copy failed"; return 1
    fi
    shred -u "$key" 2>/dev/null || rm -f "$key"
    log_warn "root CA key moved offline" "dest=$dest"
}
