#!/usr/bin/env bash
# modules/certificates/sshca.sh — OpenSSH certificate authority (user + host CAs, KRL).
#
# Layout ($SVS_STATE/ssh-ca, 0700):
#   user_ca, user_ca.pub     signs user certificates (TrustedUserCAKeys on servers)
#   host_ca, host_ca.pub     signs host certificates (@cert-authority in clients' known_hosts)
#   serial                   last serial used (monotonic, shared by user and host certificates)
#   krl                      OpenSSH Key Revocation List (RevokedKeys on servers)
#   krl.spec                 cumulative revocation specification used to rebuild the KRL
#   issued.tsv               serial  type  name  key_id  principals  validity  fingerprint  issued_at
#   issued/<name>/<serial>-cert.pub
# Key ID convention: <name>@<client-host> — recorded by sshd (LogLevel VERBOSE) and used by
# the access trail to identify the client machine.

sshca_dir() { printf '%s' "${SVS_SSHCA_DIR:-$SVS_STATE/ssh-ca}"; }

sshca_is_initialized() { [[ -s $(sshca_dir)/user_ca.pub && -s $(sshca_dir)/host_ca.pub ]]; }

sshca_init() {
    local d t kt
    d=$(sshca_dir)
    if sshca_is_initialized; then log_info "SSH CA already initialized" "dir=$d"; return 0; fi
    if [[ -e $d/user_ca || -e $d/host_ca ]]; then log_error "partial SSH CA found: refusing to overwrite" "dir=$d"; return 1; fi
    if [[ $SVS_DRY_RUN == 1 ]]; then log_info "dry-run: would create SSH user and host CAs" "dir=$d"; return 0; fi
    kt=$(cfg_get SSH_CA_KEY_TYPE ed25519)
    val_choice "$kt" ed25519 ecdsa || { log_error "invalid SSH_CA_KEY_TYPE"; return 1; }
    (umask 077; mkdir -p "$d/issued"); chmod 0700 "$d"
    for t in user host; do
        # Empty passphrase: the key is protected by file permissions (0600 in a 0700 tree).
        (umask 077; ssh-keygen -q -t "$kt" -N '' -C "svs-$t-ca@$(hostname)" -f "$d/${t}_ca")
        chmod 0600 "$d/${t}_ca"; chmod 0644 "$d/${t}_ca.pub"
    done
    echo 0 > "$d/serial"
    : > "$d/krl.spec"
    : > "$d/issued.tsv"
    sshca_build_krl
    log_info "SSH CA initialized" "user_ca=$(ssh-keygen -lf "$d/user_ca.pub" | awk '{print $2}')" \
        "host_ca=$(ssh-keygen -lf "$d/host_ca.pub" | awk '{print $2}')"
}

_sshca_next_serial() {
    local d s
    d=$(sshca_dir)
    s=$(( $(cat "$d/serial") + 1 ))
    echo "$s" > "$d/serial.tmp" && mv -f "$d/serial.tmp" "$d/serial"
    echo "$s"
}

_sshca_check_pubkey() {  # _sshca_check_pubkey FILE -> prints "bits fingerprint type"
    local f="$1" info bits type
    [[ -r $f ]] || { log_error "public key not readable" "file=$f"; return 1; }
    [[ $(wc -l < "$f") -le 1 ]] || { log_error "public key file must contain exactly one key" "file=$f"; return 1; }
    grep -q 'PRIVATE KEY' "$f" && { log_error "a PRIVATE key was given where a public key is expected" "file=$f"; return 1; }
    info=$(ssh-keygen -lf "$f" 2>/dev/null) || { log_error "invalid public key" "file=$f"; return 1; }
    bits=$(awk '{print $1}' <<< "$info") type=$(awk '{print $NF}' <<< "$info")
    case "$type" in
        "(ED25519)"|"(ED25519-SK)"|"(ECDSA-SK)") ;;
        "(ECDSA)") (( bits >= 256 )) || { log_error "ECDSA key too small"; return 1; } ;;
        "(RSA)") (( bits >= 3072 )) || { log_error "RSA key too small (minimum 3072 bits)" "bits=$bits"; return 1; } ;;
        *) log_error "unsupported key type" "type=$type"; return 1 ;;
    esac
    printf '%s\n' "$info"
}

_sshca_signing_options() {
    local opts=(-O clear -O permit-pty)
    [[ $(cfg_get SSH_ALLOW_AGENT_FORWARDING no) == yes ]] && opts+=(-O permit-agent-forwarding)
    [[ $(cfg_get SSH_ALLOW_TCP_FORWARDING no) == yes ]] && opts+=(-O permit-port-forwarding)
    [[ $(cfg_get SSH_X11_FORWARDING no) == yes ]] && opts+=(-O permit-X11-forwarding)
    printf '%s\n' "${opts[@]}"
}

# sshca_sign_user NAME PUBKEY_FILE [PRINCIPALS] [VALIDITY] [CLIENT_HOST] [SOURCE_ADDRESSES]
sshca_sign_user() {
    local name="$1" pub="$2" principals="${3:-}" validity="${4:-}" chost="${5:-unknown}" src="${6:-}"
    local d serial info out opts=() p
    sshca_is_initialized || { log_error "SSH CA not initialized"; return 1; }
    val_name "$name" || { log_error "invalid name" "name=$name"; return "$SVS_E_USAGE"; }
    principals=${principals:-$(cfg_get SSH_USER_PRINCIPALS_DEFAULT "")}
    principals=${principals:-$name}
    IFS=, read -r -a pl <<< "$principals"
    for p in "${pl[@]}"; do val_username "$p" || { log_error "invalid principal" "principal=$p"; return "$SVS_E_USAGE"; }; done
    validity=${validity:-$(cfg_get SSH_USER_CERT_VALIDITY +8h)}
    val_ssh_validity "$validity" || { log_error "invalid validity" "validity=$validity"; return "$SVS_E_USAGE"; }
    [[ $chost == unknown ]] || val_hostname "$chost" || { log_error "invalid client host" "host=$chost"; return "$SVS_E_USAGE"; }
    if [[ -n $src ]]; then
        IFS=, read -r -a sl <<< "$src"
        for p in "${sl[@]}"; do val_cidr "$p" || val_ip "$p" || { log_error "invalid source address" "src=$p"; return "$SVS_E_USAGE"; }; done
    fi
    info=$(_sshca_check_pubkey "$pub") || return 1
    d=$(sshca_dir)
    if sshca_key_revoked "$pub"; then log_error "this public key is revoked: refusing to sign it" "name=$name"; return 1; fi
    if [[ $SVS_DRY_RUN == 1 ]]; then log_info "dry-run: would sign SSH user certificate" "name=$name" "principals=$principals"; return 0; fi
    serial=$(_sshca_next_serial)
    out="$d/issued/$name"; (umask 077; mkdir -p "$out")
    local work; work=$(tmp_make dir)
    cp "$pub" "$work/key.pub"
    mapfile -t opts < <(_sshca_signing_options)
    [[ -n $src ]] && opts+=(-O "source-address=$src")
    ssh-keygen -q -s "$d/user_ca" -I "$name@$chost" -n "$principals" -V "$validity" -z "$serial" "${opts[@]}" "$work/key.pub" \
        || { log_error "SSH certificate signature failed" "name=$name"; return 1; }
    install -m 0644 "$work/key-cert.pub" "$out/$serial-cert.pub"
    install -m 0644 "$work/key.pub" "$out/$serial.pub"
    printf '%s\tuser\t%s\t%s\t%s\t%s\t%s\t%s\n' "$serial" "$name" "$name@$chost" "$principals" "$validity" \
        "$(awk '{print $2}' <<< "$info")" "$(date -u +%FT%TZ)" >> "$d/issued.tsv"
    log_info "SSH user certificate issued" "name=$name" "serial=$serial" "key_id=$name@$chost" "principals=$principals" "validity=$validity"
    printf '%s\n' "$out/$serial-cert.pub"
}

# sshca_sign_host PUBKEY_FILE HOSTNAMES [VALIDITY] — host certificate (clients trust @cert-authority)
sshca_sign_host() {
    local pub="$1" names="$2" validity="${3:-}" d serial h info
    sshca_is_initialized || { log_error "SSH CA not initialized"; return 1; }
    IFS=, read -r -a hl <<< "$names"
    for h in "${hl[@]}"; do val_hostname "$h" || val_ip "$h" || { log_error "invalid host principal" "host=$h"; return "$SVS_E_USAGE"; }; done
    validity=${validity:-$(cfg_get SSH_HOST_CERT_VALIDITY +52w)}
    val_ssh_validity "$validity" || { log_error "invalid validity"; return "$SVS_E_USAGE"; }
    info=$(_sshca_check_pubkey "$pub") || return 1
    if [[ $SVS_DRY_RUN == 1 ]]; then log_info "dry-run: would sign host certificate" "hosts=$names"; return 0; fi
    d=$(sshca_dir) serial=$(_sshca_next_serial)
    local work; work=$(tmp_make dir)
    cp "$pub" "$work/host.pub"
    ssh-keygen -q -s "$d/host_ca" -h -I "host:${hl[0]}" -n "$names" -V "$validity" -z "$serial" "$work/host.pub" \
        || { log_error "host certificate signature failed"; return 1; }
    printf '%s\thost\t%s\t%s\t%s\t%s\t%s\t%s\n' "$serial" "${hl[0]}" "host:${hl[0]}" "$names" "$validity" \
        "$(awk '{print $2}' <<< "$info")" "$(date -u +%FT%TZ)" >> "$d/issued.tsv"
    log_info "SSH host certificate issued" "hosts=$names" "serial=$serial"
    cat "$work/host-cert.pub"
}

# sshca_build_krl — rebuild the KRL from krl.spec (serials are bound to the user CA)
sshca_build_krl() {
    local d
    d=$(sshca_dir)
    (umask 022; ssh-keygen -q -k -f "$d/krl.tmp" -s "$d/user_ca.pub" "$d/krl.spec") \
        || { log_error "KRL generation failed"; return 1; }
    chmod 0644 "$d/krl.tmp"
    mv -f "$d/krl.tmp" "$d/krl"
}

# sshca_revoke NAME — revoke every certificate (serial) AND public key of NAME
sshca_revoke() {
    local name="$1" d n=0 serial f
    d=$(sshca_dir)
    sshca_is_initialized || { log_error "SSH CA not initialized"; return 1; }
    val_name "$name" || { log_error "invalid name" "name=$name"; return "$SVS_E_USAGE"; }
    if [[ $SVS_DRY_RUN == 1 ]]; then log_info "dry-run: would revoke SSH certificates" "name=$name"; return 0; fi
    while IFS=$'\t' read -r serial _; do
        grep -qx "serial: $serial" "$d/krl.spec" || { echo "serial: $serial" >> "$d/krl.spec"; n=$((n + 1)); }
    done < <(awk -F'\t' -v n="$name" '$2 == "user" && $3 == n' "$d/issued.tsv")
    for f in "$d/issued/$name"/*.pub; do
        [[ -f $f && $f != *-cert.pub ]] || continue
        grep -qxF "key: $(cat "$f")" "$d/krl.spec" || echo "key: $(cat "$f")" >> "$d/krl.spec"
    done
    if ((n == 0)); then log_warn "no SSH certificate to revoke" "name=$name"; return 2; fi
    sshca_build_krl || return 1
    log_info "SSH credentials revoked" "name=$name" "serials=$n"
}

# sshca_key_revoked FILE — 0 if the key or certificate is in the KRL
sshca_key_revoked() {
    local d
    d=$(sshca_dir)
    [[ -f $d/krl ]] || return 1
    ! ssh-keygen -Q -f "$d/krl" "$1" >/dev/null 2>&1
}

sshca_list() {
    local d now
    d=$(sshca_dir)
    sshca_is_initialized || { log_error "SSH CA not initialized"; return 1; }
    now=$(date +%s)
    printf '%-7s %-5s %-20s %-28s %-16s %-10s %s\n' SERIAL TYPE NAME KEY_ID PRINCIPALS STATUS ISSUED
    while IFS=$'\t' read -r serial type name kid princ validity _ issued; do
        local st=valid f="$d/issued/$name/$serial-cert.pub"
        grep -qx "serial: $serial" "$d/krl.spec" && st=REVOKED
        if [[ $st == valid && -f $f ]]; then
            local until
            until=$(ssh-keygen -Lf "$f" | sed -nE 's/.*Valid: from .* to ([0-9T:-]+).*/\1/p')
            [[ -n $until && $(date -d "$until" +%s 2>/dev/null || echo "$now") -lt $now ]] && st=expired
        fi
        printf '%-7s %-5s %-20s %-28s %-16s %-10s %s\n' "$serial" "$type" "$name" "$kid" "$princ" "$st" "$issued"
    done < "$d/issued.tsv"
}
