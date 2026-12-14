#!/usr/bin/env bash
# modules/certificates/wgid.sh — WireGuard peer identities (keys are NOT certificates).
#
# Layout ($SVS_STATE/wireguard, 0700):
#   server/private.key (0600), server/public.key
#   peers/<name>.pub            peer public key (read by the access trail to name sessions)
#   peers/<name>.addr           allocated tunnel address (IPv4 /32)
#   peers/<name>.psk            preshared key (0600) when WG_PSK=yes
#   private/<name>.key          peer private key, ONLY when generated server-side (0600)
#   revoked/<timestamp>-<name>.*  removed peers (kept for audit)
# A WireGuard key has no expiry and no CRL: revocation = removal of the peer from every
# server configuration (the wireguard module applies it live with `wg set ... remove`).

wg_dir() { printf '%s' "${SVS_WG_DIR:-$SVS_STATE/wireguard}"; }

_wg_valid_key() { [[ $1 =~ ^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$ ]]; }

wg_server_init() {
    local d
    d=$(wg_dir)
    [[ -s $d/server/public.key ]] && { log_info "WireGuard server key exists"; return 0; }
    if [[ $SVS_DRY_RUN == 1 ]]; then log_info "dry-run: would generate WireGuard server key"; return 0; fi
    command -v wg >/dev/null 2>&1 || { log_error "wg (wireguard-tools) not installed"; return 1; }
    (umask 077; mkdir -p "$d/server" "$d/peers" "$d/private" "$d/revoked"); chmod 0700 "$d"
    (umask 077; wg genkey > "$d/server/private.key")
    wg pubkey < "$d/server/private.key" > "$d/server/public.key"
    chmod 0644 "$d/server/public.key"
    log_info "WireGuard server key generated" "public=$(cat "$d/server/public.key")"
}

_wg_allocate_addr() {
    local net d used i base
    net=$(cfg_get WG_NETWORK4 10.98.0.0/24) d=$(wg_dir)
    [[ $net =~ ^([0-9]+\.[0-9]+\.[0-9]+)\.0/24$ ]] || { log_error "WG_NETWORK4 must be a /24 (x.y.z.0/24)"; return 1; }
    base=${BASH_REMATCH[1]}
    used=$(cat "$d"/peers/*.addr 2>/dev/null || true)
    for ((i = 2; i <= 254; i++)); do
        grep -qx "$base.$i" <<< "$used" || { echo "$base.$i"; return 0; }
    done
    log_error "WireGuard address pool exhausted" "network=$net"; return 1
}

# wg_peer_create NAME [PUBLIC_KEY] — register a peer; without a key, generate one here
wg_peer_create() {
    local name="$1" pub="${2:-}" d addr
    d=$(wg_dir)
    val_name "$name" || { log_error "invalid peer name" "name=$name"; return "$SVS_E_USAGE"; }
    [[ -s $d/server/public.key ]] || { log_error "WireGuard server key missing (wg_server_init)"; return 1; }
    [[ -e $d/peers/$name.pub ]] && { log_error "peer already exists" "name=$name"; return 1; }
    if [[ -n $pub ]]; then
        _wg_valid_key "$pub" || { log_error "invalid WireGuard public key" "name=$name"; return "$SVS_E_USAGE"; }
        [[ $pub == "$(cat "$d/server/public.key")" ]] && { log_error "the server key cannot be a peer key"; return 1; }
        grep -qxF "$pub" "$d"/peers/*.pub 2>/dev/null && { log_error "public key already used by another peer"; return 1; }
        grep -qxF "$pub" "$d"/revoked/*.pub 2>/dev/null && { log_error "public key belongs to a revoked peer"; return 1; }
    fi
    if [[ $SVS_DRY_RUN == 1 ]]; then log_info "dry-run: would create WireGuard peer" "name=$name"; return 0; fi
    addr=$(_wg_allocate_addr) || return 1
    if [[ -z $pub ]]; then
        (umask 077; wg genkey > "$d/private/$name.key")
        pub=$(wg pubkey < "$d/private/$name.key")
    fi
    printf '%s\n' "$pub" > "$d/peers/$name.pub"
    printf '%s\n' "$addr" > "$d/peers/$name.addr"
    if [[ $(cfg_get WG_PSK yes) == yes ]]; then (umask 077; wg genpsk > "$d/peers/$name.psk"); fi
    log_info "WireGuard peer created" "name=$name" "address=$addr" "key_generated_here=$([[ -f $d/private/$name.key ]] && echo 1 || echo 0)"
}

# wg_peer_revoke NAME — move the peer to revoked/ (the wireguard module removes it live)
wg_peer_revoke() {
    local name="$1" d ts f
    d=$(wg_dir)
    val_name "$name" || { log_error "invalid peer name" "name=$name"; return "$SVS_E_USAGE"; }
    [[ -e $d/peers/$name.pub ]] || { log_warn "no WireGuard peer to revoke" "name=$name"; return 2; }
    if [[ $SVS_DRY_RUN == 1 ]]; then log_info "dry-run: would revoke WireGuard peer" "name=$name"; return 0; fi
    ts=$(date -u +%Y%m%dT%H%M%SZ)
    for f in "$d/peers/$name".* "$d/private/$name.key"; do
        [[ -e $f ]] || continue
        if [[ $f == *.psk || $f == *.key ]]; then shred -u "$f" 2>/dev/null || rm -f "$f"
        else mv -f "$f" "$d/revoked/$ts-$(basename "$f")"; fi
    done
    log_info "WireGuard peer revoked" "name=$name"
}

wg_peer_list() {
    local d f n
    d=$(wg_dir)
    printf '%-24s %-16s %-46s %s\n' NAME ADDRESS PUBLIC_KEY STATUS
    for f in "$d"/peers/*.pub; do
        [[ -f $f ]] || continue
        n=$(basename "$f" .pub)
        printf '%-24s %-16s %-46s %s\n' "$n" "$(cat "$d/peers/$n.addr" 2>/dev/null)" "$(cat "$f")" active
    done
    for f in "$d"/revoked/*.pub; do
        [[ -f $f ]] || continue
        n=$(basename "$f" .pub); n=${n#*-}
        printf '%-24s %-16s %-46s %s\n' "$n" "-" "$(cat "$f")" REVOKED
    done
}
