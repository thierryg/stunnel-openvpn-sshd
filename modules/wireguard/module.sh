#!/usr/bin/env bash
# modules/wireguard/module.sh — WireGuard server (Architecture C: native UDP).
#
# /etc/wireguard/<if>.conf (0600) is regenerated from the peer registry kept by the
# certificates module ($SVS_STATE/wireguard: server key, peers/<name>.pub|addr|psk).
# Secrets (server private key, preshared keys) never go through argv, the environment or
# the template engine: they are appended with the shell builtin printf to a 0600 file, and
# applied live with `wg set ... preshared-key FILE`.
# Hooks for the certificates module: wireguard_add_peer NAME, wireguard_remove_peer NAME.
# Architecture B (WG_TRANSPORT=uot-tls) is refused unless ALLOW_EXPERIMENTAL=yes and the
# installed udp-over-tcp binaries (UOT_BIN_DIR) match third_party/udp-over-tcp/MANIFEST.

if ! declare -F wg_dir >/dev/null; then
    # shellcheck source=modules/certificates/module.sh
    source "$SVS_ROOT/modules/certificates/module.sh"
fi

WG_CONF_DIR="${SVS_WG_CONF_DIR:-/etc/wireguard}"

wireguard_describe() {
    cat <<'TXT'
wireguard — WireGuard server, native UDP (Architecture C)
  interface configuration generated from the peer registry, live peer add/remove (wg set),
  client profile export; Architecture B (over stunnel) is experimental and refused by default
TXT
}

_wg_if() {
    local i
    i=$(cfg_get WG_INTERFACE wg0)
    val_ifname "$i" || { log_error "invalid WG_INTERFACE" "value=$i"; return 1; }
    printf '%s' "$i"
}
_wg_conf() { printf '%s/%s.conf' "$WG_CONF_DIR" "$(_wg_if)"; }

# _wg_cfg_addr6 — WG_ADDRESS6 when IPv6 is used (WG_IPV6=auto: only if IPv6 is enabled on the host)
_wg_cfg_addr6() {
    local a6 mode
    a6=$(cfg_get WG_ADDRESS6 "") mode=$(cfg_get WG_IPV6 auto)
    [[ -n $a6 && $mode != no ]] || return 0
    if [[ $mode == auto ]] && [[ $(cat /proc/sys/net/ipv6/conf/default/disable_ipv6 2>/dev/null || echo 1) != 0 ]]; then
        log_warn "IPv6 disabled on this host: WireGuard tunnel configured IPv4-only (WG_IPV6=auto)"
        return 0
    fi
    printf '%s' "$a6"
}

# _wg_addr6_for ADDR4 — IPv6 tunnel address of a peer: WG_ADDRESS6 prefix + last IPv4 octet
_wg_addr6_for() {
    local a6 prefix
    a6=$(_wg_cfg_addr6 2>/dev/null)
    [[ -n $a6 ]] || return 0
    prefix=${a6%/*}; prefix=${prefix%::*}
    printf '%s::%s' "$prefix" "${1##*.}"
}

_wg_net6() {  # network of WG_ADDRESS6 (prefix::/len)
    local a6
    a6=$(_wg_cfg_addr6 2>/dev/null)
    [[ -n $a6 ]] || return 0
    local addr=${a6%/*}
    printf '%s::/%s' "${addr%%::*}" "${a6#*/}"
}

_wg_peer_allowed() {  # AllowedIPs of a peer on the server side
    local name="$1" a4 a6
    a4=$(cat "$(wg_dir)/peers/$name.addr") || return 1
    val_ipv4 "$a4" || { log_error "invalid peer address in registry" "peer=$name"; return 1; }
    a6=$(_wg_addr6_for "$a4")
    if [[ -n $a6 ]]; then printf '%s/32,%s/128' "$a4" "$a6"; else printf '%s/32' "$a4"; fi
}

_wg_validate_config() {
    local a4 a6 rc=0
    a4=$(cfg_get WG_ADDRESS4 10.98.0.1/24) a6=$(cfg_get WG_ADDRESS6 "")
    val_cidr "$a4" || { log_error "invalid WG_ADDRESS4" "value=$a4"; rc=1; }
    [[ -z $a6 ]] || val_cidr "$a6" || { log_error "invalid WG_ADDRESS6" "value=$a6"; rc=1; }
    val_choice "$(cfg_get WG_IPV6 auto)" auto yes no || { log_error "WG_IPV6 must be auto|yes|no"; rc=1; }
    val_port "$(cfg_get WG_PORT 51820)" || { log_error "invalid WG_PORT"; rc=1; }
    local mtu; mtu=$(cfg_get WG_MTU 1420)
    if ! val_int "$mtu" || (( mtu < 1280 || mtu > 1500 )); then log_error "WG_MTU must be 1280..1500"; rc=1; fi
    val_int "$(cfg_get WG_KEEPALIVE 25)" || { log_error "invalid WG_KEEPALIVE"; rc=1; }
    _wg_if >/dev/null || rc=1
    return "$rc"
}

# _wg_manifest_get FILE KEY — value of KEY in a KEY=value manifest (parsed as data, never sourced)
_wg_manifest_get() { awk -F= -v k="$2" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' "$1"; }

# wireguard_check_transport — Architecture C, or B only when explicitly allowed and the installed
# Mullvad udp-over-tcp binaries (tcp2udp, udp2tcp) match the pinned manifest's SHA-256
wireguard_check_transport() {
    local t manifest bindir b want got
    t=$(cfg_get WG_TRANSPORT udp)
    case "$t" in
        udp) return 0 ;;
        uot-tls)
            if [[ $(cfg_get ALLOW_EXPERIMENTAL no) != yes ]]; then
                log_error "WG_TRANSPORT=uot-tls (Architecture B) is EXPERIMENTAL and disabled" \
                    "hint=set ALLOW_EXPERIMENTAL=yes after reading docs/networking/udp-encapsulation.md"
                return "$SVS_E_UNSUPPORTED"
            fi
            manifest=$(cfg_get UOT_MANIFEST "")
            manifest=${manifest:-$(realpath -m "$SVS_ROOT/third_party/udp-over-tcp/MANIFEST")}
            bindir=$(cfg_get UOT_BIN_DIR "")
            bindir=${bindir:-/usr/local/libexec/stunnel-vpn-ssh}
            if ! val_abs_path "$manifest" || ! val_abs_path "$bindir"; then
                log_error "UOT_MANIFEST and UOT_BIN_DIR must be absolute paths"; return "$SVS_E_VALIDATION"
            fi
            [[ -r $manifest ]] || { log_error "udp-over-tcp manifest missing" "file=$manifest"; return "$SVS_E_UNSUPPORTED"; }
            for b in tcp2udp udp2tcp; do
                want=$(_wg_manifest_get "$manifest" "UOT_${b^^}_SHA256")
                [[ $want =~ ^[0-9a-f]{64}$ ]] || { log_error "manifest has no valid UOT_${b^^}_SHA256" "file=$manifest"; return "$SVS_E_VALIDATION"; }
                if [[ ! -x $bindir/$b ]]; then
                    log_error "Architecture B adapter not installed" "binary=$bindir/$b" \
                        "hint=build with third_party/udp-over-tcp/build.sh (pinned $(_wg_manifest_get "$manifest" UOT_TAG)), then install tcp2udp and udp2tcp in $bindir"
                    return "$SVS_E_UNSUPPORTED"
                fi
                got=$(sha256sum "$bindir/$b" | cut -d' ' -f1)
                if [[ $got != "$want" ]]; then
                    log_error "adapter binary does not match the pinned manifest: refusing" "binary=$bindir/$b" "expected=$want" "found=$got" \
                        "hint=rebuild with third_party/udp-over-tcp/build.sh"
                    return "$SVS_E_VALIDATION"
                fi
            done
            log_warn "Architecture B enabled: EXPERIMENTAL, not production validated" \
                "adapter=udp-over-tcp $(_wg_manifest_get "$manifest" UOT_TAG)" "commit=$(_wg_manifest_get "$manifest" UOT_COMMIT)" ;;
        *) log_error "invalid WG_TRANSPORT" "value=$t"; return "$SVS_E_USAGE" ;;
    esac
}

# wireguard_render OUT — full interface configuration (contains secrets: OUT must be private)
# shellcheck disable=SC2034 # template variables are consumed by tpl_render (indirection)
wireguard_render() {
    local out="$1" d f name w psk
    d=$(wg_dir)
    _wg_validate_config || return "$SVS_E_VALIDATION"
    [[ -s $d/server/private.key ]] || { log_error "WireGuard server key missing (configure.sh --module certificates)"; return 1; }
    w=$(tmp_make dir)
    local WG_ADDRESSES WG_PORT WG_MTU PEER_NAME PEER_PUBKEY PEER_ALLOWED
    WG_ADDRESSES=$(cfg_get WG_ADDRESS4 10.98.0.1/24)
    local a6; a6=$(_wg_cfg_addr6)
    [[ -n $a6 ]] && WG_ADDRESSES+=", $a6"
    WG_PORT=$(cfg_get WG_PORT 51820) WG_MTU=$(cfg_get WG_MTU 1420)
    (umask 077; : > "$out")
    tpl_render "$SVS_ROOT/templates/wireguard/wg0.interface.tpl" "$w/if" WG_ADDRESSES WG_PORT WG_MTU || return 1
    {
        cat "$w/if"
        printf 'PrivateKey = %s\n' "$(< "$d/server/private.key")"
    } >> "$out"
    for f in "$d"/peers/*.pub; do
        [[ -f $f ]] || continue
        name=$(basename "$f" .pub)
        val_name "$name" || { log_warn "skipping invalid peer name in registry"; continue; }
        PEER_NAME=$name PEER_PUBKEY=$(< "$f")
        _wg_valid_key "$PEER_PUBKEY" || { log_error "invalid public key in registry" "peer=$name"; return 1; }
        PEER_ALLOWED=$(_wg_peer_allowed "$name") || return 1
        tpl_render "$SVS_ROOT/templates/wireguard/peer.tpl" "$w/peer" PEER_NAME PEER_PUBKEY PEER_ALLOWED || return 1
        cat "$w/peer" >> "$out"
        psk="$d/peers/$name.psk"
        [[ -s $psk ]] && printf 'PresharedKey = %s\n' "$(< "$psk")" >> "$out"
    done
    chmod 0600 "$out"
}

wireguard_preflight() {
    local rc=0 port
    pc_begin "wireguard preflight"
    wireguard_check_transport || { pc_fail "transport refused (see log)" "" "docs/networking/udp-encapsulation.md"; rc=1; }
    if command -v wg >/dev/null 2>&1 && command -v wg-quick >/dev/null 2>&1; then pc_ok "wireguard-tools installed"
    else pc_fail "wireguard-tools missing" "" "install the wireguard-tools package"; rc=1; fi
    if [[ -d /sys/module/wireguard ]] || modprobe -n wireguard >/dev/null 2>&1; then pc_ok "wireguard kernel module available"
    else pc_fail "wireguard kernel module not available" "" "modinfo wireguard (kernel >= 5.6)"; rc=1; fi
    if _wg_validate_config; then pc_ok "configuration values valid"
    else pc_fail "invalid configuration" "" "config/wireguard.conf"; rc=1; fi
    port=$(cfg_get WG_PORT 51820)
    if net_port_in_use udp "$port" && ! wg show "$(_wg_if)" >/dev/null 2>&1; then
        pc_fail "UDP port $port already in use" "" "ss -lunp 'sport = :$port'"; rc=1
    fi
    if [[ -s $(wg_dir)/server/private.key ]]; then pc_ok "server key present"
    else pc_warn "server key will be generated" "" ""; fi
    pc_end || rc=1
    return "$rc"
}

wireguard_plan() {
    local w
    w=$(tmp_make dir)
    echo "Plan — wireguard (transport $(cfg_get WG_TRANSPORT udp))"
    echo "  interface      -> $(_wg_if) $(cfg_get WG_ADDRESS4) $(_wg_cfg_addr6 2>/dev/null) udp/$(cfg_get WG_PORT)"
    echo "  configuration  -> $(_wg_conf) (0600, regenerated from $(wg_dir))"
    echo "  service        -> $(svc_unit_name wireguard) ($(svc_detect_init))"
    echo "  peers          -> $(find "$(wg_dir)/peers" -name '*.pub' 2>/dev/null | wc -l)"
}

_wg_install_conf() {  # render + install /etc/wireguard/<if>.conf; 0 = changed or identical
    local w
    w=$(tmp_make dir)
    wireguard_render "$w/conf" || return 1
    (umask 077; mkdir -p "$WG_CONF_DIR"); chmod 0700 "$WG_CONF_DIR"
    cfg_install_file "$w/conf" "$(_wg_conf)" 0600 root:root
}

_wg_is_up() { wg show "$(_wg_if)" >/dev/null 2>&1; }

# shellcheck disable=SC2034 # template variables are consumed by tpl_render (indirection)
_wg_service_up() {
    local init unit
    init=$(svc_detect_init) unit=$(svc_unit_name wireguard)
    case "$init" in
        systemd) svc_enable "$unit" && svc_restart "$unit" ;;
        openrc)
            if [[ ! -e /etc/init.d/$unit ]]; then
                local w
                local WG_INTERFACE
                WG_INTERFACE=$(_wg_if); w=$(tmp_make dir)
                tpl_render "$SVS_ROOT/templates/wireguard/wg-quick.openrc.tpl" "$w/rc" WG_INTERFACE || return 1
                cfg_install_file "$w/rc" "/etc/init.d/$unit" 0755 root:root || return 1
            fi
            svc_enable "$unit" && svc_restart "$unit" ;;
        *)
            log_warn "no supported init system ($init): bringing the interface up with wg-quick (NOT persistent across reboots)"
            [[ $SVS_DRY_RUN == 1 ]] && return 0
            _wg_is_up && wg-quick down "$(_wg_if)" >/dev/null 2>&1
            wg-quick up "$(_wg_if)" ;;
    esac
}

# _wg_sync — apply the configuration file to the running interface without dropping sessions
_wg_sync() {
    local w
    _wg_is_up || return 0
    [[ $SVS_DRY_RUN == 1 ]] && return 0
    w=$(tmp_make dir)
    wg-quick strip "$(_wg_if)" > "$w/stripped" || return 1
    wg syncconf "$(_wg_if)" "$w/stripped"
}

wireguard_install() {
    require_root
    wireguard_preflight || return "$SVS_E_PRECHECK"
    [[ -s $(wg_dir)/server/private.key ]] || wg_server_init || return "$SVS_E_APPLY"
    local existed=0
    [[ -f $(_wg_conf) ]] && existed=1
    if ((existed)) && ! grep -q 'Managed by stunnel-vpn-ssh' "$(_wg_conf)"; then
        log_warn "$(_wg_conf) exists and is not managed by this framework"
        confirm_critical "Replace the existing $(_wg_conf) (a backup is kept)?" || return "$SVS_E_ABORTED"
    fi
    _wg_install_conf || return "$SVS_E_APPLY"
    [[ $SVS_DRY_RUN == 1 ]] && { log_info "dry-run: interface not started"; return 0; }
    if _wg_is_up; then _wg_sync || return "$SVS_E_APPLY"
    else _wg_service_up || return "$SVS_E_APPLY"; fi
    wireguard_postcheck
}

wireguard_configure() { wireguard_install "$@"; }

wireguard_postcheck() {
    local rc=0 ifc port n_reg n_live conf
    pc_begin "wireguard"
    [[ $SVS_DRY_RUN == 1 ]] && { pc_info "dry-run: post-checks skipped"; pc_end; return 0; }
    ifc=$(_wg_if) port=$(cfg_get WG_PORT 51820) conf=$(_wg_conf)
    if [[ -f $conf && $(stat -c %a "$conf") == 600 ]]; then pc_ok "$conf present, mode 0600"
    else pc_fail "$conf missing or not 0600" "" "ls -l $conf"; rc=1; fi
    if _wg_is_up; then pc_ok "interface $ifc up"
    else pc_fail "interface $ifc is down" "" "wg-quick up $ifc; journalctl -u $(svc_unit_name wireguard)"; pc_end; return 1; fi
    if [[ $(wg show "$ifc" listen-port) == "$port" ]]; then pc_ok "listening on udp/$port"
    else pc_fail "listen port differs" "" "wg show $ifc"; rc=1; fi
    if [[ $(wg show "$ifc" public-key) == "$(cat "$(wg_dir)/server/public.key")" ]]; then pc_ok "running key matches the registry"
    else pc_fail "running public key differs from the registry" "" "wg show $ifc public-key"; rc=1; fi
    n_reg=$(find "$(wg_dir)/peers" -name '*.pub' 2>/dev/null | wc -l)
    n_live=$(wg show "$ifc" peers | sed '/^$/d' | wc -l)
    if [[ $n_reg == "$n_live" ]]; then pc_ok "peers in sync with the registry ($n_live)"
    else pc_fail "running peers ($n_live) differ from the registry ($n_reg)" "" "configure.sh --module wireguard"; rc=1; fi
    if ip -o addr show dev "$ifc" | grep -qF " $(cfg_get WG_ADDRESS4 10.98.0.1/24) "; then pc_ok "address $(cfg_get WG_ADDRESS4) assigned"
    else pc_fail "address $(cfg_get WG_ADDRESS4) missing on $ifc" "" "ip addr show $ifc"; rc=1; fi
    if [[ $(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null) != 1 ]]; then
        pc_info "ip_forward=0: clients reach this host only (SECURITY_IP_FORWARD=yes for routed networks)"
    fi
    pc_end || rc=1
    return "$rc"
}

wireguard_status() {
    if _wg_is_up; then wg show "$(_wg_if)" | sed -e 's/^/  /' -e '/preshared key/d' -e '/private key/d'
    else echo "  interface $(_wg_if) down"; fi
}

# wireguard_add_peer NAME — persist + apply live (hook)
wireguard_add_peer() {
    local name="$1" d pub allowed
    val_name "$name" || return "$SVS_E_USAGE"
    d=$(wg_dir)
    [[ -s $d/peers/$name.pub ]] || { log_error "peer not in registry" "peer=$name"; return 1; }
    [[ -f $(_wg_conf) ]] || { pc_warn "WireGuard server not deployed: peer will be added at installation" "" "configure.sh --module wireguard"; return 0; }
    _wg_install_conf || return 1
    [[ $SVS_DRY_RUN == 1 ]] && return 0
    if _wg_is_up; then
        pub=$(< "$d/peers/$name.pub") allowed=$(_wg_peer_allowed "$name") || return 1
        if [[ -s $d/peers/$name.psk ]]; then
            wg set "$(_wg_if)" peer "$pub" preshared-key "$d/peers/$name.psk" allowed-ips "$allowed" || return 1
        else
            wg set "$(_wg_if)" peer "$pub" allowed-ips "$allowed" || return 1
        fi
        if wg show "$(_wg_if)" peers | grep -qxF "$pub"; then pc_ok "WireGuard peer $name active on $(_wg_if)"
        else pc_fail "WireGuard peer $name not active" "" "wg show $(_wg_if)"; return 1; fi
    else
        pc_warn "interface $(_wg_if) down: peer persisted only" "" "wg-quick up $(_wg_if)"
    fi
}

# wireguard_remove_peer NAME — called after wg_peer_revoke: remove live + persist
wireguard_remove_peer() {
    local name="$1" d pub="" f
    val_name "$name" || return "$SVS_E_USAGE"
    d=$(wg_dir)
    if [[ -s $d/peers/$name.pub ]]; then pub=$(< "$d/peers/$name.pub")
    else
        f=$(find "$d/revoked" -maxdepth 1 -name "*-$name.pub" -printf '%T@ %p\n' 2>/dev/null | sort -rn | head -n1 | cut -d' ' -f2-)
        [[ -n $f ]] && pub=$(< "$f")
    fi
    [[ -f $(_wg_conf) ]] && { _wg_install_conf || return 1; }
    [[ $SVS_DRY_RUN == 1 ]] && return 0
    _wg_is_up || { pc_info "interface down: nothing to remove live"; return 0; }
    if [[ -n $pub ]] && _wg_valid_key "$pub"; then
        wg set "$(_wg_if)" peer "$pub" remove || return 1
    fi
    _wg_sync || return 1
    if [[ -n $pub ]] && wg show "$(_wg_if)" peers | grep -qxF "$pub"; then
        pc_fail "WireGuard peer $name still present on $(_wg_if)" "" "wg show $(_wg_if)"; return 1
    fi
    pc_ok "WireGuard peer $name removed from $(_wg_if) (no further handshake possible)"
}

# wireguard_export_client NAME OUTFILE — client profile (0600)
# shellcheck disable=SC2034 # template variables are consumed by tpl_render (indirection)
wireguard_export_client() {
    local name="$1" out="$2" d w ep host a4 a6 routes r
    val_name "$name" || { log_error "invalid peer name"; return "$SVS_E_USAGE"; }
    val_abs_path "$out" || { log_error "OUTFILE must be an absolute path" "path=$out"; return "$SVS_E_USAGE"; }
    [[ -e $out ]] && { log_error "refusing to overwrite an existing file" "path=$out"; return 1; }
    d=$(wg_dir)
    [[ -s $d/peers/$name.pub ]] || { log_error "unknown or revoked peer" "peer=$name"; return 1; }
    _wg_validate_config || return "$SVS_E_VALIDATION"
    host=$(cfg_get WG_ENDPOINT ""); host=${host:-$(cfg_get PUBLIC_ADDRESS "")}
    [[ -n $host ]] || { log_error "no endpoint: set PUBLIC_ADDRESS (defaults.conf) or WG_ENDPOINT"; return "$SVS_E_VALIDATION"; }
    if val_ipv6 "$host"; then ep="[$host]:$(cfg_get WG_PORT 51820)"
    elif val_ipv4 "$host" || val_hostname "$host"; then ep="$host:$(cfg_get WG_PORT 51820)"
    else log_error "invalid endpoint host" "host=$host"; return "$SVS_E_VALIDATION"; fi
    a4=$(< "$d/peers/$name.addr") a6=$(_wg_addr6_for "$a4")
    routes=$(cfg_get WG_NETWORK4 10.98.0.0/24)
    [[ -n $a6 ]] && routes+=",$(_wg_net6)"
    local extra; extra=$(cfg_get WG_CLIENT_ROUTES "")
    if [[ -n $extra ]]; then
        IFS=, read -r -a rl <<< "$extra"
        for r in "${rl[@]}"; do val_cidr "$r" || { log_error "invalid WG_CLIENT_ROUTES entry" "route=$r"; return "$SVS_E_VALIDATION"; }; routes+=",$r"; done
    fi
    local PEER_NAME=$name CLIENT_ADDRESSES WG_MTU SERVER_PUBKEY ENDPOINT=$ep CLIENT_ALLOWED=$routes \
        HAS_KEEPALIVE WG_KEEPALIVE HAS_PRIVATE NO_PRIVATE
    CLIENT_ADDRESSES="$a4/32"; [[ -n $a6 ]] && CLIENT_ADDRESSES+=", $a6/128"
    WG_MTU=$(cfg_get WG_MTU 1420) SERVER_PUBKEY=$(< "$d/server/public.key")
    WG_KEEPALIVE=$(cfg_get WG_KEEPALIVE 25); HAS_KEEPALIVE=$([[ $WG_KEEPALIVE != 0 ]] && echo yes || echo no)
    if [[ -s $d/private/$name.key ]]; then HAS_PRIVATE=yes NO_PRIVATE=no; else HAS_PRIVATE=no NO_PRIVATE=yes; fi
    [[ $SVS_DRY_RUN == 1 ]] && { log_info "dry-run: would export client profile" "peer=$name" "out=$out"; return 0; }
    w=$(tmp_make dir)
    tpl_render "$SVS_ROOT/templates/wireguard/client.conf.tpl" "$w/c" PEER_NAME CLIENT_ADDRESSES WG_MTU SERVER_PUBKEY \
        ENDPOINT CLIENT_ALLOWED HAS_KEEPALIVE WG_KEEPALIVE HAS_PRIVATE NO_PRIVATE || return 1
    # Secrets are inserted with the printf builtin (never argv/env): private key in [Interface],
    # preshared key in [Peer].
    (
        umask 077
        awk -v pk="$([[ $HAS_PRIVATE == yes ]] && echo 1 || echo 0)" '{ print } /^# PrivateKey: inserted below/ && pk { print "@@PRIVATE@@" }' "$w/c" > "$w/c2"
        : > "$out"
        while IFS= read -r line; do
            if [[ $line == @@PRIVATE@@ ]]; then printf 'PrivateKey = %s\n' "$(< "$d/private/$name.key")"
            else printf '%s\n' "$line"; fi
            if [[ $line == "PublicKey = "* && -s $d/peers/$name.psk ]]; then printf 'PresharedKey = %s\n' "$(< "$d/peers/$name.psk")"; fi
        done < "$w/c2" > "$out"
    ) || return 1
    chmod 0600 "$out"
    log_info "WireGuard client profile exported" "peer=$name" "file=$out" "contains_private_key=$HAS_PRIVATE"
}

wireguard_uninstall() {
    require_root
    local conf
    conf=$(_wg_conf)
    [[ -f $conf ]] || { log_info "wireguard not installed"; return 0; }
    confirm_critical "Stop $(_wg_if) and remove $conf (keys and peer registry are kept)?" || return "$SVS_E_ABORTED"
    [[ $SVS_DRY_RUN == 1 ]] && return 0
    case "$(svc_detect_init)" in
        systemd|openrc) svc_stop "$(svc_unit_name wireguard)" || true; svc_disable "$(svc_unit_name wireguard)" || true ;;
        *) _wg_is_up && wg-quick down "$(_wg_if)" ;;
    esac
    cfg_remove_file "$conf"
    log_info "wireguard interface removed" "interface=$(_wg_if)"
}
