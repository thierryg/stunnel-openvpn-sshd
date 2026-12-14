#!/usr/bin/env bash
# src/firewall/fw.sh — firewall manager detection, policy model and safe application (ADR-005).
#
#   fw_detect                 -> firewalld | ufw | nftables | iptables-nft | iptables-legacy | none
#                                (the manager that currently owns the policy)
#   fw_conflicts              -> other active managers (only ONE is ever modified)
#   fw_resolve_backend        -> nftables | iptables | firewalld | ufw (honours FW_BACKEND; forcing a
#                                manager other than the active one needs confirm_critical)
#   fw_backend_load B         -> sources src/firewall/backends/<B>.sh, which defines:
#        fw_<b>_render PROFILE OUTFILE   render the ruleset/commands for the profile
#        fw_<b>_validate FILE            syntax validation with the real tool (no change)
#        fw_<b>_save STATEDIR            save the framework's current objects for rollback
#        fw_<b>_apply FILE               apply (atomic where the tool allows it)
#        fw_<b>_restore STATEDIR         restore what fw_<b>_save recorded
#        fw_<b>_commit FILE STATEDIR     after confirmation (persistence)
#        fw_<b>_postcheck                emit pc_* lines about the framework's objects
#        fw_<b>_remove                   remove only the framework's objects
#        fw_<b>_foreign_fingerprint      hash of every rule NOT owned by the framework
#   fw_model                  -> computes the policy inputs (FWM_* variables) from the configuration
#   fw_apply_safe PROFILE     -> validate, save, confirm_critical, apply, then automatic rollback
#                                unless confirmed from a NEW session within FW_ROLLBACK_TIMEOUT
#
# The framework owns: nft table `inet svs`; iptables chains SVS-INPUT, SVS-FORWARD (filter) and
# SVS-POSTROUTING (nat); firewalld zones svs/svs-vpn, services svs-*, policy svs-vpn-out;
# UFW rules commented "svs". Nothing else is ever modified or flushed.

# shellcheck disable=SC2034 # FWM_* are consumed by the backends
FW_PROFILES=(minimal standard strict high custom)
FW_BACKENDS=(nftables iptables firewalld ufw)

fw_detect() {
    if [[ -n ${SVS_FW_DETECTED:-} ]]; then echo "$SVS_FW_DETECTED"; return; fi
    if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then echo firewalld; return; fi
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then echo ufw; return; fi
    # native nftables: at least one table that is not an iptables-nft compatibility table
    if command -v nft >/dev/null 2>&1 && nft list tables 2>/dev/null \
         | grep -vE '^table (ip|ip6|arp|bridge) (filter|nat|mangle|raw|security)$' | grep -q '^table'; then
        echo nftables; return
    fi
    if command -v iptables >/dev/null 2>&1; then
        if iptables -V 2>/dev/null | grep -q nf_tables; then echo iptables-nft; else echo iptables-legacy; fi
        return
    fi
    if command -v nft >/dev/null 2>&1; then echo nftables; return; fi
    echo none
}

fw_conflicts() {
    local active=()
    command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1 && active+=(firewalld)
    command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active' && active+=(ufw)
    command -v iptables-legacy-save >/dev/null 2>&1 && iptables-legacy-save 2>/dev/null | grep -q '^-A' && active+=(iptables-legacy-rules)
    command -v docker >/dev/null 2>&1 && pgrep -x dockerd >/dev/null 2>&1 && active+=(docker)
    command -v libvirtd >/dev/null 2>&1 && pgrep -x libvirtd >/dev/null 2>&1 && active+=(libvirt)
    ((${#active[@]})) && printf '%s\n' "${active[@]}"
    return 0
}

fw_backend_load() {
    local b="$1"
    case "$b" in
        nftables|iptables|iptables-nft|iptables-legacy|firewalld|ufw) ;;
        *) log_error "unknown firewall backend" "backend=$b"; return 1 ;;
    esac
    [[ $b == iptables-* ]] && b=iptables
    if [[ ! -r $SVS_ROOT/src/firewall/backends/$b.sh ]]; then
        log_error "firewall backend not implemented" "backend=$b"
        return "$SVS_E_UNSUPPORTED"
    fi
    # shellcheck source=/dev/null
    source "$SVS_ROOT/src/firewall/backends/$b.sh"
}

# fw_backend_class DETECTED -> backend implementing it ("" when nothing is active)
fw_backend_class() {
    case "$1" in
        iptables-nft|iptables-legacy|iptables) echo iptables ;;
        nftables|firewalld|ufw) echo "$1" ;;
        *) echo "" ;;
    esac
}

# _fw_iptables_in_use — 0 if iptables/ip6tables hold any rule or a non-ACCEPT built-in policy
_fw_iptables_in_use() {
    local b
    for b in iptables-save ip6tables-save; do
        command -v "$b" >/dev/null 2>&1 || continue
        "$b" 2>/dev/null | grep -Eq '^-A |^:(INPUT|FORWARD|OUTPUT) (DROP|REJECT)' && return 0
    done
    return 1
}

# fw_resolve_backend — print the backend to use, or fail
fw_resolve_backend() {
    local forced detected active
    forced=$(cfg_get FW_BACKEND auto)
    val_choice "$forced" auto "${FW_BACKENDS[@]}" || { log_error "invalid FW_BACKEND" "value=$forced"; return "$SVS_E_USAGE"; }
    detected=$(fw_detect)
    active=$(fw_backend_class "$detected")
    if [[ $forced == auto ]]; then
        # an iptables binary with no rule at all owns nothing: prefer native nftables then
        if [[ $active == iptables ]] && ! _fw_iptables_in_use && command -v nft >/dev/null 2>&1; then
            echo nftables; return 0
        fi
        if [[ -n $active ]]; then echo "$active"; return 0; fi
        if command -v nft >/dev/null 2>&1; then echo nftables; return 0; fi
        if command -v iptables >/dev/null 2>&1; then echo iptables; return 0; fi
        log_error "no firewall tool available (install nftables)"; return "$SVS_E_UNSUPPORTED"
    fi
    if [[ -n $active && $forced != "$active" ]]; then
        log_warn "FW_BACKEND forces a manager different from the active one" "forced=$forced" "active=$detected"
        confirm_critical "Modify $forced while $detected currently owns the firewall? Two managers may then conflict." >&2 \
            || { log_error "refusing to modify a second firewall manager"; return "$SVS_E_ABORTED"; }
    fi
    echo "$forced"
}

# ------------------------------------------------------------------ policy model

_fw_csv() { awk -v RS=',' '{ gsub(/^[[:space:]]+|[[:space:]]+$/, ""); if ($0 != "" && !seen[$0]++) printf "%s ", $0 }' <<< "$1"; }

_fw_mask_to_prefix() {
    local mask="$1" o n=0 IFS=.
    for o in $mask; do
        case "$o" in
            255) n=$((n + 8)) ;; 254) n=$((n + 7)) ;; 252) n=$((n + 6)) ;; 248) n=$((n + 5)) ;;
            240) n=$((n + 4)) ;; 224) n=$((n + 3)) ;; 192) n=$((n + 2)) ;; 128) n=$((n + 1)) ;; 0) ;;
            *) return 1 ;;
        esac
    done
    echo "$n"
}

# _fw_network CIDR-or-ADDRESS[/PREFIX] -> canonical network (host bits cleared)
_fw_network() {
    local c="$1" a p
    if [[ $c == */* ]]; then a=${c%/*} p=${c##*/}; else a=$c p=""; fi
    if val_ipv4 "$a"; then
        [[ -z $p ]] && p=32
        local o1 o2 o3 o4 n m
        IFS=. read -r o1 o2 o3 o4 <<< "$a"
        n=$(( (10#$o1 << 24) | (10#$o2 << 16) | (10#$o3 << 8) | 10#$o4 ))
        m=$(( p == 0 ? 0 : (0xFFFFFFFF << (32 - p)) & 0xFFFFFFFF ))
        n=$(( n & m ))
        printf '%d.%d.%d.%d/%d\n' $(( (n >> 24) & 255 )) $(( (n >> 16) & 255 )) $(( (n >> 8) & 255 )) $(( n & 255 )) "$p"
    elif [[ $a == *:* ]]; then
        [[ -z $p ]] && p=128
        if command -v python3 >/dev/null 2>&1; then
            python3 -c 'import ipaddress,sys; print(ipaddress.ip_network(sys.argv[1], strict=False))' "$a/$p" 2>/dev/null || return 1
        elif [[ $a =~ ^(.*::)[0-9A-Fa-f]{1,4}$ ]] && (( p <= 112 )); then
            echo "${BASH_REMATCH[1]}/$p"
        else
            echo "$a/$p"
        fi
    else
        return 1
    fi
}

_fw_is_v6() { [[ $1 == *:* ]]; }

_fw_ports_ok() { local p; for p in "$@"; do val_port "$p" || return 1; done; }

# _fw_split_cidrs VAR4 VAR6 CSV LABEL
_fw_split_cidrs() {
    local -n _v4="$1" _v6="$2"
    local c net
    for c in $(_fw_csv "$3"); do
        { val_cidr "$c" || val_ip "$c"; } || { log_error "invalid $4 network" "value=$c"; return 1; }
        net=$(_fw_network "$c") || { log_error "invalid $4 network" "value=$c"; return 1; }
        if _fw_is_v6 "$net"; then _v6+=("$net"); else _v4+=("$net"); fi
    done
}

# fw_model — compute the FWM_* policy inputs from the configuration
# shellcheck disable=SC2034 # FWM_* are consumed by the backends
fw_model() {
    local vpn stunnel ovproto exp c n
    FWM_TCP=() FWM_UDP=() FWM_VPN4=() FWM_VPN6=() FWM_VPN_IFACES=() FWM_MGMT4=() FWM_MGMT6=()
    FWM_CLIENTS4=() FWM_CLIENTS6=() FWM_ROUTES4=() FWM_ROUTES6=() FWM_TRUSTED=()
    FWM_CUSTOM_ALLOW=() FWM_CUSTOM_DENY4=() FWM_CUSTOM_DENY6=()
    vpn=$(cfg_get VPN_TYPE openvpn) stunnel=$(cfg_get STUNNEL_ENABLED yes) exp=$(cfg_get ALLOW_EXPERIMENTAL no)
    ovproto=$(cfg_get OPENVPN_PROTO tcp)
    FWM_SSH_PORT=$(cfg_get SSH_PORT 22)
    if [[ $stunnel == yes ]]; then FWM_TCP+=("$(cfg_get STUNNEL_ACCEPT_PORT 443)"); fi
    case "$vpn" in
        openvpn)
            if [[ $ovproto == udp ]]; then FWM_UDP+=("$(cfg_get OPENVPN_PORT 1194)")
            elif [[ $stunnel != yes ]]; then FWM_TCP+=("$(cfg_get OPENVPN_PORT 1194)"); fi
            n=$(_fw_mask_to_prefix "$(cfg_get OPENVPN_NETMASK4 255.255.255.0)") || { log_error "invalid OPENVPN_NETMASK4"; return 1; }
            FWM_VPN4+=("$(_fw_network "$(cfg_get OPENVPN_NETWORK4 10.99.0.0)/$n")")
            c=$(cfg_get OPENVPN_NETWORK6 fd99::/64); [[ -n $c ]] && FWM_VPN6+=("$(_fw_network "$c")")
            FWM_VPN_IFACES+=("$(cfg_get OPENVPN_DEV tun0)") ;;
        wireguard)
            # Architecture B (experimental) carries WireGuard inside stunnel: no UDP port exposed
            if ! [[ $stunnel == yes && $exp == yes ]]; then FWM_UDP+=("$(cfg_get WG_PORT 51820)"); fi
            FWM_VPN4+=("$(_fw_network "$(cfg_get WG_ADDRESS4 10.98.0.1/24)")")
            c=$(cfg_get WG_ADDRESS6 fd98::1/64); [[ -n $c ]] && FWM_VPN6+=("$(_fw_network "$c")")
            FWM_VPN_IFACES+=("$(cfg_get WG_INTERFACE wg0)") ;;
        none) ;;
        *) log_error "invalid VPN_TYPE" "value=$vpn"; return 1 ;;
    esac
    _fw_ports_ok "$FWM_SSH_PORT" "${FWM_TCP[@]}" "${FWM_UDP[@]}" || { log_error "invalid port in configuration"; return 1; }
    for c in "${FWM_VPN_IFACES[@]}"; do val_ifname "$c" || { log_error "invalid VPN interface" "iface=$c"; return 1; }; done
    _fw_split_cidrs FWM_MGMT4 FWM_MGMT6 "$(cfg_get FW_MANAGEMENT_CIDRS "")" management || return 1
    _fw_split_cidrs FWM_CLIENTS4 FWM_CLIENTS6 "$(cfg_get FW_CLIENT_SOURCE_CIDRS "")" client-source || return 1
    _fw_split_cidrs FWM_ROUTES4 FWM_ROUTES6 "$(cfg_get FW_VPN_ROUTES "")" vpn-route || return 1
    for c in $(_fw_csv "$(cfg_get FW_TRUSTED_INTERFACES "")"); do
        val_ifname "$c" || { log_error "invalid trusted interface" "iface=$c"; return 1; }
        FWM_TRUSTED+=("$c")
    done
    FWM_IPV6=$(cfg_get FW_IPV6_POLICY filter)
    val_choice "$FWM_IPV6" filter drop-all || { log_error "invalid FW_IPV6_POLICY" "value=$FWM_IPV6"; return 1; }
    FWM_LOG_RATE=$(cfg_get FW_LOG_RATE 10/minute)
    [[ $FWM_LOG_RATE =~ ^[0-9]{1,5}/(second|minute|hour)$ ]] || { log_error "invalid FW_LOG_RATE" "value=$FWM_LOG_RATE"; return 1; }
    FWM_NAT=$(to_bool "$(cfg_get FW_NAT no)")
    FWM_NAT_OUT=$(cfg_get FW_NAT_OUT_INTERFACE "")
    if [[ $FWM_NAT == yes ]]; then
        [[ -n $FWM_NAT_OUT ]] || FWM_NAT_OUT=$(cfg_get EXTERNAL_INTERFACE "")
        [[ -n $FWM_NAT_OUT ]] || FWM_NAT_OUT=$(net_default_iface)
        val_ifname "$FWM_NAT_OUT" || { log_error "FW_NAT=yes needs FW_NAT_OUT_INTERFACE"; return 1; }
        ((${#FWM_VPN4[@]})) || { log_error "FW_NAT=yes without a VPN network"; return 1; }
    fi
    FWM_HIGH_RATE=$(cfg_get FW_HIGH_NEW_PER_MINUTE 30) FWM_HIGH_CONN=$(cfg_get FW_HIGH_CONNLIMIT 20)
    if ! { val_int "$FWM_HIGH_RATE" && val_int "$FWM_HIGH_CONN" && (( FWM_HIGH_RATE > 0 && FWM_HIGH_CONN > 0 )); }; then
        log_error "invalid FW_HIGH_* values"; return 1
    fi
    FWM_EXT_IFACE=$(cfg_get EXTERNAL_INTERFACE "")
    [[ -n $FWM_EXT_IFACE ]] || FWM_EXT_IFACE=$(net_default_iface 2>/dev/null || true)
    return 0
}

# fw_custom_load FILE — whitelisted grammar, one rule per line:
#   allow tcp|udp PORT [from CIDR]
#   deny from CIDR
fw_custom_load() {
    local f="$1" line n=0 proto port src
    [[ -r $f ]] || { log_error "custom rules file not readable" "file=$f"; return 1; }
    while IFS= read -r line || [[ -n $line ]]; do
        n=$((n + 1))
        line="${line%%#*}"; line="${line#"${line%%[![:space:]]*}"}"; line="${line%"${line##*[![:space:]]}"}"
        [[ -z $line ]] && continue
        if [[ $line =~ ^allow[[:space:]]+(tcp|udp)[[:space:]]+([0-9]{1,5})([[:space:]]+from[[:space:]]+([0-9A-Fa-f:./]+))?$ ]]; then
            proto=${BASH_REMATCH[1]} port=${BASH_REMATCH[2]} src=${BASH_REMATCH[4]:-any}
            val_port "$port" || { log_error "custom rules: invalid port" "line=$n"; return 1; }
            if [[ $src != any ]]; then
                { val_cidr "$src" || val_ip "$src"; } || { log_error "custom rules: invalid source" "line=$n"; return 1; }
                src=$(_fw_network "$src")
            fi
            FWM_CUSTOM_ALLOW+=("$proto $port $src")
        elif [[ $line =~ ^deny[[:space:]]+from[[:space:]]+([0-9A-Fa-f:./]+)$ ]]; then
            src=${BASH_REMATCH[1]}
            { val_cidr "$src" || val_ip "$src"; } || { log_error "custom rules: invalid source" "line=$n"; return 1; }
            src=$(_fw_network "$src")
            if _fw_is_v6 "$src"; then FWM_CUSTOM_DENY6+=("$src"); else FWM_CUSTOM_DENY4+=("$src"); fi
        else
            log_error "custom rules: unsupported syntax (allow tcp|udp PORT [from CIDR] / deny from CIDR)" "file=$f" "line=$n"
            return 1
        fi
    done < "$f"
}

# fw_prepare PROFILE — model + profile-specific checks (shared by every backend)
fw_prepare() {
    local profile="$1"
    val_choice "$profile" "${FW_PROFILES[@]}" || { log_error "invalid firewall profile" "profile=$profile"; return "$SVS_E_USAGE"; }
    fw_model || return 1
    if [[ $profile == custom ]]; then fw_custom_load "$(cfg_get FW_CUSTOM_RULES /etc/stunnel-vpn-ssh/firewall-custom.rules)" || return 1; fi
    if [[ $profile == minimal ]]; then FWM_MGMT4=() FWM_MGMT6=(); fi
    if ((${#FWM_VPN4[@]} + ${#FWM_VPN6[@]} + ${#FWM_MGMT4[@]} + ${#FWM_MGMT6[@]} == 0)); then
        log_error "SSH would be reachable from nowhere: no VPN network and no FW_MANAGEMENT_CIDRS (profile $profile)"
        return 1
    fi
    if [[ $profile == strict || $profile == high ]] && ((${#FWM_CLIENTS4[@]} + ${#FWM_CLIENTS6[@]} == 0)); then
        log_warn "strict/high profile without FW_CLIENT_SOURCE_CIDRS: the transport port stays open to any source" "profile=$profile"
    fi
    # shellcheck disable=SC2034
    FWM_PROFILE=$profile
}

# fw_strictness PROFILE -> 0 minimal, 1 standard/custom, 2 strict, 3 high
fw_strictness() { case "$1" in minimal) echo 0 ;; standard|custom) echo 1 ;; strict) echo 2 ;; high) echo 3 ;; esac; }

# ------------------------------------------------------------------ anti-lockout

# _fw_ip_in_list IP CIDR... — 0 if IP belongs to one of the networks
_fw_ip_in_list() {
    local ip="$1"; shift
    (($#)) || return 1
    if command -v python3 >/dev/null 2>&1; then
        python3 - "$ip" "$@" <<'PY'
import ipaddress, sys
ip = ipaddress.ip_address(sys.argv[1])
nets = [ipaddress.ip_network(n, strict=False) for n in sys.argv[2:]]
sys.exit(0 if any(n.version == ip.version and ip in n for n in nets) else 1)
PY
        return
    fi
    val_ipv4 "$ip" || return 1
    local c
    for c in "$@"; do
        _fw_is_v6 "$c" && continue
        [[ $(_fw_network "$ip/${c##*/}") == "$c" ]] && return 0
    done
    return 1
}

# fw_session_check — refuse when the CURRENT SSH session would be cut by the new policy
fw_session_check() {
    local client
    [[ -n ${SSH_CONNECTION:-} ]] || return 0
    client=${SSH_CONNECTION%% *}
    if _fw_ip_in_list "$client" "${FWM_VPN4[@]}" "${FWM_VPN6[@]}" "${FWM_MGMT4[@]}" "${FWM_MGMT6[@]}"; then
        log_info "current SSH session source is allowed by the new policy" "client=$client"
        return 0
    fi
    log_error "the current SSH session would be cut: its source is neither in a VPN network nor in FW_MANAGEMENT_CIDRS; connect through the VPN or add your network to FW_MANAGEMENT_CIDRS" "client=$client"
    if [[ ${SVS_FW_ALLOW_SESSION_LOSS:-0} == 1 ]]; then log_warn "SVS_FW_ALLOW_SESSION_LOSS=1: continuing"; return 0; fi
    return 1
}

fw_ops_dir() { printf '%s/firewall/ops' "$SVS_STATE"; }

# fw_apply_safe PROFILE — the only entry point that changes the live firewall
fw_apply_safe() {
    local profile="$1" backend rendered dir timeout fp others
    backend=$(fw_resolve_backend) || return
    fw_backend_load "$backend" || return
    fw_prepare "$profile" || return "$SVS_E_VALIDATION"
    fw_session_check || return "$SVS_E_PRECHECK"
    timeout=$(cfg_get FW_ROLLBACK_TIMEOUT 90)
    if ! { val_int "$timeout" && (( timeout >= ${SVS_FW_MIN_TIMEOUT:-30} && timeout <= 3600 )); }; then
        log_error "FW_ROLLBACK_TIMEOUT must be between 30 and 3600 seconds" "value=$timeout"; return "$SVS_E_USAGE"
    fi
    rendered=$(tmp_make)
    "fw_${backend}_render" "$profile" "$rendered" || return "$SVS_E_VALIDATION"
    "fw_${backend}_validate" "$rendered" || { log_error "ruleset validation failed: nothing changed" "backend=$backend"; return "$SVS_E_VALIDATION"; }
    log_info "ruleset validated" "backend=$backend" "profile=$profile"
    if [[ $SVS_DRY_RUN == 1 ]]; then
        log_info "dry-run: rendered ruleset (not applied)" "backend=$backend"
        cat "$rendered"
        return 0
    fi
    require_root
    others=$(fw_conflicts | grep -vx "$backend" | paste -sd, - || true)
    [[ -n $others ]] && log_warn "other active firewall users are left untouched" "others=$others" "modified=$backend"
    confirm_critical "Apply firewall profile '$profile' with $backend (automatic rollback after ${timeout}s without confirmation)?" \
        || { log_warn "firewall change aborted by operator"; return "$SVS_E_ABORTED"; }
    dir="$(fw_ops_dir)/$SVS_OP_ID"
    [[ -e $dir ]] && { log_error "operation directory already exists" "dir=$dir"; return "$SVS_E_APPLY"; }
    (umask 077; mkdir -p "$dir"); chmod 0700 "$SVS_STATE/firewall" "$(fw_ops_dir)" 2>/dev/null || true
    "fw_${backend}_save" "$dir" || { log_error "cannot save the current firewall state: nothing changed"; return "$SVS_E_APPLY"; }
    fp=$("fw_${backend}_foreign_fingerprint")
    printf '%s\n' "$fp" > "$dir/foreign.before"
    printf '%s\n' "$backend" > "$dir/backend"
    printf '%s\n' "$profile" > "$dir/profile"
    install -m 0600 "$rendered" "$dir/rendered"
    if ! "fw_${backend}_apply" "$rendered"; then
        log_error "apply failed: restoring the previous state" "backend=$backend"
        "fw_${backend}_restore" "$dir" || log_critical "RESTORE FAILED — saved state kept" "dir=$dir"
        echo rolled-back > "$dir/result"
        return "$SVS_E_ROLLEDBACK"
    fi
    log_info "firewall applied; waiting for confirmation" "backend=$backend" "timeout=$timeout" "op=$SVS_OP_ID"
    if ! fw_start_watcher "$dir" "$timeout"; then
        log_error "cannot start the rollback watcher: restoring now"
        "fw_${backend}_restore" "$dir"
        echo rolled-back > "$dir/result"
        return "$SVS_E_ROLLEDBACK"
    fi
    cat >&2 <<TXT

  Firewall profile '$profile' is ACTIVE but NOT CONFIRMED.
  From a NEW SSH session (this proves that new connections still work), within ${timeout}s run:
      sudo touch $dir/confirm
  Without confirmation the previous state is restored automatically.
TXT
    if [[ ${SVS_FW_WAIT:-1} == 1 ]]; then fw_wait_result "$dir" $((timeout + 30)); return; fi
    return 0
}

# fw_start_watcher DIR TIMEOUT — detached rollback watcher (survives the SSH session)
fw_start_watcher() {
    local dir="$1" timeout="$2" w="$SVS_ROOT/src/firewall/rollback-watcher.sh"
    if [[ $(svc_detect_init) == systemd ]] && command -v systemd-run >/dev/null 2>&1; then
        if systemd-run --quiet --collect --unit "svs-fw-rollback-${SVS_OP_ID//[^A-Za-z0-9]/-}" \
            --setenv=SVS_ROOT="$SVS_ROOT" --setenv=SVS_STATE="$SVS_STATE" --setenv=SVS_ETC="$SVS_ETC" \
            --setenv=SVS_BACKUP_DIR="$SVS_BACKUP_DIR" --setenv=SVS_LOG_DIR="$SVS_LOG_DIR" \
            --setenv=SVS_OP_ID="$SVS_OP_ID" /bin/bash "$w" "$dir" "$timeout"; then
            return 0
        fi
        log_warn "systemd-run failed: falling back to a detached process"
    fi
    SVS_ROOT="$SVS_ROOT" SVS_STATE="$SVS_STATE" SVS_ETC="$SVS_ETC" SVS_BACKUP_DIR="$SVS_BACKUP_DIR" \
        SVS_LOG_DIR="$SVS_LOG_DIR" SVS_OP_ID="$SVS_OP_ID" SVS_INIT="${SVS_INIT:-}" \
        setsid nohup /bin/bash "$w" "$dir" "$timeout" </dev/null >>"$dir/watcher.log" 2>&1 &
    echo $! > "$dir/watcher.pid"
}

# fw_wait_result DIR MAX — wait for the watcher's verdict; 0 if kept
fw_wait_result() {
    local dir="$1" max="$2" i r
    for ((i = 0; i < max; i++)); do
        if [[ -f $dir/result ]]; then
            r=$(cat "$dir/result")
            case "$r" in
                kept) log_info "firewall change confirmed and kept" "op=${dir##*/}"; return 0 ;;
                rolled-back) log_warn "firewall change NOT confirmed: previous state restored" "op=${dir##*/}"; return "$SVS_E_ROLLEDBACK" ;;
                *) log_critical "firewall rollback FAILED — manual action required" "state=$dir"; return "$SVS_E_ROLLEDBACK" ;;
            esac
        fi
        sleep 1
    done
    log_error "no verdict from the rollback watcher" "dir=$dir"
    return 1
}

# fw_confirm OP_ID — confirm a pending change (run it from a NEW session)
fw_confirm() {
    local op="$1" dir
    [[ $op =~ ^[A-Za-z0-9T:._-]+$ ]] || { log_error "invalid operation id"; return 1; }
    dir="$(fw_ops_dir)/$op"
    [[ -d $dir && ! -f $dir/result ]] || { log_error "no pending firewall change for this operation" "op=$op"; return 1; }
    : > "$dir/confirm"
    log_info "firewall change confirmed by operator" "op=$op"
}

# fw_pending — unconfirmed operations
fw_pending() {
    local d
    for d in "$(fw_ops_dir)"/*/; do
        [[ -d $d && ! -f $d/result ]] && basename "$d"
    done
    return 0
}

# fw_persist BACKEND RENDERED — boot-time loader (journaled; called after confirmation)
fw_persist() {
    local backend="$1" rendered="$2" fdir lib out
    [[ $(to_bool "$(cfg_get FW_PERSIST yes)") == yes ]] || { log_info "FW_PERSIST=no: ruleset not persisted"; return 0; }
    case "$backend" in firewalld|ufw) return 0 ;; esac   # those managers persist their own state
    fdir="$SVS_ETC/firewall" lib="${SVS_FW_LIB_DIR:-/usr/local/lib/stunnel-vpn-ssh/firewall}"
    cfg_install_file "$rendered" "$fdir/svs.$backend" 0600 root:root || return 1
    out=$(tmp_make)
    # shellcheck disable=SC2034 # template variables
    local FW_BACKEND_NAME="$backend" FW_RULES_FILE="$fdir/svs.$backend" FW_BOOT_SCRIPT="$lib/svs-firewall-boot"
    tpl_render "$SVS_ROOT/templates/firewall/svs-firewall-boot.sh.tpl" "$out" FW_BACKEND_NAME FW_RULES_FILE || return 1
    cfg_install_file "$out" "$lib/svs-firewall-boot" 0755 root:root || return 1
    case "$(svc_detect_init)" in
        systemd)
            tpl_render "$SVS_ROOT/templates/firewall/svs-firewall.service.tpl" "$out" FW_BOOT_SCRIPT || return 1
            cfg_install_file "$out" /etc/systemd/system/svs-firewall.service 0644 root:root || return 1
            if [[ $SVS_DRY_RUN != 1 ]]; then systemctl daemon-reload && systemctl enable svs-firewall.service >/dev/null 2>&1; fi ;;
        openrc)
            tpl_render "$SVS_ROOT/templates/firewall/svs-firewall.openrc.tpl" "$out" FW_BOOT_SCRIPT || return 1
            cfg_install_file "$out" /etc/local.d/svs-firewall.start 0755 root:root || return 1 ;;
        *)
            log_warn "no boot integration for this init system: ruleset saved but not reloaded at boot" \
                "file=$fdir/svs.$backend" "loader=$lib/svs-firewall-boot" ;;
    esac
}

# fw_unpersist — remove the boot loader (journaled)
fw_unpersist() {
    local f
    if [[ -f /etc/systemd/system/svs-firewall.service && $SVS_DRY_RUN != 1 ]] && command -v systemctl >/dev/null 2>&1; then
        systemctl disable svs-firewall.service >/dev/null 2>&1 || true
    fi
    for f in /etc/systemd/system/svs-firewall.service /etc/local.d/svs-firewall.start \
             "${SVS_FW_LIB_DIR:-/usr/local/lib/stunnel-vpn-ssh/firewall}/svs-firewall-boot" \
             "$SVS_ETC/firewall/svs.nftables" "$SVS_ETC/firewall/svs.iptables"; do
        cfg_remove_file "$f"
    done
}
