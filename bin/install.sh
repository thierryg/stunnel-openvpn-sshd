#!/usr/bin/env bash
# bin/install.sh — guided installation of a complete deployment.
#
# Usage:
#   install.sh --mode server --vpn openvpn [--enable-stunnel] [options]   Architecture A (with stunnel) or D
#   install.sh --mode server --vpn wireguard [--enable-stunnel --allow-experimental]   C (or B, experimental)
#   install.sh --mode server --vpn none                                    E: SSH from management networks only
#   install.sh --mode client --vpn openvpn|wireguard --profile DIR          install a client profile bundle
# Options:
#   --public-address ADDR     server address/DNS name clients connect to (server certificate SAN)
#   --admin NAME              administrator account created in svs-admins before SSH hardening
#   --admin-ssh-pubkey FILE   its SSH public key (signed by the SSH CA)
#                             (both required unless svs-admins already has a member)
#   --firewall-profile P      minimal | standard | strict | high | custom (default: config)
#   --with-accesstrail / --without-accesstrail    access traceability (default: enabled)
#   --plan                    show the full plan and exit
#   --dry-run                 run every step without changing the system
#   --yes                     non-interactive confirmation of ordinary changes
#   --no-rollback             on failure, keep the partial state instead of rolling back
#   --allow-limited           continue on a "limited" support distribution
#   -h, --help
# Critical steps (SSH, firewall) additionally require the operation id: in non-interactive mode
# set SVS_OP_ID=<id> and SVS_CONFIRM_CRITICAL=<id> (see SECURITY.md).
SVS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=src/core/bootstrap.sh
source "$SVS_ROOT/src/core/bootstrap.sh"
log_context install

usage() { sed -n '2,27p' "$0" | sed 's/^# \{0,1\}//'; }

mode="" vpn="" stunnel=no experimental=no fwprofile="" pubaddr="" accesstrail=yes plan_only=0 rollback=1 profile_dir=""
admin="" admin_key=""
while (($#)); do
    case "$1" in
        --mode) mode="${2:-}"; shift ;;
        --vpn) vpn="${2:-}"; shift ;;
        --enable-stunnel) stunnel=yes ;;
        --allow-experimental) experimental=yes ;;
        --firewall-profile) fwprofile="${2:-}"; shift ;;
        --public-address) pubaddr="${2:-}"; shift ;;
        --with-accesstrail) accesstrail=yes ;;
        --without-accesstrail) accesstrail=no ;;
        --profile) profile_dir="${2:-}"; shift ;;
        --admin) admin="${2:-}"; shift ;;
        --admin-ssh-pubkey) admin_key="${2:-}"; shift ;;
        --plan) plan_only=1 ;;
        --dry-run) SVS_DRY_RUN=1 ;;
        --yes) SVS_ASSUME_YES=1 ;;
        --no-rollback) rollback=0 ;;
        --allow-limited) export SVS_ALLOW_LIMITED=1 ;;
        -h|--help) usage; exit 0 ;;
        *) log_error "unknown argument" "arg=$1"; usage >&2; exit "$SVS_E_USAGE" ;;
    esac
    shift
done
export SVS_DRY_RUN SVS_ASSUME_YES

val_choice "$mode" server client || { log_error "--mode server|client is required"; usage >&2; exit "$SVS_E_USAGE"; }
vpn=${vpn:-$(cfg_get VPN_TYPE openvpn)}
val_choice "$vpn" openvpn wireguard none || { log_error "invalid --vpn" "vpn=$vpn"; exit "$SVS_E_USAGE"; }
[[ -z $fwprofile ]] || val_choice "$fwprofile" minimal standard strict high custom \
    || { log_error "invalid --firewall-profile" "profile=$fwprofile"; exit "$SVS_E_USAGE"; }
[[ -z $pubaddr ]] || val_hostname "$pubaddr" || val_ip "$pubaddr" \
    || { log_error "invalid --public-address" "value=$pubaddr"; exit "$SVS_E_USAGE"; }

# ---------------------------------------------------------------- architecture selection (ADR-001/002)
arch=""
case "$vpn/$stunnel" in
    openvpn/yes)   arch=A; export SVS_OPENVPN_PROTO=tcp SVS_OPENVPN_LISTEN=127.0.0.1 ;;
    openvpn/no)    arch=D; export SVS_OPENVPN_PROTO=udp ;;
    wireguard/no)  arch=C ;;
    wireguard/yes) arch=B; export SVS_WG_TRANSPORT=uot-tls
        if [[ $experimental != yes ]]; then
            log_error "WireGuard over stunnel (Architecture B) is experimental: add --allow-experimental (see docs/networking/udp-encapsulation.md)"
            exit "$SVS_E_UNSUPPORTED"
        fi
        export SVS_ALLOW_EXPERIMENTAL=yes ;;
    none/*)        arch=E; [[ $stunnel == yes ]] && { log_error "--enable-stunnel needs a VPN (stunnel protects the VPN transport)"; exit "$SVS_E_USAGE"; } ;;
esac
export SVS_VPN_TYPE="$vpn" SVS_STUNNEL_ENABLED="$stunnel"
[[ -n $fwprofile ]] && export SVS_FIREWALL_PROFILE="$fwprofile"
[[ -n $pubaddr ]] && export SVS_PUBLIC_ADDRESS="$pubaddr"
export SVS_ACCESS_ENABLED="$accesstrail"

os_detect
os_require_supported

# ---------------------------------------------------------------- module list
modules=()
if [[ $mode == server ]]; then
    # order: identities → accounts → VPN (its address must be up before sshd binds to it)
    #        → SSH (anti-lockout) → firewall (timed rollback) → host hardening → traceability
    modules+=(certificates users)
    case "$arch" in
        A) modules+=(openvpn stunnel) ;;
        B) modules+=(wireguard stunnel) ;;
        C) modules+=(wireguard) ;;
        D) modules+=(openvpn) ;;
    esac
    modules+=(openssh firewall security)
    [[ $accesstrail == yes ]] && modules+=(accesstrail)
    if [[ -n $admin ]]; then
        val_name "$admin" || { log_error "invalid --admin" "name=$admin"; exit "$SVS_E_USAGE"; }
        [[ -r $admin_key ]] || { log_error "--admin needs --admin-ssh-pubkey FILE (readable)"; exit "$SVS_E_USAGE"; }
    elif [[ -z $(getent group "$(cfg_get USERS_ADMIN_GROUP svs-admins)" 2>/dev/null | cut -d: -f4) ]]; then
        log_error "no administrator: give --admin NAME --admin-ssh-pubkey FILE (SSH would otherwise lock everyone out)"
        exit "$SVS_E_USAGE"
    fi
    if [[ -z ${SVS_PUBLIC_ADDRESS:-$(cfg_get PUBLIC_ADDRESS "")} && $arch != E ]]; then
        log_error "--public-address is required for a server (clients connect to it; it goes into the server certificate)"
        exit "$SVS_E_USAGE"
    fi
else
    [[ -n $profile_dir && -d $profile_dir ]] || { log_error "--mode client needs --profile DIR (exported by configure.sh --export-client)"; exit "$SVS_E_USAGE"; }
fi

missing=()
for m in "${modules[@]}"; do module_available "$m" || missing+=("$m"); done
if ((${#missing[@]})); then
    log_error "modules not available in this version" "modules=${missing[*]}"
    exit "$SVS_E_UNSUPPORTED"
fi

# ---------------------------------------------------------------- plan
echo "=== Installation plan (operation $SVS_OP_ID)"
echo "  Mode            : $mode"
echo "  Architecture    : $arch  (vpn=$vpn, stunnel=$stunnel)"
echo "  Distribution    : $OS_PRETTY_NAME ($OS_SUPPORT)"
echo "  Init system     : $(svc_detect_init)"
echo "  Firewall manager: $(fw_detect)  other active: $(fw_conflicts | paste -sd, - || true)"
echo "  Dry run         : $SVS_DRY_RUN"
if [[ $mode == server ]]; then
    echo "  Modules         : ${modules[*]}"
    for m in "${modules[@]}"; do echo; module_call "$m" plan; done
else
    echo "  Client profile  : $profile_dir"
fi
((plan_only)) && exit 0

[[ $mode == server ]] && echo "  Administrator   : ${admin:-existing members of $(cfg_get USERS_ADMIN_GROUP svs-admins)}"

if [[ $SVS_DRY_RUN != 1 ]]; then
    require_root
    confirm "Apply this installation plan (operation $SVS_OP_ID)?" || { log_warn "aborted by operator"; exit "$SVS_E_ABORTED"; }
fi

# ---------------------------------------------------------------- client mode
install_client() {
    # Files produced by configure.sh --export-client (docs/administration/client-profiles.md)
    local f b n=0 key_missing=0 next=()
    case "$vpn" in
        openvpn) pkg_install openvpn ;;
        wireguard) pkg_install wireguard ;;
    esac
    [[ $stunnel == yes ]] && pkg_install stunnel
    pc_begin "client profile"
    for f in "$profile_dir"/*; do
        [[ -f $f ]] || continue
        b=$(basename "$f")
        case "$b" in
            *.ovpn)
                cfg_install_file "$f" /etc/openvpn/client/svs.conf 0600 root:root; n=$((n + 1))
                next+=("OpenVPN: systemctl enable --now openvpn-client@svs   (or: openvpn --config /etc/openvpn/client/svs.conf)") ;;
            wg-*.conf)
                cfg_install_file "$f" /etc/wireguard/svs.conf 0600 root:root; n=$((n + 1))
                next+=("WireGuard: systemctl enable --now wg-quick@svs   (or: wg-quick up svs)") ;;
            stunnel-svs-client.conf|*.crt|*.key|ca-chain.pem)
                [[ $stunnel == yes ]] || continue
                cfg_install_file "$f" "/etc/stunnel/svs-client/$b" 0600 root:root; n=$((n + 1))
                [[ $b == stunnel-svs-client.conf ]] && next=("stunnel (start first): stunnel /etc/stunnel/svs-client/stunnel-svs-client.conf" "${next[@]+"${next[@]}"}") ;;
            KEY-NOT-INCLUDED.txt) key_missing=1 ;;
        esac
    done
    if ((n)); then pc_ok "$n profile file(s) installed (0600)"; else pc_fail "no recognised profile file in $profile_dir" "" "ls $profile_dir"; fi
    ((key_missing)) && pc_warn "the private key was generated on this client" "not part of the bundle" "install it as /etc/stunnel/svs-client/<name>.key (0600)"
    pc_end || return 1
    # services are not started automatically: the operator starts them in this order
    printf 'Next steps:\n'; printf '  %s\n' "${next[@]+"${next[@]}"}"
}

# Persist the architecture so later commands (configure.sh, healthcheck, export) agree with it.
persist_choices() {
    local f; f=$(tmp_make)
    {
        echo "# Written by bin/install.sh (operation $SVS_OP_ID). Architecture $arch."
        echo "# Loaded after the other site files; edit with care (re-run install.sh --plan)."
        echo "VPN_TYPE=$vpn"
        echo "STUNNEL_ENABLED=$stunnel"
        [[ -n ${SVS_PUBLIC_ADDRESS:-} ]] && echo "PUBLIC_ADDRESS=$SVS_PUBLIC_ADDRESS"
        [[ -n $fwprofile ]] && echo "FIREWALL_PROFILE=$fwprofile"
        echo "ACCESS_ENABLED=$accesstrail"
        case "$arch" in
            A) echo "OPENVPN_PROTO=tcp" ;;
            B) echo "WG_TRANSPORT=uot-tls"; echo "ALLOW_EXPERIMENTAL=yes" ;;
            C) echo "WG_TRANSPORT=udp" ;;
        esac
    } > "$f"
    [[ $SVS_DRY_RUN == 1 ]] || (umask 027; mkdir -p "$SVS_ETC")
    cfg_install_file "$f" "$SVS_ETC/install.conf" 0640 root:root
}

rc=0 done_modules=()
if [[ $mode == client ]]; then
    install_client || rc=$?
else
    persist_choices || rc=$?
    for m in "${modules[@]}"; do
        ((rc == 0)) || break
        log_info "installing module" "module=$m"
        if module_call "$m" install; then
            state_mark_installed "$m"; done_modules+=("$m")
        else
            rc=$?
            log_error "module installation failed" "module=$m" "rc=$rc"
            break
        fi
        if [[ $m == users && -n $admin ]]; then
            module_load users
            users_create "$admin" --ssh-pubkey "$admin_key" --client-host "$(hostname -s)" \
                || { rc=$?; log_error "administrator account creation failed" "name=$admin"; break; }
        fi
    done
fi

report=$(report_write "Installation report — $mode / architecture ${arch:-client}")
if ((rc != 0)) && [[ $SVS_DRY_RUN != 1 ]]; then
    if ((rollback)); then
        log_warn "rolling back every file changed by this operation" "op=$SVS_OP_ID"
        bk_rollback "$SVS_OP_ID" || log_error "rollback incomplete: see journal" "dir=$SVS_BACKUP_DIR/$SVS_OP_ID"
        for m in "${done_modules[@]+"${done_modules[@]}"}"; do state_mark_removed "$m"; done
        echo "Installation FAILED and was rolled back. Report: $report" >&2
        exit "$SVS_E_ROLLEDBACK"
    fi
    echo "Installation FAILED (partial state kept, --no-rollback). Rollback: restore.sh --rollback $SVS_OP_ID. Report: $report" >&2
    exit "$SVS_E_APPLY"
fi
echo "Installation complete. Report: $report"
