#!/usr/bin/env bash
# bin/configure.sh — configure one module: plan, explicit confirmation, apply, post-checks, report.
#
# Usage: configure.sh --module NAME [--plan] [--dry-run] [--yes] [--uninstall] [--allow-limited]
#        configure.sh --list-modules
#        configure.sh --create-client NAME [--vpn openvpn|wireguard|none] [--csr FILE]
#                     [--wg-pubkey KEY] [--ssh-pubkey FILE [--principals a,b] [--validity +8h]
#                     [--client-host HOST] [--source-address CIDR,...]]
#        configure.sh --revoke-client NAME [--reason keyCompromise|superseded|...]
#        configure.sh --list-certificates
#        configure.sh --refresh-crl
#        configure.sh --export-client NAME --out DIR       client profile bundle (0600 files)
#        configure.sh --create-user NAME [--ssh-pubkey FILE]   Unix admin account (svs-admins)
#        configure.sh --lock-user NAME | --unlock-user NAME | --delete-user NAME | --list-users
#        configure.sh --list-pending-firewall | --confirm-firewall OP_ID   (from a NEW session)
#   --module NAME   module to configure (see --list-modules)
#   --plan          print the plan and exit (no change)
#   --dry-run       run every step without changing the system (diffs are shown)
#   --yes           confirm in non-interactive mode (critical changes need more, see SECURITY.md)
#   --uninstall     remove what the module installed (journaled)
#   --allow-limited continue on a distribution with "limited" support
# Identity operations need the certificates module (configure.sh --module certificates).
# --create-client: X.509 client certificate (stunnel + OpenVPN) or WireGuard peer, plus an
#   optional SSH user certificate. Keys are generated here unless --csr / --wg-pubkey /
#   --ssh-pubkey provide the public part (recommended: private keys stay on the client).
# --revoke-client: revokes the X.509 certificate(s) (CRL), SSH certificates and keys (KRL)
#   and the WireGuard peer, then verifies each revocation.
SVS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=src/core/bootstrap.sh
source "$SVS_ROOT/src/core/bootstrap.sh"
log_context configure

usage() { sed -n '2,29p' "$0" | sed 's/^# \{0,1\}//'; }

module="" plan_only=0 uninstall=0 id_action="" id_name="" reason=unspecified id_opts=() out_dir=""
while (($#)); do
    case "$1" in
        --module) module="${2:-}"; shift ;;
        --plan) plan_only=1 ;;
        --dry-run) SVS_DRY_RUN=1 ;;
        --yes) SVS_ASSUME_YES=1 ;;
        --uninstall) uninstall=1 ;;
        --allow-limited) export SVS_ALLOW_LIMITED=1 ;;
        --list-modules)
            for m in "${SVS_MODULES[@]}"; do
                printf '%-14s %s\n' "$m" "$(module_available "$m" && echo implemented || echo "not implemented yet")"
            done
            exit 0 ;;
        --create-client|--revoke-client)
            id_action="${1#--}" id_name="${2:-}"; shift ;;
        --list-certificates|--refresh-crl|--list-users) id_action="${1#--}" ;;
        --list-pending-firewall)
            module_load firewall; fw_pending; exit $? ;;
        --confirm-firewall)
            require_root
            [[ ${2:-} =~ ^[A-Za-z0-9T:._-]+$ ]] || { log_error "--confirm-firewall OP_ID"; exit "$SVS_E_USAGE"; }
            module_load firewall
            if declare -F firewall_confirm >/dev/null; then firewall_confirm "$2"; else fw_confirm "$2"; fi
            exit $? ;;
        --export-client|--create-user|--lock-user|--unlock-user|--delete-user) id_action="${1#--}" id_name="${2:-}"; shift ;;
        --out) out_dir="${2:-}"; shift ;;
        --reason) reason="${2:-}"; shift ;;
        --vpn|--csr|--wg-pubkey|--ssh-pubkey|--principals|--validity|--client-host|--source-address)
            id_opts+=("$1" "${2:-}"); shift ;;
        -h|--help) usage; exit 0 ;;
        *) log_error "unknown argument" "arg=$1"; usage >&2; exit "$SVS_E_USAGE" ;;
    esac
    shift
done
export SVS_DRY_RUN SVS_ASSUME_YES

# _need FUNCTION MODULE — load MODULE and check that it provides FUNCTION
_need() {
    module_available "$2" || { log_error "module not available" "module=$2"; exit "$SVS_E_UNSUPPORTED"; }
    module_load "$2"
    declare -F "$1" >/dev/null || { log_error "function not provided by module" "function=$1" "module=$2"; exit "$SVS_E_UNSUPPORTED"; }
}

if [[ -n $id_action ]]; then
    # shellcheck source=modules/certificates/module.sh
    source "$SVS_ROOT/modules/certificates/module.sh"
    # service modules provide the live hooks used by revocation (CRL reload, session kill, peer removal)
    for _m in stunnel openvpn wireguard openssh users; do
        if module_available "$_m" && { state_is_installed "$_m" || [[ $id_action == export-client || $id_action == *-user* ]]; }; then
            module_load "$_m"
        fi
    done
    log_context certificates "$id_action"
    case "$id_action" in
        list-certificates) id_list; exit 0 ;;
        refresh-crl)
            require_root
            pki_gen_crl issuing || exit "$SVS_E_APPLY"
            rc=0
            for hook in stunnel_reload_crl openvpn_reload_crl; do
                if declare -F "$hook" >/dev/null; then "$hook" || rc=$?; fi
            done
            log_info "CRL refreshed" "days_left=$(pki_crl_days_left)"
            exit "$rc" ;;
        create-client)
            require_root
            [[ -n $id_name ]] || { usage >&2; exit "$SVS_E_USAGE"; }
            confirm "Create credentials for '$id_name' (operation $SVS_OP_ID)?" || exit "$SVS_E_ABORTED"
            rc=0; id_create_client "$id_name" "${id_opts[@]+"${id_opts[@]}"}" || rc=$?
            report=$(report_write "Identity report — create $id_name"); echo "Report: $report"
            exit "$rc" ;;
        export-client)
            require_root
            [[ -n $id_name && -n $out_dir ]] || { log_error "--export-client NAME --out DIR"; exit "$SVS_E_USAGE"; }
            val_name "$id_name" || { log_error "invalid name"; exit "$SVS_E_USAGE"; }
            val_abs_path "$out_dir" || { log_error "--out must be an absolute path"; exit "$SVS_E_USAGE"; }
            (umask 077; mkdir -p "$out_dir")
            n=0
            if [[ -f $(wg_dir)/peers/$id_name.pub ]]; then
                _need wireguard_export_client wireguard
                wireguard_export_client "$id_name" "$out_dir/wg-$id_name.conf" && n=$((n + 1))
            fi
            if [[ -f $(pki_dir)/issued/$id_name/cert.pem ]]; then
                if [[ $(cfg_get VPN_TYPE openvpn) == openvpn ]]; then
                    _need openvpn_export_client openvpn
                    openvpn_export_client "$id_name" "$out_dir/$id_name.ovpn" && n=$((n + 1))
                fi
                if [[ $(cfg_get STUNNEL_ENABLED no) == yes ]]; then
                    _need stunnel_export_client stunnel
                    stunnel_export_client "$id_name" "$out_dir" && n=$((n + 1))
                fi
            fi
            ((n)) || { log_error "no credential to export for this name" "name=$id_name"; exit 1; }
            chmod -R go-rwx "$out_dir"
            echo "Client bundle written to $out_dir (transfer it through a protected channel; files are 0600)"
            exit 0 ;;
        create-user|lock-user|unlock-user|delete-user)
            require_root
            [[ -n $id_name ]] || { usage >&2; exit "$SVS_E_USAGE"; }
            fn="users_${id_action%-user}"
            _need "$fn" users
            # lock/unlock/delete ask their own confirmation (delete: critical, operation id)
            if [[ $id_action == create-user ]]; then
                confirm "Create Unix account '$id_name' in $(cfg_get USERS_ADMIN_GROUP svs-admins) (operation $SVS_OP_ID)?" || exit "$SVS_E_ABORTED"
            fi
            rc=0; "$fn" "$id_name" "${id_opts[@]+"${id_opts[@]}"}" || rc=$?
            report=$(report_write "User report — $id_action $id_name"); echo "Report: $report"
            exit "$rc" ;;
        list-users) _need users_list users; users_list; exit 0 ;;
        revoke-client)
            require_root
            [[ -n $id_name ]] || { usage >&2; exit "$SVS_E_USAGE"; }
            confirm "Revoke ALL credentials of '$id_name' (operation $SVS_OP_ID)?" || exit "$SVS_E_ABORTED"
            rc=0; id_revoke_client "$id_name" "$reason" || rc=$?
            report=$(report_write "Identity report — revoke $id_name"); echo "Report: $report"
            exit "$rc" ;;
    esac
fi

[[ -n $module ]] || { usage >&2; exit "$SVS_E_USAGE"; }
val_choice "$module" "${SVS_MODULES[@]}" || { log_error "unknown module" "module=$module"; exit "$SVS_E_USAGE"; }
module_available "$module" || { log_error "module not implemented yet" "module=$module"; exit "$SVS_E_UNSUPPORTED"; }

os_detect
os_require_supported
log_info "configure start" "module=$module" "op=$SVS_OP_ID" "dry_run=$SVS_DRY_RUN"

if ((uninstall)); then
    confirm "Uninstall module '$module' (operation $SVS_OP_ID)?" || exit "$SVS_E_ABORTED"
    module_call "$module" uninstall
    state_mark_removed "$module"
    log_info "uninstalled; rollback with: restore.sh --rollback $SVS_OP_ID" "module=$module"
    exit 0
fi

module_call "$module" plan
((plan_only)) && exit 0
if [[ $SVS_DRY_RUN != 1 ]]; then
    confirm "Apply this plan (operation $SVS_OP_ID)?" || { log_warn "aborted by operator"; exit "$SVS_E_ABORTED"; }
fi
rc=0
module_call "$module" install || rc=$?
((rc == 0)) && state_mark_installed "$module"
report=$(report_write "Configuration report — module $module")
if ((rc != 0)); then
    log_error "module configuration failed; previous files can be restored" "module=$module" "rollback_op=$SVS_OP_ID"
    echo "Rollback: SVS_OP_ID=$SVS_OP_ID — journal in $SVS_BACKUP_DIR/$SVS_OP_ID (report: $report)" >&2
    exit "$SVS_E_POSTCHECK"
fi
echo "Report: $report"
