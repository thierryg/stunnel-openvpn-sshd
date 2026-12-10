#!/usr/bin/env bash
# bin/configure.sh — configure one module: plan, explicit confirmation, apply, post-checks, report.
#
# Usage: configure.sh --module NAME [--plan] [--dry-run] [--yes] [--uninstall] [--allow-limited]
#        configure.sh --list-modules
#   --module NAME   module to configure (see --list-modules)
#   --plan          print the plan and exit (no change)
#   --dry-run       run every step without changing the system (diffs are shown)
#   --yes           confirm in non-interactive mode (critical changes need more, see SECURITY.md)
#   --uninstall     remove what the module installed (journaled)
#   --allow-limited continue on a distribution with "limited" support
# PKI operations (--create-client, --revoke-client, --list-certificates) arrive with the
# certificates module (Phase 3) and are refused until then.
SVS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=src/core/bootstrap.sh
source "$SVS_ROOT/src/core/bootstrap.sh"
log_context configure

usage() { sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; }

module="" plan_only=0 uninstall=0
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
        --create-client|--revoke-client|--list-certificates)
            log_error "PKI operations are not implemented yet (certificates module, Phase 3)" "option=$1"
            exit "$SVS_E_UNSUPPORTED" ;;
        -h|--help) usage; exit 0 ;;
        *) log_error "unknown argument" "arg=$1"; usage >&2; exit "$SVS_E_USAGE" ;;
    esac
    shift
done
export SVS_DRY_RUN SVS_ASSUME_YES
[[ -n $module ]] || { usage >&2; exit "$SVS_E_USAGE"; }
val_choice "$module" "${SVS_MODULES[@]}" || { log_error "unknown module" "module=$module"; exit "$SVS_E_USAGE"; }
module_available "$module" || { log_error "module not implemented yet" "module=$module"; exit "$SVS_E_UNSUPPORTED"; }

os_detect
os_require_supported
log_info "configure start" "module=$module" "op=$SVS_OP_ID" "dry_run=$SVS_DRY_RUN"

if ((uninstall)); then
    confirm "Uninstall module '$module' (operation $SVS_OP_ID)?" || exit "$SVS_E_ABORTED"
    module_call "$module" uninstall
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
report=$(report_write "Configuration report — module $module")
if ((rc != 0)); then
    log_error "module configuration failed; previous files can be restored" "module=$module" "rollback_op=$SVS_OP_ID"
    echo "Rollback: SVS_OP_ID=$SVS_OP_ID — journal in $SVS_BACKUP_DIR/$SVS_OP_ID (report: $report)" >&2
    exit "$SVS_E_POSTCHECK"
fi
echo "Report: $report"
