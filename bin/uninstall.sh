#!/usr/bin/env bash
# bin/uninstall.sh — remove what the framework installed, in reverse dependency order.
#
# Usage: uninstall.sh [--module NAME]... [--all] [--purge-packages] [--dry-run] [--yes]
#   --module NAME      uninstall only this module (repeatable); default: every installed module
#   --purge-packages   also remove packages the framework installed (never pre-existing ones)
#   --dry-run          show what would be removed (diffs), change nothing
#   --yes              confirm in non-interactive mode
# Kept on purpose: the PKI (revocation history, CA keys), the access database (evidence),
# backups and logs. Every removed file is journaled: restore.sh --rollback <op-id> undoes it.
SVS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=src/core/bootstrap.sh
source "$SVS_ROOT/src/core/bootstrap.sh"
log_context uninstall

usage() { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; }

selected=() purge=0
while (($#)); do
    case "$1" in
        --module) val_choice "${2:-}" "${SVS_MODULES[@]}" || { log_error "unknown module" "module=${2:-}"; exit "$SVS_E_USAGE"; }
                  selected+=("$2"); shift ;;
        --all) selected=() ;;
        --purge-packages) purge=1 ;;
        --dry-run) SVS_DRY_RUN=1 ;;
        --yes) SVS_ASSUME_YES=1 ;;
        -h|--help) usage; exit 0 ;;
        *) log_error "unknown argument" "arg=$1"; usage >&2; exit "$SVS_E_USAGE" ;;
    esac
    shift
done
export SVS_DRY_RUN SVS_ASSUME_YES
os_detect

mapfile -t installed < <(state_installed_modules)
if ((${#selected[@]} == 0)); then selected=("${installed[@]+"${installed[@]}"}"); fi
if ((${#selected[@]} == 0)); then echo "Nothing installed by the framework (state: $(state_file))."; exit 0; fi

# reverse order of SVS_MODULES (consumers first, PKI last)
order=()
for ((i = ${#SVS_MODULES[@]} - 1; i >= 0; i--)); do
    for m in "${selected[@]}"; do [[ $m == "${SVS_MODULES[i]}" ]] && order+=("$m"); done
done

echo "=== Uninstall plan (operation $SVS_OP_ID)"
echo "  Modules (in order): ${order[*]}"
echo "  Packages          : $( ((purge)) && echo "remove those installed by the framework ($(paste -sd' ' "$SVS_STATE/installed-packages" 2>/dev/null))" || echo kept)"
echo "  Kept              : PKI, SSH CA, access database, backups, logs"
echo "  Dry run           : $SVS_DRY_RUN"
if [[ $SVS_DRY_RUN != 1 ]]; then
    require_root
    confirm "Uninstall these modules (operation $SVS_OP_ID)?" || exit "$SVS_E_ABORTED"
fi

rc=0
for m in "${order[@]}"; do
    module_available "$m" || { log_warn "module code missing, skipping" "module=$m"; continue; }
    if module_call "$m" uninstall; then state_mark_removed "$m"
    else rc=1; log_error "uninstall failed" "module=$m"; fi
done
if ((purge)); then
    for logical in stunnel openvpn wireguard; do pkg_remove "$logical" || rc=1; done
fi
report=$(report_write "Uninstall report")
echo "Done (rc=$rc). Undo with: restore.sh --rollback $SVS_OP_ID. Report: $report"
exit "$rc"
