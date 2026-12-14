#!/usr/bin/env bash
# bin/healthcheck.sh — read-only health of the deployment.
#
# Usage: healthcheck.sh [--all] [--module NAME]... [--quiet]
#   --all          every installed module (default) + global checks
#   --module NAME  only this module's post-checks
#   --quiet        print only WARN/FAIL lines and the summary
# Exit code: 0 all OK, 1 warnings only, 2 failures.
SVS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=src/core/bootstrap.sh
source "$SVS_ROOT/src/core/bootstrap.sh"
log_context healthcheck

usage() { sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; }
selected=() quiet=0
while (($#)); do
    case "$1" in
        --all) selected=() ;;
        --module) val_choice "${2:-}" "${SVS_MODULES[@]}" || { log_error "unknown module"; exit "$SVS_E_USAGE"; }; selected+=("$2"); shift ;;
        --quiet) quiet=1 ;;
        -h|--help) usage; exit 0 ;;
        *) log_error "unknown argument" "arg=$1"; exit "$SVS_E_USAGE" ;;
    esac
    shift
done
export SVS_DRY_RUN=0
os_detect

global_checks() {
    local f days end now pct
    pc_begin "global"
    pc_info "host $(hostname), $OS_PRETTY_NAME, kernel $OS_KERNEL, init $(svc_detect_init)"
    for f in "$SVS_STATE" "$SVS_BACKUP_DIR"; do
        [[ -d $f ]] || continue
        if [[ $(stat -c %a "$f") == 700 ]]; then pc_ok "$f is 0700"; else pc_fail "$f is $(stat -c %a "$f") (expected 700)" "" "ls -ld $f"; fi
    done
    pct=""; [[ -d $SVS_STATE ]] && pct=$(df -P "$SVS_STATE" 2>/dev/null | awk 'NR==2 {gsub(/%/, "", $5); print $5}' || true)
    if [[ -n $pct ]]; then
        if (( pct >= 95 )); then pc_fail "disk ${pct}% used on the state filesystem" "" "df -h $SVS_STATE"
        elif (( pct >= 85 )); then pc_warn "disk ${pct}% used on the state filesystem" "" "df -h $SVS_STATE"
        else pc_ok "disk ${pct}% used"; fi
    fi
    # certificates about to expire (issued by the framework)
    if [[ -d $SVS_STATE/pki/issued ]]; then
        now=$(date +%s)
        for f in "$SVS_STATE"/pki/issued/*/cert.pem "$SVS_STATE"/pki/root/ca.crt "$SVS_STATE"/pki/issuing/ca.crt; do
            [[ -f $f ]] || continue
            end=$(date -d "$(openssl x509 -in "$f" -noout -enddate | cut -d= -f2)" +%s)
            days=$(( (end - now) / 86400 ))
            if (( days < 0 )); then pc_warn "expired: $f" "" "configure.sh --list-certificates"
            elif (( days < 30 )); then pc_warn "expires in $days days: $f" "renewal needed" "configure.sh --revoke-client/--create-client"
            fi
        done
        pc_ok "certificate expiry scan done"
    fi
    pc_end || true
}

mapfile -t installed < <(state_installed_modules)
((${#selected[@]})) || selected=("${installed[@]+"${installed[@]}"}")
hc_out=$(tmp_make)
if ((quiet)); then exec 3>&1 1>"$hc_out"; fi
global_checks
for m in "${selected[@]+"${selected[@]}"}"; do
    module_available "$m" || continue
    module_call "$m" postcheck || true
done
if ((quiet)); then exec 1>&3; grep -E '^\[(WARN|FAIL)\]|^       (cause|diagnostic)' "$hc_out" || true; fi
fails=$(pc_total_failures) warns=$_PC_ALL_WARNS
echo "Summary: $_PC_ALL_OKS OK, $warns WARN, $fails FAIL (modules: ${selected[*]:-none})"
((fails > 0)) && exit 2
((warns > 0)) && exit 1
exit 0
