#!/usr/bin/env bash
# src/firewall/rollback-watcher.sh — detached anti-lockout watcher for one firewall operation.
#
# Usage (started by fw_apply_safe, never by hand): rollback-watcher.sh OPDIR TIMEOUT
#   OPDIR contains: backend, profile, rendered, saved state, foreign.before
# Within TIMEOUT seconds, the creation of OPDIR/confirm (from a NEW session) keeps the change
# and triggers persistence (fw_<backend>_commit). Otherwise — or on SIGTERM/SIGHUP — the
# previous state is restored. The verdict is written to OPDIR/result:
#   kept | rolled-back | rollback-failed
set -Eeuo pipefail
dir="${1:?usage: rollback-watcher.sh OPDIR TIMEOUT}" timeout="${2:?timeout}"
: "${SVS_ROOT:?}"
export SVS_QUIET=1
# shellcheck source=src/core/bootstrap.sh
source "$SVS_ROOT/src/core/bootstrap.sh"
log_context firewall rollback-watcher
[[ -d $dir && -f $dir/backend ]] || { log_error "invalid operation directory" "dir=$dir"; exit 1; }
[[ $timeout =~ ^[0-9]+$ ]] || { log_error "invalid timeout"; exit 1; }
backend=$(cat "$dir/backend")
fw_backend_load "$backend"

finish_rollback() {
    trap - TERM HUP INT
    if "fw_${backend}_restore" "$dir"; then
        echo rolled-back > "$dir/result"
        log_warn "firewall change not confirmed: previous state restored" "backend=$backend" "op=${dir##*/}"
    else
        echo rollback-failed > "$dir/result"
        log_critical "firewall rollback failed: manual action required" "state=$dir"
    fi
    exit 0
}
trap finish_rollback TERM HUP INT

deadline=$((SECONDS + timeout))
while ((SECONDS < deadline)); do
    if [[ -e $dir/confirm ]]; then
        trap - TERM HUP INT
        if "fw_${backend}_commit" "$dir/rendered" "$dir"; then
            echo kept > "$dir/result"
            after=$("fw_${backend}_foreign_fingerprint")
            if [[ $after != "$(cat "$dir/foreign.before")" ]]; then
                log_warn "rules owned by other managers changed during the operation (not by this framework)" "backend=$backend"
            fi
            log_info "firewall change confirmed and kept" "backend=$backend" "op=${dir##*/}"
            exit 0
        fi
        log_error "persistence failed after confirmation: restoring the previous state"
        finish_rollback
    fi
    sleep 1
done
finish_rollback
