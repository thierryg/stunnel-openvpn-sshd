#!/usr/bin/env bash
# src/core/state.sh — record of installed modules (drives healthcheck, uninstall, status).
# File: $SVS_STATE/installed-modules — one "<module> <op-id> <utc-time>" line per module.

state_file() { printf '%s/installed-modules' "$SVS_STATE"; }

state_mark_installed() {
    local m="$1" f
    [[ $SVS_DRY_RUN == 1 ]] && return 0
    f=$(state_file)
    (umask 077; mkdir -p "$SVS_STATE"; touch "$f")
    sed -i "/^$m /d" "$f"
    printf '%s %s %s\n' "$m" "$SVS_OP_ID" "$(date -u +%FT%TZ)" >> "$f"
}

state_mark_removed() {
    local f
    [[ $SVS_DRY_RUN == 1 ]] && return 0
    f=$(state_file)
    [[ -f $f ]] && sed -i "/^$1 /d" "$f"
    return 0
}

state_installed_modules() {
    local f m
    f=$(state_file)
    [[ -f $f ]] || return 0
    # keep the canonical dependency order
    for m in "${SVS_MODULES[@]}"; do grep -q "^$m " "$f" && echo "$m"; done
    return 0
}

state_is_installed() { [[ -f $(state_file) ]] && grep -q "^$1 " "$(state_file)"; }
