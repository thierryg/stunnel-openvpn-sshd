#!/usr/bin/env bash
# src/core/modules.sh — module discovery and interface dispatch (architecture §4.2).

SVS_MODULES=(certificates firewall stunnel openvpn wireguard openssh users security accesstrail)

module_load() {
    local m="$1"
    val_choice "$m" "${SVS_MODULES[@]}" || { log_error "unknown module" "module=$m"; return "$SVS_E_USAGE"; }
    if [[ ! -r $SVS_ROOT/modules/$m/module.sh ]]; then
        log_error "module not implemented yet" "module=$m"
        return "$SVS_E_UNSUPPORTED"
    fi
    # shellcheck source=/dev/null
    source "$SVS_ROOT/modules/$m/module.sh"
}

# module_call MODULE FUNCTION [ARGS...] — e.g. module_call stunnel postcheck
module_call() {
    local m="$1" fn="$2"; shift 2
    module_load "$m" || return
    val_choice "$fn" describe preflight plan install configure postcheck status uninstall || {
        log_error "invalid module function" "function=$fn"; return "$SVS_E_USAGE"; }
    if ! declare -F "${m}_${fn}" >/dev/null; then
        log_error "module does not implement function" "module=$m" "function=$fn"
        return "$SVS_E_UNSUPPORTED"
    fi
    local prev_module="$SVS_LOG_MODULE" prev_action="$SVS_LOG_ACTION" rc=0
    log_context "$m" "$fn"
    "${m}_${fn}" "$@" || rc=$?
    log_context "$prev_module" "$prev_action"
    return "$rc"
}

module_available() { [[ -r $SVS_ROOT/modules/$1/module.sh ]]; }
