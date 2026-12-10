#!/usr/bin/env bash
# src/logging/log.sh — structured logging (logfmt) with secret redaction.
#
# Line format (one event per line, ADR-008):
#   ts=2026-12-10T12:00:00Z level=INFO host=srv1 op=<op-id> module=<m> action=<a> msg="..." k=v ...
# Destinations: $SVS_LOG_DIR/svs.log (0600) and stderr (human form).
# Levels: DEBUG < INFO < WARNING < ERROR < CRITICAL (threshold: $SVS_LOG_LEVEL).
#
# Redaction (log_redact) is applied to the message and every key=value field:
#   * PEM blocks (-----BEGIN ...----- ... -----END ...-----)
#   * values of keys named *key*, *pass*, *secret*, *token*, *psk* (key=..., password: ...)
#   * WireGuard-style base64 32-byte keys (44 chars ending with '=')

SVS_LOG_MODULE="${SVS_LOG_MODULE:-core}"
SVS_LOG_ACTION="${SVS_LOG_ACTION:-}"
_SVS_LOG_READY=0

_log_level_num() {
    case "$1" in
        DEBUG) echo 10 ;; INFO) echo 20 ;; WARNING|WARN) echo 30 ;;
        ERROR) echo 40 ;; CRITICAL) echo 50 ;; *) echo 20 ;;
    esac
}

log_init() {
    local old_umask
    old_umask=$(umask)
    umask 077
    if mkdir -p "$SVS_LOG_DIR" 2>/dev/null && touch "$SVS_LOG_DIR/svs.log" 2>/dev/null; then
        chmod 0700 "$SVS_LOG_DIR" 2>/dev/null || true
        chmod 0600 "$SVS_LOG_DIR/svs.log" 2>/dev/null || true
        _SVS_LOG_READY=1
    else
        _SVS_LOG_READY=0
        printf 'WARNING: log directory %s not writable; logging to stderr only\n' "$SVS_LOG_DIR" >&2
    fi
    umask "$old_umask"
}

# log_redact STRING — print STRING with secrets removed
log_redact() {
    local s="$1"
    # PEM blocks may arrive joined on one line or in pieces: drop anything between markers
    s=$(printf '%s' "$s" | sed -E \
        -e ':a' -e 'N' -e '$!ba' \
        -e 's/-----BEGIN [A-Z0-9 ]+-----.*-----END [A-Z0-9 ]+-----/[REDACTED-PEM]/g' \
        -e 's/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*/[REDACTED-PEM]/g')
    s=$(printf '%s' "$s" | sed -E \
        -e 's/(([A-Za-z_-]*(key|KEY|Key|pass|PASS|Pass|secret|SECRET|Secret|token|TOKEN|Token|psk|PSK|Psk)[A-Za-z_-]*)[[:space:]]*[=:][[:space:]]*)("[^"]*"|[^[:space:],;]+)/\1[REDACTED]/g' \
        -e 's#(^|[^A-Za-z0-9+/])[A-Za-z0-9+/]{43}=([^A-Za-z0-9+/=]|$)#\1[REDACTED-B64KEY]\2#g')
    printf '%s' "$s"
}

# _log LEVEL MSG [k=v ...]
_log() {
    local level="$1" msg="$2"; shift 2
    local threshold now host line kv
    threshold=$(_log_level_num "$SVS_LOG_LEVEL")
    [[ $(_log_level_num "$level") -ge $threshold ]] || return 0
    now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    host=$(hostname 2>/dev/null || echo unknown)
    msg=$(log_redact "$msg")
    line="ts=$now level=$level host=$host op=$SVS_OP_ID module=$SVS_LOG_MODULE"
    [[ -n $SVS_LOG_ACTION ]] && line+=" action=$SVS_LOG_ACTION"
    line+=" msg=\"${msg//\"/\\\"}\""
    for kv in "$@"; do
        kv=$(log_redact "$kv")
        line+=" ${kv// /_}"
    done
    if [[ $_SVS_LOG_READY -eq 1 ]]; then
        printf '%s\n' "$line" >> "$SVS_LOG_DIR/svs.log"
    fi
    if [[ ${SVS_QUIET:-0} -eq 0 || $level == ERROR || $level == CRITICAL ]]; then
        printf '%-8s [%s] %s%s\n' "$level" "$SVS_LOG_MODULE" "$msg" "${*:+ ($(log_redact "$*"))}" >&2
    fi
}

log_debug()    { _log DEBUG "$@"; }
log_info()     { _log INFO "$@"; }
log_warn()     { _log WARNING "$@"; }
log_error()    { _log ERROR "$@"; }
log_critical() { _log CRITICAL "$@"; }

# log_context MODULE [ACTION] — set the module/action fields for subsequent lines
log_context() { SVS_LOG_MODULE="$1"; SVS_LOG_ACTION="${2:-}"; }

# log_rotate [MAX_BYTES] [KEEP] — size-based rotation of svs.log
log_rotate() {
    local max="${1:-10485760}" keep="${2:-10}" f="$SVS_LOG_DIR/svs.log" i size
    [[ -f $f ]] || return 0
    size=$(stat -c %s "$f" 2>/dev/null || echo 0)
    (( size < max )) && return 0
    for ((i = keep - 1; i >= 1; i--)); do
        [[ -f $f.$i ]] && mv -f "$f.$i" "$f.$((i + 1))"
    done
    mv -f "$f" "$f.1"
    (umask 077; : > "$f")
}

log_init
