#!/usr/bin/env bash
# src/logging/report.sh — post-check results and operation reports.
#
#   pc_begin "stunnel"                     start a post-check section
#   pc_ok   "Configuration syntax validated"
#   pc_warn "Firewall rule missing" "cause" "diagnostic command"
#   pc_fail "Service failed to start" "likely cause" "diagnostic command"
#   pc_end                                  returns 1 if any FAIL in the section
#   report_write                             writes logs/installation-report-<ts>.txt
#
# Output lines follow the project format:  [OK] ... / [WARN] ... / [FAIL] ...

_PC_SECTION="" _PC_FAILS=0 _PC_WARNS=0
_PC_ALL_FAILS=0 _PC_ALL_WARNS=0 _PC_ALL_OKS=0
_REPORT_LINES=()

_pc_emit() {
    local line="$1"
    _REPORT_LINES+=("$line")
    printf '%s\n' "$line"
}

pc_begin() {
    _PC_SECTION="$1" _PC_FAILS=0 _PC_WARNS=0
    _pc_emit ""
    _pc_emit "== Post-checks: $1"
}

pc_ok() {
    _PC_ALL_OKS=$((_PC_ALL_OKS + 1))
    _pc_emit "[OK]   $1"
    log_info "postcheck ok" "section=$_PC_SECTION" "check=$1"
}

# pc_warn MESSAGE [CAUSE] [DIAGNOSTIC]
pc_warn() {
    _PC_WARNS=$((_PC_WARNS + 1)) _PC_ALL_WARNS=$((_PC_ALL_WARNS + 1))
    _pc_emit "[WARN] $1"
    [[ -n ${2:-} ]] && _pc_emit "       cause:      $2"
    [[ -n ${3:-} ]] && _pc_emit "       diagnostic: $3"
    log_warn "postcheck warning" "section=$_PC_SECTION" "check=$1"
}

# pc_fail MESSAGE [CAUSE] [DIAGNOSTIC]
pc_fail() {
    _PC_FAILS=$((_PC_FAILS + 1)) _PC_ALL_FAILS=$((_PC_ALL_FAILS + 1))
    _pc_emit "[FAIL] $1"
    [[ -n ${2:-} ]] && _pc_emit "       cause:      $2"
    [[ -n ${3:-} ]] && _pc_emit "       diagnostic: $3"
    log_error "postcheck failed" "section=$_PC_SECTION" "check=$1"
}

pc_info() { _pc_emit "       $1"; }

pc_end() {
    _pc_emit "-- $_PC_SECTION: $_PC_FAILS failure(s), $_PC_WARNS warning(s)"
    [[ $_PC_FAILS -eq 0 ]]
}

pc_total_failures() { echo "$_PC_ALL_FAILS"; }

# report_write [TITLE] — write the accumulated report; prints its path
report_write() {
    local title="${1:-Operation report}" f
    f="$SVS_LOG_DIR/installation-report-$(date +%Y%m%d-%H%M%S).txt"
    (
        umask 077
        {
            printf '%s\n' "$title"
            printf 'Operation ID : %s\n' "$SVS_OP_ID"
            printf 'Host         : %s\n' "$(hostname 2>/dev/null || echo unknown)"
            printf 'Distribution : %s\n' "${OS_PRETTY_NAME:-unknown}"
            printf 'Kernel       : %s\n' "$(uname -r)"
            printf 'Framework    : %s\n' "$SVS_VERSION"
            printf 'Dry run      : %s\n' "$SVS_DRY_RUN"
            printf 'Summary      : %d OK, %d WARN, %d FAIL\n' "$_PC_ALL_OKS" "$_PC_ALL_WARNS" "$_PC_ALL_FAILS"
            printf '%s\n' "${_REPORT_LINES[@]}"
        } > "$f"
    ) || { log_warn "cannot write report" "file=$f"; return 0; }
    printf '%s\n' "$f"
}
