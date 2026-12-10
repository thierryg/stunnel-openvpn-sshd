#!/usr/bin/env bash
# src/common/confirm.sh — explicit confirmations.
#
# confirm "question"            -> 0 if confirmed
#   interactive (stdin is a tty): the operator must type "yes"
#   non-interactive: only SVS_ASSUME_YES=1 (CLI --yes) confirms; otherwise refuse
# confirm_critical "question"   -> like confirm, but --yes alone is NOT enough in
#   non-interactive mode: SVS_CONFIRM_CRITICAL must equal the operation id
#   printed by the plan (prevents blind automation of lockout-prone changes).

confirm() {
    local q="$1" answer
    if [[ -t 0 ]]; then
        printf '%s\nType "yes" to continue: ' "$q" >&2
        read -r answer || return 1
        [[ $answer == yes ]]
    elif [[ $SVS_ASSUME_YES == 1 ]]; then
        log_info "confirmed by --yes" "question=$q"
    else
        log_error "confirmation required (use --yes in non-interactive mode)" "question=$q"
        return 1
    fi
}

confirm_critical() {
    local q="$1" answer
    if [[ -t 0 ]]; then
        printf '%s\nThis change can cut administrative access.\nType the operation id (%s) to continue: ' "$q" "$SVS_OP_ID" >&2
        read -r answer || return 1
        [[ $answer == "$SVS_OP_ID" ]]
    elif [[ $SVS_ASSUME_YES == 1 && ${SVS_CONFIRM_CRITICAL:-} == "$SVS_OP_ID" ]]; then
        log_info "critical change confirmed by operation id" "question=$q"
    else
        log_error "critical confirmation required: set SVS_OP_ID and SVS_CONFIRM_CRITICAL to the same value, with --yes" "question=$q"
        return 1
    fi
}
