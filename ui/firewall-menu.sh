#!/usr/bin/env bash
# ui/firewall-menu.sh — Firewall
SVS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=ui/ui-lib.sh
source "$SVS_ROOT/ui/ui-lib.sh"
B="$SVS_ROOT/bin"

handle() {
    local v
    case "$1" in
        plan) ui_run "Firewall plan" "$B/configure.sh" --module firewall --plan ;;
        apply) ui_need_root && ui_run "Firewall" "$B/configure.sh" --module firewall ;;
        status) ui_run "Firewall health" "$B/healthcheck.sh" --module firewall ;;
        rollback)
            ui_need_root || return 0
            v=$(ui_input "Rollback" "Operation id to roll back (see restore.sh --list-operations)" "") || return 0
            ui_run "Rollback" "$B/restore.sh" --rollback "$v" ;;
    esac
}
[[ ${1:-} == --help ]] && { echo "Usage: $0   (interactive menu: Firewall)"; exit 0; }
ui_loop "Firewall" "Firewall profile (one manager only, automatic rollback)" handle \
    plan "Show the firewall plan" \
    apply "Apply the firewall profile" \
    status "Firewall health" \
    rollback "Roll back an operation"
