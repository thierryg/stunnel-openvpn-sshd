#!/usr/bin/env bash
# ui/service-menu.sh — Services
SVS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=ui/ui-lib.sh
source "$SVS_ROOT/ui/ui-lib.sh"
B="$SVS_ROOT/bin"

handle() {
    local v
    case "$1" in
        status) ui_run "Status" "$B/status.sh" --services ;;
        health) ui_run "Health" "$B/healthcheck.sh" --all ;;
        backup) ui_need_root && ui_run "Backup" "$B/backup.sh" --encrypted ;;
        ops) ui_run "Operations" "$B/restore.sh" --list-operations ;;
    esac
}
[[ ${1:-} == --help ]] && { echo "Usage: $0   (interactive menu: Services)"; exit 0; }
ui_loop "Services" "Status and health" handle \
    status "Service status" \
    health "Health check (all modules)" \
    backup "Encrypted backup" \
    ops "List journaled operations"
