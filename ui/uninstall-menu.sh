#!/usr/bin/env bash
# ui/uninstall-menu.sh — Uninstall
SVS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=ui/ui-lib.sh
source "$SVS_ROOT/ui/ui-lib.sh"
B="$SVS_ROOT/bin"

handle() {
    local v
    case "$1" in
        dry) ui_run "Uninstall (dry run)" "$B/uninstall.sh" --dry-run ;;
        all) ui_need_root && ui_yesno "Uninstall" "Remove every module installed by the framework? PKI, access database and backups are kept." && ui_run "Uninstall" "$B/uninstall.sh" ;;
    esac
}
[[ ${1:-} == --help ]] && { echo "Usage: $0   (interactive menu: Uninstall)"; exit 0; }
ui_loop "Uninstall" "Remove what the framework installed (journaled)" handle \
    dry "Show what would be removed (dry run)" \
    all "Uninstall every module"
