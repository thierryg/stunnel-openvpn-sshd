#!/usr/bin/env bash
# ui/audit-menu.sh — Audit
SVS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=ui/ui-lib.sh
source "$SVS_ROOT/ui/ui-lib.sh"
B="$SVS_ROOT/bin"

handle() {
    local v
    case "$1" in
        quick) ui_run "Audit (quick)" "$B/audit.sh" --quick ;;
        full) ui_need_root && ui_run "Audit (full)" "$B/audit.sh" --full ;;
        alerts) ui_run "Alerts" "$B/access.sh" alerts --since 7d ;;
        search)
            v=$(ui_input "Search" "User (empty = all)" "") || return 0
            if [[ -n $v ]]; then ui_run "Search" "$B/access.sh" search --user "$v" --since 30d
            else ui_run "Search" "$B/access.sh" search --since 7d; fi ;;
        stats) ui_run "Statistics" "$B/access.sh" stats --since 7d ;;
        map)
            v=$(ui_input "Map" "Output file (absolute path)" "/root/access-map.html") || return 0
            ui_run "Map" "$B/access.sh" map --since 30d --out "$v" ;;
    esac
}
[[ ${1:-} == --help ]] && { echo "Usage: $0   (interactive menu: Audit)"; exit 0; }
ui_loop "Audit" "Security audit and access trail" handle \
    quick "Quick security audit" \
    full "Full security audit (ssh-audit, TLS scan, nmap, lynis)" \
    alerts "Access alerts (7 days)" \
    search "Search accesses" \
    stats "Access statistics" \
    map "Access map (HTML)"
