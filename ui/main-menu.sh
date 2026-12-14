#!/usr/bin/env bash
# ui/main-menu.sh — Main menu
SVS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=ui/ui-lib.sh
source "$SVS_ROOT/ui/ui-lib.sh"
# shellcheck disable=SC2034 # used by some handlers
B="$SVS_ROOT/bin"

handle() {
    local v
    case "$1" in
        install) "$SVS_ROOT/ui/installation-menu.sh" ;;
        vpn) "$SVS_ROOT/ui/vpn-menu.sh" ;;
        cert) "$SVS_ROOT/ui/certificate-menu.sh" ;;
        fw) "$SVS_ROOT/ui/firewall-menu.sh" ;;
        ssh) "$SVS_ROOT/ui/ssh-menu.sh" ;;
        svc) "$SVS_ROOT/ui/service-menu.sh" ;;
        audit) "$SVS_ROOT/ui/audit-menu.sh" ;;
        uninstall) "$SVS_ROOT/ui/uninstall-menu.sh" ;;
    esac
}
[[ ${1:-} == --help ]] && { echo "Usage: $0   (interactive menu: Main menu)"; exit 0; }
ui_loop "Main menu" "Secure remote administration infrastructure" handle \
    install "Installation (inspect, plan, install)" \
    vpn "VPN clients (create, export, revoke)" \
    cert "Certificates and authorities" \
    fw "Firewall" \
    ssh "OpenSSH" \
    svc "Services and health" \
    audit "Audit and access trail" \
    uninstall "Uninstall"
