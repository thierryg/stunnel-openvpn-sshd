#!/usr/bin/env bash
# ui/certificate-menu.sh — Certificates
SVS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=ui/ui-lib.sh
source "$SVS_ROOT/ui/ui-lib.sh"
B="$SVS_ROOT/bin"

handle() {
    local v
    case "$1" in
        init) ui_need_root && ui_run "Initialize authorities" "$B/configure.sh" --module certificates ;;
        list) ui_run "Certificates" "$B/configure.sh" --list-certificates ;;
        crl) ui_need_root && ui_run "Refresh CRL" "$B/configure.sh" --refresh-crl ;;
        sshcert)
            ui_need_root || return 0
            local name key host
            name=$(ui_input "SSH certificate" "User name" "") || return 0
            key=$(ui_input "SSH certificate" "Path of the user public key (.pub)" "") || return 0
            host=$(ui_input "SSH certificate" "Client machine name (key ID)" "unknown") || return 0
            ui_run "SSH certificate" "$B/configure.sh" --create-client "$name" --vpn none --ssh-pubkey "$key" --client-host "$host" ;;
    esac
}
[[ ${1:-} == --help ]] && { echo "Usage: $0   (interactive menu: Certificates)"; exit 0; }
ui_loop "Certificates" "X.509 PKI, SSH CA, WireGuard identities" handle \
    init "Initialize the X.509 and SSH authorities" \
    list "List certificates, SSH certificates, WireGuard peers" \
    crl "Refresh the CRL" \
    sshcert "Sign an SSH user certificate"
