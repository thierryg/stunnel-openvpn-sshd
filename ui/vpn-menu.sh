#!/usr/bin/env bash
# ui/vpn-menu.sh — VPN clients
SVS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=ui/ui-lib.sh
source "$SVS_ROOT/ui/ui-lib.sh"
B="$SVS_ROOT/bin"

handle() {
    local v
    case "$1" in
        create)
            ui_need_root || return 0
            local name vpn
            name=$(ui_input "Client" "Client name ([A-Za-z0-9._-])" "") || return 0
            vpn=$(ui_menu "VPN" "Credential type" openvpn "OpenVPN / stunnel (X.509)" wireguard "WireGuard peer") || return 0
            ui_run "Create $name" "$B/configure.sh" --create-client "$name" --vpn "$vpn" ;;
        export)
            ui_need_root || return 0
            local name dir
            name=$(ui_input "Export" "Client name" "") || return 0
            dir=$(ui_input "Export" "Output directory (absolute path)" "/root/svs-clients/$name") || return 0
            ui_run "Export $name" "$B/configure.sh" --export-client "$name" --out "$dir" ;;
        revoke)
            ui_need_root || return 0
            local name reason
            name=$(ui_input "Revoke" "Client name" "") || return 0
            reason=$(ui_menu "Reason" "Revocation reason" keyCompromise "Key compromise" superseded "Superseded" cessationOfOperation "No longer needed" unspecified "Unspecified") || return 0
            ui_yesno "Revoke" "Revoke ALL credentials of $name now?" && ui_run "Revoke $name" "$B/configure.sh" --revoke-client "$name" --reason "$reason" ;;
        active) ui_run "Active sessions" "$B/access.sh" active ;;
    esac
}
[[ ${1:-} == --help ]] && { echo "Usage: $0   (interactive menu: VPN clients)"; exit 0; }
ui_loop "VPN clients" "Client credentials and profiles" handle \
    create "Create client credentials" \
    export "Export a client profile bundle" \
    revoke "Revoke a client (all credentials)" \
    active "Active sessions"
