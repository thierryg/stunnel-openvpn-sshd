#!/usr/bin/env bash
# ui/installation-menu.sh — Installation
SVS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=ui/ui-lib.sh
source "$SVS_ROOT/ui/ui-lib.sh"
B="$SVS_ROOT/bin"

handle() {
    local v
    case "$1" in
        inspect) ui_run "System inspection" "$B/status.sh" --system ;;
        server)
            ui_need_root || return 0
            local vpn st addr prof args=()
            vpn=$(ui_menu "VPN" "Choose the VPN" openvpn "OpenVPN" wireguard "WireGuard" none "No VPN (management networks only)") || return 0
            st=no; [[ $vpn != none ]] && ui_yesno "stunnel" "Carry the VPN inside TLS on TCP 443 with stunnel?" && st=yes
            addr=$(ui_input "Public address" "Address or DNS name clients connect to" "") || return 0
            prof=$(ui_menu "Firewall" "Firewall profile" standard "Standard" minimal "Minimal" strict "Strict" high "High security") || return 0
            args=(--mode server --vpn "$vpn" --public-address "$addr" --firewall-profile "$prof")
            [[ $st == yes ]] && args+=(--enable-stunnel)
            [[ $vpn == wireguard && $st == yes ]] && args+=(--allow-experimental)
            ui_run "Plan" "$B/install.sh" "${args[@]}" --plan || return 0
            ui_yesno "Install" "Apply this plan? The installer will ask for confirmation again." || return 0
            ui_run "Installation" "$B/install.sh" "${args[@]}" ;;
        dry) ui_run "Dry run" "$B/install.sh" --mode server --vpn openvpn --enable-stunnel --public-address vpn.example.invalid --dry-run --yes ;;
        module)
            ui_need_root || return 0
            v=$(ui_menu "Module" "Configure one module" certificates "PKI" firewall "Firewall" stunnel "stunnel" openvpn "OpenVPN" wireguard "WireGuard" openssh "OpenSSH" users "Users" security "Host hardening" accesstrail "Access trail") || return 0
            ui_run "Plan $v" "$B/configure.sh" --module "$v" --plan && ui_yesno "$v" "Apply?" && ui_run "Configure $v" "$B/configure.sh" --module "$v" ;;
    esac
}
[[ ${1:-} == --help ]] && { echo "Usage: $0   (interactive menu: Installation)"; exit 0; }
ui_loop "Installation" "Inspect the system, review the plan, install" handle \
    inspect "Inspect this system (read-only)" \
    server "Install a server (guided)" \
    dry "Dry run of a default server installation" \
    module "Configure a single module"
