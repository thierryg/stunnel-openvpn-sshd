#!/usr/bin/env bash
# src/core/inspect.sh — read-only system inspection (installation wizard step 1).
# sys_inspect prints a human report; sys_inspect_kv prints key=value lines for
# tests and machine consumption. Nothing is modified.

_si_cmd() { command -v "$1" >/dev/null 2>&1; }

_si_existing() {  # list existing relevant installations
    local out=()
    _si_cmd stunnel || _si_cmd stunnel4 && out+=("stunnel:$( (stunnel -version 2>&1 || stunnel4 -version 2>&1) | grep -m1 -oE 'stunnel [0-9.]+' || echo present)")
    _si_cmd openvpn && out+=("openvpn:$(openvpn --version 2>/dev/null | head -n1 | awk '{print $2}')")
    _si_cmd wg && out+=("wireguard-tools:present")
    _si_cmd sshd && out+=("openssh:$(ssh -V 2>&1 | grep -oE 'OpenSSH_[0-9.p]+' || echo present)")
    [[ -d /etc/openvpn ]] && out+=("openvpn-config:/etc/openvpn")
    [[ -d /etc/wireguard ]] && out+=("wireguard-config:/etc/wireguard")
    [[ -d /etc/stunnel ]] && out+=("stunnel-config:/etc/stunnel")
    ((${#out[@]})) && printf '%s\n' "${out[@]}" || echo none
}

_si_pkg_managers() {
    local pm out=()
    for pm in apt dnf yum zypper pacman emerge apk xbps-install nix-env slackpkg swupd; do
        _si_cmd "$pm" && out+=("$pm")
    done
    ((${#out[@]})) && echo "${out[*]}" || echo none
}

sys_inspect_kv() {
    [[ -n ${OS_FAMILY:-} ]] || os_detect
    printf 'distribution=%s\n' "$OS_PRETTY_NAME"
    printf 'id=%s\nid_like=%s\nversion=%s\nfamily=%s\nsupport=%s\n' "$OS_ID" "$OS_ID_LIKE" "$OS_VERSION_ID" "$OS_FAMILY" "$OS_SUPPORT"
    printf 'kernel=%s\narch=%s\n' "$OS_KERNEL" "$OS_ARCH"
    printf 'cpu=%s\n' "$(awk -F: '/model name/ {gsub(/^ +/, "", $2); print $2; exit}' /proc/cpuinfo 2>/dev/null) ($(nproc 2>/dev/null || echo ?) cores)"
    printf 'memory=%s\n' "$(awk '/MemTotal/ {printf "%.1f GiB", $2/1048576}' /proc/meminfo 2>/dev/null)"
    printf 'disk_free_root=%s\n' "$(df -hP / 2>/dev/null | awk 'NR==2 {print $4}')"
    printf 'init=%s\n' "$(svc_detect_init)"
    printf 'package_manager=%s\navailable_package_managers=%s\n' "$OS_PKG_MGR" "$(_si_pkg_managers)"
    printf 'firewall=%s\n' "$(fw_detect)"
    printf 'firewall_other_active=%s\n' "$(fw_conflicts | paste -sd, -)"
    printf 'mac=%s\n' "$(os_mac_status | paste -sd, -)"
    printf 'secure_boot=%s\n' "$(os_secure_boot)"
    printf 'default_interface=%s\ndefault_gateway=%s\n' "$(net_default_iface)" "$(net_default_gateway)"
    printf 'ipv6=%s\n' "$(net_ipv6_enabled && echo enabled || echo disabled)"
    printf 'existing=%s\n' "$(_si_existing | paste -sd, -)"
}

sys_inspect() {
    [[ -n ${OS_FAMILY:-} ]] || os_detect
    echo "=== System inspection ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
    sys_inspect_kv | awk -F= '{printf "  %-28s %s\n", $1, substr($0, index($0, "=") + 1)}'
    echo "--- Interfaces and addresses"
    net_addresses | sed 's/^/  /'
    echo "--- Routing table"
    net_routes | sed 's/^/  /'
    echo "--- Existing SSH configuration"
    if _si_cmd sshd; then
        sshd -T 2>/dev/null | grep -Ei '^(port|listenaddress|permitrootlogin|passwordauthentication|pubkeyauthentication|trustedusercakeys|allowgroups|allowusers) ' | sed 's/^/  /' \
            || echo "  (sshd -T requires root and a valid configuration)"
    else
        echo "  OpenSSH server not installed"
    fi
    echo "--- Compatibility"
    os_compat_report | sed 's/^/  /'
}
