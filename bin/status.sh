#!/usr/bin/env bash
# bin/status.sh — infrastructure status (read-only).
#
# Usage: status.sh [--system] [--services] [--all] [--kv] [-h|--help]
#   --system    distribution, kernel, init, firewall, MAC, network (wizard step 1)
#   --services  status of stunnel, VPN and sshd services managed by the framework
#   --all       both (default)
#   --kv        machine-readable key=value output for --system
SVS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=src/core/bootstrap.sh
source "$SVS_ROOT/src/core/bootstrap.sh"
log_context status

usage() { sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; }

show_system=0 show_services=0 kv=0
while (($#)); do
    case "$1" in
        --system) show_system=1 ;;
        --services) show_services=1 ;;
        --all) show_system=1 show_services=1 ;;
        --kv) kv=1 ;;
        -h|--help) usage; exit 0 ;;
        *) log_error "unknown argument" "arg=$1"; usage >&2; exit "$SVS_E_USAGE" ;;
    esac
    shift
done
((show_system || show_services)) || { show_system=1 show_services=1; }

os_detect
if ((show_system)); then
    if ((kv)); then sys_inspect_kv; else sys_inspect; fi
fi
if ((show_services)); then
    echo "=== Services"
    init=$(svc_detect_init)
    if [[ $init == unknown || $init == s6 ]]; then
        echo "  service status unavailable: init system '$init' is not supported"
    else
        for s in "$(svc_unit_name stunnel)" "$(svc_unit_name openvpn-server)" "$(svc_unit_name wireguard)" "$(svc_unit_name sshd)"; do
            printf '  '; svc_status "$s"
        done
    fi
    mapfile -t _installed < <(state_installed_modules)
    if ((${#_installed[@]})); then
        echo "=== Installed modules"
        for m in "${_installed[@]}"; do
            module_available "$m" || continue
            echo "-- $m"; module_call "$m" status 2>/dev/null || echo "  (status unavailable)"
        done
    fi
fi
