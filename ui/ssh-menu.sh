#!/usr/bin/env bash
# ui/ssh-menu.sh — OpenSSH
SVS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=ui/ui-lib.sh
source "$SVS_ROOT/ui/ui-lib.sh"
B="$SVS_ROOT/bin"

handle() {
    local v
    case "$1" in
        plan) ui_run "SSH plan" "$B/configure.sh" --module openssh --plan ;;
        apply)
            ui_need_root || return 0
            ui_msg "Anti-lockout" "Keep this session open. After the change, open a NEW SSH session to confirm, otherwise the change is rolled back automatically."
            ui_run "OpenSSH" "$B/configure.sh" --module openssh ;;
        health) ui_run "SSH health" "$B/healthcheck.sh" --module openssh ;;
        effective) ui_need_root && ui_run "sshd -T" sshd -T ;;
    esac
}
[[ ${1:-} == --help ]] && { echo "Usage: $0   (interactive menu: OpenSSH)"; exit 0; }
ui_loop "OpenSSH" "Hardened OpenSSH (anti-lockout procedure)" handle \
    plan "Show the SSH plan" \
    apply "Apply the SSH hardening" \
    health "SSH health" \
    effective "Show the effective sshd configuration"
