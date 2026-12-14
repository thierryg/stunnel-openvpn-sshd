#!/usr/bin/env bash
# ui/ui-lib.sh — ncurses front-end helpers (dialog > whiptail > plain text).
# The menus only call the bin/*.sh CLIs: validation, confirmations, logging and rollback stay
# in one place. Commands are passed as argument arrays (no eval). SVS_UI=dialog|whiptail|text
# forces a backend; the text backend reads choices from stdin (used by the tests).

SVS_ROOT="${SVS_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
UI_TITLE="STUNNEL-VPN-SSH"

ui_backend() {
    if [[ -n ${SVS_UI:-} ]]; then echo "$SVS_UI"; return; fi
    if [[ ! -t 0 || ! -t 1 ]]; then echo text; return; fi
    if command -v dialog >/dev/null 2>&1; then echo dialog
    elif command -v whiptail >/dev/null 2>&1; then echo whiptail
    else echo text; fi
}

# ui_menu TITLE TEXT TAG LABEL [TAG LABEL...] — prints the chosen tag; returns 1 on cancel
ui_menu() {
    local title="$1" text="$2"; shift 2
    local b; b=$(ui_backend)
    case "$b" in
        dialog|whiptail)
            local n=$(($# / 2)) h; h=$((n + 8)); ((h > 22)) && h=22
            "$b" --title "$UI_TITLE — $title" --menu "$text" "$h" 76 "$n" "$@" 3>&1 1>&2 2>&3 ;;
        *)
            local i=1 tags=() choice
            printf '\n== %s\n%s\n' "$title" "$text" >&2
            while (($#)); do tags+=("$1"); printf '  %2d) %s\n' "$i" "$2" >&2; i=$((i + 1)); shift 2; done
            printf 'Choice (number, empty = back): ' >&2
            read -r choice || return 1
            [[ $choice =~ ^[0-9]+$ ]] && ((choice >= 1 && choice <= ${#tags[@]})) || return 1
            echo "${tags[choice - 1]}" ;;
    esac
}

# ui_input TITLE PROMPT [DEFAULT] — prints the value; returns 1 on cancel
ui_input() {
    local b v; b=$(ui_backend)
    case "$b" in
        dialog|whiptail) "$b" --title "$UI_TITLE — $1" --inputbox "$2" 10 76 "${3:-}" 3>&1 1>&2 2>&3 ;;
        *) printf '%s [%s]: ' "$2" "${3:-}" >&2; read -r v || return 1; echo "${v:-${3:-}}" ;;
    esac
}

# ui_yesno TITLE TEXT
ui_yesno() {
    local b a; b=$(ui_backend)
    case "$b" in
        dialog|whiptail) "$b" --title "$UI_TITLE — $1" --yesno "$2" 12 76 ;;
        *) printf '%s\n%s [y/N]: ' "$1" "$2" >&2; read -r a || return 1; [[ $a =~ ^[yY] ]] ;;
    esac
}

ui_msg() {
    local b; b=$(ui_backend)
    case "$b" in
        dialog|whiptail) "$b" --title "$UI_TITLE — $1" --msgbox "$2" 12 76 ;;
        *) printf '\n[%s] %s\n' "$1" "$2" >&2 ;;
    esac
}

ui_textbox() {  # ui_textbox TITLE FILE
    local b; b=$(ui_backend)
    case "$b" in
        dialog) dialog --title "$UI_TITLE — $1" --textbox "$2" 24 100 ;;
        whiptail) whiptail --title "$UI_TITLE — $1" --scrolltext --textbox "$2" 24 100 ;;
        *) cat "$2" ;;
    esac
}

# ui_run TITLE COMMAND [ARGS...] — run a CLI. Commands that need confirmation run in the
# foreground on the terminal (the CLI asks); the output is then shown in a text box.
ui_run() {
    local title="$1"; shift
    local out rc=0
    out=$(mktemp "${TMPDIR:-/tmp}/svs-ui.XXXXXXXX")
    if [[ $(ui_backend) == text ]]; then
        "$@" 2>&1 | tee "$out" || rc=${PIPESTATUS[0]}
    else
        clear
        "$@" 2>&1 | tee "$out" || rc=${PIPESTATUS[0]}
        printf '\n(exit code %d)\n' "$rc" >> "$out"
        ui_textbox "$title" "$out"
    fi
    rm -f "$out"
    return "$rc"
}

ui_need_root() {
    if [[ $(id -u) -ne 0 ]]; then ui_msg "Privileges" "This action needs root. Restart the menu with sudo."; return 1; fi
}

# ui_loop TITLE TEXT HANDLER TAG LABEL ... — show the menu until "back"; HANDLER gets the tag
ui_loop() {
    local title="$1" text="$2" handler="$3"; shift 3
    local choice
    while choice=$(ui_menu "$title" "$text" "$@" back "Back"); do
        [[ $choice == back ]] && return 0
        "$handler" "$choice" || true
    done
}
