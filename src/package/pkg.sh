#!/usr/bin/env bash
# src/package/pkg.sh — package manager abstraction.
#
#   pkg_name LOGICAL          -> distribution package name(s) or empty
#   pkg_is_installed LOGICAL  -> 0 if all packages of LOGICAL are installed
#   pkg_install LOGICAL...    -> installs missing packages (journaled, dry-run aware)
#   pkg_remove LOGICAL...     -> removes packages (only those the framework installed)
#
# The list of packages installed by the framework is kept in
# $SVS_STATE/installed-packages so that uninstall never removes packages that
# were present before (e.g. an OpenSSH server already in use).

_pkg_family_key() { printf '%s' "${OS_FAMILY^^}"; }

pkg_name() {
    local logical="${1^^}"
    [[ -n ${OS_FAMILY:-} ]] || os_detect
    cfg_get "PKG_$(_pkg_family_key)_${logical}" ""
}

_pkg_query() {  # _pkg_query PACKAGE -> 0 if installed
    local p="$1"
    case "$OS_PKG_MGR" in
        apt)            dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed' ;;
        dnf|yum|zypper) rpm -q "$p" >/dev/null 2>&1 ;;
        pacman)         pacman -Q "$p" >/dev/null 2>&1 ;;
        apk)            apk info -e "$p" >/dev/null 2>&1 ;;
        xbps)           xbps-query "$p" >/dev/null 2>&1 ;;
        emerge)         [[ -n $(compgen -G "/var/db/pkg/${p}-[0-9]*" 2>/dev/null) ]] ;;
        *)              return 1 ;;
    esac
}

pkg_is_installed() {
    local names n
    names=$(pkg_name "$1")
    [[ -n $names ]] || return 1
    for n in $names; do _pkg_query "$n" || return 1; done
}

_pkg_cmd_install() {
    case "$OS_PKG_MGR" in
        apt)    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@" ;;
        dnf)    dnf install -y "$@" ;;
        yum)    yum install -y "$@" ;;
        zypper) zypper --non-interactive install --no-recommends "$@" ;;
        pacman) pacman -S --needed --noconfirm "$@" ;;
        apk)    apk add --no-cache "$@" ;;
        xbps)   xbps-install -y "$@" ;;
        emerge) emerge --noreplace --quiet-build=y "$@" ;;
        *) log_error "no installation method for this package manager" "pm=$OS_PKG_MGR"; return 1 ;;
    esac
}

_pkg_cmd_remove() {
    case "$OS_PKG_MGR" in
        apt)    DEBIAN_FRONTEND=noninteractive apt-get remove -y "$@" ;;
        dnf)    dnf remove -y "$@" ;;
        yum)    yum remove -y "$@" ;;
        zypper) zypper --non-interactive remove "$@" ;;
        pacman) pacman -R --noconfirm "$@" ;;
        apk)    apk del "$@" ;;
        xbps)   xbps-remove -y "$@" ;;
        emerge) emerge --depclean "$@" ;;
        *) return 1 ;;
    esac
}

_pkg_refreshed=0
_pkg_refresh() {
    [[ $_pkg_refreshed == 1 ]] && return 0
    case "$OS_PKG_MGR" in
        apt) apt-get update -qq ;;
        zypper) zypper --non-interactive refresh >/dev/null ;;
        pacman) : ;;   # never partial-upgrade Arch: pacman -Sy alone is unsafe
        apk) apk update -q ;;
    esac
    _pkg_refreshed=1
}

pkg_install() {
    local logical names n missing=() repo
    [[ -n ${OS_FAMILY:-} ]] || os_detect
    for logical in "$@"; do
        names=$(pkg_name "$logical")
        if [[ -z $names ]]; then
            log_error "package not available for this distribution" "logical=$logical" "family=$OS_FAMILY"
            return 1
        fi
        repo=$(cfg_get "REPO_$(_pkg_family_key)_${logical^^}" "")
        [[ -n $repo ]] && log_info "repository note" "logical=$logical" "note=$repo"
        for n in $names; do _pkg_query "$n" || missing+=("$n"); done
    done
    ((${#missing[@]})) || { log_info "packages already installed" "logical=$*"; return 0; }
    if [[ $SVS_DRY_RUN == 1 ]]; then
        log_info "dry-run: would install packages" "packages=${missing[*]}"
        return 0
    fi
    require_root
    _pkg_refresh
    log_info "installing packages" "packages=${missing[*]}"
    _pkg_cmd_install "${missing[@]}" || { log_error "package installation failed" "packages=${missing[*]}"; return 1; }
    (umask 077; mkdir -p "$SVS_STATE"; printf '%s\n' "${missing[@]}" >> "$SVS_STATE/installed-packages")
}

pkg_remove() {
    local logical names n to_remove=() owned
    owned="$SVS_STATE/installed-packages"
    for logical in "$@"; do
        names=$(pkg_name "$logical")
        for n in $names; do
            if [[ -f $owned ]] && grep -qx "$n" "$owned"; then to_remove+=("$n")
            else log_info "keeping package not installed by the framework" "package=$n"; fi
        done
    done
    ((${#to_remove[@]})) || return 0
    if [[ $SVS_DRY_RUN == 1 ]]; then log_info "dry-run: would remove packages" "packages=${to_remove[*]}"; return 0; fi
    require_root
    _pkg_cmd_remove "${to_remove[@]}"
    for n in "${to_remove[@]}"; do sed -i "\\|^${n}\$|d" "$owned"; done
}
