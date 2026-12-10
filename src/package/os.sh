#!/usr/bin/env bash
# src/package/os.sh — distribution detection and support policy.
#
# os_detect fills (and exports):
#   OS_ID OS_ID_LIKE OS_VERSION_ID OS_PRETTY_NAME OS_FAMILY OS_ARCH OS_KERNEL
#   OS_PKG_MGR (apt|dnf|yum|zypper|pacman|emerge|apk|xbps|nix|slackpkg|swupd|unknown)
#   OS_SUPPORT (supported|limited|unsupported) and OS_SUPPORT_REASON
# Input: $SVS_OS_RELEASE (default /etc/os-release) — overridable for tests.
# Detection relies on os-release(5) fields ID, ID_LIKE, VERSION_ID, PRETTY_NAME,
# plus uname(1) for kernel and architecture. It never guesses from /etc/issue.

_os_kv() {  # _os_kv FILE KEY — value of KEY in an os-release file, unquoted
    local file="$1" key="$2" line v
    line=$(grep -E "^${key}=" "$file" 2>/dev/null | tail -n1) || true
    v="${line#*=}"
    v="${v#\"}"; v="${v%\"}"; v="${v#\'}"; v="${v%\'}"
    printf '%s' "$v"
}

os_detect() {
    local f="${SVS_OS_RELEASE:-/etc/os-release}"
    [[ -r $f ]] || f=/usr/lib/os-release
    if [[ ! -r $f ]]; then
        OS_ID=unknown OS_ID_LIKE="" OS_VERSION_ID="" OS_PRETTY_NAME="unknown (no os-release)"
    else
        OS_ID=$(_os_kv "$f" ID); OS_ID_LIKE=$(_os_kv "$f" ID_LIKE)
        OS_VERSION_ID=$(_os_kv "$f" VERSION_ID); OS_PRETTY_NAME=$(_os_kv "$f" PRETTY_NAME)
    fi
    OS_ID=${OS_ID,,}
    OS_ARCH="${SVS_UNAME_M:-$(uname -m)}"
    OS_KERNEL="${SVS_UNAME_R:-$(uname -r)}"
    OS_FAMILY=$(_os_family "$OS_ID" "$OS_ID_LIKE")
    OS_PKG_MGR=$(_os_pkg_mgr "$OS_FAMILY" "$OS_ID" "$OS_VERSION_ID")
    _os_support
    export OS_ID OS_ID_LIKE OS_VERSION_ID OS_PRETTY_NAME OS_FAMILY OS_ARCH OS_KERNEL OS_PKG_MGR OS_SUPPORT OS_SUPPORT_REASON
}

_os_family() {
    local id="$1" like=" $2 "
    case "$id" in
        debian|ubuntu|linuxmint|lmde|pop|elementary|kali|raspbian|devuan) echo debian; return ;;
        rhel|centos|rocky|almalinux|fedora|ol|amzn|eurolinux|circle) echo redhat; return ;;
        opensuse-leap|opensuse-tumbleweed|opensuse|sles|sled|sle-micro|opensuse-slowroll) echo suse; return ;;
        arch|manjaro|endeavouros|garuda|artix) echo arch; return ;;
        gentoo) echo gentoo; return ;;
        alpine) echo alpine; return ;;
        void) echo void; return ;;
        slackware) echo slackware; return ;;
        nixos) echo nixos; return ;;
        clear-linux-os) echo clear; return ;;
    esac
    case "$like" in
        *" debian "*|*" ubuntu "*) echo debian ;;
        *" rhel "*|*" fedora "*|*" centos "*) echo redhat ;;
        *" suse "*|*" opensuse "*) echo suse ;;
        *" arch "*) echo arch ;;
        *) echo unknown ;;
    esac
}

_os_pkg_mgr() {
    local fam="$1" id="$2" ver="$3"
    case "$fam" in
        debian) echo apt ;;
        redhat) if [[ $id =~ ^(rhel|centos|rocky|almalinux|ol)$ && ${ver%%.*} == 7 ]]; then echo yum; else echo dnf; fi ;;
        suse) echo zypper ;;
        arch) echo pacman ;;
        gentoo) echo emerge ;;
        alpine) echo apk ;;
        void) echo xbps ;;
        slackware) echo slackpkg ;;
        nixos) echo nix ;;
        clear) echo swupd ;;
        *) echo unknown ;;
    esac
}

# Support policy (see docs/installation/distribution-compatibility.md).
# "supported"   : package names, paths and services mapped in config/distributions.conf
# "limited"     : detection works; installation requires manual steps (reported)
# "unsupported" : the framework stops with a compatibility report
_os_support() {
    local major="${OS_VERSION_ID%%.*}"
    OS_SUPPORT=unsupported OS_SUPPORT_REASON="distribution not recognised"
    case "$OS_FAMILY" in
        debian)
            case "$OS_ID" in
                debian) [[ $major =~ ^(11|12|13)$ || -z $OS_VERSION_ID ]] && OS_SUPPORT=supported ;;
                ubuntu) [[ $OS_VERSION_ID =~ ^(20\.04|22\.04|24\.04|26\.04)$ ]] && OS_SUPPORT=supported ;;
                linuxmint|lmde) OS_SUPPORT=supported ;;
                *) OS_SUPPORT=limited ;;
            esac
            [[ $OS_SUPPORT == unsupported ]] && OS_SUPPORT_REASON="release $OS_VERSION_ID not in the supported list" ;;
        redhat)
            case "$OS_ID" in
                rhel|rocky|almalinux|ol|centos) [[ $major =~ ^(8|9|10)$ ]] && OS_SUPPORT=supported ;;
                fedora) [[ $major -ge 39 ]] 2>/dev/null && OS_SUPPORT=supported ;;
                *) OS_SUPPORT=limited ;;
            esac
            [[ $OS_SUPPORT == unsupported ]] && OS_SUPPORT_REASON="release $OS_VERSION_ID not in the supported list" ;;
        suse|arch) OS_SUPPORT=supported ;;
        gentoo) OS_SUPPORT=limited OS_SUPPORT_REASON="Portage builds: USE flags must enable required features; integration not tested" ;;
        alpine|void) OS_SUPPORT=limited OS_SUPPORT_REASON="OpenRC/runit service integration only; integration not tested" ;;
        slackware|nixos|clear)
            OS_SUPPORT=unsupported
            case "$OS_FAMILY" in
                nixos) OS_SUPPORT_REASON="NixOS is declarative: use services.stunnel/openvpn/wireguard/openssh options instead of imperative changes" ;;
                slackware) OS_SUPPORT_REASON="no supported service manager integration and no dependency-resolving package manager" ;;
                clear) OS_SUPPORT_REASON="bundle-based (swupd); stunnel availability not verified" ;;
            esac ;;
    esac
    [[ $OS_SUPPORT == supported ]] && OS_SUPPORT_REASON=""
    return 0
}

# os_require_supported — stop with a compatibility report if unsupported
os_require_supported() {
    [[ -n ${OS_FAMILY:-} ]] || os_detect
    case "$OS_SUPPORT" in
        supported) return 0 ;;
        limited)
            log_warn "distribution support is limited" "distro=$OS_PRETTY_NAME" "reason=$OS_SUPPORT_REASON"
            [[ ${SVS_ALLOW_LIMITED:-0} == 1 ]] && return 0
            os_compat_report >&2
            log_error "refusing to continue on a limited-support distribution without --allow-limited"
            exit "$SVS_E_UNSUPPORTED" ;;
        *)
            os_compat_report >&2
            log_error "unsupported distribution" "distro=$OS_PRETTY_NAME"
            exit "$SVS_E_UNSUPPORTED" ;;
    esac
}

os_compat_report() {
    cat <<EOF
Compatibility report
  Distribution   : ${OS_PRETTY_NAME:-unknown}
  ID / ID_LIKE   : ${OS_ID:-?} / ${OS_ID_LIKE:-}
  Version        : ${OS_VERSION_ID:-?}
  Family         : ${OS_FAMILY:-unknown}
  Package manager: ${OS_PKG_MGR:-unknown}
  Init system    : $(svc_detect_init 2>/dev/null || echo unknown)
  Architecture   : ${OS_ARCH:-?}   Kernel: ${OS_KERNEL:-?}
  Support level  : ${OS_SUPPORT:-unknown}
  Reason         : ${OS_SUPPORT_REASON:-none}
See docs/installation/distribution-compatibility.md
EOF
}

# os_mac_status — prints "selinux:<mode>" / "apparmor:<enabled|disabled>" / "none"
os_mac_status() {
    local out=()
    if command -v getenforce >/dev/null 2>&1; then out+=("selinux:$(getenforce 2>/dev/null | tr '[:upper:]' '[:lower:]')")
    elif [[ -r /sys/fs/selinux/enforce ]]; then out+=("selinux:$( [[ $(cat /sys/fs/selinux/enforce) == 1 ]] && echo enforcing || echo permissive)"); fi
    if [[ -r /sys/module/apparmor/parameters/enabled ]]; then
        out+=("apparmor:$( [[ $(cat /sys/module/apparmor/parameters/enabled) == Y ]] && echo enabled || echo disabled)")
    fi
    ((${#out[@]})) && printf '%s\n' "${out[@]}" || echo none
}

# os_secure_boot — enabled|disabled|unknown
os_secure_boot() {
    if command -v mokutil >/dev/null 2>&1; then
        mokutil --sb-state 2>/dev/null | grep -q 'enabled' && echo enabled || echo disabled
    elif [[ -d /sys/firmware/efi ]]; then echo unknown; else echo "n/a (legacy BIOS)"; fi
}
