#!/usr/bin/env bash
# src/validation/validate.sh — pure validators (no side effects).
# Each val_* returns 0 when the value is valid, 1 otherwise; val_require wraps
# them to abort with a usage error and a clear message.

val_port()     { [[ $1 =~ ^[0-9]{1,5}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )); }

val_ipv4() {
    local IFS=. o
    [[ $1 =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
    for o in $1; do (( 10#$o <= 255 )) || return 1; done
}

val_ipv6() {
    local a="$1"
    [[ $a =~ ^[0-9A-Fa-f:.]+$ && $a == *:* ]] || return 1
    [[ $a != *:::* ]] || return 1
    # at most one "::"
    local rest="${a/::/}"
    [[ $rest != *::* ]] || return 1
    # Prefer the system parser when available
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import ipaddress,sys; ipaddress.IPv6Address(sys.argv[1])' "$a" 2>/dev/null
    fi
}

val_ip() { val_ipv4 "$1" || val_ipv6 "$1"; }

val_cidr() {
    local addr="${1%/*}" len="${1##*/}"
    [[ $1 == */* && $len =~ ^[0-9]{1,3}$ ]] || return 1
    if val_ipv4 "$addr"; then (( 10#$len <= 32 )); elif val_ipv6 "$addr"; then (( 10#$len <= 128 )); else return 1; fi
}

# Linux interface names: 1..15 chars, no '/', no whitespace, not "." or ".."
val_ifname()   { [[ $1 =~ ^[A-Za-z0-9_.:@-]{1,15}$ && $1 != . && $1 != .. ]]; }

# Identity names (clients, peers, users): conservative, safe for file names and CN
val_name()     { [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$ && $1 != *..* ]]; }

# Unix user names (POSIX portable subset)
val_username() { [[ $1 =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; }

val_hostname() { [[ ${#1} -le 253 && $1 =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$ ]]; }

val_bool()     { [[ $1 =~ ^(yes|no|true|false|1|0)$ ]]; }
val_int()      { [[ $1 =~ ^[0-9]+$ ]]; }
val_days()     { [[ $1 =~ ^[0-9]{1,5}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 36500 )); }

# val_choice VALUE CHOICE... — VALUE must be one of the choices
val_choice() {
    local v="$1" c; shift
    for c in "$@"; do [[ $v == "$c" ]] && return 0; done
    return 1
}

# Absolute path without traversal, newlines or shell metacharacters
val_abs_path() { [[ $1 == /* && $1 != *..* && $1 =~ ^[A-Za-z0-9_./@+-]+$ ]]; }

# SSH validity interval as understood by ssh-keygen -V (e.g. +52w, +8h, 20260101:20270101)
val_ssh_validity() { [[ $1 =~ ^(\+[0-9]+[smhdw]|[0-9]{8}(:[0-9]{8})?|always:forever)$ ]]; }

# TLS minimum version
val_tls_version() { val_choice "$1" TLSv1.2 TLSv1.3; }

to_bool() { [[ $1 =~ ^(yes|true|1)$ ]] && echo yes || echo no; }

# val_require VALIDATOR VALUE "description" — exit with usage error if invalid
val_require() {
    local fn="$1" value="$2" what="$3"
    if ! "$fn" "$value"; then
        log_error "invalid value" "what=$what" "value=$(log_redact "$value")"
        exit "$SVS_E_USAGE"
    fi
}
