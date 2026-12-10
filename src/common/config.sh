#!/usr/bin/env bash
# src/common/config.sh — safe loading of KEY=value configuration files.
#
# Configuration files are NOT sourced (no code execution). Each line must be
#   KEY=value     KEY = [A-Z][A-Z0-9_]*, value without quotes or with "..." / '...'
# comments (#) and blank lines allowed. Unknown syntax aborts loading.
# Precedence (later wins): config/<file> (defaults) < $SVS_ETC/<file> (site) < environment.
#
#   cfg_load defaults.conf vpn.conf ...   loads and exports SVS_CFG_<KEY>-free plain KEYs
#   cfg_get KEY [default]

declare -gA SVS_CFG=()

_cfg_parse() {
    local file="$1" line key value n=0
    while IFS= read -r line || [[ -n $line ]]; do
        n=$((n + 1))
        [[ $line =~ ^[[:space:]]*(#.*)?$ ]] && continue
        if [[ $line =~ ^[[:space:]]*([A-Z][A-Z0-9_]*)=(.*)$ ]]; then
            key="${BASH_REMATCH[1]}" value="${BASH_REMATCH[2]}"
            value="${value%%[[:space:]]#*}"            # strip trailing comment
            value="${value%"${value##*[![:space:]]}"}"  # rtrim
            if [[ $value =~ ^\"(.*)\"$ || $value =~ ^\'(.*)\'$ ]]; then value="${BASH_REMATCH[1]}"; fi
            # shellcheck disable=SC2016 # literal pattern on purpose
            if [[ $value == *'$('* || $value == *'`'* ]]; then
                log_error "command substitution is not allowed in configuration" "file=$file" "line=$n"
                return 1
            fi
            SVS_CFG[$key]="$value"
        else
            log_error "invalid configuration line" "file=$file" "line=$n"
            return 1
        fi
    done < "$file"
}

cfg_load() {
    local f
    for f in "$@"; do
        [[ -r $SVS_ROOT/config/$f ]] && _cfg_parse "$SVS_ROOT/config/$f"
        [[ -r $SVS_ETC/$f ]] && _cfg_parse "$SVS_ETC/$f"
    done
    return 0
}

# cfg_get KEY [DEFAULT] — environment variable SVS_<KEY> overrides files
cfg_get() {
    local key="$1" env="SVS_$1"
    if [[ -n ${!env+x} ]]; then printf '%s' "${!env}"
    elif [[ -n ${SVS_CFG[$key]+x} ]]; then printf '%s' "${SVS_CFG[$key]}"
    else printf '%s' "${2-}"; fi
}
