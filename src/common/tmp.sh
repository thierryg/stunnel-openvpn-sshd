#!/usr/bin/env bash
# src/common/tmp.sh — private temporary files/directories, removed on exit.

_SVS_TMP_ITEMS=()

# tmp_make [dir] — print the path of a new 0600 file (or 0700 dir with "dir")
tmp_make() {
    local p
    if [[ ${1:-} == dir ]]; then
        p=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/svs.XXXXXXXX")
    else
        p=$(umask 077; mktemp "${TMPDIR:-/tmp}/svs.XXXXXXXX")
    fi
    _SVS_TMP_ITEMS+=("$p")
    printf '%s\n' "$p"
}

tmp_cleanup() {
    local p
    for p in "${_SVS_TMP_ITEMS[@]+"${_SVS_TMP_ITEMS[@]}"}"; do
        [[ -n $p && $p == "${TMPDIR:-/tmp}"/svs.* ]] && rm -rf -- "$p"
    done
    _SVS_TMP_ITEMS=()
}
