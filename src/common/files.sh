#!/usr/bin/env bash
# src/common/files.sh — atomic file installation with backup journal (ADR-009).
#
#   cfg_install_file SRC DEST MODE OWNER:GROUP
#       Backs up DEST (or records that it did not exist) under
#       $SVS_BACKUP_DIR/<op-id>/files/, then installs SRC atomically
#       (temp file in the destination directory + rename). No-op when identical.
#   cfg_remove_file DEST            journaled removal
#   bk_journal_list [OP_ID]         print journal entries
#   bk_rollback OP_ID               restore every file changed by OP_ID (reverse order)
#   cfg_diff SRC DEST               unified diff (for plans)
#
# Journal format ($SVS_BACKUP_DIR/<op-id>/journal), tab separated:
#   <action>\t<dest>\t<backup-path or "-">\t<mode>\t<owner>
# action: replaced | created | removed
# In dry-run mode (SVS_DRY_RUN=1) nothing is written; the diff is printed.

_bk_opdir() { printf '%s/%s' "$SVS_BACKUP_DIR" "${1:-$SVS_OP_ID}"; }

_bk_init() {
    local d
    d=$(_bk_opdir)
    if [[ ! -d $d ]]; then
        (umask 077; mkdir -p "$d/files")
        chmod 0700 "$SVS_BACKUP_DIR" "$d" 2>/dev/null || true
    fi
}

_bk_record() {  # action dest backup mode owner
    _bk_init
    printf '%s\t%s\t%s\t%s\t%s\n' "$@" >> "$(_bk_opdir)/journal"
}

# Never print secrets: files whose content or target mode marks them as private are
# summarized (size, SHA-256 changed or not) instead of diffed.
cfg_diff() {
    local src="$1" dest="$2" mode="${3:-}"
    if [[ $mode =~ ^0?[46][0-7]0$ ]] || grep -qE 'PRIVATE KEY|^PrivateKey|^PresharedKey|BEGIN OpenVPN Static key' "$src" "$dest" 2>/dev/null; then
        if [[ -e $dest ]]; then printf '  (secret content not shown) %s: would be replaced (%s bytes → %s bytes)\n' "$dest" "$(wc -c < "$dest")" "$(wc -c < "$src")"
        else printf '  (secret content not shown) %s: would be created (%s bytes)\n' "$dest" "$(wc -c < "$src")"; fi
        return 0
    fi
    if [[ -e $dest ]]; then diff -u --label "current: $dest" --label "proposed: $dest" "$dest" "$src" || true
    else diff -u --label "(absent): $dest" --label "proposed: $dest" /dev/null "$src" || true; fi
}

cfg_install_file() {
    local src="$1" dest="$2" mode="$3" owner="${4:-root:root}" backup="-" tmp dir
    [[ -r $src ]] || { log_error "source not readable" "src=$src"; return 1; }
    [[ $mode =~ ^0?[0-7]{3,4}$ ]] || { log_error "invalid mode" "mode=$mode"; return 1; }
    if [[ -e $dest ]] && cmp -s "$src" "$dest"; then
        log_debug "unchanged" "file=$dest"
        return 0
    fi
    if [[ $SVS_DRY_RUN == 1 ]]; then
        log_info "dry-run: would install file" "file=$dest" "mode=$mode" "owner=$owner"
        cfg_diff "$src" "$dest" "$mode"
        return 0
    fi
    _bk_init
    dir=$(dirname "$dest")
    [[ -d $dir ]] || (umask 022; mkdir -p "$dir")
    if [[ -e $dest ]]; then
        backup="$(_bk_opdir)/files$(realpath -m "$dest")"
        mkdir -p "$(dirname "$backup")"
        cp -a -- "$dest" "$backup"
        _bk_record replaced "$dest" "$backup" "$(stat -c %a "$dest")" "$(stat -c %U:%G "$dest")"
    else
        _bk_record created "$dest" - "$mode" "$owner"
    fi
    tmp=$(mktemp "$dir/.svs-tmp.XXXXXXXX")
    cat -- "$src" > "$tmp"
    chmod "$mode" "$tmp"
    if [[ $(id -u) -eq 0 ]]; then chown "$owner" "$tmp"; fi
    mv -f -- "$tmp" "$dest"
    log_info "installed file" "file=$dest" "mode=$mode" "owner=$owner" "backup=$backup"
}

cfg_remove_file() {
    local dest="$1" backup
    [[ -e $dest ]] || return 0
    if [[ $SVS_DRY_RUN == 1 ]]; then log_info "dry-run: would remove file" "file=$dest"; return 0; fi
    _bk_init
    backup="$(_bk_opdir)/files$(realpath -m "$dest")"
    mkdir -p "$(dirname "$backup")"
    cp -a -- "$dest" "$backup"
    _bk_record removed "$dest" "$backup" "$(stat -c %a "$dest")" "$(stat -c %U:%G "$dest")"
    rm -f -- "$dest"
    log_info "removed file" "file=$dest" "backup=$backup"
}

bk_journal_list() {
    local j
    j="$(_bk_opdir "${1:-$SVS_OP_ID}")/journal"
    [[ -f $j ]] && cat "$j"
}

bk_list_operations() {
    local d
    for d in "$SVS_BACKUP_DIR"/*/; do
        [[ -f $d/journal ]] && printf '%s\t%s entries\n' "$(basename "$d")" "$(wc -l < "$d/journal")"
    done
}

bk_rollback() {
    local op="$1" j action dest backup mode owner lines=()
    [[ $op =~ ^[A-Za-z0-9T:._-]+$ ]] || { log_error "invalid operation id" "op=$op"; return 1; }
    j="$(_bk_opdir "$op")/journal"
    [[ -f $j ]] || { log_error "no journal for operation" "op=$op"; return 1; }
    mapfile -t lines < "$j"
    local i
    for ((i = ${#lines[@]} - 1; i >= 0; i--)); do
        IFS=$'\t' read -r action dest backup mode owner <<< "${lines[i]}"
        case "$action" in
            created)
                if [[ $SVS_DRY_RUN == 1 ]]; then log_info "dry-run: would delete created file" "file=$dest"
                else rm -f -- "$dest"; log_info "rollback: removed created file" "file=$dest"; fi ;;
            replaced|removed)
                if [[ $SVS_DRY_RUN == 1 ]]; then log_info "dry-run: would restore file" "file=$dest"
                else
                    cp -a -- "$backup" "$dest"
                    chmod "$mode" "$dest"
                    [[ $(id -u) -eq 0 ]] && chown "$owner" "$dest"
                    log_info "rollback: restored file" "file=$dest"
                fi ;;
            *) log_warn "unknown journal action" "action=$action" ;;
        esac
    done
}
