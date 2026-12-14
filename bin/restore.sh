#!/usr/bin/env bash
# bin/restore.sh — restore a backup or roll back an operation.
#
# Usage: restore.sh --file BACKUP.tar.age [--identity AGE_KEY_FILE] [--dry-run] [--yes] [--only PATH_PREFIX]
#        restore.sh --rollback OPERATION_ID [--dry-run] [--yes]
#        restore.sh --list-operations
# A restore verifies the archive checksum and its MANIFEST, shows what will change, journals
# every overwritten file (so the restore itself can be rolled back), then runs the post-checks
# of the installed modules. Files touching SSH or the firewall need the critical confirmation.
SVS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=src/core/bootstrap.sh
source "$SVS_ROOT/src/core/bootstrap.sh"
log_context restore

usage() { sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; }
file="" identity="" rollback_op="" only="/"
while (($#)); do
    case "$1" in
        --file) file="${2:-}"; shift ;;
        --identity) identity="${2:-}"; shift ;;
        --rollback) rollback_op="${2:-}"; shift ;;
        --only) only="${2:-}"; shift ;;
        --list-operations) bk_list_operations; exit 0 ;;
        --dry-run) SVS_DRY_RUN=1 ;;
        --yes) SVS_ASSUME_YES=1 ;;
        -h|--help) usage; exit 0 ;;
        *) log_error "unknown argument" "arg=$1"; exit "$SVS_E_USAGE" ;;
    esac
    shift
done
export SVS_DRY_RUN SVS_ASSUME_YES

critical_paths='^/etc/ssh/|^/etc/nftables|^/etc/iptables|^/etc/firewalld|^/etc/ufw'

if [[ -n $rollback_op ]]; then
    j=$(bk_journal_list "$rollback_op") || { log_error "no journal for this operation" "op=$rollback_op"; exit 1; }
    echo "=== Rollback of operation $rollback_op"; printf '%s\n' "$j" | awk -F'\t' '{printf "  %-9s %s\n", $1, $2}'
    if [[ $SVS_DRY_RUN != 1 ]]; then
        require_root
        if cut -f2 <<< "$j" | grep -qE "$critical_paths"; then
            confirm_critical "This rollback touches SSH or firewall files." || exit "$SVS_E_ABORTED"
        else
            confirm "Roll back operation $rollback_op?" || exit "$SVS_E_ABORTED"
        fi
    fi
    bk_rollback "$rollback_op"
    echo "Rollback done. Reload the affected services or run: healthcheck.sh --all"
    exit 0
fi

[[ -n $file && -r $file ]] || { usage >&2; exit "$SVS_E_USAGE"; }
val_abs_path "$only" || [[ $only == / ]] || { log_error "invalid --only"; exit "$SVS_E_USAGE"; }
require_root
if [[ -f $file.sha256 ]]; then
    [[ $(sha256sum "$file" | awk '{print $1}') == "$(cat "$file.sha256")" ]] || { log_error "archive checksum mismatch" "file=$file"; exit 1; }
fi
work=$(tmp_make dir)
case "$file" in
    *.age) [[ -n $identity && -r $identity ]] || { log_error "--identity AGE_KEY_FILE required"; exit "$SVS_E_USAGE"; }
           age -d -i "$identity" -o "$work/backup.tar" "$file" || { log_error "decryption failed"; exit 1; } ;;
    *.gpg) gpg --batch -o "$work/backup.tar" -d "$file" || { log_error "decryption failed"; exit 1; } ;;
    *.tar) cp "$file" "$work/backup.tar" ;;
    *) log_error "unknown archive type" "file=$file"; exit "$SVS_E_USAGE" ;;
esac
# refuse absolute paths, traversal and links leaving the tree
if tar -tvf "$work/backup.tar" | awk '{print $NF}' | grep -qE '(^/|(^|/)\.\.(/|$))'; then
    log_error "archive contains unsafe paths"; exit 1
fi
mkdir "$work/x"
tar -C "$work/x" --no-same-owner --no-overwrite-dir -xf "$work/backup.tar"
(cd "$work/x" && grep -v '^#' MANIFEST | sha256sum -c --quiet) || { log_error "MANIFEST verification failed"; exit 1; }
log_info "archive verified" "$(grep '^# op=' "$work/x/MANIFEST")"

mapfile -t files < <(cd "$work/x" && find . -type f ! -name MANIFEST | sed 's|^\.||' | grep "^$only" | sort)
changed=() critical=0
for f in "${files[@]}"; do
    if [[ ! -e $f ]] || ! cmp -s "$work/x$f" "$f"; then
        changed+=("$f")
        grep -qE "$critical_paths" <<< "$f" && critical=1
    fi
done
echo "=== Restore plan: ${#changed[@]} file(s) differ (of ${#files[@]})"
printf '  %s\n' "${changed[@]+"${changed[@]}"}"
((${#changed[@]})) || { echo "Nothing to restore."; exit 0; }
if [[ $SVS_DRY_RUN != 1 ]]; then
    if ((critical)); then confirm_critical "The restore overwrites SSH or firewall files." || exit "$SVS_E_ABORTED"
    else confirm "Restore these files (operation $SVS_OP_ID)?" || exit "$SVS_E_ABORTED"; fi
fi
for f in "${changed[@]}"; do
    cfg_install_file "$work/x$f" "$f" "$(stat -c %a "$work/x$f")" "$(stat -c %U:%G "$f" 2>/dev/null || echo root:root)"
done
echo "Restore done (journal: $SVS_OP_ID — undo with restore.sh --rollback $SVS_OP_ID)."
[[ $SVS_DRY_RUN == 1 ]] || "$SVS_ROOT/bin/healthcheck.sh" --quiet || true
