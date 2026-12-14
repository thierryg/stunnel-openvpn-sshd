#!/usr/bin/env bash
# bin/backup.sh — consistent, encrypted backup of the deployment.
#
# Usage: backup.sh --encrypted [--recipient AGE_PUBKEY]... [--output DIR]
#        backup.sh --plaintext --i-understand-private-keys-are-unencrypted [--output DIR]
#        backup.sh --list
# Encryption: age (recipients from --recipient or BACKUP_AGE_RECIPIENTS_FILE); GnuPG fallback
# with BACKUP_GPG_RECIPIENT. No passphrase is ever read from the command line.
# Content: site configuration, PKI + SSH CA + WireGuard keys, access database (SQLite online
# backup), framework-managed service files, change journals index. A MANIFEST with SHA-256
# sums is included and verified by restore.sh.
SVS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=src/core/bootstrap.sh
source "$SVS_ROOT/src/core/bootstrap.sh"
log_context backup

usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; }
mode="" outdir="$SVS_BACKUP_DIR/archives" recipients=() ack=0
while (($#)); do
    case "$1" in
        --encrypted) mode=encrypted ;;
        --plaintext) mode=plaintext ;;
        --i-understand-private-keys-are-unencrypted) ack=1 ;;
        --recipient) [[ ${2:-} =~ ^age1[0-9a-z]{58}$ ]] || { log_error "invalid age recipient"; exit "$SVS_E_USAGE"; }
                     recipients+=("$2"); shift ;;
        --output) outdir="${2:-}"; shift ;;
        --list) ls -l "$outdir" 2>/dev/null || echo "no backup in $outdir"; exit 0 ;;
        -h|--help) usage; exit 0 ;;
        *) log_error "unknown argument" "arg=$1"; exit "$SVS_E_USAGE" ;;
    esac
    shift
done
[[ -n $mode ]] || { usage >&2; exit "$SVS_E_USAGE"; }
val_abs_path "$outdir" || { log_error "--output must be an absolute path"; exit "$SVS_E_USAGE"; }
if [[ $mode == plaintext && $ack != 1 ]]; then
    log_error "plaintext backups contain CA and VPN private keys: add --i-understand-private-keys-are-unencrypted"
    exit "$SVS_E_USAGE"
fi
require_root

# Paths managed by the framework (existing ones only)
paths=("$SVS_ETC" "$SVS_STATE" /etc/stunnel/svs.conf /etc/stunnel/svs /etc/openvpn/server/svs.conf /etc/openvpn/server/svs
       /etc/wireguard/wg0.conf /etc/ssh/sshd_config.d/10-svs.conf /etc/sysctl.d/90-svs.conf
       /etc/systemd/system/stunnel-svs.service /etc/systemd/system/svs-access-collect.service
       /etc/systemd/system/svs-access-collect.timer /etc/cron.d/svs-access)
cfg_wg=$(cfg_get WG_INTERFACE wg0); paths+=("/etc/wireguard/$cfg_wg.conf")

work=$(tmp_make dir)
stage="$work/stage"; mkdir -p "$stage"
for p in "${paths[@]}"; do
    [[ -e $p ]] || continue
    mkdir -p "$stage$(dirname "$p")"
    cp -a "$p" "$stage$(dirname "$p")/"
done
# consistent copy of the live SQLite database (WAL-safe)
db="$SVS_STATE/access/access.db"
if [[ -f $db ]]; then
    rm -f "$stage$db" "$stage$db-wal" "$stage$db-shm"
    python3 -I -c 'import sqlite3,sys; s=sqlite3.connect(sys.argv[1]); d=sqlite3.connect(sys.argv[2]); s.backup(d); d.close(); s.close()' \
        "$db" "$stage$db"
fi
(cd "$stage" && find . -type f ! -name MANIFEST -print0 | sort -z | xargs -0 sha256sum) > "$stage/MANIFEST"
{
    echo "# stunnel-vpn-ssh backup"
    echo "# op=$SVS_OP_ID host=$(hostname) version=$SVS_VERSION date=$(date -u +%FT%TZ)"
} >> "$stage/MANIFEST"
nfiles=$(grep -vc '^#' "$stage/MANIFEST")

(umask 077; mkdir -p "$outdir"); chmod 0700 "$outdir"
base="$outdir/svs-backup-$(hostname -s)-$(date -u +%Y%m%dT%H%M%SZ)"
tar -C "$stage" --numeric-owner -cf "$work/backup.tar" .

if [[ $mode == plaintext ]]; then
    install -m 0600 "$work/backup.tar" "$base.tar"; archive="$base.tar"
elif command -v age >/dev/null 2>&1; then
    rf=$(cfg_get BACKUP_AGE_RECIPIENTS_FILE "")
    args=()
    # recipients: --recipient, BACKUP_AGE_RECIPIENTS (comma-separated, e.g. from Ansible), file
    IFS=',' read -r -a cfg_rcpts <<< "$(cfg_get BACKUP_AGE_RECIPIENTS "")"
    for r in "${cfg_rcpts[@]+"${cfg_rcpts[@]}"}"; do
        r=${r// /}; [[ -z $r ]] && continue
        [[ $r =~ ^age1[0-9a-z]{58}$ ]] || { log_error "invalid age recipient in BACKUP_AGE_RECIPIENTS"; exit "$SVS_E_USAGE"; }
        recipients+=("$r")
    done
    for r in "${recipients[@]+"${recipients[@]}"}"; do args+=(-r "$r"); done
    [[ -n $rf && -r $rf ]] && args+=(-R "$rf")
    ((${#args[@]})) || { log_error "no age recipient: use --recipient age1... or BACKUP_AGE_RECIPIENTS_FILE"; exit "$SVS_E_USAGE"; }
    (umask 077; age "${args[@]}" -o "$base.tar.age" "$work/backup.tar"); archive="$base.tar.age"
else
    g=$(cfg_get BACKUP_GPG_RECIPIENT "")
    [[ -n $g ]] || { log_error "age not installed and BACKUP_GPG_RECIPIENT not set"; exit "$SVS_E_USAGE"; }
    (umask 077; gpg --batch --yes --trust-model always -r "$g" -o "$base.tar.gpg" -e "$work/backup.tar"); archive="$base.tar.gpg"
fi
sha256sum "$archive" | awk '{print $1}' > "$archive.sha256"
chmod 0600 "$archive" "$archive.sha256"

# retention
keep=$(cfg_get BACKUP_KEEP 14); val_int "$keep" || keep=14
mapfile -t old < <(find "$outdir" -maxdepth 1 -type f -name 'svs-backup-*' ! -name '*.sha256' -printf '%T@ %p\n' \
                   | sort -rn | cut -d' ' -f2- | tail -n +"$((keep + 1))")
for f in "${old[@]+"${old[@]}"}"; do rm -f "$f" "$f.sha256"; log_info "old backup removed" "file=$f"; done

pc_begin "backup"
[[ -s $archive ]] && pc_ok "archive written: $archive ($nfiles files, $(du -h "$archive" | cut -f1))"
[[ $(stat -c %a "$archive") == 600 ]] && pc_ok "archive mode 0600"
if [[ $archive == *.age ]] && head -c 21 "$archive" | grep -q 'age-encryption.org/v1'; then pc_ok "archive is age-encrypted"
elif [[ $archive == *.gpg ]]; then pc_ok "archive is GnuPG-encrypted"
elif [[ $mode == plaintext ]]; then pc_warn "archive is NOT encrypted" "--plaintext requested" ""; fi
pc_end
log_info "backup complete" "file=$archive" "files=$nfiles"
echo "Backup: $archive"
