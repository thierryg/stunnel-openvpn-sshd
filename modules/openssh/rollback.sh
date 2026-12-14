#!/usr/bin/env bash
# modules/openssh/rollback.sh — anti-lockout rollback for an sshd configuration change.
#
# Usage: rollback.sh PENDING_DIR DELAY_SECONDS
#   Waits DELAY_SECONDS, then — unless the change was committed — restores every file listed
#   in PENDING_DIR/files.tsv and reloads sshd. Runs detached from the installer (setsid or
#   systemd-run) so that it still fires if the operator's session or the installer dies.
#
# PENDING_DIR content (written by modules/openssh/module.sh):
#   files.tsv   <path>\t<snapshot path | ->   ("-" = the file did not exist: remove it)
#   reload      "systemd <unit>" | "pid <pidfile>"
#   port        listening port (used to wait for sshd after the reload)
#   committed   created by the installer when the self-test succeeded
#   rolledback  created here after a rollback
#   lock        flock(1) file serializing commit and rollback
# Only fixed formats are parsed; nothing is evaluated.
set -Eeuo pipefail
umask 077

pending="${1:?pending directory}" delay="${2:-0}"
[[ $delay =~ ^[0-9]+$ ]] || { echo "invalid delay" >&2; exit 64; }
[[ -d $pending && -f $pending/files.tsv && -f $pending/reload ]] || { echo "invalid pending directory" >&2; exit 64; }
log() {
    printf '%s rollback: %s\n' "$(date -u +%FT%TZ)" "$*" >> "$pending/rollback.log"
    command -v logger >/dev/null 2>&1 && logger -p auth.warning -t svs-openssh -- "rollback: $*" || true
}

((delay > 0)) && sleep "$delay"

exec 9> "$pending/lock"
flock 9
if [[ -f $pending/committed ]]; then log "change committed: nothing to do"; exit 0; fi
if [[ -f $pending/rolledback ]]; then log "already rolled back"; exit 0; fi

log "self-test not confirmed: restoring previous sshd configuration"
while IFS=$'\t' read -r path snap; do
    [[ $path == /* && $path != *..* ]] || { log "skipping invalid path"; continue; }
    if [[ $snap == - ]]; then
        rm -f -- "$path"
    elif [[ -f $snap && $snap == "$pending"/* ]]; then
        cp -p -- "$snap" "$path"
    else
        log "missing snapshot for $path"
    fi
done < "$pending/files.tsv"

read -r kind target < "$pending/reload"
port=$(cat "$pending/port" 2>/dev/null || echo 22)
case "$kind" in
    systemd)
        [[ $target =~ ^[A-Za-z0-9@_.-]+$ ]] || { log "invalid unit"; exit 1; }
        systemctl daemon-reload 2>/dev/null || true
        systemctl reload "$target" 2>/dev/null || systemctl restart "$target" ;;
    pid)
        if [[ -f $target ]] && pid=$(cat "$target") && [[ $pid =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then
            kill -HUP "$pid"
        else
            sshd_bin=$(command -v sshd || echo /usr/sbin/sshd)
            "$sshd_bin"
        fi ;;
    *) log "unknown reload method"; exit 1 ;;
esac
for _ in $(seq 50); do
    ss -ltnH "sport = :$port" 2>/dev/null | grep -q . && break
    sleep 0.2
done
touch "$pending/rolledback"
log "previous configuration restored and sshd reloaded"
