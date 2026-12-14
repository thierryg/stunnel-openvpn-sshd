#!/usr/bin/env bash
# modules/users/module.sh — administrative accounts (see DESIGN.md).
#
#   users_create NAME [--ssh-pubkey FILE]... [--principals LIST] [--validity V] [--client-host H]
#   users_lock NAME      lock + expire + (after confirmation) kill running sessions
#   users_unlock NAME
#   users_delete NAME    only once every credential is revoked; archives the home directory
#   users_list
# Accounts are members of USERS_ADMIN_GROUP (the sshd AllowGroups). Root and system accounts
# (UID < USERS_MIN_UID) are never modified. Identity records (PKI index, KRL, issued.tsv,
# revoked WireGuard peers) are kept after deletion for audit.

if ! declare -F sshca_dir >/dev/null; then
    # shellcheck source=modules/certificates/module.sh
    source "$SVS_ROOT/modules/certificates/module.sh"
fi

users_describe() {
    cat <<'TXT'
users — administrative accounts (group svs-admins, certificate-only login)
  create (password field '*', SSH certificate), lock (lock + expire + kill sessions),
  delete (only after revocation, home archived with age or as a root-only tarball), list
TXT
}

_users_group() {
    local g
    g=$(cfg_get USERS_ADMIN_GROUP svs-admins)
    val_username "$g" || { log_error "invalid USERS_ADMIN_GROUP" "value=$g"; return 1; }
    printf '%s' "$g"
}

# _users_check_target NAME [must_exist] — validation + protection of root/system accounts
_users_check_target() {
    local name="$1" must="${2:-1}" uid min
    val_username "$name" || { log_error "invalid user name" "name=$name"; return "$SVS_E_USAGE"; }
    [[ $name == root ]] && { log_error "the root account is protected"; return "$SVS_E_USAGE"; }
    min=$(cfg_get USERS_MIN_UID 1000)
    if ! val_int "$min" || ((min < 1000)); then log_error "USERS_MIN_UID must be >= 1000"; return "$SVS_E_VALIDATION"; fi
    if uid=$(id -u "$name" 2>/dev/null); then
        if ((uid < min || uid == 65534)); then
            log_error "system account protected" "name=$name" "uid=$uid"; return "$SVS_E_USAGE"
        fi
    elif ((must)); then
        log_error "no such user" "name=$name"; return 1
    fi
}

# _users_active_credentials NAME — prints one line per credential that is still valid
_users_active_credentials() {
    local name="$1" s c until d
    if pki_is_initialized; then
        while read -r s; do [[ -n $s ]] && printf 'x509 serial %s\n' "$s"; done < <(_pki_active_serials "$name")
    fi
    if sshca_is_initialized; then
        d=$(sshca_dir)
        for c in "$d/issued/$name"/*-cert.pub; do
            [[ -f $c ]] || continue
            sshca_key_revoked "$c" && continue
            until=$(ssh-keygen -Lf "$c" 2>/dev/null | sed -nE 's/^ +Valid: .* to ([0-9T:-]+)$/\1/p')
            if ssh-keygen -Lf "$c" 2>/dev/null | grep -qE '^ +Valid: forever'; then until=forever; fi
            if [[ $until == forever ]] || { [[ -n $until ]] && (( $(date -d "$until" +%s) > $(date +%s) )); }; then
                printf 'ssh certificate %s (valid to %s)\n' "$(basename "$c")" "$until"
            fi
        done
    fi
    [[ -s $(wg_dir)/peers/$name.pub ]] && printf 'wireguard peer %s\n' "$name"
    return 0
}

_users_status() {  # active | locked | expired
    local name="$1" pw exp
    pw=$(getent shadow "$name" 2>/dev/null | cut -d: -f2) exp=$(getent shadow "$name" 2>/dev/null | cut -d: -f8)
    if [[ $pw == '!'* ]]; then echo locked
    elif [[ -n $exp && $exp -le $(( $(date +%s) / 86400 )) ]]; then echo expired
    else echo active; fi
}

# _users_running NAME — 0 if NAME owns live (non-zombie) processes
# shellcheck disable=SC2009 # pgrep counts zombies (not reaped yet); only live processes matter
_users_running() { ps -u "$1" -o stat= 2>/dev/null | grep -qv '^Z'; }

# _users_kill NAME — SIGKILL every process of NAME, retrying for up to 5 s (new children, reaping)
_users_kill() {
    local i
    for ((i = 0; i < 20; i++)); do
        _users_running "$1" || return 0
        pkill -KILL -u "$1" 2>/dev/null || true
        sleep 0.25
    done
    ! _users_running "$1"
}

users_preflight() {
    local rc=0 c
    pc_begin "users preflight"
    for c in useradd usermod userdel chage getent pkill; do
        command -v "$c" >/dev/null 2>&1 || { pc_fail "$c missing" "" "install passwd/shadow-utils, procps"; rc=1; }
    done
    ((rc == 0)) && pc_ok "account tools available"
    _users_group >/dev/null || { pc_fail "invalid USERS_ADMIN_GROUP" "" ""; rc=1; }
    pc_end || rc=1
    return "$rc"
}

users_plan() {
    echo "Plan — users"
    echo "  group          -> $(_users_group) ($(getent group "$(_users_group)" >/dev/null && echo exists || echo "to create"))"
    echo "  shell          -> $(cfg_get USERS_SHELL /bin/bash)"
    echo "  accounts       -> created on demand: configure.sh --create-user NAME --ssh-pubkey FILE"
}

# users_install — creates the administrative group only (accounts are created on demand)
users_install() {
    require_root
    users_preflight || return "$SVS_E_PRECHECK"
    local g; g=$(_users_group)
    if ! getent group "$g" >/dev/null; then
        [[ $SVS_DRY_RUN == 1 ]] && { log_info "dry-run: would create group" "group=$g"; return 0; }
        groupadd "$g" || return "$SVS_E_APPLY"
        log_info "group created" "group=$g"
    fi
    users_postcheck
}
users_configure() { users_install "$@"; }

users_create() {
    local name="${1:-}"; shift || true
    local keys=() principals="" validity="" chost="unknown" shell g k cert rc=0 created=0
    while (($#)); do
        case "$1" in
            --ssh-pubkey) keys+=("${2:-}"); shift ;;
            --principals) principals="${2:-}"; shift ;;
            --validity) validity="${2:-}"; shift ;;
            --client-host) chost="${2:-}"; shift ;;
            *) log_error "unknown option for --create-user" "option=$1"; return "$SVS_E_USAGE" ;;
        esac
        shift
    done
    require_root
    _users_check_target "$name" 0 || return
    shell=$(cfg_get USERS_SHELL /bin/bash)
    if ! val_abs_path "$shell" || ! grep -qxF "$shell" /etc/shells 2>/dev/null; then
        log_error "USERS_SHELL must be listed in /etc/shells" "shell=$shell"; return "$SVS_E_VALIDATION"
    fi
    for k in "${keys[@]+"${keys[@]}"}"; do
        if [[ ! -r $k ]] || ! ssh-keygen -lf "$k" >/dev/null 2>&1; then log_error "not a readable SSH public key" "file=$k"; return "$SVS_E_USAGE"; fi
        grep -q 'PRIVATE KEY' "$k" && { log_error "this is a PRIVATE key: give the .pub file" "file=$k"; return "$SVS_E_USAGE"; }
    done
    g=$(_users_group)
    pc_begin "create user $name"
    if [[ $SVS_DRY_RUN == 1 ]]; then
        pc_info "dry-run: would create $name (group $g, shell $shell) and sign ${#keys[@]} SSH key(s)"; pc_end; return 0
    fi
    getent group "$g" >/dev/null || { groupadd "$g" && pc_ok "group $g created"; } || { pc_fail "cannot create group $g" "" ""; pc_end; return "$SVS_E_APPLY"; }
    if id -u "$name" >/dev/null 2>&1; then
        if id -nG "$name" | tr ' ' '\n' | grep -qxF "$g"; then pc_info "account $name exists and is already in $g"
        else
            confirm "Existing account '$name' will be added to $g (SSH access through this framework)?" || { pc_end; return "$SVS_E_ABORTED"; }
            if usermod -aG "$g" "$name"; then pc_ok "existing account $name added to $g"; else pc_fail "usermod failed" "" ""; rc=1; fi
        fi
    else
        # Password field '*': no password can ever match, but the account is NOT "locked" ('!'),
        # which sshd would refuse even with a valid certificate when PAM is not used.
        if useradd -m -s "$shell" -G "$g" -p '*' -c "svs administrator" "$name"; then
            created=1; pc_ok "account $name created (group $g, no password, shell $shell)"
            chmod 0750 "$(getent passwd "$name" | cut -d: -f6)" 2>/dev/null || true
        else pc_fail "useradd failed" "" "see log"; pc_end; return "$SVS_E_APPLY"; fi
    fi
    if ((${#keys[@]})); then
        sshca_is_initialized || { pc_fail "SSH CA not initialized: no certificate signed" "" "configure.sh --module certificates"; rc=1; }
        for k in "${keys[@]}"; do
            sshca_is_initialized || break
            if cert=$(sshca_sign_user "$name" "$k" "${principals:-$name}" "$validity" "$chost"); then
                pc_ok "SSH certificate signed: $cert"
            else pc_fail "SSH certificate not signed for $k" "" "see log"; rc=1; fi
        done
    else
        pc_info "no SSH key given: sign one later with configure.sh --create-client $name --vpn none --ssh-pubkey FILE"
    fi
    log_info "administrative account ready" "name=$name" "created=$created"
    pc_end || rc=1
    return "$rc"
}

users_lock() {
    local name="${1:-}"
    require_root
    _users_check_target "$name" || return
    [[ $SVS_DRY_RUN == 1 ]] && { log_info "dry-run: would lock $name"; return 0; }
    pc_begin "lock user $name"
    local rc=0
    if usermod -L "$name"; then pc_ok "password field locked"; else pc_fail "usermod -L failed" "" ""; rc=1; fi
    if chage -E 0 "$name"; then pc_ok "account expired (chage -E 0): no new login by any method"; else pc_fail "chage failed" "" ""; rc=1; fi
    if _users_running "$name"; then
        if confirm "Kill every running process of '$name' (open SSH sessions are closed)?"; then
            if _users_kill "$name"; then pc_ok "sessions of $name terminated"
            else pc_fail "processes of $name still running" "" "ps -u $name"; rc=1; fi
        else
            pc_warn "running sessions of $name kept (not confirmed)" "" "pkill -KILL -u $name"
        fi
    else
        pc_ok "no running session"
    fi
    [[ -n $(_users_active_credentials "$name") ]] && pc_warn "credentials of $name are still valid" \
        "locking does not revoke certificates or WireGuard peers" "configure.sh --revoke-client $name"
    log_info "account locked" "name=$name"
    pc_end || rc=1
    return "$rc"
}

users_unlock() {
    local name="${1:-}"
    require_root
    _users_check_target "$name" || return
    [[ $SVS_DRY_RUN == 1 ]] && return 0
    confirm "Unlock account '$name'?" || return "$SVS_E_ABORTED"
    usermod -U "$name" 2>/dev/null || true
    [[ $(getent shadow "$name" | cut -d: -f2) == '' ]] && usermod -p '*' "$name"
    chage -E -1 "$name"
    log_info "account unlocked" "name=$name"
}

# _users_archive_home NAME HOME — prints the archive path
_users_archive_home() {
    local name="$1" home="$2" dir out recipients r args=()
    dir="$SVS_BACKUP_DIR/users"
    (umask 077; mkdir -p "$dir"); chmod 0700 "$dir"
    out="$dir/$name-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
    recipients=$(cfg_get USERS_ARCHIVE_AGE_RECIPIENTS "")
    if [[ -n $recipients ]]; then
        command -v age >/dev/null 2>&1 || { log_error "age recipients configured but age is not installed"; return 1; }
        IFS=, read -r -a rl <<< "$recipients"
        for r in "${rl[@]}"; do
            [[ $r =~ ^age1[02-9ac-hj-np-z]{58}$ ]] || { log_error "invalid age recipient (age1... public key expected)"; return "$SVS_E_VALIDATION"; }
            args+=(-r "$r")
        done
        out+=".age"
        (umask 077; tar -C "$(dirname "$home")" -czf - "$(basename "$home")" | age "${args[@]}" -o "$out") || { rm -f "$out"; return 1; }
    else
        (umask 077; tar -C "$(dirname "$home")" -czf "$out" "$(basename "$home")") || { rm -f "$out"; return 1; }
        log_warn "home archive is NOT encrypted (root-only 0600): set USERS_ARCHIVE_AGE_RECIPIENTS" "file=$out"
    fi
    chmod 0600 "$out"
    printf '%s\n' "$out"
}

users_delete() {
    local name="${1:-}" creds home archive="" rc=0
    require_root
    _users_check_target "$name" || return
    creds=$(_users_active_credentials "$name")
    if [[ -n $creds ]]; then
        log_error "refusing to delete '$name': credentials are still valid — revoke them first (configure.sh --revoke-client $name)"
        printf '  still valid: %s\n' "${creds//$'\n'/$'\n  still valid: '}" >&2
        return "$SVS_E_PRECHECK"
    fi
    home=$(getent passwd "$name" | cut -d: -f6)
    [[ $SVS_DRY_RUN == 1 ]] && { log_info "dry-run: would lock, archive $home and delete $name"; return 0; }
    confirm_critical "Delete account '$name' (home $home archived first)?" || return "$SVS_E_ABORTED"
    pc_begin "delete user $name"
    usermod -L "$name" >/dev/null 2>&1 || true
    chage -E 0 "$name" >/dev/null 2>&1 || true
    if _users_running "$name"; then
        _users_kill "$name" || { pc_fail "processes of $name still running" "" "ps -u $name"; pc_end; return "$SVS_E_APPLY"; }
        pc_ok "remaining sessions terminated"
    fi
    if [[ -d $home && $(cfg_get USERS_ARCHIVE_HOME yes) == yes ]]; then
        if [[ $home == / || $home != /* ]]; then pc_fail "suspicious home directory '$home': not archived nor removed" "" ""; pc_end; return "$SVS_E_APPLY"; fi
        if archive=$(_users_archive_home "$name" "$home"); then pc_ok "home archived: $archive"
        else pc_fail "home archive failed: account NOT deleted" "" "see log"; pc_end; return "$SVS_E_APPLY"; fi
    fi
    if userdel -r "$name" 2>/dev/null || { [[ ! -d $home ]] && userdel "$name"; }; then
        pc_ok "account $name deleted"
    else
        pc_fail "userdel failed" "" "userdel -r $name"; rc=1
    fi
    id -u "$name" >/dev/null 2>&1 && { pc_fail "account still exists" "" "getent passwd $name"; rc=1; }
    pc_info "identity records kept (PKI index, KRL, revoked WireGuard peers, access trail)"
    log_info "account deleted" "name=$name" "archive=${archive:-none}"
    pc_end || rc=1
    return "$rc"
}

users_list() {
    local g u uid shell n
    g=$(_users_group)
    printf '%-20s %-6s %-8s %-14s %s\n' USER UID STATUS SHELL CREDENTIALS
    while read -r u; do
        [[ -n $u ]] || continue
        uid=$(id -u "$u" 2>/dev/null || echo -) shell=$(getent passwd "$u" | cut -d: -f7)
        n=$(_users_active_credentials "$u" | awk '{print $1}' | sort | uniq -c | awk '{printf "%s%s:%s", (NR>1?",":""), $2, $1}')
        printf '%-20s %-6s %-8s %-14s %s\n' "$u" "$uid" "$(_users_status "$u")" "$shell" "${n:-none}"
    done < <(getent group "$g" | cut -d: -f4 | tr ',' '\n')
}

users_postcheck() {
    local g members
    pc_begin "users"
    [[ $SVS_DRY_RUN == 1 ]] && { pc_info "dry-run"; pc_end; return 0; }
    g=$(_users_group)
    if getent group "$g" >/dev/null; then pc_ok "group $g exists"
    else pc_fail "group $g missing" "" "groupadd $g"; pc_end; return 1; fi
    members=$(getent group "$g" | cut -d: -f4)
    if [[ -n $members ]]; then pc_ok "members: $members"
    else pc_warn "group $g has no member: sshd hardening will refuse to apply (lockout protection)" "" "configure.sh --create-user NAME --ssh-pubkey FILE"; fi
    pc_end
}

users_status() { users_list | sed 's/^/  /'; }

users_uninstall() {
    log_info "users: accounts are never removed by uninstall (use --delete-user NAME); group $(_users_group) kept"
}
