#!/usr/bin/env bash
# modules/openssh/module.sh — OpenSSH hardening with an anti-lockout procedure (ADR-006).
#
# Writes ONE drop-in, $OSSH_DROPIN_DIR/10-svs.conf (never edits sshd_config silently), plus
# /etc/ssh/svs/{user_ca.pub,revoked_keys.krl} and the host certificate. Every change:
#   1. preflight: OpenSSH >= 8.2, Include present, VPN listen address present, AllowGroups
#      not empty and containing the operator, current configuration valid;
#   2. candidate validation in a copy of the real tree: sshd -t, then sshd -T effective values;
#   3. critical confirmation (operation id), snapshot of every file touched;
#   4. a rollback timer armed BEFORE the reload (systemd-run, or a detached process);
#   5. reload (SIGHUP / systemctl reload: existing sessions are kept);
#   6. self-test: a NEW SSH connection with a short-lived probe certificate, or a
#      confirmation file created by the operator from a NEW session;
#   7. commit, or immediate rollback; the timer rolls back if the installer itself dies.
# Hook for the certificates module: openssh_reload_krl.

if ! declare -F sshca_dir >/dev/null; then
    # shellcheck source=modules/certificates/module.sh
    source "$SVS_ROOT/modules/certificates/module.sh"
fi

OSSH_CONFIG="${SVS_SSHD_CONFIG:-/etc/ssh/sshd_config}"
OSSH_DROPIN_DIR="${SVS_SSHD_DROPIN_DIR:-/etc/ssh/sshd_config.d}"
OSSH_DROPIN="$OSSH_DROPIN_DIR/10-svs.conf"
OSSH_SVS_DIR="${SVS_SSHD_SVS_DIR:-/etc/ssh/svs}"
OSSH_HOSTKEY="${SVS_SSHD_HOSTKEY:-/etc/ssh/ssh_host_ed25519_key}"
OSSH_SSHD="${SVS_SSHD_BIN:-$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)}"
OSSH_USER_CA="$OSSH_SVS_DIR/user_ca.pub"
OSSH_KRL="$OSSH_SVS_DIR/revoked_keys.krl"
OSSH_HOST_CERT="${OSSH_HOSTKEY}-cert.pub"

# ---------------------------------------------------------------- helpers

openssh_describe() {
    cat <<'TXT'
openssh — hardened sshd through a drop-in (10-svs.conf)
  certificates only (user CA + KRL), host certificate, VPN-only ListenAddress, LogLevel VERBOSE,
  modern algorithms (post-quantum hybrid KEX when available), no forwarding;
  every change is self-tested over a new connection and rolled back automatically on failure
TXT
}

# _ossh_version — "major minor" of the installed OpenSSH
_ossh_version() {
    local v
    v=$({ "$OSSH_SSHD" -V 2>&1 || ssh -V 2>&1; } | grep -oE 'OpenSSH_[0-9]+\.[0-9]+' | head -n1)
    v=${v#OpenSSH_}
    [[ -n $v ]] && printf '%s %s\n' "${v%%.*}" "${v#*.}"
}

_ossh_version_ge() {  # _ossh_version_ge MAJOR MINOR
    local maj min
    read -r maj min < <(_ossh_version) || return 1
    (( maj > $1 || (maj == $1 && min >= $2) ))
}

_ossh_has_include() {
    [[ -r $OSSH_CONFIG ]] || return 1
    awk -v p="$OSSH_DROPIN_DIR/*.conf" 'tolower($1) == "include" { for (i = 2; i <= NF; i++) if ($i == p) f = 1 } END { exit !f }' "$OSSH_CONFIG"
}

# _ossh_filter WANTED_CSV QUERY — keep the algorithms supported by the installed OpenSSH
_ossh_filter() {
    local wanted="$1" q="$2" supported a out=()
    supported=$(ssh -Q "$q" 2>/dev/null) || { printf '%s' "$wanted"; return; }
    IFS=, read -r -a al <<< "$wanted"
    for a in "${al[@]}"; do grep -qxF "$a" <<< "$supported" && out+=("$a"); done
    local IFS=,
    printf '%s' "${out[*]}"
}

# _ossh_listen_address — address sshd binds to ("" = all addresses)
_ossh_listen_address() {
    local l net
    l=$(cfg_get SSH_LISTEN vpn)
    case "$l" in
        vpn)
            case "$(cfg_get VPN_TYPE openvpn)" in
                openvpn)
                    net=$(cfg_get OPENVPN_NETWORK4 10.99.0.0)
                    val_ipv4 "$net" || { log_error "invalid OPENVPN_NETWORK4"; return 1; }
                    printf '%s.%s\n' "${net%.*}" "$(( ${net##*.} + 1 ))" ;;
                wireguard)
                    net=$(cfg_get WG_ADDRESS4 10.98.0.1/24)
                    printf '%s\n' "${net%/*}" ;;
                *) log_error "SSH_LISTEN=vpn but VPN_TYPE=none: set SSH_LISTEN to a management address"; return 1 ;;
            esac ;;
        any)
            if [[ ${SVS_ALLOW_PUBLIC_SSH:-0} != 1 ]]; then
                log_error "SSH_LISTEN=any exposes SSH on every interface: requires SVS_ALLOW_PUBLIC_SSH=1"; return 1
            fi
            printf '\n' ;;
        *)
            val_ip "$l" || { log_error "invalid SSH_LISTEN" "value=$l"; return 1; }
            printf '%s\n' "$l" ;;
    esac
}

_ossh_addr_is_local() { ip -o addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | grep -qxF "$1"; }

_ossh_group_members() {  # members of a group (supplementary + primary)
    local g="$1" gid line
    line=$(getent group "$g") || return 1
    gid=$(cut -d: -f3 <<< "$line")
    { cut -d: -f4 <<< "$line" | tr ',' '\n'; getent passwd | awk -F: -v gid="$gid" '$4 == gid {print $1}'; } | sed '/^$/d' | sort -u
}

_ossh_reload_spec() {
    local pidfile
    if [[ $(svc_detect_init) == systemd ]]; then
        printf 'systemd %s\n' "$(svc_unit_name sshd)"
    else
        pidfile=$("$OSSH_SSHD" -T 2>/dev/null | awk '$1 == "pidfile" {print $2}')
        printf 'pid %s\n' "${pidfile:-/run/sshd.pid}"
    fi
}

_ossh_wait_listener() {  # _ossh_wait_listener PORT
    local _
    for _ in $(seq 50); do
        ss -ltnH "sport = :$1" 2>/dev/null | grep -q . && return 0
        sleep 0.2
    done
    return 1
}

_ossh_reload() {
    local kind target pid port
    read -r kind target < <(_ossh_reload_spec)
    port=$(cfg_get SSH_PORT 22)
    case "$kind" in
        systemd) systemctl daemon-reload; systemctl reload "$target" ;;
        pid)
            if [[ -f $target ]] && pid=$(cat "$target") && [[ $pid =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then
                kill -HUP "$pid"
            else
                log_error "sshd is not running (no live pid in $target): refusing to start it blindly"; return 1
            fi ;;
    esac
    sleep 0.5
    _ossh_wait_listener "$port" || { log_error "sshd does not listen after reload" "port=$port"; return 1; }
    log_info "sshd reloaded" "method=$kind" "port=$port"
}

# ---------------------------------------------------------------- rendering & validation

# _ossh_vars — exports every template variable for the drop-in (paths may be overridden)
_ossh_vars() {
    local listen extra
    listen=$(_ossh_listen_address) || return 1
    extra=$(cfg_get SSH_EXTRA_LISTEN "")
    [[ -z $extra ]] || val_ip "$extra" || { log_error "invalid SSH_EXTRA_LISTEN"; return 1; }
    [[ $(cfg_get SSH_PASSWORD_AUTH no) == no ]] || { log_error "SSH_PASSWORD_AUTH=yes is refused (insecure default)"; return 1; }
    val_choice "$(cfg_get SSH_PERMIT_ROOT_LOGIN no)" no prohibit-password || { log_error "invalid SSH_PERMIT_ROOT_LOGIN"; return 1; }
    val_port "$(cfg_get SSH_PORT 22)" || { log_error "invalid SSH_PORT"; return 1; }
    local k
    for k in SSH_MAX_AUTH_TRIES SSH_MAX_SESSIONS SSH_LOGIN_GRACE_TIME SSH_CLIENT_ALIVE_INTERVAL SSH_CLIENT_ALIVE_COUNT_MAX; do
        val_int "$(cfg_get "$k" 0)" || { log_error "invalid integer" "key=$k"; return 1; }
    done
    for k in SSH_ALLOW_TCP_FORWARDING SSH_ALLOW_AGENT_FORWARDING SSH_X11_FORWARDING SSH_PERMIT_TUNNEL; do
        val_choice "$(cfg_get "$k" no)" no yes || { log_error "invalid yes/no" "key=$k"; return 1; }
    done
    [[ $(cfg_get SSH_ALLOW_GROUPS svs-admins) =~ ^[a-z_][a-z0-9_-]*( [a-z_][a-z0-9_-]*)*$ ]] || { log_error "invalid SSH_ALLOW_GROUPS"; return 1; }

    SSH_PORT=$(cfg_get SSH_PORT 22)
    LISTEN_ADDRESS=$listen HAS_LISTEN=$([[ -n $listen ]] && echo yes || echo no)
    EXTRA_LISTEN=$extra HAS_EXTRA_LISTEN=$([[ -n $extra ]] && echo yes || echo no)
    SSH_PERMIT_ROOT_LOGIN=$(cfg_get SSH_PERMIT_ROOT_LOGIN no)
    SSH_ALLOW_GROUPS=$(cfg_get SSH_ALLOW_GROUPS svs-admins)
    SSH_MAX_AUTH_TRIES=$(cfg_get SSH_MAX_AUTH_TRIES 3) SSH_MAX_SESSIONS=$(cfg_get SSH_MAX_SESSIONS 4)
    SSH_LOGIN_GRACE_TIME=$(cfg_get SSH_LOGIN_GRACE_TIME 30)
    SSH_CLIENT_ALIVE_INTERVAL=$(cfg_get SSH_CLIENT_ALIVE_INTERVAL 300) SSH_CLIENT_ALIVE_COUNT_MAX=$(cfg_get SSH_CLIENT_ALIVE_COUNT_MAX 2)
    SSH_ALLOW_TCP_FORWARDING=$(cfg_get SSH_ALLOW_TCP_FORWARDING no) SSH_ALLOW_AGENT_FORWARDING=$(cfg_get SSH_ALLOW_AGENT_FORWARDING no)
    SSH_X11_FORWARDING=$(cfg_get SSH_X11_FORWARDING no) SSH_PERMIT_TUNNEL=$(cfg_get SSH_PERMIT_TUNNEL no)
    USE_CERTS=$([[ $(cfg_get SSH_USE_CERTIFICATES yes) == yes ]] && echo yes || echo no)
    NO_AUTHORIZED_KEYS=$([[ $(cfg_get SSH_DISABLE_AUTHORIZED_KEYS no) == yes ]] && echo yes || echo no)
    USER_CA_FILE=${USER_CA_FILE:-$OSSH_USER_CA} KRL_FILE=${KRL_FILE:-$OSSH_KRL} HOST_CERT_FILE=${HOST_CERT_FILE:-$OSSH_HOST_CERT}
    HAS_HOST_CERT=${HAS_HOST_CERT:-no}
    DROPIN_DIR=$OSSH_DROPIN_DIR
    SSH_KEX=$(_ossh_filter "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org" kex)
    SSH_CIPHERS=$(_ossh_filter "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com" cipher)
    SSH_MACS=$(_ossh_filter "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com" mac)
    local algos="ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com,ecdsa-sha2-nistp384-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,ssh-ed25519,sk-ssh-ed25519@openssh.com,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,rsa-sha2-256"
    SSH_HOSTKEY_ALGOS=$(_ossh_filter "$algos" key-sig)
    SSH_PUBKEY_ALGOS=$SSH_HOSTKEY_ALGOS
    [[ -n $SSH_KEX && -n $SSH_CIPHERS && -n $SSH_MACS && -n $SSH_HOSTKEY_ALGOS ]] || { log_error "no supported algorithm left after filtering"; return 1; }
    if _ossh_version_ge 8 7; then KBD_KEYWORD=KbdInteractiveAuthentication; else KBD_KEYWORD=ChallengeResponseAuthentication; fi
    if _ossh_version_ge 8 5; then PUBKEY_ALGOS_KEYWORD=PubkeyAcceptedAlgorithms; else PUBKEY_ALGOS_KEYWORD=PubkeyAcceptedKeyTypes; fi
}

OSSH_TPL_VARS=(SSH_PORT LISTEN_ADDRESS HAS_LISTEN EXTRA_LISTEN HAS_EXTRA_LISTEN SSH_PERMIT_ROOT_LOGIN SSH_ALLOW_GROUPS
    SSH_MAX_AUTH_TRIES SSH_MAX_SESSIONS SSH_LOGIN_GRACE_TIME SSH_CLIENT_ALIVE_INTERVAL SSH_CLIENT_ALIVE_COUNT_MAX
    SSH_ALLOW_TCP_FORWARDING SSH_ALLOW_AGENT_FORWARDING SSH_X11_FORWARDING SSH_PERMIT_TUNNEL USE_CERTS NO_AUTHORIZED_KEYS
    USER_CA_FILE KRL_FILE HOST_CERT_FILE HAS_HOST_CERT DROPIN_DIR SSH_KEX SSH_CIPHERS SSH_MACS SSH_HOSTKEY_ALGOS
    SSH_PUBKEY_ALGOS KBD_KEYWORD PUBKEY_ALGOS_KEYWORD)

# openssh_render OUT [USER_CA KRL HOST_CERT HAS_HOST_CERT] — render the drop-in
openssh_render() {
    local outfile="$1"
    # shellcheck disable=SC2034 # template variables consumed by tpl_render
    local USER_CA_FILE="${2:-}" KRL_FILE="${3:-}" HOST_CERT_FILE="${4:-}" HAS_HOST_CERT="${5:-no}"
    # shellcheck disable=SC2034 # template variables consumed by tpl_render
    local SSH_PORT LISTEN_ADDRESS HAS_LISTEN EXTRA_LISTEN HAS_EXTRA_LISTEN SSH_PERMIT_ROOT_LOGIN SSH_ALLOW_GROUPS \
        SSH_MAX_AUTH_TRIES SSH_MAX_SESSIONS SSH_LOGIN_GRACE_TIME SSH_CLIENT_ALIVE_INTERVAL SSH_CLIENT_ALIVE_COUNT_MAX \
        SSH_ALLOW_TCP_FORWARDING SSH_ALLOW_AGENT_FORWARDING SSH_X11_FORWARDING SSH_PERMIT_TUNNEL USE_CERTS \
        NO_AUTHORIZED_KEYS DROPIN_DIR SSH_KEX SSH_CIPHERS SSH_MACS SSH_HOSTKEY_ALGOS SSH_PUBKEY_ALGOS KBD_KEYWORD \
        PUBKEY_ALGOS_KEYWORD
    _ossh_vars || return 1
    tpl_render "$SVS_ROOT/templates/ssh/10-svs.conf.tpl" "$outfile" "${OSSH_TPL_VARS[@]}"
}

# _ossh_validation_tree DIR CANDIDATE — copy of the real configuration tree with the candidate
# drop-in in place of 10-svs.conf; prints the path of the main configuration copy
_ossh_validation_tree() {
    local d="$1" cand="$2" f
    mkdir -p "$d/dropin"
    for f in "$OSSH_DROPIN_DIR"/*.conf; do
        [[ -f $f && $f != "$OSSH_DROPIN" ]] && cp -- "$f" "$d/dropin/"
    done
    cp -- "$cand" "$d/dropin/10-svs.conf"
    if _ossh_has_include; then
        awk -v from="$OSSH_DROPIN_DIR/*.conf" -v to="$d/dropin/*.conf" '
            tolower($1) == "include" { for (i = 2; i <= NF; i++) if ($i == from) $i = to } { print }' "$OSSH_CONFIG" > "$d/sshd_config"
    else
        { printf 'Include %s/dropin/*.conf\n' "$d"; cat "$OSSH_CONFIG"; } > "$d/sshd_config"
    fi
    printf '%s\n' "$d/sshd_config"
}

# _ossh_effective MAIN USER ADDR — effective configuration for a connection (sshd -T -C)
_ossh_effective() {
    "$OSSH_SSHD" -T -f "$1" -C "user=$2,host=localhost,addr=$3" 2>/dev/null
}

# _ossh_check_effective FILE_WITH_sshd-T_OUTPUT — compares security-relevant values
_ossh_check_effective() {
    local eff="$1" rc=0 kv key want got
    local checks=(
        "passwordauthentication no" "$(_ossh_version_ge 8 7 && echo kbdinteractiveauthentication || echo challengeresponseauthentication) no" "pubkeyauthentication yes"
        "permitrootlogin $(cfg_get SSH_PERMIT_ROOT_LOGIN no)" "loglevel VERBOSE"
        "x11forwarding $(cfg_get SSH_X11_FORWARDING no)" "allowtcpforwarding $(cfg_get SSH_ALLOW_TCP_FORWARDING no)"
        "allowagentforwarding $(cfg_get SSH_ALLOW_AGENT_FORWARDING no)" "permittunnel $(cfg_get SSH_PERMIT_TUNNEL no)"
        "maxauthtries $(cfg_get SSH_MAX_AUTH_TRIES 3)" "allowgroups $(cfg_get SSH_ALLOW_GROUPS svs-admins)")
    [[ $(cfg_get SSH_PERMIT_ROOT_LOGIN no) == prohibit-password ]] && checks[3]="permitrootlogin without-password"
    if [[ $(cfg_get SSH_USE_CERTIFICATES yes) == yes ]]; then
        checks+=("trustedusercakeys ${EFF_USER_CA:-$OSSH_USER_CA}" "revokedkeys ${EFF_KRL:-$OSSH_KRL}")
    fi
    for kv in "${checks[@]}"; do
        key=${kv%% *} want=${kv#* }
        got=$(awk -v k="$key" '$1 == k { $1 = ""; sub(/^ /, ""); print; exit }' "$eff")
        if [[ $got != "$want" ]]; then
            log_error "effective sshd value differs (another file wins?)" "key=$key" "want=$want" "got=${got:-unset}"
            rc=1
        fi
    done
    return "$rc"
}

# ---------------------------------------------------------------- preflight & plan

_ossh_operator() {  # account of the operator who runs the framework (not root)
    local u="${SUDO_USER:-}"
    [[ -z $u ]] && u=$(logname 2>/dev/null || true)
    [[ $u == root ]] && u=""
    printf '%s' "$u"
}

openssh_preflight() {
    local rc=0 listen grp members op
    pc_begin "openssh preflight"
    if [[ -x $OSSH_SSHD ]]; then pc_ok "sshd found: $OSSH_SSHD ($(_ossh_version | tr ' ' .))"
    else pc_fail "sshd not installed" "" "install the openssh-server package"; pc_end; return 1; fi
    if _ossh_version_ge 8 2; then pc_ok "OpenSSH >= 8.2 (drop-in Include supported)"
    else pc_fail "OpenSSH < 8.2: Include is not supported" "" "upgrade OpenSSH"; rc=1; fi
    if _ossh_has_include; then pc_ok "$OSSH_CONFIG includes $OSSH_DROPIN_DIR/*.conf"
    elif [[ $(cfg_get SSH_ADD_INCLUDE no) == yes ]]; then pc_warn "Include missing: it will be added at the top of $OSSH_CONFIG (backup, critical confirmation)" "" ""
    else pc_fail "$OSSH_CONFIG does not include $OSSH_DROPIN_DIR/*.conf" "the framework never edits sshd_config silently" \
            "add 'Include $OSSH_DROPIN_DIR/*.conf' at the top, or set SSH_ADD_INCLUDE=yes"; rc=1; fi
    if "$OSSH_SSHD" -t -f "$OSSH_CONFIG" 2>/dev/null; then pc_ok "current sshd configuration is valid"
    else pc_fail "current sshd configuration is invalid: fix it before any change" "" "$OSSH_SSHD -t"; rc=1; fi
    if listen=$(_ossh_listen_address); then
        if [[ -z $listen ]]; then pc_warn "sshd will listen on ALL addresses (SVS_ALLOW_PUBLIC_SSH=1)" "" "restrict with the firewall"
        elif _ossh_addr_is_local "$listen"; then pc_ok "listen address $listen is configured on this host"
        else pc_fail "listen address $listen is not configured on any interface" \
                "the VPN is not up yet: sshd could not bind" "deploy the VPN module first, or set SSH_LISTEN"; rc=1; fi
    else pc_fail "cannot determine the listen address" "" "check SSH_LISTEN"; rc=1; fi
    grp=$(cfg_get SSH_ALLOW_GROUPS svs-admins)
    members=$(_ossh_group_members "$grp" 2>/dev/null || true)
    if [[ -z $members ]]; then
        pc_fail "group '$grp' is empty or missing: AllowGroups would lock everybody out" "" "configure.sh --create-user <name> (users module)"; rc=1
    else
        pc_ok "AllowGroups $grp has member(s): $(paste -sd, - <<< "$members")"
    fi
    op=$(_ossh_operator)
    if [[ -n $op ]] && ! grep -qxF "$op" <<< "$members"; then
        pc_fail "the operator account '$op' is not in '$grp': you would lock yourself out" "" "usermod -aG $grp $op"; rc=1
    fi
    if [[ $(cfg_get SSH_USE_CERTIFICATES yes) == yes ]]; then
        if sshca_is_initialized; then pc_ok "SSH CA available"
        else pc_fail "SSH CA not initialized" "" "configure.sh --module certificates"; rc=1; fi
    fi
    if [[ $(cfg_get SSH_PORT 22) != 22 ]] && os_mac_status | grep -q '^selinux:enforcing'; then
        if command -v semanage >/dev/null 2>&1 && semanage port -l 2>/dev/null | awk '$1=="ssh_port_t"' | grep -qw "$(cfg_get SSH_PORT)"; then
            pc_ok "SELinux allows sshd on port $(cfg_get SSH_PORT)"
        else pc_fail "SELinux enforcing: port $(cfg_get SSH_PORT) is not labelled ssh_port_t" "SELinux is never disabled" \
                "semanage port -a -t ssh_port_t -p tcp $(cfg_get SSH_PORT)"; rc=1; fi
    fi
    if [[ -n ${SSH_CONNECTION:-} && $(id -un) == root && -z ${SUDO_USER:-} && $(cfg_get SSH_PERMIT_ROOT_LOGIN no) == no ]]; then
        pc_warn "you are logged in as root over SSH: new root logins will be refused (this session is kept)" "" "log in with an svs-admins account"
    fi
    pc_end || rc=1
    return "$rc"
}

openssh_plan() {
    local cand
    cand=$(tmp_make)
    echo "Plan — openssh"
    if openssh_render "$cand" "$OSSH_USER_CA" "$OSSH_KRL" "$OSSH_HOST_CERT" "$([[ -f $OSSH_HOSTKEY.pub ]] && echo yes || echo no)"; then
        echo "  drop-in        -> $OSSH_DROPIN (0644)"
        echo "  CA / KRL       -> $OSSH_USER_CA, $OSSH_KRL"
        echo "  host cert      -> $OSSH_HOST_CERT"
        echo "  self-test      -> mode $(cfg_get SSH_SELFTEST_MODE auto), timeout $(cfg_get SSH_SELFTEST_TIMEOUT 60)s, automatic rollback"
        cfg_diff "$cand" "$OSSH_DROPIN" | sed 's/^/  /'
    else
        echo "  cannot render the configuration (see errors above)"
        return 1
    fi
}

# ---------------------------------------------------------------- transaction

_ossh_snapshot() {  # _ossh_snapshot PENDING PATH...
    local p="$1" f n=0; shift
    mkdir -p "$p/snap"
    : > "$p/files.tsv"
    for f in "$@"; do
        n=$((n + 1))
        if [[ -e $f ]]; then cp -p -- "$f" "$p/snap/$n"; printf '%s\t%s\n' "$f" "$p/snap/$n" >> "$p/files.tsv"
        else printf '%s\t-\n' "$f" >> "$p/files.tsv"; fi
    done
}

_ossh_arm_timer() {  # _ossh_arm_timer PENDING DELAY
    local p="$1" delay="$2" unit
    if [[ $(svc_detect_init) == systemd ]] && command -v systemd-run >/dev/null 2>&1; then
        unit="svs-ssh-rollback-$(tr -c 'A-Za-z0-9\n' '-' <<< "$SVS_OP_ID")"
        systemd-run --quiet --unit "$unit" --on-active="${delay}s" --timer-property=AccuracySec=1s \
            /bin/bash "$SVS_ROOT/modules/openssh/rollback.sh" "$p" 0
        printf '%s\n' "$unit" > "$p/timer.unit"
    else
        setsid /bin/bash "$SVS_ROOT/modules/openssh/rollback.sh" "$p" "$delay" < /dev/null > /dev/null 2>&1 &
        printf '%s\n' "$!" > "$p/timer.pid"
        disown 2>/dev/null || true
    fi
    log_info "rollback timer armed" "delay=${delay}s" "pending=$p"
}

_ossh_disarm_timer() {
    local p="$1" pid
    if [[ -f $p/timer.unit ]]; then systemctl stop "$(cat "$p/timer.unit").timer" 2>/dev/null || true; fi
    if [[ -f $p/timer.pid ]]; then
        pid=$(cat "$p/timer.pid")
        [[ $pid =~ ^[0-9]+$ ]] && pkill -TERM -s "$pid" 2>/dev/null || true
    fi
}

_ossh_commit() {  # 0 = committed; 1 = the timer already rolled back
    local p="$1"
    exec 8> "$p/lock"
    flock 8
    if [[ -f $p/rolledback ]]; then exec 8>&-; return 1; fi
    touch "$p/committed"
    exec 8>&-
    _ossh_disarm_timer "$p"
}

_ossh_rollback_now() {
    local p="$1"
    _ossh_disarm_timer "$p"
    bash "$SVS_ROOT/modules/openssh/rollback.sh" "$p" 0 || return 1
    log_warn "sshd configuration rolled back" "pending=$p"
}

# _ossh_probe ADDR PORT USER — new SSH connection with an ephemeral short-lived certificate
_ossh_probe() {
    local addr="$1" port="$2" user="$3" w cert
    w=$(tmp_make dir)
    ssh-keygen -q -t ed25519 -N '' -C svs-selftest -f "$w/probe"
    cert=$(sshca_sign_user svs-selftest "$w/probe.pub" "$user" +5m selftest 2>/dev/null) || { log_error "cannot sign the probe certificate"; return 1; }
    printf '@cert-authority * %s\n' "$(cat "$(sshca_dir)/host_ca.pub")" > "$w/known_hosts"
    if [[ -f $OSSH_HOST_CERT ]]; then
        set -- -o "UserKnownHostsFile=$w/known_hosts" -o StrictHostKeyChecking=yes
    else
        set -- -o "UserKnownHostsFile=$w/known_hosts" -o StrictHostKeyChecking=accept-new
    fi
    local out rc=0
    out=$(timeout 30 ssh -F /dev/null -i "$w/probe" -o "CertificateFile=$cert" -o IdentitiesOnly=yes -o BatchMode=yes \
        -o ConnectTimeout=10 "$@" -p "$port" "$user@$addr" 'echo SVS_SSH_SELFTEST_OK' 2>"$w/err") || rc=$?
    sshca_revoke svs-selftest >/dev/null 2>&1 || true
    _ossh_install_krl_copy >/dev/null 2>&1 || true
    if [[ $rc -eq 0 && $out == *SVS_SSH_SELFTEST_OK* ]]; then
        log_info "ssh self-test succeeded" "user=$user" "addr=$addr"
        return 0
    fi
    log_error "ssh self-test failed" "user=$user" "addr=$addr" "detail=$(tr '\n' ' ' < "$w/err" | cut -c1-200)"
    return 1
}

_ossh_wait_confirm_file() {  # _ossh_wait_confirm_file PENDING TIMEOUT
    local p="$1" t="$2" i
    cat >&2 <<TXT

  ===  ANTI-LOCKOUT CHECK  =====================================================
  Keep this session open. From a NEW terminal, open a NEW SSH connection to this
  server and run:
      sudo touch $p/confirm
  within $t seconds. Without confirmation the previous configuration is restored.
  ==============================================================================
TXT
    for ((i = 0; i < t * 2; i++)); do
        [[ -f $p/confirm ]] && { log_info "operator confirmed the new SSH configuration"; return 0; }
        sleep 0.5
    done
    return 1
}

_ossh_install_krl_copy() {
    local krl
    krl="$(sshca_dir)/krl"
    [[ -f $krl ]] || return 0
    (umask 022; mkdir -p "$OSSH_SVS_DIR")
    cfg_install_file "$krl" "$OSSH_KRL" 0644 root:root
}

# _ossh_host_cert_needed — 0 if the host certificate must be (re)issued
_ossh_host_cert_needed() {
    local principals="$1" info until
    [[ -f $OSSH_HOST_CERT ]] || return 0
    info=$(ssh-keygen -Lf "$OSSH_HOST_CERT" 2>/dev/null) || return 0
    [[ $(ssh-keygen -lf "$OSSH_HOST_CERT" | awk '{print $2}') == "$(ssh-keygen -lf "$OSSH_HOSTKEY.pub" | awk '{print $2}')" ]] || return 0
    until=$(sed -nE 's/.*Valid: from .* to ([0-9T:-]+).*/\1/p' <<< "$info")
    [[ -n $until ]] && (( $(date -d "$until" +%s) - $(date +%s) < 30 * 86400 )) && return 0
    local p
    IFS=, read -r -a pl <<< "$principals"
    for p in "${pl[@]}"; do grep -qE "^ +$p\$" <<< "$info" || return 0; done
    return 1
}

_ossh_host_principals() {
    local h out=() listen extra x
    h=$(hostname -f 2>/dev/null || hostname)
    out+=("$h")
    [[ $(hostname) != "$h" ]] && out+=("$(hostname)")
    listen=$(_ossh_listen_address 2>/dev/null || true); [[ -n $listen ]] && out+=("$listen")
    extra=$(cfg_get SSH_HOST_PRINCIPALS "")
    if [[ -n $extra ]]; then IFS=, read -r -a xl <<< "$extra"; for x in "${xl[@]}"; do out+=("$x"); done; fi
    local IFS=,
    printf '%s' "${out[*]}"
}

openssh_install() {
    require_root
    openssh_preflight || return "$SVS_E_PRECHECK"
    local w cand main eff listen port user mode timeout pending has_host_cert=no principals rc=0 dropin_dir_new=0
    w=$(tmp_make dir) cand="$w/10-svs.conf"
    listen=$(_ossh_listen_address) port=$(cfg_get SSH_PORT 22)
    user=$(cfg_get SSH_SELFTEST_USER "")
    [[ -z $user ]] && user=$(_ossh_operator)
    timeout=$(cfg_get SSH_SELFTEST_TIMEOUT 60)
    if ! val_int "$timeout" || (( timeout < 10 || timeout > 3600 )); then
        log_error "SSH_SELFTEST_TIMEOUT must be 10..3600"; return "$SVS_E_VALIDATION"
    fi
    mode=$(cfg_get SSH_SELFTEST_MODE auto)
    val_choice "$mode" auto probe confirm-file || { log_error "invalid SSH_SELFTEST_MODE"; return "$SVS_E_VALIDATION"; }
    if [[ $mode == auto ]]; then
        if [[ -n $user ]] && sshca_is_initialized; then mode=probe; else mode=confirm-file; fi
    fi
    if [[ $mode == probe ]]; then
        if [[ -z $user ]] || ! val_username "$user"; then
            log_error "probe self-test needs SSH_SELFTEST_USER (an account of $(cfg_get SSH_ALLOW_GROUPS))"; return "$SVS_E_VALIDATION"
        fi
        sshca_is_initialized || { log_error "probe self-test needs the SSH CA"; return "$SVS_E_VALIDATION"; }
    elif [[ ! -t 0 && ${SVS_SSH_CONFIRM_FILE_NONINTERACTIVE:-0} != 1 ]]; then
        log_error "confirm-file self-test needs an operator: run interactively or configure SSH_SELFTEST_USER for the probe"
        return "$SVS_E_VALIDATION"
    fi

    # Stage support files and host certificate, then validate the candidate in a copy of the real tree
    mkdir -p "$w/stage"
    if [[ $(cfg_get SSH_USE_CERTIFICATES yes) == yes ]]; then
        cp "$(sshca_dir)/user_ca.pub" "$w/stage/user_ca.pub"
        cp "$(sshca_dir)/krl" "$w/stage/revoked_keys.krl"
        if [[ -f $OSSH_HOSTKEY.pub ]]; then
            principals=$(_ossh_host_principals)
            if _ossh_host_cert_needed "$principals"; then
                sshca_sign_host "$OSSH_HOSTKEY.pub" "$principals" > "$w/stage/host-cert.pub" 2>/dev/null \
                    || { log_error "host certificate signature failed"; return "$SVS_E_APPLY"; }
            else
                cp "$OSSH_HOST_CERT" "$w/stage/host-cert.pub"
            fi
            has_host_cert=yes
        else
            log_warn "no ed25519 host key: host certificate skipped" "key=$OSSH_HOSTKEY"
        fi
    fi
    openssh_render "$w/validate.conf" "$w/stage/user_ca.pub" "$w/stage/revoked_keys.krl" "$w/stage/host-cert.pub" "$has_host_cert" \
        || return "$SVS_E_VALIDATION"
    main=$(_ossh_validation_tree "$w/tree" "$w/validate.conf")
    if ! "$OSSH_SSHD" -t -f "$main" 2>"$w/t.err"; then
        log_error "candidate configuration rejected by sshd -t" "detail=$(tr '\n' ' ' < "$w/t.err" | cut -c1-300)"
        return "$SVS_E_VALIDATION"
    fi
    eff="$w/effective"
    _ossh_effective "$main" "${user:-root}" "${listen:-127.0.0.1}" > "$eff" || { log_error "sshd -T failed on the candidate"; return "$SVS_E_VALIDATION"; }
    EFF_USER_CA="$w/stage/user_ca.pub" EFF_KRL="$w/stage/revoked_keys.krl" _ossh_check_effective "$eff" || return "$SVS_E_VALIDATION"
    log_info "candidate sshd configuration validated (sshd -t, sshd -T)"
    openssh_render "$cand" "$OSSH_USER_CA" "$OSSH_KRL" "$OSSH_HOST_CERT" "$has_host_cert" || return "$SVS_E_VALIDATION"

    if [[ -f $OSSH_DROPIN ]] && cmp -s "$cand" "$OSSH_DROPIN" && [[ ! -s $w/stage/host-cert.pub || -f $OSSH_HOST_CERT ]] \
        && cmp -s "$w/stage/user_ca.pub" "$OSSH_USER_CA" 2>/dev/null; then
        log_info "sshd drop-in already up to date"
        _ossh_install_krl_copy
        openssh_postcheck
        return
    fi
    cfg_diff "$cand" "$OSSH_DROPIN"
    if [[ $SVS_DRY_RUN == 1 ]]; then log_info "dry-run: sshd configuration not applied"; return 0; fi
    confirm_critical "Apply the hardened sshd configuration (self-test: $mode, rollback after ${timeout}s)?" || return "$SVS_E_ABORTED"

    pending="$SVS_STATE/openssh/pending-$SVS_OP_ID"
    (umask 077; mkdir -p "$pending"); chmod 0700 "$SVS_STATE/openssh" "$pending"
    local files=("$OSSH_DROPIN" "$OSSH_USER_CA" "$OSSH_KRL")
    [[ $has_host_cert == yes ]] && files+=("$OSSH_HOST_CERT")
    local unit_dropin=""
    if [[ $(svc_detect_init) == systemd ]]; then
        unit_dropin="/etc/systemd/system/$(svc_unit_name sshd).service.d/10-svs.conf"
        files+=("$unit_dropin")
    fi
    _ossh_has_include || files+=("$OSSH_CONFIG")
    _ossh_snapshot "$pending" "${files[@]}"
    _ossh_reload_spec > "$pending/reload"
    printf '%s\n' "$port" > "$pending/port"
    _ossh_arm_timer "$pending" $((timeout + 30))

    # Apply
    [[ -d $OSSH_DROPIN_DIR ]] || { mkdir -p "$OSSH_DROPIN_DIR"; dropin_dir_new=1; }
    (umask 022; mkdir -p "$OSSH_SVS_DIR")
    if ! _ossh_has_include; then
        { printf '# Added by stunnel-vpn-ssh (operation %s)\nInclude %s/*.conf\n\n' "$SVS_OP_ID" "$OSSH_DROPIN_DIR"; cat "$OSSH_CONFIG"; } > "$w/sshd_config.new"
        cfg_install_file "$w/sshd_config.new" "$OSSH_CONFIG" "$(stat -c %a "$OSSH_CONFIG")" root:root || rc=1
    fi
    if [[ $(cfg_get SSH_USE_CERTIFICATES yes) == yes ]]; then
        cfg_install_file "$w/stage/user_ca.pub" "$OSSH_USER_CA" 0644 root:root || rc=1
        cfg_install_file "$w/stage/revoked_keys.krl" "$OSSH_KRL" 0644 root:root || rc=1
        [[ $has_host_cert == yes ]] && { cfg_install_file "$w/stage/host-cert.pub" "$OSSH_HOST_CERT" 0644 root:root || rc=1; }
    fi
    if [[ -n $unit_dropin ]]; then
        # shellcheck disable=SC2034 # template variable consumed by tpl_render
        local VPN_UNIT=""
        # shellcheck disable=SC2034
        case "$(cfg_get VPN_TYPE openvpn)" in
            openvpn) VPN_UNIT="$(svc_unit_name openvpn-server).service" ;;
            wireguard) VPN_UNIT="$(svc_unit_name wireguard).service" ;;
        esac
        tpl_render "$SVS_ROOT/templates/ssh/sshd-restart.conf.tpl" "$w/unit.conf" VPN_UNIT && \
            cfg_install_file "$w/unit.conf" "$unit_dropin" 0644 root:root || rc=1
    fi
    cfg_install_file "$cand" "$OSSH_DROPIN" 0644 root:root || rc=1
    ((dropin_dir_new)) && log_info "created $OSSH_DROPIN_DIR"

    if ((rc != 0)) || ! "$OSSH_SSHD" -t -f "$OSSH_CONFIG" 2>/dev/null || ! _ossh_reload; then
        log_error "applying the sshd configuration failed: rolling back now"
        _ossh_rollback_now "$pending"
        return "$SVS_E_ROLLEDBACK"
    fi

    # Self-test through a NEW connection
    local ok=1 probe_addr="${listen:-127.0.0.1}"
    if [[ $mode == probe ]]; then
        _ossh_probe "$probe_addr" "$port" "$user" && ok=0
    else
        _ossh_wait_confirm_file "$pending" "$timeout" && ok=0
    fi
    if ((ok != 0)); then
        log_error "self-test failed: restoring the previous sshd configuration"
        _ossh_rollback_now "$pending"
        pc_begin "openssh"; pc_fail "new SSH connections failed with the new configuration: rolled back" \
            "see logs (AllowGroups membership, certificates, listen address)" "cat $pending/rollback.log"; pc_end || true
        return "$SVS_E_ROLLEDBACK"
    fi
    if ! _ossh_commit "$pending"; then
        log_error "the rollback timer fired before the self-test completed: configuration restored"
        return "$SVS_E_ROLLEDBACK"
    fi
    log_info "sshd configuration committed" "op=$SVS_OP_ID"
    openssh_postcheck
}

openssh_configure() { openssh_install "$@"; }

openssh_postcheck() {
    local rc=0 eff listen port w user
    pc_begin "openssh"
    if [[ $SVS_DRY_RUN == 1 ]]; then pc_info "dry-run: post-checks skipped"; pc_end; return 0; fi
    w=$(tmp_make dir)
    listen=$(_ossh_listen_address 2>/dev/null || true) port=$(cfg_get SSH_PORT 22)
    user=$(cfg_get SSH_SELFTEST_USER ""); user=${user:-$(_ossh_operator)}; user=${user:-root}
    if "$OSSH_SSHD" -t -f "$OSSH_CONFIG" 2>/dev/null; then pc_ok "sshd -t: configuration valid"
    else pc_fail "sshd -t fails" "" "$OSSH_SSHD -t"; rc=1; fi
    if [[ -f $OSSH_DROPIN ]]; then pc_ok "drop-in present: $OSSH_DROPIN"
    else pc_fail "drop-in missing" "" "ls $OSSH_DROPIN_DIR"; rc=1; fi
    eff="$w/eff"
    if _ossh_effective "$OSSH_CONFIG" "$user" "${listen:-127.0.0.1}" > "$eff" && _ossh_check_effective "$eff" 2>/dev/null; then
        pc_ok "effective configuration (sshd -T): no password, no forwarding, LogLevel VERBOSE, CA + KRL"
    else
        pc_fail "effective configuration differs from the policy" "another configuration file wins" "$OSSH_SSHD -T -C user=$user,host=x,addr=${listen:-127.0.0.1}"; rc=1
    fi
    if grep -q '^kexalgorithms .*\(mlkem768x25519\|sntrup761x25519\)' "$eff"; then pc_ok "post-quantum hybrid key exchange enabled"
    else pc_warn "no post-quantum hybrid key exchange (OpenSSH too old)" "" "ssh -Q kex"; fi
    if [[ -n $listen ]]; then
        if ss -ltnH "sport = :$port" 2>/dev/null | awk '{print $4}' | grep -qE "^\[?${listen//./\\.}\]?:$port$"; then pc_ok "sshd listens on $listen:$port"
        else pc_fail "sshd is not listening on $listen:$port" "" "ss -ltnp 'sport = :$port'"; rc=1; fi
        if ss -ltnH "sport = :$port" 2>/dev/null | awk '{print $4}' | grep -qE '^(0\.0\.0\.0|\*|\[::\]):'; then
            pc_fail "sshd still listens on all addresses" "reload not applied" "ss -ltn"; rc=1
        fi
    fi
    if [[ -f $OSSH_HOST_CERT ]]; then
        if ssh-keygen -Lf "$OSSH_HOST_CERT" | grep -q 'host certificate'; then pc_ok "host certificate installed"
        else pc_fail "host certificate invalid" "" "ssh-keygen -Lf $OSSH_HOST_CERT"; rc=1; fi
    fi
    if [[ $(cfg_get SSH_USE_CERTIFICATES yes) == yes ]]; then
        if cmp -s "$(sshca_dir)/krl" "$OSSH_KRL"; then pc_ok "KRL deployed and current"
        else pc_fail "deployed KRL differs from the CA's KRL" "revocation not propagated" "configure.sh --module openssh"; rc=1; fi
    fi
    [[ $(cfg_get SSH_DISABLE_AUTHORIZED_KEYS no) == yes ]] || pc_warn "authorized_keys files are still accepted" \
        "kept to avoid lockouts during migration" "set SSH_DISABLE_AUTHORIZED_KEYS=yes once certificates work"
    pc_end || rc=1
    return "$rc"
}

openssh_status() {
    printf '  '; svc_status "$(svc_unit_name sshd)" 2>/dev/null || true
    [[ -f $OSSH_DROPIN ]] && echo "  drop-in: $OSSH_DROPIN" || echo "  drop-in: not installed"
}

# openssh_reload_krl — propagate the CA's KRL to sshd (hook of the certificates module)
openssh_reload_krl() {
    _ossh_install_krl_copy || return 1
    [[ $SVS_DRY_RUN == 1 ]] && return 0
    if cmp -s "$(sshca_dir)/krl" "$OSSH_KRL"; then
        pc_ok "KRL deployed to $OSSH_KRL (sshd reads it at every authentication)"
    else
        pc_fail "KRL not deployed" "" "ls -l $OSSH_KRL"; return 1
    fi
}

openssh_uninstall() {
    require_root
    local w pending
    [[ -f $OSSH_DROPIN ]] || { log_info "openssh drop-in not installed"; return 0; }
    confirm_critical "Remove the hardened sshd drop-in (sshd falls back to $OSSH_CONFIG)?" || return "$SVS_E_ABORTED"
    if [[ $SVS_DRY_RUN == 1 ]]; then log_info "dry-run: would remove $OSSH_DROPIN"; return 0; fi
    w=$(tmp_make dir)
    pending="$SVS_STATE/openssh/pending-$SVS_OP_ID"
    (umask 077; mkdir -p "$pending")
    _ossh_snapshot "$pending" "$OSSH_DROPIN"
    _ossh_reload_spec > "$pending/reload"; cfg_get SSH_PORT 22 > "$pending/port"
    cfg_remove_file "$OSSH_DROPIN"
    if ! "$OSSH_SSHD" -t -f "$OSSH_CONFIG" 2>"$w/err" || ! _ossh_reload; then
        log_error "sshd refused the configuration without the drop-in: restoring"
        _ossh_rollback_now "$pending"; return "$SVS_E_ROLLEDBACK"
    fi
    touch "$pending/committed"
    log_info "openssh drop-in removed (CA, KRL and host certificate files kept)"
}
