#!/usr/bin/env bash
# modules/accesstrail/module.sh — access traceability module (who / when / from where / which client).
#
# Collects sshd + stunnel log records (journald or syslog files), OpenVPN connect/disconnect
# hook records and WireGuard handshakes into a SQLite store, correlates the layers
# (stunnel -> OpenVPN -> SSH), geolocates origins (GeoIP .mmdb), raises alerts and renders a map.
# Engine: modules/accesstrail/svs-access (Python 3 stdlib). Operator CLI: bin/access.sh.

ACCESS_DIR_SRC="$SVS_ROOT/modules/accesstrail"
: "${SVS_LOG_DIR:?}" "${SVS_STATE:?}" "${SVS_ETC:?}"   # set by bootstrap.sh

accesstrail_describe() {
    cat <<'TXT'
accesstrail — access traceability, search, monitoring and GeoIP map
  sources : sshd (LogLevel VERBOSE), stunnel (debug >= 5), OpenVPN client-connect/disconnect hook,
            WireGuard handshakes (wg show dump)
  stores  : $SVS_STATE/access/access.db (SQLite, 0600) — personal data, retention ACCESS_RETENTION_DAYS
  outputs : bin/access.sh search|active|show|stats|alerts|map|serve|watch, syslog alerts (auth.warning),
            $SVS_STATE/access/alerts.jsonl (SIEM ingestion)
TXT
}

# accesstrail_geoip_paths — print "<city> <asn>" (empty fields when not found)
accesstrail_geoip_paths() {
    local city asn c
    city=$(cfg_get GEOIP_CITY_DB "") asn=$(cfg_get GEOIP_ASN_DB "")
    if [[ -z $city ]]; then
        for c in "$SVS_STATE"/geoip/dbip-city-lite.mmdb "$SVS_STATE"/geoip/GeoLite2-City.mmdb \
                 /var/lib/GeoIP/GeoLite2-City.mmdb /usr/share/GeoIP/GeoLite2-City.mmdb; do
            [[ -r $c ]] && { city=$c; break; }
        done
    fi
    if [[ -z $asn ]]; then
        for c in "$SVS_STATE"/geoip/dbip-asn-lite.mmdb "$SVS_STATE"/geoip/GeoLite2-ASN.mmdb \
                 /var/lib/GeoIP/GeoLite2-ASN.mmdb /usr/share/GeoIP/GeoLite2-ASN.mmdb; do
            [[ -r $c ]] && { asn=$c; break; }
        done
    fi
    printf '%s %s\n' "${city:--}" "${asn:--}"
}

_at_python_ok() {
    command -v python3 >/dev/null 2>&1 &&
        python3 -c 'import sys, sqlite3; sys.exit(0 if sys.version_info >= (3, 8) else 1)' 2>/dev/null
}

_at_spool_group() {
    local g
    g=$(cfg_get ACCESS_SPOOL_GROUP auto)
    if [[ $g == auto ]]; then
        for g in openvpn nogroup nobody; do getent group "$g" >/dev/null 2>&1 && { echo "$g"; return; }; done
        echo root
    else
        echo "$g"
    fi
}

_at_sources_args() {
    local src files f args=()
    src=$(cfg_get ACCESS_SOURCES auto)
    if [[ $src == auto ]]; then
        if [[ $(svc_detect_init) == systemd ]] && command -v journalctl >/dev/null 2>&1; then src=journal; else src=files; fi
    fi
    if [[ $src == journal ]]; then
        args+=(--journal)
    else
        files=$(cfg_get ACCESS_LOG_FILES "")
        if [[ -z $files ]]; then
            for f in /var/log/auth.log /var/log/secure /var/log/messages /var/log/stunnel4/stunnel.log; do
                [[ -f $f ]] && files+="${files:+,}$f"
            done
        fi
        IFS=, read -r -a fl <<< "$files"
        for f in "${fl[@]}"; do val_abs_path "$f" && args+=(--file "$f"); done
    fi
    args+=(--spool "$(cfg_get ACCESS_SPOOL_DIR /var/spool/stunnel-vpn-ssh/access)")
    command -v wg >/dev/null 2>&1 && args+=(--wg)
    printf '%s\n' "${args[@]}"   # one argument per line (paths validated: no whitespace)
}

_at_rules_json() {
    local hours
    hours=$(cfg_get ALERT_HOURS "")
    [[ -z $hours || $hours =~ ^([01][0-9]|2[0-3])-([01][0-9]|2[0-4])$ ]] || { log_error "invalid ALERT_HOURS" "value=$hours"; return 1; }
    local k v
    for k in ALERT_BRUTEFORCE_COUNT ALERT_BRUTEFORCE_WINDOW ALERT_TRAVEL_KMH ALERT_TRAVEL_MIN_KM; do
        v=$(cfg_get "$k" 0); val_int "$v" || { log_error "invalid integer" "key=$k"; return 1; }
    done
    printf '{"bruteforce_count": %d, "bruteforce_window": %d, "travel_kmh": %d, "travel_min_km": %d, "hours": "%s"}\n' \
        "$(cfg_get ALERT_BRUTEFORCE_COUNT 10)" "$(cfg_get ALERT_BRUTEFORCE_WINDOW 600)" \
        "$(cfg_get ALERT_TRAVEL_KMH 900)" "$(cfg_get ALERT_TRAVEL_MIN_KM 500)" "$hours"
}

accesstrail_preflight() {
    local rc=0 city asn
    pc_begin "accesstrail preflight"
    if _at_python_ok; then pc_ok "python3 >= 3.8 with sqlite3 available"
    else pc_fail "python3 >= 3.8 with sqlite3 is required" "package missing" "python3 --version"; rc=1; fi
    read -r city asn < <(accesstrail_geoip_paths)
    if [[ $city == - ]]; then
        pc_warn "no GeoIP city database: sessions will be recorded without location" \
            "GeoIP data is not bundled (licence)" "bin/access.sh geoip-update --provider dbip --accept-license"
    else
        pc_ok "GeoIP city database: $city"
    fi
    [[ $asn == - ]] && pc_warn "no GeoIP ASN database: network operator will not be shown" "" ""
    case "$(svc_detect_init)" in
        systemd) pc_ok "scheduler: systemd timer" ;;
        *)
            # same rule as the certificates module: without systemd, /etc/cron.d schedules the jobs
            if [[ -d $(sysroot /etc/cron.d) ]]; then
                pc_ok "scheduler: /etc/cron.d (init: $(svc_detect_init))"
                pgrep -x 'cron|crond|cronie|busybox' >/dev/null 2>&1 \
                    || pc_warn "no cron daemon running: collection will not run until it is started" "" "pgrep -a cron"
            else pc_fail "no systemd and no /etc/cron.d" "cron daemon not installed" "install cron (or cronie)"; rc=1; fi ;;
    esac
    pc_end || rc=1
    return "$rc"
}

accesstrail_plan() {
    local city asn
    read -r city asn < <(accesstrail_geoip_paths)
    cat <<TXT
Plan — accesstrail
  install engine      -> $(cfg_get ACCESS_INSTALL_DIR) (root:root 0755, files 0644)
  state directory     -> $SVS_STATE/access (0700), database access.db (0600)
  OpenVPN spool       -> $(cfg_get ACCESS_SPOOL_DIR) (root:$(_at_spool_group) 1730: hook can create, not read)
  rules               -> $SVS_ETC/accesstrail-rules.json
  collector           -> every $(cfg_get ACCESS_COLLECT_INTERVAL 1min), sources: $(_at_sources_args | paste -sd' ' -)
  retention           -> $(cfg_get ACCESS_RETENTION_DAYS 180) days (daily prune)
  GeoIP               -> city: $city  asn: $asn
  requires elsewhere  -> sshd LogLevel VERBOSE (openssh module), OpenVPN fragment
                         templates/openvpn/accesstrail.fragment.tpl (openvpn module),
                         client push-peer-info (client profiles)
TXT
}

_at_render_install() {  # template dest mode
    local out
    out=$(tmp_make)
    tpl_render "$SVS_ROOT/templates/accesstrail/$1" "$out" SVS_STATE SVS_ETC SVS_DOC_DIR ACCESS_INSTALL_DIR ACCESS_SPOOL_DIR \
        GEOIP_CITY_DB GEOIP_ASN_DB ACCESS_COLLECT_ARGS ACCESS_COLLECT_INTERVAL ACCESS_RETENTION_DAYS
    cfg_install_file "$out" "$2" "$3" root:root
}

accesstrail_install() {
    require_root
    accesstrail_preflight || return "$SVS_E_PRECHECK"
    local dest f rel city asn tmp group spool
    dest=$(cfg_get ACCESS_INSTALL_DIR) spool=$(cfg_get ACCESS_SPOOL_DIR /var/spool/stunnel-vpn-ssh/access)
    val_abs_path "$spool" || { log_error "invalid ACCESS_SPOOL_DIR" "value=$spool"; return "$SVS_E_VALIDATION"; }
    val_abs_path "$dest" || { log_error "invalid ACCESS_INSTALL_DIR" "value=$dest"; return "$SVS_E_VALIDATION"; }
    # engine (journaled copies: uninstall and rollback restore the previous state)
    while IFS= read -r -d '' f; do
        rel=${f#"$ACCESS_DIR_SRC"/}
        case "$rel" in */__pycache__/*|*.pyc|module.sh) continue ;; esac
        if [[ $rel == svs-access ]]; then cfg_install_file "$f" "$dest/$rel" 0755 root:root
        else cfg_install_file "$f" "$dest/$rel" 0644 root:root; fi
    done < <(find "$ACCESS_DIR_SRC" -type f -print0)
    if [[ $SVS_DRY_RUN != 1 ]]; then
        group=$(_at_spool_group)
        install -d -m 0700 -o root -g root "$SVS_STATE" "$SVS_STATE/access"
        chmod 0700 "$SVS_STATE"
        install -d -m 0755 -o root -g root "$(dirname "$spool")"
        install -d -m 1730 -o root -g "$group" "$spool"
        install -d -m 0750 -o root -g root "$SVS_ETC"
    fi
    tmp=$(tmp_make)
    _at_rules_json > "$tmp" || return "$SVS_E_VALIDATION"
    cfg_install_file "$tmp" "$SVS_ETC/accesstrail-rules.json" 0640 root:root
    read -r city asn < <(accesstrail_geoip_paths)
    # template variables (consumed by tpl_render through indirection)
    # shellcheck disable=SC2034
    local GEOIP_CITY_DB=${city/#-/} GEOIP_ASN_DB=${asn/#-/} ACCESS_INSTALL_DIR=$dest SVS_DOC_DIR="$SVS_ROOT/docs" ACCESS_SPOOL_DIR=$spool \
          ACCESS_COLLECT_ARGS ACCESS_COLLECT_INTERVAL ACCESS_RETENTION_DAYS
    # shellcheck disable=SC2034
    ACCESS_COLLECT_ARGS=$(_at_sources_args | paste -sd' ' -) ACCESS_COLLECT_INTERVAL=$(cfg_get ACCESS_COLLECT_INTERVAL 1min)
    ACCESS_RETENTION_DAYS=$(cfg_get ACCESS_RETENTION_DAYS 180)
    val_days "$ACCESS_RETENTION_DAYS" || { log_error "invalid ACCESS_RETENTION_DAYS"; return "$SVS_E_VALIDATION"; }
    [[ $ACCESS_COLLECT_INTERVAL =~ ^[0-9]+(s|min|h)$ ]] || { log_error "invalid ACCESS_COLLECT_INTERVAL"; return "$SVS_E_VALIDATION"; }
    if [[ $(svc_detect_init) == systemd ]]; then
        _at_render_install svs-access-collect.service.tpl /etc/systemd/system/svs-access-collect.service 0644
        _at_render_install svs-access-collect.timer.tpl /etc/systemd/system/svs-access-collect.timer 0644
        _at_render_install svs-access-prune.service.tpl /etc/systemd/system/svs-access-prune.service 0644
        _at_render_install svs-access-prune.timer.tpl /etc/systemd/system/svs-access-prune.timer 0644
        if [[ $SVS_DRY_RUN != 1 ]]; then
            systemctl daemon-reload
            systemctl enable --now svs-access-collect.timer svs-access-prune.timer
        fi
    else
        _at_render_install svs-access.cron.tpl /etc/cron.d/svs-access 0644
    fi
    [[ -d /etc/logrotate.d ]] && _at_render_install svs-access.logrotate.tpl /etc/logrotate.d/svs-access 0644
    accesstrail_postcheck
}

accesstrail_configure() { accesstrail_install "$@"; }

accesstrail_postcheck() {
    local dest db rc=0 city asn mode age
    dest=$(cfg_get ACCESS_INSTALL_DIR) db="$SVS_STATE/access/access.db"
    pc_begin "accesstrail"
    if [[ $SVS_DRY_RUN == 1 ]]; then pc_info "dry-run: post-checks of the live system skipped"; pc_end; return 0; fi
    local src_args=()
    mapfile -t src_args < <(_at_sources_args)
    if python3 -I "$dest/svs-access" --db "$db" collect --quiet "${src_args[@]}" 2>"$SVS_LOG_DIR/accesstrail-collect.err"; then
        pc_ok "collector run succeeded"
    else
        pc_fail "collector run failed" "see $SVS_LOG_DIR/accesstrail-collect.err" "python3 -I $dest/svs-access collect --journal"
        rc=1
    fi
    if [[ -f $db ]]; then
        mode=$(stat -c %a "$db")
        if [[ $mode == 600 ]]; then pc_ok "database permissions 0600"; else pc_fail "database mode is $mode (expected 600)" "" "ls -l $db"; rc=1; fi
    else
        pc_fail "database not created" "" "ls -l $SVS_STATE/access"; rc=1
    fi
    local spool
    spool=$(cfg_get ACCESS_SPOOL_DIR /var/spool/stunnel-vpn-ssh/access)
    if [[ $(stat -c %a "$spool" 2>/dev/null) == 1730 ]]; then pc_ok "spool directory 1730 ($spool)"
    else pc_fail "spool directory permissions" "" "ls -ld $spool"; rc=1; fi
    if [[ $(stat -c %a "$SVS_STATE" 2>/dev/null) == 700 ]]; then pc_ok "state directory 0700"
    else pc_fail "state directory $SVS_STATE is not 0700" "" "ls -ld $SVS_STATE"; rc=1; fi
    if [[ $(svc_detect_init) == systemd ]]; then
        local t
        for t in svs-access-collect.timer svs-access-prune.timer; do
            if systemctl is-active --quiet "$t"; then pc_ok "$t active"
            else pc_fail "$t inactive" "" "systemctl status $t"; rc=1; fi
        done
    fi
    read -r city asn < <(accesstrail_geoip_paths)
    if [[ $city != - ]]; then
        if python3 -I "$dest/svs-access" --geoip-city "$city" geoip 1.1.1.1 >/dev/null 2>&1; then pc_ok "GeoIP database readable: $city"
        else pc_fail "GeoIP database unreadable or invalid" "corrupt download?" "bin/access.sh geoip 1.1.1.1"; rc=1; fi
        age=$(( ($(date +%s) - $(stat -c %Y "$city")) / 86400 ))
        (( age > 45 )) && pc_warn "GeoIP database is $age days old" "locations drift over time" "bin/access.sh geoip-update ..."
    else
        pc_warn "no GeoIP database: locations unavailable" "" "bin/access.sh geoip-update --provider dbip --accept-license"
    fi
    if command -v sshd >/dev/null 2>&1; then
        case "$(sshd -T 2>/dev/null | awk '$1=="loglevel"{print $2}')" in
            VERBOSE|DEBUG*) pc_ok "sshd LogLevel records certificate key IDs" ;;
            "") pc_warn "cannot read sshd effective configuration" "" "sshd -T | grep loglevel" ;;
            *) pc_warn "sshd LogLevel is not VERBOSE: SSH certificate key IDs/serials will not be traced" \
                   "openssh module not applied yet" "sshd -T | grep loglevel" ;;
        esac
    fi
    pc_end || rc=1
    return "$rc"
}

accesstrail_status() {
    local dest
    dest=$(cfg_get ACCESS_INSTALL_DIR)
    if [[ ! -x $dest/svs-access ]]; then echo "accesstrail: not installed"; return 0; fi
    if [[ $(svc_detect_init) == systemd ]]; then
        printf '  '; svc_status svs-access-collect.timer
    fi
    python3 -I "$dest/svs-access" --db "$SVS_STATE/access/access.db" stats --since 24h 2>/dev/null | head -n 1 | sed 's/^/  last 24h: /'
}

accesstrail_uninstall() {
    require_root
    local dest f
    dest=$(cfg_get ACCESS_INSTALL_DIR)
    if [[ $(svc_detect_init) == systemd && $SVS_DRY_RUN != 1 ]]; then
        systemctl disable --now svs-access-collect.timer svs-access-prune.timer 2>/dev/null || true
    fi
    for f in /etc/systemd/system/svs-access-collect.service /etc/systemd/system/svs-access-collect.timer \
             /etc/systemd/system/svs-access-prune.service /etc/systemd/system/svs-access-prune.timer \
             /etc/cron.d/svs-access /etc/logrotate.d/svs-access "$SVS_ETC/accesstrail-rules.json"; do
        cfg_remove_file "$f"
    done
    while IFS= read -r -d '' f; do cfg_remove_file "$f"; done < <(find "$dest" -type f -print0 2>/dev/null)
    [[ $(svc_detect_init) == systemd && $SVS_DRY_RUN != 1 ]] && systemctl daemon-reload
    log_warn "access database kept (personal data, evidence): remove explicitly if required" "db=$SVS_STATE/access/access.db"
}
