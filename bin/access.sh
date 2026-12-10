#!/usr/bin/env bash
# bin/access.sh — access traceability: who connected, when, from where, with which client.
#
# Usage:
#   access.sh search  [--user U] [--ip IP|CIDR] [--country CC] [--city C] [--asn N|ORG]
#                     [--client TEXT] [--service ssh|openvpn|wireguard|stunnel]
#                     [--status active|closed|failed] [--since 7d] [--until DATE]
#                     [--format table|json|jsonl|csv]
#   access.sh active                    sessions currently open
#   access.sh show ID                   one session and the sessions that carried it
#   access.sh stats [filters]           top identities, countries, OS, failing origins
#   access.sh alerts [--since 7d]       detections (brute force, new country, impossible travel, ...)
#   access.sh map --out FILE.html       self-contained map/dashboard (mode 0600)
#   access.sh serve [--port 8765]       live map on 127.0.0.1 with a one-time token (use ssh -L)
#   access.sh watch                     terminal view of active sessions
#   access.sh collect                   run the collector now (normally a timer)
#   access.sh geoip IP...               GeoIP lookup
#   access.sh geoip-update --provider dbip --accept-license   download DB-IP Lite (CC BY 4.0)
#   access.sh geoip-update --provider maxmind                 use geoipupdate (MaxMind account)
#   access.sh prune --days N            delete data older than N days
#   -h, --help
SVS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=src/core/bootstrap.sh
source "$SVS_ROOT/src/core/bootstrap.sh"
log_context accesstrail
# shellcheck source=modules/accesstrail/module.sh
source "$SVS_ROOT/modules/accesstrail/module.sh"

usage() { sed -n '2,27p' "$0" | sed 's/^# \{0,1\}//'; }

engine() {
    local installed
    installed="$(cfg_get ACCESS_INSTALL_DIR)/svs-access"
    if [[ -x $installed ]]; then echo "$installed"; else echo "$SVS_ROOT/modules/accesstrail/svs-access"; fi
}

geoip_update() {
    local provider="" accept=0 dir="$SVS_STATE/geoip" month kind url tmp out
    while (($#)); do
        case "$1" in
            --provider) provider="${2:-}"; shift ;;
            --accept-license) accept=1 ;;
            *) log_error "unknown argument" "arg=$1"; exit "$SVS_E_USAGE" ;;
        esac
        shift
    done
    case "$provider" in
        dbip)
            if ((accept == 0)); then
                cat >&2 <<'TXT'
DB-IP Lite databases are licensed under Creative Commons Attribution 4.0.
Displaying their data requires the attribution "IP Geolocation by DB-IP" (the map adds it).
Re-run with --accept-license to download from download.db-ip.com.
TXT
                exit "$SVS_E_USAGE"
            fi
            [[ $SVS_DRY_RUN == 1 ]] && { log_info "dry-run: would download DB-IP Lite city and ASN databases"; return 0; }
            (umask 077; mkdir -p "$dir")
            month=$(date -u +%Y-%m)
            for kind in city asn; do
                url="https://download.db-ip.com/free/dbip-${kind}-lite-${month}.mmdb.gz"
                tmp=$(tmp_make) out=$(tmp_make)
                log_info "downloading GeoIP database" "url=$url"
                if ! curl -fsSL --proto '=https' --tlsv1.2 --max-time 600 -o "$tmp" "$url"; then
                    month=$(date -u -d "$(date -u +%Y-%m-01) -1 month" +%Y-%m)   # new month not published yet
                    url="https://download.db-ip.com/free/dbip-${kind}-lite-${month}.mmdb.gz"
                    curl -fsSL --proto '=https' --tlsv1.2 --max-time 600 -o "$tmp" "$url" \
                        || { log_error "download failed" "url=$url"; return 1; }
                fi
                gzip -dc "$tmp" > "$out" || { log_error "not a gzip file" "url=$url"; return 1; }
                if ! python3 -I "$(engine)" --geoip-city "$out" geoip 1.1.1.1 >/dev/null; then
                    log_error "downloaded file is not a valid MaxMind DB" "url=$url"; return 1
                fi
                chmod 0644 "$out"
                mv -f "$out" "$dir/dbip-${kind}-lite.mmdb"
                log_info "GeoIP database installed" "file=$dir/dbip-${kind}-lite.mmdb"
            done ;;
        maxmind)
            command -v geoipupdate >/dev/null 2>&1 || {
                log_error "geoipupdate not installed: create a free MaxMind account, set AccountID/LicenseKey in /etc/GeoIP.conf, install geoipupdate"
                exit "$SVS_E_UNSUPPORTED"; }
            [[ $SVS_DRY_RUN == 1 ]] && { log_info "dry-run: would run geoipupdate"; return 0; }
            geoipupdate -v ;;
        *) log_error "choose --provider dbip or --provider maxmind"; exit "$SVS_E_USAGE" ;;
    esac
}

(($#)) || { usage; exit "$SVS_E_USAGE"; }
case "$1" in
    -h|--help) usage; exit 0 ;;
    geoip-update) shift; geoip_update "$@"; exit $? ;;
esac

read -r city asn < <(accesstrail_geoip_paths)
[[ $city != - ]] && export SVS_GEOIP_CITY="$city"
[[ $asn != - ]] && export SVS_GEOIP_ASN="$asn"
export SVS_ACCESS_RULES_FILE="$SVS_ETC/accesstrail-rules.json"
ll=$(cfg_get ACCESS_SERVER_LATLON ""); [[ -n $ll ]] && export SVS_ACCESS_SERVER_LATLON="$ll"
SVS_ACCESS_TILES="$(cfg_get ACCESS_TILES "none")"
export SVS_ACCESS_TILES

if [[ $1 == collect && $# -eq 1 ]]; then
    mapfile -t src_args < <(_at_sources_args)
    set -- collect "${src_args[@]}"
fi
exec python3 -I "$(engine)" "$@"
