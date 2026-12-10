# Access traceability, search, monitoring and GeoIP map

Status: **Implemented, unit tested (pytest: 28 tests), integration tested in a
Debian 13 container (install, hook as the OpenVPN account, collection, uninstall)**.
Not yet production validated on a live OpenVPN/stunnel server.

The `accesstrail` module answers, for every access to the infrastructure:

| Question | Field(s) | Source | Trust level |
|---|---|---|---|
| **Who** | `identity` | SSH user, X.509 CN (stunnel/OpenVPN), WireGuard peer name | Authenticated |
| Which credential | `cert_serial`, `key_id`, `key_fp`, `auth_method` | sshd VERBOSE log, OpenVPN `tls_serial_0`, stunnel | Authenticated |
| **From when to when** | `start_ts`, `end_ts`, `last_seen`, duration | log timestamps, OpenVPN `time_unix`/`time_duration`, WireGuard handshakes | Server clock |
| **From where (IP)** | `origin_ip`, `origin_port` (public), `src_ip` (seen by the service), `vpn_ip` | logs, hooks, correlation | Network-level fact (may be NAT/CGNAT/proxy) |
| **Where (location)** | `country`, `region`, `city`, `lat`/`lon`, `accuracy_km`, `asn`, `as_org` | GeoIP database | **Approximate** |
| **Client hostname** | `client_hostname` | OpenVPN `UV_HOSTNAME`, SSH certificate key ID `user@host` | **Declared by the client** |
| **Client OS / software** | `client_os`, `client_version`, `client_hwaddr` | OpenVPN peer info `IV_PLAT`, `IV_PLAT_VER`, `IV_VER`, `IV_GUI_VER`, `IV_HWADDR` | **Declared by the client** |
| Carried by | `via_id` | correlation | Derived |
| Volume | `bytes_in`, `bytes_out` | OpenVPN, stunnel, WireGuard counters | Server counters |

`client_info_source` records where hostname/OS came from
(`openvpn-peer-info`, `ssh-certificate-key-id`, `vpn-correlation`).

## 1. Architecture

```mermaid
flowchart LR
  subgraph Sources
    J[journald / syslog files<br/>sshd VERBOSE, stunnel]
    H[OpenVPN client-connect /<br/>client-disconnect hook]
    W[wg show all dump]
  end
  H -- sanitized JSON --> SP[(spool<br/>/var/spool/stunnel-vpn-ssh/access<br/>root:openvpn 1730)]
  J --> C[svs-access collect<br/>timer: every minute]
  SP --> C
  W --> C
  C --> P[parse] --> S[(access.db<br/>SQLite 0600)]
  S --> K[correlate<br/>stunnel → OpenVPN → SSH] --> G[GeoIP enrich<br/>.mmdb] --> A[alert rules]
  A --> L[syslog auth.warning<br/>alerts.jsonl → SIEM]
  S --> Q[bin/access.sh<br/>search · active · show · stats · alerts]
  S --> M[map --out file.html<br/>serve (live, loopback + token)]
```

### 1.1 Correlation

```text
Client 81.10.1.2:50000 ──TLS──▶ stunnel :443 ──TCP 127.0.0.1:40001──▶ OpenVPN :1194 (tcp-server)
  stunnel log: accepted connection from 81.10.1.2:50000
  stunnel log: connected remote server from 127.0.0.1:40001   ◀── same port ──▶ OpenVPN trusted_port=40001
                                                                                   ifconfig_pool_remote_ip=10.99.0.6
  sshd log: Accepted publickey for alice from 10.99.0.6 ...    ◀── same VPN address, overlapping time
```

Result: the SSH session of `alice` is attributed to the public address
81.10.1.2 (Paris), the Windows 10 laptop `LAPTOP-01`, carried by OpenVPN
session #54, itself carried by stunnel session #26 (`access.sh show <id>`
prints the chain).

Without stunnel, OpenVPN's `trusted_ip` is used directly. WireGuard uses the
peer endpoint. When correlation is impossible (logs missing), the address seen
by the service is kept after 5 minutes.

### 1.2 Collection

| Source | How | Notes |
|---|---|---|
| sshd | journald (`_COMM` checked: forged `logger -t sshd` lines are ignored) or syslog files (`/var/log/auth.log`, `/var/log/secure`) | `LogLevel VERBOSE` required for certificate key IDs and serials (set by the `openssh` module). Handles OpenSSH ≥ 9.8 `sshd-session`. |
| stunnel | journald or file | default `debug = 5` logs accepted connections, peer certificate, upstream port and byte counts. |
| OpenVPN | `client-connect` / `client-disconnect` hook ([fragment](../../templates/openvpn/accesstrail.fragment.tpl)) | The hook runs as the unprivileged OpenVPN account, sanitizes every value and drops a file in a spool it can write but not read (1730). It never blocks a connection unless `ACCESS_HOOK_FAIL_CLOSED=yes`. |
| WireGuard | `wg show all dump` every minute | Session = continuous handshakes (≤ 180 s) from one endpoint; roaming opens a new session. The preshared-key column is discarded before processing. |

Syslog file collection is incremental (inode + offset) and survives rotation
(`file.1` is finished first). Re-ingesting the same records is idempotent.

### 1.3 Client identification — what is and is not possible

| Service | Hostname | OS | How |
|---|---|---|---|
| OpenVPN | yes, `UV_HOSTNAME` | yes, `IV_PLAT` + `IV_PLAT_VER` | client profile contains `push-peer-info` and `setenv UV_HOSTNAME <host>` ([fragment](../../templates/openvpn/client-peer-info.fragment.tpl)) |
| SSH with framework certificates | yes, key ID `user@host` | via VPN correlation only | SSH does not transmit the client OS; the version banner is logged only at `DEBUG` level and is not used |
| SSH direct (break-glass) | no (reverse DNS not performed by default: privacy, latency) | no | |
| WireGuard | no | no | the protocol carries no peer metadata — the peer name comes from the framework's key registry |
| stunnel | certificate CN | no | |

All client-declared values are attacker-controlled: they are restricted to
`[A-Za-z0-9 ._:@/+=,()[]-]`, truncated (≤ 128 chars), inserted in the map with
`textContent` only, and CSV exports neutralize spreadsheet formulas.

## 2. GeoIP

No GeoIP data is shipped and nothing is downloaded implicitly.

| Provider | Licence | Install |
|---|---|---|
| DB-IP Lite (city + ASN) | CC BY 4.0 — attribution "IP Geolocation by DB-IP" shown on the map | `bin/access.sh geoip-update --provider dbip --accept-license` (HTTPS, validated, atomic replace, monthly) |
| MaxMind GeoLite2 (City + ASN) | GeoLite2 EULA, free account + licence key | install `geoipupdate`, configure `/etc/GeoIP.conf`, `bin/access.sh geoip-update --provider maxmind` |

Lookup order: `GEOIP_CITY_DB` / `GEOIP_ASN_DB`, then
`$SVS_STATE/geoip/dbip-*-lite.mmdb`, `GeoLite2-*.mmdb`, `/var/lib/GeoIP`,
`/usr/share/GeoIP`. Private, loopback, CGNAT (100.64.0.0/10), link-local and
documentation addresses are labelled, never looked up.

Accuracy: country is usually right; city is often wrong for mobile networks,
CGNAT, corporate proxies and VPN/cloud egress. `accuracy_km` is shown when the
database provides it. A location is an investigative hint, not evidence.

## 3. Operator commands

```bash
# Who is connected now?
./bin/access.sh active
./bin/access.sh watch                         # refreshing terminal view

# Investigations
./bin/access.sh search --user alice --since 30d
./bin/access.sh search --ip 81.10.0.0/16 --since 2026-12-01 --until 2026-12-07
./bin/access.sh search --country CN --status failed --since 24h
./bin/access.sh search --client "win 10" --service openvpn
./bin/access.sh search --asn "Example Telecom" --format csv > report.csv
./bin/access.sh show 1234                     # session + the sessions that carried it
./bin/access.sh stats --since 7d              # top identities, countries, OS, failing origins
./bin/access.sh alerts --since 7d

# Map
./bin/access.sh map --since 30d --out /root/access-map.html         # self-contained, 0600
./bin/access.sh map --tiles none --out /root/access-map-offline.html # no third party contacted
./bin/access.sh serve --since 7d              # live map, http://127.0.0.1:8765/?t=<token>
ssh -L 8765:127.0.0.1:8765 admin@<vpn-address-of-server>            # from the admin workstation

# GeoIP
./bin/access.sh geoip-update --provider dbip --accept-license
./bin/access.sh geoip 81.10.1.2
```

Time filters accept `30m`, `24h`, `7d`, `2w`, ISO dates (`2026-12-01`, end of
day for `--until`) and ISO date-times.

### 3.1 Map / dashboard

- Markers grouped by location, size by number of sessions, color: green =
  active, blue = closed, red = only failures; optional server marker and lines
  (`ACCESS_SERVER_LATLON`).
- Popups list identity, service, origin, client host/OS and the time range.
- KPIs: active sessions, sessions, identities, countries, failed attempts,
  alerts. Alert table. Session table with free-text filter (identity, IP,
  country, city, hostname, OS, AS), service/status filters and sortable columns.
- Basemap: OpenStreetMap tiles through Leaflet 1.9.4 pinned with Subresource
  Integrity. With `--tiles none` (or no network) the page uses an offline
  equirectangular plot. `--leaflet-dir` uses a local copy of Leaflet instead of
  the CDN. Respect the tile provider's usage policy, or configure your own tile
  server with `ACCESS_TILES`.
- Security: Content-Security-Policy, `no-referrer` (the live token never leaks
  to the tile server), data embedded as escaped JSON, no `innerHTML`, file mode
  0600. The live server binds to loopback only (refuses other addresses unless
  `--allow-remote-bind`), requires a random token compared in constant time,
  sends `no-store`, `nosniff` and `X-Frame-Options: DENY`.

## 4. Monitoring and alerts

| Rule | Default | Severity |
|---|---|---|
| `bruteforce` | ≥ 10 failures from one origin in 600 s (one alert per origin per window) | high |
| `revoked-credential` | a revoked certificate presented to stunnel/OpenVPN | high |
| `impossible-travel` | two successful accesses of one identity from places > 500 km apart, implying > 900 km/h | high |
| `new-country` | successful access from a country not seen for this identity in 90 days (needs history) | medium |
| `off-hours` | successful access outside `ALERT_HOURS` (e.g. `07-20`), disabled by default | low |

Thresholds live in `config/accesstrail.conf` (rendered to
`/etc/stunnel-vpn-ssh/accesstrail-rules.json`). Alerts are deduplicated,
written to `$SVS_STATE/access/alerts.jsonl` (0600, logrotate) and to syslog
(`auth.warning`, tag `svs-access`).

**SIEM integration:** ingest `alerts.jsonl` (Wazuh `localfile` with
`log_format json`, Filebeat/Elastic Agent, Fluent Bit) or forward the syslog
`auth` facility. For full session export: `access.sh search --format jsonl
--since 15m` from a scheduled job.

## 5. Installation

```bash
sudo ./bin/configure.sh --module accesstrail --plan   # show what will change
sudo ./bin/configure.sh --module accesstrail          # plan, confirmation, install, post-checks
sudo ./bin/configure.sh --module accesstrail --uninstall
```

The module installs the engine in `/usr/local/lib/stunnel-vpn-ssh/accesstrail`,
the collector and retention timers (systemd) or `/etc/cron.d/svs-access`
(OpenRC/SysVinit/runit), the spool, the rules file and a logrotate policy, then
runs the post-checks: collector run, database 0600, state directory 0700, spool
1730, timers active, GeoIP database valid and less than 45 days old, sshd
`LogLevel VERBOSE`. Every file is journaled (rollback with the operation id).
`uninstall` removes engine and schedules and **keeps the database** (evidence);
delete it explicitly if your retention policy requires it.

The systemd collector runs with `ProtectSystem=strict`, write access limited
to the state and spool directories, `NoNewPrivileges`, `PrivateTmp`,
`MemoryDenyWriteExecute`, and a capability set limited to
`CAP_NET_ADMIN` (needed by `wg show`) and log-reading capabilities.

## 6. Privacy and compliance

Access records are **personal data** (identity, IP address, approximate
location, device). Before enabling:

- document the purpose (security of administrative access) and the legal
  basis (typically legitimate interest / legal obligation) in your records of
  processing; inform the administrators and VPN users;
- keep the retention short (`ACCESS_RETENTION_DAYS`, default 180, enforced
  daily) and consistent with your policy and local law;
- restrict access: database, alerts, maps and backups are root-only; share
  exported maps only through protected channels;
- reverse DNS is not performed (it would leak queries to third-party
  resolvers); third-party map tiles can be disabled (`--tiles none` or own
  tile server).

## 7. Limits

- Geolocation is approximate and can be defeated by any proxy or VPN.
- Client hostname/OS are self-declared; a malicious client can lie.
- WireGuard sessions are inferred from handshakes (± 2–3 minutes); WireGuard
  provides no client metadata.
- File-based collection cannot verify which process wrote a syslog line
  (journald can: `_COMM` is checked).
- Correlation requires that stunnel and OpenVPN run on the same host and both
  log; it is best-effort when clocks or logs are missing (fallback after 5 min).
