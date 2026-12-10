"""svs-access — access traceability: collection, search, monitoring, GeoIP map.

Run `svs-access --help` (or `bin/access.sh --help`) for the command list.
Environment defaults (set by bin/access.sh from config/accesstrail.conf):
  SVS_ACCESS_DB, SVS_ACCESS_SPOOL, SVS_GEOIP_CITY, SVS_GEOIP_ASN, SVS_ACCESS_ALERT_LOG,
  SVS_ACCESS_RULES (JSON) or SVS_ACCESS_RULES_FILE, SVS_ACCESS_SERVER_LATLON ("lat,lon"), SVS_ACCESS_TILES
"""
import argparse
import csv
import datetime as dt
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import mapgen, parsers, store
from .geo import Geo, address_scope

STATE = os.environ.get("SVS_STATE", "/var/lib/stunnel-vpn-ssh")
DEF_DB = os.environ.get("SVS_ACCESS_DB", os.path.join(STATE, "access", "access.db"))
DEF_SPOOL = os.environ.get("SVS_ACCESS_SPOOL", "/var/spool/stunnel-vpn-ssh/access")
DEF_ALERT_LOG = os.environ.get("SVS_ACCESS_ALERT_LOG", os.path.join(STATE, "access", "alerts.jsonl"))
JOURNAL_COMMS = {"sshd", "sshd-session", "sshd-auth", "stunnel", "stunnel4"}
JOURNAL_IDENTS = ["sshd", "sshd-session", "sshd-auth", "stunnel", "stunnel4"]


def die(msg, code=2):
    print("svs-access: " + msg, file=sys.stderr)
    sys.exit(code)


def parse_time(s, end=False):
    """'24h', '7d', '30m', '90s', ISO date/datetime (local time unless offset) -> epoch."""
    if s is None:
        return None
    m = re.fullmatch(r"(\d+)([smhdw])", s)
    if m:
        mult = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[m.group(2)]
        return int(time.time()) - int(m.group(1)) * mult
    if s == "now":
        return int(time.time())
    try:
        d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        die("invalid time %r (use 24h, 7d, 2026-12-01 or 2026-12-01T10:00)" % s)
    if end and len(s) == 10:
        d += dt.timedelta(days=1)
    return int(d.timestamp())


def open_geo(args):
    city = args.geoip_city or os.environ.get("SVS_GEOIP_CITY")
    asn = args.geoip_asn or os.environ.get("SVS_GEOIP_ASN")
    city = city if city and os.path.exists(city) else None
    asn = asn if asn and os.path.exists(asn) else None
    if not city:
        return None
    return Geo(city, asn)


def rules_from_env():
    raw = os.environ.get("SVS_ACCESS_RULES")
    path = os.environ.get("SVS_ACCESS_RULES_FILE")
    if not raw and path and os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            raw = fh.read()
    if not raw:
        return {}
    try:
        r = json.loads(raw)
    except ValueError:
        die("SVS_ACCESS_RULES is not valid JSON")
    return {k: v for k, v in r.items() if k in store.DEFAULT_RULES}


# --------------------------------------------------------------------------- collection

def _collect_journal(db, since):
    cursor = store.state_get(db, "journal")
    cmd = ["journalctl", "-o", "json", "--no-pager", "-q"]
    for ident in JOURNAL_IDENTS:
        cmd += ["-t", ident]
    if cursor:
        cmd += ["--after-cursor", cursor]
    else:
        cmd += ["--since", since]
    try:
        proc = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.TimeoutExpired) as exc:
        print("journal: %s" % exc, file=sys.stderr)
        return 0
    n = last = 0
    for line in proc.stdout.splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        last = rec.get("__CURSOR") or last
        # SYSLOG_IDENTIFIER can be forged with logger(1); _COMM is set by journald itself.
        if rec.get("_COMM") not in JOURNAL_COMMS:
            continue
        t = parsers.from_journal(rec)
        if t and _apply_parsed(db, *t):
            n += 1
    if last:
        store.state_set(db, "journal", last)
    return n


def _apply_parsed(db, ts, host, ident, pid, msg):
    ev = parsers.parse_message(ts, host, ident, pid, msg)
    if ev:
        store.apply_event(db, ev)
        return True
    return False


def _collect_lines(db, lines):
    n = 0
    for line in lines:
        t = parsers.parse_syslog_line(line)
        if t and _apply_parsed(db, *t):
            n += 1
    return n


def _collect_file(db, path):
    """Incremental read of a syslog file; handles rotation (inode change or truncation)."""
    try:
        st = os.stat(path)
    except OSError as exc:
        print("file %s: %s" % (path, exc), file=sys.stderr)
        return 0
    key = "file:" + path
    saved = store.state_get(db, key, "")
    ino, off = 0, 0
    if saved:
        a, _, b = saved.partition(":")
        ino, off = int(a), int(b)
    n = 0
    if ino and ino != st.st_ino:
        rotated = path + ".1"  # finish the rotated file first
        try:
            rst = os.stat(rotated)
            if rst.st_ino == ino and rst.st_size > off:
                with open(rotated, "r", encoding="utf-8", errors="replace") as fh:
                    fh.seek(off)
                    n += _collect_lines(db, fh)
        except OSError:
            pass
        off = 0
    if st.st_size < off:
        off = 0
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        fh.seek(off)
        n += _collect_lines(db, fh)
        off = fh.tell()
    store.state_set(db, key, "%d:%d" % (st.st_ino, off))
    return n


_SPOOL_NAME = re.compile(r"^ovpn-[0-9]+-[A-Za-z0-9_-]{8,}\.json$")


def _valid_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except (ValueError, TypeError):
        return False


def _collect_spool(db, spool):
    if not os.path.isdir(spool):
        return 0
    n = 0
    for name in sorted(os.listdir(spool)):
        p = os.path.join(spool, name)
        if not _SPOOL_NAME.match(name) or os.path.islink(p):
            continue
        try:
            if os.path.getsize(p) > 16384:
                raise ValueError("oversized")
            with open(p, encoding="utf-8") as fh:
                ev = json.load(fh)
            if not isinstance(ev, dict) or ev.get("service") != "openvpn" or ev.get("kind") not in ("connect", "disconnect"):
                raise ValueError("unexpected record")
            if not _valid_ip(ev.get("src_ip")) or not isinstance(ev.get("src_port"), int):
                raise ValueError("bad address")
            if not isinstance(ev.get("ts"), int) or not ev.get("identity"):
                raise ValueError("bad fields")
            for k in list(ev):  # re-sanitize: the hook ran with lower privileges
                if isinstance(ev[k], str):
                    ev[k] = parsers.clean(ev[k], 128)
            store.apply_event(db, ev)
            n += 1
        except (OSError, ValueError, KeyError) as exc:
            print("spool %s rejected: %s" % (name, exc), file=sys.stderr)
        try:
            os.unlink(p)
        except OSError:
            pass
    return n


def _wg_names(peers_dir):
    names = {}
    if peers_dir and os.path.isdir(peers_dir):
        for f in os.listdir(peers_dir):
            if f.endswith(".pub"):
                try:
                    with open(os.path.join(peers_dir, f), encoding="ascii") as fh:
                        names[fh.read().strip()] = f[:-4]
                except OSError:
                    pass
    return names


def _collect_wg(db, peers_dir, dump_file=None):
    if dump_file:
        with open(dump_file, encoding="utf-8") as fh:
            dump = fh.read()
    else:
        try:
            dump = subprocess.run(["wg", "show", "all", "dump"], check=True, capture_output=True, text=True, timeout=30).stdout
        except (OSError, subprocess.SubprocessError) as exc:
            print("wireguard: %s" % exc, file=sys.stderr)
            return 0
    store.apply_wireguard_dump(db, dump, _wg_names(peers_dir), socket.gethostname())
    return 1


def _emit_alerts(alerts, log_path):
    if not alerts:
        return
    os.makedirs(os.path.dirname(os.path.abspath(log_path)), mode=0o700, exist_ok=True)
    fd = os.open(log_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as fh:
        for a in alerts:
            fh.write(store.to_json(dict(a, time=dt.datetime.fromtimestamp(a["ts"], dt.timezone.utc).isoformat())) + "\n")
    for a in alerts:
        line = "svs-access alert rule=%s severity=%s identity=%s origin=%s msg=%s" % (
            a["rule"], a["severity"], a["identity"], a["origin_ip"], a["message"])
        try:  # syslog for SIEM forwarding (auth facility, warning)
            subprocess.run(["logger", "-p", "auth.warning", "-t", "svs-access", "--", line], check=False, timeout=5)
        except (OSError, subprocess.SubprocessError):
            pass
        print("ALERT " + line, file=sys.stderr)


def cmd_collect(args):
    db = store.connect(args.db)
    counts = {}
    with db:
        if args.journal:
            counts["journal"] = _collect_journal(db, args.since)
        for f in args.file or []:
            counts["file:" + f] = _collect_file(db, f)
        if args.stdin:
            counts["stdin"] = _collect_lines(db, sys.stdin)
        if args.spool:
            counts["spool"] = _collect_spool(db, args.spool)
        if args.wg or args.wg_dump:
            counts["wireguard"] = _collect_wg(db, args.wg_peers, args.wg_dump)
        counts["correlated"] = store.correlate(db)
        counts["geolocated"] = store.enrich(db, open_geo(args))
        alerts = store.evaluate_alerts(db, rules_from_env())
    _emit_alerts(alerts, args.alert_log)
    counts["alerts"] = len(alerts)
    if not args.quiet:
        print(" ".join("%s=%s" % kv for kv in counts.items()))


# --------------------------------------------------------------------------- OpenVPN hook

HOOK_FIELDS = ("common_name", "trusted_ip", "trusted_ip6", "trusted_port", "ifconfig_pool_remote_ip",
               "ifconfig_pool_remote_ip6", "time_unix", "time_duration", "bytes_received", "bytes_sent",
               "tls_serial_0", "IV_PLAT", "IV_PLAT_VER", "IV_VER", "IV_GUI_VER", "IV_HWADDR", "UV_HOSTNAME")


def cmd_hook(args):
    """Called by OpenVPN client-connect / client-disconnect (as the unprivileged OpenVPN user)."""
    env = {k: os.environ.get(k) for k in HOOK_FIELDS}
    stype = os.environ.get("script_type", "")
    kind = {"client-connect": "connect", "client-disconnect": "disconnect"}.get(stype)
    try:
        if kind is None:
            raise ValueError("unexpected script_type %r" % stype)
        ip = env["trusted_ip"] or env["trusted_ip6"]
        if not _valid_ip(ip):
            raise ValueError("missing trusted_ip")
        ev = {"service": "openvpn", "kind": kind, "host": socket.gethostname(),
              "identity": parsers.clean(env["common_name"], 64), "src_ip": ip,
              "src_port": int(env["trusted_port"] or 0), "ts": int(env["time_unix"] or time.time()),
              "vpn_ip": env["ifconfig_pool_remote_ip"] if _valid_ip(env["ifconfig_pool_remote_ip"]) else None,
              "vpn_ip6": env["ifconfig_pool_remote_ip6"] if _valid_ip(env["ifconfig_pool_remote_ip6"]) else None,
              "cert_serial": parsers.clean(env["tls_serial_0"], 64),
              "iv_plat": parsers.clean(env["IV_PLAT"], 32), "iv_plat_ver": parsers.clean(env["IV_PLAT_VER"], 64),
              "iv_ver": parsers.clean(env["IV_VER"], 32), "iv_gui_ver": parsers.clean(env["IV_GUI_VER"], 64),
              "iv_hwaddr": parsers.clean(env["IV_HWADDR"], 32), "uv_hostname": parsers.clean(env["UV_HOSTNAME"], 64)}
        if kind == "disconnect":
            ev["end_ts"] = ev["ts"] + int(env["time_duration"] or 0)
            ev["bytes_in"] = int(env["bytes_received"] or 0)
            ev["bytes_out"] = int(env["bytes_sent"] or 0)
        if not ev["identity"]:
            raise ValueError("missing common_name")
        name = "ovpn-%d-%s.json" % (time.time_ns(), secrets.token_hex(6))
        tmp = os.path.join(args.spool, "." + name)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(ev, fh)
        os.rename(tmp, os.path.join(args.spool, name))
    except (OSError, ValueError) as exc:
        print("svs-access hook: cannot record OpenVPN %s event: %s" % (stype, exc), file=sys.stderr)
        sys.exit(1 if args.fail_closed else 0)


# --------------------------------------------------------------------------- queries

def _query(db, args, limit=None):
    where, params = [], []
    if getattr(args, "user", None):
        where.append("identity LIKE ?")
        params.append(args.user.replace("*", "%"))
    if getattr(args, "service", None):
        where.append("service=?")
        params.append(args.service)
    if getattr(args, "status", None):
        where.append("status=?")
        params.append({"active": "open"}.get(args.status, args.status))
    if getattr(args, "country", None):
        where.append("(country_code=? OR country LIKE ?)")
        params += [args.country.upper(), args.country]
    if getattr(args, "city", None):
        where.append("city LIKE ?")
        params.append(args.city)
    if getattr(args, "client", None):
        where.append("(client_hostname LIKE ? OR client_os LIKE ? OR client_version LIKE ?)")
        params += ["%" + args.client + "%"] * 3
    if getattr(args, "asn", None):
        where.append("(asn=? OR as_org LIKE ?)")
        params += [int(args.asn) if args.asn.isdigit() else -1, "%" + args.asn + "%"]
    since = parse_time(getattr(args, "since", None))
    until = parse_time(getattr(args, "until", None), end=True)
    if since:
        where.append("COALESCE(end_ts, ?) >= ?")
        params += [int(time.time()), since]
    if until:
        where.append("start_ts <= ?")
        params.append(until)
    sql = "SELECT * FROM sessions" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY start_ts DESC"
    rows = store.rows_to_dicts(db.execute(sql, params).fetchall())
    ipf = getattr(args, "ip", None)
    if ipf:
        try:
            net = ipaddress.ip_network(ipf, strict=False)
        except ValueError:
            die("invalid --ip %r" % ipf)

        def hit(r):
            for k in ("origin_ip", "src_ip", "vpn_ip"):
                try:
                    if r.get(k) and ipaddress.ip_address(r[k]) in net:
                        return True
                except ValueError:
                    pass
            return False
        rows = [r for r in rows if hit(r)]
    lim = limit if limit is not None else getattr(args, "limit", None)
    return rows[:lim] if lim else rows


def _fmt_ts(t):
    return dt.datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M:%S") if t else ""


def _fmt_dur(r):
    if r["status"] == "failed":
        return ""
    end = r["end_ts"] or (int(time.time()) if r["status"] == "open" else r["last_seen"])
    s = max(0, (end or r["start_ts"]) - r["start_ts"])
    return "%dh%02dm%02ds" % (s // 3600, s % 3600 // 60, s % 60)


def _place(r):
    if r.get("geo_scope") and r["geo_scope"] != "public":
        return r.get("country") or r["geo_scope"]
    return ", ".join(x for x in (r.get("city"), r.get("country_code")) if x) or "?"


COLUMNS = [("id", 6), ("status", 7), ("service", 9), ("identity", 16), ("from", 19), ("to", 19), ("duration", 10),
           ("origin", 22), ("location", 24), ("client_host", 16), ("client_os", 18)]


def _print_table(rows):
    print("  ".join(h.upper().ljust(w) for h, w in COLUMNS))
    for r in rows:
        vals = {"id": r["id"], "status": "active" if r["status"] == "open" else r["status"], "service": r["service"],
                "identity": r["identity"] or "", "from": _fmt_ts(r["start_ts"]),
                "to": "(active)" if r["status"] == "open" else _fmt_ts(r["end_ts"]), "duration": _fmt_dur(r),
                "origin": r["origin_ip"] or r["src_ip"] or "", "location": _place(r),
                "client_host": r["client_hostname"] or "", "client_os": r["client_os"] or ""}
        print("  ".join(str(vals[h])[:w].ljust(w) for h, w in COLUMNS).rstrip())


def _output(rows, fmt):
    if fmt == "json":
        print(json.dumps(rows, ensure_ascii=False, indent=1))
    elif fmt == "jsonl":
        for r in rows:
            print(store.to_json(r))
    elif fmt == "csv":
        if rows:
            w = csv.DictWriter(sys.stdout, fieldnames=list(rows[0].keys()))
            w.writeheader()
            for r in rows:  # neutralize spreadsheet formula injection from client-supplied values
                w.writerow({k: ("'" + v if isinstance(v, str) and v[:1] in "=+-@\t\r" else v) for k, v in r.items()})
    else:
        _print_table(rows)


def cmd_search(args):
    db = store.connect(args.db)
    _output(_query(db, args), args.format)


def cmd_active(args):
    args.status = "open"
    cmd_search(args)


def cmd_show(args):
    db = store.connect(args.db)
    r = db.execute("SELECT * FROM sessions WHERE id=?", (args.id,)).fetchone()
    if not r:
        die("no session %d" % args.id, 1)
    chain = []
    cur = dict(r)
    while cur:
        chain.append(cur)
        nxt = db.execute("SELECT * FROM sessions WHERE id=?", (cur["via_id"],)).fetchone() if cur["via_id"] else None
        cur = dict(nxt) if nxt and len(chain) < 5 else None
    for i, s in enumerate(chain):
        print(("carried by " if i else "") + "session #%d" % s["id"])
        for k, v in s.items():
            if v is not None and k not in ("dedup", "alert_checked", "geo_done"):
                if k in ("start_ts", "end_ts", "last_seen"):
                    v = "%s (%s UTC)" % (_fmt_ts(v), dt.datetime.fromtimestamp(v, dt.timezone.utc).strftime("%H:%M:%S"))
                print("  %-18s %s" % (k, v))
        print()


def cmd_stats(args):
    db = store.connect(args.db)
    rows = _query(db, args, limit=0)
    ok = [r for r in rows if r["status"] != "failed"]
    fail = [r for r in rows if r["status"] == "failed"]

    def top(items, key, n=10):
        c = {}
        for r in items:
            k = key(r)
            if k:
                c[k] = c.get(k, 0) + 1
        return sorted(c.items(), key=lambda kv: -kv[1])[:n]
    out = {
        "sessions": len(ok), "failures": len(fail), "active": sum(r["status"] == "open" for r in rows),
        "by_service": dict(top(ok, lambda r: r["service"], 10)),
        "top_identities": top(ok, lambda r: r["identity"]),
        "top_countries": top(ok, lambda r: r["country"]),
        "top_client_os": top(ok, lambda r: r["client_os"]),
        "top_failing_origins": top(fail, lambda r: "%s (%s)" % (r["origin_ip"], _place(r))),
        "top_failed_identities": top(fail, lambda r: r["identity"]),
    }
    if args.format == "json":
        print(json.dumps(out, ensure_ascii=False, indent=1))
        return
    print("sessions: %(sessions)d   active: %(active)d   failed attempts: %(failures)d" % out)
    for k in ("by_service", "top_identities", "top_countries", "top_client_os", "top_failing_origins", "top_failed_identities"):
        items = out[k].items() if isinstance(out[k], dict) else out[k]
        print("\n" + k.replace("_", " ") + ":")
        for name, n in items:
            print("  %6d  %s" % (n, name))


def cmd_alerts(args):
    db = store.connect(args.db)
    since = parse_time(args.since) or 0
    rows = store.rows_to_dicts(db.execute("SELECT * FROM alerts WHERE ts>=? ORDER BY ts DESC LIMIT ?",
                                          (since, args.limit)).fetchall())
    if args.format in ("json", "jsonl", "csv"):
        _output(rows, args.format)
        return
    for a in rows:
        print("%s  %-8s %-18s %s" % (_fmt_ts(a["ts"]), a["severity"].upper(), a["rule"], a["message"]))


def _server_latlon():
    v = os.environ.get("SVS_ACCESS_SERVER_LATLON", "")
    try:
        lat, lon = (float(x) for x in v.split(","))
        return {"lat": lat, "lon": lon, "name": socket.gethostname()}
    except ValueError:
        return None


def _map_payload(db, args):
    rows = _query(db, args, limit=args.limit)
    since = parse_time(args.since) or 0
    alerts = store.rows_to_dicts(db.execute("SELECT ts, rule, severity, identity, origin_ip, session_id, message "
                                            "FROM alerts WHERE ts>=? ORDER BY ts DESC LIMIT 500", (since,)).fetchall())
    return rows, alerts


def _geo_attribution(args):
    g = open_geo(args)
    return g.attribution() if g else "GeoIP database not configured: locations unavailable"


def cmd_map(args):
    db = store.connect(args.db)
    rows, alerts = _map_payload(db, args)
    html = mapgen.render(rows, alerts, title=args.title, tiles=args.tiles, server=_server_latlon(),
                         attribution=_geo_attribution(args), leaflet_dir=args.leaflet_dir,
                         generated=dt.datetime.now().astimezone().isoformat(timespec="seconds"))
    fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(html)
    print(args.out)


def cmd_serve(args):
    host = args.bind
    if address_scope(host) != "loopback" and not args.allow_remote_bind:
        die("refusing to bind %s: the dashboard exposes personal data; bind to loopback and use an SSH tunnel "
            "(ssh -L %d:127.0.0.1:%d ...) or pass --allow-remote-bind on a trusted management interface" %
            (host, args.port, args.port))
    token = args.token or secrets.token_urlsafe(24)
    attribution = _geo_attribution(args)

    class H(BaseHTTPRequestHandler):
        server_version = "svs-access"
        sys_version = ""

        def log_message(self, fmt, *a):  # no token in logs
            sys.stderr.write("dashboard %s %s\n" % (self.address_string(), self.command))

        def _send(self, code, ctype, body):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            u = urllib.parse.urlsplit(self.path)
            q = urllib.parse.parse_qs(u.query)
            if not hmac.compare_digest(q.get("t", [""])[0], token):
                return self._send(403, "text/plain", b"forbidden\n")
            db = store.connect(args.db)
            try:
                rows, alerts = _map_payload(db, args)
            finally:
                db.close()
            if u.path == "/api/sessions":
                body = json.dumps({"sessions": [{k: r.get(k) for k in mapgen.PUBLIC_FIELDS} for r in rows],
                                   "alerts": alerts}).encode()
                return self._send(200, "application/json", body)
            if u.path == "/":
                html = mapgen.render(rows, alerts, title=args.title, tiles=args.tiles, server=_server_latlon(),
                                     attribution=attribution, live_api="api/sessions?t=" + urllib.parse.quote(token),
                                     leaflet_dir=None)
                return self._send(200, "text/html; charset=utf-8", html.encode())
            return self._send(404, "text/plain", b"not found\n")

    httpd = ThreadingHTTPServer((host, args.port), H)
    print("dashboard: http://%s:%d/?t=%s  (Ctrl-C to stop)" % (host if ":" not in host else "[%s]" % host,
                                                                 httpd.server_address[1], token), flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


def cmd_watch(args):
    try:
        while True:
            db = store.connect(args.db)
            args.status = "open"
            rows = _query(db, args)
            db.close()
            sys.stdout.write("\x1b[H\x1b[2J")
            print("Active sessions — %s (refresh %ds, Ctrl-C to quit)\n" % (_fmt_ts(int(time.time())), args.interval))
            _print_table(rows)
            sys.stdout.flush()
            if args.once:
                return
            time.sleep(args.interval)
    except KeyboardInterrupt:
        pass


def cmd_prune(args):
    db = store.connect(args.db)
    with db:
        n, a = store.prune(db, args.days)
    db.execute("VACUUM")
    print("pruned sessions=%d alerts=%d older than %d days" % (n, a, args.days))


def cmd_geoip_lookup(args):
    g = open_geo(args)
    if not g:
        die("no GeoIP database: set SVS_GEOIP_CITY or --geoip-city (see docs/monitoring/access-traceability.md)", 1)
    for ip in args.ip:
        if not _valid_ip(ip):
            die("invalid address %r" % ip)
        print(json.dumps(dict(g.lookup(ip), ip=ip), ensure_ascii=False))


# --------------------------------------------------------------------------- argument parsing

def build_parser():
    p = argparse.ArgumentParser(prog="svs-access", description="Access traceability, search, monitoring and GeoIP map.")
    p.add_argument("--db", default=DEF_DB, help="SQLite database (default: %(default)s)")
    p.add_argument("--geoip-city", help="GeoLite2-City / DB-IP city .mmdb (env SVS_GEOIP_CITY)")
    p.add_argument("--geoip-asn", help="GeoLite2-ASN / DB-IP ASN .mmdb (env SVS_GEOIP_ASN)")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("collect", help="ingest new log records, correlate, geolocate, evaluate alerts")
    c.add_argument("--journal", action="store_true", help="read sshd/stunnel records from journald")
    c.add_argument("--since", default="-7d", help="first journal run only (journalctl --since syntax)")
    c.add_argument("--file", action="append", help="syslog file to follow incrementally (repeatable)")
    c.add_argument("--stdin", action="store_true", help="read syslog lines from stdin")
    c.add_argument("--spool", nargs="?", const=DEF_SPOOL, help="OpenVPN hook spool directory")
    c.add_argument("--wg", action="store_true", help="poll WireGuard (wg show all dump)")
    c.add_argument("--wg-peers", default=os.path.join(STATE, "wireguard", "peers"), help="directory of <name>.pub files")
    c.add_argument("--wg-dump", help=argparse.SUPPRESS)
    c.add_argument("--alert-log", default=DEF_ALERT_LOG)
    c.add_argument("--quiet", action="store_true")
    c.set_defaults(fn=cmd_collect)

    h = sub.add_parser("hook", help="OpenVPN client-connect/client-disconnect script")
    h.add_argument("--spool", default=DEF_SPOOL)
    h.add_argument("--fail-closed", action="store_true", help="refuse the VPN connection if it cannot be recorded")
    h.add_argument("ovpn_args", nargs="*", help=argparse.SUPPRESS)
    h.set_defaults(fn=cmd_hook)

    def filters(sp):
        sp.add_argument("--user", help="identity (wildcard *)")
        sp.add_argument("--ip", help="address or CIDR (origin, source or VPN address)")
        sp.add_argument("--country", help="ISO code (FR) or name")
        sp.add_argument("--city")
        sp.add_argument("--asn", help="AS number or organisation substring")
        sp.add_argument("--client", help="client hostname / OS / version substring")
        sp.add_argument("--service", choices=["ssh", "openvpn", "wireguard", "stunnel"])
        sp.add_argument("--status", choices=["active", "open", "closed", "failed"])
        sp.add_argument("--since", help="24h, 7d, 2026-12-01, 2026-12-01T08:00")
        sp.add_argument("--until")
        sp.add_argument("--limit", type=int, default=200)

    s = sub.add_parser("search", help="search sessions")
    filters(s)
    s.add_argument("--format", choices=["table", "json", "jsonl", "csv"], default="table")
    s.set_defaults(fn=cmd_search)

    a = sub.add_parser("active", help="list active sessions")
    filters(a)
    a.add_argument("--format", choices=["table", "json", "jsonl", "csv"], default="table")
    a.set_defaults(fn=cmd_active)

    sh = sub.add_parser("show", help="show one session and the sessions that carried it")
    sh.add_argument("id", type=int)
    sh.set_defaults(fn=cmd_show)

    st = sub.add_parser("stats", help="statistics")
    filters(st)
    st.add_argument("--format", choices=["table", "json"], default="table")
    st.set_defaults(fn=cmd_stats)

    al = sub.add_parser("alerts", help="list alerts")
    al.add_argument("--since", default="7d")
    al.add_argument("--limit", type=int, default=200)
    al.add_argument("--format", choices=["table", "json", "jsonl", "csv"], default="table")
    al.set_defaults(fn=cmd_alerts)

    def mapopts(sp):
        filters(sp)
        sp.set_defaults(limit=5000, since="30d")
        sp.add_argument("--title", default="Access map — %s" % socket.gethostname())
        sp.add_argument("--tiles", default=os.environ.get("SVS_ACCESS_TILES", mapgen.DEFAULT_TILES),
                        help="tile URL template, or 'none' for the offline map")
        sp.add_argument("--leaflet-dir", help="relative URL of a local Leaflet copy (no CDN)")

    m = sub.add_parser("map", help="write a self-contained HTML map/dashboard (mode 0600)")
    mapopts(m)
    m.add_argument("--out", required=True)
    m.set_defaults(fn=cmd_map)

    sv = sub.add_parser("serve", help="live dashboard on loopback with a random access token")
    mapopts(sv)
    sv.add_argument("--bind", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8765)
    sv.add_argument("--token", help=argparse.SUPPRESS)
    sv.add_argument("--allow-remote-bind", action="store_true")
    sv.set_defaults(fn=cmd_serve)

    w = sub.add_parser("watch", help="terminal view of active sessions")
    filters(w)
    w.add_argument("--interval", type=int, default=5)
    w.add_argument("--once", action="store_true")
    w.set_defaults(fn=cmd_watch)

    pr = sub.add_parser("prune", help="delete closed sessions and alerts older than N days")
    pr.add_argument("--days", type=int, required=True)
    pr.set_defaults(fn=cmd_prune)

    g = sub.add_parser("geoip", help="look up addresses in the configured GeoIP databases")
    g.add_argument("ip", nargs="+")
    g.set_defaults(fn=cmd_geoip_lookup)
    return p


def main(argv=None):
    os.umask(0o077)
    args = build_parser().parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
