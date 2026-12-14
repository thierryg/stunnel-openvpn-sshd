"""SQLite access store: sessions, alerts, collector state.

One row in `sessions` = one access (successful or failed) to one service:
  service        ssh | openvpn | wireguard | stunnel
  identity       SSH user / certificate CN / WireGuard peer name
  src_ip/port    address seen by the service itself
  origin_ip/port public address of the client after correlation
                 (stunnel -> OpenVPN on loopback; SSH over the VPN -> VPN session)
  via_id         id of the session this one was carried by (correlation)
  start/end      epoch seconds (UTC); end NULL while open
  client_*       hostname / OS / software as DECLARED by the client (untrusted, sanitized)
  geo_*          GeoIP of origin_ip (approximate)
The database file is created 0600; it contains personal data (retention: prune).
"""
import json
import os
import sqlite3
import time

from .geo import address_scope, haversine_km

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
  id INTEGER PRIMARY KEY,
  service TEXT NOT NULL, host TEXT NOT NULL DEFAULT '', status TEXT NOT NULL,
  identity TEXT, src_ip TEXT, src_port INTEGER, origin_ip TEXT, origin_port INTEGER,
  vpn_ip TEXT, vpn_ip6 TEXT, local_port INTEGER, tunnel TEXT, pid TEXT, conn_id INTEGER,
  start_ts INTEGER NOT NULL, end_ts INTEGER, last_seen INTEGER,
  bytes_in INTEGER, bytes_out INTEGER,
  auth_method TEXT, key_type TEXT, key_fp TEXT, key_id TEXT, cert_serial TEXT,
  client_hostname TEXT, client_os TEXT, client_version TEXT, client_hwaddr TEXT, client_info_source TEXT,
  reason TEXT, via_id INTEGER REFERENCES sessions(id),
  geo_done INTEGER NOT NULL DEFAULT 0, geo_scope TEXT, country_code TEXT, country TEXT, region TEXT,
  city TEXT, lat REAL, lon REAL, accuracy_km INTEGER, asn INTEGER, as_org TEXT,
  alert_checked INTEGER NOT NULL DEFAULT 0,
  dedup TEXT UNIQUE
);
CREATE INDEX IF NOT EXISTS i_sess_start ON sessions(start_ts);
CREATE INDEX IF NOT EXISTS i_sess_ident ON sessions(identity, start_ts);
CREATE INDEX IF NOT EXISTS i_sess_origin ON sessions(origin_ip);
CREATE INDEX IF NOT EXISTS i_sess_open ON sessions(service, status);
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, rule TEXT NOT NULL, severity TEXT NOT NULL,
  identity TEXT, origin_ip TEXT, session_id INTEGER, message TEXT NOT NULL, dedup TEXT UNIQUE
);
CREATE TABLE IF NOT EXISTS collector_state (source TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
"""
SCHEMA_VERSION = "1"

DEFAULT_RULES = {
    "bruteforce_count": 10,          # failures from one origin IP ...
    "bruteforce_window": 600,        # ... within this many seconds
    "travel_kmh": 900.0,             # faster than a commercial flight
    "travel_min_km": 500.0,          # ignore GeoIP noise below this distance
    "new_country_lookback": 90 * 86400,
    "hours": "",                     # "07-20": alert on successful access outside this local window
}


def connect(path):
    new = not os.path.exists(path)
    if new:
        d = os.path.dirname(os.path.abspath(path))
        os.makedirs(d, mode=0o700, exist_ok=True)
        fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
        os.close(fd)
    db = sqlite3.connect(path, timeout=30)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA foreign_keys=ON")
    db.executescript(SCHEMA)
    db.execute("INSERT OR IGNORE INTO meta(k, v) VALUES ('schema', ?)", (SCHEMA_VERSION,))
    db.commit()
    return db


def state_get(db, source, default=None):
    r = db.execute("SELECT value FROM collector_state WHERE source=?", (source,)).fetchone()
    return r["value"] if r else default


def state_set(db, source, value):
    db.execute("INSERT INTO collector_state(source, value) VALUES (?, ?) "
               "ON CONFLICT(source) DO UPDATE SET value=excluded.value", (source, value))


_COLS = None


def _insert(db, row):
    global _COLS
    if _COLS is None:
        _COLS = {r[1] for r in db.execute("PRAGMA table_info(sessions)")}
    row = {k: v for k, v in row.items() if k in _COLS}
    keys = ",".join(row)
    cur = db.execute("INSERT OR IGNORE INTO sessions(%s) VALUES (%s)" % (keys, ",".join("?" * len(row))),
                     tuple(row.values()))
    return cur.lastrowid if cur.rowcount else None


# --------------------------------------------------------------------------- events

def apply_event(db, ev):
    """Apply one normalized event (from parsers or hooks) to the session table."""
    svc, kind, ts = ev["service"], ev["kind"], ev["ts"]
    host = ev.get("host") or ""
    if svc == "ssh":
        if kind == "accept":
            _insert(db, dict(service="ssh", host=host, status="open", identity=ev["identity"],
                             src_ip=ev["src_ip"], src_port=ev["src_port"], pid=ev.get("pid"), start_ts=ts, last_seen=ts,
                             auth_method=ev.get("auth_method"), key_type=ev.get("key_type"), key_fp=ev.get("key_fp"),
                             key_id=ev.get("key_id"), cert_serial=ev.get("cert_serial"),
                             client_hostname=ev.get("client_hostname"),
                             client_info_source="ssh-certificate-key-id" if ev.get("client_hostname") else None,
                             dedup="ssh|%s|%s|%s|%s|%s" % (host, ev["src_ip"], ev["src_port"], ts, ev["identity"])))
        elif kind == "fail":
            _insert(db, dict(service="ssh", host=host, status="failed", identity=ev["identity"],
                             src_ip=ev["src_ip"], src_port=ev["src_port"], pid=ev.get("pid"), start_ts=ts, end_ts=ts,
                             auth_method=ev.get("auth_method"), reason=ev.get("reason"),
                             dedup="sshfail|%s|%s|%s|%s|%s|%s" % (host, ev["src_ip"], ev["src_port"], ts,
                                                                    ev["identity"], ev.get("auth_method"))))
        elif kind == "close":
            db.execute("UPDATE sessions SET status='closed', end_ts=?, last_seen=? WHERE id = ("
                       " SELECT id FROM sessions WHERE service='ssh' AND status='open' AND host=? AND src_ip=?"
                       " AND src_port=? AND start_ts<=? ORDER BY start_ts DESC LIMIT 1)",
                       (ts, ts, host, ev["src_ip"], ev["src_port"], ts))
        return
    if svc == "stunnel":
        if kind == "tls-accept":
            _insert(db, dict(service="stunnel", host=host, status="open", src_ip=ev["src_ip"], src_port=ev["src_port"],
                             tunnel=ev.get("tunnel"), pid=ev.get("pid"), conn_id=ev["conn_id"], start_ts=ts, last_seen=ts,
                             dedup="st|%s|%s|%s|%s" % (host, ev.get("pid"), ev["conn_id"], ts)))
            return
        sel = ("SELECT id FROM sessions WHERE service='stunnel' AND host=? AND conn_id=? AND "
               "COALESCE(pid,'')=COALESCE(?, '') AND start_ts<=? ORDER BY start_ts DESC LIMIT 1")
        args = (host, ev["conn_id"], ev.get("pid"), ts)
        if kind == "tls-identity":
            db.execute("UPDATE sessions SET identity=?, auth_method='x509' WHERE id=(%s)" % sel, (ev["identity"],) + args)
        elif kind == "tls-upstream":
            db.execute("UPDATE sessions SET local_port=? WHERE id=(%s)" % sel, (ev["local_port"],) + args)
        elif kind == "tls-close":
            db.execute("UPDATE sessions SET status=CASE WHEN status='failed' THEN 'failed' ELSE 'closed' END,"
                       " end_ts=?, last_seen=?, bytes_in=?, bytes_out=? WHERE id=(%s)" % sel,
                       (ts, ts, ev["bytes_in"], ev["bytes_out"]) + args)
        elif kind == "tls-fail":
            # stunnel logs several lines per refusal: keep the most specific reason
            # (e.g. "certificate revoked") over the generic ones that follow
            db.execute("UPDATE sessions SET status='failed', end_ts=?, identity=COALESCE(identity, ?),"
                       " reason=CASE WHEN reason IS NULL OR reason='certificate rejected' OR reason LIKE 'SSL_accept%%'"
                       " OR reason LIKE '%%verify failed%%' THEN ? ELSE reason END WHERE id=(%s)" % sel,
                       (ts, ev.get("identity"), ev["reason"]) + args)
        return
    if svc == "openvpn":
        if kind == "connect":
            client_os = " ".join(x for x in (ev.get("iv_plat"), ev.get("iv_plat_ver")) if x) or None
            client_ver = " ".join(x for x in (ev.get("iv_gui_ver"), ("openvpn " + ev["iv_ver"]) if ev.get("iv_ver") else None) if x) or None
            _insert(db, dict(service="openvpn", host=host, status="open", identity=ev["identity"],
                             src_ip=ev["src_ip"], src_port=ev["src_port"], vpn_ip=ev.get("vpn_ip"), vpn_ip6=ev.get("vpn_ip6"),
                             start_ts=ts, last_seen=ts, auth_method="x509", cert_serial=ev.get("cert_serial"),
                             client_hostname=ev.get("uv_hostname"), client_os=client_os, client_version=client_ver,
                             client_hwaddr=ev.get("iv_hwaddr"),
                             client_info_source="openvpn-peer-info" if (client_os or ev.get("uv_hostname")) else None,
                             dedup="ovpn|%s|%s|%s|%s|%s" % (host, ev["identity"], ev["src_ip"], ev["src_port"], ts)))
        elif kind == "disconnect":
            db.execute("UPDATE sessions SET status='closed', end_ts=?, last_seen=?, bytes_in=?, bytes_out=? WHERE id=("
                       " SELECT id FROM sessions WHERE service='openvpn' AND host=? AND identity=? AND src_ip=?"
                       " AND src_port=? AND status='open' ORDER BY start_ts DESC LIMIT 1)",
                       (ev["end_ts"], ev["end_ts"], ev.get("bytes_in"), ev.get("bytes_out"),
                        host, ev["identity"], ev["src_ip"], ev["src_port"]))
        elif kind == "reject":
            _insert(db, dict(service="openvpn", host=host, status="failed", identity=ev.get("identity"),
                             src_ip=ev["src_ip"], src_port=ev["src_port"], start_ts=ts, end_ts=ts, reason=ev.get("reason"),
                             dedup="ovpnfail|%s|%s|%s|%s" % (host, ev["src_ip"], ev["src_port"], ts)))
        return
    raise ValueError("unknown event %s/%s" % (svc, kind))


# --------------------------------------------------------------------------- WireGuard

WG_ACTIVE_WINDOW = 180  # seconds: WireGuard rekeys every 120 s; no handshake for 180 s = inactive


def apply_wireguard_dump(db, dump_text, names, host, now=None):
    """Update WireGuard sessions from `wg show all dump` output.

    names: {public_key: peer_name}. The preshared key column is discarded immediately.
    A session = continuous activity of one peer from one endpoint; roaming opens a new one.
    """
    now = int(now or time.time())
    seen = set()
    for line in dump_text.splitlines():
        f = line.split("\t")
        if len(f) != 9:  # interface lines have 5 fields; peers have 9
            continue
        iface, pub, _psk, endpoint, allowed, hs, rx, tx, _ka = f
        del _psk
        try:
            hs, rx, tx = int(hs), int(rx), int(tx)
        except ValueError:
            continue
        key = iface + "|" + pub
        seen.add(key)
        ident = names.get(pub) or "unknown-peer:" + pub[:8]
        ep_ip, ep_port = None, None
        if endpoint and endpoint != "(none)":
            h, _, p = endpoint.rpartition(":")
            ep_ip, ep_port = h.strip("[]"), int(p) if p.isdigit() else None
        vpn_ip = allowed.split(",")[0].split("/")[0] if allowed and allowed != "(none)" else None
        active = hs > 0 and now - hs <= WG_ACTIVE_WINDOW
        cur = db.execute("SELECT * FROM sessions WHERE service='wireguard' AND host=? AND tunnel=? AND key_fp=? "
                         "AND status='open' ORDER BY start_ts DESC LIMIT 1", (host, iface, pub)).fetchone()
        if cur and (not active or (ep_ip and cur["src_ip"] != ep_ip) or (ep_port and cur["src_port"] != ep_port)):
            db.execute("UPDATE sessions SET status='closed', end_ts=? WHERE id=?",
                       (cur["last_seen"] if not active else now, cur["id"]))
            cur = None
        if active and cur is None:
            _insert(db, dict(service="wireguard", host=host, status="open", identity=ident, src_ip=ep_ip, src_port=ep_port,
                             vpn_ip=vpn_ip, tunnel=iface, key_fp=pub, start_ts=hs, last_seen=hs, auth_method="wireguard-key",
                             bytes_in=0, bytes_out=0, reason="counters:%d:%d" % (rx, tx),
                             dedup="wg|%s|%s|%s|%s" % (host, iface, pub, hs)))
        elif active and cur is not None:
            base = cur["reason"] or "counters:0:0"
            try:
                _, brx, btx = base.split(":")
                brx, btx = int(brx), int(btx)
            except ValueError:
                brx, btx = rx, tx
            if rx < brx or tx < btx:  # counters reset (interface restarted)
                brx, btx = 0, 0
            db.execute("UPDATE sessions SET last_seen=?, bytes_in=?, bytes_out=? WHERE id=?",
                       (hs, rx - brx, tx - btx, cur["id"]))
    # peers removed from the interface
    for r in db.execute("SELECT id, tunnel, key_fp, last_seen FROM sessions WHERE service='wireguard' AND host=? "
                        "AND status='open'", (host,)).fetchall():
        if r["tunnel"] + "|" + r["key_fp"] not in seen:
            db.execute("UPDATE sessions SET status='closed', end_ts=? WHERE id=?", (r["last_seen"], r["id"]))


# --------------------------------------------------------------------------- correlation & enrichment

def correlate(db, vpn_networks=()):
    """Fill origin_ip/via_id.

    1. OpenVPN behind stunnel sees 127.0.0.1:<port>; the stunnel session whose upstream
       local port is <port> (started within 30 s) holds the real client address.
    2. SSH from a VPN address: the VPN session that had this vpn_ip at that time.
    3. Otherwise origin = src.
    """
    n = 0
    for s in db.execute("SELECT id, host, src_ip, src_port, start_ts FROM sessions WHERE service='openvpn' "
                        "AND origin_ip IS NULL").fetchall():
        if address_scope(s["src_ip"]) == "loopback":
            st = db.execute("SELECT id, src_ip, src_port, identity FROM sessions WHERE service='stunnel' AND host=? "
                            "AND local_port=? AND start_ts BETWEEN ? AND ? ORDER BY start_ts DESC LIMIT 1",
                            (s["host"], s["src_port"], s["start_ts"] - 30, s["start_ts"] + 5)).fetchone()
            if st:
                db.execute("UPDATE sessions SET origin_ip=?, origin_port=?, via_id=?, geo_done=0 WHERE id=?",
                           (st["src_ip"], st["src_port"], st["id"], s["id"]))
                n += 1
            elif time.time() - s["start_ts"] > 300:
                db.execute("UPDATE sessions SET origin_ip=src_ip, origin_port=src_port WHERE id=?", (s["id"],))
        else:
            db.execute("UPDATE sessions SET origin_ip=src_ip, origin_port=src_port WHERE id=?", (s["id"],))
    for s in db.execute("SELECT id, host, src_ip, start_ts, client_os, client_hostname FROM sessions "
                        "WHERE service='ssh' AND origin_ip IS NULL").fetchall():
        v = db.execute("SELECT id, origin_ip, origin_port, client_os, client_hostname, client_version FROM sessions "
                       "WHERE service IN ('openvpn','wireguard') AND host=? AND (vpn_ip=? OR vpn_ip6=?) AND start_ts<=? "
                       "AND (end_ts IS NULL OR end_ts>=?) ORDER BY start_ts DESC LIMIT 1",
                       (s["host"], s["src_ip"], s["src_ip"], s["start_ts"], s["start_ts"])).fetchone()
        if v and v["origin_ip"]:
            db.execute("UPDATE sessions SET origin_ip=?, origin_port=?, via_id=?,"
                       " client_os=COALESCE(client_os, ?), client_version=COALESCE(client_version, ?),"
                       " client_hostname=COALESCE(client_hostname, ?),"
                       " client_info_source=COALESCE(client_info_source, CASE WHEN ? IS NOT NULL THEN 'vpn-correlation' END),"
                       " geo_done=0 WHERE id=?",
                       (v["origin_ip"], v["origin_port"], v["id"], v["client_os"], v["client_version"],
                        v["client_hostname"], v["client_os"], s["id"]))
            n += 1
        elif v is None or time.time() - s["start_ts"] > 300:
            db.execute("UPDATE sessions SET origin_ip=src_ip, origin_port=src_port WHERE id=?", (s["id"],))
    db.execute("UPDATE sessions SET origin_ip=src_ip, origin_port=src_port WHERE origin_ip IS NULL "
               "AND service IN ('stunnel','wireguard') AND src_ip IS NOT NULL")
    db.execute("UPDATE sessions SET origin_ip=src_ip, origin_port=src_port WHERE origin_ip IS NULL AND status='failed'")
    return n


def enrich(db, geo):
    rows = db.execute("SELECT id, origin_ip FROM sessions WHERE geo_done=0 AND origin_ip IS NOT NULL").fetchall()
    for r in rows:
        g = geo.lookup(r["origin_ip"]) if geo else {"scope": address_scope(r["origin_ip"])}
        db.execute("UPDATE sessions SET geo_done=?, geo_scope=?, country_code=?, country=?, region=?, city=?, lat=?, lon=?,"
                   " accuracy_km=?, asn=?, as_org=? WHERE id=?",
                   (1 if (geo and geo.available) or g["scope"] != "public" else 0, g["scope"], g.get("country_code"),
                    g.get("country"), g.get("region"), g.get("city"), g.get("lat"), g.get("lon"), g.get("accuracy_km"),
                    g.get("asn"), g.get("as_org"), r["id"]))
    return len(rows)


# --------------------------------------------------------------------------- alerts

def _alert(db, ts, rule, severity, identity, ip, sid, msg, dedup):
    cur = db.execute("INSERT OR IGNORE INTO alerts(ts, rule, severity, identity, origin_ip, session_id, message, dedup) "
                     "VALUES (?,?,?,?,?,?,?,?)", (ts, rule, severity, identity, ip, sid, msg, dedup))
    if cur.rowcount:
        return dict(ts=ts, rule=rule, severity=severity, identity=identity, origin_ip=ip, session_id=sid, message=msg)
    return None


def _in_hours(ts, spec):
    a, b = (int(x) for x in spec.split("-"))
    h = time.localtime(ts).tm_hour
    return a <= h < b if a <= b else (h >= a or h < b)


def evaluate_alerts(db, rules=None, now=None):
    """Evaluate detection rules on sessions not yet checked; return new alerts."""
    r = dict(DEFAULT_RULES, **(rules or {}))
    out = []
    now = int(now or time.time())
    todo = db.execute("SELECT * FROM sessions WHERE alert_checked=0 AND origin_ip IS NOT NULL "
                      "AND (geo_done=1 OR geo_scope IS NOT NULL) ORDER BY start_ts").fetchall()
    for s in todo:
        ts = s["start_ts"]
        if s["status"] == "failed":
            win = r["bruteforce_window"]
            c = db.execute("SELECT COUNT(*) FROM sessions WHERE status='failed' AND origin_ip=? AND start_ts BETWEEN ? AND ?",
                           (s["origin_ip"], ts - win, ts)).fetchone()[0]
            recent = db.execute("SELECT 1 FROM alerts WHERE rule='bruteforce' AND origin_ip=? AND ts BETWEEN ? AND ?",
                                (s["origin_ip"], ts - win, ts)).fetchone()
            if c >= r["bruteforce_count"] and not recent:  # one alert per origin per window
                out.append(_alert(db, ts, "bruteforce", "high", s["identity"], s["origin_ip"], s["id"],
                                  "%d failed authentications from %s in %d s (last: %s/%s)" %
                                  (c, s["origin_ip"], win, s["service"], s["identity"]),
                                  "bf|%s|%d" % (s["origin_ip"], ts)))
            if s["reason"] and "revoked" in s["reason"].lower():
                out.append(_alert(db, ts, "revoked-credential", "high", s["identity"], s["origin_ip"], s["id"],
                                  "revoked credential presented to %s from %s" % (s["service"], s["origin_ip"]),
                                  "rev|%d" % s["id"]))
        elif s["identity"] and s["service"] != "stunnel":
            ident = s["identity"]
            if s["country_code"]:
                prev = db.execute("SELECT COUNT(*), SUM(country_code=?) FROM sessions WHERE identity=? AND id<>? "
                                  "AND status<>'failed' AND country_code IS NOT NULL AND start_ts BETWEEN ? AND ?",
                                  (s["country_code"], ident, s["id"], ts - r["new_country_lookback"], ts)).fetchone()
                if prev[0] and not prev[1]:
                    out.append(_alert(db, ts, "new-country", "medium", ident, s["origin_ip"], s["id"],
                                      "%s connected to %s from a new country: %s (%s)" %
                                      (ident, s["service"], s["country"], s["origin_ip"]),
                                      "nc|%s|%s" % (ident, s["country_code"])))
            if s["lat"] is not None:
                p = db.execute("SELECT * FROM sessions WHERE identity=? AND id<>? AND status<>'failed' AND lat IS NOT NULL "
                               "AND start_ts<=? AND origin_ip<>? ORDER BY start_ts DESC LIMIT 1",
                               (ident, s["id"], ts, s["origin_ip"])).fetchone()
                if p:
                    km = haversine_km(p["lat"], p["lon"], s["lat"], s["lon"])
                    ref = p["end_ts"] if p["end_ts"] and p["end_ts"] <= ts else p["start_ts"]
                    hours = max((ts - ref) / 3600.0, 1 / 60.0)
                    if km >= r["travel_min_km"] and km / hours > r["travel_kmh"]:
                        out.append(_alert(db, ts, "impossible-travel", "high", ident, s["origin_ip"], s["id"],
                                          "%s: %s (%s) then %s (%s): %.0f km in %.1f h (%.0f km/h)" %
                                          (ident, p["city"] or p["country"], p["origin_ip"], s["city"] or s["country"],
                                           s["origin_ip"], km, hours, km / hours),
                                          "it|%d|%d" % (p["id"], s["id"])))
            if r["hours"] and not _in_hours(ts, r["hours"]):
                out.append(_alert(db, ts, "off-hours", "low", ident, s["origin_ip"], s["id"],
                                  "%s connected to %s outside %s" % (ident, s["service"], r["hours"]),
                                  "oh|%d" % s["id"]))
        db.execute("UPDATE sessions SET alert_checked=1 WHERE id=?", (s["id"],))
    return [a for a in out if a]


def prune(db, days):
    cut = int(time.time()) - int(days) * 86400
    db.execute("UPDATE sessions SET via_id=NULL WHERE via_id IN (SELECT id FROM sessions WHERE COALESCE(end_ts, start_ts)<? "
               "AND status<>'open')", (cut,))
    n = db.execute("DELETE FROM sessions WHERE COALESCE(end_ts, start_ts)<? AND status<>'open'", (cut,)).rowcount
    a = db.execute("DELETE FROM alerts WHERE ts<?", (cut,)).rowcount
    return n, a


def rows_to_dicts(rows):
    return [dict(r) for r in rows]


def to_json(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True)
