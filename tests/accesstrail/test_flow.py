"""End-to-end: logs + OpenVPN hook + WireGuard dump -> sessions, correlation, GeoIP, alerts, map."""
import json
import os
import sqlite3
import subprocess
import sys

import pytest

from conftest import CLI

T0 = 1796886000  # 2026-12-10T07:00:00Z


def iso(ts):
    import datetime as dt
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def run(env, *args, stdin=None, check=True):
    r = subprocess.run([sys.executable, "-I", CLI] + list(args), env=env, input=stdin, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise AssertionError("rc=%d\nstdout=%s\nstderr=%s" % (r.returncode, r.stdout, r.stderr))
    return r


def hook(env, script_type, **kw):
    e = dict(env, script_type=script_type)
    e.update({k: str(v) for k, v in kw.items()})
    return run(e, "hook")


def lines(*items):
    return "".join("%s srv1 %s\n" % (iso(ts), msg) for ts, msg in items)


def db(env):
    c = sqlite3.connect(env["SVS_ACCESS_DB"])
    c.row_factory = sqlite3.Row
    return c


@pytest.fixture
def scenario(env, monkeypatch):
    import socket
    host = socket.gethostname()
    log = lines(
        (T0, "stunnel[300]: LOG5[7]: Service [openvpn] accepted connection from 81.10.1.2:50000"),
        (T0, "stunnel[300]: LOG5[7]: Certificate accepted at depth=0: CN=alice-laptop"),
        (T0 + 1, "stunnel[300]: LOG5[7]: Service [openvpn] connected remote server from 127.0.0.1:40001"),
        (T0 + 60, "sshd-session[900]: Accepted publickey for alice from 10.99.0.6 port 50122 ssh2: ED25519-CERT "
                  "SHA256:k ID alice@laptop-01 (serial 42) CA ED25519 SHA256:c"),
        (T0 + 600, "sshd-session[900]: Disconnected from user alice 10.99.0.6 port 50122"),
    ).replace(" srv1 ", " %s " % host)
    hook(env, "client-connect", common_name="alice-laptop", trusted_ip="127.0.0.1", trusted_port=40001,
         ifconfig_pool_remote_ip="10.99.0.6", time_unix=T0 + 2, IV_PLAT="win", IV_PLAT_VER="10.0.22631",
         IV_VER="2.6.12", IV_GUI_VER="OpenVPN-GUI 11.50", UV_HOSTNAME="LAPTOP-01", tls_serial_0="4660")
    run(env, "collect", "--stdin", "--spool", "--quiet", stdin=log)
    return host


def test_correlation_chain_ssh_over_openvpn_over_stunnel(env, scenario):
    c = db(env)
    ssh = c.execute("SELECT * FROM sessions WHERE service='ssh'").fetchone()
    ovpn = c.execute("SELECT * FROM sessions WHERE service='openvpn'").fetchone()
    st = c.execute("SELECT * FROM sessions WHERE service='stunnel'").fetchone()
    assert ovpn["src_ip"] == "127.0.0.1" and ovpn["origin_ip"] == "81.10.1.2" and ovpn["via_id"] == st["id"]
    assert ssh["via_id"] == ovpn["id"] and ssh["origin_ip"] == "81.10.1.2"
    assert (ssh["city"], ssh["country_code"], ssh["asn"]) == ("Paris", "FR", 3215)
    assert ssh["client_hostname"] == "laptop-01" and ssh["client_info_source"] == "ssh-certificate-key-id"
    assert ssh["client_os"] == "win 10.0.22631"
    assert ssh["status"] == "closed" and ssh["end_ts"] - ssh["start_ts"] == 540
    assert ovpn["client_hostname"] == "LAPTOP-01" and ovpn["cert_serial"] == "4660"
    assert st["identity"] == "alice-laptop" and st["local_port"] == 40001
    assert os.listdir(env["SVS_ACCESS_SPOOL"]) == []
    assert oct(os.stat(env["SVS_ACCESS_DB"]).st_mode & 0o777) == "0o600"


def test_disconnect_and_idempotent_reingestion(env, scenario):
    hook(env, "client-disconnect", common_name="alice-laptop", trusted_ip="127.0.0.1", trusted_port=40001,
         time_unix=T0 + 2, time_duration=3600, bytes_received=1000, bytes_sent=2000)
    run(env, "collect", "--spool", "--quiet")
    o = db(env).execute("SELECT * FROM sessions WHERE service='openvpn'").fetchone()
    assert o["status"] == "closed" and o["end_ts"] == T0 + 3602 and (o["bytes_in"], o["bytes_out"]) == (1000, 2000)
    before = db(env).execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
    log = lines((T0 + 60, "sshd-session[900]: Accepted publickey for alice from 10.99.0.6 port 50122 ssh2: ED25519-CERT "
                          "SHA256:k ID alice@laptop-01 (serial 42) CA ED25519 SHA256:c")).replace(" srv1 ", " %s " % scenario)
    run(env, "collect", "--stdin", "--quiet", stdin=log)
    assert db(env).execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == before


def test_search_filters_and_formats(env, scenario):
    out = run(env, "search", "--user", "alice", "--service", "ssh", "--format", "json").stdout
    rows = json.loads(out)
    assert len(rows) == 1 and rows[0]["city"] == "Paris"
    assert json.loads(run(env, "search", "--ip", "81.10.0.0/16", "--format", "json").stdout)
    assert json.loads(run(env, "search", "--country", "JP", "--format", "json").stdout) == []
    assert len(json.loads(run(env, "search", "--client", "win", "--format", "json").stdout)) == 2
    table = run(env, "search").stdout
    assert "Paris, FR" in table and "laptop-01" in table
    show = run(env, "show", str(rows[0]["id"])).stdout
    assert "carried by session" in show and "81.10.1.2" in show
    assert "top countries" in run(env, "stats").stdout


def test_bruteforce_and_revocation_alerts(env):
    log = lines(*[(T0 + i, "sshd[1]: Failed password for invalid user admin from 45.10.0.9 port %d ssh2" % (4000 + i))
                  for i in range(10)])
    log += lines((T0 + 20, "stunnel[3]: LOG5[9]: Service [openvpn] accepted connection from 45.10.0.9:5000"),
                 (T0 + 20, "stunnel[3]: LOG4[9]: CERT: Verification error: certificate revoked"))
    r = run(env, "collect", "--stdin", stdin=log)
    alerts = [json.loads(l) for l in open(env["SVS_ACCESS_ALERT_LOG"])]
    rules = sorted(a["rule"] for a in alerts)
    assert rules == ["bruteforce", "revoked-credential"], rules
    assert "ALERT" in r.stderr
    assert oct(os.stat(env["SVS_ACCESS_ALERT_LOG"]).st_mode & 0o777) == "0o600"
    # deduplicated on re-evaluation
    run(env, "collect", "--quiet")
    assert len(open(env["SVS_ACCESS_ALERT_LOG"]).readlines()) == 2


def test_new_country_and_impossible_travel(env):
    log = lines(
        (T0, "sshd[1]: Accepted publickey for bob from 81.10.5.5 port 1000 ssh2: ED25519 SHA256:a"),
        (T0 + 300, "sshd[1]: Disconnected from user bob 81.10.5.5 port 1000"),
        (T0 + 86400, "sshd[1]: Accepted publickey for bob from 91.20.1.1 port 1001 ssh2: ED25519 SHA256:a"),  # Lyon: same country, 390 km
        (T0 + 86400 + 3600, "sshd[1]: Accepted publickey for bob from 45.10.3.3 port 1002 ssh2: ED25519 SHA256:a"),  # Tokyo 1 h later
    )
    run(env, "collect", "--stdin", "--quiet", stdin=log)
    rules = sorted(json.loads(l)["rule"] for l in open(env["SVS_ACCESS_ALERT_LOG"]))
    assert rules == ["impossible-travel", "new-country"], rules


def test_off_hours_rule(env):
    env = dict(env, SVS_ACCESS_RULES=json.dumps({"hours": "25-26"}), TZ="UTC")  # window never matches
    run(env, "collect", "--stdin", "--quiet",
        stdin=lines((T0, "sshd[1]: Accepted publickey for carol from 81.10.5.5 port 1 ssh2: ED25519 SHA256:a")))
    assert [json.loads(l)["rule"] for l in open(env["SVS_ACCESS_ALERT_LOG"])] == ["off-hours"]


def test_wireguard_sessions_roaming_and_no_psk_stored(env, tmp_path):
    peers = tmp_path / "peers"
    peers.mkdir()
    pub = "A" * 43 + "="
    (peers / "dave-phone.pub").write_text(pub + "\n")
    psk = "P" * 43 + "="
    import time
    now = int(time.time())

    def dump(endpoint, hs, rx, tx):
        p = tmp_path / "dump"
        p.write_text("wg0\tPRIV\tSERVERPUB\t51820\toff\n"
                     "wg0\t%s\t%s\t%s\t10.98.0.7/32\t%d\t%d\t%d\t25\n" % (pub, psk, endpoint, hs, rx, tx))
        return str(p)
    run(env, "collect", "--wg-dump", dump("81.10.9.9:41000", now - 10, 100, 200), "--wg-peers", str(peers), "--quiet")
    run(env, "collect", "--wg-dump", dump("81.10.9.9:41000", now - 5, 150, 260), "--wg-peers", str(peers), "--quiet")
    c = db(env)
    s = c.execute("SELECT * FROM sessions WHERE service='wireguard'").fetchall()
    assert len(s) == 1 and s[0]["identity"] == "dave-phone" and s[0]["city"] == "Paris"
    assert (s[0]["bytes_in"], s[0]["bytes_out"]) == (50, 60) and s[0]["client_os"] is None
    run(env, "collect", "--wg-dump", dump("45.10.1.1:5000", now - 2, 170, 300), "--wg-peers", str(peers), "--quiet")
    s = db(env).execute("SELECT status, city FROM sessions WHERE service='wireguard' ORDER BY id").fetchall()
    assert [tuple(r) for r in s] == [("closed", "Paris"), ("open", "Tokyo")]
    run(env, "collect", "--wg-dump", dump("45.10.1.1:5000", now - 1000, 170, 300), "--wg-peers", str(peers), "--quiet")
    assert db(env).execute("SELECT COUNT(*) FROM sessions WHERE status='open'").fetchone()[0] == 0
    assert psk.encode() not in open(env["SVS_ACCESS_DB"], "rb").read()


def test_forged_journal_records_are_ignored(env, tmp_path):
    from svsaccess import cli, store
    rec_ok = {"__CURSOR": "c1", "__REALTIME_TIMESTAMP": str(T0 * 10 ** 6), "_HOSTNAME": "h", "SYSLOG_IDENTIFIER": "sshd",
              "_COMM": "sshd-session", "MESSAGE": "Accepted publickey for real from 81.10.1.1 port 1 ssh2: ED25519 SHA256:a"}
    rec_forged = dict(rec_ok, __CURSOR="c2", _COMM="logger",
                      MESSAGE="Accepted publickey for fake from 81.10.1.1 port 2 ssh2: ED25519 SHA256:a")
    fake = tmp_path / "journalctl"
    fake.write_text("#!/bin/sh\nprintf '%%s\\n' '%s' '%s'\n" % (json.dumps(rec_ok), json.dumps(rec_forged)))
    fake.chmod(0o755)
    e = dict(env, PATH=str(tmp_path) + ":" + env["PATH"])
    run(e, "collect", "--journal", "--quiet")
    names = [r[0] for r in db(env).execute("SELECT identity FROM sessions")]
    assert names == ["real"]
    assert db(env).execute("SELECT value FROM collector_state WHERE source='journal'").fetchone()[0] == "c2"


def test_file_collector_follows_rotation(env, tmp_path):
    f = tmp_path / "auth.log"
    f.write_text(lines((T0, "sshd[1]: Accepted publickey for u1 from 81.10.1.1 port 1 ssh2: ED25519 SHA256:a")))
    run(env, "collect", "--file", str(f), "--quiet")
    with open(f, "a") as fh:
        fh.write(lines((T0 + 1, "sshd[1]: Accepted publickey for u2 from 81.10.1.1 port 2 ssh2: ED25519 SHA256:a")))
    os.rename(f, str(f) + ".1")
    f.write_text(lines((T0 + 2, "sshd[1]: Accepted publickey for u3 from 81.10.1.1 port 3 ssh2: ED25519 SHA256:a")))
    run(env, "collect", "--file", str(f), "--quiet")
    run(env, "collect", "--file", str(f), "--quiet")
    names = sorted(r[0] for r in db(env).execute("SELECT identity FROM sessions"))
    assert names == ["u1", "u2", "u3"]


def test_hook_sanitizes_and_map_is_injection_safe(env, tmp_path):
    evil = '<img src=x onerror=alert(1)></script><script>alert(2)</script>'
    hook(env, "client-connect", common_name="eve", trusted_ip="81.10.7.7", trusted_port=1, time_unix=T0,
         UV_HOSTNAME=evil, IV_PLAT="</script>")
    run(env, "collect", "--spool", "--quiet")
    row = db(env).execute("SELECT client_hostname, client_os FROM sessions").fetchone()
    assert "<" not in row[0] and ">" not in row[0]
    out = tmp_path / "map.html"
    run(env, "map", "--out", str(out), "--since", "3650d")
    html = out.read_text()
    assert oct(out.stat().st_mode & 0o777) == "0o600"
    data = html.split('<script id="svs-data" type="application/json">', 1)[1].split("</script>", 1)[0]
    assert "<" not in data and json.loads(data)["sessions"][0]["identity"] == "eve"
    assert "innerHTML" not in html and "Content-Security-Policy" in html and 'integrity="sha256-' in html
    assert "IP Geolocation by DB-IP" in html
    off = tmp_path / "off.html"
    run(env, "map", "--out", str(off), "--tiles", "none", "--since", "3650d")
    assert "unpkg.com" not in off.read_text()


def test_hook_failure_modes(env):
    e = dict(env, script_type="client-connect", common_name="x", trusted_port="1", SVS_ACCESS_SPOOL="/nonexistent")
    assert run(e, "hook", check=False).returncode == 0          # fail-open (default): VPN not blocked
    assert run(e, "hook", "--fail-closed", check=False).returncode == 1
    e = dict(env, script_type="client-connect", common_name="x", trusted_ip="81.1.1.1", trusted_port="1")
    assert run(dict(e, SVS_ACCESS_SPOOL="/nonexistent"), "hook", "--spool", "/nonexistent", "--fail-closed",
               check=False).returncode == 1


def test_spool_rejects_malformed_records(env):
    spool = env["SVS_ACCESS_SPOOL"]
    with open(os.path.join(spool, "ovpn-1-abcdefgh.json"), "w") as fh:
        json.dump({"service": "openvpn", "kind": "connect", "src_ip": "not-ip", "src_port": 1, "ts": 1, "identity": "x"}, fh)
    with open(os.path.join(spool, "evil.json"), "w") as fh:
        fh.write("{}")
    r = run(env, "collect", "--spool", "--quiet")
    assert "rejected" in r.stderr
    assert db(env).execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
    assert os.listdir(spool) == ["evil.json"]  # unknown names are left untouched


def test_csv_export_neutralizes_formulas(env):
    hook(env, "client-connect", common_name="f", trusted_ip="81.10.7.8", trusted_port=1, time_unix=T0, UV_HOSTNAME="=cmd")
    run(env, "collect", "--spool", "--quiet")
    out = run(env, "search", "--format", "csv").stdout
    assert ",'=cmd," in out or "'=cmd" in out


def test_dashboard_refuses_public_bind_and_requires_token(env):
    r = run(env, "serve", "--bind", "0.0.0.0", check=False)
    assert r.returncode != 0 and "refusing" in r.stderr
    import socket, time, urllib.request, urllib.error
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    p = subprocess.Popen([sys.executable, "-I", CLI, "serve", "--port", str(port), "--token", "T0KEN"], env=env,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        p.stdout.readline()
        with pytest.raises(urllib.error.HTTPError) as ei:
            urllib.request.urlopen("http://127.0.0.1:%d/" % port, timeout=5)
        assert ei.value.code == 403
        body = urllib.request.urlopen("http://127.0.0.1:%d/api/sessions?t=T0KEN" % port, timeout=5).read()
        assert "sessions" in json.loads(body)
        resp = urllib.request.urlopen("http://127.0.0.1:%d/?t=T0KEN" % port, timeout=5)
        assert resp.headers["Referrer-Policy"] == "no-referrer" and b"api/sessions?t=T0KEN" in resp.read()
    finally:
        p.terminate(); p.wait(5)


def test_bruteforce_spanning_window_boundary_alerts_once(env):
    base = (T0 // 600) * 600 + 590  # attack starts 10 s before a 600 s bucket boundary
    log = lines(*[(base + i * 5, "sshd[1]: Failed password for root from 45.10.0.9 port %d ssh2" % (4000 + i))
                  for i in range(25)])
    run(env, "collect", "--stdin", "--quiet", stdin=log)
    assert [json.loads(l)["rule"] for l in open(env["SVS_ACCESS_ALERT_LOG"])] == ["bruteforce"]


def test_stunnel_574_refusal_keeps_specific_reason_and_identity(env):
    # stunnel 5.74 sequence for a revoked client certificate (real log lines, Architecture A test)
    log = lines((T0, "stunnel[3]: LOG5[12]: Service [openvpn] accepted connection from 81.10.1.2:5100"),
                (T0, "stunnel[3]: LOG4[12]: CERT: Pre-verification error: certificate revoked"),
                (T0, "stunnel[3]: LOG4[12]: Rejected by CERT at depth=0: O=STUNNEL-VPN-SSH, CN=bob"),
                (T0, "stunnel[3]: LOG3[12]: SSL_accept: ../ssl/statem/statem_srvr.c:3510: error:0A000086:SSL routines::certificate verify failed"))
    run(env, "collect", "--stdin", stdin=log)
    s = db(env).execute("SELECT * FROM sessions WHERE service='stunnel'").fetchone()
    assert s["status"] == "failed"
    assert s["reason"] == "certificate revoked"
    assert s["identity"] == "bob"
    alerts = [json.loads(l) for l in open(env["SVS_ACCESS_ALERT_LOG"])]
    assert [a["rule"] for a in alerts] == ["revoked-credential"]
