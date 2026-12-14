"""Log parsers: turn sshd / stunnel log records into normalized events.

An event is a dict:
  ts (epoch seconds, UTC), host, service ("ssh"|"stunnel"), kind, pid, and kind-specific fields.
kinds:
  ssh:     accept, fail, close
  stunnel: tls-accept (TCP accepted), tls-identity (peer certificate CN), tls-upstream
           (local port of the connection to the backend), tls-close, tls-fail
Inputs supported:
  * journald JSON records (journalctl -o json): SYSLOG_IDENTIFIER, MESSAGE, _PID, _HOSTNAME,
    __REALTIME_TIMESTAMP — the trusted fields (_UID, _COMM) are checked by the collector.
  * syslog text lines, RFC 3164 ("Dec 10 12:00:00 host sshd[1]: ...") and RFC 3339
    ("2026-12-10T12:00:00.123+01:00 host sshd[1]: ...").
Messages are matched against fixed regular expressions; anything else is ignored.
Requires sshd LogLevel VERBOSE for certificate key IDs and serials (set by the openssh module).
"""
import datetime as dt
import re

SAFE_TEXT = re.compile(r"[^A-Za-z0-9 ._:@/+=,()\[\]-]")


def clean(value, limit=128):
    """Sanitize untrusted text (client-supplied): printable subset, bounded length."""
    if value is None:
        return None
    s = SAFE_TEXT.sub("?", str(value).strip())[:limit].strip()
    return s or None


_SSHD_IDENTS = {"sshd", "sshd-session", "sshd-auth"}
_STUNNEL_IDENTS = {"stunnel", "stunnel4"}

RE_SSH_ACCEPT = re.compile(
    r"^Accepted (?P<method>publickey|password|keyboard-interactive/pam|hostbased|gssapi-with-mic)"
    r" for (?P<user>\S+) from (?P<ip>[0-9A-Fa-f:.]+) port (?P<port>\d+) ssh2"
    r"(?:: (?P<keytype>\S+) (?P<fp>\S+)"
    r"(?: ID (?P<keyid>.+?) \(serial (?P<serial>\d+)\) CA (?P<catype>\S+) (?P<cafp>\S+))?)?\s*$")
RE_SSH_FAIL = re.compile(
    r"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S*) from (?P<ip>[0-9A-Fa-f:.]+) port (?P<port>\d+)")
RE_SSH_INVALID = re.compile(r"^Invalid user (?P<user>\S*) from (?P<ip>[0-9A-Fa-f:.]+) port (?P<port>\d+)")
RE_SSH_CERT_REJECT = re.compile(
    r"^(?:error: )?(?:Authentication key \S+ \S+ revoked by file|"
    r"Certificate invalid: (?P<why>.+)|"
    r"key_cert_check_authority: invalid certificate)")
RE_SSH_CLOSE = re.compile(
    r"^(?:Disconnected from user (?P<user>\S+) (?P<ip>[0-9A-Fa-f:.]+) port (?P<port>\d+)"
    r"|Received disconnect from (?P<ip2>[0-9A-Fa-f:.]+) port (?P<port2>\d+):(?!.*\[preauth\])"
    r"|Connection (?:closed|reset) by user (?P<user3>\S+) (?P<ip3>[0-9A-Fa-f:.]+) port (?P<port3>\d+)(?! \[preauth\]))")

RE_ST_PREFIX = re.compile(r"^LOG(?P<lvl>\d)\[(?P<cid>\d+|ui|main|[a-z]+)\]: (?P<msg>.*)$")
RE_ST_ACCEPT = re.compile(r"^Service \[(?P<svc>[^\]]+)\] accepted connection from (?P<ip>[0-9A-Fa-f:.\[\]]+):(?P<port>\d+)$")
RE_ST_CN = re.compile(r"^Certificate accepted at depth=0: (?P<subject>.+)$")
RE_ST_UPSTREAM = re.compile(r"^Service \[(?P<svc>[^\]]+)\] connected remote server from (?P<ip>[0-9A-Fa-f:.\[\]]+):(?P<port>\d+)$")
RE_ST_CLOSE = re.compile(r"^Connection (?P<how>closed|reset): (?P<tls>\d+) byte\(s\) sent to TLS, (?P<sock>\d+) byte\(s\) sent to socket")
RE_ST_FAIL = re.compile(
    r"^(?:Rejected by CERT at depth=(?P<depth>\d+): (?P<subject>.+)"
    r"|CERT: (?:Pre-)?[Vv]erification error: (?P<verr>.+)"
    r"|CRL: Certificate revoked.*|(?P<sslerr>SSL_accept: .+))$")

RE_SYSLOG_3339 = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+(?P<host>\S+)\s+"
    r"(?P<ident>[A-Za-z0-9_.-]+)(?:\[(?P<pid>\d+)\])?:\s(?P<msg>.*)$")
RE_SYSLOG_3164 = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<ident>[A-Za-z0-9_.-]+)(?:\[(?P<pid>\d+)\])?:\s(?P<msg>.*)$")
_MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}


def _unbracket(ip):
    return ip[1:-1] if ip.startswith("[") and ip.endswith("]") else ip


def parse_syslog_line(line, now=None):
    """Return (ts, host, ident, pid, msg) or None."""
    line = line.rstrip("\n")
    m = RE_SYSLOG_3339.match(line)
    if m:
        ts = m.group("ts").replace("Z", "+00:00")
        if re.search(r"[+-]\d{4}$", ts):
            ts = ts[:-2] + ":" + ts[-2:]
        try:
            t = dt.datetime.fromisoformat(ts).timestamp()
        except ValueError:
            return None
        return int(t), m.group("host"), m.group("ident"), m.group("pid"), m.group("msg")
    m = RE_SYSLOG_3164.match(line)
    if m:
        now = now or dt.datetime.now()
        hh, mm, ss = (int(x) for x in m.group("time").split(":"))
        d = dt.datetime(now.year, _MONTHS[m.group("mon")], int(m.group("day")), hh, mm, ss)
        if d - now > dt.timedelta(days=1):  # December lines read in January
            d = d.replace(year=now.year - 1)
        return int(d.timestamp()), m.group("host"), m.group("ident"), m.group("pid"), m.group("msg")
    return None


def from_journal(rec):
    """Return (ts, host, ident, pid, msg) from a journalctl -o json record."""
    msg = rec.get("MESSAGE")
    if isinstance(msg, list):  # binary messages are exported as byte arrays
        try:
            msg = bytes(msg).decode("utf-8", "replace")
        except (TypeError, ValueError):
            return None
    if not isinstance(msg, str):
        return None
    try:
        ts = int(rec.get("__REALTIME_TIMESTAMP", "0")) // 1_000_000
    except ValueError:
        return None
    return ts, rec.get("_HOSTNAME", "localhost"), rec.get("SYSLOG_IDENTIFIER", ""), rec.get("_PID"), msg


def parse_message(ts, host, ident, pid, msg):
    """Return a normalized event dict, or None for irrelevant messages."""
    base = {"ts": ts, "host": host, "pid": pid}
    if ident in _SSHD_IDENTS:
        m = RE_SSH_ACCEPT.match(msg)
        if m:
            keyid = m.group("keyid")
            client_host = None
            if keyid and "@" in keyid:
                client_host = keyid.rsplit("@", 1)[1]
            return dict(base, service="ssh", kind="accept", identity=clean(m.group("user"), 64),
                        src_ip=m.group("ip"), src_port=int(m.group("port")), auth_method=m.group("method"),
                        key_type=m.group("keytype"), key_fp=clean(m.group("fp")), key_id=clean(keyid),
                        cert_serial=m.group("serial"), client_hostname=clean(client_host, 64))
        m = RE_SSH_FAIL.match(msg)
        if m:
            return dict(base, service="ssh", kind="fail", identity=clean(m.group("user"), 64) or "(empty)",
                        src_ip=m.group("ip"), src_port=int(m.group("port")), auth_method=m.group("method"),
                        reason="invalid user" if m.group("invalid") else "authentication failed")
        m = RE_SSH_INVALID.match(msg)
        if m:
            return dict(base, service="ssh", kind="fail", identity=clean(m.group("user"), 64) or "(empty)",
                        src_ip=m.group("ip"), src_port=int(m.group("port")), auth_method="none",
                        reason="invalid user")
        m = RE_SSH_CLOSE.match(msg)
        if m:
            ip = m.group("ip") or m.group("ip2") or m.group("ip3")
            port = m.group("port") or m.group("port2") or m.group("port3")
            return dict(base, service="ssh", kind="close", identity=clean(m.group("user") or m.group("user3"), 64),
                        src_ip=ip, src_port=int(port))
        return None
    if ident in _STUNNEL_IDENTS:
        p = RE_ST_PREFIX.match(msg)
        if not p or not p.group("cid").isdigit():
            return None
        base.update(service="stunnel", conn_id=int(p.group("cid")))
        body = p.group("msg")
        m = RE_ST_ACCEPT.match(body)
        if m:
            return dict(base, kind="tls-accept", tunnel=clean(m.group("svc"), 32),
                        src_ip=_unbracket(m.group("ip")), src_port=int(m.group("port")))
        m = RE_ST_CN.match(body)
        if m:
            cn = re.search(r"CN=([^,/]+)", m.group("subject"))
            return dict(base, kind="tls-identity", identity=clean(cn.group(1) if cn else m.group("subject"), 64))
        m = RE_ST_UPSTREAM.match(body)
        if m:
            return dict(base, kind="tls-upstream", local_ip=_unbracket(m.group("ip")), local_port=int(m.group("port")))
        m = RE_ST_CLOSE.match(body)
        if m:
            return dict(base, kind="tls-close", bytes_out=int(m.group("tls")), bytes_in=int(m.group("sock")))
        m = RE_ST_FAIL.match(body)
        if m:
            reason = m.group("verr") or m.group("sslerr") or ("certificate revoked" if "revoked" in body.lower() else "certificate rejected")
            ev = dict(base, kind="tls-fail", reason=clean(reason, 120))
            if m.group("subject") and m.group("depth") == "0":
                # the refused client certificate: its CN identifies the attempt (untrusted, not authenticated)
                cn = re.search(r"CN=([^,/]+)", m.group("subject"))
                if cn:
                    ev["identity"] = clean(cn.group(1), 64)
            return ev
        return None
    return None
