from svsaccess import parsers

H = "srv1"


def p(ident, msg, ts=1000):
    return parsers.parse_message(ts, H, ident, "42", msg)


def test_ssh_accept_with_certificate():
    e = p("sshd-session", "Accepted publickey for alice from 10.99.0.6 port 50122 ssh2: ED25519-CERT "
                          "SHA256:abcDEF ID alice@laptop-01 (serial 42) CA ED25519 SHA256:caFP")
    assert e["kind"] == "accept" and e["identity"] == "alice" and e["src_port"] == 50122
    assert e["key_id"] == "alice@laptop-01" and e["cert_serial"] == "42" and e["client_hostname"] == "laptop-01"


def test_ssh_accept_plain_key_and_ipv6():
    e = p("sshd", "Accepted publickey for bob from 2a00:1450::5 port 2222 ssh2: ED25519 SHA256:xyz")
    assert e["src_ip"] == "2a00:1450::5" and e["key_id"] is None and e["client_hostname"] is None


def test_ssh_failures():
    e = p("sshd", "Failed password for invalid user admin from 45.10.0.9 port 4000 ssh2")
    assert e["kind"] == "fail" and e["identity"] == "admin" and e["reason"] == "invalid user"
    e = p("sshd", "Failed publickey for root from 45.10.0.9 port 4001 ssh2: RSA SHA256:x")
    assert e["kind"] == "fail" and e["identity"] == "root"
    e = p("sshd", "Invalid user oracle from 45.10.0.9 port 4002")
    assert e["kind"] == "fail" and e["identity"] == "oracle"


def test_ssh_close_variants_and_preauth_ignored():
    assert p("sshd", "Disconnected from user alice 10.99.0.6 port 50122")["kind"] == "close"
    assert p("sshd", "Received disconnect from 10.99.0.6 port 50122:11: disconnected by user")["kind"] == "close"
    assert p("sshd", "Received disconnect from 45.10.0.9 port 4000:11: Bye [preauth]") is None
    assert p("sshd", "Connection closed by 45.10.0.9 port 4000 [preauth]") is None


def test_stunnel_lines():
    e = p("stunnel", "LOG5[7]: Service [openvpn] accepted connection from 81.10.1.2:50000")
    assert (e["kind"], e["conn_id"], e["src_ip"], e["src_port"]) == ("tls-accept", 7, "81.10.1.2", 50000)
    e = p("stunnel", "LOG5[7]: Service [openvpn] accepted connection from [2a00:1450::5]:50001")
    assert e["src_ip"] == "2a00:1450::5"
    assert p("stunnel", "LOG5[7]: Certificate accepted at depth=0: CN=client01, O=SVS")["identity"] == "client01"
    assert p("stunnel", "LOG5[7]: Service [openvpn] connected remote server from 127.0.0.1:40001")["local_port"] == 40001
    e = p("stunnel", "LOG5[7]: Connection closed: 1234 byte(s) sent to TLS, 567 byte(s) sent to socket")
    assert (e["bytes_out"], e["bytes_in"]) == (1234, 567)
    assert "revoked" in p("stunnel", "LOG4[8]: CERT: Verification error: certificate revoked")["reason"]
    assert p("stunnel", "LOG5[main]: Configuration successful") is None


def test_untrusted_text_is_sanitized():
    assert parsers.clean('<script>alert("x")</script>\n') == "?script?alert(?x?)?/script?"
    assert len(parsers.clean("a" * 500)) == 128


def test_syslog_formats():
    t = parsers.parse_syslog_line("2026-12-10T08:00:00.123456+01:00 srv1 sshd[99]: Accepted password for a from 1.2.3.4 port 5 ssh2")
    assert t[0] == 1796886000 and t[1] == "srv1" and t[2] == "sshd" and t[3] == "99"
    t = parsers.parse_syslog_line("Dec 10 08:00:00 srv1 stunnel: LOG5[1]: x")
    assert t[2] == "stunnel" and t[3] is None
    assert parsers.parse_syslog_line("garbage") is None


def test_journal_record():
    rec = {"__REALTIME_TIMESTAMP": "1796886000000000", "_HOSTNAME": "srv1", "SYSLOG_IDENTIFIER": "sshd",
           "_PID": "5", "MESSAGE": [104, 105]}
    assert parsers.from_journal(rec) == (1796886000, "srv1", "sshd", "5", "hi")
