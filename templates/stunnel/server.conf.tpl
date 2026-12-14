; Managed by stunnel-vpn-ssh (stunnel module) — local changes are overwritten after backup.
; Architecture A: TLS with mutual authentication and CRL -> OpenVPN TCP on loopback.
foreground = {{ST_FOREGROUND}}
{{ST_PID_LINE}}
setuid = {{ST_USER}}
setgid = {{ST_GROUP}}
; debug 5 (notice) records accepted connections, peer certificates, upstream ports and
; byte counts: required by the access trail (modules/accesstrail).
debug = 5
syslog = {{ST_SYSLOG}}
{{ST_OUTPUT_LINE}}

[openvpn]
accept = {{STUNNEL_ACCEPT_ADDR}}:{{STUNNEL_ACCEPT_PORT}}
connect = 127.0.0.1:{{OPENVPN_PORT}}
cert = {{ST_DIR}}/server.crt
key = {{ST_DIR}}/server.key
CAfile = {{ST_DIR}}/ca-chain.pem
CRLfile = {{ST_DIR}}/crl.pem
verifyChain = yes
requireCert = yes
sslVersionMin = {{STUNNEL_TLS_MIN}}
ciphers = {{STUNNEL_CIPHERS}}
ciphersuites = {{STUNNEL_CIPHERSUITES}}
curves = X25519:P-256:P-384
options = CIPHER_SERVER_PREFERENCE
options = NO_RENEGOTIATION
TIMEOUTidle = {{STUNNEL_TIMEOUT_IDLE}}
socket = l:TCP_NODELAY=1
socket = r:TCP_NODELAY=1
