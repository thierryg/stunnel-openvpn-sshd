; stunnel-vpn-ssh — stunnel CLIENT configuration for {{CLIENT_NAME}} (generated {{GENERATED}})
; Install the files of this directory in {{CLIENT_DIR}} (mode 0600 for the key), then run:
;   stunnel {{CLIENT_DIR}}/stunnel-svs-client.conf
; and start OpenVPN with the matching .ovpn profile (it connects to 127.0.0.1:{{STUNNEL_CLIENT_LOCAL_PORT}}).
client = yes
foreground = no
pid = {{CLIENT_DIR}}/stunnel-svs-client.pid
debug = 4
output = {{CLIENT_DIR}}/stunnel-svs-client.log

[openvpn-svs]
accept = 127.0.0.1:{{STUNNEL_CLIENT_LOCAL_PORT}}
connect = {{PUBLIC_ADDRESS}}:{{STUNNEL_ACCEPT_PORT}}
cert = {{CLIENT_DIR}}/{{CLIENT_NAME}}.crt
key = {{CLIENT_DIR}}/{{CLIENT_NAME}}.key
CAfile = {{CLIENT_DIR}}/ca-chain.pem
verifyChain = yes
{{CLIENT_CHECK_LINE}}
sslVersionMin = {{STUNNEL_TLS_MIN}}
ciphers = {{STUNNEL_CIPHERS}}
ciphersuites = {{STUNNEL_CIPHERSUITES}}
TIMEOUTidle = {{STUNNEL_TIMEOUT_IDLE}}
socket = r:TCP_NODELAY=1
