# Managed by stunnel-vpn-ssh (openvpn module) — local changes are overwritten after backup.
# {{OV_ARCH_LABEL}}
mode server
tls-server
local {{OV_LISTEN}}
port {{OPENVPN_PORT}}
proto {{OV_PROTO}}
dev {{OPENVPN_DEV}}
dev-type tun
topology subnet
server {{OPENVPN_NETWORK4}} {{OPENVPN_NETMASK4}}
{{#IF OV_IPV6}}
server-ipv6 {{OPENVPN_NETWORK6}}
{{/IF OV_IPV6}}
max-clients {{OPENVPN_MAX_CLIENTS}}
keepalive {{OPENVPN_PING}} {{OPENVPN_PING_RESTART}}

# Identity and TLS
ca {{OV_DIR}}/ca-chain.pem
cert {{OV_DIR}}/server.crt
key {{OV_DIR}}/server.key
dh none
tls-crypt {{OV_DIR}}/tls-crypt.key
# re-read automatically by OpenVPN when the file changes (new connections)
crl-verify {{OV_DIR}}/crl.pem
remote-cert-tls client
verify-client-cert require
tls-version-min {{OPENVPN_TLS_VERSION_MIN}}
tls-cipher TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384:TLS-ECDHE-ECDSA-WITH-CHACHA20-POLY1305-SHA256:TLS-ECDHE-ECDSA-WITH-AES-128-GCM-SHA256
tls-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256
data-ciphers {{OPENVPN_DATA_CIPHERS}}
reneg-sec 3600

# Privileges
user {{OV_USER}}
group {{OV_GROUP}}
persist-key
persist-tun
{{#IF OV_C2C}}
client-to-client
{{/IF OV_C2C}}

# Routes/DNS pushed to clients, access trail hook
config {{OV_DIR}}/push.conf
{{#IF OV_ACCESSTRAIL}}
config {{OV_DIR}}/accesstrail.conf
{{/IF OV_ACCESSTRAIL}}
{{#IF OV_UDP}}
explicit-exit-notify 1
{{/IF OV_UDP}}

# Operations: root-only management socket (used to disconnect revoked clients), status
management {{OPENVPN_MGMT_SOCKET}} unix
management-client-user root
status {{OPENVPN_STATUS_FILE}} 30
status-version 3
verb 3
mute 20
