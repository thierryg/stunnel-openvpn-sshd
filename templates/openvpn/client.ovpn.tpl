# stunnel-vpn-ssh — OpenVPN client profile for {{CLIENT_NAME}} (generated {{GENERATED}})
# {{OV_ARCH_LABEL}}
# Keep this file private (mode 0600): it may contain the client private key.
client
dev tun
nobind
{{#IF OV_VIA_STUNNEL}}
# Start the stunnel client first (stunnel-svs-client.conf): it listens on 127.0.0.1.
proto tcp-client
remote 127.0.0.1 {{STUNNEL_CLIENT_LOCAL_PORT}}
# keep the TLS transport to the server outside the tunnel
route {{PUBLIC_ADDRESS}} 255.255.255.255 net_gateway
{{/IF OV_VIA_STUNNEL}}
{{#IF OV_NATIVE}}
proto {{OV_CLIENT_PROTO}}
remote {{PUBLIC_ADDRESS}} {{OPENVPN_PORT}}
{{/IF OV_NATIVE}}
resolv-retry infinite
connect-retry 5 30
persist-key
persist-tun
remote-cert-tls server
verify-x509-name {{OV_SERVER_CN}} name
tls-version-min {{OPENVPN_TLS_VERSION_MIN}}
data-ciphers {{OPENVPN_DATA_CIPHERS}}
auth-nocache
verb 3
