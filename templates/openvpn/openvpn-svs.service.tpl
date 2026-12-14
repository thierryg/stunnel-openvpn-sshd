# Managed by stunnel-vpn-ssh (openvpn module). Used when the distribution provides no
# openvpn-server@.service unit.
[Unit]
Description=OpenVPN server (stunnel-vpn-ssh)
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
RuntimeDirectory=openvpn-server
RuntimeDirectoryMode=0710
WorkingDirectory={{OPENVPN_DIR}}
ExecStart={{OV_BIN}} --suppress-timestamps --config {{OV_CONF}}
Restart=on-failure
CapabilityBoundingSet=CAP_IPC_LOCK CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_SETGID CAP_SETUID CAP_DAC_OVERRIDE CAP_AUDIT_WRITE
DeviceAllow=/dev/null rw
DeviceAllow=/dev/net/tun rw
ProtectSystem=true
ProtectHome=true
LimitNPROC=10
KillMode=process

[Install]
WantedBy=multi-user.target
