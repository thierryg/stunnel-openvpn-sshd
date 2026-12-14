# Managed by stunnel-vpn-ssh (openssh module).
# sshd listens on the VPN address: if it starts before the tunnel exists, the bind fails.
# Restart until the address is available instead of staying down.
[Unit]
After=network-online.target {{VPN_UNIT}}
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Restart=on-failure
RestartSec=5s
