# Managed by stunnel-vpn-ssh (stunnel module). Local changes are overwritten after backup.
[Unit]
Description=stunnel TLS entry point (stunnel-vpn-ssh, Architecture A)
Documentation=man:stunnel(8)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
# foreground = quiet in the configuration: logs go to syslog/journald in the format the
# access trail parses; no PID file.
ExecStart={{ST_BIN}} {{ST_CONF}}
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=2s
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
# bind :443 then drop to {{ST_USER}} (setuid/setgid in the configuration)
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID
UMask=0077

[Install]
WantedBy=multi-user.target
