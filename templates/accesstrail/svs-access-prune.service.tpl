# Managed by stunnel-vpn-ssh (accesstrail). Retention of personal data.
[Unit]
Description=stunnel-vpn-ssh access data retention ({{ACCESS_RETENTION_DAYS}} days)

[Service]
Type=oneshot
Environment=SVS_STATE={{SVS_STATE}}
ExecStart=/usr/bin/python3 -I {{ACCESS_INSTALL_DIR}}/svs-access prune --days {{ACCESS_RETENTION_DAYS}}
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths={{SVS_STATE}}/access
ProtectHome=yes
PrivateTmp=yes
PrivateNetwork=yes
CapabilityBoundingSet=
UMask=0077
