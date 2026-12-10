# Managed by stunnel-vpn-ssh (accesstrail). Local changes are overwritten after backup.
[Unit]
Description=stunnel-vpn-ssh access traceability collector
Documentation=file://{{SVS_DOC_DIR}}/monitoring/access-traceability.md
After=network.target

[Service]
Type=oneshot
Environment=SVS_STATE={{SVS_STATE}}
Environment=SVS_GEOIP_CITY={{GEOIP_CITY_DB}}
Environment=SVS_GEOIP_ASN={{GEOIP_ASN_DB}}
Environment=SVS_ACCESS_RULES_FILE={{SVS_ETC}}/accesstrail-rules.json
ExecStart=/usr/bin/python3 -I {{ACCESS_INSTALL_DIR}}/svs-access collect --quiet {{ACCESS_COLLECT_ARGS}}
Nice=10
IOSchedulingClass=idle
# Hardening: read logs, write only the access state directory
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths={{SVS_STATE}}/access {{ACCESS_SPOOL_DIR}}
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictRealtime=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_UNIX AF_NETLINK
# CAP_NET_ADMIN is required by "wg show" (WireGuard netlink); CAP_DAC_READ_SEARCH to read logs
CapabilityBoundingSet=CAP_NET_ADMIN CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE
UMask=0077
