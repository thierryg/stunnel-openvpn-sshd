# Managed by stunnel-vpn-ssh (accesstrail).
[Unit]
Description=Run the stunnel-vpn-ssh access collector periodically

[Timer]
OnBootSec=1min
OnUnitActiveSec={{ACCESS_COLLECT_INTERVAL}}
AccuracySec=10s
Persistent=true

[Install]
WantedBy=timers.target
