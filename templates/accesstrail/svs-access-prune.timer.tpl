# Managed by stunnel-vpn-ssh (accesstrail).
[Unit]
Description=Daily access data retention

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
