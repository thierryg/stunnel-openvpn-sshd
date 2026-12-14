# Managed by stunnel-vpn-ssh (certificates).
[Unit]
Description=Daily CRL refresh (the CRL is valid {{PKI_CRL_DAYS}} days; services fail closed when it expires)

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
