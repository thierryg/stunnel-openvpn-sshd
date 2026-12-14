# Managed by stunnel-vpn-ssh — loads ONLY the framework's firewall objects at boot.
[Unit]
Description=stunnel-vpn-ssh firewall objects
DefaultDependencies=no
Before=network-pre.target
Wants=network-pre.target
After=nftables.service firewalld.service netfilter-persistent.service iptables.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={{FW_BOOT_SCRIPT}}
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
