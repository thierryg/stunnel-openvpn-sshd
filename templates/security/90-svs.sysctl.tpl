# Managed by stunnel-vpn-ssh (security module). Remove with: configure.sh --uninstall-module security
# Loaded at boot by systemd-sysctl / procps ("sysctl --system"). A file sorting AFTER this one
# (or /etc/sysctl.conf) overrides it: the post-check reports such overrides.

# Reverse-path filtering (anti-spoofing): 1 = strict, 2 = loose (multi-homed / policy routing)
net.ipv4.conf.all.rp_filter = {{RP_FILTER}}
net.ipv4.conf.default.rp_filter = {{RP_FILTER}}

# ICMP redirects: never accept, never send
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0

# Source routing: refused
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0

# SYN flood protection, martian logging, broadcast echo
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1

# Kernel information exposure
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
{{#IF IP_FORWARD}}

# Forwarding: VPN clients route to networks behind this server (SECURITY_IP_FORWARD=yes).
# Forwarded traffic is filtered by the firewall module (default deny).
net.ipv4.ip_forward = 1
{{/IF IP_FORWARD}}
