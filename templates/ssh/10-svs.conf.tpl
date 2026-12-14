# Managed by stunnel-vpn-ssh (openssh module). Changes are applied with a self-test and an
# automatic rollback; edit config/ssh.conf or /etc/stunnel-vpn-ssh/ssh.conf instead.
# Loaded through "Include {{DROPIN_DIR}}/*.conf". sshd keeps the FIRST value it reads:
# the "10-" prefix makes these settings win over later drop-ins (e.g. 50-cloud-init.conf).

Port {{SSH_PORT}}
{{#IF HAS_LISTEN}}
ListenAddress {{LISTEN_ADDRESS}}
{{/IF HAS_LISTEN}}
{{#IF HAS_EXTRA_LISTEN}}
ListenAddress {{EXTRA_LISTEN}}
{{/IF HAS_EXTRA_LISTEN}}

# Authentication: public keys / certificates only
PubkeyAuthentication yes
AuthenticationMethods publickey
PasswordAuthentication no
{{KBD_KEYWORD}} no
PermitEmptyPasswords no
HostbasedAuthentication no
IgnoreRhosts yes
GSSAPIAuthentication no
PermitRootLogin {{SSH_PERMIT_ROOT_LOGIN}}
AllowGroups {{SSH_ALLOW_GROUPS}}
MaxAuthTries {{SSH_MAX_AUTH_TRIES}}
MaxSessions {{SSH_MAX_SESSIONS}}
LoginGraceTime {{SSH_LOGIN_GRACE_TIME}}
PermitUserEnvironment no
{{#IF USE_CERTS}}
TrustedUserCAKeys {{USER_CA_FILE}}
RevokedKeys {{KRL_FILE}}
{{/IF USE_CERTS}}
{{#IF HAS_HOST_CERT}}
HostCertificate {{HOST_CERT_FILE}}
{{/IF HAS_HOST_CERT}}
{{#IF NO_AUTHORIZED_KEYS}}
AuthorizedKeysFile none
{{/IF NO_AUTHORIZED_KEYS}}

# Sessions and forwarding
ClientAliveInterval {{SSH_CLIENT_ALIVE_INTERVAL}}
ClientAliveCountMax {{SSH_CLIENT_ALIVE_COUNT_MAX}}
AllowTcpForwarding {{SSH_ALLOW_TCP_FORWARDING}}
AllowAgentForwarding {{SSH_ALLOW_AGENT_FORWARDING}}
AllowStreamLocalForwarding no
X11Forwarding {{SSH_X11_FORWARDING}}
PermitTunnel {{SSH_PERMIT_TUNNEL}}
GatewayPorts no

# Traceability: VERBOSE logs key fingerprints, certificate key IDs and serials (accesstrail)
LogLevel VERBOSE

# Cryptography (filtered against "ssh -Q" of the installed OpenSSH)
KexAlgorithms {{SSH_KEX}}
Ciphers {{SSH_CIPHERS}}
MACs {{SSH_MACS}}
HostKeyAlgorithms {{SSH_HOSTKEY_ALGOS}}
{{PUBKEY_ALGOS_KEYWORD}} {{SSH_PUBKEY_ALGOS}}
