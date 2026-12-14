# Managed by stunnel-vpn-ssh (certificates). Local changes are overwritten after backup.
[Unit]
Description=stunnel-vpn-ssh: regenerate the issuing CRL and reload services
Documentation=file://{{SVS_DOC_DIR}}/certificates/pki.md

[Service]
Type=oneshot
Environment=SVS_STATE={{SVS_STATE}}
Environment=SVS_QUIET=1
ExecStart={{SVS_ROOT}}/bin/configure.sh --refresh-crl
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=read-only
