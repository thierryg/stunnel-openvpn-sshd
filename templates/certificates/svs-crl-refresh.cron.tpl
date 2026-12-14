# Managed by stunnel-vpn-ssh (certificates): daily CRL refresh (non-systemd hosts).
SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
17 3 * * * root SVS_STATE={{SVS_STATE}} SVS_QUIET=1 {{SVS_ROOT}}/bin/configure.sh --refresh-crl >/dev/null 2>&1
