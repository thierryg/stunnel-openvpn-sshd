# Managed by stunnel-vpn-ssh (accesstrail) — non-systemd hosts.
SHELL=/bin/sh
PATH=/usr/sbin:/usr/bin:/sbin:/bin
* * * * * root SVS_STATE={{SVS_STATE}} SVS_GEOIP_CITY={{GEOIP_CITY_DB}} SVS_GEOIP_ASN={{GEOIP_ASN_DB}} SVS_ACCESS_RULES_FILE={{SVS_ETC}}/accesstrail-rules.json /usr/bin/python3 -I {{ACCESS_INSTALL_DIR}}/svs-access collect --quiet {{ACCESS_COLLECT_ARGS}} >/dev/null 2>>{{SVS_STATE}}/access/collector.err
17 3 * * * root SVS_STATE={{SVS_STATE}} /usr/bin/python3 -I {{ACCESS_INSTALL_DIR}}/svs-access prune --days {{ACCESS_RETENTION_DAYS}} >/dev/null 2>&1
