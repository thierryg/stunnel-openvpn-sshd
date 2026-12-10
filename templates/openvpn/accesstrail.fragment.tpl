# --- access traceability (stunnel-vpn-ssh accesstrail) ---
# The hook only writes a sanitized JSON record into the spool; it never blocks
# the connection unless ACCESS_HOOK_FAIL_CLOSED=yes.
script-security 2
client-connect "/usr/bin/python3 -I {{ACCESS_INSTALL_DIR}}/svs-access hook --spool {{ACCESS_SPOOL_DIR}}{{ACCESS_HOOK_FLAGS}}"
client-disconnect "/usr/bin/python3 -I {{ACCESS_INSTALL_DIR}}/svs-access hook --spool {{ACCESS_SPOOL_DIR}}{{ACCESS_HOOK_FLAGS}}"
