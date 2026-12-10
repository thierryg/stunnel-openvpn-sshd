# --- client identification for access traceability ---
# Sends IV_PLAT / IV_PLAT_VER / IV_VER / IV_GUI_VER and the UV_* variables below to the server.
# These values are declared by the client: they help investigations, they do not authenticate.
push-peer-info
setenv UV_HOSTNAME {{CLIENT_HOSTNAME}}
