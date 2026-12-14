# Role `packages`

Installs the framework prerequisites (Bash, Python 3, OpenSSL, iproute2, curl, CA certificates,
and Git when `svs_install_method: git`) for the Debian, Red Hat, SUSE, Arch and Alpine families,
optionally enabling EPEL on Enterprise Linux. Service packages are installed by the framework
modules, which know the per-distribution names and only remove what they installed.
