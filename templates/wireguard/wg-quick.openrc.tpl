#!/sbin/openrc-run
# Managed by stunnel-vpn-ssh (wireguard module).
description="WireGuard interface {{WG_INTERFACE}} (wg-quick)"

depend() {
    need net
    use dns
}

start() {
    ebegin "Starting WireGuard interface {{WG_INTERFACE}}"
    wg-quick up {{WG_INTERFACE}}
    eend $?
}

stop() {
    ebegin "Stopping WireGuard interface {{WG_INTERFACE}}"
    wg-quick down {{WG_INTERFACE}}
    eend $?
}
