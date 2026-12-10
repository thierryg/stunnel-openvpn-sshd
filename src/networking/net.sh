#!/usr/bin/env bash
# src/networking/net.sh — read-only network helpers.

net_interfaces()       { ip -o link show 2>/dev/null | awk -F': ' '{sub(/@.*/, "", $2); print $2}'; }
net_iface_exists()     { ip link show dev "$1" >/dev/null 2>&1; }
net_addresses()        { ip -o addr show 2>/dev/null | awk '{print $2, $3, $4}'; }
net_iface_addr4()      { ip -o -4 addr show dev "$1" 2>/dev/null | awk '{print $4}' | head -n1; }
net_default_iface()    { ip -o route show default 2>/dev/null | awk '{for (i=1;i<NF;i++) if ($i=="dev") print $(i+1)}' | head -n1; }
net_default_gateway()  { ip -o route show default 2>/dev/null | awk '{for (i=1;i<NF;i++) if ($i=="via") print $(i+1)}' | head -n1; }
net_routes()           { ip route show 2>/dev/null; ip -6 route show 2>/dev/null; }

# net_port_in_use PROTO PORT [ADDR] — 0 if something listens there
net_port_in_use() {
    local proto="$1" port="$2" addr="${3:-}" flag
    case "$proto" in tcp) flag=-ltnH ;; udp) flag=-lunH ;; *) return 2 ;; esac
    ss "$flag" 2>/dev/null | awk -v p=":$port" -v a="$addr" '
        { n=split($4, x, ":"); local=$4 }
        local ~ p"$" && (a == "" || index(local, a) == 1 || index(local, "*:") == 1 || index(local, "0.0.0.0:") == 1 || index(local, "[::]:") == 1) { found=1 }
        END { exit found ? 0 : 1 }'
}

# net_listener PROTO PORT — print the process listening (best effort)
net_listener() {
    local proto="$1" port="$2" flag
    case "$proto" in tcp) flag=-ltnpH ;; udp) flag=-lunpH ;; *) return 2 ;; esac
    ss "$flag" "sport = :$port" 2>/dev/null
}

# net_tcp_connect HOST PORT [TIMEOUT] — 0 if a TCP connection succeeds
net_tcp_connect() {
    local host="$1" port="$2" t="${3:-3}"
    # shellcheck disable=SC2016 # expanded by the inner bash
    timeout "$t" bash -c 'exec 3<>"/dev/tcp/$0/$1"' "$host" "$port" 2>/dev/null
}

net_ipv6_enabled() { [[ $(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo 1) == 0 ]]; }
