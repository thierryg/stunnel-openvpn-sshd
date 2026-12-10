#!/usr/bin/env bats
load helpers
setup() { svs_setup; }

@test "ports" {
    val_port 1; val_port 443; val_port 65535
    refute val_port 0; refute val_port 65536; refute val_port abc; refute val_port "443 "; refute val_port -1
}
@test "IPv4 addresses" {
    val_ipv4 10.0.0.1; val_ipv4 255.255.255.255
    refute val_ipv4 256.1.1.1; refute val_ipv4 1.2.3; refute val_ipv4 "1.2.3.4;rm"; refute val_ipv4 01.2.3.4.5
}
@test "IPv6 addresses" {
    val_ipv6 ::1; val_ipv6 fd99::1; val_ipv6 2001:db8::a:b
    refute val_ipv6 ":::1"; refute val_ipv6 "1::2::3"; refute val_ipv6 "fd99::g"; refute val_ipv6 10.0.0.1
}
@test "CIDR" {
    val_cidr 10.99.0.0/24; val_cidr fd99::/64; val_cidr 0.0.0.0/0
    refute val_cidr 10.0.0.0/33; refute val_cidr fd99::/129; refute val_cidr 10.0.0.0; refute val_cidr x/24
}
@test "identity names reject traversal and metacharacters" {
    val_name client01; val_name alice.laptop; val_name ops-1_a
    refute val_name ../etc; refute val_name "a b"; refute val_name '$(id)'; refute val_name -leading; refute val_name "a..b"; refute val_name ""
}
@test "interfaces, users, hostnames" {
    val_ifname wg0; val_ifname tun0; refute val_ifname "a/b"; refute val_ifname 0123456789abcdef
    val_username alice; refute val_username Root; refute val_username "a;b"
    val_hostname vpn.example.com; refute val_hostname "-bad.example"; refute val_hostname "a_b"
}
@test "ssh validity, tls version, choices, absolute paths" {
    val_ssh_validity +8h; val_ssh_validity +52w; val_ssh_validity 20260101:20270101; refute val_ssh_validity 8h
    val_tls_version TLSv1.3; refute val_tls_version TLSv1.1; refute val_tls_version SSLv3
    val_choice b a b c; refute val_choice d a b c
    val_abs_path /etc/ssh/sshd_config.d/10-svs.conf; refute val_abs_path relative/path; refute val_abs_path /etc/../shadow; refute val_abs_path "/tmp/a b"
}
@test "val_require exits with usage code on invalid input" {
    run val_require val_port 99999 "port"
    [ "$status" -eq 64 ]
}
