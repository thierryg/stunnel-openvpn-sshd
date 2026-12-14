#!/usr/bin/env bats
load helpers
setup() { svs_setup; F="$BATS_TEST_DIRNAME/fixtures/os-release"; }

detect() { SVS_OS_RELEASE="$F/$1" os_detect; echo "$OS_FAMILY $OS_PKG_MGR $OS_SUPPORT"; }

@test "Debian family" {
    [ "$(detect debian-12)" = "debian apt supported" ]
    [ "$(detect ubuntu-24.04)" = "debian apt supported" ]
    [ "$(detect linuxmint-22)" = "debian apt supported" ]
    [ "$(detect debian-10)" = "debian apt unsupported" ]
    [ "$(detect ubuntu-23.10)" = "debian apt unsupported" ]
}
@test "Red Hat family" {
    [ "$(detect rhel-9)" = "redhat dnf supported" ]
    [ "$(detect rocky-8)" = "redhat dnf supported" ]
    [ "$(detect almalinux-10)" = "redhat dnf supported" ]
    [ "$(detect fedora-41)" = "redhat dnf supported" ]
    [ "$(detect centos-7)" = "redhat yum unsupported" ]
}
@test "SUSE, Arch, Gentoo, Alpine" {
    [ "$(detect opensuse-leap-15.6)" = "suse zypper supported" ]
    [ "$(detect sles-15)" = "suse zypper supported" ]
    [ "$(detect arch)" = "arch pacman supported" ]
    [ "$(detect endeavouros)" = "arch pacman supported" ]
    [ "$(detect gentoo)" = "gentoo emerge limited" ]
    [ "$(detect alpine-3.20)" = "alpine apk limited" ]
}
@test "unsupported distributions are reported, never pretended supported" {
    [ "$(detect nixos)" = "nixos nix unsupported" ]
    [ "$(detect slackware)" = "slackware slackpkg unsupported" ]
    [ "$(detect unknown-distro)" = "unknown unknown unsupported" ]
    SVS_OS_RELEASE="$F/nixos" os_detect
    run os_require_supported
    [ "$status" -eq 65 ]
    [[ $output == *"declarative"* ]]
}
@test "package name mapping per family" {
    SVS_OS_RELEASE="$F/debian-12" os_detect;  [ "$(pkg_name stunnel)" = stunnel4 ]
    SVS_OS_RELEASE="$F/rhel-9" os_detect;     [ "$(pkg_name stunnel)" = stunnel ]
    SVS_OS_RELEASE="$F/arch" os_detect;       [ "$(pkg_name openssh)" = openssh ]
    SVS_OS_RELEASE="$F/gentoo" os_detect;     [ "$(pkg_name openvpn)" = net-vpn/openvpn ]
}
@test "init system override and service names" {
    SVS_INIT=openrc run svc_detect_init; [ "$output" = openrc ]
    SVS_OS_RELEASE="$F/debian-12" os_detect
    SVS_INIT=systemd run svc_unit_name sshd; [ "$output" = ssh ]
    SVS_OS_RELEASE="$F/rhel-9" os_detect
    SVS_INIT=systemd run svc_unit_name sshd; [ "$output" = sshd ]
    SVS_INIT=systemd run svc_unit_name openvpn-server svs; [ "$output" = openvpn-server@svs ]
    SVS_INIT=sysv run svc_unit_name openvpn-server; [ "$output" = openvpn-svs ]
    SVS_INIT=sysv run svc_unit_name stunnel; [ "$output" = stunnel-svs ]
}
@test "unsupported init systems are refused for service actions" {
    SVS_INIT=s6 run svc_start foo
    [ "$status" -eq 65 ]
}
