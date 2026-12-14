---
# salt/top.sls — assign STUNNEL-VPN-SSH states by grain "roles".
#   salt 'vpn01*' grains.append roles svs-pki
#   salt 'vpn01*' grains.append roles vpn-server
base:
  'roles:svs-pki':
    - match: grain
    - svs.pki
  'roles:vpn-server':
    - match: grain
    - svs.firewall
    - svs.stunnel
    - svs.openvpn
    - svs.wireguard
    - svs.openssh
    - svs.users
    - svs.accesstrail
