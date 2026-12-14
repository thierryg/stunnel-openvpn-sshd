# pillar/svs/users.sls — identities managed on the PKI minion (public material only).
svs:
  identities: []
  # - name: alice
  #   vpn: openvpn                  # openvpn | wireguard | none
  #   state: present                # present | revoked
  #   csr_source: salt://svs-identities/alice.csr      # key stays on the client
  #   ssh_pubkey_source: salt://svs-identities/alice.pub
  #   principals: alice
  #   validity: "+8h"
  #   client_host: laptop-01
  # - name: bob
  #   state: revoked
  #   reason: keyCompromise
