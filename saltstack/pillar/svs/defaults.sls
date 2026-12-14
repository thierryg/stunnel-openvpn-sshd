# pillar/svs/defaults.sls — no secret here (secrets: svs/secrets.sls, GPG-encrypted).
svs:
  install_method: git            # git | file (file.recurse from salt://svs-framework)
  git_repo: https://github.com/thierryg/stunnel-openvpn-sshd.git
  version: v0.1.0                # pinned tag or commit
  vpn_type: openvpn
  modules: [certificates, firewall, stunnel, openvpn, openssh, users, security, accesstrail]
  # SSH and firewall changes can cut administrative access: set True only after a
  # test=True review, with an open session.
  confirm_critical: false
  environment: {}
  config:
    defaults.conf:
      VPN_TYPE: openvpn
      FIREWALL_PROFILE: standard
    pki.conf:
      PKI_ORG: Example Org
    accesstrail.conf:
      ACCESS_RETENTION_DAYS: 180
  backup_recipients: []          # age PUBLIC keys (age1...)
  pki_protect_root: false        # true: needs svs:secrets:pki_root_passphrase (encrypted pillar)
