---
# pillar/top.sls
base:
  '*':
    - svs.defaults
  'roles:svs-pki':
    - match: grain
    - svs.users
    # - svs.secrets          # GPG-encrypted (see secrets.sls.example)
