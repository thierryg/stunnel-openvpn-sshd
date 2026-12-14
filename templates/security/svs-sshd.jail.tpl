# Managed by stunnel-vpn-ssh (security module).
[sshd]
enabled  = true
port     = {{SSH_PORT}}
backend  = {{F2B_BACKEND}}
maxretry = {{F2B_MAXRETRY}}
findtime = {{F2B_FINDTIME}}
bantime  = {{F2B_BANTIME}}
ignoreip = {{F2B_IGNOREIP}}
{{#IF HAS_BANACTION}}
banaction = {{F2B_BANACTION}}
banaction_allports = {{F2B_BANACTION_ALL}}
{{/IF HAS_BANACTION}}
