#!/bin/sh
# Managed by stunnel-vpn-ssh. runit service (foreground; syntax-checked, not integration tested).
exec 2>&1
umask 077
install -d -m 0750 -o {{SVC_RUN_OWNER_USER}} -g {{SVC_RUN_OWNER_GROUP}} {{SVC_RUNDIR}}
exec {{SVC_BIN}} {{SVC_ARGS}}
