#!/sbin/openrc-run
# Managed by stunnel-vpn-ssh. Generic OpenRC service (syntax-checked, not integration tested).
description="{{SVC_DESC}}"
command="{{SVC_BIN}}"
command_args="{{SVC_ARGS}}"
pidfile="{{SVC_PIDFILE}}"
extra_started_commands="reload"

depend() {
    need net
    after firewall
}

start_pre() {
    umask 077
    checkpath -d -m 0750 -o {{SVC_RUN_OWNER_USER}}:{{SVC_RUN_OWNER_GROUP}} {{SVC_RUNDIR}}
}

reload() {
    ebegin "Reloading ${RC_SVCNAME}"
    start-stop-daemon --signal HUP --pidfile "${pidfile}"
    eend $?
}
