#!/bin/sh
# Managed by stunnel-vpn-ssh. Generic SysV/LSB service (start-stop-daemon).
### BEGIN INIT INFO
# Provides:          {{SVC_NAME}}
# Required-Start:    $network $remote_fs $syslog
# Required-Stop:     $network $remote_fs $syslog
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: {{SVC_DESC}}
### END INIT INFO

NAME={{SVC_NAME}}
DAEMON={{SVC_BIN}}
PIDFILE={{SVC_PIDFILE}}
# match on the process name as well: the PID file may belong to the unprivileged service
# account, and /proc/PID/exe of a daemon that changed its uid is not always readable
PNAME=$(basename "$DAEMON" | cut -c1-15)
# private files (PID, management socket, status) created by the daemon
umask 077

case "$1" in
    start)
        install -d -m 0750 -o {{SVC_RUN_OWNER_USER}} -g {{SVC_RUN_OWNER_GROUP}} {{SVC_RUNDIR}}
        start-stop-daemon --start --quiet --oknodo --pidfile "$PIDFILE" --exec "$DAEMON" -- {{SVC_ARGS}}
        ;;
    stop)
        start-stop-daemon --stop --quiet --oknodo --retry TERM/10/KILL/5 --pidfile "$PIDFILE" --name "$PNAME"
        rm -f "$PIDFILE"
        ;;
    reload|force-reload)
        start-stop-daemon --stop --signal HUP --quiet --pidfile "$PIDFILE" --name "$PNAME"
        ;;
    restart)
        "$0" stop
        "$0" start
        ;;
    status)
        if start-stop-daemon --status --pidfile "$PIDFILE" --name "$PNAME"; then
            echo "$NAME is running"; exit 0
        fi
        echo "$NAME is not running"; exit 3
        ;;
    *)
        echo "Usage: $0 {start|stop|reload|restart|status}" >&2
        exit 2
        ;;
esac
exit $?
