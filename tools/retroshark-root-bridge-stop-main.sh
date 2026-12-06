#!/system/bin/sh
set -eu
BASE=/data/local/tmp/retroshark-root-bridge
SOCK=$BASE/bridge.sock
PIDFILE=$BASE/bridge.pid
if [ ! -r "$PIDFILE" ]; then echo 'RetroShark root bridge is not running.'; exit 0; fi
PID=$(cat "$PIDFILE")
CMD=$(tr '\000' ' ' < "/proc/$PID/cmdline" 2>/dev/null || true)
case "$CMD" in *"retroshark-memory rootbridge $SOCK"*) kill -TERM "$PID" 2>/dev/null || true ;; esac
sleep 1
rm -f "$PIDFILE" "$SOCK"
echo 'RetroShark root bridge stopped.'
