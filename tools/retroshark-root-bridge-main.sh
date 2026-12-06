#!/system/bin/sh
set -eu
BASE=/data/local/tmp/retroshark-root-bridge
HELPER=/sdcard/Download/retroshark-memory
BIN=$BASE/retroshark-memory
SOCK=$BASE/bridge.sock
PIDFILE=$BASE/bridge.pid
mkdir -p "$BASE"
if [ -r "$PIDFILE" ]; then
  OLD=$(cat "$PIDFILE" 2>/dev/null || true)
  if [ -n "$OLD" ] && [ -r "/proc/$OLD/cmdline" ]; then
    CMD=$(tr '\000' ' ' < "/proc/$OLD/cmdline" 2>/dev/null || true)
    case "$CMD" in
      *"retroshark-memory rootbridge $SOCK"*)
        APP_UID=$(cmd package list packages -U com.retroshark.app | awk -F'uid:' 'NR==1 {print $2}')
        chmod 0711 "$BASE"
        chown "$APP_UID:$APP_UID" "$SOCK"
        chmod 0600 "$SOCK"
        echo "RetroShark root bridge already running for app UID $APP_UID."
        exit 0
        ;;
    esac
  fi
  rm -f "$PIDFILE" "$SOCK"
fi
if [ ! -r "$HELPER" ]; then
  echo 'Missing retroshark-memory in Download; copy it from the RetroShark package first.'
  exit 1
fi
APP_UID=$(cmd package list packages -U com.retroshark.app | awk -F'uid:' 'NR==1 {print $2}')
case "$APP_UID" in ''|*[!0-9]*) echo 'Could not resolve RetroShark app UID.'; exit 1 ;; esac
cp "$HELPER" "$BIN"
chmod 755 "$BIN"
rm -f "$SOCK"
nohup "$BIN" rootbridge "$SOCK" "$APP_UID" >/dev/null 2>&1 </dev/null &
BRIDGE_PID=$!
echo "$BRIDGE_PID" > "$PIDFILE"
N=0
while [ ! -S "$SOCK" ] && [ "$N" -lt 50 ]; do sleep 0.1; N=$((N+1)); done
if [ ! -S "$SOCK" ]; then
  rm -f "$PIDFILE"
  echo 'Root bridge did not start; check Thor script-runner logs.'
  exit 1
fi
chown "$APP_UID:$APP_UID" "$SOCK"
chmod 600 "$SOCK"
chmod 0711 "$BASE"
echo "RetroShark root bridge ready (app UID $APP_UID). Run this script again to stop it."
