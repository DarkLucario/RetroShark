#!/system/bin/sh
set -eu

BASE=/data/local/tmp/retroshark-root-bridge
BIN=$BASE/retroshark-memory
SOCK=$BASE/bridge.sock
PIDFILE=$BASE/bridge.pid
PKG=com.retroshark.app

APP_UID=$(cmd package list packages -U "$PKG" | awk -F'uid:' 'NR==1 {print $2}')
case "$APP_UID" in ''|*[!0-9]*) echo 'RetroShark is not installed.'; exit 1 ;; esac

mkdir -p "$BASE"

if [ -r "$PIDFILE" ]; then
  OLD=$(cat "$PIDFILE" 2>/dev/null || true)
  if [ -n "$OLD" ] && [ -r "/proc/$OLD/cmdline" ]; then
    CMD=$(tr '\000' ' ' < "/proc/$OLD/cmdline" 2>/dev/null || true)
    case "$CMD" in
      *"retroshark-memory rootbridge $SOCK"*)
        if [ "${1:-}" = "stop" ]; then
          kill -TERM "$OLD" 2>/dev/null || true
          rm -f "$PIDFILE" "$SOCK"
          echo "RetroShark root bridge stopped."
          exit 0
        fi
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

if [ "${1:-}" = "stop" ]; then
  echo "RetroShark root bridge is not running."
  exit 0
fi

APP_HELPER="/data/user/0/$PKG/files/retroshark-memory"
DL_HELPER="/sdcard/Download/retroshark-memory"
TMP_BIN="$BIN.tmp"

if [ -r "$APP_HELPER" ]; then
  cp "$APP_HELPER" "$TMP_BIN"
elif [ -r "$DL_HELPER" ]; then
  cp "$DL_HELPER" "$TMP_BIN"
else
  APK=$(pm path "$PKG" 2>/dev/null | sed -n 's/^package://p' | head -n 1 || true)
  if [ -n "$APK" ] && command -v unzip >/dev/null 2>&1; then
    unzip -p "$APK" assets/retroshark-memory > "$TMP_BIN" 2>/dev/null || rm -f "$TMP_BIN"
  fi
fi

if [ ! -s "$TMP_BIN" ]; then
  rm -f "$TMP_BIN"
  echo "Open RetroShark once (to unpack its helper) or place retroshark-memory in /sdcard/Download, then run this script again."
  exit 1
fi

mv -f "$TMP_BIN" "$BIN"
chmod 755 "$BIN"
rm -f "$SOCK"
nohup "$BIN" rootbridge "$SOCK" "$APP_UID" >/dev/null 2>&1 </dev/null &
BRIDGE_PID=$!
echo "$BRIDGE_PID" > "$PIDFILE"

N=0
while [ ! -S "$SOCK" ] && [ "$N" -lt 50 ]; do sleep 0.1; N=$((N+1)); done
if [ ! -S "$SOCK" ]; then
  rm -f "$PIDFILE"
  echo 'Root bridge did not start; check Thor/Odin script-runner logs.'
  exit 1
fi

chown "$APP_UID:$APP_UID" "$SOCK"
chmod 600 "$SOCK"
chmod 0711 "$BASE"
echo "RetroShark root bridge ready (app UID $APP_UID). Open RetroShark now."
