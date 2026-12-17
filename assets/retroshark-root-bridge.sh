#!/system/bin/sh
# RetroShark root bridge for devices with a built-in "Run script as Root" setting (AYN Thor / Odin).
# Shipped inside the APK. The one-line tools/retroshark-root-bridge.sh unpacks and runs this file, because
# the AYN runner sends every line of the picked script to a separate shell.
# usage: retroshark-root-bridge.sh [stop]
set -eu
umask 077
PKG=com.retroshark.app
BASE=/data/local/tmp/retroshark-root-bridge
BIN=$BASE/retroshark-memory
NEW=$BASE/retroshark-memory.new
SOCK=$BASE/bridge.sock
PIDFILE=$BASE/bridge.pid

# Close the settings window that ran this script (either screen). Only called on success, so an open
# settings page means the bridge did not start.
close_settings() {
  sleep 1
  for ID in $(am stack list 2>/dev/null | awk '/^RootTask id=/{split($2,a,"=");id=a[2]} /topActivity=ComponentInfo[{]com[.]odin[.]settings\//{print id}'); do
    am stack remove "$ID" >/dev/null 2>&1 || true
  done
  return 0
}

# PID of the running bridge, or nothing.
running() {
  [ -r "$PIDFILE" ] || return 0
  OLD=$(cat "$PIDFILE" 2>/dev/null || true)
  [ -n "$OLD" ] && [ -r "/proc/$OLD/cmdline" ] || return 0
  case "$(tr '\000' ' ' < "/proc/$OLD/cmdline" 2>/dev/null || true)" in
    *"retroshark-memory rootbridge $SOCK"*) echo "$OLD" ;;
  esac
}

stop_bridge() {
  kill -TERM "$1" 2>/dev/null || true
  N=0
  while [ -d "/proc/$1" ] && [ "$N" -lt 30 ]; do sleep 0.1; N=$((N+1)); done
}

mkdir -p "$BASE"
PID=$(running)

if [ "${1:-}" = stop ]; then
  if [ -n "$PID" ]; then stop_bridge "$PID"; fi
  rm -f "$PIDFILE" "$SOCK"
  echo 'RetroShark root bridge stopped.'
  close_settings
  exit 0
fi

APP_UID=$(cmd package list packages -U "$PKG" | awk -F'uid:' -v p="package:$PKG " 'index($0,p)==1 {print $2; exit}')
case "$APP_UID" in ''|*[!0-9]*) echo 'RetroShark is not installed.'; exit 1 ;; esac

# The helper always comes from the installed APK, so the bridge and the app are the same version.
APK=${RETROSHARK_APK:-$(pm path "$PKG" | head -n 1 | cut -d: -f2)}
rm -f "$NEW"
unzip -p "$APK" assets/retroshark-memory > "$NEW"
if [ ! -s "$NEW" ]; then rm -f "$NEW"; echo 'Could not read the RetroShark APK.'; exit 1; fi

if [ -n "$PID" ] && [ -S "$SOCK" ] && cmp -s "$NEW" "$BIN"; then
  rm -f "$NEW"
  echo "RetroShark root bridge is already running (app UID $APP_UID)."
else
  if [ -n "$PID" ]; then stop_bridge "$PID"; fi
  rm -f "$PIDFILE" "$SOCK"
  chmod 755 "$NEW"
  mv -f "$NEW" "$BIN"
  nohup "$BIN" rootbridge "$SOCK" "$APP_UID" >/dev/null 2>&1 </dev/null &
  echo "$!" > "$PIDFILE"
  N=0
  while [ ! -S "$SOCK" ] && [ "$N" -lt 50 ]; do sleep 0.1; N=$((N+1)); done
  if [ ! -S "$SOCK" ]; then rm -f "$PIDFILE"; echo 'The root bridge did not start.'; exit 1; fi
  echo "RetroShark root bridge is ready (app UID $APP_UID). Open RetroShark now."
fi
# Only the RetroShark app may open the socket.
chown "$APP_UID:$APP_UID" "$SOCK"
chmod 0600 "$SOCK"
chmod 0711 "$BASE"
close_settings
