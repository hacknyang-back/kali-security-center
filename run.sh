#!/usr/bin/env bash
# Start KSC as the current (non-root) user. Options: --stop, --restart, --reset-password
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" -eq 0 ] && { echo "Do not run KSC as root. Run ./run.sh as a normal user."; exit 1; }
[ -x .venv/bin/python ] || { echo "Run ./install.sh first."; exit 1; }
DATA="${KSC_DATA:-$HOME/.local/share/ksc}"; mkdir -p "$DATA"; PID="$DATA/ksc.pid"
running() { [ -f "$PID" ] && kill -0 "$(cat "$PID")" 2>/dev/null; }
case "${1:-}" in
  --reset-password) exec .venv/bin/python -m ksc --reset-password ;;
  --stop|--restart)
    if running; then
      kill "$(cat "$PID")"
      for _ in $(seq 40); do running || break; sleep 0.25; done  # shutdown stops running tools first (up to ~5s)
      echo "KSC stopped."
    fi; rm -f "$PID"
    [ "$1" = --stop ] && exit 0 ;;
  "") ;;
  *) echo "usage: ./run.sh [--stop|--restart|--reset-password]"; exit 2 ;;
esac
case "${1:-}" in
  "") if running; then echo "KSC is already running (pid $(cat "$PID")). Use ./run.sh --restart"; exit 0; fi ;;
esac
echo $$ > "$PID"
exec .venv/bin/python -m ksc
