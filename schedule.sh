#!/bin/bash
# Install / remove the CyberWatch daily morning job (macOS launchd).
#   ./schedule.sh install [HH:MM]   default 07:00 local time
#   ./schedule.sh uninstall
#   ./schedule.sh run-now           trigger the scheduled job immediately
#   ./schedule.sh status
# If the Mac is asleep at the scheduled time, launchd runs the job when it wakes.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
LABEL="com.cyberwatch.daily"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
DOMAIN="gui/$(id -u)"
PY="$(command -v python3)"

case "${1:-install}" in
  install)
    TIME="${2:-07:00}"; HOUR=$((10#${TIME%%:*})); MIN=$((10#${TIME##*:}))
    mkdir -p "$DIR/logs" "$HOME/Library/LaunchAgents"
    cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>$PY</string>
    <string>$DIR/cyberwatch.py</string>
    <string>--notify</string>
  </array>
  <key>WorkingDirectory</key><string>$DIR</string>
  <key>StartCalendarInterval</key>
  <dict><key>Hour</key><integer>$HOUR</integer><key>Minute</key><integer>$MIN</integer></dict>
  <key>StandardOutPath</key><string>$DIR/logs/cyberwatch.log</string>
  <key>StandardErrorPath</key><string>$DIR/logs/cyberwatch.log</string>
  <key>ProcessType</key><string>Background</string>
</dict>
</plist>
EOF
    launchctl bootout "$DOMAIN/$LABEL" 2>/dev/null || true
    launchctl bootstrap "$DOMAIN" "$PLIST"
    printf 'Scheduled daily at %02d:%02d. Dashboard: %s/output/index.html\n' "$HOUR" "$MIN" "$DIR"
    ;;
  uninstall)
    launchctl bootout "$DOMAIN/$LABEL" 2>/dev/null || true
    rm -f "$PLIST"; echo "Removed $LABEL" ;;
  run-now)
    launchctl kickstart "$DOMAIN/$LABEL"; echo "Started; follow progress with: tail -f \"$DIR/logs/cyberwatch.log\"" ;;
  status)
    launchctl print "$DOMAIN/$LABEL" | grep -E "state|last exit|program|Hour|Minute" || echo "Not installed" ;;
  *) echo "usage: $0 install [HH:MM] | uninstall | run-now | status"; exit 1 ;;
esac
