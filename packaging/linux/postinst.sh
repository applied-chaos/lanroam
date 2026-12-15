#!/bin/sh
set -e
getent group lanroam >/dev/null || groupadd --system lanroam
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  systemctl enable lanroamd
  # Restarting disconnects a live Network; run `lanroam up` again afterwards.
  systemctl try-restart lanroamd
  # try-restart skips a service that is not running, so a fresh install would stay down until reboot.
  systemctl is-active --quiet lanroamd || systemctl start lanroamd
  echo "lanroamd restarted if it was running; reconnect with: lanroam up"
fi
