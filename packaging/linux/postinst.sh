#!/bin/sh
set -e
getent group lanroam >/dev/null || groupadd --system lanroam
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  systemctl enable lanroamd
  # lanroamd reconnects the last Network when it starts.
  systemctl try-restart lanroamd
  # try-restart skips a service that is not running, so a fresh install would stay down until reboot.
  systemctl is-active --quiet lanroamd || systemctl start lanroamd
fi
