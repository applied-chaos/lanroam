#!/bin/sh
set -e
getent group lanroam >/dev/null || groupadd --system lanroam
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  systemctl enable lanroamd
  systemctl restart lanroamd
fi
