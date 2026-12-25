#!/bin/sh
set -e
# deb passes "remove" or "upgrade"; rpm passes 0 (erase) or 1 (upgrade).
case "$1" in
  remove | 0)
    if [ -d /run/systemd/system ]; then systemctl disable --now lanroamd || true; fi
    ;;
esac
