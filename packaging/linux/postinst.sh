#!/bin/sh
set -e
getent group lanroam >/dev/null || groupadd --system lanroam
if [ -d "${LANROAM_SYSTEMD_DIR:-/run/systemd/system}" ]; then
  systemctl daemon-reload
  # deb passes "configure" with empty $2 on fresh install; rpm passes "1".
  case "${1:-}:${2:-}" in
    configure: | 1:)
      systemctl enable lanroamd
      systemctl start lanroamd
      ;;
    *)
      # Upgrades only try-restart so a stopped daemon stays stopped.
      systemctl try-restart lanroamd
      ;;
  esac
fi
