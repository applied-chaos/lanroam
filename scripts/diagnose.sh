#!/bin/sh
# Collects daemon and network state into one redacted file; --redact filters stdin (for tests).
# Run with sudo for the full picture.
set -u

LOG_LINES=${LANROAM_DIAG_LOG_LINES:-500}

redact() {
  # Case-insensitive by hand: BSD sed has no I flag.
  kw='[Pp][Rr][Ii][Vv][Aa][Tt][Ee]|[Pp][Rr][Ee][Ss][Hh][Aa][Rr][Ee][Dd]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Tt][Oo][Kk][Ee][Nn]|[Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[Pp][Aa][Ss][Ss][Ww][Dd]|[Pp][Ss][Kk]|[Kk][Ee][Mm]|[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn]|[Aa][Pp][Ii]_[Kk][Ee][Yy]|[Aa][Pp][Ii]-[Kk][Ee][Yy]|[Aa][Pp][Ii][Kk][Ee][Yy]|[Cc][Rr][Ee][Dd][Ee][Nn][Tt][Ii][Aa][Ll]|[Ss][Ii][Gg][Nn][Aa][Tt][Uu][Rr][Ee]|[Cc][Oo][Oo][Kk][Ii][Ee]|[Ss][Ee][Ss][Ss][Ii][Oo][Nn]|[Rr][Ee][Ff][Rr][Ee][Ss][Hh]|[Cc][Oo][Dd][Ee]'
  cookie='([Ss][Ee][Tt]-)?[Cc][Oo][Oo][Kk][Ii][Ee]'
  auth='[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn]'
  bearer='[Bb][Ee][Aa][Rr][Ee][Rr]'
  sed -E \
    -e 's/(lr[a-z]_)[A-Za-z0-9_-]+/\1[REDACTED]/g' \
    -e "s/(${cookie}[\"']?[[:space:]]*(=>|[:=])[[:space:]]*).*/\\1[REDACTED]/" \
    -e "s/(${auth}[\"']?[[:space:]]*(=>|[:=])[[:space:]]*[\"']?)[A-Za-z]+[[:space:]]+[^[:space:]\"']+/\\1[REDACTED]/" \
    -e "s/(${bearer}[[:space:]]+)[^[:space:]\"']+/\\1[REDACTED]/g" \
    -e "s/([\"']?[A-Za-z0-9_.-]*($kw)[A-Za-z0-9_.-]*[\"']?[[:space:]]*(=>|[:=])[[:space:]]*)(\"[^\"]*\"|'[^']*'|[^[:space:],}\"']+)/\\1[REDACTED]/g" \
    -e "s/(--?[A-Za-z0-9_-]*($kw)[A-Za-z0-9_-]*[[:space:]]+)[^-[:space:]][^[:space:]]*/\\1[REDACTED]/g" \
    -e 's/[A-Za-z0-9+\/]{43}=/[REDACTED-KEY]/g' \
    -e 's/[0-9a-fA-F]{40,}/[REDACTED-HEX]/g' \
    -e 's/[A-Za-z0-9+\/]{48,}={0,2}/[REDACTED-BLOB]/g'
}

if [ "${1:-}" = "--redact" ]; then redact; exit 0; fi

have() { command -v "$1" >/dev/null 2>&1; }
section() { printf '\n===== %s =====\n' "$1"; }
run() {
  section "$*"
  if ! have "$1"; then echo "(not installed)"; return; fi
  "$@" 2>&1 || echo "(exit status $?)"
}
tail_file() {
  section "tail -n $LOG_LINES $1"
  if [ -r "$1" ]; then tail -n "$LOG_LINES" "$1" 2>&1; else echo "(missing or unreadable; try sudo)"; fi
}

collect_common() {
  echo "LANRoam diagnostics, $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  echo "user: $(id -un) (uid $(id -u))$([ "$(id -u)" -ne 0 ] && echo ', not root: some sections will be limited')"
  run uname -a
  run lanroam version
  run lanroam status
}

collect_darwin() {
  run sw_vers
  run netstat -rn
  run scutil --dns
  run ifconfig -a
  run netstat -ib
  run networksetup -listallnetworkservices
  run ndp -rn
  run launchctl print system/com.lanroam.lanroamd
  run pgrep -lf lanroamd
  run ls -l /Library/LaunchDaemons/com.lanroam.lanroamd.plist
  run ls -l "/Library/Application Support/LANRoam"
  tail_file /var/log/lanroamd.log
}

collect_linux() {
  [ -r /etc/os-release ] && { section "/etc/os-release"; cat /etc/os-release; }
  run ip -br addr
  run ip -d link show lanroam0
  run ip -d link show lanroam-vx
  run ip route show table all
  run ip -6 route
  run ip rule
  run bridge fdb show dev lanroam-vx
  run resolvectl status
  section "/etc/resolv.conf"; cat /etc/resolv.conf 2>&1
  run wg show lanroam0
  run systemctl status lanroamd --no-pager
  run systemctl is-enabled lanroamd
  run ls -l /var/lib/lanroam
  section "journalctl -u lanroamd -n $LOG_LINES"
  if have journalctl; then journalctl -u lanroamd -n "$LOG_LINES" --no-pager 2>&1; else echo "(journalctl not installed)"; fi
}

# A new folder, mode 0700: nobody else can plant or read a file in it. Under sudo /tmp is one the user can reach.
dir=$(mktemp -d /tmp/lanroam-diagnostics.XXXXXX) || exit 1
OUT=$dir/lanroam-diagnostics.txt
umask 077
{
  collect_common
  case "$(uname -s)" in
    Darwin) collect_darwin ;;
    Linux) collect_linux ;;
    *) echo "unsupported OS: $(uname -s)" ;;
  esac
} 2>&1 | redact > "$OUT"
# The file goes first: once the folder is the user's, they could swap what is in it.
[ -n "${SUDO_USER:-}" ] && chown "$SUDO_USER" "$OUT" "$dir"

echo "Diagnostics written to $OUT"
echo "Secrets (keys, tokens) are redacted; IP addresses and host names are not. Review before sharing."
