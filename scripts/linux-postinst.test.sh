#!/bin/sh
# Tests packaging/linux/postinst.sh against stubbed getent, groupadd and systemctl.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
script=$root/packaging/linux/postinst.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin" "$tmp/systemd"

cat > "$tmp/bin/getent" <<'STUB'
#!/bin/sh
echo "getent $*" >> "$CALLS"
[ "${GROUP_EXISTS:-1}" = "1" ]
STUB
cat > "$tmp/bin/groupadd" <<'STUB'
#!/bin/sh
echo "groupadd $*" >> "$CALLS"
STUB
cat > "$tmp/bin/systemctl" <<'STUB'
#!/bin/sh
echo "systemctl $*" >> "$CALLS"
if [ "$1" = "is-active" ]; then
  [ "${ACTIVE:-0}" = "1" ]
fi
STUB
chmod +x "$tmp"/bin/*
export PATH="$tmp/bin:$PATH" CALLS="$tmp/calls" LANROAM_SYSTEMD_DIR="$tmp/systemd"

fail() { echo "linux-postinst: $1" >&2; cat "$CALLS" >&2; exit 1; }
run() { : > "$CALLS"; sh "$script" "$@"; }
has() { grep -qx "$1" "$CALLS"; }

# deb fresh install creates the group when missing, enables and starts lanroamd.
GROUP_EXISTS=0 ACTIVE=0 run configure
has "groupadd --system lanroam" || fail "deb fresh install did not create group"
has "systemctl daemon-reload" || fail "deb fresh install did not reload systemd"
has "systemctl enable lanroamd" || fail "deb fresh install did not enable lanroamd"
has "systemctl start lanroamd" || fail "deb fresh install did not start lanroamd"
! has "systemctl try-restart lanroamd" || fail "deb fresh install called try-restart"

# deb fresh install with explicit empty previous version behaves identically.
GROUP_EXISTS=1 ACTIVE=0 run configure ""
has "systemctl enable lanroamd" || fail "deb fresh install (empty \$2) did not enable lanroamd"
has "systemctl start lanroamd" || fail "deb fresh install (empty \$2) did not start lanroamd"
! has "groupadd --system lanroam" || fail "recreated existing group"

# deb upgrade only try-restarts so a stopped daemon stays stopped.
GROUP_EXISTS=1 ACTIVE=0 run configure 0.2.0
has "systemctl daemon-reload" || fail "deb upgrade did not reload systemd"
has "systemctl try-restart lanroamd" || fail "deb upgrade did not try-restart lanroamd"
! has "systemctl start lanroamd" || fail "deb upgrade started a stopped daemon"
! has "systemctl enable lanroamd" || fail "deb upgrade re-enabled lanroamd"

# deb abort-upgrade must not start a stopped daemon.
GROUP_EXISTS=1 ACTIVE=0 run abort-upgrade 0.3.0
has "systemctl try-restart lanroamd" || fail "deb abort-upgrade did not try-restart"
! has "systemctl start lanroamd" || fail "deb abort-upgrade started a stopped daemon"

# rpm fresh install ($1 = 1) enables and starts lanroamd.
GROUP_EXISTS=1 ACTIVE=0 run 1
has "systemctl daemon-reload" || fail "rpm fresh install did not reload systemd"
has "systemctl enable lanroamd" || fail "rpm fresh install did not enable lanroamd"
has "systemctl start lanroamd" || fail "rpm fresh install did not start lanroamd"
! has "systemctl try-restart lanroamd" || fail "rpm fresh install called try-restart"

# rpm upgrade ($1 >= 2) only try-restarts so a stopped daemon stays stopped.
for n in 2 3; do
  GROUP_EXISTS=1 ACTIVE=0 run "$n"
  has "systemctl daemon-reload" || fail "rpm upgrade ($n) did not reload systemd"
  has "systemctl try-restart lanroamd" || fail "rpm upgrade ($n) did not try-restart lanroamd"
  ! has "systemctl start lanroamd" || fail "rpm upgrade ($n) started a stopped daemon"
  ! has "systemctl enable lanroamd" || fail "rpm upgrade ($n) re-enabled lanroamd"
done

# Host without systemd skips all systemctl calls.
LANROAM_SYSTEMD_DIR="$tmp/absent" GROUP_EXISTS=1 run configure
! grep -q '^systemctl ' "$CALLS" || fail "called systemctl without systemd"

echo "ok   linux postinst"
