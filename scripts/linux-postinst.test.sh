#!/bin/sh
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

test_deb_fresh_install() {
  GROUP_EXISTS=0 ACTIVE=0 run configure
  has "groupadd --system lanroam" || fail "deb fresh install did not create group"
  has "systemctl daemon-reload" || fail "deb fresh install did not reload systemd"
  has "systemctl enable lanroamd" || fail "deb fresh install did not enable lanroamd"
  has "systemctl start lanroamd" || fail "deb fresh install did not start lanroamd"
  ! has "systemctl try-restart lanroamd" || fail "deb fresh install called try-restart"
}

test_deb_fresh_install_empty_prev_version() {
  GROUP_EXISTS=1 ACTIVE=0 run configure ""
  has "systemctl enable lanroamd" || fail "deb fresh install (empty \$2) did not enable lanroamd"
  has "systemctl start lanroamd" || fail "deb fresh install (empty \$2) did not start lanroamd"
  ! has "groupadd --system lanroam" || fail "recreated existing group"
}

test_deb_upgrade_keeps_stopped_daemon_stopped() {
  GROUP_EXISTS=1 ACTIVE=0 run configure 0.2.0
  has "systemctl daemon-reload" || fail "deb upgrade did not reload systemd"
  has "systemctl try-restart lanroamd" || fail "deb upgrade did not try-restart lanroamd"
  ! has "systemctl start lanroamd" || fail "deb upgrade started a stopped daemon"
  ! has "systemctl enable lanroamd" || fail "deb upgrade re-enabled lanroamd"
}

test_deb_abort_upgrade_keeps_stopped_daemon_stopped() {
  GROUP_EXISTS=1 ACTIVE=0 run abort-upgrade 0.3.0
  has "systemctl try-restart lanroamd" || fail "deb abort-upgrade did not try-restart"
  ! has "systemctl start lanroamd" || fail "deb abort-upgrade started a stopped daemon"
}

test_rpm_fresh_install() {
  GROUP_EXISTS=1 ACTIVE=0 run 1
  has "systemctl daemon-reload" || fail "rpm fresh install did not reload systemd"
  has "systemctl enable lanroamd" || fail "rpm fresh install did not enable lanroamd"
  has "systemctl start lanroamd" || fail "rpm fresh install did not start lanroamd"
  ! has "systemctl try-restart lanroamd" || fail "rpm fresh install called try-restart"
}

test_rpm_upgrade_keeps_stopped_daemon_stopped() {
  for n in 2 3; do
    GROUP_EXISTS=1 ACTIVE=0 run "$n"
    has "systemctl daemon-reload" || fail "rpm upgrade ($n) did not reload systemd"
    has "systemctl try-restart lanroamd" || fail "rpm upgrade ($n) did not try-restart lanroamd"
    ! has "systemctl start lanroamd" || fail "rpm upgrade ($n) started a stopped daemon"
    ! has "systemctl enable lanroamd" || fail "rpm upgrade ($n) re-enabled lanroamd"
  done
}

test_host_without_systemd_skips_systemctl() {
  LANROAM_SYSTEMD_DIR="$tmp/absent" GROUP_EXISTS=1 run configure
  ! grep -q '^systemctl ' "$CALLS" || fail "called systemctl without systemd"
}

test_deb_fresh_install
test_deb_fresh_install_empty_prev_version
test_deb_upgrade_keeps_stopped_daemon_stopped
test_deb_abort_upgrade_keeps_stopped_daemon_stopped
test_rpm_fresh_install
test_rpm_upgrade_keeps_stopped_daemon_stopped
test_host_without_systemd_skips_systemctl

echo "ok   linux postinst"
