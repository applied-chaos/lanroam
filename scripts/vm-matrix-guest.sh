#!/bin/sh
# Runs inside one VM as root (driven by vm-matrix.sh). Env: REL VER ARCH RPMARCH HAVE_INSTALLERS DOCKER.
# shellcheck disable=SC2329 # functions are invoked through step
set -u
bad=0
step() { name=$1; shift; if "$@" >/tmp/step.log 2>&1; then echo "ok   $name"; else echo "FAIL $name"; sed 's/^/       /' /tmp/step.log | tail -15; bad=1; fi; }
have() { command -v "$1" >/dev/null 2>&1; }

if have dpkg; then kind=deb; pkg=lanroam_${VER}_${ARCH}.deb; else kind=rpm; pkg=lanroam-${VER}-1.${RPMARCH}.rpm; fi
cd /tmp || exit 1

install_client() {
  if [ "$HAVE_INSTALLERS" = 1 ]; then
    curl -fsS "$REL/client.sh" -o client.sh && LANROAM_RELEASE_URL=$REL sh client.sh
  elif [ "$kind" = deb ]; then
    curl -fsS "$REL/$pkg" -o "$pkg" && dpkg -i "$pkg"
  else
    curl -fsS "$REL/$pkg" -o "$pkg" && rpm -U "$pkg"
  fi
}
check_installed() {
  getent group lanroam && test -x /usr/bin/lanroam && test -x /usr/bin/lanroamd &&
    lanroam version | grep -q "$VER" && systemctl is-enabled lanroamd && { systemctl is-active lanroamd || { journalctl -u lanroamd --no-pager | tail -8; false; }; }
}
uninstall_client() {
  if [ "$kind" = deb ]; then dpkg -r lanroam; else rpm -e lanroam; fi && ! test -e /usr/bin/lanroamd
}

step "client install" install_client
step "client files, group, service active" check_installed
step "client reinstall is idempotent" install_client
step "client still active after reinstall" check_installed
step "client uninstall" uninstall_client

if [ "$HAVE_INSTALLERS" = 1 ]; then
  bridge() { curl -fsS "$REL/bridge.sh" -o bridge.sh && LANROAM_RELEASE_URL=$REL sh bridge.sh "$@"; }
  ip link show br0 >/dev/null 2>&1 || { ip link add br0 type bridge && ip link set br0 up; }
  step "bridge preflight (native)" bridge --mode native --check --yes
  [ "$DOCKER" != 1 ] || step "bridge docker packages" bridge --mode docker --packages-only --yes
else
  echo "skip bridge steps (no --installers)"
fi
exit $bad
