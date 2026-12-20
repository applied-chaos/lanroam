#!/bin/sh
# Tests the OPNsense plugin's rc.conf.d template, token mask and rc script. Needs python3 with jinja2.
set -u
root=$(cd "$(dirname "$0")/.." && pwd)
src=$root/packaging/opnsense/src
bad=0
fail() { echo "FAIL: $*"; bad=1; }

url=$(cat <<'URL'
https://admin.example/"$(touch /tmp/lanroam-pwned)"`touch /tmp/lanroam-pwned`'; touch /tmp/lanroam-pwned; '
URL
)
out=$(URL=$url python3 - "$src/opnsense/service/templates/OPNsense/LANRoam/lanroam" <<'PY'
import os, sys, jinja2
class Helpers:
    def exists(self, _): return True
    def physical_interface(self, name): return name
general = {"enabled": "1", "admin_url": os.environ["URL"], "host_bridge": "bridge0", "listen_port": "51820", "block_dhcp": "1"}
tpl = jinja2.Template(open(sys.argv[1]).read())
print(tpl.render(helpers=Helpers(), OPNsense={"lanroam": {"general": general}}))
PY
) || fail "template did not render"
got=$(printf '%s\n' "$out" | sh -c '. /dev/stdin; printf %s "$lanroam_admin_url"')
[ "$got" = "$url" ] || fail "admin_url did not round-trip: $got"
[ ! -e /tmp/lanroam-pwned ] || { rm -f /tmp/lanroam-pwned; fail "admin_url ran a command"; }

mask=$(sed -n 's|.*<Mask>/\(.*\)/</Mask>.*|\1|p' "$src/opnsense/mvc/app/models/OPNsense/LANRoam/General.xml")
for tok in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO_-" ""; do
	printf '%s\n' "$tok" | grep -Eq "$mask" || fail "mask rejects valid token '$tok'"
done
for tok in "x'; reboot; '" "short" "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO_-x"; do
	! printf '%s\n' "$tok" | grep -Eq "$mask" || fail "mask accepts '$tok'"
done

grep '^command_args=' "$src/etc/rc.d/lanroam" | grep -q TOKEN && fail "the join token is on daemon's command line"
[ $bad = 0 ] && echo "ok   opnsense plugin"
exit $bad
