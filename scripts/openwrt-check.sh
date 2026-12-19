#!/bin/bash
# Installs a built OpenWRT ipk in the official rootfs image, configures it with UCI, starts it under procd, and
# checks it enrols with a stub Admin, survives a restart without its token, and removes cleanly.
# Usage: openwrt-check.sh IPK IMAGE [DOCKER_PLATFORM]   e.g. dist/lanroam-bridge_1.0.0_amd64.ipk openwrt/rootfs:x86-64-23.05.5
# Needs Docker and a host kernel with bridge, vxlan and wireguard. The kmod packages are stubbed: the container shares the host kernel.
set -euo pipefail
ipk=$1 image=$2
platform=()
[ -n "${3:-}" ] && platform=(--platform "$3")
dk=(docker)
[ -n "${DOCKER_CONTEXT_NAME:-}" ] && dk=(docker --context "$DOCKER_CONTEXT_NAME")
name=owrt-check-$$
cleanup() {
	"${dk[@]}" rm -f "$name" "$name-admin" >/dev/null 2>&1 || true
}
trap cleanup EXIT

"${dk[@]}" run -d --name "$name" --privileged "${platform[@]}" "$image" /sbin/init >/dev/null
"${dk[@]}" cp "$ipk" "$name:/root/lanroam-bridge.ipk"
x() { "${dk[@]}" exec "$name" sh -euc "$1"; }

for _ in $(seq 20); do x 'ubus list service >/dev/null 2>&1' && break; sleep 1; done
x '
mkdir -p /var/lock /root/stub
arch=$(opkg print-architecture | tail -1 | cut -d" " -f2)
for p in kmod-vxlan kmod-wireguard; do
	d=/root/stub/$p; mkdir -p $d/c $d/d/x
	printf "Package: $p\nVersion: 1\nArchitecture: $arch\nDescription: stub\n" > $d/c/control
	tar czf $d/control.tar.gz -C $d/c ./control
	tar czf $d/data.tar.gz -C $d/d ./x
	echo 2.0 > $d/debian-binary
	tar czf /root/stub/$p.ipk -C $d ./debian-binary ./control.tar.gz ./data.tar.gz
done
opkg install /root/stub/kmod-vxlan.ipk /root/stub/kmod-wireguard.ipk
opkg install /root/lanroam-bridge.ipk
test -x /usr/bin/lanroam-bridge
ls /etc/rc.d/S95lanroam
[ "$(uci get lanroam.main.host_bridge)" = br-lan ]
/usr/bin/lanroam-bridge version
ip link set br-lan up 2>/dev/null || { ip link add br-lan type bridge; ip link set br-lan up; }
'

"${dk[@]}" create --name "$name-admin" --network "container:$name" python:3-alpine python /a.py >/dev/null
stub=$(mktemp)
cat > "$stub" <<'PY'
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.send_response(201); self.send_header("Content-Type", "application/json"); self.end_headers()
        self.wfile.write(b'{"credential":"stub"}')
    def do_GET(self):
        self.send_response(404); self.end_headers()
http.server.HTTPServer(("127.0.0.1", 8080), H).serve_forever()
PY
"${dk[@]}" cp "$stub" "$name-admin:/a.py"
rm -f "$stub"
"${dk[@]}" start "$name-admin" >/dev/null
sleep 2

x '
/etc/init.d/lanroam start
uci set lanroam.main.admin_url=http://127.0.0.1:8080
uci set lanroam.main.join_token=checktoken
uci commit lanroam
/etc/init.d/lanroam restart 2>/dev/null || true
for _ in $(seq 20); do [ -s /etc/lanroam/credential ] && break; sleep 1; done
[ -s /etc/lanroam/credential ]
ps | grep -q "[l]anroam-bridge"
uci set lanroam.main.join_token=
uci commit lanroam
/etc/init.d/lanroam restart 2>/dev/null || true
sleep 3
ps | grep -q "[l]anroam-bridge"
opkg remove lanroam-bridge
! test -e /usr/bin/lanroam-bridge
! ls /etc/rc.d/*lanroam* 2>/dev/null
test -s /etc/config/lanroam
'
echo "openwrt-check: ok"
