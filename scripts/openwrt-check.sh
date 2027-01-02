#!/bin/bash
# Usage: openwrt-check.sh PACKAGE IMAGE [DOCKER_PLATFORM]   e.g. dist/lanroam-bridge_linux_amd64.apk openwrt/rootfs:x86-64-openwrt-25.12
# Needs Docker and a host kernel with bridge, vxlan and wireguard. The kmod packages are stubbed: the container shares the host kernel.
# shellcheck disable=SC2016 # variables in single quotes are expanded inside the container
set -euo pipefail
pkg=$1 image=$2
fmt=${pkg##*.}
platform=()
[ -n "${3:-}" ] && platform=(--platform "$3")
dk=(docker)
[ -n "${DOCKER_CONTEXT_NAME:-}" ] && dk=(docker --context "$DOCKER_CONTEXT_NAME")
name=owrt-check-$$
work=$(mktemp -d)
cleanup() {
	if [ $? != 0 ]; then
		"${dk[@]}" exec "$name" logread -e lanroam >&2 || true
		"${dk[@]}" logs "$name-admin" >&2 || true
	fi
	"${dk[@]}" rm -f "$name" "$name-admin" >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT

"${dk[@]}" run -d --name "$name" --privileged ${platform[@]+"${platform[@]}"} "$image" /sbin/init >/dev/null
"${dk[@]}" cp "$pkg" "$name:/root/lanroam-bridge.$fmt"
x() { "${dk[@]}" exec -e FMT="$fmt" "$name" sh -euc "$1"; }

if [ "$fmt" = apk ]; then
	cd "$(dirname "$0")/.."
	mkdir "$work/stub"
	for p in kmod-nft-bridge kmod-nft-core kmod-vxlan kmod-wireguard; do
		printf 'name: %s\narch: all\nversion: 1\nmaintainer: stub\ndescription: stub\ncontents:\n  - dst: /usr/share/%s\n    type: dir\n' "$p" "$p" > "$work/$p.yaml"
		go run github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.46.0 package --config "$work/$p.yaml" --packager apk --target "$work/stub/$p.apk" >/dev/null
	done
	"${dk[@]}" cp "$work/stub" "$name:/root/stub"
fi

for _ in $(seq 20); do x 'ubus list service >/dev/null 2>&1' && break; sleep 1; done
x '
mkdir -p /var/lock /root/stub
if [ "$FMT" = apk ]; then
	apk add --no-network --allow-untrusted /root/stub/kmod-nft-bridge.apk /root/stub/kmod-nft-core.apk /root/stub/kmod-vxlan.apk /root/stub/kmod-wireguard.apk
	apk add --no-network --allow-untrusted /root/lanroam-bridge.apk
else
	arch=$(opkg print-architecture | tail -1 | cut -d" " -f2)
	for p in kmod-nft-bridge kmod-nft-core kmod-vxlan kmod-wireguard; do
		d=/root/stub/$p; mkdir -p $d/c $d/d/x
		printf "Package: $p\nVersion: 1\nArchitecture: $arch\nDescription: stub\n" > $d/c/control
		tar czf $d/control.tar.gz -C $d/c ./control
		tar czf $d/data.tar.gz -C $d/d ./x
		echo 2.0 > $d/debian-binary
		tar czf /root/stub/$p.ipk -C $d ./debian-binary ./control.tar.gz ./data.tar.gz
	done
	opkg install /root/stub/kmod-nft-bridge.ipk /root/stub/kmod-nft-core.ipk /root/stub/kmod-vxlan.ipk /root/stub/kmod-wireguard.ipk
	opkg install /root/lanroam-bridge.ipk
fi
test -x /usr/bin/lanroam-bridge
ls /etc/rc.d/S95lanroam
[ "$(uci get lanroam.main.host_bridge)" = br-lan ]
ls -l /etc/config/lanroam | grep -q "^-rw-------"
/usr/bin/lanroam-bridge version
ip link set br-lan up 2>/dev/null || { ip link add br-lan type bridge; ip link set br-lan up; }
'

"${dk[@]}" create --name "$name-admin" --network "container:$name" python:3-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b python /a.py >/dev/null
# It listens on every address: 127.0.0.1 goes away for a moment while OpenWRT boots.
cat > "$work/a.py" <<'PY'
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.send_response(201); self.send_header("Content-Type", "application/json"); self.end_headers()
        self.wfile.write(b'{"credential":"stub"}')
    def do_GET(self):
        self.send_response(404); self.end_headers()
http.server.HTTPServer(("", 8080), H).serve_forever()
PY
"${dk[@]}" cp "$work/a.py" "$name-admin:/a.py"
"${dk[@]}" start "$name-admin" >/dev/null
sleep 2

x '
/etc/init.d/lanroam start
uci set lanroam.main.join_token=checktoken
uci set lanroam.main.admin_url=http://127.0.0.1:9
uci commit lanroam
# A Bridge that cannot reach Admin must still restart at once.
begin=$(date +%s)
/etc/init.d/lanroam restart 2>/dev/null || true
/etc/init.d/lanroam restart 2>/dev/null || true
[ $(($(date +%s) - begin)) -lt 15 ]
uci set lanroam.main.admin_url=http://127.0.0.1:8080
uci commit lanroam
/etc/init.d/lanroam restart 2>/dev/null || true
for _ in $(seq 20); do [ -s /etc/lanroam/credential ] && break; sleep 1; done
[ -s /etc/lanroam/credential ]
ps | grep -q "[l]anroam-bridge"
for _ in $(seq 10); do [ -z "$(uci -q get lanroam.main.join_token)" ] && break; sleep 1; done
[ -z "$(uci -q get lanroam.main.join_token)" ]
ls -l /etc/config/lanroam | grep -q "^-rw-------"
/etc/init.d/lanroam restart 2>/dev/null || true
sleep 3
ps | grep -q "[l]anroam-bridge"
# status and health find settings that are not the defaults from a plain shell.
ip link add br-check type bridge
ip link set br-check up
mkdir -p /etc/lanroam-check
uci set lanroam.main.host_bridge=br-check
uci set lanroam.main.data_dir=/etc/lanroam-check
uci set lanroam.main.listen_port=51999
uci commit lanroam
/etc/init.d/lanroam stop
echo "{\"subnet\":\"100.96.0.0/16\",\"mtu\":1420,\"keepalive\":25,\"peers\":[]}" > /tmp/desired.json
LANROAM_DATA_DIR=/etc/lanroam-check LANROAM_HOST_BRIDGE=br-check LANROAM_WG_LISTEN_PORT=51999 \
	LANROAM_DESIRED_STATE_FILE=/tmp/desired.json lanroam-bridge 2>/tmp/daemon.log &
daemon=$!
for _ in $(seq 20); do lanroam-bridge health >/dev/null 2>&1 && break; sleep 1; done
[ "$(lanroam-bridge health)" = bridge ] || { cat /tmp/daemon.log; lanroam-bridge health; exit 1; }
lanroam-bridge status | grep -q "^Kernel:  matches the desired state$"
uci set lanroam.main.listen_port=51998
uci commit lanroam
! lanroam-bridge status 2>/dev/null
! lanroam-bridge health 2>/dev/null
kill $daemon
if [ "$FMT" = apk ]; then apk del --no-network lanroam-bridge; else opkg remove lanroam-bridge; fi
! test -e /usr/bin/lanroam-bridge
! ls /etc/rc.d/*lanroam* 2>/dev/null
test -s /etc/lanroam/credential
'
echo "openwrt-check: ok"
