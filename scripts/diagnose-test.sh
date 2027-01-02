#!/bin/sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
bad=0

wgkey=aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789+/AbCdE=
blob=QWxhZGRpbjpvcGVuIHNlc2FtZVF1aWNrQnJvd25Gb3hKdW1wc092ZXJUaGVMYXp5RG9n
cases='
lrk_abc123DEF-456_xyz
Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig
PrivateKey = '"$wgkey"'
private key: '"$wgkey"'
preshared-key: '"$wgkey"'
{"token": "sekrit-value", "psk":"hunter2"}
LANROAM_TOKEN=sekrit-value
LANROAM_JOIN_TOKEN=lrb_deadbeef
password=hunter2 other=1
lrr_refreshsecret1 lre_enrolsecret2 lrj_jwtsecret3
LANROAM_SECRET_KEY => arrowsecret4
"Authorization" => "Bearer arrowbearer5"
lanroam up --token flagsecret6
lanroam up --password=eqsecret7 --api-key flagsecret8
Authorization: Basic basicsecret9
Authorization: Digest digestsecret10
Cookie: a=cookiesecret11; lanroam_session=cookiesecret12; theme=cookiesecret13
Set-Cookie: sid=setcookie14; Path=/; HttpOnly
session: sessionsecret15
refresh=refreshsecret16
code: codesecret17
'"$blob"'
0123456789abcdef0123456789abcdef01234567
'
secrets='abc123DEF-456_xyz eyJhbGciOiJIUzI1NiJ9 '"$wgkey"' sekrit-value hunter2 deadbeef arrowsecret4 arrowbearer5 flagsecret6 eqsecret7 flagsecret8 basicsecret9 digestsecret10 cookiesecret11 cookiesecret12 cookiesecret13 setcookie14 sessionsecret15 refreshsecret16 codesecret17 refreshsecret1 enrolsecret2 jwtsecret3 '"$blob"' 0123456789abcdef0123456789abcdef01234567'

out=$(printf '%s\n' "$cases" | sh "$here/diagnose.sh" --redact)
for s in $secrets; do
  case $out in *"$s"*) echo "FAIL leaked: $s"; bad=1 ;; esac
done

redacts() { # NAME "GONE..." "KEPT..." < INPUT
  out=$(sh "$here/diagnose.sh" --redact)
  for s in $2; do case $out in *"$s"*) printf "FAIL %s leaked %s: %s\n" "$1" "$s" "$out"; bad=1 ;; esac; done
  for s in $3; do case $out in *"$s"*) ;; *) printf "FAIL %s lost %s: %s\n" "$1" "$s" "$out"; bad=1 ;; esac; done
}
verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
jwt=eyJhbGciOiJub25lIn0.eyJzdWIiOiJwYXQifQ.c2lnbmF0dXJl

redacts 'two Authorization headers' 'first1 second2 third3' 'GET next after' <<EOF
GET Authorization: Basic first1 next Authorization: Token second2 after authorization=Negotiate third3
EOF
redacts 'Digest parameters' 'pat r3sponse n0nce' 'before below' <<EOF
before Authorization: Digest username="pat", nonce="n0nce", response="r3sponse"
below
EOF
redacts 'Go header map' 'first1 second2' 'Accept' <<EOF
map[Accept:[text/html] Authorization:[Basic first1]] {"Authorization":["Basic second2"]}
EOF
redacts 'JWT' "$jwt eyJzdWIiOiJwYXQifQ c2lnbmF0dXJl" 'got for' <<EOF
got $jwt for eyJhbGciOiJub25lIn0.eyJzdWIiOiJwYXQifQ.
EOF
redacts 'base64url' "$verifier" 'sent back' <<EOF
sent $verifier back
EOF
redacts 'PKCE verifier' 'short-verif1er~x.y' 'code_verifier' <<EOF
code_verifier=short-verif1er~x.y&state=1
EOF
redacts 'URL credentials' 'kim hunter2 p@ss only-user' 'https:// admin.example:8443/path socks5:// proxy.example mail@host.example' <<EOF
https://kim:hunter2@admin.example:8443/path socks5://kim:p@ss@proxy.example https://only-user@admin.example mail@host.example
EOF
redacts 'a slash in the password' 'pa/ss user' 'https:// host.example/x kim https://h.example:8443/x' <<EOF
{"url":"https://user:pa/ss@host.example/x"} kim socks5 https://h.example:8443/x
EOF
redacts 'a slash in a password without a scheme' 'hun/ter2 ter2' 'proxy.example:3128' <<EOF
pat:hun/ter2@proxy.example:3128
EOF
redacts 'credentials without a scheme' 'pat hunter2' 'proxy.example:3128' <<EOF
proxy pat:hunter2@proxy.example:3128
EOF
redacts 'URL without credentials' '[REDACTED]' 'https://admin.example/a","email":"pat@example.com' <<EOF
{"url":"https://admin.example/a","email":"pat@example.com"}
EOF
redacts 'PEM block' 'MC4CAQ shortTail Proc-Type secondKey BEGIN' 'before after last' <<EOF
before
-----BEGIN EC PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED

MC4CAQ
shortTail==
-----END EC PRIVATE KEY-----
after
{"k":"-----BEGIN PRIVATE KEY-----\\nsecondKey\\n-----END PRIVATE KEY-----\\n"} last
EOF
redacts 'PEM block in the journal' 'MC4CAQ shortTail' 'started' <<EOF
Jan 02 10:00:00 host lanroamd[1]: -----BEGIN OPENSSH PRIVATE KEY-----
Jan 02 10:00:00 host lanroamd[1]: MC4CAQ
Jan 02 10:00:00 host lanroamd[1]: shortTail
Jan 02 10:00:00 host lanroamd[1]: -----END OPENSSH PRIVATE KEY-----
Jan 02 10:00:01 host lanroamd[1]: started
EOF
redacts 'unfinished PEM block' 'MC4CAQ' '/etc/resolv.conf nameserver' <<EOF
-----BEGIN PRIVATE KEY-----
MC4CAQ

===== /etc/resolv.conf =====
nameserver 192.0.2.1
EOF
redacts 'public certificate' '[REDACTED-PEM]' 'CERTIFICATE' <<EOF
-----BEGIN CERTIFICATE-----
EOF
redacts 'escaped JSON' 'sekrit1 sekrit2 bear3r ta1l' 'msg network Home' <<'EOF'
{"msg":"sent {\"token\":\"sekrit1\", \"psk\" : \"sekrit2\",\"Authorization\":\"Bearer bear3r\",\"network\":\"Home\"}"}
{"msg":"{\"password\":\"a\\\"ta1l\",\"network\":\"Home\"}"}
EOF
redacts 'escaped quote in a value' 'abc ta1l' 'network Home' <<'EOF'
{"token":"abc\"ta1l, x","network":"Home"}
EOF
redacts 'unterminated value' 'cut off' 'token' <<'EOF'
{"token":"cut off
EOF

keep='utun17 192.168.175.3 link#46 UScg lanroam0 192.168.160/22 /var/log/lanroamd.log com.lanroam.lanroamd state = running'
out=$(printf '%s\n' "$keep" | sh "$here/diagnose.sh" --redact)
[ "$out" = "$keep" ] || { echo "FAIL over-redacted: $out"; bad=1; }

darwin=$(sed -n '/^collect_darwin()/,/^}/p' "$here/diagnose.sh")
case $darwin in
  *'"/Library/Application Support/LANRoam"'*) ;;
  *) echo "FAIL collect_darwin missing /Library/Application Support/LANRoam"; bad=1 ;;
esac

tmp=$(mktemp -d)
printf '#!/bin/sh\necho Test\n' > "$tmp/uname"
printf '#!/bin/sh\nprintf "%%s\\n" "$@" > "%s/chowned"\n' "$tmp" > "$tmp/chown"
chmod +x "$tmp/uname" "$tmp/chown"
report() { PATH="$tmp:$PATH" SUDO_USER=someone sh "$here/diagnose.sh" | sed -n 's/^Diagnostics written to //p'; }
# shellcheck disable=SC2012 # the options of stat and find differ between systems
mode() { ls -ld "$1" | cut -c1-10; }
first=$(report)
second=$(report)
dir=$(dirname "$first")
case $first in
  /tmp/lanroam-diagnostics.??????/lanroam-diagnostics.txt) ;;
  *) echo "FAIL output not in a private folder: $first"; bad=1 ;;
esac
[ "$first" != "$second" ] || { echo "FAIL output path reused: $first"; bad=1; }
[ "$(mode "$dir")" = drwx------ ] || { echo "FAIL folder mode $(mode "$dir")"; bad=1; }
[ "$(mode "$first")" = -rw------- ] || { echo "FAIL file mode $(mode "$first")"; bad=1; }
[ "$(cat "$tmp/chowned" 2>/dev/null)" = "$(printf 'someone\n%s\n%s' "$second" "$(dirname "$second")")" ] || { echo "FAIL not handed to the sudo user: $(cat "$tmp/chowned" 2>/dev/null)"; bad=1; }
for f in "$first" "$second"; do
  case $f in /tmp/lanroam-diagnostics.??????/*) rm -rf "$(dirname "$f")" ;; esac
done
rm -rf "$tmp"

if [ "$bad" = 0 ]; then echo "ok   diagnostics"; else exit 1; fi
