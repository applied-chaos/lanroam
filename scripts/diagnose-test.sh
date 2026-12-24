#!/bin/sh
# Tests the redaction filter of scripts/diagnose.sh. Run: sh scripts/diagnose-test.sh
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

keep='utun17 192.168.175.3 link#46 UScg lanroam0 192.168.160/22 /var/log/lanroamd.log com.lanroam.lanroamd state = running'
out=$(printf '%s\n' "$keep" | sh "$here/diagnose.sh" --redact)
[ "$out" = "$keep" ] || { echo "FAIL over-redacted: $out"; bad=1; }

darwin=$(sed -n '/^collect_darwin()/,/^}/p' "$here/diagnose.sh")
case $darwin in
  *'"/Library/Application Support/LANRoam"'*) ;;
  *) echo "FAIL collect_darwin missing /Library/Application Support/LANRoam"; bad=1 ;;
esac
case $darwin in
  */var/lib/lanroam*) echo "FAIL collect_darwin still inspects /var/lib/lanroam"; bad=1 ;;
esac

if [ "$bad" = 0 ]; then echo "ok   redaction"; else exit 1; fi
