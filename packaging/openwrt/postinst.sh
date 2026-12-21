#!/bin/sh
[ -n "$IPKG_INSTROOT" ] && exit 0
/usr/bin/lanroam-bridge version >/dev/null || { echo "lanroam-bridge does not run on this CPU: install the package for $(uname -m)" >&2; exit 1; }
/etc/init.d/lanroam enable
exit 0
