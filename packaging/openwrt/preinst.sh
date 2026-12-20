#!/bin/sh
[ -n "$IPKG_INSTROOT" ] && exit 0
[ "$(uname -m)" = "@MACHINE@" ] || { echo "this lanroam-bridge package is for @MACHINE@: install the one for $(uname -m)" >&2; exit 1; }
exit 0
