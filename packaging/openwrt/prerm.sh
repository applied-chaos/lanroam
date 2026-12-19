#!/bin/sh
[ -n "$IPKG_INSTROOT" ] && exit 0
/etc/init.d/lanroam stop
/etc/init.d/lanroam disable
exit 0
