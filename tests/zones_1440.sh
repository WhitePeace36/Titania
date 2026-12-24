#!/bin/sh
# zones_1440.sh TITANIA set|follow: tests/test_zones_1440.c in a prefix of its own (a zone that a program sets is that of the whole
# prefix). follow: in a sandbox with an /etc of its own, whose zone changes from Vienna to Tokyo while the program runs,
# then once more from no zone at all (no /etc/localtime).
. "$(dirname "$0")/in_sandbox.sh"
R=$1 T=test_zones_1440.exe
if [ "$2" = in ]; then   # the second half of follow: /etc is $3/etc now, the PC's own is /mnt
    ( i=0; while [ ! -e "$3/ready" ] && [ $i -lt 400 ]; do sleep .05; i=$((i + 1)); done
      ln -s /usr/share/zoneinfo/Asia/Tokyo "$3/etc/new" && mv -T "$3/etc/new" "$3/etc/localtime" ) &
    "$R" $T follow "Z:$3/ready" $4; rc=$?; wait; exit $rc
fi
D=$(mktemp -d) || exit 1
export TITANIA_PREFIX="$D/pfx"
unset TZ
if [ "$2" = follow ]; then
    mkdir "$D/etc"
    for f in /etc/* /etc/.[!.]*; do [ ! -e "$f" ] || [ "$f" = /etc/localtime ] || ln -s "/mnt/${f#/etc/}" "$D/etc/"; done
    ln -s /usr/share/zoneinfo/Europe/Vienna "$D/etc/localtime"
    box() { bwrap --dev-bind / / --bind /etc /mnt --bind "$D/etc" /etc sh "$0" "$R" in "$D" "$@"; }
    box; rc=$?
    "$R" --kill-prefix "$TITANIA_PREFIX" >/dev/null 2>&1; rm -f "$D/ready" "$D/etc/localtime"
    [ $rc = 0 ] && { box none; rc=$?; }
else "$R" $T set; rc=$?; fi
"$R" --kill-prefix "$TITANIA_PREFIX" >/dev/null 2>&1
rm -rf "$D"; exit $rc
