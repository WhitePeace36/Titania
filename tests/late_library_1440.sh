#!/bin/sh
# STV-1: each call that loads ICU, as the first one of a program without a free descriptor, answers as in a program that has some.
# In build*/tests: sh late_library_1440.sh RUNTIME
. "$(dirname "$0")/in_sandbox.sh"
R=${1:-../titania}; P=test_late_library_1440.exe; fails=0
for c in GetLocaleInfoEx LocaleNameToLCID NormalizeString CharUpperW GetStringTypeW CompareStringOrdinal CompareStringEx GetDateFormatEx lstrcmpiW; do
    want=$("$R" $P free $c 2>/dev/null | tr -d '\r')
    got=$(ulimit -n 400; "$R" $P full $c 2>&1; echo "code $?"); got=$(printf '%s\n' "$got" | tr -d '\r')
    case $want in "$c "*END) ;; *) echo "FAIL: $c with free descriptors: $want"; fails=$((fails+1)) ;; esac
    [ "$got" = "$want
code 0" ] || { echo "FAIL: $c without: $got, not $want"; fails=$((fails+1)); }
done
[ $fails = 0 ] && echo "LATE LIBRARY OK"
