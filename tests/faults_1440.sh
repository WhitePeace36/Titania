#!/bin/sh
# faults_1440.sh TITANIA GROUP [ARGUMENT]
#   view, lock, com  test_faults_1440.exe with a file that the host cuts to one page as soon as the program has mapped it
#   held        the program ends at the fault under a lock that nobody gives back, and the log says why
. "$(dirname "$0")/in_sandbox.sh"
d=$(mktemp -d) || exit 1
if [ "$2" = held ]; then
    TITANIA_LOG="$d/log" "$1" test_faults_1440.exe held >"$d/out" 2>/dev/null
    if grep -q 'in the callback' "$d/out" && ! grep -q 'it went on' "$d/out" && grep -q 'fatal, the runtime holds a lock' "$d/log"; then echo "FAULTS 1440 held OK"
    else cat "$d/out"; tail -5 "$d/log"; fi
    rm -rf "$d"; exit
fi
( n=0; until [ -e "$d/f.mapped" ] || [ $n = 400 ]; do sleep 0.01; n=$((n+1)); done; truncate -s 4096 "$d/f" && : > "$d/f.cut" ) &
"$1" test_faults_1440.exe "$2" "Z:$d/f" $3; rc=$?
wait
rm -rf "$d"
exit $rc
