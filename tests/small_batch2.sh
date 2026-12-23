#!/bin/sh
# The boot's auto-start services start with the first program, however short it is (bug: the service host looked for a
# program once a second, so one that ended before the first look left them to a later one, or to none), and not for a
# service's status query alone. "tasksched/autostart-booted" is the mark that they were started in this boot;
# "tasksched/test-late-host" (TITANIA_TEST_HOOKS) delays the host's first look by a second: the loaded machine.
# Run from the tests directory: small_batch2.sh <titania>. Prints SMALL BATCH2 SH OK.
T=$1; E=test_small_batch2_1440.exe
P=$(mktemp -d "$PWD/small-batch2.XXXXXX") || exit 1
trap 'rm -rf "$P"' EXIT
export TITANIA_PREFIX="$P" TITANIA_VCREDIST=0 TITANIA_TEST_HOOKS=1
S=$P/tasksched; M=$S/autostart-booted
fails=0
fail() { echo "FAIL: $1"; fails=$((fails+1)); }
# the hosts of the runs before are gone when nobody holds their locks
hosts_end() { i=0; while [ $i -lt 100 ]; do n=0; for l in "$P"/services/svchost-*.lock "$P"/services/services.lock; do flock -n "$l" true || n=1; done; [ $n = 0 ] && return; sleep 0.1; i=$((i+1)); done; fail "the service hosts do not end"; }

"$T" $E short || fail "short program: exit code $?"
i=0; while [ ! -e "$M" ] && [ $i -lt 30 ]; do sleep 0.1; i=$((i+1)); done
[ -e "$M" ] || fail "a new prefix: no auto-start"
hosts_end

rm -f "$M"; mkdir -p "$S"; : >"$S/test-late-host"
"$T" $E short || fail "short program: exit code $?"
i=0; while [ ! -e "$M" ] && [ $i -lt 30 ]; do sleep 0.1; i=$((i+1)); done
[ -e "$M" ] || fail "a program that ended before the host's first look: no auto-start"
hosts_end

rm -f "$M" "$S/test-late-host"
TITANIA_SERVICE=Sb2 "$T" $E query >"$P/q.txt" 2>&1 || { cat "$P/q.txt"; fail "a service's status query: exit code $?"; }
[ -e "$M" ] && fail "auto-start for a service's status query alone"
hosts_end
[ $fails = 0 ] && echo "SMALL BATCH2 SH OK"
[ $fails = 0 ]
