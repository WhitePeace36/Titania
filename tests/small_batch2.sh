#!/bin/sh
# 1. The boot's auto-start services start with the first program, however short it is (bug: the service host looked for a
#    program once a second, so one that ended before the first look left them to a later one, or to none), and not for a
#    service's status query alone. The program itself writes the mark tasksched/autostart-booted (nothing writes to the
#    prefix for it later); tasksched/test-late-host (TITANIA_TEST_HOOKS) delays the host's first look by a second.
# 2. Every svchost.exe ends before services.exe, its parent.
# 3. A process stopped while it holds the lock of the D3DKMT records does not hold up the others.
# Run from the tests directory: small_batch2.sh <titania>. Prints SMALL BATCH2 SH OK.
T=$1; E=test_small_batch2_1440.exe
P=$(mktemp -d "$PWD/small-batch2.XXXXXX") || exit 1
trap 'rm -rf "$P"' EXIT
export TITANIA_PREFIX="$P" TITANIA_VCREDIST=0 TITANIA_TEST_HOOKS=1
S=$P/tasksched; M=$S/autostart-booted; D=$P/drive_c/sb2-served
fails=0
fail() { echo "FAIL: $1"; fails=$((fails+1)); }
hosts_end() { for l in "$P/services/services.lock" "$P"/services/svchost-*.lock; do flock -w 20 "$l" true || fail "$l: its host does not end"; done; }

"$T" $E short || fail "short program: exit code $?"
[ -e "$M" ] || fail "a new prefix: the boot's services are not decided when the first program has ended"
for l in "$P"/services/svchost-*.lock; do flock -w 20 "$l" true || fail "$l: its host does not end"; done
flock -n "$P/services/services.lock" true && fail "svchost.exe ends with services.exe or after it"
hosts_end

TITANIA_NO_AUTOSTART_SERVICES=1 "$T" $E install || fail "CreateService: exit code $?"
hosts_end
[ -e "$D" ] && fail "auto-start with TITANIA_NO_AUTOSTART_SERVICES"
rm -f "$M"; mkdir -p "$S"; : >"$S/test-late-host"
"$T" $E short || fail "short program: exit code $?"
[ -e "$M" ] || fail "the boot's services are not decided when the program has ended"
hosts_end
[ -e "$D" ] || fail "a program that ended before the host's first look: no auto-start"
rm -f "$D" "$S/test-late-host"
"$T" $E short || fail "short program: exit code $?"
hosts_end
[ -e "$D" ] && fail "the boot's services started a second time"

rm -f "$M"
TITANIA_SERVICE=Sb2 "$T" $E query >"$P/q.txt" 2>&1 || { cat "$P/q.txt"; fail "a service's status query: exit code $?"; }
hosts_end
[ -e "$M" ] || [ -e "$D" ] && fail "auto-start for a service's status query alone"

R=/tmp/titania-$(id -u); mkdir -p -m 700 "$R"
flock "$R" sleep 20 & H=$!
sleep 0.2
"$T" $E kmt-held >"$P/k.txt" 2>&1 || { cat "$P/k.txt"; fail "a D3DKMT record while its lock is held: exit code $?"; }
kill -0 $H 2>/dev/null || { cat "$P/k.txt"; fail "a D3DKMT record waited for the lock of a stopped process"; }
pkill -P $H; wait $H 2>/dev/null
hosts_end   # (they would write into the removed prefix)
[ $fails = 0 ] && echo "SMALL BATCH2 SH OK"
[ $fails = 0 ]
