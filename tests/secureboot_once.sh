#!/bin/sh
# sh tests/sandbox.sh -w "$PWD/build" sh tests/secureboot_once.sh <runtime> <test exe>: the SecureBoot variable is read once per boot for all processes of the
# user (src/util/secureboot.h; bug: every process start read it, which the kernel slows down to a second when many start).
# TITANIA_TEST_EFI_ROOT: a stand-in for /sys/firmware/efi whose file "reads" grows by a byte with each read.
. "$(dirname "$0")/in_sandbox.sh"
R=$(realpath "$1") EXE=$(realpath "$2"); fail=0
T=$(mktemp -d) || exit 1
trap 'chmod -R u+w "$T"; rm -rf "$T" "/tmp/titania-$(id -u)/secureboot-test"' EXIT
E="$T/efi"; mkdir -p "$E/efivars" "$T/run" "$T/pfx"; chmod 700 "$T/run"
var() { printf "\\006\\000\\000\\000\\00$1" >"$E/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"; }
export TITANIA_TEST_HOOKS=1 TITANIA_TEST_EFI_ROOT="$E" XDG_RUNTIME_DIR="$T/run" TITANIA_PREFIX="$T/pfx"
sb() {   # sb WHAT EXPECTED READS: one process, and the reads of the variable so far
    out=$(timeout 15 "$R" "$EXE" "$2" 2>/dev/null 9>&-); rc=$?   # (without the lock the script holds below)
    [ $rc = 0 ] && printf '%s\n' "$out" | grep -q '^SECUREBOOT OK' || { fail=1; echo "$1 (exit code $rc): $out"; }
    reads "$1" "$3"
}
reads() { n=$(cat "$E/reads" 2>/dev/null | wc -c); [ "$n" = "$2" ] || { fail=1; echo "$1: $n reads of the variable, not $2"; }; }
var 1
pids=; for i in 1 2 3 4; do "$R" "$EXE" 1 >"$T/out$i" 2>/dev/null & pids="$pids $!"; done
for p in $pids; do wait "$p" || { fail=1; echo "one of 4 at once: $(cat "$T"/out?)"; }; done
reads "4 processes at once" 1
C="$T/run/titania/secureboot-test"
[ "$(cat "$C")" = "$(cat /proc/sys/kernel/random/boot_id) 1" ] || { fail=1; echo "stored: $(cat "$C")"; }
var 0; sb "a later process" 1 1                   # (the variable cannot change without a boot)
printf '00000000-0000-0000-0000-000000000000 1\n' >"$C"
sb "the value of another boot" 0 2
sb "stored again" 0 2
printf 0123 >"$C"; sb "a file cut short" 0 3; sb "stored again" 0 3
if [ "$(id -u)" != 0 ]; then                      # no file can be written: each process reads, once
    printf 0123 >"$C"; chmod 400 "$C"; sb "a read-only file" 0 4; rm -f "$C"
else rm -f "$C"; reads "root" 3; printf r >>"$E/reads"; fi
mkdir "$C"; sb "a directory in its place" 0 5; rmdir "$C"
mkfifo "$C"; sb "a FIFO in its place" 0 6; rm -f "$C"        # (bug: every start waited for a writer)
printf 0123 >"$C"; exec 9<>"$C"; flock -x 9
sb "the lock held by a stopped process" 0 7                   # (bug: every start waited for it)
[ "$(cat "$C")" = 0123 ] || { fail=1; echo "written without the lock"; }
exec 9>&-; rm -f "$C"
# a sandbox that hides the variable shares the runtime directory: its 0 is not the machine's (bug: stored until the next boot)
mv "$E/efivars" "$E/hidden"; mkdir "$E/efivars"; sb "the variable hidden" 0 8
rmdir "$E/efivars"; mv "$E/hidden" "$E/efivars"; var 1; sb "visible to the next process" 1 9
var 0; rm -f "$C"
mv "$T/run" "$T/gone"; XDG_RUNTIME_DIR="$T/none"
sb "no runtime directory" 0 10; sb "/tmp instead" 0 10
[ $fail = 0 ] && echo "SECUREBOOT ONCE OK"
