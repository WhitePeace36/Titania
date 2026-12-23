#!/bin/sh
# sh tests/sandbox.sh -w "$PWD/build" sh tests/cert_store_save.sh <runtime> <test exe>: certificate stores that cannot be saved (tests/test_cert_store_save_1440.c).
# "full" needs a small tmpfs of its own: unprivileged user namespaces.
. "$(dirname "$0")/in_sandbox.sh"
R=$(realpath "$1") EXE=$(realpath "$2"); SELF=$(realpath "$0")
fail=0
# step NAME [ARG]: one process, which must say "NAME OK" and end with 0
step() {
    out=$("$R" "$EXE" "$@" 2>"$T/err"); rc=$?
    if [ $rc != 0 ] || ! printf '%s\n' "$out" | tr -d '\r' | grep -q "^$1 OK"; then
        fail=1; echo "step $* (exit code $rc):"; printf '%s\n' "$out"; tail -3 "$T/err"
    else printf '%s\n' "$out" | grep NOTE; fi
}
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T" 2>/dev/null' EXIT
if [ "$3" = full ]; then   # inside the namespace: $4 the mount point
    mount -t tmpfs -o size=128m tt "$4" || exit 1
    export TITANIA_PREFIX="$4/pfx"; mkdir "$4/pfx" "$4/f"
    step full "Z:$4/f"
    [ $fail = 0 ]; exit
fi
export TITANIA_PREFIX="$T/pfx"; mkdir "$T/pfx" "$T/f" "$T/f/real" "$T/mnt"
"$R" "$EXE" >"$T/out" 2>"$T/err"; rc=$?
if [ $rc != 0 ] || ! tr -d '\r' <"$T/out" | grep -q "^plain OK"; then fail=1; echo "plain (exit code $rc):"; cat "$T/out"; tail -3 "$T/err"; fi
# an existing file keeps its mode, a link stays a link
: >"$T/f/real/target.sst"; chmod 664 "$T/f/real/target.sst"; ln -s real/target.sst "$T/f/link.sst"
mkdir "$T/f/closed"; : >"$T/f/closed/in.sst"; : >"$T/f/closed/ro.sst"; chmod 555 "$T/f/closed"
step links "Z:$T/f"
chmod 755 "$T/f/closed"
[ -L "$T/f/link.sst" ] && [ -s "$T/f/real/target.sst" ] || { fail=1; echo "the link was replaced or its file is empty"; }
[ "$(stat -c %a "$T/f/real/target.sst")" = 664 ] || { fail=1; echo "mode now $(stat -c %a "$T/f/real/target.sst"), was 664"; }
unshare -rm sh "$SELF" "$R" "$EXE" full "$T/mnt" || { fail=1; echo "full disk: failed"; }
[ $fail = 0 ] && echo "CERT STORE SAVE OK"
[ $fail = 0 ]
