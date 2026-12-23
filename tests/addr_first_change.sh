#!/bin/sh
# tests/test_small_batch1_1440.c, part addr: in an unprivileged network namespace an address is added right after the
# program's first NotifyAddrChange returned, while the runtime's monitor thread is held at its start.
# sh tests/sandbox.sh -w "$PWD/build" sh tests/addr_first_change.sh build-dir. Prints TEST_SMALL_BATCH1_1440 OK. The host's network is not touched.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
B=$(cd "${1:-build}" && pwd)
T=$(mktemp -d "${TMPDIR:-/tmp}/addrfirst.XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT
if ! command -v unshare >/dev/null || ! command -v ip >/dev/null || ! unshare -rn ip link add tvx0 type dummy 2>/dev/null; then
    echo "ADDRFIRST SKIP: no unprivileged network namespace"; exit 0
fi
cat >"$T/run.sh" <<'IN'
D=$1; shift
ip link set lo up && ip link add tvd0 type dummy && ip link set tvd0 up || exit 1
"$@" & P=$!
k=0; while [ ! -e "$D/ready" ]; do k=$((k+1)); [ $k -lt 1000 ] || { echo "FAIL: the program is not ready"; kill $P; exit 1; }; sleep 0.02; done
ip addr add 10.9.8.7/24 dev tvd0 && : >"$D/changed"
wait $P
IN
timeout 60 unshare -rn sh "$T/run.sh" "$T" "$B/titania" "$B/tests/test_small_batch1_1440.exe" addr "Z:$(printf '%s' "$T" | tr / '\\')"
