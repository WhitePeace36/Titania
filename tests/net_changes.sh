#!/bin/sh
# tests/test_locked_reads_2_1440.c, part net: in an unprivileged network namespace the network changes each time the program asks
# for it (an adapter with an address, another address, a default route through a bridge, without it, through the adapter). The host's network is not touched.
# sh tests/sandbox.sh -w "$PWD/build" sh tests/net_changes.sh build-dir. Prints TEST_LOCKED_READS_2_1440 OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
B=$(cd "${1:-build}" && pwd)
T=$(mktemp -d "${TMPDIR:-/tmp}/netchanges.XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT
if ! command -v unshare >/dev/null || ! command -v ip >/dev/null || ! unshare -rn ip link add tvx0 type dummy 2>/dev/null; then
    echo "NETCHANGES SKIP: no unprivileged network namespace"; exit 0
fi
cat >"$T/run.sh" <<'IN'
D=$1; shift
ip link set lo up && ip link add tvd0 type dummy && sysctl -qw net.ipv6.conf.tvd0.disable_ipv6=1 2>/dev/null
"$@" & P=$!
n=1
while kill -0 $P 2>/dev/null && [ $n -le 5 ]; do
    [ -e "$D/ready$n" ] || { sleep 0.02; continue; }
    case $n in
    1) ip link set tvd0 up && ip addr add 10.9.8.7/24 dev tvd0 ;;
    2) ip addr add 10.9.8.8/24 dev tvd0 ;;
    3) ip link add br-lan type dummy && ip link set br-lan up && ip addr add 10.7.7.7/24 dev br-lan && ip route add default via 10.7.7.1 ;;
    4) ip link del br-lan ;;
    5) ip route add default via 10.9.8.1 ;;
    esac || echo "FAIL: change $n of the network"
    n=$((n+1))
done
wait $P
IN
timeout 60 unshare -rn sh "$T/run.sh" "$T" "$B/titania" "$B/tests/test_locked_reads_2_1440.exe" net "Z:$(printf '%s' "$T" | tr / '\\')"
