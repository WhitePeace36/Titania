#!/bin/sh
# An adapter's carrier as every API reports it (src/netlist.h): in an unprivileged network namespace, a veth end
# tvc0 that is up while its peer is down (NO-CARRIER) and a dummy adapter tvd0; tests/netprofm.c checks
# GetAdaptersAddresses, SIO_ADDRESS_LIST_QUERY, NLA and the Network List Manager, then this script changes an
# alias and an address lifetime (no event), switches the carrier on, adds the default route (as DHCP does,
# after the address) and switches the carrier off (peer up/down), and the program waits for NotifyAddrChange,
# SIO_ADDRESS_LIST_CHANGE, NotifyIpInterfaceChange and the NLM events (an STA's on its thread). The host's network is not touched. A SKIP line where an
# unprivileged network namespace or veth is not available.
# sh tests/sandbox.sh -w "$PWD/build" sh tests/netcarrier.sh build-dir. Prints NETCARRIER OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}
R=$(cd "$B" && pwd)/titania
EXE=$(cd "$B/tests" && pwd)/netprofm.exe
T=$(mktemp -d "$(cd "$B" && pwd)/netcarrier.XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT
export TITANIA_VCREDIST=0
if ! command -v unshare >/dev/null || ! command -v ip >/dev/null ||
   ! unshare -rn sh -c 'ip link add tvx0 type veth peer name tvx1' 2>/dev/null; then
    echo "NETCARRIER SKIP: no unprivileged network namespace with veth"; exit 0
fi
W="Z:$(printf '%s' "$T" | tr / '\\')"
# in the namespace: the program creates a file when it is ready for a step, the script then changes the link
cat >"$T/run.sh" <<'EOF'
D=$1; R=$2; EXE=$3; W=$4
waitf() { k=0; while [ ! -e "$D/$1" ]; do k=$((k+1)); [ $k -lt 1500 ] || { echo "FAIL: no $1 from the program"; return 1; }; sleep 0.02; done; }
echo 1 >/proc/sys/net/ipv6/conf/default/disable_ipv6 2>/dev/null   # no IPv6 addresses: their DAD changes addresses at any time
echo 1 >/proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null
ip link set lo up &&
ip link add tvc0 type veth peer name tvc1 && ip link add tvd0 type dummy &&
ip link set tvc0 up && ip link set tvd0 up &&
ip addr add 10.9.8.7/24 dev tvc0 && ip addr add 10.9.7.1/24 dev tvc1 && ip addr add 10.1.2.3/24 dev tvd0 || { echo "FAIL: namespace setup"; exit 1; }
# the kernel applies the carrier state (operstate) asynchronously: until then tvc0 counts as running
k=0; until ip -o link show tvc0 | grep -q LOWERLAYERDOWN; do k=$((k+1)); [ $k -lt 250 ] || { echo "FAIL: tvc0 keeps a carrier"; exit 1; }; sleep 0.02; done
"$R" "$EXE" carrier "$W" & P=$!
{ waitf ready1 && ip link set tvd0 alias renamed && ip addr change 10.1.2.3/24 dev tvd0 valid_lft 3000 preferred_lft 2000 && touch "$D/alias" &&
  waitf up && ip link set tvc1 up &&
  waitf route && ip route add default via 10.9.8.1 dev tvc0 &&
  waitf down && ip link set tvc1 down; } || kill $P
wait $P
EOF
timeout 100 unshare -rn sh "$T/run.sh" "$T" "$R" "$EXE" "$W"
