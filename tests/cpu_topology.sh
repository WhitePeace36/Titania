#!/bin/sh
# test_cpu_topology_1440.exe on the last two processors it may use, or the only one (real), or on a made-up /sys (tree); from the tests folder
# of a build: sh ../../tests/cpu_topology.sh ../titania real|tree
. "$(dirname "$0")/in_sandbox.sh"
R=$1
export TITANIA_STRICT=1 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server
if [ "$2" = real ]; then
    two=$(awk '/^Cpus_allowed_list/ { n = split($2, r, ","); for (i = 1; i <= n; i++) { m = split(r[i], e, "-"); for (c = e[1] + 0; c <= e[m] + 0; c++) { a = b; b = c; k++ } }
               print (k > 1 ? a "," b : b) }' /proc/self/status)
    case $two in *,*) n=2 ;; *) n=1 ;; esac
    taskset -c "$two" "$R" test_cpu_topology_1440.exe real $n
    exit
fi
T=$(mktemp -d "${TMPDIR:-/tmp}/titania-cputree-XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT
put() { mkdir -p "$T/${1%/*}" && printf '%b\n' "$2" >"$T/$1"; }
cache() { put "$1/level" "$2"; put "$1/type" "$3"; put "$1/size" "$4"; put "$1/shared_cpu_list" "$5"; }
C=sys/devices/system/cpu
put $C/online 0-3
for i in 0 1 2 3; do
    put $C/cpu$i/cpu_capacity 1024
    put $C/cpu$i/topology/physical_package_id 0
    put $C/cpu$i/topology/core_id $((i % 2))
    put $C/cpu$i/topology/core_cpus_list $i
    cache $C/cpu$i/cache/index0 1 Data 48K $i
    if [ $i -lt 2 ]; then l2=$i; else l2=2-3; fi
    cache $C/cpu$i/cache/index1 2 Unified 2048K $l2
    [ $i -ge 2 ] || cache $C/cpu$i/cache/index2 3 Unified 30720K 0-1
done
put sys/devices/cpu_core/cpus 0-1
put sys/devices/cpu_atom/cpus 2-3
N=sys/devices/system/node
put $N/online 0-2
put $N/node0/cpulist 0-1
put $N/node1/cpulist 2-3
put $N/node2/cpulist ''
for i in 0 1 2; do
    put $N/node$i/meminfo "Node $i MemTotal:       9000 kB\nNode $i MemFree:        ${i}000 kB\nNode $i MemUsed:        1 kB\nNode $i Active(file):   200 kB\nNode $i Inactive(file): 300 kB\nNode $i SReclaimable:   50 kB"
done
P=sys/class/power_supply
put $P/BAT0/type Battery; put $P/BAT0/capacity 90; put $P/BAT0/energy_full 60000000; put $P/BAT0/status Charging
put $P/BAT1/type Battery; put $P/BAT1/capacity 10; put $P/BAT1/energy_full 20000000; put $P/BAT1/status "Not charging"
put $P/ucsi-source-psy-1/type USB; put $P/ucsi-source-psy-1/online 0
TITANIA_TEST_HOOKS=1 TITANIA_FP_ROOT=$T taskset -c 0-3 "$R" test_cpu_topology_1440.exe tree
