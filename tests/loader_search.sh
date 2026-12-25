#!/bin/sh
# test_loader_search_1440 start (R1, R2, BRK-7): the second start of a program in a prefix asks each thing once. In the tests directory: sh loader_search.sh TITANIA
# A Proton of five small DLLs stands in for the real one; strace writes a file for each thread, so no line is torn.
. "$(dirname "$0")/in_sandbox.sh"
command -v strace >/dev/null && strace -qq -o /dev/null true 2>/dev/null || { echo "SKIP: no strace"; exit 0; }
t=$(mktemp -d) || exit 1; t=$(realpath "$t"); trap 'rm -rf "$t"' EXIT
for a in x86_64 i386; do
    mkdir -p "$t/proton/files/lib/wine/dxvk/$a-windows"
    for d in d3d11 dxgi d3d10core d3d9 d3d8; do cp test_loader_2_dep.dll "$t/proton/files/lib/wine/dxvk/$a-windows/$d.dll"; done
done
ln -s proton "$t/link"
export TITANIA_PROTON="$t/link"
"$1" test_loader_search_1440.exe start >/dev/null 2>&1   # stages the DLLs and starts the services, which strace would wait for
sleep 0.1                                                # (a folder that changed just now is read again)
strace -ff --seccomp-bpf -qq -y -e trace=getdents64,readlink,openat,read,%%stat -e signal=none -o "$t/s" "$1" test_loader_search_1440.exe start 2>&1 | grep -q "LOADER SEARCH start OK" || { echo "FAIL: it did not start"; exit 1; }
cat "$t"/s.* >"$t/all"; ok=1
most() { echo "$2: $1, at most $3"; [ "$1" -le "$3" ] || { echo "FAIL: $2"; ok=0; }; }
twice=$(sed -n 's/^getdents64([0-9]*<\(.*\)>, .* = 0$/\1/p' "$t/all" | grep -e "^$t/proton" -e "/windows/sys" | sort | uniq -c | awk '$1 > 1')
[ -z "$twice" ] || { echo "FAIL: folders that were read more than once:"; echo "$twice"; ok=0; }
[ "$(grep -Ec "^(getdents64\([0-9]*<|[a-z0-9]*stat[a-z0-9]*\(.*\")$t/proton/files/lib/wine/dxvk/" "$t/all")" -gt 0 ] || { echo "FAIL: the Proton was not looked at"; ok=0; }
most "$(grep -c "^readlink(\"$t/" "$t/all")" "links looked for in the path of the Proton" 8
most "$(grep -c '^openat(.*"/proc/modules"' "$t/all")" "openings of /proc/modules" 1
most "$(grep -c '^read([0-9]*</proc/cpuinfo>' "$t/all")" "reads of /proc/cpuinfo" 6
most "$(grep -c '^[a-z0-9]*stat[a-z0-9]*(.*/dosdevices/[a-z]:".*ENOENT' "$t/all")" "looks at drive letters that are not there (LSE-2)" 0
[ $ok = 1 ] && echo "LOADER SEARCH start COUNTED"
