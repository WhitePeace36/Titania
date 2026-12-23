#!/bin/sh
# sh tests/sandbox.sh -w "$PWD/build" sh tests/pipes_wakes.sh <runtime> <test exe>: test_pipes_1440 unlock ends a thread in LockFileEx and
# then locks and unlocks another range 500 times. The ended thread stayed counted as a sleeper (bug): each UnlockFile woke
# nobody with a system call. As net_state_wakes.sh.
. "$(dirname "$0")/in_sandbox.sh"
R=$(realpath "$1") EXE=$(realpath "$2"); T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
strace -f --seccomp-bpf -qq -e trace=futex -e signal=none -o "$T/log" "$R" "$EXE" unlock || exit 1
[ -s "$T/log" ] || { echo "strace wrote nothing"; exit 1; }
n=$(grep -E 'FUTEX_WAKE_PRIVATE, 2147483647\) += 0' "$T/log" | sed 's/.*futex(\(0x[0-9a-f]*\).*/\1/' | sort | uniq -c | sort -rn | awk 'NR == 1 { print $1 }')
[ "${n:-0}" -lt 20 ] && echo "PIPES WAKES OK" || { echo "$n system calls woke nobody at one address"; exit 1; }
