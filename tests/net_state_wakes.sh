#!/bin/sh
# tests/net_state_wakes.sh <runtime> <test exe>: test_net_state_1440 waiter ends threads in their sleep and then completes
# 300 receives. A sleeper counted beside the word it slept on was never taken off (bug): each completion woke nobody with a
# system call, about 200 times at one address. Now the first waker takes the mark away.
R=$(realpath "$1") EXE=$(realpath "$2"); T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
strace -f --seccomp-bpf -qq -e trace=futex -e signal=none -o "$T/log" "$R" "$EXE" waiter || exit 1
[ -s "$T/log" ] || { echo "strace wrote nothing"; exit 1; }
n=$(grep -E 'FUTEX_WAKE_PRIVATE, 2147483647\) += 0' "$T/log" | sed 's/.*futex(\(0x[0-9a-f]*\).*/\1/' | sort | uniq -c | sort -rn | awk 'NR == 1 { print $1 }')
[ "${n:-0}" -lt 20 ] && echo "NET STATE WAKES OK" || { echo "$n system calls woke nobody at one address"; exit 1; }
