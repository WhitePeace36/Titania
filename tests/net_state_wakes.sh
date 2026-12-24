#!/bin/sh
# sh tests/sandbox.sh -w "$PWD/build" sh tests/net_state_wakes.sh <runtime> <test exe>: test_net_state_1440 waiter ends threads in their sleep and then completes
# 300 receives. A sleeper counted beside the word it slept on was never taken off (bug): each completion woke nobody with a
# system call, about 200 times at one address. Now the first waker takes the mark away. The sleepers are woken with a signal, so
# those count too. idle: what an ioctlsocket costs.
. "$(dirname "$0")/in_sandbox.sh"
R=$(realpath "$1") EXE=$(realpath "$2"); T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
export TITANIA_PREFIX="$T/pfx"; old_prefix "$TITANIA_PREFIX" hosts; fast_looks   # (strace waits for the end of the session's hosts)
strace -f --seccomp-bpf -qq -e trace=futex,tgkill -e signal=none -o "$T/log" "$R" "$EXE" waiter || exit 1
[ -s "$T/log" ] || { echo "strace wrote nothing"; exit 1; }
n=$(grep -E 'FUTEX_WAKE_PRIVATE, 2147483647\) += 0' "$T/log" | sed 's/.*futex(\(0x[0-9a-f]*\).*/\1/' | sort | uniq -c | sort -rn | awk 'NR == 1 { print $1 }')
[ "${n:-0}" -lt 20 ] || { echo "$n system calls woke nobody at one address"; exit 1; }
n=$(grep -c 'tgkill(' "$T/log")
[ "$n" -lt 20 ] || { echo "$n signals for 300 receives"; exit 1; }
# idle: 1000 times FIONREAD on a socket without data, which games ask every frame: one system call each
strace -f --seccomp-bpf -qq -e trace=ioctl,poll,ppoll,recvfrom,recvmsg -e signal=none -o "$T/log" "$R" "$EXE" idle || exit 1
n=$(grep -cE 'FIONREAD|MSG_PEEK|POLLIN\|POLLRDHUP' "$T/log")
[ "$n" -ge 1000 ] && [ "$n" -lt 1100 ] && echo "NET STATE WAKES OK" || { echo "$n system calls for 1000 FIONREAD"; exit 1; }
