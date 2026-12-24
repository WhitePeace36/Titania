#!/bin/sh
# sh tests/sandbox.sh -w "$PWD/build" sh tests/pipes_wakes.sh <runtime> <test exe>: test_pipes_1440 unlock ends a thread in LockFileEx and
# then locks and unlocks another range 500 times. The ended thread stayed counted as a sleeper (bug): each UnlockFile woke
# nobody with a system call. As net_state_wakes.sh. Then test_pipes_1440 files closes 200 files while a thread waits in a pipe read:
# each CloseHandle asked for the file's kind first (bug: fstat, right before close).
. "$(dirname "$0")/in_sandbox.sh"
R=$(realpath "$1") EXE=$(realpath "$2"); T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
export TITANIA_PREFIX="$T/pfx"; old_prefix "$TITANIA_PREFIX" hosts; fast_looks   # (strace waits for the end of the session's hosts)
strace -f --seccomp-bpf -qq -e trace=futex -e signal=none -o "$T/log" "$R" "$EXE" unlock || exit 1
[ -s "$T/log" ] || { echo "strace wrote nothing"; exit 1; }
n=$(grep -E 'FUTEX_WAKE_PRIVATE, 2147483647\) += 0' "$T/log" | sed 's/.*futex(\(0x[0-9a-f]*\).*/\1/' | sort | uniq -c | sort -rn | awk 'NR == 1 { print $1 }')
[ "${n:-0}" -lt 20 ] || { echo "$n system calls woke nobody at one address"; exit 1; }
strace -f --seccomp-bpf -qq -e trace=%fstat,statx,close,write,pwritev2 -e signal=none -o "$T/files" "$R" "$EXE" files || exit 1
n=$(awk '/"closin/ { on = $1 } $1 != on || $2 == "<..." { next }
    { fd = $2; sub(/^[^(]*\(/, "", fd); sub(/[^0-9].*/, "", fd) }
    $2 ~ /^close\(/ { closed++; if (fd == last) asked++ }
    { last = $2 ~ /^close\(/ ? "none" : fd }
    END { print closed < 200 ? 1000 : asked + 0 }' "$T/files")   # (1000: the closes were not seen)
[ "$n" -lt 20 ] && echo "PIPES WAKES OK" || { echo "the kind of the file asked for before $n closes"; exit 1; }
