#!/bin/sh
# xp_stats.sh sync|nosync|any titania vkclear.exe: what a swapchain on another process's window costs
# (TITANIA_XP_STATS=1), with a GPU load of several ms per frame (VKCLEAR_LOAD blits).
#   sync    the compositor has linux-drm-syncobj-v1: no present waits for the GPU on the CPU, frames
#           are handed over while they still render, and a present takes less time than the same
#           one with TITANIA_EXPLICIT_SYNC=0, which waits for every frame
#   nosync  implicit sync: every present waits
# Prints XP STATS OK when that holds.
. "$(dirname "$0")/in_sandbox.sh"
want=$1; shift
field() {  # $1 output, $2 field: avg (us) | waits | pending | kind | presents
    printf '%s\n' "$1" | sed -n 's/.*xp stats (presenter, \([a-z]*\) sync): \([0-9]*\) presents, vkQueuePresentKHR wall avg \([0-9.]*\) us.*, \([0-9]*\) waited for the GPU on the CPU, \([0-9]*\) handed over while still rendering.*/\1 \2 \3 \4 \5/p' |
        awk -v f="$2" 'NR == 1 { if (f == "kind") print $1; if (f == "presents") print $2; if (f == "avg") print $3; if (f == "waits") print $4; if (f == "pending") print $5 }'
}
one() {  # the output of one run; fails unless both sides logged their line
    o=$(TITANIA_XP_STATS=1 VKCLEAR_LOAD=${VKCLEAR_LOAD:-12} "$@" 120 remote 2>&1); printf '%s\n' "$o"
    printf '%s\n' "$o" | grep -q 'VKCLEAR REMOTE OK' && printf '%s\n' "$o" | grep -q 'xp stats (owner.* frames committed' && [ "$(field "$o" presents)" = 120 ]
}
a=$(one "$@") || { printf '%s\n' "$a"; echo "xp stats: the run failed or logged no stats"; exit 1; }
printf '%s\n' "$a"
kind=$(field "$a" kind); avg=$(field "$a" avg); waits=$(field "$a" waits); pending=$(field "$a" pending)
case $want in
sync)
    [ "$kind" = explicit ] || { echo "xp stats: expected explicit sync, got $kind"; exit 1; }
    [ "$waits" = 0 ] || { echo "xp stats: $waits of 120 explicitly synchronised presents waited for the GPU on the CPU"; exit 1; }
    [ "$pending" -gt 0 ] || { echo "xp stats: no frame was still rendering when it was handed over (no GPU load? then this proves nothing)"; exit 1; }
    b=$(TITANIA_EXPLICIT_SYNC=0 one "$@") || { printf '%s\n' "$b"; echo "xp stats: the implicit run failed"; exit 1; }
    printf '%s\n' "$b"
    [ "$(field "$b" kind)" = implicit ] && [ "$(field "$b" waits)" = 120 ] || { echo "xp stats: TITANIA_EXPLICIT_SYNC=0: expected 120 implicit presents that wait"; exit 1; }
    bavg=$(field "$b" avg)
    echo "xp stats: vkQueuePresentKHR avg $avg us with explicit sync, $bavg us without"
    awk -v a="$avg" -v b="$bavg" 'BEGIN { exit !(a + 0 < 3000 && a + 0 < b + 0) }' || { echo "xp stats: an explicitly synchronised present is not cheaper than one that waits"; exit 1; } ;;
nosync)
    [ "$kind" = implicit ] && [ "$waits" = 120 ] && [ "$pending" = 0 ] || { echo "xp stats: expected 120 implicit presents that wait, got $kind, $waits waits, $pending pending"; exit 1; } ;;
esac
echo "XP STATS OK"
