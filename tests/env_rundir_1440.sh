#!/bin/sh
# test_env_rundir_1440: env_rundir_1440.sh TITANIA PART. Folders and limits of the host that are not the usual ones, all inside of a private folder;
# the size of a file system, noexec and the filter of system calls need bwrap and unshare: "SKIP: ..." where they cannot be used.
. "$(dirname "$0")/in_sandbox.sh"
RT=$1 PART=$2 X=test_env_rundir_1440.exe
D=$(mktemp -d /tmp/tt-env.XXXXXX) || exit 1
trap 'rm -rf "$D"' EXIT
mkdir -m 700 "$D/run" "$D/tree"
unset TITANIA_TEST_TMP
# tree TOPS SUBS [FILE]: folders tN/sN
tree() { for t in $(seq 0 $(($1 - 1))); do (mkdir "$D/tree/t$t" && cd "$D/tree/t$t" && mkdir $(seq -f 's%.0f' 0 $(($2 - 1)))) || exit 1; [ -z "$3" ] || touch "$D/tree/t$t"/s*/. ; done; }
# mounted OPTIONS PART: with a file system of its own as the runtime folder, as the user we are
mounted() {
    unshare -Urm true 2>/dev/null && bwrap --dev-bind / / true 2>/dev/null || { echo "SKIP: no bwrap or no namespaces here"; exit 0; }
    U=$(id -u) G=$(id -g) XDG_RUNTIME_DIR=$D/run unshare -Urm sh -c 'mount -t tmpfs -o "mode=0700,$1" tmpfs "$2" && shift 2 &&
        exec bwrap --dev-bind / / --unshare-user --uid $U --gid $G "$@"' sh "$1" "$D/run" "$RT" $X "$2" "Z:$D/run"
}
case $PART in
left) XDG_RUNTIME_DIR=$D/run "$RT" $X left "Z:$D/run" ;;
room) mounted size=16m room ;;
noexec) mounted size=16m,noexec noexec ;;
race) XDG_RUNTIME_DIR=$D/run "$RT" $X race "Z:$D/tree" ;;
racemem) mounted size=1m racemem ;;
far) bwrap --dev-bind / / --unshare-user true 2>/dev/null || { echo "SKIP: no bwrap or no namespaces here"; exit 0; }
    export XDG_RUNTIME_DIR="$D/run"
    "$RT" $X far "Z:$D/run" & i=0
    while [ ! -e "$D/run/begin" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
    bwrap --dev-bind / / --unshare-user "$RT" $X fill EnvFar 2097152; r=$?
    : >"$D/run/end"; [ $r = 0 ] || echo "FAIL: a program in another user namespace cannot use the section: $r"
    wait $! && [ $r = 0 ] || exit 1 ;;
unread) tree 3 10; find "$D/tree" -type d -exec touch -a -d 2001-01-01 {} +
    TITANIA_TEST_HOOKS=1 TT_TEST_DIRSCAN_MS=60000 TT_TEST_INOTIFY_WATCHES=5 "$RT" $X unread "Z:$D/tree" || exit 1
    n=$(find "$D/tree" -type d -newerat 2002-01-01 -printf x | wc -c)   # (none at all: no access times here)
    [ "$n" -ge 1 ] && [ "$n" -le 5 ] || { echo "FAIL: the call read $n folders, 5 are watched"; exit 1; } ;;
proc) bwrap --dev-bind / / true 2>/dev/null || { echo "SKIP: no bwrap or no namespaces here"; exit 0; }
    tree 3 10; mkdir "$D/tree/p"
    TITANIA_TEST_HOOKS=1 TT_TEST_DIRSCAN_MS=100 TT_TEST_INOTIFY_WATCHES=5 bwrap --dev-bind / / --dev-bind /proc "$D/tree/p" "$RT" $X proc "Z:$D/tree" ;;
lost) tree 100 84; TITANIA_TEST_HOOKS=1 TT_TEST_DIRSCAN_MS=200 "$RT" $X lost "Z:$D/tree" 100 84 ;;
refused) tree 3 10; TITANIA_TEST_HOOKS=1 TT_TEST_DIRSCAN_MS=100 TT_TEST_INOTIFY_WATCHES=20 "$RT" $X refused "Z:$D/tree" 3 10 2>"$D/err" ; r=$?
    grep -q 'fs.inotify.max_user_watches' "$D/err" || { cat "$D/err"; echo "FAIL: the limit is not named"; exit 1; }
    exit $r ;;
notify) tree 3 4; for f in "$D"/tree/t*/s*; do : >"$f/g.txt"; done
    TITANIA_TEST_HOOKS=1 TT_TEST_DIRSCAN_MS=100 TT_TEST_INOTIFY_WATCHES=8 "$RT" $X notify "Z:$D/tree" 3 4 ;;
many) prlimit --nofile=256:256 "$RT" $X many "Z:$D/tree" ;;
nodir) XDG_RUNTIME_DIR=$D/none "$RT" $X nodir ;;
nopidfd) bwrap --dev-bind / / true 2>/dev/null || { echo "SKIP: no bwrap or no namespaces here"; exit 0; }
    # pidfd_open (434 everywhere) is EPERM, everything else is allowed
    python3 -I -c 'import struct, sys; sys.stdout.buffer.write(b"".join(struct.pack("=HBBI", *i) for i in ((0x20, 0, 0, 0), (0x15, 0, 1, 434), (6, 0, 0, 0x50001), (6, 0, 0, 0x7FFF0000))))' >"$D/filter"
    bwrap --dev-bind / / --seccomp 9 "$RT" $X nopidfd 9<"$D/filter" 2>"$D/err"; r=$?
    grep -q 'pidfd_open' "$D/err" || { cat "$D/err"; echo "FAIL: the call is not named"; exit 1; }
    exit $r ;;
*) echo "FAIL: no part $PART"; exit 1 ;;
esac
