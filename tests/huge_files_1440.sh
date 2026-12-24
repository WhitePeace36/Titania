#!/bin/sh
# test_huge_files_1440: huge_files_1440.sh TITANIA PART. A PC whose tmpfs gives huge pages (mount option huge=always, the kernel parameter
# transparent_hugepage_tmpfs=always), whatever this one does: XDG_RUNTIME_DIR and /dev/shm are file systems of the test's own.
#   names  CRS-1: a named event, mutex, pipe or job takes 4 KB there, not 2 MB; so does all else that programs leave in these two folders
#   full   ... and a full XDG_RUNTIME_DIR is an error of the call, never a crash
#   own    the runtime's own variables take no huge pages (16 MB in each process)
#   watch  CRS-5: closing a folder watch, however long the kernel takes for it, holds nobody up who uses another one
. "$(dirname "$0")/in_sandbox.sh"
RT=$1 PART=$2 X=test_huge_files_1440.exe
D=$(mktemp -d /tmp/tt-huge.XXXXXX) || exit 1
trap 'exec 3>&-; rm -rf "$D"' EXIT
mkdir -m 700 "$D/run" "$D/tree"
unset TITANIA_TEST_TMP
export XDG_RUNTIME_DIR=$D/run
# huge SIZE COMMAND...: with both folders on such file systems, as the user we are
huge() {
    U=$(id -u) G=$(id -g) unshare -Urm sh -c 'o=huge=always,size=$1 d=$2; shift 2; mount -t tmpfs -o "$o,mode=0700" tmpfs "$d" && mount -t tmpfs -o huge=always,mode=1777 tmpfs /dev/shm &&
        exec bwrap --dev-bind / / --unshare-user --uid $U --gid $G "$@"' sh "$1" "$D/run" sh -c 'shift; "$@"' sh "$@"
}
[ "$PART" = watch ] || [ "$PART" = own ] || huge 64m true 2>/dev/null || { echo "SKIP: no bwrap, no namespaces or no tmpfs with huge pages here"; exit 0; }
case $PART in
names)
    huge 256m sh -c '
        dd if=/dev/zero of="$1/run/probe" bs=1 count=1 2>/dev/null; [ "$(stat -c %b "$1/run/probe")" -gt 8 ] || { echo "SKIP: this kernel gives small files small pages all the same"; exit 0; }
        rm "$1/run/probe"; mkfifo "$1/in"
        "$2" "$3" names <"$1/in" >"$1/out" & p=$!
        exec 3>"$1/in"
        i=0; until grep -q "^LOOK\|^HUGE" "$1/out" || [ $i -ge 400 ]; do sleep 0.05; i=$((i + 1)); done
        find "$1/run" /dev/shm -type f -printf "%b %s %P\n" >"$1/files"
        echo >&3; wait $p; r=$?; cat "$1/out"
        # what a file is in pages of 4 KB; one of 2 MB and more may be in huge ones
        awk '\''{ page = $2 < 2097152 ? 4096 : 2097152; n++; kb += $1 / 2; if ($3 ~ /[.]pw[.]/) seen["pw"] = 1
                 if ($1 * 512 > int(($2 + page - 1) / page) * page) { print "FAIL: " $1 / 2 " KB for the " $2 " bytes of " $3; bad = 1 } }
               END { print n " files, " kb " KB" (seen["pw"] ? "" : ", none of a waiting write"); exit !seen["pw"] || bad || n < 60 }'\'' "$1/files" && [ $r = 0 ]' sh "$D" "$RT" $X ;;
full) huge 8m "$RT" $X full "Z:$D/run" ;;
own) "$RT" $X own ;;
watch)
    command -v strace >/dev/null && strace -qq -o /dev/null true 2>/dev/null || { echo "SKIP: no strace"; exit 0; }
    "$RT" hello.exe >/dev/null   # makes the prefix: under strace that takes 4 s
    strace -f -qq -o "$D/log" -e signal=none -P anon_inode:inotify -e trace=close -e inject=close:delay_enter=600000 "$RT" $X watch "Z:$D/tree" 600 ;;
*) echo "FAIL: no part $PART"; exit 1 ;;
esac
