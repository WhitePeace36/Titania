#!/bin/sh
# folders.sh FOLDER_OF_THE_TESTS PART...: test_folders_1440.exe with an empty folder on each of two file systems or inside the prefix, a counter of folder reads, a limit for a file and a readdir as strict as POSIX allows.
. "$(dirname "$0")/in_sandbox.sh"
B=$1; shift
T=$B/../titania X=$B/test_folders_1440.exe
D=$(mktemp -d /tmp/ttfo-XXXXXX) O=$(mktemp -d /dev/shm/ttfo-XXXXXX) || exit 1
trap 'rm -rf "$D" "$O"' EXIT
mark() { python3 -I -c 'import os, sys; [os.setxattr(f, sys.argv[1], b"1") for f in sys.argv[2:]]' "$@" || exit 1; }
linux() { for f; do [ "$(cat "$f" 2>&1)" = linux ] || { echo "FAIL: the Linux file $f is gone"; fail=1; }; done; }
win() { printf 'Z:%s' "$1" | tr / '\\'; }
fail=0
for part; do
    d=$D/tt_reads_$part; mkdir "$d"
    case $part in
    deletes)
        # as an older Titania left them: the streams are marked, their files are not
        for i in $(seq 0 49); do : >"$d/d$i"; done
        for f in old other; do printf x >"$d/$f"; printf kept >"$d/$f:s"; done
        python3 -I -c 'import os, sys; [os.setxattr(f, "user.titania.ads", b"1") for f in sys.argv[1:]]' "$d/old:s" "$d/other:s" || exit 1
        chmod 444 "$d/other"
        : >"$D/count"
        TT_DIR_READS=$D/count LD_PRELOAD=$B/dir_reads.so "$T" "$X" deletes "$(win "$d")" || fail=1
        n=$(wc -c <"$D/count"); echo "51 deletes, $n folder reads"
        [ "$n" -le 10 ] || { echo "FAIL: every delete reads the folder"; fail=1; };;
    marks)
        : >"$d/target"; ln -s target "$d/link"
        "$T" "$X" marks "$(win "$d")" || fail=1;;
    nomarks)
        p=$TITANIA_PREFIX/drive_c/ttfo-$$; mkdir -p "$p"
        LD_PRELOAD=$B/folder_faults.so "$T" "$X" nomarks "C:\\ttfo-$$" || fail=1
        rm -rf "$p";;
    fails)
        head -c 5242880 /dev/zero >"$d/big5"
        head -c 5242880 /dev/zero >"$d/e:big"; mark user.titania.ads "$d/e:big"
        prlimit --fsize=4194304 "$T" "$X" fails "$(win "$d")" || fail=1;;
    unsynced) LD_PRELOAD=$B/folder_faults.so "$T" "$X" unsynced "$(win "$d")" "$(win "$O")" || fail=1;;
    stuck)
        printf stuck >"$d/a"
        python3 -I -c 'import os, sys; os.setxattr(sys.argv[1], "user.DOSATTRIB", b"0x6")' "$d/a" || exit 1
        chmod 444 "$d/a"; chmod 555 "$d"
        "$T" "$X" stuck "$(win "$d")" "$(win "$O")" || fail=1
        chmod 755 "$d";;
    keeps|keepslink)
        o=$O/$part; to=$(win "$o"); mkdir -p "$o/ro"
        if [ $part = keepslink ]; then   # the same through a link of the prefix
            mkdir -p "$TITANIA_PREFIX/drive_c"; ln -s "$o" "$TITANIA_PREFIX/drive_c/ttlink-$$"; to="C:\\ttlink-$$"
        fi
        printf old >"$o/ro/a"; chmod 555 "$o/ro"
        printf linux >"$o/n:s"; ln -s /dev/null "$o/null"
        printf data >"$d/m"; printf kept >"$d/m:s"; mark user.titania.ads "$d/m:s"
        "$T" "$X" keeps "$(win "$d")" "$to" || fail=1
        linux "$o/n:s"
        chmod 755 "$o/ro"; rm -rf "$o"; rm -f "$TITANIA_PREFIX/drive_c/ttlink-$$";;
    drivelink)   # a prefix of its own whose drive_c is a link: its files are the prefix's, those of a folder linked in it are not
        mkdir -p "$D/pfx" "$O/drv/w"; ln -s "$O/drv" "$D/pfx/drive_c"; ln -s "$d" "$O/drv/doc"
        for f in "$O/drv/w/d" "$d/d"; do printf old >"$f"; printf linux >"$f:2024"; done
        TITANIA_PREFIX=$D/pfx "$T" "$X" drivelink 'C:\w' 'C:\doc' || fail=1
        [ ! -e "$O/drv/w/d:2024" ] || { echo "FAIL: DeleteFile left the stream in the linked drive_c"; fail=1; }
        linux "$d/d:2024"; rm -rf "$O/drv";;
    unread)
        for f in a b; do printf data >"$d/$f"; printf kept >"$d/$f:s"; done
        mark user.titania.ads "$d/a:s" "$d/b:s"; mark user.titania.streams "$d/a"
        LD_PRELOAD=$B/folder_faults.so "$T" "$X" unread "$(win "$d")" "$(win "$O")" || fail=1;;
    dropbox)
        printf data >"$d/a"; chmod 311 "$d"
        "$T" "$X" dropbox "$(win "$d")" "$(win "$O")" || fail=1
        chmod 755 "$d";;
    hostlink)
        for f in c d m; do printf old >"$d/$f"; printf linux >"$d/$f:2024"; done
        printf gone >"$d/c:s"; mark user.titania.ads "$d/c:s"
        mkdir -p "$TITANIA_PREFIX/drive_c"; ln -s "$d" "$TITANIA_PREFIX/drive_c/ttlink-$$"
        "$T" "$X" hostlink "C:\\ttlink-$$" || fail=1
        linux "$d/c:2024" "$d/d:2024" "$d/m:2024"
        rm "$TITANIA_PREFIX/drive_c/ttlink-$$";;
    threads)
        (cd "$d" && seq -f f%g 0 2999 | xargs touch)   # (a program that makes them reads the whole folder for each: B-1)
        LD_PRELOAD=$B/one_dirent.so "$T" "$X" threads "$(win "$d")" || fail=1;;
    *)  "$T" "$X" "$part" "$(win "$d")" "$(win "$O")" || fail=1;;
    esac
done
[ $fail = 0 ] && echo "TEST_FOLDERS_1440 OK"
exit $fail
