#!/bin/sh
# folders.sh FOLDER_OF_THE_TESTS PART...: test_folders_1440.exe with an empty folder on each of two file systems or inside the prefix, a counter of folder reads, a limit for a file and a readdir as strict as POSIX allows.
B=$1; shift
T=$B/../titania X=$B/test_folders_1440.exe
D=$(mktemp -d /tmp/ttfo-XXXXXX) O=$(mktemp -d /dev/shm/ttfo-XXXXXX) || exit 1
trap 'rm -rf "$D" "$O"' EXIT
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
        prlimit --fsize=4194304 "$T" "$X" fails "$(win "$d")" || fail=1;;
    unsynced) LD_PRELOAD=$B/folder_faults.so "$T" "$X" unsynced "$(win "$d")" "$(win "$O")" || fail=1;;
    stuck)
        printf stuck >"$d/a"
        python3 -I -c 'import os, sys; os.setxattr(sys.argv[1], "user.DOSATTRIB", b"0x6")' "$d/a" || exit 1
        chmod 444 "$d/a"; chmod 555 "$d"
        "$T" "$X" stuck "$(win "$d")" "$(win "$O")" || fail=1
        chmod 755 "$d";;
    threads) LD_PRELOAD=$B/one_dirent.so "$T" "$X" threads "$(win "$d")" || fail=1;;
    *)  "$T" "$X" "$part" "$(win "$d")" "$(win "$O")" || fail=1;;
    esac
done
[ $fail = 0 ] && echo "TEST_FOLDERS_1440 OK"
exit $fail
