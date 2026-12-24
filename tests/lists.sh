#!/bin/sh
# lists.sh FOLDER_OF_THE_TESTS PART...: test_lists_1440.exe with folders that cannot be listed, or not to their end (list_faults.c)
. "$(dirname "$0")/in_sandbox.sh"
B=$1; shift
T=$B/../titania X=$B/test_lists_1440.exe
C=$TITANIA_PREFIX/drive_c/ttl-$$ O=$(mktemp -d /dev/shm/ttl-XXXXXX) || exit 1
D=$(mktemp -d /tmp/ttl-XXXXXX) || exit 1
clean() { rm -f "$TITANIA_PREFIX/dosdevices/q:"; chmod -R u+rwx "$C" "$D" "$O" 2>/dev/null; rm -rf "$C" "$D" "$O"; }
trap clean EXIT
t() { LD_PRELOAD=$B/list_faults.so "$T" "$X" "$@" || fail=1; }
win() { printf 'Z:%s' "$1" | tr / '\\'; }
fail=0
for part; do
    d=$D/$part w=
    [ $part != msi ] || { d=$C w='C:\ttl-'$$; }   # (the installer moves files of the prefix only)
    [ -n "$w" ] || w=$(win "$d")
    mkdir -p "$d/whole" "$d/broken" "$d/closed" "$d/tt_emfile" "$d/tt_eacces" "$d/tt_first" "$d/tt_eintr" "$d/closed_ro" "$d/tt_empty" "$d/closed_tree/m" "$d/closed_empty/m" "$d/broken_tree/sub"
    : >"$d/broken/tt_breaks"; : >"$d/broken_tree/sub/tt_breaks"   # (first: tmpfs lists the newest entry first)
    for f in whole broken tt_emfile tt_eacces tt_eintr; do : >"$d/$f/x1"; : >"$d/$f/x2"; : >"$d/$f/x3"; done
    mkdir "$d/broken/d1"; ln -s loop "$d/loop"
    : >"$d/closed_tree/a.txt"; : >"$d/closed_tree/m/in.txt"; : >"$d/broken_tree/first.txt"; : >"$d/broken_tree/sub/in.txt"
    chmod 0 "$d/closed" "$d/closed_tree/m" "$d/closed_empty/m"; chmod 311 "$d/closed_ro"
    case $part in
    shell)
        t shell "$w" "$(win "$O")"
        chmod 700 "$d/closed_tree/m"; [ -e "$d/closed_tree/m/in.txt" ] || { echo "FAIL: a file nobody could see was deleted"; fail=1; };;
    pbk)
        t pbk "$w" one
        attrs() { python3 -I -c 'import os, sys; f = sys.argv[1]
if len(sys.argv) > 2: [os.setxattr(f, "user.tt%0243d" % i, b"value") for i in range(17)]
print(sorted((n, os.getxattr(f, n)) for n in os.listxattr(f)))' "$@"; }
        before=$(attrs "$d/book.pbk" set) || fail=1
        t pbk "$w" two
        grep -q two "$d/book.pbk" && [ ${#before} -gt 4096 ] && [ "$(attrs "$d/book.pbk")" = "$before" ] || { echo "FAIL: the phonebook lost its attributes"; fail=1; };;
    cmd)
        for f in b_copy b_move b_ren b_del b_rd; do mkdir "$d/$f"; for x in tt_breaks x1 x2 x3; do : >"$d/$f/$x"; done; done
        t cmd "$w";;
    cmdfull)
        printf first >"$d/tt_full_first"; printf abc >"$d/tt_unreadable"
        t cmdfull "$w" "$(win "$O")"
        [ "$(cat "$d/tt_full_first")" = first ] || { echo "FAIL: copy a+b a on a full disk lost a"; fail=1; };;
    walks)
        mkdir -p "$d/tt_first_held" "$d/sd" "$O/Trash/info" "$O/Trash/files/tt_eintr_gone" "$TITANIA_PREFIX/dosdevices"
        for x in x1 x2 x3; do : >"$d/tt_first_held/$x"; : >"$d/sd/$x"; : >"$O/Trash/files/tt_eintr_gone/$x"; done
        printf '[Trash Info]\nPath=%s\nDeletionDate=2026-01-02T03:04:05\n' "$TITANIA_PREFIX/drive_c/gone" >"$O/Trash/info/tt_eintr_gone.trashinfo"
        ln -sfn "$O" "$TITANIA_PREFIX/dosdevices/q:"
        TT_EINTR_IN=dosdevices XDG_DATA_HOME=$O t walks "$w"
        [ ! -e "$O/Trash/files/tt_eintr_gone" ] || { echo "FAIL: left in the bin: $(ls "$O/Trash/files/tt_eintr_gone")"; fail=1; }
        python3 -I -c 'import os, sys; left = [f for f in os.listdir(sys.argv[1]) if "user.wine.sd" in os.listxattr(sys.argv[1] + "/" + f)]; left and sys.exit("FAIL: descriptors stayed: %s" % left)' "$d/tt_eintr_sd" 2>&1 || fail=1;;
    msi)
        M=$TITANIA_PREFIX/drive_c/Config.Msi/ttSTALE1; mkdir -p "$M"; : >"$M/1"; : >"$M/2"   # (of an installation that died)
        TT_EINTR_IN=Config.Msi t msi "$w"
        [ ! -e "$M" ] || { echo "FAIL: left behind: $M"; rm -rf "$M"; fail=1; };;
    small)
        mkdir -p "$O/Trash/info" "$O/Trash/files"; : >"$O/Trash/info/tt_breaks"
        export XDG_DATA_HOME=$O; t small "$w";;
    *)  t $part "$w" "$(win "$O")";;
    esac
done
[ $fail = 0 ] && echo "TEST_LISTS_1440 OK"
exit $fail
