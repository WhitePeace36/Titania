#!/bin/sh
# lists.sh FOLDER_OF_THE_TESTS PART...: test_lists_1440.exe with folders that cannot be listed, or not to their end (list_faults.c)
. "$(dirname "$0")/in_sandbox.sh"
B=$1; shift
T=$B/../titania X=$B/test_lists_1440.exe
C=$TITANIA_PREFIX/drive_c/ttl-$$ O=$(mktemp -d /dev/shm/ttl-XXXXXX) || exit 1
D=$(mktemp -d /tmp/ttl-XXXXXX) || exit 1
clean() { chmod -R u+rwx "$C" "$D" "$O" 2>/dev/null; rm -rf "$C" "$D" "$O"; }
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
    small)
        mkdir -p "$O/Trash/info" "$O/Trash/files"; : >"$O/Trash/info/tt_breaks"
        export XDG_DATA_HOME=$O; t small "$w";;
    *)  t $part "$w" "$(win "$O")";;
    esac
done
[ $fail = 0 ] && echo "TEST_LISTS_1440 OK"
exit $fail
