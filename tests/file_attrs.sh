#!/bin/sh
# file_attrs.sh FOLDER_OF_THE_TESTS PART...: test_file_attrs_1440.exe: dates, copies; with fs_faces.so: folders, faces (small folders that answer as other
# file systems).
. "$(dirname "$0")/in_sandbox.sh"
B=$1; shift
T=${TT_RUNTIME:-$B/../titania} X=$B/test_file_attrs_1440.exe
D=$(mktemp -d /tmp/ttfa-XXXXXX) O=$(mktemp -d /dev/shm/ttfa-XXXXXX) || exit 1
trap 'rm_prefixes "$T" "$D" "$O"' EXIT
win() { printf 'Z:%s' "$1" | tr / '\\'; }
fail=0
bad() { echo "FAIL: $*"; fail=1; }
# on KIND PART: the part in the folder tt_fs_KIND
on() { [ -d "$d/tt_fs_$1" ] || mkdir "$d/tt_fs_$1"; LD_PRELOAD=$B/fs_faces.so "$T" "$X" "$2" "$(win "$d/tt_fs_$1")" "$(win "$O")" || bad "$2 on $1"; }
for part; do
    d=$D/$part; mkdir "$d"
    case $part in
    dates)
        touch "$d/host_dated" "$d/host_plain" "$d/host_blank" "$d/host_text"
        python3 -I - "$d" <<'E' || bad "the attributes"
import os, sys
for n, v in ("dated", b"0x6 1d0000000000000"), ("plain", b"0x22"), ("blank", b"0x2 "), ("text", b"0x2 no date"): os.setxattr(sys.argv[1] + "/host_" + n, "user.DOSATTRIB", v)
E
        "$T" "$X" dates "$(win "$d")" "$(win "$O")" || bad dates
        # what older versions read: the attributes, a blank, at most 31 characters in all
        python3 -I - "$d/over" <<'E' || bad "the attribute on the disk"
import os, re, sys
v = os.getxattr(sys.argv[1], "user.DOSATTRIB")
if len(v) > 27 or not re.fullmatch(rb"0x20 [0-9a-f]+", v): sys.exit(f"FAIL: {v}")
E
        ;;
    folders)
        for k in ntfs3 exfat fat32 smb; do
            f=$d/tt_fs_$k; mkdir "$f"; : >"$f.reads"
            (cd "$f" && touch $(seq -f 'File_%03.0f.txt' 0 599)) || bad "the files"
            export TT_DIR_READS="$f.reads"
            on $k folders
        done;;
    faces)
        old_prefix "$d/pfx"; export TITANIA_PREFIX="$d/pfx"; mkdir -p "$d/pfx/dosdevices"
        on nosize nosize; on big big; on nochmod read_only
        for k in exfat fat32; do mkdir "$d/tt_fs_$k"; ln -sfn "$d/tt_fs_$k" "$d/pfx/dosdevices/x:"; on $k fat; done
        for k in nfs fuse ntfs3; do mkdir "$d/tt_fs_$k"; (cd "$d/tt_fs_$k" && touch a .nfs0000000000abcdef00000001 .nfs_notes .fuse_hidden0000000a00000001 .fuse_hidden_x); on $k deleted_names; done;;
    *) "$T" "$X" "$part" "$(win "$d")" || bad "$part";;
    esac
done
[ $fail = 0 ] && echo "TEST_FILE_ATTRS_1440 OK"
exit $fail
