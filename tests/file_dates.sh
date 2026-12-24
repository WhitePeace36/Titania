#!/bin/sh
# file_dates.sh FOLDER_OF_THE_TESTS PART...: test_file_dates_1440.exe in an empty folder: race (a name comes or goes while it is opened), attrs, flush, dates.
. "$(dirname "$0")/in_sandbox.sh"
B=$1; shift
T=$B/../titania X=$B/test_file_dates_1440.exe
D=$(mktemp -d /tmp/ttfd-XXXXXX) || exit 1
trap 'rm -rf "$D"' EXIT
fail=0
for part; do
    d=$D/$part; mkdir "$d"
    w=$(printf 'Z:%s' "$d" | tr / '\\')
    case $part in
    race) LD_PRELOAD=$B/name_race.so "$T" "$X" race "$w" || fail=1;;
    flush) echo text >"$d/in"; "$T" "$X" flush "$w" <"$d/in" >"$d/out" || { cat "$d/out"; fail=1; };;
    dates)
        touch -d @7258118400 "$d/host"   # 2200-01-01
        "$T" "$X" dates "$w" || fail=1
        for f in SetFileTime=2214000000 NtSetInformationFile=4323456789 utime64=5000000000 host=7258118400; do
            s=$(stat -c %Y "$d/${f%=*}"); [ "$s" = "${f#*=}" ] || { echo "FAIL: ${f%=*} has the date $s on the disk, not ${f#*=}"; fail=1; }
        done;;
    *) "$T" "$X" "$part" "$w" || fail=1;;
    esac
done
[ $fail = 0 ] && echo "TEST_FILE_DATES_1440 OK"
exit $fail
