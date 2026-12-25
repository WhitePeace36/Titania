#!/bin/sh
# Titania starts whatever the computer, the user, the prefix and the starter look like. Run in build*/tests:
# env_start_1440.sh RUNTIME [CASE...]
. "$(dirname "$0")/in_sandbox.sh"
R=${1:-../titania}; shift
CASES="staged killed leftovers signals home noprefix names"
T=$(mktemp -d "$PWD/env-start.XXXXXX") || exit 1
trap 'rm_prefixes "$R" "$T"' EXIT
export XDG_RUNTIME_DIR="$T" XDG_DATA_HOME="$T/data" XDG_CONFIG_HOME="$T/config" XDG_CACHE_HOME="$T/cache" HOME="$T/home" TITANIA_BUNDLED=0 TITANIA_PROTON=0 TITANIA_VCREDIST=0
unset TITANIA_DEBUG TITANIA_TEST_HOOKS TITANIA_USERNAME TITANIA_DLL_PATH TITANIA_TEST_TEMPLATE
case $("$R" --version) in *i386*) SYS=SysWOW64 LIST=.titania-proton-dlls-32 ARCH=i386-windows ;; *) SYS=system32 LIST=.titania-proton-dlls-64 ARCH=x86_64-windows ;; esac
FAULTS=$PWD/env_start_faults.so
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }
# start PREFIX [VAR=VALUE...]: a program ran in it. dies: the start was killed in the middle
start() { _p=$1; shift; out=$(env "$@" TITANIA_PREFIX="$_p" timeout -k 1 20 "$R" test_env_start_1440.exe run 2>&1); rc=$?; case $out in *"ENV START RAN"*) ;; *) echo "FAIL: start in ${_p##*/}: $rc: $out"; fails=$((fails+1)) ;; esac; }
dies() { _p=$1; shift; (env "$@" LD_PRELOAD="$FAULTS" TITANIA_PREFIX="$_p" "$R" test_env_start_1440.exe run >/dev/null 2>&1); rc=$?; [ $rc = 137 ] || { echo "FAIL: not killed: $*: $rc"; fails=$((fails+1)); }; }

# stand-ins for Proton's DXVK, all of the same size: only times tell one from the other
dxvk() { mkdir -p "$T/proton/files/lib/wine/dxvk/$ARCH" && for f in d3d11 dxgi d3d9 d3d8; do echo "$f $1" >"$T/proton/files/lib/wine/dxvk/$ARCH/$f.dll"; done; export TITANIA_PROTON="$T/proton"; }
# has PREFIX WANT: the versions of d3d11, dxgi, d3d9 and d3d8 there, and how many of them are listed as Titania's
has() {
    got=; for f in d3d11 dxgi d3d9 d3d8; do got=$got$(sed 's/.* //' "$T/$1/drive_c/windows/$SYS/$f.dll" 2>/dev/null || echo -); done
    got="$got $(grep -c . "$T/$1/$LIST" 2>/dev/null)"
    [ "$got" = "$2" ] || { echo "FAIL: $1: '$got', not '$2': $3"; fails=$((fails+1)); }
}
# ENV-2: a prefix that was copied, cloned or restored gets new DLLs, what the user put there stays
staged() {
    alone "$T/a"
    dxvk 1; start "$T/a"; has a "1111 4" "a new prefix"
    cp -a --reflink=auto "$T/a" "$T/b"; cp -a --reflink=auto "$T/a" "$T/d"
    "$R" --clone-prefix "$T/a" "$T/c" >/dev/null || { echo "FAIL: --clone-prefix"; fails=$((fails+1)); }
    for f in d3d11 dxgi d3d9 d3d8; do f=$T/d/drive_c/windows/$SYS/$f.dll; touch -d "@$(stat -c %Y "$f")" "$f"; done   # an archive that knows whole seconds
    s=drive_c/windows/$SYS
    cp -a --reflink=auto "$T/a" "$T/e"; awk 'BEGIN { FS = OFS = "\t" } { $8 = 123456789 } 1' "$T/a/$LIST" >"$T/e/$LIST"   # an archive that knows 100 ns (7z, NTFS)
    for f in d3d11 dxgi d3d9 d3d8; do touch -d "@$(stat -c %Y "$T/e/$s/$f.dll").1234567" "$T/e/$s/$f.dll"; done
    alone "$T/b"; alone "$T/c"; alone "$T/d"; alone "$T/e"
    rm "$T/b/$s/d3d9.dll"; echo "d3d9 u" >"$T/b/$s/d3d9.dll"                                      # the user's own: another file
    echo "d3d9 u" >"$T/c/$s/d3d9.dll"                                                             # written over ours
    echo "d3d8 u" >"$T/u"; touch -d "2020-01-01 00:00:00" "$T/u"; cp -p "$T/u" "$T/a/$s/d3d8.dll"   # an old one with its date
    echo "d3d9 uu" >"$T/u"; touch -r "$T/a/$s/d3d9.dll" "$T/u"; cp -p "$T/u" "$T/a/$s/d3d9.dll"     # another size, the time of ours
    dxvk 2
    start "$T/a"; has a "22uuu 2" "the user's own DLLs in the prefix as it was" 
    start "$T/b"; has b "22u2 3" "a copy (cp -a)"
    start "$T/c"; has c "22u2 3" "a clone"
    start "$T/d"; has d "2222 4" "restored with whole seconds"
    start "$T/e"; has e "2222 4" "restored with 100 ns"
    dxvk 3
    start "$T/b"; has b "33u3 3" "the copy once more"
    start "$T/b" PROTON_NO_D3D11=1; has b "-3u3 2" "PROTON_NO_D3D11 in the copy"
}
# ENV-2, ENV-13: a start that was killed while the DLLs were copied
killed() {
    dxvk 1; dies "$T/a" TT_KILL_AT=.titania-stage. TT_KILL_N=3
    ck "the killed start left its copy" 'ls -A "$T/a/drive_c/windows/$SYS" | grep -q "^\.titania-stage"'
    dxvk 2; start "$T/a"; has a "2222 4" "killed at the third DLL of the first start"
    ck "the copy of the killed start is gone" '! ls -A "$T/a/drive_c/windows/$SYS" | grep "^\.titania-stage"'
    dxvk 3; dies "$T/a" TT_KILL_AT=.titania-stage. TT_KILL_N=2; start "$T/a"; has a "3333 4" "killed before the second new DLL"
    dxvk 4; dies "$T/a" TT_KILL_AT=.titania-stage. TT_KILL_N=2; dxvk 5; start "$T/a"; has a "5555 4" "killed before, and newer DLLs then"
    dxvk 6; dies "$T/a" TT_KILL_AT=.titania-stage. TT_KILL_N=2 TT_KILL_AFTER=1; dxvk 7; start "$T/a"; has a "7777 4" "killed after the second new DLL"
}
# ENV-13: Titania's own files; ENV-14: win.ini
leftovers() {
    w=$T/a/drive_c/windows
    dies "$T/a" TT_KILL_AT=.tt-skel- TT_KILL_N=2
    ck "the killed start left a file" 'find "$T/a" -name ".tt-skel-*" | grep -q .'
    dies "$T/a" TT_KILL_AT=.dll.tt- TT_KILL_N=5
    ck "the killed start left a stub" 'find "$w" -name "*.dll.tt-*" | grep -q .'
    echo mine >"$w/$SYS/notes.dll.tt-abc"; echo mine >"$w/$SYS/busy.dll.tt-$$-1"   # a user's file; one a living process is writing
    start "$T/a" LD_PRELOAD="$FAULTS" TT_FULL=1
    ck "what killed starts left is gone" '! find "$T/a/drive_c" \( -name ".tt-skel-*" -o -name "*.dll.tt-*" \) | grep -v -e notes.dll.tt-abc -e busy.dll.tt-'
    ck "the user's file and the one of a living process stay" '[ -f "$w/$SYS/notes.dll.tt-abc" ] && [ -f "$w/$SYS/busy.dll.tt-$$-1" ]'
    ck "no temporary file of win.ini" '! ls -A "$w" | grep "\.ini\.tt-"'
    start "$T/a"
    ck "win.ini after a full disk" 'grep -q "^MAPI=1" "$w/win.ini"'
    ck "system.ini after a full disk" 'grep -q "^timer=timer.drv" "$w/system.ini"'
    echo mine >"$w/win.ini"; start "$T/a"; ck "the user's win.ini stays" '[ "$(cat "$w/win.ini")" = mine ]'
}
# ENV-16: the starter has all signals blocked
signals() {
    out=$(TITANIA_PREFIX="$T/a" timeout -k 1 10 python3 -I -c 'import os, signal, sys
signal.pthread_sigmask(signal.SIG_BLOCK, signal.valid_signals()); os.execvp(sys.argv[1], sys.argv[1:])' prlimit --core=1: "$R" test_env_start_1440.exe suspend 2>&1); rc=$?
    ck "all signals blocked by the starter" '[ $rc = 0 ] && printf "%s" "$out" | grep -q "ENV START RAN" || { echo "$rc: $out"; false; }'
    out=$(TITANIA_PREFIX="$T/a" timeout -k 1 5 python3 -I -c 'import os, signal, sys
signal.pthread_sigmask(signal.SIG_BLOCK, {s for s in signal.valid_signals() if s >= signal.SIGRTMIN}); os.execvp(sys.argv[1], sys.argv[1:])' "$R" test_env_start_1440.exe suspend 2>&1); rc=$?
    ck "SuspendThread, the real-time signals blocked by the starter" '[ $rc = 0 ] && printf "%s" "$out" | grep -q "ENV START RAN" || { echo "$rc: $out"; false; }'
}
# ENV-8: no HOME. as PASSWD ARGS...: Titania in a sandbox with that user database, $out and $rc
as() {
    _pw=$1; shift; echo "passwd: files" >"$T/nss"
    out=$(bwrap --dev-bind / / --tmpfs /tmp --ro-bind "$_pw" /etc/passwd --ro-bind "$T/nss" /etc/nsswitch.conf \
        sh -c '"$@"; r=$?; [ ! -e /tmp/.local ] && [ ! -e /tmp/.config ] || { echo "FAIL: made in /tmp:"; find /tmp/.local /tmp/.config | head -3; }; exit $r' sh \
        env -u XDG_DATA_HOME -u XDG_CONFIG_HOME -u XDG_CACHE_HOME "$@" 2>&1); rc=$?
    case $out in *FAIL:*) echo "$out"; fails=$((fails+1)) ;; esac
}
home() {
    mkdir "$T/h"; echo "tt:x:$(id -u):$(id -g)::$T/h:/bin/sh" >"$T/pw"; echo "other:x:1:1::/:/bin/sh" >"$T/none"
    as "$T/pw" -u HOME -u TITANIA_PREFIX "$R" test_env_start_1440.exe run
    ck "without HOME: the home folder of the user database" '[ $rc = 0 ] && [ -d "$T/h/.local/share/titania/default/drive_c/windows" ] || { echo "$rc: $out"; false; }'
    command mv "$T/h/.local" "$T/h/first"
    as "$T/pw" -u TITANIA_PREFIX HOME= "$R" test_env_start_1440.exe run
    ck "with an empty HOME" '[ $rc = 0 ] && [ -d "$T/h/.local/share/titania/default/drive_c/windows" ] || { echo "$rc: $out"; false; }'
    for a in "test_env_start_1440.exe run" --list-redist --check-prefix; do
        as "$T/none" -u HOME -u TITANIA_PREFIX "$R" $a
        ck "no home folder at all: a message and exit code 2 ($a)" '[ $rc = 2 ] && printf "%s" "$out" | grep -q "titania: .*HOME.*TITANIA_PREFIX" || { echo "$rc: $out"; false; }'
    done
    as "$T/none" -u HOME TITANIA_PREFIX="$T/p" "$R" test_env_start_1440.exe run
    ck "no home folder, but a prefix" '[ $rc = 0 ] && [ -d "$T/p/drive_c/windows" ] || { echo "$rc: $out"; false; }'
    as "$T/none" -u HOME TITANIA_PREFIX="$T/p" "$R" --sync-shortcuts
    ck "no home folder: no menu entries" '[ $rc = 1 ] || { echo "$rc: $out"; false; }'
}
# ENV-9: a prefix that cannot be made
noprefix() {
    refused() {
        out=$(env "$@" timeout -k 1 10 "$R" test_env_start_1440.exe run 2>&1); rc=$?
        ck "a prefix that cannot be made ($what): a message and exit code 2" '[ $rc = 2 ] && printf "%s" "$out" | grep -q "titania: cannot make the prefix .*$why" || { echo "$rc: $out"; false; }'
    }
    what="no home" why="/nonexistent/.local/share/titania/default: "; refused -u TITANIA_PREFIX HOME=/nonexistent
    mkdir "$T/ro"; chmod 555 "$T/ro"; : >"$T/file"
    what="below a folder that is read-only" why="Permission denied"; refused TITANIA_PREFIX="$T/ro/p"
    what="a folder that is read-only" why="Permission denied"; refused TITANIA_PREFIX="$T/ro"
    what="a file" why="Not a directory"; refused TITANIA_PREFIX="$T/file"
    start "$T/p"; chmod 555 "$T/p"; start "$T/p"; chmod 755 "$T/p"   # one that is there: read-only is not refused
}
# ENV-15: names Windows cannot have as a folder
names() {
    for n in "max.:max" "max. .:max" "a. b:a. b"; do
        out=$(USER="${n%:*}" TITANIA_PREFIX="$T/p" timeout -k 1 10 "$R" test_env_start_1440.exe name "${n#*:}" 2>&1); rc=$?
        ck "USER='${n%:*}'" '[ $rc = 0 ] && [ -d "$T/p/drive_c/users/${n#*:}" ] || { echo "$rc: $out"; false; }'
    done
    me=$(id -un)
    out=$(USER=". ." TITANIA_PREFIX="$T/p" timeout -k 1 10 "$R" test_env_start_1440.exe name "$me" 2>&1); rc=$?
    ck "USER='. .': the name of the user database" '[ $rc = 0 ] || { echo "$rc: $out"; false; }'
}
cases "$@"
[ $fails = 0 ] && echo "ENV START 1440 OK"
[ $fails = 0 ]
