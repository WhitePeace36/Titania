#!/bin/sh
# . "$(dirname "$0")/in_sandbox.sh"   the first command of every script that starts Titania: ends it with 2 outside a sandbox.
# The programs write and delete as the user, and Z: is the host's /. So: / read-only, the home directory too (not $HOME, that may
# be a test's own), and the user's session out of reach. tests/sandbox.sh sees to all three. TITANIA_TEST_NO_SANDBOX=1 is for a
# computer made for the tests (the GitHub workflows).
if [ "$TITANIA_TEST_NO_SANDBOX" != 1 ]; then
    _h=$(getent passwd "$(id -u)" | cut -d: -f6); _w= _b=${DBUS_SESSION_BUS_ADDRESS:-unix:path=/nonexistent}
    case $_b in *[\;%]*) _b= ;; unix:path=/*) _b=${_b#unix:path=} _b=${_b%%,*} ;; *) _b= ;; esac   # (any other form counts as a live bus)
    awk '$5 == "/" { ro = $6 ~ /^ro(,|$)/ } END { exit !ro }' /proc/self/mountinfo || _w="/ is not mounted read-only"
    [ ! -w "$_h" ] || _w="$_h is writable"
    [ -n "$_h" ] || _w="getent passwd knows no home directory for uid $(id -u)"
    [ ! -S "$XDG_RUNTIME_DIR/bus" ] && [ ! -S "/run/user/$(id -u)/bus" ] && [ -n "$_b" ] && [ ! -S "$_b" ] || _w="the user's session bus can be reached"
    [ -z "$_w" ] || { echo "${0##*/}: not in a sandbox ($_w), nothing started. Put this in front:
  sh tests/sandbox.sh -w \"\$PWD/build\" [env VAR=VALUE...]" >&2; exit 2; }
    export TITANIA_TEST_NO_SANDBOX=1   # asked once: a script started from here may have a session bus of the test
fi
# rm_prefixes RUNTIME DIR..., for the EXIT trap of a script with prefixes in DIR: their svchost writes for some more seconds, and rm
# failed ("Directory not empty"). With KEEP=1 the folders stay, for run_tests.sh too
rm_prefixes() {
    _r=$1; shift
    [ -z "$KEEP" ] || { for _f; do [ ! -d "$_f" ] || : >"$_f/.keep"; done; return 0; }
    find "$@" -path '*/services/svchost.lock' 2>/dev/null | while IFS= read -r _f; do
        flock -n "$_f" true || "$_r" --kill-prefix "${_f%/services/svchost.lock}"
    done >/dev/null 2>&1
    rm -rf -- "$@"
}
# cases NAME..., at the end of a script with ck and CASES: its situations NAME (none: all of $CASES), one after another. Each is a
# function that runs in a subshell, $T a directory of its own; tests/run_tests.sh has an entry for each
cases() {
    for _c in ${*:-$CASES}; do
        case " $CASES " in *" $_c "*) ;; *) echo "FAIL: there is no case $_c"; fails=$((fails + 1)); continue ;; esac
        (mkdir "$T/$_c" || exit 1; T=$T/$_c; fails=0; $_c; exit $((fails > 0))) || fails=$((fails + 1))
    done
}
# await COND: until COND (as for ck) holds, 30 s at most
await() { _i=0; until eval "$1" || [ $_i -ge 600 ]; do sleep 0.05; _i=$((_i + 1)); done; }
# alone PREFIX: programs in it start no services.exe and no service hosts (a session of its own, 0.7 s of processor time for each prefix):
# their start locks are taken until this shell ends. Only where the thing under test cannot meet a service: never a real install
alone() {
    mkdir -p "$1/services" || exit 1
    _s=$1/services; set -- sleep 600
    for _l in services explorer svchost-0 svchost-1 svchost-2 svchost-3 svchost-4 svchost-5 svchost-6 svchost-7 svchost-8 svchost-9; do set -- flock -F "$_s/$_l.lock" "$@"; done
    setpriv --pdeathsig KILL "$@" >/dev/null 2>&1 &
    while flock -n "$_s/services.lock" true; do sleep 0.01; done
}
# old_prefix PREFIX [hosts]: one that is there already (no installs of a new prefix's first start): a copy of the runner's, else an empty
# hive; alone, unless its programs shall run beside the service hosts
old_prefix() {
    mkdir -p "$1" && if [ -d "$TITANIA_TEST_TEMPLATE" ]; then cp -a --reflink=auto "$TITANIA_TEST_TEMPLATE/." "$1/"; else : >"$1/system.reg"; fi || exit 1
    [ -n "$2" ] || alone "$1"
}
# fast_looks (before the first program of $TITANIA_PREFIX): the hosts of a session end 0.3 s after its last program, not 3 s
fast_looks() { export TITANIA_TEST_HOOKS=1; mkdir -p "$TITANIA_PREFIX/tasksched"; : >"$TITANIA_PREFIX/tasksched/test-fast"; }
# fixtures FILE...: $S, what the cases of a script share (signed installers and their test root): its function make_fixtures fills it once,
# again when the script or a FILE has changed, and every day (the certificates live for two)
fixtures() {
    _n=${0##*/} _d=$(cd "$B" && pwd)/fixtures; S=$_d/${_n%.sh}.$(date +%j)
    mkdir -p "$_d"
    (flock 9
        [ -e "$S/made" ] && [ -z "$(find "tests/$_n" "$@" -newer "$S/made")" ] && exit 0
        find "$_d" -maxdepth 1 -name "${_n%.sh}.*" -mtime +1 -exec rm -rf {} +
        rm -rf "$S"; mkdir "$S" && make_fixtures && : >"$S/made") 9>"$_d/${_n%.sh}.lock" || { echo "FAIL: the fixtures"; exit 1; }
}
