#!/bin/sh
# . "$(dirname "$0")/in_sandbox.sh"   the first command of every script that starts Titania: ends it with 2 outside a sandbox.
# The programs write and delete as the user, and Z: is the host's /. So: / read-only, the home directory too (not $HOME, that may
# be a test's own), and the user's session out of reach. tests/sandbox.sh sees to all three. TITANIA_TEST_NO_SANDBOX=1 is for a
# computer made for the tests (the GitHub workflows).
if [ "$TITANIA_TEST_NO_SANDBOX" != 1 ]; then
    eval "_h=~$(id -un)"; _w= _b=${DBUS_SESSION_BUS_ADDRESS:-unix:path=/nonexistent}
    case $_b in *[\;%]*) _b= ;; unix:path=/*) _b=${_b#unix:path=} _b=${_b%%,*} ;; *) _b= ;; esac   # (any other form counts as a live bus)
    awk '$5 == "/" { ro = $6 ~ /^ro(,|$)/ } END { exit !ro }' /proc/self/mountinfo || _w="/ is not mounted read-only"
    [ ! -w "$_h" ] || _w="$_h is writable"
    [ ! -S "$XDG_RUNTIME_DIR/bus" ] && [ ! -S "/run/user/$(id -u)/bus" ] && [ -n "$_b" ] && [ ! -S "$_b" ] || _w="the user's session bus can be reached"
    [ -z "$_w" ] || { echo "${0##*/}: not in a sandbox ($_w), nothing started. Put this in front:
  sh tests/sandbox.sh -w \"\$PWD/build\" [env VAR=VALUE...]" >&2; exit 2; }
    export TITANIA_TEST_NO_SANDBOX=1   # asked once: a script started from here may have a session bus of the test
fi
