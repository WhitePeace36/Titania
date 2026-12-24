#!/bin/sh
# test_power_1440 MODE with tests/fake_power.py on a private bus. In the tests directory: sh power.sh TITANIA MODE
# idle, request, late, demand: with a headless Weston (the portal is asked only when windows are shown somewhere)
. "$(dirname "$0")/in_sandbox.sh"
command -v dbus-run-session >/dev/null && python3 -c "import dbus, gi" 2>/dev/null || { echo "SKIP: dbus-run-session or python3-dbus/gi missing"; exit 0; }
here=$(realpath "$(dirname "$0")")
if { [ "$2" = supply ] || [ "$2" = itself ]; } && [ -z "$TT_POWER_NS" ]; then   # a network namespace of its own, in which the test may send the kernel's events
    set -- unshare -Un --map-current-user --keep-caps env TT_POWER_NS=1 sh "$0" "$@"
    "$1" "$2" "$3" "$4" true 2>/dev/null || { echo "SKIP: no user namespace"; exit 0; }
    exec "$@"
fi
t=$(mktemp -d) || exit 1; t=$(realpath "$t"); W=
trap '[ -z "$W" ] || kill $W 2>/dev/null; rm -rf "$t"' EXIT
mkdir "$t/services"; : >"$t/log"
cat >"$t/bus.conf" <<BUS
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig><type>session</type><listen>unix:dir=$t</listen><servicedir>$t/services</servicedir>
<policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy></busconfig>
BUS
export WAYLAND_DISPLAY=titania-none-$$ TITANIA_TEST_HOOKS=1 TITANIA_STRICT=1
with=
case $2 in
idle|request|late|demand)
    command -v weston >/dev/null || { echo "SKIP: no weston"; exit 0; }
    XDG_RUNTIME_DIR=$t weston --no-config --backend=headless --renderer=pixman --socket=wl --idle-time=0 >"$t/weston.log" 2>&1 & W=$!
    i=0; until [ -S "$t/wl" ] || [ $i -ge 200 ]; do sleep 0.02; i=$((i+1)); done
    [ -S "$t/wl" ] || { echo "FAIL: weston did not start"; cat "$t/weston.log"; exit 1; }
    WAYLAND_DISPLAY=$t/wl with=no-login
    case $2 in idle|request) with="no-login portal" ;; esac
    [ $2 != demand ] || printf '[D-BUS Service]\nName=org.freedesktop.portal.Desktop\nExec=/usr/bin/env python3 -I %s/fake_power.py %s/log serve\n' "$here" "$t" >"$t/services/p.service"
    export TITANIA_TEST_IDLE_HOLD_DIV=100 ;;
supply|itself|nobus|suspended)
    p=$t/root/sys/class/power_supply; mkdir -p "$p/AC" "$p/BAT0"
    echo Mains >"$p/AC/type"; echo 1 >"$p/AC/online"; echo Battery >"$p/BAT0/type"; echo 80 >"$p/BAT0/capacity"; echo "Not charging" >"$p/BAT0/status"
    echo 50000000 >"$p/BAT0/energy_full"; echo 40000000 >"$p/BAT0/energy_now"; echo 0 >"$p/BAT0/power_now"
    export TITANIA_FP_ROOT="$t/root"
    [ $2 != nobus ] || { with=system=$t/system; export TT_POWER_SYSTEM=unix:path=$t/system; } ;;
esac
dbus-run-session --config-file="$t/bus.conf" -- sh -c 'export DBUS_SYSTEM_BUS_ADDRESS=${TT_POWER_SYSTEM:-$DBUS_SESSION_BUS_ADDRESS}
    { "$1" test_power_1440.exe $2 "Z:$3/log"; echo "EXIT $?"; } | python3 -I "$4/fake_power.py" "$3/log" '"$with" sh "$1" "$2" "$t" "$here"
