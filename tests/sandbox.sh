#!/bin/sh
# tests/sandbox.sh [-w DIR]... COMMAND...: a test in the sandbox AGENTS.md asks for (Z: maps the host's root). Read-only but for
# each DIR (build* of this source tree, absolute, no spaces); /tmp, /dev/shm and /run/user/<uid> are private and empty; no
# network, compositor, sound server, session or system bus, no core dumps; what COMMAND leaves behind ends with it.
# TITANIA_PREFIX is /tmp/pfx. Put `timeout -k 2 SECONDS` in front. Of a worktree only the build directory is writable, so that no test can delete sources:
#   timeout -k 2 60 sh tests/sandbox.sh -w "$PWD/build" env TITANIA_TEST_ONLY='^files ' sh tests/run_tests.sh
# (32-bit: -w "$PWD/build32" env TITANIA_TEST_BUILD=build32 ...). Exit code 125: the sandbox cannot be made.
# The private directories are mounted with huge=never where the kernel lets a user do that: with huge=always (the default of a
# new tmpfs on some kernels, also for bwrap --tmpfs) a file takes at least 2 MB: a prefix 1 GB of memory instead of 16 MB.
if [ "$1" = --run ]; then   # sandbox.sh --run [PATH]...: only prints bwrap's arguments for /run, for the scripts that call bwrap themselves.
    # The host's services there (CUPS, avahi, systemd-resolved, the system bus) are reached without a network: what is no service stays,
    # this source tree and each PATH too, should they be on a disk below /run/media
    shift; echo "--tmpfs /run"
    for f in /run/udev/data /run/opengl-driver /run/current-system /etc/resolv.conf "$(dirname "$0")/.." "$@"; do
        for g in "$f" "$(realpath -e -- "$f" 2>/dev/null)"; do case $g in *[[:space:]]*) ;; /run/*) echo "--ro-bind-try $g $g" ;; esac; done
    done
    exit
fi
net=--unshare-net
if [ -z "$TT_SANDBOX_DIRS" ]; then
    d="/tmp /dev/shm"; [ ! -d "/run/user/$(id -u)" ] || d="$d /run/user/$(id -u)"   # (a container may have none)
    unshare -Urmn sh -c 'mount -t tmpfs -o huge=never tmpfs /tmp' 2>/dev/null &&
        TT_SANDBOX_DIRS=$d TT_SANDBOX_IDS="--unshare-user --uid $(id -u) --gid $(id -g)" exec unshare -Urmn sh "$0" "$@"
    dirs=; for d in $d; do dirs="$dirs --tmpfs $d"; done
else
    dirs=$TT_SANDBOX_IDS
    for d in $TT_SANDBOX_DIRS; do mount -t tmpfs -o huge=never,mode=0755 tmpfs "$d" || exit 125; dirs="$dirs --bind $d $d"; done
    # The new network of this shell is the sandbox's: here ICMP echo can be allowed for the user, as distributions do (IcmpSendEcho)
    ! { ip link set lo up && echo 0 0 >/proc/sys/net/ipv4/ping_group_range; } 2>/dev/null || net=
fi
binds=; root=$(realpath -- "$(dirname "$0")/..")
while [ "$1" = -w ]; do   # (the directory that DIR leads to counts, not its text)
    w=; case $2 in /*) w=$(realpath -e -- "$2" 2>/dev/null) ;; esac
    case $w in *[[:space:]]*|"$root"/build*/*) w= ;; "$root"/build*) ;; *) w= ;; esac
    [ -d "$w" ] || { echo "sandbox.sh: -w '$2': only a directory $root/build* (absolute, no spaces)" >&2; exit 125; }
    binds="$binds --bind $w $w"; shift 2
done
case $1 in ''|-*) echo "sandbox.sh: no COMMAND: '$1'" >&2; exit 125 ;; esac   # (bwrap would take --bind for its own)
run=$(sh "$0" --run)
# The host's EFI variables are not in it: the kernel lets a user read few of them a second, all sandboxes together, and each test with a new
# runtime directory read one: tests stood still for seconds. The one Titania looks at at its start is there as a copy
vars=/sys/firmware/efi/efivars; efi=; sb=$vars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c
[ ! -d $vars ] || { efi="--tmpfs $vars"; if [ -r $sb ]; then efi="$efi --ro-bind-data 7 $sb"; fi; efi="$efi --remount-ro $vars"; }
[ -r $sb ] || sb=/dev/null
dri=; [ "${TITANIA_SANDBOX_DRI:-0}" = 1 ] && dri="--dev-bind-try /dev/dri /dev/dri"
box() { $x prlimit --core=1: bwrap --ro-bind / / --dev /dev $dri --proc /proc $efi $run $dirs $binds --remount-ro /run $net --unshare-pid --die-with-parent --chdir "$PWD" \
    --unsetenv WAYLAND_DISPLAY --unsetenv WAYLAND_SOCKET --unsetenv DISPLAY --unsetenv TT_SANDBOX_DIRS --unsetenv TT_SANDBOX_IDS --unsetenv TITANIA_SANDBOX_DRI \
    --setenv DBUS_SESSION_BUS_ADDRESS unix:path=/nonexistent --setenv DBUS_SYSTEM_BUS_ADDRESS unix:path=/nonexistent \
    --setenv PIPEWIRE_REMOTE titania-no-such-server --setenv TITANIA_VCREDIST 0 --setenv TITANIA_PREFIX /tmp/pfx "$@" 7<$sb; }
x=; box true || exit 125
x=exec; box "$@"
