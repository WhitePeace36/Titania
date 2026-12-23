#!/bin/sh
# tests/sandbox.sh [-w DIR]... COMMAND...: a test in the sandbox AGENTS.md asks for (Z: maps the host's root). Read-only but for
# each DIR (absolute, no spaces, of the sources only build*); /tmp, /dev/shm and /run/user/<uid> are private and empty; no
# network, compositor, sound server, session or system bus, no core dumps; what COMMAND leaves behind ends with it.
# TITANIA_PREFIX is /tmp/pfx. Put `timeout -k 2 SECONDS` in front. Of a worktree only the build directory is writable, so that no test can delete sources:
#   timeout -k 2 60 sh tests/sandbox.sh -w "$PWD/build" env TITANIA_TEST_ONLY='^files ' sh tests/run_tests.sh
# (32-bit: -w "$PWD/build32" env TITANIA_TEST_BUILD=build32 ...). Exit code 125: the sandbox cannot be made.
# The private directories are mounted with huge=never where the kernel lets a user do that: with huge=always (the default of a
# new tmpfs on some kernels, also for bwrap --tmpfs) a file takes at least 2 MB: a prefix 1 GB of memory instead of 16 MB.
if [ -z "$TT_SANDBOX_DIRS" ]; then
    d="/tmp /dev/shm"; [ ! -d "/run/user/$(id -u)" ] || d="$d /run/user/$(id -u)"   # (a container may have none)
    unshare -Urm sh -c 'mount -t tmpfs -o huge=never tmpfs /tmp' 2>/dev/null &&
        TT_SANDBOX_DIRS=$d TT_SANDBOX_IDS="--unshare-user --uid $(id -u) --gid $(id -g)" exec unshare -Urm sh "$0" "$@"
    dirs=; for d in $d; do dirs="$dirs --tmpfs $d"; done
else
    dirs=$TT_SANDBOX_IDS
    for d in $TT_SANDBOX_DIRS; do mount -t tmpfs -o huge=never,mode=0755 tmpfs "$d" || exit 125; dirs="$dirs --bind $d $d"; done
fi
binds=; root=$(realpath -- "$(dirname "$0")/..")
while [ "$1" = -w ]; do   # (the directory that DIR leads to counts, not its text)
    w=; case $2 in /*) w=$(realpath -e -- "$2" 2>/dev/null) ;; esac
    case $w/ in "$root"/build*) ;; /|//|*[[:space:]]*|/tmp/*|/dev/*|/run/*|/proc/*|/sys/*|"$root"/*) w= ;; esac
    for d in "$HOME" "$root"; do case $(realpath -- "$d")/ in "$w"/*) w= ;; esac; done
    [ -d "$w" ] && [ ! -e "$w/.git" ] || {
        echo "sandbox.sh: -w '$2': an absolute directory without spaces, of the sources only build*, not \$HOME or one above it, not in /tmp, /dev, /run, /proc or /sys" >&2; exit 125; }
    binds="$binds --bind $w $w"; shift 2
done
box() { $x prlimit --core=1: bwrap --ro-bind / / --dev /dev --proc /proc $dirs $binds --unshare-net --unshare-pid --die-with-parent --chdir "$PWD" \
    --unsetenv WAYLAND_DISPLAY --unsetenv WAYLAND_SOCKET --unsetenv DISPLAY --unsetenv TT_SANDBOX_DIRS --unsetenv TT_SANDBOX_IDS \
    --setenv DBUS_SESSION_BUS_ADDRESS unix:path=/nonexistent --setenv DBUS_SYSTEM_BUS_ADDRESS unix:path=/nonexistent \
    --setenv PIPEWIRE_REMOTE titania-no-such-server --setenv TITANIA_VCREDIST 0 --setenv TITANIA_PREFIX /tmp/pfx "$@"; }
x=; box true || exit 125
x=exec; box "$@"
