#!/bin/sh
# tests/sandbox.sh [-w DIR]... COMMAND...: a test in the sandbox AGENTS.md asks for (Z: maps the host's root). Read-only but for
# each DIR; /tmp, /dev/shm and /run/user/<uid> are private and empty; no network, compositor, sound server, session bus or core dumps;
# what COMMAND leaves behind ends with it. TITANIA_PREFIX is /tmp/pfx. Put `timeout -k 2 SECONDS` in front.
#   timeout -k 2 60 sh tests/sandbox.sh -w "$PWD" env TITANIA_TEST_ONLY='^files ' sh tests/run_tests.sh
# The private directories are mounted with huge=never where the kernel lets a user do that: with huge=always (the default of a
# new tmpfs on some kernels, also for bwrap --tmpfs) a file takes at least 2 MB: a prefix 1 GB of memory instead of 16 MB.
rt=/run/user/$(id -u)
if [ -z "$TT_SANDBOX_DIRS" ]; then
    unshare -Urm sh -c 'mount -t tmpfs -o huge=never tmpfs /tmp' 2>/dev/null &&
        TT_SANDBOX_DIRS=$rt TT_SANDBOX_IDS="--unshare-user --uid $(id -u) --gid $(id -g)" exec unshare -Urm sh "$0" "$@"
    dirs="--tmpfs /tmp --tmpfs /dev/shm --tmpfs $rt"
else
    rt=$TT_SANDBOX_DIRS; dirs=$TT_SANDBOX_IDS
    for d in /tmp /dev/shm "$rt"; do mount -t tmpfs -o huge=never,mode=0755 tmpfs "$d" || exit 125; dirs="$dirs --bind $d $d"; done
fi
binds=; while [ "$1" = -w ]; do binds="$binds --bind $2 $2"; shift 2; done   # shortcut: no spaces in DIR
exec prlimit --core=1: bwrap --ro-bind / / --dev /dev --proc /proc $dirs $binds --unshare-net --unshare-pid --die-with-parent --chdir "$PWD" \
    --unsetenv WAYLAND_DISPLAY --unsetenv DISPLAY --unsetenv TT_SANDBOX_DIRS --unsetenv TT_SANDBOX_IDS \
    --setenv DBUS_SESSION_BUS_ADDRESS unix:path=/nonexistent --setenv PIPEWIRE_REMOTE titania-no-such-server \
    --setenv TITANIA_VCREDIST 0 --setenv TITANIA_PREFIX /tmp/pfx "$@"
