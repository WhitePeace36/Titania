#!/bin/sh
# sh tests/with_net.sh COMMAND...: runs it in a network namespace with one adapter (10.1.2.3/24) and a default route to
# nowhere, for tests that need a PC with a network: tests/sandbox.sh has none. Without unprivileged namespaces: as it is.
. "$(dirname "$0")/in_sandbox.sh"
if command -v ip >/dev/null && unshare -rn ip link add tvn0 type dummy 2>/dev/null; then
    exec unshare -rn sh -c 'ip link set lo up && ip link add tvn0 type dummy && ip link set tvn0 up &&
        ip addr add 10.1.2.3/24 dev tvn0 && ip route add default via 10.1.2.1 && exec "$@"' with_net "$@"
fi
exec "$@"
