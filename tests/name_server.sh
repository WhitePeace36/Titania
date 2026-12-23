#!/bin/sh
# A program where the computer's name server answers nobody (offline, a VPN that is down): in a network and mount namespace of its own,
# 127.0.0.1 port 53 takes the questions and is silent; a lookup gives up after 3 s. Only the address of half.titania.test is answered,
# its AAAA question is not. When the program makes
# the file $NAME_SERVER_DIR/down, the loopback device goes down, and then there is the file gone. The host's files and network are not touched. SKIP where such namespaces are not allowed.
# sh tests/sandbox.sh -w "$PWD/build" sh tests/name_server.sh PROGRAM [ARG]...
. "$(dirname "$0")/in_sandbox.sh"
D=$(mktemp -d) || exit 1
trap 'rm -rf "$D"' EXIT
echo "nameserver 127.0.0.1
options timeout:3 attempts:1" >"$D/resolv.conf"
echo "hosts: files dns" >"$D/nsswitch.conf"
cat >"$D/server.py" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 53))
open(sys.argv[1], "w").close()
while True:
    q, who = s.recvfrom(512)
    end = q.index(b"\0", 12)
    if q[12:].lower().startswith(b"\4half") and q[end + 1:end + 3] == b"\0\1":
        s.sendto(q[:2] + b"\x81\x80\0\1\0\1\0\0\0\0" + q[12:end + 5] + b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4\x7f\0\0\1", who)
PY
cat >"$D/run.sh" <<'EOR'
D=$1; shift
ip link set lo up && mount --bind "$D/resolv.conf" "$(realpath /etc/resolv.conf)" && mount --bind "$D/nsswitch.conf" /etc/nsswitch.conf || { echo "NAME SERVER SKIP: no mounts"; exit 0; }
python3 -I "$D/server.py" "$D/ready" & P=$!
k=0; until [ -e "$D/ready" ]; do k=$((k + 1)); [ $k -lt 250 ] || { echo "FAIL: no name server"; kill $P; exit 1; }; sleep 0.02; done
( until [ -e "$D/down" ]; do sleep 0.02; done; ip link set lo down; : >"$D/gone" ) & N=$!
NAME_SERVER_DIR=$D "$@"; rc=$?
kill $P $N 2>/dev/null
exit $rc
EOR
unshare -Urnm true 2>/dev/null && [ -e /etc/resolv.conf ] || { echo "NAME SERVER SKIP: no namespaces, or no resolv.conf"; exit 0; }
unshare -Urnm sh "$D/run.sh" "$D" "$@"
