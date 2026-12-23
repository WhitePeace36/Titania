#!/bin/sh
# tests/console_type.sh COMMAND [MARK TEXT]...: COMMAND on a pseudo-terminal (script(1)), its last argument a shared directory;
# TEXT (printf escapes) is typed once COMMAND has made the file MARK there, then "typed" is made. The keyboard stays open until
# COMMAND ends.
. "$(dirname "$0")/in_sandbox.sh"
cmd=$1; shift
D=$(mktemp -d) || exit 1; trap 'rm -rf "$D"' EXIT; mkfifo "$D/keys" || exit 1
(exec >"$D/keys"
while [ $# -ge 2 ]; do
    i=0; until [ -e "$D/$1" ] || [ $i -ge 400 ]; do sleep 0.05; i=$((i+1)); done
    printf "$2"; : >"$D/typed"; shift 2
done; exec sleep 60) & typist=$!
script -qefc "$cmd Z:$D" /dev/null <"$D/keys"; r=$?
kill $typist; exit $r
