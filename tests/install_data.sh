#!/bin/sh
# tests/test_install_data_1440.c in a fresh prefix. Run in build*/tests: install_data.sh PART   (RUNTIME: the titania to test)
. "$(dirname "$0")/in_sandbox.sh"
T=${RUNTIME:-../titania}; F=$PWD/list_faults.so
export TITANIA_STRICT=1 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server
P=$(mktemp -d) || exit 1
trap 'rm_prefixes "$T" "$P"' EXIT
export TITANIA_PREFIX="$P/pfx"; mkdir "$P/pfx"
case $1 in
dead)   set -- dead app ;;
beside) set -- dead tt_far_app; export TT_QUOTA_CUT=1 TT_QUOTA_IN=Config.Msi LD_PRELOAD="$F" ;;
cab)    export TT_DIE_IN=f2.dat.tt-msi LD_PRELOAD="$F" ;;
refused) export TT_QUOTA_CUT=1 TT_QUOTA_IN=.rbf LD_PRELOAD="$F" ;;
sound)  export LD_PRELOAD="$F" ;;
tasks)  set -- tasks "Z:$P/pfx" ;;
esac
"$T" test_install_data_1440.exe "$@"; r=$?
unset LD_PRELOAD
exit $r
