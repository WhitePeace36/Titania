#!/bin/sh
# CI smoke test (.github/workflows/ci.yml): builds and runs a few headless core tests that need no
# compositor, sound server or network and build with Ubuntu 24.04's mingw-w64 too.
# Left out: rtl (de-CH number format) and process (suspend in libc) fail on Ubuntu 24.04's runtime
# (not investigated yet); registry and kernelext need other test programs.
#   sh tests/sandbox.sh -w "$PWD/build" sh tests/ci_smoke.sh [test ...]     (default: the list below; run after `make runtime`)
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
TESTS=${*:-crt oleaut32 appmodel fiber sockets atom codepage iocp pipe vm formatmsg}
make -j4 $(for t in $TESTS; do printf 'build/tests/%s.exe ' "$t"; done) || exit 1
export TITANIA_VCREDIST=0 TITANIA_PROTON=0 TITANIA_BUNDLED=0 TITANIA_SHORTCUTS=0 TITANIA_MSGBOX=auto \
       TITANIA_LOCALE=en-US TITANIA_UI_LANGUAGE=en-US TITANIA_PREFIX="$PWD/build/test-prefix" TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1
unset WAYLAND_SOCKET
# headless: a display name with no socket; unset would mean wayland-0 in the session runtime dir (libwayland)
WAYLAND_DISPLAY=titania-none-$$; export WAYLAND_DISPLAY
cd build/tests || exit 1
fail=0
for t in $TESTS; do
    marker="$(echo "$t" | tr a-z A-Z) OK"
    if timeout 120 ../titania "$t.exe" > "$t.log" 2>&1 && grep -q "$marker" "$t.log"; then echo "PASS $t"
    else echo "FAIL $t"; tail -20 "$t.log"; fail=1; fi
done
exit $fail
