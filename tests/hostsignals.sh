#!/bin/sh
# Host programs Titania starts have the default SIGPIPE and SIGXFSZ, which Titania itself ignores (src/process.cpp): the
# desktop handler of ShellExecute (src/shell_ext.cpp) and of titania --open (src/shortcuts.cpp), curl (src/redist.cpp).
# Stand-ins on PATH write down /proc/self/status. Usage: sh tests/sandbox.sh -w "$PWD/build" sh tests/hostsignals.sh BUILD-DIR (absolute). Prints HOSTSIGNALS OK.
. "$(dirname "$0")/in_sandbox.sh"
B=$1
T=$(mktemp -d) || exit 1
trap 'rm_prefixes "$B/titania" "$T" 2>/dev/null || { sleep 1; rm -rf "$T"; }' EXIT   # (a Titania that is just ending may still write to the prefix)
trap 'exit 1' HUP INT TERM   # (without it a test that is stopped leaves the directory)
mkdir -p "$T/bin" "$T/work"
for p in xdg-open curl; do
    printf '#!/bin/sh\ncat /proc/$$/status >"%s/%s.tmp"; mv "%s/%s.tmp" "%s/%s.status"; exit 1\n' "$T" $p "$T" $p "$T" $p >"$T/bin/$p"
    chmod +x "$T/bin/$p"
done
export PATH="$T/bin:$PATH" TITANIA_PREFIX="$T/pfx" TITANIA_VCREDIST=0 XDG_DATA_HOME="$T/data" XDG_CONFIG_HOME="$T/config" XDG_CACHE_HOME="$T/cache"
WAYLAND_DISPLAY=titania-none-$$; export WAYLAND_DISPLAY
unset WAYLAND_SOCKET TITANIA_STRICT
trap '' PIPE XFSZ   # inherited: Titania ignores them from its first line on, whichever way it starts the program
fails=0
defaults() {   # NAME STAND-IN: what the stand-in wrote (bits 12 and 24 of SigIgn: SIGPIPE, SIGXFSZ)
    i=0; while [ $i -lt 100 ] && [ ! -e "$T/$2.status" ]; do sleep 0.1; i=$((i+1)); done
    ign=$(sed -n 's/^SigIgn:[[:space:]]*//p' "$T/$2.status" 2>/dev/null)
    if [ -z "$ign" ]; then echo "FAIL: $1: $2 did not run"; cat "$T/out"; fails=$((fails+1))
    elif [ $((0x$ign & 0x1001000)) -ne 0 ]; then echo "FAIL: $1: $2 ignores signals: SigIgn $ign"; fails=$((fails+1)); fi
    rm -f "$T/$2.status"
}
"$B/titania" "$B/tests/vcredist_fake.exe" /open https://example.invalid/x >"$T/out" 2>&1
defaults "ShellExecute" xdg-open
echo text >"$T/work/a.txt"
win() { printf 'Z:%s' "$1" | tr / '\\'; }
"$B/titania" "$B/tests/shelllink.exe" mk "$(win "$T/work/a.lnk")" "$(win "$T/work/a.txt")" "" "$(win "$T/work")" "" >"$T/out" 2>&1
"$B/titania" --open "$T/work/a.lnk" >>"$T/out" 2>&1
defaults "titania --open" xdg-open
"$B/titania" --install-redist vc2010 "$T/pfx" >"$T/out" 2>&1
defaults "--install-redist" curl
[ $fails -eq 0 ] && echo "HOSTSIGNALS OK"
