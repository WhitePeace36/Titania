#!/bin/sh
# The Steam compatibility tool (packaging/steam): make steam-tool's directory, its .vdf files, the
# `proton` entry point's verbs and environment (with a stand-in runtime that reports what it got),
# install/uninstall into a scratch compatibilitytools.d, and a real program run through the tool.
# Run from the repository root: tests/steam_tool.sh [build-dir]. Prints STEAM TOOL OK.
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}
case $B in /*) ;; *) B=$PWD/$B ;; esac
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }
export HOME=$T/home XDG_DATA_HOME=$T/data XDG_CACHE_HOME=$T/cache TITANIA_VCREDIST=0
unset TITANIA_SHORTCUTS TITANIA_PREFIX TITANIA_LOG PROTON_LOG UMU_ID PROTON_DISABLE_LSTEAMCLIENT STEAM_RUNTIME SteamAppId SteamGameId
mkdir -p "$HOME"
B32=${B%/build}/build32
st() { BUILD=$B BUILD32=$B32 DEPS=$T/deps VERSION=9.9-test sh packaging/steam/build.sh "$@"; }

# stand-ins for make deps
for f in dxvk/x64/d3d11.dll dxvk/x32/d3d11.dll vkd3d-proton/x64/d3d12.dll vkd3d-proton/x86/d3d12.dll; do
    mkdir -p "$(dirname "$T/deps/$f")" && echo dll >"$T/deps/$f"
done
mkdir -p "$T/deps/dxvk/.work" && echo junk >"$T/deps/dxvk/.work/x"
echo "DXVK test" >"$T/deps/VERSIONS"

st build "$T/out" >"$T/build.log" 2>&1; ck "build succeeds" '[ $? -eq 0 ] || cat "$T/build.log"'
P=$T/out/Titania-9.9-test
ck "layout: entry point, manifests, runtime, deps" '[ -x "$P/proton" ] && [ -f "$P/compatibilitytool.vdf" ] && [ -f "$P/toolmanifest.vdf" ] &&
    [ -x "$P/titania/x86_64/titania" ] && [ -f "$P/titania/x86_64/ntdll.so" ] && [ -f "$P/titania/dxvk/x64/d3d11.dll" ] &&
    [ -f "$P/titania/vkd3d-proton/x86/d3d12.dll" ] && [ "$(cat "$P/version")" = 9.9-test ] && [ -f "$P/LICENSE" ]'
ck "no hidden build leftovers copied from deps/" '[ ! -e "$P/titania/dxvk/.work" ]'
if [ -x "$B32/titania" ]; then ck "32-bit runtime packaged" '[ -x "$P/titania/i386/titania" ] && [ -f "$P/titania/i386/ntdll.so" ]'; fi

# .vdf syntax: KeyValues text (quoted tokens, braces, // comments), balanced, and the keys Steam reads
vdf_ok() {   # file: prints key=value pairs as path/key=value, fails on a syntax error
    awk '
    function tok(   c) { while (pos <= length(line)) { c = substr(line, pos, 1)
            if (c ~ /[ \t]/) { pos++; continue }
            if (substr(line, pos, 2) == "//") { pos = length(line) + 1; return "" }
            if (c == "{" || c == "}") { pos++; return c }
            if (c == "\"") { e = index(substr(line, pos + 1), "\""); if (!e) { bad = 1; pos = length(line) + 1; return "" }
                t = substr(line, pos + 1, e - 1); pos += e + 1; return "\"" t }
            bad = 1; pos = length(line) + 1; return "" }
        return "" }
    { line = $0; pos = 1
      while ((t = tok()) != "") {
        if (t == "{") { if (key == "") bad = 1; path[++d] = key; key = ""; continue }
        if (t == "}") { if (d == 0 || key != "") bad = 1; d--; continue }
        if (key == "") key = substr(t, 2); else { p = ""; for (i = 1; i <= d; i++) p = p path[i] "/"; print p key "=" substr(t, 2); key = "" } } }
    END { if (bad || d != 0 || key != "") exit 1 }' "$1"
}
ck "compatibilitytool.vdf parses" 'vdf_ok "$P/compatibilitytool.vdf" >"$T/ct"'
ck "compatibilitytool.vdf: internal name, install_path ., display name, windows->linux" '
    grep -qx "compatibilitytools/compat_tools/Titania-9.9-test/install_path=." "$T/ct" &&
    grep -qx "compatibilitytools/compat_tools/Titania-9.9-test/display_name=Titania" "$T/ct" &&
    grep -qx "compatibilitytools/compat_tools/Titania-9.9-test/from_oslist=windows" "$T/ct" &&
    grep -qx "compatibilitytools/compat_tools/Titania-9.9-test/to_oslist=linux" "$T/ct"'
ck "toolmanifest.vdf parses" 'vdf_ok "$P/toolmanifest.vdf" >"$T/tm"'
ck "toolmanifest.vdf: /proton %verb%, layer proton, no runtime requirement (native build)" '
    grep -qx "manifest/commandline=/proton %verb%" "$T/tm" && grep -qx "manifest/version=2" "$T/tm" &&
    grep -qx "manifest/compatmanager_layer_name=proton" "$T/tm" && ! grep -q require_tool_appid "$T/tm"'
printf '"a"\n{\n "b" "c"\n' >"$T/bad.vdf"
ck "vdf checker rejects an unbalanced file" '! vdf_ok "$T/bad.vdf" >/dev/null'

# bad names and versions are refused before anything is written
ck "VERSION with a slash refused" '! BUILD=$B VERSION=a/b sh packaging/steam/build.sh build "$T/out" 2>/dev/null && [ ! -e "$T/out/Titania-a" ]'
ck "DISPLAY_NAME with a quote refused" '! BUILD=$B VERSION=1 DISPLAY_NAME="x\"y" sh packaging/steam/build.sh build "$T/out" 2>/dev/null'
ck "missing runtime refused" '! BUILD=$T/nothing VERSION=1 sh packaging/steam/build.sh build "$T/out" 2>/dev/null'

# ---- the entry point, with a stand-in runtime that writes its arguments and environment ----
F=$T/fake
command cp -a "$P" "$F"
cat >"$F/titania/x86_64/titania" <<'EOF'
#!/bin/sh
out=${FAKE_OUT:?}
{ for a in "$@"; do printf 'arg=%s\n' "$a"; done; env | grep -E '^(TITANIA_|TITANIA32=|PROTON_|LD_LIBRARY_PATH=|PATH=|SteamAppId=|STEAM_COMPAT_)' ; } >"$out"
[ -n "${FAKE_SLEEP:-}" ] && sleep "$FAKE_SLEEP"
exit 7
EOF
chmod 755 "$F/titania/x86_64/titania"
C=$T/compatdata/123
mkdir -p "$C"
px() { env STEAM_COMPAT_DATA_PATH="$C" SteamAppId=123 SteamGameId=123 FAKE_OUT=$T/o "$@"; }

px sh "$F/proton" waitforexitandrun "/games/My Game/game.exe" -arg "two words"; rc=$?
ck "waitforexitandrun runs the program, exit code passed through" '[ $rc -eq 7 ]'
ck "program and arguments reach titania unchanged after --" '[ "$(grep ^arg= "$T/o" | tr "\n" "|")" = "arg=--|arg=/games/My Game/game.exe|arg=-arg|arg=two words|" ]'
ck "prefix is compatdata/pfx, created" 'grep -qx "TITANIA_PREFIX=$C/pfx" "$T/o" && [ -d "$C/pfx/drive_c" ]'
ck "Steam variables passed through" 'grep -qx "SteamAppId=123" "$T/o" && grep -qx "STEAM_COMPAT_DATA_PATH=$C" "$T/o"'
ck "32-bit runtime of the tool named" '[ ! -x "$P/titania/i386/titania" ] || grep -qx "TITANIA32=$F/titania/i386/titania" "$T/o"'
ck "no menu entries for the prefix's shortcuts by default" 'grep -qx "TITANIA_SHORTCUTS=0" "$T/o"'
px env TITANIA_SHORTCUTS=1 sh "$F/proton" run /x.exe
ck "TITANIA_SHORTCUTS=1 kept" 'grep -qx "TITANIA_SHORTCUTS=1" "$T/o"'
px sh "$F/proton" waitforexitandrun /x.exe
ck "Steam client bridge left on under Steam" '! grep -q PROTON_DISABLE_LSTEAMCLIENT "$T/o"'

px sh "$F/proton" run 'C:\windows\system32\x.exe' a; rc=$?
ck "run: Windows path of the program converted (C: = drive_c)" '[ $rc -eq 7 ] && grep -qx "arg=$C/pfx/drive_c/windows/system32/x.exe" "$T/o"'
px sh "$F/proton" runinprefix 'z:\usr\bin\x.exe'
ck "runinprefix: Z: is /" 'grep -qx "arg=/usr/bin/x.exe" "$T/o"'

ck "getcompatpath: a path in drive_c is C:" '[ "$(px sh "$F/proton" getcompatpath "$C/pfx/drive_c/Program Files/G/g.exe")" = "C:\\Program Files\\G\\g.exe" ]'
ck "getcompatpath: drive_c itself" '[ "$(px sh "$F/proton" getcompatpath "$C/pfx/drive_c")" = "C:\\" ]'
ck "getcompatpath: elsewhere is Z:" '[ "$(px sh "$F/proton" getcompatpath /usr/share/x)" = "Z:\\usr\\share\\x" ]'
ck "getcompatpath: dot segments resolved" '[ "$(px sh "$F/proton" getcompatpath /usr/share/../lib)" = "Z:\\usr\\lib" ]'
ck "getcompatpath: a sibling named like drive_c is not C:" '[ "$(px sh "$F/proton" getcompatpath "$C/pfx/drive_cx/a")" = "Z:$(printf %s "$C/pfx/drive_cx/a" | tr / "\\\\")" ]'
ck "getnativepath: C:" '[ "$(px sh "$F/proton" getnativepath "C:\\users\\a b")" = "$C/pfx/drive_c/users/a b" ]'
ck "getnativepath: lower case, forward slashes" '[ "$(px sh "$F/proton" getnativepath "c:/x/y")" = "$C/pfx/drive_c/x/y" ]'
ck "getnativepath: a Linux path stays" '[ "$(px sh "$F/proton" getnativepath /tmp/a)" = /tmp/a ]'
ck "getnativepath: unknown drive fails" '! px sh "$F/proton" getnativepath "q:\\x" >/dev/null 2>&1'
ck "getcompatpath without a path fails" '! px sh "$F/proton" getcompatpath >/dev/null 2>&1'
ck "unknown verb fails" '! px sh "$F/proton" frobnicate x >/dev/null 2>&1'
ck "no verb fails" '! px sh "$F/proton" >/dev/null 2>&1'
ck "run without a program fails" '! px sh "$F/proton" run >/dev/null 2>&1'
ck "destroyprefix keeps the prefix" 'px sh "$F/proton" destroyprefix && [ -d "$C/pfx/drive_c" ]'
ck "no STEAM_COMPAT_DATA_PATH: fails like Proton" '! env -u STEAM_COMPAT_DATA_PATH FAKE_OUT=$T/o sh "$F/proton" run /x.exe 2>/dev/null'
mkdir -p "$T/broken" && command cp -f "$F/proton" "$T/broken/proton"
ck "tool directory without the runtime fails" '! px sh "$T/broken/proton" run /x.exe 2>/dev/null'

# an earlier Wine/Proton prefix in pfx is not touched: Titania uses titania-pfx
W=$T/compatdata/456
mkdir -p "$W/pfx/drive_c" && printf 'WINE REGISTRY Version 2\n;; All keys relative to \\\\Machine\n' >"$W/pfx/system.reg"
env STEAM_COMPAT_DATA_PATH="$W" FAKE_OUT=$T/o sh "$F/proton" run /x.exe
ck "Wine prefix in pfx: titania-pfx used, Wine's registry untouched" 'grep -qx "TITANIA_PREFIX=$W/titania-pfx" "$T/o" && [ "$(head -c 21 "$W/pfx/system.reg")" = "WINE REGISTRY Version" ] && [ ! -e "$W/pfx/.titania-steam.lock" ]'
px env TITANIA_PREFIX=$T/own sh "$F/proton" run /x.exe
ck "TITANIA_PREFIX wins" 'grep -qx "TITANIA_PREFIX=$T/own" "$T/o"'

# Steam outside a container: the host's libraries, not the scout runtime's
px env STEAM_RUNTIME=$T/steam-runtime LD_LIBRARY_PATH=/scout/lib SYSTEM_LD_LIBRARY_PATH=/host/lib SYSTEM_PATH=/host/bin:/usr/bin sh "$F/proton" run /x.exe
ck "STEAM_RUNTIME: LD_LIBRARY_PATH and PATH from SYSTEM_*" 'grep -qx "LD_LIBRARY_PATH=/host/lib" "$T/o" && grep -qx "PATH=/host/bin:/usr/bin" "$T/o"'
px env STEAM_RUNTIME=$T/steam-runtime LD_LIBRARY_PATH=/scout/lib SYSTEM_LD_LIBRARY_PATH= sh "$F/proton" run /x.exe
ck "STEAM_RUNTIME with an empty host LD_LIBRARY_PATH: unset" '! grep -q "^LD_LIBRARY_PATH=" "$T/o"'
px env STEAM_RUNTIME=$T/steam-runtime LD_LIBRARY_PATH=/scout/lib SYSTEM_LD_LIBRARY_PATH=/host/lib TITANIA_STEAM_KEEP_LDPATH=1 sh "$F/proton" run /x.exe
ck "TITANIA_STEAM_KEEP_LDPATH=1 keeps Steam's" 'grep -qx "LD_LIBRARY_PATH=/scout/lib" "$T/o"'
px env LD_LIBRARY_PATH=/mine sh "$F/proton" run /x.exe
ck "without STEAM_RUNTIME LD_LIBRARY_PATH is untouched" 'grep -qx "LD_LIBRARY_PATH=/mine" "$T/o"'

# umu-launcher without Steam: no Steam client to bridge to
px env UMU_ID=umu-123 sh "$F/proton" waitforexitandrun /x.exe
ck "umu without Steam: PROTON_DISABLE_LSTEAMCLIENT=1" 'grep -qx "PROTON_DISABLE_LSTEAMCLIENT=1" "$T/o"'
px env UMU_ID=umu-123 UMU_USE_STEAM=1 sh "$F/proton" waitforexitandrun /x.exe
ck "umu with UMU_USE_STEAM=1: bridge on" '! grep -q PROTON_DISABLE_LSTEAMCLIENT "$T/o"'
px env UMU_ID=umu-123 PROTON_DISABLE_LSTEAMCLIENT=0 sh "$F/proton" waitforexitandrun /x.exe
ck "umu: an explicit PROTON_DISABLE_LSTEAMCLIENT wins" 'grep -qx "PROTON_DISABLE_LSTEAMCLIENT=0" "$T/o"'
# umu: STEAM_COMPAT_DATA_PATH is the prefix itself and pfx a link to "."
U=$T/umu-prefix; mkdir -p "$U" && ln -s . "$U/pfx"
env STEAM_COMPAT_DATA_PATH="$U" FAKE_OUT=$T/o UMU_ID=umu-1 sh "$F/proton" waitforexitandrun /x.exe
ck "umu prefix layout (pfx -> .): drive_c in the prefix itself" '[ -d "$U/drive_c" ] && grep -qx "TITANIA_PREFIX=$U/pfx" "$T/o"'

# PROTON_LOG=1
mkdir -p "$T/logs"; px env PROTON_LOG=1 PROTON_LOG_DIR=$T/logs sh "$F/proton" run /x.exe
ck "PROTON_LOG=1: TITANIA_LOG is steam-<appid>.log in PROTON_LOG_DIR" 'grep -qx "TITANIA_LOG=$T/logs/steam-123.log" "$T/o"'
ck "PROTON_LOG=1: header written" 'grep -q "^SteamGameId: 123" "$T/logs/steam-123.log"'
px env PROTON_LOG=0 sh "$F/proton" run /x.exe
ck "PROTON_LOG=0: no log" '! grep -q "^TITANIA_LOG=" "$T/o"'

# waitforexitandrun waits for a program an earlier verb started; run does not
if command -v flock >/dev/null 2>&1; then
    px env FAKE_SLEEP=2 FAKE_OUT=$T/o1 sh "$F/proton" run /first.exe & first=$!
    sleep 0.5
    t0=$(date +%s%N)
    px env FAKE_OUT=$T/o2 sh "$F/proton" run /second.exe
    t1=$(date +%s%N)
    px env FAKE_OUT=$T/o3 sh "$F/proton" waitforexitandrun /third.exe
    t2=$(date +%s%N)
    wait $first
    ck "run starts while another program runs" '[ $(( (t1 - t0) / 1000000 )) -lt 1200 ]'
    ck "waitforexitandrun waits for it" '[ $(( (t2 - t0) / 1000000 )) -ge 1200 ] && grep -qx "arg=/third.exe" "$T/o3"'
fi

# ---- install / uninstall into a scratch compatibilitytools.d ----
TD=$T/steam/compatibilitytools.d
mkdir -p "$TD/Other-Tool" && echo keep >"$TD/Other-Tool/file"
BUILD=$T/out-build; mkdir -p "$BUILD" && command cp -a "$T/out" "$BUILD/steam"
it() { BUILD=$T/out-build VERSION=9.9-test sh packaging/steam/build.sh "$@"; }
ck "install" 'it install "$TD" >/dev/null && [ -x "$TD/Titania-9.9-test/proton" ] && [ -x "$TD/Titania-9.9-test/titania/x86_64/titania" ]'
ck "install again replaces it" 'it install "$TD" >/dev/null && [ ! -e "$TD/.Titania-9.9-test.tmp" ]'
ck "default tools dir is XDG_DATA_HOME/Steam/compatibilitytools.d" 'it install >/dev/null && [ -x "$XDG_DATA_HOME/Steam/compatibilitytools.d/Titania-9.9-test/proton" ] && it uninstall >/dev/null'
mkdir -p "$T/td2/Titania-9.9-test" && echo mine >"$T/td2/Titania-9.9-test/x"
ck "install refuses to replace a directory it did not make" '! it install "$T/td2" 2>/dev/null && [ "$(cat "$T/td2/Titania-9.9-test/x")" = mine ]'
ck "uninstall refuses a directory it did not make" '! it uninstall "$T/td2" 2>/dev/null && [ -f "$T/td2/Titania-9.9-test/x" ]'
ck "relative tools dir refused" '! it install rel/dir 2>/dev/null && [ ! -e rel ]'
ck "uninstall removes only the tool" 'it uninstall "$TD" >/dev/null && [ ! -e "$TD/Titania-9.9-test" ] && [ "$(cat "$TD/Other-Tool/file")" = keep ]'
ck "uninstall of a missing tool fails" '! it uninstall "$TD" 2>/dev/null'

# ---- a real program through the packaged runtime (console only: no display needed) ----
if [ -f "$B/tests/hello.exe" ]; then
    out=$(env STEAM_COMPAT_DATA_PATH="$T/compatdata/789" SteamAppId=789 sh "$P/proton" waitforexitandrun "$B/tests/hello.exe" "a b" c 2>"$T/err"); rc=$?
    ck "hello.exe through the tool: exit code 7, arguments" '[ $rc -eq 7 ] && printf "%s\n" "$out" | grep -q "arg\[1\]=a b" && printf "%s\n" "$out" | grep -q "arg\[2\]=c" || { echo "rc=$rc"; cat "$T/err"; }'
    ck "hello.exe: prefix made under compatdata/pfx" '[ -d "$T/compatdata/789/pfx/drive_c/windows" ]'
fi
if [ -f "$B32/tests/hello.exe" ] && [ -x "$P/titania/i386/titania" ]; then
    out=$(env STEAM_COMPAT_DATA_PATH="$T/compatdata/790" sh "$P/proton" waitforexitandrun "$B32/tests/hello.exe" x 2>"$T/err"); rc=$?
    ck "32-bit hello.exe through the tool's 64-bit entry" '[ $rc -eq 7 ] && printf "%s\n" "$out" | grep -q "arg\[1\]=x" || { echo "rc=$rc"; cat "$T/err"; }'
fi

[ $fails -eq 0 ] && echo "STEAM TOOL OK"
exit $fails
