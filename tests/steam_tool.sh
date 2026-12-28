#!/bin/sh
# The Steam compatibility tool (packaging/steam): make steam-tool's directory, its .vdf files, the
# `proton` entry point's verbs and environment (with a stand-in runtime that reports what it got),
# install/uninstall into a scratch compatibilitytools.d, and a real program run through the tool.
# Run from the repository root: sh tests/sandbox.sh -w "$PWD/build" sh tests/steam_tool.sh [build-dir [CASE...]] (no case: all).
# Prints STEAM TOOL OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
CASES="package names entry prefixes environment waits installs make_install real"
B=${1:-build}; [ $# = 0 ] || shift
case $B in /*) ;; *) B=$PWD/$B ;; esac
T=$(mktemp -d "$B/steam-tool-test.XXXXXX") || exit 1   # (beside the runtimes: their copies are clones there, in /tmp 1.6 GB of memory)
trap 'rm_prefixes "$B/titania" "$T"' EXIT
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }
export HOME=$T/home XDG_DATA_HOME=$T/data XDG_CACHE_HOME=$T/cache TITANIA_VCREDIST=0 DEPS_STANDIN=$T/deps PARTIAL=$T/partial
unset TITANIA_TEST_ONLY TITANIA_SHORTCUTS TITANIA_PREFIX TITANIA_LOG PROTON_LOG UMU_ID PROTON_DISABLE_LSTEAMCLIENT STEAM_RUNTIME SteamAppId SteamGameId STEAM_COMPAT_SHADER_PATH DXVK_SHADER_CACHE_PATH DXVK_STATE_CACHE_PATH VKD3D_SHADER_CACHE_PATH MESA_SHADER_CACHE_MAX_SIZE __GL_SHADER_DISK_CACHE_SKIP_CLEANUP __GL_SHADER_DISK_CACHE_SIZE __GL_SHADER_DISK_CACHE_PATH
mkdir -p "$HOME"
B32=${B%/build}/build32
# runtimes linked without make deps need the host's libxkbcommon/OpenSSL: build.sh packages them only with ALLOW_PARTIAL=1
# (tests/self_contained.sh checks that refusal)
for f in "$B/titania" "$B32/titania"; do
    [ -f "$f" ] && readelf -d "$f" | grep -qE 'NEEDED.*\[lib(xkbcommon|ssl|crypto)\.so' && export ALLOW_PARTIAL=1
done
st() { BUILD=$B BUILD32=$B32 DEPS=$DEPS_STANDIN VERSION=9.9-test sh packaging/steam/build.sh "$@"; }

# stand-ins for make deps
for f in dxvk/x64/d3d11.dll dxvk/x32/d3d11.dll vkd3d-proton/x64/d3d12.dll vkd3d-proton/x86/d3d12.dll dxvk-nvapi/x64/nvapi64.dll dxvk-nvapi/x32/nvapi.dll dxvk-nvapi/LICENSE; do
    mkdir -p "$(dirname "$T/deps/$f")" && echo dll >"$T/deps/$f"
done
mkdir -p "$T/deps/dxvk/.work" && echo junk >"$T/deps/dxvk/.work/x"
echo "DXVK test" >"$T/deps/VERSIONS"
mkdir -p "$T/deps/ffmpeg/i386" "$T/deps/ffmpeg/include" && for f in libavcodec.so.63 COPYING.LGPLv2.1 VERSION; do echo "$f" >"$T/deps/ffmpeg/i386/$f"; done
# the rest of a complete deps/ (build.sh refuses less without ALLOW_PARTIAL=1); names the runtime does not load
for f in vkd3d/x64/VERSION vkd3d/x86/VERSION vkd3d/x64/.stamp ffmpeg/x86_64/VERSION ffmpeg/x86_64/COPYING.GPLv2 lib/x86_64/standin.so \
         lib/i386/standin.so lib/LICENSE.icu fonts/LICENSE lsteamclient/LICENSE lsteamclient/x86_64-windows/standin.dll \
         openssl/LICENSE.txt openssl/x86_64/lib/libcrypto.a openssl/include/openssl/standin.h include/unicode/standin.h; do
    mkdir -p "$(dirname "$T/deps/$f")" && echo "$f" >"$T/deps/$f"
done
mkdir -p "$T/partial" && command cp -a "$T/deps/dxvk" "$T/deps/vkd3d-proton" "$T/partial/"

same() { [ -f "$1" ] && [ -f "$2" ] && [ "$(stat -c %d:%i "$1")" = "$(stat -c %d:%i "$2")" ]; }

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

# pack: the package $P of the real runtimes. small: one of small stand-ins
pack() {
st build "$T/out" >"$T/build.log" 2>&1; ck "build succeeds" '[ $? -eq 0 ] || { cat "$T/build.log"; false; }'
P=$T/out/Titania-9.9-test
}

small() {
# The packages below are made of small stand-ins for the runtimes (which are 100 to 800 MB): they check names, files, links and refusals
SB=$T/small/build SB32=$T/small/build32; mkdir -p "$SB" "$SB32"
for f in "$SB/titania" "$SB/ntdll.so" "$SB/wine64-preloader" "$SB32/titania" "$SB32/ntdll.so" "$SB32/wine-preloader"; do command cp "$(command -v sleep)" "$f"; done
ck "a package of the stand-ins" 'BUILD=$SB BUILD32=$SB32 DEPS=$DEPS_STANDIN VERSION=9.9-test sh packaging/steam/build.sh build "$T/small/steam" >"$T/build.log" 2>&1 || { cat "$T/build.log"; false; }'
SMALL=$T/small/steam
}

package() {
pack
ck "layout: entry point, manifests, runtime, deps" '[ -x "$P/proton" ] && [ -f "$P/compatibilitytool.vdf" ] && [ -f "$P/toolmanifest.vdf" ] &&
    [ -x "$P/titania/x86_64/titania" ] && [ -f "$P/titania/x86_64/ntdll.so" ] && same "$P/titania/x86_64/ntdll.so" "$P/titania/x86_64/x86_64-unix/ntdll.so" &&
    [ -f "$P/titania/dxvk/x64/d3d11.dll" ] &&
    [ -f "$P/titania/vkd3d-proton/x86/d3d12.dll" ] && [ "$(cat "$P/version")" = 9.9-test ] && [ -f "$P/LICENSE" ]'
ck "wine64-preloader standalone binary and wine64 hard link of stripped 64-bit runtime" '[ -x "$P/titania/x86_64/wine64-preloader" ] && ! same "$P/titania/x86_64/titania" "$P/titania/x86_64/wine64-preloader" && same "$P/titania/x86_64/titania" "$P/titania/x86_64/wine64"'
[ -x "$B32/titania" ] && ck "i386/wine-preloader standalone binary and i386/wine hard link of stripped 32-bit runtime" '[ -x "$P/titania/i386/wine-preloader" ] && ! same "$P/titania/i386/titania" "$P/titania/i386/wine-preloader" && same "$P/titania/i386/titania" "$P/titania/i386/wine"'
[ -x "$B32/titania" ] && ck "i386/wine64-preloader and i386/wine64 hard links to x86_64" 'same "$P/titania/x86_64/wine64-preloader" "$P/titania/i386/wine64-preloader" && same "$P/titania/x86_64/titania" "$P/titania/i386/wine64"'
ck "dxvk-nvapi packaged with its licence" '[ -f "$P/titania/dxvk-nvapi/x64/nvapi64.dll" ] && [ -f "$P/titania/dxvk-nvapi/x32/nvapi.dll" ] && [ -f "$P/titania/dxvk-nvapi/LICENSE" ]'
ck "no hidden build leftovers copied from deps/" '[ ! -e "$P/titania/dxvk/.work" ]'
ck "32-bit FFmpeg packaged with its licence, without headers" '[ -f "$P/titania/ffmpeg/i386/libavcodec.so.63" ] && [ -f "$P/titania/ffmpeg/i386/COPYING.LGPLv2.1" ] && [ ! -e "$P/titania/ffmpeg/include" ]'
ck "vkd3d, 64-bit FFmpeg, lib, fonts, lsteamclient, licences and VERSIONS packaged, no build stamps" '[ -f "$P/titania/vkd3d/x64/VERSION" ] &&
    [ -f "$P/titania/vkd3d/x86/VERSION" ] && [ ! -e "$P/titania/vkd3d/x64/.stamp" ] && [ -f "$P/titania/ffmpeg/x86_64/COPYING.GPLv2" ] &&
    [ -f "$P/titania/lib/x86_64/standin.so" ] && [ -f "$P/titania/lib/i386/standin.so" ] && [ -f "$P/titania/lib/LICENSE.icu" ] &&
    [ -f "$P/titania/fonts/LICENSE" ] && [ -f "$P/titania/lsteamclient/x86_64-windows/standin.dll" ] && [ -f "$P/titania/LICENSE.openssl" ] &&
    [ "$(cat "$P/VERSIONS")" = "DXVK test" ]'
ck "build-time parts of deps/ not packaged (static OpenSSL, headers)" '[ ! -e "$P/titania/openssl" ] && [ ! -e "$P/titania/include" ]'
if [ -x "$B32/titania" ]; then ck "32-bit runtime packaged" '[ -x "$P/titania/i386/titania" ] && [ -f "$P/titania/i386/ntdll.so" ] && same "$P/titania/i386/ntdll.so" "$P/titania/i386/i386-unix/ntdll.so"'; fi
ck "compatibilitytool.vdf parses" 'vdf_ok "$P/compatibilitytool.vdf" >"$T/ct"'
ck "compatibilitytool.vdf: internal name, install_path ., display name, windows->linux" '
    grep -qx "compatibilitytools/compat_tools/Titania-9.9-test/install_path=." "$T/ct" &&
    grep -qx "compatibilitytools/compat_tools/Titania-9.9-test/display_name=Titania 9.9-test" "$T/ct" &&
    grep -qx "compatibilitytools/compat_tools/Titania-9.9-test/from_oslist=windows" "$T/ct" &&
    grep -qx "compatibilitytools/compat_tools/Titania-9.9-test/to_oslist=linux" "$T/ct"'
ck "toolmanifest.vdf parses" 'vdf_ok "$P/toolmanifest.vdf" >"$T/tm"'
ck "toolmanifest.vdf: /proton %verb%, layer proton, no runtime requirement (native build)" '
    grep -qx "manifest/commandline=/proton %verb%" "$T/tm" && grep -qx "manifest/version=2" "$T/tm" &&
    grep -qx "manifest/compatmanager_layer_name=proton" "$T/tm" && ! grep -q require_tool_appid "$T/tm"'
printf '"a"\n{\n "b" "c"\n' >"$T/bad.vdf"
ck "vdf checker rejects an unbalanced file" '! vdf_ok "$T/bad.vdf" >/dev/null'
}

names() {
small
ck "deps/ without all components refused (ALLOW_PARTIAL=1 needed)" '! BUILD=$SB DEPS=$PARTIAL ALLOW_PARTIAL=0 VERSION=9.9-part sh packaging/steam/build.sh build "$T/part" 2>"$T/part.err" &&
    grep -q "lacks vkd3d/x64 vkd3d/x86 ffmpeg/x86_64/VERSION ffmpeg/i386/VERSION lib/x86_64 lib/i386 fonts lsteamclient/LICENSE: run make deps" "$T/part.err" &&
    [ ! -e "$T/part/Titania-9.9-part" ] && [ ! -e "$T/part/.Titania-9.9-part.tmp" ]'
ck "ALLOW_PARTIAL=1 packages a partial deps/" 'BUILD=$SB DEPS=$PARTIAL ALLOW_PARTIAL=1 VERSION=9.9-part sh packaging/steam/build.sh build "$T/part" >/dev/null 2>&1 &&
    [ -f "$T/part/Titania-9.9-part/titania/dxvk/x64/d3d11.dll" ] && [ ! -e "$T/part/Titania-9.9-part/titania/fonts" ]'
# bad names and versions are refused before anything is written
ck "VERSION with a slash refused" '! BUILD=$SB VERSION=a/b sh packaging/steam/build.sh build "$T/out" 2>/dev/null && [ ! -e "$T/out/Titania-a" ]'
ck "DISPLAY_NAME with a quote refused" '! BUILD=$SB VERSION=1 DISPLAY_NAME="x\"y" sh packaging/steam/build.sh build "$T/out" 2>/dev/null'
ck "DISPLAY_NAME with a newline refused" '! BUILD=$SB VERSION=1 DISPLAY_NAME="$(printf "a\nb")" sh packaging/steam/build.sh build "$T/out" 2>/dev/null'
# bug (review F8): DISPLAY_NAME went through sed, where & and | are special
ck "DISPLAY_NAME with & and | written literally" 'BUILD=$SB BUILD32=$SB32 DEPS=$DEPS_STANDIN VERSION=9.9-amp DISPLAY_NAME="A & B | C" sh packaging/steam/build.sh build "$T/amp" >/dev/null 2>&1 &&
    vdf_ok "$T/amp/Titania-9.9-amp/compatibilitytool.vdf" | grep -qx "compatibilitytools/compat_tools/Titania-9.9-amp/display_name=A & B | C"'
# bug (review F9): a relative $0 with CDPATH set made cd print the directory into $top / $tool
# maintainer request: Steam's menu showed only "Titania" for every installed Titania-<version> directory
ck "display name carries version and commit (VERSION x-g<hex>)" 'BUILD=$SB BUILD32=$SB32 DEPS=$DEPS_STANDIN VERSION=1.2.3-gabc1234 sh packaging/steam/build.sh build "$T/ver" >/dev/null 2>&1 &&
    vdf_ok "$T/ver/Titania-1.2.3-gabc1234/compatibilitytool.vdf" | grep -qx "compatibilitytools/compat_tools/Titania-1.2.3-gabc1234/display_name=Titania 1.2.3 (gabc1234)"'
ck "default VERSION: display name matches the tool directory" 'BUILD=$SB BUILD32=$SB32 DEPS=$DEPS_STANDIN sh packaging/steam/build.sh build "$T/def" >/dev/null 2>&1 &&
    d=$(ls "$T/def") && v=${d#Titania-} && case $v in *-g*) want="Titania ${v%-g*} (g${v##*-g})" ;; *) want="Titania $v" ;; esac &&
    vdf_ok "$T/def/$d/compatibilitytool.vdf" | grep -qxF "compatibilitytools/compat_tools/$d/display_name=$want"'
ck "build.sh with CDPATH and a relative path" '(CDPATH=$PWD BUILD=$SB BUILD32=$SB32 DEPS=$DEPS_STANDIN VERSION=9.9-cdp sh packaging/steam/build.sh build "$T/cdp" >/dev/null 2>&1) && [ -x "$T/cdp/Titania-9.9-cdp/proton" ]'
ck "missing runtime refused" '! BUILD=$T/nothing VERSION=1 sh packaging/steam/build.sh build "$T/out" 2>/dev/null'
}

# ---- the entry point, with a stand-in runtime that writes its arguments and environment ----
fake() { small
F=$T/fake
command cp -a "$T/small/steam/Titania-9.9-test" "$F"
cat >"$F/titania/x86_64/titania" <<'EOF'
#!/bin/sh
[ "${1:-}" = --native-path ] && exit 2   # as an older runtime: the script's own case-insensitive walk
out=${FAKE_OUT:?}
{ for a in "$@"; do printf 'arg=%s\n' "$a"; done; env | grep -E '^(TITANIA_|TITANIA32=|PROTON_|LD_LIBRARY_PATH=|PATH=|SteamAppId=|STEAM_COMPAT_|DXVK_|VKD3D_|MESA_|__GL_)' ; } >"$out"
while [ -n "${FAKE_UNTIL:-}" ] && [ ! -e "$FAKE_UNTIL" ] && [ -d "${FAKE_UNTIL%/*}" ]; do sleep 0.02; done
exit 7
EOF
chmod 755 "$F/titania/x86_64/titania"
C=$T/compatdata/123
mkdir -p "$C"
px() { env STEAM_COMPAT_DATA_PATH="$C" SteamAppId=123 SteamGameId=123 FAKE_OUT=$T/o "$@"; }
}

entry() {
fake
px sh "$F/proton" waitforexitandrun "/games/My Game/game.exe" -arg "two words"; rc=$?
ck "waitforexitandrun runs the program, exit code passed through" '[ $rc -eq 7 ]'
ck "Steam waitforexitandrun launches via --builtin steam with program and arguments unchanged after --" '[ "$(grep ^arg= "$T/o" | tr "\n" "|")" = "arg=--builtin|arg=steam|arg=--|arg=/games/My Game/game.exe|arg=-arg|arg=two words|" ]'
ck "prefix is compatdata/pfx, created" 'grep -qx "TITANIA_PREFIX=$C/pfx" "$T/o" && [ -d "$C/pfx/drive_c" ]'
ck "Steam variables passed through" 'grep -qx "SteamAppId=123" "$T/o" && grep -qx "STEAM_COMPAT_DATA_PATH=$C" "$T/o"'
ck "32-bit runtime of the tool named" '[ ! -x "$P/titania/i386/titania" ] || grep -qx "TITANIA32=$F/titania/i386/titania" "$T/o"'
ck "no menu entries for the prefix's shortcuts by default" 'grep -qx "TITANIA_SHORTCUTS=0" "$T/o"'
sc_win="Z:$(printf %s "$C/shadercache" | tr / '\\')"
ck "persistent per-game shader caches exported (DXVK Windows path, VKD3D/GL Linux path, 12G caps)" '[ -d "$C/shadercache" ] &&
    grep -qxF "DXVK_SHADER_CACHE_PATH=$sc_win" "$T/o" &&
    grep -qxF "DXVK_STATE_CACHE_PATH=$sc_win" "$T/o" &&
    grep -qxF "VKD3D_SHADER_CACHE_PATH=$C/shadercache" "$T/o" &&
    grep -qxF "__GL_SHADER_DISK_CACHE_PATH=$C/shadercache" "$T/o" &&
    grep -qx "MESA_SHADER_CACHE_MAX_SIZE=12G" "$T/o" &&
    grep -qx "__GL_SHADER_DISK_CACHE_SKIP_CLEANUP=1" "$T/o" &&
    grep -qx "__GL_SHADER_DISK_CACHE_SIZE=12884901888" "$T/o"'
px env STEAM_COMPAT_SHADER_PATH="$T/custom_sc" DXVK_SHADER_CACHE_PATH="" MESA_SHADER_CACHE_MAX_SIZE=4G sh "$F/proton" run /x.exe
ck "STEAM_COMPAT_SHADER_PATH and explicit shader cache overrides (incl. empty) respected" '[ -d "$T/custom_sc" ] &&
    grep -qx "DXVK_SHADER_CACHE_PATH=" "$T/o" &&
    grep -qxF "VKD3D_SHADER_CACHE_PATH=$T/custom_sc" "$T/o" &&
    grep -qx "MESA_SHADER_CACHE_MAX_SIZE=4G" "$T/o"'
# bug (review F1): the Windows user was $USER, so Steam Cloud (pfx/drive_c/users/steamuser/...) missed the saves
ck "Windows user is steamuser, as in Proton" 'grep -qx "TITANIA_USERNAME=steamuser" "$T/o"'
ck "a pfx Titania made carries the marker" '[ -f "$C/pfx/.titania-prefix" ]'
px env TITANIA_USERNAME=me sh "$F/proton" run /x.exe
ck "an explicit TITANIA_USERNAME wins" 'grep -qx "TITANIA_USERNAME=me" "$T/o"'
C2=$T/compatdata/124; mkdir -p "$C2/pfx/drive_c/users/alice"
env STEAM_COMPAT_DATA_PATH="$C2" USER=alice FAKE_OUT=$T/o sh "$F/proton" run /x.exe 2>"$T/e"
ck "a prefix made under the login name keeps it, logged (no silent rename)" 'grep -qx "TITANIA_USERNAME=alice" "$T/o" && grep -q "Windows user is alice" "$T/e" && [ ! -e "$C2/pfx/drive_c/users/steamuser" ]'
px env TITANIA_SHORTCUTS=1 sh "$F/proton" run /x.exe
ck "TITANIA_SHORTCUTS=1 kept" 'grep -qx "TITANIA_SHORTCUTS=1" "$T/o"'
px sh "$F/proton" waitforexitandrun /x.exe
ck "Steam client bridge left on under Steam" '! grep -q PROTON_DISABLE_LSTEAMCLIENT "$T/o"'

px sh "$F/proton" run 'C:\windows\system32\x.exe' a; rc=$?
ck "run: Windows path of the program converted (C: = drive_c)" '[ $rc -eq 7 ] && grep -qx "arg=$C/pfx/drive_c/windows/system32/x.exe" "$T/o"'
px sh "$F/proton" runinprefix 'z:\usr\bin\x.exe'
ck "runinprefix: Z: is /" 'grep -qx "arg=/usr/bin/x.exe" "$T/o"'
px sh "$F/proton" waitforexitandrun "steam2ea://launchgame/1237950?platform=steam&theme=swbfii"; rc=$?
ck "waitforexitandrun URL: passed verbatim to --builtin steam" '[ $rc -eq 7 ] && [ "$(grep ^arg= "$T/o" | tr "\n" "|")" = "arg=--builtin|arg=steam|arg=--|arg=steam2ea://launchgame/1237950?platform=steam&theme=swbfii|" ]'
px sh "$F/proton" waitforexitandrun "mailto:test@example.com"; rc=$?
ck "waitforexitandrun slashless URL: not misrouted to wine_program" '[ $rc -eq 7 ] && [ "$(grep ^arg= "$T/o" | tr "\n" "|")" = "arg=--builtin|arg=steam|arg=--|arg=mailto:test@example.com|" ]'
px sh "$F/proton" runinprefix "steam2ea://launchgame/1237950?platform=steam&theme=swbfii"; rc=$?
ck "runinprefix URL: dispatched via --open-uri" '[ $rc -eq 7 ] && [ "$(grep ^arg= "$T/o" | tr "\n" "|")" = "arg=--open-uri|arg=steam2ea://launchgame/1237950?platform=steam&theme=swbfii|" ]'
px env PROTON_DISABLE_LSTEAMCLIENT=1 sh "$F/proton" waitforexitandrun "link2ea://launchgame/123"; rc=$?
ck "waitforexitandrun URL with PROTON_DISABLE_LSTEAMCLIENT=1: dispatched via --open-uri" '[ $rc -eq 7 ] && [ "$(grep ^arg= "$T/o" | tr "\n" "|")" = "arg=--open-uri|arg=link2ea://launchgame/123|" ]'
mkdir -p "$T/NieR:Automata" && : >"$T/NieR:Automata/game.exe"
(cd "$T" && px sh "$F/proton" runinprefix "NieR:Automata/game.exe"); rc=$?
ck "existing relative path with colon in first component stays a file, not a URL" '[ $rc -eq 7 ] && [ "$(grep ^arg= "$T/o" | tr "\n" "|")" = "arg=--|arg=NieR:Automata/game.exe|" ]'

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
# bug (review F10): the path verbs and destroyprefix created pfx/drive_c
N=$T/compatdata/fresh
for v in "getcompatpath /usr" "getnativepath C:\\x" destroyprefix; do
    env STEAM_COMPAT_DATA_PATH="$N" STEAM_COMPAT_SHADER_PATH="$N/sc" FAKE_OUT=$T/o sh "$F/proton" $v >/dev/null 2>&1
done
ck "path verbs and destroyprefix create nothing" '[ ! -e "$N" ]'
# bug (review F4): C:\Windows\... was not case-resolved (the prefix has windows/system32)
mkdir -p "$C/pfx/drive_c/windows/system32" && : >"$C/pfx/drive_c/windows/system32/tool.exe"
px sh "$F/proton" run 'C:\Windows\System32\TOOL.exe'
ck "run: Windows-cased path resolved to the prefix's case (script walk)" 'grep -qx "arg=$C/pfx/drive_c/windows/system32/tool.exe" "$T/o"'
ck "getnativepath: case resolved up to the first missing component" '[ "$(px sh "$F/proton" getnativepath "C:\\WINDOWS\\New Dir\\a")" = "$C/pfx/drive_c/windows/New Dir/a" ]'
mkdir "$C/pfx/drive_c/many" && (cd "$C/pfx/drive_c/many" && seq -f "File%g.TXT" 3000 | xargs touch); _t=$(date +%s%N)
ck "getnativepath: a name in a folder of 3000 files (bug: two programs were started for each)" '[ "$(px sh "$F/proton" getnativepath "C:\\many\\fILE2999.txt")" = "$C/pfx/drive_c/many/File2999.TXT" ] &&
    [ $(( ($(date +%s%N) - _t) / 1000000 )) -lt 2000 ]'
ck "getnativepath: C: alone" '[ "$(px sh "$F/proton" getnativepath "C:")" = "$C/pfx/drive_c" ]'
# bug (review F9): CDPATH with a relative $0
ck "proton with CDPATH and a relative path" '(cd "$T" && CDPATH=$T px sh fake/proton run /x.exe) ; [ $? -eq 7 ]'
# bug (review F2): an unopenable lock file ended the script (exec is a special builtin)
L=$T/compatdata/lock; mkdir -p "$L/pfx/.titania-steam.lock"
for shell in sh dash "bash --posix"; do
    command -v ${shell%% *} >/dev/null 2>&1 || continue
    env STEAM_COMPAT_DATA_PATH="$L" FAKE_OUT=$T/o $shell "$F/proton" waitforexitandrun /x.exe 2>"$T/e"; rc=$?
    ck "lock file not openable ($shell): runs without the lock, logged" '[ $rc -eq 7 ] && grep -qx "arg=/x.exe" "$T/o" && grep -q "running without waiting" "$T/e"'
done
ck "no STEAM_COMPAT_DATA_PATH: fails like Proton" '! env -u STEAM_COMPAT_DATA_PATH FAKE_OUT=$T/o sh "$F/proton" run /x.exe 2>/dev/null'
mkdir -p "$T/broken" && command cp -f "$F/proton" "$T/broken/proton"
ck "tool directory without the runtime fails" '! px sh "$T/broken/proton" run /x.exe 2>/dev/null'
}

prefixes() {
fake
# an earlier Wine/Proton prefix in pfx is not touched: Titania uses titania-pfx
W=$T/compatdata/456
mkdir -p "$W/pfx/drive_c" && printf 'WINE REGISTRY Version 2\n;; All keys relative to \\\\Machine\n' >"$W/pfx/system.reg"
env STEAM_COMPAT_DATA_PATH="$W" FAKE_OUT=$T/o sh "$F/proton" run /x.exe
ck "Wine prefix in pfx: titania-pfx used, Wine's registry untouched" 'grep -qx "TITANIA_PREFIX=$W/titania-pfx" "$T/o" && [ "$(head -c 21 "$W/pfx/system.reg")" = "WINE REGISTRY Version" ] && [ ! -e "$W/pfx/.titania-steam.lock" ]'
env STEAM_COMPAT_DATA_PATH="$W" FAKE_OUT=$T/o sh "$F/proton" run /x.exe 2>"$T/e"
ck "Wine prefix in pfx: logged that Steam Cloud does not sync titania-pfx; no marker anywhere" 'grep -q "Steam Cloud does not sync" "$T/e" && ! grep -q "converted" "$T/e" && [ ! -e "$W/pfx/.titania-prefix" ] && [ ! -e "$W/titania-pfx/.titania-prefix" ]'
# a Titania pfx Proton converted afterwards (review F3): the marker stays, the registry is Wine's
V=$T/compatdata/457; mkdir -p "$V/pfx/drive_c"
env STEAM_COMPAT_DATA_PATH="$V" FAKE_OUT=$T/o sh "$F/proton" run /x.exe 2>/dev/null
printf 'WINE REGISTRY Version 2\n' >"$V/pfx/system.reg"; : >"$V/pfx/.update-timestamp"
env STEAM_COMPAT_DATA_PATH="$V" FAKE_OUT=$T/o sh "$F/proton" run /x.exe 2>"$T/e"
ck "Titania pfx converted by Proton: warning, titania-pfx" 'grep -qx "TITANIA_PREFIX=$V/titania-pfx" "$T/o" && grep -q "warning: .*converted by Proton" "$T/e" && grep -q "Steam Cloud" "$T/e"'
px env TITANIA_PREFIX=$T/own sh "$F/proton" run /x.exe
ck "TITANIA_PREFIX wins" 'grep -qx "TITANIA_PREFIX=$T/own" "$T/o"'
}

environment() {
fake
# Steam outside a container: the host's libraries, not the scout runtime's
px env STEAM_RUNTIME=$T/steam-runtime LD_LIBRARY_PATH=/scout/lib SYSTEM_LD_LIBRARY_PATH=/host/lib SYSTEM_PATH=/host/bin:/usr/bin sh "$F/proton" run /x.exe
ck "STEAM_RUNTIME: LD_LIBRARY_PATH and PATH from SYSTEM_*" 'grep -qx "LD_LIBRARY_PATH=/host/lib" "$T/o" && grep -qx "PATH=/host/bin:/usr/bin" "$T/o"'
px env STEAM_RUNTIME=$T/steam-runtime LD_LIBRARY_PATH=/scout/lib SYSTEM_LD_LIBRARY_PATH= sh "$F/proton" run /x.exe
ck "STEAM_RUNTIME with an empty host LD_LIBRARY_PATH: unset" '! grep -q "^LD_LIBRARY_PATH=" "$T/o"'
px env -u SYSTEM_LD_LIBRARY_PATH STEAM_RUNTIME=$T/steam-runtime LD_LIBRARY_PATH=/scout/lib sh "$F/proton" run /x.exe 2>"$T/e"
ck "STEAM_RUNTIME without SYSTEM_LD_LIBRARY_PATH: kept, logged (review F6)" 'grep -qx "LD_LIBRARY_PATH=/scout/lib" "$T/o" && grep -q "SYSTEM_LD_LIBRARY_PATH is not" "$T/e"'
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
}

# waitforexitandrun waits for a program an earlier verb started; run does not
waits() { fake
if command -v flock >/dev/null 2>&1; then
    px env FAKE_UNTIL=$T/end1 FAKE_OUT=$T/o1 sh "$F/proton" run /first.exe & first=$!
    await '[ -s "$T/o1" ]'
    t0=$(date +%s%N)
    px env FAKE_OUT=$T/o2 timeout 10 sh "$F/proton" run /second.exe; rc=$?
    t1=$(date +%s%N)
    ck "run starts while another program runs" '[ $(( (t1 - t0) / 1000000 )) -lt 1200 ] && [ $rc = 7 ] && kill -0 $first'
    px env FAKE_OUT=$T/o3 sh "$F/proton" waitforexitandrun /third.exe 2>"$T/e" & third=$!
    await 'grep -q "waiting for the earlier programs" "$T/e"'
    sleep 0.3; [ -e "$T/o3" ]; early=$?   # (nothing to wait for: it must not start)
    touch "$T/end1"; wait $third; wait $first
    ck "waitforexitandrun waits for it, logged" '[ $early = 1 ] && grep -qx "arg=/third.exe" "$T/o3" && grep -q "waiting for the earlier programs" "$T/e"'
    # bug (review F5): a leftover program of the prefix blocked every later launch forever, silently
    rm "$T/o1"; px env FAKE_UNTIL=$T/end2 FAKE_OUT=$T/o1 sh "$F/proton" run /first.exe & first=$!
    await '[ -s "$T/o1" ]'
    t0=$(date +%s%N)
    px env TITANIA_STEAM_WAIT=1 FAKE_OUT=$T/o3 sh "$F/proton" waitforexitandrun /third.exe 2>"$T/e"; rc=$?
    t2=$(date +%s%N)
    touch "$T/end2"; wait $first
    ck "waitforexitandrun gives up after TITANIA_STEAM_WAIT, logged, runs" '[ $rc -eq 7 ] && [ $(( (t2 - t0) / 1000000 )) -lt 3000 ] && grep -q "starting anyway" "$T/e" && grep -qx "arg=/third.exe" "$T/o3"'
fi
}

# ---- install / uninstall into a scratch compatibilitytools.d ----
installs() { small
TD=$T/steam/compatibilitytools.d
mkdir -p "$TD/Other-Tool" && echo keep >"$TD/Other-Tool/file"
BUILD=$T/out-build; mkdir -p "$BUILD" && command cp -a "$SMALL" "$BUILD/steam"
it() { BUILD=$T/out-build VERSION=9.9-test sh packaging/steam/build.sh "$@"; }
ck "install" 'it install "$TD" >/dev/null && [ -x "$TD/Titania-9.9-test/proton" ] && [ -x "$TD/Titania-9.9-test/titania/x86_64/titania" ]'
ck "install keeps wine64 hard link and standalone wine64-preloader" '[ -x "$TD/Titania-9.9-test/titania/x86_64/wine64-preloader" ] && same "$TD/Titania-9.9-test/titania/x86_64/titania" "$TD/Titania-9.9-test/titania/x86_64/wine64"'
[ -x "$B32/titania" ] && ck "install keeps i386/wine hard link and standalone i386/wine-preloader" '[ -x "$TD/Titania-9.9-test/titania/i386/wine-preloader" ] && same "$TD/Titania-9.9-test/titania/i386/titania" "$TD/Titania-9.9-test/titania/i386/wine"'
[ -x "$B32/titania" ] && ck "install keeps i386/wine64-preloader and i386/wine64 hard links" 'same "$TD/Titania-9.9-test/titania/x86_64/wine64-preloader" "$TD/Titania-9.9-test/titania/i386/wine64-preloader" && same "$TD/Titania-9.9-test/titania/x86_64/titania" "$TD/Titania-9.9-test/titania/i386/wine64"'
ck "install again replaces it" 'it install "$TD" >/dev/null && [ ! -e "$TD/.Titania-9.9-test.tmp" ]'
ck "default tools dir is XDG_DATA_HOME/Steam/compatibilitytools.d" 'it install >/dev/null && [ -x "$XDG_DATA_HOME/Steam/compatibilitytools.d/Titania-9.9-test/proton" ] && it uninstall >/dev/null'
mkdir -p "$T/td2/Titania-9.9-test" && echo mine >"$T/td2/Titania-9.9-test/x"
ck "install refuses to replace a directory it did not make" '! it install "$T/td2" 2>/dev/null && [ "$(cat "$T/td2/Titania-9.9-test/x")" = mine ]'
ck "uninstall refuses a directory it did not make" '! it uninstall "$T/td2" 2>/dev/null && [ -f "$T/td2/Titania-9.9-test/x" ]'
ck "relative tools dir refused" '! it install rel/dir 2>/dev/null && [ ! -e rel ]'
ck "uninstall: relative tools dir refused (review F7)" '! it uninstall rel/dir 2>/dev/null'
SP="$T/My Steam/compatibilitytools.d"
ck "tools dir with a space (review F7)" 'it install "$SP" >/dev/null && [ -x "$SP/Titania-9.9-test/proton" ] && it uninstall "$SP" >/dev/null && [ ! -e "$SP/Titania-9.9-test" ]'
# older installs (review F8): kept and named unless STEAM_TOOL_REPLACE=1; never a directory without the marker
O=$T/older; mkdir -p "$O" && command cp -a "$SMALL/Titania-9.9-test" "$O/Titania-9.8-old" && mkdir -p "$O/Titania-foreign" && echo x >"$O/Titania-foreign/f"
ck "install names an older Titania tool, keeps it" 'it install "$O" 2>"$T/e" >/dev/null && [ -d "$O/Titania-9.8-old" ] && grep -q "Titania-9.8-old" "$T/e" && ! grep -q foreign "$T/e"'
ck "STEAM_TOOL_REPLACE=1 removes the older one, not a foreign Titania-* directory" 'STEAM_TOOL_REPLACE=1 it install "$O" >/dev/null 2>&1 && [ ! -e "$O/Titania-9.8-old" ] && [ -f "$O/Titania-foreign/f" ] && [ -x "$O/Titania-9.9-test/proton" ]'
ck "uninstall removes only the tool" 'it uninstall "$TD" >/dev/null && [ ! -e "$TD/Titania-9.9-test" ] && [ "$(cat "$TD/Other-Tool/file")" = keep ]'
ck "uninstall of a missing tool fails" '! it uninstall "$TD" 2>/dev/null'

}

make_install() {
# make steam-tool-install from a tree where make steam-tool was not run (it said "not built" before);
# only with an up-to-date build/ (no compiling here), the tools dir in scratch. The stand-in deps/ go to build.sh alone: as DEPS of make
# they are another way to compile (STOOL-1: the whole runtime again, into build/). -o: a stamp that make writes each time is no change
KEEP="-o build/.deps-mode"
if [ "$B" = "$PWD/build" ] && make -q $KEEP runtime 2>/dev/null; then
    MV=9.9-make MT=$T/make-tools
    rm -rf "build/steam/Titania-$MV"
    mk() { STRIP=0 make $KEEP "$@" steam-tool-install VERSION=$MV STEAM_ENV="BUILD=build BUILD32=build32 DEPS=$DEPS_STANDIN" STEAM_TOOLS_DIR="$MT"; }
    _t=$(stat -c %Y build/titania build/.deps-mode)
    # asked first: a call that would compile is not made
    mk -n >"$T/make.n"; _c=$(grep -c -e " -c " -e " -o build" "$T/make.n"); : >"$T/make.log"; rc=1
    ck "make steam-tool-install compiles nothing with an up-to-date build/" 'grep -q "build.sh build" "$T/make.n" && [ "$_c" = 0 ]'
    [ "$_c" = 0 ] && { mk >"$T/make.log" 2>&1; rc=$?; }
    ck "...and leaves the runtime and its stamp alone" '[ "$(stat -c %Y build/titania build/.deps-mode)" = "$_t" ]'
    ck "make steam-tool-install passes DEPS on to build.sh" 'make -n $KEEP steam-tool-install DEPS=/some/deps | grep "build.sh build" | grep -q "DEPS=\"/some/deps\""'
    ck "make steam-tool-install builds the package first" '[ $rc -eq 0 ] && [ -x "$MT/Titania-$MV/proton" ] && [ -x "$MT/Titania-$MV/titania/x86_64/titania" ] &&
        [ -f "$MT/Titania-$MV/titania/dxvk/x64/d3d11.dll" ] || { cat "$T/make.log"; false; }'
    if [ -x build32/titania ]; then ck "make steam-tool-install: 32-bit runtime packaged" '[ -x "$MT/Titania-$MV/titania/i386/titania" ]'
    else ck "make steam-tool-install without build32: says make all32" 'grep -q "make all32" "$T/make.log"'; fi
    ck "make steam-tool-uninstall builds nothing" '! make -n steam-tool-uninstall 2>/dev/null | grep -q "build.sh build"'
    ck "make steam-tool-uninstall" 'make steam-tool-uninstall VERSION=$MV STEAM_TOOLS_DIR="$MT" >/dev/null 2>&1 && [ ! -e "$MT/Titania-$MV" ]'
    rm -rf "build/steam/Titania-$MV"
else
    echo "skip: make steam-tool-install (build/ not up to date or not the default build dir)"
fi

}

# ---- a real program through the packaged runtime (console only: no display needed) ----
real() { pack
if [ -f "$B/tests/hello.exe" ]; then
    out=$(env STEAM_COMPAT_DATA_PATH="$T/compatdata/789" SteamAppId=789 sh "$P/proton" waitforexitandrun "$B/tests/hello.exe" "a b" c 2>"$T/err"); rc=$?
    ck "hello.exe through the tool: exit code 7, arguments" '[ $rc -eq 7 ] && printf "%s\n" "$out" | grep -q "arg\[1\]=a b" && printf "%s\n" "$out" | grep -q "arg\[2\]=c" || { echo "rc=$rc"; cat "$T/err"; }'
    ck "hello.exe: prefix made under compatdata/pfx" '[ -d "$T/compatdata/789/pfx/drive_c/windows" ]'
    case $out in *"user=steamuser profile=C:\\users\\steamuser"*) okuser=1 ;; *) okuser=0; printf "%s\n" "$out" | grep user= ;; esac
    ck "hello.exe: Windows user steamuser, profile under drive_c/users/steamuser (review F1)" '[ $okuser = 1 ] && [ -d "$T/compatdata/789/pfx/drive_c/users/steamuser" ]'
    ck "getnativepath through the runtime: case resolved" '[ "$(env STEAM_COMPAT_DATA_PATH="$T/compatdata/789" sh "$P/proton" getnativepath "C:\\WINDOWS\\SYSTEM32\\..\\System32\\Nope")" = "$T/compatdata/789/pfx/drive_c/windows/system32/Nope" ]'
    alone "$T/compatdata/791/pfx"
    out=$(env STEAM_COMPAT_DATA_PATH="$T/compatdata/791" TITANIA_USERNAME=../evil sh "$P/proton" run "$B/tests/hello.exe" 2>"$T/err")
    ck "invalid TITANIA_USERNAME ignored with a warning, nothing outside users/" 'grep -q "TITANIA_USERNAME .* ignored" "$T/err" && ! printf "%s\n" "$out" | grep -q "user=../evil" && [ ! -e "$T/compatdata/791/pfx/drive_c/evil" ]'
    alone "$T/compatdata/792/pfx"
    out=$(env STEAM_COMPAT_DATA_PATH="$T/compatdata/792" TITANIA_USERNAME=abcdefghij0123456789x sh "$P/proton" run "$B/tests/hello.exe" 2>"$T/err")
    ck "TITANIA_USERNAME longer than 20 ignored" 'grep -q "ignored" "$T/err" && ! printf "%s\n" "$out" | grep -q "user=abcdefghij0123456789x"'
    alone "$T/compatdata/793/pfx"
    out=$(env STEAM_COMPAT_DATA_PATH="$T/compatdata/793" TITANIA_USERNAME=Ab.c_d-0123456789xyz sh "$P/proton" run "$B/tests/hello.exe" 2>"$T/err")
    ck "TITANIA_USERNAME of 20 characters taken" 'printf "%s\n" "$out" | grep -q "^user=Ab.c_d-0123456789xyz " && [ -d "$T/compatdata/793/pfx/drive_c/users/Ab.c_d-0123456789xyz" ]'
fi
if [ -f "$B32/tests/hello.exe" ] && [ -x "$P/titania/i386/titania" ]; then
    out=$(env STEAM_COMPAT_DATA_PATH="$T/compatdata/790" sh "$P/proton" waitforexitandrun "$B32/tests/hello.exe" x 2>"$T/err"); rc=$?
    ck "32-bit hello.exe through the tool's 64-bit entry" '[ $rc -eq 7 ] && printf "%s\n" "$out" | grep -q "arg\[1\]=x" || { echo "rc=$rc"; cat "$T/err"; }'
fi
}

cases "$@"
[ $fails -eq 0 ] && echo "STEAM TOOL OK"
exit $fails
