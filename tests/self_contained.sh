#!/bin/sh
# Titania built and run against its own deps/ (make deps; Makefile DEPS_*, src/proton.cpp tt_bundled_path): the runtime
# links its static OpenSSL and libxkbcommon (no libssl/libcrypto/libxkbcommon.so needed, none of their symbols exported,
# no text relocations) and loads its own ICU, libturbojpeg, vkd3d, FFmpeg and fonts before the host's; the Steam tool
# packages that deps/ and refuses one that lacks a component or a runtime that needs the host's libxkbcommon/OpenSSL
# (ALLOW_PARTIAL=1 aside), and the runtime starts with the host's libxkbcommon hidden. The deps/ checks need a complete
# deps/ for the build's architecture (skipped without one); the refusal checks run always, the sandbox run when the
# runtime links no host libxkbcommon.
# Run from the repository root: sh tests/sandbox.sh -w "$PWD/build" sh tests/self_contained.sh <build-dir>. Prints SELF CONTAINED OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}
case $B in /*) ;; *) B=$PWD/$B ;; esac
case ${B##*/} in build32*) A=i386 V=x86 ;; *) A=x86_64 V=x64 ;; esac
D=$PWD/deps
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }
export HOME=$T/home XDG_DATA_HOME=$T/data XDG_CACHE_HOME=$T/cache TITANIA_PREFIX=$T/prefix TITANIA_VCREDIST=0
unset TITANIA_FFMPEG TITANIA_FFMPEG_PATH TITANIA_VKD3D_PATH TITANIA_LOG LD_LIBRARY_PATH ALLOW_PARTIAL
mkdir -p "$HOME"

# ---- the Steam tool refuses a runtime linked before make deps (exit code 127 on a PC without the host's libraries) ----
# stand-in runtimes: one that needs libxkbcommon.so.0 and libssl.so.3 (fake host libraries), one that needs neither
mkdir -p "$T/fl" "$T/hostlinked" "$T/clean" "$T/sd"
printf 'int main(void) { return 0; }\n' >"$T/m.c"
for l in libxkbcommon.so.0 libssl.so.3; do gcc -shared -fPIC -Wl,-soname,$l -o "$T/fl/$l" -x c /dev/null; done
gcc -o "$T/hostlinked/titania" "$T/m.c" -Wl,--no-as-needed "$T/fl/libxkbcommon.so.0" "$T/fl/libssl.so.3"
gcc -o "$T/clean/titania" "$T/m.c"
: >"$T/hostlinked/ntdll.so"; : >"$T/clean/ntdll.so"
for d in "$T/hostlinked" "$T/clean"; do command cp "$T/clean/titania" "$d/wine64-preloader" && command cp "$T/clean/titania" "$d/wine-preloader"; done
# a deps/ with every component build.sh requires
for c in dxvk/x64 vkd3d-proton/x64 vkd3d/x64 vkd3d/x86 ffmpeg/x86_64/VERSION ffmpeg/i386/VERSION lib/x86_64 lib/i386 fonts lsteamclient/LICENSE; do
    mkdir -p "$T/sd/$c"
done
pk() { BUILD=$T/$1 BUILD32=$T/$2 DEPS=$T/sd VERSION=9.9-host STRIP=0 sh packaging/steam/build.sh build "$T/pk"; }
pk hostlinked none >"$T/pk.log" 2>&1
ck "steam tool refuses a runtime that needs the host's libxkbcommon/libssl" '[ $? -ne 0 ] && grep -q "needs the host.s libxkbcommon.so.0 libssl.so.3: rebuild it after make deps" "$T/pk.log" &&
    [ ! -e "$T/pk/Titania-9.9-host" ] || { cat "$T/pk.log"; false; }'
pk clean hostlinked >"$T/pk.log" 2>&1
ck "steam tool refuses a 32-bit runtime that needs them" '[ $? -ne 0 ] && grep -q "hostlinked/titania needs the host" "$T/pk.log" || { cat "$T/pk.log"; false; }'
pk clean none >"$T/pk.log" 2>&1
ck "steam tool packages a runtime that needs neither" '[ $? -eq 0 ] && [ -x "$T/pk/Titania-9.9-host/titania/x86_64/titania" ] || { cat "$T/pk.log"; false; }'
rm -rf "$T/pk"
ALLOW_PARTIAL=1 pk hostlinked hostlinked >"$T/pk.log" 2>&1
ck "ALLOW_PARTIAL=1 packages it anyway" '[ $? -eq 0 ] && [ -x "$T/pk/Titania-9.9-host/titania/i386/titania" ] || { cat "$T/pk.log"; false; }'

# ---- a clean sandbox: the runtime starts with the host's libxkbcommon hidden (no lib32-libxkbcommon: exit code 127) ----
if readelf -d "$B/titania" | grep -qE 'NEEDED.*\[libxkbcommon\.so'; then
    echo "skip: clean-sandbox run ($B/titania links the host's libxkbcommon: build it after make deps)"
elif ! command -v bwrap >/dev/null 2>&1 || ! bwrap --dev-bind / / true 2>/dev/null; then
    echo "skip: clean-sandbox run (no usable bwrap)"
else
    hide=
    for f in /usr/lib/libxkbcommon.so.0* /usr/lib32/libxkbcommon.so.0* /usr/lib64/libxkbcommon.so.0* /usr/lib/*-linux-gnu/libxkbcommon.so.0* \
             /lib/*-linux-gnu/libxkbcommon.so.0*; do
        [ -e "$f" ] && hide="$hide $(readlink -f "$f")"
    done
    set --
    for f in $(printf '%s\n' $hide | sort -u); do set -- "$@" --ro-bind /dev/null "$f"; done
    out=$(cd "$B/tests" && WAYLAND_DISPLAY=titania-none-$$ timeout 120 bwrap --dev-bind / / "$@" sh -c \
        'for f; do [ ! -s "$f" ] || { echo "not hidden: $f"; exit 9; }; done; exec "$0" hello.exe' "$B/titania" $(printf '%s\n' $hide | sort -u) 2>&1)
    ck "runs with the host's libxkbcommon hidden" 'printf "%s" "$out" | grep -q "kernel32=yes" || { printf "%s\n" "$out" | tail -5; false; }'
fi

if [ ! -f "$D/openssl/$A/lib/libcrypto.a" ]; then
    echo "skip: deps/ checks (no deps/ for $A: make deps)"
    [ $fails -eq 0 ] && echo "SELF CONTAINED OK"
    exit
fi

# ---- the binary: OpenSSL and libxkbcommon inside and private ----
dyn=$(readelf -dW "$B/titania")
ck "no libssl.so / libcrypto.so needed" '! printf "%s" "$dyn" | grep -E "NEEDED.*lib(ssl|crypto)\.so"'
ck "no text relocations" '! printf "%s" "$dyn" | grep TEXTREL'
ck "no OpenSSL symbol exported" '! nm -D --defined-only "$B/titania" | grep -E " (EVP|SSL|OPENSSL|OSSL|X509|CRYPTO|BIO|RSA)_"'
ver=$(sed -n 's/^OPENSSL_VERSION=//p' packaging/corelibs.sh)
ck "the bundled OpenSSL $ver is linked in" 'grep -qa "OpenSSL $ver " "$B/titania"'
# libxkbcommon inside and private too (hosts without lib32-libxkbcommon: every 32-bit process exited with 127)
ck "no libxkbcommon.so needed" '! printf "%s" "$dyn" | grep -E "NEEDED.*libxkbcommon\.so"'
ck "no xkb_ symbol exported" '! nm -D --defined-only "$B/titania" | grep " xkb_"'
# no host openssl.cnf is read (src/crypto.cpp: a broken one would fail every algorithm) and the legacy provider (RC4,
# MD4, DESX in bcrypt.exe) is built in: no ossl-modules directory needed
printf 'config_diagnostics = 1\nopenssl_conf = broken\n[broken]\nproviders = nosuch\n[nosuch]\nmodule = /nonexistent.so\nactivate = 1\n' >"$T/bad.cnf"
out=$(cd "$B/tests" && OPENSSL_CONF=$T/bad.cnf OPENSSL_MODULES=$T/none TITANIA_STRICT=1 timeout 120 "$B/titania" bcrypt.exe 2>&1)
ck "CNG with a broken host openssl.cnf and no ossl-modules" 'printf "%s" "$out" | grep -q "BCRYPT OK" || { printf "%s\n" "$out" | tail -5; false; }'

# ---- run time: the libraries come from deps/ (LD_DEBUG names every object the loader initialises) ----
# run <log> <program> <args...>: in $B/tests, the loader's file log to $T/<log>.*
run() { l=$1; shift; (cd "$B/tests" && LD_DEBUG=files LD_DEBUG_OUTPUT="$T/$l" timeout 120 "$B/titania" "$@" >"$T/$l.out" 2>&1); }
inits() { cat "$T/$1".[0-9]* 2>/dev/null | sed -n 's/.*calling init: //p'; }
own() { inits "$1" | grep -qF "/../deps/$2"; }
host() { inits "$1" | grep -v "/../deps/" | grep -q "/$2"; }
run icu icu.exe
ck "ICU from deps/lib/$A, not the host's" 'own icu "lib/$A/libicuuc.so." && own icu "lib/$A/libicui18n.so." && ! host icu libicuuc.so ||
    { inits icu | grep -i icu; false; }'
run wic wic.exe
ck "libturbojpeg from deps/lib/$A (WIC JPEG)" 'own wic "lib/$A/libturbojpeg.so.0" && ! host wic libturbojpeg.so || { inits wic | grep -i jpeg; false; }'
run xml msxml.exe
ck "libxml2 and libxslt from deps/lib/$A (MSXML, XSLT)" 'own xml "lib/$A/libxml2.so.16" && own xml "lib/$A/libxslt.so.1" && ! host xml libxml2.so && ! host xml libxslt.so ||
    { inits xml | grep -i xml; tail -5 "$T/xml.out"; false; }'
run d3dc d3dcompiler.exe
ck "vkd3d from deps/vkd3d/$V (D3DCompile)" 'own d3dc "vkd3d/$V/libvkd3d-utils.so.1" && own d3dc "vkd3d/$V/libvkd3d-shader.so.1" && ! host d3dc libvkd3d ||
    { inits d3dc | grep -i vkd3d; tail -5 "$T/d3dc.out"; false; }'
out=$("$B/titania" --ffmpeg 2>&1)
ck "FFmpeg from deps/ffmpeg/$A" 'printf "%s" "$out" | grep -q "(all) from .*/deps/ffmpeg/$A\$" || { echo "$out"; false; }'
run hello hello.exe
F=$T/prefix/drive_c/windows/Fonts/LiberationSans-Regular.ttf
ck "C:\\windows\\Fonts has Titania's Liberation fonts" '[ "$(readlink -f "$F")" = "$(readlink -f "$D/fonts/LiberationSans-Regular.ttf")" ] || { ls -l "$F"; false; }'

# ---- the Steam tool: the real deps/ is complete; without one component it is refused ----
if [ "$A" = x86_64 ]; then
    st() { BUILD=$B BUILD32=${B%/build}/build32 VERSION=9.9-sc STRIP=0 sh packaging/steam/build.sh build "$T/$1"; }
    DEPS=$D st out >"$T/st.log" 2>&1
    ck "steam tool from the real deps/ (strict)" '[ $? -eq 0 ] && [ -f "$T/out/Titania-9.9-sc/titania/fonts/LiberationSans-Regular.ttf" ] &&
        [ -f "$T/out/Titania-9.9-sc/titania/lib/$A/libxslt.so.1" ] && [ -f "$T/out/Titania-9.9-sc/titania/vkd3d/x86/libvkd3d-utils.so.1" ] &&
        [ -z "$(find "$T/out/Titania-9.9-sc/titania" -name ".*")" ] || { cat "$T/st.log"; false; }'
    rm -rf "$T/out"
    mkdir -p "$T/nofonts" && for c in "$D"/*; do [ "${c##*/}" = fonts ] || ln -s "$c" "$T/nofonts/"; done
    DEPS=$T/nofonts st part >"$T/part.log" 2>&1
    ck "steam tool without deps/fonts refused" '[ $? -ne 0 ] && grep -q "lacks fonts: run make deps" "$T/part.log" && [ ! -e "$T/part/Titania-9.9-sc" ] ||
        { cat "$T/part.log"; false; }'
fi
[ $fails -eq 0 ] && echo "SELF CONTAINED OK"
