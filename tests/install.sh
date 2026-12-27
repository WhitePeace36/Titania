#!/bin/sh
# make install / make uninstall (packaging/install.sh) into a temporary DESTDIR, and
# `titania --clean-cache`. Run from the repository root: sh tests/sandbox.sh -w "$PWD/build" sh tests/install.sh [build-dir]. Prints INSTALL OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
D=$T/dest
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }
# ALLOW_PARTIAL=1: the stand-ins below are not all of make deps (a real deps/ is required by default, checked below)
inst() { DESTDIR=$D PREFIX=/usr BUILD=$B BUILD32=${B}32 DEPS=$T/deps ALLOW_PARTIAL=1 sh packaging/install.sh "$@"; }
export XDG_CACHE_HOME=$T/cache XDG_DATA_HOME=$T/data HOME=$T/home TITANIA_PREFIX=$T/prefix

# stand-ins for Titania's own DXVK / VKD3D-Proton (make deps) and for an installed Proton:
# empty DLLs under their names
F=$B/tests/fakedll.dll
for f in dxvk/x64/d3d11.dll dxvk/x64/dxgi.dll dxvk/x32/d3d11.dll vkd3d-proton/x64/d3d12.dll vkd3d-proton/x86/d3d12.dll; do
    G=$F; case $f in */x32/*|*/x86/*) [ -f "${B}32/tests/fakedll.dll" ] && G=${B}32/tests/fakedll.dll ;; esac
    mkdir -p "$(dirname "$T/deps/$f")" && cp "$G" "$T/deps/$f"
done
echo "DXVK test" >"$T/deps/VERSIONS"
# and for the 32-bit FFmpeg (packaging/ffmpeg.sh): its libraries, licence and VERSION; the headers are not installed
mkdir -p "$T/deps/ffmpeg/i386" "$T/deps/ffmpeg/include/libavcodec"
for f in libavcodec.so.63 COPYING.LGPLv2.1 VERSION; do echo "$f" >"$T/deps/ffmpeg/i386/$f"; done
echo h >"$T/deps/ffmpeg/include/libavcodec/avcodec.h"; echo stamp >"$T/deps/ffmpeg/.stamp"
mkdir -p "$T/proton/files/lib/wine/dxvk/x86_64-windows" "$T/override"
cp "$F" "$T/proton/files/lib/wine/dxvk/x86_64-windows/d3d11.dll"
cp "$F" "$T/proton/files/lib/wine/dxvk/x86_64-windows/d3d9.dll"
cp "$F" "$T/override/d3d11.dll"

# a file of somebody else in the same tree must survive uninstall
mkdir -p "$D/usr/bin" && echo other >"$D/usr/bin/other-tool"

DESTDIR=$D PREFIX=/usr BUILD=$B BUILD32=${B}32 DEPS=$T/deps sh packaging/install.sh install >"$T/out0" 2>&1
ck "without ALLOW_PARTIAL=1 a deps/ without all components is refused, nothing installed" '[ $? -ne 0 ] &&
    grep -q "lacks.* vkd3d/x64.* lsteamclient/LICENSE: run make deps" "$T/out0" && [ ! -e "$D/usr/lib/titania" ]'
inst install >"$T/out1" 2>&1; ck "install succeeds" '[ $? -eq 0 ]'
ck "ALLOW_PARTIAL=1 names what is missing" 'grep -q "lacks.* fonts.*(ALLOW_PARTIAL=1)" "$T/out1"'
M=$D/usr/lib/titania/install-manifest
ck "manifest written" '[ -f "$M" ]'
ck "binary symlink" '[ -L "$D/usr/bin/titania" ] && [ "$(readlink "$D/usr/bin/titania")" = /usr/lib/titania/x86_64/titania ]'
ck "runtime and ntdll.so (+ x86_64-unix/ntdll.so hard link) installed" '[ -x "$D/usr/lib/titania/x86_64/titania" ] && [ -f "$D/usr/lib/titania/x86_64/ntdll.so" ] && [ -f "$D/usr/lib/titania/x86_64/x86_64-unix/ntdll.so" ] && [ "$(stat -c %i "$D/usr/lib/titania/x86_64/ntdll.so")" = "$(stat -c %i "$D/usr/lib/titania/x86_64/x86_64-unix/ntdll.so")" ] && grep -qx /usr/lib/titania/x86_64/x86_64-unix/ "$M" && grep -qx /usr/lib/titania/x86_64/x86_64-unix/ntdll.so "$M"'
ck "wine64-preloader standalone static binary and wine64 hard link of x86_64/titania" '[ -x "$D/usr/lib/titania/x86_64/wine64-preloader" ] && [ "$(stat -c %i "$D/usr/lib/titania/x86_64/titania")" != "$(stat -c %i "$D/usr/lib/titania/x86_64/wine64-preloader")" ] && [ "$(stat -c %i "$D/usr/lib/titania/x86_64/titania")" = "$(stat -c %i "$D/usr/lib/titania/x86_64/wine64")" ] && grep -qx /usr/lib/titania/x86_64/wine64-preloader "$M" && grep -qx /usr/lib/titania/x86_64/wine64 "$M"'
[ -x "${B}32/titania" ] && ck "i386/i386-unix/ntdll.so hard link of i386/ntdll.so" '[ -f "$D/usr/lib/titania/i386/i386-unix/ntdll.so" ] && [ "$(stat -c %i "$D/usr/lib/titania/i386/ntdll.so")" = "$(stat -c %i "$D/usr/lib/titania/i386/i386-unix/ntdll.so")" ] && grep -qx /usr/lib/titania/i386/i386-unix/ "$M" && grep -qx /usr/lib/titania/i386/i386-unix/ntdll.so "$M"'
[ -x "${B}32/titania" ] && ck "i386/wine-preloader standalone static binary and i386/wine hard link of i386/titania" '[ -x "$D/usr/lib/titania/i386/wine-preloader" ] && [ "$(stat -c %i "$D/usr/lib/titania/i386/titania")" != "$(stat -c %i "$D/usr/lib/titania/i386/wine-preloader")" ] && [ "$(stat -c %i "$D/usr/lib/titania/i386/titania")" = "$(stat -c %i "$D/usr/lib/titania/i386/wine")" ] && grep -qx /usr/lib/titania/i386/wine-preloader "$M" && grep -qx /usr/lib/titania/i386/wine "$M"'
[ -x "${B}32/titania" ] && ck "i386/wine64-preloader and i386/wine64 hard links to x86_64" '[ "$(stat -c %i "$D/usr/lib/titania/x86_64/wine64-preloader")" = "$(stat -c %i "$D/usr/lib/titania/i386/wine64-preloader")" ] && [ "$(stat -c %i "$D/usr/lib/titania/x86_64/titania")" = "$(stat -c %i "$D/usr/lib/titania/i386/wine64")" ] && grep -qx /usr/lib/titania/i386/wine64-preloader "$M" && grep -qx /usr/lib/titania/i386/wine64 "$M"'
# every installed file and link is in the manifest, every manifest entry exists
(cd "$D" && find . \( -type f -o -type l \) | sed 's|^\.||' | grep -v '^/usr/bin/other-tool$' | LC_ALL=C sort) >"$T/files"
grep -v '/$' "$M" | LC_ALL=C sort >"$T/listed"
ck "manifest lists exactly the installed files" 'cmp -s "$T/files" "$T/listed" || { diff "$T/files" "$T/listed"; false; }'
ck "manifest entries are absolute, no DESTDIR" '! grep -v "^/usr/" "$M" | grep -q . && ! grep -q "$D" "$M"'
A=$D/usr/share/applications/titania.desktop
ck "MIME handler installed and listed" '[ -f "$A" ] && grep -qx /usr/share/applications/titania.desktop "$M"'
ck "MIME handler runs titania --open, hidden from menus" 'grep -qx "Exec=/usr/bin/titania --open %f" "$A" && grep -qx NoDisplay=true "$A"'
ck "MIME handler passes desktop-file-validate" '! command -v desktop-file-validate >/dev/null || desktop-file-validate "$A"'
ck "MIME handler takes .exe, .msi, .lnk, .bat" '[ "$(sed -n "s/^MimeType=//p" "$A" | tr ";" "\n" | grep -c -x -e application/x-ms-dos-executable -e application/x-msi -e application/x-ms-shortcut -e application/x-bat -e application/vnd.microsoft.portable-executable)" = 5 ]'
ck "the 32-bit runtime is installed when built" '[ ! -x "${B}32/titania" ] || grep -qx /usr/lib/titania/i386/titania "$M"'

# the installed runtime runs a program (32-bit too, through ../i386/titania)
out=$(cd "$B/tests" && "$D/usr/lib/titania/x86_64/titania" hello.exe 2>&1)
ck "installed runtime runs hello.exe" 'printf "%s" "$out" | grep -q kernel32=yes'
if [ -x "${B}32/titania" ] && [ -f "${B}32/tests/hello.exe" ]; then
    out=$(cd "${B}32/tests" && TITANIA32= "$D/usr/lib/titania/x86_64/titania" hello.exe 2>&1)
    ck "installed 64-bit runtime hands a PE32 program to lib/titania/i386" 'printf "%s" "$out" | grep -q kernel32=yes'
fi
if [ -f "$B/tests/anticheat.exe" ]; then
    out=$(cd "$B/tests" && TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere "$D/usr/lib/titania/x86_64/wine64-preloader" "$D/usr/lib/titania/x86_64/wine64" anticheat.exe eos-maps 1 ntdll-so 1 2>&1)
    ck "installed x86_64 wine64-preloader maps x86_64-unix/ntdll.so" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
    if [ -x "${B}32/titania" ]; then
        out=$(cd "$B/tests" && TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere "$D/usr/lib/titania/i386/wine64-preloader" "$D/usr/lib/titania/i386/wine64" anticheat.exe eos-maps 1 ntdll-so 1 2>&1)
        ck "installed i386/wine64-preloader maps x86_64/x86_64-unix/ntdll.so" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
    fi
fi

# Titania's own DXVK/VKD3D-Proton: after TITANIA_DLL_PATH, before Proton's (the last fallback), staged into system32/SysWOW64
ck "DXVK and VKD3D-Proton installed" '[ -f "$D/usr/lib/titania/dxvk/x64/d3d11.dll" ] && [ -f "$D/usr/lib/titania/vkd3d-proton/x86/d3d12.dll" ]'
PFX=$T/prefix
S64=$PFX/drive_c/windows/system32
S32=$PFX/drive_c/windows/SysWOW64
M64=$PFX/.titania-proton-dlls-64
M32=$PFX/.titania-proton-dlls-32
dp() { (cd "$B/tests" && env -u TITANIA_DLL_PATH -u TITANIA_BUNDLED TITANIA_PROTON=0 "$@" "$D/usr/lib/titania/x86_64/titania" dllpath.exe "$DLL" 2>&1); }
DLL=d3d11.dll; out=$(dp)
ck "d3d11.dll comes from lib/titania/dxvk/x64 (staged in system32)" 'printf "%s" "$out" | grep -qi "LOADED C:\\\\windows\\\\system32\\\\d3d11.dll" && [ -f "$S64/d3d11.dll" ] && [ ! -L "$S64/d3d11.dll" ] && grep -q "titania/dxvk/x64/d3d11.dll" "$M64" || { echo "$out"; false; }'
DLL=d3d12.dll; out=$(dp)
ck "d3d12.dll comes from lib/titania/vkd3d-proton/x64 (staged in system32)" 'printf "%s" "$out" | grep -qi "LOADED C:\\\\windows\\\\system32\\\\d3d12.dll" && [ -f "$S64/d3d12.dll" ] && [ ! -L "$S64/d3d12.dll" ] && grep -q "titania/vkd3d-proton/x64/d3d12.dll" "$M64" || { echo "$out"; false; }'
DLL=d3d11.dll; out=$(dp TITANIA_DLL_PATH="$T/override")
ck "TITANIA_DLL_PATH overrides Titania's DXVK" 'printf "%s" "$out" | grep -qi "LOADED .*override.d3d11.dll" || { echo "$out"; false; }'
DLL=d3d11.dll; out=$(dp TITANIA_PROTON="$T/proton")
ck "Titania's DXVK wins over Proton's" 'printf "%s" "$out" | grep -qi "LOADED C:\\\\windows\\\\system32\\\\d3d11.dll" && grep -q "titania/dxvk/x64/d3d11.dll" "$M64" || { echo "$out"; false; }'
DLL=d3d9.dll; out=$(dp TITANIA_PROTON="$T/proton")
ck "Proton's DXVK is the fallback for DLLs Titania lacks" 'printf "%s" "$out" | grep -qi "LOADED C:\\\\windows\\\\system32\\\\d3d9.dll" && [ -f "$S64/d3d9.dll" ] && [ ! -L "$S64/d3d9.dll" ] && grep -q "x86_64-windows/d3d9.dll" "$M64" || { echo "$out"; false; }'
DLL=d3d11.dll; out=$(dp TITANIA_BUNDLED=0)
ck "TITANIA_BUNDLED=0 skips Titania's DXVK" 'printf "%s" "$out" | grep -q "FAILED 126" && [ ! -e "$S64/d3d11.dll" ] || { echo "$out"; false; }'
DLL=d3d11.dll; out=$(dp TITANIA_BUNDLED=0 TITANIA_PROTON="$T/proton")
ck "TITANIA_BUNDLED=0 falls back to Proton's" 'printf "%s" "$out" | grep -qi "LOADED C:\\\\windows\\\\system32\\\\d3d11.dll" && grep -q "x86_64-windows/d3d11.dll" "$M64" || { echo "$out"; false; }'
DLL=d3d11.dll; out=$(dp PROTON_NO_D3D11=1)
ck "PROTON_NO_D3D11 also hides Titania's d3d11" 'printf "%s" "$out" | grep -q "FAILED 126" && [ ! -e "$S64/d3d11.dll" ] || { echo "$out"; false; }'
if [ -x "${B}32/titania" ] && [ -f "${B}32/tests/dllpath.exe" ]; then
    out=$(cd "${B}32/tests" && env -u TITANIA_DLL_PATH -u TITANIA_BUNDLED TITANIA_PROTON=0 "$D/usr/lib/titania/x86_64/titania" dllpath.exe d3d11.dll 2>&1)
    ck "32-bit: d3d11.dll comes from lib/titania/dxvk/x32 (staged in SysWOW64)" 'printf "%s" "$out" | grep -qi "LOADED C:\\\\windows\\\\SysWOW64\\\\d3d11.dll" && [ -f "$S32/d3d11.dll" ] && [ ! -L "$S32/d3d11.dll" ] && grep -q "titania/dxvk/x32/d3d11.dll" "$M32" || { echo "$out"; false; }'
fi

# Titania's 32-bit FFmpeg: the libraries with their LGPL text, nothing else of deps/ffmpeg
ck "32-bit FFmpeg installed with its licence" '[ -f "$D/usr/lib/titania/ffmpeg/i386/libavcodec.so.63" ] && [ -f "$D/usr/lib/titania/ffmpeg/i386/COPYING.LGPLv2.1" ] && grep -qx /usr/lib/titania/ffmpeg/i386/VERSION "$M"'
ck "FFmpeg headers and build stamp not installed" '[ ! -e "$D/usr/lib/titania/ffmpeg/include" ] && [ ! -e "$D/usr/lib/titania/ffmpeg/.stamp" ]'

# installing again replaces the earlier install (same manifest, no duplicates)
n1=$(wc -l <"$M")
inst install >/dev/null 2>&1; ck "reinstall succeeds" '[ $? -eq 0 ]'
ck "reinstall keeps the manifest size" '[ "$(wc -l <"$M")" -eq "$n1" ] && [ "$(sort "$M" | uniq -d | wc -l)" -eq 0 ]'

# --clean-cache removes the cache entries and leaves other files alone (bin/titania points at
# /usr/lib outside DESTDIR, so the runtime is called directly)
C=$XDG_CACHE_HOME/titania/images
mkdir -p "$C" && head -c 8192 /dev/zero >"$C/0123456789abcdef.img" && : >"$C/0123456789abcdef.new" && : >"$C/.tmp-abc123"
out=$("$D/usr/lib/titania/x86_64/titania" --clean-cache 2>&1); rc=$?
ck "--clean-cache succeeds" '[ $rc -eq 0 ] && printf "%s" "$out" | grep -q "removed 3 image cache entries"'
ck "--clean-cache removes the directory" '[ ! -e "$C" ] && [ ! -e "$XDG_CACHE_HOME/titania" ]'
out=$("$D/usr/lib/titania/x86_64/titania" --clean-cache 2>&1); rc=$?
ck "--clean-cache without a cache" '[ $rc -eq 0 ] && printf "%s" "$out" | grep -q "no image cache"'
mkdir -p "$C" && : >"$C/aaaaaaaaaaaaaaaa.img" && echo keep >"$C/notes.txt"
"$D/usr/lib/titania/x86_64/titania" --clean-cache >/dev/null 2>&1
ck "--clean-cache keeps files it did not write" '[ -f "$C/notes.txt" ] && [ ! -e "$C/aaaaaaaaaaaaaaaa.img" ]'
rm -f "$C/notes.txt"

# uninstall: exactly the manifest; the image cache stays, with a hint
: >"$C/1111111111111111.img"
inst uninstall >"$T/out2" 2>&1; ck "uninstall succeeds" '[ $? -eq 0 ]'
ck "uninstall keeps the image cache" '[ -f "$C/1111111111111111.img" ]'
ck "uninstall prints the cache hint" 'grep -q "kept the image cache" "$T/out2" && grep -q -- "--clean-cache" "$T/out2"'
ck "foreign file survives" '[ -f "$D/usr/bin/other-tool" ]'
left=$(cd "$D" && find . -mindepth 1 | grep -v -e '^\./usr$' -e '^\./usr/bin$' -e '^\./usr/bin/other-tool$' -e '^\./usr/lib$' -e '^\./usr/share$' -e '^\./usr/share/applications$')
ck "nothing of Titania is left" '[ -z "$left" ] || { echo "$left"; false; }'
inst uninstall >/dev/null 2>&1; ck "uninstall without a manifest fails" '[ $? -ne 0 ]'

# a manifest line that leaves the tree is refused before anything is removed
inst install >/dev/null 2>&1
echo "/usr/lib/../../etc/passwd" >>"$M"
inst uninstall >"$T/out3" 2>&1; ck "uninstall refuses .. in the manifest" '[ $? -ne 0 ] && grep -q refused "$T/out3"'
ck "a refused manifest removes nothing" '[ -x "$D/usr/lib/titania/x86_64/titania" ]'

# packaging/arch: the PKGBUILD pins the same DXVK / VKD3D-Proton as packaging/deps.sh, every
# source has a checksum except Titania's own git checkout, and it parses
P=packaging/arch/PKGBUILD
dxvk_commit=$(sed -n 's/^DXVK_COMMIT=\([0-9a-f]*\).*/\1/p' packaging/deps.sh)
vkd3d_sha=$(sed -n 's/^VKD3D_SHA256=//p' packaging/deps.sh)
vkd3d_ver=$(sed -n 's/^VKD3D_VERSION=//p' packaging/deps.sh)
dxvk_ver=$(sed -n 's/^DXVK_VERSION=//p' packaging/deps.sh)
ff_ver=$(sed -n 's/^FFMPEG_VERSION=//p' packaging/deps.sh)
ff_sha=$(sed -n 's/^FFMPEG_SHA256=//p' packaging/deps.sh)
ck "PKGBUILD parses" 'bash -n "$P"'
ck "PKGBUILD pins the FFmpeg of deps.sh and builds it with packaging/ffmpeg.sh" '[ -n "$ff_sha" ] && grep -q "^_ffmpeg_version=$ff_ver$" "$P" && grep -q "$ff_sha" "$P" && grep -q "packaging/ffmpeg.sh" "$P"'
ck ".SRCINFO pins the FFmpeg of deps.sh" 'grep -q "ffmpeg-$ff_ver.tar.xz$" packaging/arch/.SRCINFO && grep -q "$ff_sha" packaging/arch/.SRCINFO'
ck "PKGBUILD pins the DXVK commit of deps.sh" '[ -n "$dxvk_commit" ] && grep -q "dxvk.git#commit=$dxvk_commit'"'"'" "$P" && grep -q "^_dxvk_version=$dxvk_ver$" "$P"'
ck "PKGBUILD pins the VKD3D-Proton of deps.sh" 'grep -q "^_vkd3d_version=$vkd3d_ver$" "$P" && grep -q "$vkd3d_sha" "$P"'
ck "PKGBUILD builds vkd3d and the core libraries with deps.sh, the runtimes against them" 'grep -q "DEPS_ONLY='"'"'lsteamclient vkd3d-shader corelibs'"'"'" "$P" &&
    grep -q "make runtime DEPS=" "$P" && grep -q "make all32 DEPS=" "$P"'
sums=$(bash -c '. "$1"; [ ${#source[@]} -eq ${#sha256sums[@]} ] && printf "%s\n" "${sha256sums[@]}" | grep -c "^SKIP$"' sh "./$P")
ck "PKGBUILD checksums every source but Titania" '[ "$sums" = 1 ] && grep -q "^sha256sums=('"'"'SKIP'"'"'" "$P"'
ck "PKGBUILD leaves the install manifest to make uninstall" 'grep -q "rm .*install-manifest" "$P"'
nv_commit=$(sed -n 's/^DXVK_NVAPI_COMMIT=\([0-9a-f]*\).*/\1/p' packaging/deps.sh)
nv_sha=$(sed -n 's/^DXVK_NVAPI_SHA256=\([0-9a-f]*\).*/\1/p' packaging/deps.sh)
nv_ver=$(sed -n 's/^DXVK_NVAPI_VERSION=//p' packaging/deps.sh)
ck "PKGBUILD pins the dxvk-nvapi of deps.sh (commit, tree checksum, version)" '[ -n "$nv_commit" ] && [ -n "$nv_sha" ] && grep -q "dxvk-nvapi.git#commit=$nv_commit'"'"'" "$P" &&
    grep -q "'"'"'$nv_sha'"'"'" "$P" && grep -q "^_dxvk_nvapi_version=$nv_ver$" "$P" && grep -q "dxvk-nvapi-LICENSE" "$P"'
ck ".SRCINFO pins the same dxvk-nvapi" 'grep -q "dxvk-nvapi.git#commit=$nv_commit$" packaging/arch/.SRCINFO && grep -q "= $nv_sha$" packaging/arch/.SRCINFO'
ck ".SRCINFO matches the PKGBUILD version pins" 'grep -q "dxvk.git#commit=$dxvk_commit$" packaging/arch/.SRCINFO && grep -q "$vkd3d_sha" packaging/arch/.SRCINFO'

[ $fails -eq 0 ] && echo "INSTALL OK"
