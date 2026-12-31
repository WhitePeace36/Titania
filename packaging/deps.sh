#!/bin/sh
# Everything Titania ships besides itself (`make deps`, the first step of `make all`), installed by `make install` under
# <libdir>/titania and used before an installed Proton's or the host's copies (src/proton.cpp):
#   - DXVK 3.2.1 built from source at its release tag (includes the submission queue-thread fix and
#     D3D9 imported-pointer sync for layered WPF launchers);
#   - VKD3D-Proton 3.1, the release build (sha256-checked);
#   - Wine's vkd3d (packaging/vkd3d.sh, LGPL-2.1-or-later): the HLSL compiler behind d3dcompiler (src/d3dcompiler.cpp);
#   - a minimal FFmpeg for x86_64 and i386 (packaging/ffmpeg.sh, GPL-2.0-or-later with libx264) from the release
#     tarball (sha256-checked) and x264 from its stable branch at a pinned commit (the commit's tree
#     sha256-checked). Both runtimes are built against its headers (deps/ffmpeg/include) and load it first
#     (src/mfav.cpp); x86_64 gets the nasm SIMD code when nasm is installed (installing it rebuilds).
#     Security: the pins follow FFmpeg's 9.1.x point releases and x264's stable branch; bump them
#     (here, PKGBUILD, .SRCINFO) when one ships.
#   - OpenSSL and libxkbcommon (static, linked into the runtime), ICU, libxml2, libxslt, libjpeg-turbo and the
#     Liberation fonts (packaging/corelibs.sh): deps/{openssl,xkbcommon,lib,include,fonts}.
#   - dxvk-nvapi 0.9.3 (MIT) built from source at its release tag (NVAPI for DXVK/VKD3D-Proton: DLSS,
#     Reflex, used on NVIDIA GPUs only, src/proton.cpp): nvapi64.dll, nvofapi64.dll, nvapi.dll and its
#     Vulkan Reflex layer (a host library, opt-in with DXVK_NVAPI_VKREFLEX=1). The commit's tree is
#     sha256-checked (the checksum makepkg computes for the PKGBUILD's git source); its submodules are
#     pinned by it.
#   - d7vk 2.4 (Zlib, a DXVK spin-off: Direct3D 3/5/6/7 on Vulkan), the release build (sha256-checked) and its
#     LICENSE at the release commit: ddraw.dll for 32-bit programs (the release has no 64-bit build), wrapping
#     Titania's builtin DirectDraw (src/ddraw.cpp), which stays the fallback.
#   - lsteamclient (Proton's Steam client bridge, its LICENSE: the Steamworks SDK licence; Wine's winecrt0 in it: LGPL-2.1+) from
#     Proton's lsteamclient/ at a pinned Proton release tag, with the Wine headers and winecrt0 of the Wine commit
#     that Proton commit pins (its wine submodule): the PE half lsteamclient.dll (mingw, UCRT) and the Linux half
#     lsteamclient.so (static libstdc++/libgcc), for 64- and 32-bit programs. Used when no installed Proton has
#     one (src/proton.cpp); the Linux half loads the running Steam client's steamclient.so.
# Output: deps/dxvk/{x64,x32}, deps/vkd3d-proton/{x64,x86}, deps/vkd3d/{x64,x86}, deps/ffmpeg/{x86_64,i386,include},
# deps/dxvk-nvapi/{x64,x32,layer,LICENSE}, deps/d7vk/{x32,LICENSE},
# deps/lsteamclient/{{x86_64,i386}-{windows,unix},LICENSE}, deps/{openssl,xkbcommon,lib,include,fonts} and deps/VERSIONS
# (repository root). DEPS_ONLY="d7vk ..." makes only those (dxvk vkd3d ffmpeg nvapi d7vk lsteamclient vkd3d-shader
# corelibs; vkd3d is VKD3D-Proton), e.g. for a test. Downloads, git clones and the build scripts' bookkeeping are kept
# in deps/.work (never shipped): a rebuild needs no network.
# The same pins are in packaging/arch/PKGBUILD and .SRCINFO: change them together (lsteamclient's are here only: the
# PKGBUILD's prepare() runs this script for it).
# Needs git, curl, meson (>= 1.0), ninja, glslang, mingw-w64 (x86_64 and i686), gcc multilib (-m32),
# a host C++20 compiler, python3, zstd, and what packaging/{vkd3d,corelibs}.sh list.
# The tools of the components still to build are checked first (packaging/prereq.sh): one message with install
# commands lists all that are missing, before anything is downloaded or built.
set -eu
DXVK_VERSION=3.2.1
DXVK_COMMIT=83247ae03db742faee609d31619a86dcdbfe0a3e   # tag v3.2.1; its submodules are pinned by it
DXVK_URL=https://github.com/doitsujin/dxvk.git
VKD3D_VERSION=3.1
VKD3D_URL=https://github.com/HansKristian-Work/vkd3d-proton/releases/download/v$VKD3D_VERSION/vkd3d-proton-$VKD3D_VERSION.tar.zst
VKD3D_SHA256=b85ea8219b71093a3924913dd7aae6172333dc0c069983ed510816d67f02120b
FFMPEG_VERSION=9.1
FFMPEG_URL=https://ffmpeg.org/releases/ffmpeg-$FFMPEG_VERSION.tar.xz
FFMPEG_SHA256=1a4d394ae63d190a526cd052eb4415c156b5c5e2df37efab41a7de0b8fde2433
X264_COMMIT=b35605ace3ddf7c1a5d67a2eb553f034aef41d55   # stable, X264_BUILD 165
X264_SHA256=e92edc35efe3f8c3effb0c04854de0f8428cc09a218b2062ec3fe44f8ad2aa4e   # git archive --format tar of the commit
X264_URL=https://code.videolan.org/videolan/x264.git
DXVK_NVAPI_VERSION=0.9.3
DXVK_NVAPI_COMMIT=9c0f214cb66b543ed6604ef04c29fde98832dc77   # tag v0.9.3
DXVK_NVAPI_SHA256=126ea036f3bd6b215c469f7dfdb80f7fcf212d5da09eef654a5494e2f504770c   # git archive --format tar of the commit
DXVK_NVAPI_URL=https://github.com/jp7677/dxvk-nvapi.git
D7VK_VERSION=2.4
D7VK_URL=https://github.com/WinterSnowfall/d7vk/releases/download/v$D7VK_VERSION/d7vk-v$D7VK_VERSION.zip
D7VK_SHA256=41a1c803b651390e348b057be084defd01489f343f3ee534281e578b5e80363e
D7VK_COMMIT=321d63a7470582eb3b709c5f007c3ecd12e5d4ef   # tag v2.4
D7VK_LICENSE_URL=https://raw.githubusercontent.com/WinterSnowfall/d7vk/$D7VK_COMMIT/LICENSE
D7VK_LICENSE_SHA256=a5cb1a6ded7d2d7e92d550ba28edd21be2d1d4044662b399887351023e30ce64
LSTEAMCLIENT_VERSION=11.0-3
LSTEAMCLIENT_COMMIT=e78e12322b45bb31e95420a98d41e9aa13c2c07f   # Proton tag proton-11.0-3; the Wine commit is the one it pins
LSTEAMCLIENT_SHA256=c5a0faa70c885e7c526afd75ff607c6298afb85c563551312d1fd47268570cf6   # git archive --format tar of the commit's lsteamclient/
LSTEAMCLIENT_URL=https://github.com/ValveSoftware/Proton.git
LSTEAMCLIENT_WINE_URL=https://github.com/ValveSoftware/wine.git

top=$(cd "$(dirname "$0")/.." && pwd)
. "$top/packaging/build-conf.sh"
out=${1:-$top/deps}
mkdir -p "$out"
out=$(cd "$out" && pwd)   # package-release.sh runs from the DXVK tree
work=$out/.work
mkdir -p "$work"
dxvk_phash=$(sh "$top/packaging/apply-patches.sh" --hash "$top/patches/dxvk")
vkd3d_phash=$(sh "$top/packaging/apply-patches.sh" --hash "$top/patches/vkd3d-proton")
want() { [ -z "${DEPS_ONLY:-}" ] && return 0; case " $DEPS_ONLY " in *" $1 "*) return 0 ;; esac; return 1; }
# stale_<component>: deps/ lacks it or has another version / build.conf / patch series
dxvkstamp="$DXVK_COMMIT patches=$dxvk_phash $TT_BUILD_CONF_SIG"
stale_dxvk() { [ ! -f "$out/dxvk/x64/d3d11.dll" ] || [ "$(cat "$out/dxvk/.stamp" 2>/dev/null)" != "$dxvkstamp" ]; }
vkd3dstamp="$VKD3D_SHA256 patches=$vkd3d_phash $TT_BUILD_CONF_SIG"
stale_vkd3d() { [ ! -f "$out/vkd3d-proton/x64/d3d12.dll" ] || [ "$(cat "$out/vkd3d-proton/.stamp" 2>/dev/null)" != "$vkd3dstamp" ]; }
# FFmpeg: rebuilt when the tarball, the x264 commit, build.conf or the configuration (packaging/ffmpeg.sh, FFMPEG_X86ASM, nasm
# installed or not: x86_64's SIMD code) changes
ffstamp="$FFMPEG_SHA256 x264=$X264_COMMIT $(sha256sum <"$top/packaging/ffmpeg.sh" | cut -d' ' -f1) x86asm=${FFMPEG_X86ASM:-auto} nasm=$(command -v nasm >/dev/null && echo 1 || echo 0) $TT_BUILD_CONF_SIG"
stale_ffmpeg() { [ ! -f "$out/ffmpeg/i386/VERSION" ] || [ ! -f "$out/ffmpeg/x86_64/VERSION" ] || [ "$(cat "$out/ffmpeg/.stamp" 2>/dev/null)" != "$ffstamp" ]; }
nvapistamp="$DXVK_NVAPI_COMMIT $TT_BUILD_CONF_SIG"
stale_nvapi() { [ ! -f "$out/dxvk-nvapi/x64/nvapi64.dll" ] || [ "$(cat "$out/dxvk-nvapi/.stamp" 2>/dev/null)" != "$nvapistamp" ]; }
stale_d7vk() { [ ! -f "$out/d7vk/x32/ddraw.dll" ] || [ "$(cat "$out/d7vk/.sha256" 2>/dev/null)" != "$D7VK_SHA256" ]; }
# lsteamclient: its build recipe is inline below, a change to this script or build.conf rebuilds too
lsstamp="$LSTEAMCLIENT_COMMIT $(sha256sum <"$top/packaging/deps.sh" | cut -d' ' -f1) $TT_BUILD_CONF_SIG"
stale_lsteamclient() { [ ! -f "$out/lsteamclient/x86_64-windows/lsteamclient.dll" ] || [ "$(cat "$out/lsteamclient/.stamp" 2>/dev/null)" != "$lsstamp" ]; }

# every build tool the components still to build need (vkd3d.sh and corelibs.sh name theirs), checked before any
# download: one message for all that are missing
mingw='x86_64-w64-mingw32-gcc x86_64-w64-mingw32-g++ i686-w64-mingw32-gcc i686-w64-mingw32-g++'
need=
! want dxvk || ! stale_dxvk || need="$need git meson ninja glslangValidator $mingw"
! want vkd3d || ! stale_vkd3d || need="$need curl tar zstd"
! want ffmpeg || ! stale_ffmpeg || need="$need curl tar xz git make gcc m32 pkg-config"
! want nvapi || ! stale_nvapi || need="$need git meson ninja g++ readelf $mingw"
! want d7vk || ! stale_d7vk || need="$need curl python3"
! want lsteamclient || ! stale_lsteamclient || need="$need git g++ m32 static-libstdc++ nm $mingw x86_64-w64-mingw32-objdump i686-w64-mingw32-objdump"
: >"$work/prereq.need"
! want vkd3d-shader || PREREQ_COLLECT=$work/prereq.need sh "$top/packaging/vkd3d.sh" "$out" all
! want corelibs || PREREQ_COLLECT=$work/prereq.need sh "$top/packaging/corelibs.sh" "$out"
. "$top/packaging/prereq.sh"
prereq_check deps.sh $need $(cat "$work/prereq.need")

# ---- DXVK ----
if want dxvk && stale_dxvk; then
    src=$work/dxvk
    if [ ! -d "$src/.git" ]; then git clone --quiet "$DXVK_URL" "$src"; fi
    git -C "$src" fetch --quiet origin "$DXVK_COMMIT" 2>/dev/null || true
    git -C "$src" checkout --quiet --force "$DXVK_COMMIT"
    git -C "$src" clean --quiet -fdx
    git -C "$src" submodule --quiet update --init --recursive --force
    sh "$top/packaging/apply-patches.sh" "$top/patches/dxvk" "$src"
    rm -rf "$work/dxvk-out"
    mkdir -p "$work/dxvk-out/64" "$work/dxvk-out/32"
    (cd "$src" && env -u CPPFLAGS CFLAGS="$OPT_LEVEL -march=$MARCH_X64 -fno-lto" CXXFLAGS="$OPT_LEVEL -march=$MARCH_X64 -fno-lto" LDFLAGS=-fno-lto \
        ./package-release.sh "$DXVK_VERSION-titania" "$work/dxvk-out/64" --no-package --64-only)
    (cd "$src" && env -u CPPFLAGS CFLAGS="$OPT_LEVEL -march=$MARCH_I386 -fno-lto" CXXFLAGS="$OPT_LEVEL -march=$MARCH_I386 -fno-lto" LDFLAGS=-fno-lto \
        ./package-release.sh "$DXVK_VERSION-titania" "$work/dxvk-out/32" --no-package --32-only)
    rm -rf "$out/dxvk"
    mkdir -p "$out/dxvk"
    cp -r "$work/dxvk-out/64/dxvk-$DXVK_VERSION-titania/x64" "$out/dxvk/x64"
    cp -r "$work/dxvk-out/32/dxvk-$DXVK_VERSION-titania/x32" "$out/dxvk/x32"
    echo "$dxvkstamp" >"$out/dxvk/.stamp"
fi

# ---- VKD3D-Proton ----
if want vkd3d && stale_vkd3d; then
    [ "$vkd3d_phash" = none ] || { echo "deps.sh: patches/vkd3d-proton/series is non-empty; vkd3d-proton source build required" >&2; exit 1; }
    tarball=$work/vkd3d-proton-$VKD3D_VERSION.tar.zst
    [ -f "$tarball" ] || curl -sSfL -o "$tarball" "$VKD3D_URL"
    echo "$VKD3D_SHA256  $tarball" | sha256sum -c --quiet - || { rm -f "$tarball"; echo "deps.sh: VKD3D-Proton checksum mismatch" >&2; exit 1; }
    rm -rf "$work/vkd3d" "$out/vkd3d-proton"
    mkdir -p "$work/vkd3d" "$out/vkd3d-proton"
    tar -C "$work/vkd3d" -xf "$tarball"
    for a in x64 x86; do cp -r "$work/vkd3d/vkd3d-proton-$VKD3D_VERSION/$a" "$out/vkd3d-proton/$a"; done
    echo "$vkd3dstamp" >"$out/vkd3d-proton/.stamp"
fi

# ---- Wine's vkd3d (HLSL compiler; its own stamp per arch) ----
if want vkd3d-shader; then sh "$top/packaging/vkd3d.sh" "$out" all; fi

# ---- FFmpeg (with x264), x86_64 and i386 ----
if want ffmpeg && stale_ffmpeg; then
    tarball=$work/ffmpeg-$FFMPEG_VERSION.tar.xz
    if [ ! -f "$tarball" ]; then curl -sSfL -o "$tarball.part" "$FFMPEG_URL" && mv -f "$tarball.part" "$tarball"; fi
    echo "$FFMPEG_SHA256  $tarball" | sha256sum -c --quiet - || { rm -f "$tarball"; echo "deps.sh: FFmpeg checksum mismatch" >&2; exit 1; }
    xsrc=$work/x264
    if [ ! -d "$xsrc/.git" ]; then git clone --quiet "$X264_URL" "$xsrc"; fi
    # the network only when the clone lacks the pinned commit
    git -C "$xsrc" cat-file -e "$X264_COMMIT^{commit}" 2>/dev/null || git -C "$xsrc" fetch --quiet origin "$X264_COMMIT"
    sum=$(git -c core.abbrev=no -C "$xsrc" archive --format tar "$X264_COMMIT" | sha256sum | cut -d' ' -f1)
    [ "$sum" = "$X264_SHA256" ] || { echo "deps.sh: x264 checksum mismatch ($sum)" >&2; exit 1; }
    git -C "$xsrc" checkout --quiet --force "$X264_COMMIT"
    git -C "$xsrc" clean --quiet -fdx
    rm -rf "$work/ffmpeg" "$work/ffmpeg-out" "$work/ffmpeg-new"
    mkdir -p "$work/ffmpeg"
    tar -C "$work/ffmpeg" -xf "$tarball"
    sh "$top/packaging/ffmpeg.sh" "$work/ffmpeg/ffmpeg-$FFMPEG_VERSION" "$work/ffmpeg-out" "$xsrc" all
    # the working copy stays until the new one is complete
    mkdir -p "$work/ffmpeg-new"
    mv "$work/ffmpeg-out/x86_64" "$work/ffmpeg-out/i386" "$work/ffmpeg-out/include" "$work/ffmpeg-new/"
    echo "$ffstamp" >"$work/ffmpeg-new/.stamp"
    rm -rf "$out/ffmpeg"
    mv "$work/ffmpeg-new" "$out/ffmpeg"
    rm -rf "$work/ffmpeg" "$work/ffmpeg-out"
fi

# ---- dxvk-nvapi ----
if want nvapi && stale_nvapi; then
    src=$work/dxvk-nvapi
    if [ ! -d "$src/.git" ]; then git clone --quiet "$DXVK_NVAPI_URL" "$src"; fi
    # the network only when the clone lacks the pinned commit
    git -C "$src" cat-file -e "$DXVK_NVAPI_COMMIT^{commit}" 2>/dev/null || git -C "$src" fetch --quiet origin "$DXVK_NVAPI_COMMIT"
    sum=$(git -c core.abbrev=no -C "$src" archive --format tar "$DXVK_NVAPI_COMMIT" | sha256sum | cut -d' ' -f1)
    [ "$sum" = "$DXVK_NVAPI_SHA256" ] || { echo "deps.sh: dxvk-nvapi checksum mismatch ($sum)" >&2; exit 1; }
    git -C "$src" checkout --quiet --force "$DXVK_NVAPI_COMMIT"
    git -C "$src" clean --quiet -fdx
    git -C "$src" submodule --quiet update --init --recursive --force
    rm -rf "$work/dxvk-nvapi-out" "$work/dxvk-nvapi-new"
    mkdir -p "$work/dxvk-nvapi-out" "$work/dxvk-nvapi-new"
    # Honor build.conf OPT_LEVEL (arch-neutral across x64/i386 PE + host Reflex layer) and link
    # libstdc++/libgcc statically into the host Reflex layer (EOS EAC no-libstdc++.so invariant).
    (cd "$src" && env -u CPPFLAGS CFLAGS="$OPT_LEVEL -fno-lto" CXXFLAGS="$OPT_LEVEL -fno-lto" \
        LDFLAGS="-fno-lto -static-libstdc++ -static-libgcc -Wl,--exclude-libs,ALL" \
        ./package-release.sh "$DXVK_NVAPI_VERSION-titania" "$work/dxvk-nvapi-out")
    b=$work/dxvk-nvapi-out/dxvk-nvapi-$DXVK_NVAPI_VERSION-titania
    d=$(readelf -d "$b/layer/libdxvk_nvapi_vkreflex_layer.so")
    case $d in
        *TEXTREL*) echo "deps.sh: libdxvk_nvapi_vkreflex_layer.so has text relocations" >&2; exit 1 ;;
        *'libstdc++'*) echo "deps.sh: libdxvk_nvapi_vkreflex_layer.so needs libstdc++.so" >&2; exit 1 ;;
        *libgcc_s*) echo "deps.sh: libdxvk_nvapi_vkreflex_layer.so needs libgcc_s.so" >&2; exit 1 ;;
    esac
    for f in x64 x32 layer LICENSE; do cp -r "$b/$f" "$work/dxvk-nvapi-new/$f"; done
    echo "$nvapistamp" >"$work/dxvk-nvapi-new/.stamp"
    # the working copy stays until the new one is complete
    rm -rf "$out/dxvk-nvapi"
    mv "$work/dxvk-nvapi-new" "$out/dxvk-nvapi"
    rm -rf "$work/dxvk-nvapi-out"
fi

# ---- d7vk ----
if want d7vk && stale_d7vk; then
    zip=$work/d7vk-v$D7VK_VERSION.zip lic=$work/d7vk-LICENSE-$D7VK_COMMIT
    if [ ! -f "$zip" ]; then curl -sSfL -o "$zip.part" "$D7VK_URL" && mv -f "$zip.part" "$zip"; fi
    echo "$D7VK_SHA256  $zip" | sha256sum -c --quiet - || { rm -f "$zip"; echo "deps.sh: d7vk checksum mismatch" >&2; exit 1; }
    if [ ! -f "$lic" ]; then curl -sSfL -o "$lic.part" "$D7VK_LICENSE_URL" && mv -f "$lic.part" "$lic"; fi
    echo "$D7VK_LICENSE_SHA256  $lic" | sha256sum -c --quiet - || { rm -f "$lic"; echo "deps.sh: d7vk LICENSE checksum mismatch" >&2; exit 1; }
    rm -rf "$work/d7vk" "$work/d7vk-new"
    mkdir -p "$work/d7vk" "$work/d7vk-new"
    python3 -I -m zipfile -e "$zip" "$work/d7vk"
    cp -r "$work/d7vk/d7vk-v$D7VK_VERSION/x32" "$work/d7vk-new/x32"
    cp "$lic" "$work/d7vk-new/LICENSE"
    echo "$D7VK_SHA256" >"$work/d7vk-new/.sha256"
    # the working copy stays until the new one is complete
    rm -rf "$out/d7vk"
    mv "$work/d7vk-new" "$out/d7vk"
    rm -rf "$work/d7vk"
fi

# ---- lsteamclient ----
# sparse partial clone of <url> at <commit> with only <paths> checked out (the Proton and Wine trees are large)
sparse() {
    [ -d "$1/.git" ] || { git init --quiet "$1" && git -C "$1" remote add origin "$2"; }
    d=$1 c=$3; shift 3
    git -C "$d" sparse-checkout set --no-cone "$@"
    git -C "$d" cat-file -e "$c^{commit}" 2>/dev/null || git -C "$d" fetch --quiet --depth 1 --filter=blob:none origin "$c"
    git -C "$d" checkout --quiet --force "$c"
}
# compiles the sources named on stdin into <objdir>, $(nproc) at a time: lsc_cc <objdir> <compiler> <flags...>
lsc_cc() { O=$1; shift; O=$O xargs -P "$(nproc)" -I{} sh -c 'f=$0; "$@" -c -o "$O/${f##*/}.o" "$f"' {} "$@"; }
if want lsteamclient && stale_lsteamclient; then
    psrc=$work/proton wsrc=$work/wine-proton
    sparse "$psrc" "$LSTEAMCLIENT_URL" "$LSTEAMCLIENT_COMMIT" /lsteamclient/
    sum=$(git -c core.abbrev=no -C "$psrc" archive --format tar "$LSTEAMCLIENT_COMMIT" lsteamclient | sha256sum | cut -d' ' -f1)
    [ "$sum" = "$LSTEAMCLIENT_SHA256" ] || { echo "deps.sh: lsteamclient checksum mismatch ($sum)" >&2; exit 1; }
    wcommit=$(git -C "$psrc" ls-tree "$LSTEAMCLIENT_COMMIT" wine | awk '$2 == "commit" { print $3 }')
    [ -n "$wcommit" ] || { echo "deps.sh: Proton $LSTEAMCLIENT_COMMIT pins no wine submodule" >&2; exit 1; }
    sparse "$wsrc" "$LSTEAMCLIENT_WINE_URL" "$wcommit" /include/ /dlls/winecrt0/
    # paths relative to $work from here: the file lists and flags below are split at spaces
    cd "$work"
    ls=proton/lsteamclient wsrc=wine-proton
    # Wine's build: SOURCES of Makefile.in, the "#pragma makedep unix" ones are the Linux half
    srcs=$(sed -n '/^SOURCES/,/^$/p' "$ls/Makefile.in" | tr -d '\\' | tr ' \t' '\n\n' | grep -E '\.(c|cpp)$')
    pe= ux=
    for f in $srcs; do if grep -q '^#pragma makedep unix' "$ls/$f"; then ux="$ux $ls/$f"; else pe="$pe $ls/$f"; fi; done
    defs="-D__WINESRC__ -DSTEAM_API_EXPORTS -Dprivate=public -Dprotected=public -I$ls -I$wsrc/include"
    new=lsteamclient-new
    rm -rf lsteamclient-obj "$new"
    mkdir -p "$new"
    lsc_lto_c=$(tt_lto_flags g++ "$LTO" cflags)
    lsc_lto_ld=$(tt_lto_flags g++ "$LTO" ldflags)
    for t in "x86_64 x86_64-w64-mingw32 -m64 $MARCH_X64" "i386 i686-w64-mingw32 -m32 $MARCH_I386"; do
        set -- $t
        a=$1 mingw=$2 m=$3 march=$4 b=lsteamclient-obj/$1
        mkdir -p "$b/pe" "$b/unix" "$new/$a-windows" "$new/$a-unix"
        # PE half: the spec's exports (stubs raise EXCEPTION_WINE_STUB, as winebuild's) and winecrt0's unix-call,
        # debug-channel and stub helpers
        awk 'BEGIN { print "LIBRARY lsteamclient.dll"; print "EXPORTS" }
             /^[0-9@]/ { n = 3; p = ""; while ($n ~ /^-/) { if ($n == "-private") p = " PRIVATE"; n++ }
                         s = $n; sub(/\(.*/, "", s); print "    " s ($1 == "@" ? "" : " @" $1) p }' "$ls/lsteamclient.spec" >"$b/lsteamclient.def"
        awk 'BEGIN { print "void __cdecl __wine_spec_unimplemented_stub(const char *, const char *);" }
             /^[0-9@]/ && $2 == "stub" { n = 3; while ($n ~ /^-/) n++
                         print "void " $n "(void) { __wine_spec_unimplemented_stub(\"lsteamclient.dll\", \"" $n "\"); }" }' "$ls/lsteamclient.spec" >"$b/stubs.c"
        printf '%s\n' $pe $b/stubs.c $wsrc/dlls/winecrt0/unix_lib.c $wsrc/dlls/winecrt0/debug.c $wsrc/dlls/winecrt0/stub.c |
            lsc_cc "$b/pe" "$mingw-gcc" "$OPT_LEVEL" "-march=$march" -fno-lto -D__WINE_PE_BUILD -D_UCRT $defs -I"$wsrc/include/msvcrt"
        "$mingw-gcc" -shared -s -fno-lto -static-libgcc -mcrtdll=ucrt -o "$new/$a-windows/lsteamclient.dll" "$b/lsteamclient.def" "$b"/pe/*.o -lntdll -luser32 -lws2_32
        # Linux half: libstdc++ and libgcc linked in (no 32-bit libstdc++ on the host needed); Titania's ntdll.so has
        # the Wine unix symbols it uses (src/unixlib.dynlist)
        printf '%s\n' $ux | lsc_cc "$b/unix" g++ "$m" "$OPT_LEVEL" "-march=$march" ${lsc_lto_c:+$lsc_lto_c} -fPIC -DWINE_UNIX_LIB $defs
        g++ "$m" "$OPT_LEVEL" ${lsc_lto_ld:+$lsc_lto_ld} -shared -s -static-libstdc++ -static-libgcc -Wl,--exclude-libs,ALL -o "$new/$a-unix/lsteamclient.so" "$b"/unix/*.o
        # a wrong source split or .def links fine but cannot bridge: check the entry points each half must export
        pex=$("$mingw-objdump" -p "$new/$a-windows/lsteamclient.dll")
        for e in CreateInterface Steam_BGetCallback; do
            printf '%s\n' "$pex" | grep -qw "$e" || { echo "deps.sh: $a lsteamclient.dll does not export $e" >&2; exit 1; }
        done
        nm -D --defined-only "$new/$a-unix/lsteamclient.so" | grep -qw __wine_unix_call_funcs ||
            { echo "deps.sh: $a lsteamclient.so does not export __wine_unix_call_funcs" >&2; exit 1; }
    done
    cp "$ls/LICENSE" "$new/LICENSE"
    echo "$lsstamp" >"$new/.stamp"
    # the working copy stays until the new one is complete
    rm -rf "$out/lsteamclient"
    mv "$new" "$out/lsteamclient"
    rm -rf lsteamclient-obj
fi

# ---- OpenSSL, libxkbcommon, ICU, libxml2, libxslt, libjpeg-turbo, Liberation fonts (their own stamps) ----
if want corelibs; then sh "$top/packaging/corelibs.sh" "$out"; fi

# only what $out has (DEPS_ONLY builds a part; what an earlier run made stays)
{
    [ -d "$out/dxvk" ] && printf 'DXVK %s (%s)\n' "$DXVK_VERSION" "$DXVK_COMMIT"
    [ -d "$out/vkd3d-proton" ] && printf 'VKD3D-Proton %s (sha256 %s)\n' "$VKD3D_VERSION" "$VKD3D_SHA256"
    for a in x64 x86; do if [ -f "$out/vkd3d/$a/VERSION" ]; then head -n 1 "$out/vkd3d/$a/VERSION"; fi; done
    for a in x86_64 i386; do if [ -f "$out/ffmpeg/$a/VERSION" ]; then
        printf 'FFmpeg %s %s (sha256 %s) with x264 %s, GPL-2.0-or-later\n' "$FFMPEG_VERSION" "$a" "$FFMPEG_SHA256" "$X264_COMMIT"; fi; done
    [ -d "$out/dxvk-nvapi" ] && printf 'dxvk-nvapi %s (%s, MIT)\n' "$DXVK_NVAPI_VERSION" "$DXVK_NVAPI_COMMIT"
    [ -d "$out/d7vk" ] && printf 'd7vk %s (sha256 %s, Zlib)\n' "$D7VK_VERSION" "$D7VK_SHA256"
    [ -d "$out/lsteamclient" ] && printf 'lsteamclient from Proton %s (%s, Steamworks SDK licence, winecrt0 LGPL-2.1-or-later)\n' "$LSTEAMCLIENT_VERSION" "$LSTEAMCLIENT_COMMIT"
    cat "$work/corelibs/VERSIONS" 2>/dev/null || :
    :
} >"$out/VERSIONS"
printf '%s\n' "$TT_BUILD_CONF_SIG" >"$out/.build-conf"
echo "deps: $(cat "$out/VERSIONS" | tr '\n' ';') in $out"
