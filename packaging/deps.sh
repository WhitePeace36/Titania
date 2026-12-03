#!/bin/sh
# Titania's own Direct3D translation layers (`make deps`), installed by `make install` under
# <libdir>/titania and used before an installed Proton's copies (src/proton.cpp):
#   - DXVK built from source at a pinned master commit (after 3.2: the first one that starts the
#     submission queue threads only after the queue is initialised; no release has that fix yet);
#   - VKD3D-Proton 3.1, the release build (sha256-checked);
#   - a minimal 32-bit FFmpeg (packaging/ffmpeg.sh, LGPL-2.1-or-later) from the release tarball
#     (sha256-checked), for 32-bit programs when the system has no usable multilib FFmpeg (the
#     system's is preferred: it gets the distribution's security updates). The 32-bit runtime is
#     built against its headers (deps/ffmpeg/include), else the host's: keep the same major (9.x).
#     Security: the pin follows FFmpeg's 9.1.x point releases; bump it (here, PKGBUILD, .SRCINFO)
#     when one ships.
#   - dxvk-nvapi 0.9.3 (MIT) built from source at its release tag (NVAPI for DXVK/VKD3D-Proton: DLSS,
#     Reflex, used on NVIDIA GPUs only, src/proton.cpp): nvapi64.dll, nvofapi64.dll, nvapi.dll and its
#     Vulkan Reflex layer (a host library, opt-in with DXVK_NVAPI_VKREFLEX=1). The commit's tree is
#     sha256-checked (the checksum makepkg computes for the PKGBUILD's git source); its submodules are
#     pinned by it.
# Output: deps/dxvk/{x64,x32}, deps/vkd3d-proton/{x64,x86}, deps/ffmpeg/{i386,include},
# deps/dxvk-nvapi/{x64,x32,layer,LICENSE} and deps/VERSIONS (repository root). Downloads and git clones
# are kept in deps/.work: a rebuild needs no network.
# The same pins are in packaging/arch/PKGBUILD and .SRCINFO: change them together.
# Needs git, curl, meson (>= 1.0), ninja, glslang, mingw-w64 (x86_64 and i686), gcc multilib (-m32),
# a host C++20 compiler, python3, zstd.
set -eu
DXVK_VERSION=3.2-git736e80b
DXVK_COMMIT=736e80bedeb48a74c882fef0f96745eacd694b4e   # master, first commit with the upstream queue-thread fix; its submodules are pinned by it
DXVK_URL=https://github.com/doitsujin/dxvk.git
VKD3D_VERSION=3.1
VKD3D_URL=https://github.com/HansKristian-Work/vkd3d-proton/releases/download/v$VKD3D_VERSION/vkd3d-proton-$VKD3D_VERSION.tar.zst
VKD3D_SHA256=b85ea8219b71093a3924913dd7aae6172333dc0c069983ed510816d67f02120b
FFMPEG_VERSION=9.1
FFMPEG_URL=https://ffmpeg.org/releases/ffmpeg-$FFMPEG_VERSION.tar.xz
FFMPEG_SHA256=1a4d394ae63d190a526cd052eb4415c156b5c5e2df37efab41a7de0b8fde2433
DXVK_NVAPI_VERSION=0.9.3
DXVK_NVAPI_COMMIT=9c0f214cb66b543ed6604ef04c29fde98832dc77   # tag v0.9.3
DXVK_NVAPI_SHA256=126ea036f3bd6b215c469f7dfdb80f7fcf212d5da09eef654a5494e2f504770c   # git archive --format tar of the commit
DXVK_NVAPI_URL=https://github.com/jp7677/dxvk-nvapi.git

top=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-$top/deps}
mkdir -p "$out"
out=$(cd "$out" && pwd)   # package-release.sh runs from the DXVK tree
work=$out/.work
mkdir -p "$work"

# ---- DXVK ----
if [ ! -f "$out/dxvk/x64/d3d11.dll" ] || [ "$(cat "$out/dxvk/.commit" 2>/dev/null)" != "$DXVK_COMMIT" ]; then
    src=$work/dxvk
    if [ ! -d "$src/.git" ]; then git clone --quiet "$DXVK_URL" "$src"; fi
    git -C "$src" fetch --quiet origin "$DXVK_COMMIT" 2>/dev/null || true
    git -C "$src" checkout --quiet --force "$DXVK_COMMIT"
    git -C "$src" clean --quiet -fdx
    git -C "$src" submodule --quiet update --init --recursive --force
    rm -rf "$work/dxvk-out"
    mkdir -p "$work/dxvk-out"
    (cd "$src" && ./package-release.sh "$DXVK_VERSION-titania" "$work/dxvk-out" --no-package)
    rm -rf "$out/dxvk"
    mkdir -p "$out/dxvk"
    for a in x64 x32; do cp -r "$work/dxvk-out/dxvk-$DXVK_VERSION-titania/$a" "$out/dxvk/$a"; done
    echo "$DXVK_COMMIT" >"$out/dxvk/.commit"
fi

# ---- VKD3D-Proton ----
if [ ! -f "$out/vkd3d-proton/x64/d3d12.dll" ] || [ "$(cat "$out/vkd3d-proton/.sha256" 2>/dev/null)" != "$VKD3D_SHA256" ]; then
    tarball=$work/vkd3d-proton-$VKD3D_VERSION.tar.zst
    [ -f "$tarball" ] || curl -sSfL -o "$tarball" "$VKD3D_URL"
    echo "$VKD3D_SHA256  $tarball" | sha256sum -c --quiet - || { rm -f "$tarball"; echo "deps.sh: VKD3D-Proton checksum mismatch" >&2; exit 1; }
    rm -rf "$work/vkd3d" "$out/vkd3d-proton"
    mkdir -p "$work/vkd3d" "$out/vkd3d-proton"
    tar -C "$work/vkd3d" -xf "$tarball"
    for a in x64 x86; do cp -r "$work/vkd3d/vkd3d-proton-$VKD3D_VERSION/$a" "$out/vkd3d-proton/$a"; done
    echo "$VKD3D_SHA256" >"$out/vkd3d-proton/.sha256"
fi

# ---- 32-bit FFmpeg ----
# rebuilt when the tarball or the configuration (packaging/ffmpeg.sh, FFMPEG_X86ASM) changes
ffstamp="$FFMPEG_SHA256 $(sha256sum <"$top/packaging/ffmpeg.sh" | cut -d' ' -f1) x86asm=${FFMPEG_X86ASM:-0}"
if [ ! -f "$out/ffmpeg/i386/VERSION" ] || [ "$(cat "$out/ffmpeg/.stamp" 2>/dev/null)" != "$ffstamp" ]; then
    tarball=$work/ffmpeg-$FFMPEG_VERSION.tar.xz
    if [ ! -f "$tarball" ]; then curl -sSfL -o "$tarball.part" "$FFMPEG_URL" && mv -f "$tarball.part" "$tarball"; fi
    echo "$FFMPEG_SHA256  $tarball" | sha256sum -c --quiet - || { rm -f "$tarball"; echo "deps.sh: FFmpeg checksum mismatch" >&2; exit 1; }
    rm -rf "$work/ffmpeg" "$work/ffmpeg-out" "$work/ffmpeg-new"
    mkdir -p "$work/ffmpeg"
    tar -C "$work/ffmpeg" -xf "$tarball"
    sh "$top/packaging/ffmpeg.sh" "$work/ffmpeg/ffmpeg-$FFMPEG_VERSION" "$work/ffmpeg-out"
    # the working copy stays until the new one is complete
    mkdir -p "$work/ffmpeg-new"
    mv "$work/ffmpeg-out/i386" "$work/ffmpeg-out/include" "$work/ffmpeg-new/"
    echo "$ffstamp" >"$work/ffmpeg-new/.stamp"
    rm -rf "$out/ffmpeg"
    mv "$work/ffmpeg-new" "$out/ffmpeg"
    rm -rf "$work/ffmpeg" "$work/ffmpeg-out"
fi

# ---- dxvk-nvapi ----
if [ ! -f "$out/dxvk-nvapi/x64/nvapi64.dll" ] || [ "$(cat "$out/dxvk-nvapi/.commit" 2>/dev/null)" != "$DXVK_NVAPI_COMMIT" ]; then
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
    # the Reflex layer is a host library: the build's own flags, not the caller's (-march=native would ship)
    (cd "$src" && env -u CFLAGS -u CXXFLAGS -u LDFLAGS -u CPPFLAGS ./package-release.sh "$DXVK_NVAPI_VERSION-titania" "$work/dxvk-nvapi-out")
    b=$work/dxvk-nvapi-out/dxvk-nvapi-$DXVK_NVAPI_VERSION-titania
    for f in x64 x32 layer LICENSE; do cp -r "$b/$f" "$work/dxvk-nvapi-new/$f"; done
    echo "$DXVK_NVAPI_COMMIT" >"$work/dxvk-nvapi-new/.commit"
    # the working copy stays until the new one is complete
    rm -rf "$out/dxvk-nvapi"
    mv "$work/dxvk-nvapi-new" "$out/dxvk-nvapi"
    rm -rf "$work/dxvk-nvapi-out"
fi

printf 'DXVK %s (%s)\nVKD3D-Proton %s (sha256 %s)\nFFmpeg %s i386 (sha256 %s, LGPL-2.1-or-later)\ndxvk-nvapi %s (%s, MIT)\n' \
    "$DXVK_VERSION" "$DXVK_COMMIT" "$VKD3D_VERSION" "$VKD3D_SHA256" "$FFMPEG_VERSION" "$FFMPEG_SHA256" \
    "$DXVK_NVAPI_VERSION" "$DXVK_NVAPI_COMMIT" >"$out/VERSIONS"
echo "deps: $(cat "$out/VERSIONS" | tr '\n' ';') in $out"
