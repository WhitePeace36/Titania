#!/bin/sh
# Titania's own Direct3D translation layers (`make deps`), installed by `make install` under
# <libdir>/titania and used before an installed Proton's copies (src/proton.cpp):
#   - DXVK built from source at a pinned master commit (after 3.2: the first one that starts the
#     submission queue threads only after the queue is initialised; no release has that fix yet);
#   - VKD3D-Proton 3.1, the release build (sha256-checked).
# Output: deps/dxvk/{x64,x32}, deps/vkd3d-proton/{x64,x86} and deps/VERSIONS (repository root).
# The same pins are in packaging/arch/PKGBUILD: change both together.
# Needs git, curl, meson, ninja, glslang, mingw-w64 (x86_64 and i686), zstd.
set -eu
DXVK_VERSION=3.2-git736e80b
DXVK_COMMIT=736e80bedeb48a74c882fef0f96745eacd694b4e   # master, first commit with the upstream queue-thread fix; its submodules are pinned by it
DXVK_URL=https://github.com/doitsujin/dxvk.git
VKD3D_VERSION=3.1
VKD3D_URL=https://github.com/HansKristian-Work/vkd3d-proton/releases/download/v$VKD3D_VERSION/vkd3d-proton-$VKD3D_VERSION.tar.zst
VKD3D_SHA256=b85ea8219b71093a3924913dd7aae6172333dc0c069983ed510816d67f02120b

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

printf 'DXVK %s (%s)\nVKD3D-Proton %s (sha256 %s)\n' \
    "$DXVK_VERSION" "$DXVK_COMMIT" "$VKD3D_VERSION" "$VKD3D_SHA256" >"$out/VERSIONS"
echo "deps: $(cat "$out/VERSIONS" | tr '\n' ';') in $out"
