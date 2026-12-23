#!/bin/sh
# NVIDIA integration (src/proton.cpp): Titania's own dxvk-nvapi from an install (make install into a
# DESTDIR) before an installed Proton's, nvapi hidden unless the GPU is NVIDIA (a fake /sys/class/drm)
# or PROTON_FORCE_NVAPI, the environment DXVK and dxvk-nvapi read, the driver's nvngx files linked into
# system32 (a fake driver directory) and the NGXCore registry value. With NVAPI_DEPS=<a make deps
# output> also the real dxvk-nvapi: NvAPI_Initialize on this machine's GPU.
# Run from the repository root: sh tests/sandbox.sh -w "$PWD/build" sh tests/nvapi.sh [build-dir]. Prints NVAPI OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}
case $B in /*) ;; *) B=$PWD/$B ;; esac
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }
export HOME=$T/home XDG_DATA_HOME=$T/data XDG_CACHE_HOME=$T/cache TITANIA_VCREDIST=0 TITANIA_PREFIX=$T/prefix
unset TITANIA_DLL_PATH TITANIA_BUNDLED PROTON_FORCE_NVAPI PROTON_DISABLE_NVAPI PROTON_HIDE_NVIDIA_GPU PROTON_HIDE_AMD_GPU \
    DXVK_ENABLE_NVAPI DXVK_NVAPI_ALLOW_OTHER_DRIVERS DXVK_NVAPI_DRIVER_VERSION DXVK_CONFIG NVIDIA_WINE_DLL_DIR TITANIA_NVNGX_DIR \
    WINE_HIDE_AMD_GPU VK_ADD_IMPLICIT_LAYER_PATH DXVK_NVAPI_VKREFLEX DISABLE_DXVK_NVAPI_VKREFLEX
mkdir -p "$HOME"
D=$T/dest
F=$B/tests/fakedll.dll
B32=${B%/build}/build32

# stand-ins for make deps (fake DLLs under their names) and for an installed Proton with dxvk-nvapi
for f in dxvk/x64/d3d11.dll dxvk/x32/d3d11.dll vkd3d-proton/x64/d3d12.dll vkd3d-proton/x86/d3d12.dll \
         dxvk-nvapi/x64/nvapi64.dll dxvk-nvapi/x64/nvofapi64.dll dxvk-nvapi/x32/nvapi.dll; do
    G=$F; case $f in */x32/*|*/x86/*) [ -f "$B32/tests/fakedll.dll" ] && G=$B32/tests/fakedll.dll ;; esac
    mkdir -p "$(dirname "$T/deps/$f")" && cp "$G" "$T/deps/$f"
done
mkdir -p "$T/deps/dxvk-nvapi/layer" && echo MIT >"$T/deps/dxvk-nvapi/LICENSE" && echo '{}' >"$T/deps/dxvk-nvapi/layer/VkLayer_DXVK_NVAPI_reflex.json"
mkdir -p "$T/proton/files/lib/wine/dxvk/x86_64-windows" "$T/proton/files/lib/wine/nvapi/x86_64-windows"
cp "$F" "$T/proton/files/lib/wine/nvapi/x86_64-windows/nvapi64.dll"
inst() { DESTDIR=$D PREFIX=/usr BUILD=$B BUILD32=$B32 DEPS=$T/deps ALLOW_PARTIAL=1 sh packaging/install.sh "$@"; }
inst install >"$T/inst.log" 2>&1; ck "install with dxvk-nvapi" '[ $? -eq 0 ] || { cat "$T/inst.log"; false; }'
L=$D/usr/lib/titania
ck "dxvk-nvapi installed with its licence and layer" '[ -f "$L/dxvk-nvapi/x64/nvapi64.dll" ] && [ -f "$L/dxvk-nvapi/x32/nvapi.dll" ] &&
    [ -f "$L/dxvk-nvapi/LICENSE" ] && [ -f "$L/dxvk-nvapi/layer/VkLayer_DXVK_NVAPI_reflex.json" ] && grep -qx /usr/lib/titania/dxvk-nvapi/x64/nvofapi64.dll "$L/install-manifest"'

# fake GPUs: AMD and NVIDIA (PCI vendor ids)
mkdir -p "$T/amd/card0/device" "$T/nv/card0/device" "$T/nv/card1/device"
echo 0x1002 >"$T/amd/card0/device/vendor"
echo 0x8086 >"$T/nv/card0/device/vendor"; echo 0x10de >"$T/nv/card1/device/vendor"   # a laptop: Intel + NVIDIA
AMD=$T/amd NV=$T/nv
rt() { (cd "$B/tests" && env TITANIA_PROTON=0 "$@") | tr -d "\r"; }
dp() { gpu=$1 dll=$2; shift 2; rt TITANIA_DRM_ROOT=$gpu "$@" "$L/x86_64/titania" dllpath.exe "$dll" 2>&1; }
out=$(dp "$AMD" nvapi64.dll)
ck "AMD: nvapi64.dll is not there" 'printf "%s" "$out" | grep -q "FAILED 126" || { echo "$out"; false; }'
out=$(dp "$AMD" nvapi64.dll TITANIA_PROTON="$T/proton")
ck "AMD: Proton's nvapi64.dll is hidden too" 'printf "%s" "$out" | grep -q "FAILED 126" || { echo "$out"; false; }'
S=$T/prefix/drive_c/windows/system32
S32=$T/prefix/drive_c/windows/SysWOW64
M64=$T/prefix/.titania-proton-dlls-64
M32=$T/prefix/.titania-proton-dlls-32
MN=$T/prefix/.titania-nvngx
out=$(dp "$NV" nvapi64.dll TITANIA_PROTON="$T/proton")
ck "NVIDIA: Titania's dxvk-nvapi wins over Proton's" 'printf "%s" "$out" | grep -qi "LOADED C:\\\\windows\\\\system32\\\\nvapi64.dll" && [ -f "$S/nvapi64.dll" ] && [ ! -L "$S/nvapi64.dll" ] && grep -q "titania/dxvk-nvapi/x64/nvapi64.dll" "$M64" || { echo "$out"; false; }'
out=$(dp "$NV" nvofapi64.dll)
ck "NVIDIA: nvofapi64.dll from Titania's dxvk-nvapi" 'printf "%s" "$out" | grep -qi "LOADED C:\\\\windows\\\\system32\\\\nvofapi64.dll" && [ -f "$S/nvofapi64.dll" ] && [ ! -L "$S/nvofapi64.dll" ] && grep -q "titania/dxvk-nvapi/x64/nvofapi64.dll" "$M64" || { echo "$out"; false; }'
out=$(dp "$NV" nvapi64.dll TITANIA_BUNDLED=0 TITANIA_PROTON="$T/proton")
ck "NVIDIA, TITANIA_BUNDLED=0: Proton's nvapi64.dll is the fallback" 'printf "%s" "$out" | grep -qi "LOADED C:\\\\windows\\\\system32\\\\nvapi64.dll" && [ -f "$S/nvapi64.dll" ] && [ ! -L "$S/nvapi64.dll" ] && grep -q "nvapi/x86_64-windows/nvapi64.dll" "$M64" || { echo "$out"; false; }'
out=$(dp "$NV" nvapi64.dll PROTON_DISABLE_NVAPI=1)
ck "NVIDIA, PROTON_DISABLE_NVAPI=1: hidden" 'printf "%s" "$out" | grep -q "FAILED 126" || { echo "$out"; false; }'
out=$(dp "$AMD" nvapi64.dll PROTON_FORCE_NVAPI=1)
ck "AMD, PROTON_FORCE_NVAPI=1: Titania's dxvk-nvapi" 'printf "%s" "$out" | grep -qi "LOADED C:\\\\windows\\\\system32\\\\nvapi64.dll" && grep -q "titania/dxvk-nvapi/x64/nvapi64.dll" "$M64" || { echo "$out"; false; }'
out=$(dp "$NV" nvapi64.dll PROTON_DISABLE_NVAPI=1 PROTON_FORCE_NVAPI=1)
ck "PROTON_FORCE_NVAPI wins over PROTON_DISABLE_NVAPI (as Proton)" 'printf "%s" "$out" | grep -qi "LOADED C:\\\\windows\\\\system32\\\\nvapi64.dll" && grep -q "titania/dxvk-nvapi/x64/nvapi64.dll" "$M64" || { echo "$out"; false; }'
# a stray copy in the prefix (another tool put it there) stays hidden on AMD, as Proton removes it
mkdir -p "$T/prefix/drive_c/windows/system32" && cp "$F" "$T/prefix/drive_c/windows/system32/nvapi64.dll"
out=$(dp "$AMD" nvapi64.dll)
ck "AMD: a copy in system32 is hidden" 'printf "%s" "$out" | grep -q "FAILED 126" || { echo "$out"; false; }'
rm -f "$T/prefix/drive_c/windows/system32/nvapi64.dll"
if [ -x "$B32/titania" ] && [ -f "$B32/tests/dllpath.exe" ]; then
    out=$(cd "$B32/tests" && env TITANIA_PROTON=0 TITANIA_DRM_ROOT="$NV" "$L/x86_64/titania" dllpath.exe nvapi.dll 2>&1)
    ck "32-bit, NVIDIA: nvapi.dll from dxvk-nvapi/x32" 'printf "%s" "$out" | grep -qi "LOADED C:\\\\windows\\\\SysWOW64\\\\nvapi.dll" && [ -f "$S32/nvapi.dll" ] && [ ! -L "$S32/nvapi.dll" ] && grep -q "titania/dxvk-nvapi/x32/nvapi.dll" "$M32" || { echo "$out"; false; }'
    out=$(cd "$B32/tests" && env TITANIA_PROTON=0 TITANIA_DRM_ROOT="$AMD" "$L/x86_64/titania" dllpath.exe nvapi.dll 2>&1)
    ck "32-bit, AMD: nvapi.dll is not there" 'printf "%s" "$out" | grep -q "FAILED 126" || { echo "$out"; false; }'
fi

# the environment
ev() { gpu=$1; shift; rt TITANIA_DRM_ROOT=$gpu TITANIA_NVNGX_DIR=0 "$@" "$L/x86_64/titania" nvapi.exe env 2>&1; }
out=$(ev "$NV")
ck "NVIDIA: DXVK_ENABLE_NVAPI=1, nothing forced" 'printf "%s" "$out" | grep -qx "DXVK_ENABLE_NVAPI=1" && printf "%s" "$out" | grep -qx "DXVK_NVAPI_ALLOW_OTHER_DRIVERS=<unset>" &&
    printf "%s" "$out" | grep -qx "DXVK_CONFIG=<unset>" && printf "%s" "$out" | grep -qx "WINE_HIDE_AMD_GPU=<unset>" || { echo "$out"; false; }'
out=$(ev "$AMD")
ck "AMD: no DXVK_ENABLE_NVAPI (DXVK hides nvapi's vendor checks)" 'printf "%s" "$out" | grep -qx "DXVK_ENABLE_NVAPI=<unset>" || { echo "$out"; false; }'
out=$(ev "$NV" TITANIA_BUNDLED=0)
ck "NVIDIA without any dxvk-nvapi: no DXVK_ENABLE_NVAPI" 'printf "%s" "$out" | grep -qx "DXVK_ENABLE_NVAPI=<unset>" || { echo "$out"; false; }'
out=$(ev "$AMD" PROTON_FORCE_NVAPI=1)
ck "AMD, PROTON_FORCE_NVAPI=1: Proton's forced settings" 'printf "%s" "$out" | grep -qx "DXVK_ENABLE_NVAPI=1" && printf "%s" "$out" | grep -qx "DXVK_NVAPI_ALLOW_OTHER_DRIVERS=1" &&
    printf "%s" "$out" | grep -qx "DXVK_NVAPI_DRIVER_VERSION=99999" && printf "%s" "$out" | grep -qx "WINE_HIDE_AMD_GPU=1" &&
    printf "%s" "$out" | grep -qx "DXVK_CONFIG=<unset>" || { echo "$out"; false; }'
# review 134 M1: forced mode hides AMD through WINE_HIDE_AMD_GPU (PCI ids, the AMD layer), never DXGI's vendor
out=$(ev "$AMD" PROTON_FORCE_NVAPI=1 DXVK_NVAPI_DRIVER_VERSION=47141 DXVK_ENABLE_NVAPI=0 WINE_HIDE_AMD_GPU=0)
ck "forced: the user's own values stay" 'printf "%s" "$out" | grep -qx "DXVK_NVAPI_DRIVER_VERSION=47141" && printf "%s" "$out" | grep -qx "DXVK_ENABLE_NVAPI=0" &&
    printf "%s" "$out" | grep -qx "WINE_HIDE_AMD_GPU=0" || { echo "$out"; false; }'
out=$(ev "$NV" PROTON_DISABLE_NVAPI=1)
ck "PROTON_DISABLE_NVAPI=1: no DXVK_ENABLE_NVAPI, no WINE_HIDE_AMD_GPU" 'printf "%s" "$out" | grep -qx "DXVK_ENABLE_NVAPI=<unset>" && printf "%s" "$out" | grep -qx "WINE_HIDE_AMD_GPU=<unset>" || { echo "$out"; false; }'
# the Reflex layer: only on request, and once in nested processes (review 134 L1)
LY=$L/dxvk-nvapi/layer
out=$(ev "$NV" DXVK_NVAPI_VKREFLEX=1 VK_ADD_IMPLICIT_LAYER_PATH=/x)
ck "DXVK_NVAPI_VKREFLEX=1: the bundled layer before the user's path" 'printf "%s" "$out" | grep -qx "VK_ADD_IMPLICIT_LAYER_PATH=$LY:/x" || { echo "$out"; false; }'
out=$(ev "$NV" DXVK_NVAPI_VKREFLEX=1 VK_ADD_IMPLICIT_LAYER_PATH="/x:$LY")
ck "a nested process does not add the layer again" 'printf "%s" "$out" | grep -qx "VK_ADD_IMPLICIT_LAYER_PATH=/x:$LY" || { echo "$out"; false; }'
out=$(ev "$NV")
ck "no layer without DXVK_NVAPI_VKREFLEX" 'printf "%s" "$out" | grep -qx "VK_ADD_IMPLICIT_LAYER_PATH=<unset>" || { echo "$out"; false; }'
out=$(ev "$NV" DXVK_NVAPI_VKREFLEX=1 DISABLE_DXVK_NVAPI_VKREFLEX=1)
ck "DISABLE_DXVK_NVAPI_VKREFLEX wins" 'printf "%s" "$out" | grep -qx "VK_ADD_IMPLICIT_LAYER_PATH=<unset>" || { echo "$out"; false; }'
out=$(ev "$NV" PROTON_HIDE_NVIDIA_GPU=1)
ck "PROTON_HIDE_NVIDIA_GPU=1: DXVK reports another vendor" 'printf "%s" "$out" | grep -q "^DXVK_CONFIG=.*hideNvidiaGpu = True" || { echo "$out"; false; }'
out=$(ev "$NV" PROTON_HIDE_NVIDIA_GPU=1 PROTON_FORCE_NVAPI=1)
ck "PROTON_HIDE_NVIDIA_GPU=1 is ignored with PROTON_FORCE_NVAPI=1 (as Proton)" '! printf "%s" "$out" | grep -q "hideNvidiaGpu" || { echo "$out"; false; }'
ck "NGXCore FullPath in the registry" 'printf "%s" "$out" | grep -qx "NGXCore.FullPath=C:\\\\Windows\\\\System32" || { echo "$out"; false; }'
ck "TITANIA_NVNGX_DIR=0: no nvngx links, no NVIDIA_WINE_DLL_DIR" 'printf "%s" "$out" | grep -qx "nvngx.dll=missing" && printf "%s" "$out" | grep -qx "NVIDIA_WINE_DLL_DIR=<unset>" || { echo "$out"; false; }'

# DLSS: the driver's nvngx files (a fake driver directory) are staged into system32 as regular copies
mkdir -p "$T/drv" "$T/drv2"
echo "NVNGX one" >"$T/drv/nvngx.dll"; echo "_NVNGX one" >"$T/drv/_nvngx.dll"
echo "NVNGX two" >"$T/drv2/nvngx.dll"; echo "_NVNGX two" >"$T/drv2/_nvngx.dll"; echo "UPDATE two" >"$T/drv2/nvngx_update.exe"
nx() { dir=$1; shift; rt TITANIA_DRM_ROOT=$NV TITANIA_NVNGX_DIR=$dir "$@" "$L/x86_64/titania" nvapi.exe env 2>&1; }
out=$(nx "$T/drv")
ck "nvngx: the driver's files readable in system32" 'printf "%s" "$out" | grep -qx "nvngx.dll=NVNGX one" && printf "%s" "$out" | grep -qx "_nvngx.dll=_NVNGX one" || { echo "$out"; false; }'
ck "nvngx: staged copies, not symlinks" '[ -f "$S/nvngx.dll" ] && [ ! -L "$S/nvngx.dll" ] && [ -f "$S/_nvngx.dll" ] && [ ! -L "$S/_nvngx.dll" ] && cmp -s "$T/drv/nvngx.dll" "$S/nvngx.dll" && cmp -s "$T/drv/_nvngx.dll" "$S/_nvngx.dll"'
ck "nvngx: a file the driver lacks is not staged" '[ ! -e "$S/nvngx_update.exe" ] && [ ! -L "$S/nvngx_update.exe" ] && printf "%s" "$out" | grep -qx "nvngx_update.exe=missing"'
ck "nvngx: NVIDIA_WINE_DLL_DIR names the driver directory" 'printf "%s" "$out" | grep -qx "NVIDIA_WINE_DLL_DIR=$T/drv" || { echo "$out"; false; }'
out=$(nx "$T/drv2")
ck "nvngx: staged copies follow a new driver directory" '[ -f "$S/nvngx.dll" ] && [ ! -L "$S/nvngx.dll" ] && [ -f "$S/nvngx_update.exe" ] && [ ! -L "$S/nvngx_update.exe" ] &&
    cmp -s "$T/drv2/nvngx.dll" "$S/nvngx.dll" && cmp -s "$T/drv2/nvngx_update.exe" "$S/nvngx_update.exe" &&
    printf "%s" "$out" | grep -qx "nvngx.dll=NVNGX two" || { echo "$out"; false; }'
ck "nvngx: no temporary files left" '[ -z "$(ls "$S" | grep tmp)" ]'
rm -rf "$T/drv2"
out=$(nx "$T/drv2")
ck "nvngx: staged copies from a removed driver go away" '[ ! -e "$S/nvngx.dll" ] && [ ! -L "$S/nvngx.dll" ] && [ ! -e "$S/_nvngx.dll" ] && [ ! -e "$S/nvngx_update.exe" ] || { ls -l "$S"; false; }'
echo "user's own" >"$S/nvngx.dll"
out=$(nx "$T/drv")
ck "nvngx: a real file in system32 stays" '[ ! -L "$S/nvngx.dll" ] && [ "$(cat "$S/nvngx.dll")" = "user'"'"'s own" ] && [ -f "$S/_nvngx.dll" ] && [ ! -L "$S/_nvngx.dll" ] && cmp -s "$T/drv/_nvngx.dll" "$S/_nvngx.dll"'
ck "nvngx: the driver directory is untouched" '[ "$(cat "$T/drv/nvngx.dll")" = "NVNGX one" ] && [ "$(ls "$T/drv" | wc -l)" = 2 ]'
rm -f "$S/nvngx.dll" "$S/_nvngx.dll"
# review 134 L2: somebody else's link of the same name (target exists) stays
mkdir -p "$T/elsewhere" && echo "other" >"$T/elsewhere/nvngx.dll" && ln -s "$T/elsewhere/nvngx.dll" "$S/nvngx.dll"
out=$(nx "$T/drv")
ck "nvngx: a foreign link stays" '[ "$(readlink "$S/nvngx.dll")" = "$T/elsewhere/nvngx.dll" ] && [ -f "$S/_nvngx.dll" ] && [ ! -L "$S/_nvngx.dll" ] && cmp -s "$T/drv/_nvngx.dll" "$S/_nvngx.dll"'
rm -f "$S/nvngx.dll" "$S/_nvngx.dll"
# review 134 L3: a relative TITANIA_NVNGX_DIR is refused; a non-canonical absolute one is resolved
out=$(cd "$T" && env TITANIA_PROTON=0 TITANIA_DRM_ROOT=$NV TITANIA_NVNGX_DIR=drv "$L/x86_64/titania" "$B/tests/nvapi.exe" env 2>&1 | tr -d "\r")
ck "nvngx: a relative TITANIA_NVNGX_DIR is refused" '[ ! -e "$S/nvngx.dll" ] && [ ! -L "$S/nvngx.dll" ] && printf "%s" "$out" | grep -q "not an absolute path" || { echo "$out"; ls -l "$S"; false; }'
out=$(nx "$T/drv/../drv")
ck "nvngx: the directory is resolved" '[ -f "$S/nvngx.dll" ] && [ ! -L "$S/nvngx.dll" ] && grep -Fq "$(realpath "$T/drv")/nvngx.dll" "$MN" || { ls -l "$S"; false; }'
rm -f "$S/nvngx.dll" "$S/_nvngx.dll"
# detection without TITANIA_NVNGX_DIR: <libGLX_nvidia's real directory>/nvidia/wine, as Proton looks
mkdir -p "$T/lib/real/nvidia/wine" "$T/lib/link"
: >"$T/lib/real/libGLX_nvidia.so.999.9"
ln -s ../real/libGLX_nvidia.so.999.9 "$T/lib/link/libGLX_nvidia.so.0"
echo "NVNGX found" >"$T/lib/real/nvidia/wine/nvngx.dll"
out=$(rt TITANIA_DRM_ROOT=$NV LD_LIBRARY_PATH="$T/lib/link${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" "$L/x86_64/titania" nvapi.exe env 2>&1)
ck "nvngx: found next to libGLX_nvidia's real file" 'printf "%s" "$out" | grep -qx "nvngx.dll=NVNGX found" && [ -f "$S/nvngx.dll" ] && [ ! -L "$S/nvngx.dll" ] && grep -Fq "$T/lib/real/nvidia/wine/nvngx.dll" "$MN" || { echo "$out"; false; }'
rm -f "$S/nvngx.dll"

# the real dxvk-nvapi (and DXVK, which it imports): only when a make deps output is given
if [ -n "${NVAPI_DEPS:-}" ] && [ -f "$NVAPI_DEPS/dxvk-nvapi/x64/nvapi64.dll" ] && [ -f "$NVAPI_DEPS/dxvk/x64/dxgi.dll" ]; then
    inst uninstall >/dev/null 2>&1
    DESTDIR=$D PREFIX=/usr BUILD=$B BUILD32=$B32 DEPS=$NVAPI_DEPS ALLOW_PARTIAL=1 sh packaging/install.sh install >/dev/null 2>&1
    real=AMD; grep -qs 0x10de /sys/class/drm/card*/device/vendor && real=NVIDIA
    out=$(rt TITANIA_NVNGX_DIR=0 "$L/x86_64/titania" nvapi.exe init 2>&1)
    if [ $real = NVIDIA ]; then
        ck "real dxvk-nvapi on this NVIDIA GPU: NvAPI_Initialize succeeds" 'printf "%s" "$out" | grep -qx "NvAPI_Initialize=0" || { echo "$out"; false; }'
    else
        ck "real dxvk-nvapi: not loadable without an NVIDIA GPU" 'printf "%s" "$out" | grep -q "FAILED 126" || { echo "$out"; false; }'
        # forced without the other-drivers switch: dxvk-nvapi finds no NVIDIA GPU (NVAPI_NVIDIA_DEVICE_NOT_FOUND)
        out=$(rt TITANIA_NVNGX_DIR=0 PROTON_FORCE_NVAPI=1 DXVK_NVAPI_ALLOW_OTHER_DRIVERS=0 "$L/x86_64/titania" nvapi.exe init 2>&1)
        ck "real dxvk-nvapi, forced, other drivers refused: NvAPI_Initialize=-6" 'printf "%s" "$out" | grep -qi "LOADED C:\\\\windows\\\\system32\\\\nvapi64.dll" && grep -q "titania/dxvk-nvapi/x64/nvapi64.dll" "$M64" && printf "%s" "$out" | grep -qx "NvAPI_Initialize=-6" || { echo "$out"; false; }'
        # forced as Proton forces it: the GPU is accepted (dxvk-nvapi then works on any vendor)
        out=$(rt TITANIA_NVNGX_DIR=0 PROTON_FORCE_NVAPI=1 "$L/x86_64/titania" nvapi.exe init 2>&1)
        ck "real dxvk-nvapi, PROTON_FORCE_NVAPI=1: NvAPI_Initialize succeeds" 'printf "%s" "$out" | grep -qx "NvAPI_Initialize=0" || { echo "$out"; false; }'
    fi
fi

inst uninstall >"$T/un.log" 2>&1; ck "uninstall succeeds" '[ $? -eq 0 ] || { cat "$T/un.log"; false; }'
ck "uninstall removes dxvk-nvapi" '[ ! -e "$L/dxvk-nvapi" ] && [ ! -e "$L" ] || { find "$L"; false; }'

[ $fails -eq 0 ] && echo "NVAPI OK"
