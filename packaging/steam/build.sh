#!/bin/sh
# Titania as a Steam compatibility tool (`make steam-tool`, `make steam-tool-install`).
#
#   packaging/steam/build.sh build [OUTDIR]     assemble Titania-<version>/ under OUTDIR (build/steam)
#   packaging/steam/build.sh install [TOOLSDIR] copy it into TOOLSDIR (default
#                                               ~/.local/share/Steam/compatibilitytools.d)
#   packaging/steam/build.sh uninstall [TOOLSDIR] remove the Titania-<version> directory install made
#
# The tool directory is self-contained, so removing it removes everything (Steam then falls back to
# its default tool for games that used it; their compatdata stays):
#   Titania-<version>/proton                       entry point (Steam verbs, also umu-launcher)
#   Titania-<version>/compatibilitytool.vdf        registers the tool with Steam ("Titania 0.1.0 (g54192bd)")
#   Titania-<version>/toolmanifest.vdf             "/proton %verb%", no Steam Linux Runtime (docs/STEAM.md)
#   Titania-<version>/titania/x86_64/{titania,ntdll.so}   the runtimes (the layout of make install,
#   Titania-<version>/titania/i386/{titania,ntdll.so}     so they find their DXVK / VKD3D-Proton at ../)
#   Titania-<version>/titania/x86_64/wine64-preloader     a hard link of titania (EOS Easy Anti-Cheat, docs/ANTICHEAT.md)
#   Titania-<version>/titania/i386/wine-preloader         the same for the 32-bit runtime
#   Titania-<version>/titania/i386/wine64-preloader       the 64-bit runtime (a 32-bit bootstrapper's 64-bit game)
#   Titania-<version>/files/bin/wine              Wine's command line (Lutris' Proton versions, winetricks), with
#                                                  wine64, wineserver, wineboot, ... as links to it (docs/STEAM.md)
#   Titania-<version>/titania/{dxvk,vkd3d-proton}  Titania's own Direct3D layers (make deps)
#   Titania-<version>/titania/ffmpeg/i386          Titania's 32-bit FFmpeg, GPL-2.0-or-later (make deps)
#   Titania-<version>/titania/vkd3d/{x64,x86}      the host's vkd3d HLSL compiler (LGPL-2.1-or-later) and SPIRV-Tools (Apache-2.0)
#   Titania-<version>/titania/dxvk-nvapi           Titania's own dxvk-nvapi with its licence (make deps)
#   Titania-<version>/titania/d7vk                 Titania's own d7vk (32-bit ddraw.dll) with its licence (make deps)
#   Titania-<version>/version, LICENSE, VERSIONS-d3d
#
# Variables: VERSION (default: the runtime's version + git commit), BUILD (build), BUILD32 (build32),
# DEPS (deps), NAME (Titania-$VERSION: the directory and Steam's internal tool name),
# DISPLAY_NAME (what Steam's compatibility menu shows; default "Titania <version> (g<commit>)", from VERSION), STRIP (0 keeps the runtimes' debug info),
# STEAM_TOOL_REPLACE (1: install removes the other Titania-* tool directories this script installed).
set -eu

top=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
here=$top/packaging/steam
BUILD=${BUILD:-build}
BUILD32=${BUILD32:-build32}
DEPS=${DEPS:-deps}
die() { echo "steam-tool: $*" >&2; exit 1; }

if [ -z "${VERSION:-}" ]; then
    VERSION=$(sed -n 's/.*"titania \([0-9][0-9.]*\) (%s.*/\1/p' "$top/src/process.cpp" | head -n1)
    [ -n "$VERSION" ] || die "cannot read the version from src/process.cpp (set VERSION)"
    rev=$(git -C "$top" rev-parse --short=7 HEAD 2>/dev/null || true)
    [ -n "$rev" ] && VERSION=$VERSION-g$rev
fi
case $VERSION in *[!A-Za-z0-9._+-]*|"") die "VERSION '$VERSION': only letters, digits and . _ + -" ;; esac
NAME=${NAME:-Titania-$VERSION}
case $NAME in *[!A-Za-z0-9._+-]*|""|.*) die "NAME '$NAME': only letters, digits and . _ + -, not starting with ." ;; esac
# the menu shows the build too (several Titania-<version> directories can be installed side by side):
# VERSION 0.1.0-g54192bd -> "Titania 0.1.0 (g54192bd)", any other VERSION -> "Titania <VERSION>"
if [ -z "${DISPLAY_NAME:-}" ]; then
    rev=${VERSION##*-}
    case $rev in
        g|g*[!0-9a-f]*|"$VERSION") DISPLAY_NAME="Titania $VERSION" ;;
        g*) DISPLAY_NAME="Titania ${VERSION%-*} ($rev)" ;;
        *) DISPLAY_NAME="Titania $VERSION" ;;
    esac
fi
nl='
'
case $DISPLAY_NAME in *[\"\\]*|*"$nl"*|*[[:cntrl:]]*|"") die "DISPLAY_NAME must not be empty or contain \", \\ or control characters" ;; esac

abs() { case $1 in /*) printf '%s' "$1" ;; *) printf '%s/%s' "$top" "$1" ;; esac; }
cpf() { command cp -f -- "$1" "$2"; chmod "$3" "$2"; }

do_build() {
    out=$(abs "${1:-$BUILD/steam}")
    b=$(abs "$BUILD"); b32=$(abs "$BUILD32"); d=$(abs "$DEPS")
    [ -x "$b/titania" ] && [ -f "$b/ntdll.so" ] || die "$b/titania missing: run make first"
    dst=$out/$NAME
    tmp=$out/.$NAME.tmp
    rm -rf "$tmp"
    mkdir -p "$tmp/titania/x86_64"
    cpf "$b/titania" "$tmp/titania/x86_64/titania" 755
    cpf "$b/ntdll.so" "$tmp/titania/x86_64/ntdll.so" 755
    if [ -x "$b32/titania" ] && [ -f "$b32/ntdll.so" ]; then
        mkdir -p "$tmp/titania/i386"
        cpf "$b32/titania" "$tmp/titania/i386/titania" 755
        cpf "$b32/ntdll.so" "$tmp/titania/i386/ntdll.so" 755
    else
        echo "steam-tool: $b32/titania not built (make all32): 32-bit games will not run" >&2
    fi
    if [ -d "$d/dxvk/x64" ] && [ -d "$d/vkd3d-proton/x64" ]; then
        for c in dxvk vkd3d-proton dxvk-nvapi d7vk lsteamclient; do
            [ -d "$d/$c" ] || { echo "steam-tool: $d/$c missing (make deps)" >&2; continue; }
            command cp -rf -- "$d/$c" "$tmp/titania/$c"
            find "$tmp/titania/$c" -name '.*' -exec rm -rf {} + 2>/dev/null || true
        done
        [ -f "$d/VERSIONS" ] && cpf "$d/VERSIONS" "$tmp/VERSIONS-d3d" 644
    else
        echo "steam-tool: $d/dxvk or $d/vkd3d-proton missing (make deps): Direct3D falls back to an installed Proton's" >&2
    fi
    # Titania's 32-bit FFmpeg (with its licence): most hosts have no 32-bit FFmpeg
    if [ -f "$d/ffmpeg/i386/VERSION" ]; then
        mkdir -p "$tmp/titania/ffmpeg"
        command cp -rf -- "$d/ffmpeg/i386" "$tmp/titania/ffmpeg/i386"
    else
        echo "steam-tool: $d/ffmpeg/i386 missing (make deps): 32-bit games need the system's 32-bit FFmpeg for video" >&2
    fi
    # the host's vkd3d HLSL compiler (d3dcompiler_*.dll: d3dcompiler.cpp loads ../vkd3d/<x64|x86> when the game's
    # host has none, as Steam's runtime-less hosts often lack lib32-vkd3d); vkd3d is LGPL-2.1-or-later,
    # SPIRV-Tools Apache-2.0, both unmodified shared libraries
    # (Fedora-style /usr/lib64, Arch-style /usr/lib and /usr/lib32, Debian-style multiarch directories; each library of
    # the right ELF class, byte 4: 2 = 64-bit, 1 = 32-bit, as Fedora's /usr/lib is 32-bit and Arch's 64-bit). The
    # libraries' own other dependencies (libstdc++, libm, libc) are in every Steam runtime.
    for a in x64:2:/usr/lib64:/usr/lib:/usr/lib/x86_64-linux-gnu x86:1:/usr/lib32:/usr/lib/i386-linux-gnu:/usr/lib; do
        r=${a#*:} vdir=$tmp/titania/vkd3d/${a%%:*}
        cls=${r%%:*}
        for l in libvkd3d-utils.so.1 libvkd3d-shader.so.1 libvkd3d.so.1 libSPIRV-Tools-shared.so; do
            for c in $(printf '%s' "${r#*:}" | tr : ' '); do
                if [ -f "$c/$l" ] && [ "$(od -An -tu1 -j4 -N1 "$c/$l" | tr -d ' ')" = "$cls" ]; then
                    mkdir -p "$vdir" && command cp -fL -- "$c/$l" "$vdir/$l"
                    break
                fi
            done
            [ -d "$vdir" ] || break   # no libvkd3d-utils.so.1 of this class: no copy for this architecture
            [ -f "$vdir/$l" ] || echo "steam-tool: no ${a%%:*} $l on the host: the bundled vkd3d needs the game host's" >&2
        done
    done
    if [ -d "$tmp/titania/vkd3d" ]; then
        mkdir -p "$tmp/titania/vkd3d/LICENSES"
        printf '%s\n' 'libvkd3d*.so.1: vkd3d (https://gitlab.winehq.org/wine/vkd3d), LGPL-2.1-or-later' \
            'libSPIRV-Tools-shared.so: SPIRV-Tools (https://github.com/KhronosGroup/SPIRV-Tools), Apache-2.0' >"$tmp/titania/vkd3d/LICENSES/README"
        # the licence texts themselves, where the host has them (the package's own, else Arch's SPDX or Debian's common ones)
        for f in /usr/share/licenses/vkd3d/LICENSE /usr/share/licenses/vkd3d/COPYING /usr/share/licenses/spdx/LGPL-2.1-or-later.txt /usr/share/common-licenses/LGPL-2.1; do
            if [ -f "$f" ]; then command cp -fL -- "$f" "$tmp/titania/vkd3d/LICENSES/vkd3d-LGPL-2.1.txt"; break; fi
        done
        for f in /usr/share/licenses/spirv-tools/LICENSE /usr/share/licenses/spirv-tools/LICENSE.txt /usr/share/licenses/spdx/Apache-2.0.txt /usr/share/common-licenses/Apache-2.0; do
            if [ -f "$f" ]; then command cp -fL -- "$f" "$tmp/titania/vkd3d/LICENSES/SPIRV-Tools-Apache-2.0.txt"; break; fi
        done
    else
        echo "steam-tool: no host libvkd3d-utils.so.1 in /usr/lib(32) or the multiarch directories: D3DCompile needs the game host's vkd3d" >&2
    fi
    # debug info stays in build/ (coredumpctl there); the package ships without it (315 -> 94 MB)
    if [ "${STRIP:-1}" != 0 ] && command -v strip >/dev/null 2>&1; then
        for f in "$tmp"/titania/*/titania "$tmp"/titania/*/ntdll.so; do [ -f "$f" ] && strip --strip-debug "$f"; done
    fi
    # the 64-bit runtime under the name of Wine's preloader, for EOS Easy Anti-Cheat (docs/ANTICHEAT.md): a hard link
    # (/proc/self/exe must name it), made after strip (which writes a new file); install's cp -a keeps it one
    ln -f "$tmp/titania/x86_64/titania" "$tmp/titania/x86_64/wine64-preloader"
    if [ -f "$tmp/titania/i386/titania" ]; then   # a 32-bit bootstrapper; the 64-bit game it starts runs as <its dir>/wine64-preloader
        ln -f "$tmp/titania/i386/titania" "$tmp/titania/i386/wine-preloader"
        ln -f "$tmp/titania/x86_64/titania" "$tmp/titania/i386/wine64-preloader"
    fi
    cpf "$here/proton" "$tmp/proton" 755
    # Wine's command line where Lutris looks for a Proton build's Wine (docs/STEAM.md)
    mkdir -p "$tmp/files/bin"
    cpf "$here/wine" "$tmp/files/bin/wine" 755
    for w in wine64 wineserver wineboot winepath msiexec regedit winecfg; do ln -sf wine "$tmp/files/bin/$w"; done
    cpf "$here/toolmanifest.vdf" "$tmp/toolmanifest.vdf" 644
    # literal substitution (no sed: & | and the like in DISPLAY_NAME stay as they are)
    TT_NAME=$NAME TT_DISPLAY=$DISPLAY_NAME awk '
        function sub_lit(s, pat, val,   r, i) { r = ""; while ((i = index(s, pat)) > 0) { r = r substr(s, 1, i - 1) val; s = substr(s, i + length(pat)) } return r s }
        { print sub_lit(sub_lit($0, "@NAME@", ENVIRON["TT_NAME"]), "@DISPLAY@", ENVIRON["TT_DISPLAY"]) }' \
        "$here/compatibilitytool.vdf.in" >"$tmp/compatibilitytool.vdf"
    cpf "$top/LICENSE" "$tmp/LICENSE" 644
    printf '%s\n' "$VERSION" >"$tmp/version"
    # marks the directory as made by this script: install/uninstall replace or remove only such ones
    printf 'titania-steam-tool %s\n' "$VERSION" >"$tmp/.titania-steam-tool"
    rm -rf "$dst"
    mv "$tmp" "$dst"
    echo "built $dst"
}

ours() { [ -f "$1/.titania-steam-tool" ] && [ -f "$1/compatibilitytool.vdf" ] && [ -x "$1/proton" ]; }
tools_dir() { printf '%s' "${1:-${XDG_DATA_HOME:-$HOME/.local/share}/Steam/compatibilitytools.d}"; }

do_install() {
    src=$(abs "$BUILD/steam")/$NAME
    ours "$src" || die "$src: not built (make steam-tool)"
    td=$(tools_dir "${1:-}")
    case $td in /*) ;; *) die "$td: TOOLSDIR must be absolute" ;; esac
    mkdir -p "$td"
    dst=$td/$NAME
    if [ -e "$dst" ] && ! ours "$dst"; then die "$dst exists and is not a Titania tool directory: not touching it"; fi
    tmp=$td/.$NAME.tmp
    rm -rf "$tmp"
    command cp -a -- "$src" "$tmp"
    rm -rf "$dst"
    mv "$tmp" "$dst"
    echo "installed $dst (restart Steam, then pick \"$DISPLAY_NAME\" under a game's Properties > Compatibility)"
    # older builds (Titania-<other version>) show under the same name in Steam: replace them on request
    for old in "$td"/Titania-*; do
        [ "$old" = "$dst" ] && continue
        [ -d "$old" ] && [ ! -L "$old" ] && ours "$old" || continue
        if [ "${STEAM_TOOL_REPLACE:-0}" = 1 ]; then
            rm -rf "$old" && echo "removed the older $old (STEAM_TOOL_REPLACE=1)"
        else
            echo "steam-tool: an older Titania tool is installed too: $old (STEAM_TOOL_REPLACE=1 removes it)" >&2
        fi
    done
}

do_uninstall() {
    td=$(tools_dir "${1:-}")
    case $td in /*) ;; *) die "$td: TOOLSDIR must be absolute" ;; esac
    dst=$td/$NAME
    [ -e "$dst" ] || die "$dst: not installed"
    ours "$dst" || die "$dst is not a Titania tool directory: not touching it"
    rm -rf "$dst"
    echo "removed $dst (games that used it fall back to Steam's default; their compatdata stays)"
}

cmd=${1:-}
[ $# -gt 0 ] && shift
case $cmd in
    build) do_build "$@" ;;
    install) do_install "$@" ;;
    uninstall) do_uninstall "$@" ;;
    *) die "usage: build.sh build [OUTDIR] | install [TOOLSDIR] | uninstall [TOOLSDIR]" ;;
esac
