#!/bin/sh
# Titania as a Steam compatibility tool (`make steam-tool`, `make steam-tool-install`).
#
#   packaging/steam/build.sh build [OUTDIR]     assemble Titania-<version>/ under OUTDIR (build/steam)
#   packaging/steam/build.sh install [TOOLSDIR] copy it into TOOLSDIR (default
#                                               ~/.local/share/Steam/compatibilitytools.d)
#   packaging/steam/build.sh uninstall [TOOLSDIR] remove the Titania-<version> directory install made
#   packaging/steam/build.sh link DESTDIR_TOOLDIR LIBDIR_TITANIA [VERSION]
#                                               install a zero-duplication system tool symlinking LIBDIR_TITANIA
#
# The tool directory is self-contained, so removing it removes everything (Steam then falls back to
# its default tool for games that used it; their compatdata stays):
#   Titania-<version>/proton                       entry point (Steam verbs, also umu-launcher)
#   Titania-<version>/compatibilitytool.vdf        registers the tool with Steam ("Titania 0.1.0 (g54192bd)")
#   Titania-<version>/toolmanifest.vdf             "/proton %verb%", no Steam Linux Runtime (docs/STEAM.md)
#   Titania-<version>/titania/x86_64/{titania,ntdll.so,x86_64-unix/ntdll.so} the runtimes (the layout of make install,
#   Titania-<version>/titania/i386/{titania,ntdll.so,i386-unix/ntdll.so}     so they find their DXVK / VKD3D-Proton at ../)
#   Titania-<version>/titania/x86_64/wine64-preloader     static -nostdlib preloader (EOS Easy Anti-Cheat, docs/ANTICHEAT.md)
#   Titania-<version>/titania/x86_64/wine64               hard link of x86_64/titania
#   Titania-<version>/titania/i386/wine-preloader         static -nostdlib 32-bit preloader
#   Titania-<version>/titania/i386/wine                   hard link of i386/titania
#   Titania-<version>/titania/i386/wine64-preloader       hard link of x86_64/wine64-preloader (32-bit bootstrapper's 64-bit game)
#   Titania-<version>/titania/i386/wine64                 hard link of x86_64/titania
#   Titania-<version>/files/bin/wine              Wine's command line (Lutris' Proton versions, winetricks), with
#                                                  wine64, wineserver, wineboot, ... as links to it (docs/STEAM.md)
#   Titania-<version>/titania/{dxvk,vkd3d-proton}  Titania's own Direct3D layers (make deps, as all below)
#   Titania-<version>/titania/vkd3d/{x64,x86}      Titania's own vkd3d HLSL compiler (LGPL-2.1-or-later)
#   Titania-<version>/titania/ffmpeg/{x86_64,i386} Titania's own FFmpeg, GPL-2.0-or-later
#   Titania-<version>/titania/lib/{x86_64,i386}    Titania's own ICU, libxml2, libxslt, libturbojpeg (licences: lib/LICENSE.*)
#   Titania-<version>/titania/fonts                the Liberation fonts (OFL-1.1)
#   Titania-<version>/titania/lsteamclient         Titania's own lsteamclient (Steam client bridge) with its licence
#   Titania-<version>/titania/dxvk-nvapi           Titania's own dxvk-nvapi with its licence
#   Titania-<version>/titania/d7vk                 Titania's own d7vk (32-bit ddraw.dll) with its licence
#   Titania-<version>/titania/LICENSE.openssl      the licence of the OpenSSL linked into the runtimes
#   Titania-<version>/titania/LICENSE.xkbcommon    the licence of the libxkbcommon linked into the runtimes
#   Titania-<version>/version, LICENSE, VERSIONS   (VERSIONS: deps/VERSIONS, the pins of all of these)
#
# Variables: VERSION (default: the runtime's version + git commit), BUILD (build), BUILD32 (build32),
# DEPS (deps), ALLOW_PARTIAL (0: every component above but dxvk-nvapi and d7vk must be in DEPS and the runtimes must not
# need the host's libxkbcommon, libssl or libcrypto; 1: package what is
# there, for development and tests: the rest comes from the game's host or an installed Proton), NAME (Titania-$VERSION: the directory and Steam's internal tool name),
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

write_tool_meta() {
    # $1=dst $2=name $3=display $4=version
    cpf "$here/proton" "$1/proton" 755
    # Wine's command line where Lutris looks for a Proton build's Wine (docs/STEAM.md)
    mkdir -p "$1/files/bin"
    cpf "$here/wine" "$1/files/bin/wine" 755
    for w in wine64 wineserver wineboot winepath msiexec regedit winecfg; do ln -sf wine "$1/files/bin/$w"; done
    cpf "$here/toolmanifest.vdf" "$1/toolmanifest.vdf" 644
    # literal substitution (no sed: & | and the like in DISPLAY_NAME stay as they are)
    TT_NAME=$2 TT_DISPLAY=$3 awk '
        function sub_lit(s, pat, val,   r, i) { r = ""; while ((i = index(s, pat)) > 0) { r = r substr(s, 1, i - 1) val; s = substr(s, i + length(pat)) } return r s }
        { print sub_lit(sub_lit($0, "@NAME@", ENVIRON["TT_NAME"]), "@DISPLAY@", ENVIRON["TT_DISPLAY"]) }' \
        "$here/compatibilitytool.vdf.in" >"$1/compatibilitytool.vdf"
    chmod 644 "$1/compatibilitytool.vdf"
    cpf "$top/LICENSE" "$1/LICENSE" 644
    printf '%s\n' "$4" >"$1/version"
    chmod 644 "$1/version"
}

do_build() {
    out=$(abs "${1:-$BUILD/steam}")
    b=$(abs "$BUILD"); b32=$(abs "$BUILD32"); d=$(abs "$DEPS")
    [ -x "$b/titania" ] && [ -f "$b/ntdll.so" ] && [ -x "$b/wine64-preloader" ] || die "$b/titania or $b/wine64-preloader missing: run make first"
    missing=
    for c in dxvk/x64 vkd3d-proton/x64 vkd3d/x64 vkd3d/x86 ffmpeg/x86_64/VERSION ffmpeg/i386/VERSION lib/x86_64 lib/i386 fonts \
             lsteamclient/LICENSE; do
        [ -e "$d/$c" ] || missing="$missing $c"
    done
    if [ -n "$missing" ]; then
        [ "${ALLOW_PARTIAL:-0}" = 1 ] || die "$d lacks$missing: run make deps (ALLOW_PARTIAL=1 packages without them)"
        echo "steam-tool: $d lacks$missing (ALLOW_PARTIAL=1): those come from the game's host or an installed Proton" >&2
    fi
    # a runtime linked before make deps needs the host's libxkbcommon / OpenSSL: exit code 127 on a PC without them
    if [ "${ALLOW_PARTIAL:-0}" != 1 ]; then
        command -v readelf >/dev/null 2>&1 || die "readelf (binutils) missing: cannot check the runtimes' libraries"
        for f in "$b/titania" "$b32/titania"; do
            [ -f "$f" ] || continue
            host=$(readelf -d "$f" | sed -n 's/.*(NEEDED).*\[\(lib\(xkbcommon\|ssl\|crypto\)\.so[^]]*\)\].*/\1/p' | tr '\n' ' ')
            [ -z "$host" ] || die "$f needs the host's ${host% }: rebuild it after make deps (ALLOW_PARTIAL=1 packages it anyway)"
        done
    fi
    dst=$out/$NAME
    tmp=$out/.$NAME.tmp
    rm -rf "$tmp"
    mkdir -p "$tmp/titania/x86_64"
    cpf "$b/titania" "$tmp/titania/x86_64/titania" 755
    cpf "$b/ntdll.so" "$tmp/titania/x86_64/ntdll.so" 755
    cpf "$b/wine64-preloader" "$tmp/titania/x86_64/wine64-preloader" 755
    if [ -x "$b32/titania" ] && [ -f "$b32/ntdll.so" ]; then
        [ -x "$b32/wine-preloader" ] || die "$b32/wine-preloader missing: run make all32 first"
        mkdir -p "$tmp/titania/i386"
        cpf "$b32/titania" "$tmp/titania/i386/titania" 755
        cpf "$b32/ntdll.so" "$tmp/titania/i386/ntdll.so" 755
        cpf "$b32/wine-preloader" "$tmp/titania/i386/wine-preloader" 755
    else
        echo "steam-tool: $b32/titania not built (make all32): 32-bit games will not run" >&2
    fi
    # Titania's own components, found by the runtimes at ../<name> (src/proton.cpp tt_bundled_path); without the build
    # scripts' dot files (.stamp, .commit, ...) and FFmpeg's headers
    for c in dxvk vkd3d-proton vkd3d dxvk-nvapi d7vk lsteamclient lib fonts ffmpeg/x86_64 ffmpeg/i386; do
        [ -d "$d/$c" ] || continue
        mkdir -p "$(dirname "$tmp/titania/$c")"
        command cp -rf -- "$d/$c" "$tmp/titania/$c"
    done
    find "$tmp/titania" -name '.*' -exec rm -rf {} + 2>/dev/null || true
    if [ -f "$d/openssl/LICENSE.txt" ]; then cpf "$d/openssl/LICENSE.txt" "$tmp/titania/LICENSE.openssl" 644; fi
    if [ -f "$d/xkbcommon/LICENSE" ]; then cpf "$d/xkbcommon/LICENSE" "$tmp/titania/LICENSE.xkbcommon" 644; fi
    if [ -f "$d/VERSIONS" ]; then cpf "$d/VERSIONS" "$tmp/VERSIONS" 644; fi
    # debug info stays in build/ (coredumpctl there); the package ships without it (315 -> 94 MB)
    if [ "${STRIP:-1}" != 0 ] && command -v strip >/dev/null 2>&1; then
        for f in "$tmp"/titania/*/titania "$tmp"/titania/*/ntdll.so "$tmp"/titania/*/wine*-preloader; do [ -f "$f" ] && strip --strip-debug "$f"; done
    fi
    # hard links made after strip (which writes a new file); install's cp -a keeps them links
    mkdir -p "$tmp/titania/x86_64/lib/wine/x86_64-unix" "$tmp/titania/x86_64/wine/x86_64-unix" "$tmp/titania/x86_64/x86_64-unix"
    ln -f "$tmp/titania/x86_64/ntdll.so" "$tmp/titania/x86_64/lib/wine/x86_64-unix/ntdll.so"
    ln -f "$tmp/titania/x86_64/ntdll.so" "$tmp/titania/x86_64/wine/x86_64-unix/ntdll.so"
    ln -f "$tmp/titania/x86_64/ntdll.so" "$tmp/titania/x86_64/x86_64-unix/ntdll.so"
    core_win=
    if [ -d "$b/lib/wine/x86_64-windows" ]; then core_win="$b/lib/wine/x86_64-windows"
    elif [ -d "$b/wine/x86_64-windows" ]; then core_win="$b/wine/x86_64-windows"
    elif [ -d "$b/x86_64-windows" ]; then core_win="$b/x86_64-windows"; fi
    if [ -n "$core_win" ]; then
        mkdir -p "$tmp/titania/x86_64/lib/wine/x86_64-windows" "$tmp/titania/x86_64/wine/x86_64-windows" "$tmp/titania/x86_64/x86_64-windows"
        for f in ntdll.dll kernel32.dll kernelbase.dll; do
            cpf "$core_win/$f" "$tmp/titania/x86_64/lib/wine/x86_64-windows/$f" 644
            ln -f "$tmp/titania/x86_64/lib/wine/x86_64-windows/$f" "$tmp/titania/x86_64/wine/x86_64-windows/$f"
            ln -f "$tmp/titania/x86_64/lib/wine/x86_64-windows/$f" "$tmp/titania/x86_64/x86_64-windows/$f"
        done
    fi
    ln -f "$tmp/titania/x86_64/titania" "$tmp/titania/x86_64/wine64"
    if [ -f "$tmp/titania/i386/titania" ]; then   # a 32-bit bootstrapper; the 64-bit game it starts runs as <its dir>/wine64-preloader <its dir>/wine64
        mkdir -p "$tmp/titania/i386/i386-unix"
        ln -f "$tmp/titania/i386/ntdll.so" "$tmp/titania/i386/i386-unix/ntdll.so"
        ln -f "$tmp/titania/i386/titania" "$tmp/titania/i386/wine"
        ln -f "$tmp/titania/x86_64/wine64-preloader" "$tmp/titania/i386/wine64-preloader"
        ln -f "$tmp/titania/x86_64/titania" "$tmp/titania/i386/wine64"
    fi
    write_tool_meta "$tmp" "$NAME" "$DISPLAY_NAME" "$VERSION"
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

do_link() {
    [ $# -ge 2 ] || die "usage: build.sh link DESTDIR_TOOLDIR LIBDIR_TITANIA [VERSION]"
    dst=$1; libdir=$2; ver=${3:-$VERSION}
    [ -n "$dst" ] && [ "$dst" != / ] || die "invalid DESTDIR_TOOLDIR '$dst'"
    case $libdir in /*) ;; *) die "$libdir: LIBDIR_TITANIA must be absolute" ;; esac
    case $ver in *[!A-Za-z0-9._+-]*|"") die "VERSION '$ver': only letters, digits and . _ + -" ;; esac
    # Flatpak mounts its own /usr runtime, so host /usr symlinks dangle inside the sandbox: copy dereferenced instead
    flatpak_copy=0
    case $dst in */.var/app/*|/var/app/*) flatpak_copy=1 ;; esac
    if [ "$flatpak_copy" = 1 ]; then
        [ -d "$libdir" ] || die "$libdir: cannot symlink host path into Flatpak ($dst); pass an installed LIBDIR_TITANIA or use 'build.sh install'"
    fi
    rm -rf "$dst"
    mkdir -p "$dst"
    # stable name/display ("Titania") so per-game Steam settings survive package upgrades
    write_tool_meta "$dst" Titania Titania "$ver"
    if [ "$flatpak_copy" = 1 ]; then
        command cp -rL -- "$libdir" "$dst/titania"
        if [ -f "$libdir/VERSIONS" ]; then cpf "$libdir/VERSIONS" "$dst/VERSIONS" 644; fi
    else
        ln -s "$libdir" "$dst/titania"
        ln -s "$libdir/VERSIONS" "$dst/VERSIONS"
    fi
}

cmd=${1:-}
[ $# -gt 0 ] && shift
case $cmd in
    build) do_build "$@" ;;
    install) do_install "$@" ;;
    uninstall) do_uninstall "$@" ;;
    link) do_link "$@" ;;
    *) die "usage: build.sh build [OUTDIR] | install [TOOLSDIR] | uninstall [TOOLSDIR] | link DESTDIR_TOOLDIR LIBDIR_TITANIA [VERSION]" ;;
esac
