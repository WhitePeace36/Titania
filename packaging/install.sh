#!/bin/sh
# Titania installer behind `make install` / `make uninstall`.
#
#   packaging/install.sh install     copy the runtime into $DESTDIR$PREFIX and write a manifest
#   packaging/install.sh uninstall   remove exactly the files the manifest lists
#
# Layout (LIBDIR defaults to $PREFIX/lib):
#   $BINDIR/titania                         symlink to the 64-bit runtime
#   $LIBDIR/titania/x86_64/titania          64-bit runtime, with its ntdll.so and x86_64-unix/ntdll.so (Wine unix libraries)
#   $LIBDIR/titania/x86_64/wine64-preloader static -nostdlib ELF preloader (EOS Easy Anti-Cheat, docs/ANTICHEAT.md)
#   $LIBDIR/titania/x86_64/wine64           hard link of x86_64/titania (mapped by wine64-preloader)
#   $LIBDIR/titania/i386/titania            32-bit runtime (when build32/titania exists), its ntdll.so and i386-unix/ntdll.so,
#                                           wine-preloader (static ELF) and wine (hard link of i386/titania)
#   $LIBDIR/titania/i386/wine64-preloader   hard link of x86_64/wine64-preloader (32-bit bootstrapper's 64-bit game)
#   $LIBDIR/titania/i386/wine64             hard link of x86_64/titania (mapped by i386/wine64-preloader)
#   $LIBDIR/titania/dxvk/{x64,x32,native/{x86_64,i386}}        Titania's own DXVK and VKD3D-Proton (deps/, make deps)
#   $LIBDIR/titania/vkd3d-proton/{x64,x86,native/{x86_64,i386}}
#   $LIBDIR/titania/vkd3d/{x64,x86}         Titania's own vkd3d (HLSL compiler for d3dcompiler, LGPL-2.1-or-later)
#   $LIBDIR/titania/ffmpeg/{x86_64,i386}    Titania's own FFmpeg (GPL-2.0-or-later with libx264), used before the system's
#   $LIBDIR/titania/lib/{x86_64,i386}       Titania's own ICU, libxml2, libxslt, libturbojpeg (licences: lib/LICENSE.*)
#   $LIBDIR/titania/fonts                   the Liberation fonts (OFL-1.1, metric-compatible Arial, Times New Roman, Courier New)
#   $LIBDIR/titania/LICENSE.openssl         the licence of the OpenSSL linked into the runtimes
#   $LIBDIR/titania/LICENSE.xkbcommon       the licence of the libxkbcommon linked into the runtimes
#   $LIBDIR/titania/VERSIONS                the versions of all of these (deps/VERSIONS)
#   $LIBDIR/titania/dxvk-nvapi/{x64,x32,layer}  Titania's own dxvk-nvapi (NVIDIA GPUs) and its licence
#   $LIBDIR/titania/d7vk/x32                Titania's own d7vk (Direct3D 3-7 for 32-bit programs) and its licence
#   $LIBDIR/titania/lsteamclient/<arch>-{windows,unix}  Titania's own lsteamclient (Steam client bridge) and its licence
#   $DATADIR/applications/titania.desktop   MIME handler (hidden from menus): double-click on .exe,
#                                           .msi, .lnk, .bat runs `titania --open FILE`
#   $LIBDIR/titania/install-manifest        every installed path (one per line, without DESTDIR);
#                                           directories the install owns end in "/"
#
# The manifest is what uninstall removes, nothing else: per-user data stays (prefixes under
# ~/.local/share/titania, the image cache under ~/.cache/titania/images). Uninstall prints how to
# remove the image cache (`titania --clean-cache`) instead of deleting it.
#
# Variables: DESTDIR, PREFIX (/usr/local), BINDIR, LIBDIR, DATADIR, BUILD (build), BUILD32 (build32),
# DEPS (deps), ALLOW_PARTIAL (0: every component above must be in DEPS; 1: install what is there, for development and
# tests: the rest falls back to the host's or an installed Proton's).
set -eu

cmd=${1:-}
die() { echo "install.sh: $*" >&2; exit 1; }
case ${PREFIX:-}${BINDIR:-}${LIBDIR:-}${DATADIR:-} in *"
"*) die "paths with newlines are not supported" ;; esac
strip_slashes() {
    p=$1
    while case $p in */) [ "$p" != / ] ;; *) false ;; esac; do p=${p%/}; done
    printf '%s' "$p"
}
xdg_exec_quote() {
    printf '%s' "$1" | sed -e 's/\\/\\\\\\\\/g' -e 's/"/\\\\"/g' -e 's/\$/\\\\$/g' -e 's/`/\\\\`/g' -e 's/%/%%/g'
}
PREFIX=$(strip_slashes "${PREFIX:-/usr/local}")
BINDIR=$(strip_slashes "${BINDIR:-${PREFIX%/}/bin}")
LIBDIR=$(strip_slashes "${LIBDIR:-${PREFIX%/}/lib}")
DATADIR=$(strip_slashes "${DATADIR:-${PREFIX%/}/share}")
DESTDIR=${DESTDIR:-}
BUILD=${BUILD:-build}
BUILD32=${BUILD32:-build32}
DEPS=${DEPS:-deps}
TTLIB=${LIBDIR%/}/titania
MANIFEST=$TTLIB/install-manifest

for p in "$PREFIX" "$BINDIR" "$LIBDIR" "$DATADIR"; do
    case $p in /*) ;; *) die "$p: PREFIX, BINDIR, LIBDIR and DATADIR must be absolute" ;; esac
done

# ---- install ----
tmpman=
add() { printf '%s\n' "$1" >>"$tmpman"; }
# a directory Titania owns (removed by uninstall when empty)
own_dir() {
    mkdir -p "$DESTDIR$1"
    add "$1/"
}
# file mode src dst: install src as dst (absolute, without DESTDIR)
file() {
    mkdir -p "$DESTDIR$(dirname "$3")"
    rm -f "$DESTDIR$3"
    cp "$2" "$DESTDIR$3"
    chmod "$1" "$DESTDIR$3"
    add "$3"
}
hardlink() {   # dst-of-an-installed-file dst: the same file under a second name
    rm -f "$DESTDIR$2"
    ln "$DESTDIR$1" "$DESTDIR$2"
    add "$2"
}
link() {   # target dst
    mkdir -p "$DESTDIR$(dirname "$2")"
    rm -f "$DESTDIR$2"
    ln -s "$1" "$DESTDIR$2"
    add "$2"
}
# a directory tree (DXVK, VKD3D-Proton builds): every file below src, under dst
tree() {   # src dst
    own_dir "$2"
    (cd "$1" && find . -type d | LC_ALL=C sort) | while IFS= read -r d; do
        [ "$d" = . ] && continue
        own_dir "$2/${d#./}"
    done
    (cd "$1" && find . -type f ! -name '.*' | LC_ALL=C sort) | while IFS= read -r f; do
        case $f in
            *.so|*.so.*) file 755 "$1/${f#./}" "$2/${f#./}" ;;
            *) file 644 "$1/${f#./}" "$2/${f#./}" ;;
        esac
    done
}

do_install() {
    [ -x "$BUILD/titania" ] || die "$BUILD/titania missing: run make first"
    [ -x "$BUILD/wine64-preloader" ] || die "$BUILD/wine64-preloader missing: run make first"
    missing=
    for c in dxvk/x64 vkd3d-proton/x64 vkd3d/x64 vkd3d/x86 ffmpeg/x86_64/VERSION ffmpeg/i386/VERSION lib/x86_64 lib/i386 fonts \
             lsteamclient/LICENSE; do
        [ -e "$DEPS/$c" ] || missing="$missing $c"
    done
    if [ -n "$missing" ]; then
        [ "${ALLOW_PARTIAL:-0}" = 1 ] || die "$DEPS lacks$missing: run make deps (ALLOW_PARTIAL=1 installs without them)"
        echo "install.sh: $DEPS lacks$missing (ALLOW_PARTIAL=1): those come from the host or an installed Proton" >&2
    fi
    if [ -f "$DESTDIR$MANIFEST" ]; then
        # an earlier install: remove what it installed so renamed files do not linger
        do_uninstall quiet
    fi
    tmpman=$(mktemp)
    trap 'rm -f "$tmpman"' EXIT
    own_dir "$TTLIB"
    own_dir "$TTLIB/x86_64"
    own_dir "$TTLIB/x86_64/lib"
    own_dir "$TTLIB/x86_64/lib/wine"
    own_dir "$TTLIB/x86_64/lib/wine/x86_64-unix"
    own_dir "$TTLIB/x86_64/wine"
    own_dir "$TTLIB/x86_64/wine/x86_64-unix"
    own_dir "$TTLIB/x86_64/x86_64-unix"
    file 755 "$BUILD/titania" "$TTLIB/x86_64/titania"
    file 755 "$BUILD/ntdll.so" "$TTLIB/x86_64/ntdll.so"
    hardlink "$TTLIB/x86_64/ntdll.so" "$TTLIB/x86_64/lib/wine/x86_64-unix/ntdll.so"
    hardlink "$TTLIB/x86_64/ntdll.so" "$TTLIB/x86_64/wine/x86_64-unix/ntdll.so"
    hardlink "$TTLIB/x86_64/ntdll.so" "$TTLIB/x86_64/x86_64-unix/ntdll.so"
    core_win=
    if [ -d "$BUILD/lib/wine/x86_64-windows" ]; then core_win="$BUILD/lib/wine/x86_64-windows"
    elif [ -d "$BUILD/wine/x86_64-windows" ]; then core_win="$BUILD/wine/x86_64-windows"
    elif [ -d "$BUILD/x86_64-windows" ]; then core_win="$BUILD/x86_64-windows"; fi
    if [ -n "$core_win" ]; then
        own_dir "$TTLIB/x86_64/lib/wine/x86_64-windows"
        own_dir "$TTLIB/x86_64/wine/x86_64-windows"
        own_dir "$TTLIB/x86_64/x86_64-windows"
        for d in ntdll.dll kernel32.dll kernelbase.dll; do
            file 644 "$core_win/$d" "$TTLIB/x86_64/lib/wine/x86_64-windows/$d"
            hardlink "$TTLIB/x86_64/lib/wine/x86_64-windows/$d" "$TTLIB/x86_64/wine/x86_64-windows/$d"
            hardlink "$TTLIB/x86_64/lib/wine/x86_64-windows/$d" "$TTLIB/x86_64/x86_64-windows/$d"
        done
    fi
    file 755 "$BUILD/wine64-preloader" "$TTLIB/x86_64/wine64-preloader"
    hardlink "$TTLIB/x86_64/titania" "$TTLIB/x86_64/wine64"
    if [ -x "$BUILD32/titania" ]; then
        [ -x "$BUILD32/wine-preloader" ] || die "$BUILD32/wine-preloader missing: run make all32 first"
        own_dir "$TTLIB/i386"
        own_dir "$TTLIB/i386/i386-unix"
        file 755 "$BUILD32/titania" "$TTLIB/i386/titania"
        file 755 "$BUILD32/ntdll.so" "$TTLIB/i386/ntdll.so"
        hardlink "$TTLIB/i386/ntdll.so" "$TTLIB/i386/i386-unix/ntdll.so"
        file 755 "$BUILD32/wine-preloader" "$TTLIB/i386/wine-preloader"
        hardlink "$TTLIB/i386/titania" "$TTLIB/i386/wine"
        hardlink "$TTLIB/x86_64/wine64-preloader" "$TTLIB/i386/wine64-preloader"
        hardlink "$TTLIB/x86_64/titania" "$TTLIB/i386/wine64"
    else
        echo "install.sh: $BUILD32/titania not built (make all32): 32-bit programs will not run" >&2
    fi
    link "$TTLIB/x86_64/titania" "${BINDIR%/}/titania"
    # the desktop's handler for Windows programs and shortcuts (the MIME types of shared-mime-info)
    desktop=$(mktemp)
    exec_bin=$(xdg_exec_quote "${BINDIR%/}/titania")
    printf '%s\n' '[Desktop Entry]' 'Type=Application' 'Name=Titania' 'GenericName=Windows program runner' \
        'Comment=Run Windows programs and shortcuts on Wayland' "Exec=\"$exec_bin\" --open %f" \
        'Icon=titania' 'Terminal=false' 'StartupNotify=false' 'NoDisplay=true' \
        'MimeType=application/x-ms-dos-executable;application/vnd.microsoft.portable-executable;application/x-dosexec;application/x-msdownload;application/x-msdos-program;application/x-ms-ne-executable;application/x-msi;application/x-ms-shortcut;application/x-bat;' \
        >"$desktop"
    file 644 "$desktop" "${DATADIR%/}/applications/titania.desktop"
    rm -f "$desktop"
    if [ -f "assets/titania-icon.svg" ]; then file 644 "assets/titania-icon.svg" "${DATADIR%/}/icons/hicolor/scalable/apps/titania.svg"; fi
    if [ -f "assets/titania-icon-512.png" ]; then file 644 "assets/titania-icon-512.png" "${DATADIR%/}/icons/hicolor/512x512/apps/titania.png"; fi
    # Titania's own components (packaging/deps.sh), found by the runtime at ../<name> (src/proton.cpp tt_bundled_path);
    # tree skips the build scripts' dot files (.stamp, .commit, ...)
    for c in dxvk vkd3d-proton vkd3d lib fonts; do if [ -d "$DEPS/$c" ]; then tree "$DEPS/$c" "$TTLIB/$c"; fi; done
    for a in x86_64 i386; do
        if [ -f "$DEPS/ffmpeg/$a/VERSION" ]; then own_dir "$TTLIB/ffmpeg"; tree "$DEPS/ffmpeg/$a" "$TTLIB/ffmpeg/$a"; fi
    done
    if [ -f "$DEPS/openssl/LICENSE.txt" ]; then file 644 "$DEPS/openssl/LICENSE.txt" "$TTLIB/LICENSE.openssl"; fi
    if [ -f "$DEPS/xkbcommon/LICENSE" ]; then file 644 "$DEPS/xkbcommon/LICENSE" "$TTLIB/LICENSE.xkbcommon"; fi
    if [ -f "$DEPS/VERSIONS" ]; then file 644 "$DEPS/VERSIONS" "$TTLIB/VERSIONS"; fi
    # dxvk-nvapi (with its MIT licence), found at ../dxvk-nvapi
    if [ -f "$DEPS/dxvk-nvapi/x64/nvapi64.dll" ]; then
        tree "$DEPS/dxvk-nvapi" "$TTLIB/dxvk-nvapi"
    else
        echo "install.sh: $DEPS/dxvk-nvapi missing (make deps): NVAPI (DLSS, Reflex) needs an installed Proton" >&2
    fi
    # d7vk (with its Zlib licence), found by the runtime at ../d7vk; without it ddraw is the builtin's alone
    if [ -f "$DEPS/d7vk/x32/ddraw.dll" ]; then
        tree "$DEPS/d7vk" "$TTLIB/d7vk"
    else
        echo "install.sh: $DEPS/d7vk missing (make deps): Direct3D 3-7 needs an installed Proton's d7vk" >&2
    fi
    # lsteamclient (with its licence), found by the runtime at ../lsteamclient before an installed Proton's
    if [ -f "$DEPS/lsteamclient/LICENSE" ]; then tree "$DEPS/lsteamclient" "$TTLIB/lsteamclient"; fi
    add "$MANIFEST"
    mkdir -p "$DESTDIR$TTLIB"
    cp "$tmpman" "$DESTDIR$MANIFEST"
    chmod 644 "$DESTDIR$MANIFEST"
    if [ -z "$DESTDIR" ]; then
        if command -v update-desktop-database >/dev/null 2>&1; then
            update-desktop-database -q "$DATADIR/applications" 2>/dev/null || true
        fi
        if command -v gtk-update-icon-cache >/dev/null 2>&1; then
            gtk-update-icon-cache -q -t -f "$DATADIR/icons/hicolor" 2>/dev/null || true
        fi
    fi
    echo "installed Titania into ${DESTDIR}$PREFIX ($(wc -l <"$DESTDIR$MANIFEST") entries, manifest $MANIFEST)"
}

# ---- uninstall ----
do_uninstall() {
    quiet=${1:-}
    [ -f "$DESTDIR$MANIFEST" ] || die "no manifest at $DESTDIR$MANIFEST: nothing installed with PREFIX=$PREFIX LIBDIR=$LIBDIR"
    # every line must be an absolute path without "." or ".." components: checked for all lines
    # before anything is removed
    while IFS= read -r p; do
        case $p in
            "") ;;
            */../*|*/..|*/./*|*/.|*//*) die "manifest line '$p' refused" ;;
            /*) ;;
            *) die "manifest line '$p' refused" ;;
        esac
    done <"$DESTDIR$MANIFEST"
    dirs=$(mktemp)
    # files first
    while IFS= read -r p; do
        case $p in
            "") ;;
            */) printf '%s\n' "$p" >>"$dirs" ;;
            *) rm -f "$DESTDIR$p" ;;
        esac
    done <"$DESTDIR$MANIFEST"
    # then the directories it owns, deepest first, only when empty
    LC_ALL=C sort -r "$dirs" | while IFS= read -r d; do rmdir "$DESTDIR${d%/}" 2>/dev/null || true; done
    rm -f "$dirs"
    # clean up icon theme dirs created during install if now empty
    for d in "$DATADIR/icons/hicolor/scalable/apps" "$DATADIR/icons/hicolor/scalable" \
             "$DATADIR/icons/hicolor/512x512/apps" "$DATADIR/icons/hicolor/512x512" \
             "$DATADIR/icons/hicolor" "$DATADIR/icons"; do
        rmdir "$DESTDIR$d" 2>/dev/null || true
    done
    [ -n "$quiet" ] && return 0
    echo "removed Titania from ${DESTDIR}$PREFIX"
    cache=${XDG_CACHE_HOME:-${HOME:-}/.cache}/titania/images
    if [ -d "$cache" ]; then
        size=$(du -sh "$cache" 2>/dev/null | cut -f1)
        echo "kept the image cache $cache (${size:-?}): remove it with 'rm -rf $cache'"
        echo "  (or run 'titania --clean-cache' before uninstalling; other users have their own cache)"
    fi
    echo "kept prefixes and settings under ${XDG_DATA_HOME:-~/.local/share}/titania"
    if [ -z "$DESTDIR" ]; then
        if command -v update-desktop-database >/dev/null 2>&1; then
            update-desktop-database -q "$DATADIR/applications" 2>/dev/null || true
        fi
        if [ -d "$DATADIR/icons/hicolor" ] && command -v gtk-update-icon-cache >/dev/null 2>&1; then
            gtk-update-icon-cache -q -t -f "$DATADIR/icons/hicolor" 2>/dev/null || true
        fi
    fi
    # menu entries made for Windows shortcuts (titania --sync-shortcuts) point at the runtime just
    # removed: the per-user sweep removes them (now for this user, at the next login for others)
    sweep=${XDG_DATA_HOME:-${HOME:-}/.local/share}/titania/shortcut-sweep.sh
    if [ -z "$DESTDIR" ] && [ -f "$sweep" ]; then sh "$sweep" && echo "removed your menu entries of Windows shortcuts whose runtime is gone"; fi
    echo "menu entries of Windows shortcuts go away at each user's next login (or now: sh ~/.local/share/titania/shortcut-sweep.sh)"
}

case $cmd in
    install) do_install ;;
    uninstall) do_uninstall ;;
    *) die "usage: install.sh install|uninstall" ;;
esac
