#!/bin/sh
# Wine's vkd3d (LGPL-2.1-or-later): its HLSL compiler behind D3DCompile/D3DCompile2/D3DDisassemble
# (libvkd3d-utils), built from the release tarball (sha256-checked) for 64- and 32-bit programs.
#
#   packaging/vkd3d.sh [OUTDIR] [ARCH]   ARCH: x64, x86 or all (default); OUTDIR defaults to deps/
#
# OUTDIR/vkd3d/{x64,x86}: libvkd3d-utils.so.1, libvkd3d-shader.so.1, libvkd3d.so.1 (named by soname,
# stripped, RUNPATH $ORIGIN: dlopen of libvkd3d-utils by full path finds its siblings with no host
# vkd3d, e.g. inside Steam's runtime), COPYING, LICENSE, LICENSE.SPIRV-Headers, VERSION, .stamp.
# WORKDIR (default OUTDIR/.work) keeps the downloads (a rebuild needs no network); an arch is rebuilt
# when its .stamp (tarballs, this script) changes.
# Self-contained: Vulkan headers from third_party/vulkan, SPIR-V headers from a pinned SPIRV-Headers
# release, Perl's JSON module (configure insists; make_spirv only decodes) from core JSON::PP.
# libvulkan.so.1 is dlopened at run time (only libvkd3d needs it; the compiler does not).
# Needs curl, gcc multilib (-m32 for x86), make, flex, bison, perl (5.14+), pkg-config.
set -eu
VKD3D_VERSION=2.1
VKD3D_URL=https://dl.winehq.org/vkd3d/source/vkd3d-$VKD3D_VERSION.tar.xz
VKD3D_SHA256=7510146aff2adfb4ae07ab890701a607e5ff7c66e57100cfc9f630ec92eeda6a
SPIRV_VERSION=vulkan-sdk-1.4.335.0
SPIRV_URL=https://github.com/KhronosGroup/SPIRV-Headers/archive/refs/tags/$SPIRV_VERSION.tar.gz
SPIRV_SHA256=1c47ca6342ebe86f57b46b8dbeb266fa655a1ca8e10d07e45370ff2d9c36312e

top=$(cd "$(dirname "$0")/.." && pwd)
. "$top/packaging/build-conf.sh"
out=${1:-$top/deps}
arches=${2:-all}
case $arches in all) arches='x64 x86' ;; x64|x86) ;; *) echo "usage: vkd3d.sh [OUTDIR] [x64|x86|all]" >&2; exit 1 ;; esac
mkdir -p "$out"
out=$(cd "$out" && pwd)
work=${WORKDIR:-$out/.work}
mkdir -p "$work"
work=$(cd "$work" && pwd)
jobs=${JOBS:-$(nproc 2>/dev/null || echo 1)}
stamp="$VKD3D_SHA256 spirv=$SPIRV_SHA256 $(sha256sum <"$0" | cut -d' ' -f1) $TT_BUILD_CONF_SIG"

fetch() {   # URL SHA256 FILE
    [ -f "$3" ] || { curl -sSfL -o "$3.part" "$1" && mv -f "$3.part" "$3"; } \
        || { echo "vkd3d.sh: download of $1 failed" >&2; exit 1; }
    echo "$2  $3" | sha256sum -c --quiet - || { rm -f "$3"; echo "vkd3d.sh: $3 checksum mismatch" >&2; exit 1; }
}

todo=
for a in $arches; do [ "$(cat "$out/vkd3d/$a/.stamp" 2>/dev/null)" = "$stamp" ] || todo="$todo $a"; done
[ -n "$todo" ] || exit 0
. "$top/packaging/prereq.sh"
case " $todo " in *" x86 "*) m32=m32 ;; *) m32= ;; esac
prereq_check vkd3d.sh curl tar xz gcc make flex bison perl pkg-config $m32

fetch "$VKD3D_URL" "$VKD3D_SHA256" "$work/vkd3d-$VKD3D_VERSION.tar.xz"
fetch "$SPIRV_URL" "$SPIRV_SHA256" "$work/SPIRV-Headers-$SPIRV_VERSION.tar.gz"
src=$work/vkd3d-src
rm -rf "$src"
mkdir -p "$src"
tar -C "$src" -xf "$work/vkd3d-$VKD3D_VERSION.tar.xz"
tar -C "$src" -xf "$work/SPIRV-Headers-$SPIRV_VERSION.tar.gz"
spirv=$src/SPIRV-Headers-$SPIRV_VERSION
src=$src/vkd3d-$VKD3D_VERSION
# `use JSON;` answered by core JSON::PP (no perl-json package needed)
mkdir -p "$work/perl5lib"
printf '%s\n' 'package JSON; use JSON::PP (); our @ISA = ("JSON::PP");' \
    'sub import { shift; unshift @_, "JSON::PP"; goto &{JSON::PP->can("import")} }' '1;' >"$work/perl5lib/JSON.pm"

for a in $todo; do
    case $a in
        x64) cc="${CC:-gcc}" march=$MARCH_X64; set -- CC="$cc" ;;
        x86) cc="${CC:-gcc} -m32" march=$MARCH_I386; set -- --host=i686-linux-gnu CC="$cc" ;;
    esac
    lto_c=$(tt_lto_flags "$cc" "$LTO" cflags)
    lto_ld=$(tt_lto_flags "$cc" "$LTO" ldflags)
    b=$work/vkd3d-build-$a
    log=$work/vkd3d-$a.log
    rm -rf "$b" "$work/vkd3d-new-$a"
    mkdir -p "$b" "$work/vkd3d-new-$a"
    # the host's (makepkg's) flags are for 64-bit code and may add LTO/debug: vkd3d gets only its own.
    # No --without-metal: it leaves am__fastdepOBJC undefined (configure fails); the probe fails on Linux.
    # No -DVKD3D_NO_TRACE_MESSAGES: 2.1 does not compile with it (TRACE_(ch)(...) vs. its TRACE_(ch, ...) stub).
    (cd "$b" && env -u CFLAGS -u CXXFLAGS -u LDFLAGS -u CPPFLAGS PKG_CONFIG_LIBDIR= PKG_CONFIG_PATH= \
        PERL5LIB="$work/perl5lib${PERL5LIB:+:$PERL5LIB}" \
        nice -n 10 "$src/configure" --prefix=/usr --libdir=/usr/lib --disable-static --disable-tests --disable-demos --disable-doxygen-doc \
        --without-spirv-tools --without-ncurses --without-xcb --without-opengl "$@" \
        CFLAGS="$OPT_LEVEL -march=$march${lto_c:+ $lto_c}" SONAME_LIBVULKAN=libvulkan.so.1 \
        LDFLAGS="${lto_ld:+$lto_ld }"'-static-libgcc -Wl,--as-needed -Wl,-rpath,\$$ORIGIN' \
        CPPFLAGS="-I$top/third_party/vulkan -I$spirv/include -DVKD3D_NO_DEBUG_MESSAGES" &&
     env -u CFLAGS -u CXXFLAGS -u LDFLAGS -u CPPFLAGS PERL5LIB="$work/perl5lib${PERL5LIB:+:$PERL5LIB}" \
        nice -n 10 make -j"$jobs" &&
     make install-libLTLIBRARIES DESTDIR="$b/inst") >"$log" 2>&1 \
        || { tail -n 30 "$log" >&2; echo "vkd3d.sh: $a build failed (log $log)" >&2; exit 1; }
    for l in vkd3d-utils vkd3d-shader vkd3d; do
        so=$(readelf -d "$b/inst/usr/lib/lib$l.so" | sed -n 's/.*(SONAME).*\[\(.*\)\]/\1/p')
        [ -n "$so" ] || { echo "vkd3d.sh: lib$l.so has no soname" >&2; exit 1; }
        f=$work/vkd3d-new-$a/$so
        cp -L "$b/inst/usr/lib/lib$l.so" "$f"
        strip --strip-unneeded "$f"
        ! readelf -d "$f" | grep -q TEXTREL || { echo "vkd3d.sh: $so has text relocations" >&2; exit 1; }
        ! readelf -d "$f" | grep -q libgcc_s || { echo "vkd3d.sh: $so needs libgcc_s.so" >&2; exit 1; }
        readelf -d "$f" | grep -q 'RUNPATH.*\[\$ORIGIN\]' || { echo "vkd3d.sh: $so has no RUNPATH \$ORIGIN" >&2; exit 1; }
    done
    for s in D3DCompile D3DCompile2 D3DDisassemble; do
        nm -D --defined-only "$work/vkd3d-new-$a/libvkd3d-utils.so.1" | grep -qE " $s(@|\$)" \
            || { echo "vkd3d.sh: libvkd3d-utils.so.1 does not export $s" >&2; exit 1; }
    done
    cp "$src/COPYING" "$src/LICENSE" "$work/vkd3d-new-$a/"
    cp "$spirv/LICENSE" "$work/vkd3d-new-$a/LICENSE.SPIRV-Headers"
    { printf 'vkd3d %s, LGPL-2.1-or-later (COPYING, LICENSE), %s\n' "$VKD3D_VERSION" "$a"
      printf 'source: %s (sha256 %s), unmodified, configured and built by packaging/vkd3d.sh of Titania\n' "$VKD3D_URL" "$VKD3D_SHA256"
      printf 'SPIR-V headers (build only): %s (sha256 %s), MIT (LICENSE.SPIRV-Headers)\n' "$SPIRV_URL" "$SPIRV_SHA256"; } \
        >"$work/vkd3d-new-$a/VERSION"
    echo "$stamp" >"$work/vkd3d-new-$a/.stamp"
    # the working copy stays until the new one is complete
    mkdir -p "$out/vkd3d"
    rm -rf "$out/vkd3d/$a" "$b"
    mv "$work/vkd3d-new-$a" "$out/vkd3d/$a"
done
rm -rf "$work/vkd3d-src" "$work/perl5lib"
