#!/bin/sh
# Titania's own copies of the host libraries whose ABI differs between distributions and Steam runtimes,
# for x86_64 and i386, built from pinned, sha256-checked release tarballs:
#
#   packaging/corelibs.sh OUTDIR [COMPONENT...]   (default: openssl xkbcommon icu libxml2 libxslt libjpeg-turbo fonts)
#
#   openssl        OUTDIR/openssl/{x86_64,i386}/lib/lib{ssl,crypto}.a, OUTDIR/openssl/include, LICENSE.txt:
#                  static, linked into the runtime; the legacy provider is inside libcrypto.a (no-module), so
#                  OSSL_PROVIDER_load(NULL, "legacy") needs no host ossl-modules/legacy.so
#   xkbcommon      OUTDIR/xkbcommon/{x86_64,i386}/lib/libxkbcommon.a, OUTDIR/xkbcommon/include, LICENSE: static, linked
#                  into the runtime (hosts without lib32-libxkbcommon); keymap data from the host's /usr/share/X11/xkb
#   icu            OUTDIR/lib/{x86_64,i386}/libicu{uc,i18n,data}.so.78, OUTDIR/include/unicode: libstdc++ linked in
#                  and hidden (src/hostlibs.cpp: nothing loaded into a game may pull in libstdc++.so, EAC)
#   libxml2        OUTDIR/lib/<arch>/libxml2.so.16, OUTDIR/include/libxml2
#   libxslt        OUTDIR/lib/<arch>/libxslt.so.1 (needs this libxml2: build libxml2 first), OUTDIR/include/libxslt
#   libjpeg-turbo  OUTDIR/lib/<arch>/libturbojpeg.so.0 (src/wic_codecs.cpp dlopens it, no headers needed)
#   fonts          OUTDIR/fonts/Liberation{Sans,Serif,Mono}-*.ttf (metric-compatible Arial, Times New Roman, Courier New)
#
# Every shared library is one file named by its soname, stripped, with RUNPATH $ORIGIN (they find each other in
# their directory), no text relocations and no libstdc++.so; licences are OUTDIR/lib/LICENSE.<component>*,
# OUTDIR/{openssl/LICENSE.txt,xkbcommon/LICENSE,fonts/LICENSE}. Built on the host: the libraries need the host's glibc or
# newer. OUTDIR gets only fonts, lib, include, openssl and xkbcommon; the bookkeeping is in OUTDIR/.work/corelibs ($st
# below): downloads in CORELIBS_CACHE (default $st/cache: put the tarballs there to build offline),
# $st/stamp.<component> (rebuilt when it differs from this script's sha256: the pins and recipes are all here),
# $st/files.<component> (its files) and $st/VERSIONS (what OUTDIR has; packaging/deps.sh copies it into deps/VERSIONS).
# JOBS (default: all cores) parallel jobs. Needs gcc/g++ with multilib (-m32) and static libstdc++ for both (ICU), binutils
# (readelf, strip), perl, make, cmake, meson, ninja, bison, curl, xz; nasm for libjpeg-turbo's SIMD code (without it
# the C code: correct, slower).
# Security: bump the pins when the upstream point releases ship (OpenSSL 4.1.x, ICU 78.x, libxml2 2.15.x, ...).
set -eu
OPENSSL_VERSION=4.1.1
OPENSSL_URL=https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/openssl-$OPENSSL_VERSION.tar.gz
OPENSSL_SHA256=cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62
XKBCOMMON_VERSION=1.13.3
XKBCOMMON_URL=https://github.com/xkbcommon/libxkbcommon/archive/refs/tags/xkbcommon-$XKBCOMMON_VERSION.tar.gz
XKBCOMMON_SHA256=b50339154ec5351fe985cfa874cd3367e1e656b2688a1f23f3ed856fbb94d6f2
ICU_VERSION=78.3
ICU_URL=https://github.com/unicode-org/icu/releases/download/release-$ICU_VERSION/icu4c-$ICU_VERSION-sources.tgz
ICU_SHA256=3a2e7a47604ba702f345878308e6fefeca612ee895cf4a5f222e7955fabfe0c0
LIBXML2_VERSION=2.15.4
LIBXML2_URL=https://download.gnome.org/sources/libxml2/2.15/libxml2-$LIBXML2_VERSION.tar.xz
LIBXML2_SHA256=98087fd181d9070724f3fbc65c7377db03038eb92bd882374daff44940138821
LIBXSLT_VERSION=1.1.45
LIBXSLT_URL=https://download.gnome.org/sources/libxslt/1.1/libxslt-$LIBXSLT_VERSION.tar.xz
LIBXSLT_SHA256=9acfe68419c4d06a45c550321b3212762d92f41465062ca4ea19e632ee5d216e
LIBJPEG_TURBO_VERSION=3.2.1
LIBJPEG_TURBO_URL=https://github.com/libjpeg-turbo/libjpeg-turbo/releases/download/$LIBJPEG_TURBO_VERSION/libjpeg-turbo-$LIBJPEG_TURBO_VERSION.tar.gz
LIBJPEG_TURBO_SHA256=c27ad72a68da151177929aa969ae773a2da5ac2af9ce946079314fdac8cece7f
LIBERATION_VERSION=2.1.5
LIBERATION_URL=https://github.com/liberationfonts/liberation-fonts/files/7261482/liberation-fonts-ttf-$LIBERATION_VERSION.tar.gz
LIBERATION_SHA256=7191c669bf38899f73a2094ed00f7b800553364f90e2637010a69c0e268f25d0

top=$(cd "$(dirname "$0")/.." && pwd)
. "$top/packaging/build-conf.sh"
out=${1:?usage: corelibs.sh OUTDIR [openssl xkbcommon icu libxml2 libxslt libjpeg-turbo fonts]}
shift
[ $# -gt 0 ] || set -- openssl xkbcommon icu libxml2 libxslt libjpeg-turbo fonts
mkdir -p "$out"
out=$(cd "$out" && pwd)
st=$out/.work/corelibs
cache=${CORELIBS_CACHE:-$st/cache}
mkdir -p "$st" "$cache"
jobs=${JOBS:-$(nproc 2>/dev/null || echo 1)}
stamp="$(sha256sum <"$0" | cut -d' ' -f1) $TT_BUILD_CONF_SIG"
unset CFLAGS CXXFLAGS CPPFLAGS LDFLAGS   # the host's (makepkg's) flags are for 64-bit code; each build sets its own

die() { echo "corelibs.sh: $*" >&2; exit 1; }
# built C: OUTDIR has component C from this version of the script
built() { [ "$(cat "$st/stamp.$1" 2>/dev/null)" = "$stamp" ]; }
# run CMD...: into the component's log, its tail on failure
run() { "$@" >>"$log" 2>&1 || { tail -n 30 "$log" >&2; die "$c: $1 failed (log $log)"; }; }
# unpack URL SHA256: the tarball, downloaded once into the cache and checked every time, unpacked into $src
unpack() {
    f=$cache/${1##*/}
    [ -f "$f" ] || { curl -sSfL -o "$f.part" "$1" && mv -f "$f.part" "$f"; } || die "cannot download $1"
    # a corrupt or truncated download goes, so the next run fetches it again
    echo "$2  $f" | sha256sum -c --quiet - >/dev/null 2>&1 || { rm -f "$f"; die "checksum mismatch: $1 (expected $2)"; }
    src=$w/src
    rm -rf "$src"
    mkdir -p "$src"
    tar -C "$src" --strip-components=1 -xf "$f"
}
# arch A: compiler and configure settings for A, its build dir $b and install root $i (both fresh)
arch() {
    a=$1 b=$w/build-$1 i=$w/inst-$1
    case $a in
        x86_64) cc=gcc cxx=g++ host=x86_64-pc-linux-gnu march=$MARCH_X64 ;;
        i386) cc='gcc -m32' cxx='g++ -m32' host=i686-pc-linux-gnu march=$MARCH_I386 ;;
    esac
    rm -rf "$b" "$i"
    mkdir -p "$b" "$i"
}
# autotools ARGS...: configure $src out of tree (with $ldflags), make and install into $i
# RUNPATH $ORIGIN from an ld response file: no make, libtool or pkgdata (system()) level can expand the $ in it;
# libgcc linked in (gcc's i386 links record libgcc_s.so.1 even when nothing in it is used)
autotools() {
    echo '-rpath=$ORIGIN --enable-new-dtags' >"$w/rpath.ld"
    (cd "$b" && run env CC="$cc" CXX="$cxx" CFLAGS="$OPT_LEVEL -march=$march -fno-lto" CXXFLAGS="$OPT_LEVEL -march=$march -fno-lto" \
        LDFLAGS="$ldflags -fno-lto -static-libgcc -Wl,--as-needed -Wl,@$w/rpath.ld" \
        "$src/configure" --host="$host" --prefix=/usr --libdir=/usr/lib --sysconfdir=/etc "$@" &&
     run make -j"$jobs" && run make install DESTDIR="$i")
}
# headers DIR DEST: the first architecture's headers go to $s/DEST, the next one's must be the same (one include dir)
headers() {
    if [ -d "$s/$2" ]; then diff -r "$1" "$s/$2" >/dev/null || die "$c: headers in $1 differ between architectures"
    else mkdir -p "$s/${2%/*}" && cp -r "$1" "$s/$2"; fi
}
# libs NAME...: $i/usr/lib/NAME.so into $s/lib/$a under its soname, stripped and checked
libs() {
    mkdir -p "$s/lib/$a"
    case $a in x86_64) class=ELF64 ;; *) class=ELF32 ;; esac
    for l in "$@"; do
        n=$(readelf -d "$i/usr/lib/$l.so" | sed -n 's/.*(SONAME).*\[\(.*\)\]/\1/p')
        [ -n "$n" ] || die "$l.so ($a) has no soname"
        cp -L "$i/usr/lib/$l.so" "$s/lib/$a/$n"
        strip --strip-unneeded "$s/lib/$a/$n"
        readelf -h "$s/lib/$a/$n" | grep -q "Class: *$class\$" || die "$n ($a) is not $class"
        d=$(readelf -d "$s/lib/$a/$n")
        case $d in
            *TEXTREL*) die "$n ($a) has text relocations" ;;
            *'libstdc++'*) die "$n ($a) needs libstdc++.so" ;;
            *libgcc_s*) die "$n ($a) needs libgcc_s.so" ;;
        esac
        printf '%s\n' "$d" | grep -q 'RUNPATH.*\[\$ORIGIN\]' || die "$n ($a) has no RUNPATH \$ORIGIN"
    done
}

build_openssl() {
    unpack "$OPENSSL_URL" "$OPENSSL_SHA256"
    for t in x86_64:linux-x86_64 i386:linux-x86; do
        arch "${t%%:*}"
        # asm on both: OpenSSL's x86 perlasm is position-independent with -fPIC (checked below: no TEXTREL in a PIE)
        # static archive linked into titania: always -fno-lto to avoid GCC/Clang LTO bitcode mismatch
        (cd "$b" && run env CC=gcc perl "$w/src/Configure" "${t#*:}" no-shared no-module enable-legacy no-tests no-apps \
            no-docs -fPIC "$OPT_LEVEL" "-march=$march" -fno-lto --prefix=/usr --libdir=lib --openssldir=/etc/ssl &&
         run make -j"$jobs" && run make install_dev DESTDIR="$i")
        mkdir -p "$s/openssl/$a/lib"
        cp "$i/usr/lib/libssl.a" "$i/usr/lib/libcrypto.a" "$s/openssl/$a/lib/"
        # the legacy provider is built in: a legacy-only digest works without any module file
        cat >"$b/legacy.c" <<'EOF'
#include <openssl/evp.h>
#include <openssl/provider.h>
int main(void) { return !(OSSL_PROVIDER_load(NULL, "legacy") && EVP_MD_fetch(NULL, "MD4", NULL)); }
EOF
        run $cc -fPIE -pie -I"$i/usr/include" -o "$b/legacy" "$b/legacy.c" "$i/usr/lib/libcrypto.a" \
            $(sed -n 's/^Libs.private: *//p' "$i/usr/lib/pkgconfig/libcrypto.pc")
        ! readelf -d "$b/legacy" | grep -q TEXTREL || die "libcrypto.a ($a) has text relocations"
        "$b/legacy" || die "libcrypto.a ($a): OSSL_PROVIDER_load(NULL, \"legacy\") failed"
        # the one per-architecture header: a wrapper below picks it
        mv "$i/usr/include/openssl/configuration.h" "$w/configuration-$a.h"
        headers "$i/usr/include" openssl/include
    done
    mv "$w"/configuration-*.h "$s/openssl/include/openssl/"
    printf '%s\n' '#if defined(__x86_64__)' '#include <openssl/configuration-x86_64.h>' '#elif defined(__i386__)' \
        '#include <openssl/configuration-i386.h>' '#else' '#error "no OpenSSL configuration for this architecture"' '#endif' \
        >"$s/openssl/include/openssl/configuration.h"
    cp "$w/src/LICENSE.txt" "$s/openssl/LICENSE.txt"
}

build_xkbcommon() {
    unpack "$XKBCOMMON_URL" "$XKBCOMMON_SHA256"
    for a in x86_64 i386; do
        arch "$a"
        # no pkg-config: nothing from the host's (64-bit) .pc files; static archive always -fno-lto
        run env CC="$cc" CFLAGS="$OPT_LEVEL -march=$march -fno-lto -DNDEBUG" LDFLAGS=-fno-lto PKG_CONFIG_LIBDIR= PKG_CONFIG_PATH= \
            meson setup "$b" "$src" --prefix=/usr --buildtype=plain -Db_lto=false \
            --default-library=static -Db_staticpic=true -Denable-x11=false -Denable-wayland=false -Denable-docs=false \
            -Denable-tools=false -Denable-bash-completion=false -Denable-xkbregistry=false \
            -Dxkb-config-root=/usr/share/X11/xkb -Dx-locale-root=/usr/share/X11/locale
        run ninja -C "$b" -j "$jobs" libxkbcommon.a
        case $a in x86_64) class=ELF64 ;; *) class=ELF32 ;; esac
        [ "$(readelf -h "$b/libxkbcommon.a" | sed -n 's/^ *Class: *//p' | sort -u)" = "$class" ] || die "libxkbcommon.a ($a) is not $class"
        mkdir -p "$s/xkbcommon/$a/lib"
        cp "$b/libxkbcommon.a" "$s/xkbcommon/$a/lib/"
        # a keymap compiles (no data files needed) in a PIE without text relocations
        cat >"$b/keymap.c" <<'EOF'
#include <xkbcommon/xkbcommon.h>
int main(void) {
    struct xkb_context *c = xkb_context_new(XKB_CONTEXT_NO_DEFAULT_INCLUDES | XKB_CONTEXT_NO_ENVIRONMENT_NAMES);
    struct xkb_keymap *k = c ? xkb_keymap_new_from_string(c, "xkb_keymap { xkb_keycodes { <AC01> = 38; }; xkb_types { };"
        " xkb_compat { }; xkb_symbols { key <AC01> { [ a ] }; }; };", XKB_KEYMAP_FORMAT_TEXT_V1, XKB_KEYMAP_COMPILE_NO_FLAGS) : 0;
    const xkb_keysym_t *s;
    return !(k && xkb_keymap_key_get_syms_by_level(k, 38, 0, 0, &s) == 1 && s[0] == XKB_KEY_a);
}
EOF
        run $cc -fPIE -pie -I"$src/include" -o "$b/keymap" "$b/keymap.c" "$b/libxkbcommon.a"
        ! readelf -d "$b/keymap" | grep -q TEXTREL || die "libxkbcommon.a ($a) has text relocations"
        "$b/keymap" || die "libxkbcommon.a ($a): a keymap does not compile"
    done
    mkdir -p "$s/xkbcommon/include/xkbcommon"
    cp "$src"/include/xkbcommon/xkbcommon*.h "$s/xkbcommon/include/xkbcommon/"
    cp "$src/LICENSE" "$s/xkbcommon/LICENSE"
}

build_icu() {
    unpack "$ICU_URL" "$ICU_SHA256"
    src=$src/source
    # libstdc++ linked in, its symbols not exported
    ldflags='-static-libstdc++ -Wl,--exclude-libs,ALL'
    for a in x86_64 i386; do
        # i386 uses the x86_64 build's tools (genrb, pkgdata): built first, kept until here
        cross=
        [ "$a" = i386 ] && cross=--with-cross-build=$w/build-x86_64
        arch "$a"
        autotools --disable-samples --disable-tests --disable-extras --disable-layoutex --disable-icuio \
            --disable-static --enable-shared $cross
        libs libicudata libicuuc libicui18n
        headers "$i/usr/include/unicode" include/unicode
    done
    cp "$w/src/LICENSE" "$s/lib/LICENSE.icu"
}

build_libxml2() {
    unpack "$LIBXML2_URL" "$LIBXML2_SHA256"
    for a in x86_64 i386; do
        arch "$a"
        # all XML features (libxml2's defaults); no zlib: MSXML never decompresses input, 2.15 has it off by default
        autotools --disable-static --enable-shared --without-python --without-icu --without-zlib
        libs libxml2
        headers "$i/usr/include/libxml2" include/libxml2
    done
    cp "$w/src/Copyright" "$s/lib/LICENSE.libxml2"
}

build_libxslt() {
    built libxml2 || die "libxslt needs this script's libxml2 in $out: build libxml2 first"
    unpack "$LIBXSLT_URL" "$LIBXSLT_SHA256"
    for a in x86_64 i386; do
        arch "$a"
        # against the bundled libxml2 only (a link name for -lxml2), never the host's
        mkdir -p "$b/xml2"
        ln -s "$out/lib/$a/libxml2.so.16" "$b/xml2/libxml2.so"
        autotools --disable-static --enable-shared --without-python --without-crypto --without-plugins \
            LIBXML_CFLAGS="-I$out/include/libxml2" LIBXML_LIBS="-L$b/xml2 -lxml2"
        libs libxslt
        readelf -d "$s/lib/$a/libxslt.so.1" | grep -q 'NEEDED.*\[libxml2\.so\.16\]' || die "libxslt.so.1 ($a) does not need libxml2.so.16"
        headers "$i/usr/include/libxslt" include/libxslt
    done
    cp "$w/src/Copyright" "$s/lib/LICENSE.libxslt"
}

build_libjpeg_turbo() {
    unpack "$LIBJPEG_TURBO_URL" "$LIBJPEG_TURBO_SHA256"
    # its CMakeLists sets the install RPATH to the libdir whatever the caller says (libs() checks the result)
    sed -i 's/set(CMAKE_INSTALL_RPATH ${CMAKE_INSTALL_FULL_LIBDIR})/set(CMAKE_INSTALL_RPATH "$ORIGIN")/' "$src/CMakeLists.txt"
    # shortcut: SIMD only when nasm is installed (libjpeg-turbo's own fallback); require it (REQUIRE_SIMD) once
    # every build host has nasm
    for a in x86_64 i386; do
        arch "$a"
        set -- -DCMAKE_BUILD_TYPE=Release "-DCMAKE_C_FLAGS=$OPT_LEVEL -march=$march -fno-lto" -DCMAKE_C_FLAGS_RELEASE=-DNDEBUG
        [ "$a" = i386 ] && set -- "$@" -DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR=i386
        run env CC="$cc" cmake -S "$w/src" -B "$b" "$@" -DCMAKE_INSTALL_PREFIX=/usr -DCMAKE_INSTALL_LIBDIR=lib \
            "-DCMAKE_SHARED_LINKER_FLAGS=-fno-lto -static-libgcc -Wl,--as-needed -Wl,--enable-new-dtags" \
            -DENABLE_STATIC=OFF -DENABLE_SHARED=ON -DWITH_TURBOJPEG=ON -DWITH_JAVA=OFF
        run cmake --build "$b" -j "$jobs"
        run env DESTDIR="$i" cmake --install "$b"
        libs libturbojpeg
    done
    cp "$w/src/LICENSE.md" "$s/lib/LICENSE.libjpeg-turbo"
    cp "$w/src/README.ijg" "$s/lib/LICENSE.libjpeg-turbo.ijg"   # the IJG licence LICENSE.md refers to
}

build_fonts() {
    unpack "$LIBERATION_URL" "$LIBERATION_SHA256"
    mkdir -p "$s/fonts"
    cp "$w/src"/Liberation*.ttf "$w/src/LICENSE" "$s/fonts/"
}

# the build tools of the components still to build, checked before any download
need=
for c in "$@"; do
    ! built "$c" || continue
    case $c in
        openssl) need="$need perl make gcc m32 readelf" ;;
        xkbcommon) need="$need meson ninja bison gcc m32 readelf" ;;
        icu) need="$need make gcc g++ m32 static-libstdc++ readelf strip" ;;
        libxml2 | libxslt) need="$need make gcc m32 xz readelf strip" ;;
        libjpeg-turbo) need="$need cmake make gcc m32 readelf strip" ;;
    esac
    need="$need curl tar"
done
. "$(dirname "$0")/prereq.sh"
prereq_check corelibs.sh $need

for c in "$@"; do
    case $c in openssl | xkbcommon | icu | libxml2 | libxslt | libjpeg-turbo | fonts) ;; *) die "unknown component $c" ;; esac
    ! built "$c" || continue
    w=$st/$c s=$st/$c/stage log=$st/$c.log ldflags=
    rm -rf "$w" "$log"
    mkdir -p "$s"
    echo "corelibs: building $c (log $log)"
    "build_$(echo "$c" | tr - _)"
    # replace the component's previous files (its list) with the new ones
    if [ -f "$st/files.$c" ]; then (cd "$out" && xargs rm -f <"$st/files.$c"); fi
    (cd "$s" && find . ! -type d) >"$st/files.$c"
    cp -R "$s/." "$out/"
    echo "$stamp" >"$st/stamp.$c"
    rm -rf "$w" "$log"
done

# only what OUTDIR has from this script (a partial build keeps what an earlier run made)
{
    built openssl && printf 'OpenSSL %s (sha256 %s), Apache-2.0, static\n' "$OPENSSL_VERSION" "$OPENSSL_SHA256"
    built xkbcommon && printf 'libxkbcommon %s (sha256 %s), MIT, static\n' "$XKBCOMMON_VERSION" "$XKBCOMMON_SHA256"
    built icu && printf 'ICU %s (sha256 %s), Unicode-3.0\n' "$ICU_VERSION" "$ICU_SHA256"
    built libxml2 && printf 'libxml2 %s (sha256 %s), MIT\n' "$LIBXML2_VERSION" "$LIBXML2_SHA256"
    built libxslt && printf 'libxslt %s (sha256 %s), MIT\n' "$LIBXSLT_VERSION" "$LIBXSLT_SHA256"
    built libjpeg-turbo && printf 'libjpeg-turbo %s (sha256 %s), BSD-3-Clause AND IJG AND Zlib\n' "$LIBJPEG_TURBO_VERSION" "$LIBJPEG_TURBO_SHA256"
    built fonts && printf 'Liberation fonts %s (sha256 %s), OFL-1.1\n' "$LIBERATION_VERSION" "$LIBERATION_SHA256"
    :
} >"$st/VERSIONS"
echo "corelibs: $(tr '\n' ';' <"$st/VERSIONS") in $out"
