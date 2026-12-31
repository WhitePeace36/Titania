#!/bin/sh
# Build a Titania package for a single Linux distribution from the local tree.
#
#   sh packaging/build-pkg.sh <arch|fedora|debian> [--out DIR] [--deps DIR] [--clean-deps] [--clean-build] [--portable]
#
# Options:
#   --out DIR          Write the resulting package into DIR (default: build/pkg).
#   --deps DIR         Use/populate dependency cache in DIR (alias: --reuse-deps[=DIR]).
#   --clean-deps       Force a fresh deps rebuild into build/pkg/<distro>-deps.
#   --clean-build      Force a fresh runtime compile instead of reusing build objects.
#   --portable         Ignore build.conf.local (use tracked portable build.conf defaults).
set -eu

orig_pwd=$(pwd)
top=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
die() { echo "build-pkg.sh: $*" >&2; exit 1; }
usage() {
    echo "usage: sh packaging/build-pkg.sh <arch|fedora|debian> [--out DIR] [--deps DIR] [--clean-deps] [--clean-build] [--portable]" >&2
}

distro=
deps_dir=
out_dir=
clean_deps=0
clean_build=0
portable=0

while [ $# -gt 0 ]; do
    case $1 in
        arch|fedora|debian)
            [ -z "$distro" ] || die "multiple distros specified: $distro and $1"
            distro=$1 ;;
        --deps)
            [ $# -ge 2 ] || die "--deps requires a directory"
            shift
            [ -n "$1" ] || die "--deps requires a directory"
            deps_dir=$1 ;;
        --deps=*|--reuse-deps=*)
            deps_dir=${1#*=}
            [ -n "$deps_dir" ] || die "${1%%=*} requires a directory" ;;
        --reuse-deps) ;;
        --clean-deps)
            clean_deps=1 ;;
        --clean-build)
            clean_build=1 ;;
        --portable)
            portable=1 ;;
        --out)
            [ $# -ge 2 ] || die "--out requires a directory"
            shift
            [ -n "$1" ] || die "--out requires a directory"
            out_dir=$1 ;;
        --out=*)
            out_dir=${1#*=}
            [ -n "$out_dir" ] || die "--out requires a directory" ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            usage; die "unknown argument: $1" ;;
    esac
    shift
done

[ -n "$distro" ] || { usage; exit 1; }
if [ "$clean_deps" = 1 ] && [ -n "$deps_dir" ]; then
    die "--clean-deps cannot be combined with an explicit --deps directory"
fi

if [ "$portable" = 1 ]; then
    TT_BUILD_CONF_PORTABLE=1
    export TT_BUILD_CONF_PORTABLE
fi
. "$top/packaging/build-conf.sh"

resolve_path() {
    case $1 in
        /*) printf '%s' "$1" ;;
        *) printf '%s/%s' "$orig_pwd" "$1" ;;
    esac
}

rm_tree() {
    [ -e "$1" ] || [ -L "$1" ] || return 0
    rm -rf "$1" 2>/dev/null || { command -v podman >/dev/null 2>&1 && podman unshare rm -rf "$1"; }
}

deps_ready() {
    [ -f "$1/VERSIONS" ] || return 1
    [ "$(cat "$1/.build-conf" 2>/dev/null)" = "$TT_BUILD_CONF_SIG" ] || return 1
    for _d in ffmpeg dxvk vkd3d-proton vkd3d dxvk-nvapi d7vk lsteamclient lib include openssl xkbcommon fonts; do
        [ -d "$1/$_d" ] || return 1
    done
    for _f in dxvk/native/x86_64/libtitania_dxvk.so dxvk/native/i386/libtitania_dxvk.so \
              vkd3d-proton/native/x86_64/libtitania_vkd3d_proton.so vkd3d-proton/native/i386/libtitania_vkd3d_proton.so; do
        [ -f "$1/$_f" ] || return 1
    done
    _abi=none
    if [ -f "$top/include/titania_d3d_host.h" ]; then
        _abi=$(sha256sum <"$top/include/titania_d3d_host.h" | cut -d' ' -f1)
    fi
    for _c in dxvk vkd3d-proton; do
        _ph=$(sh "$top/packaging/apply-patches.sh" --hash "$top/patches/$_c") || return 1
        _st=$(cat "$1/$_c/.stamp" 2>/dev/null || true)
        case " $_st " in
            *" patches=$_ph abi=$_abi "*) ;;
            *) return 1 ;;
        esac
    done
}

local_version() {
    prefix=$1
    if git -C "$top" rev-parse --verify HEAD >/dev/null 2>&1; then
        printf '%sr%s.%s' "$prefix" \
            "$(git -C "$top" rev-list --count HEAD)" \
            "$(git -C "$top" rev-parse --short=7 HEAD)"
    else
        printf '%sr0.local' "$prefix"
    fi
}

if [ -n "$out_dir" ]; then
    out_dir=$(resolve_path "$out_dir")
else
    out_dir=$top/build/pkg
fi
mkdir -p "$out_dir"
out_dir=$(CDPATH= cd -- "$out_dir" && pwd -P)

jobs=${JOBS:-$(nproc 2>/dev/null || echo 1)}

stage_local_tree() {
    dst=$1
    rm_tree "$dst"
    mkdir -p "$dst"
    if git -C "$top" rev-parse --git-dir >/dev/null 2>&1; then
        # Copy tracked non-sparse + untracked non-ignored files from the working tree,
        # skipping deleted tracked files, .git, deps (even as a symlink), and build*/ dirs.
        flist=$dst.stage-files
        dlist=$dst.stage-del
        git -c core.quotePath=false -C "$top" ls-files -t -co --exclude-standard -- \
            ':(exclude).git' ':(exclude)deps' ':(exclude)build' ':(exclude)build32' \
            ':(exclude)build-*' ':(exclude)build32-*' \
            | sed -n 's/^[HhM?] //p' | LC_ALL=C sort -u >"$flist"
        git -c core.quotePath=false -C "$top" ls-files -d | LC_ALL=C sort -u >"$dlist"
        LC_ALL=C comm -23 "$flist" "$dlist" \
            | tar -C "$top" --format=posix --no-recursion --verbatim-files-from -cf - -T - \
            | tar -C "$dst" -xf -
        rm -f "$flist" "$dlist"
    else
        tar -C "$top" --format=posix \
            --exclude='./.git' \
            --exclude='./deps' \
            --exclude='./build' \
            --exclude='./build32' \
            --exclude='./build-*' \
            --exclude='./build32-*' \
            -cf - . | tar -C "$dst" -xf -
    fi
    if [ "$portable" = 1 ]; then
        rm -f "$dst/build.conf.local"
    elif [ -f "$top/build.conf.local" ]; then
        command cp -f "$top/build.conf.local" "$dst/build.conf.local"
    fi
    [ -f "$dst/Makefile" ] || die "failed to stage local source tree into $dst"
}

# Copy only runtime build artifacts (never tests/, pkg/, logs/, etc.), preserving nanosecond mtimes.
copy_build_artifacts() {
    _src=$1
    _dst=$2
    [ -d "$_src" ] || return 0
    mkdir -p "$_dst"
    find "$_src/" -maxdepth 1 -mindepth 1 \( \
        -type f \( -name '*.o' -o -name '*.d' -o -name '*.inc' -o -name '*.S' -o -name '*.hint' \
                   -o -name '.deps-mode' -o -name 'titania' -o -name 'ntdll.so' \
                   -o -name 'wine64-preloader' -o -name 'wine-preloader' -o -name 'wine64' -o -name 'wine' \) \
        -o -type d \( -name 'proto' -o -name 'glu' -o -name 'lib' -o -name 'wine' -o -name 'x86_64-unix' -o -name 'x86_64-windows' -o -name 'i386-unix' \) \
    \) -exec cp -a --reflink=auto -t "$_dst" -- {} +
}

build_dir_usable() {
    [ -f "$1/.deps-mode" ] || return 1
    case $(cat "$1/.deps-mode" 2>/dev/null) in
        '|||deps/'*) return 0 ;;
        *) return 1 ;;
    esac
}

# Seed dst_root/{build,build32} from a single coherent source per arch matching deps_dir.
seed_build_dir() {
    _dst_root=$1
    _cache_root=$2
    _use_local=$3
    _cache_ok=0
    if [ -f "$_cache_root/.deps-dir" ] && [ "$(cat "$_cache_root/.deps-dir" 2>/dev/null)" = "$deps_dir" ]; then
        _cache_ok=1
    fi
    if [ "$_use_local" = 1 ]; then
        if [ ! -d "$top/deps" ] || [ "$deps_dir" != "$(CDPATH= cd -- "$top/deps" && pwd -P)" ]; then
            _use_local=0
        fi
    fi
    for _b in build build32; do
        _c=$_cache_root/$_b
        _l=$top/$_b
        _pick=
        if [ "$_cache_ok" = 1 ] && build_dir_usable "$_c"; then
            _pick=$_c
        fi
        if [ "$_use_local" = 1 ] && build_dir_usable "$_l"; then
            if [ -z "$_pick" ]; then
                _pick=$_l
            elif [ -f "$_l/titania" ] && [ -f "$_c/titania" ]; then
                if [ "$_l/titania" -nt "$_c/titania" ]; then _pick=$_l; fi
            elif [ -f "$_l/titania" ]; then
                _pick=$_l
            elif [ ! -f "$_c/titania" ] && [ "$_l/.deps-mode" -nt "$_c/.deps-mode" ]; then
                _pick=$_l
            fi
        fi
        if [ -n "$_pick" ]; then
            copy_build_artifacts "$_pick" "$_dst_root/$_b"
        fi
    done
}

save_build_cache() {
    _src_root=$1
    _cache_root=$2
    _tmp="${_cache_root}.tmp.$$"
    rm_tree "$_tmp"
    for _b in build build32; do
        if build_dir_usable "$_src_root/$_b"; then
            copy_build_artifacts "$_src_root/$_b" "$_tmp/$_b"
        fi
    done
    if [ -d "$_tmp" ]; then
        printf '%s\n' "$deps_dir" >"$_tmp/.deps-dir"
        rm_tree "$_cache_root"
        command mv -f "$_tmp" "$_cache_root"
    fi
}

resolve_cached_deps() {
    default_dir=$1
    if [ "$clean_deps" = 1 ]; then
        deps_dir=$default_dir
        rm_tree "$deps_dir"
    elif [ -n "$deps_dir" ]; then
        deps_dir=$(resolve_path "$deps_dir")
    else
        deps_dir=$default_dir
    fi
    [ -d "$deps_dir" ] || mkdir -p "$deps_dir"
    deps_dir=$(CDPATH= cd -- "$deps_dir" && pwd -P)
}

build_arch() {
    command -v makepkg >/dev/null 2>&1 || die "makepkg not found: run on Arch Linux (or inside an archlinux container)"
    stage=$top/build/pkg/arch
    build_cache=$top/build/pkg/arch-build
    if [ "$clean_build" = 1 ]; then rm_tree "$build_cache"; fi
    rm_tree "$stage"
    mkdir -p "$stage"
    command cp -f "$top/packaging/arch/PKGBUILD" "$top/packaging/arch/titania.install" "$stage/"

    if [ "$clean_deps" = 0 ] && [ -z "$deps_dir" ] && deps_ready "$top/deps"; then
        deps_dir=$(CDPATH= cd -- "$top/deps" && pwd -P)
    else
        resolve_cached_deps "$top/build/pkg/arch-deps"
        if [ -w "$deps_dir" ]; then
            env -u CFLAGS -u CXXFLAGS -u LDFLAGS -u CPPFLAGS JOBS="$jobs" sh "$top/packaging/deps.sh" "$deps_dir"
        elif ! deps_ready "$deps_dir"; then
            die "read-only deps directory is incomplete or mismatched for $TT_BUILD_CONF_SIG: $deps_dir"
        fi
    fi

    stage_local_tree "$stage/src/titania"
    if [ "$clean_build" = 0 ] && [ "$clean_deps" = 0 ]; then seed_build_dir "$stage/src/titania" "$build_cache" 1; fi
    pkgver=$(local_version "")
    (cd "$stage" && \
        TITANIA_LOCAL_DEPS="$deps_dir" \
        TITANIA_PKGVER="$pkgver" \
        BUILDDIR="$stage" \
        PKGDEST="$out_dir" \
        makepkg -ef MAKEFLAGS="-j$jobs")

    pkgfile=$(cd "$stage" && TITANIA_PKGVER="$pkgver" BUILDDIR="$stage" PKGDEST="$out_dir" makepkg --packagelist | head -n1)
    [ -f "$pkgfile" ] || die "expected package not found at $pkgfile"
    save_build_cache "$stage/src/titania" "$build_cache"
    size=$(du -h "$pkgfile" | cut -f1)
    echo "built $pkgfile ($size)"
}

build_fedora() {
    spec=$top/packaging/fedora/titania.spec
    cfile=$top/packaging/fedora/Containerfile
    [ -f "$spec" ] || die "fedora packaging recipe ($spec) not found"

    native_fedora=0
    if command -v rpmbuild >/dev/null 2>&1 && [ -r /etc/os-release ] && grep -qE '^(ID|ID_LIKE)=.*fedora' /etc/os-release; then
        native_fedora=1
    fi

    stage=$top/build/pkg/fedora
    rpmtop=$stage/rpmbuild
    build_cache=$top/build/pkg/fedora-build
    work_cache=$rpmtop/.titania-cache
    if [ "$clean_build" = 1 ]; then rm_tree "$build_cache"; fi
    rm_tree "$stage"
    mkdir -p "$rpmtop/BUILD" "$rpmtop/BUILDROOT" "$rpmtop/RPMS" "$rpmtop/SOURCES" "$rpmtop/SPECS" "$rpmtop/SRPMS"
    command cp -f "$spec" "$rpmtop/SPECS/titania.spec"

    ver=$(local_version "0.")
    stage_local_tree "$stage/titania-$ver"
    tar -C "$stage" --format=posix -czf "$rpmtop/SOURCES/titania-$ver.tar.gz" "titania-$ver"
    rm_tree "$stage/titania-$ver"

    if [ "$native_fedora" = 1 ] && [ "$clean_deps" = 0 ] && [ -z "$deps_dir" ] && deps_ready "$top/deps"; then
        deps_dir=$(CDPATH= cd -- "$top/deps" && pwd -P)
    else
        resolve_cached_deps "$top/build/pkg/fedora-deps"
    fi
    if [ "$clean_build" = 0 ] && [ "$clean_deps" = 0 ]; then seed_build_dir "$work_cache" "$build_cache" "$native_fedora"; fi

    if [ "$native_fedora" = 1 ]; then
        rpmbuild -bb \
            --define "_topdir $rpmtop" \
            --define "_titania_ver $ver" \
            --define "_smp_build_ncpus $jobs" \
            --define "_titania_local_deps $deps_dir" \
            --define "_titania_build_cache $work_cache" \
            "$rpmtop/SPECS/titania.spec"
    else
        command -v podman >/dev/null 2>&1 || die "neither native Fedora rpmbuild nor podman found"
        [ -f "$cfile" ] || die "fedora Containerfile ($cfile) not found"
        image=titania-pkg-fedora
        podman build -t "$image" -f "$cfile" "$top/packaging/fedora"
        vol_opt=
        if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled 2>/dev/null; then
            vol_opt=:Z
        fi
        podman run --rm \
            -v "$rpmtop:/work/rpmbuild${vol_opt}" \
            -v "$deps_dir:/work/deps${vol_opt}" \
            "$image" rpmbuild -bb \
            --define "_topdir /work/rpmbuild" \
            --define "_titania_ver $ver" \
            --define "_smp_build_ncpus $jobs" \
            --define "_titania_local_deps /work/deps" \
            --define "_titania_build_cache /work/rpmbuild/.titania-cache" \
            /work/rpmbuild/SPECS/titania.spec
    fi

    rpmfile=$(find "$rpmtop/RPMS" -name "titania-${ver}-*.x86_64.rpm" -print | head -n1)
    [ -f "$rpmfile" ] || die "expected RPM not found under $rpmtop/RPMS"
    save_build_cache "$work_cache" "$build_cache"
    pkgfile=$out_dir/$(basename "$rpmfile")
    command cp -f "$rpmfile" "$pkgfile"
    size=$(du -h "$pkgfile" | cut -f1)
    echo "built $pkgfile ($size)"
}

build_debian() {
    debdir=$top/packaging/debian
    cfile=$debdir/Containerfile
    [ -f "$debdir/rules" ] && [ -f "$debdir/control" ] || die "debian packaging recipe ($debdir) not found"

    native_debian=0
    if command -v dpkg-buildpackage >/dev/null 2>&1 && [ -r /etc/os-release ] && grep -qE '^(ID|ID_LIKE)=.*(debian|ubuntu)' /etc/os-release; then
        native_debian=1
    fi

    stage=$top/build/pkg/debian
    build_cache=$top/build/pkg/debian-build
    if [ "$clean_build" = 1 ]; then rm_tree "$build_cache"; fi
    rm_tree "$stage"
    mkdir -p "$stage"

    ver=$(local_version "0.")
    src=$stage/titania-$ver
    stage_local_tree "$src"

    mkdir -p "$src/debian"
    (cd "$debdir" && tar --exclude=Containerfile -cf - .) | tar -C "$src/debian" -xf -
    chmod 755 "$src/debian/rules"
    sed "1s/^titania ([^)]*)/titania (${ver}-1)/" "$debdir/changelog" >"$src/debian/changelog"

    if [ "$native_debian" = 1 ] && [ "$clean_deps" = 0 ] && [ -z "$deps_dir" ] && deps_ready "$top/deps"; then
        deps_dir=$(CDPATH= cd -- "$top/deps" && pwd -P)
    else
        resolve_cached_deps "$top/build/pkg/debian-deps"
    fi
    if [ "$clean_build" = 0 ] && [ "$clean_deps" = 0 ]; then seed_build_dir "$src" "$build_cache" "$native_debian"; fi

    if [ "$native_debian" = 1 ]; then
        (cd "$src" && \
            DEB_BUILD_OPTIONS="parallel=$jobs" \
            TITANIA_LOCAL_DEPS="$deps_dir" \
            TITANIA_KEEP_BUILD=1 \
            dpkg-buildpackage -b -uc -us)
    else
        command -v podman >/dev/null 2>&1 || die "neither native Debian dpkg-buildpackage nor podman found"
        [ -f "$cfile" ] || die "debian Containerfile ($cfile) not found"
        image=titania-pkg-debian
        podman build -t "$image" -f "$cfile" "$debdir"
        vol_opt=
        if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled 2>/dev/null; then
            vol_opt=:Z
        fi
        podman run --rm \
            -v "$stage:/work${vol_opt}" \
            -v "$deps_dir:/work/deps${vol_opt}" \
            -w "/work/titania-$ver" \
            -e "DEB_BUILD_OPTIONS=parallel=$jobs" \
            -e "TITANIA_LOCAL_DEPS=/work/deps" \
            -e "TITANIA_KEEP_BUILD=1" \
            "$image" dpkg-buildpackage -b -uc -us
    fi

    debfile=$stage/titania_${ver}-1_amd64.deb
    [ -f "$debfile" ] || die "expected .deb not found at $debfile"
    save_build_cache "$src" "$build_cache"
    pkgfile=$out_dir/$(basename "$debfile")
    command cp -f "$debfile" "$pkgfile"
    size=$(du -h "$pkgfile" | cut -f1)
    echo "built $pkgfile ($size)"
}

case $distro in
    arch) build_arch ;;
    fedora) build_fedora ;;
    debian) build_debian ;;
esac
