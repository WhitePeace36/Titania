#!/bin/sh
# Build a Titania package for a single Linux distribution from the local tree.
#
#   sh packaging/build-pkg.sh <arch|fedora|debian> [--out DIR] [--deps DIR] [--clean-deps]
#
# Options:
#   --out DIR          Write the resulting package into DIR (default: build/pkg).
#   --deps DIR         Use/populate dependency cache in DIR (alias: --reuse-deps[=DIR]).
#   --clean-deps       Force a fresh deps rebuild into build/pkg/<distro>-deps.
set -eu

orig_pwd=$(pwd)
top=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
die() { echo "build-pkg.sh: $*" >&2; exit 1; }
usage() {
    echo "usage: sh packaging/build-pkg.sh <arch|fedora|debian> [--out DIR] [--deps DIR] [--clean-deps]" >&2
}

distro=
deps_dir=
out_dir=
clean_deps=0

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
    for _d in ffmpeg dxvk vkd3d-proton vkd3d dxvk-nvapi d7vk lsteamclient lib include openssl xkbcommon fonts; do
        [ -d "$1/$_d" ] || return 1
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

# Dynamic build cores: 0 other makes -> all cores, 1 -> 6, 2+ -> 4
other=$(pgrep -x make 2>/dev/null | wc -l || echo 0)
if [ "$other" -eq 0 ]; then
    jobs=$(nproc 2>/dev/null || echo 1)
elif [ "$other" -eq 1 ]; then
    jobs=6
else
    jobs=4
fi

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
            | tar -C "$top" --no-recursion --verbatim-files-from -cf - -T - \
            | tar -C "$dst" -xf -
        rm -f "$flist" "$dlist"
    else
        tar -C "$top" \
            --exclude='./.git' \
            --exclude='./deps' \
            --exclude='./build' \
            --exclude='./build32' \
            --exclude='./build-*' \
            --exclude='./build32-*' \
            -cf - . | tar -C "$dst" -xf -
    fi
    [ -f "$dst/Makefile" ] || die "failed to stage local source tree into $dst"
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
            die "read-only deps directory is incomplete: $deps_dir"
        fi
    fi

    stage_local_tree "$stage/src/titania"
    pkgver=$(local_version "")
    (cd "$stage" && \
        TITANIA_LOCAL_DEPS="$deps_dir" \
        TITANIA_PKGVER="$pkgver" \
        MAKEFLAGS="-j$jobs" \
        BUILDDIR="$stage" \
        PKGDEST="$out_dir" \
        makepkg -ef)

    pkgfile=$(cd "$stage" && TITANIA_PKGVER="$pkgver" BUILDDIR="$stage" PKGDEST="$out_dir" makepkg --packagelist | head -n1)
    [ -f "$pkgfile" ] || die "expected package not found at $pkgfile"
    size=$(du -h "$pkgfile" | cut -f1)
    echo "built $pkgfile ($size)"
}

build_fedora() {
    spec=$top/packaging/fedora/titania.spec
    cfile=$top/packaging/fedora/Containerfile
    [ -f "$spec" ] || die "fedora packaging recipe ($spec) not found"

    stage=$top/build/pkg/fedora
    rpmtop=$stage/rpmbuild
    rm_tree "$stage"
    mkdir -p "$rpmtop/BUILD" "$rpmtop/BUILDROOT" "$rpmtop/RPMS" "$rpmtop/SOURCES" "$rpmtop/SPECS" "$rpmtop/SRPMS"
    command cp -f "$spec" "$rpmtop/SPECS/titania.spec"

    ver=$(local_version "0.")
    stage_local_tree "$stage/titania-$ver"
    tar -C "$stage" -czf "$rpmtop/SOURCES/titania-$ver.tar.gz" "titania-$ver"
    rm_tree "$stage/titania-$ver"

    resolve_cached_deps "$top/build/pkg/fedora-deps"

    if command -v rpmbuild >/dev/null 2>&1 && [ -r /etc/os-release ] && grep -qE '^(ID|ID_LIKE)=.*fedora' /etc/os-release; then
        rpmbuild -bb \
            --define "_topdir $rpmtop" \
            --define "_titania_ver $ver" \
            --define "_smp_build_ncpus $jobs" \
            --define "_titania_local_deps $deps_dir" \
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
            /work/rpmbuild/SPECS/titania.spec
    fi

    rpmfile=$(find "$rpmtop/RPMS" -name "titania-${ver}-*.x86_64.rpm" -print | head -n1)
    [ -f "$rpmfile" ] || die "expected RPM not found under $rpmtop/RPMS"
    pkgfile=$out_dir/$(basename "$rpmfile")
    command cp -f "$rpmfile" "$pkgfile"
    size=$(du -h "$pkgfile" | cut -f1)
    echo "built $pkgfile ($size)"
}

build_debian() {
    debdir=$top/packaging/debian
    cfile=$debdir/Containerfile
    [ -f "$debdir/rules" ] && [ -f "$debdir/control" ] || die "debian packaging recipe ($debdir) not found"

    stage=$top/build/pkg/debian
    rm_tree "$stage"
    mkdir -p "$stage"

    ver=$(local_version "0.")
    src=$stage/titania-$ver
    stage_local_tree "$src"

    mkdir -p "$src/debian"
    (cd "$debdir" && tar --exclude=Containerfile -cf - .) | tar -C "$src/debian" -xf -
    chmod 755 "$src/debian/rules"
    sed "1s/^titania ([^)]*)/titania (${ver}-1)/" "$debdir/changelog" >"$src/debian/changelog"

    resolve_cached_deps "$top/build/pkg/debian-deps"

    if command -v dpkg-buildpackage >/dev/null 2>&1 && [ -r /etc/os-release ] && grep -qE '^(ID|ID_LIKE)=.*(debian|ubuntu)' /etc/os-release; then
        (cd "$src" && \
            DEB_BUILD_OPTIONS="parallel=$jobs" \
            TITANIA_LOCAL_DEPS="$deps_dir" \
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
            "$image" dpkg-buildpackage -b -uc -us
    fi

    debfile=$stage/titania_${ver}-1_amd64.deb
    [ -f "$debfile" ] || die "expected .deb not found at $debfile"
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
