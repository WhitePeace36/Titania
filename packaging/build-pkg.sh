#!/bin/sh
# Build a Titania package for a single Linux distribution.
#
#   sh packaging/build-pkg.sh <arch|fedora|debian> [--local] [--reuse-deps[=DIR]] [--out DIR]
#
# Options:
#   --local            Build from the local working tree instead of fetching Titania from git.
#   --reuse-deps[=DIR] Reuse prebuilt deps (default: deps/ for arch, build/pkg/<distro>-deps for others).
#   --out DIR          Write the resulting package into DIR (default: build/pkg).
set -eu

orig_pwd=$(pwd)
top=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
die() { echo "build-pkg.sh: $*" >&2; exit 1; }
usage() {
    echo "usage: sh packaging/build-pkg.sh <arch|fedora|debian> [--local] [--reuse-deps[=DIR]] [--out DIR]" >&2
}

distro=
local_mode=0
reuse_deps=0
deps_dir=
out_dir=

while [ $# -gt 0 ]; do
    case $1 in
        arch|fedora|debian)
            [ -z "$distro" ] || die "multiple distros specified: $distro and $1"
            distro=$1 ;;
        --local)
            local_mode=1 ;;
        --reuse-deps)
            reuse_deps=1 ;;
        --reuse-deps=*)
            reuse_deps=1
            deps_dir=${1#*=} ;;
        --out)
            [ $# -ge 2 ] || die "--out requires a directory"
            shift
            out_dir=$1 ;;
        --out=*)
            out_dir=${1#*=} ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            usage; die "unknown argument: $1" ;;
    esac
    shift
done

[ -n "$distro" ] || { usage; exit 1; }

resolve_path() {
    case $1 in
        /*) printf '%s' "$1" ;;
        *) printf '%s/%s' "$orig_pwd" "$1" ;;
    esac
}

if [ -n "$out_dir" ]; then
    out_dir=$(resolve_path "$out_dir")
else
    out_dir=$top/build/pkg
fi
mkdir -p "$out_dir"
out_dir=$(CDPATH= cd -- "$out_dir" && pwd)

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
    git -C "$top" rev-parse --git-dir >/dev/null 2>&1 || die "not a git checkout: $top"
    rm -rf "$dst"
    mkdir -p "$dst"
    # copy tracked non-sparse files from working tree (fast, skips deps/ and build*/)
    git -C "$top" ls-files -t | sed -n 's/^H //p' | tar -C "$top" -cf - --no-recursion -T - | tar -C "$dst" -xf -
    [ -f "$dst/Makefile" ] || die "failed to stage local source tree into $dst"
}

build_arch() {
    command -v makepkg >/dev/null 2>&1 || die "makepkg not found: run on Arch Linux (or inside an archlinux container)"
    stage=$top/build/pkg/arch
    rm -rf "$stage"
    mkdir -p "$stage"
    command cp -f "$top/packaging/arch/PKGBUILD" "$top/packaging/arch/titania.install" "$stage/"

    if [ "$reuse_deps" = 1 ]; then
        if [ -n "$deps_dir" ]; then
            deps_dir=$(resolve_path "$deps_dir")
        else
            deps_dir=$top/deps
        fi
        [ -d "$deps_dir" ] || die "deps directory not found: $deps_dir"
        deps_dir=$(CDPATH= cd -- "$deps_dir" && pwd -P)
    elif [ "$local_mode" = 1 ]; then
        die "arch --local requires --reuse-deps[=DIR] (omit --local for a full clean build)"
    fi

    if [ "$local_mode" = 1 ]; then
        stage_local_tree "$stage/src/titania"
        pkgver=$(printf 'r%s.%s' "$(git -C "$top" rev-list --count HEAD)" "$(git -C "$top" rev-parse --short=7 HEAD)")
        (cd "$stage" && \
            TITANIA_LOCAL_DEPS="$deps_dir" \
            TITANIA_PKGVER="$pkgver" \
            MAKEFLAGS="-j$jobs" \
            BUILDDIR="$stage" \
            PKGDEST="$out_dir" \
            makepkg -ef)
    else
        (cd "$stage" && \
            TITANIA_LOCAL_DEPS="${deps_dir:-}" \
            MAKEFLAGS="-j$jobs" \
            BUILDDIR="$stage" \
            PKGDEST="$out_dir" \
            makepkg -f)
    fi

    pkgfile=$(cd "$stage" && BUILDDIR="$stage" PKGDEST="$out_dir" makepkg --packagelist | head -n1)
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
    rm -rf "$stage"
    mkdir -p "$rpmtop/BUILD" "$rpmtop/BUILDROOT" "$rpmtop/RPMS" "$rpmtop/SOURCES" "$rpmtop/SPECS" "$rpmtop/SRPMS"
    command cp -f "$spec" "$rpmtop/SPECS/titania.spec"

    if [ "$local_mode" = 1 ]; then
        ver=$(printf '0.r%s.%s' "$(git -C "$top" rev-list --count HEAD)" "$(git -C "$top" rev-parse --short=7 HEAD)")
        stage_local_tree "$stage/titania-$ver"
        tar -C "$stage" -czf "$rpmtop/SOURCES/titania-$ver.tar.gz" "titania-$ver"
        rm -rf "$stage/titania-$ver"
    else
        git clone --quiet https://github.com/WhitePeace36/Titania.git "$stage/clone"
        ver=$(printf '0.r%s.%s' "$(git -C "$stage/clone" rev-list --count HEAD)" "$(git -C "$stage/clone" rev-parse --short=7 HEAD)")
        git -C "$stage/clone" archive --format=tar.gz --prefix="titania-$ver/" HEAD >"$rpmtop/SOURCES/titania-$ver.tar.gz"
        rm -rf "$stage/clone"
    fi

    if [ "$reuse_deps" = 1 ]; then
        if [ -n "$deps_dir" ]; then
            deps_dir=$(resolve_path "$deps_dir")
        else
            deps_dir=$top/build/pkg/fedora-deps
        fi
        mkdir -p "$deps_dir"
        deps_dir=$(CDPATH= cd -- "$deps_dir" && pwd -P)
    fi

    if command -v rpmbuild >/dev/null 2>&1 && [ -r /etc/os-release ] && grep -qE '^(ID|ID_LIKE)=.*fedora' /etc/os-release; then
        set -- rpmbuild -bb \
            --define "_topdir $rpmtop" \
            --define "_titania_ver $ver" \
            --define "_smp_build_ncpus $jobs"
        [ -n "$deps_dir" ] && set -- "$@" --define "_titania_local_deps $deps_dir"
        set -- "$@" "$rpmtop/SPECS/titania.spec"
        "$@"
    else
        command -v podman >/dev/null 2>&1 || die "neither native Fedora rpmbuild nor podman found"
        [ -f "$cfile" ] || die "fedora Containerfile ($cfile) not found"
        image=titania-pkg-fedora
        podman build -t "$image" -f "$cfile" "$top/packaging/fedora"
        vol_opt=
        if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled 2>/dev/null; then
            vol_opt=:Z
        fi
        set -- podman run --rm -v "$rpmtop:/work/rpmbuild${vol_opt}"
        [ -n "$deps_dir" ] && set -- "$@" -v "$deps_dir:/work/deps${vol_opt}"
        set -- "$@" "$image" rpmbuild -bb \
            --define "_topdir /work/rpmbuild" \
            --define "_titania_ver $ver" \
            --define "_smp_build_ncpus $jobs"
        [ -n "$deps_dir" ] && set -- "$@" --define "_titania_local_deps /work/deps"
        set -- "$@" /work/rpmbuild/SPECS/titania.spec
        "$@"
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
    rm -rf "$stage" 2>/dev/null || { command -v podman >/dev/null 2>&1 && podman unshare rm -rf "$stage"; }
    mkdir -p "$stage"

    if [ "$local_mode" = 1 ]; then
        ver=$(printf '0.r%s.%s' "$(git -C "$top" rev-list --count HEAD)" "$(git -C "$top" rev-parse --short=7 HEAD)")
        src=$stage/titania-$ver
        stage_local_tree "$src"
    else
        git clone --quiet https://github.com/WhitePeace36/Titania.git "$stage/clone"
        ver=$(printf '0.r%s.%s' "$(git -C "$stage/clone" rev-list --count HEAD)" "$(git -C "$stage/clone" rev-parse --short=7 HEAD)")
        src=$stage/titania-$ver
        mkdir -p "$src"
        git -C "$stage/clone" archive HEAD | tar -C "$src" -xf -
        rm -rf "$stage/clone"
    fi

    mkdir -p "$src/debian"
    (cd "$debdir" && tar --exclude=Containerfile -cf - .) | tar -C "$src/debian" -xf -
    chmod 755 "$src/debian/rules"
    sed "1s/^titania ([^)]*)/titania (${ver}-1)/" "$debdir/changelog" >"$src/debian/changelog"

    if [ "$reuse_deps" = 1 ]; then
        if [ -n "$deps_dir" ]; then
            deps_dir=$(resolve_path "$deps_dir")
        else
            deps_dir=$top/build/pkg/debian-deps
        fi
        mkdir -p "$deps_dir"
        deps_dir=$(CDPATH= cd -- "$deps_dir" && pwd -P)
    fi

    if command -v dpkg-buildpackage >/dev/null 2>&1 && [ -r /etc/os-release ] && grep -qE '^(ID|ID_LIKE)=.*(debian|ubuntu)' /etc/os-release; then
        (cd "$src" && \
            DEB_BUILD_OPTIONS="parallel=$jobs" \
            TITANIA_LOCAL_DEPS="${deps_dir:-}" \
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
        set -- podman run --rm \
            -v "$stage:/work${vol_opt}" \
            -w "/work/titania-$ver" \
            -e "DEB_BUILD_OPTIONS=parallel=$jobs"
        [ -n "$deps_dir" ] && set -- "$@" -v "$deps_dir:/work/deps${vol_opt}" -e "TITANIA_LOCAL_DEPS=/work/deps"
        set -- "$@" "$image" dpkg-buildpackage -b -uc -us
        "$@"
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
