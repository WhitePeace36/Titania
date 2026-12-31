%global debug_package %{nil}
%global _lto_cflags %{nil}
%global __brp_strip %{nil}
%global __brp_strip_static_archive %{nil}
%global __brp_strip_comment_note %{nil}
%global __brp_check_rpaths %{nil}

# Private bundled runtimes/libraries under /usr/lib/titania/:
# never export their SONAMEs and never auto-require bundled libs or Wine unix libs.
%global __provides_exclude_from ^/usr/lib/titania/
%global __requires_exclude ^(lib(icu|xml2|xslt|turbojpeg|av|sw|vkd3d)|ntdll\.so|lsteamclient\.so)

%global titania_ver %{?_titania_ver}%{!?_titania_ver:0}

Name:           titania
Version:        %{titania_ver}
Release:        1%{?dist}
Summary:        Wayland-native Windows compatibility runtime
License:        GPL-2.0-only AND Zlib AND LGPL-2.1-or-later AND GPL-2.0-or-later AND MIT AND SGI-B-2.0 AND LicenseRef-Steamworks-SDK AND Apache-2.0 AND Unicode-3.0 AND BSD-3-Clause AND IJG AND OFL-1.1
URL:            https://github.com/WhitePeace36/Titania
Source0:        titania-%{version}.tar.gz
ExclusiveArch:  x86_64

BuildRequires:  alsa-lib-devel
BuildRequires:  binutils
BuildRequires:  bison
BuildRequires:  cmake
BuildRequires:  curl
BuildRequires:  desktop-file-utils
BuildRequires:  diffutils
BuildRequires:  flex
BuildRequires:  fontconfig-devel%{?_isa}
BuildRequires:  fontconfig-devel(x86-32)
BuildRequires:  freetype-devel%{?_isa}
BuildRequires:  freetype-devel(x86-32)
BuildRequires:  gcc
BuildRequires:  gcc-c++
BuildRequires:  git
BuildRequires:  glibc-devel(x86-32)
BuildRequires:  glslang
BuildRequires:  harfbuzz-devel%{?_isa}
BuildRequires:  libatomic%{?_isa}
BuildRequires:  libatomic(x86-32)
BuildRequires:  libcurl-devel
BuildRequires:  libglvnd-devel%{?_isa}
BuildRequires:  libpng-devel%{?_isa}
BuildRequires:  libpng-devel(x86-32)
BuildRequires:  libstdc++-static%{?_isa}
BuildRequires:  libstdc++-static(x86-32)
BuildRequires:  make
BuildRequires:  meson
BuildRequires:  mingw-w64-tools
BuildRequires:  mingw32-gcc
BuildRequires:  mingw32-gcc-c++
BuildRequires:  mingw32-winpthreads-static
BuildRequires:  mingw64-gcc
BuildRequires:  mingw64-gcc-c++
BuildRequires:  mingw64-winpthreads-static
BuildRequires:  nasm
BuildRequires:  ninja-build
BuildRequires:  perl-core
BuildRequires:  pipewire-devel%{?_isa}
BuildRequires:  pipewire-devel(x86-32)
BuildRequires:  pixman-devel%{?_isa}
BuildRequires:  pixman-devel(x86-32)
BuildRequires:  pkgconf-pkg-config
BuildRequires:  python3
BuildRequires:  tzdata
BuildRequires:  wayland-devel%{?_isa}
BuildRequires:  wayland-devel(x86-32)
BuildRequires:  wayland-protocols-devel >= 1.34
BuildRequires:  xz
BuildRequires:  zlib-ng-compat-devel%{?_isa}
BuildRequires:  zlib-ng-compat-devel(x86-32)
BuildRequires:  zstd

Requires:       fontconfig%{?_isa}
Requires:       fontconfig(x86-32)
Requires:       freetype%{?_isa}
Requires:       freetype(x86-32)
Requires:       glibc%{?_isa}
Requires:       glibc(x86-32)
Requires:       harfbuzz%{?_isa}
Requires:       harfbuzz(x86-32)
Requires:       hicolor-icon-theme
Requires:       libcurl%{?_isa}
Requires:       libcurl(x86-32)
Requires:       libgcc%{?_isa}
Requires:       libgcc(x86-32)
Requires:       libglvnd-egl%{?_isa}
Requires:       libglvnd-egl(x86-32)
Requires:       libglvnd-opengl%{?_isa}
Requires:       libglvnd-opengl(x86-32)
Requires:       libpng%{?_isa}
Requires:       libpng(x86-32)
Requires:       libwayland-client%{?_isa}
Requires:       libwayland-client(x86-32)
Requires:       libwayland-egl%{?_isa}
Requires:       libwayland-egl(x86-32)
Requires:       pipewire-libs%{?_isa}
Requires:       pipewire-libs(x86-32)
Requires:       pixman%{?_isa}
Requires:       pixman(x86-32)
Requires:       vulkan-loader%{?_isa}
Requires:       vulkan-loader(x86-32)
Requires:       xkeyboard-config
Requires:       zlib-ng-compat%{?_isa}
Requires:       zlib-ng-compat(x86-32)

Recommends:     dbus-libs(x86-32)
Recommends:     xdg-desktop-portal
Recommends:     xdg-utils

%description
Wayland-native Windows compatibility runtime for x86_64 and i386 Linux
(Wayland + PipeWire, self-contained with its own DXVK, VKD3D-Proton, vkd3d,
dxvk-nvapi, d7vk, lsteamclient, FFmpeg, OpenSSL, libxkbcommon, ICU, libxml2,
libxslt, libjpeg-turbo, Liberation fonts, and system Steam compatibility tool).

%prep
%setup -q -n titania-%{version}

%build
deps_dir="%{?_titania_local_deps}%{!?_titania_local_deps:%{_builddir}/titania-deps}"
if [ ! -d "$deps_dir" ] || [ -w "$deps_dir" ]; then
    env -u CFLAGS -u CXXFLAGS -u LDFLAGS -u CPPFLAGS \
        JOBS=%{_smp_build_ncpus} sh packaging/deps.sh "$deps_dir"
fi

%if 0%{?_titania_build_cache:1}
for b in build build32; do
    if [ -d "%{_titania_build_cache}/$b" ]; then
        rm -rf "$b"
        mv "%{_titania_build_cache}/$b" "$b"
    fi
done
%endif

# Keep DEPS=deps so reused build/build32 objects match .deps-mode and .d paths
if [ -L deps ] || [ ! -e deps ]; then
    ln -sfn "$deps_dir" deps
    deps_arg=deps
else
    deps_arg=$deps_dir
fi

# Build 64- and 32-bit runtimes with Titania's own flags (ms_abi / Windows stack signal handlers)
env -u CFLAGS -u CXXFLAGS -u LDFLAGS -u CPPFLAGS \
    make -j%{_smp_build_ncpus} runtime DEPS="$deps_arg"
# Fedora's 32-bit .pc Requires.private entries (libffi, bzip2, harfbuzz, brotli, libxml2) are
# satisfied by x86_64 -devel packages; keep /usr/lib/pkgconfig first so all direct 32-bit libs use /usr/lib.
env -u CFLAGS -u CXXFLAGS -u LDFLAGS -u CPPFLAGS \
    make -j%{_smp_build_ncpus} all32 DEPS="$deps_arg" \
    PKGLIBS='PKG_CONFIG_PATH= PKG_CONFIG_LIBDIR=/usr/lib/pkgconfig:/usr/lib64/pkgconfig:/usr/share/pkgconfig pkg-config'

# Verify both runtimes linked the bundled static libxkbcommon/OpenSSL rather than the host's
for f in build/titania build32/titania; do
    host=$(readelf -d "$f" | sed -n 's/.*(NEEDED).*\[\(lib\(xkbcommon\|ssl\|crypto\)\.so[^]]*\)\].*/\1/p' | tr '\n' ' ')
    if [ -n "$host" ]; then
        echo "titania.spec: $f unexpectedly links host ${host% }" >&2
        exit 1
    fi
done

%if 0%{?_titania_build_cache:1}
mkdir -p "%{_titania_build_cache}"
for b in build build32; do
    if [ -d "$b" ]; then
        rm -rf "%{_titania_build_cache}/$b"
        cp -a --reflink=auto "$b" "%{_titania_build_cache}/$b"
    fi
done
%endif

%install
deps_dir="%{?_titania_local_deps}%{!?_titania_local_deps:%{_builddir}/titania-deps}"
if [ -L deps ] || [ ! -e deps ]; then
    ln -sfn "$deps_dir" deps
    deps_arg=deps
else
    deps_arg=$deps_dir
fi

# Strip debug info before install.sh creates wine64/wine/wine64-preloader hardlinks
for f in build/titania build/ntdll.so build/wine64-preloader build32/titania build32/ntdll.so build32/wine-preloader; do
    strip --strip-debug "$f"
done

env -u CFLAGS -u CXXFLAGS -u LDFLAGS -u CPPFLAGS \
    make DESTDIR=%{buildroot} PREFIX=/usr LIBDIR=/usr/lib DEPS="$deps_arg" install
rm -f %{buildroot}/usr/lib/titania/install-manifest

desktop-file-validate %{buildroot}%{_datadir}/applications/titania.desktop

# System-wide Steam compatibility tool (symlinks to /usr/lib/titania: zero duplication)
sh packaging/steam/build.sh link \
    %{buildroot}%{_datadir}/steam/compatibilitytools.d/Titania /usr/lib/titania %{version}

# Ship Titania and all bundled component license texts
ldir=%{buildroot}%{_licensedir}/%{name}
install -Dm644 LICENSE "$ldir/LICENSE"
if [ -f "$deps_dir/dxvk/LICENSE" ]; then
    install -Dm644 "$deps_dir/dxvk/LICENSE" "$ldir/dxvk-LICENSE"
elif [ -f "$deps_dir/.work/dxvk/LICENSE" ]; then
    install -Dm644 "$deps_dir/.work/dxvk/LICENSE" "$ldir/dxvk-LICENSE"
else
    echo "titania.spec: missing dxvk LICENSE in $deps_dir" >&2
    exit 1
fi
install -Dm644 "$deps_dir/dxvk-nvapi/LICENSE" "$ldir/dxvk-nvapi-LICENSE"
install -Dm644 "$deps_dir/d7vk/LICENSE" "$ldir/d7vk-LICENSE"
install -Dm644 "$deps_dir/lsteamclient/LICENSE" "$ldir/lsteamclient-LICENSE"
install -Dm644 third_party/glu/LICENSE "$ldir/glu-LICENSE"
install -Dm644 "$deps_dir/openssl/LICENSE.txt" "$ldir/openssl-LICENSE"
install -Dm644 "$deps_dir/xkbcommon/LICENSE" "$ldir/xkbcommon-LICENSE"
install -Dm644 "$deps_dir/lib/LICENSE.icu" "$ldir/icu-LICENSE"
install -Dm644 "$deps_dir/lib/LICENSE.libxml2" "$ldir/libxml2-LICENSE"
install -Dm644 "$deps_dir/lib/LICENSE.libxslt" "$ldir/libxslt-LICENSE"
install -Dm644 "$deps_dir/lib/LICENSE.libjpeg-turbo" "$ldir/libjpeg-turbo-LICENSE"
install -Dm644 "$deps_dir/lib/LICENSE.libjpeg-turbo.ijg" "$ldir/libjpeg-turbo-ijg-LICENSE"
install -Dm644 "$deps_dir/fonts/LICENSE" "$ldir/fonts-LICENSE"
install -Dm644 "$deps_dir/vkd3d/x64/LICENSE" "$ldir/vkd3d-LICENSE"
install -Dm644 "$deps_dir/vkd3d/x64/LICENSE.SPIRV-Headers" "$ldir/vkd3d-SPIRV-Headers-LICENSE"
install -Dm644 "$deps_dir/ffmpeg/x86_64/COPYING.GPLv2" "$ldir/ffmpeg-COPYING.GPLv2"
install -Dm644 "$deps_dir/ffmpeg/x86_64/COPYING.LGPLv2.1" "$ldir/ffmpeg-COPYING.LGPLv2.1"
install -Dm644 "$deps_dir/ffmpeg/x86_64/COPYING.x264" "$ldir/x264-COPYING"
install -Dm644 "$deps_dir/ffmpeg/x86_64/LICENSE.md" "$ldir/ffmpeg-LICENSE.md"

%files
%dir %{_licensedir}/%{name}
%license %{_licensedir}/%{name}/*
%{_bindir}/titania
/usr/lib/titania/
%dir %{_datadir}/steam
%dir %{_datadir}/steam/compatibilitytools.d
%{_datadir}/steam/compatibilitytools.d/Titania/
%{_datadir}/applications/titania.desktop
%{_datadir}/icons/hicolor/scalable/apps/titania.svg
%{_datadir}/icons/hicolor/512x512/apps/titania.png

%changelog
* Fri Dec 25 2026 Titania Developers <timon2201@gmail.com> - 0-1
- Initial Fedora RPM packaging
