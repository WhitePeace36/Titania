#!/bin/sh
# .github/workflows/tests.yml: the archlinux container's packages (multilib on) and the unprivileged user "ci"
# the tests run as (root would pass access checks and reach things a user cannot).
set -eu
grep -q '^\[multilib\]' /etc/pacman.conf || printf '\n[multilib]\nInclude = /etc/pacman.d/mirrorlist\n' >>/etc/pacman.conf
# keep the man pages and locales the image strips out of the way, but not the en_US locale the tests may set
sed -i 's/^#\(en_US.UTF-8 UTF-8\)/\1/' /etc/locale.gen
pacman -Syu --noconfirm --needed --noprogressbar \
    base-devel git python pkgconf ccache zstd meson ninja glslang mingw-w64-gcc wine clang lld \
    wayland wayland-protocols libxkbcommon pixman freetype2 fontconfig harfbuzz libxml2 libxslt libpng libjpeg-turbo \
    openssl icu zlib curl libglvnd ffmpeg pipewire wireplumber libpipewire \
    weston wayland-utils mesa vulkan-swrast vulkan-icd-loader \
    msitools desktop-file-utils iproute2 bubblewrap util-linux dbus ttf-liberation ttf-dejavu wqy-zenhei \
    lib32-glibc lib32-gcc-libs lib32-wayland lib32-libxkbcommon lib32-libpipewire lib32-openssl lib32-libxml2 \
    lib32-icu lib32-freetype2 lib32-fontconfig lib32-pixman lib32-libpng lib32-zlib lib32-libjpeg-turbo lib32-harfbuzz \
    lib32-vulkan-icd-loader lib32-vulkan-swrast lib32-mesa lib32-libglvnd lib32-curl >/tmp/pacman.log 2>&1 ||
    { tail -40 /tmp/pacman.log; echo "::error title=pacman::$(grep -m3 -iE 'error|not found|conflict' /tmp/pacman.log | tr '\n' ' ' | cut -c1-600)"; exit 1; }
locale-gen >/dev/null || true
id ci >/dev/null 2>&1 || useradd -m ci
# the --privileged container shares the runner's kernel: its settings as on an Arch desktop (Ubuntu's
# perf_event_paranoid 4 refuses hardware breakpoints to users), socket buffers as on LunarOS (tests/xwindow.c
# fills a socket with 32 KB replies), all best effort
w() { [ -w "/proc/sys/$1" ] && echo "$2" >"/proc/sys/$1" || echo "::warning title=sysctl::cannot set $1"; }
w kernel/perf_event_paranoid 2
w net/core/wmem_default 8388608; w net/core/wmem_max 134217728
w net/core/rmem_default 8388608; w net/core/rmem_max 134217728
