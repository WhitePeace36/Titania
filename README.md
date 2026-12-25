<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/titania-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/titania-logo-light.svg">
    <img alt="Titania" src="assets/titania-logo-light.svg" width="480">
  </picture>
</p>

# Titania

Titania runs Windows programs and games on Linux. It is a Windows 11 (`10.0.26100`) compatibility runtime for 64-bit and 32-bit x86
programs, written from scratch in C++20 for Wayland, PipeWire and Vulkan. There is no X11, no XWayland and no server process.

**The goal:** programs behave exactly as on Windows 11, as fast as possible, without bugs.

## What it can do

- Windows games and desktop programs, 64-bit and 32-bit, in ordinary windows of the Linux desktop.
- Direct3D 8 to 12 through [DXVK](https://github.com/doitsujin/dxvk) and [VKD3D-Proton](https://github.com/HansKristian-Work/vkd3d-proton),
  Vulkan, OpenGL, DirectDraw, Direct2D, GDI.
- Sound through PipeWire; game pads, wheels and other input devices; video playback through FFmpeg.
- Steam games: Titania installs as a compatibility tool next to Proton. It also works with umu-launcher and Lutris.
- Microsoft's runtimes (Visual C++, DirectX, .NET, WebView2, ...) are installed from Microsoft when a program needs them.
- Easy Anti-Cheat and BattlEye only through the vendors' own modules for Proton, for games whose developer allows it
  ([docs/ANTICHEAT.md](docs/ANTICHEAT.md)).

Titania is under development: not every program works. What works and what does not yet: [docs/arch/status.md](docs/arch/status.md).

## What it will not do

Windows drivers (so no kernel anti-cheat), firewall blocking, IPsec tunnels, the Steam overlay, X11, a virtual desktop.
The whole list, with what a program gets instead: [docs/UNSUPPORTED.md](docs/UNSUPPORTED.md).

## What you need

- x86-64 Linux with a Wayland compositor. Linux 5.11 or newer for programs that make Windows system calls themselves.
- A Vulkan driver and PipeWire (without PipeWire there is no sound). For OpenGL: `libEGL`, `libOpenGL`, `libwayland-egl`.
- `curl`, to fetch Microsoft's runtimes.
- To build: GCC 13 or newer, `make`, `python3`, `pkg-config` and the libraries below (`wayland-protocols` 1.45 or newer, ICU 74 or newer,
  OpenSSL 3). `make all` also needs the 32-bit compiler, mingw-w64, `meson`, `cmake` and `glslang` for the parts Titania brings along.

```sh
# Arch Linux
sudo pacman -S --needed base-devel python wayland wayland-protocols libxkbcommon libpipewire \
    pixman freetype2 fontconfig libxml2 libxslt libpng openssl icu zlib curl libglvnd \
    harfbuzz ffmpeg git meson ninja cmake bison perl glslang mingw-w64-gcc nasm
# Arch 32-bit runtime dependencies (multilib, needed for make all / make all32)
sudo pacman -S --needed lib32-wayland lib32-libpipewire lib32-pixman lib32-freetype2 \
    lib32-fontconfig lib32-libpng lib32-zlib lib32-libglvnd

# Ubuntu 24.04 (wayland-protocols >= 1.45 comes from noble-updates)
sudo apt install g++ g++-multilib make python3 pkg-config git curl meson ninja-build cmake \
    bison perl glslang-tools mingw-w64 nasm libwayland-dev wayland-protocols libxkbcommon-dev \
    libpipewire-0.3-dev libpixman-1-dev libfreetype-dev libfontconfig-dev libxml2-dev \
    libxslt1-dev libpng-dev libssl-dev libicu-dev zlib1g-dev libcurl4-openssl-dev \
    libgl-dev libegl-dev libharfbuzz-dev libavformat-dev libavcodec-dev libswscale-dev \
    libswresample-dev libavutil-dev

# Fedora
sudo dnf install gcc-c++ make python3 pkgconf-pkg-config git curl meson ninja-build cmake \
    bison perl glslang mingw64-gcc mingw32-gcc nasm wayland-devel wayland-protocols-devel \
    libxkbcommon-devel pipewire-devel pixman-devel freetype-devel fontconfig-devel \
    libxml2-devel libxslt-devel libpng-devel openssl-devel libicu-devel zlib-devel \
    libcurl-devel libglvnd-devel harfbuzz-devel
```

## Build and install

`make all` downloads and builds everything: DXVK, VKD3D-Proton, FFmpeg and other libraries (into `deps/`), then the 64-bit and the
32-bit runtime and the test programs.

**For Steam** (umu-launcher and Lutris use the same directory: [docs/STEAM.md](docs/STEAM.md)):

```sh
make all
make steam-tool-install        # into ~/.local/share/Steam/compatibilitytools.d/ (STEAM_TOOLS_DIR=... for another place)
```

Restart Steam and choose Titania in the game's *Properties > Compatibility*. `make steam-tool-uninstall` removes it.

**For the system:**

```sh
make all
sudo make install              # into /usr/local (PREFIX=... for another place)
sudo make uninstall            # removes exactly what was installed
```

**Distribution packages** (build any target independently; output goes to `build/pkg/` or `--out DIR`):

```sh
make arch                      # Arch (.pkg.tar.zst): native makepkg (packaging/arch/PKGBUILD)
make fedora                    # Fedora (.rpm): native rpmbuild on Fedora, or via podman elsewhere
make debian                    # Debian (.deb): native dpkg-buildpackage on Debian/Ubuntu, or via podman elsewhere
```

Each target builds directly from the local repository tree via `sh packaging/build-pkg.sh <arch|fedora|debian> [options]`, reusing existing runtime build objects (`build/`/`build32/` on native builds and per-distro caches under `build/pkg/<distro>-build`) and dependencies (`deps/` on native builds, or `build/pkg/<distro>-deps`) by default. Pass `PKG_FLAGS="--out DIR --clean-build --clean-deps"` (or `--deps DIR`) to change the output directory, select a dependency cache, or force a fresh compile or dependency rebuild.

Installed packages register `/usr/bin/titania`, a zero-duplication system-wide Steam compatibility tool at `/usr/share/steam/compatibilitytools.d/Titania` (restart Steam and select *Titania*; for Flatpak Steam, symlink it into `~/.var/app/com.valvesoftware.Steam/data/Steam/compatibilitytools.d/`), and desktop MIME registration for `.exe`/`.msi`/`.lnk`/`.bat` ("Open With Titania").

**Only the runtime**, without `deps/`: `make` builds the 64-bit one (`build/titania`), `make all32` the 32-bit one (`build32/titania`). Without DXVK and
VKD3D-Proton, Direct3D games need an installed Proton to take them from.

## Start a program

```sh
titania game.exe               # 32-bit programs are handed to the 32-bit runtime
titania setup.msi              # Windows Installer packages too
TITANIA_PREFIX=~/Games/mygame titania setup.exe      # a drive C: and registry of its own
titania --kill-prefix          # end everything that runs in the default prefix
```

Without `make install`, use `build/titania` instead of `titania`. Drive `C:` is `drive_c` in the prefix (default `~/.local/share/titania/default`),
drive `Z:` is `/`. A program can read and change the files that you can.

If a program needs a Microsoft runtime that is missing, Titania downloads the official installer, checks its checksum and signature, and
installs it before the program starts. `titania --list-redist` lists the runtimes, `titania --install-redist dotnet48` installs one,
`TITANIA_VCREDIST=0` turns the automatic installation off.

All options and variables: [docs/OPTIONS.md](docs/OPTIONS.md).

## When something does not work: the log

```sh
TITANIA_DEBUG=1 TITANIA_LOG=/tmp/titania.log titania game.exe
```

In Steam, set the game's launch options; the log is then `~/steam-<appid>.log`:

```
PROTON_LOG=1 TITANIA_DEBUG=1 %command%
```

Start reading at the end: the last lines say what failed. For a game that stutters, use `TITANIA_FRAME_TRACE=1` instead of `TITANIA_DEBUG=1`: it writes what
made a frame long. `titania --imports game.exe` lists the Windows functions a program needs and Titania does not have. A log
contains file names and your user name.

## Tests

The tests write and delete files as you can, so they run in a sandbox (`bubblewrap`):

```sh
make runtime test-bins && sh tests/sandbox.sh -w "$PWD/build" sh tests/run_tests.sh
make ARCH=i386 runtime test-bins && sh tests/sandbox.sh -w "$PWD/build32" env TITANIA_TEST_BUILD=build32 sh tests/run_tests.sh
sh tests/sandbox.sh -w "$PWD/build" env TITANIA_TEST_ONLY='^sync ' sh tests/run_tests.sh      # some of them, by name
```

Tests that need a device or library which is missing say so and are skipped. Wine's conformance tests and the comparison with Windows 11:
[docs/CONFORMANCE.md](docs/CONFORMANCE.md).

## Documentation

[docs/arch/README.md](docs/arch/README.md) is the entry point: how Titania is built, and one line about every document. Start with
[docs/ROADMAP.md](docs/ROADMAP.md) for the open work and with [AGENTS.md](AGENTS.md) for the rules of this repository.

## License

Titania is licensed under **GPL-2.0-only** (`LICENSE`). Bundled Direct3D/media layers keep their respective licenses: DXVK (Zlib), VKD3D-Proton (LGPL-2.1-or-later), dxvk-nvapi (MIT), d7vk (Zlib), FFmpeg/x264 (GPL-2.0-or-later), and imported Wine conformance tests (`tests/conformance/wine/`, LGPL-2.1-or-later, not part of the installed runtime).
