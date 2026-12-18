# Titania

A Wayland-native Windows 11 (`10.0.26100`) compatibility runtime for x86-64 Linux, written from scratch in C++20. No X11, no XWayland, and no wineserver. Direct3D runs via **DXVK** / **VKD3D-Proton** on a zero-copy `VK_KHR_win32_surface` → Wayland bridge.

> See [docs/missing/COVERAGE.md](docs/missing/COVERAGE.md) for live DLL/export coverage, [docs/ROADMAP.md](docs/ROADMAP.md) for current status & verification scoreboards, and [docs/arch/status.md](docs/arch/status.md) for architecture notes. Kernel-mode `.sys` drivers are unsupported.

![Direct3D 11 via DXVK on Wayland](docs/img/d3d11-dxvk-weston.png)

## What works

- **64-bit & 32-bit Windows binaries:** PE32+/PE32 loader, API sets, static TLS, x64/x86 SEH, direct Windows `syscall` dispatch, cross-process handles/pipes/registry/services, job objects, and Windows debugger API.
- **Graphics:** Native `vulkan-1.dll` (Vulkan 1.4), **Direct3D 8–11** via DXVK, **Direct3D 12** via VKD3D-Proton, **Direct3D 3–7** via d7vk (x86), **Direct2D/DirectWrite**, **OpenGL 4.6** on EGL, **GDI** over `wl_shm`, mode emulation (`wp_viewport`), **DirectStorage**, AMD AGS/ADL/FSR 4, and NVIDIA NVAPI/DLSS/Reflex.
- **Audio & Media:** PipeWire-native WASAPI/`IAudioClient3`, XAudio2 2.8/2.9 + HRTF, DirectSound, WinMM; Media Foundation, DirectShow, and WMV/WMA decoding via bundled FFmpeg.
- **Input & Desktop:** Wayland `xdg-shell`, xkbcommon keyboard, pointer lock, raw input, IME (`text-input-v3`), Wayland clipboard, XInput/DirectInput/Windows.Gaming.Input gamepads with rumble.
- **Networking & Security:** Winsock2 (TCP/UDP/IPv4/IPv6/IOCP/`AcceptEx`), WinHTTP, WinINet, HTTPAPI, IP Helper, CNG/CryptoAPI/Schannel/WinTrust/DPAPI.
- **Runtimes & Installers:** Automatic verified on-demand install of Microsoft VC++ 2005–2022, DirectX June 2010, .NET Framework 4.8, and .NET 6–10; MSI, WMI, COM/OLE/WinRT, MSXML, Task Scheduler 2.0, and headless multi-process Chromium.

## Requirements

GCC 13+ (C++20), `make`, `python3`, `pkg-config`, Wayland + `wayland-protocols` (>= 1.45), `xkbcommon`, PipeWire headers, `pixman`, `freetype`, `fontconfig`, `libxml2`, `libxslt`, `libpng`, OpenSSL 3, ICU 74+, `zlib`, `libcurl`, GL/EGL headers, HarfBuzz, and FFmpeg. Full self-contained builds (`make all` / `make deps`) also need `git`, `curl`, `meson`, `ninja`, `cmake`, `bison`, `perl`, `glslang`, `mingw-w64` (`x86_64` + `i686`), and multilib GCC (`-m32`).

```sh
# Arch
sudo pacman -S --needed base-devel python wayland wayland-protocols libxkbcommon libpipewire pixman freetype2 \
    fontconfig libxml2 libxslt libpng openssl icu zlib curl libglvnd harfbuzz ffmpeg

# Ubuntu 24.04 (wayland-protocols 1.45 from noble-updates)
sudo apt install g++ make python3 pkg-config libwayland-dev wayland-protocols libxkbcommon-dev libpipewire-0.3-dev \
    libpixman-1-dev libfreetype-dev libfontconfig-dev libxml2-dev libxslt1-dev libpng-dev libssl-dev \
    libicu-dev zlib1g-dev libcurl4-openssl-dev libgl-dev libegl-dev libharfbuzz-dev \
    libavformat-dev libavcodec-dev libswscale-dev libswresample-dev libavutil-dev

# Fedora
sudo dnf install gcc-c++ make python3 pkgconf-pkg-config wayland-devel wayland-protocols-devel \
    libxkbcommon-devel pipewire-devel pixman-devel freetype-devel fontconfig-devel libxml2-devel \
    libxslt-devel libpng-devel openssl-devel libicu-devel zlib-devel libcurl-devel libglvnd-devel \
    harfbuzz-devel
```

At runtime: a Vulkan driver, `libEGL.so.1`/`libOpenGL.so.0`/`libwayland-egl.so.1` for OpenGL, `libpipewire-0.3.so.0` for audio, and `lib32-*` equivalents for 32-bit programs (see `packaging/arch/PKGBUILD` for Arch multilib packages).

## Build & Install

`make` uses all CPU cores by default (`-jN` or `JOBS=N` overrides).

```sh
# Full build: bundled deps/ (DXVK, VKD3D-Proton, d7vk, dxvk-nvapi, FFmpeg, core libs),
# 64-bit runtime, 32-bit runtime, and test binaries
make all

# System install / uninstall (PREFIX=/usr/local)
sudo make install
sudo make uninstall
```

Individual targets: `make` (64-bit runtime only), `make all32` (32-bit runtime), `make deps` (bundled dependencies). Arch users can also build `titania-git` with `makepkg -si` in `packaging/arch/`.

### Steam, umu-launcher, Lutris

```sh
make all
make steam-tool && make steam-tool-install
```

`make steam-tool` assembles the self-contained tool under `build/steam/Titania-<version>/`, and `make steam-tool-install` copies it to `~/.local/share/Steam/compatibilitytools.d/` (override with `STEAM_TOOLS_DIR=...`; remove with `make steam-tool-uninstall`).

- **Steam:** Restart Steam and select **Titania** in a game's **Properties → Compatibility**.
- **umu-launcher:** `PROTONPATH=~/.local/share/Steam/compatibilitytools.d/Titania-<version> umu-run game.exe`
- **Lutris:** Symlink the tool directory into `~/.local/share/lutris/runners/wine/`.

See [docs/STEAM.md](docs/STEAM.md) for Proton-compatible knobs and troubleshooting.

## Run

```sh
titania game.exe [args...]          # or build/titania game.exe [args...]
```

Useful CLI flags: `--install-redist ID|all`, `--list-redist`, `--check-prefix`, `--clean-cache`, `--ffmpeg`.

| Variable | Meaning |
|---|---|
| `TITANIA_PREFIX` | Prefix directory (default `~/.local/share/titania/default`; `C:` → `$PREFIX/drive_c`, `Z:` → `/`) |
| `TITANIA_USERNAME` | Windows username (default `$USER`; Steam tool uses `steamuser`) |
| `TITANIA_DLL_PATH` | Extra colon-separated directories searched for native DLLs before bundled copies |
| `TITANIA_DLLOVERRIDES` | `name[,name...]=b\|n` groups separated by `;` (`b` = builtin, `n` = native) |
| `TITANIA_BUNDLED` | `0` = skip Titania's bundled DXVK/VKD3D-Proton/dxvk-nvapi/d7vk/lsteamclient |
| `TITANIA_VCREDIST` | `0` = disable automatic Microsoft redistributable installs |
| `TITANIA_EAC` / `TITANIA_BATTLEYE` | `0` = disable experimental Easy Anti-Cheat / BattlEye runtime support ([docs/ANTICHEAT.md](docs/ANTICHEAT.md)) |
| `TITANIA_SCALING` | Mode-emulation scaling: `fit` (default), `stretch`, `integer` |
| `TITANIA_ALLOW_TEARING` | `1` = request async presentation (`tearing-control-v1`) |
| `TITANIA_INHIBIT_SHORTCUTS` | `1` = allow focused fullscreen windows to grab compositor shortcuts |
| `TITANIA_AUDIO` | `null` = silent null endpoint (no PipeWire) |
| `TITANIA_LOCALE` / `TITANIA_ACP` | Override Windows locale (`en-US`, `de_DE.UTF-8`, `ja-JP`) or ANSI code page |
| `TITANIA_DEBUG` / `TITANIA_RELAY` | `TITANIA_DEBUG=1` traces loader/Wayland/Vulkan; `TITANIA_RELAY=1` dumps recent API calls on crash/exit |
| `TITANIA_STRICT` | `1` = abort on first call to an unimplemented import |

## Tests

```sh
make check                           # 64-bit core + headless suite
make check32                         # 32-bit suite (i686-w64-mingw32)
TITANIA_TEST_WESTON=1 make check     # + Wayland tests on private headless Weston
```

Also see [docs/CONFORMANCE.md](docs/CONFORMANCE.md) (Wine conformance suite against Windows 11 26100 ground truth) and `python3 -I tools/audit_guardrails.py --strict` (static ABI & safety guardrails).

## Layout

```
src/       runtime & builtin Windows DLLs (PE loader, NT/Win32, Wayland, Vulkan/GL/D2D, audio, MF/DShow, COM/WinRT)
include/   shared headers (titania.h, user.h, com.h)
gen/       thunk, export, conformance, and coverage generators
packaging/ deps.sh, install.sh, Steam compatibility tool builder, Arch PKGBUILD
tests/     dual-arch Windows test suite, Win11 26100 oracle probes, conformance harness, libFuzzer harnesses
docs/      ROADMAP.md, STEAM.md, ANTICHEAT.md, CONFORMANCE.md, BENCHMARKS.md, arch/, missing/COVERAGE.md
```

## License

Titania is licensed under **GPL-2.0-only** (see `LICENSE`). Bundled third-party layers keep their own licenses: DXVK (Zlib), VKD3D-Proton (LGPL-2.1-or-later), dxvk-nvapi (MIT), d7vk (Zlib), bundled FFmpeg/libx264 (GPL-2.0-or-later), and imported Wine conformance tests (`tests/conformance/wine/`, LGPL-2.1-or-later, not shipped with the runtime).
