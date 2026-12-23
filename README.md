<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/titania-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/titania-logo-light.svg">
    <img alt="Titania" src="assets/titania-logo-light.svg" width="480">
  </picture>
</p>

# Titania

A Wayland-native Windows compatibility runtime for Linux (`x86-64` and `i386`), written from scratch in C++20 with **no X11, no XWayland, and no wineserver**.

**Goal:** Deliver full Windows 11 (`10.0.26100`) functionality on modern Linux — running Windows games, launchers, anti-cheat runtimes, and desktop applications directly on Wayland, PipeWire, and Vulkan (with Direct3D 8/9/10/11/12 via DXVK and VKD3D-Proton running as standard Windows DLLs over a zero-copy `VK_KHR_win32_surface` → Wayland bridge).

> Coverage & docs: [docs/missing/COVERAGE.md](docs/missing/COVERAGE.md) · [docs/STEAM.md](docs/STEAM.md) · [docs/ANTICHEAT.md](docs/ANTICHEAT.md) · [docs/CONFORMANCE.md](docs/CONFORMANCE.md) · [docs/ROADMAP.md](docs/ROADMAP.md) · [docs/BENCHMARKS.md](docs/BENCHMARKS.md)

---

## Dependencies

Core build requirements: `g++` (GCC 13+, C++20), `make`, `python3`, `pkg-config`, Wayland, `wayland-protocols` (≥ 1.45), `xkbcommon`, PipeWire headers, `pixman`, `freetype2`, `fontconfig`, `libxml2` (≥ 2.9), `libxslt`, `libpng`, OpenSSL 3, ICU (≥ 74), `zlib`, `libcurl` headers, `libglvnd` (GL/EGL headers), and optional `harfbuzz` and `ffmpeg`.

For `make all` / `make deps` (self-contained bundled builds of DXVK, VKD3D-Proton, dxvk-nvapi, d7vk, vkd3d, FFmpeg, OpenSSL, libxkbcommon, ICU, libxml2, libxslt, libjpeg-turbo, Liberation fonts, and `lsteamclient`), also install `git`, `curl`, `meson` (≥ 1.0), `ninja`, `cmake`, `bison`, `perl`, `glslang`, `mingw-w64` (`x86_64` + `i686`), multilib GCC (`-m32`), and optionally `nasm`.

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

At runtime: a Vulkan driver/loader, PipeWire (`libpipewire-0.3.so.0`, falls back to a silent null endpoint if absent), and for OpenGL `libEGL.so.1`, `libOpenGL.so.0`, and `libwayland-egl.so.1`. For Microsoft metric-compatible fonts, install `ttf-ms-fonts` (AUR) or `ttf-liberation`.

---

## Build & Install

`make` uses all CPU cores by default (`-j$(nproc)`); override with `-jN` or `JOBS=N`.

### Full build & Steam compatibility tool (recommended)

```sh
make all                               # builds deps/ (DXVK, VKD3D-Proton, FFmpeg, corelibs, ...),
                                       # both 64-bit & 32-bit runtimes, and test binaries
make steam-tool && make steam-tool-install
                                       # packages build/steam/Titania-<version>/ and installs it to
                                       # ~/.local/share/Steam/compatibilitytools.d/
                                       # (override destination with STEAM_TOOLS_DIR=...)
make steam-tool-uninstall              # removes the installed Steam compatibility tool
```

Restart Steam and select **Titania** in a game's *Properties → Compatibility*. The Steam tool directory is self-contained and also works with `umu-launcher` (`PROTONPATH=<tool-dir> umu-run game.exe`) and Lutris (symlink into `~/.local/share/lutris/runners/wine/`). See [docs/STEAM.md](docs/STEAM.md).

### System / standalone build targets

```sh
make                                   # 64-bit runtime only -> build/titania
make deps                              # bundled dependencies only -> deps/
make all32                             # 32-bit runtime only -> build32/titania
sudo make install                      # installs to PREFIX=/usr/local (also DESTDIR, BINDIR, LIBDIR, DATADIR)
sudo make uninstall                    # removes exactly the files recorded in install-manifest
```

---

## Automatic Runtime & Library Installation

Titania does not ship Microsoft's proprietary runtime files and prefers Microsoft's official redistributables over builtins where real runtimes work best.

At application startup, Titania inspects the executable's and its DLLs' imports. When it detects a required runtime missing from the prefix — such as **Visual C++ 2005–2022** (`msvcr*`, `msvcp*`, `vcruntime140`, `mfc*`), **DirectX End-User Runtime** (`d3dx*`, `d3dcompiler_33..43`, `xaudio2_0..7`), **MSXML 4.0**, **.NET Framework 4.8**, **.NET 6/8/9/10** (Desktop & ASP.NET Core, on demand via `runtimeconfig.json`), **WebView2**, **PhysX**, or **Microsoft GameInput** — it automatically:

1. Downloads the official installer from Microsoft using the host's `curl` (or reuses the shared cache in `$XDG_CACHE_HOME/titania/redist`).
2. Verifies the pinned SHA-256 hash and Authenticode signature against compiled-in Microsoft code-signing roots.
3. Installs the runtime silently into the prefix while displaying a Wayland progress window (or one status line per step on stderr when headless), then launches the application.

You can manage redistributables manually with `--list-redist`, `--install-redist`, `--install-vcredist`, or disable automatic startup installation with `TITANIA_VCREDIST=0`.

---

## Command-Line Arguments

```sh
titania [OPTIONS] [--] program.exe [args...]
```

| Argument | Description |
|---|---|
| `-d`, `--debug` | Enable loader, windowing, and Vulkan debug logging (same as `TITANIA_DEBUG=1`). |
| `--version` | Print Titania version, architecture (`x86-64` / `i386`), and exit. |
| `--imports <program.exe>` | List unresolved imports of `<program.exe>` and its DLLs without running it. |
| `--install-vcredist [PREFIX]` | Download, verify, and install Microsoft's VC++ 2015–2022 runtime into `PREFIX` (default: `TITANIA_PREFIX` or `~/.local/share/titania`). |
| `--install-redist <ID[,ID...]|all> [PREFIX]` | Download, verify, and install the named redistributable(s) (or `all`) into `PREFIX`. |
| `--list-redist [PREFIX]` | List all known redistributables and their install state in `PREFIX`. |
| `--redist-ui [--for NAME] [--failed ID REASON]... <IDS> <PREFIX>` | Launch the graphical redistributable installer progress window for `IDS` in `PREFIX`. |
| `--builtin <NAME> [ARGS...]` | Run a builtin Windows utility stub (`msiexec`, `regsvr32`, `explorer`, `netsh`, `schtasks`, `hostopen`, `steam`). Passing a `.msi` file directly also auto-invokes `msiexec /i`. |
| `--open <FILE>` | Open/run a `.exe`, `.msi`, `.lnk`, or `.bat` from the desktop in the prefix containing `FILE`. |
| `--sync-shortcuts [PREFIX]` | Generate `.desktop` menu entries for Windows Start Menu / Desktop shortcuts in `PREFIX`. |
| `--remove-shortcuts [PREFIX]` | Remove Titania-created `.desktop` menu entries for `PREFIX` (or all prefixes if omitted). |
| `--clean-cache` | Delete cached PE image layouts and downloaded redistributable installers (`~/.cache/titania`). |
| `--check-prefix [PREFIX]` | Report Windows 11 skeleton files/registry entries missing from `PREFIX` without modifying it. |
| `--native-path <WINPATH>` | Print the resolved Linux path for a Windows path inside `TITANIA_PREFIX`. |
| `--ffmpeg` | Print which FFmpeg libraries this runtime uses (exits `1` if none). |
| `--vk-devices` | Print the count of host Vulkan physical devices detected. |
| `--check-exports` | Check builtin DLL export tables for duplicate symbol names across tables. |
| `--resolve` | Read `dll!name` lines from stdin and print any not resolved by a builtin table. |
| `--` | Stop parsing Titania options; treat remaining arguments as `<program.exe> [args...]`. |

---

## Environment Variables

### Prefix, Locale & Identity

| Variable | Default | Description |
|---|---|---|
| `TITANIA_PREFIX` | `~/.local/share/titania` (or `$XDG_DATA_HOME/titania`) | Path to the Windows 11 prefix directory. |
| `TITANIA_USERNAME` | Host username (`steamuser` in Steam tool) | Windows username reported to applications. |
| `TITANIA_LOCALE` | From `LC_ALL` / `LC_CTYPE` / `LANG` | Windows locale (e.g. `en-US`, `de-DE`, `ja-JP`); also sets default ANSI/OEM code pages. |
| `TITANIA_UI_LANGUAGE` | From `LC_ALL` / `LC_MESSAGES` / `LANG` | Windows display (MUI) language. |
| `TITANIA_ACP` | Derived from `TITANIA_LOCALE` | Override ANSI/OEM code page (numeric like `932`/`1252`, or `utf8`). |
| `TITANIA_WINENV_<NAME>` | *(unset)* | Pass `<NAME>=<value>` directly into the Windows process environment, bypassing host-env filtering. |
| `TITANIA_SHORTCUTS` | `1` (enabled) | `0` disables automatic `.desktop` menu entry sync when installers exit. |
| `TITANIA_TRASH` | `1` (enabled) | `0` disables XDG Trash integration (`~/.local/share/Trash`) for Recycle Bin operations. |

### DLLs, Redistributables, Proton & Anti-Cheat

| Variable | Default | Description |
|---|---|---|
| `TITANIA_DLL_PATH` | *(unset)* | Colon-separated directories searched for native DLLs before bundled DXVK/VKD3D-Proton. |
| `TITANIA_DLLOVERRIDES` | *(unset)* | Semicolon-separated `name[,name...]=b\|n` rules (`b` = builtin, `n` = native only; trailing `*` prefix match). |
| `TITANIA_BUNDLED` | `1` (enabled) | `0` disables Titania's bundled DXVK, VKD3D-Proton, dxvk-nvapi, d7vk, and `lsteamclient`. |
| `TITANIA_PROTON` | Auto-discovered in Steam | Path to a Proton directory for shared files/fonts; `0` disables Proton integration. |
| `TITANIA_WINE_DLLS` | Auto (bundled / Proton / system Wine) | Colon-separated directories searched for pure-Windows PE DLLs (e.g. `lsteamclient`). |
| `TITANIA_GDIPLUS` | `builtin` | `builtin` uses Titania's native `gdiplus.dll`; `proton` loads Proton/Wine's PE `gdiplus.dll`. |
| `TITANIA_VKD3D_PATH` | Bundled `deps/vkd3d` or system | Directory containing `libvkd3d-utils.so.1` for `d3dcompiler`; `0` disables it. |
| `TITANIA_NVNGX_DIR` | Auto next to `libGLX_nvidia` | Absolute path to NVIDIA's `nvngx.dll` directory; `0` disables linking it into `system32`. |
| `TITANIA_VCREDIST` | `1` (enabled) | `0` disables automatic startup installation of Microsoft redistributables (`--install-redist` still works). |
| `TITANIA_REDIST_UI` | Auto (GUI on Wayland, stderr headless) | `1` forces the graphical redistributable progress window; `0` forces stderr text output. |
| `TITANIA_REDIST_URL_<ID>_<ARCH>` | Official Microsoft URL | Override download URL for redistributable `<ID>` and arch `X64`/`X86` (also `TITANIA_VCREDIST_URL_X64`/`_X86`). |
| `TITANIA_REDIST_SHA256_<ID>_<ARCH>` | Compiled-in SHA-256 pin | Override expected SHA-256 for redistributable `<ID>` (`-` disables the pin). |
| `TITANIA_EAC` | `1` (on) | `0` disables Easy Anti-Cheat (legacy + EOS) support via Steam's Proton EAC Runtime ([docs/ANTICHEAT.md](docs/ANTICHEAT.md)). |
| `TITANIA_BATTLEYE` | `1` (on) | `0` disables BattlEye support via Steam's Proton BattlEye Runtime ([docs/ANTICHEAT.md](docs/ANTICHEAT.md)). |
| `TITANIA_ANTICHEAT` | `1` (on) | `0` or `1` toggles both EAC and BattlEye at once (per-system variables override it). |

### Graphics, Wayland, Media & Text

| Variable | Default | Description |
|---|---|---|
| `TITANIA_SCALING` | `fit` | Mode-emulation scaling: `fit` (aspect-preserving), `stretch`, or `integer`. |
| `TITANIA_ALLOW_TEARING` | `0` (off) | `1` requests async presentation (`tearing-control-v1`) for **OpenGL (EGL) and cross-process frames only** — does not affect Vulkan, DXVK, or VKD3D-Proton, which already tear automatically via Vulkan WSI when VSync is disabled. |
| `TITANIA_COMMIT_PACING` | *(off)* | `fifo`, `time`, `both`, or `track`: Wayland `fifo-v1` / `commit-timing-v1` pacing for GDI frames. |
| `TITANIA_CONTENT_TYPE` | `game` | Wayland `wp_content_type_v1` hint: `game`, `video`, `photo`, or `none`. |
| `TITANIA_INHIBIT_SHORTCUTS` | `0` (off) | `1` inhibits compositor shortcuts (Alt+Tab, Super) for focused fullscreen windows. |
| `TITANIA_EXPLICIT_SYNC` | `1` (on) | `0` disables `linux-drm-syncobj-v1` explicit sync on cross-process swapchains (local Vulkan/DXVK/VKD3D-Proton and EGL swapchains use driver Wayland WSI explicit sync automatically). |
| `TITANIA_DCOMP` | `1` (on) | `0` disables DirectComposition (`DCompositionCreateDevice*` returns `E_NOTIMPL`). |
| `TITANIA_XDG_POPUP` | `1` (on) | `0` disables native `xdg_popup` surfaces for menus/tooltips. |
| `TITANIA_GL_EXE_NAME` | `1` (on) | `0` disables reporting the Windows `.exe` name to OpenGL/Mesa driver profiles. |
| `TITANIA_DRM_ROOT` | `/sys/class/drm` | Override DRM sysfs directory used for GPU/display enumeration. |
| `TITANIA_FFMPEG` | `1` (on) | `0` disables FFmpeg loading (no Media Foundation / DirectShow video or compressed audio decoding). |
| `TITANIA_FFMPEG_PATH` | Bundled `deps/` or system | Absolute directory containing FFmpeg shared libraries. |
| `TITANIA_DWRITE_NO_HARFBUZZ` | *(unset)* | Set to disable HarfBuzz shaping in DirectWrite. |
| `TITANIA_USP10_NO_HARFBUZZ` | *(unset)* | Set to disable HarfBuzz shaping in Uniscribe (`usp10`). |
| `TITANIA_MSGBOX` | Auto (`dialog` on Wayland, `auto` headless) | `auto` logs and auto-answers `MessageBox` calls without showing a UI; `dialog` forces GUI dialogs. |

### Audio, MIDI & Input

| Variable | Default | Description |
|---|---|---|
| `TITANIA_AUDIO` | PipeWire | `null` disables PipeWire and uses a silent real-time null audio endpoint. |
| `TITANIA_MIDI_SYNTH` | Auto (`fluidsynth` if SoundFont found, else `builtin`) | Force `builtin` (FM GM synth) or `fluidsynth` for MIDI playback. |
| `TITANIA_SOUNDFONT` | Auto-discovered system `.sf2` | Path to a SoundFont file for FluidSynth MIDI synthesis. |
| `TITANIA_MIDI_LATENCY_MS` | Adaptive (~50 ms) | Fixed MIDI render latency in milliseconds. |
| `TITANIA_MIDI_DUMP` | *(unset)* | Write rendered MIDI synth output to the specified `.wav` file. |
| `TITANIA_MIDI_STATS` | *(unset)* | Set to log MIDI render callback timings on stderr at stop. |
| `TITANIA_XINPUT` | `1` (on) | `0` disables XInput gamepad exposure. |
| `TITANIA_JOYSTICK` | `1` (on) | `0` disables all evdev joystick/gamepad enumeration. |
| `TITANIA_INPUT_DIR` | `/dev/input` | Directory scanned for evdev input devices. |
| `TITANIA_HID_ROOT` | `/dev` / `/sys` | Override root path for HID device enumeration. |
| `TITANIA_SYSFS` | *(empty)* | Prefix for sysfs lookups (battery/controller metadata). |

### System, Memory, Scheduling, Network & Printing

| Variable | Default | Description |
|---|---|---|
| `TITANIA_UAC` | `0` (elevated admin token) | `1` gives processes a UAC-filtered standard user token instead of an elevated token. |
| `TITANIA_CREDENTIALS` | Auto (`secret-service` if D-Bus available, else `file`) | Credential Manager backend: `secret-service` or `file`. |
| `TITANIA_PRINT_CUPS` | `1` (on) | `0` disables CUPS printer enumeration (only the built-in PDF printer remains). |
| `TITANIA_WPAD_URL` | *(unset, falls back to `WPAD_URL`)* | Explicit WPAD PAC URL for WinINet/WinHTTP proxy auto-discovery. |
| `TITANIA_IO_URING` | `1` (on when kernel supports it) | `0` disables `io_uring` async file I/O (uses synchronous path); `always` forces `io_uring`. |
| `TITANIA_TICK_MS` | `1` (ms) | `KUSER_SHARED_DATA` clock update interval (`1` to `15.625` ms). |
| `TITANIA_WAIT_SPIN_US` | `4` (µs) | User-mode spin duration before futex sleep in synchronization waits (`0` disables spinning). |
| `TITANIA_SYSCALL_DISPATCH` | `1` (on on Linux ≥ 5.11) | `0` disables Linux Syscall User Dispatch (SUD) for raw `syscall` instructions. |
| `TITANIA_NATIVE_STUBS` | `0` (off) | `1` uses native Windows-identical `ntdll` syscall stubs dispatched through SUD. |
| `TITANIA_VM_LAYOUT` | Pooled Windows-style VA layout | `legacy` disables pooled VA reservations and lets the Linux kernel place mappings directly. |
| `TITANIA_ASLR` | `1` (on) | `0` disables high-entropy ASLR placement for deterministic low addresses. |
| `TITANIA_PRELOAD_GPU` | Auto (on for GUI/graphics executables) | `1` always preloads GPU driver libraries above 2 GiB; `0` never preloads them. |
| `TITANIA_IMAGE_CACHE` | `1` (on) | `0` disables the pre-relocated PE image mmap cache (`~/.cache/titania/images`). |
| `TITANIA_IMAGE_CACHE_MIN` | `1048576` (1 MiB) | Minimum image size in bytes eligible for the PE image cache. |
| `TITANIA_IMAGE_CACHE_MB` | `4096` (4 GiB) | Maximum total size of the PE image cache in MiB. |
| `TITANIA_FP_ROOT` / `TITANIA_FP_VOLDEV` | Host sysfs / root block device | Override system/volume device paths used for hardware fingerprinting. |

### Debugging & Diagnostics

| Variable | Default | Description |
|---|---|---|
| `TITANIA_DEBUG` | `0` (off) | `1` traces loader, windowing, and Vulkan; `2` also traces SEH unwinds. |
| `TITANIA_FRAME_TRACE` | as `TITANIA_DEBUG` | `1` logs only frame times: one line per hitch (a frame of more than 10 ms and 2.5 times the usual length) with where its time went (pipeline creation, acquire, present, submit, fences, waits, page faults), and a summary every 10 s; `0` leaves these lines out. On Steam: `PROTON_LOG=1 TITANIA_FRAME_TRACE=1 %command%`. |
| `TITANIA_LOG` | `stderr` | File path for Titania, DXVK, and VKD3D-Proton log output. |
| `TITANIA_STRICT` | `0` (off) | Set to abort immediately on the first call to an unimplemented import or guard violation. |
| `TITANIA_RELAY` | `0` (off) | `1` records a ring buffer of recent builtin/syscall calls dumped on crash/exit; `count` dumps call counts at exit. |
| `TITANIA_RELAY_DUMP_N` | `40` | Number of top functions printed by `TITANIA_RELAY=count`. |
| `TITANIA_RELAY_DUMP_SECS` | `0` (off) | Periodically dump `TITANIA_RELAY=count` statistics every `N` seconds. |
| `TITANIA_TRACE_SYSCALLS` | `0` (off) | `1` traces NT syscalls and non-module / failing guest `GetProcAddress` calls. |
| `TITANIA_MILESTONES` | `0` (off) | `1` logs one-time startup/runtime lifecycle milestones. |
| `TITANIA_XP_STATS` | `0` (off) | `1` logs cross-process swapchain present/commit/display timings. |
| `TITANIA_ABORT_AFTER` | `0` (off) | Dump all thread stacks (and relay ring if enabled) and abort after `N` seconds. |
| `TITANIA_PAUSE_ON_FAULT` | `0` (off) | Set to sleep 30 s on the first unhandled fault (for attaching a debugger). |
| `TITANIA_LOADER_POISON` | `0` (off) | `1` poisons unloaded module structures to catch loader use-after-free bugs. |
| `TITANIA_SCHED_STDERR` | `0` (off) | Set to keep Task Scheduler / service child stderr attached instead of redirecting to `/dev/null`. |
| `DXVK_LOG_PATH`, `VKD3D_LOG_FILE` | Forwarded to `TITANIA_LOG` / `stderr` | Override DXVK/VKD3D-Proton log output paths (levels via `DXVK_LOG_LEVEL`, `VKD3D_DEBUG`). |

---

## Tests

### Full native test suite (64-bit & 32-bit)

```sh
# the tests write and delete as you do (Z: is /), so tests/run_tests.sh runs only in a sandbox (needs bubblewrap)
make runtime test-bins && sh tests/sandbox.sh -w "$PWD/build" sh tests/run_tests.sh   # all 64-bit tests
make ARCH=i386 runtime test-bins && sh tests/sandbox.sh -w "$PWD/build32" env TITANIA_TEST_BUILD=build32 sh tests/run_tests.sh   # all 32-bit tests
make runtime && sh tests/sandbox.sh -w "$PWD/build" tests/ci_smoke.sh   # the fast headless CI smoke subset
```

`tests/run_tests.sh` runs core runtime, headless Vulkan/window-manager, and private Wayland compositor checks (Weston by default; pass `TITANIA_TEST_KWIN=1` to run Wayland/remote-swapchain checks on KWin). Tests needing optional hardware (GPU/DXVK, `/dev/uinput`, FFmpeg) skip cleanly with a reason.

### Running individual tests or specific groups

```sh
# Build and run one test binary directly (64-bit or 32-bit)
make build/tests/sync.exe && sh tests/sandbox.sh -w "$PWD/build" build/titania build/tests/sync.exe
make ARCH=i386 build32/tests/sync.exe && sh tests/sandbox.sh -w "$PWD/build32" build32/titania build32/tests/sync.exe

# Run a single test or filtered subset through the harness (isolated prefix + environment)
sh tests/sandbox.sh -w "$PWD/build" env TITANIA_TEST_ONLY='^sync ' sh tests/run_tests.sh   # filter by test name (grep -E)
sh tests/sandbox.sh -w "$PWD/build" env TITANIA_TEST_KWIN=1 sh tests/run_tests.sh          # run Wayland tests against KWin

# Interactive gamepad test (requires read/write access to /dev/uinput or /dev/input/event*)
bwrap --ro-bind / / --dev-bind /dev /dev --tmpfs /dev/shm --proc /proc --tmpfs /tmp --tmpfs "/run/user/$(id -u)" --unshare-net \
    --unshare-pid --die-with-parent --setenv TITANIA_PREFIX /tmp/pfx build/titania build/tests/xinput.exe live 15
```

### Conformance, Win11 Ground-Truth Oracles & Guardrails

```sh
# Wine conformance test suite (strict Windows mode, todo_wine disabled)
python3 gen/conformance/conformance.py run --dll ntdll,kernel32

# Static ABI / pointer-probe / lock-order / XMM-spill guardrails
python3 -I tools/audit_guardrails.py --obj build --strict

# Live Windows 11 26100 oracle probes (see tools/win_probe/ and .github/workflows/win-probe.yml)
# Golden TSVs captured on real Windows 11 are compared against Titania dual-arch output.
```

---

## License

Titania is licensed under **GPL-2.0-only** (`LICENSE`). Bundled Direct3D/media layers keep their respective licenses: DXVK (Zlib), VKD3D-Proton (LGPL-2.1-or-later), dxvk-nvapi (MIT), d7vk (Zlib), FFmpeg/x264 (GPL-2.0-or-later), and imported Wine conformance tests (`tests/conformance/wine/`, LGPL-2.1-or-later, not part of the installed runtime).
