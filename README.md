# Halcyon

A Wayland-native Windows compatibility runtime for x86-64 Linux, written from scratch. It
has no X11, no XWayland and no wineserver. Direct3D comes from **DXVK** / **VKD3D-Proton**
running as ordinary Windows DLLs on a zero-copy `VK_KHR_win32_surface` → Wayland bridge.

> Status: **early foundation**. The core runtime, the Wayland window manager, the Vulkan
> bridge and DXVK's Direct3D 11 path work and are covered by tests. Many subsystems games
> need (audio, gamepads, registry, networking) are not written yet. See
> [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) §13. It is not a drop-in Wine replacement
> today.

![Direct3D 11 via DXVK on Wayland](docs/img/d3d11-dxvk-weston.png)

## What works

| Area | Status |
|---|---|
| PE32+ loader (relocations, imports/exports, forwarders, API sets, static TLS, PEB->Ldr) | ✅ |
| TEB/PEB on `%gs`, threads, TLS/FLS | ✅ |
| Sync: events, mutexes, semaphores, timers, `WaitForMultipleObjects` (any/all), APCs, CRITICAL_SECTION, SRW, condition variables, WaitOnAddress, InitOnce | ✅ |
| x64 SEH: C++ exceptions, `__try/__except/__finally`, hardware faults → exceptions | ✅ |
| Files: drive mapping, case-insensitive paths, find, mappings, CRT stdio | ✅ |
| msvcrt/UCRT subset (mingw and MSVC startup, printf/scanf engine, wide strings, math) | ✅ |
| Win32 windows → `xdg_toplevel`, message queues, timers, cross-thread `SendMessage` | ✅ |
| Input: xkbcommon keyboard (layout-aware VKs), mouse, wheel (value120), raw input, pointer lock for mouse-look | ✅ (untested on real seats here) |
| Monitors, display modes; **mode emulation** via `wp_viewport` with letterboxing | ✅ |
| `vulkan-1.dll` / `winevulkan.dll` bridge (633 commands, Vulkan 1.4 headers) | ✅ |
| **Direct3D 11 via DXVK 3.2** (d3d11 + dxgi, swapchain, present) | ✅ |
| Direct3D 12 via VKD3D-Proton | same bridge, not yet tested |
| Registry, audio, gamepads, Winsock, CreateProcess, OpenGL, 32-bit apps | ❌ roadmap |

## Build

Requirements: gcc, make, python3, `libwayland-dev`, `wayland-protocols`, `libxkbcommon-dev`,
and a Vulkan loader + driver at runtime. Vulkan headers are vendored.

```sh
make                      # -> build/halcyon
```

Tests need `mingw-w64` (and optionally `clang` for the `__try` test and `weston` for the
headless Wayland tests):

```sh
make check                                   # core + headless tests
HALCYON_TEST_WESTON=1 make check             # + Wayland tests on a private headless Weston
HALCYON_TEST_WESTON=1 HALCYON_DLL_PATH=/path/to/dxvk/x64 make check   # + Direct3D 11 via DXVK
```

## Run

```sh
build/halcyon game.exe [args...]
```

For Direct3D, put DXVK's `d3d11.dll`/`dxgi.dll` (or VKD3D-Proton's `d3d12.dll`/`d3d12core.dll`)
next to the game, or point `HALCYON_DLL_PATH` at the folder that contains them. DXVK 3.2
needs `docs/dxvk-submission-timeout-race.patch`; without it the first submission can be
misreported as a GPU hang.

| Variable | Meaning |
|---|---|
| `HALCYON_PREFIX` | prefix directory (default `~/.local/share/halcyon/default`); `C:` is `$PREFIX/drive_c`, `Z:` is `/` |
| `HALCYON_DLL_PATH` | colon-separated directories searched for native DLLs (DXVK, VKD3D-Proton, redistributables) |
| `HALCYON_DEBUG` | `1` = trace loader/windowing/Vulkan, `2` = also SEH walks |
| `HALCYON_STRICT` | abort on the first call to an unimplemented import |
| `HALCYON_SCALING` | mode-emulation scaling: `fit` (default, aspect-preserving), `stretch`, `integer` |
| `HALCYON_ALLOW_TEARING` | request async presentation (`tearing-control-v1`) |

## Test results (this repository, headless Weston 13, Mesa 25.2 lavapipe)

```
== core runtime
  PASS  hello (CRT, printf, env, modules, exit code)
  PASS  threads (sync objects, SRW, CV, TLS, waits)
  PASS  files (paths, case-insensitivity, find, CRT)
  PASS  cxx (C++ exceptions, std::thread)
  PASS  seh (__try/__except/__finally, HW faults)
== window manager & Vulkan (headless)
  PASS  window (classes, messages, timers, SendMessage)
  PASS  vkinfo (vulkan-1.dll bridge)
== Wayland
  PASS  window on Wayland
  PASS  vkclear (win32 surface -> wayland, FIFO)
  PASS  vkclear fullscreen 800x600 mode emulation
  PASS  d3d11clear (DXVK d3d11+dxgi)
== 11 passed, 0 failed, 0 skipped
```

Mode emulation: the app runs at 800×600, and the compositor scales it to the 1280×720 output
with letterboxing:

![800x600 mode emulated on a 1280x720 output](docs/img/mode-emulation-800x600.png)

## Layout

```
src/loader.c     PE loader, builtin registry, unimplemented-import stubs
src/process.c    TEB/PEB, threads, environment, command line, paths, entry point
src/sync.c       handles, kernel objects, waits, futex-based user-mode primitives
src/kernel32.c   memory, heap, time, system info, NLS, console, registry stubs
src/file.c       files, directories, find, mappings, std handles
src/seh.c        x64 unwinding, exception dispatch, signals -> SEH   (+ seh_asm.S)
src/msvcrt.c     C runtime
src/user32.c     windows, messages, input, monitors, display modes, DPI
src/wayland.c    Wayland backend (xdg-shell, subsurfaces, viewporter, seat, outputs)
src/vulkan.c     vulkan-1.dll bridge (+ gen/gen_vulkan.py generated thunks)
src/misc.c       gdi32 (+D3DKMT), shell32, ole32, winmm, dwmapi, imm32, version, ...
docs/            architecture, analysis prompt for Wine/Proton-GE, DXVK race patch
```

## Notes

- `docs/ANALYSIS_PROMPT.md` is a prompt for an AI agent to audit Wine upstream and Proton-GE
  for performance and compatibility improvements. Its findings feed the roadmap.
- `docs/dxvk-submission-timeout-race.patch` fixes a DXVK 3.2 initialization race that this
  runtime exposed. See ARCHITECTURE.md §12.
- Third-party: Vulkan headers (Apache-2.0/MIT, `third_party/vulkan`), `kde-output-order-v1.xml`
  (MIT-CMU, `third_party/protocols`).
