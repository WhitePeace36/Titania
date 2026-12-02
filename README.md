# Titania

A Wayland-native Windows compatibility runtime for x86-64 Linux, written from scratch. It
has no X11, no XWayland and no wineserver. Direct3D comes from **DXVK** / **VKD3D-Proton**
running as ordinary Windows DLLs on a zero-copy `VK_KHR_win32_surface` → Wayland bridge.

> Status: **early but broadening**. The core runtime, the Wayland window manager, the
> Vulkan bridge, DXVK's Direct3D 11 path, the registry, Winsock, WASAPI audio and XInput
> gamepads work and are covered by tests. It is not a drop-in Wine replacement yet: MSVC
> runtime builtins, overlapped sockets, cross-process kernel objects and 32-bit apps are
> still missing. See
> [docs/arch/README.md](docs/arch/README.md) ("Status and roadmap").

Written in a C++20 subset (no exceptions/RTTI across the Windows ABI). Why C++ and not C is
explained in [docs/LANGUAGE.md](docs/LANGUAGE.md).

![Direct3D 11 via DXVK on Wayland](docs/img/d3d11-dxvk-weston.png)

## What works

| Area | Status |
|---|---|
| PE32+ loader (relocations, imports/exports, forwarders, API sets, static TLS, PEB->Ldr) | ✅ |
| TEB/PEB on `%gs`, threads, TLS/FLS | ✅ |
| Sync: events, mutexes, semaphores, timers, `WaitForMultipleObjects` (any/all), APCs, CRITICAL_SECTION, SRW, condition variables, WaitOnAddress, InitOnce | ✅ |
| x64 SEH: C++ exceptions, `__try/__except/__finally`, hardware faults → exceptions | ✅ |
| Files: drive mapping, case-insensitive paths, Win32 path normalisation, find, mappings, CRT stdio; share modes, delete/rename semantics and running images across processes | ✅ |
| msvcrt/UCRT subset (mingw and MSVC startup, printf/scanf engine, wide strings, math) | ✅ |
| Win32 windows → `xdg_toplevel`, message queues, timers, cross-thread `SendMessage` | ✅ |
| Input: xkbcommon keyboard (layout-aware VKs), mouse, wheel (value120), raw input, pointer lock for mouse-look | ✅ (untested on real seats here) |
| Monitors, display modes; **mode emulation** via `wp_viewport` with letterboxing | ✅ |
| `vulkan-1.dll` / `winevulkan.dll` bridge (633 commands, Vulkan 1.4 headers) | ✅ |
| **Direct3D 11 via DXVK 3.2** (d3d11 + dxgi, swapchain, present) | ✅ |
| **Direct3D 8, 9, 10 via DXVK** (d3d10.dll/d3d10_1.dll are Titania's, over DXVK's d3d10core) | ✅ |
| **Direct3D 12 via VKD3D-Proton 3.1** (d3d12 + d3d12core, DXGI from DXVK, swapchain on the queue) | ✅ |
| **Games: Godot 4.7.2** (official Windows build; Vulkan and D3D12 renderers). Faster than Wine 11 when CPU-bound, see [docs/BENCHMARKS.md](docs/BENCHMARKS.md) | ✅ |
| Registry: persistent text hives, full `Reg*` A/W API, seeded Windows 10 / CPU / DirectX keys | ✅ |
| Winsock: TCP/UDP, IPv4/IPv6, `select`/`WSAPoll`, `getaddrinfo`; `WSAEventSelect`, `WSAAsyncSelect` and the `WSAAsyncGetXByY` resolvers, wsock32 (own ordinals, Winsock 1.1), overlapped sockets on events/IOCP/APCs, `AcceptEx`/`ConnectEx`/`DisconnectEx` (epoll reactor) | ✅ |
| IP Helper: adapters, interface tables, LUIDs, change notifications (netlink) | ✅ |
| Audio: MMDevAPI/WASAPI (`IAudioClient3`, event/timer driven, clock, volume, capture, loopback, endpoint volume, sessions, hotplug) on native PipeWire, PulseAudio protocol as fallback; waveOut/waveIn, PlaySound; builtin XAudio2 2.7-2.9 and X3DAudio | ✅ (DirectSound, xWMA: roadmap) |
| Gamepads: XInput on evdev, hotplug, rumble, Xbox and PlayStation/Nintendo layouts, `XInputGetStateEx` | ✅ (WGI/DirectInput: roadmap) |
| COM: `CoCreateInstance`/`CoGetClassObject` for builtin classes; OLE Automation (BSTR, VARIANT, SAFEARRAY) | ✅ |
| MSXML 3/6 (`IXMLDOMDocument3`, XPath `selectNodes`) on libxml2 | ✅ |
| Processes: `CreateProcess` (exact command line, environment block, std handles, `CREATE_SUSPENDED`, 32-bit exit codes), job objects | ✅ |
| Cross-process kernel objects: handle inheritance, named events/mutexes/sections, `DuplicateHandle` between processes (handle broker), access rights on sections and files | ✅ |
| I/O completion ports, overlapped file/pipe/socket I/O with cancel, named pipes (also across processes) | ✅ |
| Directory change notifications: `ReadDirectoryChangesW` (sync, overlapped, IOCP, completion routines, subtrees), `FindFirstChangeNotification` on inotify | ✅ |
| ntdll system calls (`Nt*` file, directory, registry, process, thread, memory classes); `SuspendThread`, `Get/SetThreadContext` | ✅ |
| Security: tokens, SIDs, ACLs/aclapi, `AccessCheck`; CNG, CryptoAPI, crypt32 (system CA store), DPAPI | ✅ |
| shlwapi `Path*`/`Str*`/`SH*`, rpcrt4 UUIDs, window stations/desktops | ✅ |
| **GDI**: DCs, DIBs, blits/ROPs, shapes, regions, paths, mapping modes, alpha, FreeType text; window DCs presented through `wl_shm` | ✅ |
| **OpenGL**: `opengl32.dll`/WGL on EGL, GL calls straight into the host driver (2974 functions, GL 4.6 compat/core, ES via WGL_EXT_create_context_es2_profile), pixel formats with MSAA/sRGB, swap control | ✅ |
| user32 resources (strings, menus, accelerators), clipboard (in-process), version resources, pdh counters | ✅ |
| Classic Win32 apps (MFC, Delphi, Inno Setup): WMI hardware queries (`Win32_*` from DMI/CPUID/sysfs), INI files, activation contexts, dialogs, `BUTTON`/`EDIT`/`STATIC`/`LISTBOX`/`COMBOBOX`, menu bars and popup menus, non-client scroll bars, list view and tree view, window hooks (`WH_CBT`), atoms, mmio/RIFF, UAC elevation for `runas`, processor topology | ✅ (toolbar, status bar, tab and other comctl32 controls: roadmap) |
| **Chromium** (headless, multi-process): `--dump-dom` of local pages and HTTPS sites | ✅ |
| **32-bit programs**: a 32-bit build of the runtime (`make all32`), started automatically for PE32 programs; the test suite passes on it; Direct3D 8/9 through Wine's wined3d on Titania's OpenGL; Vulkan with Windows↔Linux structure conversion, so DXVK x86 (d3d8–11) runs | ✅ (ray tracing/descriptor-heap extensions hidden) |
| **Media Foundation**: mfplat core objects; the source reader (`MFCreateSourceReaderFromURL`/`ByteStream`) decoding with FFmpeg to RGB/YUV/PCM, seeking, async mode | ✅ (64-bit; media session, sink writer, MFTs: roadmap) |
| MSVC C++ runtime: Microsoft's redistributable installed into new prefixes (verified download, silent install); builtin `msvcp140` (x86-64, STL exceptions, threads, locales, iostreams) as the fallback | ✅ (builtin: `time_get`, named locales, 32-bit: roadmap) |
| DirectX End-User Runtime (June 2010: D3DX 9/10/11, D3DCompiler 33-43, XAudio2 2.7, XACT): Microsoft's package installed when a program asks for one of its DLLs (`titania --install-redist directx`) | ✅ (64-bit XAudio2 2.0-2.7 stay builtin) |
| .NET Framework 4.8: .NET programs and CLR hosts start through `mscoree.dll` (Titania's shim, forwarding to the framework's `mscoreei.dll`); Microsoft's framework is installed on demand from its offline installer (`titania --install-redist dotnet48`); console, crypto, sockets, WinForms programs run on x64 and x86 | ✅ (no NGEN images, `HttpListener` and .NET 3.5: roadmap) |
| IME, Wayland clipboard | ❌ roadmap |

## Build

Requirements: g++ (C++20), make, python3, `libwayland-dev`, `wayland-protocols` (>= 1.45: pointer-warp),
`libxkbcommon-dev`, `libpulse-dev`, `libpixman-1-dev`, FreeType, fontconfig, libxml2, libpng, the
Mesa/glvnd GL and EGL headers (`GL/gl.h`, `GL/glext.h`, `EGL/egl.h`; generated GL thunks come
from them), and a Vulkan loader + driver at runtime. OpenGL needs `libEGL.so.1`,
`libOpenGL.so.0` and `libwayland-egl.so.1` at runtime (loaded on first use). Vulkan headers
are vendored. Audio goes through PipeWire (pipewire-pulse) or PulseAudio.

`make` uses every CPU core by default (`-j$(nproc)`); an explicit `-jN` or `JOBS=N` overrides it.

```sh
make all                  # all of it: 64- and 32-bit runtimes, both test suites' programs, deps/
make                      # -> build/titania (= make runtime: the runtime for one ARCH)
make deps                 # -> deps/: Titania's own DXVK (patched, built from source) and VKD3D-Proton
make all32                # -> build32/titania, the 32-bit runtime (needs lib32-libpulse, lib32-pixman,
                          #    lib32 Mesa/Vulkan, lib32-wayland ...; titania starts it for 32-bit programs)
make check32              # the test suite as 32-bit programs (i686-w64-mingw32)
```

Tests need `mingw-w64`. Optional: `clang` for the `__try` test, `weston` for the headless
Wayland tests, and `pulseaudio` + `pulseaudio-utils` (the runner starts a private server with
a null sink and records it to check that the tone arrived):

```sh
make check                                   # core + headless tests
TITANIA_TEST_WESTON=1 make check             # + Wayland tests on a private headless Weston
TITANIA_TEST_WESTON=1 TITANIA_DLL_PATH=/path/to/dxvk/x64 make check   # + Direct3D 11 via DXVK
TITANIA_TEST_WESTON=1 TITANIA_DLL_PATH=/path/to/dxvk/x64:/path/to/vkd3d-proton/x64 make check   # + Direct3D 12
TITANIA_TEST_KWIN=1 ...                      # the Wayland tests on a private kwin_wayland --virtual
TITANIA_REQUIRE_SYNC=1 ...                   # fail (not skip) when no compositor with linux-drm-syncobj-v1 ran the explicit-sync tests
```

## Install

```sh
make all                              # the 32-bit runtime and deps/ are installed when built
sudo make install                     # PREFIX=/usr/local; also DESTDIR, BINDIR, LIBDIR, DATADIR
sudo make uninstall                   # same PREFIX/LIBDIR: removes exactly what install listed
titania --clean-cache                 # delete your caches (images, downloaded VC++ installers)
```

Fonts: Windows programs get the host's fonts through fontconfig. Microsoft's core fonts are not downloadable from
Microsoft any more; install them from your distribution (Arch: `ttf-ms-fonts` from the AUR) or at least
`ttf-liberation`, whose Liberation Sans/Serif/Mono have the metrics of Arial, Times New Roman and Courier New.

`make install` puts the runtimes under `$LIBDIR/titania/{x86_64,i386}/` (each with its
`ntdll.so`), DXVK and VKD3D-Proton under `$LIBDIR/titania/{dxvk,vkd3d-proton}/`, links
`$BINDIR/titania` to the 64-bit one and writes every installed path to
`$LIBDIR/titania/install-manifest`. `make uninstall` removes the files in that manifest and
nothing else: prefixes (`~/.local/share/titania`) and the image cache (up to 4 GiB in
`~/.cache/titania/images`) are per-user data and stay; uninstall prints how to remove the cache.

### Steam, umu-launcher, Lutris

```sh
make all && make steam-tool-install   # ~/.local/share/Steam/compatibilitytools.d/Titania-<version>/
make steam-tool-uninstall             # removes that directory; nothing else was installed
```

Restart Steam and pick "Titania" in a game's Properties > Compatibility. The tool directory is
self-contained (both runtimes, Titania's DXVK/VKD3D-Proton, a Proton-compatible `proton` entry
point); each game gets its own prefix in `steamapps/compatdata/<appid>/pfx` (`titania-pfx` when Proton
already made a prefix there). umu-launcher: `PROTONPATH=<tool directory> umu-run game.exe`. It is a
native build that runs outside the Steam Linux Runtime. Details, knobs (`PROTON_LOG=1`, ...) and Lutris:
[docs/STEAM.md](docs/STEAM.md).

Desktop integration: `make install` adds a hidden `titania.desktop` for the Windows MIME types
(.exe, .msi, .lnk, .bat), so a double-click runs `titania --open FILE` (in the prefix the file
lies in). Shortcuts that installers save (Start Menu\Programs, Desktop) become menu entries
`~/.local/share/applications/titania-<id>.desktop` with icons from the program when the installer
exits; they go away when the `.lnk` is deleted or renamed, with `titania --remove-shortcuts
[prefix]`, and, through a small per-user sweep run at login (`~/.local/share/titania/
shortcut-sweep.sh`), when the prefix is deleted or Titania is uninstalled. `titania
--sync-shortcuts [prefix]` rebuilds them; `TITANIA_SHORTCUTS=0` turns the automatic sync off.

Microsoft's C++ runtime: MSVC-built programs run on Microsoft's own `msvcp140`/`vcruntime140`/`concrt140`
when the prefix has them; Titania's builtin C++ runtime is the fallback. Titania does not ship
Microsoft's files. When a new prefix is created, Titania downloads the official VC++ 2015-2022
redistributable (`https://aka.ms/vs/17/release/vc_redist.{x64,x86}.exe`, with the host's `curl`),
checks its Authenticode signature against Microsoft's code-signing root and runs `vc_redist.<arch>.exe
/install /quiet /norestart` in the prefix, x64 and x86, in the background: the program starts at once
(on the builtins until the install is done) and one line says that it happens. A failed or offline
attempt prints one line, leaves the builtins in use and is retried at a later start (a day later, at
most five times). `titania --install-vcredist [prefix]` does it in the foreground with progress (also
for prefixes from before this feature); `TITANIA_VCREDIST=0` turns the automatic install off. The
verified installers are cached in `~/.cache/titania/redist` for all prefixes (re-checked against
Microsoft's link weekly, used as they are when offline); state and log are `vcredist.state` and
`vcredist.log` in the prefix. The installers are 32-bit programs, so this needs the 32-bit runtime.
`TITANIA_DLLOVERRIDES=msvcp140*,vcruntime140*=b` forces the builtins over installed or shipped copies.

The older Visual C++ runtimes (2005 SP1, 2008 SP1, 2010 SP1, 2012 Update 4, 2013 Update 5; x64 and x86)
are installed the same way when a program asks for one of their DLLs (`msvcr100.dll`, `msvcp120.dll`,
`mfc90.dll`, ...) and the prefix does not have it: Microsoft's installer is downloaded from its official
URL, must have the SHA-256 Titania pins for it and a valid Microsoft signature, and runs silently. A
program that cannot start without the DLL waits for the install (two minutes at most, with progress on
stderr; after that it goes on in the background and the next start finds it); one that can run on a
builtin meanwhile, or a running program that loads such a DLL, gets it in the background (the load
fails until the install is done, as on Windows). The automatic attempt is made once per process and
runtime and, when it fails, retried a day later (five attempts at most). `titania --list-redist
[prefix]` shows what can be installed and what is, `titania --install-redist ID[,ID...]|all [prefix]`
installs by hand. The 2005 and 2008 runtimes are side-by-side assemblies (`C:\windows\winsxs`): a
program finds them through its manifest, as on Windows.

Arch Linux: `packaging/arch/PKGBUILD` builds `titania-git` (both runtimes, DXVK from source with
the patch, VKD3D-Proton; every DXVK submodule is a checksummed source) with `makepkg -si` in that
directory. The pins are the same as in `packaging/deps.sh`; change both together and regenerate
the checksums (`makepkg -g`) and `.SRCINFO` (`makepkg --printsrcinfo > .SRCINFO`).

## Run

```sh
build/titania game.exe [args...]
```

Direct3D runs on Titania's own pinned DXVK and VKD3D-Proton: `make deps` builds DXVK 3.2 from
source with `packaging/patches/dxvk/submission-timeout-race.patch` (no DXVK release has that fix yet; without
it the first submission can be misreported as a GPU hang) and fetches the VKD3D-Proton 3.1
release (sha256-checked) into `deps/`; `make install` installs them under
`$LIBDIR/titania/{dxvk,vkd3d-proton}`. Search order for these DLLs: next to the game,
`TITANIA_DLL_PATH`, Titania's own copies, then an installed Proton's (the last fallback, also for
dxvk-nvapi and d7vk, which Titania does not ship). `TITANIA_BUNDLED=0` skips Titania's copies.

| Variable | Meaning |
|---|---|
| `TITANIA_PREFIX` | prefix directory (default `~/.local/share/titania/default`); `C:` is `$PREFIX/drive_c`, `Z:` is `/` |
| `TITANIA_USERNAME` | the Windows user name (`C:\users\<name>`, `USERNAME`, `GetUserName`; default `$USER`): letters, digits, `. _ -`, at most 20 characters; the Steam tool sets `steamuser` |
| `TITANIA_RELAY` | `1`: ring of recent builtin calls, printed on crashes (with `TITANIA_DEBUG`); `count`: call counts per function, printed at exit |
| `TITANIA_DLL_PATH` | colon-separated directories searched for native DLLs (DXVK, VKD3D-Proton, redistributables); before Titania's own DXVK/VKD3D-Proton |
| `TITANIA_BUNDLED` | `0` = do not use Titania's own DXVK/VKD3D-Proton |
| `TITANIA_SHORTCUTS` | `0` = do not turn Windows shortcuts into menu entries when a program exits |
| `TITANIA_VCREDIST` | `0` = no automatic install of Microsoft's redistributables (new prefixes, missing DLLs); `titania --install-vcredist` and `--install-redist` still install |
| `TITANIA_ANTICHEAT` | `1` = **experimental**: Easy Anti-Cheat and BattlEye through the user's Steam-installed Proton runtimes, for titles whose developer enabled them ([docs/ANTICHEAT.md](docs/ANTICHEAT.md): risks, what is unsupported); off by default |
| `TITANIA_DLLOVERRIDES` | `name[,name...]=b\|n` groups separated by `;` (a trailing `*` matches a prefix): `b` = always Titania's builtin, `n` = native only; system DLLs stay builtin |
| `TITANIA_DEBUG` | `1` = trace loader/windowing/Vulkan, `2` = also SEH walks |
| `TITANIA_STRICT` | abort on the first call to an unimplemented import |
| `TITANIA_SCALING` | mode-emulation scaling: `fit` (default, aspect-preserving), `stretch`, `integer` |
| `TITANIA_ALLOW_TEARING` | request async presentation (`tearing-control-v1`) for OpenGL and other processes' frames; Vulkan (DXVK, VKD3D-Proton) tears with vsync off by itself |
| `TITANIA_COMMIT_PACING` | `fifo`, `time` or `both`: GDI animation frames queue behind each other in the compositor (`fifo-v1` barriers, `commit-timing-v1` timestamps) instead of replacing a frame not shown yet; off by default (costs up to half a refresh of latency, see docs/arch/graphics.md); `track` only keeps the statistics |
| `TITANIA_INHIBIT_SHORTCUTS` | `1` = a focused fullscreen window takes the compositor's shortcuts (Alt+Tab, the Windows key; `keyboard-shortcuts-inhibit-v1`); default off, so they keep working in fullscreen games as on Windows |
| `TITANIA_EXPLICIT_SYNC` | `0`: swapchains on another process's window (a launcher's embedded browser) never use `linux-drm-syncobj-v1`; the presenter waits for the GPU as before |
| `TITANIA_XP_STATS` | `1`: log what those swapchains cost: time in `vkQueuePresentKHR`, time from there to the commit and to the screen |
| `TITANIA_AUDIO` | `null` = never connect to a sound server (silent real-time endpoint) |
| `TITANIA_TICK_MS` | period at which the clocks in `KUSER_SHARED_DATA` (`TickCount`, `InterruptTime`, `SystemTime`) tick, in ms: `1` (default, finer than Windows on purpose: smoother for games that read the page) to `15.625` (Windows' tick); `timeBeginPeriod` can only make it finer. `GetTickCount`, `GetTickCount64` and `timeGetTime` always read the clock itself (1 ms) |
| `TITANIA_LOCALE` | the Windows locale (`ja-JP`, `de_DE.UTF-8`); default from `LC_ALL`/`LC_CTYPE`/`LANG` (formats: `LC_TIME`). It also picks the ANSI and OEM code page as Windows does (`ja-JP` 932/932, `de-DE` 1252/850, `ru-RU` 1251/866, `en-US` 1252/437; Unicode-only locales UTF-8); a program whose manifest sets `activeCodePage` to `UTF-8` gets 65001 |
| `TITANIA_ACP` | override the ANSI code page: a code page number (`932`, `1252`, ...; the OEM one follows) or `utf8` |
| `TITANIA_XINPUT` | `0` = disable gamepads |
| `TITANIA_INPUT_DIR` | directory scanned for gamepads (default `/dev/input`; tests point it at FIFOs) |

Gamepads need read access to `/dev/input/event*`. Desktop distributions grant it to the
logged-in user for joysticks; rumble additionally needs write access, which the same rule
gives.

## Test results (AMD Radeon R9 M360 / GCN1 on RADV, Mesa 26.3; headless Weston with the GL renderer; PipeWire 1.6; DXVK 3.2 + VKD3D-Proton 3.1)

```
== core runtime
  PASS  hello (CRT, printf, env, modules, exit code)
  PASS  crt (setjmp/longjmp, Unicode wide ctype, strict imports)
  PASS  pathcch (PathCch* path API set)
  PASS  threads (sync objects, SRW, CV, TLS, waits)
  PASS  files (paths, case-insensitivity, find, CRT)
  PASS  cxx (C++ exceptions, std::thread)
  PASS  registry (A/W, enum, RegGetValue, defaults)
  PASS  registry persistence (second process)
  PASS  sockets (TCP v4/v6, select, UDP, WSAPoll, DNS)
  PASS  audio (WASAPI over PulseAudio/PipeWire)
  PASS  audio reached the sink (monitor capture has the tone)
  PASS  xinput (evdev mapping, hotplug, rumble, two layouts)
  SKIP  xinput on a uinput kernel pad (/dev/uinput not writable)
  PASS  seh (__try/__except/__finally, HW faults)
== window manager & Vulkan (headless)
  PASS  window (classes, messages, timers, SendMessage)
  PASS  vkinfo (vulkan-1.dll bridge)
== Wayland (headless Weston, gl renderer)
  PASS  window on Wayland
  PASS  vkclear (win32 surface -> wayland, FIFO)
  PASS  vkclear fullscreen 800x600 mode emulation
  PASS  d3d11clear (DXVK d3d11+dxgi)
  PASS  d3d12clear (VKD3D-Proton d3d12, DXVK dxgi)
```

The uinput test drives a real kernel gamepad (evdev ioctls, udev hotplug, force feedback);
it runs when `/dev/uinput` is writable, e.g. after `sudo setfacl -m u:$USER:rw /dev/uinput`.
`build/titania build/tests/xinput.exe live 15` lists real pads, prints their input and pulses
both rumble motors.

Mode emulation: the app runs at 800×600, and the compositor scales it to the 1280×720 output
with letterboxing:

![800x600 mode emulated on a 1280x720 output](docs/img/mode-emulation-800x600.png)

## Layout

```
src/loader.cpp    PE loader, builtin registry (incl. "#N" ordinals), unimplemented-import stubs
src/process.cpp   TEB/PEB, threads, environment, command line, paths, entry point
src/sync.cpp      handles, kernel objects, waits, futex-based user-mode primitives
src/kernel32.cpp  memory, heap, time, system info, NLS, console
src/file.cpp      files, directories, find, mappings, std handles
src/share.cpp     CreateFile share modes, delete dispositions, running images (all processes)
src/seh.cpp       x64 unwinding, exception dispatch, signals -> SEH   (+ seh_asm.S)
src/msvcrt.cpp    C runtime
src/registry.cpp  advapi32 registry, persistent hives
src/ws2_32.cpp    Winsock on BSD sockets
src/audio.cpp     MMDevAPI/WASAPI on PulseAudio/PipeWire, avrt
src/xinput.cpp    XInput on evdev
src/user32.cpp    windows, messages, input, monitors, display modes, DPI
src/wayland.cpp   Wayland backend (xdg-shell, subsurfaces, viewporter, seat, outputs)
src/vulkan.cpp    vulkan-1.dll bridge (+ gen/gen_vulkan.py generated thunks)
src/opengl.cpp    opengl32.dll: WGL on EGL (+ gen/gen_opengl.py generated GL thunks)
src/gdi*.cpp      gdi32: objects, DCs, drawing, regions, paths, text (FreeType)
src/dirwatch.cpp  ReadDirectoryChangesW / FindFirstChangeNotification on inotify
src/d3d10.cpp     d3d10.dll/d3d10_1.dll device creation over a native d3d10core.dll
src/kuser.cpp     KUSER_SHARED_DATA at 0x7FFE0000
src/hbroker.cpp   cross-process DuplicateHandle (SCM_RIGHTS broker)
src/misc.cpp      shell32, ole32 (COM class registry), winmm, D3DKMT, ...
include/          titania.h (core types, tt:: helpers), user.h, com.h (COM base classes)
tests/            Windows test programs (mingw), fake_pad.py, tone_check.py, run_tests.sh
docs/             architecture, language choice, analysis prompt for Wine/Proton-GE, DXVK patch
```

## License

Titania is licensed under the GNU General Public License, version 2 only (GPL-2.0-only); see
`LICENSE`. The Direct3D layers it builds and ships keep their own licenses: DXVK (Zlib) and
VKD3D-Proton (LGPL-2.1-or-later; source at
[github.com/HansKristian-Work/vkd3d-proton](https://github.com/HansKristian-Work/vkd3d-proton)).

## Notes

- `docs/ANALYSIS_PROMPT.md` is a prompt for an AI agent to audit Wine upstream and Proton-GE
  for performance and compatibility improvements. Its findings feed the roadmap.
- `packaging/patches/dxvk/submission-timeout-race.patch` fixes a DXVK 3.2 initialization race that this
  runtime exposed. See docs/arch/graphics.md.
- Third-party: Vulkan headers (Apache-2.0/MIT, `third_party/vulkan`), `kde-output-order-v1.xml`
  (MIT-CMU, `third_party/protocols`).
