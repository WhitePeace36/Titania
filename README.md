# Titania

A Wayland-native Windows compatibility runtime for x86-64 Linux, written from scratch. It
has no X11, no XWayland and no wineserver. Direct3D comes from **DXVK** / **VKD3D-Proton**
running as ordinary Windows DLLs on a zero-copy `VK_KHR_win32_surface` → Wayland bridge.

> Status: **active, Windows 11 24H2 (`10.0.26100`) identity, heavily tested and hardened** (Wave 1000).
> Across all 502 tracked Windows DLLs Titania implements **87.9%** of Windows exports with real bodies
> (**98.6%** for P1 gaming DLLs, **97.2%** for P1+P2 gaming & launcher DLLs, **668/668** COM/WinRT classes;
> [docs/missing/COVERAGE.md](docs/missing/COVERAGE.md)), scores **99.64% x64 / 99.54% x86** across **24 live
> Windows 11 `10.0.26100` Sweep Packs** (**47,602** live probes total including Oracle Passes 1–30, **0 Titania
> `OK->EXC` crashes**), and has completed **17 deep codebase concurrency/safety audits** (184/184 P0/P1 bugs fixed).
> It is still not a drop-in Wine replacement for every desktop app or kernel-mode driver; see
> [docs/arch/status.md](docs/arch/status.md) and [docs/ROADMAP.md](docs/ROADMAP.md).

Written in a C++20 subset (no exceptions/RTTI across the Windows ABI). Why C++ and not C is
explained in [docs/LANGUAGE.md](docs/LANGUAGE.md).

![Direct3D 11 via DXVK on Wayland](docs/img/d3d11-dxvk-weston.png)

## What works

| Area | Status |
|---|---|
| PE32+ loader (relocations, imports/exports, forwarders, API sets, static TLS, PEB->Ldr) | ✅ |
| TEB/PEB on `%gs`, threads, TLS/FLS | ✅ |
| Windows debugger API: `DEBUG_PROCESS`, attach/detach, all debug events, thread contexts, single steps, hardware breakpoints (perf_event), remote minidumps; `IsDebuggerPresent` true only for such a debugger | ✅ |
| Sync: events, mutexes, semaphores, timers, `WaitForMultipleObjects` (any/all), APCs, CRITICAL_SECTION, SRW, condition variables, WaitOnAddress, InitOnce | ✅ |
| x64 SEH: C++ exceptions, `__try/__except/__finally`, hardware faults → exceptions | ✅ |
| Files: drive mapping, case-insensitive paths, Win32 path normalisation, find, mappings, CRT stdio; share modes, delete/rename semantics and running images across processes | ✅ |
| msvcrt/UCRT subset (mingw and MSVC startup, printf/scanf engine, wide strings, math) | ✅ |
| Win32 windows → `xdg_toplevel`, message queues, timers, cross-thread `SendMessage` | ✅ |
| Input: xkbcommon keyboard (layout-aware VKs), mouse, wheel (value120), raw input, pointer lock for mouse-look | ✅ (untested on real seats here) |
| Monitors, display modes; **mode emulation** via `wp_viewport` with letterboxing | ✅ |
| `vulkan-1.dll` / `winevulkan.dll` bridge (633 commands, Vulkan 1.4 headers) | ✅ |
| **Direct3D 11 via DXVK** (d3d11 + dxgi, swapchain, present) | ✅ |
| **Direct3D 8, 9, 10 via DXVK** (d3d10.dll/d3d10_1.dll are Titania's, over DXVK's d3d10core) | ✅ |
| **Direct2D** on D3D11/DXVK (shapes, paths, strokes, gradient and bitmap brushes, clips, layers, glyph runs, the common built-in effects) | ✅ |
| **Direct3D 12 via VKD3D-Proton 3.1** (d3d12 + d3d12core, DXGI from DXVK, swapchain on the queue) | ✅ |
| AMD driver libraries: AGS 4.0-6.3 (`amd_ags_x64`/`x86`, replaces the game's copy), ADL (`atiadlxx`), `amdxc64` for VKD3D-Proton (Anti-Lag, FSR 4 upgrade with `FSR4_UPGRADE=1`); real GPU data from Vulkan and amdgpu | ✅ |
| **DirectStorage** (Microsoft's dstorage.dll 1.2/1.4 beside the game; GDeflate on the GPU via VKD3D-Proton, or the CPU) | ✅ |
| **Games: Godot 4.7.2** (official Windows build; Vulkan and D3D12 renderers). Faster than Wine 11 when CPU-bound, see [docs/BENCHMARKS.md](docs/BENCHMARKS.md) | ✅ |
| Registry: persistent text hives, full `Reg*` A/W API, seeded Windows 11 24H2 (`10.0.26100`) / CPU / DirectX keys | ✅ |
| Winsock: TCP/UDP, IPv4/IPv6, `select`/`WSAPoll`, `getaddrinfo`; `WSAEventSelect`, `WSAAsyncSelect` and the `WSAAsyncGetXByY` resolvers, wsock32 (own ordinals, Winsock 1.1), overlapped sockets on events/IOCP/APCs, `AcceptEx`/`ConnectEx`/`DisconnectEx` (epoll reactor) | ✅ |
| IP Helper: adapters, interface tables, LUIDs, change notifications (netlink); Network List Manager (netprofm) and NLA, one connected-adapter rule (carrier) across all of them | ✅ |
| Audio: MMDevAPI/WASAPI (`IAudioClient3`, event/timer driven, clock, volume, capture, loopback, endpoint volume, sessions, hotplug) on PipeWire; waveOut/waveIn, PlaySound; builtin XAudio2 2.8/2.9 (with xWMA), X3DAudio and the HRTF XAPO (hrtfapo); DirectSound | ✅ |
| Gamepads: XInput on evdev, hotplug, rumble, Xbox and PlayStation/Nintendo layouts, `XInputGetStateEx`; Windows.Gaming.Input, DirectInput | ✅ |
| COM: `CoCreateInstance`/`CoGetClassObject` for builtin classes; OLE Automation (BSTR, VARIANT, SAFEARRAY) | ✅ |
| Structured storage: compound files v3/v4 (`StgCreateDocfile`, `StgOpenStorage(Ex)`, transacted mode, share modes, ILockBytes), property sets (summary information), `OleCreate`/`OleLoad`/`OleSave`, file/item/composite monikers; one compound-file engine shared with MSI | ✅ |
| MSXML 3/6 (`IXMLDOMDocument3`, XPath `selectNodes`) on libxml2 | ✅ |
| Processes: `CreateProcess` (exact command line, environment block, std handles, `CREATE_SUSPENDED`, 32-bit exit codes), job objects | ✅ |
| Cross-process kernel objects: handle inheritance, named events/mutexes/sections, `DuplicateHandle` between processes (handle broker), access rights on sections and files | ✅ |
| I/O completion ports, overlapped file/pipe/socket I/O with cancel, named pipes (also across processes) | ✅ |
| Directory change notifications: `ReadDirectoryChangesW` (sync, overlapped, IOCP, completion routines, subtrees), `FindFirstChangeNotification` on inotify | ✅ |
| ntdll system calls (`Nt*` file, directory, registry, process, thread, memory classes); `SuspendThread`, `Get/SetThreadContext` | ✅ |
| Direct system calls from game code and DRM (`syscall` with Windows numbers, x64 and WOW64 i386 `ntdll` stub prologues, WOW64 `fs:[0xC0]`; Linux 5.11+) | ✅ |
| Instrumentation callback (`ProcessInstrumentationCallback`, x86-64): after system calls, exception and APC dispatch, thread start | ✅ |
| Security: tokens, SIDs, ACLs/aclapi, `AccessCheck`; CNG, CryptoAPI, crypt32 (system CA store), DPAPI | ✅ |
| Compression: `RtlCompressBuffer`/`RtlDecompressBuffer` (LZNT1, XPRESS, XPRESS_HUFF across 64 KiB blocks); cabinet.dll `Compress`/`Decompress` (MSZIP, XPRESS, XPRESS_HUFF, `[MS-XCA]` LZMS in raw and buffer mode, interop-checked against wimlib), FDI/FCI | ✅ |
| shlwapi `Path*`/`Str*`/`SH*`, rpcrt4 UUIDs, NDR engine (stubless proxies/stubs) and RPC over ncalrpc/ncacn_np, window stations/desktops | ✅ |
| **GDI**: DCs, DIBs, blits/ROPs, shapes, regions, paths, mapping modes, alpha, FreeType text; window DCs presented through `wl_shm` | ✅ |
| Printing: "Microsoft Print to PDF" and CUPS printers (winspool, printer DCs, raw jobs), PrintDlg/PrintDlgEx/PageSetupDlg | ✅ |
| **OpenGL**: `opengl32.dll`/WGL on EGL, GL calls straight into the host driver (2974 functions, GL 4.6 compat/core, ES via WGL_EXT_create_context_es2_profile), pixel formats with MSAA/sRGB, swap control; `glu32.dll` (SGI's GLU incl. NURBS) | ✅ |
| user32 resources (strings, menus, accelerators), clipboard (Wayland `wl_data_device`), version resources, pdh counters | ✅ |
| Classic Win32 apps (MFC, Delphi, Inno Setup, MSI installers): WMI hardware queries (`Win32_*` from DMI/CPUID/sysfs), INI files, activation contexts, dialogs, `BUTTON`/`EDIT`/`STATIC`/`LISTBOX`/`COMBOBOX`, menu bars and popup menus, non-client scroll bars, list view, tree view, toolbar, status bar, tab, trackbar, up-down and progress controls, window hooks (`WH_CBT`), atoms, mmio/RIFF, UAC elevation for `runas`, processor topology, `FileSystemObject` (`IFileSystem3`), JScript, ESENT, ODBC32, HTTPAPI, WebServices, URLMon | ✅ |
| Windows Services (`services.cpp`): standard Windows services (`Winmgmt`, `RpcSs`, `EventLog`, `Schedule`, ...) plus real installed user-mode services (`CreateService`, `StartService`, `ControlService`, MSI `InstallServices`/`StartServices`, `sc.exe`) launched as Windows processes with live cross-process state | ✅ (`SERVICE_AUTO_START` does not auto-boot on prefix start; `.sys` kernel drivers unsupported) |
| **Chromium** (headless, multi-process): `--dump-dom` of local pages and HTTPS sites | ✅ |
| **32-bit programs**: a 32-bit build of the runtime (`make all32`), started automatically for PE32 programs; the test suite passes on it; Direct3D 8/9 through DXVK, 2D DirectDraw built in, D3D3-7 through d7vk on it (never wined3d); Vulkan with Windows↔Linux structure conversion, so DXVK x86 (d3d8–11) runs | ✅ (incl. ray tracing / descriptor heap) |
| **Media Foundation**: mfplat core objects; the source reader (`MFCreateSourceReaderFromURL`/`ByteStream`) decoding with FFmpeg to RGB/YUV/PCM, seeking, async mode; media session, sink writer, MFTs; the media engine (`IMFMediaEngine`, frame server into D3D11 textures) and DXGI device manager | ✅ (Titania's own FFmpeg from `make deps`, else the system's) |
| **DirectShow** (quartz, qedit): filter graph manager with `RenderFile`/intelligent connect, events, seeking; FFmpeg splitter with decoded pins; Video Renderer, VMR-7, VMR-9 (windowed, windowless, renderless allocator-presenters into Direct3D 9 surfaces), EVR, DirectSound/WaveOut renderers, Sample Grabber, Null Renderer; the video window as a child of the game's window | ✅ (amstream: roadmap) |
| **Windows Media Format SDK** (wmvcore): `IWMSyncReader` and the asynchronous `IWMReader` for WMV/WMA cutscenes (decoding with FFmpeg, seeking, compressed samples, header attributes) | ✅ |
| MSVC C++ runtime: Microsoft's redistributable (verified download, silent install, a progress window), installed before a program that needs it starts; no builtin `msvcp140`/`vcruntime140`/`msvcr80`-`120` | ✅ |
| DirectX End-User Runtime (June 2010: D3DX 9/10/11, D3DCompiler 33-43, XAudio2 2.0-2.7, X3DAudio 1.x, XAPOFX, XACT): Microsoft's package installed before a program that asks for one of its DLLs or COM classes runs (`titania --install-redist directx`); no builtins of them | ✅ |
| .NET Framework 4.8: .NET programs and CLR hosts start through `mscoree.dll` (Titania's shim, forwarding to the framework's `mscoreei.dll`); Microsoft's framework is installed on demand from its offline installer (`titania --install-redist dotnet48`); console, crypto, sockets, WinForms programs run on x64 and x86 | ✅ (no NGEN images, `HttpListener` and .NET 3.5: roadmap) |
| .NET 6, 8, 9, 10 (Desktop and ASP.NET Core runtimes, x64 and x86): installed on demand when an apphost or `dotnet app.dll` needs one (runtimeconfig.json and roll-forward rules); `dotnet --list-runtimes`, console and WinForms programs run | 🟡 (WPF: DirectWrite text analyzer missing) |
| Task Scheduler 2.0 (launcher and browser updaters): tasks registered through the API or `schtasks.exe` as Windows task XML in the prefix; time, daily, weekly, monthly, logon (once per host login), boot (once per host boot) and registration triggers run while the prefix has a session (no host cron/systemd) | ✅ |
| IME on `text-input-v3` | ✅ |

## Build

Requirements: g++ (C++20, GCC 13 or newer), make, python3, pkg-config, and the development files of
Wayland, `wayland-protocols` (>= 1.45: pointer-warp), xkbcommon, PipeWire (headers only), pixman, FreeType,
fontconfig, libxml2 (2.9 or newer), libxslt, libpng, OpenSSL 3, ICU (74 or newer), zlib and libcurl
(libcurl and libxslt only as headers: they are loaded at run time), plus the glvnd GL and EGL
headers (`GL/gl.h`, `GL/glext.h`, `EGL/egl.h`; generated GL thunks come from them). For `make deps` / `make all`
(self-contained bundled builds of DXVK, VKD3D-Proton, dxvk-nvapi, vkd3d, FFmpeg, OpenSSL, libxkbcommon, ICU,
libxml2, libxslt, libjpeg-turbo, Liberation fonts and lsteamclient), also install `git`, `curl`, `meson` (>= 1.0),
`ninja`, `cmake`, `bison`, `perl`, `glslang`, `mingw-w64` (x86_64 + i686), multilib GCC (`-m32`), and optionally
`nasm` for SIMD. Optional at build time: HarfBuzz (Uniscribe and DirectWrite shaping) and FFmpeg (Media
Foundation decoding). Vulkan headers are vendored. stdole2.tlb is checked in (`src/typelib/`); after a change to
`src/typelib/stdole2.idl`, `make stdole2-tlb` remakes it with widl (mingw-w64-tools' or Wine's).

```sh
# Arch
sudo pacman -S --needed base-devel python wayland wayland-protocols libxkbcommon libpipewire pixman freetype2 \
    fontconfig libxml2 libxslt libpng openssl icu zlib curl libglvnd harfbuzz ffmpeg
# Ubuntu 24.04 (wayland-protocols 1.45 comes from noble-updates)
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

At runtime: a Vulkan loader and driver; OpenGL needs `libEGL.so.1`, `libOpenGL.so.0` and
`libwayland-egl.so.1` (loaded on first use). Audio is PipeWire only (`libpipewire-0.3.so.0`, loaded
at run time; without a server programs get a silent null endpoint). The 32-bit runtime (`make all32`) needs the same libraries for i386 (Arch multilib:
`lib32-wayland lib32-libpipewire lib32-pixman lib32-freetype2 lib32-fontconfig
lib32-libpng lib32-zlib`, see `packaging/arch/PKGBUILD`).
Titania is self-contained: `make deps` (the first step of `make all`) builds its own OpenSSL and libxkbcommon (static, linked in),
ICU, libxml2, libxslt, libjpeg-turbo, Liberation fonts (`packaging/corelibs.sh`), vkd3d's HLSL compiler
(`packaging/vkd3d.sh`, behind the builtin `d3dcompiler_46`/`_47`) and FFmpeg for both architectures, and the runtimes
are built against them and load them before the host's (without `make deps` they build and run against the host's
libraries). `TITANIA_VKD3D_PATH=<directory>` loads vkd3d from elsewhere, `TITANIA_VKD3D_PATH=0` turns it off.

`make` uses every CPU core by default (`-j$(nproc)`); an explicit `-jN` or `JOBS=N` overrides it.

```sh
make all                  # all of it: deps/ first, then 64- and 32-bit runtimes, both test suites' programs
make                      # -> build/titania (= make runtime: the runtime for one ARCH)
make deps                 # -> deps/: everything Titania ships (packaging/deps.sh): DXVK, VKD3D-Proton, vkd3d,
                          #    FFmpeg, OpenSSL, ICU, libxml2, libxslt, libjpeg-turbo, fonts, lsteamclient, ...
make all32                # -> build32/titania, the 32-bit runtime (needs lib32-libpipewire, lib32-pixman,
                          #    lib32 Mesa/Vulkan, lib32-wayland ...; titania starts it for 32-bit programs)
make check32              # the test suite as 32-bit programs (i686-w64-mingw32)
```

Tests need a current `mingw-w64` (Ubuntu 24.04's 11.x lacks headers several tests use;
`tests/ci_smoke.sh` runs the headless subset that CI runs). Optional: `clang` for the `__try` test,
`weston` for the headless Wayland tests, and `pipewire` + `wireplumber` with their tools (`pw-cli`, `pw-record`,
`wpctl`; without a running server the runner starts a private one with a null sink and records it to check that
the tone arrived):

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
`ntdll.so`), DXVK, VKD3D-Proton and dxvk-nvapi under `$LIBDIR/titania/{dxvk,vkd3d-proton,dxvk-nvapi}/`, links
`$BINDIR/titania` to the 64-bit one and writes every installed path to
`$LIBDIR/titania/install-manifest`. `make uninstall` removes the files in that manifest and
nothing else: prefixes (`~/.local/share/titania`) and the image cache (up to 4 GiB in
`~/.cache/titania/images`) are per-user data and stay; uninstall prints how to remove the cache.

A prefix looks like a fresh Windows 11 24H2 (`10.0.26100.3775`, `BuildBranch = ge_release`) x64 install (with
`CurrentVersion\ProductName = "Windows 10 Pro"`, matching real Windows 11 24H2; folders, `drivers\etc` files and
registry entries are listed in `gen/skeleton.txt`). A Titania update adds new entries and migrates legacy `19045`
identity values at the next start without overwriting custom user keys. `titania --check-prefix [prefix]` lists what
a prefix lacks (useful in bug reports).

### Steam, umu-launcher, Lutris

```sh
make all                    # both runtimes and deps/ (Titania's DXVK/VKD3D-Proton): what the tool packages
make steam-tool-install     # assembles build/steam/Titania-<version>/ and copies it to
                            # ~/.local/share/Steam/compatibilitytools.d/ (STEAM_TOOLS_DIR=... elsewhere)
make steam-tool-uninstall   # removes that directory; nothing else was installed
```

`make steam-tool-install` alone builds only the 64-bit runtime: without `make all32` 32-bit games do not
run (it warns); without a complete `make deps` it stops (`ALLOW_PARTIAL=1` packages what is there).

Restart Steam and pick "Titania" in a game's Properties > Compatibility. The tool directory is
self-contained (both runtimes, Titania's DXVK/VKD3D-Proton, a Proton-compatible `proton` entry
point); each game gets its own prefix in `steamapps/compatdata/<appid>/pfx` (`titania-pfx` when Proton
already made a prefix there). umu-launcher: `PROTONPATH=<tool directory> umu-run game.exe`. Lutris: link
the tool directory into `~/.local/share/lutris/runners/wine/` and pick it as the Wine version (its
`files/bin/wine` takes Wine's command line). It is a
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

Microsoft's runtimes: programs run on Microsoft's own redistributable DLLs (VC++ 2005-2022 `msvcr*`/`msvcp*`/
`vcruntime140`/`mfc*`, the DirectX End-User Runtime's D3DX/D3DCompiler 33-43/XAudio2 2.0-2.7, MSXML 4.0,
.NET Framework 4.8, WebView2, PhysX); Titania has no builtins of them and does not ship Microsoft's files.
Before a program starts, Titania looks at what it and its DLLs import: a runtime the prefix lacks is
downloaded from Microsoft's official URL (with the host's `curl`), must have the SHA-256 Titania pins for
it (or, for the unpinned VC++ 2015-2022 link, a recent enough version) and a valid Microsoft signature, and
is installed silently, while a window lists the components with their progress (download, signature check,
install, done); the program starts when they are all there. A failure shows its reason with Retry and
Cancel (the program does not start on Cancel); offline, a cached installer is used. Without a compositor the
same steps go to stderr, one line each (`TITANIA_REDIST_UI=0|1` chooses). A DLL or COM class asked for
while the program runs waits for its install the same way (a load from inside a `DllMain`, under the loader lock,
cannot wait: it fails like the missing DLL and the install runs in the background). An automatic background
attempt that failed is retried a day later (five attempts at most); a program that needs the runtime now gets
the window with Retry (without a compositor it is tried again once the failure is a minute old). `titania --install-redist
ID[,ID...]|all [prefix]` installs ahead of time (also `TITANIA_PREFIX`), `titania --list-redist [prefix]`
shows what is installed; `TITANIA_VCREDIST=0` turns the automatic install off. A new prefix gets the VC++
2015-2022 runtime in the background unless a program needs it at once; a program that needs it while that
install runs waits for it in the window, which shows its progress. The verified installers are cached
in `~/.cache/titania/redist` for all prefixes. The installers are 32-bit programs, so this needs the
32-bit runtime. The 2005 and 2008 runtimes are side-by-side assemblies (`C:\windows\winsxs`): a program
finds them through its manifest, as on Windows. MSXML 4.0 is 32-bit only (Microsoft never shipped a 64-bit
build): 64-bit programs do not get its classes, as on Windows. `msvcr70`/`msvcr71`, which Microsoft never
shipped an installer for, stay builtin aliases of `msvcrt`.

Arch Linux: `packaging/arch/PKGBUILD` builds `titania-git` (both runtimes, DXVK from source at
the pinned commit, VKD3D-Proton, dxvk-nvapi from source at its release tag; every DXVK and dxvk-nvapi
submodule is a checksummed source) with `makepkg -si` in that
directory. The pins are the same as in `packaging/deps.sh`; change both together and regenerate
the checksums (`makepkg -g`) and `.SRCINFO` (`makepkg --printsrcinfo > .SRCINFO`).

## Run

```sh
build/titania game.exe [args...]
```

Direct3D runs on Titania's own pinned DXVK and VKD3D-Proton: `make deps` builds DXVK from
source at a pinned master commit (736e80b: it contains the upstream fix for a 3.2 race that can
misreport the first submission as a GPU hang; no DXVK release has it yet) and fetches the VKD3D-Proton 3.1
release (sha256-checked) and builds dxvk-nvapi 0.9.3 from source into `deps/` (the clones stay in
`deps/.work`, so a rebuild needs no network); `make install` installs them under
`$LIBDIR/titania/{dxvk,vkd3d-proton,dxvk-nvapi}`. Search order for these DLLs: next to the game,
`TITANIA_DLL_PATH`, Titania's own copies, then an installed Proton's (the last fallback).
`TITANIA_BUNDLED=0` skips Titania's copies. Direct3D 3-7 (32-bit games) runs on d7vk 2.4 (the release
build, sha256-checked, in `deps/d7vk`, installed as `$LIBDIR/titania/d7vk`), which wraps Titania's builtin
DirectDraw; `PROTON_NO_D7VK=1` (or `TITANIA_BUNDLED=0` without a Proton d7vk, or a host without a Vulkan
device) leaves `ddraw.dll` to the builtin (2D only), and a game's own `ddraw.dll` (cnc-ddraw, a wrapper) wins over both.

NVIDIA, as under Proton: NVAPI (`nvapi64.dll`, `nvapi.dll`, `nvofapi64.dll` from dxvk-nvapi) exists
only on an NVIDIA GPU and DXVK then reports the GPU as NVIDIA (`DXVK_ENABLE_NVAPI=1`); elsewhere it is
hidden. `PROTON_DISABLE_NVAPI=1` hides it, `PROTON_FORCE_NVAPI=1` (which wins) provides it on any GPU
(with dxvk-nvapi's other-driver switch and Proton's `WINE_HIDE_AMD_GPU=1`). DLSS: the driver's `nvngx.dll`,
`_nvngx.dll` and `nvngx_update.exe` (in `nvidia/wine` next to `libGLX_nvidia`) are linked into the
prefix's `system32` at each start, and `HKLM\SOFTWARE\NVIDIA Corporation\Global\NGXCore` `FullPath`
points there. Reflex in Direct3D 11/12 goes through DXVK's and VKD3D-Proton's low-latency path
(`VK_NV_low_latency2`); for Vulkan games `DXVK_NVAPI_VKREFLEX=1` enables dxvk-nvapi's Reflex layer.
Without an NVIDIA GPU these paths are tested only with stand-ins.

Video and compressed audio (Media Foundation, XAudio2 xWMA, MCI) decode with FFmpeg, loaded at run
time with the sonames of the headers Titania was built with (at least their minor version, all from
one directory): `TITANIA_FFMPEG_PATH` (an absolute directory) first, then Titania's own minimal
FFmpeg 9.1 that `make deps` builds for both architectures from the pinned release tarball (`packaging/ffmpeg.sh`: decoders,
demuxers and parsers for game media only, AVI-era codecs included, and the sink writer's encoders and
muxers, H.264 through a static libx264 from x264's pinned stable commit; GPL-2.0-or-later, its
`COPYING.GPLv2`, `COPYING.LGPLv2.1` and `COPYING.x264` are installed with it under
`$LIBDIR/titania/ffmpeg/{x86_64,i386}`), then the system's (for 32-bit programs its multilib FFmpeg). `titania --ffmpeg`
says which one a runtime uses; `TITANIA_FFMPEG=0` turns FFmpeg off. The bundled copy follows FFmpeg's
9.1.x point releases (bump the pins when one ships).

| Variable | Meaning |
|---|---|
| `TITANIA_PREFIX` | prefix directory (default `~/.local/share/titania/default`); `C:` is `$PREFIX/drive_c`, `Z:` is `/` |
| `TITANIA_USERNAME` | the Windows user name (`C:\users\<name>`, `USERNAME`, `GetUserName`; default `$USER`): letters, digits, `. _ -`, at most 20 characters; the Steam tool sets `steamuser` |
| `TITANIA_RELAY` | `1`: ring of recent builtin calls (also ntdll/kernel32 exports found by walking their export directories, and the program's own system calls), printed on crashes and when the process ends itself, for every thread (with `TITANIA_DEBUG`); `count`: call counts per function, printed at exit |
| `TITANIA_DLL_PATH` | colon-separated directories searched for native DLLs (DXVK, VKD3D-Proton, redistributables); before Titania's own DXVK/VKD3D-Proton |
| `TITANIA_BUNDLED` | `0` = do not use Titania's own DXVK/VKD3D-Proton/dxvk-nvapi/d7vk/lsteamclient |
| `TITANIA_NVNGX_DIR` | the absolute path of the directory with the NVIDIA driver's `nvngx.dll` (default: found next to `libGLX_nvidia`); `0` = do not link it into `system32` |
| `TITANIA_SHORTCUTS` | `0` = do not turn Windows shortcuts into menu entries when a program exits |
| `TITANIA_VCREDIST` | `0` = no automatic install of Microsoft's redistributables (new prefixes, missing DLLs); `titania --install-vcredist` and `--install-redist` still install |
| `TITANIA_EAC` | `0` = turn off Easy Anti-Cheat support (**experimental**, on by default): the legacy client through the user's Steam-installed "Proton EasyAntiCheat Runtime", and EOS Easy Anti-Cheat, for titles whose developer enabled them; programs without Easy Anti-Cheat see no difference ([docs/ANTICHEAT.md](docs/ANTICHEAT.md): risks, what is unsupported; online play at your own risk) |
| `TITANIA_BATTLEYE` | `0` = turn off BattlEye support (**experimental**, on by default) through the user's Steam-installed "Proton BattlEye Runtime", for titles BattlEye enabled; programs without BattlEye see no difference, a BattlEye title without the runtime runs as before ([docs/ANTICHEAT.md](docs/ANTICHEAT.md)) |
| `TITANIA_ANTICHEAT` | `0` or `1` sets both of the above (each of them wins over it) |
| `TITANIA_DLLOVERRIDES` | `name[,name...]=b\|n` groups separated by `;` (a trailing `*` matches a prefix): `b` = always Titania's builtin, `n` = native only; system DLLs stay builtin |
| `TITANIA_DEBUG` | `1` = trace loader/windowing/Vulkan, `2` = also SEH walks |
| `DXVK_LOG_PATH`, `VKD3D_LOG_FILE` | DXVK and VKD3D-Proton log to stderr, or to `TITANIA_LOG` when set (through `__wine_dbg_output`, as under Proton) and write no `<exe>_d3d11.log`/`_dxgi.log` files unless these name a directory/file; levels: `DXVK_LOG_LEVEL`, `VKD3D_DEBUG` |
| `TITANIA_STRICT` | abort on the first call to an unimplemented import |
| `TITANIA_SCALING` | mode-emulation scaling: `fit` (default, aspect-preserving), `stretch`, `integer` |
| `TITANIA_ALLOW_TEARING` | request async presentation (`tearing-control-v1`) for OpenGL and other processes' frames; Vulkan (DXVK, VKD3D-Proton) tears with vsync off by itself |
| `TITANIA_COMMIT_PACING` | `fifo`, `time` or `both`: GDI animation frames queue behind each other in the compositor (`fifo-v1` barriers, `commit-timing-v1` timestamps) instead of replacing a frame not shown yet; off by default (costs up to half a refresh of latency, see docs/arch/graphics.md); `track` only keeps the statistics |
| `TITANIA_INHIBIT_SHORTCUTS` | `1` = a focused fullscreen window takes the compositor's shortcuts (Alt+Tab, the Windows key; `keyboard-shortcuts-inhibit-v1`); default off, so they keep working in fullscreen games as on Windows |
| `TITANIA_EXPLICIT_SYNC` | `0`: swapchains on another process's window (a launcher's embedded browser) never use `linux-drm-syncobj-v1`; the presenter waits for the GPU as before |
| `TITANIA_XP_STATS` | `1`: log what those swapchains cost: time in `vkQueuePresentKHR`, time from there to the commit and to the screen |
| `TITANIA_AUDIO` | `null` = never connect to PipeWire (silent real-time endpoint) |
| `TITANIA_TICK_MS` | period at which the clocks in `KUSER_SHARED_DATA` (`TickCount`, `InterruptTime`, `SystemTime`) tick, in ms: `1` (default, finer than Windows on purpose: smoother for games that read the page) to `15.625` (Windows' tick); `timeBeginPeriod` can only make it finer. `GetTickCount`, `GetTickCount64` and `timeGetTime` always read the clock itself (1 ms) |
| `TITANIA_LOCALE` | the Windows locale (`ja-JP`, `de_DE.UTF-8`); default from `LC_ALL`/`LC_CTYPE`/`LANG` (formats: `LC_TIME`). It also picks the ANSI and OEM code page as Windows does (`ja-JP` 932/932, `de-DE` 1252/850, `ru-RU` 1251/866, `en-US` 1252/437; Unicode-only locales UTF-8); a program whose manifest sets `activeCodePage` to `UTF-8` gets 65001 |
| `TITANIA_ACP` | override the ANSI code page: a code page number (`932`, `1252`, ...; the OEM one follows) or `utf8` |
| `TITANIA_XINPUT` | `0` = disable gamepads |
| `TITANIA_INPUT_DIR` | directory scanned for gamepads (default `/dev/input`; tests point it at FIFOs) |

Gamepads need read access to `/dev/input/event*`. Desktop distributions grant it to the
logged-in user for joysticks; rumble additionally needs write access, which the same rule
gives.

## Tests

`make check` builds **611** test programs (`TESTS` in the Makefile, sources in `tests/*.c`) and runs
`tests/run_tests.sh`: **837** checks (as of 2026-12-14 / Wave 1000) in the groups "core runtime", "window manager & Vulkan
(headless)" and "Wayland" (a private headless Weston, or KWin with `TITANIA_TEST_KWIN=1`, plus
remote-swapchain checks on KWin), ending with `== N passed, N failed, N skipped`. Tests that need
hardware or optional components (a GPU with DXVK/VKD3D-Proton, `/dev/uinput`, FFmpeg) are
skipped with the reason. `make check32` runs the same suite as 32-bit programs. The Direct3D
and display results were validated on an AMD Radeon R9 M360 (GCN1, RADV) with Weston's GL
renderer, PipeWire, DXVK 3.2 (the Direct3D tests also on master 736e80b) and VKD3D-Proton 3.1.

The uinput test drives a real kernel gamepad (evdev ioctls, udev hotplug, force feedback);
it runs when `/dev/uinput` is writable, e.g. after `sudo setfacl -m u:$USER:rw /dev/uinput`.
`build/titania build/tests/xinput.exe live 15` lists real pads, prints their input and pulses
both rumble motors.

Beyond the native suite, compatibility, safety and performance are tracked continuously against four automated checks (see
[docs/ROADMAP.md](docs/ROADMAP.md) for the full compliance scoreboard and roadmap):

- **Live Windows 11 `10.0.26100` Ground-Truth Oracle & Sweep Packs 1–24** (`tests/win_oracle/`, golden TSVs captured
  live on Windows 11 24H2 / Windows Server 2025 via `.github/workflows/win-probe.yml`): **47,602 live dual-arch probes**
  covering `ntdll` syscall prologues, `KUSER_SHARED_DATA`/`PEB`/`TEB` ABI, anti-cheat probes, Win32/NT, COM/WinRT,
  UCRT/MSVCRT, User32/GDI/GDI+/D2D1/DWrite/WIC, Crypto/CNG/DPAPI/WinTrust, Winsock/WinHTTP/WinINet/HTTPAPI/WebServices/URLMon,
  MediaFoundation/DirectShow/WinMM/Audio, DirectInput/HID/XInput, WMI, MSI, ESENT/ODBC, Shell32, compression and DirectX.
  Current dual-arch score (`777d477f`, live in `bwrap`):
  - **All 24 Sweep Packs (38,873 x64 / 38,862 x86 probes):** **`38,735 / 38,873` (99.64%) x64** · **`38,682 / 38,862` (99.54%) x86** · **0 Titania `OK->EXC` crashes** (**10 packs at literal 100.00%**).
  - **Oracle Passes 1–30 (8,729 x64 / 8,718 x86 probes):** **`8,451 / 8,729` (96.82%) x64** · **`8,394 / 8,718` (96.28%) x86** · **0 Titania `OK->EXC` crashes**.
  - **Combined Grand Total:** **`47,186 / 47,602` (99.13%) x64** · **`47,076 / 47,580` (98.94%) x86**.
- **Whole-codebase hardening & hot-path audits** (Waves 815–1000): 15 early audits plus **17 deep codebase audits**
  fixing **184/184** verified P0/P1 concurrency, UAF, OOB, overflow, deadlock, and guest-pointer bugs across every major
  subsystem (each independently reviewed and dual-arch verified), plus Audit #6 verifying **0 `xmm6..15` spills and
  0 `div` instructions** across all 24 hot-path functions ([docs/BENCHMARKS.md](docs/BENCHMARKS.md)).
- **Wine conformance suite** ([docs/CONFORMANCE.md](docs/CONFORMANCE.md), strict Windows mode with `todo_wine` off,
  headless + `--unshare-net`): full 878-unit x64 baseline (`post797`) reached `437` OK (`122/247` vs Wine 11.23
  `100/247` on non-GUI core, `0` missing core OS DLLs); Waves 807–809 eliminated all 10 Titania-side crashes and all 3
  Titania-side timeouts; a Wave 1000 (`777d477f`) re-run across the 9 core DLLs (133 units) improved **`57/133` → `66/133` OK**
  (+13 newly passing units, 48 more with reduced failures).
- **Static guardrails** (`python3 -I tools/audit_guardrails.py --strict`): automated ABI, pointer-probe, lock-order
  and COM-safety audit currently at **0 new violations** (`10` tracked baseline allowlist items).

Mode emulation: the app runs at 800×600, and the compositor scales it to the 1280×720 output
with letterboxing:

![800x600 mode emulated on a 1280x720 output](docs/img/mode-emulation-800x600.png)

## Layout

`src/` + `include/` hold **708** source/header/assembly files (**569** `.cpp` files, ~1.17M LOC, **443** builtin DLL export tables); `CLAUDE.md` maps subsystems to their design docs. The core:

```
src/loader*.cpp   PE loader, builtin registry (incl. "#N" ordinals), unimplemented-import stubs
src/process*.cpp  TEB/PEB, threads, environment, command line, paths, entry point
src/sync.cpp      handles, kernel objects, waits, futex-based user-mode primitives
src/kernel32*.cpp memory, heap, time, system info, NLS, console
src/file.cpp      files, directories, find, mappings, std handles
src/share.cpp     CreateFile share modes, delete dispositions, running images (all processes)
src/seh.cpp       x64 unwinding, exception dispatch, signals -> SEH   (+ seh_asm.S)
src/msvcrt.cpp    C runtime
src/registry.cpp  advapi32 registry, persistent hives
src/ws2_32.cpp    Winsock on BSD sockets
src/audio.cpp     MMDevAPI/WASAPI on PipeWire (src/audio_pw.cpp), avrt
src/xinput.cpp    XInput on evdev
src/user32.cpp    windows, messages, input, monitors, display modes, DPI
src/wayland.cpp   Wayland backend (xdg-shell, subsurfaces, viewporter, seat, outputs)
src/vulkan.cpp    vulkan-1.dll bridge (+ gen/gen_vulkan.py generated thunks)
src/opengl.cpp    opengl32.dll: WGL on EGL (+ gen/gen_opengl.py generated GL thunks)
src/glu.cpp       glu32.dll: SGI's GLU (third_party/glu) over opengl32
src/gdi*.cpp      gdi32: objects, DCs, drawing, regions, paths, text (FreeType)
src/dirwatch.cpp  ReadDirectoryChangesW / FindFirstChangeNotification on inotify
src/d3d10.cpp     d3d10.dll/d3d10_1.dll device creation over a native d3d10core.dll
src/d2d1*.cpp     d2d1.dll: Direct2D on D3D11 (CPU geometry and coverage masks, one brush shader)
src/kuser.cpp     KUSER_SHARED_DATA at 0x7FFE0000
src/hbroker.cpp   cross-process DuplicateHandle (SCM_RIGHTS broker)
src/misc.cpp      shell32, ole32 (COM class registry), winmm, D3DKMT, ...
include/          titania.h (core types, tt:: helpers), user.h, com.h (COM base classes)
tests/            611 Windows test programs (mingw), win_oracle/ (live Win11 24H2 probes), conformance/, run_tests.sh
docs/             ROADMAP.md, arch/ (per-subsystem architecture), missing/COVERAGE.md, CONFORMANCE.md, WINE_PARITY.md, BENCHMARKS.md, STEAM.md, ANTICHEAT.md, COMPAT.md
```

## License

Titania is licensed under the GNU General Public License, version 2 only (GPL-2.0-only); see
`LICENSE`. The Direct3D layers it builds and ships keep their own licenses: DXVK (Zlib),
VKD3D-Proton (LGPL-2.1-or-later; source at
[github.com/HansKristian-Work/vkd3d-proton](https://github.com/HansKristian-Work/vkd3d-proton)),
dxvk-nvapi (MIT) and d7vk (Zlib; source at [github.com/WinterSnowfall/d7vk](https://github.com/WinterSnowfall/d7vk));
the last two have their `LICENSE` installed next to them. The 32-bit FFmpeg is built with libx264
(`--enable-gpl`): GPL-2.0-or-later, compatible with Titania's GPL-2.0-only; its sources are the
pinned FFmpeg release and x264 commit named in its `VERSION` file.
The conformance tests imported from Wine (`tests/conformance/wine/`, with Titania's version of Wine's `wine/test.h` in
`tests/conformance/include/`) are LGPL-2.1-or-later; their license is `tests/conformance/wine/COPYING.LIB`. They are
not part of the built or installed runtime.

## Notes

- `docs/ANALYSIS_PROMPT.md` is a prompt for an AI agent to audit Wine upstream and Proton-GE
  for performance and compatibility improvements. Its findings feed the roadmap.
- Titania's fast thread start exposed a DXVK 3.2 initialization race, fixed upstream in
  736e80b (the pinned commit). See docs/arch/graphics.md.
- Third-party: Vulkan headers (Apache-2.0/MIT, `third_party/vulkan`), `kde-output-order-v1.xml`
  (MIT-CMU, `third_party/protocols`), SGI's GLU for glu32 (SGI Free Software License B 2.0, `third_party/glu`).
