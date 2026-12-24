# Command line and environment variables

A game normally needs none of them. The README names the few that matter first; this is the whole list. Variables that only the
tests use (`TITANIA_TEST_*` and paths to fake devices) are described where the source reads them.

## Command line

```sh
titania [OPTIONS] [--] program.exe [args...]
```

| Argument | Description |
|---|---|
| `-d`, `--debug` | Enable loader, windowing, and Vulkan debug logging (same as `TITANIA_DEBUG=1`). |
| `--version` | Print Titania version, architecture (`x86-64` / `i386`), and exit. |
| `--imports <program.exe>` | List unresolved imports of `<program.exe>` and its DLLs without running it. |
| `--install-vcredist [PREFIX]` | Download, verify, and install Microsoft's VC++ 2015–2022 runtime into `PREFIX` (default: `TITANIA_PREFIX` or `~/.local/share/titania/default`). |
| `--install-redist <ID[,ID...]\|all> [PREFIX]` | Download, verify, and install the named redistributable(s) (or `all`) into `PREFIX`. |
| `--list-redist [PREFIX]` | List all known redistributables and their install state in `PREFIX`. |
| `--builtin <NAME> [ARGS...]` | Run a builtin Windows utility stub (`msiexec`, `regsvr32`, `explorer`, `netsh`, `schtasks`, `hostopen`, `steam`). Passing a `.msi` file directly also auto-invokes `msiexec /i`. |
| `--open <FILE>` | Open/run a `.exe`, `.msi`, `.lnk`, or `.bat` from the desktop in the prefix containing `FILE`. |
| `--open-uri <URI>` | Hand a URI to the program that registered its scheme in `TITANIA_PREFIX`. |
| `--sync-shortcuts [PREFIX]` | Generate `.desktop` menu entries for Windows Start Menu / Desktop shortcuts in `PREFIX`. |
| `--remove-shortcuts [PREFIX]` | Remove Titania-created `.desktop` menu entries for `PREFIX` (or all prefixes if omitted). |
| `--sync-uri-handlers [PREFIX]` | Register the URI schemes of the programs in `PREFIX` with the Linux desktop. |
| `--remove-uri-handlers [PREFIX]` | Remove those registrations, for `PREFIX` or all prefixes. |
| `--clone-prefix SRC DST` | Copy a prefix (copy-on-write where the file system can do it). |
| `--reset-prefix [--keep-users] [PREFIX]` | Stop the prefix's programs and set it up again from scratch; `--keep-users` keeps the user profiles. |
| `--kill-prefix [PREFIX]` | End all programs that run in `PREFIX`. |
| `--clean-cache` | Delete cached PE image layouts and downloaded redistributable installers (`~/.cache/titania`). |
| `--check-prefix [PREFIX]` | Report Windows 11 skeleton files/registry entries missing from `PREFIX` without modifying it. |
| `--native-path <WINPATH>` | Print the resolved Linux path for a Windows path inside `TITANIA_PREFIX`. |
| `--ffmpeg` | Print which FFmpeg libraries this runtime uses (exits `1` if none). |
| `--vk-devices` | Print the count of host Vulkan physical devices detected; nothing (exit code 1) when an error that may pass, such as no memory, hides it. |
| `--check-exports` | Check builtin DLL export tables for duplicate symbol names across tables. |
| `--no-z-drive` | Run the program without drive `Z:` (`/`); `C:` and the program's directory stay reachable. |
| `--sandbox` | Limit the program's file access with Linux Landlock (same as `TITANIA_LANDLOCK=1`). |
| `--resolve` | Read `dll!name` lines from stdin and print any not resolved by a builtin table. |
| `--` | Stop parsing Titania options; treat remaining arguments as `<program.exe> [args...]`. |

## Prefix, Locale & Identity

| Variable | Default | Description |
|---|---|---|
| `TITANIA_PREFIX` | `~/.local/share/titania/default` | The prefix: the directory with drive `C:` and the registry. |
| `TITANIA_USERNAME` | Host username (`steamuser` in Steam tool) | Windows username reported to applications. |
| `TITANIA_LOCALE` | From `LC_ALL` / `LC_TIME` / `LANG` (code pages: `LC_ALL` / `LC_CTYPE` / `LANG`) | Windows locale (e.g. `en-US`, `de-DE`, `ja-JP`); also sets default ANSI/OEM code pages. |
| `TITANIA_UI_LANGUAGE` | From `TITANIA_LOCALE`, then `LC_ALL` / `LC_MESSAGES` / `LANG` | Windows display (MUI) language. |
| `TITANIA_ACP`, `TITANIA_CODEPAGE` | Derived from `TITANIA_LOCALE` | Override the ANSI/OEM code page (a number like `932`/`1252`, or `utf8`); `TITANIA_CODEPAGE` wins. |
| `TITANIA_WINENV_<NAME>` | *(unset)* | Pass `<NAME>=<value>` directly into the Windows process environment, bypassing host-env filtering. |
| `TITANIA_SHORTCUTS` | `1` (enabled) | `0` disables automatic `.desktop` menu entry sync when installers exit. |
| `TITANIA_REGISTER_URI_HANDLERS` | `0` (off) | `1` registers the URI schemes of installed programs with the Linux desktop. |
| `TITANIA_NO_Z_DRIVE` | `0` (off) | `1`: no drive `Z:` (like `--no-z-drive`). |
| `TITANIA_LANDLOCK` | *(unset)* | `1` or `strict` limits file access with Linux Landlock (like `--sandbox`). |
| `TITANIA_TRASH` | `1` (enabled) | `0` disables XDG Trash integration (`~/.local/share/Trash`) for Recycle Bin operations. |

## DLLs, Redistributables, Proton & Anti-Cheat

| Variable | Default | Description |
|---|---|---|
| `TITANIA_DLL_PATH` | *(unset)* | Colon-separated directories searched for native DLLs before bundled DXVK/VKD3D-Proton. |
| `TITANIA_DLLOVERRIDES` | *(unset)* | Semicolon-separated `name[,name...]=b\|n` rules (`b` = builtin, `n` = native only; a trailing `*` matches a prefix). `WINEDLLOVERRIDES` is read too; this one wins. |
| `TITANIA_BUNDLED` | `1` (enabled) | `0` disables Titania's bundled DXVK, VKD3D-Proton, dxvk-nvapi, d7vk, and `lsteamclient`. |
| `TITANIA_PROTON` | Auto-discovered in Steam | Path to a Proton directory for shared files/fonts; `0` disables Proton integration. |
| `TITANIA32`, `TITANIA64` | Found beside this runtime | The runtime of the other architecture: the 64-bit one starts 32-bit programs with `TITANIA32`, the 32-bit one 64-bit programs with `TITANIA64`. |
| `TITANIA_WINE_DLLS` | Auto (bundled / Proton / system Wine) | Colon-separated directories searched for pure-Windows PE DLLs (e.g. `lsteamclient`). |
| `TITANIA_GDIPLUS` | `builtin` | `builtin` uses Titania's native `gdiplus.dll`; `proton` loads Proton/Wine's PE `gdiplus.dll`. |
| `TITANIA_VKD3D_PATH` | Bundled `deps/vkd3d` or system | Directory containing `libvkd3d-utils.so.1` for `d3dcompiler`; `0` disables it. |
| `TITANIA_NVNGX_DIR` | Auto next to `libGLX_nvidia` | Absolute path to NVIDIA's `nvngx.dll` directory; `0` disables linking it into `system32`. |
| `TITANIA_VCREDIST` | `1` (enabled) | `0` disables automatic startup installation of Microsoft redistributables (`--install-redist` still works). |
| `TITANIA_REDIST_UI` | Auto (GUI on Wayland, stderr headless) | `1` forces the graphical redistributable progress window; `0` forces stderr text output. |
| `TITANIA_REDIST_URL_<ID>_<ARCH>` | Official Microsoft URL | Override download URL for redistributable `<ID>` and arch `X64`/`X86` (also `TITANIA_VCREDIST_URL_X64`/`_X86`). |
| `TITANIA_REDIST_SHA256_<ID>_<ARCH>` | Compiled-in SHA-256 pin | Override expected SHA-256 for redistributable `<ID>` (`-` disables the pin). |
| `TITANIA_EAC` | `1` (on) | `0` disables Easy Anti-Cheat (legacy + EOS) support via Steam's Proton EAC Runtime ([ANTICHEAT.md](ANTICHEAT.md)). |
| `TITANIA_BATTLEYE` | `1` (on) | `0` disables BattlEye support via Steam's Proton BattlEye Runtime ([ANTICHEAT.md](ANTICHEAT.md)). |
| `TITANIA_ANTICHEAT` | *(unset)* | `0` or `1` sets both at once (the two above win over it). |

## Graphics, Wayland, Media & Text

| Variable | Default | Description |
|---|---|---|
| `TITANIA_SCALING` | `fit` | Mode-emulation scaling: `fit` (aspect-preserving), `stretch`, or `integer`. |
| `TITANIA_ALLOW_TEARING` | `0` (off) | `1` requests async presentation (`tearing-control-v1`) for **OpenGL (EGL) and cross-process frames only** — does not affect Vulkan, DXVK, or VKD3D-Proton, which already tear automatically via Vulkan WSI when VSync is disabled. |
| `TITANIA_COMMIT_PACING` | *(off)* | `fifo`, `time`, `both`, or `track`: Wayland `fifo-v1` / `commit-timing-v1` pacing for GDI frames. |
| `TITANIA_HDR` | From the display | `1` reports an HDR10 display, `0` an SDR one. |
| `TITANIA_GPU_PREFERENCE` | *(unset)* | Which GPU programs see first: `high-performance` or `minimum-power`, a PCI address (`0000:03:00.0`) or `vendor:device` (`1002:73bf`); else `MESA_VK_DEVICE_SELECT` and `DRI_PRIME` count. |
| `TITANIA_HWVIDEO` | VA-API | Hardware video: `vulkan` uses Vulkan Video, `0` decodes on the CPU. |
| `TITANIA_CONTENT_TYPE` | `game` | Wayland `wp_content_type_v1` hint: `game`, `video`, `photo`, or `none`. |
| `TITANIA_INHIBIT_SHORTCUTS` | `0` (off) | `1` inhibits compositor shortcuts (Alt+Tab, Super) for focused fullscreen windows. |
| `TITANIA_EXPLICIT_SYNC` | `1` (on) | `0` disables `linux-drm-syncobj-v1` explicit sync on cross-process swapchains (local Vulkan/DXVK/VKD3D-Proton and EGL swapchains use driver Wayland WSI explicit sync automatically). |
| `TITANIA_DCOMP` | `1` (on) | `0` disables DirectComposition (`DCompositionCreateDevice*` returns `E_NOTIMPL`). |
| `TITANIA_XDG_POPUP` | `1` (on) | `0` disables native `xdg_popup` surfaces for menus/tooltips. |
| `TITANIA_GL_EXE_NAME` | `1` (on) | `0` disables reporting the Windows `.exe` name to OpenGL/Mesa driver profiles. |
| `TITANIA_FFMPEG` | `1` (on) | `0` disables FFmpeg loading (no Media Foundation / DirectShow video or compressed audio decoding). |
| `TITANIA_FFMPEG_PATH` | Bundled `deps/` or system | Absolute directory containing FFmpeg shared libraries. |
| `TITANIA_DWRITE_NO_HARFBUZZ` | *(unset)* | Set to disable HarfBuzz shaping in DirectWrite. |
| `TITANIA_USP10_NO_HARFBUZZ` | *(unset)* | Set to disable HarfBuzz shaping in Uniscribe (`usp10`). |
| `TITANIA_MSGBOX` | Auto (`dialog` on Wayland, `auto` headless) | `auto` logs and auto-answers `MessageBox` calls without showing a UI; `dialog` forces GUI dialogs. |

## Audio, MIDI & Input

| Variable | Default | Description |
|---|---|---|
| `TITANIA_AUDIO` | PipeWire | `null` disables PipeWire and uses a silent real-time null audio endpoint. |
| `TITANIA_MIDI_SYNTH` | Auto (`fluidsynth` if SoundFont found, else `builtin`) | Force `builtin` (FM GM synth) or `fluidsynth` for MIDI playback. |
| `TITANIA_SOUNDFONT` | Auto-discovered system `.sf2` | Path to a SoundFont file for FluidSynth MIDI synthesis. |
| `TITANIA_MIDI_LATENCY_MS` | Adaptive (~50 ms) | Fixed MIDI render latency in milliseconds. |
| `TITANIA_VIRTUAL_MIDI` | `0` (off) | `1` adds a pair of virtual MIDI ports. |
| `TITANIA_MIDI_DUMP` | *(unset)* | Write rendered MIDI synth output to the specified `.wav` file. |
| `TITANIA_MIDI_STATS` | *(unset)* | Set to log MIDI render callback timings on stderr at stop. |
| `TITANIA_XINPUT` | `1` (on) | `0` disables XInput gamepad exposure. |
| `TITANIA_JOYSTICK` | `1` (on) | `0` disables all evdev joystick/gamepad enumeration. |
| `TITANIA_HIDRAW_ALLOW`, `TITANIA_HIDRAW_BLOCK` | *(unset)* | Devices (`VID:PID` list or `all`) that programs may, or may not, reach as raw HID. `PROTON_ENABLE_HIDRAW` and `PROTON_DISABLE_HIDRAW` work too. |
| `TITANIA_WINUSB_DETACH` | `0` (off) | `1` lets a program that uses WinUSB take an interface away from its Linux driver. |
| `TITANIA_DISABLE_BLUEZ` | `0` (off) | `1`: no Bluetooth through BlueZ. |

## System, Memory, Scheduling, Network & Printing

| Variable | Default | Description |
|---|---|---|
| `TITANIA_UAC` | `0` (elevated administrator) | `1`: programs start with the filtered token of an administrator under UAC and are elevated as on Windows. |
| `TITANIA_NO_AUTOSTART_SERVICES` | `0` (off) | `1`: installed Windows services with automatic start are not started. |
| `TITANIA_CREDENTIALS` | Auto (`secret-service` if D-Bus available, else `file`) | Credential Manager backend: `secret-service` or `file`. |
| `TITANIA_WEBAUTHN_PLATFORM` | `0` (off) | `1` offers a software platform authenticator for passkeys. |
| `TITANIA_PRINT_CUPS` | `1` (on) | `0` disables CUPS printer enumeration (only the built-in PDF printer remains). |
| `TITANIA_WPAD_URL` | *(unset, falls back to `WPAD_URL`, then `AUTO_PROXY_URL`)* | Explicit WPAD PAC URL for WinINet/WinHTTP proxy auto-discovery. |
| `TITANIA_IO_URING` | `1` (on when kernel supports it) | `0` disables `io_uring` async file I/O (uses synchronous path); `always` forces `io_uring`. |
| `TITANIA_TICK_MS` | `1` (ms) | `KUSER_SHARED_DATA` clock update interval (`1` to `15.625` ms) while the program runs; slower (`15.625` ms, or what the program asked for) while all its threads wait ([arch/sync.md](arch/sync.md), "The page's clock while a program pauses"). |
| `TITANIA_WAIT_SPIN_US` | `20` (µs) | How long a waiting thread spins before it sleeps (`0`: not at all). |
| `TITANIA_SYSCALL_DISPATCH` | `1` (on on Linux ≥ 5.11) | `0` disables Linux Syscall User Dispatch (SUD) for raw `syscall` instructions. |
| `TITANIA_NATIVE_STUBS` | `0` (off) | `1` uses native Windows-identical `ntdll` syscall stubs dispatched through SUD. |
| `TITANIA_VM_LAYOUT` | Pooled Windows-style VA layout | `legacy` disables pooled VA reservations and lets the Linux kernel place mappings directly. |
| `TITANIA_ASLR` | `1` (on) | `0` disables high-entropy ASLR placement for deterministic low addresses. |
| `TITANIA_PRELOAD_GPU` | Auto | Only for 32-bit programs with a 2 GiB address space: `1` always loads the GPU driver above 2 GiB at the start, `0` never. |
| `TITANIA_IMAGE_CACHE` | `1` (on) | `0` disables the pre-relocated PE image mmap cache (`~/.cache/titania/images`). |
| `TITANIA_IMAGE_CACHE_MIN` | `1048576` (1 MiB) | Minimum image size in bytes eligible for the PE image cache. |
| `TITANIA_IMAGE_CACHE_MB` | `4096` (4 GiB) | Maximum total size of the PE image cache in MiB. |

## Debugging & Diagnostics

| Variable | Default | Description |
|---|---|---|
| `TITANIA_DEBUG` | `0` (off) | `1` traces loader, windowing, and Vulkan; `2` also traces SEH unwinds. |
| `TITANIA_FRAME_TRACE` | as `TITANIA_DEBUG` | `1` logs only frame times: two lines per hitch (a frame of more than 10 ms and 2.5 times the usual length), with where its time went (pipeline creation, acquire, present, submit, fences, waits, page faults) and which threads held it up, often a third one with whose code the one that computed was in, and a summary every 10 s; `0` leaves these lines out. On Steam: `PROTON_LOG=1 TITANIA_FRAME_TRACE=1 %command%`. |
| `TITANIA_LOG` | `stderr` | File path for Titania, DXVK, and VKD3D-Proton log output. |
| `TITANIA_STRICT` | `0` (off) | Set to abort immediately on the first call to an unimplemented import or guard violation. |
| `TITANIA_RELAY` | `0` (off) | `1` records a ring buffer of recent builtin/syscall calls dumped on crash/exit; `count` dumps call counts at exit. |
| `TITANIA_RELAY_DUMP_N` | `40` | Number of top functions printed by `TITANIA_RELAY=count`. |
| `TITANIA_RELAY_DUMP_SECS` | `0` (off) | Periodically dump `TITANIA_RELAY=count` statistics every `N` seconds. |
| `TITANIA_TRACE_SYSCALLS` | `0` (off) | `1` traces NT syscalls and non-module / failing guest `GetProcAddress` calls. |
| `TITANIA_MILESTONES` | `0` (off) | `1` logs one-time startup/runtime lifecycle milestones. |
| `TITANIA_XP_STATS` | `0` (off) | `1` logs cross-process swapchain present/commit/display timings. |
| `TITANIA_ABORT_AFTER` | `0` (off) | Dump all thread stacks (and relay ring if enabled) and abort after `N` seconds. |
| `TITANIA_PAUSE_ON_FAULT` | `0` (off) | 32-bit programs only: sleeps 30 s at an exception that is logged (once, for attaching a debugger). |
| `WINEDEBUG` | *(unset)* | Debug channels of Wine's and Proton's own modules (e.g. `warn+steam,-fixme`). |
| `TITANIA_REDIST_CMDLINE_LOG` | `0` (off) | `1` logs the command line and the temp directories of each started program (Titania sets it for the installers it runs). |
| `TITANIA_LOADER_POISON` | `0` (off) | `1` poisons unloaded module structures to catch loader use-after-free bugs. |
| `TITANIA_SCHED_STDERR` | `0` (off) | Set to keep Task Scheduler / service child stderr attached instead of redirecting to `/dev/null`. |
| `DXVK_*`, `VKD3D_*` | | DXVK's and VKD3D-Proton's own variables reach them unchanged (`DXVK_LOG_LEVEL`, `DXVK_HUD`, `VKD3D_DEBUG`, ...). |

## Proton's switches

These mean the same as in Proton (details: the head of `src/proton.cpp`):

| Variable | Meaning |
|---|---|
| `PROTON_NO_D3D11`, `PROTON_NO_D3D10` | Do not provide these Direct3D versions |
| `PROTON_NO_D7VK` | No d7vk: `ddraw.dll` is Titania's own DirectDraw (2D) |
| `PROTON_DISABLE_NVAPI`, `PROTON_ENABLE_NVAPI=0`, `PROTON_FORCE_NVAPI` | NVAPI off (the first two), or on for any GPU (default: on for NVIDIA GPUs) |
| `PROTON_FSR4_UPGRADE`, `FSR4_UPGRADE` | `1`: games with FSR 3.1 use AMD's FSR 4 library, if the GPU and driver can and an `amdxcffx64.dll` is found |
| `PROTON_HIDE_NVIDIA_GPU`, `PROTON_HIDE_AMD_GPU`, `PROTON_HIDE_INTEL_GPU` | Report another GPU vendor |
| `PROTON_FORCE_LARGE_ADDRESS_AWARE` | 4 GiB address space for every 32-bit program |
| `PROTON_HEAP_ZERO_MEMORY` | `HeapAlloc` always returns zeroed memory |
| `PROTON_CPU_TOPOLOGY=N[:c0,c1,...]` | The program sees N CPUs |
| `PROTON_DISABLE_LSTEAMCLIENT` | No Steam client bridge |

`PROTON_LOG`, `PROTON_LOG_DIR` and the Steam tool's own variables: [STEAM.md](STEAM.md). `PROTON_USE_WINED3D`,
`PROTON_USE_WINED3D11` and `PROTON_NO_D8VK` are ignored:
Titania never uses wined3d.
