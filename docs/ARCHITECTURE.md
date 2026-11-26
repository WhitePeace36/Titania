# Halcyon architecture

Halcyon is a clean-slate Windows compatibility runtime for **x86-64 Linux** that targets
**Wayland only**. It loads Windows PE executables in-process and implements the Win32/NT
API surface as host code with the Microsoft x64 calling convention. Direct3D is provided by
**DXVK** (D3D9–11) and **VKD3D-Proton** (D3D12) as unmodified Windows DLLs, through a
generated `vulkan-1.dll` bridge that presents directly on Wayland surfaces.

This document describes how it works today, why it was built that way, and what is missing.

## 1. Goals and non-goals

**Goals**
- Run games that use D3D9–12 or Vulkan with as little runtime overhead as possible.
- First-class Wayland: no X11, no XWayland, zero-copy presentation, standard protocols.
- Use standard or staging Wayland protocols everywhere; compositor-specific (KDE) code only
  where no standard exists, and always optional.
- Keep the code small enough that one person can understand a subsystem in an afternoon.

**Non-goals (for now)**
- 32-bit Windows binaries (see roadmap: WoW64-style thunking).
- Being a drop-in Wine replacement for arbitrary desktop applications (GDI rendering,
  COM servers, printing, shell integration).
- Kernel-level anti-cheat. It cannot work in a user-space compatibility layer.

## 2. Process model

```
            Windows PE code (game.exe, d3d11.dll from DXVK, msvcp140.dll, ...)
                │  Microsoft x64 ABI, TEB at %gs
   ┌────────────┴─────────────────────────────────────────────────────────┐
   │ Halcyon builtins (ms_abi C):  ntdll/kernel32  msvcrt/ucrt  user32/gdi32 │
   │                               vulkan-1  shell32/ole32/winmm/dwmapi/... │
   └────────────┬───────────────────────┬────────────────────┬────────────┘
                │ futex / mmap / fds     │ libwayland-client   │ libvulkan (host loader)
            Linux kernel             Wayland compositor     Mesa / NVIDIA driver
```

- **One process, no server.** Wine routes many operations through `wineserver` (window
  state, handles, sync objects, the registry). Halcyon keeps all of that in-process. The
  costs and the plan for cross-process features are covered in §11.
- **TEB/PEB.** Each thread that runs PE code gets a 8 KiB TEB with the real Windows x64
  offsets (`gs:[0x30]` self, `gs:[0x58]` TLS array, `gs:[0x60]` PEB, `gs:[0x68]` last error,
  TLS slots at `0x1480`). `GS` is free on x86-64 Linux (glibc uses `FS`), so it is set with
  `arch_prctl(ARCH_SET_GS)` and never switched again. PE code and Halcyon code share the
  thread, so a Win32 call is a plain function call with no context switch.
- **Threads** are pthreads with a TEB, an alternate signal stack and generous stacks (8 MiB
  minimum). Host code like shader compilers in Vulkan drivers runs on these stacks too.
  Host threads that call into PE code (driver debug callbacks) get a TEB on demand.

### Calling-convention bridging

All exports are `__attribute__((ms_abi))`. Two details matter for performance:

1. `xmm6–xmm15` are callee-saved on Windows and clobbered on SysV. An `ms_abi` function that
   *might* call a SysV function makes GCC spill all ten registers in its prologue, even on
   paths that never make the call. Halcyon routes rare slow-path calls (futex waits/wakes)
   through tiny `ms_abi` `noinline` trampolines, so hot paths (CRITICAL_SECTION, SRWLOCK,
   condition variables) carry no spills. That cut uncontended lock cost by about 30%.
2. Vulkan thunks must preserve those registers because the driver is SysV, which costs a
   few ns per call. See §8 for the plan to remove the loader trampoline hop.

## 3. Loader

`src/loader.c` maps PE32+ images (preferred base, else relocated at 64 KiB granularity),
resolves imports, applies section protections, and handles:

- **Static TLS** (`IMAGE_TLS_DIRECTORY`, `ThreadLocalStoragePointer`) including modules
  loaded after threads already exist, and TLS callbacks (mingw relies on them).
- **Exports** with binary search, ordinals and forwarders (`NTDLL.RtlAllocateHeap`).
- **API sets** (`api-ms-win-core-*`, `api-ms-win-crt-*`) resolve to builtin groups.
- **Builtin vs native.** System DLLs are always builtin. Others (`d3d11`, `dxgi`, `d3d12`,
  `msvcp140`, ...) are loaded as native PE files from the game directory, `HALCYON_DLL_PATH`
  or the prefix's `system32` when present. This is how DXVK and VKD3D-Proton plug in.
- **Unimplemented imports** resolve to generated per-symbol stubs that log once and return 0
  with `ERROR_CALL_NOT_IMPLEMENTED`, so a missing API never crashes the loader.
  `HALCYON_STRICT=1` aborts instead, and `GetProcAddress` returns NULL for unknown names
  so feature detection works.
- **PEB->Ldr lists** and resource lookup (`FindResource*`) for code that walks them.

## 4. Structured exception handling (`src/seh.c`, `src/seh_asm.S`)

A complete x64 SEH implementation:

- `RtlLookupFunctionEntry` over `.pdata`, chained/indirect entries, and dynamic function
  tables (`RtlAddFunctionTable`, `RtlInstallFunctionTableCallback`, growable tables for JITs).
- `RtlVirtualUnwind` interprets UNWIND_INFO (prolog-offset aware, frame registers,
  `SAVE_XMM128`, machine frames).
- Two-phase dispatch: `RaiseException` → language handlers (`__C_specific_handler`,
  `__gxx_personality_seh0`, ...) → `RtlUnwindEx` with target, collided and nested unwinds.
  libgcc's C++ exceptions (cleanup landing pads, `_Unwind_Resume`) and MSVC-style
  `__try/__except/__finally` both work.
- **Halcyon frames have no `.pdata`.** When a stack walk reaches host code, it resumes from
  the context saved by the innermost active dispatcher: the raise point in phase 1, the frame
  being unwound for a collided unwind. That is the effect Windows gets by unwinding through
  `RtlDispatchException`/`RtlpExecuteHandlerForUnwind`. One subtlety: handlers may pass the
  dispatcher's context record back as `RtlUnwindEx` scratch space, so the dispatcher keeps a
  private copy.
- **Hardware faults** (`SIGSEGV/SIGBUS/SIGILL/SIGFPE/SIGTRAP`) in PE code become SEH
  exceptions. The handler runs on the alternate stack, builds `EXCEPTION_RECORD`+`CONTEXT`
  on the faulting thread's stack, and redirects the thread into the dispatcher. Faults in
  host code keep their default behaviour so crashes in Halcyon or drivers still core-dump.

Limitation: an exception thrown from a WndProc called by `DispatchMessage` cannot unwind
*through* `DispatchMessage` to a handler further up. Fixing it means teaching the unwinder
to step host frames with their DWARF CFI (roadmap).

## 5. Synchronization (`src/sync.c`)

- **User-mode primitives** (CRITICAL_SECTION, SRWLOCK, CONDITION_VARIABLE, WaitOnAddress,
  InitOnce, SLists) are futex code on the caller's memory, as on Windows. There is no global
  lock and no server.
- **Kernel objects** (events, mutexes with recursion and abandonment, semaphores, waitable
  timers, threads) use one process-wide lock plus a per-thread futex wake word.
  `WaitForMultipleObjects` wait-any/wait-all, alertable waits and APCs are exact. The same
  wake word serves message queues, so `MsgWaitForMultipleObjects` is exact rather than
  polled.
- **ntsync backend (planned).** Linux ≥ 6.14 ships `/dev/ntsync`, which implements NT
  semantics in the kernel (Wine 11 uses it). The object layer is built so each event, mutex
  and semaphore can be backed by an ntsync object fd, with `NTSYNC_IOC_WAIT_ANY/ALL` and a
  per-thread alert event for APCs. The futex path remains the fallback. This removes the
  global lock from kernel-object waits.

## 6. Window manager on Wayland (`src/user32.c`, `src/wayland.c`)

- **Threading.** One Wayland connection with a dedicated event thread. Listeners translate
  events into Win32 messages posted to the owning thread's queue, so WndProcs only run on
  their own thread. Requests are sent from any thread (libwayland is thread-safe for that).
- **Mapping.** Every top-level `HWND` becomes an `xdg_toplevel` when first shown (hidden
  helper windows never create surfaces). Its own `wl_surface` carries a 1×1 black buffer
  stretched by `wp_viewport`. The client area used by Vulkan is a **desynchronized
  `wl_subsurface`**, so DXVK/VKD3D-Proton swapchains present straight through Mesa's WSI:
  no blit, no copy, no extra compositor pass.
- **Decorations.** `WS_CAPTION` windows request server-side decorations (xdg-decoration);
  borderless and popup windows request none. Non-client metrics stay consistent with
  `AdjustWindowRect`, so apps that size windows from their client area get exactly that
  client size.
- **Fullscreen** follows Windows' own heuristic. A borderless window that covers a monitor
  becomes `xdg_toplevel.set_fullscreen(output)`. DXGI/DXVK exclusive fullscreen ends up
  here too.
- **Display-mode emulation.** `ChangeDisplaySettings` never touches the real output (Wayland
  clients can't, and it is what makes Alt-Tab and multi-monitor painful on X11). The app
  sees its requested mode everywhere (`EnumDisplaySettings`, `GetMonitorInfo`,
  `SM_CXSCREEN`, swapchain extent). The compositor scales the Vulkan subsurface to the
  output with `wp_viewport` on the GPU, aspect-preserving with letterboxing by default
  (`HALCYON_SCALING=stretch|integer`). Pointer coordinates map back through the letterbox.
  This is Proton's "fshack" built from a standard protocol.
- **DPI.** DPI-unaware apps get logical sizes and the compositor scales them. DPI-aware apps
  (`SetProcessDpiAware*`) get physical sizes; the same viewport mechanism downsamples a
  physical-resolution swapchain to the logical surface, so they render sharp.
- **Input.** xkbcommon keymaps. Virtual-key codes are layout-aware for letters and digits
  (AZERTY gives `VK_A` on the A key) and scancodes are exact. Generic and left/right
  modifier states, `WM_SYSKEY*` for Alt, and key repeat from `wl_keyboard.repeat_info` via
  a timerfd are all handled. The pointer uses `axis_value120` (1:1 with `WHEEL_DELTA`).
  **Raw input** (`WM_INPUT`) comes from `zwp_relative_pointer` unaccelerated deltas.
  **Mouse-look:** Wayland clients can't warp the pointer, so when an app hides the cursor
  and clips or warps it, Halcyon takes a `zwp_locked_pointer` and runs a virtual cursor
  driven by relative motion. `GetCursorPos`/`SetCursorPos` stay consistent.
  `ClipCursor` with a visible cursor uses `zwp_confined_pointer`. Mouse-move coalescing
  matches Windows.
- **Monitors.** `wl_output` + `xdg_output` (logical position/size). The primary monitor is
  normalized to virtual-desktop origin (0,0), as Windows guarantees.

## 7. Wayland protocols

| Protocol | Used for | Required | Behaviour when missing |
|---|---|---|---|
| `xdg-shell` | top-level windows, fullscreen, maximize, minimize | yes | — |
| `wl_subcompositor` | zero-copy Vulkan client area | yes | — |
| `wp_viewporter` | background buffer, mode emulation, DPI scaling | strongly recommended | full-size shm background; mode emulation degrades to no scaling |
| `xdg-decoration-unstable-v1` | server-side decorations for `WS_CAPTION` windows | no | borderless windows (libdecor fallback on roadmap) |
| `xdg-output-unstable-v1` | logical monitor geometry | no | `wl_output` mode size |
| `relative-pointer-unstable-v1` | raw input, mouse-look | no | no `WM_INPUT` motion |
| `pointer-constraints-unstable-v1` | pointer lock (mouse-look), `ClipCursor` | no | cursor can leave the window |
| `cursor-shape-v1` | standard cursors (`IDC_*`) | no | compositor keeps its cursor |
| `fractional-scale-v1` | per-surface preferred scale | no | integer `wl_output.scale` |
| `tearing-control-v1` | async presentation (`HALCYON_ALLOW_TEARING=1`) | no | vsync only |
| `idle-inhibit-unstable-v1` | `SetThreadExecutionState` (no screen blanking in games) | no | screen may blank |
| `xdg-activation-v1` | bound for focus requests (token plumbing on roadmap) | no | — |
| `presentation-time`, `fifo-v1`, `commit-timing-v1`, `color-management-v1`, `linux-drm-syncobj-v1` | frame pacing, HDR, explicit sync | no | **handled inside Mesa's Vulkan WSI**; Halcyon passes the swapchain straight through and doesn't hide HDR extensions |
| `kde_output_order_v1` | primary monitor (KDE only, see §10) | no | first advertised output is primary |

Verified in this repository against headless Weston 13 (the test suite). The compositor
support matrix for KWin, Mutter and wlroots is part of the audit requested in
`docs/ANALYSIS_PROMPT.md`, section E.

## 8. Graphics (`src/vulkan.c`, `gen/gen_vulkan.py`)

- `vulkan-1.dll`/`winevulkan.dll` are builtins. `gen_vulkan.py` generates an `ms_abi` thunk
  for every command in the vendored Vulkan 1.4 headers (633 commands). Struct layouts are
  identical on x86-64, so a thunk only changes calling convention. `VkAllocationCallbacks`
  are dropped because they would be ms_abi functions called by the driver.
- Hand-written commands:
  - `VK_KHR_win32_surface` → `VK_KHR_wayland_surface` on the HWND's subsurface, or
    `VK_EXT_headless_surface` without a compositor (useful for CI and benchmarks).
  - Instance and device extension lists hide Linux-only extensions (`*_fd`, dma-buf, DRM,
    Xlib/XCB/Wayland) and advertise `VK_KHR_win32_surface`.
  - `currentExtent` reports the client size, like Windows drivers (Wayland reports
    "undefined").
  - Debug-utils/report callbacks are wrapped from ms_abi to host.
- Function pointers come from the host loader's instance-level trampolines, which are valid
  for every device. **Planned optimization:** per-device dispatch tables keyed by the
  dispatchable handle, to drop the loader trampoline hop for `vkCmd*`.
- **DXVK requirements** (from its import table: 237 imports across kernel32, msvcrt, user32,
  gdi32, advapi32, setupapi and version) are all provided. D3DKMT entry points (shared
  resources via KMT handles, keyed mutexes) return `STATUS_NOT_SUPPORTED`, which DXVK treats
  as "feature unavailable". `D3DKMTGetScanLine` is synthesized.

## 9. CRT

`src/msvcrt.c` implements the msvcrt/UCRT subset mingw-w64 and MSVC programs import. That
covers LLP64-correct printf/scanf (including `__stdio_common_*`), msvcrt's 48-byte `FILE`
and 20-entry `_iob` (mingw's `_lock_file` depends on both), startup and exit tables,
16-bit `wchar_t` string functions, and `ms_abi` libm wrappers (libm clobbers xmm6–15).
MSVC-built games usually also need `vcruntime140`/`msvcp140`; the native Microsoft
redistributable DLLs load as ordinary PE modules, and builtin versions are on the roadmap.

## 10. KDE-specific code

The rule is standard protocols first. KDE (KWin) protocols are used only where nothing
standard can do the job, and only when the compositor advertises them:

| Gap | KDE protocol | Status |
|---|---|---|
| Wayland has no "primary output"; Windows apps need one (SM_CXSCREEN, fullscreen target, monitor at 0,0) | `kde_output_order_v1` (KWin publishes the user's output order, primary first) | **implemented**, optional; elsewhere the first output is primary |
| Absolute window positioning for multi-window launchers | none available to normal clients (`org_kde_plasma_window_management` is privileged) | not used; positions are virtual |
| Real display-mode switching / EDID mode lists | `kde_output_device_v2` / `kde_output_management_v2` | deliberately not used; modes are emulated (§6), which is better for Alt-Tab and multi-monitor |
| HDR on older KWin before `wp_color_management_v1` | `frog_color_management_v1` | handled by Mesa's WSI, not Halcyon |
| Server-side decorations on old KWin | `org_kde_kwin_server_decoration` | not needed; KWin supports `xdg-decoration` |

## 11. Performance design

Measured on a 2-vCPU VM (see `tests/bench.c`; VM noise is ±20%):

| Operation | Halcyon |
|---|---|
| `EnterCriticalSection`+`Leave` (uncontended) | ~15–18 ns |
| `AcquireSRWLockExclusive`+`Release` | ~19 ns |
| `QueryPerformanceCounter` | ~25–31 ns |
| `TlsGetValue` | ~1.5 ns |
| `WaitForSingleObject` on a signaled event | ~70–80 ns |
| event ping-pong between two threads | ~27–29 µs (two context switches on the VM) |
| `CreateThread` + join | ~53–71 µs |

Design choices that matter more than microbenchmarks:
- **Zero-copy presentation** through Mesa WSI on a subsurface. The compositor scales on the
  GPU for mode emulation; Halcyon never blits.
- **No server round trips** for window state, messages, handles or sync objects.
- **Fast-path hygiene** for the MS ABI (§2) and in-place futex primitives.
- **Coalesced mouse moves** and per-thread wake words (no polling loops).

Roadmap items with expected impact: ntsync backend (contended kernel-object waits),
io_uring-backed overlapped I/O and IOCP (asset streaming), TSC-based
`QueryPerformanceCounter` (~8 ns), per-device Vulkan dispatch (§8), and a game-tuned heap
behind `HeapAlloc`.

## 12. Upstream finding: DXVK submission-timeout race

While bringing up DXVK 3.2, Halcyon's fast thread start exposed a data race in DXVK:
`DxvkSubmissionQueue` starts `m_finishThread` in its member-initializer list, but
`m_submissionTimeout` is declared *after* the thread members, so its default
(5 s) is assigned later. The finish thread caches the timeout at the top of its loop, can
read 0, treats the first submission as a GPU hang, and releases command buffers that are
still executing. The driver then crashes reading freed memory. Wine's slower thread
creation usually hides it. Fix: declare the field before the threads
(`docs/dxvk-submission-timeout-race.patch`); it is worth reporting upstream.

## 13. Status and roadmap

**Working and tested** (`make check`): PE loading, CRT, threads and all sync primitives,
files and case-insensitive paths, C++ exceptions, SEH including hardware faults, Win32
windows and message loops, Wayland toplevels, Vulkan presentation via
`VK_KHR_win32_surface`, display-mode emulation, and **Direct3D 11 through DXVK**.

**Not yet implemented** (priority order for running real games):
1. Persistent registry (reads currently return "not found").
2. Audio: MMDevAPI/WASAPI and XAudio2 on PipeWire (`CoCreateInstance` returns
   `REGDB_E_CLASSNOTREG` today).
3. Gamepads: XInput / Windows.Gaming.Input over SDL3 (hidraw/evdev, Steam Input).
4. Builtin `vcruntime140`/`msvcp140`/`ucrtbase` (native redist DLLs work meanwhile).
5. Winsock (address-family and option translation, overlapped I/O).
6. VKD3D-Proton validation (D3D12 path is the same bridge but untested here).
7. `CreateProcess`, named objects across processes, shared memory between processes.
8. 32-bit applications (WoW64-style thunking in the loader and the Vulkan bridge).
9. OpenGL/WGL on EGL-Wayland, Media Foundation, IME (`text-input-v3`), clipboard
   (`wl_data_device`), custom cursor images, GDI rendering into window surfaces.
10. Host-frame DWARF unwinding (§4), ntsync backend (§5), libdecor fallback for
    decorations on GNOME.
