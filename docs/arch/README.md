# Titania architecture

Titania is a clean-slate Windows compatibility runtime for **x86-64 Linux** that targets
**Wayland only**. It loads Windows PE executables in-process and implements the Win32/NT
API surface as host code with the Microsoft x64 calling convention. Direct3D is provided by
**DXVK** (D3D9–11) and **VKD3D-Proton** (D3D12) as unmodified Windows DLLs, through a
generated `vulkan-1.dll` bridge that presents directly on Wayland surfaces.

It is written in a C++20 subset (no exceptions or RTTI across the Windows ABI); the
reasoning is in [LANGUAGE.md](../LANGUAGE.md).

## Files
This is the entry point of the documentation. Read the file of the subsystem you change:
[process.md](process.md) (TEB/PEB, threads, address space, ms_abi/SysV bridging, SEH),
[loader.md](loader.md), [sync.md](sync.md) (kernel objects, clocks),
[window.md](window.md) (user32 on Wayland, KDE-specific code), [wayland.md](wayland.md) (protocols),
[graphics.md](graphics.md) (Vulkan, frame pacing, OpenGL, D3D10, DirectDraw, Direct2D, GDI, 32-bit programs),
[crt.md](crt.md) (CRT, redistributables, .NET), [registry.md](registry.md) (and Windows Installer),
[setupapi.md](setupapi.md), [net.md](net.md), [com-audio.md](com-audio.md) (COM, out-of-process
COM, audio, Media Foundation), [gamepads.md](gamepads.md), [identity.md](identity.md) (machine identity),
[sanitizers.md](sanitizers.md) (fuzzing, ASan/UBSan builds);
[status.md](status.md) (what works, what is missing), [testing.md](testing.md) (test rules in detail, GPU runs).

The other files in `docs/`:
[ROADMAP.md](../ROADMAP.md) (open work, in order), [UNSUPPORTED.md](../UNSUPPORTED.md) (what will never be implemented),
[LANGUAGE.md](../LANGUAGE.md) (the C++ subset), [HELPERS.md](../HELPERS.md) (the shared helpers in `src/util/`),
[BENCHMARKS.md](../BENCHMARKS.md) (measurements and what was learned), [CONFORMANCE.md](../CONFORMANCE.md) (Wine's tests, comparison with
Windows 11; `conformance/` has the untested exports of each DLL), [missing/](../missing/README.md) (every missing export and class,
generated), [IMPORT_GAPS.md](../IMPORT_GAPS.md) (what real programs import), [COMPAT.md](../COMPAT.md) (runs of real programs, WebView2),
[OPTIONS.md](../OPTIONS.md) (command line and environment variables), [STEAM.md](../STEAM.md) (Titania as a Steam compatibility tool, Lutris), [ANTICHEAT.md](../ANTICHEAT.md) (the vendors' own Proton
modules), [KERNEL_BOUNDARY.md](../KERNEL_BOUNDARY.md) (why drivers cannot run, and what replaces them).

## Goals and non-goals

**Goals**
- Run games that use D3D9–12 or Vulkan with as little runtime overhead as possible.
- First-class Wayland: no X11, no XWayland, zero-copy presentation, standard protocols.
- Use standard or staging Wayland protocols everywhere; compositor-specific (KDE) code only
  where no standard exists, and always optional.
- Keep the code small enough that one person can understand a subsystem in an afternoon.

**Non-goals**
- Supporting X11, XWayland, GLX, PulseAudio, ALSA, JACK, or wined3d. Titania is Wayland-native and PipeWire-native; Direct3D runs through DXVK/VKD3D-Proton/d7vk or Titania's own builtins.
- Kernel-level anti-cheat or Windows `.sys` kernel drivers. They cannot work in a user-space compatibility layer. The user-space
  route the vendors built for Proton (Easy Anti-Cheat and BattlEye bridges from the Steam-installed
  runtimes, enabled per title by its developer) is experimental: Easy Anti-Cheat on by default
  (`TITANIA_EAC=0` turns it off), BattlEye too (`TITANIA_BATTLEYE=0`), only for the titles that use them:
  [ANTICHEAT.md](../ANTICHEAT.md).

## Performance design

Measured in November and December 2026 in a VM (`tests/bench.c`; noise is ±20%; dates and machine: [BENCHMARKS.md](../BENCHMARKS.md)):

| Operation | Titania |
|---|---|
| `EnterCriticalSection`+`Leave` (uncontended) | ~15–18 ns |
| `AcquireSRWLockExclusive`+`Release` | ~19 ns |
| `QueryPerformanceCounter` | ~25–31 ns |
| `TlsGetValue` | ~1.5 ns |
| `WaitForSingleObject` on a signaled event | ~7 ns (6-vCPU VM, per-object locks; BENCHMARKS.md) |
| event ping-pong between two threads | ~0.3 µs (6-vCPU VM, spin before sleep; 11 µs with two context switches) |
| `CreateThread` + join | ~53–71 µs |

Design choices that matter more than microbenchmarks:
- **Zero-copy presentation** through Mesa WSI on a subsurface. The compositor scales on the
  GPU for mode emulation; Titania never blits.
- **No server round trips** for window state, messages, handles or sync objects.
- **Fast-path hygiene** for the MS ABI ([process.md](process.md)) and in-place futex primitives.
- **Coalesced mouse moves** and per-thread wake words (no polling loops).

- **A 1 ms tick count**: GetTickCount(64) and timeGetTime read CLOCK_BOOTTIME through the vDSO
  (QueryPerformanceCounter's clock, [sync.md](sync.md) "Clocks"; ~25 ns), so a frame loop
  that moves things by tick deltas gets a new value every millisecond however busy the process is. On Windows GetTickCount
  steps by ~15.6 ms even under `timeBeginPeriod(1)` (only timeGetTime and InterruptTime are
  finer), and Wine's wineserver refreshes the tick count on a 16 ms timeout and at every server
  wake-up; the finer tick is deliberate and harmless to programs, which can only rely on an
  upper bound. Code that reads `KUSER_SHARED_DATA` itself (and QueryInterruptTime) sees the same
  clock as of the last tick of an updater thread: every 1 ms by default (`TITANIA_TICK_MS=15.625`:
  as Windows' TickCount), ~4 us of CPU per tick, never ahead of the functions; while all its threads wait, at
  its timer resolution, 15.6 ms by default ([sync.md](sync.md) "Clocks"). The updater runs with the shortest EEVDF slice, so busy
  game threads do not delay it.
- **io_uring for overlapped file reads** (`uring.cpp`): a read that would block on the disk is
  queued on io_uring and pends instead of stalling the caller, so many reads in flight run in
  parallel (3-4x the throughput of a blocking read on a cold file at queue depth 32); cached
  reads still complete at once (RWF_NOWAIT).

Possible improvements that were measured but not made: [BENCHMARKS.md](../BENCHMARKS.md).

## Status
What works and what is missing: [status.md](status.md). Open work: [ROADMAP.md](../ROADMAP.md). A commit that finishes a
roadmap item removes it there and updates status.md.
