# Titania architecture

Titania is a clean-slate Windows compatibility runtime for **x86-64 Linux** that targets
**Wayland only**. It loads Windows PE executables in-process and implements the Win32/NT
API surface as host code with the Microsoft x64 calling convention. Direct3D is provided by
**DXVK** (D3D9–11) and **VKD3D-Proton** (D3D12) as unmodified Windows DLLs, through a
generated `vulkan-1.dll` bridge that presents directly on Wayland surfaces.

It is written in a C++20 subset (no exceptions or RTTI across the Windows ABI); the
reasoning is in [LANGUAGE.md](../LANGUAGE.md).

## Files
Read the file of the subsystem you change (see `AGENTS.md` and `docs/arch/`):
[process.md](process.md) (TEB/PEB, threads, address space, ms_abi/SysV bridging, SEH),
[loader.md](loader.md), [sync.md](sync.md) (kernel objects, clocks),
[window.md](window.md) (user32 on Wayland, KDE-specific code), [wayland.md](wayland.md) (protocols),
[graphics.md](graphics.md) (Vulkan, frame pacing, OpenGL, D3D10, DirectDraw, Direct2D, GDI, 32-bit programs),
[crt.md](crt.md) (CRT, redistributables, .NET), [registry.md](registry.md) (and Windows Installer),
[setupapi.md](setupapi.md), [net.md](net.md), [com-audio.md](com-audio.md) (COM, out-of-process
COM, audio, Media Foundation), [gamepads.md](gamepads.md), [identity.md](identity.md) (machine identity),
[sanitizers.md](sanitizers.md) (fuzzing, ASan/UBSan builds);
[status.md](status.md) (what works, what is missing), [testing.md](testing.md) (test rules in detail, GPU runs).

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

Measured on a 2-vCPU VM (see `tests/bench.c`; VM noise is ±20%):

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

Roadmap items with expected impact: io_uring for pipes and sockets (today a thread per pending
operation), TSC-based
`QueryPerformanceCounter` (~8 ns), per-device Vulkan dispatch ([graphics.md](graphics.md)), and a game-tuned heap
behind `HeapAlloc`.

## Status
What works and what is missing: [status.md](status.md). Open compatibility work:
[WINE_PARITY.md](../WINE_PARITY.md) ("Next"), [COMPAT.md](../COMPAT.md),
[IMPORT_GAPS.md](../IMPORT_GAPS.md). A commit that finishes a roadmap item updates status.md.
