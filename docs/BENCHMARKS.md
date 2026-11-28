# Benchmarks: Titania vs Wine

Measured 2026-11-27 on the test VM: 6 vCPU QEMU (x86-64-v2, no AVX, kvm-clock), AMD Radeon
R9 M360 (Cape Verde, GCN1) passed through, RADV / Mesa 26.3, kernel 7.3.6-lunar (HZ=1000).
Compositor: headless Weston with the GL renderer. Wine baseline: **Wine 11.0 Staging from
GE-Proton11-14-lunar** with `winewayland` and **ntsync** (`/dev/ntsync`), i.e. Wine at its
fastest. Both runtimes load the same DXVK 3.2 `dxgi.dll` and VKD3D-Proton 3.1 DLLs (Wine via
`WINEDLLOVERRIDES=dxgi,d3d12,d3d12core=n`). All processes at nice 0, runs alternated, median of 3.

## 2026-11-28: re-measurement after OpenGL, D3D10 and the lookup fixes

Same machine and method. Wine's OpenGL runs through its X11 driver on XWayland (GLX), the way
Proton runs games by default: Wine's Wayland driver offered no pixel formats on this compositor.

**Godot 4.7.2** (median of 3, alternated):

| Scene | Titania | Wine 11 | |
|---|---|---|---|
| CPU-bound, Vulkan | **465.6 fps** | 437.1 fps | **+6.5 %** |
| CPU-bound, D3D12 | 440.4 fps | 442.8 fps | equal (measured before the lookup fixes) |
| CPU-bound, OpenGL 3 renderer | 235.4 fps | 236.4 fps | equal: the GL driver is the limit |
| GPU-bound, Vulkan / D3D12 / OpenGL | 73.1 / 72.6 / 84.3 fps | 73.7 / 73.3 / 82.9 fps | equal |
| Startup + shutdown | 0.24 - 0.38 s | 1.8 - 1.95 s | ~6x faster |

The CPU-bound Vulkan scene had regressed from 452 to 435 fps between two Titania versions. The
`TITANIA_RELAY=count` profiler showed Godot calling `OpenMutexW("NarratorRunning")` every frame
(45 us: a linear scan of 65536 handle slots under the handle lock) and loading `hid.dll` plus
`GetProcAddress` every other frame (25 us: a linear scan over all builtin export tables). A name
index and a memoised export lookup made both ~1.2 us; the scene went to 465.6 fps.

**Direct3D 8/9/10/11** (`tests/d3dbench.c` through DXVK 3.2, 10000 draws per frame with a
transform/constant-buffer update each, 640x360, median of 3):

| API | Titania | Wine 11 |
|---|---|---|
| D3D8 | 411.4 fps | 409.6 fps |
| D3D9 | 411.3 fps | 410.1 fps |
| D3D10 | 292.9 fps | 290.0 fps |
| D3D11 | 293.2 fps | 291.0 fps |

Parity: DXVK moves the work to its own worker thread, so the runtime's per-call cost does not
show. D3D10 needs Titania's new `d3d10.dll` (DXVK only ships `d3d10core.dll`).

**OpenGL call cost** (`opengl.exe bench`, 10 M calls): `glColor4ub` 8.1 ns, `glIsEnabled` 5.1 ns on
Titania; 22.0 / 13.0 ns on Wine 11 (X11); 4.3 / 2.9 ns native Linux. The remaining overhead
is the xmm6-15 save/restore of every ms_abi -> SysV call.

**Unigine Superposition 1.1** (game mode, default settings, the first view after 45 s): OpenGL 10.1 fps on
Titania, 10.2 fps on Wine; D3D11 (DXVK) 10.3 fps on Titania. GPU-bound on this GCN1 GPU.
Its command-line benchmark is a paid (Pro) feature, so no scored runs.

**Threads** (`tests/mtbench.c`, every thread on its own objects, ns per operation):

| | 1 thread | 2 threads | 4 threads |
|---|---|---|---|
| SetEvent + Wait, Titania before | 64.7 | 249.3 | 618.0 |
| SetEvent + Wait, Titania now | 56.2 | 98.1 | 340.5 |
| SetEvent + Wait, Wine 11 (ntsync) | 355.7 | 378.2 | 456.2 |
| handle lookup, Titania before -> now | 19.3 -> 7.7 | 139.8 -> 7.6 | 305.3 -> 8.5 |

Handle lookups are lock-free now. The remaining growth is the global `tt_sync_lock`; per-object
locks are the next step for engines that signal events from many threads.

## Game: Godot 4.7.2 (official Windows build)

A generated scene (`benchproj/bench.gd`: 3 s warmup, 15 s measurement, vsync off).
*GPU* = 20k instanced cubes, shadowed sun, 32 omni lights, sky, SSAO, glow at 1280x720.
*CPU* = 4000 separate nodes (4000 draw calls), half moving each frame, at 640x360.

| Scene | Titania | Wine 11 | |
|---|---|---|---|
| GPU-bound, Vulkan | 73.1 fps | 73.7 fps | GPU limit, equal |
| GPU-bound, D3D12 (VKD3D-Proton) | 72.6 fps | 73.3 fps | Titania -0.9 % (consistent, unexplained) |
| CPU-bound, Vulkan | **453.9 fps** | 432.5 fps | **+4.9 %** |
| CPU-bound, D3D12 | **459.0 fps** | 441.3 fps | **+4.0 %** |
| Startup + shutdown (wall time - 18 s) | **0.3 s** | 1.9 s | **6x faster** |
| Worst frame, CPU-bound Vulkan / D3D12 | 3.2 / 2.5 ms | 2.6 / 3.1 ms | mixed |

Unigine Heaven 4.0 / Valley could not be tested: their Windows installers only ship 32-bit
binaries, and 32-bit support is on the roadmap.

## Microbenchmarks (`tests/bench.c`)

| Operation | Titania before | Titania now | Wine 11 |
|---|---|---|---|
| CriticalSection enter+leave | 4.1 ns | 4.0 ns | 3.5 ns |
| SRWLOCK exclusive acq+rel | 4.2 ns | 4.2 ns | 19.7 ns |
| QueryPerformanceCounter | 22.7 ns | 22.5 ns | 53.5 ns |
| TlsGetValue | 2.0 ns | 2.0 ns | 2.0 ns |
| WaitForSingleObject (signaled) | 39 ns | 39 ns | 223 ns |
| SetEvent+ResetEvent | 35 ns | 35 ns | 237 ns |
| Mutex wait+release | 46 ns | 46 ns | 329 ns |
| event / SRW+CV ping-pong | 11.8 / 11.5 µs | same | 11.8 / 12.0 µs |
| CreateThread+join | 35 µs | 35 µs | 298 µs |
| HeapAlloc+HeapFree, malloc+free | 13.7 / 12.0 ns | same | 37 / 36 ns |
| **PeekMessage (empty queue)** | 1913 ns | **89 ns** | 581 ns |
| **GetTickCount64** | 23.3 ns | **9.1 ns** | 1.5 ns |
| **VirtualAlloc+Free 64 KiB** | 2204 ns | **~1030 ns** | 1350 ns |
| CreateFile+CloseHandle | 1.9 µs | 1.9 µs | 43.8 µs |
| ReadFile 4 KiB (cached) | 208 ns | 208 ns | 272 ns |
| Sleep(1) with timeBeginPeriod(1) | 1060 µs | 1060 µs | 1062 µs |

What changed:
- **PeekMessage** scanned all 4096 window slots for `WM_PAINT` on every call. A per-queue paint
  hint now gates the scan; an empty queue skips the lock, and the clock is read only with timers.
- **GetTickCount** uses `CLOCK_MONOTONIC_COARSE` (Windows' tick count also only advances at the
  clock interrupt); `timeGetTime` keeps the precise clock.
- **VirtualAlloc** tries a plain `mmap` first (often 64 KiB aligned already), then the 64 KiB
  boundary below it, before the over-allocate-and-trim fallback: 1 syscall instead of 3.

## Possible improvements, by expected value

1. ~~`KUSER_SHARED_DATA`~~: mapped since 2026-11-28 (`src/kuser.cpp`), refreshed at the timer
   resolution (1 ms under `timeBeginPeriod(1)`).
2. **ms_abi spill around clock reads.** QPC and GetTickCount pay a xmm6-15 spill to call the
   SysV vDSO. Calling `__vdso_clock_gettime` (built without SSE) through inline asm that only
   clobbers the SysV caller-saved GPRs would remove it (~5 ns per call; QPC is called often).
   A TSC-based QPC needs `constant_tsc`/`nonstop_tsc`, which this VM's vCPU does not report.
3. **Single-device Vulkan dispatch.** Device commands go thunk -> loader trampoline -> driver.
   With exactly one VkDevice, resolve device functions with `vkGetDeviceProcAddr` and fall back to
   trampolines before a second device exists. Small per call, but every `vkCmd*` pays it.
4. **Worst-frame time in the CPU-bound Vulkan scene** (3.2 vs 2.6 ms) is worth a trace: likely
   worker-thread wakeups (Godot's thread pool) or presentation; the D3D12 path does not show it.
5. **Generic HRESULT stubs.** Unimplemented imports return 0, which is `S_OK` for COM factories
   (Godot crashed on `DWriteCreateFactory`). Known factories now fail honestly
   (`src/hresult_stubs.cpp`); a name heuristic (`*CreateFactory`, `Co*`, `SH*`, ...) or a
   generated list from the SDK headers would catch the rest.
6. **Missing API surfaces seen in Godot**: `uiautomationcore` (accessibility), `CertOpenSystemStore`
   (TLS root certificates for HTTPS), `CreateIconFromResourceEx`, clipboard formats, drag & drop,
   `DisplayConfigGetDeviceInfo` source names (also wanted by DXVK), power requests.
