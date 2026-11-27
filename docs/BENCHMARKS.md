# Benchmarks: Titania vs Wine

Measured 2026-11-27 on the test VM: 6 vCPU QEMU (x86-64-v2, no AVX, kvm-clock), AMD Radeon
R9 M360 (Cape Verde, GCN1) passed through, RADV / Mesa 26.3, kernel 7.3.6-lunar (HZ=1000).
Compositor: headless Weston with the GL renderer. Wine baseline: **Wine 11.0 Staging from
GE-Proton11-14-lunar** with `winewayland` and **ntsync** (`/dev/ntsync`), i.e. Wine at its
fastest. Both runtimes load the same DXVK 3.2 `dxgi.dll` and VKD3D-Proton 3.1 DLLs (Wine via
`WINEDLLOVERRIDES=dxgi,d3d12,d3d12core=n`). All processes at nice 0, runs alternated, median of 3.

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

1. **`KUSER_SHARED_DATA` at 0x7FFE0000** is not mapped at all. Code that reads it directly
   (inlined tick count, `NtGetTickCount`, version checks, some anti-tamper) faults. A read-only
   page refreshed from a timer thread would fix that and make GetTickCount ~1.5 ns like Wine.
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
