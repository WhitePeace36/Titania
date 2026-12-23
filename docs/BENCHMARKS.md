# Benchmarks

What Titania's hot paths cost, how they compare with Wine, and how to measure. Every number has the date of its
recording: the code has changed since, so measure again before you rely on one. Older numbers are in the git history of
this file.

## How to measure

- Build the runtime with the change (*now*) and keep a binary without it (*before*). Run both **alternated**, at least 3
  runs each, and report the median; on a busy machine the minimum. Name the load.
- Pin the program to a core (`taskset -c N`) and check that it runs at nice 0 (`SCHED_OTHER`).
- Where the load hides the difference, count user instructions of a fixed number of rounds (`perf stat -e instructions:u`).
- Look at the code too: a `WINAPI` function that calls a SysV function saves and restores xmm6-15 (about 3 to 5 ns).
  `objdump -d` shows it ([arch/process.md](arch/process.md)).
- Keep a run at 1 to 3 seconds.
- Run in the sandbox as the tests do: `sh tests/sandbox.sh -w "$PWD/build" build/titania build/tests/bench.exe`.

| Program | Measures |
|---|---|
| `tests/bench.c` | single calls: locks, waits, clocks, heap, files, loader |
| `tests/mtbench.c` | 1 / 2 / 4 threads on their own and on shared kernel objects |
| `tests/iobench.c` | overlapped reads through a completion port, cold and warm |
| `tests/d3dbench.c` | Direct3D 8 to 11 draw calls through DXVK |
| `tests/vm.c` (`vm.exe bench`) | `VirtualAlloc`, `VirtualQuery` |
| `tests/shared.c` | wake-up latency of events shared by processes |
| `tests/audioglitch.c` | audio dropouts: a WASAPI client with a 10 ms period, `mmcss` or `plain`, a chosen amount of work per period. Run it under CPU load against a real sound server; it reports underruns, late wakes and the p99 / maximum interval |

`TITANIA_RELAY=count` prints how often a program calls each function, which finds the calls worth a benchmark.

## The machine

A QEMU VM (6 vCPUs until 2026-11-30, 14 after; x86-64-v2, kvm-clock, kernel 7.3.6 with HZ=1000), AMD Radeon R9 M360 (GCN1)
passed through, RADV / Mesa 26.3, headless Weston with the GL renderer. Wine: 11.0 Staging of GE-Proton11 (graphics) and 11.23
(kernel objects, start-up, files), both with ntsync. Both runtimes load the same DXVK 3.2 and VKD3D-Proton 3.1.

## Titania and Wine

### Kernel objects and calls

`tests/bench.c`, x86-64, median of 5. 2026-11-29, unless the row says otherwise.

| Operation | Titania | Wine (ntsync) |
|---|---|---|
| WaitForSingleObject (signaled) | 7.1 ns | 222.9 ns |
| SetEvent + ResetEvent | 14.0 ns | 236.1 ns |
| Mutex wait + release | 18.5 ns | 325.8 ns |
| event ping-pong, two threads (round trip) | 0.30 us | 11.7 us |
| SRW lock + condition variable ping-pong | 0.20 us | 12.6 us |
| CreateThread + join | 28.8 us | 303.3 us |
| CriticalSection enter + leave (11-28) | 4.0 ns | 3.5 ns |
| SRW lock exclusive, acquire + release (11-28) | 4.2 ns | 19.7 ns |
| QueryPerformanceCounter (11-28; 24.7-25.0 ns on 12-01) | 22.5 ns | 53.5 ns |
| GetTickCount64 (24.3-24.9 ns since 11-30, see below) | 2.0 ns | 2.0 ns |
| HeapAlloc + HeapFree (11-28; 14.2 ns on 12-10) | 13.7 ns | 37 ns |
| PeekMessage, empty queue (11-28) | 89 ns | 581 ns |
| VirtualAlloc + VirtualFree, 64 KiB (11-28) | 1030 ns | 1350 ns |
| CreateFile + CloseHandle (11-28) | 1.9 us | 43.8 us |
| ReadFile 4 KiB, cached (11-28) | 208 ns | 272 ns |
| LoadLibrary + FreeLibrary, a 2 MiB DLL | 83 us | 808 us |
| GetProcAddress on a builtin, by ordinal / by name | 71 / 73 ns | 20 / 61 ns |

`tests/mtbench.c`, 2026-11-29, ns per operation and thread with 1 / 2 / 4 threads:

| | Titania | Wine (ntsync) |
|---|---|---|
| own objects: SetEvent + wait | 13.8 / 14.1 / 14.3 | 355.8 / 383.0 / 397.3 |
| own objects: mutex wait + release | 17.9 / 18.1 / 18.3 | 342.1 / 367.2 / 423.7 |
| one shared mutex | 19.9 / 200 / 399 | 345 / 5768 / 6200 |
| wait-any over 64 shared semaphores | 427 / 1613 / 4404 | 2398 / 5141 / 8607 |

### Program start

2026-11-29, wall time from launch to exit, no compositor, median of 5:

| Program | Titania | Wine |
|---|---|---|
| Chromium 160 headless `--dump-dom about:blank` | 562 ms | 1148 ms |
| Python 3.14 `-c pass` | 20 ms | 34 ms |
| 7-Zip 23.01 `7z i` | 9 ms | 51 ms |
| .NET 10 self-contained console program | 43 ms | 128 ms |

The image cache ([arch/loader.md](arch/loader.md)) carries this: a large image is mapped from a page-aligned file and
faults in as it is used. The first start of a new image writes its cache entry.

### Overlapped random reads

`tests/iobench.c`, 2026-11-29, a 1 GiB file on btrfs, MB/s:

| Reads in flight x size | blocking `pread` | Titania (io_uring) | Wine |
|---|---|---|---|
| 1 x 4 KiB, cold | 34.5 | 28.9 | 27.2 |
| 32 x 4 KiB, cold | 40.7 | 148.9 | 31.9 |
| 32 x 64 KiB, cold | 499 | 1573 | 406 |
| 32 x 4 KiB, cached | 4653 | 4285 | 401 |

A single cold read is about 20 us slower than a blocking one, because it goes through io_uring's worker thread. Cached
reads complete at once (`RWF_NOWAIT`).

### Graphics

2026-11-28, median of 3, frames per second. Godot 4.7.2: 4000 draw calls per frame (CPU-bound) and a scene at the GPU's
limit. `tests/d3dbench.c`: 10,000 draws per frame at 640x360.

| | Titania | Wine |
|---|---|---|
| Godot, CPU-bound, Vulkan | 465.6 | 437.1 |
| Godot, CPU-bound, D3D12 | 440.4 | 442.8 |
| Godot, CPU-bound, OpenGL | 235.4 | 236.4 |
| Godot, GPU-bound, Vulkan / D3D12 / OpenGL | 73.1 / 72.6 / 84.3 | 73.7 / 73.3 / 82.9 |
| d3dbench, D3D8 / D3D9 | 411.4 / 411.3 | 409.6 / 410.1 |
| d3dbench, D3D10 / D3D11 | 292.9 / 293.2 | 290.0 / 291.0 |

`glColor4ub` 8.1 ns, `glIsEnabled` 5.1 ns; native Linux 4.3 / 2.9 ns: the rest is the xmm6-15 save.

## Titania's own hot paths

x86-64, ns per call.

| Call | Cost | Recorded |
|---|---|---|
| NtSetEvent / NtReleaseSemaphore / NtReleaseMutant | 25.6 | 2026-12-14 |
| PostQueuedCompletionStatus / GetQueuedCompletionStatus | 39.1 | 2026-12-14 |
| TranslateMessage | 4.3 | 2026-12-14 |
| DirectInput state read, pair | 211 | 2026-12-14 |
| SwitchToFiber, there and back | 129.9 | 2026-12-10 |
| CreateFiber + DeleteFiber | 8661 | 2026-12-10 |
| RaiseException + `__except`, 1 / 20 frames | 637 / 3536 | 2026-12-10 |
| access violation + `__except` | 5152 | 2026-12-10 |
| WaitForSingleObject on a file / on a pipe end | 15.9 / 31.3 | 2026-12-10 |
| GetOverlappedResult, complete / the Ex form with a timeout | 4.3 / 36.7 | 2026-12-10 |
| ReadFile / WriteFile 4 KiB, cached (loaded host) | 785 / 901 | 2026-12-10 |
| RtlCompareUnicodeString, 44 ASCII units, ignore case | 45.3 | 2026-12-10 |
| isalpha / tolower / `_isctype` | 3.3 / 2.8 / 3.8 | 2026-12-10 |
| getenv, the last variable | 53 | 2026-12-10 |
| strftime `%Y-%m-%d %H:%M:%S` | 150 | 2026-12-10 |
| fputc / fgetc, buffered | 18.6 / 17.5 | 2026-12-10 |
| OpenProcess of a child + CloseHandle | 1000 | 2026-12-10 |
| CreateToolhelp32Snapshot, processes, with the walk | 34,000 | 2026-12-10 |
| NtQuerySystemInformation(SystemProcessInformation) | 37,000 | 2026-12-10 |
| direct `syscall` instruction / through ntdll's stub (NtClose of a bad handle) | 2265 / 6.8 | 2026-12-09 |
| VirtualQuery, own memory / memory of the host | 40 / 250 | 2026-12-04 |
| walk over 24,200 regions with VirtualQuery | 1,700,000 | 2026-12-04 |
| SetCursorPos, moved / with a locked pointer | 19,000-29,000 / 9,000-16,000 | 2026-12-01 |

### lstrlen and lstrcpy (2026-12-09)

They answer memory that cannot be read with 0 / NULL, so they check each page before they scan it. ns per call, pinned,
median of 5 alternated runs:

| Call | plain scan | now |
|---|---|---|
| lstrlenA, 16 / 4096 characters | 8.3 / 41.5 | 8.4 / 72.5 |
| lstrlenW, 16 / 4096 | 16.6 / 2457 | 12.7 / 232 |
| lstrcpyW, 16 / 4096 | 19.2 / 2585 | 19.5 / 323 |

## Reasons behind choices

- **A waiter spins for up to 20 us before it sleeps** (`TITANIA_WAIT_SPIN_US`). Without the spin a ping-pong costs two
  context switches (about 11.7 us), and a mutex shared by 4 threads turns into a convoy (about 6 us per acquisition,
  because it goes to the oldest waiter as on Windows). 4 us are enough for two threads, not for four.
- **No ntsync backend.** Every ntsync operation is a system call: event set + wait 217 ns against 13.9 ns, ping-pong 11.8 us
  against 0.30 us (raw ioctls, 2026-11-29). It could only help objects that processes share.
- **GetTickCount and timeGetTime read the clock, not `KUSER_SHARED_DATA`** (2026-11-30). The page is a 2 ns load, but a
  thread refreshes it: with twice as many busy threads as CPUs it was 4 to 5 ms behind, which a game that moves by tick
  differences shows as stutter. The 22 ns buy independence from that thread.
- **The page ticks every 1 ms** and costs 0.47 % of one core (4.7 us per tick); at Windows' 15.625 ms it was 0.04 %.
  That is the cost while the program runs; while all its threads wait the page ticks slower ([arch/sync.md](arch/sync.md),
  "The page's clock while a program pauses").
- **One relay thread per 31 shared objects** (2026-12-03). `futex_waitv` queues every word again after a wake: groups of
  127 cost 25-55 us per wake, 31: 10-18 us, 15: 7-12 us. 31 keeps the number of threads low. Past 32 relays the groups fill
  up to 127.
- **`PROCMAP_QUERY` (Linux 6.11) for memory the runtime did not allocate** (2026-12-04): 0.25 us instead of 17.9 ms for a
  parse of `/proc/self/maps` in a process with 12,000 mappings.
- **Calibrated Vulkan time stamps and DwmGetCompositionTimingInfo read one more clock** (+22 ns, 2026-12-01). A cached
  offset would convert with the old value for up to a tick after the host was suspended.

## Possible improvements

1. The xmm6-15 save around the vDSO clock call (about 3 to 5 ns in QueryPerformanceCounter, GetTickCount and timeGetTime).
2. The worst frame of Godot's CPU-bound Vulkan scene (3.2 ms against Wine's 2.6 ms, 2026-11-28) was never traced
   (`TITANIA_FRAME_TRACE=1` shows where a slow frame spends its time).
