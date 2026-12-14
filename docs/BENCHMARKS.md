# Benchmarks: Titania vs Wine

Measured 2026-11-27 on the test VM: 6 vCPU QEMU (x86-64-v2, no AVX, kvm-clock), AMD Radeon
R9 M360 (Cape Verde, GCN1) passed through, RADV / Mesa 26.3, kernel 7.3.6-lunar (HZ=1000).
Compositor: headless Weston with the GL renderer. Wine baseline: **Wine 11.0 Staging from
GE-Proton11-14-lunar** with `winewayland` and **ntsync** (`/dev/ntsync`), i.e. Wine at its
fastest. Both runtimes load the same DXVK 3.2 `dxgi.dll` and VKD3D-Proton 3.1 DLLs (Wine via
`WINEDLLOVERRIDES=dxgi,d3d12,d3d12core=n`). All processes at nice 0, runs alternated, median of 3.

## 2026-12-14: Hot-Path Performance & Lock Contention Audit #6 (Waves 965–966)

Audited 24 hot-path entry points across heap, sync, IOCP, message loop, and input (`objdump` verified **0 `xmm6..15` spills** and **0 `div` instructions** across all 24 hot-path functions; L1 thread-local heap tcache, fast-path sync wakeups, seqlock DirectInput snapshots):

| Operation | Measured (Wave 966, x64) |
|---|---|
| `HeapAlloc` + `HeapFree` pair (L1 tcache) | **22.7 ns** |
| `NtSetEvent` / `NtReleaseSemaphore` / `NtReleaseMutant` | **25.6 ns** |
| `GetQueuedCompletionStatus` / `PostQueuedCompletionStatus` | **39.1 ns** |
| `TranslateMessage` | **4.3 ns / op** |
| DirectInput seqlock state read pair | **211 ns / pair** |

## 2026-12-10: follow-ups (589): fibers, exceptions, heap, pipe wait

x64, main 6b6d9c08 and the new binary alternated on a loaded host, the minimum of 3 runs of 9 rounds each. A fiber
switch only exchanges the pointer to the activation context frames (allocated by the first activation).

| ns | main | new |
|---|---|---|
| SwitchToFiber, there and back | 143.7 | 129.9 |
| CreateFiber + DeleteFiber | 9085 | 8661 |
| RaiseException + __except, 1 / 20 frames | 742 / 3839 | 637 / 3536 |
| access violation + __except | 5166 | 5152 |
| HeapAlloc + HeapFree, 64 / 4000 bytes | 14.3 / 16.5 | 14.2 / 16.3 |
| WaitForSingleObject(pipe server end) | 17.3 | 16.4 |
| GetFileAttributes, no such file | 7112 | 6737 |
| _strlwr + _strupr, 27 characters | 65.5 | 69.0 |

## 2026-12-10: C runtime classification, environment, strftime (587)

ucrtbase exports called through pointers, x64, ns per call, main and the new binary alternated on a loaded host (load
8-12), so the minimum of 3-5 runs of 7 rounds each. is*/_isctype read the locale's table through one pointer;
getenv searches the CRT's own table instead of converting the process's; strftime formats its numbers
itself instead of through snprintf. `_Strftime` with a caller's block costs more: it reads the block's 43 wide strings
as the UCRT does (main read the narrow half, which a caller may leave NULL). qsort now makes Windows' comparisons
(equal elements come out in its order). A stdio call registers its stream's lock for a jump out of it (1.5 ns), and no
longer spills xmm6-15 for its rare paths.

| Call | main | now |
|---|---|---|
| isalpha / isspace / tolower | 5.6 / 5.2 / 5.4 | 3.3 / 3.0 / 2.8 |
| _isctype | 18.5 | 3.8 |
| getenv, last variable / not there | 196 / 171 | 53 / 51 |
| strftime "%Y-%m-%d %H:%M:%S" | 398 | 150 |
| fputc / fgetc (buffered, the stream locked) | 19.9 / 19.9 | 18.6 / 17.5 |
| fprintf / printf "%d %s" to a file | 209 / 222 | 203 / 209 |
| _Strftime "%x" with a caller's block | 181 | 292 |
| qsort, 100000 int, per element | 100 | 87 |
| _beginthreadex + join + close | 83000 | 74000 |

## 2026-12-10: overlapped results, pipe handles, HEAP_NO_SERIALIZE (584)

`tests/bench.c` on the 14-core host under load, two cores, median of 5 alternating runs (main 3f951545 / branch),
and the user instructions of 20 million rounds (`perf stat`) where the load hides the difference:

| Call | main | branch | why |
|---|---|---|---|
| GetOverlappedResult, complete | 4.4 ns | 4.3 ns | |
| GetOverlappedResultEx with a timeout, complete, event set | 4.4 ns | 36.7 ns | waits on the event as Windows does (it answered from the status alone) |
| WaitForSingleObject(file) | 15.2 ns | 15.9 ns | |
| WaitForSingleObject(pipe) | 14.5 ns | 31.3 ns | a pipe end with a pending operation is not signaled: loads and two calls |
| WaitForSingleObject(event, signaled) | 199.6 instr. | 197.6 instr. | |
| pipe create + open + close, no ConnectNamedPipe / pending | 129 / 164 us | 130 / 187 us | a pending accept completes before the open returns (minimum 137 / 155 us) |
| CriticalSection enter+leave | 119.6 instr. | 119.6 instr. | two threads: minimum 9.9 / 10.0 ns |
| HeapAlloc+HeapFree, 64 B-1 KB | 314.0 instr. | 318.0 instr. | one test of the HEAP_NO_SERIALIZE flag in each call |
| CreateThread+join (minimum) | 83 us | 89 us | TEB activation context stack, guarded DLL_THREAD_ATTACH; median 241 / 218 us |

## 2026-12-10: NULL-buffer checks in ReadFile/WriteFile, RtlCompareUnicodeString's case folding (583)

`tests/bench.c`, x64, pinned to one core, main 3f951545 and the new binary alternated, 7 runs each, minimum / median
(loaded host, load 8):

| Call | main | now |
|---|---|---|
| ReadFile 4 KiB (cached) | 794 / 822 ns | 785 / 805 ns |
| WriteFile 4 KiB (cached) | 893 / 942 ns | 901 / 964 ns |
| RtlCompareUnicodeString, case-sensitive, 44 equal units | 29.9 / 31.0 ns | 29.1 / 30.7 ns |
| RtlCompareUnicodeString, case-insensitive, 44 ASCII units in other case | 279 / 287 ns | 45.3 / 46.9 ns |
| RtlCompareUnicodeString, case-insensitive, 16 accented units in other case | (stopped at the first: not folded) | 65 ns (277 before the case tables) |
| CompareStringOrdinal, ignore case, 44 ASCII / 16 accented units in other case | 152 / 187 ns | 45 / 61 ns |
| RtlUpcaseUnicodeString, 44 ASCII units | 257 ns | 30 ns |
| CharLowerBuffW, 44 ASCII units | 133 ns | 25 ns |
| QueryUnbiasedInterruptTime (from the page's two fields) | 3.2 / 3.5 ns | 3.4 / 3.5 ns |

One predicted branch per ReadFile/WriteFile: no change beyond noise. ASCII units fold inline instead of in two libc calls
per unit; units that are equal already are not folded. Other units come from tables filled 256 at a time on first use
(256 KiB of zero pages until then) instead of an ICU or libc call each.

## 2026-12-10: the process and thread lists anti-cheats and overlays poll (581)

The processes of the prefix stay known between calls (a poll on the pidfd says each still runs) and publish their thread
ids and handle count in a shared page: no `/proc` walk, no new object per `OpenProcess`. Five Titania processes and the
host parent listed, x64, in a sandbox with few host processes, alternated (load 5-7), best of 5 rounds:

| Call | main | now |
|---|---|---|
| OpenProcess of a child + CloseHandle | 1.7 us | 1.0 us |
| OpenProcess, no process of that id | 0.70 us | 0.69 us |
| OpenProcess, a host process that is none here (main opens it) | 25 us | 12 us |
| CreateToolhelp32Snapshot(SNAPPROCESS) + walk | 103 us | 34 us |
| CreateToolhelp32Snapshot(SNAPTHREAD) (main: own threads only) | 0.4 us | 34 us |
| NtQuerySystemInformation(SystemProcessInformation) | 225 us | 37 us |
| OpenThread of a child's thread + CloseHandle | 98 us | 81 us |

## 2026-12-09: the trap flag across system calls (577)

The SIGSYS handler clears TF in the frame it returns to (one `and`); the `int 0x2e` exit tests the saved flags
once. `NtClose(invalid)` in a loop, baseline and new binary alternated on a loaded host (load 8-20, so minima):
direct `syscall` 2765 -> 2265 ns (quiet host before: ~2400), through ntdll's stub 7.2 -> 6.8 ns. No change
beyond noise.

## 2026-12-09: fault-safe lstrlen/lstrcpy (576)

The lstr functions answer memory that cannot be used with 0/NULL as on Windows (no fault in host code): a
fault-safe read of the first character of each page (`tt_peek_u8/u16`, no system call), then a scan inside the
page: two SSE2 vectors inline, then libc's `strnlen` behind an `ms_abi` trampoline for bytes (a direct SysV call
costs the `WINAPI` function its xmm6-15 spills on every call) and four vectors a step for 16-bit units.
`tests/bench.c`, ns per call, x64, pinned to one core, median of 5 alternating runs (machine under load):

| Call | main (strlen / scalar loop, faults) | now |
|---|---|---|
| lstrlenA, 16 characters | 8.3 | 8.4 |
| lstrlenA, 4096 | 41.5 | 72.5 |
| lstrlenW, 16 | 16.6 | 12.7 |
| lstrlenW, 4096 | 2457 | 232 |
| lstrcpyW, 16 | 19.2 | 19.5 |
| lstrcpyW, 4096 | 2585 | 323 |

lstrlenA of a long string pays for the page-wise scan (the buffer spans three pages: three scans instead of one).

## 2026-12-04: VirtualQuery of host memory, region table (217, Unity/il2cpp)

`tests/vm.exe bench` on the host (14 CPUs), base 2499a29 and new alternated, 3 runs each, pinned to 4 CPUs
(`taskset -c 10-13`), nice 5 (the agent's shell could not lower it; both sides the same), load 4-9 from other builds:
the median of the 3 runs, each run the best of its rounds. The process holds 3000 64 KiB allocations with every other
page read-only (24200 regions, some 12000 host mappings), as a garbage-collected game's heap does.

| | before | after |
|---|---|---|
| VirtualQuery, a thread's stack | 17.9 ms | 0.24 us |
| VirtualQuery, a large heap block (glibc's own mapping) | 17.8 ms | 0.25 us |
| VirtualQuery, the program's own memory (region table) | 39 ns | 40 ns (unchanged) |
| walk of the whole address space (24200 regions) | 2576 ms | 1.7 ms |
| 256 MiB reserved, committed in 64 KiB steps, every other step decommitted | 5180 ns | 2152 ns per call |
| VirtualAlloc+VirtualFree 64 KiB / 1 MiB / 2000 live | 1653 / 1676 / 2237 ns | 1489 / 1453 / 2206 ns (within run-to-run variation) |

Before, every query of memory the runtime did not allocate read and parsed all of `/proc/self/maps`; now one
`PROCMAP_QUERY` ioctl (Linux 6.11) per mapping. BattleBit (Unity, il2cpp: Boehm walks its roots with VirtualQuery)
opened the file ~35000 times per run and logged "Allocation took 12090-13972 ms" (Proton: 3611-6716 ms); the game
was not re-measured after the change. Commits and protection changes binary-search the region table instead of
walking all of it.

## 2026-12-03: shared-object relay, one thread per 31 objects (C1)

`tests/shared.exe`: a child holds 500 shared events (plus 40 more), the parent signals one, the child's
QPC wake latency; relay CPU from `/proc/self/task/*/schedstat` of the `tt-shobj-relay` threads. 15 rounds per
position, median of the 3 alternated runs (base a5d7f51 vs new), nice 0, SCHED_OTHER.

| | x86-64 before | x86-64 after | i386 before | i386 after |
|---|---|---|---|---|
| wake latency, positions 1 / 127 / 128 / 500 (median us) | 23 / 27 / 7925 / 7929 | 22 / 22 / 22 / 23 | 15 / 22 / 21 / 20 | 21 / 23 / 22 / 23 |
| relay CPU per wake (us) | 28-36 | 9-22 | 2140 (spinning) | 10-17 |
| relay CPU while idle | 2.4-3.0 ms/s | 0 | 100% of a core | 0 |

Before: one relay waited on the first 127 objects and polled all of them every 10 ms; on i386 the 32-bit
timespec made `futex_waitv` fail at once (it reads `__kernel_timespec`), so the relay spun. The per-wake cost
is mostly `futex_waitv` queueing every word again (~0.25 us per shared word on the VM): groups of 127 cost
25-55 us per wake, 63: 15-30, 31: 10-18, 15: 7-12; 31 keeps the thread count low (18 for 540 objects).
Past 32 relays the groups fill to 127: 10040 objects take 80 relay threads, wake latency at the 5000th / 10000th
21-43 us median (x86-64 and i386; before: 7.9 ms on x86-64).

## 2026-12-03: thread-safe function-local statics (C2)

`-fno-threadsafe-statics` removed. The inline check of an initialised static is the same byte load and
branch as before (objdump: no ms_abi function gained an xmm6-15 spill). The ntdll forwarders to kernel32
(RtlQueryPerformanceCounter, RtlFls*, NtGetTickCount, ...) now keep the looked-up pointer in a
constant-initialised slot with an ms_abi slow path, so those that are not plain tail calls lost their spill.
Pinned to one CPU, nice 5 (no nice 0 available), load ~10 on 14 vCPUs, base (ea369d4) and new alternated;
best three of 3 runs x 5 rounds (4M calls). bench.exe rows that touch no guarded static (CriticalSection
4.0 / 4.0 ns, QueryPerformanceCounter 24.2 / 24.3, HeapAlloc+HeapFree 19.1 / 18.9, x86-64 before / after,
min of 4 alternated runs) are unchanged.

| ns/call | x86-64 before | x86-64 after | i386 before | i386 after |
|---|---|---|---|---|
| RtlQueryPerformanceCounter | 35.6-36.5 | 32.8-33.8 | 38.0-38.2 | 37.5-37.9 |
| RtlFlsGetValue | 8.7-8.8 | 5.9-6.0 | 5.2-5.3 | 4.9-5.2 |
| NtGetTickCount (tail call both) | 32.5-32.7 | 32.8-33.2 | 37.0-37.5 | 37.9-40.2 |

Runtime size: x86-64 163178376 -> 163175600 bytes (text -10.4 KB), i386 144143668 -> 144150536 (text +2.1 KB).

## 2026-12-01: QueryPerformanceCounter on CLOCK_BOOTTIME

QPC moved from CLOCK_MONOTONIC to CLOCK_BOOTTIME (it counts host suspend, as on Windows;
"Clocks" in arch/sync.md). Both are vDSO clocks here. Where a CLOCK_MONOTONIC time stamp goes
out as a QPC value (DwmGetCompositionTimingInfo, calibrated Vulkan timestamps) the suspended time
is added, and the cached value is checked against the clocks in the call: one more vDSO read.

Minimum of 15 rounds (2M calls each) per run, pinned to one CPU, SCHED_OTHER nice 0, load 11-16 on
14 vCPUs (other agents building), base (origin/main b28927f) and new alternated four times per row
group (three or two for the converted calls); ranges are the per-run minimums. One i386 run of the
new binary had a slow median on every row (another agent's burst); its minimums are in range.

| ns/call | x86-64 before | x86-64 after | i386 before | i386 after |
|---|---|---|---|---|
| QueryPerformanceCounter | 25.5-26.5 | 24.7-25.0 | 34.7-34.9 | 34.1-34.4 |
| GetTickCount64 | 26.2-27.1 | 26.2-26.5 | 38.4-38.6 | 35.9-36.3 |
| QueryInterruptTime (page) | 2.2 | 2.2 | 3.4 | 3.4 |
| QueryInterruptTimePrecise | 25.6-26.1 | 25.1-26.2 | 35.5-35.6 | 34.1-34.3 |
| DwmGetCompositionTimingInfo | 43.1-43.4 | 64.9-66.2 | 98.1-98.5 | 136.0-137.5 |
| vkGetCalibratedTimestampsKHR, QPC domain (RADV) | 91.2-91.6 | 115.3-115.4 | 167.7-169.2 | 207.1-208.0 |

(A third x86-64 pair of the converted calls ran under a load burst on both sides, 52.7 -> 65.7 and
101.0 -> 118.9 ns, and is left out.)

QPC costs the same on its new clock (the vDSO serves both alike); the tick count and the interrupt
time were already on CLOCK_BOOTTIME and do not change (the i386 GetTickCount64 gain is reproducible
here but not explained by this series). The two converted calls pay +22 ns (x86-64)
and +38 ns (i386) for the check (one CLOCK_BOOTTIME read through the vDSO, compared against the
cached bias). They are made at most a few times per frame, and the check is what makes the first
conversion after a resume right: a variant in which the tick updater published the value and
conversions only loaded it measured the same as before the series (39.6-41.9 and 83.1-87.9 ns on
x86-64) but converted with the old value for up to a tick after a resume (0.5-0.9 ms at the 1 ms
tick, hundreds to thousands of calibrations in a tight loop), and never recovered when clock reads
are slow (hpet). Earlier runs (another harness, best of 21) for rows that do not convert:
NtQueryPerformanceCounter 23.4-25.1 -> 23.8-24.9, RtlQueryPerformanceCounter 25.3-27.2 ->
25.5-26.5, MFGetSystemTime 23.3-24.5 -> 23.3-24.3 ns: within noise. IAudioClock positions and
Windows.Gaming.Input time stamps swap one clock read for another (not measured separately).

## 2026-12-01: SetCursorPos with the pointer warp

Same VM (14 vCPUs, load 11-25 from other agents), private `kwin_wayland --virtual` per run, a
fullscreen popup with 8 child windows (`rv.exe perf` of the topic-56 review), x86-64 before/after
alternated, 3 runs each, ranges; i386 one run before (same load) and two after, not alternated.

| SetCursorPos | x86-64 before the review fixes | x86-64 after | i386 before | i386 after |
|---|---|---|---|---|
| same place (early return, the cost of every call before the warp) | 30-41 ns | 31-46 ns | 32 ns | 35-51 ns |
| moved, cursor visible (warp + sync + flush + WM_MOUSEMOVE) | 35-44 us | 19-29 us | 45-49 us | 20-21 us |
| moved, pointer locked (mouse-look recentring: lock hint + WM_MOUSEMOVE) | 25-27 us | 9-16 us | 40 us | 12 us |
| WindowFromPoint (for reference) | 15 us | 15-17 us | 16 us | 16 us |

- A moving SetCursorPos looked its window up with `window_from_point`: two scans and sorts of the
  16384-slot window table. The locked pointer's window, the capture's and the window the pointer
  is on are now tried first; the full lookup only runs when the cursor is in none of them.
- What is left is mostly `post_mouse` -> `deepest_child`, one more table scan for the WM_MOUSEMOVE
  target (the same scan every pointer motion pays, ~10 us). An O(1) child lookup is user32 work
  (round 2); with it a locked recentre would be a few us (the Wayland requests and the flush).
- Under heavier load (40+ on 14 vCPUs) single runs of `wlhints.exe wayland` print 25-38 us locked
  and 45-80 us with a warp on both architectures: the table scans and the Wayland flush are what a
  busy machine stretches; compare alternated runs only.
- Once per frame this is noise; a game that recentres in every WM_MOUSEMOVE pays it per mouse report
  (1000 Hz: ~1% of its message thread, was ~2.6%).

## 2026-12-01: byte-range locks are mandatory for ReadFile/WriteFile

`ReadFile`/`WriteFile` now test the transfer against LockFile regions (this process's and, through
F_OFD_GETLK, other processes'). While no process of the session holds a lock the test is two loads (a
per-process count and the total of the shared hint page). Small cached transfers (16 bytes, a 4 KiB file,
best of 15 x 200k, pinned, nice 5, load 8-20, alternated before/after):

| ns/call | x86-64 before | x86-64 after | i386 before | i386 after |
|---|---|---|---|---|
| SetFilePointer + ReadFile | 232-270 | 232 | 1594-1673 | 1615-1623 |
| ReadFile, positioned | 359-366 | 357-363 | 1801-1862 | 1833-1879 |
| SetFilePointer + WriteFile | 718-765 | 741-760 | 2233-2326 | 2292-2381 |
| WriteFile, positioned | 848-868 | 858-859 | 2422-3672 | 2515-2608 |

Within noise. Review fix: a file object caches its hint counter, so a transfer on a file nobody holds locks
on returns after two more loads even while locks are held elsewhere (before: fstat, lseek and the
process-wide mutex for every transfer of every process). One lock held by another process on an unrelated
file, 16-byte ReadFile, load ~37 on 14 vCPUs, best of 7, before -> after the fix:

| ns/call, x86-64 | no lock anywhere | lock held elsewhere |
|---|---|---|
| 1 thread, before | 417-429 | 589-606 |
| 1 thread, after | 576-688 (634-689 vs 654-688 re-measured alone, alternated) | 672-688 |
| 4 threads, before | 736-740 | 1900-2187 (the mutex serialises the threads) |
| 4 threads, after | 757-1012 | 785-873 |

A file that does have locks (in this process or, per the hint counter, maybe in another) still takes the
slow path: fstat, the file pointer, the lock list under the mutex, one F_OFD_GETLK.

## 2026-11-30 (later): the tick count and interrupt time on CLOCK_BOOTTIME

GetTickCount(64), timeGetTime and QueryInterruptTimePrecise moved from CLOCK_MONOTONIC to
CLOCK_BOOTTIME (they count host suspend, "Clocks" in arch/sync.md). Both clocks are served
by the vDSO on this VM (kvm-clock; strace shows no `clock_gettime` syscalls; native 25.1 ns vs
26.3 ns x86-64, 41.5 vs 41.8 ns i386). A bench of best-of-21 x 1M calls per function, pinned to
one CPU, nice 5, load 13-18 on 14 vCPUs (other agents building), base and new alternated
(x86-64 2 rounds, i386 3 rounds; the i386 range leaves out the first round's 50-54 ns outliers,
which hit both binaries).

| ns/call | x86-64 before | x86-64 after | i386 before | i386 after |
|---|---|---|---|---|
| GetTickCount | 25.8-26.7 | 26.8-27.0 | 36.4 | 36.2-37.3 |
| GetTickCount64 | 26.1 | 26.3-26.4 | 37.0-37.6 | 36.4-38.3 |
| timeGetTime | 26.2-26.6 | 26.4-26.5 | 36.5-37.8 | 36.9-37.4 |
| QueryPerformanceCounter (unchanged) | 25.4-25.5 | 25.0-25.5 | 34.4-34.6 | 34.9-35.2 |
| QueryInterruptTime (page) | 2.2 | 2.2 | 2.7 | 2.9-3.0 |
| QueryInterruptTimePrecise | 24.3-25.4 | 25.6-26.0 | 37.7 | 35.2-35.6 |
| QueryUnbiasedInterruptTime (page) | 2.2-2.3 | 2.2 | 2.9-3.0 | 2.7 |
| QueryUnbiasedInterruptTimePrecise | 24.8-25.9 | 25.1-25.5 | 37.1-38.0 | 34.8-35.4 |

Within noise (at most ~+0.5 ns). The page updater now also reads CLOCK_MONOTONIC each tick for
the unbiased time and InterruptTimeBias (two more vDSO reads per 1 ms tick, ~50 ns).

## 2026-11-30: GetTickCount and timeGetTime read the clock, the page ticks at 1 ms

Same VM (kvm-clock; 14 vCPUs, other agents building), nice 5 (no renice this time), `tests/bench.c`
before/after alternated, range of 3-5 runs.

| | before (page load) | after (vDSO clock) | QueryPerformanceCounter | native `clock_gettime` |
|---|---|---|---|---|
| GetTickCount64 / GetTickCount / timeGetTime, x86-64 | 2.0-2.4 ns | 24.3-24.9 ns | 23.6-24.3 ns | 21.4 ns |
| the same, i386 | not re-measured (a load) | 35.7-38.9 ns | 33.6-33.8 ns | |

- The 22 ns buy independence from a thread: the functions used to return the tick count of
  `KUSER_SHARED_DATA`, which the updater thread refreshes. With twice as many busy threads as CPUs
  (5 s, sampled in a loop) GetTickCount64 was up to 4-5 ms behind QPC (more than 1 ms behind in
  0.4-0.7% of the samples); now it is QPC's millisecond, always. A game that moves its camera by
  tick deltas (4Classic) sees that as stutter.
- Code that reads the page itself still depends on the updater. It now asks for the shortest EEVDF
  slice and follows the most favourable nice of the process's threads: in the same run the page was
  at most 1-3 ms behind (before: 4-5 ms), more than 2 ms behind in 0-0.04% of the samples (0.2-0.3%).
- The updater ticks every 1 ms instead of 15.625 ms: 23.4 ms of CPU per 5 s on an idle process
  (0.47% of one core, ~4.7 us per tick) both before and after the scheduling change; at 15.625 ms
  it was 0.04%.
- Item 2 of the list below (the xmm spill around the vDSO call, ~3 ns here) now applies to
  GetTickCount as well.

## 2026-11-29 (evening): program start-up

Wall time from launch to exit of short, real runs (no compositor), Titania before (the stacked
round-2 build plus the ordinal fix, without which 7-Zip and the Python import run crash), Titania
after and Wine 11.23 (ntsync, persistent wineserver), alternated, median of 5, SCHED_OTHER nice 0.
The other agents were building at the same time: load average 1.1-1.8 of 6 CPUs.

| Program and run | Titania before | Titania after | Wine 11.23 |
|---|---|---|---|
| Chromium 160 headless `--dump-dom about:blank` (several processes) | 970 ms | **562 ms** | 1148 ms |
| Godot 4.7.2 `--headless --quit`, empty project (console launcher + 172 MB exe) | 207 ms | **194 ms** | does not exit (killed at 60 s) |
| Godot 4.7.2 `--version` | 70 ms | **41 ms** | does not exit (killed at 60 s) |
| Python 3.14 (embeddable) importing 12 stdlib packages | 111 ms | 122 ms (noise, see below) | 407 ms |
| Python 3.14 `-c pass` | 21 ms | 20 ms | 34 ms |
| 7-Zip 23.01 `7z i` | 9 ms | 9 ms | 51 ms |
| .NET 10 self-contained console probe | 43 ms | 43 ms | 128 ms |

- **Image cache** (arch/loader.md): Chromium's chrome.dll and Godot's executable used to be
  copied section by section into private memory in every process. Mapped from the page-aligned
  cache entry they fault in lazily and are shared: Godot's start goes from 56k to 12.7k page
  faults and from ~210 to ~130 ms of CPU time (`perf stat`, quiet machine: 250 -> 160 ms wall).
  The first start of a new image writes its entry (Chromium: 572 ms on that run).
- **DirectWrite aliases**: Godot builds the system font collection at start; the 30 Windows
  family aliases cost 13 ms of FcFontMatch calls and now cost ~2 ms.
- Python is dominated by its own work (Titania's code is ~2 % of the profile); the after/before
  difference changes sign between rounds (111/110, 118/111 in a direct A/B with and without the
  cache).

**Loading microbenchmarks** (`tests/bench.c`, median of 3):

| | Titania before | Titania after | Wine 11.23 |
|---|---|---|---|
| LoadLibrary + FreeLibrary of a 2 MiB DLL | 519 µs | **83 µs** | 808 µs |
| GetProcAddress on a builtin, by ordinal | 311 ns | 71 ns | **20 ns** |
| GetProcAddress on a builtin, by name | 98 ns | 73 ns | **61 ns** |
| overlapped pipe read that pends, then gets data | 27.3 µs | **14.5 µs** | 31-84 µs |

Wine's GetProcAddress is faster: its oleaut32 is a PE file, so an ordinal is an array index;
Titania's builtins are looked up by name in a memo (one hash probe, no lock).

## 2026-11-29 (later): clocks from KUSER_SHARED_DATA, condition-variable spin, io_uring

Same VM and method: SCHED_OTHER at nice 0 (checked), Titania before (the per-object locks build),
Titania after and Wine 11.23 (ntsync) alternated, median of 5 (`tests/bench.c`) or 3
(`tests/iobench.c`). The audio and comctl agents were building and testing at the same time: load
average 2.4-3.1 of 6 CPUs.

| `tests/bench.c` | Titania before | Titania after | Wine 11.23 |
|---|---|---|---|
| GetTickCount64 | 9.1 ns | **2.0 ns** | 2.0 ns |
| SRW+CONDVAR ping-pong | 12.4 µs | **0.20 µs** | 12.6 µs |
| event ping-pong (unchanged) | 0.30 µs | 0.30 µs | 12.6 µs |

- GetTickCount reads `KUSER_SHARED_DATA` like Windows and Wine; the remaining 2 ns are the call
  and the benchmark loop. The page is refreshed on the timer-period grid (15.625 ms, 1 ms under
  `timeBeginPeriod(1)`), which is also the resolution Windows gives.
- The condition-variable ping-pong now spins before sleeping (same adaptive 20 µs budget as the
  kernel-object waits) and skips the futex wake when nobody sleeps.

**Overlapped random reads** (`tests/iobench.c`, 1 GiB file on btrfs on the VM's virtio disk,
completion port, MB/s and average latency per read; *cold*: evicted with
`posix_fadvise(DONTNEED)` before each run, *warm*: cached):

| reads in flight, size | Titania, blocking pread (before) | Titania, io_uring | Wine 11.23 |
|---|---|---|---|
| 1 x 4 KiB, cold | 34.5 MB/s, 113 µs | 28.9 MB/s, 135 µs | 27.2 MB/s, 143 µs |
| 32 x 4 KiB, cold | 40.7 MB/s, 3048 µs | **148.9 MB/s, 837 µs** | 31.9 MB/s, 3913 µs |
| 8 x 64 KiB, cold | 469 MB/s, 1057 µs | **1480 MB/s, 337 µs** | 395 MB/s, 1260 µs |
| 32 x 64 KiB, cold | 499 MB/s, 3987 µs | **1573 MB/s, 1267 µs** | 406 MB/s, 4883 µs |
| 32 x 4 KiB, warm | 4653 MB/s, 27 µs | 4285 MB/s, 29 µs | 401 MB/s, 311 µs |
| 32 x 64 KiB, warm | 13240 MB/s | 12883 MB/s | 1942 MB/s |

- With io_uring the reads a program keeps in flight reach the disk together: 3-3.7x the cold
  throughput of the old blocking path, 4-5x Wine's (whose regular-file reads are synchronous too).
- One read at a time on a cold file is ~20 µs slower than the blocking pread: the request goes
  through io_uring's worker thread. Wine pays a similar amount.
- Cached reads complete at once through `preadv2(RWF_NOWAIT)` as before; the extra attempt
  costs ~1-2 µs at depth 32 (within noise at depth 1). Wine pays a server round trip per read.

## 2026-11-29: per-object locks for kernel objects

`tt_sync_lock`, one lock around every event, mutex, semaphore, thread and process object and
every wait, is gone: each object has its own futex lock and waiter list, signallers hand objects
directly to waiters, and a waiter about to sleep spins up to 20 µs first (arch/sync.md).
Same VM (6 vCPU, kernel 7.3.6-lunar), SCHED_OTHER at nice 0 (`chrt -o -p 0`, `renice -n 0`, checked
before measuring; wineserver reniced the same way). Titania before (origin/main 9fa2c10), Titania
after and **Wine 11.23 with ntsync** alternated, median of 5 rounds. Wine ran in its own prefix with
`WINEDEBUG=-all` and a persistent wineserver; it uses ntsync here (`/dev/ntsync` is world-writable,
wineserver held ~440-540 descriptors on it and the test process 2). Two other agents were building
and testing on the machine: the load average rose from 0.5 to 2.2 (of 6 CPUs) during the runs, so
single runs vary by ±10 %.

**Microbenchmarks** (`tests/bench.c`):

| Operation | Titania before | Titania after | Wine 11.23 (ntsync) |
|---|---|---|---|
| WaitForSingleObject (signaled) | 37.2 ns | **7.1 ns** | 222.9 ns |
| SetEvent+ResetEvent | 29.3 ns | **14.0 ns** | 236.1 ns |
| Mutex wait+release | 43.7 ns | **18.5 ns** | 325.8 ns |
| event ping-pong round trip (2 threads) | 11.6 µs | **0.30 µs** | 11.7 µs |
| SRW+CONDVAR ping-pong | 11.7 µs | 11.8 µs (unchanged code) | 11.8 µs |
| CreateThread+join | 35.7 µs | 28.8 µs | 303.3 µs |
| GetTickCount64 | 8.8 ns | 8.8 ns | **1.9 ns** |

**Threads, own objects** (`tests/mtbench.c`, ns per operation per thread at 1 / 2 / 4 threads):

| | Titania before | Titania after | Wine 11.23 (ntsync) |
|---|---|---|---|
| SetEvent + Wait | 54.3 / 67.1 / 317.8 | **13.8 / 14.1 / 14.3** | 355.8 / 383.0 / 397.3 |
| ReleaseSemaphore + Wait | 55.7 / 67.5 / 326.4 | **15.4 / 15.5 / 15.8** | 358.9 / 382.9 / 400.4 |
| Mutex wait + release | 44.2 / 176.3 / 419.7 | **17.9 / 18.1 / 18.3** | 342.1 / 367.2 / 423.7 |
| 2x SetEvent + wait-all | 76.8 / 269.9 / 665.7 | **54.3 / 55.0 / 55.7** | 514.4 / 552.5 / 573.2 |
| GetHandleInformation | 7.9 / 8.0 / 8.1 | 7.9 / 7.9 / 8.1 | 12214 / 12246 / 11001 (server call) |

Flat: threads that work on their own objects no longer share anything.

**Threads, contended patterns** (new in `tests/mtbench.c`):

| | Titania before | Titania after | Wine 11.23 (ntsync) |
|---|---|---|---|
| event ping-pong, 1 / 2 / 3 independent thread pairs (round trip) | 11.7 / 18.6 / 31.8 µs | **0.30 / 0.30 / 0.32 µs** | 11.7 / 12.3 / 12.5 µs |
| one producer -> 1 / 2 / 4 consumers on one semaphore (per item) | 165 / 141 / 1470 ns | 138 / 284 / **314** ns | 284 / 420 / 2119 ns |
| wait-any over 64 shared semaphores, 1 / 2 / 4 threads | 451 / 2409 / 3865 ns | 427 / 1613 / 4404 ns | 2398 / 5141 / 8607 ns |
| one shared mutex, 1 / 2 / 4 threads (per acquisition) | 43.6 / 470 / 1668 ns | **19.9 / 200 / 399** ns | 345 / 5768 / 6200 ns |

Titania is now ahead of Wine in every kernel-object row. Where Wine still wins: `GetTickCount64`
(Wine reads `KUSER_SHARED_DATA`'s tick count directly; Titania pays the ms_abi -> vDSO spill, item 2
of the list below). Against Titania's own old code, one producer feeding two consumers and wait-any
over 64 shared objects at 4 threads got slower (explained below); both are still faster than Wine.

- Ping-pong: the waiter is still spinning on its wait block when the partner signals, so neither
  side enters the scheduler and the signaller skips the futex wake. Without the spin
  (`TITANIA_WAIT_SPIN_US=0`) a round trip stays at two context switches (~11.7 µs), but pairs no
  longer slow each other down (11.8 / 12.4 / 13.0 µs).
- One producer and two consumers is slower: the old code woke every waiter and let them race for
  the units (so a consumer usually found several waiting), the new code hands each unit to the
  oldest waiter, as Windows does, which costs a hand-off per unit while the consumers keep up.
- The shared mutex is handed to the oldest waiter (FIFO, as on Windows). Without the spin that
  turns into a convoy at 4 threads (~6 µs per acquisition); the 20 µs budget keeps the hand-off
  chain out of the scheduler. 4 µs is enough for two threads.
- Wait-any over 64 shared objects now locks 64 objects to queue (the old code took one global
  lock): about 10 % slower at 4 threads, faster at 1 and 2.

**ntsync for comparison** (raw `/dev/ntsync` ioctls from a native C program on the same kernel,
the floor under Wine's numbers above): auto-reset event set + wait(0) 217 / 246 / 258 ns at 1 / 2 / 4
threads (Titania 13.9 / 14.1 / 14.2 ns), two-thread event ping-pong 11.8 µs (Titania 0.30 µs).
Every ntsync operation is a syscall; an ntsync backend would only pay off for objects shared with
other processes, so none is built.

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
locks are the next step for engines that signal events from many threads (done 2026-11-29: 13.9 /
14.1 / 14.2 ns, see above).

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
   resolution (1 ms by default since 2026-11-30).
2. **ms_abi spill around clock reads.** QPC pays a xmm6-15 spill to call the SysV vDSO
   (GetTickCount and timeGetTime read the vDSO clock too since 2026-11-30). Calling `__vdso_clock_gettime` (built without SSE) through inline asm that only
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
