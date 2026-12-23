# Titania Master Execution Roadmap

> **Source of truth** for Titania's phased roadmap toward complete Windows 11 (`10.0.26100`) user-mode compatibility on Linux (pure Wayland + PipeWire).  
> Updated **2026-12-23** (HEAD `9c14151bd`, Phases 1–6 & 7.1/7.2/7.4/7.5 Done — Storm & Optimization Wave Active, Phase 7.3 Hunt-7 Follows Directly After).

---

## Locked-In Master Roadmap (Strict Phase Order)

### Phase 1 — Win11 `10.0.26100` x86_64 Conformance, P1/P2/P3 Surface & Hunt-6 Closure *(DONE — Closed @ `eef187d28`)*
1. **P1/P2/P3 API surface & missing non-redistributable DLLs/CLIs:**
   - **P1 gaming DLLs:** 100.0% real (`18,718 / 18,718`, 0 stubs, 0 missing).
   - **P2 launchers/DRM/installers:** 100.0% real (`7,146 / 7,146`, 0 stubs, 0 missing).
   - **P3 (`p3-1..p3-6`):** 0 missing, 0 stubs; non-redistributable conformance CLIs/DLLs implemented (`xcopy`, `find`, `findstr`, `fc`, `net`, `sc`, `tasklist`, `timeout`, `wscript`, `conhost`, `mlang`, `msscript.ocx`, `opcservices`, `dmband`/`dmcompos`/`dmime`/`dmscript`/`dmstyle`, `windows.gaming.ui.gamebar`).
2. **Final Phase 1 / Hunt-6 waves (Waves AW–CH, 35 waves landed):**
   - `user32`/`comctl32`/`wayland_popup`, `tt::AggCom` `AppCall` + `tt::Com::try_addref()`, `skeleton`/`services` env forwarding, `Authenticode`, `tt_threads_lock` → writer-preferring `pthread_rwlock_t` across all 52 scopes, `rwlock.h` + exiting-thread + `tt_ns_blocked` whole-codebase sibling fixes, `mfplat` D3D12 allocator, `ddraw`/NULL-foreground CAS fixes.
3. **Phase 1 Closure Gate (PASSED @ `eef187d28`):**
   - Full x86_64 Win11 `10.0.26100` conformance refresh: **625 ok, 133 fail, 11 crash, 5 timeout, 0 noload; 105 better, 0 real regressions** (`133` units updated in `tests/conformance/expected-x86_64.tsv` + `docs/CONFORMANCE.md`).

---

### Phase 2 — Deferred Subsystems, P4/COM Tail & Full i386 Parity *(DONE — Closed @ `1c242d02d`)*
1. **Deferred subsystems (`tests/conformance/status.txt`):**
   - Un-defer `mshtml` and `ieframe` (Trident HTML engine / WebBrowser control), implement real Win11 `10.0.26100` parity, and burn down their Wine conformance suites.
2. **Deep COM/WinRT & P4 tail:**
   - Burn down the remaining P4 exports in `docs/missing/p4-other.md` (regenerating coverage via `gen/missing/update.sh`).
   - Replace remaining unimplemented `E_NOTIMPL` COM methods across `src/` with real implementations and close deeper WinRT/UWP/XAML/Media Foundation/DirectShow edge cases beyond Wine's suite.
3. **Full i386 Win11 `10.0.26100` parity:**
   - Establish and track `tests/conformance/expected-i386.tsv` against `tests/conformance/windows-26100-i386.tsv`.
   - Fix all i386-specific crashes, timeouts, and Win11 `BUG`s (including `kernel32:process` i386 ASLR timeout, `conhost:tty`, `ddraw` i386 `d7vk` binding, and WoW64/i386 ABI gaps).

---

### Phase 3 — Kernel-Mode & Anti-Cheat Boundaries *(DONE — Closed @ `169cbeaf3`)*
1. **Ring-0 boundary spec & honest diagnostics:**
   - Codify the exact Ring-0 boundary in `docs/KERNEL_BOUNDARY.md` (separating legitimate user-mode virtual Windows devices such as `\\.\Afd`, `\\.\Nsi`, `\\.\KsecDD`, `\\.\MountPointManager`, HID/audio/input from arbitrary third-party `.sys` drivers).
   - Audit SCM (`CreateService`/`StartService`), `NtLoadDriver`, and `DeviceIoControl` so unsupported third-party `.sys` drivers return authentic Windows error codes without hanging, crashing, or faking success, and emit a clear diagnostic log (`unsupported kernel driver requested: <name>.sys`).
2. **User-mode DRM / packer / integrity hardening:**
   - Memory & module introspection: `NtQueryVirtualMemory` (`MemoryMappedFilenameInformation`, `MEM_IMAGE` vs `MEM_PRIVATE` allocation bases), `NtQuerySystemInformation` (`SystemModuleInformation`, `SystemProcessInformation`, `SystemHandleInformation`, `SystemCodeIntegrityInformation`), and `WinVerifyTrust` / Authenticode signature checks.
   - Process/thread & debug-state parity: `NtQueryInformationProcess`/`Thread` (`ProcessDebugPort`, `ProcessDebugObjectHandle`, `ProcessDebugFlags`, `ThreadHideFromDebugger`, `ProcessMitigationPolicy`), plus live `PEB`/`TEB`/`LDR`/`KUSER_SHARED_DATA` consistency.
   - Exception & timing fidelity: `VEH`/`SEH`, `PAGE_GUARD`, hardware breakpoints (`DR0`–`DR7`), `STATUS_SINGLE_STEP`, `NtContinue`, and monotonic `RDTSC`/QPC timing without jumps.
   - Dual-arch regression tests pinning every invariant.
3. **Official Linux-enabled anti-cheat bridges:**
   - Verify official Proton/Wine Linux runtime bridge loading for **EAC (EOS)** (`easyanticheat_x64.so`, `PROTON_EAC_RUNTIME`) and **BattlEye** (`BEClient_x64.so`, `PROTON_BATTLEYE_RUNTIME`), plus IPC/named pipes, Job objects, `CreateProcess` inheritance, and live validation against opted-in titles.

---

### Phase 4 — User-Space Peripheral & Device Passthrough (Steam Input Coexistence) *(DONE — Closed @ `74d60ccac`)*
- Audit and harden user-space device passthrough onto Linux user-space nodes (`/dev/hidraw*`, `/dev/bus/usb`, `evdev`, serial): `winusb.dll`, `hid.dll`/`hidraw`, `setupapi` device interfaces, and `COM`/serial ports.
- **Strict Steam Input coexistence:**
  - Honor Steam's device-filter environment variables (`SDL_GAMECONTROLLER_IGNORE_DEVICES`, `SDL_GAMECONTROLLER_IGNORE_DEVICES_EXCEPT`, `SteamVirtualGamepadInfo`, and explicit `hidraw` allowlists/blocklists). When Steam Input is active and hiding a physical VID:PID, Titania hides that physical `hidraw`/`evdev` node and exposes only Steam's virtual gamepad (preventing double input and LED/rumble conflicts).
  - Pass through cleanly when Steam Input is off or doesn't manage the device (HOTAS flight sticks, steering wheels, DACs, VR/USB utilities, DualSense adaptive triggers when opted in).
  - Keep `WinUSB` strictly opt-in (only opens USB interfaces when an app explicitly claims a device via `SetupAPI`/`WinUsb_Initialize`).
- Dual-arch regression tests covering Steam Input filter coexistence and device-interface enumeration.

---

### Phase 5 — Modern Display, Video, Audio, Capture & Desktop Integration *(DONE — Closed @ `e2a8c85d7`)*
- **Display & Desktop (Pure Wayland):**
  - Wayland HDR / color management (`wp-color-management-v1` + DXGI HDR10/scRGB), VRR / adaptive sync, and mixed-DPI multi-monitor fractional scaling.
  - CJK IME (`text-input-v3`), Wayland drag-and-drop & rich clipboard, pen/touch (`WM_POINTER`), global hotkeys (`RegisterHotKey` via `xdg-desktop-portal` GlobalShortcuts), idle/sleep inhibition (`SetThreadExecutionState` → Wayland idle-inhibit / D-Bus), removable drive/device hot-plug (`WM_DEVICECHANGE`), and CUPS printing bridge (`winspool` → real Linux printers / PDF).
- **Video, Capture & Audio (PipeWire / VA-API / Vulkan Video):**
  - Hardware video decode/encode (VA-API / Vulkan Video → Media Foundation / DXVA2 / D3D11 Video) and webcam capture (PipeWire/V4L2 → MF/DirectShow).
  - Screen capture (`Windows.Graphics.Capture` / `IDXGIOutputDuplication` via PipeWire/portal).
  - PipeWire audio hot-plug (`IMMNotificationClient` default-device switch mid-game), spatial audio (`ISpatialAudioClient`), and low-latency PipeWire WASAPI + virtual MIDI.

---

### Phase 6 — Launcher Auth, Storage/I/O, Modding, Locale/CJK, Bluetooth & LAN Discovery *(DONE — Closed @ `2b59e14a3`)*
- **Launcher Auth & Self-Updaters:**
  - OAuth custom URI scheme round-trips (`ShellExecute("https://...")` → host Linux browser → `epicgames://` / `uplay://` / `xboxlive://` callback routed back into the running Titania launcher).
  - Persistent Credential Manager / DPAPI & `webauthn.dll` (FIDO2/passkey sign-in).
  - `PendingFileRenameOperations` (`MoveFileEx(..., MOVEFILE_DELAY_UNTIL_REBOOT)` executed cleanly on next cold prefix start) + `RestartManager` (`rstrtmgr.dll`) parity.
- **Storage & Modern Game I/O:**
  - DirectStorage (`dstorage.dll`) real async `io_uring` + GPU GDeflate decompression path for modern DX12 titles.
  - Large-prefix filesystem hardening: fast case-insensitive lookups on 100k+-file game installs, NTFS junctions/reparse points, and cross-process share-mode locking.
- **Mod Loaders & Non-English Games:**
  - Native-before-builtin DLL proxy overrides (`dinput8.dll`, `dxgi.dll`, `version.dll`, `winmm.dll`, `d3d9.dll`, `dsound.dll`) + hot-patching/hooking parity (`MinHook`/`Detours`) for ReShade, Special K, BepInEx, SKSE/F4SE, MelonLoader, Reloaded-II, Mod Organizer 2, and Vortex.
  - Built-in Locale-Emulator-style per-app locale/codepage (Shift-JIS, GBK, EUC-KR, UTF-8) + metric-compatible CJK/RTL/Emoji font fallback in DirectWrite/GDI.
- **Connectivity:**
  - Bluetooth (`BluetoothAPIs` / WinRT BLE) + UPnP / mDNS / SSDP for LAN co-op & P2P discovery.

---

### Phase 7 — GPU/Compute, Differential Multi-Stage Fuzzing, Hunt-7 Audit, Performance, Packaging & Real-World QA
1. **GPU & Compute:** *(DONE — Closed @ `850d411a4`)*
   - Hybrid GPU (`PRIME` / `IDXGIFactory6::EnumAdapterByGpuPreference`), NVAPI Reflex / DLSS (`nvngx`) / AMD AGS parity.
   - GPU compute passthrough (`nvcuda.dll`, `OpenCL.dll`, `DirectML.dll`) to host Linux CUDA/ROCm/OpenCL/Vulkan-compute libraries.
   - Native-Wayland `gamescope --expose-wayland` interop verification (fullscreen, HDR, VRR, pointer-lock, multi-window launchers).
2. **Differential Multi-Stage Stateful Sequence Fuzzers (Full 100% Win11 User-Mode Coverage — 6 Tiers / 22 Pools):** *(DONE — Closed @ `23170cf80`, Win11 CI `999b1e0d5` 12/12 `rc=0`, ASan/UBSan/TSan clean @ `1ed62e982`)*
   - Seeded multi-step random API-sequence state machines over live handle/object pools, logging `(step, return, GLE, inline-vs-async callback, tid, object-state)`, verified both **differentially against live Win11 `10.0.26100.34034` on GitHub Actions (`x64` + `x86`, 12/12 jobs `rc=0`, `err_lines=0`, 41,308 steps total, 0 crashes/timeouts)** and **under `ASan`/`UBSan`/`TSan`** (`make asan`/`ubsan`/`tsan`, 0 reports) — complementing our 56 existing single-input parser fuzzers in `tests/fuzz/fuzz.mk` and `tests/comlocal_fuzz.py`:
     - **Part 1 — Core Runtime (`test_p7f1_seq_fuzz_core_1440`):** `ntdll`, `kernel32`/`kernelbase` (files/pipes/share-modes/`DELETE_ON_CLOSE`/IOCP/overlapped cancel/handle dup+close/VM/loader/SEH-VEH/`NtContinue`/threads/processes/jobs/debugger), `ws2_32` (`ConnectEx`/overlapped/IOCP/shutdown), `user32`/`win32u` (multi-thread window create/parent/focus/capture/modal-menu/hooks/destroy), `combase`/`ole32`/`oleaut32` (STA/MTA reentrancy, aggregation, marshaling).
     - **Part 2 — Secondary High-Impact (`test_p7f2_seq_fuzz_sec_1440`):** `winhttp`/`wininet` (async callbacks + close-inside-callback), `advapi32`/registry/SCM/security/crypto (`crypt32`/`bcrypt`/`ncrypt`/`schannel`/`wintrust`), `gdi32`/`d2d1`/`dwrite`/`comctl32`/`shell32`, media/audio/input (`mf*`/`dshow`/`wasapi`/`dinput`/`xinput`/`hid`).
     - **Part 3 — Tail Subsystems (`test_p7f3_seq_fuzz_tail_1440`):** `msxml`/`xmllite`/`mshtml`/`ieframe`/`winrt`, `msi`/`setupapi`/`cfgmgr32`, `rpcrt4`/`wmi`/`taskschd`/`wldap32`/`iphlpapi`/`netapi32`/`winspool`/`dstorage`/`winusb`, CLI tools.
     - **Parts 4–6 — Complete Remaining Coverage (`test_p7f4_seq_fuzz_gaps_1440`, `test_p7f5_seq_fuzz_ui_img_1440`, `test_p7f6_seq_fuzz_kern_data_1440`):** DX/Vulkan/DComp/DirectML/OpenCL (`gfx`), XAudio2/DirectSound/MIDI/MM (`audio`), DWM/UxTheme/TrayIcon/AppBar (`sysui`), Bluetooth/UPnP/Cabinet/Firewall/WNet (`netp6`), GDI+/WIC/Direct2D/PrintTicket (`img2d`), Accessibility/Shell/Controls/IMM (`desk`), DirectDraw/D3D9/Video (`vidleg`), Kernel/Sync/Atom/Job/IPC/EventPair (`kern`), ODBC/JET/ESENT/SCard/WLAN/CryptoXML (`data`).
   - All Win11 CI parity divergences (`WinHttp*`, `WinINet`, `ComCtl32`, `BCrypt`, `MSI` `STGM_SHARE_EXCLUSIVE`, `prntvpt!PTOpenProvider`, `cabinet!FCICreate`) and sanitizer findings (`msvcrt_str` SWAR, cross-thread `user32`/`gdi`/`controls` atomics) fixed, reviewed, and pinned dual-arch.
3. **Deep Systematic Audit ("Hunt-7") + Dedicated Sibling Scan Phase (Directly After Multi-Stage Fuzzers):**
   - **Hunt-7 Deep Audit (1 dedicated read-only specialist scanner per topic across the entire codebase, covering all Phases 1–7.2):**
     - **Hot-path bottlenecks** (high-frequency exception/VEH/SEH/syscall/message-pump/loader/WSI/render-loop bottlenecks: extra kernel syscalls like `arch_prctl`, redundant binary searches/table walks/copies, debug-logging hot-path overhead, 0-XMM spills, cache-line bouncing).
     - **General performance bottlenecks** (broad CPU/memory/I/O/IPC/Wayland/PipeWire/cold-start bottlenecks, unnecessary allocations/copies, serialization bottlenecks, slow paths & quadratic scans).
     - Deadlocks, lock-order inversions, suspend/signal safety, UAF/reentrancy.
     - Lock contention & multi-thread scaling bottlenecks (global mutexes/rwlocks, O(N²) hot paths, false sharing, thundering herds).
     - **Time & timer shifts / clock inversions** (`CLOCK_REALTIME`/`MONOTONIC`/`BOOTTIME` dual-clock jitter, timer drift/deadline shifts in `SetTimer`/`NtSetTimer`/`timeSetEvent`/waitable/threadpool timers, 32-bit timeout & `GetTickCount` wraps, `EINTR` loops).
     - Code unification & deduplication (shared helpers, eliminating copy-paste divergence).
     - Logic bugs, guest-pointer probing, TOCTOU, CoW `EFAULT`, handle ABA, COM `AppCall`, live `PEB`/`TEB`/`KUSER_SHARED_DATA` & `BOOL`/`BOOLEAN` Win11 ABI parity.
     - Fix, independently review, and pin every verified finding with dual-arch regression tests.
   - **Dedicated Post-Hunt-7 Sibling Scan Phase:**
     - Immediately after Hunt-7 fixes land, spawn **1 dedicated read-only sibling scanner per discovered bug class across the entire relevant codebase**, fix every sibling found, independently review, and pin with dual-arch regression tests.
4. **Performance Storm Benchmark & Optimization Suite + Packaging / Prefix Tooling:** *(Packaging/Prefix/Landlock DONE @ `8c9264c29`; Storm Benchmarks & Optimization Active, Hunt-7 Follows Directly After)*
   - **Multi-Threaded Performance Storm Benchmarks (`tests/perf_storm_*`):** 1T + 8T/16T throughput & p50/p99 latency benchmarks (run both normally and under `TITANIA_DEBUG=1`) hammering every real game/engine/protector hot path — SEH/VEH (`INT3`, `PAGE_GUARD`, `PAGE_NOACCESS`, `NtContinue`, `RtlLookupFunctionEntry`), VM (`VirtualProtect`/`VirtualQuery`/`VirtualAlloc`), sync/handles (`NtWaitForSingleObject`/`MultipleObjects`, Event/Mutex/Semaphore, SRWLock/CS, IOCP, `DuplicateHandle`/`CloseHandle`), loader/introspection (`GetModuleHandle`/`GetProcAddress`/`LdrFindEntryForAddress`/`NtQuerySystemInformation`), User32 (`PeekMessage`/`SendMessage`/`GetWindowLongPtr`/`SetWindowPos`/`GetRawInputData`/timers), heap/CRT/file/registry/Winsock/direct-syscalls/COM/GDI/DWrite — profile every slow or poorly-scaling storm, optimize bottlenecks, and keep benchmarks in-tree to prevent regressions.
   - End-to-end profiling on real CPU-bound games (1% lows, micro-stutter, cold-start latency, memory footprint).
   - Steam Compatibility Tool (`toolmanifest.vdf`), desktop `.lnk` integration, CoW `reflink` prefix clone/reset (with automatic copy fallback on non-reflink filesystems), `--kill-prefix` (clean daemon shutdown), and optional `Z:` / Landlock prefix containment.
5. **Real-World Launcher, Engine & Installer Validation Matrix:** *(DONE — Closed @ `1764529f0`)*
   - Launchers: Steam, Epic, Battle.net, EA App, Ubisoft Connect, Rockstar, GOG Galaxy, HoYoPlay.
   - Engines: UE4/UE5, Unity, Frostbite, RE Engine, Creation Engine, plus installers (MSI, NSIS, Inno Setup).
   - Capture minimal reproducers for every real-world bug, validate on Win11 `10.0.26100`, fix with whole-codebase sibling scans, and pin with dual-arch regression tests.

---

## Permanently Excluded (Hard Architectural Boundaries)
- **No Ring-0 `.sys` / `ntoskrnl` emulator, no Linux kernel module (LKM), and never patch, bypass, or fake anti-cheat.**
- **No Steam Overlay and nothing X11-related** (pure Wayland + PipeWire).
- **No Thread Priority / MMCSS → Linux `rtkit` / `nice` / `gamemoded`** (permanently excluded — never implement).
- **No Wayland Virtual Desktop mode** (skipped).
- **No declarative per-game config system** and **no crash-report tool**.
- **No builtins for proprietary Microsoft redistributables** (`vcredist`, `msvcp*`/`msvcr*`, `d3dx*`, `msxml4`, `xaudio2_7`, `.NET`, `WebView2` — real installers run instead).

---

## Existing Verification Foundation
- **OS Identity:** Windows 11 24H2 (`10.0.26100.3775`) across `KUSER_SHARED_DATA`, `PEB`, `RtlGetVersion`, `GetVersionEx`, `ntdll` SSN table, Registry, WMI, `version.dll`, `winbrand.dll`, and `DxDiag`.
- **Win11 `10.0.26100` Ground-Truth Oracles:** 47,602 foundational probes + Sweeps 97–110 + 83 oracle sweeps (`tools/win_probe/`) + live Wine conformance classification (`tests/conformance/windows-26100-{x86_64,i386}.tsv`).
- **Sanitizers & Single-Input Fuzzers:** `make asan`, `make ubsan`, `make tsan` (`tests/san/run_san.sh`), 56 `libFuzzer` parser harnesses (`tests/fuzz/fuzz.mk`), and live ORPC/NDR fuzzer (`tests/comlocal_fuzz.py`).
- **Static Guardrails & CI:** `python3 -I tools/audit_guardrails.py --obj build --strict` (0 new violations), dual-arch `--check-exports` (0 duplicates), static TLS `<= 48 KiB`, 0 compiler warnings on both `x86_64` and `i386`, and `bwrap`-sandboxed dual-arch test suite (`tests/run_tests.sh`).
