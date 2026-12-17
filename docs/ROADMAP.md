# Titania Roadmap to 100% Windows Compliance

This is a living snapshot of Titania's Windows compatibility status anchored at **Wave 1000 (`777d477f`, 2026-12-14, Windows 11 24H2 `10.0.26100.3775` identity)** and the remaining work to close every conformance, stub, and real-world compatibility gap.

## Verified Current State (`777d477f` — Wave 1000)

### OS Identity
- **Windows 11 24H2 (`10.0.26100.3775`)**: consistent across `src/fingerprint.h`, `KUSER_SHARED_DATA`, `PEB`, `RtlGetVersion`, `GetVersionEx`, Registry (`BuildBranch = ge_release`, `DisplayVersion = 24H2`, `CurrentBuild = 26100`, automatic migration from legacy `19045` prefixes), WMI, `version.dll`, `winbrand.dll` (`Windows 11`), `DxDiag`, and `tests/fingerprint.golden`.
- `CurrentVersion\ProductName` stays `"Windows 10 Pro"`, matching real Windows 11 24H2.

### Live Windows 11 `10.0.26100` Ground-Truth Oracle & Sweep Packs (47,602 Probes)
Every suite below was captured live on Windows 11 24H2 / Windows Server 2025 (`10.0.26100`) and verified live in `bwrap` against both `build/titania` (x64) and `build32/titania` (x86), exiting `rc=0` with **0 Titania `OK->EXC` crashes**:

| Suite | Domain | x64 Exact+Safer | x64 `OK->EXC` | x86 Exact+Safer | x86 `OK->EXC` |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **Sweep Pack 1** | Anti-Cheat Core NT Syscalls | `6,842 / 6,854` (**99.82%**) | **0** | `6,840 / 6,854` (**99.80%**) | **0** |
| **Sweep Pack 2** | Multi-Domain Core (NT/Win32/WS2/DWM/GDI/WMI) | `9,823 / 9,843` (**99.80%**) | **0** | `9,821 / 9,843` (**99.78%**) | **0** |
| **Sweep Pack 3** | HTTP/TLS/SetupAPI/CfgMgr32/NLS/Reg/COM | `6,736 / 6,738` (**99.97%**) | **0** | `6,736 / 6,738` (**99.97%**) | **0** |
| **Sweep Pack 4** | Anti-Cheat Userspace (VM/Sec/Ctx/SCM/ETW/KSD) | `1,453 / 1,468` (**98.98%**) | **0** | `1,451 / 1,468` (**98.84%**) | **0** |
| **Sweep Pack 5** | Stateful NT Creation/I/O/Memory/Thread/Wait | `803 / 803` (**100.00%**) | **0** | `800 / 803` (**99.63%**) | **0** |
| **Sweep Pack 6** | Auth/Security/LSA/ACL/SID/NCrypt/Crypto/RPC | `1,544 / 1,544` (**100.00%**) | **0** | `1,544 / 1,544` (**100.00%**) | **0** |
| **Sweep Pack 7** | Winsock/Pipe/File/Reg/Handle Edge Cases | `933 / 934` (**99.89%**) | **0** | `922 / 923` (**99.89%**) | **0** |
| **Sweep Pack 8** | Core CRT (`ucrtbase.dll` + `msvcrt.dll`) | `611 / 611` (**100.00%**) | **0** | `611 / 611` (**100.00%**) | **0** |
| **Sweep Pack 9** | User32 + GDI32 Window/DC/Region/Brush/Font | `518 / 518` (**100.00%**) | **0** | `518 / 518` (**100.00%**) | **0** |
| **Sweep Pack 10** | COM/OLE Storage, SafeArray, VarMath, URL | `1,687 / 1,692` (**99.70%**) | **0** | `1,687 / 1,692` (**99.70%**) | **0** |
| **Sweep Pack 11** | Stateful File/Pipe/IOCP/Reg/Proc/Socket I/O | `594 / 594` (**100.00%**) | **0** | `594 / 594` (**100.00%**) | **0** |
| **Sweep Pack 12** | Media/WIC/DirectWrite/DXGI-D3D11 | `607 / 623` (**97.43%**) *(100% Titania)* | 2 *(ext DXVK)* | `607 / 623` (**97.43%**) | 2 *(ext DXVK)* |
| **Sweep Pack 13** | Base64/Hex/ASN.1/NT-Comp/XmlLite/Demangler/Ver | `619 / 619` (**100.00%**) | **0** | `619 / 619` (**100.00%**) | **0** |
| **Sweep Pack 14** | Codepages/Unicode/Collation/NLS Formatting | `692 / 701` (**98.72%**) | **0** | `692 / 701` (**98.72%**) | **0** |
| **Sweep Pack 15** | Shell Parsing, OLE Streams/GUIDs, ComCtl32 (`en-US`) | `539 / 571` (**94.40%**) | **0** | `539 / 571` (**94.40%**) | **0** |
| **Sweep Pack 16** | Sync/Threading/Threadpool/Fibers/Timers/Jobs/KE | `582 / 582` (**100.00%**) | **0** | `582 / 582` (**100.00%**) | **0** |
| **Sweep Pack 17** | Loader/Resources/ActCtx/TLS/Heap/Global-Local/Ptr/VM | `576 / 576` (**100.00%**) | **0** | `575 / 576` (**99.83%**) | **0** |
| **Sweep Pack 18** | Offline DNS/IPHlpApi/WinHTTP/WinINet/SSPI/SCM/WTS/Pwr | `543 / 553` (**98.19%**) | **0** | `543 / 553` (**98.19%**) | **0** |
| **Sweep Pack 19** | GDI+/Direct2D Geometry/Uniscribe/Controls/RichEdit | `531 / 532` (**99.81%**) | **0** | `531 / 532` (**99.81%**) | **0** |
| **Sweep Pack 20** | WinRT/PropSys/DPAPI/Cert/WinTrust/CredMan/LZ/Cab/PSAPI/MSI | `490 / 494` (**99.19%**) | **0** | `492 / 494` (**99.60%**) | **0** |
| **Sweep Pack 21** | WinMM/MMIO, MSACM32, MSDMO, Quartz/DShow, DInput8/HID/XInput/AVRT | `526 / 526` (**100.00%**) | **0** | `526 / 526` (**100.00%**) | **0** |
| **Sweep Pack 22** | MSXML3/6, URLMon/IUri, HTTPAPI, WebServices, Scrrun/JScript, ESENT/ODBC/SQLite | `502 / 503` (**99.80%**) | **0** | `502 / 503` (**99.80%**) | **0** |
| **Sweep Pack 23** | Shell32/PIDL/ShellLink/PathCch, UxTheme/DWM/MSImg32/OleAcc, ComDlg/Spool/ImageList, OLEAut | `526 / 526` (**100.00%**) | **0** | `526 / 526` (**100.00%**) | **0** |
| **Sweep Pack 24** | PDH, Wevt/TDH, RM/WER/UserEnv/SLC, SetupAPI/CfgMgr/MSCMS, RPC/MPR/IDN/BT/SCard/WLAN, D3DCompiler | `458 / 468` (**97.86%**) *(0 real bugs)* | **0** | `424 / 468` (**90.60%**) *(no 32-bit `libvkd3d-utils`)* | **0** |
| **ALL 24 SWEEP PACKS** | **38,873 x64 / 38,862 x86 probes (10 packs at 100.00%)** | **`38,735 / 38,873` (99.64%)** | **0 Titania** *(2 DXVK)* | **`38,682 / 38,862` (99.54%)** | **0 Titania** *(2 DXVK)* |
| **Oracle Passes 1–30** | Multi-Subsystem Win11 Invariant Suite | **`8,451 / 8,729` (96.82%)** | **0 Titania** *(1 vkd3d)* | **`8,394 / 8,718` (96.28%)** | **0 Titania** *(1 vkd3d)* |
| **COMBINED GRAND TOTAL** | **47,602 live Win11 `10.0.26100` probes** | **`47,186 / 47,602` (99.13%)** | **0 Titania** | **`47,076 / 47,580` (98.94%)** | **0 Titania** |

### Whole-Codebase Hardening & Concurrency Audits (Waves 815–1000)
- **Early Hardening Blitz (Waves 815–822):** 15 independent audits covering Winsock concurrency, Vulkan live-swapchain teardown, lock-free `vm_seq` seqlock, `0` i386 TEXTRELs + `DT_RELR`, binary-search unwind table, LFH `MADV_FREE` slab pool, SRWLOCK/APC/named-object hardening, GDI/DirectWrite, D3D10, HID/XUSB, WebServices/LDAP/HTTP/RPC/portal hangs.
- **17 Deep Codebase Audits (Waves 948–1000):** **184/184 verified P0/P1** concurrency, UAF, OOB, integer-overflow, deadlock, lock-order, and unprobed-guest-pointer bugs fixed across the entire runtime (with independent read-only review + dual-arch verification on every wave):
  - **Core OS & Runtime:** Pipe/IOCP/FileLock/Reactor/AsyncDNS, NLS, VM/AWE/Heap (`HeapDestroy`/`HeapWalk`), `SuspendThread`/SEH/`RtlVirtualUnwind2`, `spawn_child` fd collision, CpuSets/Threadpool/WaitOnAddress, Loader/PE/Relocs/`GetProcAddress` fault safety, Security/ACL/Token/SD, Registry/Services/EventLog/TaskScheduler/Cabinet.
  - **Graphics, UI & Input:** Wayland WSI (`wl.cb_queue`), Vulkan (`dev_ref` + cyclic `pNext` rejection), OpenGL (`dbg_slots`, `wglGetPixelFormatAttribfvARB`), D3DKMT CPU sync waits, DirectDraw, Direct2D, DirectComposition (`dcomp_vtable_ok`, `SwapChain::PrivBox`), WIC/TIFF, DirectWrite, GDI/GDI+/BufferedPaint, User32/Menus (leaf `tt_seh_guard` preserving RAII destructors, `MenuRef` locking), Clipboard/OleClip/OleDrag, Controls/RichEdit, IMM32, HID/DirectInput (incl. i386 `DIPROP_APPDATA` size collision)/XInput.
  - **Audio, Video, COM, Net & System:** WASAPI (`tick_resampled`), XAudio2, DirectSound + FX DMOs + Capture, MediaFoundation pipeline (`mfdxgi`, `mfwriter`, `VideoRenderer`, `StreamByteStream`, `D3D12SyncCommands`), DirectShow (`PullSplitterFilter`), OLE32 Storage/TypeLib/COM FTM/RPC, WinHTTP/WinINet/WinTrust, WMI (`VarBox` lock-free snapshots), MSI (`View`/`Record` recursive locks & row caps), ESENT, Shell32, CRT `printf`.
- **Hot-Path Performance Audit #6 (Waves 965–966):** Verified **0 `xmm6..15` spills and 0 `div` instructions** across all 24 hot-path functions (`HeapAlloc`/`HeapFree` L1 tcache `22.7 ns` pair, `NtSetEvent`/`NtReleaseSemaphore`/`NtReleaseMutant` `25.6 ns`, `GQCS`/`PQCS` `39.1 ns`, `TranslateMessage` `4.3 ns/op`, DirectInput seqlock `211 ns/pair`).

### Wine Conformance Suite (`tests/conformance/`)
- **Full 878-unit x64 baseline (`post797`, strict Windows mode with `todo_wine` off, headless + `--unshare-net`):** `437` OK, `309` partial fail, `77` noload (legacy DX SDK & versioned MSVC/ATL redists only — **0 missing core OS DLLs**), **221,726,430 passed** / `54,571` failed assertions; on the 247-unit non-GUI core subset, Titania scored **122/247 OK** vs native Wine 11.23 **100/247 OK**.
- **Phase 1 Crash & Timeout Closure (Waves 807–809):** Eliminated all 10 Titania-side crashes and all 3 Titania-side timeout/deadlock bugs (`0` Titania crashes/timeouts remaining).
- **Post-Wave-1000 Core-DLL Delta (2026-12-14, 133 units across 9 core DLLs: `advapi32`, `bcrypt`, `gdi32`, `kernel32`, `ntdll`, `ole32`, `secur32`, `user32`, `ws2_32`):**
  - **`57/133` → `66/133` OK (`+9` net passing units)** — **13 units flipped to 100% PASS** (`kernel32:format_msg`, `kernel32:resource`, `ntdll:error`, `ole32:dragdrop`, `ole32:storage32`, `ole32:usrmarshal`, `secur32:negotiate`, `secur32:ntlm`, `user32:dialog`, `user32:resource`, `user32:static`, `user32:text`, `ws2_32:protocol`) and **48 more units** saw large failure drops (e.g. `ntdll:wow64` 420→35, `ntdll:unwind` 141→2, `user32:input` 1006→337, `user32:cursoricon` 445→92, `kernel32:process` 498→172, `ws2_32:sock` 406→159, `advapi32:security` 119→21).
  - Only 4 units regressed from `ok` (3 are Win11-26100 vs older Wine-test collisions: `bcrypt:bcrypt`, `advapi32:eventlog`, `kernel32:profile`; 1 was `ntdll:atom` NULL `NameLength` probing — integer atoms fixed, string-atom rows are a 26100 difference; plus `kernel32:toolhelp` `NtQuerySystemInformation` thread order, fixed).

### Export & COM/WinRT Coverage (`docs/missing/COVERAGE.md`, regenerated at `777d477f`)
- **All 502 tracked Windows DLLs:** **`35,005 / 39,803` (`87.9%` real bodies)** · **`668 / 668` COM/WinRT classes (`100%`)**.
- **P1 Gaming DLLs (100 DLLs):** **`18,558 / 18,819` (`98.6%` real)** · **`216 / 216` COM/WinRT classes (`100%`)**.
- **P1 + P2 Gaming & Launcher DLLs (208 DLLs):** **`25,255 / 25,971` (`97.2%` real)** · **`461 / 461` COM/WinRT classes (`100%`)** (OS CRT **99.9%**, User32/GDI/Controls **99.4%**, Security/Crypto **99.3%**, Core OS **99.2%**, Audio/2D/Game Input **100.0%**).

### Automated Static Guardrails & Native Tests
- **Native test suite:** **611** test programs in `tests/*.c` (**837** checks in `tests/run_tests.sh`, x64 and i386).
- **Static guardrails** (`python3 -I tools/audit_guardrails.py --strict`): **0 new violations** (`10` tracked baseline allowlist items covering verified Windows/Wine `E_INVALIDARG` out-param contracts and pure-asm inline helpers).

---

## Honest Gap Inventory (`777d477f`)

- **Remaining Win11 oracle & sweep diffs:** Across 47,602 live probes, **99.64% x64 / 99.54% x86** of Sweep Packs 1–24 and **96.82% x64 / 96.28% x86** of Oracle Passes 1–30 already match. Remaining diffs are primarily intentional NULL-crash safety guards (`safer` already counted), host/CI environment differences, external DXVK/VKD3D-Proton rows, and a small tail of non-critical APIs (plus 32-bit `sweep24` skipping 23 `D3DCompile` probes on hosts without 32-bit `libvkd3d-utils`).
- **Wine-suite leftovers from the Wave 1000 check:** `ntdll:atom` — integer atoms with `Name=NULL, NameLength=NULL` fixed (atom.c:383-389); atom.c:437/451 (string atoms, same call) stay failing as a Win11 `10.0.26100` difference (live oracle: `STATUS_ACCESS_VIOLATION`; Wine's Win11 testbot is build 22000), integer-atom 26100 behaviour pending probe `p29.nt.query_int_atom_null_name`. `kernel32:toolhelp` — `NtQuerySystemInformation` thread order fixed (toolhelp.c:284); the WoW64 module-snapshot path (64-bit caller on a 32-bit process: `ERROR_PARTIAL_COPY` instead of the 64-bit module list) is unimplemented but skipped by the test without `SysWOW64\msinfo32.exe`.
- **Internal test hygiene:** ~33 older pre-Win11-26100 assertions remain in `tests/*.c` (triaged — zero runtime bugs among them; e.g. `tests/fingerprint.c:669-697` volume-path error codes).
- **Stub / `E_NOTIMPL` surface:** `src/` holds **2,350** `E_NOTIMPL` / `STATUS_NOT_IMPLEMENTED` / `ERROR_CALL_NOT_IMPLEMENTED` occurrences across 173 files (a mix of genuine Windows `E_NOTIMPL` contracts and unimplemented satellite methods), plus 669 fallback entries in `src/stub_returns.inc`. See [docs/missing/COVERAGE.md](missing/COVERAGE.md) for exact regenerated per-DLL numbers.
- **Unimplemented platform features:** Windows `SERVICE_AUTO_START` user-service auto-boot on prefix startup (installed services work via `StartService` / MSI `StartServices`, but don't auto-boot across new sessions unless started), kernel-mode `.sys` drivers (cannot run in user space), `amstream`, a WPF recheck (DirectWrite now has `IDWriteTextAnalyzer1/2`; vertical sideways shaping is still missing), Direct2D ink, sprite batches, SVG and image sources (`ID2D1Factory7`/`ID2D1DeviceContext6` themselves are there), 32-bit Vulkan ray-tracing/descriptor-heap struct conversions, and host-frame DWARF unwinding.

---

## Next Priorities

1. **Small Wine-conformance cleanup & full dual-arch refresh:** Re-run the full 878-unit dual-arch Wine conformance suite, and refresh `tests/conformance/expected-{x86_64,i386}.tsv` and `docs/CONFORMANCE.md`.
2. **Real-world game & launcher validation:** Re-verify live titles (THE FINALS, AION 2, BO4, BDO, ARC Raiders, POE2, Steamworks via bundled `lsteamclient`, Chromium/Electron/WebView2 launchers) and fix any newly exposed issues with whole-codebase sibling scans.
3. **Internal test-suite alignment:** Align the remaining 33 pre-Win11-26100 test assertions in `tests/*.c` so `make check` / `make check32` is 100% green against Windows 11 24H2.
4. **Remaining feature gaps:** Optional `SERVICE_AUTO_START` user-service startup on prefix boot, `amstream`, WPF DirectWrite/D2D1 gaps, 32-bit Vulkan RT/descriptor-heap conversions, and upstreaming verified Win11 `10.0.26100` parity fixes to DXVK and VKD3D-Proton.

## Future Strategy — Stateful Behavioral Probing Beyond Single-Call Fuzzing

Single-call error-code fuzzing catches return codes, precedence, and pointer-probe bugs, while real games and launchers often hit stateful, async, callback-timing, and multi-API interaction bugs (e.g. `WinHttpReadData` synchronous inline `READ_COMPLETE` inside `DATA_AVAILABLE` callbacks). Planned next-generation verification tracks:

1. **Burn down Wine's existing 878 stateful conformance units (validated against Win11 `10.0.26100` CI):**
   - Leverage the 220M+ stateful behavioral assertions already in `tests/conformance/wine/` (e.g. `winhttp:notification` `test_recursion` covers inline `WinHttpReadData` recursion directly).
   - Run any disputed unit on the live Windows 11 `10.0.26100` GitHub Actions runner to separate real Titania bugs from outdated Wine-test assumptions.
2. **Differential Stateful Sequence Fuzzing (seed-based API-sequence replay on Win11 vs Titania):**
   - Generate deterministic sequences of 15–50 stateful operations over a live handle/object pool (WinHTTP/WinINet async callbacks + close/cancel; Winsock `ConnectEx`/overlapped/IOCP/shutdown; Files/Pipes/share-modes/`DELETE_ON_CLOSE`/oplocks; User32 window create/focus/parent/modal-menu/hook message sequences; COM STA/MTA re-entrancy & marshaling; DirectShow/MF state transitions).
   - Run the exact same seeded `.exe` on live Win11 `10.0.26100` CI and on Titania, logging `(step, return, GLE, inline-vs-async callback, thread-id, object-state)` after every step, and diff the transcripts.
3. **Callback-Timing & Re-entrancy Contract Probes:**
   - Dedicated Win11 probes recording which thread runs each callback, whether it fires synchronously before the API returns or asynchronously, recursion depth limits, and behavior when the handle/object is closed inside the callback (WinHTTP, WinINet, Winsock APC/IOCP, Threadpool, User32 `SendMessage`/hooks, `ReadDirectoryChangesW`, MediaFoundation async).
4. **Cross-Process & Cross-Bitness (x64 ↔ x86) Differential Probes:**
   - Parent/child probes on Win11 vs Titania exercising handle inheritance, `DuplicateHandle`, named pipes, shared sections, cross-process `HWND` messages, debugger events, and `CreateService`/`StartService` lifecycles.
5. **Differential API-Trace Replay from Real Failing Apps:**
   - Capture the first diverging syscall/Win32 call sequence when a real game or launcher fails, extract a minimal standalone reproducer, and run it on Win11 CI + Titania so every real-world bug becomes a permanent dual-arch regression test.
