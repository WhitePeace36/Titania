# Titania Roadmap to 100% Windows Compliance

This is a living snapshot of Titania's Windows compatibility status (anchored at commit `b27fe5dc`, Windows 11 24H2 identity) and the phased plan to close every remaining conformance, stub, and API-contract gap.

## Verified Current State (`b27fe5dc`)

### OS Identity
- **Windows 11 24H2 (`10.0.26100.3775`)**: upgraded from Windows 10 22H2 (`19045`) in Wave 805 (`14aab0de`) across `src/fingerprint.h`, `KUSER_SHARED_DATA`, `PEB`, `RtlGetVersion`, `GetVersionEx`, Registry (`BuildBranch = ge_release`, `DisplayVersion = 24H2`, `CurrentBuild = 26100`, with automatic migration for existing `19045` prefixes), WMI, `version.dll`, `winbrand.dll` (`Windows 11`), `DxDiag`, and `tests/fingerprint.golden`.
- `CurrentVersion\ProductName` intentionally remains `"Windows 10 Pro"`, matching real Windows 11 24H2.

### Standalone Windows `10.0.26100` Ground-Truth Oracle
- **Suite**: `tests/win_oracle/` (`errcode_oracle.c` + `run_oracle.py`, golden TSVs captured live on Windows Server 2025 / Windows 11 24H2 `10.0.26100` via `.github/workflows/win-probe.yml`).
- **Scope**: **1,909 deterministic dual-arch (x64 & i386) probes** (Passes 1–7, latest CI run `48800095917` / `win-probe-results` `b5c0d670`) covering core OS/NT syscalls and `ntdll` stub prologues (`19/19` match on x64 and i386), `KUSER_SHARED_DATA`/`PEB`/`TEB` ABI, ordinal-only exports, Win32/NT, COM/WinRT, UCRT, UI, Crypto, Networking, Media, WMI, MSI, DirectX (DXVK + VKD3D-Proton), plus **Pass 7's 480 systemic probes** (cross-process `DuplicateHandle`/inheritance matrix, `Nt{Query,Set}Information*` precedence & `*ReturnLength`/`IoStatusBlock`, `GetThreadContext` sentinels & `NtCreateThreadEx(CREATE_SUSPENDED)`, `ProcessInstrumentationCallback` / HWBPs / `PAGE_GUARD` / `TF` single-step, async I/O & APCs, VM/sections & export thunk `MEM_IMAGE`, WMI/Authenticode, NT object namespace, loader/PEB, and pipes/WinSock).
- **Verified scores (Passes 1–6, `1,429` probes)**:
  - **x64 contract**: **1,362 / 1,429 (95.3%)** — Titania **1,321 / 1,376 (96.0%)**, external DXVK/VKD3D-Proton 41 / 53.
  - **x86 contract**: **1,350 / 1,429 (94.5%)** — Titania **1,309 / 1,376 (95.1%)**.
- **Pass 7 baseline (`1,909` probes, pre-Wave 811 burn-down)**:
  - **x64 contract**: **1,689 / 1,909 (88.5%)** | `ret_match` **1,795 / 1,909 (94.0%)**.
  - **x86 contract**: **1,659 / 1,909 (86.9%)** | `ret_match` **1,778 / 1,909 (93.1%)**.

### Wine Conformance Suite (`tests/conformance/`)
- **Full 878-unit x64 rerun (`post797`, strict Windows mode with `todo_wine` off, headless + `--unshare-net`)**:
  - **`ok = 437`**, **`fail = 309`**, **`crash = 17`** (10 Titania-side; 7 headless DXVK/VKD3D-Proton), **`timeout = 11`** (9 Titania-side; 2 headless DXVK), **`noload = 77`** (legacy DirectX SDK & versioned MSVC/ATL redistributables only — **0 missing core OS DLLs**).
  - Total assertions: **221,726,430 passed**, **54,571 failed**.
- **Non-GUI Core 247-unit apples-to-apples vs native Wine 11.23**: Titania **122 / 247 OK** vs Wine 11.23 **100 / 247 OK**.
- **Phase 1 Complete (Waves 807–809, `670c6fac`..`38a59a8e`)**:
  - Eliminated **10 / 10** Titania-side crashes (`kernel32:actctx`, `kernel32:debugger`, `crypt32:chain`, `ole32:moniker`, `oleaut32:typelib`, `urlmon:protocol`, `rpcrt4:server`, `jscript:activex`, `amstream:amstream`, `dmime:dmime` → **0 Titania crashes**).
  - Eliminated **all 3** real Titania timeout/hidden-crash bugs (`ntoskrnl.exe:ntoskrnl` deadlock → 31/31 `<1s`, `uiautomationcore:uiautomation` → 8,177 tests 0 crashes/timeouts, `mf:mf` preroll stall & `mf.c:9535` crash → 25s; 4 units already completed cleanly under `>=75s` and 2 are offline `--unshare-net` Wine test deadlocks).
- **Wave 810 (`b27fe5dc`)**: Fixed real-game Windows-parity bugs (cross-process `TT_OBJ_THREAD` duplication, Early-Bird APC startup delivery, `Nt{Query,Set}Information*` precedence, `GetThreadContext` `ContextFlags` preservation, WMI/services/driver stub parity, and SEH `DF` clearing + `icb` diagnostic).

### Automated Static Guardrails
- `tools/audit_guardrails.py --strict`: **0 new violations** (`9` tracked baseline allowlist items covering verified Windows/Wine `E_INVALIDARG` out-param parity and pure-asm inline helpers).

## Honest Gap Inventory (`b27fe5dc`)

All core Windows OS DLLs exist and load (`0` missing core OS DLLs), but real gaps remain between "loads and runs" and true 100% Windows compliance:

- **Pass 7 Oracle diffs**: ~150 newly surfaced Windows `10.0.26100` diffs across handle inheritance, `TF` single-step, VEH stack backtraces, `LdrRegisterDllNotification` unload callbacks, `Nt*Information*` `*ReturnLength`/`IoStatusBlock`/alignment precedence, `WinVerifyTrust`/`CryptQueryObject`, and async I/O validation (targeted in Wave 811+).
- **Partial behavioral failures**: ~309 Wine conformance units still have non-zero assertion failures (`54,571` failed assertions across 878 units).
- **Stub / `NOTIMPL` surface**: `src/` currently contains **~2,094** `E_NOTIMPL` / `STATUS_NOT_IMPLEMENTED` / `ERROR_CALL_NOT_IMPLEMENTED` occurrences across **167** files — a mix of legitimate Windows `E_NOTIMPL` contracts and genuine unimplemented stubs — plus `src/stub_returns.inc` (~660 fallback return-kind entries for rarely imported satellite exports) and ~20 newer Windows 11 `win32u_ext!NtUser*` / `NtDComposition*` syscalls not yet wired into the syscall table.
- **External Direct3D layers**: a subset of DirectX oracle and headless conformance diffs come from upstream DXVK / VKD3D-Proton rather than Titania itself (upstream PR patch kits are maintained separately and submitted upstream).

## Four-Phase Roadmap

### Phase 1 — Zero Titania-Side Crashes & Timeouts *(DONE — Waves 807–809)*
- All 10 Titania-side Wine conformance crashes eliminated (`0` remaining).
- All 3 real Titania timeout/hidden-crash bugs eliminated (`0` remaining).

### Phase 2 — Oracle Mastery (Pass 7 Burn-Down + Pass 8+ Expansion) & Partial-Failure Burn-Down *(In Progress: Wave 811+)*
- Burn down Pass 7's newly surfaced Windows `10.0.26100` diffs back toward 95–100% contract parity.
- Expand `tests/win_oracle/` with **Pass 8+ Oracle Mastery** probe families to approach ~100% observable Windows `10.0.26100` coverage:
  1. **Automated Full-DLL Surface Sweeper**: every export name, ordinal, and forwarder across core Win11 `26100` DLLs (x64 & x86), all `ntdll`/`win32u` `Nt*`/`Zw*` syscall stubs, all `GetSystemMetrics`/`GetDeviceCaps`/`SystemParametersInfo` indices, `KNOWNFOLDERID`/`CSIDL`, and `KUSER_SHARED_DATA`/`PEB`/`TEB` fields.
  2. **Process, Jobs, Sync, Threadpool & Security/Tokens**: `CreateProcessW` (`PROC_THREAD_ATTRIBUTE_LIST`, quoting, breakaway), Job Object limits & IOCP notifications, `WaitForMultipleObjects(bWaitAll=TRUE)` / `WAIT_ABANDONED`, `MsgWaitForMultipleObjectsEx` wake masks, `SRWLOCK`/`CONDITION_VARIABLE`/`WaitOnAddress`/`NtWaitForKeyedEvent`, full `TP_*` Threadpool lifecycle, and `AccessCheck`/tokens/SDDL/impersonation.
  3. **NTFS / Filesystem & Registry Deep Semantics**: `CreateFileW` share-mode conflict matrix, `FILE_FLAG_DELETE_ON_CLOSE`, `SetFileInformationByHandle`, `LockFileEx` overlapping locks, reparse points/junctions/hard links/ADS, `\\?\` & reserved names, `ReadDirectoryChangesW`, plus `REG_OPTION_VOLATILE`/`REG_LINK`/`KEY_WOW64_*`/`RegNotifyChangeKeyValue`/`REG_MULTI_SZ`.
  4. **Win32 GUI, Message Ordering, Hooks, DPI & GDI/DirectWrite**: `CreateWindowExW`/`DestroyWindow`/`SetWindowPos` message sequences, `PeekMessage` priority order, cross-thread `SendMessage` re-entrancy, `SetWindowsHookEx`, `PER_MONITOR_AWARE_V2` DPI, cursor/capture/clipboard delayed rendering, `CreateDIBSection`/`CombineRgn`/`SaveDC`, and DirectWrite glyph metrics.
  5. **COM Apartments, Marshaling, ActCtx & Dynamic Unwind Tables**: STA vs. MTA (`RPC_E_CHANGED_MODE`), `IGlobalInterfaceTable`/FTM/marshaling, `IStorage`/`IStream`, `CreateActCtxW`, `LOAD_LIBRARY_SEARCH_*`, `LdrLockLoaderLock`, and `RtlAddFunctionTable`/`RtlInstallFunctionTableCallback` + `RtlUnwindEx` + XSAVE/AVX across SEH/`NtContinue` + `STATUS_STACK_OVERFLOW` (`_resetstkoflw`).
  6. **Loopback Networking, Schannel TLS, Crypto & Local HTTP/RPC**: in-process localhost Schannel TLS 1.2/1.3 handshakes & ALPN, `WinHTTP`/`WinINet` redirects/chunked/callbacks/cookies, `WinSock` scatter-gather/`ConnectEx`/`AcceptEx`/`WSAPoll`/`SO_RCVTIMEO`/IPv6, `ncalrpc` local RPC, and `BCrypt`/`NCrypt`/`DPAPI` (`AES-GCM`, `ECDH`/`ECDSA`, `RSA-PSS`).
  7. **NLS/Locale, Clocks & Real WARP D3D11/D3D12 + Media Pipelines**: UTF-8/surrogate/collation edge cases, timezone/QPC/timer resolution, Windows WARP software GPU D3D11/D3D12/DXGI/D2D1/WIC resource/format/shader/codec contracts, and Media Foundation/WASAPI/XAudio2 state transitions.
- Burn down the **309** partial-fail Wine conformance units by DLL/subsystem in combined passes, then re-run the full 878-unit dual-arch suite and refresh `tests/conformance/expected-{x86_64,i386}.tsv` and `docs/CONFORMANCE.md`.

### Phase 3 — Systematic Core-DLL Stub & `Nt*`/`NtUser*` Audit
- Audit `E_NOTIMPL` / `STATUS_NOT_IMPLEMENTED` / `ERROR_CALL_NOT_IMPLEMENTED` sites in core OS DLLs (`ntdll`, `kernelbase`, `kernel32`, `user32`, `gdi32`, `win32u`, `advapi32`, `combase`, `ole32`, `oleaut32`, `rpcrt4`, `ws2_32`, `crypt32`, `shell32`, `shlwapi`) and `src/stub_returns.inc`.
- Use the live Windows `10.0.26100` GitHub Actions oracle (`tests/win_oracle/`) to separate genuine Windows `E_NOTIMPL` contracts from missing implementations, replace real stubs with full Windows-accurate implementations, and continuously expand oracle probe coverage.

### Phase 4 — Satellite Subsystems, Real-World Games & Upstream Contributions
- Complete remaining satellite and legacy COM/WinRT/DirectShow/MSHTML/RichEdit/WMVCore surfaces (`amstream`, WinRT activation classes, DirectWrite text analyzer for WPF, remaining media/shell/crypto edge cases).
- Maintain continuous real-world game, launcher, anti-cheat, and performance verification (`docs/BENCHMARKS.md`, `docs/COMPAT.md`), while upstreaming verified Windows `10.0.26100` parity fixes to DXVK and VKD3D-Proton.
