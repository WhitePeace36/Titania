# Titania Roadmap to 100% Windows Compliance

This is a living snapshot of Titania's Windows compatibility status (anchored at commit `1b41eb61` + Wave 822, Windows 11 24H2 identity) and the phased plan to close every remaining conformance, stub, and API-contract gap.

## Verified Current State (`1b41eb61` + Wave 822)

### OS Identity
- **Windows 11 24H2 (`10.0.26100.3775`)**: upgraded from Windows 10 22H2 (`19045`) in Wave 805 (`14aab0de`) across `src/fingerprint.h`, `KUSER_SHARED_DATA`, `PEB`, `RtlGetVersion`, `GetVersionEx`, Registry (`BuildBranch = ge_release`, `DisplayVersion = 24H2`, `CurrentBuild = 26100`, with automatic migration for existing `19045` prefixes), WMI, `version.dll`, `winbrand.dll` (`Windows 11`), `DxDiag`, and `tests/fingerprint.golden`.
- `CurrentVersion\ProductName` intentionally remains `"Windows 10 Pro"`, matching real Windows 11 24H2.

### Standalone Windows `10.0.26100` Ground-Truth Oracle
- **Suite**: `tests/win_oracle/` (`errcode_oracle.c` + `run_oracle.py`, golden TSVs captured live on Windows Server 2025 / Windows 11 24H2 `10.0.26100` via `.github/workflows/win-probe.yml`).
- **Scope**: **5,837 x64 / 5,826 x86 deterministic probes** (Passes 1–14) covering core OS/NT syscalls and `ntdll` stub prologues, `KUSER_SHARED_DATA`/`PEB`/`TEB` ABI, ordinal-only exports, Win32/NT, COM/WinRT, UCRT, UI, Crypto, Networking, Media, WMI, MSI, DirectX (DXVK + VKD3D-Proton), Pass 7's 480 systemic probes, and the Pass 8–14 Oracle Mastery families (loader, heap/VM placeholders, console, topology, WOW64, ETW, power, user32/GDI, COM, sockets, NTLM, CNG, IDN, compression).
- **Verified scores (measured at `1b41eb61`)**:
  - **x64**: exact **5,593 / 5,837 (95.8%)**, `ret_match` **5,739 / 5,837 (98.3%)**, **contract 5,733 / 5,837 (98.2%)** — Titania-side **5,692 / 5,784 (98.4%)**, only `5` contract `gle_diff` left; the remaining `ret_diff` are intentional NULL-crash safety guards, DXVK/VKD3D-Proton (`ext_dx`), host/CI-specific probes, and documented architectural items.
  - **x86**: exact **5,513 / 5,826 (94.6%)**, `ret_match` **5,698 / 5,826 (97.8%)**, **contract 5,649 / 5,826 (97.0%)** — Titania-side **5,608 / 5,773 (97.1%)**.

### Compression (`cabinet.dll` / `RtlDecompressBuffer`)
- Real `[MS-XCA]` **LZMS** codec (`src/lzms.cpp`, raw and buffer mode, interop-verified against `wimlib`), plus `XPRESS` / `XPRESS_HUFF` decoding across 64 KiB block boundaries.

### Whole-Codebase Hardening Blitz *(Waves 815, 818, 819, 821, 822)*
- **15 independent XHigh audits in 3 rounds**, every finding fixed with sibling scans and regression tests: networking concurrency (Winsock freezes/stalls, DNS TTL cache, accept-loop `EMFILE` backoff), Vulkan live-swapchain teardown, lock-free `vm_seq` seqlock, `0` i386 TEXTRELs + `DT_RELR`, sorted binary-search module unwind table, LFH `MADV_FREE` slab pool, SRWLOCK/APC/named-object hardening, GDI/DrawText/DirectWrite perf and leak fixes, D3D10 zero-syscall probes, HID/XUSB cancel and thread-exit fixes, WebServices/LDAP/HTTP/RPC/portal hang fixes, and (Wave 822) GDI+ region-data underflow, DirectShow AudioRecord `Pause` deadlock, RPC `/Os` reply leak and non-blocking portal file dialogs.

### Wine Conformance Suite (`tests/conformance/`)
- **Full 878-unit x64 rerun (`post797`, strict Windows mode with `todo_wine` off, headless + `--unshare-net`)**:
  - **`ok = 437`**, **`fail = 309`**, **`crash = 17`** (10 Titania-side; 7 headless DXVK/VKD3D-Proton), **`timeout = 11`** (9 Titania-side; 2 headless DXVK), **`noload = 77`** (legacy DirectX SDK & versioned MSVC/ATL redistributables only — **0 missing core OS DLLs**).
  - Total assertions: **221,726,430 passed**, **54,571 failed**.
- **Non-GUI Core 247-unit apples-to-apples vs native Wine 11.23**: Titania **122 / 247 OK** vs Wine 11.23 **100 / 247 OK**.
- **Phase 1 Complete (Waves 807–809, `670c6fac`..`38a59a8e`)**:
  - Eliminated **10 / 10** Titania-side crashes (`kernel32:actctx`, `kernel32:debugger`, `crypt32:chain`, `ole32:moniker`, `oleaut32:typelib`, `urlmon:protocol`, `rpcrt4:server`, `jscript:activex`, `amstream:amstream`, `dmime:dmime` → **0 Titania crashes**).
  - Eliminated **all 3** real Titania timeout/hidden-crash bugs (`ntoskrnl.exe:ntoskrnl` deadlock → 31/31 `<1s`, `uiautomationcore:uiautomation` → 8,177 tests 0 crashes/timeouts, `mf:mf` preroll stall & `mf.c:9535` crash → 25s; 4 units already completed cleanly under `>=75s` and 2 are offline `--unshare-net` Wine test deadlocks).
- **Waves 810–811 (`b27fe5dc`..`0d6f1880`)**: Fixed real-game parity bugs (cross-process `TT_OBJ_THREAD` duplication, Early-Bird APC startup delivery, `Nt{Query,Set}Information*` precedence, `GetThreadContext` `ContextFlags` preservation, WMI/services/driver stub parity, SEH `DF` clearing + `icb` diagnostic) and burned down Pass 7's newly surfaced diffs (handle-inheritance slot leak, `TF` single-step on resume, VEH stack-backtrace bridging, `LdrRegisterDllNotification` unload callbacks, `*ReturnLength`/`IoStatusBlock`/alignment precedence, `SetFileCompletionNotificationModes`, `WaitFor*Ex` `STATUS_ALERTED` retry).

### Automated Static Guardrails
- `tools/audit_guardrails.py --strict`: **0 new violations** (`9` tracked baseline allowlist items covering verified Windows/Wine `E_INVALIDARG` out-param parity and pure-asm inline helpers).

## Honest Gap Inventory (`1b41eb61` + Wave 822)

All core Windows OS DLLs exist and load (`0` missing core OS DLLs), but real gaps remain between "loads and runs" and true 100% Windows compliance:

- **Remaining oracle diffs**: x64 has `92` Titania-side contract misses (`5` `gle_diff`; the rest `ret_diff` from intentional NULL-crash safety guards, host/CI-specific probes and documented architectural items); x86 has `165`, the extra ones WOW64-specific thunking nuances. The remaining Pass 8+ families below are next.
- **Partial behavioral failures**: ~309 Wine conformance units still have non-zero assertion failures (`54,571` failed assertions across 878 units).
- **Stub / `NOTIMPL` surface**: `src/` currently contains **~2,094** `E_NOTIMPL` / `STATUS_NOT_IMPLEMENTED` / `ERROR_CALL_NOT_IMPLEMENTED` occurrences across **167** files — a mix of legitimate Windows `E_NOTIMPL` contracts and genuine unimplemented stubs — plus `src/stub_returns.inc` (~660 fallback return-kind entries for rarely imported satellite exports) and ~20 newer Windows 11 `win32u_ext!NtUser*` / `NtDComposition*` syscalls not yet wired into the syscall table.
- **External Direct3D layers**: a subset of DirectX oracle and headless conformance diffs come from upstream DXVK / VKD3D-Proton rather than Titania itself (upstream PR patch kits are maintained separately and submitted upstream).

## Four-Phase Roadmap

### Phase 1 — Zero Titania-Side Crashes & Timeouts *(DONE — Waves 807–809)*
- All 10 Titania-side Wine conformance crashes eliminated (`0` remaining).
- All 3 real Titania timeout/hidden-crash bugs eliminated (`0` remaining).

### Phase 2 — Oracle Mastery (Pass 8+ Expansion, 32 Families) & Partial-Failure Burn-Down *(In Progress: Passes 8–14 landed, Waves 812–820, 5,837 probes)*
- Expand `tests/win_oracle/` with **Pass 8+ Oracle Mastery** (all **32** remaining observable user-mode Windows `10.0.26100` probe families, pushing toward ~5,000+ dual-arch probes):
  1. **Automated Full-DLL Surface Sweeper**: every export name, ordinal, and forwarder across core Win11 `26100` DLLs (x64 & x86), all `ntdll`/`win32u` `Nt*`/`Zw*` syscall stubs, all `GetSystemMetrics`/`GetDeviceCaps`/`SystemParametersInfo` indices, `KNOWNFOLDERID`/`CSIDL`, and `KUSER_SHARED_DATA`/`PEB`/`TEB` fields.
  2. **Process, Jobs, Sync, Threadpool & Security/Tokens**: `CreateProcessW` (`PROC_THREAD_ATTRIBUTE_LIST`, quoting, breakaway), Job Object limits & IOCP notifications, `WaitForMultipleObjects(bWaitAll=TRUE)` / `WAIT_ABANDONED`, `MsgWaitForMultipleObjectsEx` wake masks, `SRWLOCK`/`CONDITION_VARIABLE`/`WaitOnAddress`/`NtWaitForKeyedEvent`, full `TP_*` Threadpool lifecycle, and `AccessCheck`/tokens/SDDL/impersonation.
  3. **NTFS / Filesystem & Registry Deep Semantics**: `CreateFileW` share-mode conflict matrix, `FILE_FLAG_DELETE_ON_CLOSE`, `SetFileInformationByHandle`, `LockFileEx` overlapping locks, reparse points/junctions/hard links/ADS, `\\?\` & reserved names, `ReadDirectoryChangesW`, plus `REG_OPTION_VOLATILE`/`REG_LINK`/`KEY_WOW64_*`/`RegNotifyChangeKeyValue`/`REG_MULTI_SZ`.
  4. **Win32 GUI, Message Ordering, Hooks, DPI & GDI/DirectWrite**: `CreateWindowExW`/`DestroyWindow`/`SetWindowPos` message sequences, `PeekMessage` priority order, cross-thread `SendMessage` re-entrancy, `SetWindowsHookEx`, `PER_MONITOR_AWARE_V2` DPI, cursor/capture/clipboard delayed rendering, `CreateDIBSection`/`CombineRgn`/`SaveDC`, and DirectWrite glyph metrics.
  5. **COM Apartments, Marshaling, ActCtx & Dynamic Unwind Tables**: STA vs. MTA (`RPC_E_CHANGED_MODE`), `IGlobalInterfaceTable`/FTM/marshaling, `IStorage`/`IStream`, `CreateActCtxW`, `LOAD_LIBRARY_SEARCH_*`, `LdrLockLoaderLock`, and `RtlAddFunctionTable`/`RtlInstallFunctionTableCallback` + `RtlUnwindEx` + XSAVE/AVX across SEH/`NtContinue` + `STATUS_STACK_OVERFLOW` (`_resetstkoflw`).
  6. **Loopback Networking, Schannel TLS, Crypto & Local HTTP/RPC**: in-process localhost Schannel TLS 1.2/1.3 handshakes & ALPN, `WinHTTP`/`WinINet` redirects/chunked/callbacks/cookies, `WinSock` scatter-gather/`ConnectEx`/`AcceptEx`/`WSAPoll`/`SO_RCVTIMEO`/IPv6, `ncalrpc` local RPC, and `BCrypt`/`NCrypt`/`DPAPI` (`AES-GCM`, `ECDH`/`ECDSA`, `RSA-PSS`).
  7. **NLS/Locale, Clocks & Real WARP D3D11/D3D12 + Media Pipelines**: UTF-8/surrogate/collation edge cases, timezone/QPC/timer resolution, Windows WARP software GPU D3D11/D3D12/DXGI/D2D1/WIC resource/format/shader/codec contracts, and Media Foundation/WASAPI/XAudio2 state transitions.
  8. **Dynamic PE Loader Behavior (real temp DLLs)**: `DllMain` returning `FALSE`, `DisableThreadLibraryCalls`, `DLL_PROCESS_DETACH` (`FreeLibrary` vs. `ExitProcess`), static `.tls` callbacks on `LoadLibrary`, circular deps, forwarded exports, ordinal-only imports, `SetDllDirectoryW`/`AddDllDirectory`, and `GetModuleHandleExW(PIN | UNCHANGED_REFCOUNT)`.
  9. **Heap, LFH & `VirtualAlloc2` Placeholder Memory**: `HeapCreate` (`HEAP_GENERATE_EXCEPTIONS`, `HEAP_CREATE_ENABLE_EXECUTE`), `HeapReAlloc(IN_PLACE_ONLY)`, `HeapWalk`, LFH, `VirtualAlloc2`/`MapViewOfFile3`/`MEM_RESERVE_PLACEHOLDER` split & coalesce, CFG (`SetProcessValidCallTargets`), and `GetProcessMitigationPolicy`.
  10. **Display Topology, CPU Topology, SetupAPI/HID & ETW/PDH**: `QueryDisplayConfig`/`DisplayConfigGetDeviceInfo`, `GetLogicalProcessorInformationEx` (NUMA/cache/SMT/groups), `SetupDiGetClassDevsW`/`CM_Get_Device_ID_ListW`, `PowerRegisterSuspendResumeNotification`, and ETW (`EventRegister`/`EventWrite`) + `PDH`.
  11. **Console, ConPTY & Stdio Inheritance**: `CreatePseudoConsole`/`ResizePseudoConsole`, `AllocConsole`/`AttachConsole`, `GetStdHandle` across console creation flags, `ENABLE_VIRTUAL_TERMINAL_PROCESSING`, and `SetConsoleCtrlHandler`.
  12. **Cross-Bitness WOW64 Interop**: `IsWow64Process2`, nested `Wow64DisableWow64FsRedirection`/`Revert`, `Sysnative`, `Wow64GetThreadContext`/`SetThreadContext`, `PEB32`/`TEB32`, and cross-arch `CreateProcess` + `DuplicateHandle` (x64 ↔ x86).
  13. **Shell, URL/Path Parsing & `.lnk` / Associations**: all standard `SHGetKnownFolderPath` IDs, `IShellItem`/`IShellFolder`, `IShellLinkW` `.lnk` roundtrip, `AssocQueryStringW`, `PathCch*`/`UrlCanonicalizeW`/`UrlCombineW`, and `ShellExecuteExW` errors.
  14. **Credential Manager, ASN.1/PFX & Key Derivation**: `CredWriteW`/`CredReadW`/`CredEnumerateW`/`CredDeleteW`, `CryptStringToBinaryW`, `CryptEncode/DecodeObjectEx`, `PFXImportCertStore`, and `BCryptDeriveKeyPBKDF2`/`HKDF`.
  15. **Legacy & Cross-Process IPC Primitives**: `CreateMailslotW`, `GlobalAddAtomW`/`AddAtomW`, `RegisterWindowMessageW`, cross-process `WM_COPYDATA`, and `CreateFileMappingW` (`SEC_IMAGE`/`SEC_NOCACHE`/section-vs-view protection matrix).
  16. **Fibers & `setjmp`/`longjmp` + SEH Unwind**: `ConvertThreadToFiber`/`CreateFiberEx`/`SwitchToFiber` + `FLS` slot switching, `RtlCaptureContext`/`RtlRestoreContext`, and `_setjmp`/`longjmp` SEH unwind.
  17. **NT Compression & `cabinet.dll`**: `RtlCompressBuffer`/`RtlDecompressBuffer` (`LZNT1`/`XPRESS`/`XPRESS_HUFF`), `CreateCompressor`/`Compress` (MSZIP/XPRESS/LZMS), and `FDI`/`FCI` cabinets.
  18. **`DbgHelp`, Minidumps & PE Helpers**: `MiniDumpWriteDump` stream layout, `StackWalk64`, `SymInitializeW`/`SymFromAddrW`/`UnDecorateSymbolName`, `ImageDirectoryEntryToDataEx`, and `CheckSumMappedFile`.
  19. **WinRT (`HSTRING`), `Ro*` & AppX / Package Identity**: `WindowsCreateString`/`Reference`, `RoInitialize`/`RoGetActivationFactory`, and `GetCurrentPackageFullName` (`APPMODEL_ERROR_NO_PACKAGE = 15700`).
  20. **Volumes, Storage Properties & All `GetFileInformationByHandleEx` Classes**: `FindFirstVolumeW`/`GetVolumePathNamesForVolumeNameW`/`GetDriveTypeW`, `IOCTL_STORAGE_QUERY_PROPERTY`, `FSCTL_QUERY_ALLOCATED_RANGES`, and all 20+ `FILE_INFO_BY_HANDLE_CLASS` values.
  21. **High-Res Timers, Affinity, Thread Naming & Power Throttling**: `CreateWaitableTimerExW(HIGH_RESOLUTION)`, `SetThreadDescription`/`GetThreadDescription`, `SetThreadGroupAffinity`/`SetThreadIdealProcessorEx`, `SetThreadInformation(ThreadPowerThrottling)`, and `AvSetMmThreadCharacteristicsW`.
  22. **Keyboard Layouts, Dead Keys & IME**: `MapVirtualKeyExW`, `ToUnicodeEx` stateful dead-key handling, `GetKeyNameTextW`, `VkKeyScanExW`, `GetAsyncKeyState` latch bits, and `IMM32`.
  23. **PE Resources, `MUI` Language Fallback & Version Info**: `FindResourceExW` language fallback, `LoadStringW(..., cchBufferMax=0)` pointer quirk, `GetFileVersionInfoExW`/`VerQueryValueW`, and `CreateIconFromResourceEx`.
  24. **OLE Automation `VARIANT` Coercion Matrix & `SAFEARRAY`**: `VariantChangeTypeEx` type-to-type matrix, `SafeArrayCreateEx`/`Copy`/`GetVartype`, `VarDateFromStr`, and `DispInvoke`/`LoadTypeLibEx`.
  25. **SCM Queries, Event Log (`WEVTAPI`) & `NetApi32`**: `EnumServicesStatusExW`/`QueryServiceConfig2W`/`QueryServiceStatusEx`, `EvtOpenChannelEnum`/`EvtQuery`, and `NetWkstaGetInfo`/`NetUserGetInfo`.
  26. **UCRT / MSVCRT Runtime Internals**: `setlocale(".UTF8")`, `_invalid_parameter_handler`/`_set_purecall_handler`, Windows `printf`/`snprintf` quirks, `_stat64`, `_open_osfhandle`/`_get_osfhandle`, `_controlfp_s`, and `atexit`/`__dllonexit` unload order.
  27. **Native Win32 Debugger Loop**: `CreateProcessW(DEBUG_ONLY_THIS_PROCESS)` / `DebugActiveProcess`, `WaitForDebugEventEx`/`ContinueDebugEvent`, `ReadProcessMemory`/`WriteProcessMemory`, and `PEB->BeingDebugged`/`NtGlobalFlag`.
  28. **GDI+, OpenGL 1.1, DWM/UxTheme & Printer/Color Queries**: `gdiplus.dll`, `opengl32.dll` generic GL pixel formats/`wgl*`, `DwmGetWindowAttribute` (all enums), `OpenThemeData`/`GetThemeColor`, `winspool.drv`, and `mscms.dll`.
  29. **Common Controls, RichEdit & Accessibility (MSAA / UIA)**: `SysListView32`/`SysTreeView32`/`SysTabControl32`/`ToolbarWindow32`/`TaskDialogIndirect`, `RichEdit` `EM_STREAMIN`/`OUT`, and `AccessibleObjectFromWindow`/`CreateStdAccessibleObject`.
  30. **DNS, WebSockets, Proxy & Network Connectivity (`NLM`)**: `DnsQuery_W`, `WinHttpWebSocketCompleteUpgrade`, `WinHttpGetIEProxyConfigForCurrentUser`, `InternetGetConnectedStateExW`, and `INetworkListManager`.
  31. **MSI, MSXML6, ActiveScript & `.inf` Parsing**: in-memory `MsiOpenDatabaseW` queries, `MSXML6` XPath/XSLT, `IActiveScript` JScript/VBScript eval, and `SetupOpenInfFileW`.
  32. **Processor Features, XState, Firmware Tables & User Environment**: all `IsProcessorFeaturePresent(PF_*)` indices (`0..60`), `GetEnabledXStateFeatures`, `GetSystemFirmwareTable` (`RSMB`/`ACPI`), `CreateEnvironmentBlock`, and `GetNativeSystemInfo` vs. `GetSystemInfo`.
- Burn down the **309** partial-fail Wine conformance units by DLL/subsystem in combined passes, then re-run the full 878-unit dual-arch suite and refresh `tests/conformance/expected-{x86_64,i386}.tsv` and `docs/CONFORMANCE.md`.

### Phase 3 — Systematic Core-DLL Stub & `Nt*`/`NtUser*` Audit
- Audit `E_NOTIMPL` / `STATUS_NOT_IMPLEMENTED` / `ERROR_CALL_NOT_IMPLEMENTED` sites in core OS DLLs (`ntdll`, `kernelbase`, `kernel32`, `user32`, `gdi32`, `win32u`, `advapi32`, `combase`, `ole32`, `oleaut32`, `rpcrt4`, `ws2_32`, `crypt32`, `shell32`, `shlwapi`) and `src/stub_returns.inc`.
- Use the live Windows `10.0.26100` GitHub Actions oracle (`tests/win_oracle/`) to separate genuine Windows `E_NOTIMPL` contracts from missing implementations, replace real stubs with full Windows-accurate implementations, and continuously expand oracle probe coverage.

### Phase 4 — Satellite Subsystems, Real-World Games & Upstream Contributions
- Complete remaining satellite and legacy COM/WinRT/DirectShow/MSHTML/RichEdit/WMVCore surfaces (`amstream`, WinRT activation classes, DirectWrite text analyzer for WPF, remaining media/shell/crypto edge cases).
- Steam games without an installed Proton: Titania ships its own `lsteamclient` (Wave 827, built from a pinned Proton tag by `packaging/deps.sh`; an installed Proton's copy still wins) — live Steamworks runs with it still to verify.
- Maintain continuous real-world game, launcher, anti-cheat, and performance verification (`docs/BENCHMARKS.md`, `docs/COMPAT.md`), while upstreaming verified Windows `10.0.26100` parity fixes to DXVK and VKD3D-Proton.
