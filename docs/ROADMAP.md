# Titania Roadmap to 100% Windows Compliance

This is a living snapshot of Titania's Windows compatibility status anchored at **Wave 1293 (`d262220d0`, 2026-12-20, Windows 11 24H2 `10.0.26100.3775` identity)** — **697 commits** past Wave 1000 (`777d477f`, 2026-12-14) — and the remaining work to close every conformance, stub, and real-world compatibility gap.

## Verified Current State (`d262220d0` — Wave 1293)

### OS Identity
- **Windows 11 24H2 (`10.0.26100.3775`)**: consistent across `src/fingerprint.h`, `KUSER_SHARED_DATA`, `PEB`, `RtlGetVersion`, `GetVersionEx`, `ntdll` SSN table (Wave 1280), Registry (`BuildBranch = ge_release`, `DisplayVersion = 24H2`, `CurrentBuild = 26100`, `HKEY_USERS` SID layout + binary `regf` hive codec, `HKEY_PERFORMANCE_DATA`, `SecureBoot`/`DeviceGuard`/`BCD`/`Control\Video`/`PnP Enum`/`Fonts`, automatic migration from legacy `19045` prefixes), WMI, `version.dll`, `winbrand.dll` (`Windows 11`), `DxDiag`, and `tests/fingerprint.golden`.
- `CurrentVersion\ProductName` stays `"Windows 10 Pro"`, matching real Windows 11 24H2.

### Live Windows 11 `10.0.26100` Ground-Truth Oracle & Sweep Packs
- **Foundational 47,602-Probe Baseline (Waves ≤ 1000):** 24 Sweep Packs (`38,735 / 38,873` = **99.64%** x64, `38,682 / 38,862` = **99.54%** x86; 10 packs at 100.00%) + Oracle Passes 1–30 (`8,451 / 8,729` = **96.82%** x64, `8,394 / 8,718` = **96.28%** x86) — **0 Titania `OK->EXC` crashes** on both architectures.
- **Extended Win11 `10.0.26100` Parity Sweeps (Waves 1178–1241, Sweeps 97–110):** Verified dual-arch Win11 26100 parity across newly implemented P2/P3/WinRT/XML/Script/WMI/Media/Audio/Crypto/SetupAPI/CfgMgr32/Shell/Network/UI domains, including `chakra`, `wdscore`, `regapi`, `feclient`, `odbcbcp`, `rasapi32`, `tapi32`, `odbc32`, `mscms`, `bthprops`, `fwpuclnt`, `apphelp`, and the final 10 zero-empty P3 builtin DLLs.

### Milestones Completed Since Wave 1000 (`777d477f` → `d262220d0`, Waves 1001–1293)
- **Zero Empty Builtin DLLs & P3 Stub Burn-Down (Waves 1001–1224):** Burned remaining P3 stubs (`snmp_net_ext`, `rasapi32`, `tapi32`, `odbc32`, `mscms`, `bthprops`) and implemented all remaining no-builtin and empty P3 DLLs (`chakra`, `npptools`, `wdscore`, `regapi`, `feclient`, `drmclien`, `odbcbcp`, and the final 10 empty P3 builtins), raising overall real export coverage from **87.9%** to **94.4%** with **0 empty builtin DLLs**.
- **Core OS, Syscall, Registry & Loader Parity (Waves 1150–1292):** Win11 24H2 `ntdll` SSN table (Wave 1280), `.text` + entry point on stub PEs & `SystemModuleInformationEx` metadata (Wave 1281), `NtQuery*` access/probe precedence & `OBJ_PROTECT_CLOSE` (Wave 1285), `HKEY_USERS` SID layout + binary `regf` hive codec + `KeyFlagsInformation` (Wave 1292), `HKEY_PERFORMANCE_DATA` Counter/Help tables (Wave 1288), Win11 registry seeding (`SecureBoot`/`DeviceGuard`/`Control`/`Video`/`BCD`/`PnP Enum`/`Fonts`, Waves 1278/1282/1286/1289), `PathCch*`/placeholder/`FromApp` parity (Wave 1290), Go 1.27.5 `AF_UNIX`/`AcceptEx`/reparse/Volume GUID (Wave 1150), and anti-debug/handle-refcount/xproc-socket/IOCTL parity (Waves 1272–1284).
- **Wine Conformance Burndown vs Live Win11 26100 (Waves 1206–1293):** Refreshed `expected-x86_64.tsv` against live `windows-26100-x86_64.tsv`, lifting passing units from `437` to **`482 / 878` OK** (`+45` units) with targeted Win11 26100 burndowns across `ntdll`, `kernel32`, `user32`, `gdi32`, `uxtheme`, `comctl32`, `ws2_32` (`ws2_32:afd` 100% OK), `wininet`, `vulkan-1`, `windowscodecs`, `gdiplus`, `dwrite`, `scrrun`, `crypt32`, `d2d1`, `oleaut32`, and `amstream`.
- **Live Game & Anti-Tamper Fixes / Diagnostics (Waves 1190–1277):** Black Ops 4 VMA/mmap hiding & zero-cost `TITANIA_DEBUG>=1` diagnostics (`trace_vp_exec`, sleep chains, VEH/NtContinue, `ThreadNameInformation`), ARC Raiders overlapped-I/O & ICB diagnostics, AION 2 UE5 `msctf` composition services, IMM32 `zwp_text_input_v3` game-window gating, and Steamworks registry/volume IOCTL parity.
- **Earlier Hardening Foundation (Waves 815–1000):** 17 deep concurrency/UAF/OOB/deadlock audits (**184/184 P0/P1** fixed) and Hot-Path Performance Audit #6 (**0 `xmm6..15` spills / 0 `div`** across all 24 hot-path functions).

### Wine Conformance Suite (`tests/conformance/`, classified at `d262220d0`)
- **`expected-x86_64.tsv` status (878 units, strict Windows mode, headless + `--unshare-net`):** **`482` OK** (up from `437` at Wave 1000), **`260` partial fail**, **`13` crash**, **`5` timeout**, **`118` missing/noload** (legacy DX SDK, versioned MSVC/ATL redists, and CLI `.exe` programs).
- **`python3 -I gen/conformance/conformance.py classify x86_64`** (877 units compared against live Win11 26100 `tests/conformance/windows-26100-x86_64.tsv`):
  - **`11` `BUG-P0`** (`d3d9`: 3; `ws2_32`, `crypt32`, `wininet`, `winhttp`, `d3d10core`, `d3d11`, `dxgi`, `vulkan-1`: 1 each).
  - **`11,617` `BUG`** lines across all DLLs (top hotspots: `user32` 1,357, `kernel32` 933, `comctl32` 790, `ntdll` 689, `msi` 623, `urlmon` 544, `ddraw` 481, `msxml3` 412, `vbscript` 349, `mf` 321, `win32u` 305, `amstream` 300, `imm32` 298).
  - **`63` `BAIL`** (early bailouts / missing checks), **`244` `WINEISM`** (Wine-only assumptions failing on real Win11 26100), **`376` `WINDRIFT`** (Win11 26100 behavior drift vs older Wine testbot).
- **i386 baseline:** `tests/conformance/windows-26100-i386.tsv` ground truth is committed; `tests/conformance/expected-i386.tsv` is not yet populated (`0` classified units).

### Export & COM/WinRT Coverage (`docs/missing/COVERAGE.md`, regenerated at `084ee226d`, 2026-12-18)
- **All 500 tracked Windows DLLs (`0` empty builtin DLLs):** **`37,548 / 39,762` (`94.4%` real bodies, `30` stubs, `2,184` missing)** · **`668 / 668` COM/WinRT classes (`100%`)** (up from `87.9%` at Wave 1000).
- **P1 Gaming DLLs (100 DLLs):** **`18,714 / 18,788` (`99.6%` real, `4` stubs)** · **`216 / 216` COM/WinRT classes (`100%`)**.
- **P2 Launchers, Stores, Anti-Cheat, DRM & Installers (108 DLLs):** **`7,130 / 7,148` (`99.7%` real, `16` stubs)** · **`245 / 245` COM/WinRT classes (`100%`)**.
- **P1 + P2 Combined (208 DLLs):** **`25,844 / 25,936` (`99.6%` real)** · **`461 / 461` COM/WinRT classes (`100%`)** (Core OS runtime **100.0%**, OS CRT **100.0%**, Direct3D/OpenGL/Vulkan **99.9%**, Windows/GDI/Controls **99.8%**, Network/Web **99.8%**, Security/Crypto **99.8%**, Audio/Video/2D **100.0%**).
- **P3 Other Programs (292 DLLs):** **`11,704 / 13,826` (`84.7%` real, `10` stubs, `0` empty DLLs)** · **`207 / 207` COM/WinRT classes (`100%`)**.

### Automated Static Guardrails & Native Tests (verified at `d262220d0`)
- **Native test suite:** **914** test programs in `tests/*.c` (**1,022** `run`/`run_serial` checks in `tests/run_tests.sh`, x64 and i386; up from 611 / 837 at Wave 1000).
- **Static guardrails** (`python3 -I tools/audit_guardrails.py --obj build --strict`): **0 new violations** (`10` tracked baseline allowlist items: 7 `com-outparam-stale-on-fail` matching verified Windows/Wine contracts, 3 `inline-asm-call-clobbers` for pure-asm helpers).

---

## Honest Gap Inventory (`d262220d0`)

- **Remaining Wine conformance `BUG-P0` (11 units) & `BUG` hotspots (11,617 lines):** `11` `BUG-P0` units remain (`d3d9` ×3, `ws2_32`, `crypt32`, `wininet`, `winhttp`, `d3d10core`, `d3d11`, `dxgi`, `vulkan-1` — several in external DXVK/VKD3D/headless graphics paths), plus `11,617` classified `BUG` lines led by `user32`, `kernel32`, `comctl32`, `ntdll`, `msi`, `urlmon`, `ddraw`, and `msxml3`. `expected-i386.tsv` also needs a full i386 capture.
- **Stub / `E_NOTIMPL` surface:** `src/` holds **2,395** `E_NOTIMPL` / `STATUS_NOT_IMPLEMENTED` / `ERROR_CALL_NOT_IMPLEMENTED` occurrences across **181** files (a mix of genuine Windows `E_NOTIMPL` contracts and unimplemented satellite methods), plus **575** fallback entries in `src/stub_returns.inc` (down from 669 at Wave 1000). Intentional lightweight stubs are tracked in [docs/KNOWN_STUBS.md](KNOWN_STUBS.md). See [docs/missing/COVERAGE.md](missing/COVERAGE.md) for per-DLL numbers (`084ee226d`).
- **Remaining Win11 oracle & sweep diffs:** Across the 47,602 foundational probes and extended sweeps 97–110, remaining diffs are primarily intentional NULL-crash safety guards, host/CI environment differences, external DXVK/VKD3D-Proton rows, and 32-bit hosts lacking 32-bit `libvkd3d-utils`.
- **Unimplemented platform features:** kernel-mode `.sys` drivers (cannot run in user space), full WPF verification, hardware `/dev/tpmrm0` TPM 2.0 command transport (intentional lightweight stubs in `MS_PLATFORM_CRYPTO_PROVIDER` and `tbs.dll`), and host-frame DWARF unwinding.

---

## Next Priorities

1. **Close remaining `BUG-P0` conformance units & burn down top `BUG` hotspots:** Drive the 11 `BUG-P0` units (`ws2_32`, `crypt32`, `wininet`, `winhttp`, graphics/headless) to 0 Titania defects, continue combined crash+timeout+behavioral passes across `user32`, `kernel32`, `comctl32`, `ntdll`, `msi`, `urlmon`, `ddraw`, `msxml3`, and capture the full `tests/conformance/expected-i386.tsv` baseline.
2. **Real-world game & launcher validation:** Continue verifying live titles (THE FINALS, AION 2, BO4, BDO, ARC Raiders, POE2, Steamworks via bundled `lsteamclient`, Chromium/Electron/WebView2 launchers) and fix every exposed root cause with whole-codebase sibling scans and dual-arch regression tests.
3. **Refresh `docs/missing/COVERAGE.md` periodically** via `gen/missing/update.sh` as remaining P3 missing exports (2,112) and `stub_returns.inc` entries (575) are burned down.
4. **Upstream & platform gaps:** WPF DirectWrite/D2D1 verification and upstreaming verified Win11 `10.0.26100` parity fixes to DXVK and VKD3D-Proton.

## Future Strategy — Stateful Behavioral Probing Beyond Single-Call Fuzzing

Single-call error-code fuzzing catches return codes, precedence, and pointer-probe bugs, while real games and launchers often hit stateful, async, callback-timing, and multi-API interaction bugs (e.g. `WinHttpReadData` synchronous inline `READ_COMPLETE` inside `DATA_AVAILABLE` callbacks). Planned next-generation verification tracks:

1. **Burn down Wine's existing 878 stateful conformance units (validated against Win11 `10.0.26100` CI):**
   - Leverage the 220M+ stateful behavioral assertions already in `tests/conformance/wine/` (classified against `windows-26100-{x86_64,i386}.tsv` via `gen/conformance/conformance.py classify`).
   - Run any disputed unit on the live Windows 11 `10.0.26100` GitHub Actions runner to separate real Titania bugs from `WINEISM` / `WINDRIFT`.
2. **Differential Stateful Sequence Fuzzing (seed-based API-sequence replay on Win11 vs Titania):**
   - Generate deterministic sequences of 15–50 stateful operations over a live handle/object pool (WinHTTP/WinINet async callbacks + close/cancel; Winsock `ConnectEx`/overlapped/IOCP/shutdown; Files/Pipes/share-modes/`DELETE_ON_CLOSE`/oplocks; User32 window create/focus/parent/modal-menu/hook message sequences; COM STA/MTA re-entrancy & marshaling; DirectShow/MF state transitions).
   - Run the exact same seeded `.exe` on live Win11 `10.0.26100` CI and on Titania, logging `(step, return, GLE, inline-vs-async callback, thread-id, object-state)` after every step, and diff the transcripts.
3. **Callback-Timing & Re-entrancy Contract Probes:**
   - Dedicated Win11 probes recording which thread runs each callback, whether it fires synchronously before the API returns or asynchronously, recursion depth limits, and behavior when the handle/object is closed inside the callback (WinHTTP, WinINet, Winsock APC/IOCP, Threadpool, User32 `SendMessage`/hooks, `ReadDirectoryChangesW`, MediaFoundation async).
4. **Cross-Process & Cross-Bitness (x64 ↔ x86) Differential Probes:**
   - Parent/child probes on Win11 vs Titania exercising handle inheritance, `DuplicateHandle`, named pipes, shared sections, cross-process `HWND` messages, debugger events, and `CreateService`/`StartService` lifecycles.
5. **Differential API-Trace Replay from Real Failing Apps:**
   - Capture the first diverging syscall/Win32 call sequence when a real game or launcher fails, extract a minimal standalone reproducer, and run it on Win11 CI + Titania so every real-world bug becomes a permanent dual-arch regression test.
