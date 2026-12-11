# Titania Roadmap to 100% Windows Compliance

This is a living snapshot of Titania's Windows compatibility status (anchored at commit `670c6fac`, Windows 11 24H2 identity) and the phased plan to close every remaining conformance, stub, and API-contract gap.

## Verified Current State (`670c6fac`)

### OS Identity
- **Windows 11 24H2 (`10.0.26100.3775`)**: upgraded from Windows 10 22H2 (`19045`) in Wave 805 (`14aab0de`) across `src/fingerprint.h`, `KUSER_SHARED_DATA`, `PEB`, `RtlGetVersion`, `GetVersionEx`, Registry (`BuildBranch = ge_release`, `DisplayVersion = 24H2`, `CurrentBuild = 26100`, with automatic migration for existing `19045` prefixes), WMI, `version.dll`, `winbrand.dll` (`Windows 11`), `DxDiag`, and `tests/fingerprint.golden`.
- `CurrentVersion\ProductName` intentionally remains `"Windows 10 Pro"`, matching real Windows 11 24H2.

### Standalone Windows `10.0.26100` Ground-Truth Oracle
- **Suite**: `tests/win_oracle/` (`errcode_oracle.c` + `run_oracle.py`, golden TSVs captured live on Windows Server 2025 / Windows 11 24H2 `10.0.26100` via `.github/workflows/win-probe.yml`).
- **Scope**: **1,429 deterministic dual-arch (x64 & i386) probes** covering core OS/NT syscalls and `ntdll` stub prologues (`mov r10, rcx; mov eax, <SSN>` on x64 and WOW64 `mov eax, <SSN>` on i386 — **19/19 match on both architectures**), `KUSER_SHARED_DATA`/`PEB`/`TEB` ABI, ordinal-only exports, Win32/NT, COM/WinRT, UCRT, UI, Crypto, Networking, Media, WMI, MSI, and DirectX (DXVK + VKD3D-Proton).
- **Verified scores (`670c6fac`)**:
  - **x64 contract**: **1,362 / 1,429 (95.3%)** — Titania **1,321 / 1,376 (96.0%)**, external DXVK/VKD3D-Proton 41 / 53.
  - **x86 contract**: **1,350 / 1,429 (94.5%)** — Titania **1,309 / 1,376 (95.1%)**.

### Wine Conformance Suite (`tests/conformance/`)
- **Full 878-unit x64 rerun (`post797`, strict Windows mode with `todo_wine` off, headless + `--unshare-net`)**:
  - **`ok = 437`**, **`fail = 309`**, **`crash = 17`** (10 Titania-side; 7 headless DXVK/VKD3D-Proton), **`timeout = 11`** (9 Titania-side; 2 headless DXVK), **`noload = 77`** (legacy DirectX SDK & versioned MSVC/ATL redistributables only — **0 missing core OS DLLs**).
  - Total assertions: **221,726,430 passed**, **54,571 failed**.
- **Non-GUI Core 247-unit apples-to-apples vs native Wine 11.23**: Titania **122 / 247 OK** vs Wine 11.23 **100 / 247 OK**.
- **Post-`post797` Wave 807 (`670c6fac`)**: eliminated **5 of the 10** Titania-side crashes (`kernel32:actctx`, `kernel32:debugger`, `crypt32:chain`, `ole32:moniker`, `oleaut32:typelib` → `0` crashes).

### Automated Static Guardrails
- `tools/audit_guardrails.py --strict`: **0 new violations** (`9` tracked baseline allowlist items covering verified Windows/Wine `E_INVALIDARG` out-param parity and pure-asm inline helpers).

## Honest Gap Inventory (`670c6fac`)

All core Windows OS DLLs exist and load (`0` missing core OS DLLs), but real gaps remain between "loads and runs" and true 100% Windows compliance:

- **Residual crashes & timeouts**: 5 Titania-side Wine conformance crashes and 9 Titania-side timeouts remain from `post797` (actively targeted in Phase 1).
- **Partial behavioral failures**: 309 Wine conformance units still have non-zero assertion failures (`54,571` failed assertions across 878 units).
- **Stub / `NOTIMPL` surface**: `src/` currently contains **2,094** `E_NOTIMPL` / `STATUS_NOT_IMPLEMENTED` / `ERROR_CALL_NOT_IMPLEMENTED` occurrences across **167** files — a mix of legitimate Windows `E_NOTIMPL` contracts and genuine unimplemented stubs — plus `src/stub_returns.inc` (~660 fallback return-kind entries for rarely imported satellite exports) and ~20 newer Windows 11 `win32u_ext!NtUser*` / `NtDComposition*` syscalls not yet wired into the syscall table.
- **External Direct3D layers**: a subset of DirectX oracle and headless conformance diffs come from upstream DXVK / VKD3D-Proton rather than Titania itself (upstream PR patch kits are maintained separately and submitted upstream).

## Four-Phase Roadmap

### Phase 1 — Zero Titania-Side Crashes & Timeouts *(In Progress: Waves 807–809)*
Eliminate every remaining Titania-side crash and hang in the 878-unit Wine conformance suite:
- **Remaining 5 Titania-side crashes**: `urlmon:protocol`, `rpcrt4:server`, `jscript:activex`, `amstream:amstream`, `dmime:dmime` *(5 of 10 already killed in Wave 807)*.
- **Remaining 9 Titania-side timeouts**: `winhttp:notification`, `wininet:http`, `mf:mf`, `user32:msg`, `user32:win`, `dplayx:dplayx`, `explorerframe:nstc`, `uiautomationcore:uiautomation`, `ntoskrnl.exe:ntoskrnl`.

### Phase 2 — Partial-Failure Burn-Down & Full Dual-Arch Rerun
- Burn down the **309** partial-fail Wine conformance units by DLL/subsystem in combined passes (fixing behavioral, error-code, and edge-case defects together per subsystem rather than piecemeal).
- Re-run the full 878-unit Wine conformance suite on both **x86_64** and **i386** and refresh `tests/conformance/expected-{x86_64,i386}.tsv` and `docs/CONFORMANCE.md`.

### Phase 3 — Systematic Core-DLL Stub & `Nt*`/`NtUser*` Audit
- Audit `E_NOTIMPL` / `STATUS_NOT_IMPLEMENTED` / `ERROR_CALL_NOT_IMPLEMENTED` sites in core OS DLLs (`ntdll`, `kernelbase`, `kernel32`, `user32`, `gdi32`, `win32u`, `advapi32`, `combase`, `ole32`, `oleaut32`, `rpcrt4`, `ws2_32`, `crypt32`, `shell32`, `shlwapi`) and `src/stub_returns.inc`.
- Use the live Windows `10.0.26100` GitHub Actions oracle (`tests/win_oracle/`) to separate genuine Windows `E_NOTIMPL` contracts from missing implementations, replace real stubs with full Windows-accurate implementations, and continuously expand oracle probe coverage.

### Phase 4 — Satellite Subsystems, Real-World Games & Upstream Contributions
- Complete remaining satellite and legacy COM/WinRT/DirectShow/MSHTML/RichEdit/WMVCore surfaces (`amstream`, WinRT activation classes, DirectWrite text analyzer for WPF, remaining media/shell/crypto edge cases).
- Maintain continuous real-world game, launcher, anti-cheat, and performance verification (`docs/BENCHMARKS.md`, `docs/COMPAT.md`), while upstreaming verified Windows `10.0.26100` parity fixes to DXVK and VKD3D-Proton.
