# Conformance tests

`tests/conformance/` holds the tests that say what Windows does: Wine's, for every DLL and program it tests
(`wine/`, unchanged), and Titania's own in the same form (`titania/<dll>/<unit>.c`). They are built with mingw, run one
unit at a time in a sandbox (`gen/wtest/run.py`: read-only host, throw-away prefix, no network, private headless
Weston, software Vulkan) and compared with the expected results in `tests/conformance/expected-<arch>.tsv`.

## Run

```sh
make conformance DLL=ntdll                  # build the tests of ntdll (not Titania) and run them; exit 1 when something got worse
make conformance DLL="ntdll user32" ARCH=i386
make conformance DLL=kernel32 UNIT=file     # one unit; its output: build/conformance/run/x86_64/kernel32/file.txt
make conformance DLL=changed                # what the changed source files can affect (before a landing)
make conformance DLL=all                    # everything: an hour per architecture
make conformance DLL=ntdll TITANIA=/path/build/titania    # another Titania than build/titania
make conformance DLL=ntdll REPEAT=4         # run each unit 4 times, put what differs on tests/conformance/flaky.txt
```

A unit got **worse** when its status dropped (ok, failures, crash or time-out), a line fails that did not fail before, or
it made less than half of its checks. It is run a second time before that counts. `missing` (Titania has no such
DLL), `noload` (a DLL the test is linked to is missing) and `deferred` (`tests/conformance/status.txt`) are not failures.

## Record new results

`make conformance-update [DLL=...] [ARCH=i386]` writes the results of the last `make conformance` runs to
`expected-<arch>.tsv`. Do it after a fix, so that the fix cannot be lost again, and commit it with the fix.

## Compare with Windows 11

The `win-conformance` workflow (Actions tab, `.github/workflows/win-conformance.yml`) runs the same units on
Windows 11 `10.0.26100` and writes `conformance/windows-26100-<arch>.tsv` (the columns of `expected-<arch>.tsv`) to the
`win-probe-results` branch. Copy it to `tests/conformance/` after review, then
`python3 -I gen/conformance/conformance.py classify x86_64 [--out-tsv F]` ranks every difference by test:
`BUG-P0` (Titania crashes or times out, Windows does not), `BUG` (a line fails only on Titania), `BAIL` (Titania runs
under half of Windows' checks), `WINEISM` (a line fails only on Windows: Titania matches Wine, not Windows) and
`WINDRIFT` (a line fails on both: the test disagrees with 26100, not Titania's bug).

**Compliance rule:** Always match real Windows 11 (`10.0.26100`) ground truth, never Wine. Fix only genuine `BUG`/`BUG-P0`/`BAIL` differences (and eliminate `WINEISM`s where Titania copies Wine over Win11); never change Titania to satisfy a `WINDRIFT` line where Windows 11 itself fails the Wine test.

## Write a unit

Add `tests/conformance/titania/<dll>/<unit>.c`; nothing else is needed (a new `<dll>` directory is found by itself):

```c
#include <windows.h>
#include "wine/test.h"

START_TEST(unit)      /* the file's name without .c */
{
    ok( GetTickCount() != 0, "no ticks\n" );
}
```

- The expected behaviour is Windows 10/11's. `ok`, `skip`, `trace`, `winetest_push_context` as in Wine;
  `todo_wine` and `broken()` do nothing. Failing checks stay failing (the expected results hold them).
- Headers are Wine's (`wine/include`), the imports of the common DLLs and of `<dll>` itself are linked. Anything else:
  a `Makefile.in` next to the unit with Wine's variables (`IMPORTS = d3d11 dxgi`, `EXTRADEFS`).
- Then `make conformance DLL=<dll> UNIT=<unit>` for both architectures and `make conformance-update`.

## Coverage

`make conformance-coverage [DLL=ntdll]` runs the units with a call counter (`TITANIA_RELAY=count`) and lists the exports no
test checks in `docs/conformance/<dll>.txt`: `untested`, `called` (something called it on the way, no test names it: it
proves little), `not reached` (a unit names it, the call was not seen). A third column, written by hand, says
why one cannot be tested. The table (core and network DLLs):

<!-- coverage: make conformance-coverage -->
| DLL | exports | checked | own test | called | not reached | untested |
|---|---|---|---|---|---|---|
| ws2_32 | 137 | 71 | 46 | 0 | 2 | 18 |
| mswsock | 32 | 0 | 30 | 0 | 0 | 2 |
| wsock32 | 74 | 31 | 41 | 0 | 0 | 2 |
| iphlpapi | 298 | 1 | 170 | 0 | 7 | 120 |
| dnsapi | 141 | 0 | 113 | 0 | 0 | 28 |
| winhttp | 49 | 0 | 40 | 0 | 3 | 6 |
| wininet | 227 | 0 | 162 | 0 | 21 | 44 |
| urlmon | 90 | 0 | 83 | 0 | 1 | 6 |
| httpapi | 37 | 0 | 37 | 0 | 0 | 0 |
| secur32 | 82 | 0 | 73 | 0 | 3 | 6 |
| schannel | 37 | 0 | 31 | 0 | 3 | 3 |
| netapi32 | 309 | 0 | 188 | 0 | 1 | 120 |
| wlanapi | 48 | 0 | 35 | 0 | 0 | 13 |
| websocket | 13 | 0 | 13 | 0 | 0 | 0 |
| dhcpcsvc | 47 | 0 | 45 | 0 | 0 | 2 |
| rasapi32 | 202 | 0 | 91 | 0 | 0 | 111 |
| fwpuclnt | 146 | 0 | 132 | 0 | 0 | 14 |
| webservices | 193 | 0 | 193 | 0 | 0 | 0 |
| winnsi | 0 | 0 | 0 | 0 | 0 | 0 |
| netprofm | 4 | 0 | 0 | 0 | 0 | 4 |
| ntdll | 1696 | 549 | 813 | 1 | 17 | 316 |
| kernel32 | 1786 | 696 | 833 | 2 | 35 | 220 |
| kernelbase | 1771 | 529 | 1121 | 0 | 41 | 80 |
| advapi32 | 807 | 34 | 676 | 0 | 30 | 67 |
| sechost | 212 | 1 | 199 | 0 | 4 | 8 |
| user32 | 1081 | 8 | 932 | 0 | 55 | 86 |
| gdi32 | 647 | 0 | 507 | 0 | 102 | 38 |
| combase | 393 | 40 | 223 | 0 | 20 | 110 |
| ole32 | 340 | 15 | 228 | 0 | 34 | 63 |
| oleaut32 | 411 | 0 | 202 | 0 | 180 | 29 |
| rpcrt4 | 532 | 0 | 143 | 0 | 57 | 332 |
| shell32 | 296 | 1 | 280 | 0 | 5 | 10 |
| shlwapi | 708 | 0 | 356 | 0 | 41 | 311 |
| shcore | 117 | 0 | 94 | 0 | 10 | 13 |
| ucrtbase | 2303 | 89 | 648 | 1 | 123 | 1442 |
| msvcrt | 1842 | 96 | 781 | 5 | 138 | 822 |
| bcrypt | 62 | 0 | 61 | 0 | 1 | 0 |
| crypt32 | 257 | 0 | 214 | 0 | 18 | 25 |
| version | 17 | 8 | 5 | 0 | 2 | 2 |
| psapi | 27 | 0 | 19 | 0 | 8 | 0 |
| all | 17471 | 2169 | 9858 | 9 | 962 | 4473 |

*(partial: 339 tests had no relay log yet; run `make conformance-coverage DLL=all` for full counts)*
<!-- end of coverage -->

## Import a newer Wine

`gen/conformance/import.py <wine checkout>` replaces `tests/conformance/wine/`: the tests and what building them needs (the
headers and IDL files they include, the C parts of the libraries they link, the `.spec` files of the DLLs). The
files are never edited; `gen/conformance/mk.py` makes the build rules from Wine's `Makefile.in` files, and
`tests/conformance/include/wine/test.h` is Titania's version of Wine's test header (port its changes by hand).
Then `make conformance DLL=all` for both architectures and `make conformance-update`.

## Latest Standing (Wave 1000 / `777d477f`, 2026-12-14) & Windows `10.0.26100` Oracle

The table below is generated by `make conformance-doc` from `tests/conformance/expected-x86_64.tsv`. Summary of the latest verified runs (strict Windows mode with `todo_wine` disabled, headless + `--unshare-net`):

- **Full 878-unit x64 baseline (`post797`) + Phase 1 crash/timeout closure (Waves 807–809):**
  - `post797` full rerun: **`ok = 437`**, `fail = 309`, `crash = 17` (10 Titania-side; 7 headless DXVK/VKD3D-Proton), `timeout = 11` (9 Titania-side; 2 headless DXVK), `noload = 77` (legacy DX SDK & versioned MSVC/ATL redists only — `0` missing core OS DLLs) | **221,726,430 passed**, **54,571 failed**.
  - Non-GUI Core 247-unit apples-to-apples vs native Wine 11.23: Titania **122/247 OK** vs Wine 11.23 **100/247 OK**.
  - Waves 807–809 eliminated all **10/10** Titania-side crashes and all **3/3** Titania-side timeout/deadlock bugs (`0` remaining).
- **Post-Wave-1000 9-core-DLL check (`777d477f`, 2026-12-14, 133 units across `advapi32`, `bcrypt`, `gdi32`, `kernel32`, `ntdll`, `ole32`, `secur32`, `user32`, `ws2_32`):**
  - **`57/133` → `66/133` OK (`+9` net passing units)**: **13 units flipped to 100% PASS** (`kernel32:format_msg`, `kernel32:resource`, `ntdll:error`, `ole32:dragdrop`, `ole32:storage32`, `ole32:usrmarshal`, `secur32:negotiate`, `secur32:ntlm`, `user32:dialog`, `user32:resource`, `user32:static`, `user32:text`, `ws2_32:protocol`) and **48 more units** saw substantial failure reductions.
  - 4 units regressed from `ok`: 3 reflect genuine Win11 `10.0.26100` vs older Wine-test differences (`bcrypt:bcrypt` `BCRYPT_CHAINING_MODE` 32 vs 64 bytes, `advapi32:eventlog` `BackupEventLogA(NULL, NULL)` `ERROR_INVALID_HANDLE`, `kernel32:profile`), and `ntdll:atom` (`RtlQueryAtomInAtomTable` with `Name=NULL, NameLength=NULL`: fixed for integer atoms; the string-atom rows atom.c:437/451 are a Win11 `10.0.26100` difference, where the live oracle sees `STATUS_ACCESS_VIOLATION`).
- **Live Windows 11 `10.0.26100` Ground-Truth Oracle & Sweep Packs 1–24 (`777d477f`, 47,602 dual-arch probes):**
  - **All 24 Sweep Packs (38,873 x64 / 38,862 x86 probes):** **38,735 / 38,873 (99.64%) x64** · **38,682 / 38,862 (99.54%) x86** · **0 Titania `OK->EXC`** (10 packs at literal 100.00%).
  - **Oracle Passes 1–30 (8,729 x64 / 8,718 x86 probes):** **8,451 / 8,729 (96.82%) x64** · **8,394 / 8,718 (96.28%) x86** · **0 Titania `OK->EXC`**.
  - **Combined Grand Total:** **47,186 / 47,602 (99.13%) x64** · **47,076 / 47,580 (98.94%) x86**.

See [ROADMAP.md](ROADMAP.md) for the full per-pack breakdown and remaining priorities.

## Results

`make conformance-doc` remakes this table from the expected results.

<!-- table: make conformance-doc -->
| test | units | x64: ok / failures / crash or time-out / missing | i386 |
|---|---|---|---|
| activeds | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| adsldp | 2 | 2 / 0 / 0 / 0 | 2 / 0 / 0 / 0 |
| advapi32 | 12 | 9 / 3 / 0 / 0 | 9 / 3 / 0 / 0 |
| advpack | 3 | 3 / 0 / 0 / 0 | 3 / 0 / 0 / 0 |
| amstream | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| apphelp | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| atl | 3 | 3 / 0 / 0 / 0 | 3 / 0 / 0 / 0 |
| atl100 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| atl110 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| atl80 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| atlthunk | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| avifil32 | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| bcp47langs | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| bcrypt | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| bluetoothapis | 4 | 3 / 1 / 0 / 0 | 3 / 1 / 0 / 0 |
| browseui | 2 | 2 / 0 / 0 / 0 | 2 / 0 / 0 / 0 |
| cabinet | 2 | 2 / 0 / 0 / 0 | 2 / 0 / 0 / 0 |
| capabilityaccessmanagerclient | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| cfgmgr32 | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| cmd | 3 | 2 / 1 / 0 / 0 | 2 / 1 / 0 / 0 |
| combase | 2 | 1 / 1 / 0 / 0 | 1 / 1 / 0 / 0 |
| comcat | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| comctl32 | 29 | 26 / 3 / 0 / 0 | 26 / 3 / 0 / 0 |
| comdlg32 | 5 | 5 / 0 / 0 / 0 | 5 / 0 / 0 / 0 |
| compstui | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| comsvcs | 2 | 2 / 0 / 0 / 0 | 2 / 0 / 0 / 0 |
| concrt140 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| conhost | 1 | 0 / 0 / 1 / 0 | 0 / 0 / 1 / 0 |
| coremessaging | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| credui | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| crypt32 | 15 | 12 / 2 / 1 / 0 | 12 / 2 / 1 / 0 |
| cryptext | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| cryptnet | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| cryptowinrt | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| cryptui | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| cryptxml | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| d2d1 | 1 | 1 / 0 / 0 / 0 | 0 / 0 / 1 / 0 |
| d3d10 | 3 | 3 / 0 / 0 / 0 | 3 / 0 / 0 / 0 |
| d3d10_1 | 2 | 1 / 1 / 0 / 0 | 1 / 1 / 0 / 0 |
| d3d10core | 1 | 0 / 0 / 1 / 0 | 0 / 0 / 1 / 0 |
| d3d11 | 1 | 0 / 0 / 1 / 0 | 0 / 0 / 1 / 0 |
| d3d12 | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| d3d8 | 3 | 1 / 0 / 2 / 0 | 1 / 0 / 2 / 0 |
| d3d9 | 4 | 1 / 1 / 2 / 0 | 1 / 1 / 2 / 0 |
| d3dcompiler_42 | 5 | 0 / 0 / 0 / 5 | 0 / 0 / 0 / 5 |
| d3dcompiler_43 | 5 | 0 / 0 / 0 / 5 | 0 / 0 / 0 / 5 |
| d3dcompiler_46 | 5 | 5 / 0 / 0 / 0 | 5 / 0 / 0 / 0 |
| d3dcompiler_47 | 5 | 5 / 0 / 0 / 0 | 5 / 0 / 0 / 0 |
| d3drm | 2 | 1 / 1 / 0 / 0 | 1 / 1 / 0 / 0 |
| d3dx10_33 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| d3dx10_34 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| d3dx10_35 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| d3dx10_36 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| d3dx10_37 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| d3dx10_38 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| d3dx10_39 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| d3dx10_40 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| d3dx10_41 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| d3dx10_42 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| d3dx10_43 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| d3dx11_42 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| d3dx11_43 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| d3dx9_35 | 11 | 0 / 0 / 0 / 11 | 0 / 0 / 0 / 11 |
| d3dx9_36 | 11 | 0 / 0 / 0 / 11 | 0 / 0 / 0 / 11 |
| d3dx9_42 | 11 | 0 / 0 / 0 / 11 | 0 / 0 / 0 / 11 |
| d3dx9_43 | 11 | 0 / 0 / 0 / 11 | 0 / 0 / 0 / 11 |
| d3dxof | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| dataexchange | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| dbgeng | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| dbghelp | 3 | 2 / 1 / 0 / 0 | 1 / 2 / 0 / 0 |
| ddraw | 9 | 5 / 4 / 0 / 0 | 5 / 4 / 0 / 0 |
| ddrawex | 2 | 2 / 0 / 0 / 0 | 2 / 0 / 0 / 0 |
| devenum | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| dhcpcsvc | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| dinput | 6 | 1 / 5 / 0 / 0 | 5 / 1 / 0 / 0 |
| directmanipulation | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| dispex | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| dmband | 1 | 0 / 0 / 0 / 1 | 1 / 0 / 0 / 0 |
| dmcompos | 1 | 0 / 0 / 0 / 1 | 1 / 0 / 0 / 0 |
| dmime | 1 | 0 / 0 / 0 / 1 | 0 / 1 / 0 / 0 |
| dmloader | 1 | 1 / 0 / 0 / 0 | 0 / 1 / 0 / 0 |
| dmscript | 1 | 0 / 0 / 0 / 1 | 1 / 0 / 0 / 0 |
| dmstyle | 1 | 0 / 0 / 0 / 1 | 1 / 0 / 0 / 0 |
| dmsynth | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| dmusic | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| dnsapi | 5 | 4 / 1 / 0 / 0 | 4 / 1 / 0 / 0 |
| dplayx | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| dpnet | 4 | 2 / 2 / 0 / 0 | 2 / 2 / 0 / 0 |
| dpvoice | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| dsdmo | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| dsound | 7 | 7 / 0 / 0 / 0 | 7 / 0 / 0 / 0 |
| dssenh | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| dswave | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| dwmapi | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| dwrite | 3 | 2 / 1 / 0 / 0 | 1 / 2 / 0 / 0 |
| dxcore | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| dxdiagn | 2 | 2 / 0 / 0 / 0 | 2 / 0 / 0 / 0 |
| dxgi | 1 | 0 / 0 / 1 / 0 | 0 / 0 / 1 / 0 |
| dxva2 | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| evr | 1 | 0 / 0 / 1 / 0 | 0 / 0 / 1 / 0 |
| explorer | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| explorerframe | 2 | 1 / 1 / 0 / 0 | 1 / 1 / 0 / 0 |
| faultrep | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| fc | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| find | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| findstr | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| fsutil | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| fusion | 4 | 4 / 0 / 0 / 0 | 4 / 0 / 0 / 0 |
| gameux | 2 | 2 / 0 / 0 / 0 | 2 / 0 / 0 / 0 |
| gdi32 | 14 | 10 / 4 / 0 / 0 | 7 / 6 / 1 / 0 |
| gdiplus | 12 | 11 / 1 / 0 / 0 | 11 / 1 / 0 / 0 |
| geolocation | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| glu32 | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| graphicscapture | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| hid | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| hlink | 2 | 2 / 0 / 0 / 0 | 2 / 0 / 0 / 0 |
| hnetcfg | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| httpapi | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| hvsimanagementapi | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| iccvid | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| icmui | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| icu | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| ieframe | 3 | deferred | |
| iertutil | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| imagehlp | 2 | 2 / 0 / 0 / 0 | 2 / 0 / 0 / 0 |
| imm32 | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| inetcomm | 2 | 2 / 0 / 0 / 0 | 2 / 0 / 0 / 0 |
| inetmib1 | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| infosoft | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| iphlpapi | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| ir50_32 | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| itss | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| iyuv_32 | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| jscript | 4 | 2 / 2 / 0 / 0 | 2 / 2 / 0 / 0 |
| jsproxy | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| kernel32 | 33 | 23 / 10 / 0 / 0 | 20 / 13 / 0 / 0 |
| kernelbase | 6 | 6 / 0 / 0 / 0 | 5 / 1 / 0 / 0 |
| localspl | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| localui | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| lz32 | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| mapi32 | 3 | 3 / 0 / 0 / 0 | 3 / 0 / 0 / 0 |
| mf | 3 | 1 / 1 / 1 / 0 | 1 / 1 / 1 / 0 |
| mfmediaengine | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| mfplat | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| mfplay | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| mfreadwrite | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| mfsrcsnk | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| mlang | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| mmcndmgr | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| mmdevapi | 6 | 6 / 0 / 0 / 0 | 6 / 0 / 0 / 0 |
| mp3dmod | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| mpr | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| msacm32 | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| msado15 | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| msasn1 | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| mscms | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| mscoree | 4 | 4 / 0 / 0 / 0 | 4 / 0 / 0 / 0 |
| msctf | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| msdasql | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| msdmo | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| msftedit | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| mshtml | 10 | deferred | |
| msi | 11 | 11 / 0 / 0 / 0 | 10 / 1 / 0 / 0 |
| mspatcha | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| msrle32 | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| msscript.ocx | 1 | 0 / 0 / 0 / 1 | 0 / 1 / 0 / 0 |
| mstask | 3 | 3 / 0 / 0 / 0 | 3 / 0 / 0 / 0 |
| msvcirt | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| msvcp100 | 2 | 0 / 0 / 0 / 2 | 0 / 0 / 0 / 2 |
| msvcp110 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| msvcp120 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| msvcp140 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| msvcp140_1 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| msvcp140_2 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| msvcp140_atomic_wait | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| msvcp60 | 2 | 0 / 0 / 0 / 2 | 0 / 0 / 0 / 2 |
| msvcp90 | 3 | 0 / 0 / 0 / 3 | 0 / 0 / 0 / 3 |
| msvcr100 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| msvcr110 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| msvcr120 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| msvcr70 | 1 | 1 / 0 / 0 / 0 | 0 / 1 / 0 / 0 |
| msvcr71 | 1 | 1 / 0 / 0 / 0 | 0 / 1 / 0 / 0 |
| msvcr80 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| msvcr90 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| msvcrt | 13 | 9 / 4 / 0 / 0 | 9 / 4 / 0 / 0 |
| msvcrtd | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| msvfw32 | 3 | 2 / 1 / 0 / 0 | 2 / 1 / 0 / 0 |
| msxml3 | 7 | 7 / 0 / 0 / 0 | 7 / 0 / 0 / 0 |
| msxml4 | 3 | 0 / 0 / 0 / 3 | 0 / 0 / 0 / 3 |
| msxml6 | 4 | 4 / 0 / 0 / 0 | 4 / 0 / 0 / 0 |
| ncrypt | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| ndis.sys | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| net | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| netapi32 | 4 | 3 / 1 / 0 / 0 | 3 / 1 / 0 / 0 |
| netcfgx | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| netprofm | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| ninput | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| nsi | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| ntdll | 27 | 13 / 14 / 0 / 0 | 11 / 15 / 1 / 0 |
| ntdsapi | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| ntoskrnl.exe | 1 | 1 / 0 / 0 / 0 | 0 / 0 / 0 / 1 |
| ntprint | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| odbc32 | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| odbccp32 | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| ole32 | 14 | 10 / 3 / 1 / 0 | 10 / 3 / 1 / 0 |
| oleacc | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| oleaut32 | 10 | 7 / 3 / 0 / 0 | 7 / 3 / 0 / 0 |
| oledb32 | 3 | 3 / 0 / 0 / 0 | 3 / 0 / 0 / 0 |
| oledlg | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| opcservices | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| opengl32 | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| packager | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| pdh | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| prntvpt | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| propsys | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| psapi | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| pstorec | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| qasf | 2 | 2 / 0 / 0 / 0 | 2 / 0 / 0 / 0 |
| qcap | 8 | 8 / 0 / 0 / 0 | 8 / 0 / 0 / 0 |
| qdvd | 2 | 2 / 0 / 0 / 0 | 2 / 0 / 0 / 0 |
| qedit | 4 | 4 / 0 / 0 / 0 | 4 / 0 / 0 / 0 |
| qmgr | 5 | 5 / 0 / 0 / 0 | 5 / 0 / 0 / 0 |
| quartz | 19 | 19 / 0 / 0 / 0 | 19 / 0 / 0 / 0 |
| qwave | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| rasapi32 | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| reg | 6 | 6 / 0 / 0 / 0 | 6 / 0 / 0 / 0 |
| regedit | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| riched20 | 3 | 3 / 0 / 0 / 0 | 2 / 1 / 0 / 0 |
| riched32 | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| rometadata | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| rpcrt4 | 6 | 5 / 1 / 0 / 0 | 5 / 1 / 0 / 0 |
| rsaenh | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| rtworkq | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| sapi | 6 | 6 / 0 / 0 / 0 | 6 / 0 / 0 / 0 |
| sc | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| schannel | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| schedsvc | 2 | 2 / 0 / 0 / 0 | 2 / 0 / 0 / 0 |
| schtasks | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| scrobj | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| scrrun | 2 | 0 / 2 / 0 / 0 | 0 / 2 / 0 / 0 |
| secur32 | 5 | 4 / 1 / 0 / 0 | 4 / 1 / 0 / 0 |
| serialui | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| services | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| setupapi | 9 | 9 / 0 / 0 / 0 | 9 / 0 / 0 / 0 |
| shcore | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| shdocvw | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| shell32 | 19 | 13 / 6 / 0 / 0 | 13 / 6 / 0 / 0 |
| shlwapi | 11 | 9 / 2 / 0 / 0 | 9 / 2 / 0 / 0 |
| slc | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| snmpapi | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| spoolss | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| sti | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| sxs | 3 | 3 / 0 / 0 / 0 | 3 / 0 / 0 / 0 |
| t2embed | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| tapi32 | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| tasklist | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| taskschd | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| tdh | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| threadpoolwinrt | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| thumbcache | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| timeout | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| titania/combase | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| titania/kernel32 | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| titania/ws2_32 | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| twain_32 | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| twinapi.appcore | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| ucrtbase | 8 | 8 / 0 / 0 / 0 | 8 / 0 / 0 / 0 |
| uianimation | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| uiautomationcore | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| urlmon | 7 | 3 / 4 / 0 / 0 | 3 / 4 / 0 / 0 |
| user32 | 24 | 14 / 10 / 0 / 0 | 13 / 11 / 0 / 0 |
| userenv | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| usp10 | 1 | 1 / 0 / 0 / 0 | 0 / 1 / 0 / 0 |
| uxtheme | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| vbscript | 4 | 4 / 0 / 0 / 0 | 3 / 1 / 0 / 0 |
| vccorlib140 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| vcomp | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| vcomp110 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| version | 2 | 2 / 0 / 0 / 0 | 1 / 1 / 0 / 0 |
| virtdisk | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| vulkan-1 | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| wbemdisp | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| wbemprox | 2 | 2 / 0 / 0 / 0 | 2 / 0 / 0 / 0 |
| webservices | 6 | 5 / 1 / 0 / 0 | 5 / 1 / 0 / 0 |
| wer | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| wevtapi | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| wiaservc | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| win32u | 2 | 1 / 1 / 0 / 0 | 1 / 0 / 1 / 0 |
| windows.applicationmodel | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| windows.devices.bluetooth | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| windows.devices.enumeration | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| windows.devices.radios | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| windows.devices.usb | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| windows.gaming.input | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| windows.gaming.ui.gamebar | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| windows.globalization | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| windows.graphics | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| windows.media | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| windows.media.devices | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| windows.media.mediacontrol | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| windows.media.playback.backgroundmediaplayer | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| windows.media.playback.mediaplayer | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| windows.media.speech | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| windows.networking.connectivity | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| windows.networking.hostname | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| windows.perception.stub | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| windows.security.authentication.onlineid | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| windows.security.credentials.ui.userconsentverifier | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| windows.storage | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| windows.storage.applicationdata | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| windows.system.profile.systemid | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| windows.system.profile.systemmanufacturers | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| windows.ui | 2 | 2 / 0 / 0 / 0 | 2 / 0 / 0 / 0 |
| windows.ui.core.textinput | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| windows.ui.xaml | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| windows.web | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| windowscodecs | 15 | 15 / 0 / 0 / 0 | 15 / 0 / 0 / 0 |
| windowscodecsext | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| wing32 | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| winhttp | 3 | 1 / 0 / 2 / 0 | 1 / 0 / 2 / 0 |
| wininet | 6 | 5 / 0 / 1 / 0 | 5 / 0 / 1 / 0 |
| winmm | 10 | 10 / 0 / 0 / 0 | 10 / 0 / 0 / 0 |
| winscard | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| winspool.drv | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| winsqlite3 | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| wintab32 | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| wintrust | 4 | 4 / 0 / 0 / 0 | 4 / 0 / 0 / 0 |
| wintypes | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| wlanapi | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| wldap32 | 2 | 1 / 1 / 0 / 0 | 1 / 1 / 0 / 0 |
| wldp | 1 | 0 / 1 / 0 / 0 | 0 / 1 / 0 / 0 |
| wmiutils | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| wmp | 2 | 2 / 0 / 0 / 0 | 2 / 0 / 0 / 0 |
| wmvcore | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| wpc | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| wpcap | 1 | 1 / 0 / 0 / 0 | 0 / 1 / 0 / 0 |
| wpnapps | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| ws2_32 | 3 | 1 / 1 / 1 / 0 | 1 / 1 / 1 / 0 |
| wscript | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| wsdapi | 5 | 5 / 0 / 0 / 0 | 5 / 0 / 0 / 0 |
| wshom.ocx | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| wsnmp32 | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| wtsapi32 | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| xactengine3_7 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| xaudio2_7 | 1 | 0 / 0 / 0 / 1 | 0 / 0 / 0 / 1 |
| xaudio2_8 | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| xcopy | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| xinput1_3 | 1 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| xmllite | 2 | 1 / 1 / 0 / 0 | 1 / 1 / 0 / 0 |
| **all** | 878 | 625 / 133 / 16 / 104 | 610 / 149 / 20 / 99 |
<!-- end of table -->
