# Windows 10.0.26100 Ground-Truth Oracle Suite

Standalone compatibility suite separate from Titania's unit tests and Wine's conformance tests.

## How it works
1. `errcode_oracle.c` probes Windows APIs across core libraries (`ntdll`, `kernel32`, `kernelbase`, `advapi32`, `user32`, `win32u`, `gdi32`, `ole32`, `oleaut32`, `rpcrt4`, `ws2_32`, `winhttp`, `wininet`, `urlmon`, `iphlpapi`, `bcrypt`, `ncrypt`, `crypt32`, `secur32`, `shell32`, `shlwapi`, `version`, `msi`, `imm32`, `dwrite`, `mfplat`, `psapi`, `ucrtbase`) with deterministic edge cases, invalid arguments, handles, flags, and small buffers.
2. Each probe pre-seeds `SetLastError(0x55AA1234)` so it records whether Windows explicitly sets an error, clears `LastError` to `0`, or leaves it untouched (`UNCHANGED`), and catches exceptions cleanly (`__try`/`__except` on MSVC, VEH on MinGW).
3. Golden baselines (`golden/win26100_x64.tsv`, `golden/win26100_x86.tsv`) are recorded directly on real **Windows Server 2025 / Windows 11 24H2 (`10.0.26100`)** via `.github/workflows/win-probe.yml` on branch `win-probe/*`.
4. `python3 tests/win_oracle/run_oracle.py -v` compiles the exact same C source for x64 & i386, runs it under Titania in `bwrap`, and diffs every probe line-by-line against real Windows 26100.
