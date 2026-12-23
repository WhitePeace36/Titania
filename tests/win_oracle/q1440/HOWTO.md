# Asking real Windows 11/Server 2025 (10.0.26100) a question
For agents. `titania-push` is the GitHub remote. Everything runs on GitHub's `windows-latest` runner through `.github/workflows/win-probe.yml`; a push to `win-probe/core-oracle` starts it, the results land on branch `win-probe-results`.

## 1. Look first
- The answer may exist: `RUN1-ANSWERS.md` to `RUN5-ANSWERS.md`, `TESTS-PROVEN-WRONG.md` (here), the raw tables (`runN/<suite>_win26100_<arch>.tsv`; in the repo inside `tests/win_oracle/q1440/raw.tar.zst`), `tests/win_oracle/golden/`, `tests/conformance/windows-26100-*.tsv` (which Wine test lines fail on Windows).
- Suites: 111 system, exports, address space; 112 GUI, GDI, WGL, browser control; 113 volume and files (makes a small virtual disk); 114 timers, sockets, objects; 115 timer order; 116 files, mapping, pipes, device names; 117 sockets, messages, limits; 118 cookies, WinHTTP, console, metafiles, FSCTL.

## 2. Write the questions
- Work in a worktree on branch `win-probe/core-oracle` (mine: `.claude/worktrees/w1440-win-probe`). `git fetch titania-push win-probe/core-oracle` and start from its tip; it is not based on main.
- New file `tools/win_probe/sweepNNN_oracle.c` with `#include "q1440.h"`. Copy the end of sweep118 (group table and main). One group per topic, one CASE per call:
  `if (CASE("ReadFile.%s", name)) { CALL(ReadFile(...)); ROW("bytes=%lu", n); }`
  CALL records the return value and last error (seeded with 0xDEADBEEF, "kept" = untouched), PCALL does so for a pointer, ROWST writes a status or HRESULT, SKIPROW/INFO a remark, NEXT_PROCESS() starts a fresh child.
- Every group has a time limit; a case that crashes or hangs costs one row. Total 85 s per program (the workflow kills after 90 s) and everything runs twice to find unstable rows. `<exe> run SECONDS GROUP` runs one group.
- No addresses, process ids, user or machine names in rows: they are unstable and personal.
- State in the row whether the precondition held (for example "pending=1"), otherwise a wrong setup looks like an answer.

## 3. Check before the push (a run costs minutes, a build error costs the run)
1. `x86_64-w64-mingw32-gcc` and `i686-w64-mingw32-gcc -O2 -std=c11 -Wall -Wextra`: no warnings.
2. The MSVC side: `sed 's/#ifdef _MSC_VER/#if 1/; s/^#pragma comment.*//' F.c > T.c; clang --target=x86_64-w64-mingw32 -fms-extensions -fasm-blocks -fsyntax-only -std=c11 -Wall -I tools/win_probe T.c`, the same with i686.
3. Libraries: the workflow links nothing itself, and cl does not link advapi32, user32 and so on by default. Compare `objdump -p F.exe | grep "DLL Name"` with the `#pragma comment(lib, ...)` lines.
4. Run it on Titania inside bwrap, both arches; every group must end within its limit.

## 4. Run and fetch
1. Set `suite: ["sweepNNN"]` in the workflow matrix (only the suites you need), commit, `git push titania-push HEAD:refs/heads/win-probe/core-oracle`. Fast-forward only, never forced, no other branch. Every push starts a run, so do not push small corrections.
2. `gh` is not installed. Wait with `git ls-remote titania-push refs/heads/win-probe-results` in a background loop with 30 s sleeps until the hash changes; the commit message names the source commit.
3. `git fetch titania-push win-probe-results`, then `git show FETCH_HEAD:sweepNNN_win26100_x64.tsv > ...`; also `summary_*`, `flaky-*`, `build_*.log`, `*_err.log`, `bin/<suite>/<arch>/`. The branch is ONE commit that is replaced every time: save the files and the commit hash at once.
4. First read `summary_*` (rc=0?), then rows with CRASH, TIMEOUT, SKIP, then `flaky-*`. An unstable row is no proof.
5. Run the exe FROM THE RUNNER on Titania (same binary, bwrap) and compare: `python3 -I tests/win_oracle/q1440/cmp.py WINDOWS.tsv TITANIA.tsv REGEX` groups equal differences.

## 5. The runner
Windows Server 2025 Datacenter, 10.0.26100, elevated administrator, interactive session 2, 1024x768x32, software OpenGL 1.1, NTFS with 4 KiB clusters, 16 GB. No sound device, no mouse, no GPU. Server is not Windows 11: always name the edition; app packages, multimedia and consumer features may be missing.

## 6. Traps
- A refused overlapped call leaves `Internal` at 0x103: `while (Internal == 0x103)` never ends. Only wait if the call returned pending.
- CloseHandle and DisconnectNamedPipe WAIT for a synchronous call that runs on the handle. Do that in a thread with a time limit.
- A closed handle number is reused by the next object, also by the thread you create for the test. Create all objects first, then close. (My rows run4/run5 `nosync.closed.*` are void because of this.)
- A probe can read outside its own buffer and the crash then looks like Windows (run5 `draw.*.lometric.positive` on x64). Check a surprising CRASH row on the other arch.
- A group that hangs before its first case reports nothing: write an INFO row first.
- UnregisterWaitEx and WaitForThreadpoolWaitCallbacks after exception C000070A never return.
- CopyFile and CopyFile2 onto an existing file delete it when they fail (full volume, cancel): make the file again for each case.
- Full volume: never fill C:. Use a small VHD through virtdisk.dll; diskpart refuses to detach. Clean up in the same group.
- winhttp.h and wininet.h cannot be included together: load winhttp with GetProcAddress. Cookies for invented hosts need no DNS when the test server acts as the proxy.
- Limits that Titania ignores (job memory, handles) make a loop endless there: always add an upper bound.
- mingw and MSVC differ: `__try` exists only in MSVC (use the macros), designated names for interfaces need COBJMACROS, INITGUID or uuid.lib.
- Starting processes is slow on Titania: groups that start many lose rows there. Give them more time with `run`.
- Wine's test sources often accept several values (`998 or 12`), so a Wine test that passes on Windows does not prove one of them.

## 7. Using the result
A test expectation may change only with such a row, and the new check must be at least as strict. Cite edition, build, file and row in the commit. Then fix Titania together with the line and look for siblings of the bug.
