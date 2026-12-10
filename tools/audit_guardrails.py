#!/usr/bin/env python3
"""Mechanical regression guardrails for Titania.

Fast (<2s), stdlib-only checks preventing systemic bug classes from silently
recurring across new code:

  1. xmm-spills-and-canary:
       Disassembles compiled x86_64 hot-path object files (sync.o, rtl_sync.o,
       iocp.o, kernel32.o, user32_rawinput.o, user32_input.o, user32_msg.o) via
       `objdump -dr -C` and enforces 0 XMM6-15 spills and 0 `__stack_chk_fail`
       calls in designated hot WINAPI fast-path symbols.
  2. cond-monotonic-timedwait:
       Flags `pthread_cond_timedwait` paired with a `CLOCK_MONOTONIC` deadline
       (Titania's `tt_cond_wait` ignores `pthread_condattr_setclock` and always
       uses `CLOCK_REALTIME`; use `pthread_cond_clockwait(..., CLOCK_MONOTONIC, ...)`).
  3. hot-process-vm-probe:
       Flags `tt_mem_readable`/`tt_mem_writable` (`process_vm_readv`/`writev`)
       in hot sync/wait/input/message/vulkan files (use zero-syscall `tt_peek_*`
       / `tt_probe_*`).
  4. inline-asm-call-clobbers:
       Flags extended inline `__asm__` blocks containing `call` instructions
       that lack a `"memory"` clobber or lack `noinline`+`noipa` on the
       enclosing wrapper function (i386 GCC IPA-modref dead-store hazard).
  5. raw-wndproc-compare:
       Flags raw `==`/`!=` pointer comparisons against builtin `tt_def*proc*`
       / `tt_Def*Proc*` without thunk unwrapping.
  6. sizeof-type-discrim:
       Flags `sizeof(A) == sizeof(B)` / `sizeof(A) != sizeof(B)` inside `if` /
       `if constexpr` (use `std::is_same_v` for distinct struct discrimination).
  7. hot-path-alloc-or-lookup:
       Flags `tt_cached_builtin` / `LoadLibrary` / `tt_load_library` in hot
       `sync.cpp`/`rtl_sync.cpp`/`vulkan.cpp` and heap allocations (`new`,
       local `std::vector<...>`, `std::function<...>`) in `sync.cpp` fast paths
       and XAudio2 DSP audio-thread functions.
  8. export-table-null-and-loader:
       Flags accidental `nullptr`/`NULL`/`0` function pointers in `TT_EXPORTS`
       tables outside explicitly allowlisted tombstones, and verifies
       `src/loader_builtin.cpp` retains `Zw*` alias synthesis and duplicate
       export checks.
  9. no-win-linux-sched:
       Flags Linux scheduling/priority mutations (`setpriority`,
       `sched_setscheduler`, `SYS_ioprio_set`, `MakeThreadRealtime*`,
       `MakeThreadHighPriority*`) in Windows priority/MMCSS API files
       (`src/process_thread.cpp`, `src/avrt.cpp`, `src/ntdll.cpp`,
       `src/kernel32.cpp`) so Windows apps never fight host Linux schedulers.
 10. anon-ns-com-interface:
       Flags guest-visible COM/WinRT interfaces or concrete classes declaring
       COM vtable slots inside anonymous namespaces (`namespace { ... }`),
       which GCC `-O2` IPA devirtualization can unconditionally devirtualize
       and crash on guest-implemented COM objects.

Usage:
  python3 -I tools/audit_guardrails.py [--obj build] [--strict]
  python3 -I tools/audit_guardrails.py --self-test
"""

import argparse
import glob
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Set, Tuple


# ---------------------------------------------------------------------------
# Finding representation
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    check: str
    path: str          # repo-relative path (or object file path)
    line: int          # 0 for ELF/object checks
    key: str           # stable baseline key (e.g. symbol or function name)
    message: str
    baselined: bool = False
    baseline_note: str = ""


# ---------------------------------------------------------------------------
# Check 1 configuration: hot x86_64 WINAPI symbols (0 XMM6-15 spills, 0 canary)
# ---------------------------------------------------------------------------

# Enforced hot symbols that MUST have 0 XMM6-15 spills and 0 __stack_chk_fail.
# Keys are object file basenames under --obj; values are canonical demangled
# function names (without parameter list; bare name after `::` also matches).
XMM_ENFORCED: Dict[str, Tuple[str, ...]] = {
    "sync.o": (
        "tt_WaitOnAddress",
        "tt_RtlWaitOnAddress",
        "tt_WakeByAddressSingle",
        "tt_WakeByAddressAll",
        "tt_AcquireSRWLockExclusive",
        "tt_ReleaseSRWLockExclusive",
        "tt_AcquireSRWLockShared",
        "tt_ReleaseSRWLockShared",
        "tt_TryAcquireSRWLockExclusive",
        "tt_TryAcquireSRWLockShared",
        "tt_InitializeSRWLock",
        "tt_EnterCriticalSection",
        "tt_LeaveCriticalSection",
        "tt_TryEnterCriticalSection",
        "tt_InitializeCriticalSection",
        "tt_InitializeCriticalSectionAndSpinCount",
        "tt_SetCriticalSectionSpinCount",
        "tt_RtlIsCriticalSectionLocked",
        "tt_RtlIsCriticalSectionLockedByThread",
        "tt_SetEvent",
        "tt_ResetEvent",
        "tt_ReleaseMutex",
        "tt_ReleaseSemaphore",
        "tt_Sleep",
        "tt_SleepEx",
        "tt_DeleteCriticalSection",
        "tt_WaitForSingleObject",
        "tt_WaitForSingleObjectEx",
        "wait_core",
        "tt_WaitForMultipleObjects",
        "tt_WaitForMultipleObjectsEx",
        "tt_SleepConditionVariableSRW",
        "tt_SleepConditionVariableCS",
        "tt_RtlSleepConditionVariableSRW",
        "tt_RtlSleepConditionVariableCS",
        "cold_wake_address_single",
        "cold_wake_address_all",
        "cs_enter_slow",
        "srw_acquire_excl_slow",
        "srw_acquire_shared_slow",
    ),
    "rtl_sync.o": (
        "tt_RtlInitBarrier",
        "tt_RtlBarrier",
        "tt_EnterSynchronizationBarrier",
        "tt_InitializeSynchronizationBarrier",
        "tt_DeleteSynchronizationBarrier",
        "tt_RtlQueryPerformanceCounter",
        "tt_RtlQueryPerformanceFrequency",
        "tt_RtlQueryUnbiasedInterruptTime",
        "tt_RtlGetSystemTimePrecise",
        "tt_RtlFlsGetValue",
        "tt_RtlFlsSetValue",
        "tt_RtlFlsAlloc",
        "tt_RtlFlsFree",
        "tt_RtlRunOnceBeginInitialize",
        "tt_RtlRunOnceExecuteOnce",
        "tt_RtlRunOnceComplete",
        "tt_RtlInitializeCriticalSectionEx",
        "tt_RtlInitializeCriticalSectionAndSpinCount",
        "tt_ReinitializeCriticalSection",
        "tt_RtlInitializeResource",
        "tt_RtlAcquireResourceShared",
        "tt_RtlAcquireResourceExclusive",
        "tt_RtlReleaseResource",
        "tt_RtlConvertExclusiveToShared",
        "tt_RtlConvertSharedToExclusive",
    ),
    "iocp.o": (
        "tt_GetOverlappedResult",
        "tt_GetOverlappedResultEx",
    ),
    "kernel32.o": (
        "tt_qpc_fast_100ns",
        "tt_QueryPerformanceCounter",
        "tt_QueryPerformanceFrequency",
        "tt_NtQueryPerformanceCounter",
        "tt_GetTickCount",
        "tt_GetTickCount64",
        "tt_timeGetTime",
        "tt_GetSystemTimeAsFileTime",
        "tt_NtQuerySystemTime",
        "tt_QueryInterruptTime",
        "tt_QueryUnbiasedInterruptTime",
    ),
    "user32_input.o": (
        "tt_GetKeyState",
        "tt_GetAsyncKeyState",
        "tt_GetCursorPos",
    ),
    "user32_msg.o": (
        "tt_MsgWaitForMultipleObjects",
        "tt_MsgWaitForMultipleObjectsEx",
        "tt_user32::tt_PeekMessageW",
        "tt_PeekMessageA",
    ),
    "user32_rawinput.o": (
        "tt_GetRawInputBuffer",
        "tt_GetRawInputData",
    ),
}

# Known pending hot-path symbols that currently spill XMM6-15 or emit a stack
# canary on main. Reported under --strict; move each symbol into XMM_ENFORCED
# as soon as its optimization lands.
XMM_PENDING_BASELINE: Dict[Tuple[str, str], str] = {}


# ---------------------------------------------------------------------------
# Tight, explicit baseline allowlist for known pending items on main
# Keyed by (check_id, relpath, stable_key) -> reason
# ---------------------------------------------------------------------------

SOURCE_BASELINE: Dict[Tuple[str, str, str], str] = {
    # Check 4: Inline asm with `call`
    ("inline-asm-call-clobbers", "include/titania.h", "TT_COLD_CALL"):
        "Verified-safe macro: TT_COLD_FN callee has noinline/cold/used and full caller-saved + memory clobbers",
    ("inline-asm-call-clobbers", "src/vcruntime.cpp", "peek_word"):
        "Verified-safe helper: calls pure-asm tt_peek_word (not guest/C++ code) with explicit memory clobber; intentionally inline to avoid XMM6-15 spills",
}

# Verified intentional nullptr tombstones in TT_EXPORTS (hiding msvcrt exports from ucrtbase)
EXPORT_TOMBSTONE_ALLOWLIST: Set[Tuple[str, str, str]] = {
    ("src/msvcrt.cpp", "ucrtbase", "__crtCompareStringA"),
    ("src/msvcrt.cpp", "ucrtbase", "__crtLCMapStringA"),
    ("src/msvcrt.cpp", "ucrtbase", "__crtCompareStringW"),
    ("src/msvcrt.cpp", "ucrtbase", "__crtLCMapStringW"),
    ("src/msvcrt.cpp", "ucrtbase", "__crtGetLocaleInfoW"),
    ("src/msvcrt.cpp", "ucrtbase", "__crtGetStringTypeW"),
    # i386-only or msvcrt.dll-only (Wine ucrtbase.spec)
    ("src/msvcrt.cpp", "ucrtbase", "_longjmpex"),
    ("src/msvcrt.cpp", "ucrtbase", "_set_SSE2_enable"),
    ("src/msvcrt.cpp", "ucrtbase", "__p__timezone"),
    ("src/msvcrt.cpp", "ucrtbase", "__p__daylight"),
    ("src/msvcrt.cpp", "ucrtbase", "__p__dstbias"),
}


# ---------------------------------------------------------------------------
# Text & C/C++ parsing helpers (fast, comment-preserving line numbers)
# ---------------------------------------------------------------------------

_COMMENT_OR_STR_RE = re.compile(
    r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
    re.DOTALL,
)


def strip_comments_preserve_lines(text: str) -> str:
    """Replace C/C++ comments with spaces while preserving newlines and string literals."""
    def _repl(m: re.Match) -> str:
        s = m.group(0)
        if s.startswith("//"):
            return " " * len(s)
        if s.startswith("/*"):
            return re.sub(r"[^\n]", " ", s)
        return s
    return _COMMENT_OR_STR_RE.sub(_repl, text)


def strip_string_literals_preserve_lines(code: str) -> str:
    """Replace contents inside C/C++ string & char literals with spaces (preserving quotes and newlines)."""
    def _repl(m: re.Match) -> str:
        s = m.group(0)
        if s.startswith("//") or s.startswith("/*"):
            return s
        # Keep surrounding quotes, replace interior characters except newlines with spaces
        q = s[0]
        inner = re.sub(r"[^\n]", " ", s[1:-1])
        return q + inner + q
    return _COMMENT_OR_STR_RE.sub(_repl, code)


def _line_no(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


_FUNC_HEADER_RE = re.compile(
    r'^\s*(?:(?:static|inline|extern(?:\s+"C")?|virtual|constexpr|WINAPI|TT_NOSP|'
    r'__attribute__\s*\(\((?:[^()]|\([^()]*\))*\)\)|\[\[[^\]]*\]\])\s+)*'
    r'(?:[\w:*&<>]+\s+)+[*&]*([A-Za-z_~][\w:~]*)\s*\([^;{}]*\)\s*(?:const\s*)?(?:override\s*)?(?:final\s*)?(?:noexcept\s*)?\{',
    re.MULTILINE,
)


def find_enclosing_function(code: str, pos: int) -> Tuple[str, int]:
    """Best-effort lookup of (enclosing_func_name, func_header_start_pos) for `pos`."""
    # Check if inside a #define macro continuation block first
    line_start = code.rfind("\n", 0, pos) + 1
    scan_start = max(0, line_start - 2000)
    lines_before = code[scan_start:pos].splitlines()
    if lines_before:
        # Walk backwards through backslash-continued lines
        idx = len(lines_before) - 1
        while idx > 0 and lines_before[idx - 1].rstrip().endswith("\\"):
            idx -= 1
        m_mac = re.match(r"^\s*#\s*define\s+([A-Za-z_]\w*)", lines_before[idx])
        if m_mac:
            return m_mac.group(1), scan_start

    # Walk backwards to find the nearest top-level / class-level function opening brace
    # whose brace depth wraps `pos`.
    # Fast brace-depth scan from file start up to `pos` is cheap (<1ms per file)
    # when we only record candidates at brace depth 0 or 1 (namespace/class).
    best_name = "<global>"
    best_start = 0
    for m in _FUNC_HEADER_RE.finditer(code, 0, pos + 1):
        name = m.group(1)
        if name in ("if", "for", "while", "switch", "catch", "sizeof", "alignof", "decltype"):
            continue
        # Verify the opening '{' at m.end()-1 has not been closed before `pos`
        brace_pos = m.end() - 1
        depth = 1
        i = brace_pos + 1
        n = min(pos, len(code))
        in_str = ""
        esc = False
        while i < n and depth > 0:
            ch = code[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == in_str:
                    in_str = ""
            else:
                if ch == '"' or ch == "'":
                    in_str = ch
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
            i += 1
        if depth > 0:
            best_name = name
            best_start = m.start()
    return best_name, best_start


def extract_function_bodies(code: str, target_names: Set[str]) -> List[Tuple[str, int, str]]:
    """Return [(func_name, start_line, body_text)] for matching functions in `code`."""
    out = []
    for m in _FUNC_HEADER_RE.finditer(code):
        raw_name = m.group(1)
        bare_name = raw_name.split("::")[-1]
        if raw_name not in target_names and bare_name not in target_names:
            continue
        brace_pos = m.end() - 1
        depth = 1
        i = brace_pos + 1
        n = len(code)
        in_str = ""
        esc = False
        while i < n and depth > 0:
            ch = code[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == in_str:
                    in_str = ""
            else:
                if ch == '"' or ch == "'":
                    in_str = ch
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
            i += 1
        out.append((raw_name, _line_no(code, m.start()), code[brace_pos:i]))
    return out


def collect_source_files(root: str) -> List[Tuple[str, str]]:
    """Return sorted list of (relpath, abspath) for src/*.{cpp,h,inc} and include/*.h."""
    patterns = [
        os.path.join(root, "src", "*.cpp"),
        os.path.join(root, "src", "*.h"),
        os.path.join(root, "src", "*.inc"),
        os.path.join(root, "include", "*.h"),
    ]
    files = []
    for pat in patterns:
        for absp in sorted(glob.glob(pat)):
            rel = os.path.relpath(absp, root).replace(os.sep, "/")
            files.append((rel, absp))
    return files


# ---------------------------------------------------------------------------
# Check 1: XMM6-15 spills & stack canaries in compiled x86_64 .o files
# ---------------------------------------------------------------------------

_XMM_SPILL_RE = re.compile(r"\b(?:v?movaps|v?movups|v?movdqa|v?movdqu)\b.*%xmm(?:[6-9]|1[0-5])\b")
_OBJ_HDR_RE = re.compile(r"^[0-9a-f]+ <(.+)>:$")
_CLONE_SUFFIX_RE = re.compile(r"(?:\[clone [^\]]+\]|\.(?:cold|part|isra|constprop)\b)")


def _is_elf64_x86_64(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            hdr = f.read(20)
        if len(hdr) < 20 or hdr[:4] != b"\x7fELF":
            return False
        ei_class = hdr[4]
        e_machine = struct.unpack_from("<H", hdr, 18)[0]
        return ei_class == 2 and e_machine == 62  # ELFCLASS64, EM_X86_64
    except OSError:
        return False


def _canonical_sym_name(demangled: str) -> str:
    # Strip leading `(anonymous namespace)::` so `find("(")` finds the parameter list, not the namespace
    s = demangled.strip()
    if s.startswith("(anonymous namespace)::"):
        s = s[len("(anonymous namespace)::"):]
    p = s.find("(")
    return s[:p].strip() if p >= 0 else s


def check_xmm_and_canary(obj_dir: str, explicit_obj: bool, allow_missing: bool = False) -> Tuple[List[Finding], List[str]]:
    findings: List[Finding] = []
    notes: List[str] = []

    if not os.path.isdir(obj_dir):
        if explicit_obj:
            findings.append(Finding(
                check="xmm-spills-and-canary",
                path=obj_dir,
                line=0,
                key="missing-obj-dir",
                message=f"--obj directory does not exist: {obj_dir}",
            ))
        return findings, notes

    objdump = shutil.which("objdump")
    if not objdump:
        findings.append(Finding(
            check="xmm-spills-and-canary",
            path=obj_dir,
            line=0,
            key="missing-objdump",
            message="objdump not found in PATH",
        ))
        return findings, notes

    all_objs = sorted(set(XMM_ENFORCED.keys()) | {o for o, _ in XMM_PENDING_BASELINE.keys()})
    env = dict(os.environ, LC_ALL="C")

    for obj_name in all_objs:
        obj_path = os.path.join(obj_dir, obj_name)
        if not os.path.isfile(obj_path):
            if explicit_obj:
                notes.append(f"xmm-spills-and-canary: skipped missing {obj_path}")
            continue
        if not _is_elf64_x86_64(obj_path):
            notes.append(f"xmm-spills-and-canary: skipped non-x86_64 object {obj_path}")
            continue

        proc = subprocess.run(
            [objdump, "-dr", "-C", "--no-show-raw-insn", obj_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            env=env,
            check=False,
        )
        if proc.returncode != 0:
            findings.append(Finding(
                check="xmm-spills-and-canary",
                path=obj_path,
                line=0,
                key=f"{obj_name}:objdump-failed",
                message=f"objdump failed on {obj_path}: {proc.stderr.strip()}",
            ))
            continue

        # Parse .text functions -> (xmm_spill_count, has_stack_chk)
        # Also track standalone TT_COLD_FN functions in .text.unlikely (excluding .cold fragments)
        sym_stats: Dict[str, Tuple[int, bool]] = {}
        cold_sym_stats: Dict[str, Tuple[int, bool]] = {}
        cur_sym: Optional[str] = None
        cur_sec = ""
        spills = 0
        has_chk = False

        def _flush():
            if cur_sym is None or cur_sym.startswith(".L"):
                return
            is_hot_sec = cur_sec == ".text" or (cur_sec.startswith(".text.") and ".unlikely" not in cur_sec and ".cold" not in cur_sec)
            if is_hot_sec:
                if _CLONE_SUFFIX_RE.search(cur_sym):
                    return
                canon = _canonical_sym_name(cur_sym)
                prev = sym_stats.get(canon)
                sym_stats[canon] = (spills, has_chk) if prev is None else (max(prev[0], spills), prev[1] or has_chk)
            elif cur_sec == ".text.unlikely" or cur_sec.startswith(".text.unlikely."):
                if ".cold" in cur_sym or ".part" in cur_sym:
                    return
                canon = _canonical_sym_name(cur_sym)
                prev = cold_sym_stats.get(canon)
                cold_sym_stats[canon] = (spills, has_chk) if prev is None else (max(prev[0], spills), prev[1] or has_chk)

        for line in proc.stdout.splitlines():
            if line.startswith("Disassembly of section "):
                _flush()
                cur_sym = None
                cur_sec = line.split()[-1].rstrip(":")
                continue
            m = _OBJ_HDR_RE.match(line)
            if m:
                _flush()
                cur_sym = m.group(1)
                spills = 0
                has_chk = False
                continue
            if cur_sym is None:
                continue
            if _XMM_SPILL_RE.search(line):
                spills += 1
            if "__stack_chk_fail" in line:
                has_chk = True
        _flush()

        def _lookup(target: str) -> Optional[Tuple[int, bool]]:
            for tbl in (sym_stats, cold_sym_stats):
                if target in tbl:
                    return tbl[target]
                # Fallback: match bare name after namespace if unique
                matches = [v for k, v in tbl.items() if k.split("::")[-1] == target]
                if len(matches) == 1:
                    return matches[0]
            return None

        rel_obj = os.path.join(os.path.basename(os.path.normpath(obj_dir)), obj_name)

        # 1. Enforced symbols
        for sym in XMM_ENFORCED.get(obj_name, ()):
            st = _lookup(sym)
            if st is None:
                if not allow_missing:
                    findings.append(Finding(
                        check="xmm-spills-and-canary",
                        path=rel_obj,
                        line=0,
                        key=f"{obj_name}:{sym}:missing",
                        message=f"enforced hot symbol `{sym}` not found in `{rel_obj}` (renamed, moved, or cloned?)",
                    ))
                continue
            n_spills, chk = st
            if n_spills > 0 or chk:
                parts = []
                if n_spills > 0:
                    parts.append(f"{n_spills} XMM6-15 spill(s)")
                if chk:
                    parts.append("__stack_chk_fail canary")
                findings.append(Finding(
                    check="xmm-spills-and-canary",
                    path=rel_obj,
                    line=0,
                    key=f"{obj_name}:{sym}",
                    message=f"hot WINAPI symbol `{sym}` regressed: {', '.join(parts)} (must be 0)",
                ))

        # 2. Pending baseline symbols
        for (b_obj, sym), note in XMM_PENDING_BASELINE.items():
            if b_obj != obj_name:
                continue
            st = _lookup(sym)
            if st is None:
                if not allow_missing:
                    notes.append(f"xmm-spills-and-canary: pending baseline symbol `{obj_name}:{sym}` not found in `{rel_obj}` (moved or renamed?)")
                continue
            n_spills, chk = st
            if n_spills > 0 or chk:
                parts = []
                if n_spills > 0:
                    parts.append(f"{n_spills} XMM6-15 spill(s)")
                if chk:
                    parts.append("__stack_chk_fail canary")
                findings.append(Finding(
                    check="xmm-spills-and-canary",
                    path=rel_obj,
                    line=0,
                    key=f"{obj_name}:{sym}",
                    message=f"pending hot symbol `{sym}` has {', '.join(parts)}",
                    baselined=True,
                    baseline_note=note,
                ))
            else:
                notes.append(f"xmm-spills-and-canary: `{obj_name}:{sym}` now has 0 spills & 0 canary (ready to promote from baseline to XMM_ENFORCED!)")

    return findings, notes


# ---------------------------------------------------------------------------
# Check 2: pthread_cond_timedwait vs CLOCK_MONOTONIC mismatch
# ---------------------------------------------------------------------------

_COND_TIMEDWAIT_RE = re.compile(r"\bpthread_cond_timedwait\s*\(")
_SETCLOCK_MONO_RE = re.compile(r"\bpthread_condattr_setclock\s*\([^)]*CLOCK_MONOTONIC")


def _split_top_level_args(arg_text: str) -> List[str]:
    """Split a C argument list on top-level commas only."""
    args: List[str] = []
    cur: List[str] = []
    depth = 0
    in_str = ""
    esc = False
    for ch in arg_text:
        if in_str:
            cur.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_str:
                in_str = ""
        else:
            if ch in ('"', "'"):
                in_str = ch
                cur.append(ch)
            elif ch in "([{":
                depth += 1
                cur.append(ch)
            elif ch in ")]}":
                depth = max(0, depth - 1)
                cur.append(ch)
            elif ch == "," and depth == 0:
                args.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
    if cur:
        args.append("".join(cur).strip())
    return args


class CodeCache:
    """Lazy raw, comment-stripped, and string-stripped file cache."""

    def __init__(self, files: Sequence[Tuple[str, str]]):
        self._absp = dict(files)
        self._raw: Dict[str, str] = {}
        self._stripped: Dict[str, str] = {}
        self._no_strings: Dict[str, str] = {}

    def raw(self, rel: str) -> str:
        s = self._raw.get(rel)
        if s is None:
            with open(self._absp[rel], encoding="utf-8", errors="replace") as fh:
                s = fh.read()
            self._raw[rel] = s
        return s

    def stripped(self, rel: str) -> str:
        s = self._stripped.get(rel)
        if s is None:
            s = strip_comments_preserve_lines(self.raw(rel))
            self._stripped[rel] = s
        return s

    def stripped_no_strings(self, rel: str) -> str:
        s = self._no_strings.get(rel)
        if s is None:
            s = strip_string_literals_preserve_lines(self.stripped(rel))
            self._no_strings[rel] = s
        return s


def check_cond_monotonic(files: Sequence[Tuple[str, str]], cache: CodeCache) -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if rel == "include/titania.h":
            continue  # macro definition `#define pthread_cond_timedwait(c, m, t) tt_cond_wait(c, m, t)`
        if "pthread_cond_timedwait" not in cache.raw(rel):
            continue
        code = cache.stripped(rel)
        if "pthread_cond_timedwait" not in code:
            continue
        file_has_setclock_mono = bool(_SETCLOCK_MONO_RE.search(code))
        for m in _COND_TIMEDWAIT_RE.finditer(code):
            line = _line_no(code, m.start())
            # Skip #define lines
            lstart = code.rfind("\n", 0, m.start()) + 1
            if re.match(r"^\s*#\s*define\b", code[lstart:m.start()]):
                continue
            func_name, func_start = find_enclosing_function(code, m.start())
            # Inspect the enclosing function up to the timedwait call (capped to ~2000 chars back)
            win_start = max(func_start, m.start() - 2000)
            window = code[win_start:m.start()]
            # Extract exact call argument list using balanced parenthesis matching
            call_end = _extract_balanced_parens(code, m.end() - 1)
            inner_args = code[m.end():max(m.end(), call_end - 1)]
            args = _split_top_level_args(inner_args)
            ts_var = ""
            if len(args) >= 3:
                vm = re.search(r"([A-Za-z_]\w*)\s*$", args[2])
                if vm:
                    ts_var = vm.group(1)

            mono_hit = False
            rt_hit = False
            if ts_var:
                mono_hit = bool(re.search(rf"clock_gettime\s*\(\s*CLOCK_MONOTONIC\s*,\s*&?\s*{re.escape(ts_var)}\b", window))
                rt_hit = bool(re.search(rf"clock_gettime\s*\(\s*CLOCK_REALTIME\s*,\s*&?\s*{re.escape(ts_var)}\b", window))
            if not mono_hit and not rt_hit:
                # Fallback: check whether CLOCK_MONOTONIC appears in the local window without CLOCK_REALTIME
                mono_hit = "CLOCK_MONOTONIC" in window and "CLOCK_REALTIME" not in window
                rt_hit = "CLOCK_REALTIME" in window

            if mono_hit or (file_has_setclock_mono and not rt_hit):
                findings.append(Finding(
                    check="cond-monotonic-timedwait",
                    path=rel,
                    line=line,
                    key=func_name,
                    message=(
                        f"in `{func_name}`: `pthread_cond_timedwait` paired with `CLOCK_MONOTONIC` "
                        "(Titania's `tt_cond_wait` ignores condattr clock and waits on `CLOCK_REALTIME`; "
                        "use `pthread_cond_clockwait(..., CLOCK_MONOTONIC, ...)`)"
                    ),
                ))
    return findings


# ---------------------------------------------------------------------------
# Check 3: Expensive tt_mem_readable / tt_mem_writable in hot files
# ---------------------------------------------------------------------------

HOT_PROBE_FILES = {
    "src/sync.cpp",
    "src/rtl_sync.cpp",
    "src/user32_rawinput.cpp",
    "src/user32_msg.cpp",
    "src/user32_input.cpp",
    "src/vulkan.cpp",
}
_MEM_PROBE_RE = re.compile(r"\b(tt_mem_readable|tt_mem_writable)\s*\(")


def check_hot_process_vm_probe(files: Sequence[Tuple[str, str]], cache: CodeCache) -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if rel not in HOT_PROBE_FILES:
            continue
        raw = cache.raw(rel)
        if "tt_mem_readable" not in raw and "tt_mem_writable" not in raw:
            continue
        code = cache.stripped(rel)
        for m in _MEM_PROBE_RE.finditer(code):
            fn_called = m.group(1)
            line = _line_no(code, m.start())
            enclosing, _ = find_enclosing_function(code, m.start())
            findings.append(Finding(
                check="hot-process-vm-probe",
                path=rel,
                line=line,
                key=f"{enclosing}:{fn_called}",
                message=f"in `{enclosing}`: `{fn_called}` uses process_vm_readv/writev syscall in hot file (use zero-syscall `tt_peek_*`/`tt_probe_*`)",
            ))
    return findings


# ---------------------------------------------------------------------------
# Check 4: Inline __asm__ blocks with `call` missing "memory" or noinline/noipa
# ---------------------------------------------------------------------------

_ASM_START_RE = re.compile(r"\b(?:__asm__|__asm|asm)\s*(?:(?:__volatile__|__volatile|volatile|inline)\s*)*\(")
_ASM_CALL_RE = re.compile(r"\bcall[lq]?\b")
_ASM_ESC_WS_RE = re.compile(r"\\[ntr]")
_ASM_TOPLEVEL_DIRECTIVE_RE = re.compile(r'"\s*\.(?:text|pushsection|globl|macro|section)\b')


def _extract_balanced_parens(text: str, open_idx: int) -> int:
    """Given index of '(', return index right after matching ')'."""
    i = open_idx + 1
    n = len(text)
    depth = 1
    in_str = ""
    esc = False
    while i < n and depth > 0:
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_str:
                in_str = ""
        else:
            if ch == '"' or ch == "'":
                in_str = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
        i += 1
    return i


def check_inline_asm_call(files: Sequence[Tuple[str, str]], cache: CodeCache) -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        raw = cache.raw(rel)
        if "asm" not in raw or "call" not in raw:
            continue
        code = cache.stripped(rel)
        for m in _ASM_START_RE.finditer(code):
            end = _extract_balanced_parens(code, m.end() - 1)
            block = code[m.start():end]
            # Extended inline asm inside a function has an unquoted ':' separator
            no_str = re.sub(r'"(?:\\.|[^"\\])*"', '""', block)
            if ":" not in no_str:
                continue
            if _ASM_TOPLEVEL_DIRECTIVE_RE.search(block):
                continue
            # Walk carefully to find first unquoted ':' separating asm template from operands/clobbers
            in_str = False
            esc = False
            tmpl_end = len(block)
            for idx, ch in enumerate(block):
                if in_str:
                    if esc:
                        esc = False
                    elif ch == "\\":
                        esc = True
                    elif ch == '"':
                        in_str = False
                else:
                    if ch == '"':
                        in_str = True
                    elif ch == ":":
                        tmpl_end = idx
                        break
            template_part = block[:tmpl_end]
            clobber_part = block[tmpl_end:]
            # Normalize C escape sequences (\n, \t, \r) so "\n\tcall" has a word boundary before `call`
            norm_template = _ASM_ESC_WS_RE.sub(" ", template_part)
            if not _ASM_CALL_RE.search(norm_template):
                continue

            line = _line_no(code, m.start())
            enclosing, func_start = find_enclosing_function(code, m.start())
            # Inspect function header & any preceding attribute lines without crossing a prior `}` or `;`
            prev_brace = code.rfind("}", 0, func_start)
            prev_semi = code.rfind(";", 0, func_start)
            hdr_floor = max(prev_brace, prev_semi) + 1
            hdr_start = max(hdr_floor, func_start - 400)
            hdr_text = code[hdr_start:m.start()]
            has_mem = bool(re.search(r'"\s*memory\s*"', clobber_part))
            has_noinline = "noinline" in hdr_text
            has_noipa = "noipa" in hdr_text

            missing = []
            if not has_mem:
                missing.append('"memory" clobber')
            if not has_noinline:
                missing.append("noinline")
            if not has_noipa:
                missing.append("noipa")
            if missing:
                findings.append(Finding(
                    check="inline-asm-call-clobbers",
                    path=rel,
                    line=line,
                    key=enclosing,
                    message=(
                        f"in `{enclosing}`: inline asm `call` missing {', '.join(missing)} "
                        "(add `[[gnu::noinline, gnu::noipa]]` and `\"memory\"` clobber to prevent GCC IPA-modref misoptimization)"
                    ),
                ))
    return findings


# ---------------------------------------------------------------------------
# Check 5: Raw WNDPROC pointer equality against builtin tt_def*proc*
# ---------------------------------------------------------------------------

_DEFPROC_CMP_RE = re.compile(
    r"(?:==|!=)\s*(?:\(\s*(?:const\s+)?(?:void\s*\*|WNDPROC)\s*\)\s*)?"
    r"\b(tt_(?:def(?:window|dlg|mdichild)proc_[aw]|Def(?:Window|Dlg|MDIChild)Proc[AW]))\b"
    r"|\b(tt_(?:def(?:window|dlg|mdichild)proc_[aw]|Def(?:Window|Dlg|MDIChild)Proc[AW]))\b\s*(?:==|!=)"
)


def check_raw_wndproc_compare(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if not rel.startswith("src/"):
            continue
        raw = cache.raw(rel)
        if "tt_def" not in raw and "tt_Def" not in raw:
            continue
        code = cache.stripped(rel)
        for m in _DEFPROC_CMP_RE.finditer(code):
            sym = m.group(1) or m.group(2)
            line = _line_no(code, m.start())
            enclosing, func_start = find_enclosing_function(code, m.start())
            # Exempt the thunk-aware classifier itself (user32_xlate.cpp:runtime_takes_unicode)
            # which explicitly falls through to base_defprocs thunk lookup.
            if rel == "src/user32_xlate.cpp" and enclosing.endswith("runtime_takes_unicode"):
                func_slice = code[func_start:min(len(code), m.start() + 1500)]
                if "base_defprocs" in func_slice:
                    continue
            findings.append(Finding(
                check="raw-wndproc-compare",
                path=rel,
                line=line,
                key=f"{enclosing}:{sym}",
                message=f"in `{enclosing}`: raw pointer comparison against `{sym}` without thunk unwrapping",
            ))
    return findings


# ---------------------------------------------------------------------------
# Check 6: sizeof(A) == sizeof(B) type discrimination inside if / if constexpr
# ---------------------------------------------------------------------------

_SIZEOF_EQ_SIZEOF_RE = re.compile(
    r"\bsizeof\s*\(\s*([^)]+?)\s*\)\s*(==|!=)\s*sizeof\s*\(\s*([^)]+?)\s*\)"
)
_IF_PREFIX_RE = re.compile(r"\bif(?:\s+constexpr)?\s*\([^;{}]*$")


def check_sizeof_type_discrim(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        raw = cache.raw(rel)
        if "sizeof" not in raw:
            continue
        # Fast pre-scan before stripping comments
        if not _SIZEOF_EQ_SIZEOF_RE.search(raw):
            continue
        code = cache.stripped(rel)
        for m in _SIZEOF_EQ_SIZEOF_RE.finditer(code):
            prefix = code[max(0, m.start() - 160):m.start()]
            if not _IF_PREFIX_RE.search(prefix):
                continue
            lhs, op, rhs = m.group(1).strip(), m.group(2), m.group(3).strip()
            line = _line_no(code, m.start())
            enclosing, _ = find_enclosing_function(code, m.start())
            findings.append(Finding(
                check="sizeof-type-discrim",
                path=rel,
                line=line,
                key=f"{enclosing}:{lhs}{op}{rhs}",
                message=(
                    f"in `{enclosing}`: `sizeof({lhs}) {op} sizeof({rhs})` in `if`/`if constexpr` "
                    "(distinct structs can share identical sizes — use `std::is_same_v<A, B>`)"
                ),
            ))
    return findings


# ---------------------------------------------------------------------------
# Check 7: Hot-path lookups (tt_builtin_lookup / tt_cached_builtin / LoadLibrary) & allocations
# ---------------------------------------------------------------------------

HOT_LOOKUP_FILES = {
    "src/sync.cpp",
    "src/rtl_sync.cpp",
    "src/vulkan.cpp",
}
_HOT_LOOKUP_RE = re.compile(r"\b(tt_builtin_lookup|tt_cached_builtin|LoadLibrary[AW]?|LoadLibraryEx[AW]?|tt_load_library)\s*\(")

# Functions whose bodies must NOT heap-allocate via `new`, local `std::vector<...>`, or `std::function<...>`
NO_ALLOC_FUNCTIONS: Dict[str, Set[str]] = {
    "src/sync.cpp": {
        "tt_WaitOnAddress", "tt_RtlWaitOnAddress", "tt_WakeByAddressSingle", "tt_WakeByAddressAll",
        "tt_AcquireSRWLockExclusive", "tt_ReleaseSRWLockExclusive",
        "tt_AcquireSRWLockShared", "tt_ReleaseSRWLockShared",
        "tt_TryAcquireSRWLockExclusive", "tt_TryAcquireSRWLockShared", "tt_InitializeSRWLock",
        "tt_EnterCriticalSection", "tt_LeaveCriticalSection", "tt_TryEnterCriticalSection",
        "tt_InitializeCriticalSection", "tt_InitializeCriticalSectionAndSpinCount",
        "tt_WaitForSingleObject", "tt_WaitForSingleObjectEx",
        "tt_WaitForMultipleObjects", "tt_WaitForMultipleObjectsEx",
        "wait_core", "tt_SleepConditionVariableSRW", "tt_SleepConditionVariableCS",
        "tt_SetEvent", "tt_ResetEvent", "tt_ReleaseMutex", "tt_ReleaseSemaphore",
    },
    "src/xaudio2.cpp": {
        "adpcm_decode", "run_filter", "Engine::apply_fx", "Engine::mix_to_sends",
        "Engine::process_source", "Engine::process_mix", "Engine::process_pass",
    },
    "src/xaudio2_fx.cpp": {
        "Process",
    },
    "src/xaudio2_hrtf.cpp": {
        "Process",
    },
}

# Match heap-allocating `new` (not placement `new (`), `std::function<`, or non-pointer/non-ref local `std::vector<T> name`
_HEAP_NEW_RE = re.compile(r"\bnew\s+(?!\()[A-Za-z_:]")
_STD_FUNCTION_RE = re.compile(r"\bstd::function\s*<")
_LOCAL_VECTOR_RE = re.compile(r"\bstd::vector\s*<[^;{}()<>]+>\s+(?![*&])[A-Za-z_]\w*")


def check_hot_path_alloc_or_lookup(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        in_lookup = rel in HOT_LOOKUP_FILES
        targets = NO_ALLOC_FUNCTIONS.get(rel)
        if not in_lookup and not targets:
            continue
        code = cache.stripped(rel)

        # (7a) tt_cached_builtin / LoadLibrary in hot sync / rtl_sync / vulkan files
        if in_lookup:
            for m in _HOT_LOOKUP_RE.finditer(code):
                sym = m.group(1)
                line = _line_no(code, m.start())
                enclosing, _ = find_enclosing_function(code, m.start())
                findings.append(Finding(
                    check="hot-path-alloc-or-lookup",
                    path=rel,
                    line=line,
                    key=f"{enclosing}:{sym}",
                    message=f"in `{enclosing}`: `{sym}` called in hot file `{rel}`",
                ))

        # (7b) Heap allocations in sync.cpp fast paths & XAudio2 DSP audio-thread functions
        if targets:
            code_nostr = cache.stripped_no_strings(rel)
            for fname, start_line, body in extract_function_bodies(code_nostr, targets):
                for pat, label in (
                    (_HEAP_NEW_RE, "operator new"),
                    (_STD_FUNCTION_RE, "std::function"),
                    (_LOCAL_VECTOR_RE, "local std::vector"),
                ):
                    for m in pat.finditer(body):
                        rel_line = start_line + body.count("\n", 0, m.start())
                        findings.append(Finding(
                            check="hot-path-alloc-or-lookup",
                            path=rel,
                            line=rel_line,
                            key=f"{fname}:{label}",
                            message=f"in hot/DSP function `{fname}`: `{label}` allocates on fast/audio path",
                        ))
    return findings


# ---------------------------------------------------------------------------
# Check 8: Export table nullptr tombstones & loader_builtin.cpp invariants
# ---------------------------------------------------------------------------

_TT_EXPORTS_START_RE = re.compile(r'\bTT_EXPORTS\s*\(\s*(?:"([^"]+)"|([A-Za-z_]\w*))\s*,')
_NULL_EXPORT_RE = re.compile(r'\{\s*"([^"]+)"\s*,\s*(?:nullptr|NULL|\(\s*void\s*\*\s*\)\s*0|0)\s*\}')


def check_exports_and_loader(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []

    for rel, _ in files:
        raw = cache.raw(rel)

        if rel == "src/loader_builtin.cpp":
            code = cache.stripped(rel)
            if "tt_check_exports" not in code:
                findings.append(Finding(
                    check="export-table-null-and-loader",
                    path=rel,
                    line=1,
                    key="missing-tt_check_exports",
                    message="src/loader_builtin.cpp missing `tt_check_exports` duplicate-export guard",
                ))
            if "ntdll_has_zw_alias" not in code and 'strncmp(func, "Zw", 2)' not in code:
                findings.append(Finding(
                    check="export-table-null-and-loader",
                    path=rel,
                    line=1,
                    key="missing-zw-synthesis",
                    message="src/loader_builtin.cpp missing ntdll `Zw*` -> `Nt*` alias synthesis",
                ))

        if "TT_EXPORTS" not in raw:
            continue
        if "nullptr" not in raw and "NULL" not in raw and "0" not in raw:
            continue
        code = cache.stripped(rel)
        macros = dict(re.findall(r'#\s*define\s+(\w+)\s+"([^"]+)"', code))
        for m in _TT_EXPORTS_START_RE.finditer(code):
            dll = (m.group(1) or macros.get(m.group(2), "")).lower()
            if dll.endswith(".dll"):
                dll = dll[:-4]
            open_paren = code.find("(", m.start())
            end = _extract_balanced_parens(code, open_paren)
            blk = code[m.start():end]
            if "nullptr" not in blk and "NULL" not in blk and "0" not in blk:
                continue
            for nm in _NULL_EXPORT_RE.finditer(blk):
                exp_name = nm.group(1)
                if (rel, dll, exp_name) in EXPORT_TOMBSTONE_ALLOWLIST:
                    continue
                line = _line_no(code, m.start() + nm.start())
                findings.append(Finding(
                    check="export-table-null-and-loader",
                    path=rel,
                    line=line,
                    key=f"{dll}!{exp_name}",
                    message=(
                        f"null function pointer in TT_EXPORTS({dll!r}): `{exp_name}` "
                        "(only explicitly allowlisted tombstones may register nullptr)"
                    ),
                ))

    return findings


# ---------------------------------------------------------------------------
# Check 9: No Linux scheduling/priority mutations in Windows priority/MMCSS APIs
# ---------------------------------------------------------------------------

WIN_SCHED_FILES = {
    "src/process_thread.cpp",
    "src/avrt.cpp",
    "src/ntdll.cpp",
    "src/kernel32.cpp",
}
_LINUX_SCHED_SYM_RE = re.compile(r"\b(setpriority|sched_setscheduler|SYS_ioprio_set)\b")
_RTKIT_METHOD_RE = re.compile(r'"(MakeThreadRealtime(?:WithPID)?|MakeThreadHighPriority(?:WithPID)?)"')


def check_no_win_linux_sched(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if rel not in WIN_SCHED_FILES:
            continue
        raw = cache.raw(rel)
        if not (
            "setpriority" in raw
            or "sched_setscheduler" in raw
            or "SYS_ioprio_set" in raw
            or "MakeThreadRealtime" in raw
            or "MakeThreadHighPriority" in raw
        ):
            continue
        code = cache.stripped(rel)
        nostr = cache.stripped_no_strings(rel)
        for m in _LINUX_SCHED_SYM_RE.finditer(nostr):
            sym = m.group(1)
            line = _line_no(code, m.start())
            enclosing, _ = find_enclosing_function(code, m.start())
            findings.append(Finding(
                check="no-win-linux-sched",
                path=rel,
                line=line,
                key=f"{enclosing}:{sym}",
                message=(
                    f"in `{enclosing}`: `{sym}` alters Linux thread scheduling from a Windows priority/MMCSS API "
                    "(record Windows state only; leave Linux nice/scheduling to host OS / ananicy-cpp / scx_elara)"
                ),
            ))
        for m in _RTKIT_METHOD_RE.finditer(code):
            method = m.group(1)
            line = _line_no(code, m.start())
            enclosing, _ = find_enclosing_function(code, m.start())
            findings.append(Finding(
                check="no-win-linux-sched",
                path=rel,
                line=line,
                key=f"{enclosing}:{method}",
                message=(
                    f"in `{enclosing}`: rtkit/portal method `{method}` alters Linux thread scheduling from a Windows priority/MMCSS API "
                    "(record Windows state only; leave Linux nice/scheduling to host OS / ananicy-cpp / scx_elara)"
                ),
            ))
    return findings


# ---------------------------------------------------------------------------
# Check 10: Anonymous-namespace COM / WinRT interfaces (GCC IPA devirt hazard)
# ---------------------------------------------------------------------------

_ANON_NS_RE = re.compile(r"\bnamespace\s*\{")
_ANON_CLASS_RE = re.compile(r"\b(?:struct|class)\s+([A-Za-z_]\w*)(?:\s+final)?\s*(?::\s*([^{;]*))?\{")
_VIRT_DECL_RE = re.compile(r"\bvirtual\b")
_WINAPI_CALLCONV_RE = re.compile(r"\b(?:WINAPI|__stdcall|STDMETHODCALLTYPE)\b")
_OVERRIDE_KW_RE = re.compile(r"\boverride\b")
_COM_DIRECT_BASE_RE = re.compile(r"\b(?:tt::)?(?:IUnknown|IInspectable|IDispatch|IActivationFactory)\b")
_TT_COM_WRAPPER_RE = re.compile(r"\b(?:tt::)?Com\s*<[^>]*>")


def _extract_balanced_braces(text: str, open_idx: int) -> int:
    """Given index of '{' in comment/string-stripped code, return index right after matching '}'."""
    i = open_idx + 1
    n = len(text)
    depth = 1
    while i < n and depth > 0:
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        i += 1
    return i


def _flatten_class_top_level(class_body: str) -> str:
    """Keep only depth-1 member declarations of a `{ ... }` class body, replacing nested `{ ... }` with `;`."""
    out: List[str] = []
    depth = 0
    for ch in class_body:
        if ch == "{":
            depth += 1
            if depth == 2:
                out.append(";")
        elif ch == "}":
            depth -= 1
        elif depth == 1:
            out.append(ch)
    return "".join(out)


def check_anon_ns_com_interface(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        raw = cache.raw(rel)
        if "namespace" not in raw:
            continue
        if (
            "virtual" not in raw
            and "IUnknown" not in raw
            and "IInspectable" not in raw
            and "IDispatch" not in raw
            and "IActivationFactory" not in raw
        ):
            continue
        code = cache.stripped_no_strings(rel)
        pos_ns = 0
        while True:
            nm = _ANON_NS_RE.search(code, pos_ns)
            if not nm:
                break
            ns_open = nm.end() - 1
            ns_end = _extract_balanced_braces(code, ns_open)
            ns_body = code[ns_open:ns_end]
            pos_ns = ns_end

            # Collect all struct/class definitions inside this anonymous namespace
            classes: List[Tuple[str, str, int, str]] = []
            cpos = 1
            while cpos < len(ns_body):
                cm = _ANON_CLASS_RE.search(ns_body, cpos)
                if not cm:
                    break
                cname = cm.group(1)
                bases = cm.group(2) or ""
                bopen = cm.end() - 1
                bclose = _extract_balanced_braces(ns_body, bopen)
                top_s = _flatten_class_top_level(ns_body[bopen:bclose])
                line = _line_no(code, ns_open + cm.start())
                classes.append((cname, bases, line, top_s))
                cpos = cm.end()

            flagged: Dict[str, Tuple[int, str]] = {}
            for cname, bases, line, top_s in classes:
                decls = top_s.split(";")
                has_non_ovr_winapi_virt = False
                has_non_ovr_any_virt = False
                for d in decls:
                    if not _VIRT_DECL_RE.search(d):
                        continue
                    if _OVERRIDE_KW_RE.search(d):
                        continue
                    # Ignore virtual destructors (~Name)
                    if re.search(r"~\s*" + re.escape(cname) + r"\b", d):
                        continue
                    has_non_ovr_any_virt = True
                    if _WINAPI_CALLCONV_RE.search(d):
                        has_non_ovr_winapi_virt = True
                        break
                bases_no_com = _TT_COM_WRAPPER_RE.sub("", bases)
                has_direct_com_base = bool(_COM_DIRECT_BASE_RE.search(bases_no_com))
                if has_non_ovr_winapi_virt:
                    flagged[cname] = (
                        line,
                        f"COM/WinRT interface `{cname}` declares `virtual ... WINAPI` inside anonymous namespace "
                        "(move to a named external-linkage namespace to prevent GCC `-O2` IPA devirtualization)",
                    )
                elif has_direct_com_base and has_non_ovr_any_virt:
                    flagged[cname] = (
                        line,
                        f"COM/WinRT interface `{cname}` derives from IUnknown/IDispatch/IInspectable and declares `virtual` methods inside anonymous namespace "
                        "(move to a named external-linkage namespace to prevent GCC `-O2` IPA devirtualization)",
                    )

            # Transitive check: empty derived interfaces inheriting from a flagged anon-ns COM interface
            changed = True
            while changed:
                changed = False
                for cname, bases, line, _ in classes:
                    if cname in flagged or not bases:
                        continue
                    for parent in list(flagged.keys()):
                        if re.search(rf"\b{re.escape(parent)}\b", bases):
                            flagged[cname] = (
                                line,
                                f"COM/WinRT interface `{cname}` derives from anonymous-namespace COM interface `{parent}` "
                                "(move both to a named external-linkage namespace)",
                            )
                            changed = True
                            break

            for cname, (line, msg) in flagged.items():
                findings.append(Finding(
                    check="anon-ns-com-interface",
                    path=rel,
                    line=line,
                    key=cname,
                    message=msg,
                ))
    return findings


# ---------------------------------------------------------------------------
# Baseline matching & runner
# ---------------------------------------------------------------------------

def apply_source_baseline(findings: List[Finding]) -> Tuple[List[Finding], List[Finding], List[Tuple[str, str, str]]]:
    """Partition findings into (violations, baselined_hits, unused_baseline_keys)."""
    used_keys: Set[Tuple[str, str, str]] = set()
    violations: List[Finding] = []
    baselined: List[Finding] = []

    for f in findings:
        if f.baselined:
            baselined.append(f)
            continue
        bkey = (f.check, f.path, f.key)
        if bkey in SOURCE_BASELINE:
            f.baselined = True
            f.baseline_note = SOURCE_BASELINE[bkey]
            used_keys.add(bkey)
            baselined.append(f)
        else:
            violations.append(f)

    stale = sorted(k for k in SOURCE_BASELINE.keys() if k not in used_keys)
    return violations, baselined, stale


def run_audit(
    root: str,
    obj_dir: Optional[str],
    explicit_obj: bool,
    apply_baseline: bool = True,
) -> Tuple[List[Finding], List[Finding], List[Tuple[str, str, str]], List[str]]:
    files = collect_source_files(root)
    cache = CodeCache(files)

    all_findings: List[Finding] = []
    notes: List[str] = []

    if obj_dir is not None:
        xmm_findings, xmm_notes = check_xmm_and_canary(obj_dir, explicit_obj)
        all_findings.extend(xmm_findings)
        notes.extend(xmm_notes)

    all_findings.extend(check_cond_monotonic(files, cache))
    all_findings.extend(check_hot_process_vm_probe(files, cache))
    all_findings.extend(check_inline_asm_call(files, cache))
    all_findings.extend(check_raw_wndproc_compare(files, cache))
    all_findings.extend(check_sizeof_type_discrim(files, cache))
    all_findings.extend(check_hot_path_alloc_or_lookup(files, cache))
    all_findings.extend(check_exports_and_loader(files, cache))
    all_findings.extend(check_no_win_linux_sched(files, cache))
    all_findings.extend(check_anon_ns_com_interface(files, cache))

    if apply_baseline:
        violations, baselined, stale = apply_source_baseline(all_findings)
    else:
        violations = all_findings
        baselined = []
        stale = []
    return violations, baselined, stale, notes


# ---------------------------------------------------------------------------
# Built-in self-test (proves every check catches real violations & passes clean code)
# ---------------------------------------------------------------------------

def _write(base: str, rel: str, content: str) -> None:
    p = os.path.join(base, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(content)


def run_self_test() -> int:
    print("Running tools/audit_guardrails.py --self-test ...")
    failures: List[str] = []

    def expect(cond: bool, desc: str) -> None:
        if cond:
            print(f"  [PASS] {desc}")
        else:
            print(f"  [FAIL] {desc}")
            failures.append(desc)

    with tempfile.TemporaryDirectory(prefix="titania_guardrails_test_") as tmp:
        # 1. Clean tree: must produce 0 findings across all static checks
        clean_root = os.path.join(tmp, "clean")
        _write(clean_root, "src/loader_builtin.cpp",
               'int tt_check_exports(void) { return 0; }\n'
               'void *lookup(const char *func) { if (!strncmp(func, "Zw", 2)) return nullptr; return nullptr; }\n')
        _write(clean_root, "src/good_cond.cpp",
               'void good_wait(pthread_cond_t *c, pthread_mutex_t *m) {\n'
               '    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);\n'
               '    pthread_cond_clockwait(c, m, CLOCK_MONOTONIC, &ts);\n'
               '}\n'
               'void good_rt_with_mono_elapsed(pthread_cond_t *c, pthread_mutex_t *m) {\n'
               '    struct timespec t0, dl; clock_gettime(CLOCK_MONOTONIC, &t0);\n'
               '    clock_gettime(CLOCK_REALTIME, &dl);\n'
               '    if (pthread_cond_timedwait(c, m, &dl) == ETIMEDOUT) return;\n'
               '}\n')
        _write(clean_root, "src/sync.cpp",
               'static WINAPI BOOL tt_WaitOnAddress(volatile void *a, void *c, SIZE_T s, DWORD ms) {\n'
               '    uint32_t v; if (!tt_peek_u32(a, &v)) return FALSE;\n'
               '    return TRUE;\n'
               '}\n')
        _write(clean_root, "src/good_asm.cpp",
               '[[gnu::noinline, gnu::noipa]] void good_cb(void *p) {\n'
               '    __asm__ volatile("pushl 4(%0)\\n\\tcall *(%0)" :: "D"(p) : "eax", "ecx", "edx", "memory", "cc");\n'
               '}\n')
        _write(clean_root, "src/user32_xlate.cpp",
               'bool tt_user32::runtime_takes_unicode(const void *p) {\n'
               '    if (p == tt_defdlgproc_w) return true;\n'
               '    return p == base_defprocs.wide[0];\n'
               '}\n')
        _write(clean_root, "src/cursoricon.cpp",
               'template <class E> void parse(E *e) {\n'
               '    if constexpr (std::is_same_v<E, grpcursorentry>) { (void)e; }\n'
               '}\n')
        _write(clean_root, "src/xaudio2.cpp",
               'void Engine::process_pass(float *out, UINT32 frames) {\n'
               '    std::vector<float> *mbuf = v ? &v->a : &v->b;\n'
               '    tt_log("xaudio2: new voice ready\\n");\n'
               '    (void)out; (void)frames; (void)mbuf;\n'
               '}\n'
               'std::vector<float> *Engine::process_mix(Voice *v) {\n'
               '    std::vector<float> *buf = &v->in; return buf;\n'
               '}\n')
        _write(clean_root, "src/good_exports.cpp",
               'TT_EXPORTS("kernel32", good_tab, TT_X(Foo), { "Bar", (void *)tt_Bar })\n')
        _write(clean_root, "src/process_thread.cpp",
               '/* Do not call setpriority or sched_setscheduler here */\n'
               'static void apply_thread(int prio) { (void)prio; }\n')
        _write(clean_root, "src/good_com.cpp",
               'namespace tt_good_com {\n'
               'struct IGoodCom : tt::IUnknown {\n'
               '    virtual HRESULT WINAPI Ping() = 0;\n'
               '};\n'
               '}\n'
               'namespace {\n'
               'struct InternalJob {\n'
               '    virtual ~InternalJob() = default;\n'
               '    virtual void run() = 0;\n'
               '};\n'
               'struct GoodImpl final : tt_good_com::IGoodCom {\n'
               '    HRESULT WINAPI Ping() override { return 0; }\n'
               '};\n'
               '}\n')

        v, _, _, _ = run_audit(clean_root, None, False, apply_baseline=False)
        expect(len(v) == 0, f"clean synthetic tree (incl. M4 string literal & H3 dual-clock RT wait) has 0 findings (got {len(v)}: {[f.check for f in v]})")

        # 2. Violation per static check (checks 2..8 + H1/H2/H3/M2/M3/L3/L4 regressions)
        bad_root = os.path.join(tmp, "bad")
        _write(bad_root, "src/loader_builtin.cpp",
               'int tt_check_exports(void) { return 0; }\n'
               'void *lookup(const char *func) { if (!strncmp(func, "Zw", 2)) return nullptr; return nullptr; }\n')
        # Check 2 violation (H3: greedy capture on `if (pthread_cond_timedwait(...) == ETIMEDOUT)` + both clocks in function)
        _write(bad_root, "src/bad_cond.cpp",
               'void bad_wait(pthread_cond_t *c, pthread_mutex_t *m) {\n'
               '    struct timespec wall, ts; clock_gettime(CLOCK_REALTIME, &wall);\n'
               '    clock_gettime(CLOCK_MONOTONIC, &ts);\n'
               '    if (pthread_cond_timedwait(c, m, &ts) == ETIMEDOUT) return;\n'
               '}\n')
        # Check 3 violation
        _write(bad_root, "src/user32_msg.cpp",
               'void bad_msg(void *p) { if (!tt_mem_writable(p, 16)) return; }\n')
        # Check 4 violation (H1: \n\tcall inside single string literal; M3: __volatile__ + preceding noinline/noipa function must not leak)
        _write(bad_root, "src/bad_asm.cpp",
               '[[gnu::noinline, gnu::noipa]] void prev_ok() {}\n'
               'void bad_cb(void *p) {\n'
               '    __asm__ __volatile__("pushl 4(%0)\\n\\tcall *(%0)\\n\\t" :: "D"(p) : "eax", "ecx", "edx", "cc");\n'
               '}\n')
        # Check 5 violation
        _write(bad_root, "src/bad_wndproc.cpp",
               'bool bad_cmp(const void *p) { return p == tt_defdlgproc_w; }\n')
        # Check 6 violations (both if constexpr == and L3 no-space if(... != ...))
        _write(bad_root, "src/bad_sizeof.cpp",
               'template <class E> void bad_tmpl() {\n'
               '    if constexpr (sizeof(E) == sizeof(grpcursorentry)) {}\n'
               '    if(sizeof(E) != sizeof(grpiconentry)) {}\n'
               '}\n')
        # Check 7a + 7b violations (L4 tt_builtin_lookup + H2 pointer-returning Engine::process_mix)
        _write(bad_root, "src/sync.cpp",
               'static WINAPI BOOL tt_WaitOnAddress(volatile void *a, void *c, SIZE_T s, DWORD ms) {\n'
               '    static void *slot; auto fn = tt_cached_builtin(&slot, "kernel32", "Foo");\n'
               '    auto fn2 = tt_builtin_lookup("kernel32", "Bar");\n'
               '    std::vector<int> tmp(4);\n'
               '    return fn != nullptr && fn2 != nullptr && !tmp.empty();\n'
               '}\n')
        _write(bad_root, "src/xaudio2.cpp",
               'void Engine::process_pass(float *out, UINT32 frames) {\n'
               '    int *p = new int[4]; (void)p; (void)out; (void)frames;\n'
               '}\n'
               'std::vector<float> *Engine::process_mix(Voice *v) {\n'
               '    std::vector<float> scratch(64); (void)v; return nullptr;\n'
               '}\n')
        # Check 8 violations (both nullptr and M2 `(void *)0`)
        _write(bad_root, "src/bad_exports.cpp",
               'TT_EXPORTS("kernel32", bad_tab, { "OopsNull", nullptr })\n')
        _write(bad_root, "src/bad_exports_zero.cpp",
               'TT_EXPORTS("kernel32", bad_tab2, { "OopsZero", (void *)0 })\n')
        # Check 9 violations (Linux scheduling mutations in process_thread.cpp / avrt.cpp)
        _write(bad_root, "src/process_thread.cpp",
               'static void bad_prio(int tid) {\n'
               '    setpriority(0, tid, 0);\n'
               '    syscall(SYS_ioprio_set, 1, tid, 0);\n'
               '}\n')
        _write(bad_root, "src/avrt.cpp",
               'static void bad_mmcss(int tid) {\n'
               '    sched_setscheduler(tid, 0, nullptr);\n'
               '    const char *m = "MakeThreadRealtime";\n'
               '    (void)m;\n'
               '}\n')
        # Check 10 violations (anon-ns COM interface, final COM class, and transitive derived interface)
        _write(bad_root, "src/bad_com.cpp",
               'namespace {\n'
               'struct IBadCom : tt::IUnknown {\n'
               '    virtual HRESULT WINAPI Foo() = 0;\n'
               '};\n'
               'struct IBadDerived : IBadCom {};\n'
               'struct BadFinal final : tt::Com<BadFinal, tt::IUnknown> {\n'
               '    virtual HRESULT WINAPI Next() { return 0; }\n'
               '};\n'
               '}\n')

        bv, _, _, _ = run_audit(bad_root, None, False, apply_baseline=False)
        by_check: Dict[str, List[Finding]] = {}
        for f in bv:
            by_check.setdefault(f.check, []).append(f)

        expect(len(by_check.get("cond-monotonic-timedwait", [])) == 1, "check 2 (H3) catches CLOCK_MONOTONIC + if (pthread_cond_timedwait(...) == ETIMEDOUT) even with CLOCK_REALTIME in same func")
        expect(len(by_check.get("hot-process-vm-probe", [])) == 1, "check 3 catches tt_mem_writable in hot user32_msg.cpp")
        c4 = by_check.get("inline-asm-call-clobbers", [])
        expect(
            len(c4) == 1
            and '"memory" clobber' in c4[0].message
            and "noinline" in c4[0].message
            and "noipa" in c4[0].message,
            f"check 4 (H1+M3) catches \\n\\tcall + __volatile__ without inheriting prior func's noinline/noipa (got: {[f.message for f in c4]})",
        )
        expect(len(by_check.get("raw-wndproc-compare", [])) == 1, "check 5 catches raw WNDPROC == tt_defdlgproc_w")
        c6 = by_check.get("sizeof-type-discrim", [])
        expect(
            len(c6) == 2
            and any("==" in f.message for f in c6)
            and any("!=" in f.message for f in c6),
            f"check 6 (L3) catches both `if constexpr (sizeof == sizeof)` and `if(sizeof != sizeof)` with accurate op (got {len(c6)})",
        )
        c7 = by_check.get("hot-path-alloc-or-lookup", [])
        expect(
            any("tt_cached_builtin" in f.message for f in c7)
            and any("tt_builtin_lookup" in f.message for f in c7)
            and any("local std::vector" in f.message and "tt_WaitOnAddress" in f.message for f in c7)
            and any("operator new" in f.message and "Engine::process_pass" in f.message for f in c7)
            and any("local std::vector" in f.message and "Engine::process_mix" in f.message for f in c7),
            f"check 7 (H2+L4) catches tt_cached_builtin, tt_builtin_lookup, sync.cpp vector, process_pass new, and pointer-returning Engine::process_mix vector (got {[f.message for f in c7]})",
        )
        c8 = by_check.get("export-table-null-and-loader", [])
        expect(
            len(c8) == 2
            and any("OopsNull" in f.message for f in c8)
            and any("OopsZero" in f.message for f in c8),
            f"check 8 (M2) catches both nullptr and `(void *)0` in TT_EXPORTS (got {len(c8)})",
        )
        c9 = by_check.get("no-win-linux-sched", [])
        expect(
            len(c9) == 4
            and any("setpriority" in f.message for f in c9)
            and any("SYS_ioprio_set" in f.message for f in c9)
            and any("sched_setscheduler" in f.message for f in c9)
            and any("MakeThreadRealtime" in f.message for f in c9),
            f"check 9 catches setpriority, SYS_ioprio_set, sched_setscheduler, and MakeThreadRealtime (got {len(c9)})",
        )
        c10 = by_check.get("anon-ns-com-interface", [])
        expect(
            len(c10) == 3
            and any("IBadCom" in f.message for f in c10)
            and any("IBadDerived" in f.message for f in c10)
            and any("BadFinal" in f.message for f in c10),
            f"check 10 catches anon-ns COM interface, transitive derived interface, and final COM class (got {[f.message for f in c10]})",
        )

        # Unit check for L1 canonical symbol normalization & H2 nested __attribute__
        expect(_canonical_sym_name("(anonymous namespace)::wait_core(int)") == "wait_core", "L1 _canonical_sym_name strips (anonymous namespace)::")
        nested_code = '__attribute__((regparm(2), noinline)) void *helper_fn(int x) {\n    return 0;\n}\n'
        expect(find_enclosing_function(nested_code, nested_code.index("return"))[0] == "helper_fn", "H2 _FUNC_HEADER_RE matches pointer return + nested __attribute__((regparm(2)))")

        # 3. Check 1 (ELF/objdump XMM6-15 spill + stack canary + L1 missing enforced symbol detection) using gcc if available
        gcc = shutil.which("g++") or shutil.which("gcc")
        if gcc and shutil.which("objdump"):
            obj_dir = os.path.join(tmp, "obj")
            os.makedirs(obj_dir, exist_ok=True)
            # Compile a synthetic sync.o with a clean ms_abi leaf AND a regressing ms_abi symbol
            # that calls an external SysV function (forcing XMM6-15 spills) and has a stack array (forcing stack canary).
            src_c = os.path.join(tmp, "syn_sync.cpp")
            obj_o = os.path.join(obj_dir, "sync.o")
            with open(src_c, "w", encoding="utf-8") as f:
                f.write(
                    'extern "C" void ext_sysv_fn(char *buf);\n'
                    'extern "C" __attribute__((ms_abi, no_stack_protector)) int tt_WakeByAddressSingle(void *p) {\n'
                    '    return p != 0;\n'
                    '}\n'
                    'extern "C" __attribute__((ms_abi)) int tt_WaitOnAddress(void *p) {\n'
                    '    char buf[64];\n'
                    '    ext_sysv_fn(buf);\n'
                    '    return buf[0] + (p != 0);\n'
                    '}\n'
                )
            p = subprocess.run(
                [gcc, "-O2", "-fstack-protector-strong", "-c", src_c, "-o", obj_o],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
            )
            if p.returncode == 0:
                xmm_f, _ = check_xmm_and_canary(obj_dir, explicit_obj=True, allow_missing=True)
                expect(
                    len(xmm_f) == 1
                    and xmm_f[0].key == "sync.o:tt_WaitOnAddress"
                    and "XMM6-15 spill" in xmm_f[0].message
                    and "__stack_chk_fail" in xmm_f[0].message,
                    f"check 1 catches XMM6-15 spills + __stack_chk_fail in tt_WaitOnAddress while passing clean tt_WakeByAddressSingle (got: {[x.message for x in xmm_f]})",
                )
                xmm_strict, _ = check_xmm_and_canary(obj_dir, explicit_obj=True, allow_missing=False)
                expect(
                    any(x.key.endswith(":missing") for x in xmm_strict),
                    "check 1 (L1) reports missing XMM_ENFORCED symbols when allow_missing=False",
                )
            else:
                print(f"  [SKIP] check 1 synthetic compile failed: {p.stderr.strip()}")
        else:
            print("  [SKIP] check 1 synthetic ELF test (gcc/objdump unavailable)")

    if failures:
        print(f"SELF-TEST FAILED ({len(failures)} failure(s))")
        return 1
    print("SELF-TEST PASSED (all guardrail checks verified)")
    return 0


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Titania mechanical regression guardrails.")
    ap.add_argument("--root", default=None, help="Repository root (default: parent of tools/)")
    ap.add_argument("--obj", default=None, help="Build directory with x86_64 .o files (auto-detects build/ if build/sync.o exists)")
    ap.add_argument("--no-obj", action="store_true", help="Skip ELF/disassembly checks even if build/sync.o exists")
    ap.add_argument("--strict", action="store_true", help="Also display known baseline-allowlisted items and stale-baseline hints")
    ap.add_argument("--self-test", action="store_true", help="Run synthetic unit self-tests in /tmp and exit")
    args = ap.parse_args(argv)

    if args.self_test:
        return run_self_test()

    t0 = time.monotonic()
    root = os.path.abspath(args.root) if args.root else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    obj_dir: Optional[str] = None
    explicit_obj = False
    if not args.no_obj:
        if args.obj:
            obj_dir = args.obj if os.path.isabs(args.obj) else os.path.join(root, args.obj)
            explicit_obj = True
        else:
            auto = os.path.join(root, "build")
            if os.path.isfile(os.path.join(auto, "sync.o")):
                obj_dir = auto

    violations, baselined, stale, notes = run_audit(root, obj_dir, explicit_obj, apply_baseline=True)
    elapsed = time.monotonic() - t0

    if violations:
        print(f"FAIL: {len(violations)} new guardrail violation(s) found ({elapsed:.2f}s):")
        for f in violations:
            loc = f"{f.path}:{f.line}" if f.line else f.path
            print(f"  [{f.check}] {loc}: {f.message}")
    else:
        obj_label = os.path.relpath(obj_dir, root) if obj_dir else "none (static only)"
        print(
            f"OK: 0 new guardrail violations "
            f"({len(baselined)} tracked baseline item(s), obj={obj_label}, {elapsed:.2f}s)"
        )

    if args.strict:
        if baselined:
            print(f"\nBaseline-allowlisted items ({len(baselined)}):")
            for f in baselined:
                loc = f"{f.path}:{f.line}" if f.line else f.path
                note = f" -- {f.baseline_note}" if f.baseline_note else ""
                print(f"  [BASELINE {f.check}] {loc}: {f.message}{note}")
        if stale:
            print(f"\nStale source baseline entries ready to remove ({len(stale)}):")
            for chk, path, key in stale:
                print(f"  [STALE] ({chk}, {path}, {key})")
        if notes:
            print("\nNotes:")
            for n in notes:
                print(f"  - {n}")

    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
