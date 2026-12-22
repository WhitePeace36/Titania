#!/usr/bin/env python3
"""Audit Titania's builtin exports against Wine upstream .spec files.

Checks across the entire codebase (both x86_64 and i386):
  (a) Cross-DLL forwarder gaps: DLL A exports Foo (real implementation in Titania),
      Wine's .spec forwards A!Foo -> B!Bar (including user32/gdi32 -> win32u NtUser*/NtGdi*),
      yet B!Bar is not resolved as a real export in Titania (plus reverse gaps where
      B!Bar is implemented and A!Foo is missing).
  (b) ntdll Nt* exports missing Zw* aliases on x64 or i386 (and bogus Zw* for NtCurrentTeb
      / NtGetTickCount which have no Zw* on Windows).
  (c) Single-sided A/W pairs in core DLLs (user32, kernel32, advapi32, gdi32, shell32)
      where Windows/Wine exports both FooA and FooW and Titania only exports one.
  (d) Missing ordinal exports for implemented functions: implemented DLL exports in
      Titania that have a numeric ordinal in Wine's .spec (including -noname ordinals)
      yet lack an ordinal mapping in src/ordinals.inc or a direct "#N" entry in TT_EXPORTS.

Queries build/titania --resolve and build32/titania --resolve inside bwrap by default
(with PIPEWIRE_REMOTE=titania-no-such-server), and inspects src/syscall.cpp so unimplemented
win32u stubs are not mistaken for real exports. `--section ord` runs purely statically
without requiring a built runtime binary.

usage: tools/audit_exports.py [--wine-dlls DIR] [--titania BIN] [--titania32 BIN]
                              [--output FILE] [--no-bwrap] [--section {all,fwd,zw,aw,ord}]
"""

import argparse
import glob
import os
import re
import shutil
import subprocess
import sys
from collections import defaultdict

DEFAULT_WINE_DLLS = os.environ.get(
    "WINE_DLLS", os.path.expanduser("~/Projects/titania-deps/wine-upstream/src/dlls")
)
CORE_AW_DLLS = ("user32", "kernel32", "advapi32", "gdi32", "shell32")
NO_ZW_NT_EXPORTS = frozenset(("NtCurrentTeb", "NtGetTickCount"))

# Fallback builtins handled in builtin_group() outside builtins[] ({dll: group})
EXTRA_BUILTINS = {
    "ucrtbase": "msvcrt",
    "msvcrt20": "msvcrt",
    "msvcrt40": "msvcrt",
    "msvcr70": "msvcrt",
    "msvcr71": "msvcrt",
    "mscoree": "mscoree",
    "fusion": "fusion",
    "gameinput": "gameinput",
    "d3dcompiler_47": "d3dcompiler",
    "d3dcompiler_46": "d3dcompiler",
    "dinput8": "dinput8",
    "dinput": "dinput8",
    "ddraw": "ddraw",
    "ddraw_": "ddraw",
    "gdiplus": "gdiplus",
    "xaudio2_8": "xaudio2_8",
    "xaudio2_9": "xaudio2_9",
    "xaudio2_9redist": "xaudio2_9redist",
    "hrtfapo": "hrtfapo",
    "dstorage": "dstorage",
    "dstoragecore": "dstoragecore",
    "nvcuda": "nvcuda",
    "directml": "directml",
}

SPEC_LINE_RE = re.compile(r"^\s*(?:\d+|@)\s+(\S+)\s+(.*)$")
SPEC_ORD_LINE_RE = re.compile(r"^\s*(\d+)\s+(\S+)\s+(.*)$")
SPEC_BODY_RE = re.compile(r"^([\w$@?.]+)(?:\s*\(([^)]*)\))?(?:\s+([^#\s]+))?")
_COMMENT_OR_STR_RE = re.compile(
    r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
    re.DOTALL,
)


def strip_c_comments(text):
    """Strip C/C++ comments while preserving string/char literals and newlines."""
    def _repl(m):
        s = m.group(0)
        if s[0] != "/":
            return s
        if s[1] == "/" or "\n" not in s:
            return " " * len(s)
        return "\n".join(" " * len(p) for p in s.split("\n"))
    return _COMMENT_OR_STR_RE.sub(_repl, text)


def extract_balanced_parens(text, open_idx):
    """Given index of '(', return index right after matching ')' (string-literal safe)."""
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
            if ch in ('"', "'"):
                in_str = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
        i += 1
    return i


def repo_root():
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def arch_matches(flags, arch):
    """Return True if Wine .spec flags include arch ('x86_64' or 'i386')."""
    if "-i386" in flags and arch != "i386":
        return False
    arch_flags = [f[6:] for f in flags if f.startswith("-arch=")]
    if not arch_flags:
        return True
    pos_tokens = {"x86_64", "win64"} if arch == "x86_64" else {"i386", "win32"}
    for spec in arch_flags:
        parts = [p.strip() for p in spec.split(",") if p.strip()]
        neg = [p[1:] for p in parts if p.startswith("!")]
        pos = [p for p in parts if not p.startswith("!")]
        if any(n in pos_tokens for n in neg):
            return False
        if pos and not any(p in pos_tokens for p in pos):
            return False
    return True


def is_wine_internal(name):
    return (
        name.startswith("wine_")
        or name.startswith("__wine_")
        or name.startswith("wglWine")
    )


def normalize_dll(dll):
    d = dll.lower()
    if d.endswith(".dll"):
        d = d[:-4]
    return d


def find_spec_path(wine_dlls, dll):
    candidates = [
        os.path.join(wine_dlls, dll, f"{dll}.spec"),
        os.path.join(wine_dlls, f"{dll}.dll", f"{dll}.spec"),
        os.path.join(wine_dlls, f"{dll}.drv", f"{dll}.drv.spec"),
        os.path.join(wine_dlls, dll, f"{dll.split('.')[0]}.spec"),
    ]
    if "." in dll:
        base = dll.split(".")[0]
        candidates.append(os.path.join(wine_dlls, f"{base}.drv", f"{base}.drv.spec"))
    for p in candidates:
        if os.path.isfile(p):
            return p
    return None


def parse_spec(spec_path, dll, win32u_exports=None):
    """Parse a Wine .spec file.

    Returns list of dicts:
      {dll, name, kind, flags, args, target_dll, target_func, arches, raw}
    """
    entries = []
    if not spec_path or not os.path.isfile(spec_path):
        return entries
    with open(spec_path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            m = SPEC_LINE_RE.match(s)
            if not m:
                continue
            kind, rest = m.group(1), m.group(2)
            if kind == "stub":
                continue
            flags = []
            while rest.startswith("-"):
                sp = rest.split(None, 1)
                flags.append(sp[0])
                rest = sp[1] if len(sp) > 1 else ""
            if "-noname" in flags:
                continue
            m2 = SPEC_BODY_RE.match(rest)
            if not m2:
                continue
            name, args, target = m2.group(1), m2.group(2), m2.group(3)
            if name == "@" or is_wine_internal(name):
                continue
            arches = tuple(a for a in ("x86_64", "i386") if arch_matches(flags, a))
            if not arches:
                continue
            target_dll = None
            target_func = None
            if target:
                if "." in target:
                    tdll, tfunc = target.rsplit(".", 1)
                    tdll_low = tdll.lower()
                    # Skip 16-bit and kernel-driver targets
                    if tdll_low.endswith("16") or tdll_low in ("ntoskrnl.exe", "hal"):
                        pass
                    elif not tfunc.startswith("#") and not is_wine_internal(tfunc):
                        target_dll = normalize_dll(tdll_low)
                        target_func = tfunc
                elif dll in ("user32", "gdi32") and win32u_exports is not None:
                    if target in win32u_exports and (
                        target.startswith("NtUser") or target.startswith("NtGdi")
                    ):
                        target_dll = "win32u"
                        target_func = target
            entries.append({
                "dll": dll,
                "name": name,
                "kind": kind,
                "flags": flags,
                "args": args if args is not None else "",
                "target_dll": target_dll,
                "target_func": target_func,
                "arches": arches,
                "raw": s,
            })
    return entries


def parse_spec_ordinals(spec_path, dll):
    """Parse numeric-ordinal entries from a Wine .spec file (including -noname).

    Returns list of dicts:
      {dll, ordinal, name, kind, flags, args, arches, noname, raw}
    """
    entries = []
    if not spec_path or not os.path.isfile(spec_path):
        return entries
    with open(spec_path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            m = SPEC_ORD_LINE_RE.match(s)
            if not m:
                continue
            ordinal = int(m.group(1))
            kind, rest = m.group(2), m.group(3)
            flags = []
            while rest.startswith("-"):
                sp = rest.split(None, 1)
                flags.append(sp[0])
                rest = sp[1] if len(sp) > 1 else ""
            m2 = SPEC_BODY_RE.match(rest)
            if not m2:
                continue
            name, args, target = m2.group(1), m2.group(2), m2.group(3)
            if name == "@":
                if target and "." not in target and not is_wine_internal(target):
                    name = target
                else:
                    continue
            if is_wine_internal(name):
                continue
            arches = tuple(a for a in ("x86_64", "i386") if arch_matches(flags, a))
            if not arches:
                continue
            entries.append({
                "dll": dll,
                "ordinal": ordinal,
                "name": name,
                "kind": kind,
                "flags": flags,
                "args": args if args is not None else "",
                "arches": arches,
                "noname": "-noname" in flags,
                "raw": s,
            })
    return entries


def parse_titania_ordinals(root):
    """Parse ordinal mappings from src/ordinals.inc and direct '#N' entries in TT_EXPORTS.

    Returns:
      ord_inc:    {(dll, ordinal): mapped_name}
      direct_ord: {(dll, ordinal): (relpath, sym)}
    """
    ord_inc = {}
    inc_path = os.path.join(root, "src", "ordinals.inc")
    if os.path.isfile(inc_path):
        inc_text = strip_c_comments(open(inc_path, encoding="utf-8", errors="replace").read())
        for line in inc_text.splitlines():
            m = re.search(r'\{\s*"([^"]+)"\s*,\s*(\d+)\s*,\s*"([^"]+)"\s*\}', line)
            if m:
                ord_inc[(normalize_dll(m.group(1)), int(m.group(2)))] = m.group(3)

    direct_ord = {}
    xre = re.compile(
        r'\{\s*"#(\d+)"\s*,\s*(?:\(\s*void\s*\*\s*\)\s*)?&?\s*([A-Za-z_][\w:]*)\s*\}'
    )
    src_dir = os.path.join(root, "src")
    files = sorted(
        glob.glob(os.path.join(src_dir, "*.cpp")) + glob.glob(os.path.join(src_dir, "*.inc"))
    )
    for fn in files:
        rel = os.path.relpath(fn, root)
        text = open(fn, encoding="utf-8", errors="replace").read()
        if '"#' not in text or "TT_EXPORTS" not in text:
            continue
        text = strip_c_comments(text)
        macros = dict(re.findall(r'#define\s+(\w+)\s+"([^"]+)"', text))
        for m in re.finditer(r'TT_EXPORTS\(\s*("([^"]+)"|(\w+))\s*,', text):
            dll = m.group(2) or macros.get(m.group(3))
            if not dll:
                continue
            open_p = text.find("(", m.start())
            end_p = extract_balanced_parens(text, open_p)
            ndll = normalize_dll(dll)
            for xm in xre.finditer(text, m.end(), end_p):
                sym = xm.group(2)
                if sym not in ("nullptr", "NULL"):
                    direct_ord[(ndll, int(xm.group(1)))] = (rel, sym)
    return ord_inc, direct_ord


def parse_titania_builtins(root):
    """Parse builtins[] from src/loader_builtin.cpp."""
    path = os.path.join(root, "src", "loader_builtin.cpp")
    text = open(path, encoding="utf-8", errors="replace").read()
    a = text.index("builtins[] = {")
    b = text.index("};", a)
    groups = dict(re.findall(r'\{\s*"([\w.\-]+)"\s*,\s*"([\w.\-]+)"\s*\}', text[a:b]))
    for extra, grp in EXTRA_BUILTINS.items():
        groups.setdefault(extra, grp)
    return groups


def parse_titania_exports(root):
    """Parse TT_EXPORTS tables from src/*.cpp and src/*.inc.

    Returns:
      by_dll: {dll: {export_name: [(relpath, func_name), ...]}}
      by_name: {export_name: [(dll, relpath), ...]}
    """
    by_dll = defaultdict(lambda: defaultdict(list))
    by_name = defaultdict(list)
    xre = re.compile(
        r'TT_X(?:NT)?\((\w+)\)|\{\s*"([^"]+)"\s*,\s*(?:\(\s*void\s*\*\s*\))?\s*&?\s*([A-Za-z_][\w:]*)\s*\}'
    )
    src_dir = os.path.join(root, "src")
    files = sorted(glob.glob(os.path.join(src_dir, "*.cpp")) + glob.glob(os.path.join(src_dir, "*.inc")))
    for fn in files:
        rel = os.path.relpath(fn, root)
        text = open(fn, encoding="utf-8", errors="replace").read()
        if "TT_EXPORTS" not in text:
            continue
        text = strip_c_comments(text)
        macros = dict(re.findall(r'#define\s+(\w+)\s+"([^"]+)"', text))
        for m in re.finditer(r'TT_EXPORTS\(\s*("([^"]+)"|(\w+))\s*,', text):
            dll = m.group(2) or macros.get(m.group(3))
            if not dll:
                continue
            open_p = text.find("(", m.start())
            end_p = extract_balanced_parens(text, open_p)
            ndll = normalize_dll(dll)
            for x in xre.finditer(text, m.end(), end_p):
                if x.group(1):
                    exp, sym = x.group(1), "tt_" + x.group(1)
                else:
                    exp, sym = x.group(2), x.group(3)
                if exp.startswith("#"):
                    continue
                by_dll[ndll][exp].append((rel, sym))
                by_name[exp].append((ndll, rel))
    return by_dll, by_name


def parse_win32u_real(root, by_dll=None):
    """Parse real (non-unimpl) win32u implementations from TT_EXPORTS(\"win32u\", ...) and src/syscall.cpp."""
    real = {}
    if by_dll:
        for exp, locs in by_dll.get("win32u", {}).items():
            if locs:
                real[exp] = f"export:{locs[0][0]}:{locs[0][1]}"
    path = os.path.join(root, "src", "syscall.cpp")
    text = strip_c_comments(open(path, encoding="utf-8", errors="replace").read())
    a = text.index("w32_forward[] = {")
    b = text.index("};", a)
    for nt, dll, fn in re.findall(r'\{\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,\s*"([^"]+)"\s*\}', text[a:b]):
        real[nt] = f"forward:{dll}!{fn}"
    a = text.index("w32_adapters[] = {")
    b = text.index("};", a)
    for nt, fn in re.findall(r'\{\s*"([^"]+)"\s*,\s*(?:\(\s*void\s*\*\s*\))?\s*([A-Za-z_]\w*)\s*\}', text[a:b]):
        real[nt] = f"adapter:{fn}"
    return real


def parse_win32u_table(root):
    """Parse win32u_table.inc to know {NtName: nargs}."""
    path = os.path.join(root, "src", "win32u_table.inc")
    out = {}
    if not os.path.isfile(path):
        return out
    for line in open(path, encoding="utf-8", errors="replace"):
        # a count, or one per architecture: TT_64 ? <x64> : <i386> (the x64 one: the table's own count)
        m = re.search(r'TT_WIN32U\(\s*(\w+)\s*,\s*(?:TT_64\s*\?\s*)?(-?\d+)(?:\s*:\s*-?\d+)?\s*\)', line)
        if m:
            out[m.group(1)] = int(m.group(2))
    return out


def query_resolve(binary, pairs, use_bwrap=True):
    """Query `titania --resolve` for a set/iterable of (dll, name) pairs.

    Returns set of (dll, name) pairs that ARE resolved by the binary.
    """
    pairs_list = sorted(set(pairs))
    if not pairs_list:
        return set()
    query = "".join(f"{d}!{n}\n" for d, n in pairs_list)
    cmd = [os.path.abspath(binary), "--resolve"]
    if use_bwrap:
        bwrap = shutil.which("bwrap")
        if not bwrap:
            raise RuntimeError("bwrap not found in PATH (use --no-bwrap only if permitted)")
        cmd = [bwrap, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--"] + cmd
    env = dict(os.environ)
    env["PIPEWIRE_REMOTE"] = "titania-no-such-server"
    proc = subprocess.run(cmd, input=query, capture_output=True, text=True, env=env, check=True)
    unresolved = set()
    for line in proc.stdout.splitlines():
        if "!" in line:
            d, n = line.split("!", 1)
            unresolved.add((d, n))
    return set(pairs_list) - unresolved


def is_real_resolved(dll, name, resolved_set, win32u_real):
    if dll == "win32u":
        how = win32u_real.get(name)
        if not how:
            return False
        if how.startswith("forward:"):
            tdll, tfn = how[len("forward:"):].split("!", 1)
            return (tdll, tfn) in resolved_set
        return True
    return (dll, name) in resolved_set


def source_hint(dll, name, by_dll, by_name, groups):
    if dll in by_dll and name in by_dll[dll]:
        return ",".join(sorted({rel for rel, _ in by_dll[dll][name]}))
    g = groups.get(dll)
    if g and name in by_name:
        same_g = sorted({f"{d}:{rel}" for d, rel in by_name[name] if groups.get(d) == g or d == g})
        if same_g:
            return ",".join(same_g)
    if name in by_name:
        return ",".join(sorted({f"{d}:{rel}" for d, rel in by_name[name]}))
    return "dynamic/other"


def format_arch_tag(in64, in32):
    if in64 and in32:
        return "x64+i386"
    if in64:
        return "x64-only"
    if in32:
        return "i386-only"
    return "none"


def main():
    ap = argparse.ArgumentParser(description="Audit Titania exports against Wine .spec files.")
    ap.add_argument("--wine-dlls", default=DEFAULT_WINE_DLLS, help="Path to Wine dlls/ directory")
    ap.add_argument("--titania", default="build/titania", help="Path to x86_64 titania binary")
    ap.add_argument("--titania32", default="build32/titania", help="Path to i386 titania binary")
    ap.add_argument("--no-bwrap", action="store_true", help="Do not wrap titania --resolve in bwrap")
    ap.add_argument("--output", "-o", help="Also write full report to this file")
    ap.add_argument("--section", choices=("all", "fwd", "zw", "aw", "ord"), default="all")
    args = ap.parse_args()

    root = repo_root()
    bin64 = args.titania if os.path.isabs(args.titania) else os.path.join(root, args.titania)
    bin32 = args.titania32 if os.path.isabs(args.titania32) else os.path.join(root, args.titania32)
    have64 = os.path.isfile(bin64)
    have32 = os.path.isfile(bin32)
    if args.section != "ord" and not have64 and not have32:
        sys.exit(f"error: neither {bin64} nor {bin32} exists; build runtime(s) first (or pass --section ord)")

    groups = parse_titania_builtins(root)
    by_dll, by_name = parse_titania_exports(root)
    ord_inc, direct_ord = parse_titania_ordinals(root)

    win32u_real = {}
    win32u_table = {}
    spec_sig = {}
    queries = set()
    forwarders = []
    nt_candidates = {}
    aw_pairs = defaultdict(list)
    res64 = set()
    res32 = set()

    if args.section != "ord":
        win32u_real = parse_win32u_real(root, by_dll)
        win32u_table = parse_win32u_table(root)

        # Parse win32u.spec first so user32/gdi32 implicit NtUser*/NtGdi* targets can be recognized
        w32_spec = find_spec_path(args.wine_dlls, "win32u")
        w32_entries = parse_spec(w32_spec, "win32u")
        win32u_spec_names = {e["name"] for e in w32_entries}
        spec_by_dll = {"win32u": w32_entries}

        # Parse all Wine specs for Titania builtins plus any target DLLs referenced by forwarders
        all_builtin_dlls = sorted(groups.keys())
        for dll in all_builtin_dlls:
            if dll in spec_by_dll:
                continue
            sp = find_spec_path(args.wine_dlls, dll)
            if sp:
                spec_by_dll[dll] = parse_spec(sp, dll, win32u_spec_names)

        # Also parse target DLL specs (for signature lookup) if not already loaded
        extra_targets = {"sechost"}
        for entries in spec_by_dll.values():
            for e in entries:
                if e["target_dll"] and e["target_dll"] not in spec_by_dll:
                    extra_targets.add(e["target_dll"])
        for dll in sorted(extra_targets):
            if dll in spec_by_dll:
                continue
            sp = find_spec_path(args.wine_dlls, dll)
            if sp:
                spec_by_dll[dll] = parse_spec(sp, dll, win32u_spec_names)

        # Index spec entries by (dll, name, arch) for signature lookup
        for dll, entries in spec_by_dll.items():
            for e in entries:
                for a in e["arches"]:
                    spec_sig[(dll, e["name"], a)] = f"{e['kind']}({e['args']})"

        # Gather all (dll, name) pairs to query via --resolve
        for how in win32u_real.values():
            if how.startswith("forward:"):
                tdll, tfn = how[len("forward:"):].split("!", 1)
                queries.add((tdll, tfn))
        for dll in all_builtin_dlls:
            for e in spec_by_dll.get(dll, []):
                queries.add((dll, e["name"]))
                if e["target_dll"] and e["target_func"]:
                    tdll, tfunc = e["target_dll"], e["target_func"]
                    if tdll != dll or tfunc != e["name"]:
                        forwarders.append((dll, e["name"], tdll, tfunc, e))
                        queries.add((tdll, tfunc))
        # On Windows 7+, advapi32 forwards SCM/ETW/Cred/SD exports to sechost.dll (Wine's
        # advapi32.spec implements or imports them instead of using dot-forwarders).
        adv_names = {e["name"] for e in spec_by_dll.get("advapi32", [])}
        for e in spec_by_dll.get("sechost", []):
            if e["name"] in adv_names:
                forwarders.append(("advapi32", e["name"], "sechost", e["name"], e))
                queries.add(("advapi32", e["name"]))
                queries.add(("sechost", e["name"]))

        # Gather ntdll Nt* and Zw* candidates from both Wine ntdll.spec and Titania TT_EXPORTS
        for e in spec_by_dll.get("ntdll", []):
            n = e["name"]
            if n.startswith("Nt") and len(n) > 2 and n[2].isupper():
                nt_candidates.setdefault(n, set()).update(e["arches"])
        for d, exps in by_dll.items():
            if groups.get(d) == "kernel32" or d in ("ntdll", "kernel32"):
                for n in exps:
                    if n.startswith("Nt") and len(n) > 2 and n[2].isupper():
                        nt_candidates.setdefault(n, set()).update(("x86_64", "i386"))
        for n in nt_candidates:
            queries.add(("ntdll", n))
            queries.add(("ntdll", "Zw" + n[2:]))

        # Gather core A/W pairs
        for dll in CORE_AW_DLLS:
            by_arch = {"x86_64": set(), "i386": set()}
            for e in spec_by_dll.get(dll, []):
                for a in e["arches"]:
                    by_arch[a].add(e["name"])
            bases = set()
            for a in ("x86_64", "i386"):
                for n in by_arch[a]:
                    if len(n) > 2 and n.endswith("A") and (n[:-1] + "W") in by_arch[a]:
                        bases.add(n[:-1])
            for base in sorted(bases):
                nA, nW = base + "A", base + "W"
                arches_both = tuple(
                    a for a in ("x86_64", "i386") if nA in by_arch[a] and nW in by_arch[a]
                )
                if arches_both:
                    aw_pairs[dll].append((base, nA, nW, arches_both))
                    queries.add((dll, nA))
                    queries.add((dll, nW))

        res64 = query_resolve(bin64, queries, use_bwrap=not args.no_bwrap) if have64 else set()
        res32 = query_resolve(bin32, queries, use_bwrap=not args.no_bwrap) if have32 else set()

    out_lines = []
    def emit(s=""):
        out_lines.append(s)

    emit("Titania Export Parity Audit Report")
    emit("==================================")
    emit(f"Wine specs : {args.wine_dlls}")
    if args.section != "ord":
        emit(f"x86_64 bin : {bin64 if have64 else 'MISSING'}")
        emit(f"i386 bin   : {bin32 if have32 else 'MISSING'}")
        emit(f"Queries    : {len(queries)} dll!name pairs")
    else:
        emit("Mode       : static ordinal audit (--section ord)")
    emit()

    # ------------------------------------------------------------------ Section (a): Forwarder gaps
    if args.section in ("all", "fwd"):
        # Deduplicate forwarders by (src_dll, src_name, dst_dll, dst_name) merging arches
        fwd_map = {}
        for sd, sn, dd, dn, e in forwarders:
            key = (sd, sn, dd, dn)
            rec = fwd_map.setdefault(key, {"arches": set(), "entry": e})
            rec["arches"].update(e["arches"])

        fwd_gaps = defaultdict(list)       # (src_dll, dst_dll) -> list
        rev_fwd_gaps = defaultdict(list)   # (src_dll, dst_dll) -> list
        for (sd, sn, dd, dn), rec in sorted(fwd_map.items()):
            arches = rec["arches"]
            # Check gap on x64 and i386
            gap64 = False
            gap32 = False
            rev64 = False
            rev32 = False
            if have64 and "x86_64" in arches:
                s_ok = is_real_resolved(sd, sn, res64, win32u_real)
                d_ok = is_real_resolved(dd, dn, res64, win32u_real)
                if s_ok and not d_ok:
                    gap64 = True
                elif d_ok and not s_ok:
                    rev64 = True
            if have32 and "i386" in arches:
                s_ok = is_real_resolved(sd, sn, res32, win32u_real)
                d_ok = is_real_resolved(dd, dn, res32, win32u_real)
                if s_ok and not d_ok:
                    gap32 = True
                elif d_ok and not s_ok:
                    rev32 = True
            if gap64 or gap32:
                tag = format_arch_tag(gap64, gap32)
                src_loc = source_hint(sd, sn, by_dll, by_name, groups)
                sig_src = spec_sig.get((sd, sn, "i386")) or spec_sig.get((sd, sn, "x86_64")) or ""
                sig_dst = spec_sig.get((dd, dn, "i386")) or spec_sig.get((dd, dn, "x86_64")) or ""
                extra = ""
                if dd == "win32u":
                    nargs = win32u_table.get(dn)
                    extra = f" [win32u_table nargs={nargs}]" if nargs is not None else " [NOT in win32u_table.inc]"
                elif dd not in groups:
                    extra = " [TARGET DLL NOT IN builtins[]]"
                fwd_gaps[(sd, dd)].append((sn, dn, tag, sig_src, sig_dst, src_loc, extra))
            if rev64 or rev32:
                tag = format_arch_tag(rev64, rev32)
                dst_loc = source_hint(dd, dn, by_dll, by_name, groups)
                sig_src = spec_sig.get((sd, sn, "i386")) or spec_sig.get((sd, sn, "x86_64")) or ""
                sig_dst = spec_sig.get((dd, dn, "i386")) or spec_sig.get((dd, dn, "x86_64")) or ""
                rev_fwd_gaps[(sd, dd)].append((sn, dn, tag, sig_src, sig_dst, dst_loc))

        total_fwd = sum(len(v) for v in fwd_gaps.values())
        total_rev = sum(len(v) for v in rev_fwd_gaps.values())
        emit(f"=== (1a) Cross-DLL Forwarder Gaps: A!Foo implemented -> B!Bar MISSING ({total_fwd} total) ===")
        for (sd, dd), items in sorted(fwd_gaps.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            emit(f"\n  [{sd} -> {dd}] ({len(items)} gaps)")
            for sn, dn, tag, sig_src, sig_dst, src_loc, extra in items:
                sig_str = f"  src={sig_src}"
                if sig_dst and sig_dst != sig_src:
                    sig_str += f"  dst={sig_dst}"
                emit(f"    {sd}!{sn} -> {dd}!{dn}  ({tag})  [{src_loc}]{extra}{sig_str}")

        emit()
        emit(f"=== (1a-rev) Reverse Forwarder Gaps: B!Bar implemented -> A!Foo MISSING ({total_rev} total) ===")
        for (sd, dd), items in sorted(rev_fwd_gaps.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            emit(f"\n  [{sd} -> {dd}] ({len(items)} reverse gaps)")
            for sn, dn, tag, sig_src, sig_dst, dst_loc in items:
                sig_str = f"  src={sig_src}"
                if sig_dst and sig_dst != sig_src:
                    sig_str += f"  dst={sig_dst}"
                emit(f"    {sd}!{sn} -> {dd}!{dn}  ({tag})  [target in {dst_loc}]{sig_str}")
        emit()

    # ------------------------------------------------------------------ Section (b): Nt* -> Zw*
    if args.section in ("all", "zw"):
        zw_missing = []
        zw_bogus = []
        nt_resolved_count = 0
        for nt_name in sorted(nt_candidates):
            zw_name = "Zw" + nt_name[2:]
            nt64 = have64 and ("ntdll", nt_name) in res64
            nt32 = have32 and ("ntdll", nt_name) in res32
            zw64 = have64 and ("ntdll", zw_name) in res64
            zw32 = have32 and ("ntdll", zw_name) in res32
            if not nt64 and not nt32:
                continue
            nt_resolved_count += 1
            if nt_name in NO_ZW_NT_EXPORTS:
                if zw64 or zw32:
                    zw_bogus.append((nt_name, zw_name, format_arch_tag(zw64, zw32)))
                continue
            m64 = nt64 and not zw64
            m32 = nt32 and not zw32
            if m64 or m32:
                loc = source_hint("ntdll", nt_name, by_dll, by_name, groups)
                zw_missing.append((nt_name, zw_name, format_arch_tag(m64, m32), loc))

        emit(f"=== (1b) ntdll Nt* Exports Missing Zw* Aliases ({len(zw_missing)} missing out of {nt_resolved_count} resolved Nt*) ===")
        for nt_name, zw_name, tag, loc in zw_missing:
            emit(f"    ntdll!{nt_name} -> missing {zw_name}  ({tag})  [{loc}]")
        if zw_bogus:
            emit(f"\n  WARNING: Bogus Zw* aliases for non-Zw Nt* exports ({len(zw_bogus)}):")
            for nt_name, zw_name, tag in zw_bogus:
                emit(f"    ntdll!{zw_name} should NOT exist (for {nt_name})  ({tag})")
        emit()

    # ------------------------------------------------------------------ Section (c): Single-sided A/W
    if args.section in ("all", "aw"):
        aw_gaps = defaultdict(list)
        for dll in CORE_AW_DLLS:
            for base, nA, nW, arches_both in aw_pairs[dll]:
                # Check if one side resolves and the other doesn't
                missA64 = have64 and "x86_64" in arches_both and (dll, nW) in res64 and (dll, nA) not in res64
                missA32 = have32 and "i386" in arches_both and (dll, nW) in res32 and (dll, nA) not in res32
                missW64 = have64 and "x86_64" in arches_both and (dll, nA) in res64 and (dll, nW) not in res64
                missW32 = have32 and "i386" in arches_both and (dll, nA) in res32 and (dll, nW) not in res32
                if missA64 or missA32:
                    loc = source_hint(dll, nW, by_dll, by_name, groups)
                    sigA = spec_sig.get((dll, nA, "i386")) or spec_sig.get((dll, nA, "x86_64")) or ""
                    aw_gaps[dll].append((base, "missing A", nW, nA, format_arch_tag(missA64, missA32), loc, sigA))
                if missW64 or missW32:
                    loc = source_hint(dll, nA, by_dll, by_name, groups)
                    sigW = spec_sig.get((dll, nW, "i386")) or spec_sig.get((dll, nW, "x86_64")) or ""
                    aw_gaps[dll].append((base, "missing W", nA, nW, format_arch_tag(missW64, missW32), loc, sigW))

        total_aw = sum(len(v) for v in aw_gaps.values())
        emit(f"=== (1c) Single-Sided A/W Pairs in Core DLLs ({total_aw} total) ===")
        for dll in CORE_AW_DLLS:
            items = aw_gaps[dll]
            emit(f"\n  [{dll}] ({len(items)} single-sided pairs)")
            for base, kind, has_n, miss_n, tag, loc, sig in items:
                emit(f"    {dll}!{miss_n} ({kind}; has {has_n})  ({tag})  [{loc}]  {sig}")
        emit()

    # ------------------------------------------------------------------ Section (d): Missing ordinals
    if args.section in ("all", "ord"):
        ord_gaps = defaultdict(list)
        all_ord_dlls = sorted(set(groups.keys()) | set(by_dll.keys()))
        for dll in all_ord_dlls:
            sp = find_spec_path(args.wine_dlls, dll)
            if not sp:
                continue
            grp = groups.get(dll, dll)
            impl_names = set(by_dll.get(dll, {}).keys()) | set(by_dll.get(grp, {}).keys())
            if not impl_names:
                continue
            seen_ord = set()
            for e in parse_spec_ordinals(sp, dll):
                ordinal = e["ordinal"]
                name = e["name"]
                if name not in impl_names:
                    continue
                if (dll, ordinal) in direct_ord:
                    continue
                mapped = ord_inc.get((dll, ordinal))
                if mapped is not None and (mapped == name or mapped in impl_names):
                    continue
                if (dll, ordinal, name) in seen_ord:
                    continue
                seen_ord.add((dll, ordinal, name))
                loc = source_hint(dll, name, by_dll, by_name, groups)
                tag = format_arch_tag("x86_64" in e["arches"], "i386" in e["arches"])
                noname_tag = " [-noname]" if e["noname"] else ""
                mismatch = f" [ordinals.inc maps to unimplemented {mapped}]" if mapped is not None else ""
                sig = f"{e['kind']}({e['args']})"
                ord_gaps[dll].append((ordinal, name, tag, noname_tag, loc, sig, mismatch))

        total_ord = sum(len(v) for v in ord_gaps.values())
        emit(
            f"=== (1d) Missing Ordinal Exports for Implemented Functions "
            f"({total_ord} total across {len(ord_gaps)} DLLs) ==="
        )
        for dll, items in sorted(ord_gaps.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            emit(f"\n  [{dll}] ({len(items)} missing ordinals)")
            for ordinal, name, tag, noname_tag, loc, sig, mismatch in sorted(items):
                emit(f"    {dll}!#{ordinal} -> {name}  ({tag}){noname_tag}  [{loc}]  {sig}{mismatch}")
        emit()

    report = "\n".join(out_lines) + "\n"
    if args.output:
        os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report)
    sys.stdout.write(report)


if __name__ == "__main__":
    main()
