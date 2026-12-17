#!/usr/bin/env python3
"""
gen_oracle_surface.py -- Extract Oracle Layer 2 metadata tables from Titania source.

Generates tools/win_probe/oracle_surface_table.h containing compact C11 static tables:
  1. Builtin DLLs (from loader_builtin.cpp builtins[] + builtin_group() fallbacks)
     with their deduplicated named exports (TT_EXPORTS) and ordinals (#N + ordinals.inc).
  2. API-Set contracts (from apiset_schema.inc).
  3. COM CLSIDs (from TT_COM_CLASS / TT_COM_CLASS_AGG + GUID definitions + owning DLLs).
  4. WinRT ActivatableClassIds (from TT_WINRT_CLASS).
"""
import argparse
import glob
import os
import re
import sys

DEFAULT_TITANIA_ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
DEFAULT_OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "oracle_surface_table.h")

KEEP_EXTS = (".drv", ".acm", ".ax", ".ocx", ".cpl")
COMMENT_RE = re.compile(r'//[^\n]*|/\*.*?\*/', re.S)


def strip_comments(text: str) -> str:
    return COMMENT_RE.sub(" ", text)


def normalize_dll(name: str) -> str:
    low = name.strip().lower()
    for ext in KEEP_EXTS:
        if low.endswith(ext):
            return low
    if low.endswith(".dll"):
        return low
    return low + ".dll"


def c_str(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def extract_delim_body(text: str, open_pos: int, open_ch: str, close_ch: str):
    """Given index right after open_ch, return (body, end_index_after_close_ch)."""
    depth = 1
    i = open_pos
    n = len(text)
    in_str = False
    while i < n and depth > 0:
        ch = text[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
        i += 1
    return text[open_pos : i - 1], i


def parse_builtin_dlls(root: str):
    lb_path = os.path.join(root, "src", "loader_builtin.cpp")
    lb = strip_comments(open(lb_path, "r", encoding="utf-8").read())

    dll_set = set()

    # 1. builtins[] table
    m = re.search(r'\bbuiltins\[\]\s*=\s*\{', lb)
    if not m:
        raise RuntimeError("Could not find builtins[] in loader_builtin.cpp")
    body, _ = extract_delim_body(lb, m.end(), "{", "}")
    for name, _grp in re.findall(r'\{\s*"([^"]+)"\s*,\s*"([^"]+)"\s*\}', body):
        dll_set.add(name.lower())

    # 2. builtin_group() fallbacks
    m_bg = re.search(r'\bbuiltin_group\s*\([^)]*\)\s*\{', lb)
    if not m_bg:
        raise RuntimeError("Could not find builtin_group() in loader_builtin.cpp")
    bg_body, _ = extract_delim_body(lb, m_bg.end(), "{", "}")
    for nm in re.findall(r'strcmp\s*\(\s*lname\s*,\s*"([^"]+)"\s*\)', bg_body):
        dll_set.add(nm.lower())
    # Handle TT_64 ? "amd_ags_x64" : "amd_ags_x86"
    for a, b in re.findall(r'strcmp\s*\(\s*lname\s*,\s*TT_64\s*\?\s*"([^"]+)"\s*:\s*"([^"]+)"\s*\)', bg_body):
        dll_set.add(a.lower())
        dll_set.add(b.lower())

    # msvcrt* family matched by !strncmp(lname, "msvcrt", 6) in builtin_group():
    # include any literal msvcrt* DLLs exported in src/*.cpp (msvcrt20, msvcrt40, msvcrtd)
    for p in sorted(glob.glob(os.path.join(root, "src", "*.cpp"))):
        txt = open(p, "r", encoding="utf-8").read()
        for nm in re.findall(r'\bTT_EXPORTS\s*\(\s*"(msvcrt[^"]*)"', txt):
            dll_set.add(nm.lower())

    # Map base key -> normalized filename, deduplicating cleanly
    norm_to_keys = {}
    for k in sorted(dll_set):
        fn = normalize_dll(k)
        norm_to_keys.setdefault(fn, set()).add(k)
    return sorted(norm_to_keys.keys())


def parse_exports_and_ordinals(root: str, dll_files: list):
    # Pre-parse MSCOREE_FWD names from src/mscoree.cpp
    mscoree_path = os.path.join(root, "src", "mscoree.cpp")
    mscoree_names = []
    if os.path.exists(mscoree_path):
        ms_s = strip_comments(open(mscoree_path, "r", encoding="utf-8").read())
        m_ms = re.search(r'#define\s+MSCOREE_FWD\s*\(X\)(.*?)(?:\n\s*\n|\nnamespace)', ms_s, re.S)
        if m_ms:
            mscoree_names = re.findall(r'\bX\s*\(\s*([A-Za-z0-9_]+)\s*\)', m_ms.group(1))

    # Pre-parse amd_adl_stubs.inc for atiadlxx
    adl_stubs = []
    adl_inc = os.path.join(root, "src", "amd_adl_stubs.inc")
    if os.path.exists(adl_inc):
        adl_s = strip_comments(open(adl_inc, "r", encoding="utf-8").read())
        adl_stubs = re.findall(r'\bADL_NS\s*\(\s*"([^"]+)"\s*\)', adl_s)

    dll_names = {d: set() for d in dll_files}
    dll_ords = {d: set() for d in dll_files}

    def add_export(raw_dll: str, sym: str):
        if not sym or sym.startswith("Titania"):
            return
        fn = normalize_dll(raw_dll)
        if fn not in dll_names:
            return
        if sym.startswith("#") and sym[1:].isdigit():
            ord_val = int(sym[1:])
            if 0 < ord_val <= 65535:
                dll_ords[fn].add(ord_val)
        else:
            dll_names[fn].add(sym)

    for p in sorted(glob.glob(os.path.join(root, "src", "*.cpp"))):
        s = strip_comments(open(p, "r", encoding="utf-8").read())
        pos = 0
        while True:
            m = re.search(r'\bTT_EXPORTS\s*\(', s[pos:])
            if not m:
                break
            body, end_pos = extract_delim_body(s, pos + m.end(), "(", ")")
            pos = end_pos
            parts = body.split(",", 2)
            if len(parts) < 3:
                continue
            darg = parts[0].strip()
            if darg == "AGS_DLL":
                targets = ["amd_ags_x64", "amd_ags_x86"]
            elif darg.startswith('"') and darg.endswith('"'):
                d = darg[1:-1].lower()
                targets = ["d3dcompiler_47", "d3dcompiler_46"] if d == "d3dcompiler" else [d]
            else:
                continue
            b = parts[2]
            for nm in re.findall(r'\bTT_X(?:NT)?\s*\(\s*([A-Za-z0-9_]+)\s*\)', b):
                for t in targets:
                    add_export(t, nm)
            for nm in re.findall(r'\b(?:TT|WF|SEC|VM)_NTZW\s*\(\s*([A-Za-z0-9_]+)\s*\)', b):
                for t in targets:
                    add_export(t, "Nt" + nm)
                    add_export(t, "Zw" + nm)
            for nm in re.findall(r'\bTT_ETW\s*\(\s*([A-Za-z0-9_]+)\s*\)', b):
                for t in targets:
                    add_export(t, "Etw" + nm)
            for num in re.findall(r'\bORD_X\s*\(\s*(\d+)\s*,', b):
                for t in targets:
                    add_export(t, "#" + num)
            for nm in re.findall(r'\bTP_ALIAS\s*\(\s*([A-Za-z0-9_]+)\s*,', b):
                for t in targets:
                    add_export(t, nm)
            for nm in re.findall(r'\bA1\s*\(\s*([A-Za-z0-9_]+)\s*\)', b):
                for t in targets:
                    add_export(t, "ADL_" + nm)
            for nm in re.findall(r'\bA2\s*\(\s*([A-Za-z0-9_]+)\s*\)', b):
                for t in targets:
                    add_export(t, "ADL2_" + nm)
            for nm in re.findall(r'\bNS\s*\(\s*([A-Za-z0-9_]+)\s*\)', b):
                for t in targets:
                    add_export(t, nm)
            for nm in re.findall(r'\bE\s*\(\s*([A-Za-z0-9_]+)\s*,', b):
                for t in targets:
                    add_export(t, nm)
            if "DSEXT_COM_EXPORTS" in b:
                for nm in ("DllCanUnloadNow", "DllGetClassObject", "DllRegisterServer", "DllUnregisterServer"):
                    for t in targets:
                        add_export(t, nm)
            if "MSCOREE_FWD" in b:
                for nm in mscoree_names:
                    for t in targets:
                        add_export(t, nm)
            for nm in re.findall(r'\{\s*"([^"]+)"\s*,', b):
                for t in targets:
                    add_export(t, nm)

    for nm in adl_stubs:
        add_export("atiadlxx", nm)
        add_export("atiadlxy", nm)

    # ordinals.inc
    ord_path = os.path.join(root, "src", "ordinals.inc")
    ord_s = strip_comments(open(ord_path, "r", encoding="utf-8").read())
    for raw_dll, ord_str, _sym in re.findall(r'\{\s*"([^"]+)"\s*,\s*(\d+)\s*,\s*"([^"]+)"\s*\}', ord_s):
        fn = normalize_dll(raw_dll)
        if fn in dll_ords:
            v = int(ord_str)
            if 0 < v <= 65535:
                dll_ords[fn].add(v)

    return dll_names, dll_ords


def parse_apisets(root: str):
    path = os.path.join(root, "src", "apiset_schema.inc")
    s = strip_comments(open(path, "r", encoding="utf-8").read())
    seen = set()
    for m in re.finditer(r'\b(?:AS_ENT_DLL|AS_ENT|AS_NONE)\s*\(\s*"([^"]+)"', s):
        seen.add(m.group(1).lower())
    return sorted(seen)


def parse_guid_nums(vals):
    nums = [int(v.strip().rstrip("uUlL"), 0) for v in vals]
    if len(nums) != 11:
        raise ValueError(f"Expected 11 GUID fields, got {len(nums)}")
    return (
        nums[0] & 0xFFFFFFFF,
        nums[1] & 0xFFFF,
        nums[2] & 0xFFFF,
        tuple(x & 0xFF for x in nums[3:]),
    )


def format_guid(g) -> str:
    d1, d2, d3, d4 = g
    return (
        f"{{{d1:08x}-{d2:04x}-{d3:04x}-"
        f"{d4[0]:02x}{d4[1]:02x}-"
        f"{d4[2]:02x}{d4[3]:02x}{d4[4]:02x}{d4[5]:02x}{d4[6]:02x}{d4[7]:02x}}}"
    )


def extract_dgc_map(file_text: str):
    """Map DllGetClassObject exporting DLLs in a .cpp file to (dll_file, fn_body_text)."""
    dgc_dlls = []
    pos = 0
    while True:
        m = re.search(r'\bTT_EXPORTS\s*\(\s*"([^"]+)"', file_text[pos:])
        if not m:
            break
        raw_dll = m.group(1)
        body, end_pos = extract_delim_body(file_text, pos + m.end(), "(", ")")
        pos = end_pos
        fn_name = None
        m_ds = re.search(r'\bDSEXT_COM_EXPORTS\s*\(\s*([A-Za-z0-9_]+)\s*\)', body)
        if m_ds:
            fn_name = m_ds.group(1)
        elif re.search(r'\bTT_X\s*\(\s*DllGetClassObject\s*\)', body):
            fn_name = "tt_DllGetClassObject"
        else:
            m_kv = re.search(r'\{\s*"DllGetClassObject"\s*,\s*(?:\([^)]*\)\s*)?&?([A-Za-z0-9_:]+)\s*\}', body)
            if m_kv:
                fn_name = m_kv.group(1).split("::")[-1]
        if fn_name:
            # Find function body in this file for disambiguation when a file has multiple DLLs
            fn_body = ""
            m_fn = re.search(r'\b' + re.escape(fn_name) + r'\s*\([^)]*\)\s*\{', file_text)
            if m_fn:
                fn_body, _ = extract_delim_body(file_text, m_fn.end(), "{", "}")
            dgc_dlls.append((normalize_dll(raw_dll), fn_body))
    return dgc_dlls


def parse_com_clsids(root: str):
    tt_guid_re = re.compile(r'\bTT_GUID\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,([^)]+)\)')
    struct_guid_re = re.compile(
        r'\bGUID\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\{\s*([^,]+),\s*([^,]+),\s*([^,]+),\s*\{([^}]+)\}\s*\}'
    )

    file_guids = {}
    global_guids = {}

    for pat in ("include/*.h", "src/*.h", "src/*.cpp"):
        for p in sorted(glob.glob(os.path.join(root, pat))):
            s = strip_comments(open(p, "r", encoding="utf-8").read())
            bn = os.path.basename(p)
            fg = file_guids.setdefault(bn, {})
            for m in tt_guid_re.finditer(s):
                vals = [x.strip() for x in m.group(2).split(",")]
                if len(vals) == 11:
                    try:
                        g = parse_guid_nums(vals)
                        fg[m.group(1)] = g
                        global_guids.setdefault(m.group(1), g)
                    except ValueError:
                        pass
            for m in struct_guid_re.finditer(s):
                vals = [m.group(2), m.group(3), m.group(4)] + m.group(5).split(",")
                if len(vals) == 11:
                    try:
                        g = parse_guid_nums(vals)
                        fg[m.group(1)] = g
                        global_guids.setdefault(m.group(1), g)
                    except ValueError:
                        pass

    by_guid = {}
    unresolved = []

    def resolve_owner(dgc_dlls, clsid_sym: str, tag: str) -> str:
        if not dgc_dlls:
            return ""
        if len(dgc_dlls) == 1:
            return dgc_dlls[0][0]
        matches = [dll for dll, body in dgc_dlls if clsid_sym and re.search(r'\b' + re.escape(clsid_sym) + r'\b', body)]
        if len(matches) == 1:
            return matches[0]
        # msxml3 vs msxml6 heuristic for versioned tags
        if tag.startswith("msxml_"):
            return "msxml6.dll" if tag.endswith("60") else "msxml3.dll"
        return ""

    for p in sorted(glob.glob(os.path.join(root, "src", "*.cpp"))):
        s = strip_comments(open(p, "r", encoding="utf-8").read())
        bn = os.path.basename(p)
        fg = file_guids.get(bn, {})
        dgc_dlls = extract_dgc_map(s)

        # Wrapper macros in msxml.cpp / msxml_http.cpp
        for macro, skip in (("DOC_CLSID", 2), ("XSL_CLSID", 0), ("SC_CLSID", 1), ("HTTP_CLSID", 2)):
            for m in re.finditer(r'(?<!#define )\b' + macro + r'\s*\(([^)]+)\)', s):
                parts = [x.strip() for x in m.group(1).split(",")]
                if "..." in parts[-1]:
                    continue
                tag = "msxml_" + parts[0]
                g = parse_guid_nums(parts[1 + skip :])
                owner = "msxml6.dll" if parts[0].endswith("60") else "msxml3.dll"
                by_guid.setdefault(g, (tag, owner))

        # MFT_CLASS(tag, idx) in mftransform.cpp
        if "MFT_CLASS" in s and "builtin_mfts[]" in s:
            m_arr = re.search(r'\bbuiltin_mfts\[\]\s*=\s*\{', s)
            if m_arr:
                arr_body, _ = extract_delim_body(s, m_arr.end(), "{", "}")
                mft_syms = re.findall(r'\{\s*&([A-Za-z_][A-Za-z0-9_]*)\s*,', arr_body)
                for m in re.finditer(r'(?<!#define )\bMFT_CLASS\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*(\d+)\s*\)', s):
                    tag, idx = m.group(1), int(m.group(2))
                    if idx < len(mft_syms):
                        sym = mft_syms[idx]
                        g = fg.get(sym) or global_guids.get(sym)
                        if g:
                            by_guid.setdefault(g, (tag, ""))
                        else:
                            unresolved.append((bn, tag, sym))
                    else:
                        unresolved.append((bn, tag, f"builtin_mfts[{idx}]"))

        # Direct TT_COM_CLASS / TT_COM_CLASS_AGG
        for m in re.finditer(r'\bTT_COM_CLASS(?:_AGG)?\s*\(\s*([^,\s]+)\s*,\s*([^,\s]+)\s*,', s):
            tag, clsid_expr = m.group(1), m.group(2)
            if "##" in tag or "##" in clsid_expr or clsid_expr.startswith("*builtin_mfts["):
                continue
            short_id = clsid_expr.split("::")[-1]
            g = fg.get(short_id) or global_guids.get(short_id)
            if g:
                owner = resolve_owner(dgc_dlls, short_id, tag)
                if g not in by_guid or (not by_guid[g][1] and owner):
                    by_guid[g] = (tag, owner)
            else:
                unresolved.append((bn, tag, clsid_expr))

    entries = sorted(by_guid.items(), key=lambda kv: format_guid(kv[0]))
    return entries, unresolved


def parse_winrt_classes(root: str):
    classes = set()
    for p in sorted(glob.glob(os.path.join(root, "src", "*.cpp"))):
        s = strip_comments(open(p, "r", encoding="utf-8").read())
        for m in re.finditer(r'\bTT_WINRT_CLASS\s*\(\s*[^,]+\s*,\s*u"([^"]+)"\s*,', s):
            classes.add(m.group(1))
    return sorted(classes)


def emit_header(out_path: str, dll_files, dll_names, dll_ords, apisets, com_entries, winrt_classes):
    exp_name_pool = []
    exp_ord_pool = []
    dll_meta = []

    for d in dll_files:
        names = sorted(dll_names[d])
        ords = sorted(dll_ords[d])
        noff = len(exp_name_pool)
        exp_name_pool.extend(names)
        ooff = len(exp_ord_pool)
        exp_ord_pool.extend(ords)
        dll_meta.append((d, noff, len(names), ooff, len(ords)))

    lines = [
        "/* AUTO-GENERATED by gen_oracle_surface.py -- DO NOT EDIT BY HAND. */",
        "#ifndef ORACLE_SURFACE_TABLE_H",
        "#define ORACLE_SURFACE_TABLE_H",
        "",
        "#include <stdint.h>",
        "",
        "typedef struct {",
        "    const char *dll;",
        "    uint32_t name_off;",
        "    uint32_t name_cnt;",
        "    uint32_t ord_off;",
        "    uint32_t ord_cnt;",
        "} surface_dll_t;",
        "",
        "typedef struct {",
        "    uint32_t d1;",
        "    uint16_t d2;",
        "    uint16_t d3;",
        "    uint8_t d4[8];",
        "    const char *guid_str;",
        "    const char *name;",
        "    const char *dll;",
        "} surface_com_t;",
        "",
        f"#define SURFACE_DLL_COUNT    {len(dll_meta)}u",
        f"#define SURFACE_NAME_COUNT   {len(exp_name_pool)}u",
        f"#define SURFACE_ORD_COUNT    {len(exp_ord_pool)}u",
        f"#define SURFACE_APISET_COUNT {len(apisets)}u",
        f"#define SURFACE_COM_COUNT    {len(com_entries)}u",
        f"#define SURFACE_WINRT_COUNT  {len(winrt_classes)}u",
        "",
        "static const char *const g_surface_export_names[] = {",
    ]

    for i in range(0, len(exp_name_pool), 8):
        chunk = ", ".join(c_str(x) for x in exp_name_pool[i : i + 8])
        lines.append(f"    {chunk},")
    if not exp_name_pool:
        lines.append('    "",')
    lines.append("};")
    lines.append("")

    lines.append("static const uint16_t g_surface_export_ords[] = {")
    for i in range(0, len(exp_ord_pool), 16):
        chunk = ", ".join(str(x) for x in exp_ord_pool[i : i + 16])
        lines.append(f"    {chunk},")
    if not exp_ord_pool:
        lines.append("    0,")
    lines.append("};")
    lines.append("")

    lines.append("static const surface_dll_t g_surface_dlls[] = {")
    for d, noff, ncnt, ooff, ocnt in dll_meta:
        lines.append(f"    {{ {c_str(d)}, {noff}u, {ncnt}u, {ooff}u, {ocnt}u }},")
    lines.append("};")
    lines.append("")

    lines.append("static const char *const g_surface_apisets[] = {")
    for contract in apisets:
        lines.append(f"    {c_str(contract)},")
    lines.append("};")
    lines.append("")

    lines.append("static const surface_com_t g_surface_coms[] = {")
    for g, (tag, owner) in com_entries:
        d1, d2, d3, d4 = g
        d4s = ", ".join(f"0x{b:02x}u" for b in d4)
        gstr = format_guid(g)
        lines.append(
            f"    {{ 0x{d1:08x}u, 0x{d2:04x}u, 0x{d3:04x}u, {{ {d4s} }}, "
            f"{c_str(gstr)}, {c_str(tag)}, {c_str(owner)} }},"
        )
    lines.append("};")
    lines.append("")

    lines.append("static const char *const g_surface_winrt_classes[] = {")
    for cls in winrt_classes:
        lines.append(f"    {c_str(cls)},")
    lines.append("};")
    lines.append("")
    lines.append("#endif /* ORACLE_SURFACE_TABLE_H */")
    lines.append("")

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines))


def run_self_test(dll_files, dll_names, dll_ords, apisets, com_entries, unresolved, winrt_classes):
    assert len(dll_files) >= 440, f"Too few DLLs: {len(dll_files)}"
    assert len(dll_files) == len(set(dll_files)), "Duplicate DLLs"
    assert dll_files == sorted(dll_files), "DLLs not sorted"
    assert "kernel32.dll" in dll_files and "winspool.drv" in dll_files and "hhctrl.ocx" in dll_files
    for d, names in dll_names.items():
        for n in names:
            assert not n.startswith("Titania"), f"Test hook leaked into {d}: {n}"
            assert not n.startswith("#"), f"Ordinal leaked into named exports of {d}: {n}"
    tot_names = sum(len(v) for v in dll_names.values())
    tot_ords = sum(len(v) for v in dll_ords.values())
    assert tot_names >= 25000, f"Too few named exports: {tot_names}"
    assert tot_ords >= 3000, f"Too few ordinal exports: {tot_ords}"
    assert len(apisets) >= 950, f"Too few API-sets: {len(apisets)}"
    assert len(unresolved) == 0, f"Unresolved COM CLSIDs ({len(unresolved)}): {unresolved[:10]}"
    assert len(com_entries) >= 540, f"Too few COM CLSIDs: {len(com_entries)}"
    assert len(winrt_classes) >= 80, f"Too few WinRT classes: {len(winrt_classes)}"
    assert len(winrt_classes) == len(set(winrt_classes)), "Duplicate WinRT classes"


def main():
    ap = argparse.ArgumentParser(description="Generate oracle_surface_table.h from Titania sources")
    ap.add_argument("--titania-root", default=DEFAULT_TITANIA_ROOT)
    ap.add_argument("--out", default=DEFAULT_OUT)
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    dll_files = parse_builtin_dlls(args.titania_root)
    dll_names, dll_ords = parse_exports_and_ordinals(args.titania_root, dll_files)
    apisets = parse_apisets(args.titania_root)
    com_entries, unresolved = parse_com_clsids(args.titania_root)
    winrt_classes = parse_winrt_classes(args.titania_root)

    if args.self_test:
        run_self_test(dll_files, dll_names, dll_ords, apisets, com_entries, unresolved, winrt_classes)
        print("SELF-TEST PASSED")

    emit_header(args.out, dll_files, dll_names, dll_ords, apisets, com_entries, winrt_classes)
    tot_names = sum(len(v) for v in dll_names.values())
    tot_ords = sum(len(v) for v in dll_ords.values())
    owned_com = sum(1 for _, (_, o) in com_entries if o)
    print(
        f"Generated {args.out}: "
        f"dlls={len(dll_files)} named_exports={tot_names} ordinals={tot_ords} "
        f"apisets={len(apisets)} com_clsids={len(com_entries)} (owned={owned_com}, unresolved={len(unresolved)}) "
        f"winrt_classes={len(winrt_classes)}"
    )


if __name__ == "__main__":
    sys.exit(main())
