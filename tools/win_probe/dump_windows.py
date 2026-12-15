#!/usr/bin/env python3
"""Dump PE export tables (System32 + SysWOW64) and ApiSetSchema v6 on Windows."""
import gzip
import json
import os
import platform
import struct
import sys

CORE_DLLS = [
    # Core 15 + internal hosts
    "ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll", "gdi32.dll",
    "gdi32full.dll", "win32u.dll", "advapi32.dll", "sechost.dll", "ole32.dll",
    "oleaut32.dll", "combase.dll", "rpcrt4.dll", "shell32.dll", "shlwapi.dll",
    "shcore.dll", "msvcrt.dll", "ucrtbase.dll", "vcruntime140.dll",
    # Core network & security
    "ws2_32.dll", "mswsock.dll", "winhttp.dll", "wininet.dll", "urlmon.dll",
    "iertutil.dll", "dnsapi.dll", "iphlpapi.dll", "nsi.dll", "httpapi.dll",
    "secur32.dll", "sspicli.dll", "schannel.dll", "crypt32.dll", "cryptsp.dll",
    "cryptbase.dll", "bcrypt.dll", "bcryptprimitives.dll", "ncrypt.dll",
    "wintrust.dll", "netapi32.dll", "netutils.dll", "wkscli.dll", "srvcli.dll",
    "samcli.dll", "logoncli.dll", "webservices.dll", "winnsi.dll",
    # UI, graphics, text, audio, system, legacy
    "comctl32.dll", "comdlg32.dll", "imm32.dll", "usp10.dll", "dwrite.dll",
    "uxtheme.dll", "dwmapi.dll", "version.dll", "setupapi.dll", "cfgmgr32.dll",
    "psapi.dll", "wtsapi32.dll", "userenv.dll", "profapi.dll", "powrprof.dll",
    "wevtapi.dll", "dbghelp.dll", "winmm.dll", "winmmbase.dll", "oleacc.dll",
    "uiautomationcore.dll", "propsys.dll", "msi.dll", "msxml3.dll", "msxml6.dll",
    "gdiplus.dll", "d2d1.dll", "d3d11.dll", "dxgi.dll", "mfplat.dll", "mf.dll",
    "mfreadwrite.dll", "evr.dll", "quartz.dll", "dsound.dll", "mmdevapi.dll",
    "avrt.dll", "hid.dll", "dinput8.dll", "xinput1_4.dll", "riched20.dll",
    "msftedit.dll", "cryptnet.dll", "wldap32.dll", "winspool.drv",
    "windowscodecs.dll", "cabinet.dll", "lz32.dll", "mpr.dll", "odbccp32.dll",
    "odbc32.dll", "pdh.dll", "imagehlp.dll", "normaliz.dll", "msacm32.dll",
    "msvfw32.dll", "avifil32.dll", "glu32.dll", "opengl32.dll", "credui.dll",
    "dhcpsapi.dll", "fltlib.dll", "fwpuclnt.dll", "ktmw32.dll", "ntmarta.dll",
    "qwave.dll", "rasapi32.dll", "rtworkq.dll", "scarddlg.dll", "winscard.dll",
    "sensapi.dll", "slc.dll", "sppc.dll", "tapi32.dll", "url.dll", "virtdisk.dll",
    "wbemprox.dll", "wintypes.dll", "coremessaging.dll",
]


def parse_pe_exports(path):
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        return None
    machine, nsec, _, _, _, opt_sz, _ = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
    opt_off = e_lfanew + 24
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic == 0x20B:
        dd_off = opt_off + 112
        arch = "x64"
    elif magic == 0x10B:
        dd_off = opt_off + 96
        arch = "x86"
    else:
        return None
    exp_rva, exp_sz = struct.unpack_from("<II", data, dd_off)
    sec_off = opt_off + opt_sz
    sections = []
    for i in range(nsec):
        s = sec_off + i * 40
        name = data[s:s + 8].rstrip(b"\0").decode("ascii", "replace")
        vsize, vaddr, rsz, roff, _, _, _, _, chars = struct.unpack_from("<IIIIIIHHI", data, s + 8)
        sections.append((vaddr, max(vsize, rsz), roff, rsz, chars, name))

    def rva_to_off(rva):
        for va, vsz, roff, rsz, _, _ in sections:
            if va <= rva < va + vsz:
                off = roff + (rva - va)
                return off if off < len(data) else None
        return None

    def rva_is_exec(rva):
        for va, vsz, _, _, chars, _ in sections:
            if va <= rva < va + vsz:
                return bool(chars & 0x20000000)
        return False

    def read_cstr(rva):
        off = rva_to_off(rva)
        if off is None:
            return None
        end = data.find(b"\0", off)
        if end < 0:
            return None
        return data[off:end].decode("ascii", "replace")

    if exp_rva == 0 or exp_sz == 0:
        return {"arch": arch, "exports": []}
    eoff = rva_to_off(exp_rva)
    if eoff is None or eoff + 40 > len(data):
        return None
    _, _, _, _, name_rva, base, nfuncs, nnames, funcs_rva, names_rva, ords_rva = struct.unpack_from(
        "<IIHHIIIIIII", data, eoff
    )
    foff = rva_to_off(funcs_rva)
    noff = rva_to_off(names_rva) if nnames else None
    ooff = rva_to_off(ords_rva) if nnames else None
    idx_to_names = {}
    if nnames and noff is not None and ooff is not None:
        for i in range(nnames):
            nrva = struct.unpack_from("<I", data, noff + i * 4)[0]
            oidx = struct.unpack_from("<H", data, ooff + i * 2)[0]
            nm = read_cstr(nrva) or ""
            idx_to_names.setdefault(oidx, []).append(nm)

    exports = []
    if foff is not None:
        for i in range(nfuncs):
            rva = struct.unpack_from("<I", data, foff + i * 4)[0]
            if rva == 0:
                continue
            ordinal = base + i
            fwd = None
            is_data = False
            if exp_rva <= rva < exp_rva + exp_sz:
                fwd = read_cstr(rva)
            else:
                is_data = not rva_is_exec(rva)
            names = idx_to_names.get(i, [None])
            for nm in names:
                entry = [ordinal, nm, fwd, 1 if is_data else 0]
                exports.append(entry)
    return {"arch": arch, "dll_name": read_cstr(name_rva), "exports": exports}


def parse_apisetschema(path):
    with open(path, "rb") as f:
        data = f.read()
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    _, nsec, _, _, _, opt_sz, _ = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
    sec_off = e_lfanew + 24 + opt_sz
    blob = None
    for i in range(nsec):
        s = sec_off + i * 40
        name = data[s:s + 8].rstrip(b"\0")
        vsize, vaddr, rsz, roff = struct.unpack_from("<IIII", data, s + 8)
        if name == b".apiset":
            blob = data[roff:roff + max(vsize, rsz)]
            break
    if not blob:
        return None
    ver, size, flags, count, entry_off, hash_off, hash_factor = struct.unpack_from("<IIIIIII", blob, 0)
    if ver != 6:
        return {"version": ver}
    mappings = {}
    for i in range(count):
        e = entry_off + i * 24
        eflags, name_off, name_len, hashed_len, val_off, val_cnt = struct.unpack_from("<IIIIII", blob, e)
        api_name = blob[name_off:name_off + name_len].decode("utf-16-le", "replace")
        hosts = []
        for j in range(val_cnt):
            v = val_off + j * 20
            vflags, n_off, n_len, v_off, v_len = struct.unpack_from("<IIIII", blob, v)
            cond = blob[n_off:n_off + n_len].decode("utf-16-le", "replace") if n_len else ""
            host = blob[v_off:v_off + v_len].decode("utf-16-le", "replace") if v_len else ""
            hosts.append([cond, host])
        mappings[api_name] = hosts
    return {"version": ver, "count": count, "mappings": mappings}


def main():
    out_dir = sys.argv[1]
    win_dir = os.environ.get("SystemRoot", r"C:\Windows")
    meta = {
        "platform": platform.platform(),
        "version": platform.version(),
        "machine": platform.machine(),
    }
    res = {"meta": meta, "x64": {}, "x86": {}}
    for arch, sub in (("x64", "System32"), ("x86", "SysWOW64")):
        base_dir = os.path.join(win_dir, sub)
        for dll in CORE_DLLS:
            p = os.path.join(base_dir, dll)
            if os.path.isfile(p):
                info = parse_pe_exports(p)
                if info is not None:
                    res[arch][dll.lower()] = info
    with gzip.open(os.path.join(out_dir, "exports.json.gz"), "wt", encoding="utf-8") as f:
        json.dump(res, f, separators=(",", ":"))

    apiset_path = os.path.join(win_dir, "System32", "apisetschema.dll")
    if os.path.isfile(apiset_path):
        ap = parse_apisetschema(apiset_path)
        with gzip.open(os.path.join(out_dir, "apisetschema.json.gz"), "wt", encoding="utf-8") as f:
            json.dump(ap, f, separators=(",", ":"))

    # Human-readable summary
    with open(os.path.join(out_dir, "summary.txt"), "w", encoding="utf-8") as f:
        f.write(f"Windows: {meta['platform']} ({meta['version']})\n")
        for arch in ("x64", "x86"):
            f.write(f"\n=== {arch} ({len(res[arch])} DLLs) ===\n")
            for dll, info in sorted(res[arch].items()):
                exps = info["exports"]
                named = sum(1 for e in exps if e[1])
                ord_only = sum(1 for e in exps if not e[1])
                fwds = sum(1 for e in exps if e[2])
                data_cnt = sum(1 for e in exps if e[3])
                f.write(f"  {dll:24s} total={len(exps):5d} named={named:5d} ord_only={ord_only:4d} fwd={fwds:4d} data={data_cnt:3d}\n")


if __name__ == "__main__":
    main()
