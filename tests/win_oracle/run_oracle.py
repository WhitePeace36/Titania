#!/usr/bin/env python3
"""
Standalone Windows 10.0.26100 Ground-Truth Oracle Verifier.

Compiles tests/win_oracle/errcode_oracle.c for x64 and/or i386, runs the exact
same binary under Titania in an isolated bwrap sandbox, and diffs every probe
(status, return value, LastError, extra output) against the golden baselines
captured on real Windows Server 2025 / Win11 24H2 (10.0.26100) via GitHub Actions.
"""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
SRC = os.path.join(HERE, "errcode_oracle.c")
GOLDEN = {
    "x64": os.path.join(HERE, "golden", "win26100_x64.tsv"),
    "x86": os.path.join(HERE, "golden", "win26100_x86.tsv"),
}
COMPILERS = {
    "x64": "x86_64-w64-mingw32-gcc",
    "x86": "i686-w64-mingw32-gcc",
}
BINS = {
    "x64": os.path.join(REPO, "build", "titania"),
    "x86": os.path.join(REPO, "build32", "titania"),
}


def detect_dll_path(arch):
    override = os.environ.get("TITANIA_ORACLE_DLL_PATH")
    if override is not None:
        return override
    base = os.path.expanduser("~/Projects/titania-deps/titania-built")
    cands = [
        os.path.join(base, "dxvk", "x64" if arch == "x64" else "x32"),
        os.path.join(base, "vkd3d-proton", "x64" if arch == "x64" else "x86"),
    ]
    return ":".join(d for d in cands if os.path.isdir(d))


EXT_DX_PREFIXES = (
    "p3.d3d11.", "p3.dxgi.",
    "p4.gfx.d3d11.", "p4.gfx.dxgi.", "p4.gfx.d3d12.", "p4.gfx.d3d9.",
)
# APIs returning HRESULT/LSTATUS/NTSTATUS/SECURITY_STATUS/UINT/GpStatus whose Windows contract does not define LastError.
NON_GLE_PREFIXES = (
    "ntdll.", "ole32.", "oleaut32.", "urlmon.", "ncrypt.", "msi.", "dwrite.", "iphlpapi.", "bcrypt.",
    "advapi.Reg", "shell32.SHGetKnownFolderPath",
    "p3.ntdll.", "p3.bcrypt.", "p3.ole32.", "p3.oleaut32.", "p3.pathcch.", "p3.advapi.Reg",
    "p3.advapi.ConvertStringSidToSidW.world", "p3.shell32.CommandLineToArgvW.",
    "p3.d3d11.", "p3.dxgi.",
    "p4.gfx.dxgi.", "p4.gfx.d3d11.", "p4.gfx.d3d12.", "p4.gfx.d3d9.",
    "p4.gfx.d2d1.", "p4.gfx.dwrite.", "p4.gfx.d3dcompiler.", "p4.gfx.wic.",
    "p4.gfx.gdiplus.", "p4.gfx.dwm.", "p4.gfx.ddraw.", "p4.gfx.dxcore.", "p4.gfx.dcomp.",
    "p5.media.mfplat.", "p5.media.dsound.", "p5.media.dinput8.", "p5.media.winmm.",
    "p5.sec.bcrypt.", "p5.sec.secur32.",
    "p5.net.urlmon.", "p5.net.rpcrt4.",
    "p5.shell.oleaut32.",
    "p5.shell.shell32.GetFolderPathW.", "p5.shell.shell32.ParseDisplayName.", "p5.shell.shell32.SHFileOperationW.",
    "p5.shell.shlwapi.UrlCanonicalizeW.", "p5.shell.shlwapi.MemStream.",
    "p6.crt.ucrt.", "p6.crt.msvcrt.", "p6.crt.vcruntime.",
    "p6.com.ole32.", "p6.com.oleaut32.", "p6.com.msxml6.", "p6.com.vbscript.", "p6.com.combase.",
    "p6.ui.uxtheme.CloseThemeData.", "p6.ui.uxtheme.GetThemePartSize.",
    "p6.sys.cfgmgr32.", "p6.sys.powrprof.", "p6.sys.netapi32.", "p6.sys.wintrust.",
    "p6.sys.ncrypt.", "p6.sys.msi.", "p6.sys.propsys.", "p6.sys.wbemprox.", "p6.sys.cabinet.",
    "p6.media.wasapi.", "p6.media.xaudio2.", "p6.media.mfreadwrite.", "p6.media.dshow.",
    "p7.sys.wmi.", "p7.sys.wvt.",
    "p7.dup.inherit.true_mask", "p7.dup.inherit.false_mask",
    "p8.surf.kf.", "p8.proc.cmdline.",
    "p9.com.", "p9.dwrite.", "p9.warp.", "p9.media.xaudio2.", "p9.crypto.sspi.", "p9.crypto.alg.",
)


def is_ext_dx(k):
    return k.startswith(EXT_DX_PREFIXES)


def is_undefined_gle(k):
    return k.startswith(NON_GLE_PREFIXES)


def load_tsv(path):
    rows = {}
    with open(path, encoding="utf-8") as f:
        for ln in f:
            ln = ln.strip()
            if not ln or ln.startswith("#"):
                continue
            parts = ln.split("\t")
            while len(parts) < 5:
                parts.append("")
            rows[parts[0]] = tuple(parts[1:5])
    return rows


def run_arch(arch, titania_bin, verbose=False, ret_only=False):
    golden = load_tsv(GOLDEN[arch])
    cache_root = os.path.expanduser("~/.cache")
    os.makedirs(cache_root, exist_ok=True)
    tmph = tempfile.mkdtemp(prefix=f"tt_oracle_{arch}_", dir=cache_root)
    try:
        exe = os.path.join(tmph, f"oracle_{arch}.exe")
        subprocess.run(
            [
                COMPILERS[arch], "-O2", "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-parameter", "-static", "-o", exe, SRC,
                # the golden's program is MSVC's: subsystem 6.0 (MinGW's default is 4.0/5.2, for which Windows reports other window frames)
                "-Wl,--major-subsystem-version=6,--minor-subsystem-version=0",
                "-luser32", "-lgdi32", "-ladvapi32",
            ],
            check=True,
        )
        out_tsv = os.path.join(tmph, "out.tsv")
        err_log = os.path.join(tmph, "err.log")
        cmd = [
            "bwrap",
            "--ro-bind", "/", "/",
            "--dev", "/dev",
            "--proc", "/proc",
            "--tmpfs", "/tmp",
            "--tmpfs", "/run",   # the sockets of the user's session and of the host's services, not only their variables
            "--ro-bind-try", "/run/opengl-driver", "/run/opengl-driver",
            "--unshare-net",
            "--bind", tmph, tmph,
            "--chdir", tmph,
            "--setenv", "HOME", tmph,
            "--setenv", "XDG_RUNTIME_DIR", tmph,
            "--setenv", "LC_ALL", "C",
            "--setenv", "DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent",
            "--setenv", "TITANIA_VCREDIST", "0",
            "--setenv", "TITANIA_AUDIO", "null",
        ]
        if os.path.exists("/dev/dri"):
            cmd += ["--dev-bind", "/dev/dri", "/dev/dri"]
        dll_path = detect_dll_path(arch)
        if dll_path:
            cmd += ["--setenv", "TITANIA_DLL_PATH", dll_path]
        cmd += [titania_bin, exe]
        with open(out_tsv, "wb") as fo, open(err_log, "wb") as fe:
            p = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=fo, stderr=fe, timeout=60)
        if p.returncode != 0:
            print(f"[{arch}] ERROR: oracle exited rc={p.returncode}", file=sys.stderr)
            return 1, 0, len(golden)
        actual = load_tsv(out_tsv)
    finally:
        shutil.rmtree(tmph, ignore_errors=True)

    ret_diffs, gle_diffs, extra_diffs = [], [], []
    exact = 0
    for k, wv in golden.items():
        tv = actual.get(k, ("MISSING", "", "", ""))
        if wv == tv:
            exact += 1
        elif wv[0] == tv[0] and wv[1] == tv[1]:
            if wv[2] != tv[2]:
                gle_diffs.append((k, wv, tv))
            else:
                extra_diffs.append((k, wv, tv))
        else:
            ret_diffs.append((k, wv, tv))

    tot = len(golden)
    ret_ok = tot - len(ret_diffs)
    contract_gle_diffs = [(k, wv, tv) for k, wv, tv in gle_diffs if not is_undefined_gle(k)]
    contract_ok = tot - len(ret_diffs) - len(contract_gle_diffs) - len(extra_diffs)
    ext_tot = sum(1 for k in golden if is_ext_dx(k))
    ext_ret = sum(1 for k, _, _ in ret_diffs if is_ext_dx(k))
    ext_cgle = sum(1 for k, _, _ in contract_gle_diffs if is_ext_dx(k))
    ext_extra = sum(1 for k, _, _ in extra_diffs if is_ext_dx(k))
    ext_ok = ext_tot - ext_ret - ext_cgle - ext_extra
    tt_tot = tot - ext_tot
    tt_ret = len(ret_diffs) - ext_ret
    tt_cgle = len(contract_gle_diffs) - ext_cgle
    tt_ok = contract_ok - ext_ok
    print(
        f"[{arch}] {tot} probes | exact={exact}/{tot} ({exact*100/tot:.1f}%) | "
        f"ret_match={ret_ok}/{tot} ({ret_ok*100/tot:.1f}%) | "
        f"ret_diff={len(ret_diffs)} gle_diff={len(gle_diffs)} extra_diff={len(extra_diffs)}"
    )
    print(
        f"[{arch}] contract={contract_ok}/{tot} ({contract_ok*100/tot:.1f}%) "
        f"[titania={tt_ok}/{tt_tot} ({tt_ok*100/tt_tot:.1f}%, ret_diff={tt_ret} gle_diff={tt_cgle}) | "
        f"ext_dx={ext_ok}/{ext_tot} ({ext_ok*100/ext_tot:.1f}%, ret_diff={ext_ret} gle_diff={ext_cgle})]"
    )
    if verbose:
        if ret_diffs:
            print(f"  -- {arch} RETURN/STATUS MISMATCHES ({len(ret_diffs)}) --")
            for k, wv, tv in ret_diffs:
                print(f"    {k:46s} | WIN={wv[0]} ret={wv[1]} gle={wv[2]} {wv[3]} | TT={tv[0]} ret={tv[1]} gle={tv[2]} {tv[3]}")
        if not ret_only and gle_diffs:
            print(f"  -- {arch} GLE-ONLY MISMATCHES ({len(gle_diffs)}) --")
            for k, wv, tv in gle_diffs:
                print(f"    {k:46s} | WIN gle={wv[2]} {wv[3]} | TT gle={tv[2]} {tv[3]}")
        if not ret_only and extra_diffs:
            print(f"  -- {arch} EXTRA-ONLY MISMATCHES ({len(extra_diffs)}) --")
            for k, wv, tv in extra_diffs:
                print(f"    {k:46s} | WIN={wv[3]} | TT={tv[3]}")

    fails = len(ret_diffs) if ret_only else (len(ret_diffs) + len(gle_diffs) + len(extra_diffs))
    return (0 if fails == 0 else 1), exact, tot


def main():
    ap = argparse.ArgumentParser(description="Verify Titania against real Windows 10.0.26100 oracle baselines.")
    ap.add_argument("--arch", choices=("x64", "x86", "both"), default="both")
    ap.add_argument("--ret-only", action="store_true", help="Only fail on return/exception mismatches")
    ap.add_argument("-v", "--verbose", action="store_true", help="Print every mismatch")
    args = ap.parse_args()

    arches = ("x64", "x86") if args.arch == "both" else (args.arch,)
    rc = 0
    for a in arches:
        r, _, _ = run_arch(a, BINS[a], verbose=args.verbose, ret_only=args.ret_only)
        rc |= r
    sys.exit(rc)


if __name__ == "__main__":
    main()
