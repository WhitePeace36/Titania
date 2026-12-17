#!/usr/bin/env python3
"""Generate the loader oracle's scenario DLL tree: tools/win_probe/loader/scen/.

Writes one C file per DLL, .def files, the SxS manifests, mods.h (the module table the driver filters
PEB->Ldr and notifications by) and build_msvc.cmd / build_mingw.sh. The output is deterministic and
checked in, so CI only needs a compiler. Usage: python3 -I gen.py [outdir]
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, 'scen')

SXS = 'lt.sxsasm'  # private assembly; its DLL lives in <exe dir>\lt.sxsasm\

# name: dir = output subdir, deps = static imports, crt = links the C runtime (TLS directory, delay helper),
# body = C after the includes (default: plain DllMain + <name>_fn), defs = .def EXPORTS lines,
# pre = import lib made from the .def before any DLL links (cycle), delay = delay-loaded deps.
# Order is build order: a DLL comes after everything it links against.
MODS = {
    'dia_d': {}, 'dia_b': {'deps': ['dia_d']}, 'dia_c': {'deps': ['dia_d']}, 'dia_a': {'deps': ['dia_b', 'dia_c']},
    'cyc_a': {'deps': ['cyc_b'], 'pre': True, 'defs': ['cyc_a_fn', 'cyc_a_sum']},
    'cyc_b': {'deps': ['cyc_a'], 'pre': True, 'defs': ['cyc_b_fn', 'cyc_b_sum']},
    'fail_dep': {},
    'fail_init': {'body': '''
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID res)
{
    (void)h;
    ldr_log_event("fail_init", "dm", r, res != NULL);
    return r != DLL_PROCESS_ATTACH;
}
__declspec(dllexport) int fail_init_fn(void) { return 1; }
'''},
    'fail_par': {'deps': ['fail_dep', 'fail_init']},
    'fwd_dst': {'defs': ['dst_fn @1', 'dst_ord @2', 'dst_fn2 @3'], 'body': '''
LDR_DLLMAIN("fwd_dst")
int dst_fn(void) { return 101; }
int dst_ord(void) { return 102; }
int dst_fn2(void) { return 103; }
'''},
    'fwd_mid': {'defs': ['mid_fn = fwd_dst.dst_fn2'], 'body': 'LDR_DLLMAIN("fwd_mid")\n'},
    'fwd_src': {'defs': ['f_name = fwd_dst.dst_fn', 'f_ord = fwd_dst.#2', 'f_chain = fwd_mid.mid_fn',
                         'f_sleep = api-ms-win-core-synch-l1-2-0.Sleep'], 'body': 'LDR_DLLMAIN("fwd_src")\n'},
    'fwd_use': {'deps': ['fwd_src'], 'body': '''
__declspec(dllimport) int f_name(void);
__declspec(dllimport) int f_ord(void);
__declspec(dllimport) int f_chain(void);
__declspec(dllimport) void f_sleep(void); /* really Sleep(DWORD): only its IAT value is read */
LDR_DLLMAIN("fwd_use")
__declspec(dllexport) int fwd_use_sum(void) { return f_name() + f_chain() * 1000 + f_ord() * 1000000; }
__declspec(dllexport) void *fwd_use_sleep(void) { return (void *)&f_sleep; }
'''},
    'tls_mod': {'crt': True, 'body': '''
static LDR_THREAD int tls_var = 0x1234;

static void NTAPI tls_cb(PVOID h, DWORD r, PVOID res)
{
    (void)h;
    ldr_log_event("tls_mod", "cb", r, res != NULL);
}

#ifdef _MSC_VER
#pragma section(".CRT$XLB", read)
#ifdef _WIN64
#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:tls_mod_cb")
#else
#pragma comment(linker, "/INCLUDE:__tls_used")
#pragma comment(linker, "/INCLUDE:_tls_mod_cb")
#endif
__declspec(allocate(".CRT$XLB")) const PIMAGE_TLS_CALLBACK tls_mod_cb = tls_cb;
#else
__attribute__((section(".CRT$XLB"), used)) const PIMAGE_TLS_CALLBACK tls_mod_cb = tls_cb;
#endif

LDR_DLLMAIN("tls_mod")
__declspec(dllexport) int tls_get(void) { return tls_var++; }
'''},
    'thr_dis': {'body': '''
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID res)
{
    ldr_log_event("thr_dis", "dm", r, res != NULL);
    if (r == DLL_PROCESS_ATTACH)
        ldr_log_event("thr_dis", "dtlc", DisableThreadLibraryCalls(h), 0);
    return TRUE;
}
__declspec(dllexport) int thr_dis_fn(void) { return 1; }
'''},
    'thr_mk': {'body': '''
static HANDLE g_thr, g_go;

static DWORD WINAPI thr_proc(LPVOID p)
{
    (void)p;
    ldr_log_event("thr_mk", "run", 0, 0);
    SetEvent(g_go);
    return 0;
}

/* The new thread's DLL_THREAD_ATTACH needs the loader lock this DllMain holds: the wait must time out. */
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID res)
{
    DWORD tid = 0;
    (void)h;
    ldr_log_event("thr_mk", "dm", r, res != NULL);
    if (r == DLL_PROCESS_ATTACH) {
        g_go = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_thr = g_go ? CreateThread(NULL, 0, thr_proc, NULL, CREATE_SUSPENDED, &tid) : NULL;
        if (g_thr) {
            ldr_log_role(tid, LDR_ROLE_WORKER);
            ResumeThread(g_thr);
            ldr_log_event("thr_mk", "wait", WaitForSingleObject(g_go, 300), 0);
        }
    } else if (r == DLL_PROCESS_DETACH && g_go) {
        CloseHandle(g_go);
    }
    return TRUE;
}
/* The driver joins and closes it before FreeLibrary. */
__declspec(dllexport) HANDLE thr_mk_thread(void) { return g_thr; }
'''},
    'rc': {}, 'dx': {},
    'sub_x': {'dir': 'sub'}, 'sub_y': {'dir': 'sub', 'deps': ['sub_x']},
    'dl_tgt': {'defs': ['dl_tgt_fn']},
    'dl_user': {'crt': True, 'delay': ['dl_tgt'], 'body': '''
__declspec(dllimport) int dl_tgt_fn(void);
LDR_DLLMAIN("dl_user")
__declspec(dllexport) int dl_user_call(void) { return dl_tgt_fn(); }
'''},
    'sxs_dll': {'dir': SXS},
    'pin': {},
}

SXS_APP = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="lt.app" version="1.0.0.0" processorArchitecture="*"/>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="%s" version="1.0.0.0" processorArchitecture="*"/>
    </dependentAssembly>
  </dependency>
</assembly>
''' % SXS

SXS_ASM = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="%s" version="1.0.0.0" processorArchitecture="%%s"/>
  <file name="sxs_dll.dll"/>
</assembly>
''' % SXS  # concrete arch here, "*" in the reference: the pattern comctl32 v6 uses


def c_source(name, m):
    out = ['/* generated by gen.py: do not edit */', '#include "../ldrtrace.h"', '']
    if 'body' in m:
        out.append(m['body'].strip('\n'))
    else:
        exp = '' if 'defs' in m else '__declspec(dllexport) '
        deps = m.get('deps', [])
        out += ['__declspec(dllimport) int %s_fn(void);' % d for d in deps]
        out += ['LDR_DLLMAIN("%s")' % name, '%sint %s_fn(void) { return %d; }' % (exp, name, 1 + list(MODS).index(name))]
        if deps:  # calls every import, so the linker keeps them
            out.append('%sint %s_sum(void) { return %s_fn()%s; }' % (exp, name, name, ''.join(' + %s_fn()' % d for d in deps)))
    return '\n'.join(out) + '\n'


def def_file(name, m, gnu):
    # GNU ld only takes an ordinal forwarder ("dll.#2") quoted; MSVC requires no spaces around '='.
    q = lambda e: (e.replace('= ', '= "') + '"' if '.#' in e else e) if gnu else e.replace(' = ', '=')
    return 'LIBRARY %s.dll\nEXPORTS\n%s\n' % (name, '\n'.join(q(e) for e in m['defs']))


def forwards(m):
    return any('=' in e for e in m.get('defs', []))


def gnu_def(name):
    return name + ('.gnu.def' if any('.#' in e for e in MODS[name].get('defs', [])) else '.def')


def dll_path(name, sep):
    d = MODS[name].get('dir')
    return (d + sep if d else '') + name + '.dll'


def mingw_script():
    s = ['#!/bin/sh', '# generated by gen.py: do not edit',
         '# usage: build_mingw.sh OUTDIR x86_64|i686   (MinGW-w64 GCC >= 13 for PE TLS)',
         'set -eu', 'S=$(cd "$(dirname "$0")" && pwd)', 'O=$1', 'A=$2', 'B=$O/obj',
         'CC="$A-w64-mingw32-gcc"', 'DT="$A-w64-mingw32-dlltool"',
         'E=DllMain; [ "$A" = i686 ] && E=_DllMain@12',
         'CF="-O2 -Wall -Wextra -I$S/.."',
         '# no CRT: the entry point is DllMain itself; GCC must not turn loops into memcpy/memset calls',
         'NOCRT="-nostdlib -fno-stack-protector -fno-tree-loop-distribute-patterns -Wl,-e,$E"',
         'mkdir -p "$B" "$O/sub" "$O/%s"' % SXS,
         'SA=amd64; [ "$A" = i686 ] && SA=x86',
         'cp "$S/sxs.manifest" "$O/sxs.manifest"', 'cp "$S/%s.$SA.manifest" "$O/%s/%s.manifest"' % (SXS, SXS, SXS),
         '$CC $CF $NOCRT -shared -o "$O/ldr_log.dll" "$S/ldr_log.c" -lkernel32']
    for n, m in MODS.items():
        if m.get('pre'):
            s.append('$DT -d "$S/%s.def" -l "$B/lib%s.a" -D %s.dll' % (n, n, n))
    for n, m in MODS.items():
        libs = []
        for d in m.get('deps', []):
            libs.append('"$B/lib%s.a"' % d if MODS[d].get('pre') or forwards(MODS[d]) else '"$O/%s"' % dll_path(d, '/'))
        for d in m.get('delay', []):
            s.append('$DT -d "$S/%s.def" -y "$B/lib%s_delay.a" -D %s.dll' % (d, d, d))
            libs.append('"$B/lib%s_delay.a"' % d)
        if 'defs' in m:
            libs.insert(0, '"$S/%s"' % gnu_def(n))
        crt = '' if m.get('crt') else '$NOCRT '
        s.append('$CC $CF %s-shared -o "$O/%s" "$S/%s.c" %s "$O/ldr_log.dll" -lkernel32'
                 % (crt, dll_path(n, '/'), n, ' '.join(libs)))
        if forwards(m):  # ld cannot import forwarded exports from the DLL itself
            s.append('$DT -d "$S/%s" -l "$B/lib%s.a" -D %s.dll' % (gnu_def(n), n, n))
    s.append('$CC $CF -o "$O/loader_oracle.exe" "$S/../loader_oracle.c" "$O/ldr_log.dll"')
    return '\n'.join(s) + '\n'


def msvc_script():
    sx = SXS
    s = ['@echo off', 'rem generated by gen.py: do not edit',
         'rem usage (from a VS developer prompt of that arch): build_msvc.cmd OUTDIR x64^|x86 [md^|mt]',
         'setlocal', 'set "S=%~dp0"', 'set "O=%~f1"', 'set "M=%~2"', 'set "B=%O%\\obj"',
         'if /i "%~3"=="md" (set CRT=/MD) else (set CRT=/MT)',
         'if /i "%M%"=="x86" (set SA=x86) else (set SA=amd64)',
         'set CF=/nologo /c /O1 /W3 /I"%S%.."',
         'rem no CRT: the entry point is DllMain itself',
         'set NOCRT=/GS- /Zl', 'set LNOCRT=/NODEFAULTLIB /ENTRY:DllMain',
         'set LF=/nologo /DLL /INCREMENTAL:NO']
    for d in ('%B%', '%O%\\sub', '%O%\\' + sx):
        s.append(f'if not exist "{d}" mkdir "{d}" || exit /b 1')
    s += ['copy /y "%S%sxs.manifest" "%O%\\sxs.manifest" >nul || exit /b 1',
          f'copy /y "%S%{sx}.%SA%.manifest" "%O%\\{sx}\\{sx}.manifest" >nul || exit /b 1',
          'cl %CF% %NOCRT% /Fo"%B%\\ldr_log.obj" "%S%ldr_log.c" || exit /b 1',
          'link %LF% %LNOCRT% /OUT:"%O%\\ldr_log.dll" /IMPLIB:"%B%\\ldr_log.lib" "%B%\\ldr_log.obj" kernel32.lib || exit /b 1']
    for n, m in MODS.items():
        if m.get('pre'):  # also writes <n>.exp, which the DLL links with instead of making its own import lib
            s.append(f'lib /nologo /def:"%S%{n}.def" /out:"%B%\\{n}.lib" /machine:%M% || exit /b 1')
    for n, m in MODS.items():
        objs = [f'"%B%\\{n}.obj"']
        if m.get('pre'):
            objs.append(f'"%B%\\{n}.exp"')
        elif 'defs' in m:
            objs.append(f'/DEF:"%S%{n}.def"')
        objs += [f'"%B%\\{d}.lib"' for d in m.get('deps', []) + m.get('delay', [])]
        if m.get('delay'):
            objs += [f'/DELAYLOAD:{d}.dll' for d in m['delay']] + ['delayimp.lib']
        imp = '' if m.get('pre') else f' /IMPLIB:"%B%\\{n}.lib"'
        cf, lf = ('%CRT%', '') if m.get('crt') else ('%NOCRT%', ' %LNOCRT%')
        s.append(f'cl %CF% {cf} /Fo"%B%\\{n}.obj" "%S%{n}.c" || exit /b 1')
        s.append(f'link %LF%{lf} /OUT:"%O%\\{dll_path(n, chr(92))}"{imp} {" ".join(objs)} "%B%\\ldr_log.lib" kernel32.lib || exit /b 1')
    s.append('cl /nologo /O2 /std:c11 /W3 %CRT% /Fo"%B%\\loader_oracle.obj" /Fe"%O%\\loader_oracle.exe" '
             '"%S%..\\loader_oracle.c" "%B%\\ldr_log.lib" || exit /b 1')
    return '\r\n'.join(s) + '\r\n'


def mods_h():
    return ('/* generated by gen.py: do not edit. Every scenario DLL, lowercase, no extension. */\n'
            'static const char *const k_mods[] = {%s};\n' % ', '.join('"%s"' % n for n in MODS))


def main():
    files = {'ldr_log.c': '/* generated by gen.py: do not edit */\n#define LDR_LOG_BUILD\n#include "../ldrtrace.h"\n',
             'mods.h': mods_h(), 'sxs.manifest': SXS_APP,
             SXS + '.amd64.manifest': SXS_ASM % 'amd64', SXS + '.x86.manifest': SXS_ASM % 'x86',
             'build_mingw.sh': mingw_script(), 'build_msvc.cmd': msvc_script()}
    for n, m in MODS.items():
        files[n + '.c'] = c_source(n, m)
        if 'defs' in m:
            files[n + '.def'] = def_file(n, m, False)
            if any('.#' in e for e in m['defs']):
                files[n + '.gnu.def'] = def_file(n, m, True)
    os.makedirs(OUT, exist_ok=True)
    for f, text in sorted(files.items()):
        with open(os.path.join(OUT, f), 'w', newline='') as fh:
            fh.write(text)
    os.chmod(os.path.join(OUT, 'build_mingw.sh'), 0o755)
    print('gen.py: %d files in %s' % (len(files), OUT))


if __name__ == '__main__':
    main()
