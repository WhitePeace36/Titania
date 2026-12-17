#!/usr/bin/env python3
"""Write docs/missing/: everything Titania still lacks for Windows parity, as checklists an agent can tick.

usage: generate.py --tree TITANIA --cov COV_JSON --idx WINEIDX_JSON --iface IFACE_JSON --sdk SDKAPI_LIST
                   --wine-sha SHA --out DIR [--prune]
Ticks survive regeneration: an item ticked by hand stays ticked; an item the measurement now finds implemented is
ticked and marked verified; --prune drops verified items.
"""
import argparse, collections, json, os, re, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from missing_groups import FILES, GROUPS, SYSCALL, CORE  # noqa: E402

ap = argparse.ArgumentParser()
for a in ('tree', 'cov', 'idx', 'iface', 'sdk', 'wine-sha', 'out'):
    ap.add_argument('--' + a, required=True)
ap.add_argument('--prune', action='store_true')
A = ap.parse_args()

cov = json.load(open(A.cov))
idx = json.load(open(A.idx))
iface = json.load(open(A.iface))
sdk = [l.strip() for l in open(A.sdk)]
TREE, OUT, WSHA = A.tree, A.out, A.wine_sha
commit = subprocess.run(['git', '-C', TREE, 'rev-parse', '--short', 'HEAD'], capture_output=True, text=True).stdout.strip() or 'HEAD'
GH = 'https://github.com/WhitePeace36/Titania/blob/%s/' % commit
WINE = 'https://github.com/wine-mirror/wine/blob/%s/' % WSHA
WINE_TREE = 'https://github.com/wine-mirror/wine/tree/%s/dlls/' % WSHA
LEARN = 'https://learn.microsoft.com/en-us/windows/win32/api/'
SEARCH = 'https://learn.microsoft.com/en-us/search/?terms='
os.makedirs(OUT, exist_ok=True)

# Microsoft docs: interfaces and header index pages
iface_doc, headers = {}, set()
for f in sdk:
    m = re.match(r'sdk-api-src/content/([^/]+)/nn-\1-([^/]+)\.md$', f)
    if m:
        iface_doc.setdefault(m.group(2), m.group(1))
    m = re.match(r'sdk-api-src/content/([^/]+)/index\.md$', f)
    if m:
        headers.add(m.group(1))

# the Titania file that holds most of a DLL's exports (where new ones go)
main_file = {}
cnt = collections.defaultdict(collections.Counter)
for fn in os.listdir(os.path.join(TREE, 'src')):
    if not fn.endswith(('.cpp', '.inc')):
        continue
    s = open(os.path.join(TREE, 'src', fn), errors='replace').read()
    for m in re.finditer(r'TT_EXPORTS\(\s*"([^"]+)"\s*,\s*\w+\s*,(.*?)\)\s*;?\s*$', s, re.S | re.M):
        cnt[m.group(1)]['src/' + fn] += len(re.findall(r'TT_X(?:NT)?\(|\{\s*"', m.group(2))) or 1
for d, c in cnt.items():
    main_file[d] = c.most_common(1)[0][0]


def target_file(d):
    if d in main_file:
        return main_file[d]
    g = cov['group'].get(d)
    return None if not g else 'a new src/%s.cpp (builtin group %s)' % (re.sub(r'\W', '_', d), g)


syscall_names = set(cov.get('syscalls_missing', []))

# ------------------------------------------------------------------ assign every missing item to a group
P3 = {
    'p3-1-kernel': ['kernel32', 'kernelbase', 'ntdll', 'psapi', 'version', 'userenv', 'powrprof', 'profapi', 'sechost', 'ktmw32', 'lz32', 'normaliz',
                    'icu', 'icuuc', 'icuin', 'fltlib', 'virtdisk', 'wofutil', 'cldapi', 'resutils', 'winsta', 'vssapi', 'esent', 'synchronization',
                    'pdh', 'mscms', 'apisetschema', 'utildll', 'vdmdbg', 'tbs', 'srclient', 'atl', 'atlthunk'],
    'p3-2-win32-ui': ['user32', 'gdi32', 'comctl32', 'comctl32_v6', 'comdlg32', 'imm32', 'uxtheme', 'dwmapi', 'msimg32', 'usp10', 'riched20', 'riched32',
                      'msftedit', 'winspool.drv', 'spoolss', 'winprint', 'localspl', 'localui', 'compstui', 'printui', 'prntvpt', 'xpsprint', 'xpssvcs',
                      'icmui', 'fontsub', 't2embed', 'dciman32', 'magnification', 'wing32', 'msls31', 'fntcache', 'winmm'],
    'p3-3-com': ['ole32', 'oleaut32', 'combase', 'rpcrt4', 'olepro32', 'oledlg', 'olecli32', 'olesvr32', 'olethk32', 'comcat', 'coml2', 'comsvcs', 'xolehlp',
                 'mtxdm', 'iprop', 'rometadata', 'wintypes', 'actxprxy', 'dispex'],
    'p3-4-shell': ['shell32', 'shlwapi', 'shcore', 'shfolder', 'packager', 'url'],
    'p3-5-security': ['advapi32', 'crypt32', 'bcrypt', 'bcryptprimitives'],
    'p3-6-crt': ['ucrtbase', 'msvcrt', 'msvcrt20', 'msvcrt40', 'msvcr70', 'msvcr71', 'msvcrtd', 'crtdll', 'msvcirt'],
}
P3_NOTES = {
    'p3-1-kernel': ('The kernel API outside what games use directly: files, processes, NLS/locale, resources, consoles, transactions, tape, mailslots, '
                    'UMS, enclaves, and ntdll\'s Rtl* helpers.', 'kernel32 and kernelbase are the Win32 layer over ntdll system calls.',
                    'Most missing names are rare (transactions, tape, UMS, Win9x leftovers): do the "documented and in Wine" tier first. '
                    'ntdll\'s Rtl* helpers are pure user-mode code and easy to take in batches (string, bitmap, compression, AVL/splay trees, timezone, '
                    'path conversion). Keep host details out of every answer.'),
    'p3-2-win32-ui': ('Windowing, GDI drawing, common controls, input methods, themes, DWM, printing.', 'user32 and gdi32 sit on win32k; '
                      'comctl32 draws the common controls; uxtheme the visual styles.', 'Titania\'s windows are Wayland toplevels and subsurfaces; GDI '
                      'draws in software and presents through wl_shm. Missing user32 names are mostly DDE, MDI, window stations, legacy shell hooks; uxtheme\'s '
                      'missing calls are theme-part queries (return the classic metrics consistently); printing now exists (winspool, printer DCs).'),
    'p3-3-com': ('COM activation and marshalling, OLE (embedding, drag and drop, storage), OLE Automation (VARIANT, BSTR, SAFEARRAY, type libraries, '
                 'IDispatch), RPC.', 'ole32/combase run apartments and marshalling; oleaut32 does automation; rpcrt4 the NDR engine and RPC transports.',
                 'Titania has its own COM runtime, out-of-process COM, type libraries and NDR. Missing: OLE embedding helpers, many VARIANT arithmetic and '
                 'conversion functions (VarAdd, VarCmp ... in oleaut32: pure code, Wine\'s variant.c and vartype.c are the reference), CreateTypeLib2/ICreateTypeLib, '
                 'picture objects (OleLoadPicture), the user-marshal helpers (*_UserSize/Marshal/Unmarshal/Free), and RPC transports beyond ncalrpc/ncacn_np.'),
    'p3-4-shell': ('Shell functions: paths and strings (shlwapi), folders, file associations, icons, drag and drop, the shell namespace (PIDLs), '
                   'notifications.', 'shell32 talks to explorer; shlwapi is pure helper code.', 'Many shlwapi string and path helpers are missing and are '
                   'easy batch work. shell32: PIDL helpers (IL*), icon extraction, SHChangeNotify (map to inotify for the prefix), SHAppBarMessage.'),
    'p3-5-security': ('Security descriptors, ACLs, tokens, LSA, services control, registry extras, CryptoAPI (advapi32 Crypt*), certificates (crypt32), '
                      'CNG (bcrypt).', 'advapi32 forwards much to sechost and kernelbase.', 'Titania runs everything as one elevated user: LSA and '
                      'auditing calls should answer as on a stand-alone machine; certificate store and CNG gaps are the ones programs notice.'),
    'p3-6-crt': ('The C runtime that is part of Windows (ucrtbase.dll, msvcrt.dll). The VC++ runtimes (vcruntime140, msvcp140, msvcr80 to 120) come from '
                 'Microsoft\'s installer and are not listed.', 'ucrtbase is the Universal CRT of Windows 10.', 'Titania\'s CRT is its own (src/crt_*.cpp). '
                 'The scanner could not see about 1,190 CRT function bodies and counted them as real, so this list is a lower bound of what is missing.'),
    'p4-other': ('Windows components outside the three priorities: administration tools, legacy and server features, Office-era helpers, accessories. '
                 'win32u is the system-call stub DLL of win32k (NtUser*, NtGdi*): programs do not call it, so it waits here unless a DRM is found that reads its numbers.',
                 'See each DLL.', 'Work here only after P1 to P3, unless a program you test needs a specific function.'),
}
for d in P3.values():
    pass
p3_of = {d: f for f, ds in P3.items() for d in ds}

items = collections.defaultdict(list)   # group key -> [item]
group_of_item = {}
gdefs = {g['id']: g for g in GROUPS}


def match_group(dll, name, status):
    for g in GROUPS:
        if dll not in g['dlls']:
            continue
        if g.get('only') and g['only'] != status:
            continue
        if g.get('syscalls_only') and name not in syscall_names and 'Nt' + name[2:] not in syscall_names:
            continue
        if g.get('pattern') and not re.match(g['pattern'], name):
            continue
        return g['id']
    if dll in p3_of:
        return 'p3:' + p3_of[dll] + ':' + dll
    return 'p4:' + dll


nt_missing = set(cov['dlls']['ntdll']['missing']) | set(cov['dlls']['ntdll']['stub'])
for dll, v in cov['dlls'].items():
    if v['source'] != 'titania':
        continue
    for status in ('stub', 'missing'):
        for n in v[status]:
            if dll == 'ntdll' and n.startswith('Zw') and 'Nt' + n[2:] in nt_missing:
                continue   # the Zw twin goes with its Nt function
            k = match_group(dll, n, status)
            items[k].append({'kind': 'fn', 'dll': dll, 'name': n, 'status': status, 'w': idx.get(dll + '!' + n, {}),
                             'loc': cov['stub_loc'].get(dll + '!' + n)})
for n in sorted(syscall_names - nt_missing):   # numbers whose name ntdll does not export by Windows' list
    items['ac-syscalls'].append({'kind': 'fn', 'dll': 'ntdll', 'name': n, 'status': 'missing', 'w': idx.get('ntdll!' + n, {}), 'loc': None})
for dll, cl in cov['classes'].items():
    for kind, key, label in cl:
        k = next((gg['id'] for gg in GROUPS if dll in gg.get('classes_from', [])), None) or match_group(dll, label, 'missing')
        if k.startswith('p'):   # classes of DLLs no group claims: by DLL
            pass
        items[k].append({'kind': 'class', 'dll': dll, 'name': label, 'key': key, 'ckind': kind})
for g in GROUPS:
    for api in g.get('iface', []):
        for name, nmeth, iid in iface.get(api, {}).get('missing', []):
            items[g['id']].append({'kind': 'iface', 'dll': api, 'name': name, 'methods': nmeth, 'iid': iid})

TASKS = {
    'core-seen': [
        'Direct-syscall & Nt*/Zw* user-pointer probing via zero-syscall tt_probe_* (return STATUS_ACCESS_VIOLATION / STATUS_GUARD_PAGE_VIOLATION instead of host SIGSEGV across all Nt* syscalls; ARC Raiders / anti-cheat / Chromium).',
        'Handle access-rights enforcement (TT_ACCESS_TRACKED, SYNCHRONIZE, PROCESS_QUERY_LIMITED_INFORMATION, THREAD_QUERY/SET_INFORMATION, SECTION_MAP_*) and pseudo-handle (-1/-2/-4/-5/-6) STATUS_OBJECT_TYPE_MISMATCH parity across all NT syscalls (AION 2 / ARC Raiders).',
        'Live non-Titania parent process visibility across SystemProcessIdInformation (class 88), SystemProcessInformation (class 5), and TH32CS_SNAPPROCESS via /proc/<pid>/exe (AION 2 / Steam / reaper).',
        'Hot-path performance & Wayland frame pacing: 0-XMM-spill WINAPI sync/wait/input/time paths, WaitOnAddress/CV LIFO + short spin, WM_MOUSEMOVE msg_waiting wake-gating, tt-wayland wp_presentation_feedback throttling + vk_surface wp_content_type_v1, PR_SET_TIMERSLACK + 100 ns wait precision, leaf Invariant-TSC QPC, and never mutating Linux thread priorities (setpriority/sched_setscheduler/rtkit) from Windows priority APIs (Deadlock / GW2).',
        'In-image builtin WNDPROC thunk identity (tt_builtin_thunk_target across all builtin DLLs with compact lazy PE EATs) and User32 sync_backend/ShowWindow/SetWindowLong WM_SIZE state machine parity (FragPunk / codepage awmsg).',
        'Wayland buffer attach refcounting (gdi_buf::busy + wl_buffer.release), seat keyboard/pointer loss teardown, CLOCK_MONOTONIC pthread_cond_clockwait, and i386 inline-asm [[gnu::noinline, gnu::noipa]] enforced via tools/audit_guardrails.py.',
        'x64/i386 SEH/CONTEXT parity (EFlags restore/sanitize, Dr0-Dr7, CONTEXT_ARCH, XState) and per-DLL shared-export-table ordinal parity in src/ordinals.inc (Plutonium BO2 / xinput* / dwmapi / shcore / uxtheme).',
        'i386: realign the stack to 16 bytes at every crossing from Windows code into host code (native anti-cheat modules, lsteamclient, unix-call thunks, Vulkan); CachyOS lib32-glibc fork() faulted on a 4-byte-aligned stack (BattleBit EAC launcher, topic 207e).',
        'Untrusted binary parser & integer-overflow safety + libFuzzer regression coverage across GDI/GDI+/WIC/MSI/CAB/LZX/version/cursoricon/DNS/ASN.1/OLE/MF/DShow/XAudio2 under -fno-exceptions (GW2 / Wave C fuzzers).',
        'Unresolved static imports: fail like Windows (STATUS_ENTRYPOINT_NOT_FOUND, error box) and log every missing name instead of a silent exit (AION 2, topic 216).',
        'System DLLs exist as files in system32/SysWOW64 matching the loaded images (AION 2 opened system32\\ntdll.dll, topic 216).',
        'The prefix looks like a fresh Windows 10: directories, files and registry keys programs probe (C:\\windows\\WinSxS missing broke Plutonium; topics 214b, 218).',
        'Symlinks are reparse points (FILE_ATTRIBUTE_REPARSE_POINT): recursive deletes and copies must not follow them (topic 212 review H1).',
        'No Wine or Linux details leak to ordinary programs (wine_* exports via GetProcAddress made GW2 report "Wine 0.0-unknown"; DECISIONS 46). Also check environment variables and registry.',
        'System information is consistent across APIs: GetPerformanceInfo, GlobalMemoryStatusEx, processor identity, the host name\'s addresses (topic 215).',
        '32-bit D3DCompile needs a 32-bit vkd3d (Plutonium launcher draws nothing): ship it with Titania\'s deps.',
        'Behaviour audit of functions that look implemented but differ from Windows in edge cases (CommandLineToArgvW, WSAIoctl argument sizes, optional-NULL crypt32/cert store handles, versioned cbSize structs, UTF-16 vs UTF-8 sizing): compare with Wine\'s tests per DLL.'],
    'ac-syscalls': ['Complete remaining high-value Nt*/Zw* syscalls, probe all caller pointers via tt_probe_* (Class A), and enforce handle access rights & pseudo-handle STATUS_OBJECT_TYPE_MISMATCH parity (Classes B & C).'],
    'ac-steam': ['BattlEye on by default like Easy Anti-Cheat (src/anticheat.cpp ac_switches: be = all < 0 ? 1 : all; docs/ANTICHEAT.md, README.md, docs/arch/README.md).',
                 'One online session each in an Easy Anti-Cheat and a BattlEye title (needs the maintainer\'s account).',
                 'Steam: ship lsteamclient so Steam games run without an installed Proton (review G1, docs/STEAM.md 80).',
                 'Steam overlay (GameOverlayRenderer64.dll under DXVK) and Steam Input (review G3).'],
    'ac-licensing': ['Kernel-driver services: StartService of a SERVICE_KERNEL_DRIVER fails with ERROR_SERVICE_NEVER_STARTED today (src/services.cpp ~631); check what Wine answers (winedevice.exe) with one Proton-working title that installs a driver, and match it.'],
    'dotnet': ['.NET Framework 3.5 from Microsoft\'s offline installer (review N7).', 'XNA Framework 3.1 from Microsoft\'s redistributable (review N7).',
               'The 112 missing mscoree hosting exports: forward to mscoreei.dll of the installed Framework.'],
    'gfx-compiler': ['Decide whether Microsoft\'s d3dcompiler_47.dll can be installed instead of the builtin (license; review N5).'],
    'gfx-legacy': ['A second source for the D3DX DLLs when Microsoft\'s DirectX June 2010 download is unreachable (review N2).'],
    'ui-2d': ['DCompositionCreateSurfaceHandle returns E_NOTIMPL: cross-process composition surfaces for WebView2 visual hosting.'],
    'vid-mf': ['mlang still loads from an installed Wine or Proton if needed; rtworkq and gdiplus are now builtins. Complete remaining Media Foundation helpers (MFTEnum2, IMFMediaSourceExtension, standalone decoder DLL exports).'],
    'core-stubs': ['SetDeviceGammaRamp: apply gamma in the swapchain (as DXVK does for D3D gamma ramps); Wayland has no gamma API for ordinary clients.'],
}


# ------------------------------------------------------------------ tick state of an earlier run
prev = {}
for fn in os.listdir(OUT):
    if fn.endswith('.md') and fn != 'DONE.md':   # DONE.md: kept as it is below
        for line in open(os.path.join(OUT, fn), errors='replace'):
            m = (re.match(r'- \[([ xX])\] interface `([^`]+)` · (.+?) · \d+ methods', line) or
                 re.match(r'- \[([ xX])\] (?:class )?`([^`]+)` · ([^ ·]+)', line))
            if m:
                prev[(m.group(3), m.group(2))] = m.group(1).lower() == 'x'
            m = re.match(r'- \[([ xX])\] (.+)$', line)
            if m and line.startswith('- [') and '`' not in line[:12]:
                prev[('task', m.group(2).strip())] = m.group(1).lower() == 'x'
current = set()
for k, lst in items.items():
    for it in lst:
        current.add((it['dll'], it['name']))
verified = [k for k, ticked in prev.items() if k[0] != 'task' and k not in current]


# ------------------------------------------------------------------ rendering
def tier(it):
    w = it.get('w', {})
    impl, doc = w.get('wine') == 'impl', bool(w.get('doc'))
    return 1 if impl and doc else 2 if impl else 3 if doc else 4


TIER_TITLE = {1: 'Documented by Microsoft and implemented in Wine (do these first)', 2: 'Implemented in Wine, not in Microsoft\'s API reference (internal or undocumented, but programs called them)',
              3: 'Documented by Microsoft, only a stub or absent in Wine (rarely used)', 4: 'Neither documented nor implemented in Wine (internal, legacy)'}


def fn_line(it, short=False):
    w = it['w']
    tick = 'x' if prev.get((it['dll'], it['name'])) else ' '
    parts = ['- [%s] `%s` · %s' % (tick, it['name'], it['dll'])]
    if it['status'] == 'stub':
        loc = it.get('loc')
        parts.append('**stub** in [%s:%d](%s%s#L%d), reports a fixed result' % (loc[0], loc[1], GH, loc[0], loc[1]) if loc else '**stub**')
    else:
        tf = target_file(it['dll'])
        parts.append('**missing** → %s' % ('[%s](%s%s)' % (tf, GH, tf) if tf and tf.startswith('src/') else (tf or 'no builtin yet')))
    if it['name'] in syscall_names:
        parts.append('system call' + (', export Zw%s too' % it['name'][2:] if it['name'].startswith('Nt') and 'Zw' + it['name'][2:] in nt_missing else ''))
    elif it['dll'] == 'ntdll' and it['name'].startswith('Nt') and 'Zw' + it['name'][2:] in nt_missing:
        parts.append('export Zw%s too' % it['name'][2:])
    wk = w.get('wine')
    if wk == 'impl' and w.get('src'):
        parts.append('Wine: [%s:%d](%s%s#L%d)' % (w['src'][0], w['src'][1], WINE, w['src'][0], w['src'][1]))
    elif wk == 'impl':
        parts.append('Wine: implemented ([dlls/%s](%s%s))' % (it['dll'], WINE_TREE, it['dll']))
    elif wk == 'stub':
        parts.append('Wine: stub')
    else:
        parts.append('Wine: not implemented')
    parts.append('[Microsoft docs](%s)' % w['doc'] if w.get('doc') else '[search docs](%s%s)' % (SEARCH, it['name']))
    if not short:
        if w.get('proto'):
            parts.append('`%s`' % w['proto'].replace('`', ''))
        elif w.get('args'):
            parts.append('args: %s' % ' '.join(w['args']))
    return ' · '.join(parts)


def other_line(it):
    tick = 'x' if prev.get((it['dll'], it['name'])) else ' '
    if it['kind'] == 'iface':
        low = it['name'].lower()
        h = iface_doc.get(low)
        link = '[Microsoft docs](%snn-%s-%s)' % (LEARN + h + '/', h, low) if h else '[search docs](%s%s)' % (SEARCH, it['name'])
        return '- [%s] interface `%s` · %s · %d methods · %s%s' % (tick, it['name'], it['dll'], it['methods'], link, ' · IID {%s}' % it['iid'] if it.get('iid') else '')
    if it['ckind'] == 'com':
        return '- [%s] class `%s` · %s · CLSID {%s} · [search docs](%s%s)' % (tick, it['name'], it['dll'], it['key'], SEARCH, it['name'])
    return '- [%s] class `%s` · %s · WinRT runtime class `%s`' % (tick, it['name'], it['dll'], it['key'])


def section(lst, short=False):
    out = []
    fns = [i for i in lst if i['kind'] == 'fn']
    others = [i for i in lst if i['kind'] != 'fn']
    order = {d: k for k, d in enumerate(['user32', 'gdi32', 'kernelbase', 'kernel32', 'ntdll', 'dwmapi', 'opengl32', 'winmm', 'uxtheme', 'imm32'])}
    stubs = sorted((i for i in fns if i['status'] == 'stub'), key=lambda i: (order.get(i['dll'], 99), i['dll'], i['name']))
    if stubs:
        out.append('**Stubs that report success (%d)**\n' % len(stubs))
        out += [fn_line(i, short) for i in stubs]
        out.append('')
    miss = [i for i in fns if i['status'] == 'missing']
    for t in (1, 2, 3, 4):
        lt = sorted((i for i in miss if tier(i) == t), key=lambda i: (i['dll'], i['name']))
        if lt:
            out.append('**%s (%d)**\n' % (TIER_TITLE[t], len(lt)))
            out += [fn_line(i, short) for i in lt]
            out.append('')
    ifs = [i for i in others if i['kind'] == 'iface']
    if ifs:
        out.append('**COM interfaces not implemented (%d)**\n' % len(ifs))
        out += [other_line(i) for i in sorted(ifs, key=lambda i: -i['methods'])]
        out.append('')
    cls = [i for i in others if i['kind'] == 'class']
    if cls:
        out.append('**Classes not registered (%d)**\n' % len(cls))
        out += [other_line(i) for i in sorted(cls, key=lambda i: (i['dll'], i['name']))]
        out.append('')
    return out


def counts(lst):
    c = collections.Counter()
    for i in lst:
        c['fn_stub' if i['kind'] == 'fn' and i['status'] == 'stub' else 'fn_missing' if i['kind'] == 'fn' else i['kind']] += 1
    return c


def ref_links(dlls):
    ws = ', '.join('[%s](%s%s)' % (d, WINE_TREE, d) for d in dlls[:12] if os.path.isdir(os.path.join(os.path.dirname(A.idx), 'x')) or True)
    return ws


summary = []
for fid, ftitle in FILES:
    lines = ['# %s' % ftitle, '',
             '> Generated by gen/missing/generate.py on Titania %s (Wine reference %s). Tick an item when it works and has a test; '
             're-run `gen/missing/update.sh` to verify ticks (verified items get ✅). Constraints: Wayland only, native PipeWire only, '
             'no X11/XWayland/PulseAudio/ALSA paths, Microsoft\'s redistributables before builtins, every anti-cheat on by default.' % (commit, WSHA[:10]), '']
    total = collections.Counter()
    gl = [g for g in GROUPS if g['file'] == fid]
    toc = []
    body = []
    for g in gl:
        lst = items.get(g['id'], [])
        tasks = TASKS.get(g['id'], [])
        c = counts(lst)
        total.update(c)
        total['task'] += len(tasks)
        anchor = re.sub(r'[^a-z0-9 -]', '', g['title'].lower()).replace(' ', '-')
        toc.append('- [%s](#%s): %d missing, %d stubs%s%s' % (g['title'], anchor, c['fn_missing'], c['fn_stub'],
                   ', %d interfaces' % c['iface'] if c['iface'] else '', ', %d classes' % c['class'] if c['class'] else ''))
        body += ['## %s' % g['title'], '',
                 '**What it is.** ' + g['what'], '',
                 '**How Windows does it.** ' + g['windows'], '',
                 '**How Titania should do it.** ' + g['titania'], '',
                 '**References.** Wine: ' + ', '.join('[dlls/%s](%s%s)' % (d, WINE_TREE, d) for d in g['dlls'][:10]) + '.', '']
        if tasks:
            body.append('**Functional work (not single functions)**\n')
            body += ['- [%s] %s' % ('x' if prev.get(('task', t)) else ' ', t) for t in tasks]
            body.append('')
        body += section(lst) if lst else ['Nothing missing by this count.', '']
    if fid.startswith('p3') or fid == 'p4-other':
        what, win, tt = P3_NOTES[fid]
        body += ['## About this part', '', '**What it is.** ' + what, '', '**How Windows does it.** ' + win, '', '**How Titania should do it.** ' + tt, '']
        keys = sorted(k for k in items if (k.startswith('p3:' + fid + ':') if fid.startswith('p3') else k.startswith('p4:')))
        for k in sorted(keys, key=lambda k: -len(items[k])):
            dll = k.split(':')[-1]
            lst = items[k]
            c = counts(lst)
            total.update(c)
            anchor = dll.replace('.', '')
            toc.append('- [%s](#%s): %d missing, %d stubs%s' % (dll, anchor, c['fn_missing'], c['fn_stub'], ', %d classes' % c['class'] if c['class'] else ''))
            tf = target_file(dll)
            body += ['## %s' % dll, '',
                     'Titania: %s. Wine: [dlls/%s](%s%s). %s' % ('[%s](%s%s)' % (tf, GH, tf) if tf and tf.startswith('src/') else 'no builtin', dll, WINE_TREE, dll,
                                                              '[Microsoft docs index](%s%s/)' % (LEARN, dll) if dll in headers else ''), '']
            body += section(lst, short=fid == 'p4-other')
    lines += ['**%d functions missing, %d stubs, %d interfaces, %d classes, %d other tasks.**' % (total['fn_missing'], total['fn_stub'], total['iface'], total['class'], total['task']), '']
    lines += ['## Contents', ''] + toc + ['']
    lines += body
    open(os.path.join(OUT, fid + '.md'), 'w').write('\n'.join(lines) + '\n')
    summary.append((fid, ftitle, total))

# verified items (ticked before, now found implemented)
if verified and not A.prune:
    old = os.path.join(OUT, 'DONE.md')
    keep = open(old).read().splitlines() if os.path.exists(old) else ['# Verified as implemented', '', 'Items that were ticked or listed earlier and that the measurement now finds implemented.', '']
    keep += ['- [x] `%s` · %s · ✅ verified on %s' % (name, dll, commit) for dll, name in sorted(verified)]
    seen, out = set(), []   # one line per function, its first verification
    for ln in keep:
        key = ln.split(' · ✅')[0]
        if key == ln or key not in seen:
            out.append(ln)
        seen.add(key)
    open(old, 'w').write('\n'.join(out) + '\n')

# README
rd = ['# What Titania still lacks for Windows parity', '',
      'Generated on Titania %s against Windows\' export lists (Wine\'s spec files, commented entries included), the COM/WinRT classes Wine registers, '
      'and the COM interfaces of Microsoft\'s headers for the APIs in the P1/P2 files. A function counts as implemented when the loader finds it '
      'and its body does real work; stubs that ignore their arguments and return a fixed value are listed as work.' % commit, '',
      '## Priorities', '',
      '1. **P1 Gaming**: graphics, audio, input, video playback, networking and multiplayer, anti-cheat and DRM (DRM here means copy protection, '
      'such as Denuvo or Steam\'s DRM), .NET for managed games, and the core functions games call. Work here first.',
      '2. **P2 Launchers**: UI rendering, embedded browsers, installers and updaters, sign-in and network security.',
      '3. **P3 Core Windows**: the rest of kernel32/ntdll, user32/gdi32, COM, shell, security, the OS C runtime.',
      '4. **P4 Everything else.**', '',
      '## Rules for whoever works on this', '',
      '- Wayland only, native PipeWire only: no X11, XWayland, GLX, PulseAudio, ALSA or JACK path, ever.',
      '- Where Microsoft ships a redistributable (VC++, DirectX June 2010, .NET, XNA, GameInput, WebView2, PhysX, MSXML 4), Titania installs Microsoft\'s DLL; do not write a builtin for it.',
      '- Every supported anti-cheat is on by default. Never expose Linux or Titania details to a program (no host modules, no Titania names in exports).',
      '- Work top-down: a file\'s groups, then within a group stubs first, then the "documented and implemented in Wine" tier.',
      '- Implement in the Titania file the item names (→ link), add or extend a test under tests/, then tick the box. Do not tick without a test.',
      '- Open only the file you work on, and inside it jump to a group or grep for a DLL or function name: the lists are long, and reading them whole costs a lot of context.',
      '- Wine\'s code is a reference for behaviour (LGPL); Titania is its own code base, so reimplement rather than copy.', '',
      '## Files', '', '| File | Functions missing | Stubs | Interfaces | Classes | Other tasks |', '|---|---:|---:|---:|---:|---:|']
T = collections.Counter()
for fid, ftitle, t in summary:
    T.update(t)
    rd.append('| [%s](%s.md) | %d | %d | %d | %d | %d |' % (ftitle, fid, t['fn_missing'], t['fn_stub'], t['iface'], t['class'], t['task']))
rd.append('| **Total** | %d | %d | %d | %d | %d |' % (T['fn_missing'], T['fn_stub'], T['iface'], T['class'], T['task']))
rd += ['', '## Reading an item', '',
       '`- [ ] \\`Name\\` · dll · status · Wine · docs · prototype`', '',
       '- **status**: *stub* links to the stub in Titania; *missing* links to the file that holds that DLL\'s export table, where the function goes.',
       '- **Wine**: a link to Wine\'s implementation (behaviour reference), or "stub" / "not implemented" when Wine has none (usually a sign the function is rarely used).',
       '- **docs**: Microsoft\'s reference page when one exists, else a search link.',
       '- Items are grouped by tier inside each group: documented and in Wine first, internal and legacy last.', '',
       '## Updating', '',
       '`gen/missing/update.sh` fetches the references once (a sparse Wine checkout at the pinned commit and the file list of MicrosoftDocs/sdk-api) '
       'into ~/.cache/titania-missing, measures the tree and rewrites these files. Ticks are kept; items now found implemented move to DONE.md with ✅. '
       '`--prune` drops them.', '',
       '## Limits', '',
       '- Every function counts once; a list position says nothing about how many programs use it. The import census on real games '
       '(gen/import_gaps.py) is what tells you that, and should reorder work inside a tier.',
       '- About 1,190 exports (mostly the C runtime) have bodies the scanner could not find; they count as implemented.',
       '- A class or interface counts as present when its GUID or name appears in the source; their methods are not checked one by one '
       '(229 COM methods in Titania only return E_NOTIMPL; search the source for E_NOTIMPL to find them).',
       '- Not listed: DLLs Microsoft\'s installers or DXVK/VKD3D-Proton provide (VC++ runtimes, D3DX, XAudio2 2.7 and older, d3d9/10core/11/12, dxgi).', '']
open(os.path.join(OUT, 'README.md'), 'w').write('\n'.join(rd) + '\n')
print('\n'.join('%-22s %6d missing %5d stubs %4d ifaces %4d classes' % (f, t['fn_missing'], t['fn_stub'], t['iface'], t['class']) for f, _, t in summary))
print('total', dict(T))
