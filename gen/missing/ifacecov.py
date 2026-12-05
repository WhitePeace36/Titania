#!/usr/bin/env python3
"""Interface-level coverage for COM-heavy APIs: for each Windows interface declared in Wine's IDL headers of an API,
does Titania implement it (the interface name appears in its source), weighted by the interface's method count.
usage: ifacecov.py TITANIA_SRC WINE_INCLUDE [OUT_JSON]"""
import re, sys, glob, os

SRC, INC = sys.argv[1], sys.argv[2]
alltext = '\n'.join(open(f, errors='replace').read() for f in glob.glob(os.path.join(SRC, '*.cpp')) + glob.glob(os.path.join(SRC, '*.h')) + glob.glob(os.path.join(SRC, '*.inc')))
alltext = re.sub(r'/\*.*?\*/|//[^\n]*', '', alltext, flags=re.S)
words = set(re.findall(r'\w+', alltext))

APIS = [
    ('Direct2D', 'd2d1.idl d2d1_1.idl d2d1_2.idl d2d1_3.idl d2d1effectauthor.idl'),
    ('DirectWrite', 'dwrite.idl dwrite_1.idl dwrite_2.idl dwrite_3.idl'),
    ('DirectComposition', 'dcomp.idl dcompanimation.idl'),
    ('Media Foundation', 'mfidl.idl mfobjects.idl mfreadwrite.idl mftransform.idl mfmediaengine.idl evr.idl'),
    ('DirectShow', 'strmif.idl control.idl amstream.idl'),
    ('WIC (imaging)', 'wincodec.idl wincodecsdk.idl'),
    ('Core Audio (WASAPI)', 'audioclient.idl mmdeviceapi.idl'),
    ('XAudio2 2.8/2.9', 'xaudio2.idl xaudio2fx.idl xapo.idl'),
    ('Windows.Gaming.Input', 'windows.gaming.input.idl windows.gaming.input.custom.idl windows.gaming.input.forcefeedback.idl'),
    ('UI Automation', 'uiautomationclient.idl uiautomationcore.idl'),
    ('Shell objects', 'shobjidl.idl shobjidl_core.idl propsys.idl'),
    ('Task Scheduler 2.0', 'taskschd.idl'),
    ('WMI', 'wbemcli.idl'),
    ('MSXML', 'msxml2.idl msxml6.idl'),
    ('URL monikers', 'urlmon.idl'),
    ('DXVA2', 'dxva2api.idl dxvahd.idl'),
]
dump = {}
print('| API | interfaces | implemented | methods in them | real % (by methods) | missing interfaces (first 12) |')
print('|---|---:|---:|---:|---:|---|')
def guid_present(u):
    p = u.split('-')
    d4 = p[3] + p[4]
    pieces = [p[0], p[1], p[2]] + [d4[i:i + 2] for i in range(0, 16, 2)]
    f = lambda xs: r'[\s,{}()]*'.join(r'0x0*' + x.lstrip('0') if x.lstrip('0') else r'0x0+' for x in xs)
    le = [p[0][6:8], p[0][4:6], p[0][2:4], p[0][0:2], p[1][2:4], p[1][0:2], p[2][2:4], p[2][0:2]] + pieces[3:]
    return bool(re.search(f(pieces), raw, re.I) or re.search(f(le), raw, re.I) or u in raw.lower())


raw = '\n'.join(open(f, errors='replace').read() for f in glob.glob(os.path.join(SRC, '*.cpp')) + glob.glob(os.path.join(SRC, '*.h')) + glob.glob(os.path.join(SRC, '*.inc')))
for api, files in APIS:
    ifs = {}
    uu = {}
    for fn in files.split():
        p = os.path.join(INC, fn)
        if not os.path.exists(p):
            continue
        t = re.sub(r'/\*.*?\*/|//[^\n]*', '', open(p, errors='replace').read(), flags=re.S)
        for m in re.finditer(r'(\[[^\[\]]*\]\s*)?\binterface\s+(\w+)\s*(?::\s*\w+)?\s*\{', t, re.S):
            i, d, j = m.end(), 1, m.end()
            while d and j < len(t):
                d += (t[j] == '{') - (t[j] == '}'); j += 1
            body = t[i:j - 1]
            n = len(re.findall(r'\)\s*;', body))
            u = re.search(r'uuid\(\s*([0-9a-fA-F-]{36})', m.group(1) or '')
            if n:
                ifs[m.group(2)] = n
                uu[m.group(2)] = u.group(1).lower() if u else None
    tot = sum(ifs.values())
    have = {k: v for k, v in ifs.items() if (uu.get(k) and guid_present(uu[k])) or k in words or ('IID_' + k) in words}
    miss = sorted((k for k in ifs if k not in have), key=lambda k: -ifs[k])
    dump[api] = {'files': files, 'missing': [(k, ifs[k], uu.get(k)) for k in miss], 'have': len(have), 'total': len(ifs)}
    print('| %s | %d | %d | %d / %d | %.0f%% | %s |' % (api, len(ifs), len(have), sum(have.values()), tot, 100.0 * sum(have.values()) / max(tot, 1), ', '.join(miss[:12])))

import json
json.dump(dump, open(sys.argv[3] if len(sys.argv) > 3 else '/tmp/iface.json', 'w'))
