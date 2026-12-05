#!/usr/bin/env python3
"""Aggregate coverage.py output by area and by gaming/launcher priority. usage: coverage_report.py COV_TSV OUT_DIR"""
import csv, re, sys, os, collections

rows = list(csv.DictReader(open(sys.argv[1]), delimiter='\t'))
OUT = sys.argv[2]

AREAS = [
    ('Core OS runtime', r'kernel32|kernelbase|ntdll|advapi32|psapi|version|userenv|powrprof|synchronization|profapi|sechost|pdh|ktmw32|lz32|'
                        r'normaliz|icu|icuuc|icuin|rstrtmgr|apphelp|wer|faultrep|dbghelp|imagehlp|dbgeng|tdh|win32u|loadperf|fltlib|virtdisk|wofutil|cldapi|vssapi|resutils|winsta|kernel32'),
    ('Windows, GDI and controls', r'user32|gdi32|imm32|dwmapi|uxtheme|msimg32|usp10|comctl32|comctl32_v6|comdlg32|riched20|riched32|msftedit|oleacc|uiautomationcore|'
                                  r'ninput|directmanipulation|magnification|dciman32|winspool\.drv|spoolss|winprint|localspl|compstui|printui|prntvpt|xpsprint|msctf|msimtf|ia2comproxy|inkobj|tiptsf|wing32|fontsub|t2embed|mscms|icmui'),
    ('COM, OLE, XML, scripting', r'ole32|oleaut32|combase|rpcrt4|olepro32|oledlg|olecli32|olesvr32|comcat|actxprxy|coml2|dispex|msxml\d?|xmllite|scrrun|vbscript|jscript|chakra|msscript\.ocx|wshom\.ocx|scrobj|hlink|mlang|iprop|rometadata|wintypes|comsvcs|xolehlp|mtxdm|msdtc|sxs'),
    ('Shell and system services', r'shell32|shlwapi|shcore|shfolder|explorerframe|thumbcache|taskschd|mstask|schedsvc|wevtapi|wevtsvc|netapi32|mpr|wtsapi32|setupapi|newdev|sfc|sfc_os|advpack|msi|cabinet|'
                                  r'wbemprox|wbemdisp|wmiutils|wmi|esent|wuapi|qmgr|qmgrprxy|propsys|packager|appwiz\.cpl|cfgmgr32|devobj|srclient|mspatcha|msdelta|updspapi|infosoft|query|gameux|twinapi\.appcore|coremessaging|dataexchange|wpc|browseui|objsel|dsquery|acledit|aclui|evr_never'),
    ('2D graphics and text', r'd2d1|dwrite|dcomp|windowscodecs|windowscodecsext|gdiplus|wmphoto|photometadatahandler|uianimation|fntcache|graphicscapture'),
    ('Direct3D, OpenGL, Vulkan', r'd3d8|d3d9|d3d10|d3d10_1|d3d10core|d3d11|d3d12|d3d12core|dxgi|ddraw|ddrawex|d3dim|d3dim700|d3drm|d3dxof|opengl32|glu32|vulkan-1|opencl|d3dcompiler_4[67]|dxcore|dxva2|d3d8thk|dxdiagn|dxtrans|dx8vb'),
    ('Audio', r'winmm|dsound|mmdevapi|xaudio2_[89]|avrt|msacm32|msacm32\.drv|dmusic|dmusic32|dmime|dmloader|dmsynth|dmstyle|dmband|dmcompos|dswave|dmscript|dsdmo|hrtfapo|ksuser|midimap|mciwave|mcicda|mciseq|'
              r'imaadp32\.acm|msadp32\.acm|msg711\.acm|msgsm32\.acm|l3codeca\.acm|mfwmaaec|sapi|msttsengine|windows\.media\.speech'),
    ('Video playback', r'mfplat|mfreadwrite|mf|evr|mfmediaengine|quartz|qedit|amstream|wmvcore|devenum|msdmo|mfsrcsnk|mfplay|msmpeg2vdec|msauddecmft|mfh264enc|wmvdecod|wmadmod|qcap|qasf|qdvd|strmdll|msvfw32|'
                       r'avifil32|avicap32|mciavi32|mciqtz32|iccvid|msvidc32|ir50_32|iyuv_32|msrle32|colorcnv|resampledmo|vidreszr|mp3dmod|l3codecx\.ax|ksproxy\.ax|mfasfsrcsnk|mfmp4srcsnk|rtworkq|wmasf|wmp|msvproc|mfdxgi'),
    ('Game input', r'hid|dinput|dinput8|xinput\w*|gameinput|winusb|joy\.cpl|wintab32|windows\.gaming\.input|windows\.gaming\.ui\.gamebar|gamingtcui'),
    ('Network and web', r'ws2_32|wsock32|mswsock|iphlpapi|dnsapi|winhttp|wininet|urlmon|httpapi|sensapi|qwave|websocket|webservices|netprofm|fwpuclnt|hnetcfg|wlanapi|wlanui|bluetoothapis|bthprops\.cpl|irprops\.cpl|'
                        r'dhcpcsvc|dhcpcsvc6|nsi|icmp|rasapi32|rasdlg|wldap32|mshtml|ieframe|shdocvw|iertutil|ieproxy|jsproxy|inetcomm|inetcpl\.cpl|wsdapi|netutils|srvcli|wkscli|davclnt|winnls32|snmpapi|wsnmp32|mgmtapi|inetmib1|wpcap|npptools|traffic|mprapi|rtutils|dpnet|dplayx|dplay|dpnaddr|dpnhpast|dpnhupnp|dpnlobby|dpvoice|dpwsockx|connect|ndfapi|geolocation|msnet32|svrapi|url|mapi32|mapistub|cdosys|hhctrl\.ocx|itss|itircl|msident'),
    ('Security and crypto', r'bcrypt|bcryptprimitives|ncrypt|crypt32|secur32|sspicli|schannel|credui|cryptui|wintrust|winscard|cryptnet|cryptsp|rsaenh|dssenh|rsabase|msasn1|softpub|mssign32|mssip32|kerberos|msv1_0|cryptbase|'
                            r'authz|slc|sppc|wldp|amsi|cryptdll|cryptdlg|cryptext|cryptxml|initpki|pidgen|pstorec|samlib|security|scarddlg|scardsvr|winbio|ntdsapi|dsrole|tbs|msisip|wintrust|drmclien|msdrm|gpkcsp|slbcsp|sccbase|feclient|adsldp|adsldpc|activeds'),
    ('C runtime (OS part)', r'ucrtbase|msvcrt|msvcrt20|msvcrt40|msvcr70|msvcr71|msvcrtd|msvcirt|crtdll|mscoree|vccorlib140_never'),
]
P1 = set('''kernel32 kernelbase ntdll user32 gdi32 advapi32 shell32 shlwapi ole32 oleaut32 combase winmm version ws2_32 wsock32 mswsock iphlpapi
dbghelp setupapi hid cfgmgr32 xinput1_1 xinput1_2 xinput1_3 xinput1_4 xinput9_1_0 xinputuap dinput dinput8 dsound xaudio2_8 xaudio2_9 mmdevapi
avrt imm32 dwmapi psapi powrprof bcrypt bcryptprimitives crypt32 secur32 winhttp wininet normaliz dnsapi userenv opengl32 glu32 vulkan-1 d3d8 d3d9
d3d10 d3d10_1 d3d10core d3d11 d3d12 d3d12core dxgi d3dcompiler_46 d3dcompiler_47 ddraw d3dim d3dim700 d3drm mfplat mfreadwrite mf msacm32 gameinput
uxtheme propsys windowscodecs ucrtbase msvcrt dwrite d2d1 wintrust shcore synchronization dxva2 dxcore quartz wmvcore evr mfmediaengine amstream
devenum msimg32 comctl32 rpcrt4 sechost windows.gaming.input dplayx dpnet dmusic dmime dmloader dmsynth dmstyle dmband dmcompos dswave
ksuser hrtfapo winusb msdmo msmpeg2vdec msauddecmft rtworkq'''.split())
P2 = set('''dcomp uiautomationcore oleacc winspool.drv credui ncrypt wevtapi netapi32 mpr wtsapi32 urlmon msi cabinet wldap32 cryptui sensapi
taskschd mstask esent winscard comdlg32 oledlg riched20 riched32 msftedit usp10 httpapi fwpuclnt dhcpcsvc sspicli schannel webservices msxml3
msxml6 xmllite advpack imagehlp sfc wbemprox wbemdisp wmiutils netprofm msctf explorerframe thumbcache actxprxy mshtml ieframe shdocvw
jscript gdiplus mscoree wer faultrep ktmw32 profapi rstrtmgr sxs websocket wlanapi bluetoothapis hnetcfg tdh pdh ninput directmanipulation
uianimation mfh264enc cryptnet cryptsp rsaenh msasn1 softpub mssign32 mssip32 slc sppc wldp kerberos msv1_0 cryptbase authz
windows.globalization windows.storage windows.ui windows.system.profile.systemid windows.networking.connectivity windows.web
windows.security.credentials.ui.userconsentverifier windows.media.devices windows.media.mediacontrol twinapi.appcore coremessaging
iertutil apphelp newdev devobj qmgr wuapi dxdiagn dbgeng icu icuuc icuin vbscript scrrun wshom.ocx msscript.ocx hlink mlang
dnsapi winhttp wininet sechost'''.split())

P1.discard('sechost'); P2.add('sechost')
AREA_RE = [(n, re.compile(r'^(?:' + p + r')$')) for n, p in AREAS]


def area(d):
    if d.startswith('windows.'):
        return 'WinRT (Windows.* classes)'
    for n, r in AREA_RE:
        if r.match(d):
            return n
    return 'Other Windows components'


def tier(d):
    return 'P1 games' if d in P1 else 'P2 launchers, stores, anti-cheat, DRM, installers' if d in P2 else 'P3 other programs'


def agg(key):
    out = collections.OrderedDict()
    for r in rows:
        if r['source'] != 'titania':
            continue
        k = key(r['dll'])
        a = out.setdefault(k, collections.Counter())
        a['dlls'] += 1
        for f in ('win_exports', 'real', 'stub', 'missing', 'win_classes', 'classes_real'):
            a[f] += int(r[f])
        if int(r['real']) + int(r['classes_real']) == 0 and int(r['win_exports']) + int(r['win_classes']) > 0:
            a['dlls_none'] += 1
    return out


def pct(a, b):
    return '%.1f%%' % (100.0 * a / b) if b else 'n/a'


def table(title, data, order=None):
    lines = ['### ' + title, '', '| | DLLs | Windows functions | real | stubs | missing | real % | COM/WinRT classes real | DLLs with nothing |', '|---|---:|---:|---:|---:|---:|---:|---:|---:|']
    keys = order or sorted(data, key=lambda k: -data[k]['win_exports'])
    T = collections.Counter()
    for k in keys:
        a = data[k]; T.update(a)
        lines.append('| %s | %d | %d | %d | %d | %d | %s | %d / %d | %d |' % (k, a['dlls'], a['win_exports'], a['real'], a['stub'], a['missing'],
                     pct(a['real'], a['win_exports']), a['classes_real'], a['win_classes'], a['dlls_none']))
    lines.append('| **Total** | %d | %d | %d | %d | %d | **%s** | %d / %d | %d |' % (T['dlls'], T['win_exports'], T['real'], T['stub'], T['missing'],
                 pct(T['real'], T['win_exports']), T['classes_real'], T['win_classes'], T['dlls_none']))
    return '\n'.join(lines) + '\n'


md = []
md.append(table('By priority', agg(tier), ['P1 games', 'P2 launchers, stores, anti-cheat, DRM, installers', 'P3 other programs']))
md.append(table('By area', agg(area)))
# per-area within P1+P2
md.append(table('By area, P1 and P2 DLLs only', agg(lambda d: area(d) if d in P1 or d in P2 else None) if False else
                (lambda D: collections.OrderedDict((k, v) for k, v in D.items() if k))(
                    collections.OrderedDict(sorted(((k, v) for k, v in agg(lambda d: area(d) if (d in P1 or d in P2) else '').items()), key=lambda kv: -kv[1]['win_exports'])))))
# DLL list for P1 and P2
for t, S in (('P1', P1), ('P2', P2)):
    md.append('### %s DLLs\n\n| DLL | area | Windows functions | real | stubs | missing | real %% | classes real |\n|---|---|---:|---:|---:|---:|---:|---:|' % t)
    for r in sorted((r for r in rows if r['dll'] in S and r['source'] == 'titania'), key=lambda r: (float(r['real']) / max(1, int(r['win_exports'])) if int(r['win_exports']) else 2, r['dll'])):
        md.append('| %s | %s | %s | %s | %s | %s | %s | %s / %s |' % (r['dll'], area(r['dll']), r['win_exports'], r['real'], r['stub'], r['missing'],
                  pct(int(r['real']), int(r['win_exports'])), r['classes_real'], r['win_classes']))
    md.append('')
ext = [r for r in rows if r['source'] != 'titania']
md.append('### Supplied by DXVK / VKD3D-Proton or Microsoft installers\n')
md.append(', '.join('%s (%s)' % (r['dll'], r['source']) for r in ext))
open(os.path.join(OUT, 'coverage.md'), 'w').write('\n'.join(md))

# per-DLL TSV with area and tier for the file to hand out
with open(os.path.join(OUT, 'titania_coverage_by_dll.tsv'), 'w') as o:
    o.write('dll\tpriority\tarea\tsource\twindows_functions\treal\tstubs\tmissing\treal_pct\twindows_classes\tclasses_real\tstub_functions\tmissing_functions (first 60)\tmissing_classes\n')
    for r in sorted(rows, key=lambda r: (tier(r['dll']), area(r['dll']), r['dll'])):
        o.write('\t'.join([r['dll'], tier(r['dll']), area(r['dll']), r['source'], r['win_exports'], r['real'], r['stub'], r['missing'],
                           pct(int(r['real']), int(r['win_exports'])) if r['source'] == 'titania' else 'external', r['win_classes'], r['classes_real'],
                           r['stub_names'], r['missing_names'], r['missing_classes']]) + '\n')
print(open(os.path.join(OUT, 'coverage.md')).read()[:12000])
