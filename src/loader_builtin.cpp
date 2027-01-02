/* loader_builtin.cpp: the builtin registry (export tables, DLL groups, API sets), unimplemented-import stubs (split from loader.cpp) */
#include "loader_internal.h"
#include "crt_o.h"
#include "util/wow64_mirror.h"
#include "nls.h"
#include "util/ascii.h"
#include "util/fd_io.h"
#include "util/fnv1a.h"
#include "util/guest_probe.h"
#include "util/eos_mprotect.h"
#include "util/keep_errno.h"
#include "util/str_is.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include <algorithm>
#include <array>
#include <new>

/* ------------------------------------------------------------------ builtin registry */

void tt_register_exports(tt_export_table *t)
{
    tt_export_table *old = __atomic_load_n(&export_tables, __ATOMIC_RELAXED);
    do {
        t->next = old;
    } while (!__atomic_compare_exchange_n(&export_tables, &old, t, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
tt_image_proc_table *tt_loader::image_proc_tables;
void tt_register_image_procs(tt_image_proc_table *t) { t->next = image_proc_tables; image_proc_tables = t; }
/* The test hooks (the Titania* exports of kernel32, user32, dwmapi, ole32, imm32, dcomp; msvcrt on i386) exist only with
 * TITANIA_TEST_HOOKS=1: otherwise GetProcAddress and imports do not resolve them and no export directory or
 * symbol lookup lists them; a normal process shows no runtime-specific exports to an anti-cheat scan (DECISIONS 35).
 * Read once before the other constructors: the export directory may be built in a SIGSEGV handler (no getenv); tt_dr_hit_told (seh_diag.h) asks in one too. */
bool tt_test_hooks;
__attribute__((constructor(101))) static void read_test_hooks(void) { const char *e = getenv("TITANIA_TEST_HOOKS"); tt_test_hooks = e && e[0] == '1'; }
bool tt_loader::hidden_export(const char *n) { return !tt_test_hooks && !strncmp(n, "Titania", 7); }
/* msvcrt.dll exports these on i386 only (mingw's x64 import library defines them itself); the UCRT and msvcr7x share its tables */
bool tt_loader::i386_only_export(const char *lname, const char *n)
{
#ifdef __x86_64__
    return !strcmp(lname, "msvcrt") && (!strncmp(n, "__p__", 5) || !strcmp(n, "_adjust_fdiv") || !strcmp(n, "_longjmpex"));
#else
    (void)lname; (void)n;
    return false;
#endif
}
/* Module-private lifecycle / COM / driver entry points and per-DLL Wine exports: must NEVER resolve via
 * cross-DLL group fallback or bleed into another DLL's synthetic PE EAT (e.g. version.dll!DllRegisterServer ->
 * softpub.dll, or ntdll!wine_get_version -> kernel32.dll, or kernel32!wine_get_unix_file_name -> kernelbase.dll). */
bool tt_loader::is_per_dll_export(const char *n)
{
    static const char *const names[] = {
        "DllGetClassObject", "DllGetActivationFactory", "DllCanUnloadNow", "DllRegisterServer", "DllUnregisterServer",
        "DllGetVersion", "DllInstall", "DllInitialize", "DriverProc", "ServiceMain", "CPlApplet",
    };
    if (!n) return false;
    if (tt_str_starts(n, "wine_") || tt_str_starts(n, "__wine_") || tt_str_starts(n, "wglWine")) return true;
    for (const char *x : names) if (tt_str_is(n, x)) return true;
    return false;
}
/* _Crt*, *_dbg and the _crt* data: Windows' msvcrt.dll exports the debug CRT's names (Wine msvcrt.spec), crtdll,
 * msvcr70/71, msvcrt20/40 and the UCRT do not, so they do not inherit them from msvcrt's tables (msvcrtd does) */
bool tt_loader::msvcrt_debug_name(const char *n)
{
    size_t l = n ? strlen(n) : 0;
    return l && (!strncmp(n, "_Crt", 4) || !strcmp(n, "_crtAssertBusy") || !strcmp(n, "_crtBreakAlloc") ||
                 !strcmp(n, "_crtDbgFlag") || (l > 4 && !strcmp(n + l - 4, "_dbg")));
}
/* Lazy sorted reverse export-address map for O(log N) lock-free tt_builtin_symbol lookups. */
struct BuiltinSymEntry { const void *fn; const char *name; const char *dll; bool core; uint32_t order; };
struct BuiltinSymIndex {
    tt_export_table *head;
    std::vector<BuiltinSymEntry> entries;
};
static BuiltinSymIndex *g_builtin_sym_idx;
static pthread_mutex_t g_builtin_sym_idx_lock = PTHREAD_MUTEX_INITIALIZER;
static const BuiltinSymIndex *builtin_sym_index_get()
{
    tt_export_table *head = __atomic_load_n(&export_tables, __ATOMIC_ACQUIRE);
    BuiltinSymIndex *idx = __atomic_load_n(&g_builtin_sym_idx, __ATOMIC_ACQUIRE);
    if (idx && idx->head == head) return idx;
    tt::SysvScopedLock l(g_builtin_sym_idx_lock);
    head = __atomic_load_n(&export_tables, __ATOMIC_ACQUIRE);
    idx = __atomic_load_n(&g_builtin_sym_idx, __ATOMIC_RELAXED);
    if (idx && idx->head == head) return idx;
    auto *ni = new (std::nothrow) BuiltinSymIndex{ head, {} };
    if (!ni) return idx;
    size_t cap = 0;
    for (tt_export_table *t = head; t; t = t->next)
        if (strcmp(t->dll, "win32u")) cap += t->count;
    if (cap && !tt::try_vec_grow(ni->entries, cap)) { delete ni; return idx; }
    uint32_t order = 0;
    for (tt_export_table *t = head; t; t = t->next) {
        if (!strcmp(t->dll, "win32u")) continue;   /* its exports stand for user32's and gdi32's functions: their names */
        bool core = !strcmp(t->dll, "kernel32") || !strcmp(t->dll, "ntdll") || !strcmp(t->dll, "user32") || !strcmp(t->dll, "gdi32") || !strcmp(t->dll, "msvcrt");
        for (size_t i = 0; i < t->count; i++, order++) {
            const void *fn = t->exports[i].fn;
            const char *name = t->exports[i].name;
            if (fn && name && name[0] != '#' && !hidden_export(name)) {
                if (ni->entries.size() == ni->entries.capacity() && !tt::try_vec_grow(ni->entries, ni->entries.size() + 1)) {
                    delete ni;
                    return idx;
                }
                ni->entries.push_back({ fn, name, t->dll, core, order });
            }
        }
    }
    std::sort(ni->entries.begin(), ni->entries.end(), [](const BuiltinSymEntry &a, const BuiltinSymEntry &b) {
        if (a.fn != b.fn) return (uintptr_t)a.fn < (uintptr_t)b.fn;
        if (a.core != b.core) return a.core > b.core;
        return a.order < b.order;
    });
    size_t w = 0;
    for (size_t r = 0; r < ni->entries.size(); r++) {
        if (w && ni->entries[w - 1].fn == ni->entries[r].fn) continue;
        ni->entries[w++] = ni->entries[r];
    }
    ni->entries.resize(w);
    __atomic_store_n(&g_builtin_sym_idx, ni, __ATOMIC_RELEASE);
    return ni;
}
/* the builtin export at exactly this address (dbghelp symbols for builtin functions); prefer canonical core
 * DLLs over secondary alias tables (e.g. kernel32!CreateFileW over crypt32!CreateFileU regardless of init order) */
const char *tt_builtin_symbol(const void *addr, const char **dll)
{
    if (!addr) return nullptr;
    const BuiltinSymIndex *idx = builtin_sym_index_get();
    if (!idx) return nullptr;
    const auto &v = idx->entries;
    auto it = std::lower_bound(v.begin(), v.end(), addr, [](const BuiltinSymEntry &e, const void *p) {
        return (uintptr_t)e.fn < (uintptr_t)p;
    });
    if (it == v.end() || it->fn != addr) return nullptr;
    if (dll) *dll = it->dll;
    return it->name;
}

/* Builtin DLLs: always provided by Titania, never loaded from disk. Others (d3d11, dxgi, d3d12,
 * d3dcompiler_47, ...) prefer a native PE file when one is found. Each builtin is served from a group
 * of export tables; functions are looked up in the DLL's own table first, then in its group (so
 * psapi!GetModuleBaseNameA finds kernel32's implementation). API sets resolve to their host. */
static constexpr struct { const char *name; const char *group; } builtins[] = {
    /* core */
    { "kernel32", "kernel32" }, { "kernelbase", "kernel32" }, { "kernel.appcore", "kernel32" }, { "ntdll", "kernel32" }, { "advapi32", "kernel32" }, { "sechost", "kernel32" },
    { "powrprof", "powrprof" }, { "version", "version" }, { "psapi", "psapi" }, { "devobj", "devobj" },
    { "userenv", "userenv" }, { "profapi", "profapi" }, { "pdh", "pdh" }, { "loadperf", "loadperf" }, { "wmi", "wmi" }, { "tdh", "tdh" }, { "fltlib", "fltlib" }, { "cfgmgr32", "cfgmgr32" }, { "netapi32", "netapi32" },
    { "winsta", "winsta" }, { "vssapi", "vssapi" }, { "tbs", "tbs" }, { "virtdisk", "virtdisk" }, { "cldapi", "cldapi" }, { "vdmdbg", "vdmdbg" }, { "srclient", "srclient" }, { "wofutil", "wofutil" }, { "resutils", "resutils" }, { "utildll", "utildll" },
    { "wdscore", "wdscore" }, { "regapi", "regapi" }, { "feclient", "feclient" }, { "drmclien", "drmclien" }, { "odbcbcp", "odbcbcp" },
    { "atl", "atl" }, { "atlthunk", "atlthunk" },
    { "dsrole", "kernel32" }, { "netutils", "netutils" }, { "wkscli", "wkscli" }, { "srvcli", "srvcli" }, { "logoncli", "logoncli" }, { "samcli", "samcli" },
    { "mpr", "mpr" }, { "dnsapi", "dnsapi" }, { "wldap32", "wldap32" }, { "wtsapi32", "kernel32" }, { "ntmarta", "ntmarta" },
    /* security and crypto */
    { "bcrypt", "bcrypt" }, { "bcryptprimitives", "kernel32" }, { "ncrypt", "ncrypt" }, { "crypt32", "crypt32" }, { "dpapi", "dpapi" },
    { "secur32", "kernel32" }, { "credui", "credui" }, { "cryptui", "cryptui" }, { "cryptnet", "cryptnet" }, { "softpub", "softpub" }, { "cryptdlg", "cryptdlg" }, { "cryptxml", "cryptxml" }, { "msasn1", "msasn1" }, { "mssign32", "mssign32" }, { "mssip32", "mssip32" }, { "dhcpcsvc", "dhcpcsvc" }, { "dhcpcsvc6", "dhcpcsvc6" }, { "dxva2", "kernel32" }, { "esent", "esent" }, { "wevtapi", "wevtapi" }, { "sspicli", "kernel32" }, { "security", "kernel32" }, { "schannel", "kernel32" }, { "ktmw32", "ktmw32" }, { "mscms", "mscms" }, { "wintrust", "wintrust" }, { "winscard", "winscard" },
    { "authz", "authz" }, { "ntdsapi", "ntdsapi" }, { "davclnt", "davclnt" }, { "scardsvr", "scardsvr" }, { "scarddlg", "scarddlg" }, { "dhcpsapi", "dhcpsapi" },
    { "samlib", "samlib" }, { "webauthn", "webauthn" }, { "winbio", "winbio" },
    { "kerberos", "kerberos" }, { "msv1_0", "msv1_0" },
    { "slc", "slc" }, { "clipc", "slc" }, { "sppc", "sppc" }, { "amsi", "amsi" }, { "wldp", "wldp" }, { "wscapi", "wscapi" }, { "apphelp", "apphelp" },
    { "cryptsp", "kernel32" }, { "cryptbase", "kernel32" },   /* Windows 7+: the CryptoAPI (CryptAcquireContext &c.) and SystemFunction036 live here; advapi32 forwards */
    { "rsaenh", "rsaenh" }, { "rsabase", "rsabase" }, { "dssenh", "dssenh" },
    /* C runtime */
    { "msvcrt", "msvcrt" }, { "crtdll", "msvcrt" }, { "msvcirt", "msvcirt" },
    /* windowing, shell, COM */
    { "user32", "user32" }, { "ism", "user32" }, { "kbdus", "kbdus" }, { "gdi32", "gdi32" }, { "gdi32full", "gdi32" }, { "lpk", "lpk" }, { "win32u", "win32u" }, { "imm32", "imm32" }, { "msctf", "msctf" }, { "dwmapi", "dwmapi" }, { "uxtheme", "uxtheme" },
    { "shcore", "user32" }, { "shell32", "user32" }, { "shfolder", "user32" }, { "windows.storage", "windows.storage" }, { "combase", "user32" }, { "clbcatq", "clbcatq" }, { "shlwapi", "user32" }, { "ole32", "user32" }, { "oleaut32", "user32" },
    { "olecli32", "olecli32" }, { "coml2", "coml2" }, { "olesvr32", "olesvr32" }, { "wintypes", "wintypes" },
#ifndef __x86_64__
    { "olepro32", "olepro32" },
#endif
    { "iprop", "iprop" }, { "xolehlp", "xolehlp" }, { "actxprxy", "actxprxy" }, { "dispex", "dispex" }, { "mtxdm", "mtxdm" }, { "rometadata", "rometadata" },
    { "comctl32", "user32" }, { "comdlg32", "comdlg32" }, { "oledlg", "oledlg" }, { "msimg32", "msimg32" }, { "usp10", "usp10" }, { "propsys", "propsys" }, { "mfplat", "mfplat" }, { "mfreadwrite", "mfreadwrite" }, { "wmvcore", "wmvcore" }, { "wmasf", "wmasf" }, { "mf", "mfplat" }, { "evr", "evr" }, { "mfmediaengine", "mfmediaengine" }, { "mfplay", "mfplay" }, { "mfsrcsnk", "mfsrcsnk" }, { "mfasfsrcsnk", "mfasfsrcsnk" }, { "mfmp4srcsnk", "mfmp4srcsnk" }, { "mfh264enc", "mfh264enc" }, { "msmpeg2vdec", "msmpeg2vdec" }, { "msvproc", "msvproc" }, { "mp3dmod", "mp3dmod" }, { "msauddecmft", "msauddecmft" }, { "mfksproxy", "mfksproxy" }, { "mfsensorgroup", "mfsensorgroup" }, { "rtworkq", "rtworkq" },
    { "winspool.drv", "winspool.drv" }, { "winspool", "winspool.drv" },
    { "spoolss", "spoolss" }, { "localspl", "localspl" }, { "winprint", "winprint" }, { "localui", "localui" }, { "printui", "printui" },
    { "prntvpt", "prntvpt" }, { "xpsprint", "xpsprint" }, { "xpssvcs", "xpssvcs" }, { "t2embed", "t2embed" }, { "fontsub", "fontsub" }, { "fntcache", "fntcache" }, { "msls31", "msls31" },
    { "wing32", "wing32" }, { "dciman32", "dciman32" }, { "compstui", "compstui" }, { "magnification", "magnification" }, { "icmui", "icmui" },
    { "dwrite", "dwrite" }, { "d2d1", "d2d1" }, { "dcomp", "dcomp" }, { "windowscodecs", "windowscodecs" }, { "windowscodecsext", "windowscodecsext" },
    { "shdocvw", "shdocvw" },
    { "uiautomationcore", "uiautomationcore" }, { "ninput", "ninput" }, { "oleacc", "oleacc" }, { "coremessaging", "coremessaging" }, { "twinapi.appcore", "twinapi.appcore" }, { "twinui", "twinui" }, { "setupapi", "setupapi" }, { "updspapi", "updspapi" }, { "advpack", "advpack" }, { "sfc", "sfc" }, { "sfc_os", "sfc" }, { "difxapi", "difxapi" }, { "newdev", "newdev" }, { "dbghelp", "dbghelp" }, { "dbgcore", "dbgcore" }, { "dbgeng", "dbgeng" }, { "imagehlp", "dbghelp" }, { "wer", "wer" }, { "faultrep", "faultrep" }, { "msi", "msi" }, { "msisip", "msisip" }, { "mspatcha", "mspatcha" }, { "mstask", "mstask" },
#ifdef __x86_64__
    { "qmgr", "qmgr" },
#endif
    { "sxs", "sxs" }, { "wimgapi", "wimgapi" }, { "cabinet", "cabinet" }, { "rstrtmgr", "rstrtmgr" },
    /* RichEdit (src/richedit.cpp): loading one registers its window classes */
    { "riched20", "riched20" }, { "riched32", "riched32" }, { "msftedit", "riched20" },
    { "opengl32", "opengl32" }, { "glu32", "glu32" }, { "d3d10", "d3d10" }, { "d3d10_1", "d3d10" }, { "d3drm", "d3drm" },
    /* media and input */
    { "winmm", "winmm" }, { "winmmbase", "winmm" }, { "mmdevapi", "mmdevapi" }, { "audioses", "audioses" }, { "avrt", "avrt" }, { "ksuser", "ksuser" }, { "httpapi", "httpapi" }, { "msacm32", "msacm32" }, { "dsound", "dsound" }, { "quartz", "quartz" }, { "qedit", "qedit" }, { "msdmo", "msdmo" }, { "msvfw32", "msvfw32" }, { "avifil32", "avifil32" }, { "avicap32", "avicap32" }, { "hid", "hid" }, { "winusb", "winusb" }, { "xinput1_1", "xinput1_1" },
    /* DirectShow / WMP / KS proxy COM & streaming builtins (src/dshow_classes.cpp) */
    { "amstream", "amstream" }, { "devenum", "devenum" }, { "qcap", "qcap" }, { "qasf", "qasf" }, { "qdvd", "qdvd" },
    { "l3codecx.ax", "l3codecx.ax" }, { "vidreszr", "vidreszr" }, { "wmp", "wmp" }, { "ksproxy.ax", "ksproxy.ax" }, { "strmdll", "strmdll" },
    /* audio/video multimedia drivers (src/mm_drivers.cpp, src/vfw_codecs.cpp) */
    { "dmusic32", "dmusic32" }, { "midimap", "midimap" }, { "msacm32.drv", "msacm32.drv" }, { "wdmaud.drv", "wdmaud.drv" },
    /* DirectMusic, DirectSoundWave & DirectSound FX DMOs (src/dmusic.cpp, src/dsound_fx.cpp) */
    { "dmusic", "dmusic" }, { "dmloader", "dmloader" }, { "dmsynth", "dmsynth" }, { "dswave", "dswave" }, { "dsdmo", "dsdmo" },
#if !TT_64
    { "dmime", "dmime" }, { "dmstyle", "dmstyle" }, { "dmband", "dmband" }, { "dmcompos", "dmcompos" }, { "dmscript", "dmscript" },
#endif
    { "imaadp32.acm", "imaadp32.acm" }, { "msadp32.acm", "msadp32.acm" }, { "msg711.acm", "msg711.acm" },
    { "msgsm32.acm", "msgsm32.acm" }, { "l3codeca.acm", "l3codeca.acm" },
    { "mcicda", "mcicda" }, { "mciseq", "mciseq" }, { "mciwave", "mciwave" },
    { "iccvid", "iccvid" }, { "ir50_32", "ir50_32" }, { "iyuv_32", "iyuv_32" },
    { "msrle32", "msrle32" }, { "msvidc32", "msvidc32" }, { "mciavi32", "mciavi32" }, { "mciqtz32", "mciqtz32" },
    { "xinput1_2", "xinput1_2" }, { "xinput1_3", "xinput1_3" }, { "xinput1_4", "xinput1_4" }, { "xinput9_1_0", "xinput9_1_0" }, { "xinputuap", "xinputuap" },
    { "gamingtcui", "gamingtcui" },
    /* network and web */
    { "ws2_32", "ws2_32" }, { "wsock32", "ws2_32" }, { "mswsock", "mswsock" }, { "wshtcpip", "wshtcpip" }, { "iphlpapi", "iphlpapi" }, { "firewallapi", "iphlpapi" }, { "nsi", "nsi" }, { "winnsi", "winnsi" }, { "icmp", "iphlpapi" }, { "sensapi", "sensapi" }, { "qwave", "qwave" }, { "rasapi32", "rasapi32" }, { "tapi32", "tapi32" }, { "winhttp", "winhttp" },
    { "wininet", "wininet" }, { "urlmon", "urlmon" }, { "url", "url" }, { "rpcrt4", "rpcrt4" },
    { "hlink", "hlink" }, { "iertutil", "iertutil" }, { "ieframe", "ieframe" },
    { "mshtml", "mshtml" }, { "npmshtml", "npmshtml" }, { "scrrun", "scrrun" }, { "bcp47langs", "bcp47langs" },
    { "jsproxy", "jsproxy" }, { "hhctrl.ocx", "hhctrl.ocx" },
    { "wshom.ocx", "wshom.ocx" }, { "vbscript", "vbscript" }, { "jscript", "jscript" }, { "jscript9", "jscript9" },
#if !TT_64
    { "msscript.ocx", "msscript.ocx" },
#endif
    { "itss", "itss" }, { "scrobj", "scrobj" }, { "infosoft", "infosoft" },
    { "wlanapi", "wlanapi" }, { "windows.networking", "windows.networking" },
    { "windows.networking.connectivity", "windows.networking.connectivity" }, { "windows.networking.hostname", "windows.networking.hostname" },
    { "netprofm", "netprofm" },
    { "hnetcfg", "hnetcfg" }, { "upnp", "upnp" }, { "fwpuclnt", "fwpuclnt" }, { "websocket", "websocket" }, { "webservices", "webservices" },
    /* DirectPlay (src/dplay.cpp) */
    { "dplay", "dplay" }, { "dplayx", "dplayx" }, { "dpnet", "dpnet" }, { "dpnaddr", "dpnaddr" },
    { "dpnlobby", "dpnlobby" }, { "dpnhpast", "dpnhpast" }, { "dpnhupnp", "dpnhupnp" },
    { "dpvoice", "dpvoice" }, { "dpwsockx", "dpwsockx" },
    /* XML & WMI */
    { "xmllite", "xmllite" }, { "msxml3", "msxml3" }, { "msxml6", "msxml6" }, { "taskschd", "taskschd" },
    { "wbemprox", "wbemprox" }, { "wbemsvc", "wbemsvc" }, { "fastprox", "fastprox" }, { "wmiutils", "wmiutils" }, { "wbemdisp", "wbemdisp" },
    /* directory services (src/activeds.cpp) */
    { "activeds", "activeds" },
    { "lz32", "kernel32" }, { "icu", "icu" }, { "icuuc", "icuuc" }, { "icuin", "icuin" }, { "normaliz", "kernel32" },
    /* database: SQLite & ODBC (src/winsqlite3.cpp, src/odbc32.cpp) */
    { "winsqlite3", "winsqlite3" }, { "odbc32", "odbc32" }, { "odbccp32", "odbccp32" }, { "odbccu32", "odbccu32" },
    /* graphics bridge */
    { "dxcore", "dxcore" }, { "vulkan-1", "vulkan-1" }, { "winevulkan", "vulkan-1" }, { "opencl", "opencl" },
    /* P4 closure (Topic 460: mapi32, mapistub, wpcap, wintab32 + 30 satellites, each isolated) */
    { "mapi32", "mapi32" }, { "mapistub", "mapistub" }, { "wpcap", "wpcap" }, { "wintab32", "wintab32" },
    { "nddeapi", "nddeapi" }, { "ctl3d32", "ctl3d32" }, { "wminet_utils", "wminet_utils" }, { "inetcomm", "inetcomm" },
    { "capi2032", "capi2032" }, { "serialui", "serialui" }, { "wnaspi32", "wnaspi32" }, { "inetcpl.cpl", "inetcpl.cpl" },
    { "cards", "cards" }, { "cryptext", "cryptext" }, { "sti", "sti" }, { "ntprint", "ntprint" },
    { "cryptdll", "cryptdll" }, { "winnls32", "winnls32" }, { "rtutils", "rtutils" }, { "mscat32", "mscat32" },
    { "pidgen", "pidgen" }, { "atmlib", "atmlib" }, { "winbrand", "winbrand" },
#ifdef __x86_64__
    { "wiaservc", "wiaservc" },
#endif
    { "locationapi", "locationapi" }, { "portabledeviceapi", "portabledeviceapi" },
    { "twaindsm", "twaindsm" }, { "twain_32", "twain_32" }, { "srvsvc", "srvsvc" }, { "pstorec", "pstorec" },
    { "joy.cpl", "joy.cpl" }, { "desk.cpl", "desk.cpl" }, { "connect", "connect" }, { "appwiz.cpl", "appwiz.cpl" },
    { "aclui", "aclui" }, { "acledit", "acledit" },
    /* Topic 474: Bluetooth/IrDA, SNMP, WSD, Cluster, NDF, Query, MPR, MSPorts, Traffic (all isolated) */
    { "bluetoothapis", "bluetoothapis" }, { "bthprops.cpl", "bthprops.cpl" }, { "irprops.cpl", "irprops.cpl" },
    { "snmpapi", "snmpapi" }, { "wsnmp32", "wsnmp32" }, { "inetmib1", "inetmib1" }, { "mgmtapi", "mgmtapi" },
    { "wsdapi", "wsdapi" }, { "clusapi", "clusapi" }, { "ndfapi", "ndfapi" }, { "query", "query" },
    { "mprapi", "mprapi" }, { "msports", "msports" }, { "traffic", "traffic" },
    /* Topic 484: P2-1 launcher UI COM satellites (all isolated) */
    { "uianimation", "uianimation" }, { "directmanipulation", "directmanipulation" }, { "msimtf", "msimtf" },
    { "browseui", "browseui" }, { "explorerframe", "explorerframe" }, { "thumbcache", "thumbcache" },
    /* Topic 491: P2-1 TSF proxy and touch keyboard satellites (isolated) */
    { "msctfp", "msctfp" }, { "tiptsf", "tiptsf" },
    /* Topic 489: P1/P2/P3 COM class satellites (all isolated) */
    { "ddrawex", "ddrawex" }, { "d3dim", "d3dim" }, { "d3dim700", "d3dim700" }, { "msxml", "msxml" }, { "adsldp", "adsldp" },
    { "comsvcs", "comsvcs" }, { "packager", "packager" },
    /* Topic 490: P4 COM class closure (17 isolated DLLs) */
    { "dxdiagn", "dxdiagn" }, { "gameux", "gameux" }, { "wuapi", "wuapi" }, { "msado15", "msado15" },
    { "oledb32", "oledb32" }, { "msdasql", "msdasql" }, { "dhtmled.ocx", "dhtmled.ocx" },
    { "msvdsp", "msvdsp" }, { "mfwmaaec", "mfwmaaec" }, { "msttsengine", "msttsengine" },
    { "objsel", "objsel" }, { "rtscom", "rtscom" }, { "msident", "msident" },
    { "dsuiext", "dsuiext" }, { "mmcndmgr", "mmcndmgr" }, { "sapi", "sapi" }, { "dx8vb", "dx8vb" },
    /* Topic 488: WinRT runtime class closure (31 isolated WinRT DLLs) */
    { "appxdeploymentclient", "appxdeploymentclient" }, { "capabilityaccessmanagerclient", "capabilityaccessmanagerclient" },
    { "cryptowinrt", "cryptowinrt" }, { "geolocation", "geolocation" }, { "graphicscapture", "graphicscapture" },
    { "threadpoolwinrt", "threadpoolwinrt" }, { "windows.applicationmodel", "windows.applicationmodel" },
    { "windows.devices.bluetooth", "windows.devices.bluetooth" }, { "windows.devices.enumeration", "windows.devices.enumeration" },
    { "windows.devices.radios", "windows.devices.radios" }, { "windows.devices.usb", "windows.devices.usb" },
    { "windows.globalization", "windows.globalization" }, { "windows.graphics", "windows.graphics" },
    { "windows.gaming.input", "windows.gaming.input" }, { "windows.media.devices", "windows.media.devices" },
    { "windows.media", "windows.media" }, { "windows.media.mediacontrol", "windows.media.mediacontrol" },
    { "windows.media.playback.backgroundmediaplayer", "windows.media.playback.backgroundmediaplayer" },
    { "windows.media.playback.mediaplayer", "windows.media.playback.mediaplayer" },
    { "windows.media.speech", "windows.media.speech" }, { "windows.perception.stub", "windows.perception.stub" },
    { "windows.security.authentication.onlineid", "windows.security.authentication.onlineid" },
    { "windows.security.credentials.ui.userconsentverifier", "windows.security.credentials.ui.userconsentverifier" },
    { "windows.storage.applicationdata", "windows.storage.applicationdata" },
    { "windows.system.profile.systemid", "windows.system.profile.systemid" },
    { "windows.system.profile.systemmanufacturers", "windows.system.profile.systemmanufacturers" },
    { "windows.ui", "windows.ui" }, { "windows.ui.core.textinput", "windows.ui.core.textinput" },
    { "windows.ui.xaml", "windows.ui.xaml" }, { "windows.web", "windows.web" },
    { "wpnapps", "wpnapps" }, { "dataexchange", "dataexchange" }, { "hvsimanagementapi", "hvsimanagementapi" },
    /* Topic 493: P4 doc+Wine isolated satellites */
    { "msdrm", "msdrm" }, { "rasdlg", "rasdlg" }, { "msctfmonitor", "msctfmonitor" },
    /* Wave 1216: P3 no-builtin Batch 2 (11 isolated DLLs) */
    { "slbcsp", "slbcsp" }, { "sccbase", "sccbase" }, { "gpkcsp", "gpkcsp" },
    { "netcfgx", "netcfgx" }, { "pwrshplugin", "pwrshplugin" }, { "wuaueng", "wuaueng" },
    { "dxtrans", "dxtrans" }, { "wlanui", "wlanui" }, { "dsquery", "dsquery" },
    { "sas", "sas" }, { "wpc", "wpc" },
    /* Wave 1220: P3 no-builtin Batch 3 (final 2 isolated DLLs) */
    { "chakra", "chakra" }, { "npptools", "npptools" },
    /* Wave 1224: P3 zero-empty closure (final 10 isolated DLLs) */
    { "adsldpc", "adsldpc" }, { "d3d8thk", "d3d8thk" }, { "ieproxy", "ieproxy" },
    { "inseng", "inseng" }, { "msdelta", "msdelta" }, { "olethk32", "olethk32" },
    { "qmgrprxy", "qmgrprxy" }, { "schedsvc", "schedsvc" }, { "svrapi", "svrapi" },
    { "wevtsvc", "wevtsvc" },
    /* Wave 1433: comcat, mlang, opcservices, windows.gaming.ui.gamebar */
    { "comcat", "comcat" }, { "mlang", "mlang" }, { "opcservices", "opcservices" },
    { "windows.gaming.ui.gamebar", "windows.gaming.ui.gamebar" },
    /* MV-2: media/codec/gamemode/MDM/drvstore builtins (src/media_mv2_dlls.cpp) */
    { "gamemode", "gamemode" }, { "mdmregistration", "mdmregistration" }, { "drvstore", "drvstore" },
    { "mfperfhelper", "mfperfhelper" }, { "msmpeg2adec", "msmpeg2adec" }, { "msmpeg2enc", "msmpeg2enc" },
    { "mfaacenc", "mfaacenc" }, { "wmvdecod", "wmvdecod" }, { "colorcnv", "colorcnv" },
    { "resampledmo", "resampledmo" }, { "mfsvr", "mfsvr" },
};

/* where a name stands in builtins[] (its first place), -1: nowhere. A table by hash (place + 1), made by the compiler: every
 * LoadLibrary asks, also one of a loaded DLL, and a fault handler too */
static int builtin_at(const char *lname)
{
    static constexpr size_t size = 2048;   /* a power of 2 */
    static constexpr auto hash = [](const char *n) { uint32_t h = 0; while (*n) h = (h ^ (uint8_t)*n++) * TT_FNV1A_32_PRIME; return (h ^ h >> 16) % size; };
    static constexpr auto table = [] {
        static_assert(std::size(builtins) < size * 3 / 4);
        std::array<uint16_t, size> r{};
        for (size_t i = 0; i < std::size(builtins); i++) {
            size_t k = hash(builtins[i].name);
            while (r[k]) k = (k + 1) % size;
            r[k] = (uint16_t)(i + 1);
        }
        return r;
    }();
    for (size_t k = hash(lname); table[k]; k = (k + 1) % size)
        if (!strcmp(builtins[table[k] - 1].name, lname)) return table[k] - 1;
    return -1;
}
/* listed DLLs never load from disk; ucrtbase/msvcr* and API sets are served by builtin_group() */
bool tt_loader::is_builtin_only(const char *lname)
{
    return builtin_at(lname) >= 0;
}

/* a contract name's version suffix "-l<major>-<minor>(-<rev>)?$" (not the "-l" of "-libraryloader",
 * "-localization", "-legacy", and rejecting non-numeric or trailing garbage revisions). */
static const char *contract_suffix(const char *lname, bool *has_rev = nullptr)
{
    if (has_rev) *has_rev = false;
    for (const char *p = lname; (p = strstr(p, "-l")); p++) {
        if (!isdigit((unsigned char)p[2])) continue;
        const char *q = p + 2;
        while (isdigit((unsigned char)*q)) q++;
        if (*q != '-' || !isdigit((unsigned char)q[1])) continue;
        q++;
        while (isdigit((unsigned char)*q)) q++;
        bool rev = false;
        if (*q == '-') {
            q++;
            if (!isdigit((unsigned char)*q)) continue;
            while (isdigit((unsigned char)*q)) q++;
            rev = true;
        }
        if (*q == '\0') { if (has_rev) *has_rev = rev; return p; }
    }
    return nullptr;
}

bool tt_loader::is_apiset_name(const char *lname)
{
    return lname && (*lname == 'a' || *lname == 'e') &&   /* (most names end here without scanning) */
           (!strncmp(lname, "api-", 4) || !strncmp(lname, "ext-", 4)) &&
           contract_suffix(lname) != nullptr;
}

/* Real Windows 10 22H2 (build 19045) API-Set Schema v6 entries (name without ".dll", host without ".dll",
 * host_dll with ".dll"). Used both for PEB->ApiSetMap (Schema v6 binary blob) and exact runtime redirection. */
namespace {
struct apiset_entry {
    const char *name;      /* lowercase contract name without ".dll" */
    const char *host;      /* lowercase host name without ".dll", or nullptr if in-schema but unhosted */
    const char *host_dll;  /* lowercase host name with ".dll", or nullptr */
};
#define AS_ENT(n, h)        { n, h, h ".dll" }
#define AS_ENT_DLL(n, h, d) { n, h, d }
#define AS_NONE(n)          { n, nullptr, nullptr }
static const apiset_entry apiset_schema[] = {
#include "apiset_schema.inc"
};
#undef AS_ENT
#undef AS_ENT_DLL
#undef AS_NONE

/* Binary search apiset_schema[] (strictly sorted by major-minor prefix before last '-') in O(log N),
 * enforcing Windows 10 revision upper bound (req_rev <= entry_rev, matching ApiSetpSearchForApiSet). */
static const apiset_entry *apiset_schema_find(const char *lname, bool *rev_too_high = nullptr, bool ignore_rev = false)
{
    if (rev_too_high) *rev_too_high = false;
    if (!lname) return nullptr;
    const char *dash = strrchr(lname, '-');
    size_t plen = dash ? (size_t)(dash - lname) : strlen(lname);
    size_t lo = 0, hi = sizeof apiset_schema / sizeof *apiset_schema;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        const char *en = apiset_schema[mid].name;
        const char *ed = strrchr(en, '-');
        size_t eplen = ed ? (size_t)(ed - en) : strlen(en);
        size_t minlen = plen < eplen ? plen : eplen;
        int c = memcmp(en, lname, minlen);
        if (!c) c = (eplen < plen) ? -1 : (eplen > plen) ? 1 : 0;
        if (!c) {
            if (dash && ed) {
                if (!isdigit((unsigned char)dash[1]) || !isdigit((unsigned char)ed[1]))
                    return nullptr;
                char *e1 = nullptr, *e2 = nullptr;
                unsigned long r_req = strtoul(dash + 1, &e1, 10);
                unsigned long r_ent = strtoul(ed + 1, &e2, 10);
                if (!e1 || *e1 || !e2 || *e2)
                    return nullptr;
                if (r_req > r_ent) {
                    if (rev_too_high) *rev_too_high = true;
                    if (!ignore_rev) return nullptr;
                }
            }
            return &apiset_schema[mid];
        }
        if (c < 0) lo = mid + 1; else hi = mid;
    }
    return nullptr;
}

static bool apiset_lookup(const char *lname, const char **host, const char **host_dll)
{
    if (!lname || !is_apiset_name(lname)) return false;
    bool has_rev = false;
    if (!contract_suffix(lname, &has_rev) || !has_rev) return false;
    bool rev_too_high = false;
    if (const apiset_entry *e = apiset_schema_find(lname, &rev_too_high)) {
        if (!e->host) return false;
        if (host) *host = e->host;
        if (host_dll) *host_dll = e->host_dll;
        return true;
    }
    if (rev_too_high) return false;
    /* Contracts removed in Windows 10.0.26100 that would otherwise match a broad prefix fallback below. */
    if (!strncmp(lname, "api-ms-win-eventlog-private-", 28) ||
        !strncmp(lname, "api-ms-win-ntuser-dc-access-", 28) ||
        !strncmp(lname, "ext-ms-win-oleaut32-l1-1-", 25))
        return false;
    /* Prefix-based fallback ONLY for known Windows 10 contract families (never matching bogus or Win11-only sets). */
    auto set = [&](const char *h, const char *hd) -> bool {
        if (host) *host = h;
        if (host_dll) *host_dll = hd;
        return true;
    };
    if (!strncmp(lname, "api-ms-win-", 11)) {
        if (!strncmp(lname, "api-ms-win-crt-", 15))             return set("ucrtbase", "ucrtbase.dll");
        if (!strncmp(lname, "api-ms-win-core-com-l2-", 23))     return set("ole32", "ole32.dll");
        if (!strncmp(lname, "api-ms-win-core-com-", 20) ||
            !strncmp(lname, "api-ms-win-core-marshal-", 24) ||
            !strncmp(lname, "api-ms-win-core-winrt-", 22) ||
            !strncmp(lname, "api-ms-win-ro-", 14))              return set("combase", "combase.dll");
        if (!strncmp(lname, "api-ms-win-core-biplmapi-", 25) ||
            !strncmp(lname, "api-ms-win-core-biptcltapi-", 27) ||
            !strncmp(lname, "api-ms-win-core-psm-", 20))        return set("twinapi.appcore", "twinapi.appcore.dll");
        if (!strncmp(lname, "api-ms-win-core-multipleproviderrouter-", 39)) return set("mpr", "mpr.dll");
        if (!strncmp(lname, "api-ms-win-core-slapi-", 22))      return set("slc", "slc.dll");
        if (!strncmp(lname, "api-ms-win-core-kernel32-", 25))   return set("kernel32", "kernel32.dll");
        if (!strncmp(lname, "api-ms-win-core-shlwapi-", 24) ||
            !strncmp(lname, "api-ms-win-core-url-", 20) ||
            !strncmp(lname, "api-ms-win-shlwapi-", 19))         return set("shlwapi", "shlwapi.dll");
        if (!strncmp(lname, "api-ms-win-core-version", 23))     return set("version", "version.dll");
        if (!strncmp(lname, "api-ms-win-shcore-", 18))          return set("shcore", "shcore.dll");
        if (!strncmp(lname, "api-ms-win-shell-", 17))           return set("shell32", "shell32.dll");
        if (!strncmp(lname, "api-ms-win-rtcore-ole32-", 24))    return set("ole32", "ole32.dll");
        if (!strncmp(lname, "api-ms-win-ntuser-", 18) ||
            !strncmp(lname, "api-ms-win-rtcore-ntuser-", 25))   return set("user32", "user32.dll");
        if (!strncmp(lname, "api-ms-win-dwmapi-", 18))          return set("dwmapi", "dwmapi.dll");
        if (!strncmp(lname, "api-ms-win-dx-d3dkmt-", 21))       return set("gdi32", "gdi32.dll");
        if (!strncmp(lname, "api-ms-win-gdi-", 15))             return set("gdi32", "gdi32.dll");
        if (!strncmp(lname, "api-ms-win-ole32-", 17))           return set("ole32", "ole32.dll");
        if (!strncmp(lname, "api-ms-win-oleaut32-", 20))        return set("oleaut32", "oleaut32.dll");
        if (!strncmp(lname, "api-ms-win-rpc-", 15))             return set("rpcrt4", "rpcrt4.dll");
        if (!strncmp(lname, "api-ms-win-service-", 19))         return set("sechost", "sechost.dll");
        if (!strncmp(lname, "api-ms-win-security-activedirectoryclient-", 42)) return set("ntdsapi", "ntdsapi.dll");
        if (!strncmp(lname, "api-ms-win-security-base-", 25))   return set("kernelbase", "kernelbase.dll");
        if (!strncmp(lname, "api-ms-win-security-sddl-", 25) ||
            !strncmp(lname, "api-ms-win-security-credentials-", 32) ||
            !strncmp(lname, "api-ms-win-security-lsapolicy-", 30) ||
            !strncmp(lname, "api-ms-win-security-audit-", 26))  return set("sechost", "sechost.dll");
        if (!strncmp(lname, "api-ms-win-security-cryptoapi-", 30)) return set("cryptsp", "cryptsp.dll");
        if (!strncmp(lname, "api-ms-win-security-", 20))        return set("advapi32", "advapi32.dll");
        if (!strncmp(lname, "api-ms-win-eventing-tdh-", 24))    return set("tdh", "tdh.dll");
        if (!strncmp(lname, "api-ms-win-eventing-provider-", 29)) return set("kernelbase", "kernelbase.dll");
        if (!strncmp(lname, "api-ms-win-eventing-", 20))        return set("sechost", "sechost.dll");
        if (!strncmp(lname, "api-ms-win-eventlog-", 20))        return set("advapi32", "advapi32.dll");
        if (!strncmp(lname, "api-ms-win-power-", 17))           return set("powrprof", "powrprof.dll");
        if (!strncmp(lname, "api-ms-win-devices-", 19))         return set("cfgmgr32", "cfgmgr32.dll");
        if (!strncmp(lname, "api-ms-win-gaming-tcui-", 23))     return set("gamingtcui", "gamingtcui.dll");
        if (!strncmp(lname, "api-ms-win-mm-", 14))              return set("winmm", "winmm.dll");
        if (!strncmp(lname, "api-ms-win-http-", 16))            return set("winhttp", "winhttp.dll");
        if (!strncmp(lname, "api-ms-win-networking-", 22))      return set("ws2_32", "ws2_32.dll");
        if (!strncmp(lname, "api-ms-win-net-", 15))             return set("iphlpapi", "iphlpapi.dll");
        if (!strncmp(lname, "api-ms-win-downlevel-shell32-", 29)) return set("shell32", "shell32.dll");
        if (!strncmp(lname, "api-ms-win-downlevel-shlwapi-", 29)) return set("shlwapi", "shlwapi.dll");
        if (!strncmp(lname, "api-ms-win-downlevel-user32-", 28))  return set("user32", "user32.dll");
        if (!strncmp(lname, "api-ms-win-downlevel-ole32-", 27))   return set("combase", "combase.dll");
        if (!strncmp(lname, "api-ms-win-downlevel-version-", 29)) return set("version", "version.dll");
        if (!strncmp(lname, "api-ms-win-downlevel-advapi32-", 30)) return set("advapi32", "advapi32.dll");
        if (!strncmp(lname, "api-ms-win-downlevel-kernel32-", 30)) return set("kernelbase", "kernelbase.dll");
        if (!strncmp(lname, "api-ms-win-downlevel-normaliz-", 30)) return set("kernelbase", "kernelbase.dll");
        /* Known Win10 api-ms-win-core-* minor revision fallbacks */
        static const char *const kbase_cores[] = {
            "api-ms-win-core-console-", "api-ms-win-core-datetime-", "api-ms-win-core-debug-",
            "api-ms-win-core-delayload-", "api-ms-win-core-errorhandling-", "api-ms-win-core-fibers-",
            "api-ms-win-core-file-", "api-ms-win-core-handle-", "api-ms-win-core-heap-",
            "api-ms-win-core-interlocked-", "api-ms-win-core-io-", "api-ms-win-core-libraryloader-",
            "api-ms-win-core-localization-", "api-ms-win-core-memory-", "api-ms-win-core-namedpipe-",
            "api-ms-win-core-processenvironment-", "api-ms-win-core-processthreads-",
            "api-ms-win-core-profile-", "api-ms-win-core-realtime-", "api-ms-win-core-registry-",
            "api-ms-win-core-string-", "api-ms-win-core-synch-", "api-ms-win-core-sysinfo-",
            "api-ms-win-core-systemtopology-", "api-ms-win-core-threadpool-", "api-ms-win-core-timezone-",
            "api-ms-win-core-util-", "api-ms-win-core-wow64-",
        };
        for (const char *pfx : kbase_cores)
            if (!strncmp(lname, pfx, strlen(pfx))) return set("kernelbase", "kernelbase.dll");
        return false;
    }
    /* Extension contracts (ext-ms-win-* / ext-ms-onecore-*): specific substrings BEFORE generic ones. */
    if (strstr(lname, "-gdiplus-"))  return set("gdiplus", "gdiplus.dll");
    if (strstr(lname, "-d3dkmt-dxcore-")) return set("dxcore", "dxcore.dll");
    if (strstr(lname, "-d3dkmt-"))   return set("gdi32", "gdi32.dll");
    if (strstr(lname, "-ddraw-"))    return set("ddraw", "ddraw.dll");
    if (strstr(lname, "-dinput8-"))  return set("dinput8", "dinput8.dll");
    if (strstr(lname, "-shdocvw-"))  return set("shdocvw", "shdocvw.dll");
    if (strstr(lname, "-comctl32-")) return set("comctl32", "comctl32.dll");
    if (strstr(lname, "-comdlg32-")) return set("comdlg32", "comdlg32.dll");
    if (strstr(lname, "-propsys-"))  return set("propsys", "propsys.dll");
    if (strstr(lname, "-shlwapi-"))  return set("shlwapi", "shlwapi.dll");
    if (strstr(lname, "-ntuser-") || strstr(lname, "-user32-") || strstr(lname, "-kernel-user32")) return set("user32", "user32.dll");
    if (strstr(lname, "-gdi-"))      return set("gdi32", "gdi32.dll");
    if (strstr(lname, "-uxtheme-"))  return set("uxtheme", "uxtheme.dll");
    if (strstr(lname, "-dwmapi-"))   return set("dwmapi", "dwmapi.dll");
    if (strstr(lname, "-imm-"))      return set("imm32", "imm32.dll");
    if (strstr(lname, "-shcore-"))   return set("shcore", "shcore.dll");
    if (strstr(lname, "-shell-") || strstr(lname, "-shell32-")) return set("shell32", "shell32.dll");
    if (strstr(lname, "-oleaut32-")) return set("oleaut32", "oleaut32.dll");
    if (strstr(lname, "-ole32-") || strstr(lname, "-ole-")) return set("ole32", "ole32.dll");
    if (strstr(lname, "-com-"))      return set("combase", "combase.dll");
    return false;
}

/* Windows 10/11 API Set Schema v6 binary structures (mapped read-only at PEB->ApiSetMap). */
struct API_SET_NAMESPACE_V6 {
    ULONG Version;
    ULONG Size;
    ULONG Flags;
    ULONG Count;
    ULONG EntryOffset;
    ULONG HashOffset;
    ULONG HashFactor;
};
struct API_SET_NAMESPACE_ENTRY_V6 {
    ULONG Flags;
    ULONG NameOffset;
    ULONG NameLength;
    ULONG HashedLength;
    ULONG ValueOffset;
    ULONG ValueCount;
};
struct API_SET_VALUE_ENTRY_V6 {
    ULONG Flags;
    ULONG NameOffset;
    ULONG NameLength;
    ULONG ValueOffset;
    ULONG ValueLength;
};
struct API_SET_HASH_ENTRY_V6 {
    ULONG Hash;
    ULONG Index;
};
static_assert(sizeof(API_SET_NAMESPACE_V6) == 28, "API_SET_NAMESPACE v6");
static_assert(sizeof(API_SET_NAMESPACE_ENTRY_V6) == 24, "API_SET_NAMESPACE_ENTRY v6");
static_assert(sizeof(API_SET_VALUE_ENTRY_V6) == 20, "API_SET_VALUE_ENTRY v6");
static_assert(sizeof(API_SET_HASH_ENTRY_V6) == 8, "API_SET_HASH_ENTRY v6");
} // namespace

const char *tt_loader::apiset_resolve_host(const char *lname)
{
    const char *h = nullptr;
    return apiset_lookup(lname, &h, nullptr) ? h : nullptr;
}

const char *tt_loader::apiset_resolve_host_dll(const char *lname)
{
    const char *hd = nullptr;
    return apiset_lookup(lname, nullptr, &hd) ? hd : nullptr;
}

void tt_apiset_map_init(void)
{
    if (!tt_peb || *(void **)(tt_peb + PEB_ApiSetMap)) return;
    constexpr ULONG HASH_FACTOR = 31;
    std::vector<const apiset_entry *> sorted;
    sorted.reserve(sizeof apiset_schema / sizeof *apiset_schema);
    for (const auto &e : apiset_schema) sorted.push_back(&e);
    std::sort(sorted.begin(), sorted.end(), [](const apiset_entry *a, const apiset_entry *b) {
        return strcmp(a->name, b->name) < 0;
    });

    /* Deduplicate by prefix-before-last-hyphen (Windows v6 keeps one entry per major-minor prefix). */
    std::vector<const apiset_entry *> uniq;
    uniq.reserve(sorted.size());
    for (const apiset_entry *e : sorted) {
        const char *dash = strrchr(e->name, '-');
        size_t plen = dash ? (size_t)(dash - e->name) : strlen(e->name);
        if (!uniq.empty()) {
            const char *pd = strrchr(uniq.back()->name, '-');
            size_t prev_plen = pd ? (size_t)(pd - uniq.back()->name) : strlen(uniq.back()->name);
            if (prev_plen == plen && !memcmp(uniq.back()->name, e->name, plen)) {
                uniq.back() = e;   /* keep highest revision for the same major-minor prefix */
                continue;
            }
        }
        uniq.push_back(e);
    }

    const ULONG count = (ULONG)uniq.size();
    const ULONG val_count = count;   /* one each, an empty one without a host (Windows 26100: all 147 of them) */

    const ULONG entry_off = (ULONG)sizeof(API_SET_NAMESPACE_V6);
    const ULONG hash_off = entry_off + count * (ULONG)sizeof(API_SET_NAMESPACE_ENTRY_V6);
    const ULONG val_off = hash_off + count * (ULONG)sizeof(API_SET_HASH_ENTRY_V6);
    ULONG str_off = val_off + val_count * (ULONG)sizeof(API_SET_VALUE_ENTRY_V6);

    /* Measure UTF-16LE string storage (entry names + deduplicated host DLL names, 4-byte aligned). */
    std::unordered_map<std::string, std::pair<ULONG, ULONG>> host_strs;
    ULONG total_sz = str_off;
    for (const apiset_entry *e : uniq) {
        size_t nchars = strlen(e->name);
        total_sz += (ULONG)((nchars * 2u + 3u) & ~3u);
        if (e->host_dll && host_strs.find(e->host_dll) == host_strs.end()) {
            size_t hchars = strlen(e->host_dll);
            host_strs.emplace(e->host_dll, std::make_pair(0u, (ULONG)(hchars * 2u)));
            total_sz += (ULONG)((hchars * 2u + 3u) & ~3u);
        }
    }

    const size_t aligned_sz = (size_t)((total_sz + 0xFFFu) & ~0xFFFu);
    /* 64-bit: the last 128 KiB of user space are free on Windows, programs ask for them by address (sweep111 q1440.vm.*.lim-20000.*) */
    extern uintptr_t tt_vm_find(size_t size, uintptr_t lo, uintptr_t hi, size_t align, bool top_down), tt_vm_place_top(void);
    const uintptr_t at = TT_64 ? tt_vm_find(aligned_sz, 0, tt_vm_place_top() - 0x20000, 0x10000, true) : 0;
    uint8_t *base = (uint8_t *)tt_vm_map(at == (uintptr_t)-1 ? NULL : (void *)at, aligned_sz, PROT_READ | PROT_WRITE, TT_VM_TOP_DOWN);
    if (!base) return;
    memset(base, 0, aligned_sz);

    auto *hdr = (API_SET_NAMESPACE_V6 *)(void *)base;
    hdr->Version = 6;
    hdr->Size = total_sz;
    hdr->Flags = 0;
    hdr->Count = count;
    hdr->EntryOffset = entry_off;
    hdr->HashOffset = hash_off;
    hdr->HashFactor = HASH_FACTOR;

    auto *entries = (API_SET_NAMESPACE_ENTRY_V6 *)(void *)(base + entry_off);
    auto *hashes = (API_SET_HASH_ENTRY_V6 *)(void *)(base + hash_off);
    auto *values = (API_SET_VALUE_ENTRY_V6 *)(void *)(base + val_off);

    auto write_utf16 = [&](const char *s, ULONG &cur_off) -> std::pair<ULONG, ULONG> {
        ULONG off = cur_off;
        size_t n = strlen(s);
        WCHAR *dst = (WCHAR *)(void *)(base + off);
        for (size_t i = 0; i < n; i++) dst[i] = (WCHAR)(unsigned char)s[i];
        cur_off += (ULONG)((n * 2u + 3u) & ~3u);
        return { off, (ULONG)(n * 2u) };
    };

    /* Write deduplicated host DLL strings first */
    ULONG cur_str = str_off;
    for (auto &kv : host_strs) {
        auto [off, blen] = write_utf16(kv.first.c_str(), cur_str);
        kv.second = { off, blen };
    }

    for (ULONG i = 0; i < count; i++) {
        const apiset_entry *e = uniq[i];
        auto [noff, nlen] = write_utf16(e->name, cur_str);
        const char *dash = strrchr(e->name, '-');
        size_t hchars = dash ? (size_t)(dash - e->name) : strlen(e->name);
        ULONG hash = 0;
        for (size_t k = 0; k < hchars; k++) {
            unsigned char ch = (unsigned char)e->name[k];
            if (ch >= 'A' && ch <= 'Z') ch = (unsigned char)(ch + 32);
            hash = hash * HASH_FACTOR + ch;
        }
        entries[i].Flags = (e->host_dll ? 1u /* API_SET_SCHEMA_ENTRY_FLAGS_SEALED */ : 0u) |
                           (!strncmp(e->name, "ext-ms-", 7) ? 2u /* API_SET_SCHEMA_ENTRY_FLAGS_EXTENSION */ : 0u);
        entries[i].NameOffset = noff;
        entries[i].NameLength = nlen;
        entries[i].HashedLength = (ULONG)(hchars * 2u);
        entries[i].ValueOffset = val_off + i * (ULONG)sizeof(API_SET_VALUE_ENTRY_V6);
        entries[i].ValueCount = 1;
        if (e->host_dll) {   /* (the memory is zero) */
            auto it = host_strs.find(e->host_dll);
            values[i].ValueOffset = it->second.first;
            values[i].ValueLength = it->second.second;
        }
        hashes[i].Hash = hash;
        hashes[i].Index = i;
    }

    std::sort(hashes, hashes + count, [](const API_SET_HASH_ENTRY_V6 &a, const API_SET_HASH_ENTRY_V6 &b) {
        return a.Hash < b.Hash || (a.Hash == b.Hash && a.Index < b.Index);
    });

    tt_eos_mprotect(base, aligned_sz, PROT_READ);
    tt_memory_register(base, aligned_sz, 0x02 /* PAGE_READONLY */, 0x40000 /* MEM_MAPPED */, base);
    *(void **)(tt_peb + PEB_ApiSetMap) = base;
#if !TT_64
    tt_peb64_store_ptr(PEB64_ApiSetMap, base);
#endif
}

/* Map a DLL name to the builtin "group" it is served from. API sets resolve to their host. A few builtins exist only
 * while something is installed (mscoree, gameinput, AMD's libraries): present = false names their group without
 * looking (they are their own group), for the scan of every table below. */
extern const char *tt_d3d_native_builtin_group(const char *lname, bool present);
extern void *tt_d3d_native_resolve_sym(const char *lname, const char *sym);

const char *tt_loader::builtin_group(const char *lname /* lowercase, no .dll */, bool present)
{
    /* msvcrt.dll (and the old msvcrt20/msvcrt40 OS names), the UCRT: OS components. msvcr70/msvcr71: Microsoft never
     * shipped a redistributable installer for these (programs carried them), so no native runtime can be installed and
     * the builtin stays their fallback. msvcr80..msvcr120 are the VC++ 2005-2013 redistributables' (src/redist.cpp): no
     * builtin, the program waits for the install. */
    if (!strncmp(lname, "api-ms-win-crt-", 15) || !strcmp(lname, "ucrtbase") || !strncmp(lname, "msvcrt", 6) ||
        !strcmp(lname, "msvcr70") || !strcmp(lname, "msvcr71"))
        return "msvcrt";
    if (is_apiset_name(lname)) {
        const char *host = apiset_resolve_host(lname);
        return host ? builtin_group(host, present) : NULL;
    }
    /* the CLR shim (src/mscoree.cpp): a builtin only while the .NET Framework is installed; before that
     * it is a missing DLL, which installs the framework (src/redist.cpp) */
    if (!strcmp(lname, "mscoree")) { return !present || tt_mscoree_present() ? "mscoree" : NULL; }
    /* .NET Fusion GAC API (src/fusion.cpp): fallback builtin so a native fusion.dll from an installed .NET Framework wins */
    if (!strcmp(lname, "fusion")) return "fusion";
    /* AMD's driver libraries (src/amd_*.cpp). AGS (amd_ags_x64 / amd_ags_x86, shipped by games) is always the
     * builtin: see tt_load_library. ADL (atiadlxx, atiadlxy: one table) and the D3D12 driver extension library
     * amdxc64 exist only where an AMD GPU is, as on Windows, where AMD's driver installs them */
    if (!strcmp(lname, TT_64 ? "amd_ags_x64" : "amd_ags_x86")) return TT_64 ? "amd_ags_x64" : "amd_ags_x86";
    if (!strcmp(lname, "atiadlxx") || !strcmp(lname, "atiadlxy") || (TT_64 && !strcmp(lname, "amdxc64"))) {
        return !present || tt_amd_gpu_installed() ? (strncmp(lname, "ati", 3) ? "amdxc64" : "atiadlxx") : NULL;
    }
    /* GameInput's v0 DLL (src/gameinput.cpp): likewise only while Microsoft's GameInput redistributable is installed */
    if (!strcmp(lname, "gameinput")) { return !present || tt_gameinput_present() ? "gameinput" : NULL; }
    /* fallback builtins: a native copy (next to the program, TITANIA_DLL_PATH, the prefix) wins. Only names Windows
     * itself has: those of Microsoft's redistributables (d3dcompiler_33..43, XAudio2 2.0-2.7, X3DAudio 1.x, XAPOFX 1.x of
     * the DirectX runtime; vcruntime140/msvcp140 of the VC++ runtime) have no builtin, src/redist.cpp installs them. */
    if (!strcmp(lname, "d3dcompiler_47") || !strcmp(lname, "d3dcompiler_46")) return "d3dcompiler";
    if (!strcmp(lname, "dinput8") || !strcmp(lname, "dinput")) return "dinput8";   /* mod loaders ship proxy dinput8.dll files */
    /* DirectDraw (src/ddraw.cpp): a native ddraw.dll (d7vk, cnc-ddraw, a game's own) wins; d7vk loads the DirectDraw
     * it sits on as ddraw_.dll, then as system32\ddraw.dll */
    if (!strcmp(lname, "ddraw") || !strcmp(lname, "ddraw_")) return "ddraw";
    /* GDI+ (src/gdiplus*.cpp): the builtin; TITANIA_GDIPLUS=proton prefers Wine's/Proton's PE gdiplus.dll
     * (loader.cpp wine_dll_allowed) */
    if (!strcmp(lname, "gdiplus")) return "gdiplus";
    if (!strcmp(lname, "xaudio2_8")) return "xaudio2_8";
    if (!strcmp(lname, "xaudio2_9")) return "xaudio2_9";
    if (!strcmp(lname, "xaudio2_9redist")) return "xaudio2_9redist";
    if (!strcmp(lname, "hrtfapo")) return "hrtfapo";   /* src/xaudio2.cpp, src/xaudio2_hrtf.cpp */
    if (!strcmp(lname, "dstorage")) return "dstorage";
    if (!strcmp(lname, "dstoragecore")) return "dstoragecore";
    if (!strcmp(lname, "nvcuda")) return "nvcuda";
    if (!strcmp(lname, "directml")) return "directml";
    if (const char *ng = ::tt_d3d_native_builtin_group(lname, present)) return ng;
    const int at = builtin_at(lname);
    return at >= 0 ? builtins[at].group : NULL;
}

/* The DLLs that are loaded with a system DLL, in the order and spelling of Windows 11 26100 (each by LoadLibrary in a program
 * without a C runtime of its own: RUN18 CQ 11). Not here: msvcp_win.dll (with user32, shell32, ole32), Titania has none.
 * No cycles: each DLL holds a reference to those of its line. */
const char *const *tt_loader::builtin_deps(const char *lname)
{
    static const struct { const char *dll, *deps[11]; } tab[] = {
        { "advapi32", { "msvcrt.dll", "sechost.dll", "RPCRT4.dll" } },
        { "ws2_32", { "ucrtbase.dll", "RPCRT4.dll" } },
        { "user32", { "win32u.dll", "GDI32.dll", "gdi32full.dll", "ucrtbase.dll", "IMM32.DLL" } },
        { "shell32", { "ucrtbase.dll", "USER32.dll", "win32u.dll", "GDI32.dll", "gdi32full.dll", "wintypes.dll", "combase.dll", "RPCRT4.dll", "IMM32.DLL" } },
        { "ole32", { "ucrtbase.dll", "GDI32.dll", "win32u.dll", "gdi32full.dll", "USER32.dll", "combase.dll", "RPCRT4.dll", "IMM32.DLL" } },
        { "wintrust", { "msvcrt.dll", "RPCRT4.dll", "CRYPT32.dll", "ucrtbase.dll", "MSASN1.dll" } },
        { "crypt32", { "ucrtbase.dll" } },
        { "winhttp", { "ucrtbase.dll", "sechost.dll" } },
    };
    for (const auto &t : tab) if (!strcmp(lname, t.dll)) return t.deps;
    return nullptr;
}

/* TITANIA_DLLOVERRIDES="d3dcompiler_47=b;d3d11=n" (WINEDLLOVERRIDES syntax; a trailing *
 * matches a prefix): b = always the builtin, even when a native copy exists (next to the program,
 * in the prefix); n = native only, no builtin fallback. System DLLs (builtins[]) stay builtin.
 * 'b', 'n' or 0 for a lowercase name without .dll. */
char tt_loader::dll_override(const char *lname)
{
    static const char *env = (const char *)-1;   /* set once at the first load, before threads use it */
    if (env == (const char *)-1) env = getenv("TITANIA_DLLOVERRIDES");
    if (!env || !*env) return 0;
    char mode = 0;
    for (const char *g = env; *g;) {
        const char *ge = strchr(g, ';'); if (!ge) ge = g + strlen(g);
        const char *eq = (const char *)memchr(g, '=', (size_t)(ge - g));
        char m = eq && eq + 1 < ge ? (char)tt_ascii_tolower((unsigned char)eq[1]) : 0;
        for (const char *n = g; eq && n < eq;) {
            const char *ne = (const char *)memchr(n, ',', (size_t)(eq - n)); if (!ne) ne = eq;
            size_t l = (size_t)(ne - n);
            if (l > 4 && !strncasecmp(ne - 4, ".dll", 4)) l -= 4;
            bool star = l && n[l - 1] == '*';
            if (star ? !strncasecmp(lname, n, l - 1) : (strlen(lname) == l && !strncasecmp(lname, n, l))) mode = m;
            n = ne + 1;
        }
        g = *ge ? ge + 1 : ge;
    }
    return mode == 'b' || mode == 'n' ? mode : 0;
}

/* a builtin DLL name (lowercase, without .dll): version.dll synthesises version resources for these */
bool tt_is_builtin_dll(const char *lname) { return builtin_group(lname) != NULL; }
/* any builtin's name, also one served only while something is installed: an image file of it is Titania's */
bool tt_is_builtin_name(const char *lname) { return builtin_group(lname, false) != NULL; }

void tt_loader::base_name_lower(const char *in, char *out, size_t outsz, bool strip_ext)
{
    const char *p = in, *s;
    for (s = in; *s; s++) if (*s == '\\' || *s == '/') p = s + 1;
    size_t i = 0;
    bool ascii = true;
    for (; *p && i + 1 < outsz; p++) { ascii &= (signed char)*p >= 0; out[i++] = (char)tt_ascii_tolower((unsigned char)*p); }
    if (!ascii) {   /* other letters: Windows' case table (bug: GetModuleHandle took their case for a difference) */
        std::string f = tt_name_fold(out, i);
        if (f.size() < outsz) { i = f.size(); memcpy(out, f.data(), i); }
    }
    /* Win11 26100 (S121-LC-41): strip trailing '.' only when it follows an explicit extension ("kernel32.dll." -> "kernel32.dll", keeping "kernel32." failing 126) */
    if (!*p && i > 0 && out[i - 1] == '.') {
        size_t end = i;
        while (end > 0 && out[end - 1] == '.') end--;
        for (size_t k = 1; k < end; k++) {
            if (out[k] == '.') { i = end; break; }
        }
    }
    out[i] = 0;
    if (strip_ext && i > 4 && !strcmp(out + i - 4, ".dll")) out[i - 4] = 0;
}

/* Programs import some system DLLs by ordinal only (ws2_32 #115 = WSAStartup, oleaut32 #6 =
 * SysFreeString, comctl32 #17 = InitCommonControls). Builtins export names, so "#N" maps to the
 * name through this table (gen/gen_ordinals.py) unless a table exports "#N" itself. */
static const struct { const char *dll; WORD ordinal; const char *name; } ordinal_names[] = {
#include "ordinals.inc"
};
const char *tt_loader::ordinal_name(const char *lname, const char *func)
{
    if (func[0] != '#') return NULL;
    WORD ord = (WORD)atoi(func + 1);
    /* each DLL has its own numbers: wsock32 #10-#12 are inet_addr/inet_ntoa/ioctlsocket, ws2_32's are
     * ioctlsocket/inet_addr/inet_ntoa (bug: wsock32 borrowed ws2_32's table, so 4Classic's
     * inet_addr(str) ran ioctlsocket) */
    for (const auto &o : ordinal_names)
        if (o.ordinal == ord && !strcmp(o.dll, lname)) return o.name;
    return NULL;
}
static void *builtin_lookup_name(const char *dll, const char *func);
/* Lazy read-only export index (H9P-2): zero static constructors; rebuilt only if export_tables head
 * or win32u's lazily filled count changes. Level 1 indexes the ~1,097 tt_export_table headers by DLL
 * and by group; Level 2 lazily builds compact open-addressed per-DLL and chained per-group hash tables
 * on first query so untouched DLLs cost 0 startup instructions while queried lookups are O(1) lock-free. */
struct ExpDllSlot { uint32_t h; const char *name; void *fn; };
struct ExpDllHash { uint32_t mask; ExpDllSlot slots[1]; };
struct ExpDllBucket {
    uint32_t h;
    const char *dll;
    uint32_t tab_off;
    uint32_t tab_cnt;
    uint32_t total_exports;
    uint32_t lookups;
    ExpDllHash *sym_hash;
};
struct ExpGrpEntry { uint32_t h; const char *dll; const char *name; void *fn; uint32_t next; };
struct ExpGrpHash { uint32_t mask; uint32_t *buckets; ExpGrpEntry *entries; };
struct ExpGrpBucket {
    uint32_t h;
    const char *group;
    uint32_t tab_off;
    uint32_t tab_cnt;
    uint32_t total_exports;
    uint32_t lookups;
    ExpGrpHash *sym_hash;
};
struct BuiltinGrpIdx {
    uint32_t grp_mask;
    ExpGrpBucket *grps;
    tt_export_table **grp_tabs;
};
struct BuiltinExportIdx {
    tt_export_table *head;
    tt_export_table *w32_tab;
    size_t w32_count;
    uint32_t ntabs;
    uint32_t dll_mask;
    ExpDllBucket *dlls;
    tt_export_table **dll_tabs;
    BuiltinGrpIdx *grp_idx;   /* lazily built only on first group-fallback / find_export_owner query */
};
static BuiltinExportIdx *g_exp_idx;
static pthread_mutex_t g_exp_idx_lock = PTHREAD_MUTEX_INITIALIZER;

static inline uint32_t exp_hash_str(const char *s)
{
    uint32_t h = TT_FNV1A_32_OFFSET;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h ^= *p;
        h *= TT_FNV1A_32_PRIME;
    }
    return h ? h : 1u;
}
static inline uint32_t exp_next_pow2(uint32_t v)
{
    uint32_t p = 16u;
    while (p < v && p < (1u << 24)) p <<= 1;
    return p;
}
static inline const BuiltinExportIdx *exp_idx_try_get(void)
{
    tt_export_table *head = __atomic_load_n(&export_tables, __ATOMIC_ACQUIRE);
    BuiltinExportIdx *idx = __atomic_load_n(&g_exp_idx, __ATOMIC_ACQUIRE);
    if (idx && idx->head == head &&
        (!idx->w32_tab || __atomic_load_n(&idx->w32_tab->count, __ATOMIC_ACQUIRE) == idx->w32_count))
        return idx;
    return nullptr;
}
static WINAPI BOOL tt_dpapi_CryptUpdateProtectedState(void *sid, const WCHAR *old_pwd, DWORD flags, DWORD *unchanged, DWORD *recovered)
{
    (void)sid; (void)old_pwd; (void)flags;
    DWORD zero = 0;
    if (unchanged && tt_mem_writable(unchanged, sizeof *unchanged)) (void)tt_probe_poke_copy(unchanged, &zero, sizeof zero);
    if (recovered && tt_mem_writable(recovered, sizeof *recovered)) (void)tt_probe_poke_copy(recovered, &zero, sizeof zero);
    return TRUE;
}

/* Populate lpk.dll and dpapi.dll alias export tables directly from existing gdi32/usp10/crypt32 tables
 * so both functions and data exports (LpkEditControl) share exact target pointers without wrappers. */
static void init_alias_exports_locked(void)
{
    static bool done = false;
    if (done) return;
    done = true;

    auto find_raw = [](const char *dll, const char *sym) -> void * {
        for (tt_export_table *t = __atomic_load_n(&export_tables, __ATOMIC_ACQUIRE); t; t = t->next) {
            if (strcmp(t->dll, dll)) continue;
            for (size_t i = 0; i < t->count; i++)
                if (t->exports[i].fn && !strcmp(t->exports[i].name, sym)) return t->exports[i].fn;
        }
        return nullptr;
    };

    static const struct { const char *src_dll; const char *name; } lpk_spec[] = {
        { "gdi32", "LpkInitialize" }, { "gdi32", "LpkExtTextOut" }, { "gdi32", "LpkGetCharacterPlacement" },
        { "gdi32", "LpkGetTextExtentExPoint" }, { "gdi32", "LpkDrawTextEx" }, { "gdi32", "LpkPSMTextOut" },
        { "gdi32", "LpkTabbedTextOut" }, { "gdi32", "LpkUseGDIWidthCache" }, { "gdi32", "LpkGetEditControl" },
        { "gdi32", "LpkpInitializeEditControl" }, { "gdi32", "ftsWordBreak" }, { "gdi32", "LpkEditControl" },
        { "gdi32", "LpkpEditControlSize" }, { "usp10", "LpkPresent" },
    };
    static tt_export lpk_ex[std::size(lpk_spec)];
    static tt_export_table lpk_tab = { "lpk", lpk_ex, 0, nullptr };
    size_t nlpk = 0;
    for (const auto &s : lpk_spec)
        if (void *fn = find_raw(s.src_dll, s.name)) lpk_ex[nlpk++] = { s.name, fn };
    if (nlpk) { lpk_tab.count = nlpk; tt_register_exports(&lpk_tab); }

    static const char *const dpapi_names[] = {
        "CryptProtectMemory", "CryptUnprotectMemory", "CryptProtectData", "CryptUnprotectData",
    };
    static tt_export dpapi_ex[std::size(dpapi_names) + 1];
    static tt_export_table dpapi_tab = { "dpapi", dpapi_ex, 0, nullptr };
    size_t ndp = 0;
    for (const char *nm : dpapi_names)
        if (void *fn = find_raw("crypt32", nm)) dpapi_ex[ndp++] = { nm, fn };
    dpapi_ex[ndp++] = { "CryptUpdateProtectedState", (void *)tt_dpapi_CryptUpdateProtectedState };
    dpapi_tab.count = ndp;
    tt_register_exports(&dpapi_tab);
}

static BuiltinExportIdx *exp_idx_get(void)
{
    if (const BuiltinExportIdx *idx = exp_idx_try_get()) return (BuiltinExportIdx *)idx;
    tt::SysvScopedLock l(g_exp_idx_lock);
    init_alias_exports_locked();
    tt_export_table *head = __atomic_load_n(&export_tables, __ATOMIC_ACQUIRE);
    BuiltinExportIdx *cur = __atomic_load_n(&g_exp_idx, __ATOMIC_RELAXED);
    if (cur && cur->head == head &&
        (!cur->w32_tab || __atomic_load_n(&cur->w32_tab->count, __ATOMIC_ACQUIRE) == cur->w32_count))
        return cur;

    uint32_t ntabs = 0;
    for (tt_export_table *t = head; t; t = t->next) ntabs++;
    if (!ntabs) return nullptr;

    /* Index only the ~1,097 table headers by DLL (zero builtin_group() scans; cap >= ntabs keeps load < 50%). */
    uint32_t cap = exp_next_pow2(ntabs);
    uint32_t mask = cap - 1u;
    ExpDllBucket *dlls = (ExpDllBucket *)calloc(cap, sizeof *dlls);
    tt_export_table **dll_tabs = (tt_export_table **)malloc(ntabs * sizeof *dll_tabs);
    BuiltinExportIdx *ni = (BuiltinExportIdx *)calloc(1, sizeof *ni);
    if (!dlls || !dll_tabs || !ni) {
        free(dlls); free(dll_tabs); free(ni);
        return nullptr;   /* never return stale cur on OOM; callers fall back to linear scan */
    }
    auto find_or_add_dll = [&](const char *d) -> ExpDllBucket * {
        uint32_t h = exp_hash_str(d);
        for (uint32_t i = h & mask, n = 0; n < cap; i = (i + 1u) & mask, n++) {
            if (!dlls[i].dll) { dlls[i].h = h; dlls[i].dll = d; return &dlls[i]; }
            if (dlls[i].h == h && tt_str_is(dlls[i].dll, d)) return &dlls[i];
        }
        return nullptr;
    };

    tt_export_table *w32_tab = nullptr;
    size_t w32_count = 0;
    for (tt_export_table *t = head; t; t = t->next) {
        bool is_w32 = tt_str_is(t->dll, "win32u");
        size_t tc = is_w32 ? __atomic_load_n(&t->count, __ATOMIC_ACQUIRE) : t->count;
        if (is_w32 && tc == 0) { w32_tab = t; w32_count = 0; }
        if (ExpDllBucket *db = find_or_add_dll(t->dll)) {
            db->tab_cnt++;
            db->total_exports += (uint32_t)tc;
        }
    }
    uint32_t doff = 0;
    for (uint32_t i = 0; i < cap; i++) {
        if (dlls[i].dll) { dlls[i].tab_off = doff; doff += dlls[i].tab_cnt; dlls[i].tab_cnt = 0; }
    }
    for (tt_export_table *t = head; t; t = t->next) {
        if (ExpDllBucket *db = find_or_add_dll(t->dll))
            dll_tabs[db->tab_off + db->tab_cnt++] = t;
    }
    ni->head = head;
    ni->w32_tab = w32_tab;
    ni->w32_count = w32_count;
    ni->ntabs = ntabs;
    ni->dll_mask = mask;
    ni->dlls = dlls;
    ni->dll_tabs = dll_tabs;
    __atomic_store_n(&g_exp_idx, ni, __ATOMIC_RELEASE);
    return ni;
}
static BuiltinGrpIdx *exp_grp_idx_get(BuiltinExportIdx *idx)
{
    BuiltinGrpIdx *gi = __atomic_load_n(&idx->grp_idx, __ATOMIC_ACQUIRE);
    if (gi) return gi;
    tt::SysvScopedLock l(g_exp_idx_lock);
    gi = __atomic_load_n(&idx->grp_idx, __ATOMIC_RELAXED);
    if (gi) return gi;
    uint32_t cap = exp_next_pow2(idx->ntabs), mask = cap - 1u;
    ExpGrpBucket *grps = (ExpGrpBucket *)calloc(cap, sizeof *grps);
    tt_export_table **grp_tabs = (tt_export_table **)malloc(idx->ntabs * sizeof *grp_tabs);
    gi = (BuiltinGrpIdx *)calloc(1, sizeof *gi);
    /* Map each unique DLL bucket slot -> its builtin_group(dll, false) once (~285 calls, not 2,194). */
    const char **dll_grp = (const char **)calloc(idx->dll_mask + 1u, sizeof *dll_grp);
    if (!grps || !grp_tabs || !gi || !dll_grp) {
        free(grps); free(grp_tabs); free(gi); free(dll_grp);
        return nullptr;
    }
    auto find_or_add_grp = [&](const char *g) -> ExpGrpBucket * {
        uint32_t h = exp_hash_str(g);
        for (uint32_t i = h & mask, n = 0; n < cap; i = (i + 1u) & mask, n++) {
            if (!grps[i].group) { grps[i].h = h; grps[i].group = g; return &grps[i]; }
            if (grps[i].h == h && tt_str_is(grps[i].group, g)) return &grps[i];
        }
        return nullptr;
    };
    for (uint32_t i = 0; i <= idx->dll_mask; i++) {
        const ExpDllBucket &db = idx->dlls[i];
        if (!db.dll) continue;
        const char *g = builtin_group(db.dll, false);
        dll_grp[i] = g;
        if (g) {
            if (ExpGrpBucket *gb = find_or_add_grp(g)) {
                gb->tab_cnt += db.tab_cnt;
                gb->total_exports += db.total_exports;
            }
        }
    }
    uint32_t goff = 0;
    for (uint32_t i = 0; i < cap; i++)
        if (grps[i].group) { grps[i].tab_off = goff; goff += grps[i].tab_cnt; grps[i].tab_cnt = 0; }
    for (tt_export_table *t = idx->head; t; t = t->next) {
        uint32_t h = exp_hash_str(t->dll), dm = idx->dll_mask;
        const char *g = nullptr;
        for (uint32_t i = h & dm, n = 0; n <= dm; i = (i + 1u) & dm, n++) {
            if (!idx->dlls[i].dll) break;
            if (idx->dlls[i].h == h && tt_str_is(idx->dlls[i].dll, t->dll)) { g = dll_grp[i]; break; }
        }
        if (g)
            if (ExpGrpBucket *gb = find_or_add_grp(g))
                grp_tabs[gb->tab_off + gb->tab_cnt++] = t;
    }
    free(dll_grp);
    gi->grp_mask = mask;
    gi->grps = grps;
    gi->grp_tabs = grp_tabs;
    __atomic_store_n(&idx->grp_idx, gi, __ATOMIC_RELEASE);
    return gi;
}
static inline ExpDllBucket *exp_find_dll(const BuiltinExportIdx *idx, const char *dll)
{
    uint32_t h = exp_hash_str(dll), m = idx->dll_mask;
    for (uint32_t i = h & m, n = 0; n <= m; i = (i + 1u) & m, n++) {
        ExpDllBucket *b = &idx->dlls[i];
        if (!b->dll) return nullptr;
        if (b->h == h && tt_str_is(b->dll, dll)) return b;
    }
    return nullptr;
}
static inline ExpGrpBucket *exp_find_grp(const BuiltinGrpIdx *gi, const char *group)
{
    uint32_t h = exp_hash_str(group), m = gi->grp_mask;
    for (uint32_t i = h & m, n = 0; n <= m; i = (i + 1u) & m, n++) {
        ExpGrpBucket *b = &gi->grps[i];
        if (!b->group) return nullptr;
        if (b->h == h && tt_str_is(b->group, group)) return b;
    }
    return nullptr;
}
static ExpDllHash *exp_dll_hash_get(const BuiltinExportIdx *idx, ExpDllBucket *b)
{
    ExpDllHash *dh = __atomic_load_n(&b->sym_hash, __ATOMIC_ACQUIRE);
    if (dh) return dh;
    tt::SysvScopedLock l(g_exp_idx_lock);
    dh = __atomic_load_n(&b->sym_hash, __ATOMIC_RELAXED);
    if (dh) return dh;
    uint32_t cap = exp_next_pow2(b->total_exports * 2u + 4u);
    dh = (ExpDllHash *)calloc(1, sizeof(ExpDllHash) + (cap - 1u) * sizeof(ExpDllSlot));
    if (!dh) return nullptr;
    uint32_t m = cap - 1u, seen = 0;
    dh->mask = m;
    for (uint32_t ti = 0; ti < b->tab_cnt && seen < b->total_exports; ti++) {
        tt_export_table *t = idx->dll_tabs[b->tab_off + ti];
        size_t tc = tt_str_is(t->dll, "win32u") ? __atomic_load_n(&t->count, __ATOMIC_ACQUIRE) : t->count;
        for (size_t ei = 0; ei < tc && seen < b->total_exports; ei++, seen++) {
            const char *nm = t->exports[ei].name;
            uint32_t h = exp_hash_str(nm);
            for (uint32_t p = h & m; ; p = (p + 1u) & m) {
                if (!dh->slots[p].name) {
                    dh->slots[p] = { h, nm, t->exports[ei].fn };
                    break;
                }
                if (dh->slots[p].h == h && tt_str_is(dh->slots[p].name, nm)) break;   /* first table wins (incl. nullptr tombstones) */
            }
        }
    }
    __atomic_store_n(&b->sym_hash, dh, __ATOMIC_RELEASE);
    return dh;
}
static ExpGrpHash *exp_grp_hash_get(const BuiltinGrpIdx *gi, ExpGrpBucket *b)
{
    ExpGrpHash *gh = __atomic_load_n(&b->sym_hash, __ATOMIC_ACQUIRE);
    if (gh) return gh;
    tt::SysvScopedLock l(g_exp_idx_lock);
    gh = __atomic_load_n(&b->sym_hash, __ATOMIC_RELAXED);
    if (gh) return gh;
    uint32_t nent = b->total_exports;
    if (!nent) return nullptr;
    uint32_t cap = exp_next_pow2(nent * 2u + 4u);
    uint32_t *buckets = (uint32_t *)calloc(cap, sizeof *buckets);
    ExpGrpEntry *entries = (ExpGrpEntry *)malloc(nent * sizeof *entries);
    gh = (ExpGrpHash *)malloc(sizeof *gh);
    if (!buckets || !entries || !gh) { free(buckets); free(entries); free(gh); return nullptr; }
    uint32_t m = cap - 1u, w = 0;
    /* Insert in reverse table/export order so bucket chains iterate in exact export_tables head->tail order. */
    for (uint32_t ti = b->tab_cnt; ti-- > 0; ) {
        tt_export_table *t = gi->grp_tabs[b->tab_off + ti];
        size_t tc = tt_str_is(t->dll, "win32u") ? __atomic_load_n(&t->count, __ATOMIC_ACQUIRE) : t->count;
        for (size_t ei = tc; ei-- > 0 && w < nent; ) {
            const char *nm = t->exports[ei].name;
            uint32_t h = exp_hash_str(nm);
            uint32_t slot = h & m;
            entries[w] = { h, t->dll, nm, t->exports[ei].fn, buckets[slot] };
            buckets[slot] = w + 1u;
            w++;
        }
    }
    gh->mask = m;
    gh->buckets = buckets;
    gh->entries = entries;
    __atomic_store_n(&b->sym_hash, gh, __ATOMIC_RELEASE);
    return gh;
}
static void *exp_dll_lookup(const char *dll, const char *func, bool *found_out)
{
    if (found_out) *found_out = false;
    BuiltinExportIdx *idx = exp_idx_get();
    if (!idx) {
        for (tt_export_table *t = export_tables; t; t = t->next) {
            if (!tt_str_is(t->dll, dll)) continue;
            for (size_t i = 0; i < t->count; i++)
                if (tt_str_is(t->exports[i].name, func)) {
                    if (found_out) *found_out = true;
                    return t->exports[i].fn;
                }
        }
        return NULL;
    }
    ExpDllBucket *b = exp_find_dll(idx, dll);
    if (!b || !b->total_exports) return NULL;
    ExpDllHash *dh = __atomic_load_n(&b->sym_hash, __ATOMIC_ACQUIRE);
    if (!dh && b->total_exports > 8u && __atomic_add_fetch(&b->lookups, 1u, __ATOMIC_RELAXED) >= 4u)
        dh = exp_dll_hash_get(idx, b);
    if (!dh) {
        for (uint32_t ti = 0; ti < b->tab_cnt; ti++) {
            tt_export_table *t = idx->dll_tabs[b->tab_off + ti];
            for (size_t i = 0; i < t->count; i++)
                if (tt_str_is(t->exports[i].name, func)) {
                    if (found_out) *found_out = true;
                    return t->exports[i].fn;
                }
        }
        return NULL;
    }
    uint32_t h = exp_hash_str(func), m = dh->mask;
    for (uint32_t p = h & m; ; p = (p + 1u) & m) {
        const ExpDllSlot &s = dh->slots[p];
        if (!s.name) return NULL;
        if (s.h == h && tt_str_is(s.name, func)) {
            if (found_out) *found_out = true;
            return s.fn;
        }
    }
}
static void *exp_grp_lookup(const char *group, const char *func)
{
    BuiltinExportIdx *idx = exp_idx_get();
    BuiltinGrpIdx *gi = idx ? exp_grp_idx_get(idx) : nullptr;
    if (!gi) {
        for (tt_export_table *t = export_tables; t; t = t->next)
            for (size_t i = 0; i < t->count; i++) {
                if (!tt_str_is(t->exports[i].name, func)) continue;
                const char *tg = builtin_group(t->dll, false);
                if (tg && !strcmp(tg, group)) return t->exports[i].fn;
                break;
            }
        return NULL;
    }
    ExpGrpBucket *b = exp_find_grp(gi, group);
    if (!b || !b->total_exports) return NULL;
    ExpGrpHash *gh = __atomic_load_n(&b->sym_hash, __ATOMIC_ACQUIRE);
    if (!gh && __atomic_add_fetch(&b->lookups, 1u, __ATOMIC_RELAXED) >= 4u)
        gh = exp_grp_hash_get(gi, b);
    if (!gh) {
        for (uint32_t ti = 0; ti < b->tab_cnt; ti++) {
            tt_export_table *t = gi->grp_tabs[b->tab_off + ti];
            for (size_t i = 0; i < t->count; i++)
                if (tt_str_is(t->exports[i].name, func)) return t->exports[i].fn;
        }
        return NULL;
    }
    uint32_t h = exp_hash_str(func);
    for (uint32_t ei = gh->buckets[h & gh->mask]; ei; ei = gh->entries[ei - 1u].next) {
        const ExpGrpEntry &e = gh->entries[ei - 1u];
        if (e.h == h && tt_str_is(e.name, func)) return e.fn;
    }
    return NULL;
}
/* Async-signal-safe lock-free access to a DLL's table list when already indexed (used by loader.cpp). */
bool tt_loader_dll_tables_try(const char *dll, tt_export_table *const **out_tabs, size_t *out_cnt)
{
    const BuiltinExportIdx *idx = exp_idx_try_get();
    if (!idx) return false;
    ExpDllBucket *b = exp_find_dll(idx, dll);
    if (!b) { *out_tabs = nullptr; *out_cnt = 0; return true; }
    *out_tabs = idx->dll_tabs + b->tab_off;
    *out_cnt = b->tab_cnt;
    return true;
}
bool tt_loader_own_export_blocked(const char *dll, const char *sym)
{
    if (!dll || !sym) return false;
    bool found = false;
    void *fn = exp_dll_lookup(dll, sym, &found);
    return found && fn == nullptr;
}
const char *tt_loader_find_export_owner(const char *group, const char *skip_dll, const char *sym,
                                        bool (*is_builtin_only_fn)(const char *), bool (*is_code_fn)(const void *))
{
    BuiltinExportIdx *idx = exp_idx_get();
    BuiltinGrpIdx *gi = idx ? exp_grp_idx_get(idx) : nullptr;
    if (!gi) {
        const char *fallback = nullptr;
        for (tt_export_table *t = export_tables; t; t = t->next) {
            if (!strcmp(t->dll, "win32u") || (skip_dll && !strcmp(t->dll, skip_dll))) continue;
            for (size_t i = 0; i < t->count; i++) {
                if (strcmp(t->exports[i].name, sym)) continue;
                const char *tg = builtin_group(t->dll, false);
                if (!tg || strcmp(tg, group) || !is_builtin_only_fn(t->dll)) break;
                if (!t->exports[i].fn || !is_code_fn(t->exports[i].fn)) return nullptr;
                if (!strcmp(t->dll, group)) return t->dll;
                if (!fallback) fallback = t->dll;
            }
        }
        return fallback;
    }
    ExpGrpBucket *b = exp_find_grp(gi, group);
    if (!b || !b->total_exports) return nullptr;
    ExpGrpHash *gh = __atomic_load_n(&b->sym_hash, __ATOMIC_ACQUIRE);
    if (!gh && __atomic_add_fetch(&b->lookups, 1u, __ATOMIC_RELAXED) >= 4u)
        gh = exp_grp_hash_get(gi, b);
    if (!gh) {
        const char *fallback = nullptr;
        for (uint32_t ti = 0; ti < b->tab_cnt; ti++) {
            tt_export_table *t = gi->grp_tabs[b->tab_off + ti];
            if (!strcmp(t->dll, "win32u") || (skip_dll && !strcmp(t->dll, skip_dll))) continue;
            for (size_t i = 0; i < t->count; i++) {
                if (strcmp(t->exports[i].name, sym)) continue;
                if (!is_builtin_only_fn(t->dll)) break;
                if (!t->exports[i].fn || !is_code_fn(t->exports[i].fn)) return nullptr;
                if (!strcmp(t->dll, group)) return t->dll;
                if (!fallback) fallback = t->dll;
            }
        }
        return fallback;
    }
    const char *fallback = nullptr;
    uint32_t h = exp_hash_str(sym);
    for (uint32_t ei = gh->buckets[h & gh->mask]; ei; ei = gh->entries[ei - 1u].next) {
        const ExpGrpEntry &e = gh->entries[ei - 1u];
        if (e.h != h || !tt_str_is(e.name, sym)) continue;
        if (!strcmp(e.dll, "win32u") || (skip_dll && !strcmp(e.dll, skip_dll))) continue;
        if (!is_builtin_only_fn(e.dll)) continue;
        if (!e.fn || !is_code_fn(e.fn)) return nullptr;
        if (!strcmp(e.dll, group)) return e.dll;
        if (!fallback) fallback = e.dll;
    }
    return fallback;
}
/* Search ONLY export tables registered directly under `dll` (never expanding to `dll`'s builtin group).
 * Used for cross-DLL forwards in builtin_lookup_uncached so e.g. kernelbase -> shlwapi never leaks
 * unrelated user32-group exports like GetKeyState/GetAsyncKeyState as raw host pointers. */
static void *builtin_lookup_own_only(const char *dll, const char *func)
{
    if (hidden_export(func)) return NULL;
    return exp_dll_lookup(dll, func, nullptr);
}
/* the final answer per dll!name (the group fallbacks and the ordinal-name table included), memoised:
 * builtin tables do not change after the constructors ran. An open-addressing table of immutable
 * entries: lookups take no lock and allocate nothing (GetProcAddress on a builtin runs this),
 * inserts are serialised; when it fills up, answers are computed without memoising. */
struct lookup_ent { uint64_t h; void *fn; char key[1]; };   /* key: "lname!func" */
enum { LOOKUP_SLOTS = 1 << 14, LOOKUP_MAX = LOOKUP_SLOTS * 3 / 4 };
static lookup_ent *lookup_tab[LOOKUP_SLOTS];
static int lookup_count;
static pthread_mutex_t lookup_memo_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t lookup_hash(const char *lname, const char *func)
{
    uint64_t h = tt_fnv1a_64(lname, strlen(lname));
    h = (h ^ (uint8_t)'!') * TT_FNV1A_64_PRIME;
    return tt_fnv1a_64_update(h, func, strlen(func));
}
static bool lookup_key_eq(const lookup_ent *e, const char *lname, size_t ln, const char *func)
{
    return !strncmp(e->key, lname, ln) && e->key[ln] == '!' && !strcmp(e->key + ln + 1, func);
}
/* shlwapi's ...WrapW, ...WrapA and ...Wrap exports (Internet Explorer's Unicode layer for Windows 9x,
 * mostly ordinal-only) are the plain functions on Windows NT: CreateFileWrapW is CreateFileW,
 * DeleteMenuWrap is DeleteMenu. One implementation each: the name resolves to the target's export. */
static void *shlwapi_wrap_alias(const char *func)
{
    size_t n = strlen(func);
    char t[96];
    if (n < 6 || n >= sizeof t) return NULL;
    if (!strcmp(func + n - 5, "WrapW") || !strcmp(func + n - 5, "WrapA")) { memcpy(t, func, n - 5); t[n - 5] = func[n - 1]; t[n - 4] = 0; }
    else if (!strcmp(func + n - 4, "Wrap")) { memcpy(t, func, n - 4); t[n - 4] = 0; }
    else return NULL;
    static const char *const wrap_dlls[] = {
        "user32", "kernel32", "kernelbase", "advapi32", "shell32", "ole32",
        "gdi32", "comdlg32", "version", "winmm", "mpr"
    };
    for (const char *d : wrap_dlls)
        if (void *fn = builtin_lookup_own_only(d, t)) return fn;
    return NULL;
}
/* Every Nt[A-Z]* system call in ntdll has an identical Zw* alias on Windows; only the pure user-mode
 * helpers NtCurrentTeb and NtGetTickCount (and the Ntdll* window procs) do not. */
bool tt_loader::ntdll_has_zw_alias(const char *nt_name)
{
    return nt_name && nt_name[0] == 'N' && nt_name[1] == 't' && nt_name[2] >= 'A' && nt_name[2] <= 'Z' &&
           strcmp(nt_name, "NtCurrentTeb") && strcmp(nt_name, "NtGetTickCount");
}
/* Exact cross-DLL allowlists for kernelbase forwards (shared with visit_base_sources in loader.cpp
 * so synthetic PE EAT and builtin_lookup_uncached stay 100% identical with zero group leakage). */
namespace tt_loader {
bool kernelbase_ntdsapi_name(const char *n)
{
    static const char *const exact[] = {
        "DsCrackNamesW", "DsFreeDomainControllerInfoW", "DsFreeNameResultW",
        "DsFreePasswordCredentials", "DsGetDomainControllerInfoW",
        "DsMakePasswordCredentialsW", "DsUnBindW",
    };
    for (const char *e : exact) if (tt_str_is(n, e)) return true;
    return false;
}
bool kernelbase_wininet_name(const char *n)
{
    static const char *const exact[] = {
        "InternetTimeFromSystemTimeA", "InternetTimeFromSystemTimeW",
        "InternetTimeToSystemTimeA", "InternetTimeToSystemTimeW",
    };
    for (const char *e : exact) if (tt_str_is(n, e)) return true;
    return false;
}
bool kernelbase_shell32_name(const char *n)
{
    return !strcmp(n, "CommandLineToArgvW") || !strcmp(n, "SHCoCreateInstance");
}
/* ntdll's C-runtime exports on Windows (the lower-case and '_' names of Wine's ntdll.spec, wine-11.23, all
 * architectures; sorted for the search): msvcrt implements them. Bug: every msvcrt name resolved in ntdll and stood
 * in its export table (fopen, _beginthreadex, _mbs*: about 1500 names Windows' ntdll does not export). */
static constexpr const char *const ntdll_crt_names[] = {
    "_CIcos", "_CIlog", "_CIpow", "_CIsin", "_CIsqrt", "__C_specific_handler", "__chkstk", "__isascii",
    "__iscsym", "__iscsymf", "__toascii", "_alldiv", "_alldvrm", "_allmul", "_alloca_probe",
    "_allrem", "_allshl", "_allshr", "_atoi64", "_aulldiv", "_aulldvrm", "_aullrem", "_aullshr", "_chkstk",
    "_errno", "_fltused", "_ftol", "_ftol2", "_ftol2_sse", "_i64toa", "_i64toa_s", "_i64tow", "_i64tow_s",
    "_itoa", "_itoa_s", "_itow", "_itow_s", "_lfind", "_local_unwind", "_ltoa", "_ltoa_s", "_ltow", "_ltow_s",
    "_makepath_s", "_memccpy", "_memicmp", "_setjmp", "_setjmpex", "_snprintf", "_snprintf_s", "_snwprintf",
    "_snwprintf_s", "_splitpath", "_splitpath_s", "_strcmpi", "_stricmp", "_strlwr", "_strlwr_s", "_strnicmp",
    "_strupr", "_strupr_s", "_swprintf", "_tolower", "_toupper", "_ui64toa", "_ui64toa_s", "_ui64tow",
    "_ui64tow_s", "_ultoa", "_ultoa_s", "_ultow", "_ultow_s", "_vscprintf", "_vscwprintf", "_vsnprintf",
    "_vsnprintf_s", "_vsnwprintf", "_vsnwprintf_s", "_vswprintf", "_wcsicmp", "_wcslwr", "_wcslwr_s", "_wcsnicmp",
    "_wcstoi64", "_wcstoui64", "_wcsupr", "_wcsupr_s", "_wmakepath_s", "_wsplitpath_s", "_wtoi", "_wtoi64",
    "_wtol", "abs", "atan", "atan2", "atoi", "atol", "bsearch", "bsearch_s", "ceil", "cos", "fabs", "floor",
    "isalnum", "isalpha", "iscntrl", "isdigit", "isgraph", "islower", "isprint", "ispunct", "isspace", "isupper",
    "iswalnum", "iswalpha", "iswascii", "iswctype", "iswdigit", "iswgraph", "iswlower", "iswprint", "iswspace",
    "iswxdigit", "isxdigit", "labs", "log", "longjmp", "mbstowcs", "memchr", "memcmp", "memcpy", "memcpy_s",
    "memmove", "memmove_s", "memset", "pow", "qsort", "qsort_s", "sin", "sprintf", "sprintf_s", "sqrt", "sscanf",
    "strcat", "strcat_s", "strchr", "strcmp", "strcpy", "strcpy_s", "strcspn", "strlen", "strncat", "strncat_s",
    "strncmp", "strncpy", "strncpy_s", "strnlen", "strpbrk", "strrchr", "strspn", "strstr", "strtok_s", "strtol",
    "strtoul", "swprintf", "swprintf_s", "tan", "tolower", "toupper", "towlower", "towupper", "vDbgPrintEx",
    "vDbgPrintExWithPrefix", "vsprintf", "vsprintf_s", "vswprintf_s", "wcscat", "wcscat_s", "wcschr", "wcscmp",
    "wcscpy", "wcscpy_s", "wcscspn", "wcslen", "wcsncat", "wcsncat_s", "wcsncmp", "wcsncpy", "wcsncpy_s",
    "wcsnlen", "wcspbrk", "wcsrchr", "wcsspn", "wcsstr", "wcstok", "wcstok_s", "wcstol", "wcstombs", "wcstoul",
};
constexpr bool ntdll_crt_names_sorted()   /* the search below needs it: an unsorted insertion would drop exports silently */
{
    for (size_t i = 1; i < sizeof ntdll_crt_names / sizeof *ntdll_crt_names; i++)
        if (__builtin_strcmp(ntdll_crt_names[i - 1], ntdll_crt_names[i]) >= 0) return false;
    return true;
}
static_assert(ntdll_crt_names_sorted(), "ntdll_crt_names must be sorted (strcmp order) and unique");
bool ntdll_crt_name(const char *n)
{
    const char *const *names = ntdll_crt_names;
#ifndef __x86_64__
    if (!strcmp(n, "_setjmp") || !strcmp(n, "_setjmpex") || !strcmp(n, "longjmp")) return false;   /* ntdll.spec: not on i386 */
#endif
    size_t lo = 0, hi = sizeof ntdll_crt_names / sizeof *ntdll_crt_names;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        int c = strcmp(n, names[mid]);
        if (!c) return true;
        if (c < 0) hi = mid; else lo = mid + 1;
    }
    return false;
}
bool kernelbase_msvcrt_name(const char *n)
{
    static const char *const exact[] = {
        "__wgetmainargs", "_amsg_exit", "_c_exit", "_cexit", "_exit",
        "_initterm", "_initterm_e", "_invalid_parameter", "_onexit",
        "_purecall", "_time64", "atexit", "exit", "time", "wprintf",
    };
    for (const char *e : exact) if (tt_str_is(n, e)) return true;
    return false;
}
}
static void *builtin_lookup_uncached(const char *dll, const char *lname, const char *func)
{
    if (is_apiset_name(lname)) {
        const char *host = apiset_resolve_host(lname);
        return host ? builtin_lookup_uncached(host, host, func) : nullptr;
    }
    void *fn = builtin_lookup_name(dll, func);
    /* ntdll's Zw* exports alias its Nt* exports on both x86-64 and i386 (except NtCurrentTeb and
     * NtGetTickCount), so every Nt* in ntdll resolves as Zw* without per-function table duplicates */
    if (!fn && !strcmp(lname, "ntdll") && func[0] == 'Z' && func[1] == 'w' && func[2] >= 'A' && func[2] <= 'Z') {
        char nt[128];
        size_t fl = strlen(func);
        if (fl < sizeof nt) {
            nt[0] = 'N'; nt[1] = 't';
            memcpy(nt + 2, func + 2, fl - 1);
            if (ntdll_has_zw_alias(nt)) fn = builtin_lookup_name(dll, nt);
        }
    }
    /* kernelbase (Windows 8+) also exports shlwapi path/string, psapi, version, wmi ETW, user32 Char*,
     * shell32 CommandLineToArgvW/SHCoCreateInstance, ntdsapi Ds*, wininet InternetTime*, and MinWin CRT */
    if (!fn && !strcmp(lname, "kernelbase") && func[0] != '#' && !is_per_dll_export(func)) {
        fn = builtin_lookup_own_only("shlwapi", func);
        if (!fn) fn = builtin_lookup_own_only("psapi", func);
        if (!fn) fn = builtin_lookup_own_only("version", func);
        if (!fn) fn = builtin_lookup_own_only("wmi", func);
        if (!fn && (!strncmp(func, "Char", 4) || !strncmp(func, "IsChar", 6) || !strcmp(func, "LoadStringA") || !strcmp(func, "LoadStringW")))
            fn = builtin_lookup_own_only("user32", func);
        if (!fn && kernelbase_shell32_name(func))
            fn = builtin_lookup_own_only("shell32", func);
        if (!fn && kernelbase_ntdsapi_name(func))
            fn = builtin_lookup_own_only("ntdsapi", func);
        if (!fn && kernelbase_wininet_name(func))
            fn = builtin_lookup_own_only("wininet", func);
        if (!fn && kernelbase_msvcrt_name(func))
            fn = builtin_lookup_own_only("msvcrt", func);
    }
    /* Windows 8+ Uniscribe in gdi32/gdi32full, BCrypt* in ncrypt, mswsock exports in wsock32, propsys exports in urlmon */
    if (!fn && (!strcmp(lname, "gdi32") || !strcmp(lname, "gdi32full")) && (!strncmp(func, "Script", 6) || !strcmp(func, "LpkPresent"))) fn = builtin_lookup_own_only("usp10", func);
    if (!fn && !strcmp(lname, "ncrypt") && !strncmp(func, "BCrypt", 6)) fn = builtin_lookup_own_only("bcrypt", func);
    if (!fn && !strcmp(lname, "wsock32") && func[0] != '#' && !is_per_dll_export(func)) fn = builtin_lookup_own_only("mswsock", func);
    if (!fn && !strcmp(lname, "urlmon") &&
        (!strcmp(func, "InitPropVariantFromBuffer") || !strcmp(func, "InitVariantFromBuffer") ||
         !strcmp(func, "InitVariantFromGUIDAsString") || !strcmp(func, "PropVariantToGUID") ||
         !strcmp(func, "VariantCompare") || !strcmp(func, "VariantToGUID")))
        fn = builtin_lookup_own_only("propsys", func);
    /* ntdll also exports a C-runtime subset (_vsnprintf, memcpy, _wcsicmp, ...): the msvcrt implementations */
    if (!fn && !strcmp(lname, "ntdll") && ntdll_crt_name(func)) fn = builtin_lookup_own_only("msvcrt", func);
    /* msvcrt40 and msvcrt20 forward classic C++ iostreams to msvcirt */
    if (!fn && (!strcmp(lname, "msvcrt40") || !strcmp(lname, "msvcrt20")) && func[0] != '#' && !is_per_dll_export(func))
        fn = builtin_lookup_own_only("msvcirt", func);
    /* combase (Windows 8+) holds COM (ole32, user32 group) and the WinRT runtime (Ro*, Windows*String, *RestrictedErrorInfo: kernel32) */
    if (!fn && !strcmp(lname, "combase") && func[0] != '#' && !is_per_dll_export(func) &&
        ((!strncmp(func, "Ro", 2) && func[2] >= 'A' && func[2] <= 'Z') ||
         (!strncmp(func, "Windows", 7) && (strstr(func, "String") != nullptr || !strcmp(func, "WindowsIsStringEmpty"))) ||
         !strcmp(func, "GetRestrictedErrorInfo") || !strcmp(func, "SetRestrictedErrorInfo")))
        fn = builtin_lookup_own_only("kernel32", func);
    /* the UCRT's "_o_" exports (api-ms-win-crt-private, ucrtbase) are the plain functions with an errno and handlers of their
     * own: _o_malloc is malloc (Steam's binaries import them) */
    if (!strncmp(func, "_o_", 3) && func[3] && (!strcmp(lname, "ucrtbase") || !strncmp(lname, "api-ms-win-crt-", 15))) {
        if (!fn) fn = builtin_lookup_name(dll, func + 3);
        if (void *o = fn ? tt_crt_o_fn(func + 3, fn) : nullptr) fn = o;
    }
    bool shlwapi = !strcmp(lname, "shlwapi");
    if (!fn && shlwapi && func[0] != '#') fn = shlwapi_wrap_alias(func);
    if (fn || func[0] != '#') return fn;
    const char *name = ordinal_name(lname, func);
    if (!name || name[0] == '#') return NULL;
    return builtin_lookup_uncached(dll, lname, name);
}
/* IsApiSetImplemented: an API contract set Titania hosts. Delegates to apiset_resolve_host so
 * IsApiSetImplemented, ApiSetQueryApiSetPresence(Ex), LoadLibrary, and PEB->ApiSetMap stay consistent.
 * Win11 rejects names with file extensions (".dll", ".fake") in IsApiSetImplemented and PresenceEx. */
static WINAPI BOOL tt_IsApiSetImplemented(const char *name)
{
    size_t len = 0;
    if (!name || !tt_safe_cstrnlen(name, 256, &len)) return FALSE;
    char copy[256];
    if (len && !tt_probe_peek_copy(copy, name, len)) return FALSE;
    copy[len] = 0;
    if (strchr(copy, '.')) return FALSE;
    char lname[128];
    base_name_lower(copy, lname, sizeof lname, false);
    if (!is_apiset_name(lname)) return FALSE;
    return apiset_resolve_host(lname) != nullptr;
}
/* ntdll's API set queries (Windows 8.1+), IsApiSetImplemented's answer for a counted UTF-16 name. Ex also says
 * whether the name is in the schema (the sets of Windows 10 19045: every api-/ext- contract name but the newer
 * ones); a name that is no contract name is ST_INVALID_PARAMETER there, not present for the plain call. */
constexpr NTSTATUS ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D;
constexpr NTSTATUS ST_ACCESS_VIOLATION  = (NTSTATUS)0xC0000005;
static int apiset_name(const UNICODE_STRING *ns, char *out, size_t outsz, const void **fault_addr = nullptr)
{
    if (!ns) return -1;   /* invalid parameter */
    UNICODE_STRING u = {};
    if (!tt_probe_peek_copy(&u, ns, sizeof u)) {
        if (fault_addr) *fault_addr = ns;
        return -2;   /* access violation */
    }
    if ((u.Length & 1u) || !u.Length || !u.Buffer) return -1;
    size_t n = u.Length / sizeof(WCHAR);
    if (n >= outsz) return -1;
    WCHAR chunk[128];
    for (size_t off = 0; off < n; ) {
        size_t take = n - off < std::size(chunk) ? n - off : std::size(chunk);
        if (!tt_probe_peek_copy(chunk, u.Buffer + off, take * sizeof(WCHAR))) {
            if (fault_addr) *fault_addr = u.Buffer + off;
            return -2;
        }
        for (size_t i = 0; i < take; i++) {
            if (chunk[i] >= 0x80) return -1;
            out[off + i] = (char)chunk[i];
        }
        off += take;
    }
    out[n] = 0;
    return 0;
}
static WINAPI NTSTATUS tt_ApiSetQueryApiSetPresence(const UNICODE_STRING *ns, BOOLEAN *present)
{
    char name[128];
    if (!present) return ST_INVALID_PARAMETER;
    if (!tt_mem_writable(present, sizeof *present)) return ST_ACCESS_VIOLATION;
    int rc = apiset_name(ns, name, sizeof name);
    if (rc == -2) return ST_ACCESS_VIOLATION;
    BOOLEAN p = FALSE;
    if (rc == 0) {
        /* Plain ApiSetQueryApiSetPresence accepts any ".ext" suffix and checks contract base even if revision > schema. */
        char lname[128];
        if (char *dot = strchr(name, '.')) *dot = 0;
        base_name_lower(name, lname, sizeof lname, false);
        bool has_rev = false;
        if ((!strncmp(lname, "api-", 4) || !strncmp(lname, "ext-", 4)) && contract_suffix(lname, &has_rev) && has_rev) {
            const apiset_entry *e = apiset_schema_find(lname, nullptr, true);
            p = e ? (e->host != nullptr) : (apiset_resolve_host(lname) != nullptr);
        }
    }
    if (!tt_probe_poke_copy(present, &p, sizeof p)) return ST_ACCESS_VIOLATION;
    return STATUS_SUCCESS;
}
static WINAPI NTSTATUS tt_ApiSetQueryApiSetPresenceEx(const UNICODE_STRING *ns, BOOLEAN *in_schema, BOOLEAN *present)
{
    char name[128], lname[128];
    BOOLEAN ins = FALSE, pres = FALSE;
    if (!in_schema || !tt_probe_poke_copy(in_schema, &ins, sizeof ins)) {
        ULONG_PTR info[2] = { 1u, (ULONG_PTR)in_schema };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return ST_ACCESS_VIOLATION;
    }
    if (!present || !tt_probe_poke_copy(present, &pres, sizeof pres)) {
        ULONG_PTR info[2] = { 1u, (ULONG_PTR)present };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return ST_ACCESS_VIOLATION;
    }
    if (!ns) {
        ULONG_PTR info[2] = { 0u, 0u };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return ST_ACCESS_VIOLATION;
    }
    const void *fault_addr = nullptr;
    int rc = apiset_name(ns, name, sizeof name, &fault_addr);
    if (rc == -2) {
        ULONG_PTR info[2] = { 0u, (ULONG_PTR)fault_addr };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return ST_ACCESS_VIOLATION;
    }
    if (rc != 0 || strchr(name, '.')) return ST_INVALID_PARAMETER;
    base_name_lower(name, lname, sizeof lname, false);
    bool has_rev = false;
    if ((strncmp(lname, "api-", 4) && strncmp(lname, "ext-", 4)) || !contract_suffix(lname, &has_rev))
        return ST_INVALID_PARAMETER;
    if (!has_rev) return STATUS_SUCCESS;
    bool rev_too_high = false;
    const apiset_entry *e = apiset_schema_find(lname, &rev_too_high);
    ins = e != nullptr;
    pres = rev_too_high ? FALSE : (e ? (e->host != nullptr) : (apiset_resolve_host(lname) != nullptr));
    if (pres) ins = TRUE;
    if (!tt_probe_poke_copy(in_schema, &ins, sizeof ins)) {
        ULONG_PTR info[2] = { 1u, (ULONG_PTR)in_schema };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return ST_ACCESS_VIOLATION;
    }
    if (!tt_probe_poke_copy(present, &pres, sizeof pres)) {
        ULONG_PTR info[2] = { 1u, (ULONG_PTR)present };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return ST_ACCESS_VIOLATION;
    }
    return STATUS_SUCCESS;
}
TT_EXPORTS("kernel32", loader_apiset, TT_X(IsApiSetImplemented))
TT_EXPORTS("ntdll", loader_apiset_nt, TT_X(ApiSetQueryApiSetPresence), TT_X(ApiSetQueryApiSetPresenceEx))

__attribute__((noinline)) WINAPI void *tt_builtin_lookup_slot(void **slot, const char *dll, const char *func)
{
    void *f = tt_builtin_lookup(dll, func);
    __atomic_store_n(slot, f, __ATOMIC_RELAXED);   /* the same value for every thread that gets here */
    return f;
}
static WINAPI __attribute__((noinline, cold)) void *tt_builtin_lookup_slow(const char *dll, const char *func)
{
    char lname[64];
    base_name_lower(dll, lname, sizeof lname, true);
    size_t ln = strlen(lname);
    uint64_t h = lookup_hash(lname, func);
    for (unsigned i = (unsigned)h, n = 0; n < LOOKUP_SLOTS; i++, n++) {
        lookup_ent *e = __atomic_load_n(&lookup_tab[i & (LOOKUP_SLOTS - 1)], __ATOMIC_ACQUIRE);
        if (!e) break;
        if (e->h == h && lookup_key_eq(e, lname, ln, func)) return e->fn;
    }
    void *fn = builtin_lookup_uncached(dll, lname, func);
    pthread_mutex_lock(&lookup_memo_lock);
    if (lookup_count < LOOKUP_MAX) {
        unsigned i = (unsigned)h;
        bool dup = false;
        for (lookup_ent *e; (e = lookup_tab[i & (LOOKUP_SLOTS - 1)]); i++) if (e->h == h && lookup_key_eq(e, lname, ln, func)) { dup = true; break; }
        if (!dup) {
            size_t fl = strlen(func);
            lookup_ent *e = (lookup_ent *)malloc(sizeof *e + ln + 1 + fl);
            if (e) {   /* out of memory: return fn unmemoized */
                e->h = h; e->fn = fn;
                memcpy(e->key, lname, ln); e->key[ln] = '!'; memcpy(e->key + ln + 1, func, fl + 1);
                __atomic_store_n(&lookup_tab[i & (LOOKUP_SLOTS - 1)], e, __ATOMIC_RELEASE);
                lookup_count++;
            }
        }
    }
    pthread_mutex_unlock(&lookup_memo_lock);
    return fn;
}
WINAPI __attribute__((no_stack_protector)) void *tt_builtin_lookup(const char *dll, const char *func)
{
    /* Fast path for plain ASCII DLL basenames without extension/path separators: 0 SysV calls, 0 XMM spills. */
    uint64_t h = TT_FNV1A_64_OFFSET;
    size_t ln = 0;
    for (const char *p = dll; ; p++) {
        unsigned char c = (unsigned char)*p;
        if (!c) break;
        if (__builtin_expect(c >= 0x80u || c == '.' || c == '\\' || c == '/' || ln >= 63u, 0))
            return tt_builtin_lookup_slow(dll, func);
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + ('a' - 'A'));
        h = (h ^ c) * TT_FNV1A_64_PRIME;
        ln++;
    }
    h = (h ^ (uint8_t)'!') * TT_FNV1A_64_PRIME;
    for (const char *p = func; *p; p++)
        h = (h ^ (unsigned char)*p) * TT_FNV1A_64_PRIME;
    for (unsigned i = (unsigned)h, n = 0; n < LOOKUP_SLOTS; i++, n++) {
        lookup_ent *e = __atomic_load_n(&lookup_tab[i & (LOOKUP_SLOTS - 1)], __ATOMIC_ACQUIRE);
        if (!e) break;
        if (e->h == h) {
            const char *ek = e->key;
            size_t j = 0;
            for (; j < ln; j++) {
                unsigned char c = (unsigned char)dll[j];
                if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + ('a' - 'A'));
                if ((unsigned char)ek[j] != c) break;
            }
            if (j == ln && ek[ln] == '!') {
                const char *a = ek + ln + 1, *b = func;
                while (*a && *a == *b) { a++; b++; }
                if (*a == *b) return e->fn;
            }
        }
    }
    return tt_builtin_lookup_slow(dll, func);
}
/* Cold lookup now uses lock-free O(1) per-DLL/per-group hash tables (exp_dll_lookup / exp_grp_lookup)
 * and tt_builtin_lookup() already memoizes final answers in lock-free lookup_tab, so no secondary
 * mutex/std::unordered_map layer is needed here (H9P-2). */
static void *builtin_lookup_scan(const char *dll, const char *func);
static void *builtin_lookup_name(const char *dll, const char *func) { return builtin_lookup_scan(dll, func); }
extern "C" void *tt_crtdll_data_lookup(const char *func);
static void *builtin_lookup_scan(const char *dll, const char *func)
{
    char lname[64];
    base_name_lower(dll, lname, sizeof lname, true);
    const char *group = builtin_group(lname);
    /* an ordinal ("#N") belongs to one DLL: a group shares names, never ordinals (bug: oleaut32 #4,
     * SysAllocStringLen, resolved to xapofx's #1 CreateFX through the user32 group, and 7-Zip and
     * Python's extension modules crashed) */
    bool ord = func[0] == '#';
    if (hidden_export(func)) return NULL;
    if (!strcmp(lname, "crtdll")) {
        if (void *d = tt_crtdll_data_lookup(func)) return d;
    }
    if (i386_only_export(lname, func)) return NULL;
    /* the DLL's own tables first, then its group host's: two DLLs of a group may export one name, each
     * its own object (bug: which one a DLL got depended on constructor (link) order) */
    /* The UCRT (ucrtbase and its api-ms-win-crt-* sets) shares msvcrt's tables; where it behaves
     * differently from msvcrt.dll under the same name (strftime's C99 conversions,
     * strtod's hex floats, _stat on "dir\"), a table named "ucrtbase" holds its version. */
    const char *own = !strncmp(lname, "api-ms-win-crt-", 15) ? "ucrtbase" : lname;
    bool found = false;
    void *fn = exp_dll_lookup(own, func, &found);
    if (found) return fn;
    bool per_dll = is_per_dll_export(func);
    bool ntdll_block_k32 = !strcmp(lname, "ntdll") &&
        (!strcmp(func, "NtVdm64CreateProcessInternalW") || !strcmp(func, "ZwVdm64CreateProcessInternalW") ||   /* kernel32's */
         !((!strncmp(func, "Nt", 2) && func[2] >= 'A' && func[2] <= 'Z') ||
          (!strncmp(func, "Rtl", 3) && func[3] >= 'A' && func[3] <= 'Z') ||
          (!strncmp(func, "Zw", 2) && func[2] >= 'A' && func[2] <= 'Z') ||
          !strcmp(func, "VerSetConditionMask") ||
          !strcmp(func, "__C_specific_handler") ||
          !strcmp(func, "_local_unwind") ||
          !strncmp(func, "MD4", 3) || !strncmp(func, "MD5", 3) || !strncmp(func, "A_SHA", 5)));
    bool crt_debug_only = group && !strcmp(group, "msvcrt") && strcmp(lname, "msvcrtd") && tt_loader::msvcrt_debug_name(func);
    if (group && !ord && !per_dll && !ntdll_block_k32 && !crt_debug_only && strcmp(group, lname)) {
        fn = exp_dll_lookup(group, func, &found);
        if (found) return fn;
    }
    /* group fallback: search every table of the group (kernel32 functions living in ntdll etc.). Without looking
     * whether a conditional builtin is installed: it is its own group, and `group` was asked with the check (bug: a
     * file system walk for GameInputRedist.dll, about 20 system calls, for every table scan while GameInput was not
     * installed; under EOS Easy Anti-Cheat's tracing the game's start took so long that the anti-cheat gave up).
     * Skip for the "msvcrt" group: CRT siblings (crtdll, msvcrtd, msvcr70, msvcr71, msvcrt40, msvcrt20, ucrtbase)
     * inherit only from "msvcrt" (loop 2 above) and must never leak private exports across siblings. */
    if (group && strcmp(group, "msvcrt") && !ord && !per_dll && !ntdll_block_k32)
        if (void *gfn = exp_grp_lookup(group, func)) return gfn;
    if (!ord) {
        if (void *nfn = ::tt_d3d_native_resolve_sym(lname, func)) return nfn;
    }
    return NULL;
}

/* `titania --check-exports` (make check): a name two builtin tables export for the same DLL with
 * different functions resolves by constructor order, i.e. by link order (bug: msvcrt _difftime64 and
 * _localtime{32,64}_s in msvcrt.cpp and msvcrt_extra.cpp). A DLL's own tables are searched before
 * its group host's, so the same name in a member DLL and its host is an override, not a duplicate.
 * Also a builtin with an empty export directory: GetProcAddress and delay imports find nothing in it. */
bool tt_builtin_exports_nothing(const char *lname);   /* loader.cpp */
int tt_check_exports(void)
{
    exp_idx_get();
    std::unordered_map<std::string, std::vector<std::pair<const char *, void *>>> by_name;
    for (tt_export_table *t = export_tables; t; t = t->next)
        for (size_t i = 0; i < t->count; i++) by_name[t->exports[i].name].push_back({ t->dll, t->exports[i].fn });
    int dups = 0;
    for (auto &[name, v] : by_name)
        for (size_t i = 0; i < v.size(); i++)
            for (size_t j = i + 1; j < v.size(); j++) {
                const char *a = v[i].first, *b = v[j].first;
                if (v[i].second == v[j].second || strcmp(a, b)) continue;
                printf("duplicate export %s: %s!%s and %s!%s\n", name.c_str(), a, name.c_str(), b, name.c_str());
                dups++;
            }
    for (auto &[name, v] : by_name) {
        if (name.empty() || name[0] != '#') continue;
        for (auto &[dll, ord_fn] : v) {
            const char *mapped = tt_loader::ordinal_name(dll, name.c_str());
            if (!mapped) continue;
            auto it = by_name.find(mapped);
            if (it == by_name.end()) continue;
            for (auto &[ndll, named_fn] : it->second) {
                if (!strcmp(ndll, dll) && named_fn != ord_fn) {
                    printf("shadowed ordinal %s!%s (%s): ordinal export shadows named export\n", dll, name.c_str(), mapped);
                    dups++;
                }
            }
        }
    }
    extern bool tt_peek_table_ok(void);   /* kernel32_heap.cpp */
    if (!tt_peek_table_ok()) { printf("tt_peek_table is not in address order (gen/sort_peek_table.py did not run)\n"); return 1; }
    /* A name several tables export: a DLL gets its own function, else its group host's, else the one of the first table
     * of the group, else (a DLL of another group) none. msvcrt's group and ntdll have rules of their own. */
    size_t other = 0;
    for (auto &[name, v] : by_name) {
        if (v.size() < 2 || name[0] == '#' || hidden_export(name.c_str()) || is_per_dll_export(name.c_str())) continue;
        if (std::all_of(v.begin(), v.end(), [&](const auto &e) { return e.second == v[0].second; })) continue;
        const char *foreign = builtins[other++ % std::size(builtins)].name;
        for (const auto &b : builtins) {
            if (!strcmp(b.group, "msvcrt") || !strcmp(b.name, "ntdll")) continue;
            int best = 0;
            void *want = nullptr;
            for (auto &[dll, fn] : v) {
                const char *g = builtin_group(dll, false);
                int rank = !strcmp(dll, b.name) ? 3 : !g || strcmp(g, b.group) ? 0 : !strcmp(dll, b.group) ? 2 : 1;
                if (rank > best) { best = rank; want = fn; }
            }
            if ((best || b.name == foreign) && builtin_lookup_scan(b.name, name.c_str()) != want) {
                printf("wrong lookup %s!%s\n", b.name, name.c_str());
                dups++;
            }
        }
    }
    int empty = 0;
    for (const auto &b : builtins)
        /* Titania has no function of ism (window hosting, private) */
        if (strcmp(b.name, "ism") && tt_builtin_exports_nothing(b.name)) {
            printf("empty export directory: %s\n", b.name);
            empty++;
        }
    if (!dups) printf("no duplicate exports\n");
    return dups || empty ? 1 : 0;
}

/* ------------------------------------------------------------------ unimplemented-import stubs */

/* What a stub returns (audit 5.1: every stub returned 0, which is success for HRESULT, NTSTATUS, LSTATUS/DWORD error
 * codes, MMRESULT and CONFIGRET functions; the caller then read output parameters nobody wrote, as with rasapi32).
 * Windows has no stubs (the import fails at load); a stub fails like the function would: by the return type, from
 * src/stub_returns.inc (gen/gen_stub_returns.py, Wine's and the SDK's prototypes). */
enum stub_kind : uint8_t { STUB_ZERO, STUB_VOID, STUB_HRESULT, STUB_NTSTATUS, STUB_ERROR, STUB_MMRESULT, STUB_MCIERROR,
                           STUB_CONFIGRET, STUB_SECSTATUS, STUB_MINUS1, STUB_GPSTATUS, STUB_UNKNOWN };
static const struct { uint64_t value; const char *what; } stub_kinds[] = {
    { 0, "0 (FALSE/NULL)" },                           /* BOOL, pointers, handles, counts */
    { 0, "nothing (void)" },
    { 0x80004001, "E_NOTIMPL" },
    { 0xC0000002, "STATUS_NOT_IMPLEMENTED" },
    { ERROR_CALL_NOT_IMPLEMENTED, "ERROR_CALL_NOT_IMPLEMENTED" },   /* LSTATUS, DWORD error codes (Reg*, Ras*, Net*) */
    { 8, "MMSYSERR_NOTSUPPORTED" },
    { 256 + 18, "MCIERR_UNSUPPORTED_FUNCTION" },
    { 0x34, "CR_CALL_NOT_IMPLEMENTED" },
    { 0x80090302, "SEC_E_UNSUPPORTED_FUNCTION" },
    { ~(uint64_t)0, "-1 (INVALID_HANDLE_VALUE)" },     /* INVALID_HANDLE_VALUE, INVALID_FILE_ATTRIBUTES, SOCKET_ERROR, CRT -1 */
    { 6, "NotImplemented (GpStatus)" },                /* gdiplus: Ok is 0 */
    { 0, "0, return type unknown" },
};
#include "stub_returns.inc"

typedef struct { char dll[48]; char func[80]; int logged; stub_kind kind; } stub_info;
static bool stub_strict;   /* TITANIA_STRICT, read by the first make_stub (before any stub can run; S2: was read on every call) */

static __attribute__((noinline)) void stub_log(stub_info *si)
{
    tt_log("unimplemented: %s!%s called, returning %s\n", si->dll, si->func, stub_kinds[si->kind].what);
    if (si->kind == STUB_UNKNOWN && tt_debug)
        tt_log("unimplemented: %s!%s: no prototype known (gen/gen_stub_returns.py), 0 may be read as success\n", si->dll, si->func);
}

static WINAPI uint64_t tt_unimplemented(stub_info *si)
{
    /* every stub once at the default log level: game logs show which imports are missing */
    if (!__atomic_load_n(&si->logged, __ATOMIC_RELAXED) && !__atomic_exchange_n(&si->logged, 1, __ATOMIC_RELAXED)) stub_log(si);
    if (stub_strict) { tt_log("TITANIA_STRICT set, aborting\n"); abort(); }
    if (si->kind != STUB_VOID) tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED);
    return stub_kinds[si->kind].value;
}

static int stub_return_find(const char *key)
{
    size_t lo = 0, hi = sizeof stub_returns / sizeof *stub_returns;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        int c = strcmp(key, stub_returns[mid].name);
        if (!c) return stub_returns[mid].kind;
        if (c < 0) hi = mid; else lo = mid + 1;
    }
    return -1;
}
/* True if an unimplemented export of `lname` may fall back to cross-DLL name lookup (API sets and non-CRT/non-ICU
 * builtin DLLs whose Wine .spec forwards exports without repeating their prototype or stdcall argument bytes). */
static bool stub_fallback_allowed(const char *lname, bool *is_apiset)
{
    bool apiset = !strncmp(lname, "api-ms-", 7) || !strncmp(lname, "ext-ms-", 7);
    if (is_apiset) *is_apiset = apiset;
    /* CRT / ICU DLLs are cdecl, whatever another DLL's export of the name is (review 146 L1) */
    if (!strncmp(lname, "api-ms-win-crt-", 15) || !strcmp(lname, "icu") || !strcmp(lname, "icuuc") || !strcmp(lname, "icuin"))
        return false;
    const char *group = tt_loader::builtin_group(lname, false);
    if (group && !strcmp(group, "msvcrt")) return false;
    return apiset || group != NULL;
}
struct stub_return_byname { const char *func; uint8_t kind; };
static const auto &stub_returns_byname_table(void)
{
    constexpr size_t N = sizeof stub_returns / sizeof *stub_returns;
    struct Table {
        std::array<stub_return_byname, N> entries{};
        size_t count = 0;
    };
    static const Table tbl = [] {
        Table t;
        size_t n = 0;
        for (const auto &e : stub_returns) {
            const char *bang = strchr(e.name, '!');
            if (bang) t.entries[n++] = { bang + 1, e.kind };
        }
        std::sort(t.entries.begin(), t.entries.begin() + n,
                  [](const stub_return_byname &a, const stub_return_byname &b) {
                      return strcmp(a.func, b.func) < 0;
                  });
        size_t w = 0;
        for (size_t r = 0; r < n; ) {
            const char *fn = t.entries[r].func;
            uint8_t k = t.entries[r].kind;
            size_t j = r + 1;
            while (j < n && !strcmp(t.entries[j].func, fn)) {
                if (t.entries[j].kind != k) k = STUB_UNKNOWN;
                j++;
            }
            t.entries[w++] = { fn, k };
            r = j;
        }
        t.count = w;
        return t;
    }();
    return tbl;
}
/* the stub kind of dll!func; an API set or forwarded builtin takes the kind every DLL exporting the name agrees on */
static stub_kind stub_return_kind(const char *dll, const char *func)
{
    char lname[64], key[160];
    tt_loader::base_name_lower(dll, lname, sizeof lname, true);
    snprintf(key, sizeof key, "%s!%s", lname, func);
    int k = stub_return_find(key);
    if (k >= 0) return (stub_kind)k;
    if (!stub_fallback_allowed(lname, nullptr)) return STUB_UNKNOWN;
    const auto &tbl = stub_returns_byname_table();
    size_t lo = 0, hi = tbl.count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int c = strcmp(func, tbl.entries[mid].func);
        if (!c) return (stub_kind)tbl.entries[mid].kind;
        if (c < 0) hi = mid; else lo = mid + 1;
    }
    return STUB_UNKNOWN;
}

#ifndef __x86_64__
#include "stub_args.inc"
#include "stub_args_byname.inc"
template <size_t N> static uint16_t stub_arg_find(const struct stub_args (&tab)[N], const char *key)
{
    size_t lo = 0, hi = N;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        int c = strcmp(key, tab[mid].name);
        if (!c) return tab[mid].bytes;
        if (c < 0) hi = mid; else lo = mid + 1;
    }
    return 0;
}
static uint16_t stub_arg_lookup(const char *key) { return stub_arg_find(stub_args, key); }
/* the stdcall argument bytes of dll!func, 0 if unknown (cdecl or not listed) */
static uint16_t stub_arg_bytes(const char *dll, const char *func)
{
    /* review 141 M3: a stdcall/fastcall name decorated with its argument bytes ("Foo@12", "_Foo@12", "@Foo@12": fastcall
     * passes 8 bytes in registers), as third-party DLLs built without a .def export them */
    const char *at = strrchr(func, '@');
    if (at && at != func && at[1] && strspn(at + 1, "0123456789") == strlen(at + 1) && strlen(at + 1) <= 5) {
        long n = atol(at + 1);
        if (func[0] == '@') n = n > 8 ? n - 8 : 0;
        return (uint16_t)n;
    }
    char lname[64], key[160];
    base_name_lower(dll, lname, sizeof lname, true);
    snprintf(key, sizeof key, "%s!%s", lname, func);
    uint16_t n = stub_arg_lookup(key);
    if (n) return n;
    bool apiset = false;
    if (!stub_fallback_allowed(lname, &apiset)) return 0;
    if (apiset) {
        static const char *const hosts[] = { "kernel32", "kernelbase", "ntdll", "advapi32", "user32" };   /* API sets */
        for (const char *h : hosts) { snprintf(key, sizeof key, "%s!%s", h, func); if ((n = stub_arg_lookup(key))) return n; }
    }
    /* API sets whose host is another DLL (ole32, cfgmgr32, ...) and builtin DLLs whose Wine .spec forwards an export
     * without repeating its argument list (cfgmgr32!CM_Request_Device_EjectW -> setupapi, cryptsp -> advapi32, ...):
     * by name alone, only where every builtin DLL's spec agrees (gen_stub_args.py --byname; review 146 L1). */
    return stub_arg_find(stub_args_byname, func);
}
#endif
/* S2: the stubs are never writable and executable at once. A pool is a memfd mapped read-execute; each stub is
 * written via pwrite(pool_fd) directly into the memfd page cache (zero per-stub mmap/munmap TLB shootdowns and no
 * writable mapping ever exists in /proc/self/maps, review 141 L4). Without memfd (a seccomp filter, an old kernel)
 * each stub gets a page of its own, written and then made read-execute. NULL when no memory is left (review 141 L5). */
#ifndef MFD_EXEC
#define MFD_EXEC 0x0010U
#endif
static pthread_mutex_t stub_pool_lock = PTHREAD_MUTEX_INITIALIZER;
/* a stub of dll!func that calls target(stub_info *): tt_unimplemented, or the delay-load failure function (stub_pool_lock held) */
static void *stub_build_locked(const char *dll, const char *func, void *target)
{
    tt::KeepErrno keep_errno;
    static uint8_t *pool; static size_t used, cap;
    static int pool_fd = -1;
    static bool no_memfd;
    static bool strict_read;
    if (!strict_read) { stub_strict = getenv("TITANIA_STRICT") != NULL; strict_read = true; }
    stub_info *si = ((stub_info*)calloc(1, sizeof *si));
    if (!si) return NULL;
    snprintf(si->dll, sizeof si->dll, "%s", dll);
    snprintf(si->func, sizeof si->func, "%s", func);
    si->kind = stub_return_kind(dll, func);
    uint8_t code[32] = {};
    size_t code_len;
#ifdef __x86_64__
    /* movabs rcx, si ; movabs rax, target ; jmp rax */
    code[0] = 0x48; code[1] = 0xB9; memcpy(code + 2, &si, 8);
    code[10] = 0x48; code[11] = 0xB8; memcpy(code + 12, &target, 8);
    code[20] = 0xFF; code[21] = 0xE0;
    code_len = 22;
#else
    /* push ebp ; mov ebp, esp ; and esp, -16 ; sub esp, 12 ;
     * push si ; mov eax, target (stdcall: pops si) ; call eax ; mov esp, ebp ; pop ebp ; ret [N]
     * N: the stdcall argument bytes of the real function (src/stub_args.inc, from Wine's specs);
     * unknown functions (cdecl, ordinals) return without popping. Fits in the 32-byte pool slot (<= 27 bytes). */
    uint16_t pop = stub_arg_bytes(dll, func);
    code[0] = 0x55;                                      /* push ebp */
    code[1] = 0x89; code[2] = 0xE5;                      /* mov ebp, esp */
    code[3] = 0x83; code[4] = 0xE4; code[5] = 0xF0;      /* and esp, -16 */
    code[6] = 0x83; code[7] = 0xEC; code[8] = 0x0C;      /* sub esp, 12 */
    code[9] = 0x68; memcpy(code + 10, &si, 4);           /* push si */
    code[14] = 0xB8; memcpy(code + 15, &target, 4);      /* mov eax, target */
    code[19] = 0xFF; code[20] = 0xD0;                    /* call eax (esp = 0 mod 16 before call) */
    code[21] = 0x89; code[22] = 0xEC;                    /* mov esp, ebp */
    code[23] = 0x5D;                                     /* pop ebp */
    if (pop) { code[24] = 0xC2; memcpy(code + 25, &pop, 2); code_len = 27; }
    else { code[24] = 0xC3; code_len = 25; }
#endif
    if (!no_memfd && (!pool || used + 32 > cap)) {
        size_t n = 1 << 16;
        /* MFD_EXEC keeps the memfd executable under vm.memfd_noexec=1; kernels before 6.3 reject it with EINVAL */
        int fd = memfd_create("titania-stubs", MFD_CLOEXEC | MFD_EXEC);
        if (fd < 0 && errno == EINVAL) fd = memfd_create("titania-stubs", MFD_CLOEXEC);
        void *x = MAP_FAILED;
        if (fd >= 0 && tt_fd_fill(fd, n)) x = tt_vm_mmap_user(n, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0);
        if (x == MAP_FAILED) { if (fd >= 0) close(fd); no_memfd = true; }
        else {
            if (pool_fd >= 0) close(pool_fd);   /* (the full pool stays mapped: its stubs are in use) */
            pool = (uint8_t *)x; pool_fd = fd; cap = n; used = 0;
            tt_vm_hide_range(pool, cap);
        }
    }
    if (!no_memfd) {
        size_t slot_off = used;
        used += 32;
        if (!tt_pwrite_all(pool_fd, code, code_len, (off_t)slot_off)) {
            tt_log("unimplemented import %s!%s: no memory for its stub\n", dll, func);
            free(si);
            return NULL;
        }
        return pool + slot_off;
    }
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    void *m = tt_vm_mmap_user(page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) { tt_log("unimplemented import %s!%s: no memory for its stub\n", dll, func); free(si); return NULL; }
    memcpy(m, code, code_len);
    if (tt_eos_mprotect(m, page, PROT_READ | PROT_EXEC)) { munmap(m, page); free(si); return NULL; }
    tt_vm_hide_range(m, page);
    return m;
}
void *tt_loader::make_stub(const char *dll, const char *func)
{
    tt::SysvScopedLock l(stub_pool_lock);
    return stub_build_locked(dll, func, (void *)tt_unimplemented);
}
#ifndef __x86_64__
/* the delay-load failure function: ERROR_PROC_NOT_FOUND and 0 (edx too), not an unimplemented call (no log, no
 * TITANIA_STRICT abort) */
static WINAPI uint64_t delay_failed(stub_info *) { tt_set_last_error(ERROR_PROC_NOT_FOUND); return 0; }
/* i386: DelayLoadFailureHook's function for dll!func, popping its stdcall argument bytes; one per byte count, as the
 * hook is a public export a program may call in a loop */
void *tt_loader::make_delay_fail_stub(const char *dll, const char *func)
{
    static void *by_pop[65];   /* 0, 4, ..., 256 bytes; any other count gets a stub of its own */
    uint16_t pop = stub_arg_bytes(dll, func);
    tt::SysvScopedLock l(stub_pool_lock);
    void **slot = pop <= 256 && !(pop & 3) ? &by_pop[pop / 4] : nullptr;
    if (slot && *slot) return *slot;
    void *s = stub_build_locked(dll, func, (void *)delay_failed);
    if (slot) *slot = s;
    return s;
}
#endif

