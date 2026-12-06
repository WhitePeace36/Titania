/* loader_builtin.cpp: the builtin registry (export tables, DLL groups, API sets), unimplemented-import stubs (split from loader.cpp) */
#include "loader_internal.h"

/* ------------------------------------------------------------------ builtin registry */

void tt_register_exports(tt_export_table *t) { t->next = export_tables; export_tables = t; }
/* The test hooks (the Titania* exports of kernel32, user32, dwmapi, ole32, imm32, dcomp; msvcrt on i386) exist only with
 * TITANIA_TEST_HOOKS=1: otherwise GetProcAddress and imports do not resolve them and no export directory or
 * symbol lookup lists them; a normal process shows no runtime-specific exports to an anti-cheat scan (DECISIONS 35).
 * Read once before the other constructors: the export directory may be built in a SIGSEGV handler (no getenv). */
static bool test_hooks;
__attribute__((constructor(101))) static void read_test_hooks(void) { const char *e = getenv("TITANIA_TEST_HOOKS"); test_hooks = e && e[0] == '1'; }
bool tt_loader::hidden_export(const char *n) { return !test_hooks && !strncmp(n, "Titania", 7); }
/* the builtin export at exactly this address (dbghelp symbols for builtin functions); prefer canonical core
 * DLLs over secondary alias tables (e.g. kernel32!CreateFileW over crypt32!CreateFileU regardless of init order) */
const char *tt_builtin_symbol(const void *addr, const char **dll)
{
    if (!addr) return nullptr;
    const char *fallback = nullptr, *fallback_dll = nullptr;
    for (tt_export_table *t = export_tables; t; t = t->next) {
        if (!strcmp(t->dll, "win32u")) continue;   /* its exports stand for user32's and gdi32's functions: their names */
        bool core = !strcmp(t->dll, "kernel32") || !strcmp(t->dll, "ntdll") || !strcmp(t->dll, "user32") || !strcmp(t->dll, "gdi32") || !strcmp(t->dll, "msvcrt");
        for (size_t i = 0; i < t->count; i++)
            if (t->exports[i].fn == addr && t->exports[i].name[0] != '#' && !hidden_export(t->exports[i].name)) {
                if (core) { if (dll) *dll = t->dll; return t->exports[i].name; }
                if (!fallback) { fallback = t->exports[i].name; fallback_dll = t->dll; }
            }
    }
    if (fallback && dll) *dll = fallback_dll;
    return fallback;
}

/* Builtin DLLs: always provided by Titania, never loaded from disk. Others (d3d11, dxgi, d3d12,
 * d3dcompiler_47, ...) prefer a native PE file when one is found. Each builtin is served from a group
 * of export tables; functions are looked up in the DLL's own table first, then in its group (so
 * psapi!GetModuleBaseNameA finds kernel32's implementation). API sets resolve to their host. */
static const struct { const char *name; const char *group; } builtins[] = {
    /* core */
    { "kernel32", "kernel32" }, { "kernelbase", "kernel32" }, { "ntdll", "kernel32" }, { "advapi32", "kernel32" }, { "sechost", "kernel32" },
    { "synchronization", "kernel32" }, { "powrprof", "powrprof" }, { "version", "kernel32" }, { "psapi", "kernel32" },
    { "userenv", "kernel32" }, { "pdh", "kernel32" }, { "loadperf", "loadperf" }, { "wmi", "kernel32" }, { "tdh", "tdh" }, { "fltlib", "fltlib" }, { "cfgmgr32", "kernel32" }, { "netapi32", "kernel32" },
    { "winsta", "winsta" }, { "vssapi", "vssapi" }, { "tbs", "tbs" }, { "virtdisk", "virtdisk" }, { "cldapi", "cldapi" }, { "vdmdbg", "vdmdbg" }, { "srclient", "srclient" }, { "wofutil", "wofutil" },
    { "atl", "atl" }, { "atlthunk", "atlthunk" },
    { "dsrole", "kernel32" }, { "netutils", "kernel32" }, { "wkscli", "kernel32" }, { "srvcli", "srvcli" },
    { "mpr", "mpr" }, { "dnsapi", "kernel32" }, { "wldap32", "kernel32" }, { "wtsapi32", "kernel32" },
    /* security and crypto */
    { "bcrypt", "kernel32" }, { "bcryptprimitives", "kernel32" }, { "ncrypt", "kernel32" }, { "crypt32", "kernel32" },
    { "secur32", "kernel32" }, { "credui", "credui" }, { "cryptui", "cryptui" }, { "cryptnet", "kernel32" }, { "softpub", "kernel32" }, { "cryptdlg", "kernel32" }, { "cryptxml", "cryptxml" }, { "msasn1", "msasn1" }, { "mssign32", "mssign32" }, { "dhcpcsvc", "dhcpcsvc" }, { "dhcpcsvc6", "dhcpcsvc6" }, { "dxva2", "kernel32" }, { "esent", "esent" }, { "wevtapi", "kernel32" }, { "sspicli", "kernel32" }, { "security", "kernel32" }, { "schannel", "kernel32" }, { "ktmw32", "kernel32" }, { "mscms", "mscms" }, { "wintrust", "kernel32" }, { "winscard", "winscard" },
    { "authz", "authz" }, { "ntdsapi", "ntdsapi" }, { "davclnt", "davclnt" }, { "scardsvr", "scardsvr" },
    { "kerberos", "kerberos" }, { "msv1_0", "msv1_0" },
    { "slc", "kernel32" }, { "sppc", "kernel32" }, { "amsi", "kernel32" }, { "wldp", "kernel32" }, { "apphelp", "kernel32" },
    { "cryptsp", "kernel32" }, { "cryptbase", "kernel32" },   /* Windows 7+: the CryptoAPI (CryptAcquireContext &c.) and SystemFunction036 live here; advapi32 forwards */
    { "rsaenh", "rsaenh" }, { "rsabase", "rsabase" }, { "dssenh", "dssenh" },
    /* C runtime */
    { "msvcrt", "msvcrt" },
    /* windowing, shell, COM */
    { "user32", "user32" }, { "gdi32", "user32" }, { "win32u", "win32u" }, { "imm32", "user32" }, { "msctf", "msctf" }, { "dwmapi", "user32" }, { "uxtheme", "user32" },
    { "shcore", "user32" }, { "shell32", "user32" }, { "shfolder", "user32" }, { "combase", "user32" }, { "shlwapi", "user32" }, { "ole32", "user32" }, { "oleaut32", "user32" },
    { "olecli32", "olecli32" }, { "coml2", "coml2" }, { "olesvr32", "olesvr32" }, { "wintypes", "wintypes" }, { "olepro32", "olepro32" },
    { "iprop", "iprop" }, { "xolehlp", "xolehlp" }, { "actxprxy", "actxprxy" }, { "mtxdm", "mtxdm" }, { "rometadata", "rometadata" },
    { "comctl32", "user32" }, { "comdlg32", "user32" }, { "oledlg", "user32" }, { "msimg32", "user32" }, { "usp10", "user32" }, { "propsys", "user32" }, { "mfplat", "user32" }, { "mfreadwrite", "user32" }, { "wmvcore", "user32" }, { "mf", "user32" }, { "evr", "user32" }, { "mfmediaengine", "user32" }, { "mfplay", "mfplay" }, { "mfsrcsnk", "mfsrcsnk" }, { "rtworkq", "user32" },
    { "winspool.drv", "user32" }, { "winspool", "user32" },
    { "spoolss", "spoolss" }, { "localspl", "localspl" }, { "winprint", "winprint" }, { "localui", "localui" }, { "printui", "printui" },
    { "prntvpt", "prntvpt" }, { "t2embed", "t2embed" }, { "fontsub", "fontsub" }, { "fntcache", "fntcache" },
    { "wing32", "wing32" }, { "dciman32", "dciman32" }, { "compstui", "compstui" }, { "magnification", "magnification" }, { "icmui", "icmui" },
    { "dwrite", "user32" }, { "d2d1", "user32" }, { "dcomp", "user32" }, { "windowscodecs", "user32" }, { "windowscodecsext", "windowscodecsext" },
    { "shdocvw", "shdocvw" },
    { "uiautomationcore", "uiautomationcore" }, { "ninput", "ninput" }, { "oleacc", "user32" }, { "coremessaging", "coremessaging" }, { "twinapi.appcore", "twinapi.appcore" }, { "setupapi", "user32" }, { "updspapi", "user32" }, { "advpack", "user32" }, { "sfc", "user32" }, { "sfc_os", "user32" }, { "difxapi", "difxapi" }, { "newdev", "newdev" }, { "dbghelp", "user32" }, { "dbgeng", "dbgeng" }, { "imagehlp", "user32" }, { "wer", "wer" }, { "faultrep", "faultrep" }, { "msi", "user32" }, { "msisip", "msisip" }, { "mspatcha", "mspatcha" }, { "mstask", "mstask" }, { "sxs", "sxs" }, { "wimgapi", "wimgapi" }, { "cabinet", "kernel32" }, { "rstrtmgr", "rstrtmgr" },
    /* RichEdit (src/richedit.cpp): loading one registers its window classes */
    { "riched20", "user32" }, { "riched32", "user32" }, { "msftedit", "user32" },
    { "opengl32", "user32" }, { "glu32", "user32" }, { "d3d10", "user32" }, { "d3d10_1", "user32" }, { "d3drm", "d3drm" },
    /* media and input */
    { "winmm", "user32" }, { "mmdevapi", "user32" }, { "audioses", "user32" }, { "avrt", "user32" }, { "ksuser", "user32" }, { "httpapi", "user32" }, { "msacm32", "user32" }, { "dsound", "user32" }, { "quartz", "user32" }, { "qedit", "user32" }, { "msdmo", "msdmo" }, { "msvfw32", "msvfw32" }, { "avifil32", "avifil32" }, { "avicap32", "avicap32" }, { "hid", "user32" }, { "winusb", "user32" }, { "xinput1_1", "user32" },
    /* audio/video multimedia drivers (src/mm_drivers.cpp, src/vfw_codecs.cpp) */
    { "dmusic32", "dmusic32" }, { "midimap", "midimap" }, { "msacm32.drv", "msacm32.drv" },
    { "imaadp32.acm", "imaadp32.acm" }, { "msadp32.acm", "msadp32.acm" }, { "msg711.acm", "msg711.acm" },
    { "msgsm32.acm", "msgsm32.acm" }, { "l3codeca.acm", "l3codeca.acm" },
    { "mcicda", "mcicda" }, { "mciseq", "mciseq" }, { "mciwave", "mciwave" },
    { "iccvid", "iccvid" }, { "ir50_32", "ir50_32" }, { "iyuv_32", "iyuv_32" },
    { "msrle32", "msrle32" }, { "msvidc32", "msvidc32" }, { "mciavi32", "mciavi32" }, { "mciqtz32", "mciqtz32" },
    { "xinput1_2", "user32" }, { "xinput1_3", "user32" }, { "xinput1_4", "user32" }, { "xinput9_1_0", "user32" },
    { "gamingtcui", "gamingtcui" },
    /* network and web */
    { "ws2_32", "user32" }, { "wsock32", "user32" }, { "mswsock", "user32" }, { "iphlpapi", "user32" }, { "nsi", "user32" }, { "icmp", "user32" }, { "sensapi", "user32" }, { "qwave", "user32" }, { "rasapi32", "user32" }, { "winhttp", "user32" },
    { "wininet", "user32" }, { "urlmon", "user32" }, { "url", "url" }, { "rpcrt4", "user32" },
    { "hlink", "hlink" }, { "iertutil", "iertutil" }, { "ieframe", "ieframe" },
    { "mshtml", "mshtml" }, { "npmshtml", "npmshtml" }, { "scrrun", "scrrun" }, { "bcp47langs", "bcp47langs" },
    { "jsproxy", "jsproxy" }, { "hhctrl.ocx", "hhctrl.ocx" },
    { "wlanapi", "wlanapi" }, { "windows.networking", "windows.networking" },
    { "windows.networking.connectivity", "windows.networking.connectivity" }, { "windows.networking.hostname", "windows.networking.hostname" },
    { "hnetcfg", "hnetcfg" }, { "fwpuclnt", "fwpuclnt" }, { "websocket", "websocket" }, { "webservices", "webservices" },
    /* DirectPlay (src/dplay.cpp) */
    { "dplay", "dplay" }, { "dplayx", "dplayx" }, { "dpnet", "dpnet" }, { "dpnaddr", "dpnaddr" },
    { "dpnlobby", "dpnlobby" }, { "dpnhpast", "dpnhpast" }, { "dpnhupnp", "dpnhupnp" },
    { "dpvoice", "dpvoice" }, { "dpwsockx", "dpwsockx" },
    /* XML & WMI */
    { "xmllite", "user32" }, { "msxml3", "user32" }, { "msxml6", "user32" }, { "taskschd", "user32" },
    { "wbemprox", "user32" }, { "wmiutils", "user32" }, { "wbemdisp", "user32" },
    /* directory services (src/activeds.cpp) */
    { "activeds", "user32" },
    { "lz32", "kernel32" }, { "icu", "kernel32" }, { "icuuc", "kernel32" }, { "icuin", "kernel32" }, { "normaliz", "kernel32" },
    /* graphics bridge */
    { "dxcore", "dxcore" }, { "vulkan-1", "vulkan-1" }, { "winevulkan", "vulkan-1" }, { "opencl", "opencl" },
};

/* listed DLLs never load from disk; ucrtbase/msvcr* and API sets are served by builtin_group() */
bool tt_loader::is_builtin_only(const char *lname)
{
    for (const auto &b : builtins) if (!strcmp(lname, b.name)) return true;
    return false;
}

/* API sets that first shipped after the Windows 10 22H2 (19045) Titania reports: absent, as there. Programs check
 * for them (IsApiSetImplemented, ApiSetQueryApiSetPresence, a delay load) and take their Windows 10 path; the
 * DirectStorage runtime used to find the IoRing set "present", load it and die on QueryIoRingCapabilities. */
bool tt_loader::apiset_newer_than_reported(const char *lname)
{
    return !strncmp(lname, "api-ms-win-core-ioring-", 23);   /* IoRing: Windows 11 (22000) */
}

bool tt_loader::is_apiset_name(const char *lname)
{
    return lname && (!strncmp(lname, "api-ms-win-", 11) || !strncmp(lname, "ext-ms-win-", 11));
}

/* a contract name's version suffix "-l<digit>" (not the "-l" of "-libraryloader", "-localization", "-legacy"); bug: the
 * first "-l" was taken, so those sets were "no contract name" */
static const char *contract_suffix(const char *lname)
{
    for (const char *p = lname; (p = strstr(p, "-l")); p++) if (isdigit((unsigned char)p[2])) return p;
    return nullptr;
}

/* Real Windows 10 22H2 (build 19045) API-Set Schema v6 entries (name without ".dll", host without ".dll",
 * host_dll with ".dll"). Used both for PEB->ApiSetMap (Schema v6 binary blob) and exact runtime redirection. */
namespace {
struct apiset_entry {
    const char *name;      /* lowercase contract name without ".dll" */
    const char *host;      /* lowercase host name without ".dll", or nullptr if in-schema but unhosted */
    const char *host_dll;  /* lowercase host name with ".dll", or nullptr */
};
#define AS_ENT(n, h) { n, h, h ".dll" }
#define AS_NONE(n)   { n, nullptr, nullptr }
static const apiset_entry apiset_schema[] = {
    /* Core kernelbase / kernel32 / ntdll / combase / shlwapi / version contracts */
    AS_ENT("api-ms-win-appmodel-runtime-l1-1-0",              "kernelbase"),
    AS_ENT("api-ms-win-appmodel-runtime-l1-1-1",              "kernelbase"),
    AS_ENT("api-ms-win-appmodel-runtime-l1-1-2",              "kernelbase"),
    AS_ENT("api-ms-win-appmodel-runtime-l1-1-3",              "kernelbase"),
    AS_ENT("api-ms-win-core-apiquery-l1-1-0",                 "ntdll"),
    AS_ENT("api-ms-win-core-apiquery-l1-1-1",                 "ntdll"),
    AS_ENT("api-ms-win-core-atoms-l1-1-0",                    "kernel32"),
    AS_ENT("api-ms-win-core-bem-l1-1-0",                      "kernelbase"),
    AS_ENT("api-ms-win-core-calendar-l1-1-0",                 "kernelbase"),
    AS_ENT("api-ms-win-core-com-l1-1-0",                      "combase"),
    AS_ENT("api-ms-win-core-com-l1-1-1",                      "combase"),
    AS_ENT("api-ms-win-core-com-l1-1-2",                      "combase"),
    AS_ENT("api-ms-win-core-com-l1-1-3",                      "combase"),
    AS_ENT("api-ms-win-core-com-midlproxystub-l1-1-0",        "combase"),
    AS_ENT("api-ms-win-core-com-private-l1-1-0",              "combase"),
    AS_ENT("api-ms-win-core-comm-l1-1-0",                     "kernelbase"),
    AS_ENT("api-ms-win-core-comm-l1-1-1",                     "kernelbase"),
    AS_ENT("api-ms-win-core-console-l1-1-0",                  "kernelbase"),
    AS_ENT("api-ms-win-core-console-l1-2-0",                  "kernelbase"),
    AS_ENT("api-ms-win-core-console-l2-1-0",                  "kernelbase"),
    AS_ENT("api-ms-win-core-console-l2-2-0",                  "kernelbase"),
    AS_ENT("api-ms-win-core-console-l3-2-0",                  "kernelbase"),
    AS_ENT("api-ms-win-core-crt-l1-1-0",                      "ntdll"),
    AS_ENT("api-ms-win-core-crt-l2-1-0",                      "msvcrt"),
    AS_ENT("api-ms-win-core-datetime-l1-1-0",                 "kernelbase"),
    AS_ENT("api-ms-win-core-datetime-l1-1-1",                 "kernelbase"),
    AS_ENT("api-ms-win-core-datetime-l1-1-2",                 "kernelbase"),
    AS_ENT("api-ms-win-core-debug-l1-1-0",                    "kernelbase"),
    AS_ENT("api-ms-win-core-debug-l1-1-1",                    "kernelbase"),
    AS_ENT("api-ms-win-core-debug-l1-1-2",                    "kernelbase"),
    AS_ENT("api-ms-win-core-delayload-l1-1-0",                "kernelbase"),
    AS_ENT("api-ms-win-core-delayload-l1-1-1",                "kernelbase"),
    AS_ENT("api-ms-win-core-enclave-l1-1-0",                  "kernelbase"),
    AS_ENT("api-ms-win-core-enclave-l1-1-1",                  "kernelbase"),
    AS_ENT("api-ms-win-core-errorhandling-l1-1-0",            "kernelbase"),
    AS_ENT("api-ms-win-core-errorhandling-l1-1-1",            "kernelbase"),
    AS_ENT("api-ms-win-core-errorhandling-l1-1-2",            "kernelbase"),
    AS_ENT("api-ms-win-core-errorhandling-l1-1-3",            "kernelbase"),
    AS_ENT("api-ms-win-core-fibers-l1-1-0",                   "kernelbase"),
    AS_ENT("api-ms-win-core-fibers-l1-1-1",                   "kernelbase"),
    AS_ENT("api-ms-win-core-fibers-l2-1-0",                   "kernelbase"),
    AS_ENT("api-ms-win-core-fibers-l2-1-1",                   "kernelbase"),
    AS_ENT("api-ms-win-core-file-ansi-l1-1-0",                "kernelbase"),
    AS_ENT("api-ms-win-core-file-ansi-l2-1-0",                "kernelbase"),
    AS_ENT("api-ms-win-core-file-fromapp-l1-1-0",             "kernelbase"),
    AS_ENT("api-ms-win-core-file-l1-1-0",                     "kernelbase"),
    AS_ENT("api-ms-win-core-file-l1-2-0",                     "kernelbase"),
    AS_ENT("api-ms-win-core-file-l1-2-1",                     "kernelbase"),
    AS_ENT("api-ms-win-core-file-l1-2-2",                     "kernelbase"),
    AS_ENT("api-ms-win-core-file-l1-2-3",                     "kernelbase"),
    AS_ENT("api-ms-win-core-file-l2-1-0",                     "kernelbase"),
    AS_ENT("api-ms-win-core-file-l2-1-1",                     "kernelbase"),
    AS_ENT("api-ms-win-core-file-l2-1-2",                     "kernelbase"),
    AS_ENT("api-ms-win-core-file-l2-1-3",                     "kernelbase"),
    AS_ENT("api-ms-win-core-firmware-l1-1-0",                 "kernelbase"),
    AS_ENT("api-ms-win-core-handle-l1-1-0",                   "kernelbase"),
    AS_ENT("api-ms-win-core-heap-l1-1-0",                     "kernelbase"),
    AS_ENT("api-ms-win-core-heap-l1-2-0",                     "kernelbase"),
    AS_ENT("api-ms-win-core-heap-l2-1-0",                     "kernelbase"),
    AS_ENT("api-ms-win-core-heap-obsolete-l1-1-0",            "kernel32"),
    AS_ENT("api-ms-win-core-interlocked-l1-1-0",              "kernelbase"),
    AS_ENT("api-ms-win-core-interlocked-l1-2-0",              "kernelbase"),
    AS_ENT("api-ms-win-core-io-l1-1-0",                       "kernelbase"),
    AS_ENT("api-ms-win-core-io-l1-1-1",                       "kernelbase"),
    AS_ENT("api-ms-win-core-job-l1-1-0",                      "kernelbase"),
    AS_ENT("api-ms-win-core-job-l2-1-0",                      "kernel32"),
    AS_ENT("api-ms-win-core-kernel32-legacy-ansi-l1-1-0",     "kernel32"),
    AS_ENT("api-ms-win-core-kernel32-legacy-l1-1-0",          "kernel32"),
    AS_ENT("api-ms-win-core-kernel32-legacy-l1-1-1",          "kernel32"),
    AS_ENT("api-ms-win-core-kernel32-legacy-l1-1-2",          "kernel32"),
    AS_ENT("api-ms-win-core-kernel32-legacy-l1-1-3",          "kernel32"),
    AS_ENT("api-ms-win-core-kernel32-legacy-l1-1-4",          "kernel32"),
    AS_ENT("api-ms-win-core-kernel32-legacy-l1-1-5",          "kernel32"),
    AS_ENT("api-ms-win-core-kernel32-private-l1-1-0",         "kernel32"),
    AS_ENT("api-ms-win-core-kernel32-private-l1-1-1",         "kernel32"),
    AS_ENT("api-ms-win-core-largeinteger-l1-1-0",             "kernelbase"),
    AS_ENT("api-ms-win-core-libraryloader-l1-1-0",            "kernelbase"),
    AS_ENT("api-ms-win-core-libraryloader-l1-1-1",            "kernelbase"),
    AS_ENT("api-ms-win-core-libraryloader-l1-2-0",            "kernelbase"),
    AS_ENT("api-ms-win-core-libraryloader-l1-2-1",            "kernelbase"),
    AS_ENT("api-ms-win-core-libraryloader-l1-2-2",            "kernelbase"),
    AS_ENT("api-ms-win-core-libraryloader-l2-1-0",            "kernelbase"),
    AS_ENT("api-ms-win-core-localization-ansi-l1-1-0",        "kernelbase"),
    AS_ENT("api-ms-win-core-localization-l1-1-0",             "kernelbase"),
    AS_ENT("api-ms-win-core-localization-l1-2-0",             "kernelbase"),
    AS_ENT("api-ms-win-core-localization-l1-2-1",             "kernelbase"),
    AS_ENT("api-ms-win-core-localization-l1-2-2",             "kernelbase"),
    AS_ENT("api-ms-win-core-localization-l2-1-0",             "kernelbase"),
    AS_ENT("api-ms-win-core-localization-obsolete-l1-2-0",    "kernelbase"),
    AS_ENT("api-ms-win-core-memory-l1-1-0",                   "kernelbase"),
    AS_ENT("api-ms-win-core-memory-l1-1-1",                   "kernelbase"),
    AS_ENT("api-ms-win-core-memory-l1-1-2",                   "kernelbase"),
    AS_ENT("api-ms-win-core-memory-l1-1-3",                   "kernelbase"),
    AS_ENT("api-ms-win-core-memory-l1-1-4",                   "kernelbase"),
    AS_ENT("api-ms-win-core-memory-l1-1-5",                   "kernelbase"),
    AS_ENT("api-ms-win-core-memory-l1-1-6",                   "kernelbase"),
    AS_ENT("api-ms-win-core-memory-l1-1-7",                   "kernelbase"),
    AS_ENT("api-ms-win-core-namedpipe-ansi-l1-1-0",           "kernelbase"),
    AS_ENT("api-ms-win-core-namedpipe-l1-1-0",                "kernelbase"),
    AS_ENT("api-ms-win-core-namedpipe-l1-2-0",                "kernelbase"),
    AS_ENT("api-ms-win-core-namedpipe-l1-2-1",                "kernelbase"),
    AS_ENT("api-ms-win-core-namedpipe-l1-2-2",                "kernelbase"),
    AS_ENT("api-ms-win-core-namespace-ansi-l1-1-0",           "kernelbase"),
    AS_ENT("api-ms-win-core-namespace-l1-1-0",                "kernelbase"),
    AS_ENT("api-ms-win-core-normalization-l1-1-0",            "kernelbase"),
    AS_ENT("api-ms-win-core-path-l1-1-0",                     "kernelbase"),
    AS_ENT("api-ms-win-core-privateprofile-l1-1-0",           "kernel32"),
    AS_ENT("api-ms-win-core-privateprofile-l1-1-1",           "kernel32"),
    AS_ENT("api-ms-win-core-processenvironment-l1-1-0",       "kernelbase"),
    AS_ENT("api-ms-win-core-processenvironment-l1-2-0",       "kernelbase"),
    AS_ENT("api-ms-win-core-processthreads-l1-1-0",           "kernelbase"),
    AS_ENT("api-ms-win-core-processthreads-l1-1-1",           "kernelbase"),
    AS_ENT("api-ms-win-core-processthreads-l1-1-2",           "kernelbase"),
    AS_ENT("api-ms-win-core-processthreads-l1-1-3",           "kernelbase"),
    AS_ENT("api-ms-win-core-processtopology-l1-1-0",          "kernelbase"),
    AS_ENT("api-ms-win-core-processtopology-obsolete-l1-1-0", "kernel32"),
    AS_ENT("api-ms-win-core-profile-l1-1-0",                  "kernelbase"),
    AS_ENT("api-ms-win-core-psapi-ansi-l1-1-0",               "kernelbase"),
    AS_ENT("api-ms-win-core-psapi-l1-1-0",                    "kernelbase"),
    AS_ENT("api-ms-win-core-psapi-obsolete-l1-1-0",           "kernelbase"),
    AS_ENT("api-ms-win-core-quirks-l1-1-0",                   "kernelbase"),
    AS_ENT("api-ms-win-core-realtime-l1-1-0",                 "kernelbase"),
    AS_ENT("api-ms-win-core-realtime-l1-1-1",                 "kernelbase"),
    AS_ENT("api-ms-win-core-registry-l1-1-0",                 "kernelbase"),
    AS_ENT("api-ms-win-core-registry-l1-1-1",                 "kernelbase"),
    AS_ENT("api-ms-win-core-registry-l2-1-0",                 "advapi32"),
    AS_ENT("api-ms-win-core-rtlsupport-l1-1-0",               "ntdll"),
    AS_ENT("api-ms-win-core-rtlsupport-l1-2-0",               "ntdll"),
    AS_ENT("api-ms-win-core-shlwapi-legacy-l1-1-0",           "shlwapi"),
    AS_ENT("api-ms-win-core-shlwapi-obsolete-l1-1-0",         "shlwapi"),
    AS_ENT("api-ms-win-core-shlwapi-obsolete-l1-2-0",         "shlwapi"),
    AS_ENT("api-ms-win-core-sidebyside-l1-1-0",               "kernelbase"),
    AS_ENT("api-ms-win-core-string-l1-1-0",                   "kernelbase"),
    AS_ENT("api-ms-win-core-string-l2-1-0",                   "kernelbase"),
    AS_ENT("api-ms-win-core-string-obsolete-l1-1-0",          "kernel32"),
    AS_ENT("api-ms-win-core-stringansi-l1-1-0",               "user32"),
    AS_ENT("api-ms-win-core-synch-ansi-l1-1-0",               "kernelbase"),
    AS_ENT("api-ms-win-core-synch-l1-1-0",                    "kernelbase"),
    AS_ENT("api-ms-win-core-synch-l1-2-0",                    "kernelbase"),
    AS_ENT("api-ms-win-core-synch-l1-2-1",                    "kernelbase"),
    AS_ENT("api-ms-win-core-sysinfo-l1-1-0",                  "kernelbase"),
    AS_ENT("api-ms-win-core-sysinfo-l1-2-0",                  "kernelbase"),
    AS_ENT("api-ms-win-core-sysinfo-l1-2-1",                  "kernelbase"),
    AS_ENT("api-ms-win-core-sysinfo-l1-2-2",                  "kernelbase"),
    AS_ENT("api-ms-win-core-sysinfo-l1-2-3",                  "kernelbase"),
    AS_ENT("api-ms-win-core-sysinfo-l1-2-4",                  "kernelbase"),
    AS_ENT("api-ms-win-core-sysinfo-l1-2-5",                  "kernelbase"),
    AS_ENT("api-ms-win-core-systemtopology-l1-1-0",           "kernelbase"),
    AS_ENT("api-ms-win-core-systemtopology-l1-1-1",           "kernelbase"),
    AS_ENT("api-ms-win-core-threadpool-l1-2-0",               "kernelbase"),
    AS_ENT("api-ms-win-core-threadpool-legacy-l1-1-0",        "kernelbase"),
    AS_ENT("api-ms-win-core-timezone-l1-1-0",                 "kernelbase"),
    AS_ENT("api-ms-win-core-timezone-l1-1-1",                 "kernelbase"),
    AS_ENT("api-ms-win-core-toolhelp-l1-1-0",                 "kernel32"),
    AS_ENT("api-ms-win-core-url-l1-1-0",                      "shlwapi"),
    AS_ENT("api-ms-win-core-util-l1-1-0",                     "kernelbase"),
    AS_ENT("api-ms-win-core-util-l1-1-1",                     "kernelbase"),
    AS_ENT("api-ms-win-core-version-l1-1-0",                  "version"),
    AS_ENT("api-ms-win-core-version-l1-1-1",                  "version"),
    AS_ENT("api-ms-win-core-versionansi-l1-1-0",              "version"),
    AS_ENT("api-ms-win-core-versionansi-l1-1-1",              "version"),
    AS_ENT("api-ms-win-core-winrt-error-l1-1-0",              "combase"),
    AS_ENT("api-ms-win-core-winrt-error-l1-1-1",              "combase"),
    AS_ENT("api-ms-win-core-winrt-l1-1-0",                    "combase"),
    AS_ENT("api-ms-win-core-winrt-registration-l1-1-0",       "combase"),
    AS_ENT("api-ms-win-core-winrt-robuffer-l1-1-0",           "combase"),
    AS_ENT("api-ms-win-core-winrt-roparameterizediid-l1-1-0", "combase"),
    AS_ENT("api-ms-win-core-winrt-string-l1-1-0",             "combase"),
    AS_ENT("api-ms-win-core-wow64-l1-1-0",                    "kernelbase"),
    AS_ENT("api-ms-win-core-wow64-l1-1-1",                    "kernelbase"),
    AS_ENT("api-ms-win-core-xstate-l1-1-0",                   "ntdll"),
    AS_ENT("api-ms-win-core-xstate-l2-1-0",                   "kernelbase"),
    /* Universal CRT contracts -> ucrtbase.dll */
    AS_ENT("api-ms-win-crt-conio-l1-1-0",                     "ucrtbase"),
    AS_ENT("api-ms-win-crt-convert-l1-1-0",                   "ucrtbase"),
    AS_ENT("api-ms-win-crt-environment-l1-1-0",               "ucrtbase"),
    AS_ENT("api-ms-win-crt-filesystem-l1-1-0",                "ucrtbase"),
    AS_ENT("api-ms-win-crt-heap-l1-1-0",                      "ucrtbase"),
    AS_ENT("api-ms-win-crt-locale-l1-1-0",                    "ucrtbase"),
    AS_ENT("api-ms-win-crt-math-l1-1-0",                      "ucrtbase"),
    AS_ENT("api-ms-win-crt-multibyte-l1-1-0",                 "ucrtbase"),
    AS_ENT("api-ms-win-crt-private-l1-1-0",                   "ucrtbase"),
    AS_ENT("api-ms-win-crt-process-l1-1-0",                   "ucrtbase"),
    AS_ENT("api-ms-win-crt-runtime-l1-1-0",                   "ucrtbase"),
    AS_ENT("api-ms-win-crt-stdio-l1-1-0",                     "ucrtbase"),
    AS_ENT("api-ms-win-crt-string-l1-1-0",                    "ucrtbase"),
    AS_ENT("api-ms-win-crt-time-l1-1-0",                      "ucrtbase"),
    AS_ENT("api-ms-win-crt-utility-l1-1-0",                   "ucrtbase"),
    /* Devices, downlevel, eventing, multimedia, networking, power, security, service, shell, user/GDI */
    AS_ENT("api-ms-win-devices-config-l1-1-0",                "cfgmgr32"),
    AS_ENT("api-ms-win-devices-config-l1-1-1",                "cfgmgr32"),
    AS_ENT("api-ms-win-devices-config-l1-1-2",                "cfgmgr32"),
    AS_ENT("api-ms-win-devices-query-l1-1-0",                 "cfgmgr32"),
    AS_ENT("api-ms-win-downlevel-advapi32-l1-1-0",            "kernelbase"),
    AS_ENT("api-ms-win-downlevel-advapi32-l2-1-0",            "sechost"),
    AS_ENT("api-ms-win-downlevel-kernel32-l1-1-0",            "kernelbase"),
    AS_ENT("api-ms-win-downlevel-normaliz-l1-1-0",            "kernelbase"),
    AS_ENT("api-ms-win-downlevel-ole32-l1-1-0",               "combase"),
    AS_ENT("api-ms-win-downlevel-shell32-l1-1-0",             "shell32"),
    AS_ENT("api-ms-win-downlevel-shlwapi-l1-1-0",             "shlwapi"),
    AS_ENT("api-ms-win-downlevel-shlwapi-l2-1-0",             "shlwapi"),
    AS_ENT("api-ms-win-downlevel-user32-l1-1-0",              "user32"),
    AS_ENT("api-ms-win-downlevel-version-l1-1-0",             "version"),
    AS_ENT("api-ms-win-eventing-classicprovider-l1-1-0",      "sechost"),
    AS_ENT("api-ms-win-eventing-consumer-l1-1-0",             "sechost"),
    AS_ENT("api-ms-win-eventing-controller-l1-1-0",           "sechost"),
    AS_ENT("api-ms-win-eventing-legacy-l1-1-0",               "advapi32"),
    AS_ENT("api-ms-win-eventing-obsolete-l1-1-0",             "sechost"),
    AS_ENT("api-ms-win-eventing-provider-l1-1-0",             "kernelbase"),
    AS_ENT("api-ms-win-eventlog-legacy-l1-1-0",               "advapi32"),
    AS_ENT("api-ms-win-gdi-dpiinfo-l1-1-0",                   "gdi32"),
    AS_ENT("api-ms-win-http-time-l1-1-0",                     "winhttp"),
    AS_ENT("api-ms-win-mm-misc-l1-1-0",                       "winmm"),
    AS_ENT("api-ms-win-mm-mme-l1-1-0",                        "winmm"),
    AS_ENT("api-ms-win-mm-time-l1-1-0",                       "winmm"),
    AS_ENT("api-ms-win-net-isolation-l1-1-0",                 "iphlpapi"),
    AS_ENT("api-ms-win-ntuser-dc-access-l1-1-0",              "user32"),
    AS_ENT("api-ms-win-ntuser-rectangle-l1-1-0",              "user32"),
    AS_ENT("api-ms-win-ntuser-sysparams-l1-1-0",              "user32"),
    AS_ENT("api-ms-win-perf-legacy-l1-1-0",                   "advapi32"),
    AS_ENT("api-ms-win-power-base-l1-1-0",                    "powrprof"),
    AS_ENT("api-ms-win-power-setting-l1-1-0",                 "powrprof"),
    AS_ENT("api-ms-win-ro-typeresolution-l1-1-0",             "combase"),
    AS_ENT("api-ms-win-rtcore-ntuser-draw-l1-1-0",            "user32"),
    AS_ENT("api-ms-win-rtcore-ntuser-private-l1-1-0",         "user32"),
    AS_ENT("api-ms-win-rtcore-ntuser-synch-l1-1-0",           "user32"),
    AS_ENT("api-ms-win-rtcore-ntuser-window-l1-1-0",          "user32"),
    AS_ENT("api-ms-win-security-activedirectoryclient-l1-1-0","advapi32"),
    AS_ENT("api-ms-win-security-audit-l1-1-0",                "sechost"),
    AS_ENT("api-ms-win-security-audit-l1-1-1",                "sechost"),
    AS_ENT("api-ms-win-security-base-ansi-l1-1-0",            "advapi32"),
    AS_ENT("api-ms-win-security-base-l1-1-0",                 "kernelbase"),
    AS_ENT("api-ms-win-security-base-l1-2-0",                 "kernelbase"),
    AS_ENT("api-ms-win-security-base-l1-2-1",                 "kernelbase"),
    AS_ENT("api-ms-win-security-base-l1-2-2",                 "kernelbase"),
    AS_ENT("api-ms-win-security-cpwl-l1-1-0",                 "advapi32"),
    AS_ENT("api-ms-win-security-credentials-l1-1-0",          "sechost"),
    AS_ENT("api-ms-win-security-credentials-l2-1-0",          "sechost"),
    AS_ENT("api-ms-win-security-cryptoapi-l1-1-0",            "cryptsp"),
    AS_ENT("api-ms-win-security-lsalookup-ansi-l2-1-0",       "advapi32"),
    AS_ENT("api-ms-win-security-lsalookup-l1-1-0",            "sechost"),
    AS_ENT("api-ms-win-security-lsalookup-l1-1-1",            "sechost"),
    AS_ENT("api-ms-win-security-lsalookup-l1-1-2",            "sechost"),
    AS_ENT("api-ms-win-security-lsalookup-l2-1-0",            "advapi32"),
    AS_ENT("api-ms-win-security-lsalookup-l2-1-1",            "advapi32"),
    AS_ENT("api-ms-win-security-lsapolicy-l1-1-0",            "sechost"),
    AS_ENT("api-ms-win-security-provider-ansi-l1-1-0",        "advapi32"),
    AS_ENT("api-ms-win-security-provider-l1-1-0",             "advapi32"),
    AS_ENT("api-ms-win-security-sddl-ansi-l1-1-0",            "advapi32"),
    AS_ENT("api-ms-win-security-sddl-l1-1-0",                 "sechost"),
    AS_ENT("api-ms-win-security-systemfunctions-l1-1-0",      "advapi32"),
    AS_ENT("api-ms-win-security-trustee-l1-1-0",              "advapi32"),
    AS_ENT("api-ms-win-service-core-l1-1-0",                  "sechost"),
    AS_ENT("api-ms-win-service-core-l1-1-1",                  "sechost"),
    AS_ENT("api-ms-win-service-core-l1-1-2",                  "sechost"),
    AS_ENT("api-ms-win-service-management-l1-1-0",            "sechost"),
    AS_ENT("api-ms-win-service-management-l2-1-0",            "sechost"),
    AS_ENT("api-ms-win-service-private-l1-1-0",               "sechost"),
    AS_ENT("api-ms-win-service-winsvc-l1-1-0",                "sechost"),
    AS_ENT("api-ms-win-service-winsvc-l1-2-0",                "sechost"),
    AS_ENT("api-ms-win-shcore-obsolete-l1-1-0",               "shcore"),
    AS_ENT("api-ms-win-shcore-path-l1-1-0",                   "shcore"),
    AS_ENT("api-ms-win-shcore-registry-l1-1-0",               "shcore"),
    AS_ENT("api-ms-win-shcore-scaling-l1-1-0",                "shcore"),
    AS_ENT("api-ms-win-shcore-scaling-l1-1-1",                "shcore"),
    AS_ENT("api-ms-win-shcore-scaling-l1-1-2",                "shcore"),
    AS_ENT("api-ms-win-shcore-stream-l1-1-0",                 "shcore"),
    AS_ENT("api-ms-win-shcore-stream-winrt-l1-1-0",           "shcore"),
    AS_ENT("api-ms-win-shcore-sysinfo-l1-1-0",                "shcore"),
    AS_ENT("api-ms-win-shcore-thread-l1-1-0",                 "shcore"),
    AS_ENT("api-ms-win-shell-namespace-l1-1-0",               "shell32"),
    AS_ENT("api-ms-win-shell-shellfolders-l1-1-0",            "shell32"),
    AS_ENT("api-ms-win-shlwapi-ie-l1-1-0",                    "shlwapi"),
    AS_ENT("api-ms-win-shlwapi-winrt-storage-l1-1-1",         "shlwapi"),
    /* Hosted extension contracts (ext-ms-win-*) */
    AS_ENT("ext-ms-win-com-ole32-l1-1-0",                     "ole32"),
    AS_ENT("ext-ms-win-com-ole32-l1-1-1",                     "ole32"),
    AS_ENT("ext-ms-win-dwmapi-ext-l1-1-0",                    "dwmapi"),
    AS_ENT("ext-ms-win-dx-d3dkmt-dxcore-l1-1-0",              "dxcore"),
    AS_ENT("ext-ms-win-gdi-dc-create-l1-1-0",                 "gdi32"),
    AS_ENT("ext-ms-win-gdi-dc-l1-2-0",                        "gdi32"),
    AS_ENT("ext-ms-win-gdi-devcaps-l1-1-0",                   "gdi32"),
    AS_ENT("ext-ms-win-gdi-draw-l1-1-0",                      "gdi32"),
    AS_ENT("ext-ms-win-gdi-font-l1-1-0",                      "gdi32"),
    AS_ENT("ext-ms-win-gdi-metafile-l1-1-0",                  "gdi32"),
    AS_ENT("ext-ms-win-gdi-path-l1-1-0",                      "gdi32"),
    AS_ENT("ext-ms-win-gdi-render-l1-1-0",                    "gdi32"),
    AS_ENT("ext-ms-win-gdi-rgn-l1-1-0",                       "gdi32"),
    AS_ENT("ext-ms-win-imm-l1-1-0",                           "imm32"),
    AS_ENT("ext-ms-win-ntuser-dialogbox-l1-1-0",              "user32"),
    AS_ENT("ext-ms-win-ntuser-draw-l1-1-0",                   "user32"),
    AS_ENT("ext-ms-win-ntuser-gui-l1-1-0",                    "user32"),
    AS_ENT("ext-ms-win-ntuser-keyboard-l1-1-0",               "user32"),
    AS_ENT("ext-ms-win-ntuser-menu-l1-1-0",                   "user32"),
    AS_ENT("ext-ms-win-ntuser-message-l1-1-0",                "user32"),
    AS_ENT("ext-ms-win-ntuser-misc-l1-1-0",                   "user32"),
    AS_ENT("ext-ms-win-ntuser-mouse-l1-1-0",                  "user32"),
    AS_ENT("ext-ms-win-ntuser-rectangle-ext-l1-1-0",          "user32"),
    AS_ENT("ext-ms-win-ntuser-server-l1-1-0",                 "user32"),
    AS_ENT("ext-ms-win-ntuser-synch-l1-1-0",                  "user32"),
    AS_ENT("ext-ms-win-ntuser-sysparams-ext-l1-1-0",          "user32"),
    AS_ENT("ext-ms-win-ntuser-uicontext-ext-l1-1-0",          "user32"),
    AS_ENT("ext-ms-win-ntuser-window-l1-1-0",                 "user32"),
    AS_ENT("ext-ms-win-ntuser-window-l1-1-1",                 "user32"),
    AS_ENT("ext-ms-win-ntuser-windowclass-l1-1-0",            "user32"),
    AS_ENT("ext-ms-win-ntuser-windowstation-l1-1-0",          "user32"),
    AS_ENT("ext-ms-win-ole32-bindctx-l1-1-0",                 "ole32"),
    AS_ENT("ext-ms-win-oleaut32-l1-1-0",                      "oleaut32"),
    AS_ENT("ext-ms-win-rtcore-ntuser-dc-access-l1-1-0",       "user32"),
    AS_ENT("ext-ms-win-rtcore-ntuser-dpi-l1-1-0",             "user32"),
    AS_ENT("ext-ms-win-rtcore-ntuser-window-ext-l1-1-0",      "user32"),
    AS_ENT("ext-ms-win-shell-shell32-l1-2-0",                 "shell32"),
    AS_ENT("ext-ms-win-uxtheme-themes-l1-1-0",                "uxtheme"),
    /* Known in-schema but unhosted extension contracts (ValueCount = 0) */
    AS_NONE("ext-ms-win-wer-reporting-l1-1-0"),
};
#undef AS_ENT
#undef AS_NONE

/* Match `lname` (lowercase, no ".dll") against apiset_schema by exact name or prefix before last '-'.
 * Returns pointer to matching entry, or nullptr if not explicitly listed. */
static const apiset_entry *apiset_schema_find(const char *lname)
{
    size_t len = strlen(lname);
    const char *dash = strrchr(lname, '-');
    size_t plen = dash ? (size_t)(dash - lname) : len;
    const apiset_entry *prefix_hit = nullptr;
    for (const auto &e : apiset_schema) {
        if (!strcmp(e.name, lname)) return &e;
        if (!prefix_hit && dash) {
            const char *ed = strrchr(e.name, '-');
            size_t eplen = ed ? (size_t)(ed - e.name) : strlen(e.name);
            if (eplen == plen && !memcmp(e.name, lname, plen)) prefix_hit = &e;
        }
    }
    return prefix_hit;
}

static bool apiset_lookup(const char *lname, const char **host, const char **host_dll)
{
    if (!lname) return false;
    bool is_api = !strncmp(lname, "api-ms-win-", 11);
    bool is_ext = !is_api && !strncmp(lname, "ext-ms-win-", 11);
    if (!is_api && !is_ext) return false;
    if (!contract_suffix(lname) || apiset_newer_than_reported(lname)) return false;
    if (const apiset_entry *e = apiset_schema_find(lname)) {
        if (!e->host) return false;
        if (host) *host = e->host;
        if (host_dll) *host_dll = e->host_dll;
        return true;
    }
    /* Prefix-based fallback for valid Windows 10 contracts not enumerated individually above. */
    auto set = [&](const char *h, const char *hd) -> bool {
        if (host) *host = h;
        if (host_dll) *host_dll = hd;
        return true;
    };
    if (is_api) {
        if (!strncmp(lname, "api-ms-win-crt-", 15))             return set("ucrtbase", "ucrtbase.dll");
        if (!strncmp(lname, "api-ms-win-core-com-", 20) ||
            !strncmp(lname, "api-ms-win-core-winrt-", 22) ||
            !strncmp(lname, "api-ms-win-ro-", 14))              return set("combase", "combase.dll");
        if (!strncmp(lname, "api-ms-win-core-kernel32-", 25))   return set("kernel32", "kernel32.dll");
        if (!strncmp(lname, "api-ms-win-core-shlwapi-", 24) ||
            !strncmp(lname, "api-ms-win-core-url-", 20) ||
            !strncmp(lname, "api-ms-win-shlwapi-", 19))         return set("shlwapi", "shlwapi.dll");
        if (!strncmp(lname, "api-ms-win-core-version", 23))     return set("version", "version.dll");
        if (!strncmp(lname, "api-ms-win-shcore-", 18))          return set("shcore", "shcore.dll");
        if (!strncmp(lname, "api-ms-win-shell-", 17))           return set("shell32", "shell32.dll");
        if (!strncmp(lname, "api-ms-win-ntuser-", 18) ||
            !strncmp(lname, "api-ms-win-rtcore-ntuser-", 25))   return set("user32", "user32.dll");
        if (!strncmp(lname, "api-ms-win-gdi-", 15))             return set("gdi32", "gdi32.dll");
        if (!strncmp(lname, "api-ms-win-ole32-", 17))           return set("ole32", "ole32.dll");
        if (!strncmp(lname, "api-ms-win-oleaut32-", 20))        return set("oleaut32", "oleaut32.dll");
        if (!strncmp(lname, "api-ms-win-rpc-", 15))             return set("rpcrt4", "rpcrt4.dll");
        if (!strncmp(lname, "api-ms-win-service-", 19))         return set("sechost", "sechost.dll");
        if (!strncmp(lname, "api-ms-win-security-base-", 25))   return set("kernelbase", "kernelbase.dll");
        if (!strncmp(lname, "api-ms-win-security-sddl-", 25) ||
            !strncmp(lname, "api-ms-win-security-credentials-", 32) ||
            !strncmp(lname, "api-ms-win-security-lsapolicy-", 30) ||
            !strncmp(lname, "api-ms-win-security-audit-", 26))  return set("sechost", "sechost.dll");
        if (!strncmp(lname, "api-ms-win-security-cryptoapi-", 30)) return set("cryptsp", "cryptsp.dll");
        if (!strncmp(lname, "api-ms-win-security-", 20))        return set("advapi32", "advapi32.dll");
        if (!strncmp(lname, "api-ms-win-eventing-provider-", 29)) return set("kernelbase", "kernelbase.dll");
        if (!strncmp(lname, "api-ms-win-eventing-", 20))        return set("sechost", "sechost.dll");
        if (!strncmp(lname, "api-ms-win-eventlog-", 20))        return set("advapi32", "advapi32.dll");
        if (!strncmp(lname, "api-ms-win-power-", 17))           return set("powrprof", "powrprof.dll");
        if (!strncmp(lname, "api-ms-win-devices-", 19))         return set("cfgmgr32", "cfgmgr32.dll");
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
        if (!strncmp(lname, "api-ms-win-dx-", 14))              return set("dxcore", "dxcore.dll");
        return set("kernelbase", "kernelbase.dll");
    }
    /* Extension contracts (ext-ms-win-*): only hosted families resolve; unhosted sets return false. */
    if (strstr(lname, "-ntuser-") || strstr(lname, "-user32-") || strstr(lname, "-kernel-user32")) return set("user32", "user32.dll");
    if (strstr(lname, "-gdi-"))      return set("gdi32", "gdi32.dll");
    if (strstr(lname, "-uxtheme-"))  return set("uxtheme", "uxtheme.dll");
    if (strstr(lname, "-dwmapi-"))   return set("dwmapi", "dwmapi.dll");
    if (strstr(lname, "-imm-"))      return set("imm32", "imm32.dll");
    if (strstr(lname, "-shcore-"))   return set("shcore", "shcore.dll");
    if (strstr(lname, "-shell-") || strstr(lname, "-shell32-")) return set("shell32", "shell32.dll");
    if (strstr(lname, "-shlwapi-"))  return set("shlwapi", "shlwapi.dll");
    if (strstr(lname, "-oleaut32-")) return set("oleaut32", "oleaut32.dll");
    if (strstr(lname, "-ole32-") || strstr(lname, "-ole-")) return set("ole32", "ole32.dll");
    if (strstr(lname, "-com-"))      return set("combase", "combase.dll");
    if (strstr(lname, "-dx-"))       return set("dxcore", "dxcore.dll");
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
    ULONG val_count = 0;
    for (const apiset_entry *e : uniq) if (e->host_dll) val_count++;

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
    uint8_t *base = (uint8_t *)tt_vm_map(NULL, aligned_sz, PROT_READ | PROT_WRITE, TT_VM_TOP_DOWN);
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

    ULONG vi = 0;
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
        entries[i].Flags = e->host_dll ? 1u /* API_SET_SCHEMA_ENTRY_FLAGS_SEALED */ : 0u;
        entries[i].NameOffset = noff;
        entries[i].NameLength = nlen;
        entries[i].HashedLength = (ULONG)(hchars * 2u);
        if (e->host_dll) {
            auto it = host_strs.find(e->host_dll);
            entries[i].ValueOffset = val_off + vi * (ULONG)sizeof(API_SET_VALUE_ENTRY_V6);
            entries[i].ValueCount = 1;
            values[vi].Flags = 0;
            values[vi].NameOffset = 0;
            values[vi].NameLength = 0;
            values[vi].ValueOffset = it->second.first;
            values[vi].ValueLength = it->second.second;
            vi++;
        } else {
            entries[i].ValueOffset = val_off + vi * (ULONG)sizeof(API_SET_VALUE_ENTRY_V6);
            entries[i].ValueCount = 0;
        }
        hashes[i].Hash = hash;
        hashes[i].Index = i;
    }

    std::sort(hashes, hashes + count, [](const API_SET_HASH_ENTRY_V6 &a, const API_SET_HASH_ENTRY_V6 &b) {
        return a.Hash < b.Hash || (a.Hash == b.Hash && a.Index < b.Index);
    });

    mprotect(base, aligned_sz, PROT_READ);
    tt_memory_register(base, aligned_sz, 0x02 /* PAGE_READONLY */, 0x40000 /* MEM_MAPPED */, base);
    *(void **)(tt_peb + PEB_ApiSetMap) = base;
}

/* Map a DLL name to the builtin "group" it is served from. API sets resolve to their host. A few builtins exist only
 * while something is installed (mscoree, gameinput, AMD's libraries): present = false names their group without
 * looking (they are their own group), for the scan of every table below. */
const char *tt_loader::builtin_group(const char *lname /* lowercase, no .dll */, bool present)
{
    /* msvcrt.dll (and the old msvcrt20/msvcrt40 OS names), the UCRT: OS components. msvcr70/msvcr71: Microsoft never
     * shipped a redistributable installer for these (programs carried them), so no native runtime can be installed and
     * the builtin stays their fallback. msvcr80..msvcr120 are the VC++ 2005-2013 redistributables' (src/redist.cpp): no
     * builtin, the program waits for the install. */
    if (!strncmp(lname, "api-ms-win-crt-", 15) || !strcmp(lname, "ucrtbase") || !strncmp(lname, "msvcrt", 6) ||
        !strcmp(lname, "msvcr70") || !strcmp(lname, "msvcr71"))
        return "msvcrt";
    if (!strncmp(lname, "api-ms-win-", 11) || !strncmp(lname, "ext-ms-win-", 11)) {
        if (apiset_newer_than_reported(lname)) return NULL;
        if (!strncmp(lname, "api-ms-win-power-", 17)) return "powrprof";
        /* API sets whose host lives in the user32 group: user, GDI, shell, COM and the
         * "downlevel" sets named after user32/shell32/shlwapi/ole32/oleaut32 */
        static const char *const user_sets[] = { "-ntuser-", "-gdi-", "-shell-", "-shcore-", "-shlwapi-", "-com-",
            "-ole32-", "-oleaut32-", "-uxtheme-", "-dwmapi-", "-user32-", "-shell32-", "-ole-", "-imm-", "-dx-", "-kernel-user32" };
        for (const char *u : user_sets) if (strstr(lname, u)) return "user32";
        return "kernel32";
    }
    if (!strncmp(lname, "xinput", 6)) return "user32";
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
    if (!strcmp(lname, "gdiplus")) return "user32";
    if (!strcmp(lname, "xaudio2_8") || !strcmp(lname, "xaudio2_9") || !strcmp(lname, "xaudio2_9redist") ||
        !strcmp(lname, "hrtfapo")) return "user32";   /* src/xaudio2.cpp, src/xaudio2_hrtf.cpp */
    for (const auto &b : builtins) if (!strcmp(lname, b.name)) return b.group;
    return NULL;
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
        char m = eq && eq + 1 < ge ? (char)tolower((unsigned char)eq[1]) : 0;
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

void tt_loader::base_name_lower(const char *in, char *out, size_t outsz, bool strip_ext)
{
    const char *p = in, *s;
    for (s = in; *s; s++) if (*s == '\\' || *s == '/') p = s + 1;
    size_t i = 0;
    for (; *p && i + 1 < outsz; p++) out[i++] = (char)tolower((unsigned char)*p);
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
    uint64_t h = 1469598103934665603ull;
    for (const char *c = lname; *c; c++) { h ^= (unsigned char)*c; h *= 1099511628211ull; }
    h ^= '!'; h *= 1099511628211ull;
    for (const char *c = func; *c; c++) { h ^= (unsigned char)*c; h *= 1099511628211ull; }
    return h;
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
    void *fn = builtin_lookup_name("user32", t);
    return fn ? fn : builtin_lookup_name("kernel32", t);
}
/* Every Nt[A-Z]* system call in ntdll has an identical Zw* alias on Windows; only the pure user-mode
 * helpers NtCurrentTeb and NtGetTickCount (and non-syscall Ntdll* window procs) do not. */
bool tt_loader::ntdll_has_zw_alias(const char *nt_name)
{
    return nt_name && nt_name[0] == 'N' && nt_name[1] == 't' && nt_name[2] >= 'A' && nt_name[2] <= 'Z' &&
           strcmp(nt_name, "NtCurrentTeb") && strcmp(nt_name, "NtGetTickCount");
}
static void *builtin_lookup_uncached(const char *dll, const char *lname, const char *func)
{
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
    /* wine_get_version (and _build_id) only in EOS Easy Anti-Cheat's bootstrapper and the processes it starts (proton_ntdll.cpp,
     * anticheat.cpp tt_anticheat_eos_process; DECISIONS 19, 33) */
    if (!fn && !strcmp(lname, "ntdll") && !strncmp(func, "wine_get_", 9)) {   /* _version, _build_id */
        extern bool tt_anticheat_eos_process(void);
        extern void *tt_anticheat_wine_export(const char *name);
        if (tt_anticheat_eos_process()) fn = tt_anticheat_wine_export(func);
    }
    /* kernelbase (Windows 8+) also exports the shlwapi path/string and user32 character functions,
     * which Titania keeps in the user32 group */
    if (!fn && !strcmp(lname, "kernelbase") && func[0] != '#') fn = builtin_lookup_name("shlwapi", func);
    /* ntdll also exports a C-runtime subset (_vsnprintf, memcpy, _wcsicmp, ...): the msvcrt implementations */
    if (!fn && !strcmp(lname, "ntdll") && (func[0] == '_' || (func[0] >= 'a' && func[0] <= 'z'))) fn = builtin_lookup_name("msvcrt", func);
    /* combase (Windows 8+) holds COM (ole32, user32 group) and the WinRT runtime (Ro*, Windows*String: kernel32 group) */
    if (!fn && !strcmp(lname, "combase") && func[0] != '#') fn = builtin_lookup_name("kernel32", func);
    /* the UCRT's "_o_" exports (api-ms-win-crt-private, ucrtbase) are the plain functions under another
     * name: _o_malloc is malloc (Steam's binaries import them) */
    if (!fn && !strncmp(func, "_o_", 3) && func[3] && (!strcmp(lname, "ucrtbase") || !strncmp(lname, "api-ms-win-crt-", 15)))
        fn = builtin_lookup_name(dll, func + 3);
    bool shlwapi = !strcmp(lname, "shlwapi");
    if (!fn && shlwapi && func[0] != '#') fn = shlwapi_wrap_alias(func);
    if (fn || func[0] != '#') return fn;
    const char *name = ordinal_name(lname, func);
    if (!name) return NULL;
    fn = builtin_lookup_name(dll, name);
    return fn || !shlwapi ? fn : shlwapi_wrap_alias(name);
}
/* IsApiSetImplemented: an API contract set Titania hosts. Delegates to apiset_resolve_host so
 * IsApiSetImplemented, ApiSetQueryApiSetPresence(Ex), LoadLibrary, and PEB->ApiSetMap stay consistent. */
static WINAPI BOOL tt_IsApiSetImplemented(const char *name)
{
    if (!name) return FALSE;
    char lname[128];
    base_name_lower(name, lname, sizeof lname, true);
    return apiset_resolve_host(lname) != nullptr;
}
/* ntdll's API set queries (Windows 8.1+), IsApiSetImplemented's answer for a counted UTF-16 name. Ex also says
 * whether the name is in the schema (the sets of Windows 10 19045: every api-/ext- contract name but the newer
 * ones); a name that is no contract name is ST_INVALID_PARAMETER there, not present for the plain call. */
constexpr NTSTATUS ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D;
static bool apiset_name(const UNICODE_STRING *ns, char *out, size_t outsz)
{
    if (!ns || !ns->Buffer) return false;
    size_t n = ns->Length / sizeof(WCHAR);
    if (n == 0 || n >= outsz) return false;
    for (size_t i = 0; i < n; i++) { if (ns->Buffer[i] >= 0x80) return false; out[i] = (char)ns->Buffer[i]; }
    out[n] = 0;
    return true;
}
static WINAPI NTSTATUS tt_ApiSetQueryApiSetPresence(const UNICODE_STRING *ns, BOOLEAN *present)
{
    char name[128];
    if (!present) return ST_INVALID_PARAMETER;
    *present = apiset_name(ns, name, sizeof name) && tt_IsApiSetImplemented(name);
    return STATUS_SUCCESS;
}
static WINAPI NTSTATUS tt_ApiSetQueryApiSetPresenceEx(const UNICODE_STRING *ns, BOOLEAN *in_schema, BOOLEAN *present)
{
    char name[128], lname[128];
    if (!in_schema || !present) return ST_INVALID_PARAMETER;
    if (!apiset_name(ns, name, sizeof name)) return ST_INVALID_PARAMETER;
    base_name_lower(name, lname, sizeof lname, true);
    if ((strncmp(lname, "api-", 4) && strncmp(lname, "ext-", 4)) || !contract_suffix(lname)) return ST_INVALID_PARAMETER;
    *in_schema = !apiset_newer_than_reported(lname);
    *present = tt_IsApiSetImplemented(name);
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
void *tt_builtin_lookup(const char *dll, const char *func)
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
            e->h = h; e->fn = fn;
            memcpy(e->key, lname, ln); e->key[ln] = '!'; memcpy(e->key + ln + 1, func, fl + 1);
            __atomic_store_n(&lookup_tab[i & (LOOKUP_SLOTS - 1)], e, __ATOMIC_RELEASE);
            lookup_count++;
        }
    }
    pthread_mutex_unlock(&lookup_memo_lock);
    return fn;
}
/* builtin export tables are fixed after the constructors ran (exceptions: ntdll's unnamed_register in
 * tt_syscall_init, and win32u's table registered from a constructor and filled lazily in tt_win32u_init
 * before win32u is ever looked up): lookups (misses too) are memoised.
 * The scan below is linear over every table of a group; GetProcAddress on a builtin cost ~25 us,
 * and games call it per frame (Godot probes hid.dll every other frame). */
static void *builtin_lookup_scan(const char *dll, const char *func);
static std::unordered_map<std::string, void *> builtin_memo;
static pthread_mutex_t builtin_memo_lock = PTHREAD_MUTEX_INITIALIZER;
static void *builtin_lookup_name(const char *dll, const char *func)
{
    std::string key = dll; key += '!'; key += func;
    pthread_mutex_lock(&builtin_memo_lock);
    auto it = builtin_memo.find(key);
    if (it != builtin_memo.end()) { void *fn = it->second; pthread_mutex_unlock(&builtin_memo_lock); return fn; }
    pthread_mutex_unlock(&builtin_memo_lock);
    void *fn = builtin_lookup_scan(dll, func);
    pthread_mutex_lock(&builtin_memo_lock);
    builtin_memo.emplace(std::move(key), fn);
    pthread_mutex_unlock(&builtin_memo_lock);
    return fn;
}
static void *builtin_lookup_scan(const char *dll, const char *func)
{
    char lname[64];
    base_name_lower(dll, lname, sizeof lname, true);
    if (!strncmp(lname, "xinput", 6)) lname[6] = 0;   /* xinput1_1 ... xinput1_4, xinput9_1_0 share one table */
    const char *group = builtin_group(lname);
    /* an ordinal ("#N") belongs to one DLL: a group shares names, never ordinals (bug: oleaut32 #4,
     * SysAllocStringLen, resolved to xapofx's #1 CreateFX through the user32 group, and 7-Zip and
     * Python's extension modules crashed) */
    bool ord = func[0] == '#';
    if (hidden_export(func)) return NULL;
    /* the DLL's own tables first, then its group host's: two DLLs of a group may export one name, each
     * its own object (bug: which one a DLL got depended on constructor (link) order) */
    /* The UCRT (ucrtbase and its api-ms-win-crt-* sets) shares msvcrt's tables; where it behaves
     * differently from msvcrt.dll under the same name (strftime's C99 conversions,
     * strtod's hex floats, _stat on "dir\"), a table named "ucrtbase" holds its version. */
    const char *own = !strncmp(lname, "api-ms-win-crt-", 15) ? "ucrtbase" : lname;
    for (tt_export_table *t = export_tables; t; t = t->next) {
        if (strcmp(t->dll, own)) continue;
        for (size_t i = 0; i < t->count; i++)
            if (!strcmp(t->exports[i].name, func)) return t->exports[i].fn;
    }
    if (group && !ord && strcmp(group, lname))
        for (tt_export_table *t = export_tables; t; t = t->next) {
            if (strcmp(t->dll, group)) continue;
            for (size_t i = 0; i < t->count; i++)
                if (!strcmp(t->exports[i].name, func)) return t->exports[i].fn;
        }
    /* group fallback: search every table of the group (kernel32 functions living in ntdll etc.). Without looking
     * whether a conditional builtin is installed: it is its own group, and `group` was asked with the check (bug: a
     * file system walk for GameInputRedist.dll, about 20 system calls, for every table scan while GameInput was not
     * installed; under EOS Easy Anti-Cheat's tracing the game's start took so long that the anti-cheat gave up) */
    if (group && !ord)
        for (tt_export_table *t = export_tables; t; t = t->next) {
            const char *tg = builtin_group(t->dll, false);
            if (!tg || strcmp(tg, group)) continue;
            for (size_t i = 0; i < t->count; i++)
                if (!strcmp(t->exports[i].name, func)) return t->exports[i].fn;
        }
    return NULL;
}

/* `titania --check-exports` (make check): a name two builtin tables export for the same DLL with
 * different functions resolves by constructor order, i.e. by link order (bug: msvcrt _difftime64 and
 * _localtime{32,64}_s in msvcrt.cpp and msvcrt_extra.cpp). A DLL's own tables are searched before
 * its group host's, so the same name in a member DLL and its host is an override, not a duplicate. */
int tt_check_exports(void)
{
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
    if (!dups) printf("no duplicate exports\n");
    return dups ? 1 : 0;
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
/* the stub kind of dll!func; an API set or forwarded builtin takes the kind every DLL exporting the name agrees on */
static stub_kind stub_return_kind(const char *dll, const char *func)
{
    char lname[64], key[160];
    tt_loader::base_name_lower(dll, lname, sizeof lname, true);
    snprintf(key, sizeof key, "%s!%s", lname, func);
    int k = stub_return_find(key);
    if (k >= 0) return (stub_kind)k;
    if (!stub_fallback_allowed(lname, nullptr)) return STUB_UNKNOWN;
    for (const auto &e : stub_returns) {   /* (once per stub, at load) */
        const char *bang = strchr(e.name, '!');
        if (strcmp(bang + 1, func)) continue;
        if (k >= 0 && k != e.kind) return STUB_UNKNOWN;
        k = e.kind;
    }
    return k >= 0 ? (stub_kind)k : STUB_UNKNOWN;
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
/* S2: the stubs are never writable and executable at once. A pool is a memfd mapped read-execute; a stub is written
 * through a writable mapping of just its page, unmapped right after (stubs are added while others run, so the pool
 * cannot be flipped RW and back; and no writable alias of live code stays around, review 141 L4). Without memfd (a
 * seccomp filter, an old kernel) each stub gets a page of its own, written and then made read-execute. NULL when no
 * memory is left (the import then fails, review 141 L5). */
#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif
void *tt_loader::make_stub(const char *dll, const char *func)
{
    static uint8_t *pool; static size_t used, cap;
    static int pool_fd = -1;
    static bool no_memfd;
    tt::ScopedLock l(tt_loader_lock);
    static bool strict_read;
    if (!strict_read) { stub_strict = getenv("TITANIA_STRICT") != NULL; strict_read = true; }
    uint8_t *p, *w;
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    if (!no_memfd && (!pool || used + 32 > cap)) {
        size_t n = 1 << 16;
        /* MFD_NOEXEC_SEAL (no execve of it; mapping it executable still works): needed under vm.memfd_noexec=2;
         * kernels before 6.3 refuse the flag */
        int fd = memfd_create("titania-stubs", MFD_CLOEXEC | MFD_NOEXEC_SEAL);
        if (fd < 0 && errno == EINVAL) fd = memfd_create("titania-stubs", MFD_CLOEXEC);
        void *x = MAP_FAILED;
        if (fd >= 0 && !ftruncate(fd, (off_t)n)) x = mmap(NULL, n, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0);
        if (x == MAP_FAILED) { if (fd >= 0) close(fd); no_memfd = true; }
        else {
            if (pool_fd >= 0) close(pool_fd);   /* (the full pool stays mapped: its stubs are in use) */
            pool = (uint8_t *)x; pool_fd = fd; cap = n; used = 0;
            tt_vm_hide_range(pool, cap);
        }
    }
    uint8_t *wpage = NULL;
    if (!no_memfd) {
        size_t off = used & ~(page - 1);
        void *m = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_SHARED, pool_fd, (off_t)off);
        if (m == MAP_FAILED) { tt_log("unimplemented import %s!%s: no memory for its stub\n", dll, func); return NULL; }
        wpage = (uint8_t *)m;
        p = pool + used; w = wpage + (used - off); used += 32;
    } else {
        void *m = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED) { tt_log("unimplemented import %s!%s: no memory for its stub\n", dll, func); return NULL; }
        p = w = (uint8_t *)m;
    }
    stub_info *si = ((stub_info*)calloc(1, sizeof *si));
    if (!si) { munmap(no_memfd ? p : wpage, page); return NULL; }   /* (a pool slot is lost) */
    snprintf(si->dll, sizeof si->dll, "%s", dll);
    snprintf(si->func, sizeof si->func, "%s", func);
    si->kind = stub_return_kind(dll, func);
    void *target = (void *)tt_unimplemented;
#ifdef __x86_64__
    /* movabs rcx, si ; movabs rax, tt_unimplemented ; jmp rax */
    w[0] = 0x48; w[1] = 0xB9; memcpy(w + 2, &si, 8);
    w[10] = 0x48; w[11] = 0xB8; memcpy(w + 12, &target, 8);
    w[20] = 0xFF; w[21] = 0xE0;
#else
    /* push si ; mov eax, tt_unimplemented (stdcall: pops si) ; call eax ; ret N
     * N: the stdcall argument bytes of the real function (src/stub_args.inc, from Wine's specs);
     * unknown functions (cdecl, ordinals) return without popping */
    uint16_t pop = stub_arg_bytes(dll, func);
    w[0] = 0x68; memcpy(w + 1, &si, 4);
    w[5] = 0xB8; memcpy(w + 6, &target, 4);
    w[10] = 0xFF; w[11] = 0xD0;
    if (pop) { w[12] = 0xC2; memcpy(w + 13, &pop, 2); }
    else w[12] = 0xC3;
#endif
    if (!no_memfd) munmap(wpage, page);
    else if (mprotect(p, page, PROT_READ | PROT_EXEC)) { munmap(p, page); free(si); return NULL; }
    else tt_vm_hide_range(p, page);
    return p;
}

