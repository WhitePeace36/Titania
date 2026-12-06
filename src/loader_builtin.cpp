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
    { "synchronization", "kernel32" }, { "powrprof", "kernel32" }, { "version", "kernel32" }, { "psapi", "kernel32" },
    { "userenv", "kernel32" }, { "pdh", "kernel32" }, { "loadperf", "loadperf" }, { "wmi", "kernel32" }, { "tdh", "tdh" }, { "fltlib", "fltlib" }, { "cfgmgr32", "kernel32" }, { "netapi32", "kernel32" },
    { "dsrole", "kernel32" }, { "netutils", "kernel32" }, { "wkscli", "kernel32" }, { "srvcli", "srvcli" },
    { "mpr", "mpr" }, { "dnsapi", "kernel32" }, { "wldap32", "kernel32" }, { "wtsapi32", "kernel32" },
    /* security and crypto */
    { "bcrypt", "kernel32" }, { "bcryptprimitives", "kernel32" }, { "ncrypt", "kernel32" }, { "crypt32", "kernel32" },
    { "secur32", "kernel32" }, { "credui", "credui" }, { "cryptui", "cryptui" }, { "cryptnet", "kernel32" }, { "softpub", "kernel32" }, { "cryptdlg", "kernel32" }, { "cryptxml", "cryptxml" }, { "msasn1", "msasn1" }, { "mssign32", "mssign32" }, { "dhcpcsvc", "dhcpcsvc" }, { "dhcpcsvc6", "dhcpcsvc6" }, { "dxva2", "kernel32" }, { "esent", "kernel32" }, { "wevtapi", "kernel32" }, { "sspicli", "kernel32" }, { "security", "kernel32" }, { "schannel", "kernel32" }, { "ktmw32", "kernel32" }, { "mscms", "kernel32" }, { "wintrust", "kernel32" }, { "winscard", "winscard" },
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
    { "comctl32", "user32" }, { "comdlg32", "user32" }, { "oledlg", "user32" }, { "msimg32", "user32" }, { "usp10", "user32" }, { "propsys", "user32" }, { "mfplat", "user32" }, { "mfreadwrite", "user32" }, { "wmvcore", "user32" }, { "mf", "user32" }, { "evr", "user32" }, { "mfmediaengine", "user32" }, { "mfplay", "mfplay" }, { "mfsrcsnk", "mfsrcsnk" }, { "rtworkq", "user32" },
    { "winspool.drv", "user32" }, { "winspool", "user32" }, { "dwrite", "user32" }, { "d2d1", "user32" }, { "dcomp", "user32" }, { "windowscodecs", "user32" }, { "windowscodecsext", "windowscodecsext" },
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
/* IsApiSetImplemented: an API contract set Titania hosts. Core sets (api-ms-win-*) are on every Windows and
 * all map to a builtin; extension sets (ext-ms-win-*) may be absent on Windows too, and only the ones
 * the user32 group hosts (user, GDI, shell, COM) are implemented here: programs that check skip the rest. */
/* a contract name's version suffix "-l<digit>" (not the "-l" of "-libraryloader", "-localization", "-legacy"); bug: the
 * first "-l" was taken, so those sets were "no contract name" */
static const char *contract_suffix(const char *lname)
{
    for (const char *p = lname; (p = strstr(p, "-l")); p++) if (isdigit((unsigned char)p[2])) return p;
    return nullptr;
}
static WINAPI BOOL tt_IsApiSetImplemented(const char *name)
{
    if (!name) return FALSE;
    char lname[128];
    base_name_lower(name, lname, sizeof lname, true);
    if (!contract_suffix(lname)) return FALSE;   /* not a contract name */
    if (!strncmp(lname, "api-ms-win-", 11)) return builtin_group(lname) != NULL;
    if (!strncmp(lname, "ext-ms-win-", 11)) { const char *g = builtin_group(lname); return g && !strcmp(g, "user32"); }
    return FALSE;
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

