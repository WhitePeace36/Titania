/*
 * PE32+ loader: maps x86-64 PE images in-process, applies relocations, resolves imports
 * against native PE DLLs or Titania builtins, handles static TLS, exports, forwarders,
 * and maintains PEB->Ldr lists for code that walks them.
 */
#include "titania.h"
#include <sys/mman.h>
#include <sys/syscall.h>
#include <linux/futex.h>
#include <limits.h>
#include <string>
#include <vector>
#include <unordered_map>
#include <algorithm>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <fcntl.h>
#include <unistd.h>
#include <strings.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <wctype.h>

#pragma pack(push, 1)
typedef struct { WORD e_magic; WORD pad[29]; LONG e_lfanew; } IMAGE_DOS_HEADER;
typedef struct { WORD Machine, NumberOfSections; DWORD TimeDateStamp, PointerToSymbolTable, NumberOfSymbols; WORD SizeOfOptionalHeader, Characteristics; } IMAGE_FILE_HEADER;
typedef struct { DWORD VirtualAddress, Size; } IMAGE_DATA_DIRECTORY;
/* the headers of this runtime's architecture: PE32+ on x64, PE32 in the 32-bit runtime */
#ifdef __x86_64__
typedef ULONGLONG PE_ULONG_PTR;
#define PE_MACHINE 0x8664
#define PE_MAGIC   0x20B
typedef struct {
    WORD Magic; BYTE MajorLinkerVersion, MinorLinkerVersion;
    DWORD SizeOfCode, SizeOfInitializedData, SizeOfUninitializedData, AddressOfEntryPoint, BaseOfCode;
    ULONGLONG ImageBase; DWORD SectionAlignment, FileAlignment;
    WORD MajorOperatingSystemVersion, MinorOperatingSystemVersion, MajorImageVersion, MinorImageVersion, MajorSubsystemVersion, MinorSubsystemVersion;
    DWORD Win32VersionValue, SizeOfImage, SizeOfHeaders, CheckSum; WORD Subsystem, DllCharacteristics;
    ULONGLONG SizeOfStackReserve, SizeOfStackCommit, SizeOfHeapReserve, SizeOfHeapCommit;
    DWORD LoaderFlags, NumberOfRvaAndSizes; IMAGE_DATA_DIRECTORY DataDirectory[16];
} IMAGE_OPTIONAL_HEADER_N;
#else
typedef DWORD PE_ULONG_PTR;
#define PE_MACHINE 0x14C
#define PE_MAGIC   0x10B
typedef struct {
    WORD Magic; BYTE MajorLinkerVersion, MinorLinkerVersion;
    DWORD SizeOfCode, SizeOfInitializedData, SizeOfUninitializedData, AddressOfEntryPoint, BaseOfCode, BaseOfData;
    DWORD ImageBase; DWORD SectionAlignment, FileAlignment;
    WORD MajorOperatingSystemVersion, MinorOperatingSystemVersion, MajorImageVersion, MinorImageVersion, MajorSubsystemVersion, MinorSubsystemVersion;
    DWORD Win32VersionValue, SizeOfImage, SizeOfHeaders, CheckSum; WORD Subsystem, DllCharacteristics;
    DWORD SizeOfStackReserve, SizeOfStackCommit, SizeOfHeapReserve, SizeOfHeapCommit;
    DWORD LoaderFlags, NumberOfRvaAndSizes; IMAGE_DATA_DIRECTORY DataDirectory[16];
} IMAGE_OPTIONAL_HEADER_N;
#endif
typedef struct { DWORD Signature; IMAGE_FILE_HEADER FileHeader; IMAGE_OPTIONAL_HEADER_N OptionalHeader; } IMAGE_NT_HEADERS_N;
typedef struct { BYTE Name[8]; DWORD VirtualSize, VirtualAddress, SizeOfRawData, PointerToRawData, PointerToRelocations, PointerToLinenumbers; WORD NumberOfRelocations, NumberOfLinenumbers; DWORD Characteristics; } IMAGE_SECTION_HEADER;
typedef struct { DWORD OriginalFirstThunk, TimeDateStamp, ForwarderChain, Name, FirstThunk; } IMAGE_IMPORT_DESCRIPTOR;
typedef struct { DWORD Characteristics, TimeDateStamp; WORD MajorVersion, MinorVersion; DWORD Name, Base, NumberOfFunctions, NumberOfNames, AddressOfFunctions, AddressOfNames, AddressOfNameOrdinals; } IMAGE_EXPORT_DIRECTORY;
typedef struct { PE_ULONG_PTR StartAddressOfRawData, EndAddressOfRawData, AddressOfIndex, AddressOfCallBacks; DWORD SizeOfZeroFill, Characteristics; } IMAGE_TLS_DIRECTORY_N;
#pragma pack(pop)

#define DIR_EXPORT 0
#define DIR_IMPORT 1
#define DIR_EXCEPTION 3
#define DIR_BASERELOC 5
#define DIR_TLS 9
#define SCN_MEM_EXECUTE 0x20000000
#define SCN_MEM_READ    0x40000000
#define SCN_MEM_WRITE   0x80000000
#define DLL_PROCESS_DETACH 0
#define DLL_PROCESS_ATTACH 1
#define DLL_THREAD_ATTACH  2
#define DLL_THREAD_DETACH  3

typedef BOOL (WINAPI *dllmain_t)(HINSTANCE, DWORD, LPVOID);
typedef void (WINAPI *tls_cb_t)(PVOID, DWORD, PVOID);

tt_module *tt_modules, *tt_main_module;
unsigned tt_modlist_epoch, tt_modlist_readers[2];
pthread_mutex_t tt_loader_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
static bool processes_attached;   /* tt_process_attach_all has run (the program runs) */
static tt_export_table *export_tables;
static tt_module *tls_modules[64];
static int tls_module_count;
static PEB_LDR_DATA *ldr_data;
char *tt_dll_path;   /* TITANIA_DLL_PATH */

/* ------------------------------------------------------------------ builtin registry */

void tt_register_exports(tt_export_table *t) { t->next = export_tables; export_tables = t; }
/* The test hooks (the Titania* exports of kernel32, user32, dwmapi, ole32, imm32, dcomp) exist only with
 * TITANIA_TEST_HOOKS=1: otherwise GetProcAddress and imports do not resolve them and no export directory or
 * symbol lookup lists them; a normal process shows no runtime-specific exports to an anti-cheat scan (DECISIONS 35).
 * Read once before the other constructors: the export directory may be built in a SIGSEGV handler (no getenv). */
static bool test_hooks;
__attribute__((constructor(101))) static void read_test_hooks(void) { const char *e = getenv("TITANIA_TEST_HOOKS"); test_hooks = e && e[0] == '1'; }
static bool hidden_export(const char *n) { return !test_hooks && !strncmp(n, "Titania", 7); }
/* the builtin export at exactly this address (dbghelp symbols for builtin functions) */
const char *tt_builtin_symbol(const void *addr, const char **dll)
{
    if (!addr) return nullptr;
    for (tt_export_table *t = export_tables; t; t = t->next)
        for (size_t i = 0; i < t->count; i++)
            if (t->exports[i].fn == addr && t->exports[i].name[0] != '#' && !hidden_export(t->exports[i].name)) { if (dll) *dll = t->dll; return t->exports[i].name; }
    return nullptr;
}

/* Builtin DLLs: always provided by Titania, never loaded from disk. Others (d3d11, dxgi, d3d12,
 * d3dcompiler_47, ...) prefer a native PE file when one is found. Each builtin is served from a group
 * of export tables; functions are looked up in the DLL's own table first, then in its group (so
 * psapi!GetModuleBaseNameA finds kernel32's implementation). API sets resolve to their host. */
static const struct { const char *name; const char *group; } builtins[] = {
    /* core */
    { "kernel32", "kernel32" }, { "kernelbase", "kernel32" }, { "ntdll", "kernel32" }, { "advapi32", "kernel32" },
    { "synchronization", "kernel32" }, { "powrprof", "kernel32" }, { "version", "kernel32" }, { "psapi", "kernel32" },
    { "userenv", "kernel32" }, { "pdh", "kernel32" }, { "cfgmgr32", "kernel32" }, { "netapi32", "kernel32" },
    { "mpr", "kernel32" }, { "dnsapi", "kernel32" }, { "wldap32", "kernel32" }, { "wtsapi32", "kernel32" },
    /* security and crypto */
    { "bcrypt", "kernel32" }, { "bcryptprimitives", "kernel32" }, { "ncrypt", "kernel32" }, { "crypt32", "kernel32" },
    { "secur32", "kernel32" }, { "credui", "kernel32" }, { "cryptui", "kernel32" }, { "dhcpcsvc", "kernel32" }, { "dxva2", "kernel32" }, { "esent", "kernel32" }, { "wevtapi", "kernel32" }, { "sspicli", "kernel32" }, { "security", "kernel32" }, { "schannel", "kernel32" }, { "ktmw32", "kernel32" }, { "mscms", "kernel32" }, { "wintrust", "kernel32" }, { "winscard", "kernel32" },
    /* C runtime */
    { "msvcrt", "msvcrt" },
    /* windowing, shell, COM */
    { "user32", "user32" }, { "gdi32", "user32" }, { "imm32", "user32" }, { "dwmapi", "user32" }, { "uxtheme", "user32" },
    { "shcore", "user32" }, { "shell32", "user32" }, { "shfolder", "user32" }, { "combase", "user32" }, { "shlwapi", "user32" }, { "ole32", "user32" }, { "oleaut32", "user32" },
    { "comctl32", "user32" }, { "comdlg32", "user32" }, { "oledlg", "user32" }, { "msimg32", "user32" }, { "usp10", "user32" }, { "propsys", "user32" }, { "mfplat", "user32" }, { "mfreadwrite", "user32" }, { "wmvcore", "user32" }, { "mf", "user32" }, { "evr", "user32" }, { "mfmediaengine", "user32" },
    { "winspool.drv", "user32" }, { "winspool", "user32" }, { "dwrite", "user32" }, { "d2d1", "user32" }, { "dcomp", "user32" }, { "windowscodecs", "user32" },
    { "uiautomationcore", "user32" }, { "oleacc", "user32" }, { "setupapi", "user32" }, { "advpack", "user32" }, { "sfc", "user32" }, { "newdev", "user32" }, { "dbghelp", "user32" }, { "imagehlp", "user32" }, { "msi", "user32" }, { "cabinet", "kernel32" },
    /* RichEdit (src/richedit.cpp): loading one registers its window classes */
    { "riched20", "user32" }, { "riched32", "user32" }, { "msftedit", "user32" },
    { "opengl32", "user32" }, { "d3d10", "user32" }, { "d3d10_1", "user32" },
    /* media and input */
    { "winmm", "user32" }, { "mmdevapi", "user32" }, { "avrt", "user32" }, { "httpapi", "user32" }, { "msacm32", "user32" }, { "dsound", "user32" }, { "quartz", "user32" }, { "qedit", "user32" }, { "hid", "user32" }, { "winusb", "user32" }, { "xinput1_1", "user32" },
    { "xinput1_2", "user32" }, { "xinput1_3", "user32" }, { "xinput1_4", "user32" }, { "xinput9_1_0", "user32" },
    /* network and web */
    { "ws2_32", "user32" }, { "wsock32", "user32" }, { "mswsock", "user32" }, { "iphlpapi", "user32" }, { "sensapi", "user32" }, { "qwave", "user32" }, { "winhttp", "user32" },
    { "wininet", "user32" }, { "urlmon", "user32" }, { "rpcrt4", "user32" },
    /* XML */
    { "xmllite", "user32" }, { "msxml3", "user32" }, { "msxml6", "user32" }, { "taskschd", "user32" },
    /* directory services (src/activeds.cpp) */
    { "activeds", "user32" },
    { "lz32", "kernel32" }, { "icu", "kernel32" }, { "icuuc", "kernel32" }, { "icuin", "kernel32" }, { "normaliz", "kernel32" },
    /* graphics bridge */
    { "vulkan-1", "vulkan-1" }, { "winevulkan", "vulkan-1" },
};

/* listed DLLs never load from disk; ucrtbase/msvcr* and API sets are served by builtin_group() */
static bool is_builtin_only(const char *lname)
{
    for (const auto &b : builtins) if (!strcmp(lname, b.name)) return true;
    return false;
}

/* API sets that first shipped after the Windows 10 22H2 (19045) Titania reports: absent, as there. Programs check
 * for them (IsApiSetImplemented, ApiSetQueryApiSetPresence, a delay load) and take their Windows 10 path; the
 * DirectStorage runtime used to find the IoRing set "present", load it and die on QueryIoRingCapabilities. */
static bool apiset_newer_than_reported(const char *lname)
{
    return !strncmp(lname, "api-ms-win-core-ioring-", 23);   /* IoRing: Windows 11 (22000) */
}

/* Map a DLL name to the builtin "group" it is served from. API sets resolve to their host. A few builtins exist only
 * while something is installed (mscoree, gameinput, AMD's libraries): present = false names their group without
 * looking (they are their own group), for the scan of every table below. */
static const char *builtin_group(const char *lname /* lowercase, no .dll */, bool present = true)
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
    if (!strcmp(lname, "mscoree")) { extern bool tt_mscoree_present(void); return !present || tt_mscoree_present() ? "mscoree" : NULL; }
    /* AMD's driver libraries (src/amd_*.cpp). AGS (amd_ags_x64 / amd_ags_x86, shipped by games) is always the
     * builtin: see tt_load_library. ADL (atiadlxx, atiadlxy: one table) and the D3D12 driver extension library
     * amdxc64 exist only where an AMD GPU is, as on Windows, where AMD's driver installs them */
    if (!strcmp(lname, TT_64 ? "amd_ags_x64" : "amd_ags_x86")) return TT_64 ? "amd_ags_x64" : "amd_ags_x86";
    if (!strcmp(lname, "atiadlxx") || !strcmp(lname, "atiadlxy") || (TT_64 && !strcmp(lname, "amdxc64"))) {
        extern bool tt_amd_gpu_installed(void);
        return !present || tt_amd_gpu_installed() ? (strncmp(lname, "ati", 3) ? "amdxc64" : "atiadlxx") : NULL;
    }
    /* GameInput's v0 DLL (src/gameinput.cpp): likewise only while Microsoft's GameInput redistributable is installed */
    if (!strcmp(lname, "gameinput")) { extern bool tt_gameinput_present(void); return !present || tt_gameinput_present() ? "gameinput" : NULL; }
    /* fallback builtins: a native copy (next to the program, TITANIA_DLL_PATH, the prefix) wins. Only names Windows
     * itself has: those of Microsoft's redistributables (d3dcompiler_33..43, XAudio2 2.0-2.7, X3DAudio 1.x, XAPOFX 1.x of
     * the DirectX runtime; vcruntime140/msvcp140 of the VC++ runtime) have no builtin, src/redist.cpp installs them. */
    if (!strcmp(lname, "d3dcompiler_47") || !strcmp(lname, "d3dcompiler_46")) return "d3dcompiler";
    if (!strcmp(lname, "dinput8") || !strcmp(lname, "dinput")) return "dinput8";   /* mod loaders ship proxy dinput8.dll files */
    /* DirectDraw (src/ddraw.cpp): a native ddraw.dll (d7vk, cnc-ddraw, a game's own) wins; d7vk loads the DirectDraw
     * it sits on as ddraw_.dll, then as system32\ddraw.dll */
    if (!strcmp(lname, "ddraw") || !strcmp(lname, "ddraw_")) return "ddraw";
    if (!strcmp(lname, "xaudio2_8") || !strcmp(lname, "xaudio2_9") || !strcmp(lname, "xaudio2_9redist") ||
        !strcmp(lname, "hrtfapo")) return "user32";   /* src/xaudio2.cpp, src/xaudio2_hrtf.cpp */
    for (const auto &b : builtins) if (!strcmp(lname, b.name)) return b.group;
    return NULL;
}

/* TITANIA_DLLOVERRIDES="d3dcompiler_47=b;d3d11=n" (WINEDLLOVERRIDES syntax; a trailing *
 * matches a prefix): b = always the builtin, even when a native copy exists (next to the program,
 * in the prefix); n = native only, no builtin fallback. System DLLs (builtins[]) stay builtin.
 * 'b', 'n' or 0 for a lowercase name without .dll. */
static char dll_override(const char *lname)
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

static void base_name_lower(const char *in, char *out, size_t outsz, bool strip_ext)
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
static const char *ordinal_name(const char *lname, const char *func)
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
static void *builtin_lookup_uncached(const char *dll, const char *lname, const char *func)
{
    void *fn = builtin_lookup_name(dll, func);
    /* wine_get_version only in EOS Easy Anti-Cheat's bootstrapper and the processes it starts (proton_ntdll.cpp,
     * anticheat.cpp tt_anticheat_eos_process; DECISIONS 19, 33) */
    if (!fn && !strcmp(lname, "ntdll") && !strcmp(func, "wine_get_version")) {
        extern bool tt_anticheat_eos_process(void);
        extern void *tt_anticheat_wine_get_version(void);
        if (tt_anticheat_eos_process()) fn = tt_anticheat_wine_get_version();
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
/* builtin export tables are fixed after the constructors ran: lookups (misses too) are memoised.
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

typedef struct { char dll[48]; char func[80]; int calls; } stub_info;
static bool stub_strict;   /* TITANIA_STRICT, read by the first make_stub (before any stub can run; S2: was read on every call) */

static WINAPI uint64_t tt_unimplemented(stub_info *si)
{
    if (si->calls++ < 3) tt_log("unimplemented: %s!%s called\n", si->dll, si->func);
    if (stub_strict) { tt_log("TITANIA_STRICT set, aborting\n"); abort(); }
    tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED);
    return 0;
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
    if (n || (strncmp(lname, "api-ms-", 7) && strncmp(lname, "ext-ms-", 7))) return n;
    /* the UCRT's sets: cdecl (ucrtbase), whatever another DLL's export of the name is (review 146 L1) */
    if (!strncmp(lname, "api-ms-win-crt-", 15)) return 0;
    static const char *const hosts[] = { "kernel32", "kernelbase", "ntdll", "advapi32", "user32" };   /* API sets */
    for (const char *h : hosts) { snprintf(key, sizeof key, "%s!%s", h, func); if ((n = stub_arg_lookup(key))) return n; }
    /* any other host DLL of the name (api-ms-win-core-com: ole32, api-ms-win-devices-config: cfgmgr32, ...): by name
     * alone, only where every DLL's spec agrees (gen_stub_args.py --byname; review 146 L1: a scan of every entry could
     * pair a name with another DLL's different export). Bug: only the five above were tried, so on i386 such stubs
     * returned without popping their arguments */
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
static void *make_stub(const char *dll, const char *func)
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
    return p;
}

/* ------------------------------------------------------------------ module list / PEB ldr */

static void list_append(LIST_ENTRY *head, LIST_ENTRY *e)
{
    e->Flink = head; e->Blink = head->Blink; head->Blink->Flink = e; head->Blink = e;
}

static void ldr_init(void)
{
    if (ldr_data) return;
    ldr_data = ((PEB_LDR_DATA*)calloc(1, sizeof *ldr_data));
    ldr_data->Length = sizeof *ldr_data; ldr_data->Initialized = 1;
    LIST_ENTRY *l[3] = { &ldr_data->InLoadOrderModuleList, &ldr_data->InMemoryOrderModuleList, &ldr_data->InInitializationOrderModuleList };
    for (int i = 0; i < 3; i++) l[i]->Flink = l[i]->Blink = l[i];
    *(PEB_LDR_DATA **)(tt_peb + PEB_Ldr) = ldr_data;
}

static void make_ustr(UNICODE_STRING *u, const WCHAR *w)
{
    size_t n = tt_wcslen(w);
    u->Buffer = (WCHAR *)w; u->Length = (USHORT)(n * 2); u->MaximumLength = (USHORT)(n * 2 + 2);
}

static void module_link(tt_module *m)
{
    m->next = NULL;
    tt_module **pp = &tt_modules;
    while (*pp) pp = &(*pp)->next;
    __atomic_store_n(pp, m, __ATOMIC_RELEASE);   /* readers walk without the loader lock */
    ldr_init();
    LDR_DATA_TABLE_ENTRY *e = ((LDR_DATA_TABLE_ENTRY*)calloc(1, sizeof *e));
    e->DllBase = m->base; e->EntryPoint = m->entry; e->SizeOfImage = (ULONG)m->size;
    make_ustr(&e->FullDllName, m->win_path);
    const WCHAR *bn = m->win_path;
    for (const WCHAR *p = m->win_path; *p; p++) if (*p == '\\') bn = p + 1;
    make_ustr(&e->BaseDllName, bn);
    e->LoadCount = 1;
    list_append(&ldr_data->InLoadOrderModuleList, &e->InLoadOrderLinks);
    list_append(&ldr_data->InMemoryOrderModuleList, &e->InMemoryOrderLinks);
    m->ldr = e;
}

/* waits until every module list read section that began before the call has ended: a module
 * unlinked before it can be freed after it (include/titania.h; loader lock held) */
static void modlist_synchronize(void)
{
    unsigned e = __atomic_fetch_add(&tt_modlist_epoch, 1, __ATOMIC_SEQ_CST) & 1;
    for (int spins = 0; __atomic_load_n(&tt_modlist_readers[e], __ATOMIC_SEQ_CST); spins++)
        if (spins > 100) sched_yield(); else __builtin_ia32_pause();
}

/* takes a module out of the lists (also a module whose imports could not be resolved: never found
 * again, never attached, its mapping stays). Its next pointer stays, so a reader on it walks on. */
static void module_unlink(tt_module *m)
{
    for (tt_module **pp = &tt_modules; *pp; pp = &(*pp)->next) if (*pp == m) { __atomic_store_n(pp, m->next, __ATOMIC_RELEASE); break; }
    if (m->ldr) {
        LIST_ENTRY *ls[3] = { &m->ldr->InLoadOrderLinks, &m->ldr->InMemoryOrderLinks, &m->ldr->InInitializationOrderLinks };
        for (LIST_ENTRY *e : ls) if (e->Flink && e->Blink) { e->Blink->Flink = e->Flink; e->Flink->Blink = e->Blink; e->Flink = e->Blink = nullptr; }
    }
}

/* the lookups proper; the caller is inside a read section (tt::ModListRead) */
static inline tt_module *module_by_lname(const char *want)
{
    char have[64];
    TT_FOR_EACH_MODULE(m) {
        base_name_lower(m->name, have, sizeof have, true);
        if (!strcmp(want, have)) return m;
    }
    return NULL;
}
static inline tt_module *module_by_addr(const void *addr)
{
    const uint8_t *a = ((const uint8_t*)addr);
    TT_FOR_EACH_MODULE(m)
        if (a >= m->base && a < m->base + m->size) return m;
    return NULL;
}
tt_module *tt_find_module_by_name(const char *name)
{
    char want[64];
    base_name_lower(name, want, sizeof want, true);   /* the caller's string: read outside the section */
    tt::ModListRead rd;
    return module_by_lname(want);
}

/* Is addr in the image of a module of the program's (not a builtin's)? For the stop handler (process.cpp): a read
 * section without a no-suspend region, async-signal-safe, never blocks. */
bool tt_pe_code_addr(uintptr_t addr)
{
    unsigned e = tt_modlist_read_begin();
    tt_module *m = module_by_addr((const void *)addr);
    bool r = m && !m->builtin;
    tt_modlist_read_end(e);
    return r;
}
tt_module *tt_find_module_by_addr(const void *addr)
{
    tt::ModListRead rd;
    return module_by_addr(addr);
}
/* The base of the module found, read inside the lookup's own section (the module may be freed by FreeLibrary
 * once the section ends). One section, a no-suspend region like every other one. (Bug: GetModuleHandle,
 * GetModuleHandleEx by address and RtlPcToFileHeader put a bare section around tt_find_module_by_*, whose own
 * section is a region. A stop that arrived during the lookup was taken when that inner region ended, inside the
 * bare one: a thread terminated there kept the section for good, and the next FreeLibrary that unloaded a DLL
 * waited for it for ever, with the loader lock held.) */
static void *module_base_by_name(const char *name)
{
    char want[64];
    base_name_lower(name, want, sizeof want, true);
    tt::ModListRead rd;
    tt_module *m = module_by_lname(want);
    return m ? m->base : NULL;
}
/* Loads by full path are matched by the file, not the name (bug: a wrapper DLL in the game's directory that
 * loads <system32>\ddraw.dll, dinput8.dll or d3d9.dll by path, as DDrawCompat, dxwrapper and mod loaders do,
 * got itself back and recursed): the native module mapped from that file (real path), or for a path in the
 * system directory without a real file there the builtin of that name. */
static tt_module *module_by_file(const char *real)
{
    tt::ModListRead rd;
    TT_FOR_EACH_MODULE(m) if (!m->builtin && m->unix_path && !strcmp(m->unix_path, real)) return m;
    return NULL;
}
static tt_module *builtin_by_lname(const char *lname)
{
    char have[64];
    tt::ModListRead rd;
    TT_FOR_EACH_MODULE(m) {
        if (!m->builtin) continue;
        base_name_lower(m->name, have, sizeof have, true);
        if (!strcmp(lname, have)) return m;
    }
    return NULL;
}
/* a Unix path directly in the prefix's system32 or SysWOW64 (where Windows' own DLLs, the builtins, live) */
static bool in_system_dir(const char *unix_path)
{
    char sys[4096]; snprintf(sys, sizeof sys, "%s/drive_c/windows/", tt_prefix);
    size_t l = strlen(sys);
    if (strncmp(unix_path, sys, l)) return false;
    const char *r = unix_path + l;
    if (strncasecmp(r, "system32/", 9) && strncasecmp(r, "syswow64/", 9)) return false;
    return r[9] && !strchr(r + 9, '/');
}
static void *module_base_by_addr(const void *addr)
{
    tt::ModListRead rd;
    tt_module *m = module_by_addr(addr);
    return m ? m->base : NULL;
}

/* The export directory of the builtin ntdll, kernel32 and kernelbase: the names GetProcAddress
 * resolves for the DLL through the export tables, in the order builtin_lookup_uncached tries them
 * (the DLL's own tables, its group host's, its group's; kernel32 without the kernelbase-only names
 * GetProcAddress refuses; ntdll's C-runtime subset from msvcrt; kernelbase's shlwapi names), sorted as
 * the format wants, each with the address GetProcAddress returns. Programs that walk a base DLL's
 * export table themselves find their way: Microsoft's Layer for Unicode (unicows.lib, linked into
 * installers of the 2000s such as the VC++ 2008 redistributable's install.exe) decides "Windows NT"
 * by finding LdrUnloadDll in ntdll's export directory and otherwise loads unicows.dll (bug: without a
 * directory every W function of such a program failed, its CRT with R6009); packers look
 * LoadLibraryA and GetProcAddress up in kernel32's. Almost no program reads it, so it is built on
 * first access (review 73b M1: built eagerly it cost every 32-bit process ~2.5 ms and 210 KB): the
 * pages are reserved PROT_NONE, and the first read faults into tt_lazy_export_dir (seh32.cpp's fault
 * handler; VirtualQuery, VirtualProtect, IsBadReadPtr and ReadProcessMemory build it first too).
 * The other builtins stay headers only. An RVA holds 32 bits. In a 32-bit process base + RVA wraps
 * around to the function itself: the directory gives GetProcAddress's address. On x86-64 the functions
 * (the Linux binary's text) are out of an image's reach, so each name's RVA is a 16-byte thunk inside
 * the image, "jmp [rip+2]; ud2; <address>", that jumps to the address GetProcAddress returns; the thunks
 * (reserved after the directory, outside the data directory's range: an RVA inside it means a forwarder
 * string to every parser) are built together with the directory. A thunk is code only: data exports
 * (ntdll's __wine_unix_call_dispatcher, the CRT's variables) are left out of the 64-bit directory, and
 * GetProcAddress and import resolution keep returning the functions themselves (no extra jump on any
 * call path, nothing built at start-up). Ordinal-only
 * exports ("#N") and the "_o_" aliases are left out; ordinals are positions (Base 1) and
 * GetProcAddress by ordinal does not resolve them (Windows' numbers differ per build anyway). */
static bool is_kernelbase_only(const char *name);
static bool has_export_dir(const char *lname)
{
    return !strcmp(lname, "ntdll") || !strcmp(lname, "kernel32") || !strcmp(lname, "kernelbase");
}
#ifdef __x86_64__
extern "C" char __executable_start[], etext[];   /* the Linux binary's code */
static bool is_code(const void *fn) { return (const char *)fn >= __executable_start && (const char *)fn < etext; }
#endif
/* a return address inside Titania's own code (a registry call of Titania's, not the program's) */
extern "C" char __executable_start[], etext[];
bool tt_code_is_titania(const void *p)
{
    return (const char *)p >= __executable_start && (const char *)p < etext;
}
/* the unix-library and path helpers Proton's components look up by name (__wine_unix_call, wine_get_unix_file_name,
 * ...): GetProcAddress resolves them, a directory of Windows' DLLs does not list them */
static bool wine_internal_name(const char *n) { return !strncmp(n, "wine_", 5) || !strncmp(n, "__wine_", 7) || !strncmp(n, "wglWine", 7); }
/* The directory is built in the SIGSEGV handler of the thread that first reads it (on the 64 KiB alternate stack):
 * no malloc, no STL, no locks (review 88 L1). Scratch memory comes from mmap. */
struct dir_scratch { const tt_export **ex; size_t n, cap; };
/* the exports builtin_lookup_scan(dll) finds, in its order (first wins) */
static void scan_order(const char *lname, dir_scratch &sc, bool (*keep)(const char *))
{
    /* with the presence check: safe here only because a directory is built for a loaded module, whose conditional
     * builtin's check already ran (cached true); a new caller for a module not loaded walks the file system (review 207 N3) */
    const char *group = builtin_group(lname);
    for (int pass = 0; pass < 3; pass++)
        for (tt_export_table *t = export_tables; t; t = t->next) {
            bool take = pass == 0 ? !strcmp(t->dll, lname)
                      : pass == 1 ? group && strcmp(group, lname) && !strcmp(t->dll, group)
                      : group && builtin_group(t->dll, false) && !strcmp(builtin_group(t->dll, false), group);   /* as there: no file system look (here: no malloc either) */
            if (!take) continue;
            for (size_t i = 0; i < t->count && sc.n < sc.cap; i++) {
                const tt_export *e = &t->exports[i];
                if (e->name[0] == '#' || !e->fn || wine_internal_name(e->name) || hidden_export(e->name) || (keep && !keep(e->name))) continue;
#ifdef __x86_64__
                if (!is_code(e->fn)) continue;   /* a thunk cannot stand for data */
#endif
                sc.ex[sc.n++] = e;
            }
        }
}
static bool is_ntdll_only(const char *name);
static bool not_kernelbase_only(const char *n) { return !is_kernelbase_only(n) && !is_ntdll_only(n); }
static bool ntdll_crt_name(const char *n) { return n[0] == '_' || (n[0] >= 'a' && n[0] <= 'z'); }
/* by name; equal names keep their scan order (the first is the one GetProcAddress takes): shell sort on (name, position) */
static bool dir_before(const tt_export *a, size_t ia, const tt_export *b, size_t ib) { int c = strcmp(a->name, b->name); return c < 0 || (!c && ia < ib); }
static void dir_sort(const tt_export **ex, size_t *pos, size_t n)
{
    static const size_t gaps[] = { 1750, 701, 301, 132, 57, 23, 10, 4, 1 };
    for (size_t g : gaps)
        for (size_t i = g; i < n; i++) {
            const tt_export *e = ex[i]; size_t p = pos[i], j = i;
            for (; j >= g && dir_before(e, p, ex[j - g], pos[j - g]); j -= g) { ex[j] = ex[j - g]; pos[j] = pos[j - g]; }
            ex[j] = e; pos[j] = p;
        }
}

/* the reserved directories: [base + LAZY_DIR_AT, base + LAZY_DIR_END), on x86-64 followed by the thunks up to
 * base + LAZY_END; built once */
enum : uint32_t { LAZY_DIR_AT = 0x1000, LAZY_DIR_END = 0x100000, LAZY_THUNK = 16, LAZY_END = TT_64 ? 0x200000 : LAZY_DIR_END };
struct lazy_dir { uint8_t *base; const char *lname; int state; };   /* state: 0 reserved, 1 building, 2 built */
static lazy_dir lazy_dirs[3];
#ifdef __x86_64__
/* ntdll's system call stubs (base + LAZY_END, syscall.cpp), once its module has them */
static uint8_t *ntdll_stubs;
extern "C" { uintptr_t tt_raise_return_pc; }   /* src/seh.cpp */
#endif
int tt_syscall_stub_index(const char *name);
static int lazy_dir_count;
static uint8_t *scratch_map(size_t n) { void *p = mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); return p == MAP_FAILED ? NULL : (uint8_t *)p; }
/* a private mapping p of `span` bytes, filled by the caller, moves over [at, at + span) in one step: a reader on
 * another thread sees the reservation or all of it */
static bool lazy_place(uint8_t *at, uint8_t *p, size_t span, int prot)
{
    mprotect(p, span, prot);
    if (mremap(p, span, span, MREMAP_MAYMOVE | MREMAP_FIXED, at) != MAP_FAILED) return true;
    munmap(p, span);
    return false;
}
/* the directory at RVA LAZY_DIR_AT into dir (span bytes), on x86-64 the thunks into thunks; false: nothing to list
 * or it does not fit */
static bool lazy_dir_fill(const char *lname, const uint8_t *base, uint8_t *dir, size_t span, uint8_t *thunks)
{
    size_t cap = 0;
    for (tt_export_table *t = export_tables; t; t = t->next) cap += t->count;
    size_t scratch = (cap * (sizeof(void *) + sizeof(size_t)) + 0xFFF) & ~(size_t)0xFFF;
    uint8_t *mem = cap ? scratch_map(scratch) : NULL;
    if (!mem) return false;
    dir_scratch sc = { (const tt_export **)mem, 0, cap };
    size_t *pos = (size_t *)(mem + cap * sizeof(void *));
    scan_order(lname, sc, !strcmp(lname, "kernel32") ? not_kernelbase_only : nullptr);
    if (!strcmp(lname, "ntdll")) scan_order("msvcrt", sc, ntdll_crt_name);
    if (!strcmp(lname, "kernelbase")) scan_order("shlwapi", sc, nullptr);
    for (size_t i = 0; i < sc.n; i++) pos[i] = i;
    dir_sort(sc.ex, pos, sc.n);
    size_t n = 0;   /* one entry per name: the first */
    for (size_t i = 0; i < sc.n; i++) if (!n || strcmp(sc.ex[n - 1]->name, sc.ex[i]->name)) sc.ex[n++] = sc.ex[i];
    const uint32_t at = LAZY_DIR_AT;
    size_t strings = strlen(lname) + 5;
    for (size_t i = 0; i < n; i++) strings += strlen(sc.ex[i]->name) + 1;
    uint32_t funcs = at + sizeof(IMAGE_EXPORT_DIRECTORY), names = funcs + 4 * (uint32_t)n, ords = names + 4 * (uint32_t)n, str = ords + 2 * (uint32_t)n;
    bool ok = n && str - at + strings <= span && (!TT_64 || n * LAZY_THUNK <= LAZY_END - LAZY_DIR_END);
    if (n && !ok) tt_log("%s.dll: export directory of %zu names does not fit its reservation\n", lname, n);
    if (ok) {
        IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)dir;
        ed->Name = str; ed->Base = 1; ed->NumberOfFunctions = ed->NumberOfNames = (DWORD)n;
        ed->AddressOfFunctions = funcs; ed->AddressOfNames = names; ed->AddressOfNameOrdinals = ords;
        size_t so = str - at, l = strlen(lname);
        memcpy(dir + so, lname, l); memcpy(dir + so + l, ".dll", 5); so += l + 5;
        for (size_t i = 0; i < n; i++) {
            uint32_t name_rva = at + (uint32_t)so, f;
            uint16_t ord = (uint16_t)i;
            void *fn = sc.ex[i]->fn;
#ifdef __x86_64__
            static const uint8_t jmp[8] = { 0xFF, 0x25, 0x02, 0x00, 0x00, 0x00, 0x0F, 0x0B };   /* jmp [rip+2]; ud2 */
            memcpy(thunks + i * LAZY_THUNK, jmp, 8);
            memcpy(thunks + i * LAZY_THUNK + 8, &fn, 8);
            f = LAZY_DIR_END + (uint32_t)(i * LAZY_THUNK);
            int sn = base + LAZY_END == __atomic_load_n(&ntdll_stubs, __ATOMIC_ACQUIRE) ? tt_syscall_stub_index(sc.ex[i]->name) : -1;
            if (sn >= 0) f = LAZY_END + 32u * (uint32_t)sn;   /* the system call stub, the address GetProcAddress gives */
#else
            (void)thunks;
            f = (uint32_t)(uintptr_t)fn - (uint32_t)(uintptr_t)base;   /* base + RVA wraps around to the function */
#endif
            memcpy(dir + (funcs - at) + 4 * i, &f, 4);
            memcpy(dir + (names - at) + 4 * i, &name_rva, 4);
            memcpy(dir + (ords - at) + 2 * i, &ord, 2);
            size_t nl = strlen(sc.ex[i]->name) + 1;
            memcpy(dir + so, sc.ex[i]->name, nl);
            so += nl;
        }
    }
    munmap(mem, scratch);
    return ok;
}
static void lazy_dir_build(lazy_dir &d)
{
    size_t span = LAZY_DIR_END - LAZY_DIR_AT, tspan = LAZY_END - LAZY_DIR_END;
    uint8_t *dir = scratch_map(span), *thunks = TT_64 ? scratch_map(tspan) : NULL;
    bool ok = dir && (!TT_64 || thunks) && lazy_dir_fill(d.lname, d.base, dir, span, thunks);
    /* the thunks first: whoever reads an RVA finds its thunk in place */
    if (ok && TT_64) { ok = lazy_place(d.base + LAZY_DIR_END, thunks, tspan, PROT_READ | PROT_EXEC); thunks = NULL; }
    if (!ok && dir) memset(dir, 0, span);   /* an empty directory */
    if (!dir || !lazy_place(d.base + LAZY_DIR_AT, dir, span, PROT_READ)) mprotect(d.base + LAZY_DIR_AT, span, PROT_READ);
    if (thunks) munmap(thunks, tspan);
    if (TT_64 && !ok) mprotect(d.base + LAZY_DIR_END, tspan, PROT_READ);
}
/* [addr, addr + len) touches a directory not built yet: build it (true: the caller may retry the access).
 * Runs in the fault handler of a thread that read the directory: no locks, the export tables are fixed. The
 * builder cannot be suspended halfway (SuspendThread waits for it); another thread that reads meanwhile sleeps
 * on the state (futex), it does not spin. */
extern "C" bool tt_lazy_export_dir(const void *addr, size_t len)
{
    int n = __atomic_load_n(&lazy_dir_count, __ATOMIC_ACQUIRE);
    const uint8_t *a = (const uint8_t *)addr;
    bool hit = false;
    for (int i = 0; i < n; i++) {
        lazy_dir &d = lazy_dirs[i];
        if (a >= d.base + LAZY_END || (len ? a + len : a + 1) <= d.base + LAZY_DIR_AT || a + len < a) continue;
        int st = __atomic_load_n(&d.state, __ATOMIC_ACQUIRE);
        if (st == 2) continue;   /* built: a fault there is a real one (a write) */
        int zero = 0;
        tt_nosuspend_enter();   /* before the exchange: no suspend between winning it and building (re-check N6) */
        if (__atomic_compare_exchange_n(&d.state, &zero, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            lazy_dir_build(d);
            __atomic_store_n(&d.state, 2, __ATOMIC_RELEASE);
            syscall(SYS_futex, &d.state, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
            tt_nosuspend_leave();
        } else {
            tt_nosuspend_leave();
            while ((st = __atomic_load_n(&d.state, __ATOMIC_ACQUIRE)) != 2) syscall(SYS_futex, &d.state, FUTEX_WAIT_PRIVATE, st, NULL, NULL, 0);
        }
        hit = true;
    }
    return hit;
}

/* A builtin module gets a small fake image (valid MZ/PE headers; the base DLLs an export
 * directory) so that HMODULE-based APIs and code that peeks at headers behave. GetProcAddress and imports are
 * served from the registry. */
static tt_module *builtin_module(const char *lname_noext, const char *stands_for = nullptr)
{
    tt_module *m = ((tt_module*)calloc(1, sizeof *m));
    snprintf(m->name, sizeof m->name, "%s.dll", lname_noext);
    m->builtin = true;
    m->builtin_group = builtin_group(lname_noext);
    bool dir = has_export_dir(lname_noext) && lazy_dir_count < 3;
    m->size = dir ? (size_t)LAZY_END : 0x1000;
#ifndef __x86_64__
    /* x86: kernelbase's code page after the directory: where RaiseException raises from (src/seh32.cpp) */
    bool raise_page32 = dir && !strcmp(lname_noext, "kernelbase");
    if (raise_page32) m->size += 0x1000;
#endif
#ifdef __x86_64__
    /* ntdll's system call stubs after the thunks (syscall.cpp): built now, they are what Nt and Zw resolve to */
    extern bool tt_syscall_stubs_active(void); extern size_t tt_syscall_stub_span(void); extern void tt_syscall_write_stubs(uint8_t *at);
    bool stubs = dir && !strcmp(lname_noext, "ntdll") && tt_syscall_stubs_active();
    if (stubs) m->size += tt_syscall_stub_span();
    /* kernelbase's code page after the thunks: where RaiseException raises from (tt_raise_return_pc) */
    bool raise_page = dir && !strcmp(lname_noext, "kernelbase");
    if (raise_page) m->size += 0x1000;
#endif
    /* the header page (and the reservation for the directory): a module handle like any other (64 KiB boundary,
     * high, where Windows loads its system DLLs) and an image to VirtualQuery (bug: MEM_PRIVATE at any page address) */
    m->base = (uint8_t *)tt_vm_map(NULL, m->size, dir ? PROT_NONE : PROT_READ | PROT_WRITE, TT_VM_TOP_DOWN);
    if (!m->base) { tt_log("out of address space for %s\n", m->name); abort(); }
    if (dir) mprotect(m->base, 0x1000, PROT_READ | PROT_WRITE);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)m->base;
    dos->e_magic = 0x5A4D; dos->e_lfanew = 0x40;
    IMAGE_NT_HEADERS_N *nt = ((IMAGE_NT_HEADERS_N*)(void *)(m->base + 0x40));
    nt->Signature = 0x4550; nt->FileHeader.Machine = PE_MACHINE; nt->FileHeader.Characteristics = TT_64 ? 0x2022 : 0x2102;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER_N);
    nt->OptionalHeader.Magic = PE_MAGIC; nt->OptionalHeader.ImageBase = (PE_ULONG_PTR)(uintptr_t)m->base;
    nt->OptionalHeader.SizeOfImage = (DWORD)m->size; nt->OptionalHeader.MajorOperatingSystemVersion = 10;
    nt->OptionalHeader.SectionAlignment = 0x1000; nt->OptionalHeader.FileAlignment = 0x200; nt->OptionalHeader.SizeOfHeaders = 0x1000;
    /* image memory of the module, as every DLL on Windows: VirtualQuery says MEM_IMAGE with the module as
     * AllocationBase (review 88 M2: the directory and the thunks were private allocations of their own) */
    tt_memory_register(m->base, m->size, 0x02 /* PAGE_READONLY */, 0x1000000 /* MEM_IMAGE */, m->base);
    if (dir) {   /* the directory's size is the reservation: its end is zeros */
        /* sections: .rdata over the directory, on x86-64 .text over the thunks (RtlImageRvaToSection, "is it in
         * an executable section" checks on an export resolved by hand) */
        IMAGE_SECTION_HEADER *sec = (IMAGE_SECTION_HEADER *)(void *)((uint8_t *)&nt->OptionalHeader + sizeof(IMAGE_OPTIONAL_HEADER_N));
        memcpy(sec[0].Name, ".rdata", 6);
        sec[0].VirtualAddress = LAZY_DIR_AT; sec[0].VirtualSize = LAZY_DIR_END - LAZY_DIR_AT;
        sec[0].Characteristics = 0x40000040;   /* initialized data, read */
        nt->OptionalHeader.SizeOfInitializedData = sec[0].VirtualSize;
        nt->FileHeader.NumberOfSections = 1;
        if (TT_64) {
            memcpy(sec[1].Name, ".text", 5);
            sec[1].VirtualAddress = LAZY_DIR_END; sec[1].VirtualSize = LAZY_END - LAZY_DIR_END;
            sec[1].Characteristics = 0x60000020;   /* code, execute, read */
            nt->OptionalHeader.BaseOfCode = LAZY_DIR_END; nt->OptionalHeader.SizeOfCode = sec[1].VirtualSize;
            nt->FileHeader.NumberOfSections = 2;
            tt_memory_register(m->base + LAZY_DIR_END, LAZY_END - LAZY_DIR_END, 0x20 /* PAGE_EXECUTE_READ */, 0x1000000, m->base);
#ifdef __x86_64__
            if (stubs) {
                size_t span = tt_syscall_stub_span();
                uint8_t *at = m->base + LAZY_END;
                mprotect(at, span, PROT_READ | PROT_WRITE);
                tt_syscall_write_stubs(at);
                mprotect(at, span, PROT_READ | PROT_EXEC);
                sec[1].VirtualSize += (DWORD)span; nt->OptionalHeader.SizeOfCode = sec[1].VirtualSize;
                tt_memory_register(at, span, 0x20 /* PAGE_EXECUTE_READ */, 0x1000000, m->base);
                __atomic_store_n(&ntdll_stubs, at, __ATOMIC_RELEASE);
            }
            if (raise_page) {
                /* RaiseException's exceptions come from inside kernelbase on Windows (ExceptionAddress and the
                 * context's Rip), never from the caller: the .NET Framework's clr.dll re-raises a managed fault from
                 * its own code and takes an exception at an address of its own for a fault of the runtime (fail
                 * fast). Here a "ret" stands for the inside of RaiseException: a frame without unwind data, a leaf,
                 * whose return address is the caller's; continuing the exception returns to the caller. */
                uint8_t *at = m->base + LAZY_END;
                mprotect(at, 0x1000, PROT_READ | PROT_WRITE);
                memset(at, 0xCC, 0x1000);
                at[0] = 0xC3;
                mprotect(at, 0x1000, PROT_READ | PROT_EXEC);
                sec[1].VirtualSize += 0x1000; nt->OptionalHeader.SizeOfCode = sec[1].VirtualSize;
                tt_memory_register(at, 0x1000, 0x20 /* PAGE_EXECUTE_READ */, 0x1000000, m->base);
                __atomic_store_n(&tt_raise_return_pc, (uintptr_t)at, __ATOMIC_RELEASE);
            }
#endif
        }
#ifndef __x86_64__
        if (raise_page32) {
            /* RaiseException's exceptions come from inside kernelbase on Windows (ExceptionAddress and the context's
             * Eip), never from the caller: the .NET Framework's clr.dll takes an exception at an address of its own
             * for a fault of the runtime and fails fast. "leave; ret 16" stands for the inside of RaiseException, with
             * the caller's return address and its ebp pushed by an ebp frame as Windows': continuing the exception
             * returns to the caller, and ebp stack walks see the caller (bug: they skipped it). */
            uint8_t *at = m->base + LAZY_END;
            mprotect(at, 0x1000, PROT_READ | PROT_WRITE);
            memset(at, 0xCC, 0x1000);
            static const uint8_t code[] = { 0x55, 0x89, 0xE5, 0xC9, 0xC2, 0x10, 0x00 };   /* push ebp; mov ebp,esp; leave; ret $16 */
            memcpy(at, code, sizeof(code));
            mprotect(at, 0x1000, PROT_READ | PROT_EXEC);
            memcpy(sec[1].Name, ".text", 5);
            sec[1].VirtualAddress = LAZY_END; sec[1].VirtualSize = 0x1000;
            sec[1].Characteristics = 0x60000020;   /* code, execute, read */
            nt->OptionalHeader.BaseOfCode = LAZY_END; nt->OptionalHeader.SizeOfCode = 0x1000;
            nt->FileHeader.NumberOfSections = 2;
            tt_memory_register(at, 0x1000, 0x20 /* PAGE_EXECUTE_READ */, 0x1000000, m->base);
            extern uintptr_t tt_raise_return_pc32;   /* src/seh32.cpp */
            __atomic_store_n(&tt_raise_return_pc32, (uintptr_t)at + 3, __ATOMIC_RELEASE);
        }
#endif
        nt->OptionalHeader.NumberOfRvaAndSizes = 16;
        nt->OptionalHeader.DataDirectory[DIR_EXPORT].VirtualAddress = LAZY_DIR_AT;
        nt->OptionalHeader.DataDirectory[DIR_EXPORT].Size = LAZY_DIR_END - LAZY_DIR_AT;
        lazy_dirs[lazy_dir_count].base = m->base;
        lazy_dirs[lazy_dir_count].lname = !strcmp(lname_noext, "ntdll") ? "ntdll" : !strcmp(lname_noext, "kernel32") ? "kernel32" : "kernelbase";
        __atomic_store_n(&lazy_dir_count, lazy_dir_count + 1, __ATOMIC_RELEASE);
    }
    mprotect(m->base, 0x1000, PROT_READ);
    char wp[MAX_PATH];
    snprintf(wp, sizeof wp, "C:\\windows\\system32\\%s", m->name);
    char *sf = stands_for ? tt_unix_to_win(stands_for) : nullptr;   /* the game's file it replaces: GetModuleFileName names that */
    m->win_path = tt_u2w(sf ? sf : wp, -1);
    free(sf);
    m->tls_index = -1;
    m->refcount = 1;
    m->initialized = true;
    module_link(m);
    /* initialised as it is loaded: on the initialisation order list now, KERNELBASE before kernel32 as on Windows
     * (ntdll, KERNELBASE, KERNEL32, ...; walkers of the list index it). Bug: builtins were never on it. */
    LIST_ENTRY *at = &ldr_data->InInitializationOrderModuleList;
    if (!strcmp(m->name, "kernelbase.dll"))
        TT_FOR_EACH_MODULE(k) if (k->builtin && k->ldr && !strcmp(k->name, "kernel32.dll")) { at = &k->ldr->InInitializationOrderLinks; break; }
    list_append(at, &m->ldr->InInitializationOrderLinks);   /* before 'at' */
    return m;
}

/* ------------------------------------------------------------------ file search */

static bool file_exists_ci(const char *dir, const char *name, char *out, size_t outsz)
{
    DIR *d = opendir(dir);
    if (!d) return false;
    struct dirent *de; bool found = false;
    while ((de = readdir(d)))
        if (!strcasecmp(de->d_name, name)) { snprintf(out, outsz, "%s/%s", dir, de->d_name); found = true; break; }
    closedir(d);
    return found;
}

/* AddDllDirectory / SetDllDirectory: searched right after the application directory */
static char *user_dll_dirs[32];
void *tt_dll_dir_add(const char *unix_dir)
{
    tt::ScopedLock l(tt_loader_lock);
    for (int i = 0; i < 32; i++) if (!user_dll_dirs[i]) { user_dll_dirs[i] = strdup(unix_dir); return &user_dll_dirs[i]; }
    return NULL;
}
bool tt_dll_dir_remove(void *cookie)
{
    tt::ScopedLock l(tt_loader_lock);
    char **slot = (char **)cookie;
    if (slot < user_dll_dirs || slot >= user_dll_dirs + 32 || !*slot) return false;
    free(*slot); *slot = NULL;
    return true;
}

/* Fallback for system DLLs Titania does not provide: Wine's PE builds of DLLs that work without
 * Wine's Unix side (pure Windows code on top of APIs Titania implements). Directories: the
 * colon-separated TITANIA_WINE_DLLS, else a system Wine (/usr/lib/wine/<arch>-windows, lib64,
 * /opt/wine*). Only the listed DLLs are taken from there. */
int tt_proton_search(const char *fname, char *out, size_t n);
std::vector<std::string> tt_proton_wine_dirs(void);
static bool wine_dll_allowed(const char *fname)
{
    static const char *const ok[] = {
        "gdiplus.dll", "mlang.dll", "rtworkq.dll", "lsteamclient.dll",   /* mfplat and mfreadwrite are builtin */
        "libvkd3d-1.dll", "libvkd3d-shader-1.dll", "libvkd3d-utils-1.dll", NULL };
    /* OS components only. Never wined3d or what imports it (Wine's d3dcompiler_47, d3d8/9, dxgi, ddraw): Titania's
     * d3dcompiler (vkd3d-shader), DXVK, VKD3D-Proton and d7vk serve those. Never what a Microsoft redistributable
     * has (d3dx9_*, d3dx10_*, d3dx11_*, xactengine*: the DirectX runtime, src/redist.cpp installs Microsoft's) */
    char l[128]; size_t i = 0;
    for (; fname[i] && i < sizeof l - 1; i++) l[i] = (char)tolower((unsigned char)fname[i]);
    l[i] = 0;
    for (int k = 0; ok[k]; k++) if (!strcmp(l, ok[k])) return true;
    return false;
}
static bool search_wine_dll(const char *fname, char *out, size_t outsz)
{
    static bool proton_checked;
    if (!proton_checked) { proton_checked = true; tt_proton_wine_dirs(); }
    if (!wine_dll_allowed(fname)) return false;
    const char *arch = TT_64 ? "x86_64-windows" : "i386-windows";
    const char *env = getenv("TITANIA_WINE_DLLS");
    if (env && *env) {
        char *copy = strdup(env), *save = NULL;
        for (char *d = strtok_r(copy, ":", &save); d; d = strtok_r(NULL, ":", &save))
            if (file_exists_ci(d, fname, out, outsz)) { free(copy); TT_TRACE("using Wine's %s\n", out); return true; }
        free(copy);
        return false;
    }
    for (const std::string &d : tt_proton_wine_dirs())   /* an installed Proton's Wine */
        if (file_exists_ci(d.c_str(), fname, out, outsz)) { TT_TRACE("using Proton's %s\n", out); return true; }
    const char *roots[] = { "/usr/lib/wine", "/usr/lib64/wine", "/usr/local/lib/wine", "/opt/wine-staging/lib/wine",
                            "/opt/wine-stable/lib/wine", "/opt/wine-devel/lib/wine", NULL };
    for (int i = 0; roots[i]; i++) {
        char d[512]; snprintf(d, sizeof d, "%s/%s", roots[i], arch);
        if (file_exists_ci(d, fname, out, outsz)) { TT_TRACE("using Wine's %s\n", out); return true; }
    }
    return false;
}
/* a 32-bit process loading C:\windows\system32\x.dll by path gets SysWOW64's x.dll, as WOW64 redirects it */
static void wow64_dll_redirect(char *path, size_t n)
{
    char sys[4096]; snprintf(sys, sizeof sys, "%s/drive_c/windows/", tt_prefix);
    size_t l = strlen(sys);
    if (strncmp(path, sys, l) || strncasecmp(path + l, "system32/", 9) || strchr(path + l + 9, '/')) return;
    char alt[4096]; snprintf(alt, sizeof alt, "%sSysWOW64", sys);
    char found[4096];
    if (file_exists_ci(alt, path + l + 9, found, sizeof found)) snprintf(path, n, "%s", found);
}
extern "C" bool tt_sxs_find_dll(tt_module *importer, const char *name, char *out, size_t outsz);   /* src/actctx.cpp */
extern "C" void tt_sxs_flush(void);
static __thread tt_module *sxs_importer;   /* the module whose imports are being resolved (its manifest names assemblies) */
/* a bare DLL name: the assembly file an activation context redirects it to, else the search order */
static bool find_dll(const char *name, char *out, size_t outsz);
bool tt_anticheat_bridge(const char *lname, const char *found, char *out, size_t n);   /* src/anticheat.cpp */
/* the program's static imports are being resolved (tt_load_exe): an install that failed recently is shown
 * with Retry then (review 73b M2); a running program's LoadLibrary of it fails at once */
static bool loading_exe_imports;
/* The search of one LoadLibraryEx, for the DLL and every DLL loaded for it (thread-local, for the length of the load;
 * a DllMain's own loads come after it and search as usual). load_flags 0: the standard search.
 * LOAD_WITH_ALTERED_SEARCH_PATH (8): load_dir, the DLL's directory (host path), in place of the program's directory.
 * LOAD_LIBRARY_SEARCH_* (0x100 DLL_LOAD_DIR: load_dir; 0x200 APPLICATION_DIR; 0x400 USER_DIRS: AddDllDirectory's;
 * 0x800 SYSTEM32; 0x1000 DEFAULT_DIRS: the three): only those directories, not the current directory or PATH. System
 * DLLs that are builtins are found whatever the flags, as Windows' KnownDLLs are; TITANIA_DLL_PATH and Proton's DXVK
 * stand for system32. Bug: the flags were ignored, so .NET's WPF (wpfgfx_cor3.dll, loaded with ALTERED from the
 * WindowsDesktop runtime's directory) did not find D3DCompiler_47_cor3.dll beside it (review N3). */
static __thread const char *load_dir;
static __thread DWORD load_flags;
/* system: a path into the system directory; only where Titania keeps what Windows has there (TITANIA_DLL_PATH,
 * its own and Proton's DXVK etc., the prefix's system directory), never load_dir or the program's directories, and
 * whatever the LoadLibraryEx flags */
static bool search_dll(const char *name, char *out, size_t outsz, bool system = false)
{
    char fname[128];
    snprintf(fname, sizeof fname, "%s", name);
    if (!strchr(fname, '.')) strncat(fname, ".dll", sizeof fname - strlen(fname) - 1);
    DWORD lf = load_flags & 0x1f00;
    if (lf & 0x1000) lf |= 0xe00;
    bool app_dir = lf ? (lf & 0x200) : !(load_flags & 8), user_dirs = !lf || (lf & 0x400), sys_dirs = !lf || (lf & 0x800);
    if (system) app_dir = user_dirs = false, sys_dirs = true;
    if (!system && load_dir && file_exists_ci(load_dir, fname, out, outsz)) return true;
    if (tt_main_module && tt_main_module->unix_path && app_dir) {
        char dir[4096]; snprintf(dir, sizeof dir, "%s", tt_main_module->unix_path);
        char *sl = strrchr(dir, '/'); if (sl) *sl = 0;
        if (file_exists_ci(dir, fname, out, outsz)) return true;
    }
    if (user_dirs) for (char *d : user_dll_dirs) if (d && file_exists_ci(d, fname, out, outsz)) return true;
    if (!sys_dirs) return false;
    if (tt_dll_path) {
        char *copy = strdup(tt_dll_path), *save = NULL;
        for (char *d = strtok_r(copy, ":", &save); d; d = strtok_r(NULL, ":", &save))
            if (file_exists_ci(d, fname, out, outsz)) { free(copy); return true; }
        free(copy);
    }
    switch (tt_proton_search(fname, out, outsz)) {   /* DXVK, VKD3D-Proton, dxvk-nvapi, d7vk of an installed Proton */
    case 1: return true;
    case -1: return false;   /* disabled by a PROTON_* switch */
    }
    /* 32-bit processes see SysWOW64 as system32 (WOW64 redirection): native 32-bit DLLs such as the
     * x86 VC++ runtime live there, the 64-bit ones in system32 */
    char sys[4096]; snprintf(sys, sizeof sys, "%s/drive_c/windows/%s", tt_prefix, TT_64 ? "system32" : "SysWOW64");
    if (file_exists_ci(sys, fname, out, outsz)) return true;
    if (system) return false;
    if (lf) return search_wine_dll(fname, out, outsz);   /* no current directory, no PATH */
    if (file_exists_ci(".", fname, out, outsz)) return true;
    /* the standard search order ends with the directories in PATH (programs put their own bin there) */
    if (char *path = tt_env_get("PATH")) {
        char *save = NULL;
        for (char *d = strtok_r(path, ";", &save); d; d = strtok_r(NULL, ";", &save)) {
            if (!*d) continue;
            char *u = tt_win_to_unix(d);
            bool hit = u && file_exists_ci(u, fname, out, outsz);
            free(u);
            if (hit) { free(path); return true; }
        }
        free(path);
    }
    return search_wine_dll(fname, out, outsz);
}

static bool find_dll(const char *name, char *out, size_t outsz)
{
    if (!strchr(name, '\\') && !strchr(name, '/') && tt_sxs_find_dll(sxs_importer, name, out, outsz)) return true;
    return search_dll(name, out, outsz);
}

/* ------------------------------------------------------------------ PE mapping */

static int section_prot(DWORD ch)
{
    int p = 0;
    if (ch & SCN_MEM_READ) p |= PROT_READ;
    if (ch & SCN_MEM_WRITE) p |= PROT_READ | PROT_WRITE;
    if (ch & SCN_MEM_EXECUTE) p |= PROT_READ | PROT_EXEC;
    return p ? p : PROT_READ;
}

static DWORD prot_to_win(int p)
{
    if (p & PROT_EXEC) return (p & PROT_WRITE) ? 0x40 : 0x20;
    if (p & PROT_WRITE) return 0x04;
    return p ? 0x02 : 0x01;
}

static IMAGE_NT_HEADERS_N *nt_headers(uint8_t *base) { return ((IMAGE_NT_HEADERS_N*)(void *)(base + ((IMAGE_DOS_HEADER *)base)->e_lfanew)); }
static void *rva(tt_module *m, DWORD r) { return m->base + r; }
/* data directory i of a mapped image, or an empty one: Windows (RtlImageDirectoryEntryToData) treats a VirtualAddress
 * of 0 and an index past NumberOfRvaAndSizes as no directory. Bug (review 116 F6): the directories were read whatever
 * NumberOfRvaAndSizes said, and one with a Size but VA 0 was followed into the DOS header. */
static const IMAGE_DATA_DIRECTORY *pe_dir(uint8_t *base, unsigned i)
{
    static const IMAGE_DATA_DIRECTORY none = {};
    const IMAGE_OPTIONAL_HEADER_N *oh = &nt_headers(base)->OptionalHeader;
    return i < oh->NumberOfRvaAndSizes && i < 16 && oh->DataDirectory[i].VirtualAddress ? &oh->DataDirectory[i] : &none;
}
/* What the image's own headers point at is checked before it is followed (review R1: a malformed image
 * wrote outside its mapping or read past it): [r, r + len) inside an image of size bytes, overflow-safe on
 * 32-bit too, and a NUL-terminated string at r. Once per directory where the format allows it. */
static inline bool rva_in(size_t size, uint64_t r, uint64_t len) { return r <= size && len <= size - r; }
static bool rva_str(const uint8_t *base, size_t size, uint64_t r) { return r < size && memchr(base + r, 0, size - (size_t)r); }
static bool export_dir_ok(const uint8_t *base, size_t size, const IMAGE_DATA_DIRECTORY *dd)
{
    if (!rva_in(size, dd->VirtualAddress, sizeof(IMAGE_EXPORT_DIRECTORY))) return false;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + dd->VirtualAddress);
    return rva_in(size, ed->AddressOfFunctions, (uint64_t)ed->NumberOfFunctions * 4) &&
           rva_in(size, ed->AddressOfNames, (uint64_t)ed->NumberOfNames * 4) &&
           rva_in(size, ed->AddressOfNameOrdinals, (uint64_t)ed->NumberOfNames * 2);
}

static bool resolve_imports(tt_module *m, DWORD *err = nullptr);
static bool steam_redirect(tt_module *m, const char *path);
static bool lsteamclient_enabled(void) { const char *v = getenv("PROTON_DISABLE_LSTEAMCLIENT"); return !v || !*v || !strcmp(v, "0"); }
static void tls_register(tt_module *m);

/* An IL-only PE32 image (AnyCPU .NET assembly) in a 64-bit process: like the Windows loader, map
 * its sections and rewrite the headers in memory as PE32+ (machine AMD64), without imports
 * (mscoree!_CorDllMain), TLS, relocations or entry point: the runtime only reads it. Images that
 * require 32 bits (COMIMAGE_FLAGS_32BITREQUIRED) or contain native code are refused. */
#pragma pack(push, 1)
struct OPT32 {
    WORD Magic; BYTE MajorLinker, MinorLinker; DWORD SizeOfCode, SizeOfInitializedData, SizeOfUninitializedData, AddressOfEntryPoint, BaseOfCode, BaseOfData;
    DWORD ImageBase, SectionAlignment, FileAlignment; WORD MajorOs, MinorOs, MajorImage, MinorImage, MajorSub, MinorSub;
    DWORD Win32Version, SizeOfImage, SizeOfHeaders, CheckSum; WORD Subsystem, DllCharacteristics;
    DWORD StackReserve, StackCommit, HeapReserve, HeapCommit, LoaderFlags, NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY DataDirectory[16];
};
#pragma pack(pop)
static_assert(sizeof(OPT32) == 224, "IMAGE_OPTIONAL_HEADER32");
static __attribute__((unused)) tt_module *map_il_only(const char *path, const uint8_t *file, size_t fsize, DWORD *err)
{
    *err = 193;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)file;
    const uint8_t *ntp = file + dos->e_lfanew;
    const IMAGE_FILE_HEADER *fh = (const IMAGE_FILE_HEADER *)(ntp + 4);
    const OPT32 *oh = (const OPT32 *)(ntp + 24);
    if (fh->SizeOfOptionalHeader < sizeof(OPT32) || oh->NumberOfRvaAndSizes < 15) return NULL;
    /* the checks map_pe makes: headers and every section inside the image, the section table inside the file */
    size_t sec_off = (size_t)dos->e_lfanew + 24 + fh->SizeOfOptionalHeader;
    if (!oh->SizeOfImage || oh->SizeOfHeaders > oh->SizeOfImage || oh->SizeOfHeaders > fsize || sec_off + (size_t)fh->NumberOfSections * 40 > fsize)
        return NULL;
    const IMAGE_SECTION_HEADER *sec = (const IMAGE_SECTION_HEADER *)(file + sec_off);
    for (int i = 0; i < fh->NumberOfSections; i++)
        if ((size_t)sec[i].VirtualAddress + (sec[i].VirtualSize ? sec[i].VirtualSize : sec[i].SizeOfRawData) > oh->SizeOfImage) {
            tt_log("%s: section %d lies outside the image\n", path, i);
            return NULL;
        }
    auto rva_to_file = [&](DWORD rva) -> const uint8_t * {
        for (int i = 0; i < fh->NumberOfSections; i++)
            if (rva >= sec[i].VirtualAddress && rva < sec[i].VirtualAddress + (sec[i].VirtualSize ? sec[i].VirtualSize : sec[i].SizeOfRawData)) {
                size_t off = sec[i].PointerToRawData + (rva - sec[i].VirtualAddress);
                return off + 72 <= fsize ? file + off : NULL;
            }
        return NULL;
    };
    const IMAGE_DATA_DIRECTORY &clr = oh->DataDirectory[14];
    const uint8_t *cor = clr.VirtualAddress ? rva_to_file(clr.VirtualAddress) : NULL;
    if (!cor) return NULL;                                      /* not a .NET image */
    DWORD cor_flags = *(const DWORD *)(cor + 16);
    if (!(cor_flags & 1) || (cor_flags & 2)) {                  /* ILONLY required, 32BITREQUIRED refused */
        tt_log("%s: 32-bit .NET image with native code or x86 requirement (flags %#x)\n", path, cor_flags);
        return NULL;
    }
    size_t new_hdr_end = (size_t)dos->e_lfanew + 24 + 240 + (size_t)fh->NumberOfSections * 40;
    if (new_hdr_end > oh->SizeOfHeaders) return NULL;           /* no room for the wider header */
    size_t size = ((size_t)oh->SizeOfImage + 0xFFF) & ~(size_t)0xFFF;
    uint8_t *base = (uint8_t *)tt_vm_map(NULL, size, PROT_READ | PROT_WRITE, TT_VM_TOP_DOWN);
    if (!base) { *err = ERROR_NOT_ENOUGH_MEMORY; return NULL; }
    memcpy(base, file, dos->e_lfanew + 24);                     /* DOS header, stub, signature, file header */
    for (int i = 0; i < fh->NumberOfSections; i++) {
        size_t raw_sz = sec[i].SizeOfRawData;
        if (sec[i].VirtualSize && raw_sz > sec[i].VirtualSize) raw_sz = sec[i].VirtualSize;
        if (raw_sz && sec[i].PointerToRawData + raw_sz <= fsize && sec[i].VirtualAddress + raw_sz <= size)
            memcpy(base + sec[i].VirtualAddress, file + sec[i].PointerToRawData, raw_sz);
    }
    IMAGE_NT_HEADERS_N *nt = (IMAGE_NT_HEADERS_N *)(base + dos->e_lfanew);
    nt->FileHeader.Machine = 0x8664;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER_N);
    IMAGE_OPTIONAL_HEADER_N *o = &nt->OptionalHeader;
    memset(o, 0, sizeof *o);
    o->Magic = 0x20B; o->MajorLinkerVersion = oh->MajorLinker; o->MinorLinkerVersion = oh->MinorLinker;
    o->SizeOfCode = oh->SizeOfCode; o->SizeOfInitializedData = oh->SizeOfInitializedData; o->SizeOfUninitializedData = oh->SizeOfUninitializedData;
    o->AddressOfEntryPoint = 0; o->BaseOfCode = oh->BaseOfCode; o->ImageBase = (ULONGLONG)(uintptr_t)base;
    o->SectionAlignment = oh->SectionAlignment; o->FileAlignment = oh->FileAlignment;
    o->MajorOperatingSystemVersion = oh->MajorOs; o->MinorOperatingSystemVersion = oh->MinorOs;
    o->MajorImageVersion = oh->MajorImage; o->MinorImageVersion = oh->MinorImage;
    o->MajorSubsystemVersion = oh->MajorSub; o->MinorSubsystemVersion = oh->MinorSub;
    o->SizeOfImage = oh->SizeOfImage; o->SizeOfHeaders = oh->SizeOfHeaders; o->CheckSum = oh->CheckSum;
    o->Subsystem = oh->Subsystem; o->DllCharacteristics = oh->DllCharacteristics;
    o->SizeOfStackReserve = oh->StackReserve; o->SizeOfStackCommit = oh->StackCommit;
    o->SizeOfHeapReserve = oh->HeapReserve; o->SizeOfHeapCommit = oh->HeapCommit;
    o->NumberOfRvaAndSizes = 16;
    memcpy(o->DataDirectory, oh->DataDirectory, sizeof o->DataDirectory);
    o->DataDirectory[DIR_IMPORT].VirtualAddress = o->DataDirectory[DIR_IMPORT].Size = 0;   /* mscoree!_CorDllMain is not needed */
    o->DataDirectory[DIR_BASERELOC].VirtualAddress = o->DataDirectory[DIR_BASERELOC].Size = 0;
    o->DataDirectory[9].VirtualAddress = o->DataDirectory[9].Size = 0;                      /* TLS */
    o->DataDirectory[12].VirtualAddress = o->DataDirectory[12].Size = 0;                    /* IAT */
    memcpy((uint8_t *)o + sizeof *o, sec, (size_t)fh->NumberOfSections * 40);              /* the section table follows */
    tt_module *m = (tt_module *)calloc(1, sizeof *m);
    m->base = base; m->size = size;
    m->unix_path = realpath(path, NULL);
    extern void tt_share_image_add(const void *key, const char *path);
    tt_share_image_add(base, m->unix_path);
    char *wp = tt_unix_to_win(m->unix_path ? m->unix_path : path);
    m->win_path = tt_u2w(wp, -1); free(wp);
    base_name_lower(path, m->name, sizeof m->name, false);
    m->entry = NULL; m->tls_index = -1; m->refcount = 1;
    *err = 0;
    TT_TRACE("%s: IL-only 32-bit image mapped as PE32+ at %p\n", path, base);
    return m;
}


/* ------------------------------------------------------------------ image cache
 * Most PE files use a FileAlignment of 0x200, so a section's file offset and its address differ
 * modulo the page size and the file cannot be mapped as it is: the loader copied every section
 * into anonymous memory, touching every page of the image (Godot's 172 MB executable: ~45k page
 * faults and ~40 ms before its entry point, and 172 MB of private memory per process). Windows
 * pages images in lazily from the file.
 *
 * Images of TITANIA_IMAGE_CACHE_MIN bytes or more (default 1 MiB) are laid out once, as they are in
 * memory, in a file under $XDG_CACHE_HOME/titania/images and mapped from there (MAP_PRIVATE):
 * pages arrive from the page cache when touched, relocations and writes copy only the pages they
 * change, and processes running the same image share its clean pages. The file name hashes the
 * source's path, device, inode, size and modification time, so a changed file gets a new entry; the
 * directory is trimmed to TITANIA_IMAGE_CACHE_MB (default 4096) by access time when an entry is
 * added. TITANIA_IMAGE_CACHE=0 turns it off. */
struct img_sec { size_t va, off, len; };

static const char *image_cache_dir(void)
{
    static char dir[4096];
    if (__atomic_load_n(&dir[0], __ATOMIC_ACQUIRE)) return dir;   /* under the loader lock */
    char d[4096];
    const char *x = getenv("XDG_CACHE_HOME"), *h = getenv("HOME");
    if (x && *x) { mkdir(x, 0700); snprintf(d, sizeof d, "%s/titania", x); }
    else if (h && *h) snprintf(d, sizeof d, "%s/.cache/titania", h);
    else return NULL;
    mkdir(d, 0700);
    strncat(d, "/images", sizeof d - strlen(d) - 1);
    mkdir(d, 0700);
    memcpy(dir, d, sizeof dir);
    return dir;
}

static void image_cache_trim(const char *dir, uint64_t cap)
{
    DIR *dp = opendir(dir);
    if (!dp) return;
    struct ent { std::string name; time_t at; uint64_t sz; };
    std::vector<ent> v; uint64_t total = 0;
    while (struct dirent *de = readdir(dp)) {
        if (de->d_name[0] == '.') continue;
        struct stat st;
        if (fstatat(dirfd(dp), de->d_name, &st, 0) || !S_ISREG(st.st_mode)) continue;
        uint64_t sz = (uint64_t)st.st_blocks * 512;
        v.push_back({ de->d_name, st.st_atime > st.st_mtime ? st.st_atime : st.st_mtime, sz });
        total += sz;
    }
    if (total > cap) {
        std::sort(v.begin(), v.end(), [](const ent &a, const ent &b) { return a.at < b.at; });
        for (const ent &e : v) {
            if (total <= cap * 3 / 4) break;
            if (!unlinkat(dirfd(dp), e.name.c_str(), 0)) total -= e.sz;   /* a mapped entry stays valid until unmapped */
        }
    }
    closedir(dp);
}

/* `titania --clean-cache`: delete the image cache (its entries and .tmp-* leftovers, then the
 * directory, and $XDG_CACHE_HOME/titania when that is empty). Running processes keep the entries
 * they mapped. Prints what it freed; 0 on success (also when there is no cache), 1 on errors. */
int tt_image_cache_clean(void)
{
    char d[4096], top[4096];
    const char *x = getenv("XDG_CACHE_HOME"), *h = getenv("HOME");
    if (x && *x) snprintf(top, sizeof top, "%s/titania", x);
    else if (h && *h) snprintf(top, sizeof top, "%s/.cache/titania", h);
    else { fprintf(stderr, "titania: neither XDG_CACHE_HOME nor HOME is set\n"); return 1; }
    snprintf(d, sizeof d, "%s/images", top);
    DIR *dp = opendir(d);
    if (!dp) { printf("no image cache at %s\n", d); return 0; }
    uint64_t bytes = 0; unsigned n = 0, failed = 0;
    while (struct dirent *de = readdir(dp)) {
        size_t l = strlen(de->d_name);
        bool entry = l > 4 && !strcmp(de->d_name + l - 4, ".img"), tmp = !strncmp(de->d_name, ".tmp-", 5);
        if (!entry && !tmp) continue;   /* only what the cache writes */
        struct stat st;
        if (fstatat(dirfd(dp), de->d_name, &st, AT_SYMLINK_NOFOLLOW) || !S_ISREG(st.st_mode)) continue;
        if (unlinkat(dirfd(dp), de->d_name, 0)) { failed++; continue; }
        bytes += (uint64_t)st.st_blocks * 512; n++;
    }
    closedir(dp);
    bool gone = !rmdir(d);
    if (gone) rmdir(top);   /* only when empty */
    printf("removed %u image cache entr%s (%.1f MiB) from %s%s\n", n, n == 1 ? "y" : "ies", bytes / 1048576.0, d,
           gone ? "" : " (the directory holds other files and was kept)");
    if (failed) { fprintf(stderr, "titania: %u entries could not be removed\n", failed); return 1; }
    return 0;
}

/* map the image at base from its cache entry (creating it); false: copy as before */
static bool image_cache_map(const char *path, const struct stat *st, const uint8_t *file, uint8_t *base, size_t size,
                            size_t hdr, const img_sec *secs, int nsec)
{
    const char *e = getenv("TITANIA_IMAGE_CACHE");
    if (e && !strcmp(e, "0")) return false;
    const char *mn = getenv("TITANIA_IMAGE_CACHE_MIN");
    size_t min = mn ? (size_t)strtoull(mn, NULL, 0) : (size_t)1 << 20;
    if (size < min) return false;
    const char *dir = image_cache_dir();
    if (!dir) return false;
    char real[4096];
    if (!realpath(path, real)) snprintf(real, sizeof real, "%s", path);
    uint64_t h = 1469598103934665603ull;
    auto mix = [&h](const void *p, size_t n) { for (size_t i = 0; i < n; i++) { h ^= ((const uint8_t *)p)[i]; h *= 1099511628211ull; } };
    static const char layout[] = "titania-image-v1";
    mix(layout, sizeof layout); mix(real, strlen(real));
    mix(&st->st_dev, sizeof st->st_dev); mix(&st->st_ino, sizeof st->st_ino); mix(&st->st_size, sizeof st->st_size);
    mix(&st->st_mtim, sizeof st->st_mtim); mix(&size, sizeof size);
    char name[4200];
    snprintf(name, sizeof name, "%s/%016llx.img", dir, (unsigned long long)h);
    int fd = open(name, O_RDONLY | O_CLOEXEC);
    struct stat cs;
    if (fd >= 0 && (fstat(fd, &cs) || (size_t)cs.st_size != size)) { close(fd); fd = -1; unlink(name); }
    if (fd < 0) {
        /* lay the image out: headers at 0, every section at its address, holes read as zeros */
        int t = open(dir, O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
        char tmpname[4300] = "";
        if (t < 0) { snprintf(tmpname, sizeof tmpname, "%s/.tmp-XXXXXX", dir); t = mkostemp(tmpname, O_CLOEXEC); }
        if (t < 0) return false;
        bool ok = ftruncate(t, (off_t)size) == 0;
        size_t fsize = (size_t)st->st_size;
        if (ok && hdr) ok = pwrite(t, file, hdr < fsize ? hdr : fsize, 0) > 0;
        for (int i = 0; ok && i < nsec; i++) {
            size_t len = secs[i].len;
            if (!len || secs[i].off >= fsize || secs[i].va >= size) continue;
            if (len > fsize - secs[i].off) len = fsize - secs[i].off;
            if (len > size - secs[i].va) len = size - secs[i].va;
            for (size_t done = 0; ok && done < len; ) {
                ssize_t w = pwrite(t, file + secs[i].off + done, len - done, (off_t)(secs[i].va + done));
                if (w <= 0) ok = false; else done += (size_t)w;
            }
        }
        if (ok) {
            if (tmpname[0]) ok = rename(tmpname, name) == 0;
            else {
                char proc[64]; snprintf(proc, sizeof proc, "/proc/self/fd/%d", t);
                ok = linkat(AT_FDCWD, proc, AT_FDCWD, name, AT_SYMLINK_FOLLOW) == 0 || errno == EEXIST;
            }
        } else if (tmpname[0]) unlink(tmpname);
        if (!ok) { close(t); return false; }
        fd = t;   /* the same contents, whichever name won */
        const char *cm = getenv("TITANIA_IMAGE_CACHE_MB");
        image_cache_trim(dir, (cm ? strtoull(cm, NULL, 0) : 4096ull) << 20);
        TT_TRACE("image cache: %s laid out as %s\n", path, name);
    }
    void *m = mmap(base, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, 0);
    close(fd);
    return m == base;
}

/* the part of a PE file the loader reads: up to the end of the headers or of the last section's raw data,
 * whichever is further; the whole file when its headers cannot be read (map_pe's checks then reject it) */
static off_t pe_mapped_length(int fd, off_t size)
{
    uint8_t h[4096];
    ssize_t n = pread(fd, h, sizeof h, 0);
    if (n < 0x40 || h[0] != 'M' || h[1] != 'Z') return size;
    uint32_t pe; memcpy(&pe, h + 0x3c, 4);
    if ((uint64_t)pe + 24 > (uint64_t)n || memcmp(h + pe, "PE\0\0", 4)) return size;
    uint16_t nsec, optsz; memcpy(&nsec, h + pe + 6, 2); memcpy(&optsz, h + pe + 20, 2);
    uint64_t sec = (uint64_t)pe + 24 + optsz;
    if (sec + 40ull * nsec > (uint64_t)n || (uint64_t)pe + 24 + 64 > (uint64_t)n) return size;
    uint32_t hdrs; memcpy(&hdrs, h + pe + 24 + 60, 4);   /* SizeOfHeaders: the same offset in PE32 and PE32+ */
    uint64_t end = hdrs > sec + 40ull * nsec ? hdrs : sec + 40ull * nsec;
    for (unsigned i = 0; i < nsec; i++) {
        uint32_t raw, ptr; memcpy(&raw, h + sec + 40 * i + 16, 4); memcpy(&ptr, h + sec + 40 * i + 20, 4);
        if (raw && (uint64_t)ptr + raw > end) end = (uint64_t)ptr + raw;
    }
    end = (end + 0xFFF) & ~0xFFFull;
    return end < (uint64_t)size ? (off_t)end : size;
}

/* The header pages of an image come from the image file itself, as Windows backs an image by its file (an image
 * section) and Wine maps the headers from it (ntdll/unix/virtual.c map_image_into_view): /proc/self/maps then
 * names the file at the image base, which is how Easy Anti-Cheat's EOS Linux module finds the executable of the
 * process it runs in (bug: every image page was anonymous or the image cache's file, and the bootstrapper ended
 * with "Failed to get the process' path", launcher code 208). The content stays what the loader laid out: the
 * mapping is private and written at once (the rest of the last page past SizeOfHeaders zeroed, as an anonymous
 * layout has it), so the pages are the process's own copies and a later change of the file does not show
 * through; the area keeps naming the file. Only when no section starts inside those pages (SectionAlignment
 * below the page size), nor from a noexec mount. A failure leaves the laid-out copy. */
static void map_headers_from_file(int fd, const uint8_t *file, uint8_t *base, size_t size_of_headers, const IMAGE_SECTION_HEADER *sec, int nsec)
{
    size_t hdr = (size_of_headers + 0xFFF) & ~(size_t)0xFFF;
    if (!size_of_headers) return;
    for (int i = 0; i < nsec; i++) if (sec[i].VirtualAddress < hdr) return;
    /* a file on a noexec mount maps without the right to become executable: VirtualProtect(PAGE_EXECUTE_*) over the
     * whole image (packers, hook libraries) would fail on the header pages (review 102 F3): keep the copy there */
    struct statvfs vs;
    if (fstatvfs(fd, &vs) || (vs.f_flag & ST_NOEXEC)) return;
    void *p = mmap(base, hdr, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, 0);
    if (p != base) {   /* a failed MAP_FIXED may have unmapped the range already: the laid-out copy again */
        if (p != MAP_FAILED) munmap(p, hdr);
        if (mmap(base, hdr, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == base) memcpy(base, file, size_of_headers);
        return;
    }
    memset(base + size_of_headers, 0, hdr - size_of_headers);
    for (size_t o = 0; o < size_of_headers; o += 0x1000) { volatile uint8_t *b = base + o; *b = *b; }   /* private copies now */
}

/* Base relocations, checked block by block (review R1): the directory, each block and each fixup lie inside
 * the image. Only a block on the last page needs a check per fixup. Every type through ntdll's
 * LdrProcessRelocationBlock (HIGHADJ consumes the entry after it); an unknown type fails, as on Windows. */
WINAPI USHORT *tt_LdrProcessRelocationBlock(void *page, UINT count, USHORT *relocs, INT_PTR delta);
static bool apply_relocations(uint8_t *base, size_t size, const IMAGE_DATA_DIRECTORY *rd, INT_PTR delta)
{
    if (!rd->VirtualAddress || !rd->Size) return true;
    if (!rva_in(size, rd->VirtualAddress, rd->Size)) return false;
    uint8_t *p = base + rd->VirtualAddress, *end = p + rd->Size;
    while (end - p >= 8) {
        DWORD page, blk;
        memcpy(&page, p, 4); memcpy(&blk, p + 4, 4);
        if (!blk) break;                                    /* padding after the last block */
        if (blk < 8 || blk > (size_t)(end - p) || page >= size) return false;
        UINT count = (blk - 8) / 2;
        USHORT *e = (USHORT *)(p + 8);
        if (size - page < 0x1000 + 8)                       /* the image ends within reach of this page's fixups */
            for (UINT k = 0; k < count; k++) {
                static const BYTE width[16] = { 0, 2, 2, 4, 2, 0, 0, 0, 0, 0, 8 };
                if ((size_t)(e[k] & 0xFFF) + width[e[k] >> 12] > size - page) return false;
                if (e[k] >> 12 == 4) k++;                   /* HIGHADJ: the next entry is its low half, not a fixup */
            }
        if (!tt_LdrProcessRelocationBlock(base + page, count, e, delta)) return false;
        p += blk;
    }
    return true;
}
/* the TLS directory and the addresses in it (relocated) inside the image */
static bool tls_dir_ok(const uint8_t *base, size_t size, const IMAGE_DATA_DIRECTORY *td)
{
    if (!td->Size) return true;                             /* tls_register ignores it then */
    if (!rva_in(size, td->VirtualAddress, sizeof(IMAGE_TLS_DIRECTORY_N))) return false;
    const IMAGE_TLS_DIRECTORY_N *t = (const IMAGE_TLS_DIRECTORY_N *)(base + td->VirtualAddress);
    auto in = [&](uint64_t va, uint64_t len) { return va >= (uintptr_t)base && rva_in(size, va - (uintptr_t)base, len); };
    if (t->EndAddressOfRawData < t->StartAddressOfRawData) return false;
    if ((t->StartAddressOfRawData || t->EndAddressOfRawData) && !in(t->StartAddressOfRawData, t->EndAddressOfRawData - t->StartAddressOfRawData)) return false;
    return (!t->AddressOfIndex || in(t->AddressOfIndex, 4)) && (!t->AddressOfCallBacks || in(t->AddressOfCallBacks, sizeof(PE_ULONG_PTR)));
}

/* the image size of a file whose DOS and NT headers map_pe accepted (page-aligned SizeOfImage), 0 unless the headers
 * and every section lie inside the image and the section table inside the file (STATUS_INVALID_IMAGE_FORMAT);
 * tests/fuzz/pe_fuzz.cpp runs it on any bytes */
static size_t pe_image_size(const char *path, const uint8_t *file, size_t fsize)
{
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)file;
    const IMAGE_NT_HEADERS_N *nt = (const IMAGE_NT_HEADERS_N *)(file + dos->e_lfanew);
    const IMAGE_OPTIONAL_HEADER_N *oh = &nt->OptionalHeader;
    size_t size = (oh->SizeOfImage + 0xFFF) & ~0xFFFul;
    size_t sec_off = (size_t)dos->e_lfanew + 24 + nt->FileHeader.SizeOfOptionalHeader;
    size_t sec_end = sec_off + (size_t)nt->FileHeader.NumberOfSections * 40;   /* the section table is read from the image too */
    if (!size || oh->SizeOfHeaders > size || oh->SizeOfHeaders > fsize || sec_end > fsize || sec_end > size) return 0;
    const IMAGE_SECTION_HEADER *s = (const IMAGE_SECTION_HEADER *)(file + sec_off);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        size_t vs = s[i].VirtualSize ? s[i].VirtualSize : s[i].SizeOfRawData;
        if ((size_t)s[i].VirtualAddress + vs > size) { tt_log("%s: section %d lies outside the image\n", path, i); return 0; }
    }
    return size;
}

/* The headers the loader reads from the laid-out image (DOS and NT headers, the section table) must be the file's
 * ones it checked: a section whose RVA lies in the header pages overwrites them (bug: a section over the header
 * page gave e_lfanew a new value and pe_dir() read outside the image; found by tests/fuzz/pe_fuzz.cpp). Sections
 * laid out over the headers with the same bytes (file alignment = section alignment) still load. */
static bool pe_headers_intact(const uint8_t *base, size_t size, const uint8_t *file)
{
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)file;
    const IMAGE_NT_HEADERS_N *nt = (const IMAGE_NT_HEADERS_N *)(file + dos->e_lfanew);
    size_t sec_end = (size_t)dos->e_lfanew + 24 + nt->FileHeader.SizeOfOptionalHeader + (size_t)nt->FileHeader.NumberOfSections * 40;
    /* only what was copied as headers: a section table reaching past SizeOfHeaders loads as before */
    if (memcmp(base, file, std::min<size_t>(sec_end, nt->OptionalHeader.SizeOfHeaders))) return false;   /* pe_image_size: inside both */
    /* With a small SizeOfHeaders (0 is legal) little or nothing is compared, so the headers read from the image
     * from here on (nt_headers, pe_dir, the section table) are bounded by the image itself, as RtlImageNtHeader
     * does on Windows (bug, review 143 M1: SizeOfHeaders 0 and a section at VA 0 with e_lfanew 0x7ff00000 made
     * pe_dir read outside the image). Headers anywhere in the image still load. */
    uint32_t lf; memcpy(&lf, base + 0x3c, 4);   /* size >= one page */
    if ((uint64_t)lf + sizeof(IMAGE_NT_HEADERS_N) > size) return false;   /* covers all 16 data directories */
    const IMAGE_NT_HEADERS_N *mn = (const IMAGE_NT_HEADERS_N *)(base + lf);
    if ((uint64_t)lf + 24 + mn->FileHeader.SizeOfOptionalHeader + 40ull * mn->FileHeader.NumberOfSections > size) return false;
    return mn->OptionalHeader.SizeOfHeaders <= size;   /* protect_sections mprotects that many bytes */
}

static tt_module *map_pe(const char *path, DWORD *err)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { *err = ERROR_MOD_NOT_FOUND; return NULL; }
    struct stat st; fstat(fd, &st);
    /* only the headers and the sections' raw data are mapped, not data appended after them (an installer's
     * payload: Inno Setup's 1.6 GiB 4Classic setup did not fit a 32-bit process's free address space and its
     * load failed with ERROR_MOD_NOT_FOUND); st.st_size is that length from here on */
    st.st_size = pe_mapped_length(fd, st.st_size);
    uint8_t *file = ((uint8_t*)mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0));
    struct FdClose { int fd; ~FdClose() { close(fd); } } fd_guard{ fd };   /* open until the headers are mapped from it */
    if (file == MAP_FAILED) { *err = ERROR_MOD_NOT_FOUND; return NULL; }
    struct Unmap { uint8_t *p; size_t n; ~Unmap() { munmap(p, n); } } file_guard{ file, (size_t)st.st_size };
    auto bad = [err]() -> tt_module * { *err = 193; /* ERROR_BAD_EXE_FORMAT */ return NULL; };
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)file;
    if (st.st_size < 0x200 || dos->e_magic != 0x5A4D) return bad();
    if (dos->e_lfanew < 0 || (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS_N) > (size_t)st.st_size) return bad();
    IMAGE_NT_HEADERS_N *nt = ((IMAGE_NT_HEADERS_N*)(void *)(file + dos->e_lfanew));
    if (nt->Signature != 0x4550) return bad();
#ifdef __x86_64__
    if (nt->FileHeader.Machine == 0x14C && nt->OptionalHeader.Magic == 0x10B) {   /* .NET IL-only images run as PE32+ */
        tt_module *m = map_il_only(path, file, (size_t)st.st_size, err);
        if (m || *err != 193) return m;
    }
#endif
    if (nt->FileHeader.Machine != PE_MACHINE || nt->OptionalHeader.Magic != PE_MAGIC) {
        tt_log("%s: a %s image (machine %#x) cannot be loaded into a %s process\n", path,
               nt->FileHeader.Machine == 0x14C ? "32-bit" : nt->FileHeader.Machine == 0x8664 ? "64-bit" : "foreign",
               nt->FileHeader.Machine, TT_64 ? "64-bit" : "32-bit");
        return bad();
    }
    IMAGE_OPTIONAL_HEADER_N *oh = &nt->OptionalHeader;
    size_t size = pe_image_size(path, file, (size_t)st.st_size);
    if (!size) return bad();
    /* address space from the runtime's allocator (kernel32.cpp tt_vm_map: the preferred base may lie in its pools) */
    uint8_t *base = (oh->ImageBase & 0xFFFF) || !oh->ImageBase ? NULL : (uint8_t *)tt_vm_map((void *)oh->ImageBase, size, PROT_READ | PROT_WRITE, 0);
    if (!base) {
        /* Windows refuses only images marked RELOCS_STRIPPED; one without that flag and without fixups
         * (forwarder-only DLLs such as python3.dll) has nothing to patch and maps anywhere */
        if (nt->FileHeader.Characteristics & 1 /* RELOCS_STRIPPED */) {
            tt_log("%s: preferred base %#llx unavailable and image has no relocations\n", path, (unsigned long long)oh->ImageBase);
            return bad();
        }
        /* on the 64 KiB allocation granularity, from the top of the address space: where Windows relocates images */
        base = (uint8_t *)tt_vm_map(NULL, size, PROT_READ | PROT_WRITE, TT_VM_TOP_DOWN);
        if (!base) return bad();
    }
    IMAGE_SECTION_HEADER *sec = ((IMAGE_SECTION_HEADER*)(void *)((uint8_t *)&nt->OptionalHeader + nt->FileHeader.SizeOfOptionalHeader));
    std::vector<img_sec> secs;
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        size_t raw_sz = sec[i].SizeOfRawData;
        if (sec[i].VirtualSize && raw_sz > sec[i].VirtualSize) raw_sz = sec[i].VirtualSize;
        if (raw_sz && sec[i].PointerToRawData + raw_sz <= (size_t)st.st_size) secs.push_back({ sec[i].VirtualAddress, sec[i].PointerToRawData, raw_sz });
    }
    if (!image_cache_map(path, &st, file, base, size, oh->SizeOfHeaders, secs.data(), (int)secs.size())) {
        memcpy(base, file, oh->SizeOfHeaders);
        for (const img_sec &x : secs) memcpy(base + x.va, file + x.off, x.len);
    }
    map_headers_from_file(fd, file, base, oh->SizeOfHeaders, sec, nt->FileHeader.NumberOfSections);
    if (!pe_headers_intact(base, size, file)) {
        tt_log("%s: a section overwrites the headers\n", path);
        tt_vm_unmap(base, size);
        return bad();
    }
    /* relocations: a malformed block fails the load with STATUS_INVALID_IMAGE_FORMAT (ERROR_BAD_EXE_FORMAT) instead of
     * writing outside the image. The TLS directory is checked where it is registered (tls_dir_ok). */
    int64_t delta = (int64_t)((uint64_t)(uintptr_t)base - (uint64_t)oh->ImageBase);   /* wraps: an ImageBase past INT64_MAX (found by pe_fuzz) */
    if (delta && !apply_relocations(base, size, pe_dir(base, DIR_BASERELOC), (INT_PTR)delta)) {
        tt_log("%s: relocations outside the image\n", path);
        tt_vm_unmap(base, size);
        return bad();
    }
    if (delta) ((IMAGE_NT_HEADERS_N *)(base + dos->e_lfanew))->OptionalHeader.ImageBase = (ULONGLONG)(uintptr_t)base;
    tt_module *m = ((tt_module*)calloc(1, sizeof *m));
    m->base = base; m->size = size;
    m->unix_path = realpath(path, NULL);
    extern void tt_share_image_add(const void *key, const char *path);
    tt_share_image_add(base, m->unix_path);   /* a running image: no writing, no deleting (share.cpp) */
    char *wp = tt_unix_to_win(m->unix_path ? m->unix_path : path);
    m->win_path = tt_u2w(wp, -1); free(wp);
    base_name_lower(path, m->name, sizeof m->name, false);
    m->entry = oh->AddressOfEntryPoint ? base + oh->AddressOfEntryPoint : NULL;
    m->tls_index = -1;
    m->refcount = 1;
    const IMAGE_DATA_DIRECTORY *ed = pe_dir(base, DIR_EXCEPTION);
    if (ed->Size && rva_in(size, ed->VirtualAddress, ed->Size)) {   /* one outside the image is ignored: no unwind data */
        m->pdata = (RUNTIME_FUNCTION *)(base + ed->VirtualAddress); m->npdata = ed->Size / sizeof(RUNTIME_FUNCTION);
    }
    return m;
}

static void protect_sections(tt_module *m)
{
    IMAGE_NT_HEADERS_N *nt = nt_headers(m->base);
    IMAGE_SECTION_HEADER *sec = ((IMAGE_SECTION_HEADER*)(void *)((uint8_t *)&nt->OptionalHeader + nt->FileHeader.SizeOfOptionalHeader));
    mprotect(m->base, (nt->OptionalHeader.SizeOfHeaders + 0xFFF) & ~0xFFFul, PROT_READ);
    tt_memory_register(m->base, m->size, 0x02, 0x1000000 /* MEM_IMAGE */, m->base);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        size_t vs = sec[i].VirtualSize ? sec[i].VirtualSize : sec[i].SizeOfRawData;
        uint8_t *start = m->base + sec[i].VirtualAddress;
        size_t len = (vs + 0xFFF) & ~0xFFFul;
        int prot = section_prot(sec[i].Characteristics);
        mprotect(start, len, prot);
        tt_memory_register(start, len, prot_to_win(prot), 0x1000000, m->base);
    }
}

/* ------------------------------------------------------------------ redistributables: the import scan */

/* Microsoft's redistributables (src/redist.cpp) have no builtins: a program or DLL importing one of their DLLs waits
 * for the install. Before a load maps anything (the program's start, a LoadLibrary), the scan reads the import tables
 * of the files it would map, from the files, and installs what is missing in one run, with the loader lock free
 * (review 120 H1: other threads' loads, thread starts and exits go on meanwhile). Its search results then serve that
 * load (review 120 M3): each (importer, name) pair is searched once. */
extern int tt_redist_dll_missing(const char *lname, int at_start);   /* src/redist.cpp */
extern int tt_redist_start(const char *const *names, int n, int at_start);
extern bool tt_redist_automatic(void);
extern int tt_redist_is_trigger(const char *lname);
void tt_dotnet_missing(const char *exe, const void *image, std::vector<std::string> &missing);   /* src/redist_dotnet.cpp */
extern bool tt_builtin_stub_file(const char *unix_path);   /* src/builtin_programs.cpp */
extern "C" bool tt_sxs_find_dll_xml(const char *xml, size_t len, const char *unix_path, const char *name, char *out, size_t outsz);
static bool import_dir_ok(const tt_module *m, const IMAGE_DATA_DIRECTORY *id);
namespace {
struct scan_hit { std::string importer, name, path; bool cached; };   /* name: lowercase as imported; path "": not found */
struct scan_file { std::string path, manifest; };                    /* path: its realpath (the module's unix_path) */
}
/* this thread's scan while its load runs (loaded and read under the loader lock); null: none */
static __thread std::vector<scan_hit> *scan_hits;
static void scan_clear(void) { delete scan_hits; scan_hits = nullptr; }
/* how often this thread holds the loader lock (glibc's recursive mutex: the owner's TID and the count) */
static int loader_lock_depth(void)
{
    return tt_loader_lock.__data.__owner == (int)gettid() ? (int)tt_loader_lock.__data.__count : 0;
}
bool tt_loader_lock_held(void) { return loader_lock_depth() > 0; }   /* src/redist.cpp: an install must not wait under it */

/* a PE file's imported DLL names and its manifest of resource 2 (how its own imports bind side-by-side assemblies),
 * read from the file */
static void file_scan(const char *path, std::vector<std::string> &imports, std::string &manifest)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    auto rd = [&](uint64_t off, void *b, size_t n) { return pread(fd, b, n, (off_t)off) == (ssize_t)n; };
    uint8_t h[4096];
    ssize_t hn = pread(fd, h, sizeof h, 0);
    uint32_t pe = hn >= 0x40 ? *(uint32_t *)(h + 0x3C) : 0;
    if (hn < 0x40 || h[0] != 'M' || h[1] != 'Z' || pe > (uint32_t)hn - 26 || memcmp(h + pe, "PE\0\0", 4)) { close(fd); return; }
    uint16_t nsec = *(uint16_t *)(h + pe + 6), optsz = *(uint16_t *)(h + pe + 20);
    bool pe64 = *(uint16_t *)(h + pe + 24) == 0x20B;
    uint32_t dirs = pe + 24 + (pe64 ? 112 : 96), sec_at = pe + 24 + optsz;
    if (dirs + 8 * 3 > (uint32_t)hn || sec_at + 40u * nsec > (uint32_t)hn) { close(fd); return; }
    uint32_t ndirs = *(uint32_t *)(h + dirs - 4);   /* NumberOfRvaAndSizes: a directory past it is absent, as pe_dir */
    uint32_t imp = ndirs > DIR_IMPORT ? *(uint32_t *)(h + dirs + 8 * DIR_IMPORT) : 0, rsrc = ndirs > 2 ? *(uint32_t *)(h + dirs + 8 * 2) : 0;
    auto file_off = [&](uint32_t r, uint64_t &off) {
        for (uint16_t i = 0; i < nsec; i++) {
            const uint8_t *sh = h + sec_at + 40u * i;
            uint32_t va = *(uint32_t *)(sh + 12), raw = *(uint32_t *)(sh + 20), rs = *(uint32_t *)(sh + 16);
            if (r >= va && r - va < rs) { off = (uint64_t)raw + (r - va); return true; }
        }
        return false;
    };
    uint64_t off;
    /* up to the first descriptor without a name or IAT, as the loader (review 120 L6) */
    for (int i = 0; imp && i < 512 && file_off(imp + 20u * i, off); i++) {
        uint32_t d[5];
        if (!rd(off, d, sizeof d) || !d[3] || !d[4]) break;
        uint64_t noff; char name[128] = "";
        if (!file_off(d[3], noff) || pread(fd, name, sizeof name - 1, (off_t)noff) <= 0) continue;
        imports.push_back(name);
    }
    /* RT_MANIFEST (24) / 2 / the first language: IMAGE_RESOURCE_DIRECTORY entries (id, data; the high bit of data: a
     * subdirectory), offsets from the resource section's start */
    auto entry = [&](uint32_t dir, int id, uint32_t &data) {
        uint64_t o;
        uint16_t cnt[2];
        if (!file_off(rsrc + dir, o) || !rd(o + 12, cnt, sizeof cnt)) return false;
        for (unsigned k = cnt[0]; k < (unsigned)cnt[0] + cnt[1] && k < 4096; k++) {   /* the id entries follow the named */
            uint32_t e[2];
            if (!rd(o + 16 + 8ull * k, e, sizeof e)) return false;
            if (id < 0 || e[0] == (uint32_t)id) { data = e[1]; return true; }
        }
        return false;
    };
    uint32_t d1, d2, d3, de[2];
    if (rsrc && entry(0, 24, d1) && (d1 >> 31) && entry(d1 & 0x7FFFFFFF, 2, d2) && (d2 >> 31) && entry(d2 & 0x7FFFFFFF, -1, d3) &&
        !(d3 >> 31) && file_off(rsrc + d3, off) && rd(off, de, sizeof de) && de[1] && de[1] <= 65536 && file_off(de[0], off)) {
        manifest.resize(de[1]);
        if (!rd(off, &manifest[0], de[1])) manifest.clear();
    }
    close(fd);
}

/* the DLLs a mapped program imports, with its delay-loaded ones (ImgDelayDescr: Attributes, DllNameRVA, ...; Attributes
 * without bit 0: VC6's virtual addresses) */
static void image_imports(tt_module *m, std::vector<std::string> &out)
{
    const IMAGE_DATA_DIRECTORY *id = pe_dir(m->base, DIR_IMPORT);
    if (id->Size && import_dir_ok(m, id))   /* a bad directory: resolve_imports refuses the program */
        for (IMAGE_IMPORT_DESCRIPTOR *d = (IMAGE_IMPORT_DESCRIPTOR *)rva(m, id->VirtualAddress); d->Name && d->FirstThunk; d++)
            out.push_back((const char *)rva(m, d->Name));
    const IMAGE_DATA_DIRECTORY *dl = pe_dir(m->base, 13);
    for (uint64_t r = dl->VirtualAddress; dl->VirtualAddress && dl->Size && rva_in(m->size, r, 32); r += 32) {
        const DWORD *d = (const DWORD *)(m->base + r);
        if (!d[1]) break;
        uint64_t n = d[0] & 1 ? d[1] : (uint64_t)(DWORD)(d[1] - (DWORD)(uintptr_t)m->base);
        if (!rva_str(m->base, m->size, n)) break;
        out.push_back((const char *)m->base + n);
    }
}

/* The trigger DLLs (lowercase, no extension) the import closure lacks. `todo`: names and the index in `files` of the
 * file importing them (-1: the program `exe`, whose manifest binds through sxs_importer). Each DLL's imports bind
 * through that DLL's own manifest (review 120 M2: a private Microsoft.VC90.CRT beside a DLL is no missing runtime). */
static void scan_closure(tt_module *exe, std::vector<std::pair<std::string, int>> &todo, std::vector<scan_file> &files,
                         std::vector<std::string> &missing)
{
    if (!scan_hits) scan_hits = new std::vector<scan_hit>;
    for (size_t i = 0; i < todo.size(); i++) {
        const std::string name = todo[i].first;
        const int from = todo[i].second;
        char lname[64], low[128], found[4096];
        base_name_lower(name.c_str(), lname, sizeof lname, true);
        if (is_builtin_only(lname) || !strncmp(lname, "api-ms-", 7) || !strncmp(lname, "ext-ms-", 7)) continue;
        char ovr = dll_override(lname);
        if (ovr == 'b' && builtin_group(lname)) continue;
        if (tt_find_module_by_name(name.c_str())) continue;   /* loaded already: the load takes that module, no search */
        snprintf(low, sizeof low, "%s", name.c_str());
        for (char *c = low; *c; c++) *c = (char)tolower((unsigned char)*c);
        std::string imp = from < 0 ? (exe->unix_path ? exe->unix_path : "") : files[from].path;
        bool dup = false;
        for (const scan_hit &h : *scan_hits) if (h.name == low && h.importer == imp) { dup = true; break; }
        if (dup) continue;
        /* found through the DLL's own manifest: not served from here, the load's own search records the binding for
         * FindActCtxSectionString (msvcr90's initialisation asks) */
        bool there = from >= 0 && !files[from].manifest.empty() &&
                     tt_sxs_find_dll_xml(files[from].manifest.data(), files[from].manifest.size(), files[from].path.c_str(), name.c_str(), found, sizeof found);
        bool cached = !there;
        if (!there) {
            tt_module *prev = sxs_importer;
            sxs_importer = from < 0 ? exe : nullptr;
            there = find_dll(name.c_str(), found, sizeof found);
            sxs_importer = prev;
        }
        scan_hits->push_back({ imp, low, there ? found : "", cached });
        if (there) {
            if (tt_builtin_stub_file(found)) continue;
            char *rp = realpath(found, nullptr);
            std::string key = rp ? rp : found;
            free(rp);
            bool seen = false;
            for (const scan_file &f : files) if (f.path == key) { seen = true; break; }
            if (seen || files.size() >= 256) continue;
            std::vector<std::string> imps;
            std::string man;
            file_scan(found, imps, man);
            files.push_back({ key, man });
            for (const std::string &n : imps) todo.push_back({ n, (int)files.size() - 1 });
            continue;
        }
        if (builtin_group(lname) && ovr != 'n') continue;
        if (tt_redist_is_trigger(lname) && std::find(missing.begin(), missing.end(), lname) == missing.end()) missing.push_back(lname);
    }
}

/* what the scan found for `name` imported by the module whose imports are being resolved: 1 found (path), 0 not
 * found, -1 not scanned */
static int scan_cached(const char *name, char *path, size_t n)
{
    if (!scan_hits || !sxs_importer || !sxs_importer->unix_path) return -1;
    char low[128];
    snprintf(low, sizeof low, "%s", name);
    for (char *c = low; *c; c++) *c = (char)tolower((unsigned char)*c);
    for (const scan_hit &h : *scan_hits)
        if (h.cached && h.name == low && h.importer == sxs_importer->unix_path) {
            if (h.path.empty()) return 0;
            snprintf(path, n, "%s", h.path.c_str());
            return 1;
        }
    return -1;
}

/* install what a scan found missing, with the loader lock free when this thread holds it once; held deeper (a DllMain's
 * LoadLibrary, a forwarder) the install goes to the background and the load fails as on Windows (review 120 H1).
 * Called with no names as well: the prefix hook's held-back installs go to the background. true: something was installed. */
static bool scan_install(const std::vector<std::string> &missing, bool at_start)
{
    std::vector<const char *> names;
    for (const std::string &n : missing) names.push_back(n.c_str());
    int depth = loader_lock_depth();
    if (depth == 1) pthread_mutex_unlock(&tt_loader_lock);
    int r = tt_redist_start(names.data(), (int)names.size(), at_start);
    if (depth == 1) pthread_mutex_lock(&tt_loader_lock);
    if (r) { tt_sxs_flush(); if (scan_hits) scan_hits->clear(); }   /* the install changed what the searches find */
    return r;
}

/* Before the program's imports load (tt_load_exe): the redistributables it cannot start without (trigger DLLs without a
 * builtin that no search finds, in its imports, its delay-loaded imports and, through the files found, those of its
 * DLLs; the .NET Framework for a .NET program, the .NET runtimes a .NET 5+ program's runtimeconfig.json names) install together, in one window (src/redist.cpp, tt_redist_start). */
static void redist_start_scan(tt_module *exe)
{
    std::vector<std::string> missing;
    if (!tt_list_imports && tt_redist_automatic()) {
        std::vector<std::string> imps;
        image_imports(exe, imps);
        std::vector<std::pair<std::string, int>> todo;
        for (const std::string &n : imps) todo.push_back({ n, -1 });
        if (pe_dir(exe->base, 14)->VirtualAddress && !builtin_group("mscoree")) missing.push_back("mscoree");   /* a .NET program */
        tt_dotnet_missing(exe->unix_path, exe->base, missing);   /* a .NET (Core) program's runtimes (src/redist_dotnet.cpp) */
        std::vector<scan_file> files;
        scan_closure(exe, todo, files, missing);
    }
    scan_install(missing, true);
}

/* the game's amd_ags file the builtin last stood in for (under the loader lock) */
static char *ags_replaced;
bool tt_loader_replaced_native(const char *lname, char *out, size_t n)
{
    tt::ScopedLock l(tt_loader_lock);
    if (strcmp(lname, TT_64 ? "amd_ags_x64" : "amd_ags_x86") || !ags_replaced) return false;
    snprintf(out, n, "%s", ags_replaced);
    return true;
}

/* An IL-only .NET assembly (CLR header, COMIMAGE_FLAGS_ILONLY) that .NET (Core)'s runtime maps with LoadLibrary in a
 * 32-bit process: CoreCLR only reads it, as a 64-bit process gets such images (map_il_only), so its mscoree.dll import
 * and entry point (_CorDllMain, the .NET Framework's) are left alone. Bug: a 32-bit .NET 8 program in a prefix without
 * the .NET Framework failed to load mscorlib.dll ("cannot load dependency mscoree.dll"), review N3. */
static bool coreclr_il_image(tt_module *m)
{
    if (TT_64) return false;   /* 64-bit: map_il_only already, or a PE32+ image whose imports are real */
    const IMAGE_DATA_DIRECTORY *clr = pe_dir(m->base, 14);
    if (!clr->Size || !rva_in(m->size, clr->VirtualAddress, 72)) return false;
    DWORD flags = *(const DWORD *)(m->base + clr->VirtualAddress + 16);
    if (!(flags & 1 /* ILONLY */)) return false;
    return tt_find_module_by_name("coreclr.dll") != nullptr;
}

static void notify_dll(tt_module *m, ULONG reason);
tt_module *tt_load_library(const char *name, DWORD *err)
{
    DWORD dummy; if (!err) err = &dummy;
    pthread_mutex_lock(&tt_loader_lock);
    bool by_path = strchr(name, '\\') || strchr(name, '/');   /* by path: matched by the file below */
    tt_module *m = by_path ? NULL : tt_find_module_by_name(name);
    if (m) { m->refcount++; pthread_mutex_unlock(&tt_loader_lock); return m; }

    char lname[64]; base_name_lower(name, lname, sizeof lname, true);
    bool only_builtin = false;
    if (is_builtin_only(lname)) only_builtin = true;
    if (!strncmp(lname, "api-ms-", 7) || !strncmp(lname, "ext-ms-", 7)) only_builtin = true;
    char ovr = only_builtin ? 0 : dll_override(lname);
    /* =b: the builtin without a search, except AGS, whose builtin needs the game's file to know its interface version
     * (bug: amd_ags_x64=b, Proton's habit, made a 5.0-5.4.0 game run on the 5.4.1 layouts); the builtin wins below */
    bool ags = !strcmp(lname, TT_64 ? "amd_ags_x64" : "amd_ags_x86");
    if (ovr == 'b' && builtin_group(lname) && !ags) only_builtin = true;

    char path[4096] = "";
    bool have_file = false, new_builtin = false;
    struct ScanOwner { bool on = false; ~ScanOwner() { if (on) scan_clear(); } } scan_owner;   /* this load's scan */
    if (!only_builtin) {
        bool sys_path = false;
        if (by_path) {
            char *up = (name[0] == '/') ? strdup(name) : tt_win_to_unix(name);
            sys_path = up && in_system_dir(up);
            if (up && access(up, R_OK) == 0) { snprintf(path, sizeof path, "%s", up); have_file = true; }
            if (have_file && !TT_64) wow64_dll_redirect(path, sizeof path);
            free(up);
            if (have_file && sys_path && tt_builtin_stub_file(path)) have_file = false;
            /* this file is loaded already: an in-memory hit, before the redist scan and its PE parsing (review 138 F1) */
            if (have_file) {
                if (char *rp = realpath(path, NULL)) {
                    tt_module *o = module_by_file(rp);
                    free(rp);
                    if (o) { o->refcount++; pthread_mutex_unlock(&tt_loader_lock); return o; }
                }
            }
        }
        if (!have_file) {   /* the scan's result where it searched this already (review 120 M3) */
            int c = by_path ? -1 : scan_cached(name, path, sizeof path);
            char bn[128]; base_name_lower(name, bn, sizeof bn, false);
            /* a system-directory path without a file there: what Titania has in its place (DXVK for d3d9, else
             * the builtin), never the program's own copy of that name */
            have_file = c < 0 ? (sys_path ? search_dll(bn, path, sizeof path, true) : find_dll(name, path, sizeof path)) : c == 1;
        }
        /* the stub file of a builtin (system32\mscoree.dll, src/builtin_programs.cpp) is not a native DLL */
        if (have_file && tt_builtin_stub_file(path)) have_file = false;
        bool has_builtin = builtin_group(lname) && ovr != 'n';
        /* a load from outside a scan (a LoadLibrary; the program's start has its own, redist_start_scan): the import
         * closure of the file found, or the name itself (a bare name: a full path that does not exist is a missing
         * file, not a missing runtime, review 73b L6), installed before anything maps, without the loader lock */
        /* (not for a game's amd_ags DLL: the builtin stands in, the file never maps) */
        if (!tt_list_imports && !scan_hits && !loading_exe_imports && loader_lock_depth() == 1 && !(ags && ovr != 'n') && tt_redist_automatic()) {
            std::vector<std::string> missing;
            std::vector<scan_file> files;
            std::vector<std::pair<std::string, int>> todo;
            scan_hits = new std::vector<scan_hit>;
            scan_owner.on = true;
            if (have_file) {
                char *rp = realpath(path, nullptr);
                files.push_back({ rp ? rp : path, "" });
                free(rp);
                std::vector<std::string> imps;
                file_scan(path, imps, files[0].manifest);
                for (const std::string &n : imps) todo.push_back({ n, 0 });
                scan_closure(nullptr, todo, files, missing);
            } else if (!by_path && !has_builtin && tt_redist_is_trigger(lname)) missing.push_back(lname);
            if (!missing.empty()) {
                bool installed = scan_install(missing, false);
                /* the lock was free: another thread may have loaded it meanwhile, also when nothing was installed (a
                 * cancel, or another thread's window owns the entry; review 120 R1: looked up only after an install) */
                if (!by_path) m = tt_find_module_by_name(name);
                else if (char *rp = have_file ? realpath(path, NULL) : NULL) { m = module_by_file(rp); free(rp); }
                if (m) { m->refcount++; pthread_mutex_unlock(&tt_loader_lock); return m; }
                if (installed && !have_file) have_file = find_dll(name, path, sizeof path) && !tt_builtin_stub_file(path);
            }
        }
        /* not found: the runtime that has it installs in the background (a nested load must not wait under the loader
         * lock), or an install this process did not wait for put it on the Path (1: search again) */
        if (!have_file && !by_path && !has_builtin && !tt_list_imports && tt_redist_dll_missing(lname, loading_exe_imports))
            have_file = find_dll(name, path, sizeof path) && !tt_builtin_stub_file(path);
    }
    /* AMD GPU Services: games ship AMD's amd_ags DLL, which needs AMD's Windows driver; the builtin replaces it
     * (TITANIA_DLLOVERRIDES=amd_ags_x64=n keeps it), as Proton does. The game's file stays the module's name and
     * tells the builtin which AGS interface version the game was built with (src/amd_ags.cpp). */
    char *ags_file = NULL;
    if (!only_builtin && ovr != 'n' && ags) {
        if (have_file) {
            ags_file = strdup(path);
            free(ags_replaced);
            ags_replaced = strdup(path);
            TT_TRACE("%s: the builtin stands in for %s\n", lname, path);
        }
        have_file = false;
    }
    /* an anti-cheat client DLL the Proton runtime's bridge stands in for (src/anticheat.cpp; TITANIA_EAC, TITANIA_BATTLEYE) */
    char *stands_for = NULL;   /* the game's DLL a bridge is loaded for */
    if (!only_builtin && ovr != 'n' && (lname[0] == 'e' || lname[0] == 'b')) {
        char bridge[4096];
        if (tt_anticheat_bridge(lname, have_file ? path : NULL, bridge, sizeof bridge)) {
            if (have_file) stands_for = strdup(path);
            snprintf(path, sizeof path, "%s", bridge);
            have_file = true;
        }
    }
    if (have_file) {
        if (char *rp = realpath(path, NULL)) {   /* this file is loaded already (under any name) */
            tt_module *o = module_by_file(rp);
            free(rp);
            if (o) { o->refcount++; free(stands_for); pthread_mutex_unlock(&tt_loader_lock); return o; }
        }
        TT_TRACE("loading native %s from %s\n", name, path);
        /* Microsoft's 64-bit XAudio2 2.0-2.7 keeps heap pointers in 43 bits (Windows 7's 8 TB user space): it runs on the
         * low address-space layout only (src/kernel32.cpp; review 120 L4) */
        extern bool tt_vm_low;
        static bool xa_said;
        if (TT_64 && !tt_vm_low && !strncmp(lname, "xaudio2_", 8) && lname[8] >= '0' && lname[8] <= '7' && !lname[9] && !xa_said) {
            xa_said = true;
            tt_log("%s: Microsoft's 64-bit XAudio2 2.0-2.7 needs program memory below 8 TB, which this process does not have "
                   "(TITANIA_VM_LAYOUT=legacy, an RLIMIT_AS limit or the kernel's legacy layout): it may crash\n", name);
        }
        m = map_pe(path, err);
        if (m && stands_for) {
            /* the module is the game's DLL to the program (GetModuleFileName: the bridge finds the game's Linux
             * library next to that name); its file, and with it its Linux half, is the runtime's */
            if (char *wp = tt_unix_to_win(stands_for)) { free(m->win_path); m->win_path = tt_u2w(wp, -1); free(wp); }
        }
        free(stands_for);
        if (m) {
            /* a program file loaded as a library: as on Windows, decided once here from the header as mapped (a DLL may
             * wipe its header later, review 76 F1), its entry point is not the program's start (bug: LoadLibrary ran the
             * program, whose exit ended the caller), and its imports and TLS are left alone (review 76 F2: no dependency
             * loads or DllMains, no TLS callbacks or slot, a missing import does not fail the load) */
            m->exe_as_library = !(nt_headers(m->base)->FileHeader.Characteristics & 0x2000 /* IMAGE_FILE_DLL */) || coreclr_il_image(m);
            if (m->exe_as_library) m->entry = NULL;
            module_link(m);
            bool skip_imports = m->exe_as_library || steam_redirect(m, path);   /* Proton's lsteamclient bridge for the Windows Steam client */
            DWORD ierr = ERROR_MOD_NOT_FOUND;
            /* the TLS directory only where it will be used (review 116 F5): a program loaded as a library and the
             * redirected Steam client never register theirs, and Windows does not look at it for them either */
            if (!skip_imports && !tls_dir_ok(m->base, m->size, pe_dir(m->base, DIR_TLS))) {
                tt_log("%s: TLS directory outside the image\n", m->name);
                ierr = 193;   /* ERROR_BAD_EXE_FORMAT */
            }
            if (ierr == 193 || (!skip_imports && !resolve_imports(m, &ierr))) {
                extern void tt_share_image_remove(const void *key);
                tt_share_image_remove(m->base);   /* the file is free again */
                module_unlink(m); pthread_mutex_unlock(&tt_loader_lock); *err = ierr; return NULL;
            }
            protect_sections(m);
            if (!skip_imports) tls_register(m);   /* unresolved imports: no TLS callbacks either (LDR_DONT_RESOLVE_REFS) */
            notify_dll(m, 1 /* LDR_DLL_NOTIFICATION_REASON_LOADED */);
        }
    } else if ((builtin_group(lname) && ovr != 'n') || (only_builtin && !apiset_newer_than_reported(lname))) {
        if ((m = builtin_by_lname(lname))) m->refcount++;   /* by path: loaded already */
        else {
            m = builtin_module(lname, ags_file);
            new_builtin = true;
            if (m) notify_dll(m, 1 /* LDR_DLL_NOTIFICATION_REASON_LOADED */);
        }
    } else {
        *err = ERROR_MOD_NOT_FOUND;
        TT_TRACE("module %s not found\n", name);
    }
    free(ags_file);
    pthread_mutex_unlock(&tt_loader_lock);
    /* what a builtin's DllMain would do, outside the loader lock */
    if (new_builtin && (!strcmp(lname, "riched20") || !strcmp(lname, "riched32") || !strcmp(lname, "msftedit"))) {
        extern void tt_richedit_attach(const char *lname);
        tt_richedit_attach(lname);
    }
    /* dcomp.dll loaded by a running program: composition swapchains are ours from now on (Godot makes its swapchain
     * before its DComp device: review 107 R-L7). A load-time import (or a load from a DllMain at process start: this
     * runs inside the start's pthread_once, LoadLibrary would wait for it): at its first DComp device. */
    if (new_builtin && !strcmp(lname, "dcomp") && __atomic_load_n(&processes_attached, __ATOMIC_ACQUIRE)) { extern void tt_dcomp_attach(void); tt_dcomp_attach(); }
    return m;
}

/* ------------------------------------------------------------------ exports */

static void *find_export(tt_module *m, const char *name, WORD ordinal, int depth);

/* "dll.name" / "dll.#ord" exported by m. As on Windows the target DLL becomes a dependency of m: loaded
 * (one reference) the first time one of m's forwarders names it, released when m unloads. */
static unsigned fwd_loads;   /* targets added by lookups: GetProcAddress then initialises them */
static void *resolve_forwarder(tt_module *m, const char *fwd, int depth)
{
    char dll[128]; const char *dot = strrchr(fwd, '.');
    if (!dot || depth > 8) return NULL;
    snprintf(dll, sizeof dll, "%.*s", (int)(dot - fwd), fwd);
    tt_module *t;
    {
        tt::ScopedLock l(tt_loader_lock);
        t = tt_find_module_by_name(dll);
        bool have = t == m;
        for (int i = 0; t && !have && i < m->nfwd_deps; i++) have = m->fwd_deps[i] == t;
        if (!have && (t = tt_load_library(dll, NULL)) && t != m) {
            tt_module **n = (tt_module **)realloc(m->fwd_deps, (size_t)(m->nfwd_deps + 1) * sizeof *n);
            if (n) { m->fwd_deps = n; n[m->nfwd_deps++] = t; fwd_loads++; }
            else tt_free_library((HMODULE)t->base);
        }
    }
    if (!t) return NULL;
    if (dot[1] == '#') return find_export(t, NULL, (WORD)atoi(dot + 2), depth + 1);
    return find_export(t, dot + 1, 0, depth + 1);
}

/* TITANIA_RELAY=1: builtin functions handed to PE code go through a trampoline that records
 * their name in a ring buffer (no call, only r10/r11/rax and flags, which the Windows x64
 * convention lets a callee clobber); tt_relay_dump prints the most recent calls. */
namespace {
struct relay_ring { uint64_t idx; const char *names[4096]; uint32_t tids[4096]; };
relay_ring *relay;
int relay_on = -1;
pthread_mutex_t relay_lock = PTHREAD_MUTEX_INITIALIZER;
struct relay_entry { void *target; void *tramp; };
std::vector<relay_entry> relay_cache;
uint8_t *relay_pool; size_t relay_used, relay_cap;
}
static unsigned ordinal_or(WORD o) { return o; }
/* TITANIA_RELAY=count: a call counter per function instead of the ring; tt_relay_counts_dump
 * prints the busiest ones at exit (profiling without perf) */
struct relay_counter { const char *name; uint64_t n; };
static std::vector<relay_counter *> relay_counters;
static void *relay_count_wrap(void *target, const char *dll, const char *name, WORD ord)
{
    if (!relay_pool || relay_used + 32 > relay_cap) {
        relay_cap = 1 << 20; relay_used = 0;
        relay_pool = (uint8_t *)mmap(NULL, relay_cap, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (relay_pool == MAP_FAILED) { relay_pool = NULL; return target; }
    }
    char label[160];
    if (name) snprintf(label, sizeof label, "%s!%s", dll, name); else snprintf(label, sizeof label, "%s!#%u", dll, ordinal_or(ord));
    relay_counter *rc = new relay_counter{ strdup(label), 0 };
    relay_counters.push_back(rc);
    uint8_t *t = relay_pool + relay_used; relay_used += 32;
    uint8_t *c = t;
#ifdef __x86_64__
    auto imm64 = [&](uint64_t v) { memcpy(c, &v, 8); c += 8; };
    *c++ = 0x49; *c++ = 0xBB; imm64((uint64_t)(uintptr_t)&rc->n);               /* mov r11, &counter */
    *c++ = 0xF0; *c++ = 0x49; *c++ = 0xFF; *c++ = 0x03;                         /* lock inc qword [r11] */
    *c++ = 0x49; *c++ = 0xBB; imm64((uint64_t)(uintptr_t)target);               /* mov r11, target */
    *c++ = 0x41; *c++ = 0xFF; *c++ = 0xE3;                                       /* jmp r11 */
#else
    auto imm32 = [&](uint32_t v) { memcpy(c, &v, 4); c += 4; };
    uint32_t lo = (uint32_t)(uintptr_t)&rc->n;
    *c++ = 0xF0; *c++ = 0x83; *c++ = 0x05; imm32(lo); *c++ = 1;                 /* lock add dword [counter], 1 */
    *c++ = 0xF0; *c++ = 0x83; *c++ = 0x15; imm32(lo + 4); *c++ = 0;             /* lock adc dword [counter+4], 0 */
    *c++ = 0xE9; imm32((uint32_t)((uintptr_t)target - ((uintptr_t)c + 4)));     /* jmp target */
#endif
    relay_cache.push_back({ target, t });
    return t;
}
void tt_relay_counts_dump(void)
{
    if (relay_on != 2) return;
    tt::ScopedLock l(relay_lock);
    std::vector<relay_counter *> v = relay_counters;
    std::sort(v.begin(), v.end(), [](relay_counter *a, relay_counter *b) { return a->n > b->n; });
    uint64_t total = 0; for (auto *r : v) total += r->n;
    tt_log("relay counts: %llu calls\n", (unsigned long long)total);
    const char *lim = getenv("TITANIA_RELAY_DUMP_N");
    size_t max = lim ? (size_t)atoi(lim) : 40;
    for (size_t i = 0; i < v.size() && i < max && v[i]->n; i++) tt_log("  %12llu  %s\n", (unsigned long long)v[i]->n, v[i]->name);
}
/* TITANIA_RELAY_DUMP_SECS=N: dump the counts after N seconds too (for programs killed, not exited) */
static void *relay_dump_timer(void *arg) { sleep((unsigned)(uintptr_t)arg); tt_relay_counts_dump(); return NULL; }
static void relay_start_timer(void)
{
    const char *s = getenv("TITANIA_RELAY_DUMP_SECS");
    if (!s || atoi(s) <= 0) return;
    pthread_t t; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_create(&t, &a, relay_dump_timer, (void *)(uintptr_t)atoi(s));
    pthread_attr_destroy(&a);
}
static void *relay_wrap(void *target, const char *dll, const char *name, WORD ord)
{
    if (relay_on < 0) { const char *r = getenv("TITANIA_RELAY"); relay_on = !r ? 0 : !strcmp(r, "count") ? 2 : 1; if (relay_on == 2) relay_start_timer(); }
    if (!relay_on || !target) return target;
    tt::ScopedLock l(relay_lock);
    for (relay_entry &e : relay_cache) if (e.target == target) return e.tramp;
    if (relay_on == 2) return relay_count_wrap(target, dll, name, ord);
    if (!relay) relay = (relay_ring *)calloc(1, sizeof *relay);
    if (!relay_pool || relay_used + 80 > relay_cap) {
        relay_cap = 1 << 20; relay_used = 0;
        relay_pool = (uint8_t *)mmap(NULL, relay_cap, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (relay_pool == MAP_FAILED) { relay_pool = NULL; return target; }
    }
    char label[160];
    if (name) snprintf(label, sizeof label, "%s!%s", dll, name); else snprintf(label, sizeof label, "%s!#%u", dll, ordinal_or(ord));
    const char *n = strdup(label);
    uint8_t *t = relay_pool + relay_used; relay_used += 80;
    uint8_t *c = t;
#ifndef __x86_64__   /* x86: ring { u64 idx; names[4096] at 8; tids[4096] at 0x4008 } */
    auto imm32 = [&](uint32_t v) { memcpy(c, &v, 4); c += 4; };
    uint32_t ring = (uint32_t)(uintptr_t)relay;
    *c++ = 0x50; *c++ = 0x51;                                                   /* push eax; push ecx */
    *c++ = 0xB8; imm32(1);                                                       /* mov eax, 1 */
    *c++ = 0xF0; *c++ = 0x0F; *c++ = 0xC1; *c++ = 0x05; imm32(ring);            /* lock xadd [ring], eax */
    *c++ = 0x25; imm32(0xFFF);                                                   /* and eax, 0xfff */
    *c++ = 0xC7; *c++ = 0x04; *c++ = 0x85; imm32(ring + 8); imm32((uint32_t)(uintptr_t)n);   /* mov [eax*4+names], name */
    *c++ = 0x64; *c++ = 0x8B; *c++ = 0x0D; imm32(0x24);                         /* mov ecx, fs:[0x24] (TEB thread id) */
    *c++ = 0x89; *c++ = 0x0C; *c++ = 0x85; imm32(ring + 0x4008);                /* mov [eax*4+tids], ecx */
    *c++ = 0x59; *c++ = 0x58;                                                   /* pop ecx; pop eax */
    *c++ = 0xE9; imm32((uint32_t)((uintptr_t)target - ((uintptr_t)c + 4)));     /* jmp target */
    relay_cache.push_back({ target, t });
    return t;
#endif
    auto imm64 = [&](uint64_t v) { memcpy(c, &v, 8); c += 8; };
    *c++ = 0x49; *c++ = 0xBB; imm64((uint64_t)(uintptr_t)relay);                 /* mov r11, ring */
    *c++ = 0x49; *c++ = 0xBA; imm64((uint64_t)(uintptr_t)n);                     /* mov r10, name */
    *c++ = 0xB8; *c++ = 1; *c++ = 0; *c++ = 0; *c++ = 0;                         /* mov eax, 1 */
    *c++ = 0xF0; *c++ = 0x49; *c++ = 0x0F; *c++ = 0xC1; *c++ = 0x03;             /* lock xadd [r11], rax */
    *c++ = 0x25; *c++ = 0xFF; *c++ = 0x0F; *c++ = 0; *c++ = 0;                   /* and eax, 0xfff */
    *c++ = 0x4D; *c++ = 0x89; *c++ = 0x54; *c++ = 0xC3; *c++ = 0x08;             /* mov [r11 + rax*8 + 8], r10 */
    *c++ = 0x65; *c++ = 0x44; *c++ = 0x8B; *c++ = 0x14; *c++ = 0x25; *c++ = 0x48; *c++ = 0; *c++ = 0; *c++ = 0;   /* mov r10d, gs:[0x48] (TEB thread id) */
    *c++ = 0x45; *c++ = 0x89; *c++ = 0x94; *c++ = 0x83; *c++ = 0x08; *c++ = 0x80; *c++ = 0; *c++ = 0;              /* mov [r11 + rax*4 + 0x8008], r10d */
    *c++ = 0x49; *c++ = 0xBB; imm64((uint64_t)(uintptr_t)target);               /* mov r11, target */
    *c++ = 0x41; *c++ = 0xFF; *c++ = 0xE3;                                       /* jmp r11 */
    relay_cache.push_back({ target, t });
    return t;
}
/* the calling thread's most recent relayed calls, without the very frequent ones */
void tt_relay_dump(int n)
{
    if (!relay) return;
    static const char *const noise[] = { "!GetLastError", "!SetLastError", "SRWLock", "!timeGetTime", "!FlsGetValue", "!TlsGetValue", "!TlsSetValue",
        "!GetCurrentThreadId", "!GetCurrentProcessId", "!InitOnceExecuteOnce", "CriticalSection", "!QueryPerformanceCounter", "ConditionVariable",
        "!GetTickCount", "!HeapAlloc", "!HeapFree", "!HeapReAlloc", "!HeapSize", "!GetProcessHeap", "!RtlCaptureStackBackTrace", "!FlsSetValue" };
    uint32_t me = (uint32_t)syscall(SYS_gettid);
    uint64_t end = __atomic_load_n(&relay->idx, __ATOMIC_ACQUIRE);
    std::vector<const char *> picked;
    for (uint64_t i = end; i > 0 && end - i < 4096 && (int)picked.size() < n; i--) {
        uint64_t k = (i - 1) & 4095;
        const char *nm = relay->names[k];
        if (!nm || relay->tids[k] != me) continue;
        bool skip = false;
        for (const char *z : noise) if (strstr(nm, z)) { skip = true; break; }
        if (!skip) picked.push_back(nm);
    }
    std::string line = "relay, this thread (oldest first):";
    for (size_t i = picked.size(); i > 0; i--) {
        line += ' '; line += picked[i - 1];
        if (line.size() > 900) { tt_log("%s\n", line.c_str()); line = "  "; }
    }
    tt_log("%s\n", line.c_str());
}

/* Proton's Steam integration: a Windows steamclient(64).dll or gameoverlayrenderer(64).dll gets a jump
 * at every export lsteamclient.dll also has (and at its entry point), so games talk to the Linux Steam
 * client through lsteamclient (src/unixlib.cpp hosts its Linux half). 64-bit: DllMain is not run;
 * 32-bit steamclient.dll: its imports are not resolved either and the header keeps the file's
 * ImageBase, as in Proton. Returns true if imports must not be resolved. PROTON_DISABLE_LSTEAMCLIENT=1
 * turns it off. */
static bool steam_redirect(tt_module *m, const char *path)
{
    char base[64];
    snprintf(base, sizeof base, "%s", m->name);
    size_t bl = strlen(base);
    if (bl > 4 && !strcmp(base + bl - 4, ".dll")) base[bl - 4] = 0;
    bool is32 = !strcmp(base, "steamclient");
    if (!lsteamclient_enabled() || !(is32 || !strcmp(base, "steamclient64") || !strcmp(base, "gameoverlayrenderer") || !strcmp(base, "gameoverlayrenderer64")))
        return false;
    DWORD err = 0;
    tt_module *ls = tt_load_library("lsteamclient.dll", &err);
    if (!ls || ls == m) { tt_log("%s: lsteamclient.dll not found; the Windows Steam client runs unredirected\n", m->name); return false; }
    const IMAGE_DATA_DIRECTORY *dd = pe_dir(m->base, DIR_EXPORT);
    auto jump = [](uint8_t *at, void *to) {
#ifdef __x86_64__
        at[0] = 0x48; at[1] = 0xB8; memcpy(at + 2, &to, 8); at[10] = 0xFF; at[11] = 0xE0;   /* movabs rax, to; jmp rax */
#else
        at[0] = 0xB8; memcpy(at + 1, &to, 4); at[5] = 0xFF; at[6] = 0xE0;                   /* mov eax, to; jmp eax */
#endif
    };
    int n = 0;
    if (dd->Size && export_dir_ok(m->base, m->size, dd)) {
        IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)rva(m, dd->VirtualAddress);
        DWORD *names = (DWORD *)rva(m, ed->AddressOfNames), *funcs = (DWORD *)rva(m, ed->AddressOfFunctions);
        WORD *ords = (WORD *)rva(m, ed->AddressOfNameOrdinals);
        for (DWORD i = 0; i < ed->NumberOfNames; i++) {
            if (ords[i] >= ed->NumberOfFunctions || !rva_str(m->base, m->size, names[i])) continue;
            DWORD f = funcs[ords[i]];
            if (f >= dd->VirtualAddress && f < dd->VirtualAddress + dd->Size) continue;      /* a forwarder, not code */
            if (!rva_in(m->size, f, 12)) continue;
            void *to = find_export(ls, (const char *)rva(m, names[i]), 0, 0);
            if (to) { jump(m->base + f, to); n++; }
        }
    }
    if (m->entry && ls->entry) jump((uint8_t *)m->entry, ls->entry);
    m->entry = NULL;                                       /* DllMain is not run */
    m->steam_redirected = true;
    if (is32) {                                            /* the header shows the preferred base from the file */
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)m->base;
        PE_ULONG_PTR *ib = &nt_headers(m->base)->OptionalHeader.ImageBase;
        if (fd >= 0) { if (pread(fd, ib, sizeof *ib, (off_t)((uint8_t *)ib - m->base))) {} close(fd); }
        (void)dos;
    }
    tt_log("%s: %d exports redirected to lsteamclient.dll\n", m->name, n);
    return is32;
}
static void *find_export(tt_module *m, const char *name, WORD ordinal, int depth)
{
    if (m->builtin) {   /* builtin ordinal exports are registered as "#N" */
#ifdef __x86_64__
        if (name && m->base + LAZY_END == __atomic_load_n(&ntdll_stubs, __ATOMIC_ACQUIRE)) {   /* ntdll's Nt and Zw: their stubs */
            void *fn = tt_builtin_lookup(m->name, name);   /* (NULL for a number without a builtin: its stub) */
            int i = !fn || relay_wrap(fn, m->name, name, 0) == fn ? tt_syscall_stub_index(name) : -1;
            if (i >= 0) return m->base + LAZY_END + 32 * i;
            return relay_wrap(fn, m->name, name, 0);
        }
#endif
        if (name) return relay_wrap(tt_builtin_lookup(m->name, name), m->name, name, 0);
        char ord[8], *c = ord + sizeof ord; *--c = 0;   /* "#N" without snprintf */
        unsigned v = ordinal; do { *--c = (char)('0' + v % 10); v /= 10; } while (v);
        *--c = '#';
        memmove(ord, c, (size_t)(ord + sizeof ord - c));
        return relay_wrap(tt_builtin_lookup(m->name, ord), m->name, NULL, ordinal);
    }
    const IMAGE_DATA_DIRECTORY *dd = pe_dir(m->base, DIR_EXPORT);
    /* a directory or table outside the image exports nothing (review R1); O(1) per lookup */
    if (!dd->Size || !export_dir_ok(m->base, m->size, dd)) return NULL;
    IMAGE_EXPORT_DIRECTORY *ed = ((IMAGE_EXPORT_DIRECTORY*)rva(m, dd->VirtualAddress));
    DWORD *funcs = ((DWORD*)rva(m, ed->AddressOfFunctions)), *names = ((DWORD*)rva(m, ed->AddressOfNames));
    WORD *ords = ((WORD*)rva(m, ed->AddressOfNameOrdinals));
    DWORD idx = (DWORD)-1;
    if (name) {
        size_t nlen = strlen(name) + 1;   /* strcmp reads no more of an export name than this */
        int lo = 0, hi = (int)ed->NumberOfNames - 1;
        while (lo <= hi) {   /* export names are sorted */
            int mid = (lo + hi) / 2;
            DWORD r = names[mid];
            if (r >= m->size) break;
            size_t lim = m->size - r;
            int c = strncmp(name, (char *)rva(m, r), nlen < lim ? nlen : lim);
            if (!c && lim < nlen) c = 1;   /* the image ends inside that name */
            if (!c) { idx = ords[mid]; break; }
            if (c < 0) hi = mid - 1; else lo = mid + 1;
        }
    } else if (ordinal >= ed->Base && ordinal - ed->Base < ed->NumberOfFunctions) idx = ordinal - ed->Base;
    if (idx == (DWORD)-1 || idx >= ed->NumberOfFunctions || !funcs[idx]) return NULL;
    DWORD f = funcs[idx];
    if (f >= dd->VirtualAddress && f < dd->VirtualAddress + dd->Size)
        return rva_str(m->base, m->size, f) ? resolve_forwarder(m, ((const char*)rva(m, f)), depth) : NULL;
    return rva(m, f);
}

/* Names Windows exports from kernelbase and the API sets only. kernel32 shares Titania's table, but
 * GetProcAddress(kernel32, ...) must fail for them: programs probe kernel32 to choose a code path
 * (VLC's DllMain only initialises its fallback when kernel32!WaitOnAddress is missing). Imports keep
 * resolving: mingw's import libraries bind some of these to kernel32. */
static const char *const kernelbase_only[] = {
#include "kernelbase_only.inc"
};
static bool is_kernelbase_only(const char *name)
{
    size_t lo = 0, hi = sizeof kernelbase_only / sizeof *kernelbase_only;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        int c = strcmp(name, kernelbase_only[mid]);
        if (!c) return true;
        if (c < 0) hi = mid; else lo = mid + 1;
    }
    return false;
}
/* kernelbase-only names that advapi32 lacks too, though its builtin resolves the kernel32 group's names (Wine's
 * advapi32.spec misses many of Windows' advapi32 exports, so this is a list of checked names, not the spec's
 * difference). Bug: GetProcAddress(advapi32, "CheckTokenMembershipEx") succeeded; Windows has it in kernelbase
 * and api-ms-win-security-base-l1-2-0 only. */
static bool advapi32_lacks(const char *name) { return !strcmp(name, "CheckTokenMembershipEx"); }
/* ntdll's names (Rtl, Nt, Zw, Ldr, Dbg, Etw, Tp, Csr) that kernel32 shares Titania's table with: Windows' kernel32
 * exports only these Rtl forwarders (bug: GetProcAddress(kernel32, "RtlVerifyVersionInfo") succeeded) */
static bool is_ntdll_only(const char *name)
{
    static const char *const prefixes[] = { "Rtl", "Nt", "Zw", "Ldr", "Dbg", "Etw", "Tp", "Csr" };
    bool hit = false;
    for (const char *p : prefixes) { size_t n = strlen(p); if (!strncmp(name, p, n) && name[n] >= 'A' && name[n] <= 'Z') { hit = true; break; } }
    if (!hit) return false;
    static const char *const kernel32_rtl[] = { "RtlAddFunctionTable", "RtlCaptureContext", "RtlCaptureStackBackTrace", "RtlCompareMemory",
        "RtlCopyMemory", "RtlDeleteFunctionTable", "RtlFillMemory", "RtlInstallFunctionTableCallback", "RtlLookupFunctionEntry",
        "RtlMoveMemory", "RtlPcToFileHeader", "RtlRaiseException", "RtlRestoreContext", "RtlUnwind", "RtlUnwindEx", "RtlVirtualUnwind",
        "RtlZeroMemory" };
    for (const char *k : kernel32_rtl) if (!strcmp(name, k)) return false;
    return true;
}
void *tt_get_proc_address(tt_module *m, const char *name, WORD ordinal)
{
    if (name && m->builtin && !strcmp(m->name, "kernel32.dll") && (is_kernelbase_only(name) || is_ntdll_only(name))) return NULL;
    if (name && m->builtin && !strcmp(m->name, "advapi32.dll") && advapi32_lacks(name)) return NULL;
    return find_export(m, name, ordinal, 0);
}

/* ------------------------------------------------------------------ imports */

/* the DLL an import descriptor names, as resolve_imports loads it */
static bool steam_redirected(tt_module *m) { return lsteamclient_enabled() && (!strcmp(m->name, "steamclient64.dll") || !strcmp(m->name, "gameoverlayrenderer64.dll")); }
static const char *import_dll_name(tt_module *m, const char *dll)
{
    bool steam64 = steam_redirected(m);
    if (steam64 && (!strcasecmp(dll, "tier0_s64.dll") || !strcasecmp(dll, "vstdlib_s64.dll"))) return "ntdll.dll";
    return dll;
}
/* The import descriptors (up to the first without a name or IAT, as Windows), their DLL names, lookup
 * tables, IATs and hint/name entries inside the image (review R1), in one pass before anything is loaded. */
static bool import_dir_ok(const tt_module *m, const IMAGE_DATA_DIRECTORY *id)
{
    const uint8_t *b = m->base;
    size_t size = m->size;
    const int ord_bit = (int)sizeof(PE_ULONG_PTR) * 8 - 1;
    for (uint64_t r = id->VirtualAddress;; r += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        if (!rva_in(size, r, sizeof(IMAGE_IMPORT_DESCRIPTOR))) return false;
        const IMAGE_IMPORT_DESCRIPTOR *d = (const IMAGE_IMPORT_DESCRIPTOR *)(b + r);
        if (!d->Name || !d->FirstThunk) return true;
        if (!rva_str(b, size, d->Name)) return false;
        uint64_t t = d->OriginalFirstThunk ? d->OriginalFirstThunk : d->FirstThunk, k = 0;
        for (;; k++) {
            uint64_t at = t + k * sizeof(PE_ULONG_PTR);
            if (!rva_in(size, at, sizeof(PE_ULONG_PTR))) return false;
            PE_ULONG_PTR v = *(const PE_ULONG_PTR *)(b + at);
            if (!v) break;
            if (!(v >> ord_bit) && !rva_str(b, size, (uint64_t)(DWORD)v + 2)) return false;   /* hint, then the name */
        }
        if (!rva_in(size, d->FirstThunk, k * sizeof(PE_ULONG_PTR))) return false;
    }
}
static bool resolve_imports(tt_module *m, DWORD *err)
{
    DWORD *const err_out = err;   /* (the loop shadows err) */
    const IMAGE_DATA_DIRECTORY *id = pe_dir(m->base, DIR_IMPORT);
    if (!id->Size) return true;
    if (!import_dir_ok(m, id)) {
        tt_log("%s: import directory outside the image\n", m->name);
        if (err) *err = 193;   /* ERROR_BAD_EXE_FORMAT (STATUS_INVALID_IMAGE_FORMAT) */
        return false;
    }
    m->imports_bound = true;   /* walked again at initialisation and unload */
    for (IMAGE_IMPORT_DESCRIPTOR *d = ((IMAGE_IMPORT_DESCRIPTOR*)rva(m, id->VirtualAddress)); d->Name && d->FirstThunk; d++) {
        /* Proton: the Windows Steam client's tier0/vstdlib imports are served by ntdll (lsteamclient replaces them) */
        const char *dll = import_dll_name(m, (const char *)rva(m, d->Name));
        DWORD err = 0;
        tt_module *prev_importer = sxs_importer;
        sxs_importer = m;   /* its manifest's assemblies come first for its imports */
        tt_module *dep = tt_load_library(dll, &err);
        sxs_importer = prev_importer;
        PE_ULONG_PTR *iat = ((PE_ULONG_PTR*)rva(m, d->FirstThunk));
        PE_ULONG_PTR *ilt = d->OriginalFirstThunk ? (PE_ULONG_PTR *)rva(m, d->OriginalFirstThunk) : iat;
        const int ord_bit = (int)sizeof(PE_ULONG_PTR) * 8 - 1;   /* IMAGE_ORDINAL_FLAG32/64 */
        if (!dep && tt_list_imports) {            /* report the whole DLL as missing, keep scanning */
            for (; *ilt; ilt++) {
                if (*ilt >> ord_bit) printf("%s!#%u\t%s\tmissing-dll\n", dll, (unsigned)(*ilt & 0xFFFF), m->name);
                else printf("%s!%s\t%s\tmissing-dll\n", dll, (const char *)rva(m, (DWORD)*ilt) + 2, m->name);
            }
            continue;
        }
        /* the redirected Windows Steam client's own code does not run (its exports jump into lsteamclient, no DllMain):
         * a DLL it imports that Titania lacks (imagehlp.dll) gets stubs instead of failing the load, as tier0 does
         * (bug: steamclient64.dll did not load, so steam_api64's SteamAPI_Init failed) */
        bool stub_all = !dep && m->steam_redirected;   /* only a client that was redirected (re-check N3) */
        if (!dep && !stub_all) { tt_log("%s: cannot load dependency %s (error %u)\n", m->name, dll, err); return false; }
        for (; *ilt; ilt++, iat++) {
            void *fn; char fname[96];
            if (*ilt >> ord_bit) {
                WORD ord = (WORD)(*ilt & 0xFFFF);
                snprintf(fname, sizeof fname, "#%u", ord);
                fn = stub_all ? NULL : find_export(dep, NULL, ord, 0);
            } else {
                const char *n = (const char *)rva(m, (DWORD)*ilt) + 2;
                snprintf(fname, sizeof fname, "%s", n);
                fn = stub_all ? NULL : find_export(dep, n, 0, 0);
            }
            if (!fn) {
                TT_TRACE("%s: import %s!%s unresolved, stubbing\n", m->name, dll, fname);
                if (tt_list_imports) printf("%s!%s\t%s\tunresolved\n", dll, fname, m->name);
                fn = make_stub(dll, fname);
                if (!fn) { if (err_out) *err_out = 8 /* ERROR_NOT_ENOUGH_MEMORY */; return false; }   /* (no memory for the stub: the load fails, never a 0 in the IAT; review 141 L5) */
            }
            *iat = (PE_ULONG_PTR)(uintptr_t)fn;
        }
    }
    return true;
}

/* ------------------------------------------------------------------ static TLS */

/* The main executable always gets TLS index 0, as on Windows: linkers resolve an EXE's
 * __declspec(thread) accesses with a hardcoded slot 0 (no _tls_index load), and its imports are
 * set up before it. DLLs take indexes from 1. */
static void tls_register(tt_module *m)
{
    const IMAGE_DATA_DIRECTORY *td = pe_dir(m->base, DIR_TLS);
    if (!td->Size) return;
    IMAGE_TLS_DIRECTORY_N *tls = ((IMAGE_TLS_DIRECTORY_N*)rva(m, td->VirtualAddress));
    m->tls_dir = tls;
    bool exe = !(nt_headers(m->base)->FileHeader.Characteristics & 0x2000 /* IMAGE_FILE_DLL */);
    if (!tls_module_count) tls_module_count = 1;   /* slot 0 is the executable's */
    if (exe && m == tt_main_module && !tls_modules[0]) m->tls_index = 0;   /* slot 0 only for the program itself (review 76 F2) */
    else {
        int free_slot = -1;   /* a slot an unloaded DLL left */
        for (int i = 1; i < tls_module_count && free_slot < 0; i++) if (!tls_modules[i]) free_slot = i;
        if (free_slot < 0 && tls_module_count >= 64) { tt_log("too many TLS modules\n"); return; }
        m->tls_index = free_slot >= 0 ? free_slot : tls_module_count++;
    }
    tls_modules[m->tls_index] = m;
    if (tls->AddressOfIndex) *(DWORD *)(uintptr_t)tls->AddressOfIndex = (DWORD)m->tls_index;
    /* existing threads need a block for this module too */
    pthread_mutex_lock(&tt_threads_lock);
    for (tt_thread *t = tt_threads; t; t = t->next) tt_tls_alloc_for_thread(t);
    pthread_mutex_unlock(&tt_threads_lock);
}

/* every registered module's block (slot 0 may be filled after later ones) */
void tt_tls_alloc_for_thread(tt_thread *t)
{
    void **blocks = t->tls_blocks ? t->tls_blocks : ((void**)calloc(64, sizeof(void *)));
    for (int i = 0; i < tls_module_count; i++) {
        if (blocks[i] || !tls_modules[i]) continue;
        IMAGE_TLS_DIRECTORY_N *tls = ((IMAGE_TLS_DIRECTORY_N*)tls_modules[i]->tls_dir);
        size_t data = tls->EndAddressOfRawData - tls->StartAddressOfRawData;   /* inside the image (tls_dir_ok) */
        uint64_t want = (uint64_t)data + tls->SizeOfZeroFill + 16;
        /* review 116 F4: SizeOfZeroFill comes from the image: the sum wrapped in 32 bits, and a failed calloc was copied to */
        uint8_t *b = want <= SIZE_MAX ? (uint8_t *)calloc(1, (size_t)want) : NULL;
        if (!b) { tt_log("%s: no memory for its TLS block (%llu bytes)\n", tls_modules[i]->name, (unsigned long long)want); continue; }
        memcpy(b, (void *)(uintptr_t)tls->StartAddressOfRawData, data);
        blocks[i] = b;
    }
    t->tls_blocks = blocks;
    t->tls_count = tls_module_count;
    *(void ***)(t->teb + TEB_ThreadLocalStoragePointer) = blocks;
}

/* DllMain, under the loader lock: the program's code, where the thread can be stopped (lock held, as on Windows) */
static BOOL call_dllmain(tt_module *m, DWORD reason, void *reserved)
{
    tt::AppCall app;
    return ((dllmain_t)m->entry)(m->base, reason, reserved);
}
static void call_tls_callbacks(tt_module *m, DWORD reason)
{
    IMAGE_TLS_DIRECTORY_N *tls = ((IMAGE_TLS_DIRECTORY_N*)m->tls_dir);
    if (!tls || !tls->AddressOfCallBacks) return;
    tt::AppCall app;   /* the program's code under the loader lock: the thread can be stopped here, as on Windows */
    /* review 116 F4: every slot read lies inside the image, not only the first (tls_dir_ok) */
    for (tls_cb_t *cb = (tls_cb_t *)(uintptr_t)tls->AddressOfCallBacks; (uint8_t *)(cb + 1) <= m->base + m->size && *cb; cb++)
        (*cb)(m->base, reason, NULL);
}

/* ------------------------------------------------------------------ init order */

/* false: its DllMain (or a dependency's) failed. As on Windows, a DllMain that returns FALSE from
 * DLL_PROCESS_ATTACH gets DLL_PROCESS_DETACH at once; the module counts as not attached (no thread
 * calls, no detach at unload) and LoadLibrary unloads it with ERROR_DLL_INIT_FAILED. */
static bool init_module(tt_module *m)
{
    if (m->init_failed) return false;
    if (m->initialized || m->builtin) return true;
    m->initialized = true;
    /* dependencies first: forwarder targets, imported DLLs */
    bool deps_ok = true;
    for (int i = 0; i < m->nfwd_deps; i++) if (!init_module(m->fwd_deps[i])) deps_ok = false;
    const IMAGE_DATA_DIRECTORY *id = pe_dir(m->base, DIR_IMPORT);
    if (id->Size && m->imports_bound)   /* not a program loaded as a library, nor the redirected 32-bit Steam client */
        for (IMAGE_IMPORT_DESCRIPTOR *d = ((IMAGE_IMPORT_DESCRIPTOR*)rva(m, id->VirtualAddress)); d->Name && d->FirstThunk; d++) {
            tt_module *dep = tt_find_module_by_name(((const char*)rva(m, d->Name)));
            if (dep && !init_module(dep)) deps_ok = false;
        }
    if (!deps_ok && m != tt_main_module) {
        tt_log("%s: a dependency failed to initialise\n", m->name);
        m->initialized = false; m->init_failed = true;
        return false;
    }
    list_append(&ldr_data->InInitializationOrderModuleList, &m->ldr->InInitializationOrderLinks);
    call_tls_callbacks(m, DLL_PROCESS_ATTACH);
    if (m != tt_main_module && m->entry) {
        TT_TRACE("DllMain(%s, PROCESS_ATTACH)\n", m->name);
        if (!call_dllmain(m, DLL_PROCESS_ATTACH, NULL)) {
            tt_log("DllMain of %s returned FALSE\n", m->name);
            call_tls_callbacks(m, DLL_PROCESS_DETACH);   /* the order unload_module uses */
            call_dllmain(m, DLL_PROCESS_DETACH, NULL);
            m->initialized = false; m->init_failed = true;
            return false;
        }
    }
    return true;
}

/* PEB.LoaderLock points at an RTL_CRITICAL_SECTION. The real lock is tt_loader_lock; this mirror
 * shows its owner while DllMain and TLS callbacks run, so "do I hold the loader lock?" checks
 * (Chromium's chrome_elf reads LoaderLock->OwningThread directly) see what they would on Windows. */
struct rtl_cs { void *DebugInfo; LONG LockCount, RecursionCount; HANDLE OwningThread, LockSemaphore; ULONG_PTR SpinCount; };
TT_ASSERT64(sizeof(rtl_cs) == 40, "RTL_CRITICAL_SECTION");
static rtl_cs loader_lock_mirror = { NULL, -1, 0, NULL, NULL, 0 };
static void loader_mirror_enter(void)
{
    HANDLE me = *(HANDLE *)(tt_teb() + TEB_ClientId + sizeof(ULONG_PTR));   /* ClientId.UniqueThread */
    if (!loader_lock_mirror.RecursionCount++) { loader_lock_mirror.OwningThread = me; loader_lock_mirror.LockCount = -2; }
}
static void loader_mirror_leave(void)
{
    if (!--loader_lock_mirror.RecursionCount) { loader_lock_mirror.OwningThread = NULL; loader_lock_mirror.LockCount = -1; }
}
/* LdrLockLoaderLock / LdrUnlockLoaderLock: the cookie is the owner's thread id (as Wine); flags 1
 * (RAISE_ON_ERRORS) is accepted, 2 (TRY_ONLY) reports 1 entered / 2 busy */
static WINAPI NTSTATUS tt_LdrLockLoaderLock(ULONG flags, ULONG *disp, ULONG_PTR *cookie)
{
    if (disp) *disp = 0;
    if (cookie) *cookie = 0;
    if (flags & ~3u) return (NTSTATUS)0xC00000EF;              /* STATUS_INVALID_PARAMETER_1 */
    if (!disp && (flags & 2)) return (NTSTATUS)0xC00000F0;     /* _2 */
    if (!cookie) return (NTSTATUS)0xC00000F1;                  /* _3 */
    if (flags & 2) {
        if (tt_mutex_trylock_plain(&tt_loader_lock)) { *disp = 2; return 0; }   /* plain: the program holds it from here, no no-suspend region */
        *disp = 1;
    } else {
        tt_mutex_lock_plain(&tt_loader_lock);
        if (disp) *disp = 1;
    }
    loader_mirror_enter();
    *cookie = *(ULONG_PTR *)(tt_teb() + TEB_ClientId + sizeof(ULONG_PTR));
    return 0;
}
static WINAPI NTSTATUS tt_LdrUnlockLoaderLock(ULONG flags, ULONG_PTR cookie)
{
    if (flags & ~1u) return (NTSTATUS)0xC00000EF;
    if (!cookie) return 0;
    if (cookie != *(ULONG_PTR *)(tt_teb() + TEB_ClientId + sizeof(ULONG_PTR)) || loader_lock_mirror.OwningThread != (HANDLE)cookie)
        return (NTSTATUS)0xC00000F0;   /* not this thread's (or not held) */
    loader_mirror_leave();
    tt_mutex_unlock_plain(&tt_loader_lock);
    return 0;
}
void tt_loader_publish_lock(void) { *(rtl_cs **)(tt_peb + 0x110 /* PEB.LoaderLock */) = &loader_lock_mirror; }

void tt_process_attach_all(void)
{
    pthread_mutex_lock(&tt_loader_lock);
    loader_mirror_enter();
    for (tt_module *m = tt_modules; m; m = m->next) init_module(m);
    loader_mirror_leave();
    __atomic_store_n(&processes_attached, true, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&tt_loader_lock);
}

void tt_thread_attach_all(tt_thread *t, DWORD reason)
{
    (void)t;
    pthread_mutex_lock(&tt_loader_lock);
    loader_mirror_enter();
    for (tt_module *m = tt_modules; m; m = m->next) {
        if (m->builtin || !m->initialized) continue;
        call_tls_callbacks(m, reason);
        if (m != tt_main_module && m->entry && !m->no_thread_calls) call_dllmain(m, reason, NULL);
    }
    loader_mirror_leave();
    pthread_mutex_unlock(&tt_loader_lock);
}

/* ExitProcess (LdrShutdownProcess): every attached module, in reverse initialisation order, gets its TLS
 * callbacks and then DllMain with DLL_PROCESS_DETACH and lpReserved != NULL (the process is ending).
 * The caller holds the loader lock and has stopped the other threads. The scan restarts after each
 * call, as DllMain may load or unload libraries (Wine's process_detach). */
void tt_loader_process_detach(void)
{
    if (!ldr_data) return;
    loader_mirror_enter();
    LIST_ENTRY *head = &ldr_data->InInitializationOrderModuleList;
    for (;;) {
        tt_module *found = NULL;
        for (LIST_ENTRY *e = head->Blink; e != head && !found; e = e->Blink) {
            LDR_DATA_TABLE_ENTRY *le = (LDR_DATA_TABLE_ENTRY *)((uint8_t *)e - offsetof(LDR_DATA_TABLE_ENTRY, InInitializationOrderLinks));
            tt_module *m = tt_find_module_by_addr(le->DllBase);
            if (m && m->initialized && !m->builtin && m->base == (uint8_t *)le->DllBase) found = m;
        }
        if (!found) break;
        found->initialized = false;   /* detached once */
        TT_TRACE("DllMain(%s, PROCESS_DETACH, process exit)\n", found->name);
        call_tls_callbacks(found, DLL_PROCESS_DETACH);
        if (found != tt_main_module && found->entry) call_dllmain(found, DLL_PROCESS_DETACH, (void *)1);
    }
    loader_mirror_leave();
}

/* The start of a .NET program (src/process.cpp): its mscoree.dll is what a static import is for a native
 * program (it cannot start without it), so a missing framework may be installed now, bounded (review 73b M2) */
tt_module *tt_load_library_at_start(const char *name, DWORD *err)
{
    tt::ScopedLock l(tt_loader_lock);   /* recursive; the flag is read under it */
    loading_exe_imports = true;
    tt_module *m = tt_load_library(name, err);
    loading_exe_imports = false;
    return m;
}

/* why tt_load_exe failed, as the process's exit status: 1 (not a program it could map), else an NTSTATUS */
DWORD tt_exe_load_status = 1;
tt_module *tt_load_exe(const char *unix_path)
{
    DWORD err = 0;
    pthread_mutex_lock(&tt_loader_lock);
    tt_module *m = map_pe(unix_path, &err);
    if (!m) {
        pthread_mutex_unlock(&tt_loader_lock);
        tt_redist_start(nullptr, 0, 1);   /* the prefix hook's held-back installs go to the background (review 120 L1) */
        return NULL;
    }
    tt_main_module = m;
    *(void **)(tt_peb + PEB_ImageBaseAddress) = m->base;
    { extern void tt_spawn_publish_peb(void); tt_spawn_publish_peb(); }   /* the parent may read our PEB now (spawn.cpp) */
    module_link(m);
    /* kernel32, kernelbase & ntdll are always "loaded", as on Windows */
    tt_load_library("ntdll.dll", NULL);
    tt_load_library("kernel32.dll", NULL);
    tt_load_library("kernelbase.dll", NULL);   /* in every process since Windows 7 (and where RaiseException raises from) */
    redist_start_scan(m);
    loading_exe_imports = true;
    DWORD ierr = ERROR_MOD_NOT_FOUND;
    bool ok = tls_dir_ok(m->base, m->size, pe_dir(m->base, DIR_TLS)) && resolve_imports(m, &ierr);
    loading_exe_imports = false;
    scan_clear();
    if (!ok) {
        /* the exit status Windows gives a program its loader refused (review 120 L2) */
        tt_exe_load_status = ierr == 127 ? 0xC0000139 /* STATUS_ENTRYPOINT_NOT_FOUND */ : ierr == 193 ? 0xC000007B /* STATUS_INVALID_IMAGE_FORMAT */
                           : 0xC0000135 /* STATUS_DLL_NOT_FOUND */;
        pthread_mutex_unlock(&tt_loader_lock);
        return NULL;
    }
    protect_sections(m);
    tls_register(m);
    pthread_mutex_unlock(&tt_loader_lock);
    return m;
}

/* ------------------------------------------------------------------ kernel32 module exports */

/* dir (malloc'd, taken over) and flags: load_dir and load_flags for this load (LoadLibraryEx); NULL and 0 for the
 * standard search, also when a DllMain loads another DLL after a load with flags */
static WINAPI HMODULE u8_LoadLibrary(LPCSTR name, char *dir = nullptr, DWORD flags = 0)
{
    DWORD err = 0;
    const char *prev_dir = load_dir;
    DWORD prev_flags = load_flags;
    load_dir = dir; load_flags = flags;
    tt_module *m = tt_load_library(name, &err);
    load_dir = prev_dir; load_flags = prev_flags;
    free(dir);
    if (!m) { TT_TRACE("LoadLibrary(%s) failed: %u\n", name ? name : "(null)", err); tt_set_last_error(err); return NULL; }
    pthread_mutex_lock(&tt_loader_lock);   /* recursive: m stays while its result is checked */
    tt_process_attach_all();
    if (m->init_failed) {   /* DllMain returned FALSE: unloaded again */
        tt_free_library((HMODULE)m->base);
        pthread_mutex_unlock(&tt_loader_lock);
        tt_set_last_error(1114 /* ERROR_DLL_INIT_FAILED */);
        return NULL;
    }
    pthread_mutex_unlock(&tt_loader_lock);
    return m->base;
}
static WINAPI HMODULE tt_LoadLibraryW(LPCWSTR name) { char *s = tt_w2u(name, -1); HMODULE h = u8_LoadLibrary(s); free(s); return h; }
/* LOAD_LIBRARY_AS_DATAFILE(_EXCLUSIVE) / AS_IMAGE_RESOURCE: the image layout (headers and sections at
 * their RVAs) for resource access only: no relocations, imports, TLS or entry point. The handle is the
 * base with bit 0 (datafile) or bit 1 (image resource) set, as on Windows. */
#define ERROR_BAD_EXE_FORMAT 193
namespace { struct datafile { uint8_t *base; size_t size; datafile *next; }; }
static datafile *datafiles;
static pthread_mutex_t datafile_lock = PTHREAD_MUTEX_INITIALIZER;
static HMODULE load_datafile(LPCSTR name, DWORD flags)
{
    {
        tt::ScopedLock l(tt_loader_lock);   /* refcount changes are made under the loader lock */
        /* a full path: that file, by its real path, never another file of the same name (review 138 L) */
        if (!strchr(name, '\\') && !strchr(name, '/')) {
            tt_module *loaded = tt_find_module_by_name(name);
            if (loaded && !loaded->builtin) { loaded->refcount++; return loaded->base; }   /* already mapped as an image */
        }
    }
    char *path = tt_win_to_unix(name);
    if (!path) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return NULL; }
    if (char *rp = realpath(path, NULL)) {
        tt::ScopedLock l(tt_loader_lock);
        tt_module *loaded = module_by_file(rp);
        free(rp);
        if (loaded) { loaded->refcount++; free(path); return loaded->base; }   /* this file, mapped as an image */
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    free(path);
    if (fd < 0) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return NULL; }
    struct stat st;
    uint8_t *file = (fstat(fd, &st) || st.st_size < 0x40) ? (uint8_t *)MAP_FAILED : (uint8_t *)mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (file == MAP_FAILED) { tt_set_last_error(ERROR_BAD_EXE_FORMAT); return NULL; }
    HMODULE r = NULL;
    DWORD pe = *(DWORD *)(file + 0x3C);
    if (file[0] == 'M' && file[1] == 'Z' && (size_t)pe + 0x200 <= (size_t)st.st_size && !memcmp(file + pe, "PE\0\0", 4)) {
        IMAGE_FILE_HEADER *fh = (IMAGE_FILE_HEADER *)(file + pe + 4);
        uint8_t *opt = (uint8_t *)(fh + 1);
        bool pe64 = *(WORD *)opt == 0x20B;
        DWORD size_image = *(DWORD *)(opt + 56), size_headers = *(DWORD *)(opt + 60);
        IMAGE_SECTION_HEADER *sec = (IMAGE_SECTION_HEADER *)(opt + fh->SizeOfOptionalHeader);
        (void)pe64;
        /* the section table inside the file, the optional header (up to its data directories) inside the image,
         * where the resource lookups read it (review R1) */
        size_t sec_end = (size_t)pe + 24 + fh->SizeOfOptionalHeader + (size_t)fh->NumberOfSections * 40;
        bool hdr_ok = sec_end <= (size_t)st.st_size && sec_end <= size_headers && (size_t)pe + 24 + 240 <= size_headers;
        uint8_t *img = size_image && hdr_ok ? (uint8_t *)mmap(NULL, size_image, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) : (uint8_t *)MAP_FAILED;
        if (img != MAP_FAILED && size_headers <= size_image && size_headers <= (size_t)st.st_size) {
            for (int i = 0; i < fh->NumberOfSections; i++) {
                DWORD n = sec[i].SizeOfRawData;
                if (sec[i].VirtualAddress >= size_image) continue;
                if (n > size_image - sec[i].VirtualAddress) n = size_image - sec[i].VirtualAddress;
                if ((size_t)sec[i].PointerToRawData + n > (size_t)st.st_size) n = (DWORD)((size_t)st.st_size > sec[i].PointerToRawData ? (size_t)st.st_size - sec[i].PointerToRawData : 0);
                memcpy(img + sec[i].VirtualAddress, file + sec[i].PointerToRawData, n);
            }
            /* the headers last, as map_pe: a section at VA 0 cannot rewrite e_lfanew or SizeOfImage, which the
             * resource lookups read back (review 116 F1) */
            memcpy(img, file, size_headers);
            datafile *d = new datafile{ img, size_image, nullptr };
            pthread_mutex_lock(&datafile_lock); d->next = datafiles; datafiles = d; pthread_mutex_unlock(&datafile_lock);
            r = (HMODULE)((uintptr_t)img | ((flags & 0x20) ? 2 : 1));
        } else { if (img != MAP_FAILED) munmap(img, size_image); tt_set_last_error(ERROR_BAD_EXE_FORMAT); }
    } else tt_set_last_error(ERROR_BAD_EXE_FORMAT);
    munmap(file, (size_t)st.st_size);
    return r;
}
static bool free_datafile(HMODULE h)
{
    if (!((uintptr_t)h & 3)) return false;
    uint8_t *base = (uint8_t *)((uintptr_t)h & ~(uintptr_t)3);
    pthread_mutex_lock(&datafile_lock);
    for (datafile **p = &datafiles; *p; p = &(*p)->next)
        if ((*p)->base == base) { datafile *d = *p; *p = d->next; munmap(d->base, d->size); delete d; break; }
    pthread_mutex_unlock(&datafile_lock);
    return true;
}
static WINAPI HMODULE u8_LoadLibraryEx(LPCSTR name, HANDLE f, DWORD flags) { (void)f;
    TT_TRACE("LoadLibraryEx(%s, %#x)\n", name ? name : "(null)", flags);
    if (name && (flags & 0x62 /* AS_DATAFILE(_EXCLUSIVE), AS_IMAGE_RESOURCE */)) return load_datafile(name, flags);
    /* the search (see load_flags). As Windows (Wine's kernel32 module tests, which pass there): ALTERED with a
     * LOAD_LIBRARY_SEARCH_* flag, and DLL_LOAD_DIR with a relative name ("x.dll", "foo\x.dll", "C:x.dll"), are
     * ERROR_INVALID_PARAMETER; a name rooted on the current drive ("\dir\x.dll") is a full path for it, as are
     * "C:\..." and UNC names (review 135 R2). ALTERED with a relative path is the standard search. */
    bool qualified = name && ((isalpha((unsigned char)name[0]) && name[1] == ':' && (name[2] == '\\' || name[2] == '/')) ||
                              name[0] == '\\' || name[0] == '/');
    if (((flags & 8) && (flags & 0x1f00)) || ((flags & 0x100) && !qualified)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    char *dir = nullptr;
    if (qualified && (flags & 0x108)) {
        dir = tt_win_to_unix(name);
        char *sl = dir ? strrchr(dir, '/') : nullptr;
        if (sl && sl != dir) *sl = 0;
        else { free(dir); dir = nullptr; }
    }
    return u8_LoadLibrary(name, dir, flags & (dir ? 0x1f08 : 0x1f00));
}
static WINAPI HMODULE tt_LoadLibraryExW(LPCWSTR name, HANDLE f, DWORD flags) { char *s = tt_w2u(name, -1); HMODULE h = u8_LoadLibraryEx(s, f, flags); free(s); return h; }
/* LdrRegisterDllNotification: callbacks for DLLs loaded (after mapping and imports, before
 * DllMain) and unloaded (after DLL_PROCESS_DETACH, before the unmap), called with the loader lock
 * held as on Windows. LDR_DLL_NOTIFICATION_DATA: { Flags, FullDllName, BaseDllName, DllBase, SizeOfImage }. */
struct dll_notif { void (WINAPI *fn)(ULONG, const void *, void *); void *ctx; dll_notif *next; };
static dll_notif *dll_notifs;   /* loader lock */
struct LDR_DLL_NOTIFICATION_DATA_ { ULONG Flags; const UNICODE_STRING *FullDllName, *BaseDllName; void *DllBase; ULONG SizeOfImage; };
static void notify_dll(tt_module *m, ULONG reason)
{
    if (tt_dbg_on) tt_dbg_dll(m, reason == 1);   /* LOAD_DLL/UNLOAD_DLL_DEBUG_EVENT, under the loader lock as on Windows */
    if (!dll_notifs || !m->ldr) return;
    LDR_DLL_NOTIFICATION_DATA_ d = { 0, &m->ldr->FullDllName, &m->ldr->BaseDllName, m->base, (ULONG)m->size };
    std::vector<dll_notif> snap;   /* a callback may unregister itself or another */
    for (dll_notif *n = dll_notifs; n; n = n->next) snap.push_back(*n);
    for (dll_notif &n : snap) {
        bool live = false;
        for (dll_notif *k = dll_notifs; k && !live; k = k->next) live = k->fn == n.fn && k->ctx == n.ctx;
        if (live) { tt::AppCall app; n.fn(reason, &d, n.ctx); }
    }
}
static WINAPI NTSTATUS tt_LdrRegisterDllNotification(ULONG flags, void (WINAPI *fn)(ULONG, const void *, void *), void *ctx, void **cookie)
{
    if (flags || !fn || !cookie) return (NTSTATUS)0xC000000D;   /* STATUS_INVALID_PARAMETER */
    dll_notif *n = new dll_notif{ fn, ctx, NULL };
    tt::ScopedLock l(tt_loader_lock);
    dll_notif **pp = &dll_notifs;
    while (*pp) pp = &(*pp)->next;
    *pp = n;   /* in registration order */
    *cookie = n;
    return 0;
}
static WINAPI NTSTATUS tt_LdrUnregisterDllNotification(void *cookie)
{
    tt::ScopedLock l(tt_loader_lock);
    for (dll_notif **pp = &dll_notifs; *pp; pp = &(*pp)->next)
        if (*pp == cookie) { dll_notif *n = *pp; *pp = n->next; delete n; return 0; }
    return (NTSTATUS)0xC0000135;   /* STATUS_DLL_NOT_FOUND */
}

/* the last reference is gone: DLL_PROCESS_DETACH (TLS callbacks, DllMain), then the module leaves the
 * lists, releases the DLLs it imports, gives back its TLS slot and is unmapped (loader lock held) */
static void release_module(tt_module *m);
static void unload_module(tt_module *m)
{
    TT_TRACE("unloading %s\n", m->name);
    if (m->initialized) {
        loader_mirror_enter();
        call_tls_callbacks(m, DLL_PROCESS_DETACH);
        if (m->entry) call_dllmain(m, DLL_PROCESS_DETACH, NULL);
        loader_mirror_leave();
    }
    notify_dll(m, 2 /* LDR_DLL_NOTIFICATION_REASON_UNLOADED */);
    module_unlink(m);
    modlist_synchronize();   /* no lookup can still see m */
    /* the struct goes now; the rest works on a copy. TITANIA_LOADER_POISON=1 (tests/unload.c)
     * overwrites it with a poison pattern and keeps it, so a lookup that still touched a freed module
     * would crash instead of reading what malloc left there */
    tt_module c = *m;
    static int poison = -1;
    if (poison < 0) poison = getenv("TITANIA_LOADER_POISON") ? 1 : 0;
    if (poison) memset((void *)m, 0xA5, sizeof *m);
    else free(m);
    const IMAGE_DATA_DIRECTORY *id = pe_dir(c.base, DIR_IMPORT);
    if (id->Size && c.imports_bound)   /* only what resolve_imports took a reference on */
        for (IMAGE_IMPORT_DESCRIPTOR *d = ((IMAGE_IMPORT_DESCRIPTOR*)rva(&c, id->VirtualAddress)); d->Name && d->FirstThunk; d++) {
            tt_module *dep = tt_find_module_by_name(import_dll_name(&c, (const char *)rva(&c, d->Name)));
            if (dep && dep != m) release_module(dep);
        }
    for (int i = 0; i < c.nfwd_deps; i++) release_module(c.fwd_deps[i]);
    free(c.fwd_deps);
    if (c.tls_index > 0 && tls_modules[c.tls_index] == m) {
        tls_modules[c.tls_index] = NULL;
        pthread_mutex_lock(&tt_threads_lock);
        for (tt_thread *t = tt_threads; t; t = t->next)
            if (t->tls_blocks && c.tls_index < 64) { free(t->tls_blocks[c.tls_index]); t->tls_blocks[c.tls_index] = NULL; }
        pthread_mutex_unlock(&tt_threads_lock);
    }
    tt_memory_unregister(c.base);
    extern void tt_share_image_remove(const void *key);
    tt_share_image_remove(c.base);
    tt_vm_unmap(c.base, c.size);
    free(c.ldr);
    free(c.unix_path);
    free(c.win_path);
}
static void release_module(tt_module *m)
{
    if (m->builtin || m == tt_main_module || m->pinned) { if (m->refcount > 1) m->refcount--; return; }
    if (--m->refcount > 0) return;
    unload_module(m);
}
/* FreeLibrary / LdrUnloadDll: false for a handle that is no loaded module */
BOOL tt_free_library(HMODULE h)
{
    pthread_mutex_lock(&tt_loader_lock);
    tt_module *m = tt_find_module_by_addr(h);
    if (!m || m->base != (uint8_t *)h) { pthread_mutex_unlock(&tt_loader_lock); tt_set_last_error(ERROR_MOD_NOT_FOUND); return FALSE; }
    release_module(m);
    pthread_mutex_unlock(&tt_loader_lock);
    return TRUE;
}
static WINAPI NTSTATUS tt_LdrUnloadDll(HMODULE h) { DWORD e = tt_get_last_error(); BOOL ok = tt_free_library(h); tt_set_last_error(e); return ok ? 0 : (NTSTATUS)0xC0000135 /* STATUS_DLL_NOT_FOUND */; }
static WINAPI BOOL tt_FreeLibrary(HMODULE h) { if (free_datafile(h)) return TRUE; return tt_free_library(h); }

/* GetModuleHandle of a full path: the module mapped from that file; a system-directory path without a real file
 * there names what Titania has in its place (DXVK's d3d9, else the builtin), as LoadLibrary of it loads */
static void *module_base_by_path(const char *name)
{
    char *up = name[0] == '/' ? strdup(name) : tt_win_to_unix(name);
    if (!up) return NULL;
    bool sys = in_system_dir(up);
    char *rp = realpath(up, NULL);
    free(up);
    if (rp && sys && tt_builtin_stub_file(rp)) { free(rp); rp = NULL; }
    char bn[128], lname[64];
    base_name_lower(name, bn, sizeof bn, false);
    base_name_lower(name, lname, sizeof lname, true);
    if (!rp && sys) {
        char found[4096];
        if (search_dll(bn, found, sizeof found, true) && !tt_builtin_stub_file(found)) rp = realpath(found, NULL);
    }
    void *b = NULL;
    {
        tt::ModListRead rd;
        char have[64];
        TT_FOR_EACH_MODULE(m) {
            if (rp ? (!m->builtin && m->unix_path && !strcmp(m->unix_path, rp)) : false) { b = m->base; break; }
            if (!rp && sys && m->builtin) {
                base_name_lower(m->name, have, sizeof have, true);
                if (!strcmp(have, lname)) { b = m->base; break; }
            }
        }
    }
    free(rp);
    return b;
}
static WINAPI HMODULE u8_GetModuleHandle(LPCSTR name)
{
    if (!name) return tt_main_module->base;
    HMODULE h = NULL;
    char bname[64];
    base_name_lower(name, bname, sizeof bname, false);   /* the caller's string is read outside the section */
    bool by_path = strchr(name, '\\') || strchr(name, '/');
    h = (HMODULE)(by_path ? module_base_by_path(name) : module_base_by_name(bname));
    if (!h) {
        /* builtin DLLs count as always present (like Windows' known DLLs) */
        char lname[64]; base_name_lower(name, lname, sizeof lname, true);
        const char *g = builtin_group(lname);
        tt_module *m = g && (!strcmp(g, "kernel32") || !strcmp(g, "msvcrt")) ? tt_load_library(name, NULL) : NULL;
        if (m) h = (HMODULE)m->base;   /* builtin modules are never freed */
    }
    if (!h) tt_set_last_error(ERROR_MOD_NOT_FOUND);
    return h;
}
static WINAPI HMODULE tt_GetModuleHandleW(LPCWSTR name) { if (!name) return tt_main_module->base; char *s = tt_w2u(name, -1); HMODULE h = u8_GetModuleHandle(s); free(s); return h; }
/* GetModuleHandleEx takes a reference (released with FreeLibrary) unless UNCHANGED_REFCOUNT; PIN keeps
 * the module for good */
static BOOL module_handle_ex(DWORD flags, const void *name, bool wide, HMODULE *out)
{
    if (!out || (flags & ~7u) || (flags & 3) == 3) { if (out) *out = NULL; tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *out = NULL;
    HMODULE h;
    if (flags & 4 /* FROM_ADDRESS */) {
        h = (HMODULE)module_base_by_addr(name);
        if (!h) tt_set_last_error(ERROR_MOD_NOT_FOUND);
    }
    else h = wide ? tt_GetModuleHandleW((const WCHAR *)name) : u8_GetModuleHandle((const char *)name);
    if (!h) return FALSE;
    pthread_mutex_lock(&tt_loader_lock);
    tt_module *m = tt_find_module_by_addr(h);
    if (m) { if (flags & 1 /* PIN */) m->pinned = true; else if (!(flags & 2 /* UNCHANGED_REFCOUNT */)) m->refcount++; }
    pthread_mutex_unlock(&tt_loader_lock);
    *out = h;
    return TRUE;
}
static WINAPI BOOL tt_GetModuleHandleExW(DWORD flags, LPCWSTR name, HMODULE *out) { return module_handle_ex(flags, name, true, out); }
static WINAPI BOOL tt_GetModuleHandleExA(DWORD flags, LPCSTR name, HMODULE *out)
{
    if (flags & 4 /* GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS */) return module_handle_ex(flags, name, false, out);
    return module_handle_ex(flags, tt::AU(name), false, out);
}
/* the A functions: names in the ANSI code page */
static WINAPI HMODULE tt_LoadLibraryA(LPCSTR name) { return u8_LoadLibrary(tt::AU(name)); }
static WINAPI HMODULE tt_LoadLibraryExA(LPCSTR name, HANDLE f, DWORD flags) { return u8_LoadLibraryEx(tt::AU(name), f, flags); }
static WINAPI HMODULE tt_GetModuleHandleA(LPCSTR name) { return u8_GetModuleHandle(tt::AU(name)); }

/* GetProcAddress on a builtin module: per-module export arrays, filled on first use. Ordinals are
 * an array index, names one probe of a small open-addressing table; the answers are the ones the
 * full lookup gives (group fallbacks, the ordinal-name table, kernelbase-only names, relay
 * trampolines), never recomputed. Builtin modules are never unloaded, so a thread may keep the
 * last one it looked at. The hot path makes no SysV call (no xmm6-15 spills: docs/arch/process.md). */
#define GPA_NOTFOUND ((void *)(uintptr_t)1)
enum { GPA_ORDS = 4096, GPA_NAMES = 2048 };
struct gpa_name { uint32_t h; void *fn; char name[1]; };
struct builtin_exports { void *ords[GPA_ORDS]; gpa_name *names[GPA_NAMES]; int nnames; };
static __thread tt_module *gpa_last;
static pthread_mutex_t gpa_lock = PTHREAD_MUTEX_INITIALIZER;
static inline uint32_t gpa_hash(const char *s)
{
    uint32_t h = 2166136261u;
    for (; *s; s++) { h ^= (unsigned char)*s; h *= 16777619u; }
    return h;
}
static inline bool gpa_streq(const char *a, const char *b)   /* inline: strcmp would be a SysV call */
{
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static WINAPI __attribute__((noinline)) FARPROC gpa_slow(HMODULE h, LPCSTR name)
{
    tt_module *m = h ? tt_find_module_by_addr(h) : tt_main_module;
    if (!m) { tt_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
    bool by_name = (uintptr_t)name >> 16;
    unsigned loads = __atomic_load_n(&fwd_loads, __ATOMIC_RELAXED);
    void *p = by_name ? tt_get_proc_address(m, name, 0) : tt_get_proc_address(m, NULL, (WORD)(uintptr_t)name);
    if (__atomic_load_n(&fwd_loads, __ATOMIC_RELAXED) != loads) tt_process_attach_all();   /* a forwarder loaded its target: DllMain */
    if (m->builtin && (HMODULE)m->base == h) {
        gpa_last = m;
        pthread_mutex_lock(&gpa_lock);
        builtin_exports *x = (builtin_exports *)m->exports;
        if (!x) { x = (builtin_exports *)calloc(1, sizeof *x); __atomic_store_n(&m->exports, (void *)x, __ATOMIC_RELEASE); }
        if (!by_name) { if ((uintptr_t)name < GPA_ORDS) __atomic_store_n(&x->ords[(uintptr_t)name], p ? p : GPA_NOTFOUND, __ATOMIC_RELEASE); }
        else if (x->nnames < GPA_NAMES * 3 / 4) {
            uint32_t hh = gpa_hash(name);
            unsigned i = hh;
            while (x->names[i & (GPA_NAMES - 1)]) { if (x->names[i & (GPA_NAMES - 1)]->h == hh && !strcmp(x->names[i & (GPA_NAMES - 1)]->name, name)) break; i++; }
            if (!x->names[i & (GPA_NAMES - 1)]) {
                size_t l = strlen(name);
                gpa_name *e = (gpa_name *)malloc(sizeof *e + l);
                e->h = hh; e->fn = p ? p : GPA_NOTFOUND; memcpy(e->name, name, l + 1);
                __atomic_store_n(&x->names[i & (GPA_NAMES - 1)], e, __ATOMIC_RELEASE);
                x->nnames++;
            }
        }
        pthread_mutex_unlock(&gpa_lock);
    }
    if (!p) {
        if (by_name) TT_TRACE("GetProcAddress(%s, %s) -> NULL\n", m->name, name);
        else TT_TRACE("GetProcAddress(%s, #%u) -> NULL\n", m->name, (unsigned)(uintptr_t)name);
        tt_set_last_error(ERROR_PROC_NOT_FOUND);
    }
    return p;
}
static WINAPI FARPROC tt_GetProcAddress(HMODULE h, LPCSTR name)
{
    tt_module *m = gpa_last;
    if (m && (HMODULE)m->base == h) {
        builtin_exports *x = (builtin_exports *)__atomic_load_n(&m->exports, __ATOMIC_ACQUIRE);
        if (x) {
            uintptr_t v = (uintptr_t)name;
            void *p = NULL;
            if (!(v >> 16)) { if (v < GPA_ORDS) p = __atomic_load_n(&x->ords[v], __ATOMIC_ACQUIRE); }
            else {
                uint32_t hh = gpa_hash(name);
                for (unsigned i = hh;; i++) {
                    gpa_name *e = __atomic_load_n(&x->names[i & (GPA_NAMES - 1)], __ATOMIC_ACQUIRE);
                    if (!e) break;
                    if (e->h == hh && gpa_streq(e->name, name)) { p = e->fn; break; }
                }
            }
            if (p == GPA_NOTFOUND) { tt_set_last_error(ERROR_PROC_NOT_FOUND); return NULL; }
            if (p) return (FARPROC)p;
        }
    }
    return gpa_slow(h, name);
}

/* delay-load helpers (kernel32/kernelbase): what the linker's __delayLoadHelper2 does, for DLLs built
 * with /DELAYLOAD against the system helper (Wine's PE DLLs, newer MSVC code) */
struct delay_desc { DWORD attrs, dll_name, module_handle, iat, int_, bound_iat, unload_iat, timestamp; };
struct delay_info { DWORD size; const delay_desc *desc; void **thunk; LPCSTR dll; struct { BOOL by_name; union { LPCSTR name; DWORD ordinal; }; } proc; HMODULE mod; void *result; DWORD error; };
typedef void *(WINAPI *delay_hook_t)(unsigned reason, delay_info *info);
typedef void *(WINAPI *delay_sys_hook_t)(LPCSTR dll, LPCSTR proc);
static LONG_PTR WINAPI delay_failed_proc(void) { tt_set_last_error(ERROR_PROC_NOT_FOUND); return 0; }
static WINAPI void *tt_DelayLoadFailureHook(LPCSTR dll, LPCSTR proc)
{
    if ((uintptr_t)proc >> 16) tt_log("delay load failed: %s!%s\n", dll, proc);
    else tt_log("delay load failed: %s!#%u\n", dll, (unsigned)(uintptr_t)proc);
    return (void *)delay_failed_proc;
}
static WINAPI void *tt_ResolveDelayLoadedAPI(void *base, const delay_desc *d, delay_hook_t dll_hook, delay_sys_hook_t sys_hook, void **thunk, ULONG flags)
{
    (void)flags;
    uint8_t *b = (uint8_t *)base;
    void **iat = (void **)(b + d->iat);
    const ULONG_PTR *names = (const ULONG_PTR *)(b + d->int_);
    size_t idx = (size_t)(thunk - iat);
    delay_info info = {};
    info.size = sizeof info; info.desc = d; info.thunk = thunk; info.dll = (LPCSTR)(b + d->dll_name);
    ULONG_PTR n = names[idx];
    if (n & ((ULONG_PTR)1 << (sizeof(ULONG_PTR) * 8 - 1))) { info.proc.by_name = FALSE; info.proc.ordinal = (DWORD)(n & 0xFFFF); }
    else { info.proc.by_name = TRUE; info.proc.name = (LPCSTR)(b + (DWORD)n + 2); }   /* IMAGE_IMPORT_BY_NAME: Hint, Name */
    LPCSTR proc = info.proc.by_name ? info.proc.name : (LPCSTR)(uintptr_t)info.proc.ordinal;
    HMODULE *slot = d->module_handle ? (HMODULE *)(b + d->module_handle) : nullptr;
    HMODULE m = slot ? *slot : nullptr;
    if (!m) {
        m = u8_LoadLibrary(info.dll);
        if (!m) {
            info.error = ERROR_MOD_NOT_FOUND;
            void *r = dll_hook ? dll_hook(3 /* dliFailLoadLib */, &info) : nullptr;
            if (r) m = (HMODULE)r;
            else { void *f = sys_hook ? sys_hook(info.dll, proc) : tt_DelayLoadFailureHook(info.dll, proc); *thunk = f; return f; }
        }
        if (slot) {
            HMODULE prev = __atomic_exchange_n(slot, m, __ATOMIC_ACQ_REL);
            if (prev && prev != m) tt_FreeLibrary(m), m = prev;
        }
    }
    info.mod = m;
    void *p = (void *)tt_GetProcAddress(m, proc);
    if (!p) {
        info.error = ERROR_PROC_NOT_FOUND;
        p = dll_hook ? dll_hook(4 /* dliFailGetProc */, &info) : nullptr;
        if (!p) p = sys_hook ? sys_hook(info.dll, proc) : tt_DelayLoadFailureHook(info.dll, proc);
    }
    *thunk = p;
    return p;
}

static WINAPI DWORD tt_GetModuleFileNameW(HMODULE h, LPWSTR buf, DWORD size)
{
    /* the path is copied inside a module list read section (FreeLibrary on another thread frees it),
     * the caller's buffer is written outside it (a fault there raises an exception) */
    WCHAR *path = NULL;
    {
        tt::ModListRead rd;
        tt_module *m = h ? tt_find_module_by_addr(h) : tt_main_module;
        if (m) {
            size_t l = (tt_wcslen(m->win_path) + 1) * sizeof(WCHAR);
            if ((path = (WCHAR *)malloc(l))) memcpy(path, m->win_path, l);
        }
    }
    if (!path) { tt_set_last_error(ERROR_MOD_NOT_FOUND); return 0; }
    size_t n = tt_wcslen(path);
    DWORD r = (DWORD)n;
    if (!size) r = 0;
    else if (n >= size) { memcpy(buf, path, (size - 1) * 2); buf[size - 1] = 0; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); r = size; }
    else memcpy(buf, path, (n + 1) * 2);
    free(path);
    return r;
}
/* There is only one process; *size is in characters, without the terminator. PROCESS_NAME_NATIVE
 * would want an NT device path, the Win32 path is returned for it too. */
/* the image of the process a handle refers to: ours, or another Titania process (proclist.cpp) */
static WCHAR *image_of(HANDLE process)
{
    extern DWORD tt_spawn_pid(HANDLE h);
    extern WCHAR *tt_process_image_path(DWORD pid);
    DWORD pid = process == (HANDLE)(LONG_PTR)-1 ? (DWORD)getpid() : tt_spawn_pid(process);
    if (!pid) pid = (DWORD)getpid();
    return tt_process_image_path(pid);
}
static WINAPI BOOL tt_QueryFullProcessImageNameW(HANDLE process, DWORD flags, LPWSTR buf, DWORD *size)
{
    (void)flags;
    if (!process || !buf || !size) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    WCHAR *img = image_of(process);
    if (!img) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }   /* a host process, not a Windows one */
    size_t n = tt_wcslen(img);
    if (n + 1 > *size) { free(img); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(buf, img, (n + 1) * 2);
    free(img);
    *size = (DWORD)n;
    return TRUE;
}
WCHAR *tt_image_of_handle(HANDLE process) { return image_of(process); }
static WINAPI BOOL tt_QueryFullProcessImageNameA(HANDLE process, DWORD flags, LPSTR buf, DWORD *size)
{
    (void)flags;
    if (!process || !buf || !size) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    WCHAR *img = image_of(process);
    if (!img) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    char *s = tt_w2acp(img, -1);
    free(img);
    size_t n = strlen(s);
    BOOL ok = n + 1 <= *size;
    if (ok) { memcpy(buf, s, n + 1); *size = (DWORD)n; } else tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
    free(s);
    return ok;
}
static WINAPI DWORD tt_GetModuleFileNameA(HMODULE h, LPSTR buf, DWORD size)
{
    WCHAR w[MAX_PATH * 4];
    DWORD n = tt_GetModuleFileNameW(h, w, MAX_PATH * 4);
    if (!n) return 0;
    char *s = tt_w2acp(w, -1);
    size_t l = strlen(s);
    if (!size) { free(s); return 0; }
    if (l >= size) { memcpy(buf, s, size - 1); buf[size - 1] = 0; free(s); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return size; }
    memcpy(buf, s, l + 1); free(s);
    return (DWORD)l;
}
static WINAPI BOOL tt_DisableThreadLibraryCalls(HMODULE h)
{
    tt::ModListRead rd;
    tt_module *m = tt_find_module_by_addr(h);
    if (m) m->no_thread_calls = true;
    return TRUE;
}

/* RtlPcToFileHeader / RtlImageNtHeader */
static WINAPI PVOID tt_RtlPcToFileHeader(PVOID pc, PVOID *base)
{
    void *b = module_base_by_addr(pc);
    *base = b;
    return b;
}
static WINAPI PVOID tt_RtlImageNtHeader(HMODULE h) { return h ? nt_headers(((uint8_t*)h)) : NULL; }

/* Resource APIs: PE resources are parsed directly from the image. */
typedef struct { DWORD Characteristics, TimeDateStamp; WORD MajorVersion, MinorVersion, NumberOfNamedEntries, NumberOfIdEntries; } RES_DIR;
typedef struct { DWORD Name, OffsetToData; } RES_ENTRY;
typedef struct { DWORD OffsetToData, Size, CodePage, Reserved; } RES_DATA;

/* The resource tree as the image has it, every offset checked against the image (review R1: a malformed
 * directory was read past the image end). base/size: the image; root: the root directory, lim: the bytes
 * from it to the image end. Offsets in the tree are from the root, data entries hold RVAs. A directory,
 * name or data entry that does not fit is treated as missing; the tree is only descended to a fixed
 * depth, so a directory that points back at itself cannot loop. */
namespace { struct res_ctx { uint8_t *base, *root; size_t size, lim; }; }
static RES_DIR *res_dir(const res_ctx &c, DWORD off, int *n)
{
    if (off > c.lim || c.lim - off < sizeof(RES_DIR)) return NULL;
    RES_DIR *d = (RES_DIR *)(c.root + off);
    int k = d->NumberOfNamedEntries + d->NumberOfIdEntries;
    if ((c.lim - off - sizeof(RES_DIR)) / sizeof(RES_ENTRY) < (size_t)k) return NULL;
    *n = k;
    return d;
}
/* a string id's counted string, NULL when it does not fit */
static const WORD *res_name(const res_ctx &c, DWORD name)
{
    size_t off = name & 0x7FFFFFFF;
    if (off > c.lim || c.lim - off < 2) return NULL;
    const WORD *s = (const WORD *)(c.root + off);
    return (c.lim - off - 2) / 2 < s[0] ? NULL : s;
}
static RES_ENTRY *res_find(const res_ctx &c, DWORD dir_off, LPCWSTR id)
{
    int n;
    RES_DIR *dir = res_dir(c, dir_off, &n);
    if (!dir) return NULL;
    RES_ENTRY *e = (RES_ENTRY *)(dir + 1);
    for (int i = 0; i < n; i++) {
        if ((uintptr_t)id >> 16) {
            if (!(e[i].Name & 0x80000000)) continue;
            const WORD *s = res_name(c, e[i].Name);
            size_t len = tt_wcslen(id);
            if (!s || s[0] != len) continue;
            bool eq = true;
            for (size_t k = 0; k < len; k++) if (towupper(s[1 + k]) != towupper(id[k])) { eq = false; break; }
            if (eq) return &e[i];
        } else if (!(e[i].Name & 0x80000000) && (e[i].Name & 0xFFFF) == (uintptr_t)id) return &e[i];
    }
    return NULL;
}
/* the image base of a module or datafile handle and its size */
static uint8_t *res_image(HMODULE h, size_t *size = nullptr)
{
    if ((uintptr_t)h & 3) {   /* a datafile: its size as mapped, from its record (review 116 F1: not from its header) */
        uint8_t *b = (uint8_t *)((uintptr_t)h & ~(uintptr_t)3);
        if (size) {
            *size = 0;
            pthread_mutex_lock(&datafile_lock);
            for (datafile *d = datafiles; d; d = d->next) if (d->base == b) { *size = d->size; break; }
            pthread_mutex_unlock(&datafile_lock);
            if (!*size) return NULL;   /* not (or no longer) a datafile */
        }
        return b;
    }
    tt_module *m = h ? tt_find_module_by_addr(h) : tt_main_module;
    if (!m || m->builtin) return NULL;
    if (size) *size = m->size;
    return m->base;
}
static bool res_root_at(uint8_t *base, size_t size, res_ctx *c);
static bool res_root(HMODULE h, res_ctx *c)
{
    size_t size = 0;
    uint8_t *base = res_image(h, &size);
    return base && res_root_at(base, size, c);
}
/* the tree of an image of size bytes at base (tests/fuzz/pe_fuzz.cpp: any image) */
static bool res_root_at(uint8_t *base, size_t size, res_ctx *c)
{
    /* a datafile may be of the other architecture (a .NET Framework assembly is PE32 in any process; the
     * .NET runtime reads its version resource this way): its directories are where its own optional header
     * has them. Bug: the PE32+ layout was assumed, a PE32 file's resources were looked up at a wrong RVA and
     * the search ran off the image (System.Windows.Forms crashed the process). */
    uint8_t *opt = (uint8_t *)&nt_headers(base)->OptionalHeader;
    bool pe64 = *(WORD *)opt == 0x20B;
    if (*(DWORD *)(opt + (pe64 ? 108 : 92)) <= 2) return false;   /* NumberOfRvaAndSizes */
    IMAGE_DATA_DIRECTORY *rd = (IMAGE_DATA_DIRECTORY *)(opt + (pe64 ? 112 : 96)) + 2;
    if (!rd->VirtualAddress || !rd->Size || !rva_in(size, rd->VirtualAddress, sizeof(RES_DIR))) return false;   /* VA 0: none (F6) */
    *c = { base, base + rd->VirtualAddress, size, size - rd->VirtualAddress };
    int n;
    return res_dir(*c, 0, &n) != NULL;   /* a root whose entries run off the image: no resources */
}
/* Languages: a specific language matches exactly, then by primary language, then a neutral
 * resource; otherwise ERROR_RESOURCE_LANG_NOT_FOUND. Language 0 (LANG_NEUTRAL/SUBLANG_NEUTRAL,
 * FindResource) takes neutral, then the user's language (en-US here), any English one, then the
 * first. */
constexpr NTSTATUS RES_DATA_NOT_FOUND = (NTSTATUS)0xC0000089, RES_TYPE_NOT_FOUND = (NTSTATUS)0xC000008A,
    RES_NAME_NOT_FOUND = (NTSTATUS)0xC000008B, RES_LANG_NOT_FOUND = (NTSTATUS)0xC0000204;
/* levels as LdrFindResource(Directory)_U: 0 the root directory, 1 the type's directory, 2 the name's
 * directory, 3 the language's data entry (dir: a directory wanted, so 3 is invalid) */
static NTSTATUS res_locate(const res_ctx *c, LPCWSTR type, LPCWSTR name, WORD lang, ULONG level, bool dir, void **out)
{
    if (!c) return RES_DATA_NOT_FOUND;
    if (level > 3 || (dir && level == 3)) return (NTSTATUS)0xC000000D;   /* STATUS_INVALID_PARAMETER */
    if (level == 0) { *out = c->root; return 0; }
    int n;
    RES_ENTRY *e = res_find(*c, 0, type);
    if (!e || !(e->OffsetToData & 0x80000000) || !res_dir(*c, e->OffsetToData & 0x7FFFFFFF, &n)) return RES_TYPE_NOT_FOUND;
    if (level == 1) { *out = c->root + (e->OffsetToData & 0x7FFFFFFF); return 0; }
    e = res_find(*c, e->OffsetToData & 0x7FFFFFFF, name);
    RES_DIR *ld = e && (e->OffsetToData & 0x80000000) ? res_dir(*c, e->OffsetToData & 0x7FFFFFFF, &n) : NULL;
    if (!ld) return RES_NAME_NOT_FOUND;
    if (level == 2) { *out = ld; return 0; }
    RES_ENTRY *le = (RES_ENTRY *)(ld + 1);
    if (!n) return RES_LANG_NOT_FOUND;
    auto find_lang = [&](auto pred) -> RES_ENTRY * { for (int i = 0; i < n; i++) if (!(le[i].Name & 0x80000000) && pred((WORD)le[i].Name)) return &le[i]; return nullptr; };
    RES_ENTRY *hit = nullptr;
    if (lang && (lang & 0x3FF) != 0 /* a specific language */) {
        hit = find_lang([&](WORD l) { return l == lang; });
        if (!hit) hit = find_lang([&](WORD l) { return (l & 0x3FF) == (lang & 0x3FF); });
        if (!hit) hit = find_lang([](WORD l) { return (l & 0x3FF) == 0; });
        if (!hit) return RES_LANG_NOT_FOUND;
    } else {
        hit = find_lang([&](WORD l) { return l == lang; });
        if (!hit) hit = find_lang([](WORD l) { return (l & 0x3FF) == 0; });
        if (!hit) hit = find_lang([](WORD l) { return l == 0x409; });
        if (!hit) hit = find_lang([](WORD l) { return (l & 0x3FF) == 9; });
        if (!hit) hit = &le[0];
    }
    if (hit->OffsetToData & 0x80000000) return RES_DATA_NOT_FOUND;   /* a directory where data belongs */
    /* the data entry, and the data it names, inside the image */
    if (hit->OffsetToData > c->lim || c->lim - hit->OffsetToData < sizeof(RES_DATA)) return RES_DATA_NOT_FOUND;
    const RES_DATA *d = (const RES_DATA *)(c->root + hit->OffsetToData);
    if (!rva_in(c->size, d->OffsetToData, d->Size)) return RES_DATA_NOT_FOUND;
    *out = c->root + hit->OffsetToData;
    return 0;
}
/* the program's manifest (RT_MANIFEST, CREATEPROCESS_MANIFEST_RESOURCE_ID) for codepage.cpp, or NULL */
const char *tt_main_manifest(size_t *len)
{
    void *r = NULL;
    res_ctx c;
    if (!res_root(NULL, &c) || res_locate(&c, (LPCWSTR)(uintptr_t)24, (LPCWSTR)(uintptr_t)1, 0, 3, false, &r)) return NULL;
    const RES_DATA *d = (const RES_DATA *)r;
    *len = d->Size;
    return (const char *)c.base + d->OffsetToData;
}
static WINAPI HANDLE tt_FindResourceExW(HMODULE h, LPCWSTR type, LPCWSTR name, WORD lang)
{
    void *r = NULL;
    res_ctx c;
    bool have = res_root(h, &c);
    switch (res_locate(have ? &c : NULL, type, name, lang, 3, false, &r)) {
    case 0: return r;
    case RES_NAME_NOT_FOUND: tt_set_last_error(1814 /* ERROR_RESOURCE_NAME_NOT_FOUND */); return NULL;
    case RES_LANG_NOT_FOUND: tt_set_last_error(1815 /* ERROR_RESOURCE_LANG_NOT_FOUND */); return NULL;
    case RES_DATA_NOT_FOUND: if (have) { tt_set_last_error(1812 /* ERROR_RESOURCE_DATA_NOT_FOUND */); return NULL; } [[fallthrough]];
    default: tt_set_last_error(1813 /* ERROR_RESOURCE_TYPE_NOT_FOUND */); return NULL;
    }
}
/* LDR_RESOURCE_INFO { Type, Name, Language } (ULONG_PTR, ULONG_PTR, ULONG). A NULL module has no
 * resources here (Wine: STATUS_RESOURCE_DATA_NOT_FOUND). */
struct LDR_RESOURCE_INFO_ { ULONG_PTR Type, Name; ULONG Language; };
static NTSTATUS ldr_find(HMODULE h, const LDR_RESOURCE_INFO_ *info, ULONG level, bool dir, void **out)
{
    if (!out) return (NTSTATUS)0xC0000005;
    if (!h) return RES_DATA_NOT_FOUND;
    if (level && !info) return (NTSTATUS)0xC0000005;
    res_ctx c;
    return res_locate(res_root(h, &c) ? &c : NULL, level ? (LPCWSTR)info->Type : NULL, level > 1 ? (LPCWSTR)info->Name : NULL,
                      level > 2 ? (WORD)info->Language : 0, level, dir, out);
}
static WINAPI NTSTATUS tt_LdrFindResource_U(HMODULE h, const LDR_RESOURCE_INFO_ *info, ULONG level, void **entry) { return ldr_find(h, info, level, false, entry); }
static WINAPI NTSTATUS tt_LdrFindResourceDirectory_U(HMODULE h, const LDR_RESOURCE_INFO_ *info, ULONG level, void **dir) { return ldr_find(h, info, level, true, dir); }
static WINAPI NTSTATUS tt_LdrAccessResource(HMODULE h, const RES_DATA *entry, void **ptr, ULONG *size)
{
    if (!entry) return (NTSTATUS)0xC0000005;
    uint8_t *base = h ? res_image(h) : NULL;
    if (!base) return RES_DATA_NOT_FOUND;
    if (ptr) *ptr = base + entry->OffsetToData;
    if (size) *size = entry->Size;
    return 0;
}
static WINAPI HANDLE tt_FindResourceW(HMODULE h, LPCWSTR name, LPCWSTR type) { return tt_FindResourceExW(h, type, name, 0); }
static WINAPI HANDLE tt_FindResourceA(HMODULE h, LPCSTR name, LPCSTR type)
{
    WCHAR *wn = ((uintptr_t)name >> 16) ? tt_acp2w(name, -1) : (WCHAR *)name, *wt = ((uintptr_t)type >> 16) ? tt_acp2w(type, -1) : (WCHAR *)type;
    HANDLE r = tt_FindResourceExW(h, wt, wn, 0);
    if ((uintptr_t)name >> 16) free(wn);
    if ((uintptr_t)type >> 16) free(wt);
    return r;
}
static WINAPI HANDLE tt_LoadResource(HMODULE h, HANDLE res)
{
    size_t size = 0;
    uint8_t *base = res_image(h, &size);
    if (!res || !base) return NULL;
    const RES_DATA *d = (const RES_DATA *)res;
    if (!rva_in(size, d->OffsetToData, d->Size)) { tt_set_last_error(1812 /* ERROR_RESOURCE_DATA_NOT_FOUND */); return NULL; }
    return base + d->OffsetToData;
}

/* EnumResourceTypes/Names/Languages: string ids are passed as NUL-terminated copies, as on Windows */
typedef BOOL (WINAPI *enum_types_w)(HMODULE, LPWSTR, LONG_PTR);
typedef BOOL (WINAPI *enum_names_w)(HMODULE, LPCWSTR, LPWSTR, LONG_PTR);
typedef BOOL (WINAPI *enum_langs_w)(HMODULE, LPCWSTR, LPCWSTR, WORD, LONG_PTR);
/* NULL for a string id that does not fit inside the image (the entry is skipped) */
static WCHAR *res_id(const res_ctx &c, const RES_ENTRY *e, WCHAR *buf, size_t n)
{
    if (!(e->Name & 0x80000000)) return (WCHAR *)(uintptr_t)(e->Name & 0xFFFF);
    const WORD *s = res_name(c, e->Name);
    if (!s) return NULL;
    size_t len = s[0] < n - 1 ? s[0] : n - 1;
    memcpy(buf, s + 1, len * 2); buf[len] = 0;
    return buf;
}
static WINAPI BOOL tt_EnumResourceTypesW(HMODULE h, enum_types_w fn, LONG_PTR p)
{
    res_ctx c;
    int n = 0;
    if (!res_root(h, &c) || !fn) { tt_set_last_error(1813); return FALSE; }
    RES_DIR *d = res_dir(c, 0, &n); RES_ENTRY *e = (RES_ENTRY *)(d + 1);   /* res_root checked it */
    for (int i = 0; i < n; i++) {
        WCHAR b[256], *id = res_id(c, &e[i], b, 256);
        if (id && !fn(h, id, p)) break;
    }
    return TRUE;
}
static WINAPI BOOL tt_EnumResourceNamesW(HMODULE h, LPCWSTR type, enum_names_w fn, LONG_PTR p)
{
    res_ctx c;
    int n;
    if (!res_root(h, &c) || !fn) { tt_set_last_error(1813); return FALSE; }
    RES_ENTRY *t = res_find(c, 0, type);
    RES_DIR *d = t && (t->OffsetToData & 0x80000000) ? res_dir(c, t->OffsetToData & 0x7FFFFFFF, &n) : NULL;
    if (!d) { tt_set_last_error(1813 /* ERROR_RESOURCE_TYPE_NOT_FOUND */); return FALSE; }
    RES_ENTRY *e = (RES_ENTRY *)(d + 1);
    for (int i = 0; i < n; i++) {
        WCHAR b[256], *id = res_id(c, &e[i], b, 256);
        if (id && !fn(h, type, id, p)) break;
    }
    return TRUE;
}
static WINAPI BOOL tt_EnumResourceLanguagesW(HMODULE h, LPCWSTR type, LPCWSTR name, enum_langs_w fn, LONG_PTR p)
{
    res_ctx c;
    int n;
    if (!res_root(h, &c) || !fn) { tt_set_last_error(1813); return FALSE; }
    RES_ENTRY *t = res_find(c, 0, type);
    if (!t || !(t->OffsetToData & 0x80000000) || !res_dir(c, t->OffsetToData & 0x7FFFFFFF, &n)) { tt_set_last_error(1813); return FALSE; }
    RES_ENTRY *ne = res_find(c, t->OffsetToData & 0x7FFFFFFF, name);
    RES_DIR *d = ne && (ne->OffsetToData & 0x80000000) ? res_dir(c, ne->OffsetToData & 0x7FFFFFFF, &n) : NULL;
    if (!d) { tt_set_last_error(1814 /* ERROR_RESOURCE_NAME_NOT_FOUND */); return FALSE; }
    RES_ENTRY *e = (RES_ENTRY *)(d + 1);
    for (int i = 0; i < n; i++) if (!fn(h, type, name, (WORD)(e[i].Name & 0xFFFF), p)) break;
    return TRUE;
}
/* the ANSI variants pass UTF-8 strings */
namespace { struct enum_a_ctx { void *fn; LONG_PTR p; }; }
static char *res_id_a(LPCWSTR id) { return (uintptr_t)id >> 16 ? tt_w2acp(id, -1) : (char *)id; }
static void res_id_a_free(LPCWSTR id, char *s) { if ((uintptr_t)id >> 16) free(s); }
static WINAPI BOOL types_a_thunk(HMODULE h, LPWSTR t, LONG_PTR p)
{ enum_a_ctx *c = (enum_a_ctx *)p; char *a = res_id_a(t); BOOL r = ((BOOL (WINAPI *)(HMODULE, LPSTR, LONG_PTR))c->fn)(h, a, c->p); res_id_a_free(t, a); return r; }
static WINAPI BOOL names_a_thunk(HMODULE h, LPCWSTR t, LPWSTR n, LONG_PTR p)
{ enum_a_ctx *c = (enum_a_ctx *)p; char *ta = res_id_a(t), *na = res_id_a(n); BOOL r = ((BOOL (WINAPI *)(HMODULE, LPCSTR, LPSTR, LONG_PTR))c->fn)(h, ta, na, c->p); res_id_a_free(t, ta); res_id_a_free(n, na); return r; }
static WCHAR *res_id_w(LPCSTR id) { return (uintptr_t)id >> 16 ? tt_acp2w(id, -1) : (WCHAR *)id; }
static void res_id_w_free(LPCSTR id, WCHAR *s) { if ((uintptr_t)id >> 16) free(s); }
static WINAPI BOOL tt_EnumResourceTypesA(HMODULE h, void *fn, LONG_PTR p) { enum_a_ctx c = { fn, p }; return tt_EnumResourceTypesW(h, types_a_thunk, (LONG_PTR)&c); }
static WINAPI BOOL tt_EnumResourceNamesA(HMODULE h, LPCSTR type, void *fn, LONG_PTR p)
{ enum_a_ctx c = { fn, p }; WCHAR *t = res_id_w(type); BOOL r = tt_EnumResourceNamesW(h, t, names_a_thunk, (LONG_PTR)&c); res_id_w_free(type, t); return r; }
/* the Ex variants: flags RESOURCE_ENUM_LN (1) / RESOURCE_ENUM_MUI (2) / RESOURCE_ENUM_VALIDATE (8),
 * a language filter (0 = every language); builtin modules have no MUI satellites, so a MUI-only
 * enumeration finds nothing */
static bool res_enum_ln(DWORD flags) { return !flags || (flags & 1); }
static WINAPI BOOL tt_EnumResourceLanguagesExW(HMODULE h, LPCWSTR type, LPCWSTR name, enum_langs_w fn, LONG_PTR p, DWORD flags, WORD lang)
{
    if (flags & ~0xBu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!res_enum_ln(flags)) return TRUE;
    if (!lang) return tt_EnumResourceLanguagesW(h, type, name, fn, p);
    struct C { enum_langs_w fn; LONG_PTR p; WORD lang; } c = { fn, p, lang };
    return tt_EnumResourceLanguagesW(h, type, name, fn ? (enum_langs_w)[](HMODULE m, LPCWSTR t, LPCWSTR n, WORD l, LONG_PTR x) WINAPI -> BOOL {
        C *c = (C *)x; return l == c->lang ? c->fn(m, t, n, l, c->p) : TRUE; } : nullptr, (LONG_PTR)&c);
}
static WINAPI BOOL langs_a_thunk(HMODULE h, LPCWSTR t, LPCWSTR n, WORD l, LONG_PTR p)
{
    enum_a_ctx *c = (enum_a_ctx *)p; char *ta = res_id_a(t), *na = res_id_a(n);
    BOOL r = ((BOOL (WINAPI *)(HMODULE, LPCSTR, LPCSTR, WORD, LONG_PTR))c->fn)(h, ta, na, l, c->p);
    res_id_a_free(t, ta); res_id_a_free(n, na); return r;
}
static WINAPI BOOL tt_EnumResourceLanguagesExA(HMODULE h, LPCSTR type, LPCSTR name, void *fn, LONG_PTR p, DWORD flags, WORD lang)
{
    enum_a_ctx c = { fn, p }; WCHAR *t = res_id_w(type), *n = res_id_w(name);
    BOOL r = tt_EnumResourceLanguagesExW(h, t, n, fn ? langs_a_thunk : nullptr, (LONG_PTR)&c, flags, lang);
    DWORD e = tt_get_last_error();
    res_id_w_free(type, t); res_id_w_free(name, n);
    tt_set_last_error(e);
    return r;
}
static WINAPI BOOL tt_EnumResourceLanguagesA(HMODULE h, LPCSTR type, LPCSTR name, void *fn, LONG_PTR p)
{ return tt_EnumResourceLanguagesExA(h, type, name, fn, p, 0, 0); }
static WINAPI PVOID tt_LockResource(HANDLE h) { return h; }
static WINAPI DWORD tt_SizeofResource(HMODULE h, HANDLE res) { (void)h; return res ? ((RES_DATA *)res)->Size : 0; }
static WINAPI BOOL tt_FreeResource(HANDLE h) { (void)h; return FALSE; }

TT_EXPORTS("kernel32", loader,
    TT_X(LoadLibraryA), TT_X(LoadLibraryW), TT_X(LoadLibraryExA), TT_X(LoadLibraryExW), TT_X(FreeLibrary),
    TT_X(ResolveDelayLoadedAPI), TT_X(DelayLoadFailureHook),
    TT_X(GetModuleHandleA), TT_X(GetModuleHandleW), TT_X(GetModuleHandleExA), TT_X(GetModuleHandleExW),
    TT_X(GetProcAddress), TT_X(GetModuleFileNameA), TT_X(GetModuleFileNameW), TT_X(QueryFullProcessImageNameA), TT_X(QueryFullProcessImageNameW), TT_X(DisableThreadLibraryCalls),
    TT_X(RtlPcToFileHeader), TT_X(RtlImageNtHeader),
    TT_X(FindResourceA), TT_X(FindResourceW), TT_X(FindResourceExW), TT_X(LoadResource), TT_X(LockResource),
    TT_X(EnumResourceTypesW), TT_X(EnumResourceTypesA), TT_X(EnumResourceNamesW), TT_X(EnumResourceNamesA), TT_X(EnumResourceLanguagesW), TT_X(EnumResourceLanguagesA), TT_X(EnumResourceLanguagesExW), TT_X(EnumResourceLanguagesExA),
    TT_X(SizeofResource), TT_X(FreeResource))

TT_EXPORTS("ntdll", loader_ntdll, TT_X(LdrUnloadDll), TT_X(LdrFindResource_U), TT_X(LdrFindResourceDirectory_U), TT_X(LdrAccessResource),
    TT_X(LdrRegisterDllNotification), TT_X(LdrUnregisterDllNotification), TT_X(LdrLockLoaderLock), TT_X(LdrUnlockLoaderLock), { "LdrResolveDelayLoadedAPI", (void *)tt_ResolveDelayLoadedAPI })
