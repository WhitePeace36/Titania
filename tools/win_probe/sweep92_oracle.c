/*
 * sweep92_oracle.c - Sweep Pack 92: K32-ActCtx-Loader-Resources-Version/Shlwapi-Urlmon-IUri-Assoc-MemStream/
 *                    Crypt32-CertStore-ASN1-Base64-DPAPI/ComCtl32-ListView-TreeView-Tab-Bars-Header/CRT-Stdio-Format Fuzzer #58
 *
 * Five stateful domains (200 x 5 = 1,000 steps), headless and with hidden windows only:
 *   1. fuzz.k32_actctx_ldr   (200 steps): CreateActCtxW from temp manifests (window class / COM / comctl v6 / settings /
 *                                broken XML), Activate/DeactivateActCtx stacks, GetCurrentActCtx, QueryActCtxW and
 *                                QueryActCtxSettingsW, FindActCtxSectionStringW/GuidW, GetModuleHandleExW flags,
 *                                LoadLibraryExW data-file/image-resource modes, GetModuleFileNameW truncation (relative
 *                                to the full length only), SearchPathW, Set/GetDllDirectoryW, Add/RemoveDllDirectory,
 *                                FindResourceExW/SizeofResource/LoadResource/LockResource, EnumResource*W,
 *                                GetFileVersionInfo(Size)ExW/VerQueryValueW and GetProcAddress forwarders/ordinals
 *   2. fuzz.sh_assoc_uri     (200 steps): CreateUri + IUri properties, IUriBuilder, CoInternetCombineIUri/UrlEx,
 *                                CoInternetParseIUri, UrlCanonicalize/Combine/Escape/Unescape/Is/GetPart/ApplyScheme,
 *                                PathCreateFromUrlW/UrlCreateFromPathW, AssocQueryStringW/IQueryAssociations,
 *                                SHCreateMemStream seek/read/write/stat/clone/copyto, StrFormatByteSize/KBSize,
 *                                StrCmpLogicalW, StrToInt64ExW, HashData
 *   3. fuzz.crypt_cert_store (200 steps): memory cert stores fed from an embedded self-signed DER certificate (add
 *                                dispositions, find/enum/duplicate/delete, context properties, serialize/save),
 *                                CryptBinaryToString/CryptStringToBinary in every format, CryptEncode/DecodeObjectEx
 *                                (names, integers, bits, extensions, alt names, times, malformed blobs),
 *                                CertNameToStrW/CertStrToNameW/CertGetNameStringW, CryptQueryObject, DPAPI and
 *                                CryptProtectMemory round trips (only lengths and round-trip results are logged)
 *   4. fuzz.comctl_lv_tv_tc  (200 steps): hidden SysListView32 / SysTreeView32 / SysTabControl32 / trackbar /
 *                                progress / up-down / header children: item insert/get/set/delete/find/sort/state,
 *                                tree navigation/expand/select, tab selection/adjust rect, bar ranges and clamping,
 *                                header order arrays; WM_NOTIFY codes reaching the parent are traced
 *   5. fuzz.crt_stdio_fmt    (200 steps): ucrtbase.dll vs msvcrt.dll: counted printf family (counts, truncation,
 *                                termination, %a/%e/%g NaN/Inf/-0.0, %p of fixed values, %I64d/%lld/%zu/%td), sscanf/
 *                                swscanf (widths, scansets, %n, EOF, matching failures), FILE streams on temp files
 *                                (text CRLF vs binary, setvbuf, fseek/ftell/_fseeki64, ungetc, fgetpos/fsetpos, freopen),
 *                                strtod/wcstod/strtoll/strtoull (hex floats, overflow, ERANGE, endptr)
 *
 * Static imports: ONLY kernel32.dll + CRT (everything else via LoadLibraryA/GetProcAddress). Every step reseeds from
 * (domain seed, step) and draws all random inputs before any API call. Domain state lives in statics (longjmp-safe).
 * A missing DLL or export logs "no*" rows so the pack always emits exactly 1,000 rows. Only deterministic fields are
 * logged: never pointers, handles, cookies, temp paths (or lengths that depend on them), times, user names or SIDs.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winver.h>
#include <wincrypt.h>
#include <ole2.h>
#include <objidl.h>
#include <urlmon.h>
#include <shlwapi.h>
#include <commctrl.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static uint64_t g_rng = 1;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

/* Each step reseeds from (domain seed, step): a result that differs from Windows changes later slot
 * state at most, never the random inputs of later steps. */
static void step_seed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
    (void)rng_next();
    (void)rng_next();
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

static uint32_t fnv_acc(uint32_t h, const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 16777619u; }
    return h;
}

static uint32_t afnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }

/* Per-step guard: an exception the API leaves unhandled becomes an "exc:<code>" row instead of ending
 * the pack. Only error-severity system codes are caught. MSVC (the Windows CI build) uses SEH; MinGW
 * uses a first-chance VEH + longjmp limited to the main thread. */
static int step_catch(DWORD c)
{
    return (c & 0xE0000000u) == 0xC0000000u && c != EXCEPTION_STACK_OVERFLOW;
}

static void step_exc(const char *key, DWORD code)
{
    char v[24];
    snprintf(v, sizeof(v), "exc:%08lX", (unsigned long)code);
    emit(key, v, "0", "-");
}

#ifdef _MSC_VER
#define STEP_TRY __try { for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) \
    { step_exc(k, GetExceptionCode()); }
#else
static volatile LONG g_step_armed;
static volatile DWORD g_step_code;
static DWORD g_main_tid;
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c) || GetCurrentThreadId() != g_main_tid) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#endif

/* Typed function pointers are filled through memcpy so no FARPROC cast warnings appear. */
#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)

#define H(x) ((unsigned long)(x))

/* COM calls go through the vtable slot; every slot is pinned against the SDK headers in the pack's checker. */
typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef HRESULT (STDMETHODCALLTYPE *PFN_QI)(void *, const GUID *, void **);
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }
static void com_clear(void **o) { com_rel(*o); *o = NULL; }

/* Printable ASCII copy of a wide string (non-ASCII becomes '?'), for names and short values. */
static void w2a(const WCHAR *s, size_t n, char *o, size_t on)
{
    size_t i = 0;
    for (; s && i < n && s[i] && i + 1 < on; i++) o[i] = (s[i] >= 0x20 && s[i] < 0x7F && s[i] != '\t') ? (char)s[i] : '?';
    o[i] = 0;
}

static void hex64(const void *p, char *o, size_t on)
{
    uint64_t x;
    memcpy(&x, p, 8);
    snprintf(o, on, "%08lX%08lX", H(x >> 32), H(x & 0xFFFFFFFFu));
}

typedef void (*SW_STEPFN)(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, char *, size_t);

/* The pack's only setjmp/__try loop. Step functions are reached through a pointer, so no domain setup is inlined
 * into the frame longjmp returns to. */
static void run_domain(const char *dom, uint64_t seed, uint32_t nops, int ok, const char *stage, SW_STEPFN fn)
{
    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[360];
        snprintf(k, sizeof(k), "fuzz.%s.%03d", dom, step);
        step_seed(seed, step);
        /* volatile: live across setjmp */
        volatile uint32_t op = rng_u32(nops), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, stage, "0", "-"); continue; }
        fn(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
}

/* Machine-specific text (computer name, Windows directory, user profile, user name) is replaced by %PC%, %WIN%,
 * %USERPROFILE% and %USER% before it is logged; paths are lowered (Windows paths are case-insensitive). */
static WCHAR g_pc[64], g_win[MAX_PATH], g_prof[MAX_PATH], g_user[64];

static void norm_init(void)
{
    DWORD n = 64;
    if (!GetComputerNameW(g_pc, &n)) g_pc[0] = 0;
    if (!GetWindowsDirectoryW(g_win, MAX_PATH)) g_win[0] = 0;
    if (!GetEnvironmentVariableW(L"USERPROFILE", g_prof, MAX_PATH)) g_prof[0] = 0;
    if (!GetEnvironmentVariableW(L"USERNAME", g_user, 64)) g_user[0] = 0;
}

static int wprefix_ci(const WCHAR *s, const WCHAR *p)
{
    size_t i = 0;
    if (!p[0]) return 0;
    for (; p[i]; i++) {
        WCHAR x = s[i], y = p[i];
        if (x >= 'A' && x <= 'Z') x = (WCHAR)(x + 32);
        if (y >= 'A' && y <= 'Z') y = (WCHAR)(y + 32);
        if (x != y) return 0;
    }
    return (int)i;
}

static void norm_w(const WCHAR *s, int lower, char *o, size_t on)
{
    size_t k = 0;
    if (!s) { snprintf(o, on, "(null)"); return; }
    while (*s && k + 1 < on) {
        static const char *const kTag[4] = { "%USERPROFILE%", "%WIN%", "%PC%", "%USER%" };
        const WCHAR *const pre[4] = { g_prof, g_win, g_pc, g_user };
        int hit = 0;
        for (int t = 0; t < 4 && !hit; t++) {
            int n = wprefix_ci(s, pre[t]);
            if (n) {
                size_t tl = strlen(kTag[t]);
                if (k + tl + 1 >= on) { o[k] = 0; return; }
                memcpy(o + k, kTag[t], tl);
                k += tl;
                s += n;
                hit = 1;
            }
        }
        if (hit) continue;
        WCHAR ch = *s++;
        if (lower && ch >= 'A' && ch <= 'Z') ch = (WCHAR)(ch + 32);
        o[k++] = (ch >= 0x20 && ch < 0x7F) ? (char)ch : '?';
    }
    o[k] = 0;
}

/* =========================================================================
 * 1. fuzz.k32_actctx_ldr: activation contexts from temp manifests plus loader/resource/version edge cases. Manifest
 *    paths and module paths are never logged (system paths go through norm_w, the exe only by suffix); module handles
 *    are logged as a module letter, data-file handles only by their low tag bits.
 * ========================================================================= */
static HANDLE (WINAPI *p_CreateActCtxW)(const ACTCTXW *);
static void (WINAPI *p_ReleaseActCtx)(HANDLE);
static void (WINAPI *p_AddRefActCtx)(HANDLE);
static BOOL (WINAPI *p_ActivateActCtx)(HANDLE, ULONG_PTR *);
static BOOL (WINAPI *p_DeactivateActCtx)(DWORD, ULONG_PTR);
static BOOL (WINAPI *p_GetCurrentActCtx)(HANDLE *);
static BOOL (WINAPI *p_QueryActCtxW)(DWORD, HANDLE, PVOID, ULONG, PVOID, SIZE_T, SIZE_T *);
static BOOL (WINAPI *p_QueryActCtxSettingsW)(DWORD, HANDLE, PCWSTR, PCWSTR, PWSTR, SIZE_T, SIZE_T *);
static BOOL (WINAPI *p_FindActCtxSectionStringW)(DWORD, const GUID *, ULONG, LPCWSTR, PACTCTX_SECTION_KEYED_DATA);
static BOOL (WINAPI *p_FindActCtxSectionGuid)(DWORD, const GUID *, ULONG, const GUID *, PACTCTX_SECTION_KEYED_DATA);
static BOOL (WINAPI *p_GetModuleHandleExW)(DWORD, LPCWSTR, HMODULE *);
static HMODULE (WINAPI *p_LoadLibraryExW)(LPCWSTR, HANDLE, DWORD);
static DWORD (WINAPI *p_SearchPathW)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, LPWSTR, LPWSTR *);
static BOOL (WINAPI *p_SetDllDirectoryW)(LPCWSTR);
static DWORD (WINAPI *p_GetDllDirectoryW)(DWORD, LPWSTR);
static void *(WINAPI *p_AddDllDirectory)(PCWSTR);
static BOOL (WINAPI *p_RemoveDllDirectory)(void *);
static BOOL (WINAPI *p_EnumResourceTypesW)(HMODULE, ENUMRESTYPEPROCW, LONG_PTR);
static BOOL (WINAPI *p_EnumResourceNamesW)(HMODULE, LPCWSTR, ENUMRESNAMEPROCW, LONG_PTR);
static BOOL (WINAPI *p_EnumResourceLanguagesW)(HMODULE, LPCWSTR, LPCWSTR, ENUMRESLANGPROCW, LONG_PTR);
static DWORD (WINAPI *p_GetFileVersionInfoSizeExW)(DWORD, LPCWSTR, DWORD *);
static BOOL (WINAPI *p_GetFileVersionInfoExW)(DWORD, LPCWSTR, DWORD, DWORD, void *);
static BOOL (WINAPI *p_VerQueryValueW)(const void *, LPCWSTR, void **, UINT *);

#define A1_SLOTS 4
#define A1_STACK 8
static struct {
    HANDLE ctx[A1_SLOTS];
    int var[A1_SLOTS];
    ULONG_PTR ck[A1_STACK];
    int depth;
    void *cookie[3];
    int dlldir_set;
    HMODULE hk, hn, hb, hu, hc, hv, hs, he, hm;
    int mcount;
    WCHAR sys[MAX_PATH], tmp[MAX_PATH], mpath[5][MAX_PATH + 32];
} A1;

static const char *const kA1Manifest[5] = {
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
    "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
    "<assemblyIdentity type=\"win32\" name=\"SW92.Probe.Alpha\" version=\"1.2.3.4\"/>\r\n"
    "<file name=\"sw92alpha.dll\"><windowClass>SW92AlphaClass</windowClass>"
    "<comClass clsid=\"{5192A001-0000-4000-8000-000000000001}\" progid=\"SW92.Alpha.1\" threadingModel=\"Apartment\"/></file>\r\n"
    "</assembly>\r\n",
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
    "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
    "<assemblyIdentity type=\"win32\" name=\"SW92.Probe.Beta\" version=\"2.0.0.0\"/>\r\n"
    "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" version=\"6.0.0.0\" "
    "processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/></dependentAssembly></dependency>\r\n"
    "</assembly>\r\n",
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
    "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\" xmlns:asmv3=\"urn:schemas-microsoft-com:asm.v3\">\r\n"
    "<assemblyIdentity type=\"win32\" name=\"SW92.Probe.Gamma\" version=\"3.1.0.0\"/>\r\n"
    "<trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\"><security><requestedPrivileges>"
    "<requestedExecutionLevel level=\"asInvoker\" uiAccess=\"false\"/></requestedPrivileges></security></trustInfo>\r\n"
    "<compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\"><application>"
    "<supportedOS Id=\"{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}\"/><supportedOS Id=\"{1f676c76-80e1-4239-95bb-83d0f6d0da78}\"/>"
    "<maxversiontested Id=\"10.0.26100.0\"/></application></compatibility>\r\n"
    "<asmv3:application>"
    "<asmv3:windowsSettings xmlns=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\"><dpiAware>true/pm</dpiAware></asmv3:windowsSettings>"
    "<asmv3:windowsSettings xmlns=\"http://schemas.microsoft.com/SMI/2016/WindowsSettings\"><dpiAwareness>PerMonitorV2, PerMonitor</dpiAwareness>"
    "<longPathAware>true</longPathAware><gdiScaling>false</gdiScaling></asmv3:windowsSettings>"
    "<asmv3:windowsSettings xmlns=\"http://schemas.microsoft.com/SMI/2019/WindowsSettings\"><activeCodePage>UTF-8</activeCodePage></asmv3:windowsSettings>"
    "<asmv3:windowsSettings xmlns=\"http://schemas.microsoft.com/SMI/2020/WindowsSettings\"><heapType>SegmentHeap</heapType></asmv3:windowsSettings>"
    "</asmv3:application>\r\n"
    "</assembly>\r\n",
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
    "<assemblyIdentity type=\"win32\" name=\"SW92.Broken\" version=\"1.0.0.0\"\r\n",
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
    "<file name=\"x.dll\"/>\r\n</assembly>\r\n",
};
static const GUID kA1Clsid = { 0x5192A001, 0x0000, 0x4000, { 0x80, 0, 0, 0, 0, 0, 0, 0x01 } };

static char a1_mod(HMODULE h)
{
    if (!h) return '0';
    if ((ULONG_PTR)h & 3) return ((ULONG_PTR)h & 2) ? 'r' : 'd';
    if (h == A1.he) return 'e';
    if (h == A1.hk) return 'k';
    if (h == A1.hn) return 'n';
    if (h == A1.hb) return 'b';
    if (h == A1.hu) return 'u';
    if (h == A1.hc) return 'c';
    if (h == A1.hv) return 'v';
    if (A1.hm && h == A1.hm) return 'm';
    return 'x';
}

/* module that contains an address, by letter (the reference count is not touched) */
static char a1_addr_mod(const void *p)
{
    HMODULE h = NULL;
    if (!p || !p_GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)p, &h)) return '0';
    return a1_mod(h);
}

static char a1_ctx_id(HANDLE h)
{
    if (!h) return 'n';
    if (h == INVALID_HANDLE_VALUE) return 'i';
    for (int i = 0; i < A1_SLOTS; i++) if (A1.ctx[i] == h) return (char)('0' + i);
    return 'x';
}

static void a1_join(WCHAR *o, size_t on, const WCHAR *a, const WCHAR *b)
{
    _snwprintf(o, on, L"%ls%ls%ls", a, (a[0] && a[wcslen(a) - 1] != L'\\') ? L"\\" : L"", b);
    o[on - 1] = 0;
}

/* names for GetModuleHandle(Ex)W; index 3 onwards are built at init from the system directory */
static WCHAR a1_names[14][MAX_PATH + 32];

static void a1_create(int slot, int var, char *o, size_t on)
{
    ACTCTXW ac;
    memset(&ac, 0, sizeof(ac));
    ac.cbSize = sizeof(ac);
    ac.lpSource = A1.mpath[var < 5 ? var : 0];
    WCHAR nope[MAX_PATH + 32];
    if (var == 5) { a1_join(nope, MAX_PATH + 32, A1.tmp, L"sw92_nope.manifest"); ac.lpSource = nope; }
    else if (var == 6) { ac.dwFlags = ACTCTX_FLAG_HMODULE_VALID | ACTCTX_FLAG_RESOURCE_NAME_VALID; ac.hModule = A1.hk; ac.lpResourceName = MAKEINTRESOURCEW(1); ac.lpSource = NULL; }
    else if (var == 7) { ac.dwFlags = ACTCTX_FLAG_HMODULE_VALID | ACTCTX_FLAG_RESOURCE_NAME_VALID; ac.hModule = A1.hc; ac.lpResourceName = MAKEINTRESOURCEW(123); ac.lpSource = NULL; }
    else if (var == 8) ac.cbSize = offsetof(ACTCTXW, lpAssemblyDirectory) - 2;
    else if (var == 9) { ac.dwFlags = ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID; ac.lpAssemblyDirectory = A1.tmp; }
    else if (var == 10) { ac.dwFlags = ACTCTX_FLAG_PROCESSOR_ARCHITECTURE_VALID; ac.wProcessorArchitecture = 12; ac.lpSource = A1.mpath[1]; }
    else if (var == 11) { ac.dwFlags = ACTCTX_FLAG_LANGID_VALID; ac.wLangId = 0x407; }
    else if (var == 12) ac.lpSource = NULL;
    SetLastError(0);
    HANDLE h = p_CreateActCtxW(&ac);
    DWORD e = h == INVALID_HANDLE_VALUE ? GetLastError() : 0;
    if (h != INVALID_HANDLE_VALUE) {
        if (A1.ctx[slot]) p_ReleaseActCtx(A1.ctx[slot]);
        A1.ctx[slot] = h;
        A1.var[slot] = var;
    }
    snprintf(o, on, "create:%d,v%d:%d,e%lu", slot, var, h != INVALID_HANDLE_VALUE, H(e));
}

typedef struct { int n; uint32_t h; } A1ENUM;
static BOOL CALLBACK a1_enum_type(HMODULE m, LPWSTR t, LONG_PTR lp)
{
    A1ENUM *s = (A1ENUM *)lp;
    (void)m;
    s->n++;
    if (IS_INTRESOURCE(t)) { WORD id = (WORD)(ULONG_PTR)t; s->h = fnv_acc(s->h, &id, 2); }
    else s->h = fnv_acc(s->h, t, wcslen(t) * 2);
    return TRUE;
}
static BOOL CALLBACK a1_enum_name(HMODULE m, LPCWSTR t, LPWSTR n, LONG_PTR lp)
{
    (void)t;
    return a1_enum_type(m, n, lp);
}
static BOOL CALLBACK a1_enum_lang(HMODULE m, LPCWSTR t, LPCWSTR n, WORD l, LONG_PTR lp)
{
    A1ENUM *s = (A1ENUM *)lp;
    (void)m; (void)t; (void)n;
    s->n++;
    s->h = fnv_acc(s->h, &l, 2);
    return s->n < 64;
}

static HMODULE a1_res_mod(uint32_t k)
{
    const HMODULE m[4] = { A1.hk, A1.hu, A1.hc, A1.hs };
    return m[k % 4];
}

static void a1_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char s1[200];
    int sl = (int)(a % A1_SLOTS);
    (void)b;
    DWORD e = 0;
    BOOL r = 7;
    if (op == 0) {
        a1_create(sl, (int)(c % 13), s1, sizeof(s1));
        snprintf(v, vn, "%s", s1);
    } else if (op == 1) {
        int nul = (c & 7) == 7;
        HANDLE h = nul ? NULL : A1.ctx[sl];
        ULONG_PTR ck = 0;
        if (A1.depth >= A1_STACK) { snprintf(v, vn, "activate:full"); return; }
        if (!nul && !h) { snprintf(v, vn, "activate:%d:empty", sl); return; }
        SetLastError(0);
        r = p_ActivateActCtx(h, &ck);
        e = r ? 0 : GetLastError();
        if (r) A1.ck[A1.depth++] = ck;
        snprintf(v, vn, "activate:%c:%d,e%lu,ck%d:depth%d", a1_ctx_id(h), r, H(e), ck != 0, A1.depth);
    } else if (op == 2) {
        int k = (int)(c % 3);
        if (k == 0 && A1.depth) {
            SetLastError(0);
            r = p_DeactivateActCtx(0, A1.ck[A1.depth - 1]);
            e = r ? 0 : GetLastError();
            if (r) A1.depth--;
        } else if (k == 1 && A1.depth) {
            int to = (int)(d % (unsigned)A1.depth);
            SetLastError(0);
            r = p_DeactivateActCtx(DEACTIVATE_ACTCTX_FLAG_FORCE_EARLY_DEACTIVATION, A1.ck[to]);
            e = r ? 0 : GetLastError();
            if (r) A1.depth = to;
        } else {
            SetLastError(0);
            r = p_DeactivateActCtx((d & 1) ? DEACTIVATE_ACTCTX_FLAG_FORCE_EARLY_DEACTIVATION : 0, 0);
            e = r ? 0 : GetLastError();
        }
        HANDLE cur = NULL;
        BOOL g = p_GetCurrentActCtx(&cur);
        char id = a1_ctx_id(cur);
        if (cur) p_ReleaseActCtx(cur);
        snprintf(v, vn, "deactivate:k%d:%d,e%lu:depth%d:cur%d%c", k, r, H(e), A1.depth, g, id);
    } else if (op == 3) {
        HANDLE cur = (HANDLE)(ULONG_PTR)0x77;
        SetLastError(0);
        r = p_GetCurrentActCtx((c & 15) == 15 ? NULL : &cur);
        e = r ? 0 : GetLastError();
        char id = (c & 15) == 15 ? '-' : a1_ctx_id(cur);
        if (r && (c & 15) != 15 && cur) p_ReleaseActCtx(cur);
        snprintf(v, vn, "current:n%d:%d,e%lu,%c:depth%d", (c & 15) == 15, r, H(e), id, A1.depth);
    } else if (op == 4) {
        static const ULONG kCls[6] = { 1, 2, 3, 4, 5, 6 };
        union { ACTIVATION_CONTEXT_DETAILED_INFORMATION det; ACTIVATION_CONTEXT_ASSEMBLY_DETAILED_INFORMATION asm_; ASSEMBLY_FILE_DETAILED_INFORMATION file;
                ACTIVATION_CONTEXT_RUN_LEVEL_INFORMATION rl; ACTIVATION_CONTEXT_BASIC_INFORMATION basic; BYTE b[4096]; } u;
        ULONG cls = kCls[c % 6];
        int act = (int)((c >> 3) & 1), sizeq = (int)((c >> 4) & 1);
        DWORD fl = QUERY_ACTCTX_FLAG_NO_ADDREF | (act ? QUERY_ACTCTX_FLAG_USE_ACTIVE_ACTCTX : 0);
        DWORD aidx = 1 + (DWORD)(d % 3);
        ACTIVATION_CONTEXT_QUERY_INDEX qi;
        qi.ulAssemblyIndex = aidx;
        qi.ulFileIndexInAssembly = (DWORD)((d >> 2) % 2);
        void *sub = cls == 3 ? (void *)&aidx : cls == 4 ? (void *)&qi : NULL;
        SIZE_T got = 0;
        HANDLE h = act ? NULL : A1.ctx[sl];
        if (!act && !h) { snprintf(v, vn, "query:%d:empty", sl); return; }
        memset(&u, 0, sizeof(u));
        SetLastError(0);
        r = p_QueryActCtxW(fl, h, sub, cls, sizeq ? NULL : &u, sizeq ? 0 : sizeof(u), &got);
        e = r ? 0 : GetLastError();
        s1[0] = 0;
        if (r && !sizeq) {
            if (cls == 1) snprintf(s1, sizeof(s1), "h%c,f%lX", a1_ctx_id(u.basic.hActCtx), H(u.basic.dwFlags));
            else if (cls == 2) {
                const WCHAR *mp = u.det.lpRootManifestPath;
                size_t ml = mp ? wcslen(mp) : 0;
                snprintf(s1, sizeof(s1), "f%lX,fv%lu,n%lu,mt%lu,ct%lu,at%lu,tail%d", H(u.det.dwFlags), H(u.det.ulFormatVersion), H(u.det.ulAssemblyCount),
                         H(u.det.ulRootManifestPathType), H(u.det.ulRootConfigurationPathType), H(u.det.ulAppDirPathType),
                         ml >= 9 && !_wcsicmp(mp + ml - 9, L".manifest"));
            } else if (cls == 3) {
                char id[120];
                w2a(u.asm_.lpAssemblyEncodedAssemblyIdentity, 110, id, sizeof(id));
                snprintf(s1, sizeof(s1), "f%lX,mt%lu,pt%lu,v%lu.%lu,pv%lu.%lu,fc%lu,%s", H(u.asm_.ulFlags), H(u.asm_.ulManifestPathType), H(u.asm_.ulPolicyPathType),
                         H(u.asm_.ulManifestVersionMajor), H(u.asm_.ulManifestVersionMinor), H(u.asm_.ulPolicyVersionMajor), H(u.asm_.ulPolicyVersionMinor),
                         H(u.asm_.ulFileCount), id);
            } else if (cls == 4) {
                char fn[64];
                w2a(u.file.lpFileName, 60, fn, sizeof(fn));
                snprintf(s1, sizeof(s1), "f%lX,fl%lu,%s", H(u.file.ulFlags), H(u.file.ulFilenameLength), fn);
            } else if (cls == 5) snprintf(s1, sizeof(s1), "f%lX,rl%d,ui%lu", H(u.rl.ulFlags), (int)u.rl.RunLevel, H(u.rl.UiAccess));
            else {
                DWORD cnt;
                memcpy(&cnt, u.b, 4);
                snprintf(s1, sizeof(s1), "cnt%lu#%08X", H(cnt), (unsigned)afnv(u.b, got < sizeof(u) ? (size_t)got : sizeof(u)));
            }
        }
        /* sizes of classes 2-4 include manifest/assembly path lengths, so only their presence is logged */
        int pathy = cls >= 2 && cls <= 4;
        snprintf(v, vn, "query:%c,c%lu,a%d,s%d,i%lu:%d,e%lu,got%lu:%s", act ? 'A' : (char)('0' + sl), H(cls), act, sizeq, H(cls == 4 ? aidx * 10 + qi.ulFileIndexInAssembly : aidx),
                 r, H(e), H(pathy ? (got != 0) : (unsigned long)got), s1);
    } else if (op == 5) {
        static const WCHAR *const kNs[5] = { NULL, L"http://schemas.microsoft.com/SMI/2016/WindowsSettings", L"http://schemas.microsoft.com/SMI/2019/WindowsSettings",
                                             L"http://schemas.microsoft.com/SMI/2020/WindowsSettings", L"urn:sw92:bogus" };
        static const WCHAR *const kSet[7] = { L"dpiAware", L"dpiAwareness", L"longPathAware", L"gdiScaling", L"activeCodePage", L"heapType", L"bogus" };
        WCHAR buf[64];
        SIZE_T got = 0x77;
        int ni = (int)(c % 5), si = (int)((c >> 3) % 7), act = (int)((d >> 4) & 1);
        SIZE_T cap = (d & 3) == 0 ? 0 : (d & 3) == 1 ? 3 : 64;
        HANDLE h = act ? NULL : A1.ctx[sl];
        if (!p_QueryActCtxSettingsW) { snprintf(v, vn, "settings:noapi"); return; }
        if (!act && !h) { snprintf(v, vn, "settings:%d:empty", sl); return; }
        wmemset(buf, L'#', 64);
        SetLastError(0);
        r = p_QueryActCtxSettingsW(0, h, kNs[ni], kSet[si], cap ? buf : NULL, cap, &got);
        e = r ? 0 : GetLastError();
        w2a(buf, cap < 40 ? (size_t)cap : 40, s1, sizeof(s1));
        snprintf(v, vn, "settings:%c,ns%d,%d,cap%lu:%d,e%lu,got%lu:%s", act ? 'A' : (char)('0' + sl), ni, si, H((unsigned long)cap), r, H(e),
                 H((unsigned long)got), r ? s1 : "-");
    } else if (op == 6) {
        static const ULONG kSec[3] = { ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, ACTIVATION_CONTEXT_SECTION_WINDOW_CLASS_REDIRECTION,
                                       ACTIVATION_CONTEXT_SECTION_COM_PROGID_REDIRECTION };
        static const WCHAR *const kStr[7] = { L"comctl32.dll", L"SW92AlphaClass", L"sw92alpha.dll", L"SW92.Alpha.1", L"Button", L"nothing", L"COMCTL32.DLL" };
        static const DWORD kCb[3] = { sizeof(ACTCTX_SECTION_KEYED_DATA), offsetof(ACTCTX_SECTION_KEYED_DATA, ulAssemblyRosterIndex), 0 };
        ACTCTX_SECTION_KEYED_DATA kd;
        ULONG sec = kSec[c % 3];
        int si = (int)((c >> 2) % 7);
        DWORD fl = (DWORD)((d >> 2) & 7) & ~FIND_ACTCTX_SECTION_KEY_RETURN_ASSEMBLY_METADATA;
        memset(&kd, 0, sizeof(kd));
        kd.cbSize = kCb[(d & 3) % 3];
        SetLastError(0);
        r = p_FindActCtxSectionStringW(fl, NULL, sec, kStr[si], &kd);
        e = r ? 0 : GetLastError();
        char cls[80] = "-";
        if (r && sec == ACTIVATION_CONTEXT_SECTION_WINDOW_CLASS_REDIRECTION && kd.lpData && kd.ulLength >= 16) {
            ULONG nl, no;
            memcpy(&nl, (const BYTE *)kd.lpData + 8, 4);
            memcpy(&no, (const BYTE *)kd.lpData + 12, 4);
            if (no < kd.ulLength && nl <= kd.ulLength - no) w2a((const WCHAR *)((const BYTE *)kd.lpData + no), nl / 2 < 70 ? nl / 2 : 70, cls, sizeof(cls));
        }
        char hid = (r && (fl & FIND_ACTCTX_SECTION_KEY_RETURN_HACTCTX)) ? a1_ctx_id(kd.hActCtx) : '-';
        if (r && (fl & FIND_ACTCTX_SECTION_KEY_RETURN_HACTCTX) && kd.hActCtx) p_ReleaseActCtx(kd.hActCtx);
        snprintf(v, vn, "findstr:s%lu,%d,f%lX,cb%lu:%d,e%lu:fv%lu,len%lu,ri%lu,fl%lX,h%c:%s:depth%d", H(sec), si, H(fl), H(kd.cbSize), r, H(e), H(r ? kd.ulDataFormatVersion : 0),
                 H(r ? kd.ulLength : 0), H(r ? kd.ulAssemblyRosterIndex : 0), H(r && (fl & 2) ? kd.ulFlags : 0), hid, cls, A1.depth);
    } else if (op == 7) {
        ACTCTX_SECTION_KEYED_DATA kd;
        GUID g = kA1Clsid;
        if (c & 1) g.Data1 ^= 0x10;
        memset(&kd, 0, sizeof(kd));
        kd.cbSize = sizeof(kd);
        SetLastError(0);
        r = p_FindActCtxSectionGuid(FIND_ACTCTX_SECTION_KEY_RETURN_HACTCTX, NULL, (c & 2) ? ACTIVATION_CONTEXT_SECTION_COM_TYPE_LIBRARY_REDIRECTION
                                                                                               : ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &g, &kd);
        e = r ? 0 : GetLastError();
        char hid = r ? a1_ctx_id(kd.hActCtx) : '-';
        if (r && kd.hActCtx) p_ReleaseActCtx(kd.hActCtx);
        /* AddRef/Release pair on a slot: never changes its lifetime */
        if (A1.ctx[sl]) { p_AddRefActCtx(A1.ctx[sl]); p_ReleaseActCtx(A1.ctx[sl]); }
        snprintf(v, vn, "findguid:x%d,tl%d:%d,e%lu:fv%lu,len%lu,ri%lu,h%c:depth%d", (int)(c & 1), (int)((c >> 1) & 1), r, H(e), H(r ? kd.ulDataFormatVersion : 0),
                 H(r ? kd.ulLength : 0), H(r ? kd.ulAssemblyRosterIndex : 0), hid, A1.depth);
    } else if (op == 8) {
        static const DWORD kFl[7] = { 0, GET_MODULE_HANDLE_EX_FLAG_PIN, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                                      GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                      GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, 8 };
        DWORD fl = kFl[c % 7];
        int ni = (int)((c >> 3) % 14), ai = (int)((c >> 3) % 5);
        void *heap = malloc(16);
        const void *addrs[5] = { &A1, (const void *)p_CreateActCtxW, heap, NULL, (const BYTE *)A1.hk + 0x40 };
        LPCWSTR arg;
        HMODULE h = (HMODULE)(ULONG_PTR)0x77;
        if (fl & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) arg = (LPCWSTR)addrs[ai];
        else arg = ni == 13 ? NULL : a1_names[ni];
        if ((fl & GET_MODULE_HANDLE_EX_FLAG_PIN) && ni > 2) arg = a1_names[ni % 3]; /* pin only modules that never unload */
        SetLastError(0);
        r = p_GetModuleHandleExW(fl, arg, (d & 15) == 15 ? NULL : &h);
        e = r ? 0 : GetLastError();
        char id = (d & 15) == 15 ? '-' : r ? a1_mod(h) : (h == NULL ? '0' : '?');
        if (r && (d & 15) != 15 && !(fl & (GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT | GET_MODULE_HANDLE_EX_FLAG_PIN)) && h) FreeLibrary(h);
        free(heap);
        snprintf(v, vn, "gmhex:f%lX,%c%d,n%d:%d,e%lu,%c", H(fl), (fl & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) ? 'a' : 'n',
                 (fl & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) ? ai : ni, (d & 15) == 15, r, H(e), id);
    } else if (op == 9) {
        static const WCHAR *const kFile[6] = { L"shell32.dll", L"user32.dll", L"comctl32.dll", L"sw92nope.dll", L"notepad.exe", L"kernel32.dll" };
        static const DWORD kFl[7] = { LOAD_LIBRARY_AS_DATAFILE, LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE, LOAD_LIBRARY_AS_IMAGE_RESOURCE,
                                      LOAD_LIBRARY_AS_IMAGE_RESOURCE | LOAD_LIBRARY_AS_DATAFILE, DONT_RESOLVE_DLL_REFERENCES, LOAD_LIBRARY_SEARCH_SYSTEM32,
                                      LOAD_WITH_ALTERED_SEARCH_PATH };
        int fi = (int)(c % 6), full = (int)((c >> 3) & 1);
        DWORD fl = kFl[(c >> 4) % 7];
        WCHAR path[MAX_PATH + 32];
        WCHAR fn[MAX_PATH];
        /* real (non data-file) loads only touch modules that are already loaded, or a missing one */
        if (!(fl & (LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE | LOAD_LIBRARY_AS_IMAGE_RESOURCE)) && fi != 1 && fi != 3 && fi != 5)
            fi = (fi & 1) ? 1 : 5;
        if (full) a1_join(path, MAX_PATH + 32, A1.sys, kFile[fi]);
        else wcscpy(path, kFile[fi]);
        SetLastError(0);
        HMODULE h = p_LoadLibraryExW(path, NULL, fl);
        e = h ? 0 : GetLastError();
        HMODULE gm = GetModuleHandleW(kFile[fi]);
        SetLastError(0);
        DWORD fr = h ? GetModuleFileNameW(h, fn, MAX_PATH) : 0;
        DWORD fe = GetLastError();
        HRSRC rs = h ? FindResourceW(h, MAKEINTRESOURCEW(1), MAKEINTRESOURCEW(16)) : NULL;
        DWORD rsz = rs ? SizeofResource(h, rs) : 0;
        BOOL fre = h ? FreeLibrary(h) : 9;
        snprintf(v, vn, "loadex:%d,full%d,f%lX:%c,e%lu:gm%c:fn%d,e%lu:ver%d,%lu:free%d", fi, full, H(fl), a1_mod(h), H(e), a1_mod(gm), fr != 0, H(fr ? 0 : fe), rs != NULL,
                 H(rsz), fre);
    } else if (op == 10) {
        static const DWORD kN[7] = { 0, 1, 5, 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFD, MAX_PATH };
        WCHAR big[1024], buf[1024];
        int mi = (int)(c % 6);
        HMODULE m = mi == 0 ? NULL : mi == 1 ? A1.hk : mi == 2 ? A1.hn : mi == 3 ? A1.hu : mi == 4 ? A1.hv : (HMODULE)(ULONG_PTR)0x10000;
        DWORD full = GetModuleFileNameW(m, big, 1024);
        DWORD k = kN[(c >> 3) % 7], n = k >= 0xFFFFFFFD ? full + 1 - (0xFFFFFFFFu - k) : k; /* full+1, full, full-1 */
        if (n > 1024) n = 1024;
        wmemset(buf, L'#', 1024);
        SetLastError(0);
        DWORD ret = GetModuleFileNameW(m, buf, n);
        e = GetLastError();
        char rs[16];
        if (ret == full && full) snprintf(rs, sizeof(rs), "F");
        else if (ret == n && n) snprintf(rs, sizeof(rs), "N");
        else snprintf(rs, sizeof(rs), "%lu", H(ret));
        s1[0] = 0;
        if (mi == 0) { size_t l = wcslen(big); snprintf(s1, sizeof(s1), "exe%d", l > 4 && !_wcsicmp(big + l - 4, L".exe")); }
        else norm_w(full ? big : L"", 1, s1, sizeof(s1));
        snprintf(v, vn, "gmfn:%d,n%s:%s,e%lu:last%d,nul%d:%s", mi, k >= 0xFFFFFFFD ? (k == 0xFFFFFFFF ? "F+1" : k == 0xFFFFFFFE ? "F" : "F-1") : (k ? (k == MAX_PATH ? "MP" : "k") : "0"),
                 rs, H(e), n ? (buf[n - 1] == 0 ? 0 : buf[n - 1] == L'#' ? 2 : 1) : 9, ret < 1024 && ret ? buf[ret] == 0 : 9, s1);
    } else if (op == 11) {
        WCHAR p1[MAX_PATH + 32], buf[MAX_PATH + 32], *fp = NULL;
        int k = (int)(c % 7);
        const WCHAR *path = (k == 1 || k == 2 || k == 4 || k == 6) ? A1.sys : NULL;
        const WCHAR *file = k == 0 ? L"cmd" : k == 1 ? L"kernel32.dll" : k == 2 ? L"kernel32" : k == 3 ? L"sw92nope.txt" : k == 4 ? L"drivers\\etc\\hosts" : k == 5 ? p1 : L"notepad.exe";
        const WCHAR *ext = k == 0 ? L".exe" : k == 2 ? L".dll" : k == 6 ? L".com" : NULL;
        DWORD n = (d & 3) == 0 ? 0 : (d & 3) == 1 ? 5 : MAX_PATH + 32;
        a1_join(p1, MAX_PATH + 32, g_win, L"win.ini");
        wmemset(buf, L'#', MAX_PATH + 32);
        SetLastError(0);
        DWORD ret = p_SearchPathW(path, file, ext, n, n ? buf : NULL, &fp);
        e = ret ? 0 : GetLastError();
        norm_w(ret && ret < n ? buf : L"", 1, s1, sizeof(s1));
        snprintf(v, vn, "search:k%d,n%lu:%lu,e%lu:fp%ld:%s", k, H(n), H(ret), H(e), ret && ret < n && fp ? (long)(ret - (DWORD)(fp - buf)) : -1L, s1);
    } else if (op == 12) {
        static const WCHAR *const kDir[4] = { L"C:\\sw92nx\\dlls", L"", NULL, L"relative\\dir" };
        static const DWORD kN[4] = { 0, 3, 64, 15 };
        WCHAR buf[64];
        int k = (int)(c % 5);
        if (k < 4) {
            SetLastError(0);
            r = p_SetDllDirectoryW(kDir[k]);
            e = r ? 0 : GetLastError();
            if (r) A1.dlldir_set = kDir[k] != NULL;
        }
        DWORD n = kN[(d >> 1) % 4];
        wmemset(buf, L'#', 64);
        SetLastError(0);
        DWORD ret = p_GetDllDirectoryW(n, n ? buf : NULL);
        DWORD e2 = GetLastError();
        w2a(buf, n < 30 ? n : 30, s1, sizeof(s1));
        snprintf(v, vn, "dlldir:k%d:%d,e%lu:get%lu,%lu,e%lu:%s", k, r, H(e), H(n), H(ret), H(e2), s1);
    } else if (op == 13) {
        int k = (int)(c % 6), ci = (int)(d % 3);
        WCHAR p[MAX_PATH + 32];
        if (k <= 3) {
            const WCHAR *dir = k == 0 ? A1.sys : k == 1 ? A1.tmp : k == 2 ? L"C:\\sw92nx" : L"relative";
            if (A1.cookie[ci]) { p_RemoveDllDirectory(A1.cookie[ci]); A1.cookie[ci] = NULL; }
            SetLastError(0);
            void *ck = p_AddDllDirectory(dir);
            e = ck ? 0 : GetLastError();
            A1.cookie[ci] = ck;
            snprintf(v, vn, "adddir:k%d,c%d:%d,e%lu", k, ci, ck != NULL, H(e));
        } else if (k == 4) {
            /* Never pass NULL to RemoveDllDirectory: on Win11 ntdll!LdrRemoveDllDirectory acquires
             * LdrpDllDirectoryLock before dereferencing the cookie, so an AV there leaks the lock and deadlocks. */
            int had = A1.cookie[ci] != NULL;
            SetLastError(0);
            r = had ? p_RemoveDllDirectory(A1.cookie[ci]) : 9;
            e = had && !r ? GetLastError() : 0;
            A1.cookie[ci] = NULL;
            snprintf(v, vn, "rmdir:c%d,had%d:%d,e%lu", ci, had, r, H(e));
        } else {
            /* LoadLibraryExW with LOAD_LIBRARY_SEARCH_USER_DIRS: only the user directories added above are searched */
            a1_join(p, MAX_PATH + 32, A1.sys, L"msimg32.dll");
            SetLastError(0);
            HMODULE h = p_LoadLibraryExW((d & 8) ? L"msimg32.dll" : p, NULL, (d & 4) ? LOAD_LIBRARY_SEARCH_USER_DIRS : LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
            e = h ? 0 : GetLastError();
            int live = (A1.cookie[0] != NULL) + (A1.cookie[1] != NULL) + (A1.cookie[2] != NULL);
            if (h) FreeLibrary(h);
            snprintf(v, vn, "userdirs:rel%d,u%d:%d,e%lu:live%d", (d & 8) != 0, (d & 4) != 0, h != NULL, H(e), live);
        }
    } else if (op == 14) {
        static const WCHAR *const kTypeS[2] = { L"MUI", L"BOGUS" };
        static const WORD kType[6] = { 16, 24, 6, 3, 14, 5 };
        static const WORD kName[5] = { 1, 2, 7, 123, 124 };
        static const WORD kLang[4] = { 0, 0x409, 0x407, 0x400 };
        HMODULE m = a1_res_mod(c);
        int ti = (int)((c >> 2) % 8);
        LPCWSTR type = ti < 6 ? MAKEINTRESOURCEW(kType[ti]) : kTypeS[ti - 6];
        WORD name = kName[(c >> 5) % 5], lang = kLang[d % 4];
        SetLastError(0);
        HRSRC rs = FindResourceExW(m, type, MAKEINTRESOURCEW(name), lang);
        e = rs ? 0 : GetLastError();
        DWORD sz = rs ? SizeofResource(m, rs) : 0;
        HGLOBAL hg = rs ? LoadResource(m, rs) : NULL;
        const BYTE *p = hg ? (const BYTE *)LockResource(hg) : NULL;
        snprintf(v, vn, "findres:m%c,t%d,n%u,l%X:%d,e%lu:sz%lu,ld%d,lk%d#%08X", a1_mod(m), ti, name, lang, rs != NULL, H(e), H(sz), hg != NULL, p != NULL,
                 (unsigned)(p ? afnv(p, sz < 16 ? sz : 16) : 0));
    } else if (op == 15) {
        static const WORD kType[3] = { 16, 24, 6 };
        A1ENUM st = { 0, 2166136261u };
        HMODULE m = a1_res_mod(c);
        int k = (int)((c >> 2) % 3);
        WORD ty = kType[d % 3];
        SetLastError(0);
        if (k == 0) r = p_EnumResourceTypesW(m, a1_enum_type, (LONG_PTR)&st);
        else if (k == 1) r = p_EnumResourceNamesW(m, MAKEINTRESOURCEW(ty), a1_enum_name, (LONG_PTR)&st);
        else r = p_EnumResourceLanguagesW(m, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), a1_enum_lang, (LONG_PTR)&st);
        e = r ? 0 : GetLastError();
        snprintf(v, vn, "enumres:m%c,k%d,t%u:%d,e%lu:n%d#%08X", a1_mod(m), k, k == 1 ? ty : 0, r, H(e), st.n, (unsigned)st.h);
    } else if (op == 16) {
        static const WCHAR *const kF[6] = { L"kernel32.dll", L"user32.dll", L"comctl32.dll", L"sw92nope.dll", L"", NULL };
        static const WCHAR *const kQ[7] = { L"\\", L"\\VarFileInfo\\Translation", L"\\StringFileInfo\\040904B0\\CompanyName", L"\\StringFileInfo\\040904B0\\OriginalFilename",
                                            L"\\StringFileInfo\\040904b0\\internalname", L"\\StringFileInfo\\040904B0\\Bogus", L"" };
        static const DWORD kFl[4] = { 0, FILE_VER_GET_LOCALISED, FILE_VER_GET_NEUTRAL, FILE_VER_GET_PREFETCHED };
        static BYTE vbuf[65536];
        WCHAR path[MAX_PATH + 32] = { 0 };
        int fi = (int)(c % 6), qi = (int)((c >> 3) % 7);
        DWORD fl = kFl[d % 4], hdl = 0x77;
        if (!p_GetFileVersionInfoSizeExW || !p_GetFileVersionInfoExW || !p_VerQueryValueW) { snprintf(v, vn, "verinfo:noapi"); return; }
        if (fi == 4) a1_join(path, MAX_PATH + 32, g_win, L"win.ini");
        else if (kF[fi]) a1_join(path, MAX_PATH + 32, A1.sys, kF[fi]);
        SetLastError(0);
        DWORD need = p_GetFileVersionInfoSizeExW(fl, fi == 5 ? L"" : path, &hdl);
        e = need ? 0 : GetLastError();
        BOOL g = 9;
        DWORD e2 = 0;
        void *q = NULL;
        UINT ql = 0;
        BOOL qr = 9;
        s1[0] = 0;
        if (need && need <= sizeof(vbuf)) {
            memset(vbuf, 0, sizeof(vbuf));
            SetLastError(0);
            g = p_GetFileVersionInfoExW(fl, path, 0, (d & 4) ? need / 2 : need, vbuf);
            e2 = g ? 0 : GetLastError();
            if (g && !(d & 4)) {
                qr = p_VerQueryValueW(vbuf, kQ[qi], &q, &ql);
                if (qr && q && (qi == 0 || qi == 6) && ql >= sizeof(VS_FIXEDFILEINFO)) {
                    const VS_FIXEDFILEINFO *f = (const VS_FIXEDFILEINFO *)q;
                    snprintf(s1, sizeof(s1), "sig%08lX,sv%lX,maj%u,os%lX,ty%lu,st%lu,fm%lX", H(f->dwSignature), H(f->dwStrucVersion), (unsigned)HIWORD(f->dwFileVersionMS),
                             H(f->dwFileOS), H(f->dwFileType), H(f->dwFileSubtype), H(f->dwFileFlagsMask));
                } else if (qr && q && qi == 1 && ql >= 4) {
                    DWORD t;
                    memcpy(&t, q, 4);
                    snprintf(s1, sizeof(s1), "tr%08lX", H(t));
                } else if (qr && q && ql) norm_w((const WCHAR *)q, 0, s1, sizeof(s1) < 64 ? sizeof(s1) : 64);
            }
        }
        snprintf(v, vn, "verinfo:f%d,q%d,fl%lX,h%d:need%d,e%lu:%d,e%lu:q%d,len%u:%s", fi, qi, H(fl), (d & 4) != 0, need != 0, H(e), g, H(e2), qr, (qi == 0 || qi == 1) ? ql : (ql != 0), s1);
    } else if (op == 17) {
        static const char *const kName[8] = { "HeapAlloc", "GetProcAddress", "heapalloc", "RtlAllocateHeap", "wsprintfW", "CreateActCtxW", "", "SW92Nope" };
        int k = (int)(c % 12);
        HMODULE m = k == 3 ? A1.hn : k == 4 ? A1.hu : k == 8 ? A1.hb : k == 9 ? NULL : A1.hk;
        LPCSTR nm = k < 8 ? kName[k] : k == 8 ? "GetProcAddress" : k == 9 ? "main" : k == 10 ? (LPCSTR)(ULONG_PTR)1 : (LPCSTR)(ULONG_PTR)((d & 1) ? 0xFFFF : 0);
        SetLastError(0);
        FARPROC f = GetProcAddress(m, nm);
        e = f ? 0 : GetLastError();
        snprintf(v, vn, "gpa:k%d,m%c:%d,e%lu,in%c", k, a1_mod(m), f != NULL, H(e), a1_addr_mod((const void *)f));
    } else if (op == 18) {
        int k = (int)(c % 4);
        if (k == 0) {
            HMODULE h = LoadLibraryW(L"msimg32.dll");
            if (h) { A1.mcount++; A1.hm = h; }
            snprintf(v, vn, "msimg:load:%c,cnt%d:gm%c", a1_mod(h), A1.mcount, a1_mod(GetModuleHandleW(L"msimg32.dll")));
        } else if (k == 1) {
            r = A1.mcount ? FreeLibrary(A1.hm) : 9;
            if (A1.mcount) A1.mcount--;
            HMODULE gm = GetModuleHandleW(L"msimg32.dll");
            snprintf(v, vn, "msimg:free:%d,cnt%d:gm%d", r, A1.mcount, gm != NULL);
        } else {
            int ni = (int)((c >> 2) % 13);
            SetLastError(0);
            HMODULE h = GetModuleHandleW(a1_names[ni]);
            e = h ? 0 : GetLastError();
            snprintf(v, vn, "gmh:%d:%c,e%lu", ni, a1_mod(h), H(e));
        }
    } else {
        /* comctl32 under an activation context: the slot (comctl v6 manifest when it holds one) is activated around the load */
        ULONG_PTR ck = 0;
        WCHAR fn[MAX_PATH];
        HANDLE h = A1.ctx[sl];
        int act = h && (c & 1) && A1.depth < A1_STACK && p_ActivateActCtx(h, &ck);
        HMODULE gm0 = GetModuleHandleW(L"comctl32.dll");
        HMODULE m = LoadLibraryW(L"comctl32.dll");
        HMODULE gm1 = GetModuleHandleW(L"comctl32.dll");
        DWORD fr = m ? GetModuleFileNameW(m, fn, MAX_PATH) : 0;
        int sxs = 0;
        for (DWORD i = 0; fr && i + 8 <= fr; i++) if (!_wcsnicmp(fn + i, L"\\winsxs\\", 8)) { sxs = 1; break; }
        FARPROC tdi = m ? GetProcAddress(m, "TaskDialogIndirect") : NULL;
        if (m) FreeLibrary(m);
        if (act) p_DeactivateActCtx(0, ck);
        snprintf(v, vn, "comctl:%d,v%d,act%d:gm%c,%c,%c:sxs%d,td%d", sl, h ? A1.var[sl] : -1, act, a1_mod(gm0), a1_mod(m), a1_mod(gm1), sxs, tdi != NULL);
    }
}

static void a1_deactivate_safe(DWORD flags, ULONG_PTR ck)
{
#ifdef _MSC_VER
    __try {
        p_DeactivateActCtx(flags, ck);
    } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
    }
#else
    if (setjmp(g_step_jb) == 0) {
        g_step_armed = 1;
        p_DeactivateActCtx(flags, ck);
        g_step_armed = 0;
    }
#endif
}

static void fuzz_k32_actctx_ldr(void)
{
    const uint64_t seed = 0x9201AC7C7A000001ULL;
    HMODULE mk = GetModuleHandleW(L"kernel32.dll");
    int ok;
    char stage[48] = "noapi";
    memset(&A1, 0, sizeof(A1));
    A1.hk = mk;
    A1.hn = GetModuleHandleW(L"ntdll.dll");
    A1.hb = GetModuleHandleW(L"kernelbase.dll");
    A1.he = GetModuleHandleW(NULL);
    A1.hu = LoadLibraryA("user32.dll");
    A1.hc = LoadLibraryA("comctl32.dll");
    A1.hv = LoadLibraryA("version.dll");
    LOAD(mk, CreateActCtxW); LOAD(mk, ReleaseActCtx); LOAD(mk, AddRefActCtx); LOAD(mk, ActivateActCtx); LOAD(mk, DeactivateActCtx); LOAD(mk, GetCurrentActCtx);
    LOAD(mk, QueryActCtxW); LOAD(mk, QueryActCtxSettingsW); LOAD(mk, FindActCtxSectionStringW); LOAD(mk, FindActCtxSectionGuid); LOAD(mk, GetModuleHandleExW);
    LOAD(mk, LoadLibraryExW); LOAD(mk, SearchPathW); LOAD(mk, SetDllDirectoryW); LOAD(mk, GetDllDirectoryW); LOAD(mk, AddDllDirectory);
    LOAD(mk, RemoveDllDirectory); LOAD(mk, EnumResourceTypesW); LOAD(mk, EnumResourceNamesW); LOAD(mk, EnumResourceLanguagesW);
    LOAD(A1.hv, GetFileVersionInfoSizeExW); LOAD(A1.hv, GetFileVersionInfoExW); LOAD(A1.hv, VerQueryValueW);
    ok = p_CreateActCtxW && p_ReleaseActCtx && p_AddRefActCtx && p_ActivateActCtx && p_DeactivateActCtx && p_GetCurrentActCtx && p_QueryActCtxW &&
         p_FindActCtxSectionStringW && p_FindActCtxSectionGuid && p_GetModuleHandleExW && p_LoadLibraryExW && p_SearchPathW && p_SetDllDirectoryW &&
         p_GetDllDirectoryW && p_AddDllDirectory && p_RemoveDllDirectory && p_EnumResourceTypesW && p_EnumResourceNamesW && p_EnumResourceLanguagesW &&
         A1.hu && A1.hc;
    if (!GetSystemDirectoryW(A1.sys, MAX_PATH)) A1.sys[0] = 0;
    if (!GetTempPathW(MAX_PATH, A1.tmp)) A1.tmp[0] = 0;
    {
        static const WCHAR *const kN[3] = { L"kernel32.dll", L"ntdll.dll", L"user32.dll" };
        static const WCHAR *const kRel[8] = { L"KERNEL32", L"kernel32.", L"kernel32.dll.", L"kernel32.dll ", L"msimg32", L"api-ms-win-core-synch-l1-2-0.dll",
                                              L"API-MS-WIN-CORE-SYNCH-L1-2-0", L"ext-ms-win-ntuser-window-l1-1-0.dll" };
        for (int i = 0; i < 3; i++) wcscpy(a1_names[i], kN[i]);
        for (int i = 0; i < 8; i++) wcscpy(a1_names[3 + i], kRel[i]);
        a1_join(a1_names[11], MAX_PATH + 32, A1.sys, L"KERNEL32.DLL");
        a1_join(a1_names[12], MAX_PATH + 32, L"System32", L"kernel32.dll");
        a1_names[13][0] = 0;
    }
    if (ok) {
        int wrote = 0;
        for (int i = 0; i < 5; i++) {
            WCHAR nm[32];
            _snwprintf(nm, 32, L"sw92_m%d.manifest", i);
            nm[31] = 0;
            a1_join(A1.mpath[i], MAX_PATH + 32, A1.tmp, nm);
            HANDLE f = CreateFileW(A1.mpath[i], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            DWORD n = 0;
            if (f != INVALID_HANDLE_VALUE) {
                if (WriteFile(f, kA1Manifest[i], (DWORD)strlen(kA1Manifest[i]), &n, NULL) && n == strlen(kA1Manifest[i])) wrote++;
                CloseHandle(f);
            }
        }
        A1.hs = p_LoadLibraryExW(L"shell32.dll", NULL, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
        if (wrote != 5) { ok = 0; snprintf(stage, sizeof(stage), "nomanifest:%d", wrote); }
        else for (int i = 0; i < A1_SLOTS; i++) { char t[48]; a1_create(i, i < 3 ? i : 0, t, sizeof(t)); }
    }
    run_domain("k32_actctx_ldr", seed, 20, ok, stage, a1_step);
    while (A1.depth > 0) a1_deactivate_safe(0, A1.ck[--A1.depth]);
    a1_deactivate_safe(DEACTIVATE_ACTCTX_FLAG_FORCE_EARLY_DEACTIVATION, 0);
    for (int i = 0; i < A1_SLOTS; i++) if (A1.ctx[i]) p_ReleaseActCtx(A1.ctx[i]);
    for (int i = 0; i < 3; i++) if (A1.cookie[i]) p_RemoveDllDirectory(A1.cookie[i]);
    if (A1.dlldir_set) p_SetDllDirectoryW(NULL);
    while (A1.mcount-- > 0) FreeLibrary(A1.hm);
    if (A1.hs) FreeLibrary(A1.hs);
    for (int i = 0; i < 5; i++) if (A1.mpath[i][0]) DeleteFileW(A1.mpath[i]);
}

/* =========================================================================
 * 2. fuzz.sh_assoc_uri: three IUri slots (CreateUri / builder / combine results) plus shlwapi URL, association,
 *    memory-stream and string helpers. Association results are system paths and go through norm_w; memory-stream bytes
 *    past what the pack wrote are never hashed.
 * ========================================================================= */
static HRESULT (WINAPI *p_CreateUri)(LPCWSTR, DWORD, DWORD_PTR, IUri **);
static HRESULT (WINAPI *p_CreateIUriBuilder)(IUri *, DWORD, DWORD_PTR, IUriBuilder **);
static HRESULT (WINAPI *p_CoInternetCombineIUri)(IUri *, IUri *, DWORD, IUri **, DWORD_PTR);
static HRESULT (WINAPI *p_CoInternetCombineUrlEx)(IUri *, LPCWSTR, DWORD, IUri **, DWORD_PTR);
static HRESULT (WINAPI *p_CoInternetParseIUri)(IUri *, PARSEACTION, DWORD, LPWSTR, DWORD, DWORD *, DWORD_PTR);
static HRESULT (WINAPI *p_UrlCanonicalizeW)(PCWSTR, PWSTR, DWORD *, DWORD);
static HRESULT (WINAPI *p_UrlCombineW)(PCWSTR, PCWSTR, PWSTR, DWORD *, DWORD);
static HRESULT (WINAPI *p_UrlEscapeW)(PCWSTR, PWSTR, DWORD *, DWORD);
static HRESULT (WINAPI *p_UrlUnescapeW)(PWSTR, PWSTR, DWORD *, DWORD);
static BOOL (WINAPI *p_UrlIsW)(PCWSTR, URLIS);
static HRESULT (WINAPI *p_UrlGetPartW)(PCWSTR, PWSTR, DWORD *, DWORD, DWORD);
static HRESULT (WINAPI *p_UrlApplySchemeW)(PCWSTR, PWSTR, DWORD *, DWORD);
static HRESULT (WINAPI *p_PathCreateFromUrlW)(PCWSTR, PWSTR, DWORD *, DWORD);
static HRESULT (WINAPI *p_UrlCreateFromPathW)(PCWSTR, PWSTR, DWORD *, DWORD);
static int (WINAPI *p_UrlCompareW)(PCWSTR, PCWSTR, BOOL);
static PCWSTR (WINAPI *p_UrlGetLocationW)(PCWSTR);
static HRESULT (WINAPI *p_AssocQueryStringW)(ASSOCF, ASSOCSTR, LPCWSTR, LPCWSTR, LPWSTR, DWORD *);
static HRESULT (WINAPI *p_AssocCreate)(CLSID, REFIID, void **);
static IStream *(WINAPI *p_SHCreateMemStream)(const BYTE *, UINT);
static PWSTR (WINAPI *p_StrFormatByteSizeW)(LONGLONG, PWSTR, UINT);
static PWSTR (WINAPI *p_StrFormatKBSizeW)(LONGLONG, PWSTR, UINT);
static int (WINAPI *p_StrCmpLogicalW)(PCWSTR, PCWSTR);
static BOOL (WINAPI *p_StrToInt64ExW)(PCWSTR, DWORD, LONGLONG *);
static HRESULT (WINAPI *p_HashData)(const BYTE *, DWORD, BYTE *, DWORD);
static void (WINAPI *p_SysFreeString)(BSTR);

static const GUID SW_CLSID_QueryAssociations = { 0xa07034fd, 0x6caa, 0x4954, { 0xac, 0x3f, 0x97, 0xa2, 0x72, 0x16, 0xf9, 0x8a } };
static const GUID SW_IID_IQueryAssociations = { 0xc46ca590, 0x3c3f, 0x11d2, { 0xbe, 0xe6, 0x00, 0x00, 0xf8, 0x05, 0xca, 0x57 } };
typedef HRESULT (STDMETHODCALLTYPE *PFN_QAInit)(void *, ASSOCF, LPCWSTR, HKEY, HWND);
typedef HRESULT (STDMETHODCALLTYPE *PFN_QAGetString)(void *, ASSOCF, ASSOCSTR, LPCWSTR, LPWSTR, DWORD *);

#define U2_SLOTS 3
static struct {
    IUri *u[U2_SLOTS];
    IStream *ms;
    ULONG def; /* bytes of the memory stream the pack wrote */
} U2;

static const WCHAR *const kU2Uri[16] = {
    L"http://User:Pass@Example.COM:80/a/./b/../c%7e?q=1#frag", L"https://example.com:443/", L"file:///C:/sw92nx/a%20b.txt", L"C:\\sw92nx\\a b.txt",
    L"mailto:a@b.c", L"data:text/plain;base64,SGVsbG8=", L"http://[::1]:8080/x", L"http://xn--bcher-kva.example/",
    L"http://b\x00FC" L"cher.example/p\x00E4th?q=\x00E9", L"relative/path?x", L"http://%41%42.com/%2e%2E/x", L"javascript:alert(1)",
    L"ftp://ftp.example.com/pub;type=i", L"", L"http://example.com:99999/", L"\\\\server\\share\\f.txt",
};
static const DWORD kU2Flags[8] = {
    Uri_CREATE_CANONICALIZE, Uri_CREATE_NO_CANONICALIZE, Uri_CREATE_ALLOW_RELATIVE, Uri_CREATE_ALLOW_IMPLICIT_FILE_SCHEME,
    Uri_CREATE_NOFRAG | Uri_CREATE_DECODE_EXTRA_INFO, Uri_CREATE_CRACK_UNKNOWN_SCHEMES | Uri_CREATE_NO_DECODE_EXTRA_INFO,
    Uri_CREATE_NORMALIZE_INTL_CHARACTERS | 0x10000 /* Uri_CREATE_DISPLAY_IRI */, Uri_CREATE_FILE_USE_DOS_PATH | Uri_CREATE_ALLOW_IMPLICIT_FILE_SCHEME,
};
static const WCHAR *const kU2Url[10] = {
    L"http://www.example.com/a/b/../c/./d.html?x=1 2#f", L"HTTP://EXAMPLE.COM/%7Euser/", L"file:///C:/sw92nx/a%20b/c.txt", L"file://C:\\sw92nx\\x y.txt",
    L"www.example.com", L"http://example.com/a%2Fb?c=%3D", L"res://shell32.dll/1", L"about:blank", L"http://a/b/c/d;p?q", L"C:\\sw92nx\\dir\\f.txt",
};

static void u2_bstr(BSTR b, HRESULT hr, char *o, size_t on)
{
    char t[120];
    w2a(SUCCEEDED(hr) ? b : NULL, 110, t, sizeof(t));
    snprintf(o, on, "%08lX:%s", H(hr), t);
}

static void u2_desc(IUri *u, char *o, size_t on)
{
    BSTR b = NULL;
    DWORD props = 0, sch = 0, ht = 0, port = 0;
    char t[140];
    if (!u) { snprintf(o, on, "null"); return; }
    HRESULT hr = u->lpVtbl->GetAbsoluteUri(u, &b);
    u2_bstr(b, hr, t, sizeof(t));
    if (b) p_SysFreeString(b);
    u->lpVtbl->GetProperties(u, &props);
    u->lpVtbl->GetScheme(u, &sch);
    u->lpVtbl->GetHostType(u, &ht);
    HRESULT hp = u->lpVtbl->GetPort(u, &port);
    snprintf(o, on, "p%05lX,s%lu,ht%lu,po%08lX/%lu,abs%s", H(props), H(sch), H(ht), H(hp), H(port), t);
}

static void u2_put(int k, IUri *u)
{
    if (!u) return;
    com_clear((void **)&U2.u[k]);
    U2.u[k] = u;
}

static void u2_wbuf(const WCHAR *w, DWORD n, char *o, size_t on)
{
    w2a(w, n < 100 ? n : 100, o, on);
}

static void u2_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char s1[200], s2[200];
    int k = (int)(a % U2_SLOTS), k2 = (int)(b % U2_SLOTS);
    IUri *u = U2.u[k], *out = NULL;
    HRESULT hr = E_FAIL;
    WCHAR buf[300];
    DWORD n = 0;
    if (op == 0) {
        int ui = (int)(c % 16);
        DWORD fl = kU2Flags[(c >> 4) % 8];
        hr = p_CreateUri(kU2Uri[ui], fl, 0, &out);
        u2_desc(out, s1, sizeof(s1));
        u2_put(k, out);
        snprintf(v, vn, "create:%d,u%d,f%05lX:%08lX:%s", k, ui, H(fl), H(hr), s1);
    } else if (op == 1) {
        BSTR bs = NULL;
        DWORD dw = 0x77, len = 0x77;
        BOOL has = 7;
        int pr = (int)(c % 19);
        DWORD fl = (d & 1) ? Uri_DISPLAY_NO_FRAGMENT : (d & 2) ? Uri_PUNYCODE_IDN_HOST : (d & 4) ? Uri_DISPLAY_IDN_HOST : 0;
        if (!u) { snprintf(v, vn, "prop:empty"); return; }
        u->lpVtbl->HasProperty(u, (Uri_PROPERTY)pr, &has);
        if (pr <= Uri_PROPERTY_STRING_LAST) {
            hr = u->lpVtbl->GetPropertyBSTR(u, (Uri_PROPERTY)pr, &bs, fl);
            HRESULT hl = u->lpVtbl->GetPropertyLength(u, (Uri_PROPERTY)pr, &len, fl);
            u2_bstr(bs, hr, s1, sizeof(s1));
            if (bs) p_SysFreeString(bs);
            snprintf(v, vn, "prop:%d,p%d,f%lX,has%d:len%08lX/%lu:%s", k, pr, H(fl), has, H(hl), H(len), s1);
        } else {
            hr = u->lpVtbl->GetPropertyDWORD(u, (Uri_PROPERTY)pr, &dw, 0);
            snprintf(v, vn, "prop:%d,p%d,has%d:%08lX,%lu", k, pr, has, H(hr), H(dw));
        }
    } else if (op == 2) {
        static const DWORD kCf[4] = { 0, URL_DONT_SIMPLIFY, URL_FILE_USE_PATHURL, URL_DONT_UNESCAPE_EXTRA_INFO };
        if (!u) { snprintf(v, vn, "combine:empty"); return; }
        DWORD cf = kCf[c % 4];
        if (d & 1) hr = p_CoInternetCombineIUri(u, U2.u[k2], cf, &out, 0);
        else {
            static const WCHAR *const kRel[6] = { L"../x/y.htm", L"?q=2", L"#top", L"//other.example/p", L"g;x?y#s", L"C:\\sw92nx\\z.txt" };
            hr = p_CoInternetCombineUrlEx(u, kRel[(c >> 2) % 6], cf, &out, 0);
        }
        u2_desc(out, s1, sizeof(s1));
        u2_put((int)(d >> 1) % U2_SLOTS, out);
        snprintf(v, vn, "combine:%d,%c,cf%lX,i%d:%08lX:%s", k, (d & 1) ? (char)('0' + k2) : 'r', H(cf), (int)((c >> 2) % 6), H(hr), s1);
    } else if (op == 3) {
        static const PARSEACTION kPa[12] = { PARSE_CANONICALIZE, PARSE_FRIENDLY, PARSE_ROOTDOCUMENT, PARSE_DOCUMENT, PARSE_ANCHOR, PARSE_PATH_FROM_URL,
                                             PARSE_URL_FROM_PATH, PARSE_SCHEMA, PARSE_SITE, PARSE_DOMAIN, PARSE_LOCATION, PARSE_ESCAPE };
        DWORD cch = (d & 3) == 0 ? 0 : (d & 3) == 1 ? 4 : 300, got = 0x77;
        int pi = (int)(c % 12);
        if (!u) { snprintf(v, vn, "parse:empty"); return; }
        wmemset(buf, L'#', 300);
        hr = p_CoInternetParseIUri(u, kPa[pi], 0, cch ? buf : NULL, cch, &got, 0);
        u2_wbuf(buf, SUCCEEDED(hr) ? got : 0, s1, sizeof(s1));
        snprintf(v, vn, "parse:%d,a%d,c%lu:%08lX,got%lu:%s", k, (int)kPa[pi], H(cch), H(hr), H(got), s1);
    } else if (op == 4) {
        IUriBuilder *ub = NULL;
        BOOL mod = 7;
        int sk = (int)(c % 8);
        hr = p_CreateIUriBuilder(u, 0, 0, &ub);
        HRESULT h2 = E_POINTER;
        if (ub) {
            if (sk == 0) h2 = ub->lpVtbl->SetHost(ub, L"Host.Example");
            else if (sk == 1) h2 = ub->lpVtbl->SetPath(ub, L"/new path/%7e");
            else if (sk == 2) h2 = ub->lpVtbl->SetPort(ub, (BOOL)(d & 1), 8443);
            else if (sk == 3) h2 = ub->lpVtbl->SetQuery(ub, (d & 1) ? NULL : L"?a=b&c");
            else if (sk == 4) h2 = ub->lpVtbl->SetSchemeName(ub, (d & 1) ? L"ftp" : L"bad scheme");
            else if (sk == 5) h2 = ub->lpVtbl->SetFragment(ub, L"#frag2");
            else if (sk == 6) h2 = ub->lpVtbl->RemoveProperties(ub, (DWORD)(d & 0x3FF8));
            else h2 = ub->lpVtbl->SetUserName(ub, L"us er");
            ub->lpVtbl->HasBeenModified(ub, &mod);
            HRESULT h3 = ub->lpVtbl->CreateUri(ub, (d & 2) ? Uri_CREATE_NO_CANONICALIZE : 0, 0, 0, &out);
            u2_desc(out, s1, sizeof(s1));
            snprintf(v, vn, "builder:%d,k%d,%lX:%08lX,%08lX,m%d,%08lX:%s", k, sk, H(d & 0x3FFB), H(hr), H(h2), mod, H(h3), s1);
            u2_put(k2, out);
            com_rel(ub);
        } else snprintf(v, vn, "builder:%d,k%d:%08lX", k, sk, H(hr));
    } else if (op == 5) {
        BOOL eq = 7;
        if (!u) { snprintf(v, vn, "equal:empty"); return; }
        hr = u->lpVtbl->IsEqual(u, (c & 7) == 7 ? NULL : U2.u[k2], &eq);
        snprintf(v, vn, "equal:%d,%d,n%d:%08lX,%d", k, k2, (c & 7) == 7, H(hr), eq);
    } else if (op == 6) {
        static const DWORD kF[8] = { 0, URL_UNESCAPE, URL_ESCAPE_UNSAFE, URL_DONT_SIMPLIFY, URL_FILE_USE_PATHURL, URL_ESCAPE_SPACES_ONLY, URL_NO_META,
                                     URL_WININET_COMPATIBILITY | URL_ESCAPE_PERCENT };
        int ui = (int)(c % 10);
        DWORD fl = kF[(c >> 4) % 8];
        n = (d & 3) == 0 ? 0 : (d & 3) == 1 ? 6 : 300;
        wmemset(buf, L'#', 300);
        hr = p_UrlCanonicalizeW(kU2Url[ui], buf, &n, fl);
        u2_wbuf(buf, SUCCEEDED(hr) ? n : 0, s1, sizeof(s1));
        snprintf(v, vn, "canon:u%d,f%lX,c%lu:%08lX,n%lu:%s", ui, H(fl), H((d & 3) == 0 ? 0 : (d & 3) == 1 ? 6 : 300), H(hr), H(n), s1);
    } else if (op == 7) {
        static const WCHAR *const kRel[8] = { L"../x/y.htm", L"?q=2", L"#top", L"//other.example/p", L"g;x?y#s", L"C:\\sw92nx\\z.txt", L"", L"http://abs.example/" };
        static const DWORD kF[4] = { 0, URL_DONT_SIMPLIFY, URL_ESCAPE_UNSAFE, URL_PLUGGABLE_PROTOCOL };
        int ui = (int)(c % 10), ri = (int)((c >> 4) % 8);
        n = (d & 1) ? 8 : 300;
        wmemset(buf, L'#', 300);
        hr = p_UrlCombineW(kU2Url[ui], kRel[ri], buf, &n, kF[(d >> 1) % 4]);
        u2_wbuf(buf, SUCCEEDED(hr) ? n : 0, s1, sizeof(s1));
        snprintf(v, vn, "ucombine:u%d,r%d,f%lX,c%d:%08lX,n%lu:%s", ui, ri, H(kF[(d >> 1) % 4]), (d & 1) ? 8 : 300, H(hr), H(n), s1);
    } else if (op == 8) {
        static const DWORD kF[6] = { 0, URL_ESCAPE_SPACES_ONLY, URL_ESCAPE_PERCENT, URL_ESCAPE_SEGMENT_ONLY, URL_ESCAPE_AS_UTF8, URL_ESCAPE_SPACES_ONLY | URL_DONT_ESCAPE_EXTRA_INFO };
        static const WCHAR *const kIn[5] = { L"http://a b/c d?e f#g h", L"/p%41th/x y", L"\x00E4\x00F6\x00FC space", L"a%2Fb%zz%", L"file:///c:/a b" };
        int ii = (int)(c % 5), un = (int)((c >> 3) & 1);
        DWORD fl = un ? (DWORD)((d & 1) ? URL_UNESCAPE_AS_UTF8 : (d & 2) ? URL_DONT_UNESCAPE_EXTRA_INFO : 0) : kF[(c >> 4) % 6];
        n = (d & 4) ? 5 : 300;
        wmemset(buf, L'#', 300);
        hr = un ? p_UrlUnescapeW((PWSTR)kIn[ii], buf, &n, fl) : p_UrlEscapeW(kIn[ii], buf, &n, fl);
        u2_wbuf(buf, SUCCEEDED(hr) ? n : 0, s1, sizeof(s1));
        snprintf(v, vn, "%s:i%d,f%lX,c%d:%08lX,n%lu:%s", un ? "unesc" : "esc", ii, H(fl), (d & 4) ? 5 : 300, H(hr), H(n), s1);
    } else if (op == 9) {
        char bits[12];
        int ui = (int)(c % 10);
        for (int i = 0; i < 7; i++) bits[i] = (char)('0' + (p_UrlIsW(kU2Url[ui], (URLIS)i) != 0));
        bits[7] = 0;
        PCWSTR loc = p_UrlGetLocationW(kU2Url[ui]);
        int cmp = p_UrlCompareW(kU2Url[ui], kU2Url[(c >> 4) % 10], (BOOL)(d & 1));
        snprintf(v, vn, "urlis:u%d:%s:loc%ld:cmp%d,%d", ui, bits, loc ? (long)(loc - kU2Url[ui]) : -1L, (int)((c >> 4) % 10), cmp < 0 ? -1 : cmp > 0);
    } else if (op == 10) {
        static const DWORD kPart[7] = { URL_PART_SCHEME, URL_PART_HOSTNAME, URL_PART_USERNAME, URL_PART_PASSWORD, URL_PART_PORT, URL_PART_QUERY, 99 };
        int ui = (int)(c % 10);
        DWORD part = kPart[(c >> 4) % 7], fl = (d & 1) ? URL_PARTFLAG_KEEPSCHEME : 0;
        const WCHAR *src = (d & 2) ? L"http://usr:pw@host.example:8080/p?q=1#f" : kU2Url[ui];
        n = (d & 4) ? 2 : 300;
        wmemset(buf, L'#', 300);
        hr = p_UrlGetPartW(src, buf, &n, part, fl);
        u2_wbuf(buf, SUCCEEDED(hr) ? n : 0, s1, sizeof(s1));
        snprintf(v, vn, "getpart:u%d,x%d,p%lu,f%lu,c%d:%08lX,n%lu:%s", ui, (d & 2) != 0, H(part), H(fl), (d & 4) ? 2 : 300, H(hr), H(n), s1);
    } else if (op == 11) {
        static const DWORD kF[5] = { URL_APPLY_GUESSSCHEME, URL_APPLY_GUESSFILE, URL_APPLY_DEFAULT, URL_APPLY_FORCEAPPLY | URL_APPLY_DEFAULT, 0 };
        static const WCHAR *const kIn[6] = { L"www.example.com", L"ftp.example.com/x", L"C:\\sw92nx\\f.txt", L"example", L"mailto:x@y", L"\\\\srv\\share" };
        int ii = (int)(c % 6);
        DWORD fl = kF[(c >> 3) % 5];
        n = (d & 1) ? 4 : 300;
        wmemset(buf, L'#', 300);
        hr = p_UrlApplySchemeW(kIn[ii], buf, &n, fl);
        u2_wbuf(buf, hr == S_OK ? n : 0, s1, sizeof(s1));
        snprintf(v, vn, "apply:i%d,f%lX,c%d:%08lX,n%lu:%s", ii, H(fl), (d & 1) ? 4 : 300, H(hr), H(n), s1);
    } else if (op == 12) {
        static const WCHAR *const kUrl[6] = { L"file:///C:/sw92nx/a%20b.txt", L"file://C:\\sw92nx\\x y.txt", L"file://server/share/f.txt", L"http://x/y",
                                              L"file:///C|/sw92nx/pipe.txt", L"file:C:/sw92nx/noslash.txt" };
        static const WCHAR *const kPath[5] = { L"C:\\sw92nx\\a b.txt", L"\\\\server\\share\\f#1.txt", L"relative\\p.txt", L"C:\\sw92nx\\100%.txt", L"" };
        int fwd = (int)(c & 1), ii = (int)((c >> 1) % 6);
        n = (d & 1) ? 6 : 300;
        wmemset(buf, L'#', 300);
        hr = fwd ? p_UrlCreateFromPathW(kPath[ii % 5], buf, &n, 0) : p_PathCreateFromUrlW(kUrl[ii], buf, &n, (d & 2) ? URL_UNESCAPE : 0);
        u2_wbuf(buf, SUCCEEDED(hr) ? n : 0, s1, sizeof(s1));
        snprintf(v, vn, "%s:i%d,c%d:%08lX,n%lu:%s", fwd ? "url4path" : "path4url", fwd ? ii % 5 : ii, (d & 1) ? 6 : 300, H(hr), H(n), s1);
    } else if (op == 13 || op == 14) {
        static const WCHAR *const kAssoc[7] = { L".txt", L".html", L".sw92nope", L"txtfile", L".exe", L".bat", L"Folder" };
        static const ASSOCSTR kStr[8] = { ASSOCSTR_EXECUTABLE, ASSOCSTR_FRIENDLYDOCNAME, ASSOCSTR_CONTENTTYPE, ASSOCSTR_DEFAULTICON, ASSOCSTR_FRIENDLYAPPNAME,
                                          ASSOCSTR_COMMAND, ASSOCSTR_PROGID, ASSOCSTR_NOOPEN };
        static const ASSOCF kF[5] = { ASSOCF_NONE, ASSOCF_NOTRUNCATE, ASSOCF_INIT_DEFAULTTOSTAR, ASSOCF_IGNOREBASECLASS, ASSOCF_NOFIXUPS };
        int ai = (int)(c % 7), si = (int)((c >> 3) % 8);
        ASSOCF fl = kF[(d >> 2) % 5];
        n = (d & 3) == 0 ? 0 : (d & 3) == 1 ? 5 : 300;
        wmemset(buf, L'#', 300);
        if (op == 13) hr = p_AssocQueryStringW(fl, kStr[si], kAssoc[ai], (d & 0x20) ? L"open" : NULL, n ? buf : NULL, &n);
        else {
            void *qa = NULL;
            hr = p_AssocCreate(SW_CLSID_QueryAssociations, &SW_IID_IQueryAssociations, &qa);
            if (qa) {
                HRESULT hi = VCALL(qa, 3, PFN_QAInit)(qa, (d & 0x40) ? ASSOCF_INIT_IGNOREUNKNOWN : 0, kAssoc[ai], NULL, NULL);
                hr = SUCCEEDED(hi) ? VCALL(qa, 4, PFN_QAGetString)(qa, fl, kStr[si], NULL, n ? buf : NULL, &n) : hi;
                com_rel(qa);
            }
        }
        norm_w(SUCCEEDED(hr) && n && n < 300 && buf[0] != L'#' ? buf : L"", 1, s1, 140);
        snprintf(v, vn, "%s:a%d,s%d,f%lX,c%d:%08lX,n%lu:%s", op == 13 ? "assoc" : "qassoc", ai, (int)kStr[si], H(fl), (d & 3) == 0 ? 0 : (d & 3) == 1 ? 5 : 300, H(hr),
                 H(n), s1);
    } else if (op == 15) {
        /* memory stream: 0 new, 1 write, 2 seek, 3 read, 4 setsize, 5 stat+hash, 6 clone, 7 copyto clone */
        int sk = (int)(c % 8);
        LARGE_INTEGER mv;
        ULARGE_INTEGER np;
        ULONG got = 0, pos = 0;
        BYTE tmp[64];
        np.QuadPart = 0;
        mv.QuadPart = 0;
        if (U2.ms) { U2.ms->lpVtbl->Seek(U2.ms, mv, STREAM_SEEK_CUR, &np); pos = np.LowPart; np.QuadPart = 0; }
        s1[0] = 0;
        if (!U2.ms || sk == 0) {
            static const BYTE init[12] = { 'S', 'W', '9', '2', 0, 1, 2, 3, 4, 5, 6, 7 };
            com_clear((void **)&U2.ms);
            UINT len = (d & 1) ? 12 : 0;
            U2.ms = p_SHCreateMemStream((d & 2) ? NULL : init, len);
            U2.def = U2.ms && !(d & 2) ? len : 0;
            hr = U2.ms ? S_OK : E_OUTOFMEMORY;
        } else if (sk == 1) {
            for (int i = 0; i < 64; i++) tmp[i] = (BYTE)(i * 5 + b);
            hr = U2.ms->lpVtbl->Write(U2.ms, tmp, 1 + (ULONG)(d % 64), &got);
            if (pos <= U2.def && pos + got > U2.def) U2.def = pos + got;
        } else if (sk == 2) {
            static const DWORD kOr[4] = { STREAM_SEEK_SET, STREAM_SEEK_CUR, STREAM_SEEK_END, 5 };
            mv.QuadPart = (LONGLONG)(d % 120) - 40;
            hr = U2.ms->lpVtbl->Seek(U2.ms, mv, kOr[(d >> 8) % 4], &np);
        } else if (sk == 3) {
            memset(tmp, 0, sizeof(tmp));
            hr = U2.ms->lpVtbl->Read(U2.ms, tmp, (ULONG)(d % 64), &got);
            size_t hl = pos >= U2.def ? 0 : got < U2.def - pos ? got : U2.def - pos;
            snprintf(s1, sizeof(s1), "#%08X", (unsigned)afnv(tmp, got <= 64 ? hl : 0));
        } else if (sk == 4) {
            ULARGE_INTEGER sz;
            sz.QuadPart = d % 200;
            hr = U2.ms->lpVtbl->SetSize(U2.ms, sz);
            if (SUCCEEDED(hr) && sz.LowPart < U2.def) U2.def = sz.LowPart;
        } else if (sk == 5 || sk == 6 || sk == 7) {
            IStream *cl = NULL;
            hr = U2.ms->lpVtbl->Clone(U2.ms, &cl);
            if (sk == 7 && cl) {
                ULARGE_INTEGER cb, rd, wr;
                cb.QuadPart = d % 50;
                rd.QuadPart = wr.QuadPart = 0;
                hr = U2.ms->lpVtbl->CopyTo(U2.ms, cl, cb, &rd, &wr);
                got = rd.LowPart;
                snprintf(s1, sizeof(s1), "rd%lu,wr%lu", H(rd.LowPart), H(wr.LowPart));
            }
            com_rel(cl);
            if (sk == 7 && !cl) {
                /* no clone: copy into a second memory stream instead */
                IStream *m2 = p_SHCreateMemStream(NULL, 0);
                ULARGE_INTEGER cb, rd, wr;
                cb.QuadPart = d % 50;
                rd.QuadPart = wr.QuadPart = 0;
                hr = m2 ? U2.ms->lpVtbl->CopyTo(U2.ms, m2, cb, &rd, &wr) : E_OUTOFMEMORY;
                got = rd.LowPart;
                snprintf(s1, sizeof(s1), "m2,rd%lu,wr%lu", H(rd.LowPart), H(wr.LowPart));
                com_rel(m2);
            }
        }
        STATSTG st;
        memset(&st, 0, sizeof(st));
        HRESULT hs = U2.ms ? U2.ms->lpVtbl->Stat(U2.ms, &st, STATFLAG_NONAME) : E_POINTER;
        uint32_t ch = 0;
        ULONG dl = U2.def < st.cbSize.LowPart ? U2.def : st.cbSize.LowPart;
        if (U2.ms) {
            /* hash the written prefix, then restore the position */
            BYTE all[512];
            ULARGE_INTEGER cur;
            LARGE_INTEGER z;
            z.QuadPart = 0;
            U2.ms->lpVtbl->Seek(U2.ms, z, STREAM_SEEK_CUR, &cur);
            U2.ms->lpVtbl->Seek(U2.ms, z, STREAM_SEEK_SET, NULL);
            ULONG r2 = 0;
            if (dl <= sizeof(all)) U2.ms->lpVtbl->Read(U2.ms, all, dl, &r2);
            ch = afnv(all, r2 <= dl ? r2 : 0);
            z.QuadPart = (LONGLONG)cur.QuadPart;
            U2.ms->lpVtbl->Seek(U2.ms, z, STREAM_SEEK_SET, NULL);
        }
        snprintf(v, vn, "memstm:k%d,%lu:%08lX,n%lu,np%lu%s%s:st%08lX,t%lu,sz%lu,def%lu#%08X", sk, H(d % 200), H(hr), H(got), H(np.LowPart), s1[0] ? "," : "", s1, H(hs),
                 H(st.type), H(st.cbSize.LowPart), H(dl), (unsigned)ch);
    } else if (op == 16) {
        static const LONGLONG kV[10] = { 0, 1, 1023, 1024, 1536, 1048575, 1000000000LL, 1099511627776LL, -1, 0x7FFFFFFFFFFFFFFFLL };
        static const UINT kC[4] = { 0, 5, 64, 2 };
        int vi = (int)(c % 10), kb = (int)((c >> 4) & 1);
        UINT cap = kC[d % 4];
        wmemset(buf, L'#', 80);
        PWSTR r = kb ? p_StrFormatKBSizeW(kV[vi], buf, cap) : p_StrFormatByteSizeW(kV[vi], buf, cap);
        u2_wbuf(buf, cap < 40 ? cap : 40, s1, sizeof(s1));
        snprintf(v, vn, "%s:v%d,c%u:r%d:%s", kb ? "kbsize" : "bytesize", vi, cap, r == NULL ? 0 : r == buf ? 1 : 2, s1);
    } else if (op == 17) {
        static const WCHAR *const kA[12] = { L"file2", L"File2", L"a", L"1.5", L"x-2", L"", L"abc", L"ab10c", L"002", L"\x00E4", L"a b", L"10" };
        static const WCHAR *const kB[12] = { L"file10", L"file10", L"A", L"1.10", L"x-10", L"a", L"abc", L"ab9c", L"2", L"z", L"a-b", L"9" };
        int i = (int)(c % 12);
        int r1 = p_StrCmpLogicalW(kA[i], kB[i]), r2 = p_StrCmpLogicalW(kB[i], kA[i]);
        snprintf(v, vn, "logical:%d:%d,%d", i, r1 < 0 ? -1 : r1 > 0, r2 < 0 ? -1 : r2 > 0);
    } else if (op == 18) {
        static const WCHAR *const kIn[10] = { L"123", L"-0x1F", L"0x1F", L"  42", L"+7", L"9223372036854775808", L"12abc", L"", L"0x", L"0X7fffffffffffffff" };
        LONGLONG out64 = 0x5A5A;
        int i = (int)(c % 10);
        DWORD fl = (d & 1) ? STIF_SUPPORT_HEX : STIF_DEFAULT;
        BOOL r = p_StrToInt64ExW(kIn[i], fl, (d & 6) == 6 ? NULL : &out64);
        snprintf(v, vn, "strtoi64:%d,f%lu,n%d:%d,%08lX%08lX", i, H(fl), (d & 6) == 6, r, H((uint64_t)out64 >> 32), H((uint64_t)out64 & 0xFFFFFFFFu));
    } else {
        static const DWORD kOut[5] = { 1, 4, 8, 16, 0 };
        BYTE in[40], hd[16];
        DWORD inl = (DWORD)(c % 41), ol = kOut[d % 5];
        for (DWORD i = 0; i < sizeof(in); i++) in[i] = (BYTE)(i * 13 + 1);
        memset(hd, 0xCD, sizeof(hd));
        hr = p_HashData(in, inl, ol ? hd : NULL, ol);
        hex64(hd, s2, sizeof(s2));
        snprintf(v, vn, "hashdata:%lu,%lu:%08lX:%s,%02X%02X", H(inl), H(ol), H(hr), s2, hd[8], hd[15]);
    }
}

static void fuzz_sh_assoc_uri(void)
{
    const uint64_t seed = 0x9202A550C0E10002ULL;
    HMODULE mu = LoadLibraryA("urlmon.dll"), ms = LoadLibraryA("shlwapi.dll"), mo = LoadLibraryA("oleaut32.dll"), m32 = LoadLibraryA("ole32.dll");
    HRESULT (WINAPI *p_CoInit)(void *, DWORD) = NULL;
    void (WINAPI *p_CoUninit)(void) = NULL;
    FARPROC fp;
    int ok;
    LOAD(mu, CreateUri); LOAD(mu, CreateIUriBuilder); LOAD(mu, CoInternetCombineIUri); LOAD(mu, CoInternetCombineUrlEx); LOAD(mu, CoInternetParseIUri);
    LOAD(ms, UrlCanonicalizeW); LOAD(ms, UrlCombineW); LOAD(ms, UrlEscapeW); LOAD(ms, UrlUnescapeW); LOAD(ms, UrlIsW); LOAD(ms, UrlGetPartW);
    LOAD(ms, UrlApplySchemeW); LOAD(ms, PathCreateFromUrlW); LOAD(ms, UrlCreateFromPathW); LOAD(ms, UrlCompareW); LOAD(ms, UrlGetLocationW);
    LOAD(ms, AssocQueryStringW); LOAD(ms, AssocCreate); LOAD(ms, SHCreateMemStream); LOAD(ms, StrFormatByteSizeW); LOAD(ms, StrFormatKBSizeW);
    LOAD(ms, StrCmpLogicalW); LOAD(ms, StrToInt64ExW); LOAD(ms, HashData); LOAD(mo, SysFreeString);
    fp = m32 ? GetProcAddress(m32, "CoInitializeEx") : NULL;
    memcpy(&p_CoInit, &fp, sizeof(fp));
    fp = m32 ? GetProcAddress(m32, "CoUninitialize") : NULL;
    memcpy(&p_CoUninit, &fp, sizeof(fp));
    ok = p_CreateUri && p_CreateIUriBuilder && p_CoInternetCombineIUri && p_CoInternetCombineUrlEx && p_CoInternetParseIUri && p_UrlCanonicalizeW &&
         p_UrlCombineW && p_UrlEscapeW && p_UrlUnescapeW && p_UrlIsW && p_UrlGetPartW && p_UrlApplySchemeW && p_PathCreateFromUrlW &&
         p_UrlCreateFromPathW && p_UrlCompareW && p_UrlGetLocationW && p_AssocQueryStringW && p_AssocCreate && p_SHCreateMemStream &&
         p_StrFormatByteSizeW && p_StrFormatKBSizeW && p_StrCmpLogicalW && p_StrToInt64ExW && p_HashData && p_SysFreeString && p_CoInit && p_CoUninit;
    memset(&U2, 0, sizeof(U2));
    HRESULT hi = ok ? p_CoInit(NULL, COINIT_APARTMENTTHREADED) : E_FAIL;
    if (ok) for (int i = 0; i < U2_SLOTS; i++) p_CreateUri(kU2Uri[i], Uri_CREATE_CANONICALIZE, 0, &U2.u[i]);
    run_domain("sh_assoc_uri", seed, 20, ok, "noapi", u2_step);
    for (int i = 0; i < U2_SLOTS; i++) com_clear((void **)&U2.u[i]);
    com_clear((void **)&U2.ms);
    if (SUCCEEDED(hi)) p_CoUninit();
}

/* =========================================================================
 * 3. fuzz.crypt_cert_store: two memory stores and three held certificate contexts built from an embedded self-signed
 *    DER certificate ("A", serial ...CD) and a copy with one serial byte changed ("B", ...CE). Certificates are named by
 *    that serial byte, never by pointer. DPAPI/CryptProtectMemory outputs are random, so only their lengths, error codes
 *    and round-trip results are logged; certificate validity checks use fixed times only.
 * ========================================================================= */
static HCERTSTORE (WINAPI *p_CertOpenStore)(LPCSTR, DWORD, HCRYPTPROV_LEGACY, DWORD, const void *);
static BOOL (WINAPI *p_CertCloseStore)(HCERTSTORE, DWORD);
static PCCERT_CONTEXT (WINAPI *p_CertCreateCertificateContext)(DWORD, const BYTE *, DWORD);
static BOOL (WINAPI *p_CertFreeCertificateContext)(PCCERT_CONTEXT);
static PCCERT_CONTEXT (WINAPI *p_CertDuplicateCertificateContext)(PCCERT_CONTEXT);
static BOOL (WINAPI *p_CertAddEncodedCertificateToStore)(HCERTSTORE, DWORD, const BYTE *, DWORD, DWORD, PCCERT_CONTEXT *);
static BOOL (WINAPI *p_CertAddCertificateContextToStore)(HCERTSTORE, PCCERT_CONTEXT, DWORD, PCCERT_CONTEXT *);
static PCCERT_CONTEXT (WINAPI *p_CertEnumCertificatesInStore)(HCERTSTORE, PCCERT_CONTEXT);
static PCCERT_CONTEXT (WINAPI *p_CertFindCertificateInStore)(HCERTSTORE, DWORD, DWORD, DWORD, const void *, PCCERT_CONTEXT);
static BOOL (WINAPI *p_CertDeleteCertificateFromStore)(PCCERT_CONTEXT);
static BOOL (WINAPI *p_CertGetCertificateContextProperty)(PCCERT_CONTEXT, DWORD, void *, DWORD *);
static BOOL (WINAPI *p_CertSetCertificateContextProperty)(PCCERT_CONTEXT, DWORD, DWORD, const void *);
static DWORD (WINAPI *p_CertEnumCertificateContextProperties)(PCCERT_CONTEXT, DWORD);
static DWORD (WINAPI *p_CertGetPublicKeyLength)(DWORD, PCERT_PUBLIC_KEY_INFO);
static LONG (WINAPI *p_CertVerifyTimeValidity)(LPFILETIME, PCERT_INFO);
static BOOL (WINAPI *p_CertCompareCertificate)(DWORD, PCERT_INFO, PCERT_INFO);
static BOOL (WINAPI *p_CryptBinaryToStringW)(const BYTE *, DWORD, DWORD, LPWSTR, DWORD *);
static BOOL (WINAPI *p_CryptBinaryToStringA)(const BYTE *, DWORD, DWORD, LPSTR, DWORD *);
static BOOL (WINAPI *p_CryptStringToBinaryA)(LPCSTR, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *);
static BOOL (WINAPI *p_CryptStringToBinaryW)(LPCWSTR, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *);
static BOOL (WINAPI *p_CryptEncodeObjectEx)(DWORD, LPCSTR, const void *, DWORD, PCRYPT_ENCODE_PARA, void *, DWORD *);
static BOOL (WINAPI *p_CryptDecodeObjectEx)(DWORD, LPCSTR, const BYTE *, DWORD, DWORD, PCRYPT_DECODE_PARA, void *, DWORD *);
static DWORD (WINAPI *p_CertNameToStrW)(DWORD, PCERT_NAME_BLOB, DWORD, LPWSTR, DWORD);
static BOOL (WINAPI *p_CertStrToNameW)(DWORD, LPCWSTR, DWORD, void *, BYTE *, DWORD *, LPCWSTR *);
static DWORD (WINAPI *p_CertGetNameStringW)(PCCERT_CONTEXT, DWORD, DWORD, void *, LPWSTR, DWORD);
static BOOL (WINAPI *p_CertSerializeCertificateStoreElement)(PCCERT_CONTEXT, DWORD, BYTE *, DWORD *);
static BOOL (WINAPI *p_CertAddSerializedElementToStore)(HCERTSTORE, const BYTE *, DWORD, DWORD, DWORD, DWORD, DWORD *, const void **);
static BOOL (WINAPI *p_CertSaveStore)(HCERTSTORE, DWORD, DWORD, DWORD, void *, DWORD);
static BOOL (WINAPI *p_CryptQueryObject)(DWORD, const void *, DWORD, DWORD, DWORD, DWORD *, DWORD *, DWORD *, HCERTSTORE *, HCRYPTMSG *, const void **);
static BOOL (WINAPI *p_CryptProtectData)(DATA_BLOB *, LPCWSTR, DATA_BLOB *, PVOID, CRYPTPROTECT_PROMPTSTRUCT *, DWORD, DATA_BLOB *);
static BOOL (WINAPI *p_CryptUnprotectData)(DATA_BLOB *, LPWSTR *, DATA_BLOB *, PVOID, CRYPTPROTECT_PROMPTSTRUCT *, DWORD, DATA_BLOB *);
static BOOL (WINAPI *p_CryptProtectMemory)(LPVOID, DWORD, DWORD);
static BOOL (WINAPI *p_CryptUnprotectMemory)(LPVOID, DWORD, DWORD);
static BOOL (WINAPI *p_CryptHashCertificate)(HCRYPTPROV_LEGACY, ALG_ID, DWORD, const BYTE *, DWORD, BYTE *, DWORD *);

static const BYTE kCertDer[503] = {
    0x30, 0x82, 0x01, 0xF3, 0x30, 0x82, 0x01, 0x9D, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x04, 0x12, 0x34, 0xAB, 0xCD, 0x30,
    0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00, 0x30, 0x51, 0x31, 0x0B, 0x30, 0x09,
    0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x16, 0x30, 0x14, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x0C, 0x0D,
    0x54, 0x69, 0x74, 0x61, 0x6E, 0x69, 0x61, 0x20, 0x50, 0x72, 0x6F, 0x62, 0x65, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55,
    0x04, 0x0B, 0x0C, 0x07, 0x53, 0x77, 0x65, 0x65, 0x70, 0x39, 0x32, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03,
    0x0C, 0x0F, 0x73, 0x77, 0x65, 0x65, 0x70, 0x39, 0x32, 0x2E, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x30, 0x1E, 0x17,
    0x0D, 0x32, 0x36, 0x31, 0x32, 0x31, 0x37, 0x32, 0x33, 0x31, 0x39, 0x31, 0x31, 0x5A, 0x17, 0x0D, 0x33, 0x36, 0x31, 0x32,
    0x31, 0x34, 0x32, 0x33, 0x31, 0x39, 0x31, 0x31, 0x5A, 0x30, 0x51, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06,
    0x13, 0x02, 0x55, 0x53, 0x31, 0x16, 0x30, 0x14, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x0C, 0x0D, 0x54, 0x69, 0x74, 0x61, 0x6E,
    0x69, 0x61, 0x20, 0x50, 0x72, 0x6F, 0x62, 0x65, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x04, 0x0B, 0x0C, 0x07, 0x53,
    0x77, 0x65, 0x65, 0x70, 0x39, 0x32, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x0F, 0x73, 0x77, 0x65,
    0x65, 0x70, 0x39, 0x32, 0x2E, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x30, 0x5C, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86,
    0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x4B, 0x00, 0x30, 0x48, 0x02, 0x41, 0x00, 0xC2, 0x0C, 0xFD,
    0x5B, 0x50, 0x5C, 0xB0, 0x9E, 0x29, 0xBF, 0x4D, 0x66, 0x19, 0x3E, 0xB8, 0x6C, 0x03, 0x3D, 0xB1, 0xA0, 0x9F, 0x1F, 0x59,
    0x18, 0xC0, 0x5B, 0x13, 0xF7, 0xA7, 0x29, 0xC1, 0x1F, 0xBF, 0xB3, 0x90, 0x31, 0x72, 0x99, 0xAD, 0x13, 0x55, 0x31, 0xA4,
    0x47, 0x1D, 0x18, 0x53, 0x9B, 0xA2, 0x0F, 0x78, 0xDD, 0x01, 0x5C, 0x75, 0xE3, 0xF4, 0xDD, 0xB2, 0x9A, 0x02, 0x81, 0x83,
    0xBF, 0x02, 0x03, 0x01, 0x00, 0x01, 0xA3, 0x5D, 0x30, 0x5B, 0x30, 0x1D, 0x06, 0x03, 0x55, 0x1D, 0x0E, 0x04, 0x16, 0x04,
    0x14, 0x78, 0x4F, 0x05, 0x92, 0xF8, 0x97, 0xE4, 0x72, 0x79, 0xB2, 0x46, 0x66, 0xA2, 0x87, 0x57, 0xB5, 0xD5, 0x06, 0x51,
    0x06, 0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0B, 0x06, 0x03, 0x55,
    0x1D, 0x0F, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x1F, 0x06, 0x03, 0x55, 0x1D, 0x11, 0x04, 0x18, 0x30, 0x16, 0x82,
    0x09, 0x61, 0x2E, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x82, 0x09, 0x62, 0x2E, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C,
    0x65, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00, 0x03, 0x41, 0x00, 0x69,
    0x45, 0x7A, 0xC7, 0x5B, 0xE4, 0x7B, 0x72, 0xEC, 0x39, 0x99, 0x90, 0xD7, 0x25, 0xA9, 0x5B, 0xF6, 0xAF, 0x8F, 0xF0, 0x19,
    0xB0, 0xF9, 0x73, 0x7D, 0x3C, 0xB4, 0xAB, 0xE7, 0x7C, 0x33, 0xDD, 0x01, 0x19, 0x5D, 0xFB, 0x90, 0x60, 0xBD, 0x8B, 0x3E,
    0xB9, 0x03, 0x88, 0x9B, 0xAD, 0x94, 0xFF, 0x29, 0x84, 0x0A, 0x1B, 0x19, 0x50, 0xDF, 0xA4, 0x78, 0xC1, 0x24, 0x37, 0xDE,
    0xEC, 0xE5, 0x41,
};

#define C3_ENC (X509_ASN_ENCODING | PKCS_7_ASN_ENCODING)
static BYTE kCertB[503]; /* kCertDer with serial ...CE */

static struct {
    HCERTSTORE st[2];
    PCCERT_CONTEXT ctx[3];
} C3;

static char c3_id(PCCERT_CONTEXT c)
{
    if (!c) return 'n';
    if (!c->pCertInfo || !c->pCertInfo->SerialNumber.cbData) return '?';
    BYTE s = c->pCertInfo->SerialNumber.pbData[0]; /* little-endian: lowest byte */
    return s == 0xCD ? 'A' : s == 0xCE ? 'B' : 'x';
}

/* certificate ids in enumeration order */
static void c3_list(HCERTSTORE st, char *o, size_t on)
{
    size_t k = 0;
    PCCERT_CONTEXT c = NULL;
    if (!st) { snprintf(o, on, "nostore"); return; }
    while ((c = p_CertEnumCertificatesInStore(st, c)) != NULL) if (k + 1 < on) o[k++] = c3_id(c);
    o[k] = 0;
    if (!k) snprintf(o, on, "-");
}

static void c3_hold(int k, PCCERT_CONTEXT c)
{
    if (!c) return;
    if (C3.ctx[k]) p_CertFreeCertificateContext(C3.ctx[k]);
    C3.ctx[k] = c;
}

static const BYTE *c3_blob(int k, DWORD *n)
{
    static const BYTE kGarbage[8] = { 0x30, 0x82, 0x01, 0xF3, 0x30, 0x03, 0x02, 0x01 };
    switch (k) {
    case 0: *n = sizeof(kCertDer); return kCertDer;
    case 1: *n = sizeof(kCertB); return kCertB;
    case 2: *n = 200; return kCertDer; /* truncated */
    default: *n = sizeof(kGarbage); return kGarbage;
    }
}

static void c3_vis(const void *p, size_t n, int wide, char *o, size_t on)
{
    size_t i = 0;
    for (; i < n && i + 1 < on; i++) {
        unsigned ch = wide ? ((const WCHAR *)p)[i] : ((const unsigned char *)p)[i];
        o[i] = ch == 0 ? '~' : ch == '\r' ? '<' : ch == '\n' ? '|' : (ch >= 0x20 && ch < 0x7F && ch != '\t') ? (char)ch : '?';
    }
    o[i] = 0;
}

static void c3_hex(const BYTE *p, DWORD n, char *o, size_t on)
{
    size_t k = 0;
    for (DWORD i = 0; i < n && k + 3 < on; i++) k += (size_t)snprintf(o + k, on - k, "%02X", p[i]);
    o[k] = 0;
}

static const char *const kC3StrA[11] = {
    "SGVsbG8=", "SGVsbG8", "SGV sbG8=\r\n", "-----BEGIN CERTIFICATE-----\r\nSGVsbG8=\r\n-----END CERTIFICATE-----\r\n", "48 65 6c 6c 6f", "48656c6c6f",
    "0000  48 65 6c 6c 6f  Hello", "zz==", "", "SGVsbG8=!!", "-----BEGIN X509 CRL-----\r\nSGVsbG8=\r\n-----END X509 CRL-----\r\n",
};

static void c3_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char s1[200], s2[160];
    int si = (int)(a % 2), ci = (int)(b % 3);
    HCERTSTORE st = C3.st[si];
    PCCERT_CONTEXT cx = C3.ctx[ci];
    BOOL r = 7;
    DWORD e = 0;
    if (op == 0) {
        DWORD fl = (c & 1) ? CERT_CLOSE_STORE_CHECK_FLAG : 0;
        SetLastError(0);
        r = st ? p_CertCloseStore(st, fl) : 9;
        e = r ? 0 : GetLastError();
        C3.st[si] = p_CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, (c & 2) ? CERT_STORE_CREATE_NEW_FLAG : 0, NULL);
        c3_list(C3.st[si], s1, sizeof(s1));
        snprintf(v, vn, "reopen:%d,chk%d:%d,e%08lX:new%d:%s", si, (c & 1) != 0, r, H(e), C3.st[si] != NULL, s1);
    } else if (op == 1) {
        static const DWORD kDisp[6] = { CERT_STORE_ADD_NEW, CERT_STORE_ADD_USE_EXISTING, CERT_STORE_ADD_REPLACE_EXISTING, CERT_STORE_ADD_ALWAYS,
                                        CERT_STORE_ADD_NEWER, 9 };
        DWORD n, disp = kDisp[c % 6];
        const BYTE *p = c3_blob((int)((c >> 3) % 4), &n);
        PCCERT_CONTEXT out = NULL;
        SetLastError(0);
        r = p_CertAddEncodedCertificateToStore(st, (d & 1) ? X509_ASN_ENCODING : C3_ENC, p, n, disp, (d & 2) ? &out : NULL);
        e = r ? 0 : GetLastError();
        char id = c3_id(out);
        c3_hold(ci, out);
        c3_list(st, s1, sizeof(s1));
        snprintf(v, vn, "addenc:%d,b%d,disp%lu,ret%d:%d,e%08lX,%c->%d:%s", si, (int)((c >> 3) % 4), H(disp), (d & 2) != 0, r, H(e), id, ci, s1);
    } else if (op == 2) {
        static const DWORD kDisp[5] = { CERT_STORE_ADD_NEW, CERT_STORE_ADD_USE_EXISTING, CERT_STORE_ADD_REPLACE_EXISTING, CERT_STORE_ADD_ALWAYS,
                                        CERT_STORE_ADD_REPLACE_EXISTING_INHERIT_PROPERTIES };
        DWORD disp = kDisp[c % 5];
        PCCERT_CONTEXT out = NULL;
        if (!cx) { snprintf(v, vn, "addctx:empty"); return; }
        SetLastError(0);
        r = p_CertAddCertificateContextToStore(st, cx, disp, (d & 1) ? &out : NULL);
        e = r ? 0 : GetLastError();
        char id = c3_id(out);
        if (out) p_CertFreeCertificateContext(out);
        c3_list(st, s1, sizeof(s1));
        snprintf(v, vn, "addctx:%c->%d,disp%lu:%d,e%08lX,%c:%s", c3_id(cx), si, H(disp), r, H(e), id, s1);
    } else if (op == 3) {
        c3_list(C3.st[0], s1, sizeof(s1));
        c3_list(C3.st[1], s2, sizeof(s2));
        snprintf(v, vn, "enum:%s/%s:held%c%c%c", s1, s2, c3_id(C3.ctx[0]), c3_id(C3.ctx[1]), c3_id(C3.ctx[2]));
    } else if (op == 4) {
        static const DWORD kFind[8] = { CERT_FIND_ANY, CERT_FIND_SUBJECT_STR_W, CERT_FIND_ISSUER_STR_W, CERT_FIND_SHA1_HASH, CERT_FIND_PROPERTY,
                                        CERT_FIND_SUBJECT_NAME, CERT_FIND_KEY_IDENTIFIER, CERT_FIND_EXISTING };
        static const BYTE kSki[20] = { 0x78, 0x4F, 0x05, 0x92, 0xF8, 0x97, 0xE4, 0x72, 0x79, 0xB2, 0x46, 0x66, 0xA2, 0x87, 0x57, 0xB5, 0xD5, 0x06, 0x51, 0x06 };
        int fk = (int)(c % 8);
        BYTE sha[20];
        DWORD shn = sizeof(sha), prop = CERT_FRIENDLY_NAME_PROP_ID;
        CRYPT_HASH_BLOB hb;
        const void *para = NULL;
        p_CryptHashCertificate(0, CALG_SHA1, 0, kCertDer, sizeof(kCertDer), sha, &shn);
        hb.cbData = (d & 1) ? 20 : 19;
        hb.pbData = fk == 6 ? (BYTE *)kSki : sha;
        if (fk == 1) para = (d & 2) ? L"SWEEP92" : L"nomatch";
        else if (fk == 2) para = L"Titania";
        else if (fk == 3 || fk == 6) para = &hb;
        else if (fk == 4) para = &prop;
        else if (fk == 5) { if (!C3.ctx[0]) { snprintf(v, vn, "find:k5:noctx"); return; } para = &C3.ctx[0]->pCertInfo->Subject; }
        else if (fk == 7) { if (!cx) { snprintf(v, vn, "find:k7:noctx"); return; } para = cx; }
        PCCERT_CONTEXT f = NULL;
        size_t k = 0;
        SetLastError(0);
        while ((f = p_CertFindCertificateInStore(st, C3_ENC, 0, kFind[fk], para, f)) != NULL && k + 1 < sizeof(s1)) s1[k++] = c3_id(f);
        e = GetLastError();
        if (f) p_CertFreeCertificateContext(f);
        s1[k] = 0;
        snprintf(v, vn, "find:%d,k%d,%lu:%s:e%08lX", si, fk, H(d & 3), k ? s1 : "-", H(e));
    } else if (op == 5) {
        static const DWORD kProp[9] = { CERT_SHA1_HASH_PROP_ID, CERT_MD5_HASH_PROP_ID, CERT_KEY_IDENTIFIER_PROP_ID, CERT_FRIENDLY_NAME_PROP_ID,
                                        CERT_ACCESS_STATE_PROP_ID, CERT_SIGNATURE_HASH_PROP_ID, CERT_SUBJECT_PUBLIC_KEY_MD5_HASH_PROP_ID,
                                        CERT_DESCRIPTION_PROP_ID, CERT_ARCHIVED_PROP_ID };
        BYTE buf[128];
        DWORD prop = kProp[c % 9], n = (d & 3) == 0 ? 0 : (d & 3) == 1 ? 4 : sizeof(buf);
        if (!cx) { snprintf(v, vn, "getprop:empty"); return; }
        memset(buf, 0xCD, sizeof(buf));
        SetLastError(0);
        r = p_CertGetCertificateContextProperty(cx, prop, n ? buf : NULL, &n);
        e = r ? 0 : GetLastError();
        if (r && (d & 3) != 0 && n <= sizeof(buf)) {
            if (prop == CERT_FRIENDLY_NAME_PROP_ID || prop == CERT_DESCRIPTION_PROP_ID) c3_vis(buf, n / 2, 1, s1, 60);
            else if (prop == CERT_ACCESS_STATE_PROP_ID && n >= 4) { DWORD x; memcpy(&x, buf, 4); snprintf(s1, sizeof(s1), "%08lX", H(x)); }
            else c3_hex(buf, n < 20 ? n : 20, s1, sizeof(s1));
        } else s1[0] = 0;
        snprintf(v, vn, "getprop:%c,p%lu,c%lu:%d,e%08lX,n%lu:%s", c3_id(cx), H(prop), H((d & 3) == 0 ? 0 : (d & 3) == 1 ? 4 : 128), r, H(e), H(n), s1);
    } else if (op == 6) {
        static const WCHAR kName[] = L"SW92 Friendly";
        static const DWORD kProp[5] = { CERT_FRIENDLY_NAME_PROP_ID, CERT_DESCRIPTION_PROP_ID, CERT_ARCHIVED_PROP_ID, 0, CERT_SHA1_HASH_PROP_ID };
        CRYPT_DATA_BLOB db;
        BYTE junk[20] = { 1, 2, 3 };
        DWORD prop = kProp[c % 5];
        int del = (int)((c >> 3) & 1);
        if (!cx) { snprintf(v, vn, "setprop:empty"); return; }
        db.cbData = prop == CERT_SHA1_HASH_PROP_ID ? 20 : prop == CERT_ARCHIVED_PROP_ID ? 0 : sizeof(kName);
        db.pbData = prop == CERT_SHA1_HASH_PROP_ID ? junk : (BYTE *)kName;
        SetLastError(0);
        r = p_CertSetCertificateContextProperty(cx, prop, (d & 1) ? CERT_SET_PROPERTY_INHIBIT_PERSIST_FLAG : 0, del ? NULL : &db);
        e = r ? 0 : GetLastError();
        size_t k = 0;
        for (DWORD id = p_CertEnumCertificateContextProperties(cx, 0); id && k + 6 < sizeof(s1); id = p_CertEnumCertificateContextProperties(cx, id))
            k += (size_t)snprintf(s1 + k, sizeof(s1) - k, "%lu,", H(id));
        s1[k] = 0;
        snprintf(v, vn, "setprop:%c,p%lu,del%d,inh%d:%d,e%08lX:props%s", c3_id(cx), H(prop), del, (int)(d & 1), r, H(e), k ? s1 : "-");
    } else if (op == 7) {
        static const struct { DWORD lo, hi; } kT[4] = { { 0x92810000u, 0x01DC7AB1u }, { 0xA005C000u, 0x01E0F6C0u }, { 0xAC9CC000u, 0x01EC2C81u }, { 0, 0 } } /* 2026, 2030, 2040, 0 */;
        FILETIME ft;
        int ti = (int)(c % 4);
        if (!cx) { snprintf(v, vn, "info:empty"); return; }
        PCCERT_CONTEXT dup = p_CertDuplicateCertificateContext(cx);
        int same = dup == cx;
        if (dup) p_CertFreeCertificateContext(dup);
        ft.dwLowDateTime = kT[ti].lo;
        ft.dwHighDateTime = kT[ti].hi;
        PCERT_INFO ci2 = cx->pCertInfo;
        LONG tv = p_CertVerifyTimeValidity(&ft, ci2);
        DWORD kl = p_CertGetPublicKeyLength(X509_ASN_ENCODING, &ci2->SubjectPublicKeyInfo);
        BOOL eq = C3.ctx[(ci + 1) % 3] ? p_CertCompareCertificate(X509_ASN_ENCODING, ci2, C3.ctx[(ci + 1) % 3]->pCertInfo) : 9;
        snprintf(v, vn, "info:%c:dup%d:v%lu,sn%lu,alg%.24s,nb%08lX%08lX,na%08lX%08lX:t%d,%ld:kl%lu:cmp%c%d:enc%lu,%lu", c3_id(cx), same, H(ci2->dwVersion),
                 H(ci2->SerialNumber.cbData), ci2->SignatureAlgorithm.pszObjId ? ci2->SignatureAlgorithm.pszObjId : "-", H(ci2->NotBefore.dwHighDateTime),
                 H(ci2->NotBefore.dwLowDateTime), H(ci2->NotAfter.dwHighDateTime), H(ci2->NotAfter.dwLowDateTime), ti, (long)tv, H(kl),
                 c3_id(C3.ctx[(ci + 1) % 3]), eq, H(cx->dwCertEncodingType), H(cx->cbCertEncoded));
    } else if (op == 8) {
        PCCERT_CONTEXT f = p_CertEnumCertificatesInStore(st, NULL);
        char id = c3_id(f);
        SetLastError(0);
        r = f ? p_CertDeleteCertificateFromStore(f) : 9; /* frees f */
        e = r ? 0 : GetLastError();
        int held = 0;
        if ((c & 1) && cx) {
            PCCERT_CONTEXT dup = p_CertDuplicateCertificateContext(cx);
            held = p_CertDeleteCertificateFromStore(dup) ? 1 : -(int)(GetLastError() & 0xFFFF);
        }
        c3_list(st, s1, sizeof(s1));
        c3_list(C3.st[1 - si], s2, sizeof(s2));
        snprintf(v, vn, "delete:%d,%c:%d,e%08lX:held%c,%d:%s/%s", si, id, r, H(e), c3_id(cx), held, s1, s2);
    } else if (op == 9) {
        static const DWORD kFmt[9] = { CRYPT_STRING_BASE64HEADER, CRYPT_STRING_BASE64, CRYPT_STRING_BINARY, CRYPT_STRING_BASE64REQUESTHEADER, CRYPT_STRING_HEX,
                                       CRYPT_STRING_HEXASCII, CRYPT_STRING_BASE64X509CRLHEADER, CRYPT_STRING_HEXADDR, CRYPT_STRING_HEXRAW };
        static const DWORD kMod[4] = { 0, CRYPT_STRING_NOCRLF, CRYPT_STRING_NOCR, CRYPT_STRING_NOCRLF | CRYPT_STRING_NOCR };
        static const DWORD kLen[8] = { 0, 1, 2, 3, 16, 17, 48, 503 };
        static WCHAR wb[2048];
        static char ab[2048];
        DWORD fmt = kFmt[c % 9] | kMod[(c >> 4) % 4], len = kLen[(c >> 6) % 8], need = 0, n;
        int wide = (int)(d & 1), shortb = (int)((d >> 1) & 1);
        SetLastError(0);
        BOOL q = wide ? p_CryptBinaryToStringW(kCertDer, len, fmt, NULL, &need) : p_CryptBinaryToStringA(kCertDer, len, fmt, NULL, &need);
        DWORD qe = q ? 0 : GetLastError();
        n = need > 2048 ? 2048 : shortb && need ? need - 1 : need;
        if (wide) wmemset(wb, L'#', 2048); else memset(ab, '#', 2048);
        SetLastError(0);
        r = need ? (wide ? p_CryptBinaryToStringW(kCertDer, len, fmt, wb, &n) : p_CryptBinaryToStringA(kCertDer, len, fmt, ab, &n)) : 9;
        e = r ? 0 : GetLastError();
        DWORD hl = r == TRUE && n < 2048 ? n : 0;
        c3_vis(wide ? (const void *)wb : (const void *)ab, hl < 40 ? hl : 40, wide, s1, sizeof(s1));
        snprintf(v, vn, "bin2str:w%d,f%08lX,l%lu,s%d:q%d,e%lu,need%lu:%d,e%lu,n%lu#%08X:%s", wide, H(fmt), H(len), shortb, q, H(qe), H(need), r, H(e), H(n),
                 (unsigned)(wide ? afnv(wb, hl * 2) : afnv(ab, hl)), s1);
    } else if (op == 10) {
        static const DWORD kFmt[12] = { CRYPT_STRING_BASE64HEADER, CRYPT_STRING_BASE64, CRYPT_STRING_BINARY, CRYPT_STRING_BASE64REQUESTHEADER, CRYPT_STRING_HEX,
                                        CRYPT_STRING_HEXASCII, CRYPT_STRING_BASE64_ANY, CRYPT_STRING_ANY, CRYPT_STRING_HEX_ANY, CRYPT_STRING_HEXADDR,
                                        CRYPT_STRING_HEXASCIIADDR, CRYPT_STRING_HEXRAW };
        int sx = (int)(c % 11), wide = (int)((c >> 4) & 1);
        DWORD fmt = kFmt[(c >> 5) % 12] | ((d & 1) ? CRYPT_STRING_STRICT : 0);
        DWORD sl = (DWORD)strlen(kC3StrA[sx]), cch = (d & 6) == 0 ? 0 : (d & 6) == 2 ? sl : sl > 2 ? sl - 2 : sl;
        BYTE out[64];
        DWORD n = (d & 8) ? 2 : sizeof(out), skip = 0x77, flo = 0x77;
        WCHAR ws[128];
        for (DWORD i = 0; i <= sl; i++) ws[i] = (WCHAR)(unsigned char)kC3StrA[sx][i];
        memset(out, 0xCD, sizeof(out));
        SetLastError(0);
        r = wide ? p_CryptStringToBinaryW(ws, cch, fmt, out, &n, &skip, &flo) : p_CryptStringToBinaryA(kC3StrA[sx], cch, fmt, out, &n, &skip, &flo);
        e = r ? 0 : GetLastError();
        c3_hex(out, r && n <= sizeof(out) ? (n < 12 ? n : 12) : 0, s1, sizeof(s1));
        snprintf(v, vn, "str2bin:w%d,s%d,f%08lX,cch%lu,cap%d:%d,e%08lX,n%lu,skip%lu,fl%lu:%s", wide, sx, H(fmt), H(cch == 0 ? 0 : cch == sl ? 1 : 2), (d & 8) ? 2 : 64, r, H(e),
                 H(n), H(skip), H(flo), s1);
    } else if (op == 11 || op == 12) {
        /* encode one of 12 structures; op 12 decodes the result (or a malformed blob) back */
        static const int kInt[7] = { 0, 127, 128, -1, -129, 0x7FFFFFFF, (int)0x80000000 };
        static BYTE mb[3] = { 0x01, 0x00, 0x80 };
        static WCHAR w1[] = L"Probe, Inc.", w2[] = L"bad*printable";
        static BYTE ob[3] = { 0xDE, 0xAD, 0xBE };
        static BYTE bits[2] = { 0xA5, 0x80 };
        static char oid_cn[] = "2.5.4.3", oid_o[] = "2.5.4.10", oid_bc[] = "2.5.29.19", oid_ku[] = "2.5.29.15";
        static WCHAR dns1[] = L"a.example", url1[] = L"http://u.example/";
        static BYTE ip4[4] = { 192, 0, 2, 1 };
        static BYTE ext_bc[] = { 0x30, 0x00 }, ext_ku[] = { 0x03, 0x02, 0x07, 0x80 };
        static const struct { DWORD lo, hi; } kFt[3] = { { 0x1E1A8000u, 0x01DBD288u }, { 0x673D0000u, 0x018744CAu }, { 0xE39D8000u, 0x01F7630Bu } } /* 2025-06-01, 1949-12-31, 2050-01-01 */;
        int k = (int)(c % 12);
        int vi = (int)((c >> 4) % 7);
        LPCSTR type = NULL;
        const void *info = NULL;
        int iv = kInt[vi];
        CRYPT_INTEGER_BLOB ib = { (DWORD)(1 + vi % 3), mb };
        CRYPT_DATA_BLOB db = { (DWORD)(vi % 4), ob };
        CRYPT_BIT_BLOB bb = { (DWORD)(1 + vi % 2), bits, (DWORD)(vi % 8) };
        CERT_RDN_ATTR at[2];
        CERT_RDN rdn[2];
        CERT_NAME_INFO ni;
        CERT_BASIC_CONSTRAINTS2_INFO bc = { (BOOL)(vi & 1), (BOOL)((vi >> 1) & 1), (DWORD)vi };
        CERT_ALT_NAME_ENTRY ae[3];
        CERT_ALT_NAME_INFO an;
        CERT_EXTENSION ex[2];
        CERT_EXTENSIONS exs;
        FILETIME ft;
        LPSTR oidp = vi & 1 ? oid_cn : oid_bc;
        memset(at, 0, sizeof(at));
        at[0].pszObjId = oid_cn;
        at[0].dwValueType = (vi & 1) ? CERT_RDN_PRINTABLE_STRING : CERT_RDN_ANY_TYPE;
        at[0].Value.pbData = (BYTE *)((vi & 2) ? w2 : w1);
        at[0].Value.cbData = 0;
        at[1].pszObjId = oid_o;
        at[1].dwValueType = (vi & 4) ? CERT_RDN_UTF8_STRING : CERT_RDN_ANY_TYPE;
        at[1].Value.pbData = (BYTE *)w1;
        rdn[0].cRDNAttr = 1; rdn[0].rgRDNAttr = &at[0];
        rdn[1].cRDNAttr = 1; rdn[1].rgRDNAttr = &at[1];
        ni.cRDN = 1 + (DWORD)(vi % 2); ni.rgRDN = rdn;
        memset(ae, 0, sizeof(ae));
        ae[0].dwAltNameChoice = CERT_ALT_NAME_DNS_NAME; ae[0].pwszDNSName = dns1;
        ae[1].dwAltNameChoice = CERT_ALT_NAME_URL; ae[1].pwszURL = url1;
        ae[2].dwAltNameChoice = CERT_ALT_NAME_IP_ADDRESS; ae[2].IPAddress.cbData = (vi & 1) ? 4 : 3; ae[2].IPAddress.pbData = ip4;
        an.cAltEntry = 1 + (DWORD)(vi % 3); an.rgAltEntry = ae;
        ex[0].pszObjId = oid_bc; ex[0].fCritical = TRUE; ex[0].Value.cbData = sizeof(ext_bc); ex[0].Value.pbData = ext_bc;
        ex[1].pszObjId = oid_ku; ex[1].fCritical = FALSE; ex[1].Value.cbData = sizeof(ext_ku); ex[1].Value.pbData = ext_ku;
        exs.cExtension = (DWORD)(vi % 3); exs.rgExtension = ex;
        ft.dwLowDateTime = kFt[vi % 3].lo;
        ft.dwHighDateTime = kFt[vi % 3].hi;
        switch (k) {
        case 0: type = X509_INTEGER; info = &iv; break;
        case 1: type = X509_MULTI_BYTE_INTEGER; info = &ib; break;
        case 2: type = X509_ENUMERATED; info = &iv; break;
        case 3: type = X509_OCTET_STRING; info = &db; break;
        case 4: type = X509_BITS; info = &bb; break;
        case 5: type = X509_UNICODE_NAME; info = &ni; break;
        case 6: type = X509_BASIC_CONSTRAINTS2; info = &bc; break;
        case 7: type = X509_ALTERNATE_NAME; info = &an; break;
        case 8: type = X509_EXTENSIONS; info = &exs; break;
        case 9: type = PKCS_UTC_TIME; info = &ft; break;
        case 10: type = X509_CHOICE_OF_TIME; info = &ft; break;
        default: type = X509_OBJECT_IDENTIFIER; info = &oidp; break;
        }
        BYTE enc[256];
        DWORD en = 0;
        SetLastError(0);
        BOOL q = p_CryptEncodeObjectEx(X509_ASN_ENCODING, type, info, 0, NULL, NULL, &en);
        DWORD qe = q ? 0 : GetLastError();
        DWORD need = en;
        en = (d & 1) && need ? need - 1 : sizeof(enc);
        memset(enc, 0, sizeof(enc));
        SetLastError(0);
        r = p_CryptEncodeObjectEx(X509_ASN_ENCODING, type, info, 0, NULL, enc, &en);
        e = r ? 0 : GetLastError();
        if (op == 11) {
            c3_hex(enc, r && en <= sizeof(enc) ? (en < 28 ? en : 28) : 0, s1, sizeof(s1));
            snprintf(v, vn, "encode:k%d,v%d,s%d:q%d,e%08lX,need%lu:%d,e%08lX,n%lu:%s", k, vi, (int)(d & 1), q, H(qe), H(need), r, H(e), H(en), s1);
            return;
        }
        /* decode: the fresh encoding, or a malformed variant of it */
        static const BYTE kBad[7][6] = { { 0x02, 0x01 }, { 0x04, 0x01, 0x00 }, { 0x02, 0x00 }, { 0x02, 0x81, 0x01, 0x05 }, { 0x02, 0x02, 0x00, 0x05 },
                                         { 0x30, 0x80, 0x00, 0x00 }, { 0x02, 0x01, 0x05, 0xFF } };
        static const DWORD kBadN[7] = { 2, 3, 2, 4, 4, 4, 4 };
        int bad = (int)((d >> 1) % 9) - 2; /* -2,-1: fresh encoding */
        const BYTE *in = bad >= 0 ? kBad[bad] : enc;
        DWORD inn = bad >= 0 ? kBadN[bad] : (r ? en : 0);
        union { BYTE b[1024]; void *align; } out;
        DWORD on = (d & 0x40) ? 8 : sizeof(out);
        DWORD fl = (d & 0x80) ? CRYPT_DECODE_NOCOPY_FLAG : 0;
        if (bad >= 0 && k > 2 && k != 4) type = X509_INTEGER; /* malformed blobs are integer-shaped */
        memset(&out, 0, sizeof(out));
        SetLastError(0);
        BOOL dr = p_CryptDecodeObjectEx(X509_ASN_ENCODING, type, in, inn, fl, NULL, &out, &on);
        DWORD de = dr ? 0 : GetLastError();
        s1[0] = 0;
        if (dr && (d & 0x40) == 0) {
            if (type == X509_INTEGER || type == X509_ENUMERATED) { int x; memcpy(&x, out.b, 4); snprintf(s1, sizeof(s1), "i%d", x); }
            else if (type == X509_MULTI_BYTE_INTEGER || type == X509_OCTET_STRING) {
                const CRYPT_DATA_BLOB *o = (const CRYPT_DATA_BLOB *)out.b;
                char hx[40];
                c3_hex(o->pbData, o->cbData < 12 ? o->cbData : 12, hx, sizeof(hx));
                snprintf(s1, sizeof(s1), "n%lu:%s", H(o->cbData), hx);
            } else if (type == X509_BITS) {
                const CRYPT_BIT_BLOB *o = (const CRYPT_BIT_BLOB *)out.b;
                snprintf(s1, sizeof(s1), "n%lu,u%lu,%02X", H(o->cbData), H(o->cUnusedBits), o->cbData ? o->pbData[0] : 0);
            } else if (type == X509_UNICODE_NAME) {
                const CERT_NAME_INFO *o = (const CERT_NAME_INFO *)out.b;
                char nm[64] = "";
                if (o->cRDN && o->rgRDN[0].cRDNAttr) w2a((const WCHAR *)o->rgRDN[0].rgRDNAttr[0].Value.pbData, 40, nm, sizeof(nm));
                snprintf(s1, sizeof(s1), "rdn%lu,t%lu,%s", H(o->cRDN), H(o->cRDN && o->rgRDN[0].cRDNAttr ? o->rgRDN[0].rgRDNAttr[0].dwValueType : 0), nm);
            } else if (type == X509_BASIC_CONSTRAINTS2) {
                const CERT_BASIC_CONSTRAINTS2_INFO *o = (const CERT_BASIC_CONSTRAINTS2_INFO *)out.b;
                snprintf(s1, sizeof(s1), "ca%d,pl%d,%lu", o->fCA, o->fPathLenConstraint, H(o->dwPathLenConstraint));
            } else if (type == X509_ALTERNATE_NAME) {
                const CERT_ALT_NAME_INFO *o = (const CERT_ALT_NAME_INFO *)out.b;
                snprintf(s1, sizeof(s1), "alt%lu,c%lu", H(o->cAltEntry), H(o->cAltEntry ? o->rgAltEntry[o->cAltEntry - 1].dwAltNameChoice : 0));
            } else if (type == X509_EXTENSIONS) {
                const CERT_EXTENSIONS *o = (const CERT_EXTENSIONS *)out.b;
                snprintf(s1, sizeof(s1), "ext%lu,%.12s", H(o->cExtension), o->cExtension && o->rgExtension[0].pszObjId ? o->rgExtension[0].pszObjId : "-");
            } else if (type == PKCS_UTC_TIME || type == X509_CHOICE_OF_TIME) {
                FILETIME f;
                memcpy(&f, out.b, sizeof(f));
                snprintf(s1, sizeof(s1), "ft%08lX%08lX", H(f.dwHighDateTime), H(f.dwLowDateTime));
            } else {
                LPSTR o;
                memcpy(&o, out.b, sizeof(o));
                snprintf(s1, sizeof(s1), "oid%.24s", o ? o : "-");
            }
        }
        snprintf(v, vn, "decode:k%d,v%d,bad%d,cap%d,f%lX:enc%d:%d,e%08lX,%s:%s", k, vi, bad < 0 ? -1 : bad, (d & 0x40) ? 8 : 1024, H(fl), r, dr, H(de),
                 (d & 0x40) || !dr ? "sz" : "ok", s1);
    } else if (op == 13) {
        static const DWORD kType[3] = { CERT_SIMPLE_NAME_STR, CERT_OID_NAME_STR, CERT_X500_NAME_STR };
        static const DWORD kFl[6] = { 0, CERT_NAME_STR_SEMICOLON_FLAG, CERT_NAME_STR_CRLF_FLAG, CERT_NAME_STR_NO_QUOTING_FLAG, CERT_NAME_STR_REVERSE_FLAG,
                                      CERT_NAME_STR_NO_PLUS_FLAG | CERT_NAME_STR_COMMA_FLAG };
        WCHAR buf[256];
        DWORD ty = kType[c % 3] | kFl[(c >> 2) % 6];
        DWORD cap = (d & 3) == 0 ? 0 : (d & 3) == 1 ? 10 : 256;
        if (!C3.ctx[ci]) { snprintf(v, vn, "name2str:empty"); return; }
        wmemset(buf, L'#', 256);
        DWORD need = p_CertNameToStrW(X509_ASN_ENCODING, (d & 4) ? &C3.ctx[ci]->pCertInfo->Issuer : &C3.ctx[ci]->pCertInfo->Subject, ty, cap ? buf : NULL, cap);
        c3_vis(buf, cap && need ? (need <= cap ? need : cap) : 0, 1, s1, 120);
        snprintf(v, vn, "name2str:t%08lX,c%lu,i%d:%lu:%s", H(ty), H(cap), (d & 4) != 0, H(need), s1);
    } else if (op == 14) {
        static const WCHAR *const kIn[11] = { L"CN=Test, O=\"A, B\", C=US", L"CN=Test;OU=x", L"CN", L"XX=foo", L"2.5.4.3=Foo", L"OID.2.5.4.3=Foo",
                                              L"CN=\"unterminated", L"E=a@b.c, CN=x", L"", L"CN=a+OU=b", L"CN=  spaced  " };
        static const DWORD kType[4] = { CERT_X500_NAME_STR, CERT_OID_NAME_STR, CERT_SIMPLE_NAME_STR, CERT_X500_NAME_STR | CERT_NAME_STR_SEMICOLON_FLAG };
        BYTE enc[256];
        DWORD n = sizeof(enc);
        LPCWSTR err = NULL;
        int ii = (int)(c % 11);
        DWORD ty = kType[(c >> 4) % 4] | ((d & 1) ? CERT_NAME_STR_NO_PLUS_FLAG : 0);
        SetLastError(0);
        r = p_CertStrToNameW(X509_ASN_ENCODING, kIn[ii], ty, NULL, (d & 2) ? NULL : enc, &n, (d & 4) ? NULL : &err);
        e = r ? 0 : GetLastError();
        WCHAR back[200];
        CERT_NAME_BLOB nb = { n, enc };
        DWORD bl = r && !(d & 2) ? p_CertNameToStrW(X509_ASN_ENCODING, &nb, CERT_X500_NAME_STR, back, 200) : 0;
        c3_vis(back, bl ? bl - 1 : 0, 1, s1, 100);
        snprintf(v, vn, "str2name:%d,t%08lX,nb%d:%d,e%08lX,n%lu,err%ld:%s", ii, H(ty), (d & 2) != 0, r, H(e), H(n), err ? (long)(err - kIn[ii]) : -1L, s1);
    } else if (op == 15) {
        static const DWORD kType[8] = { CERT_NAME_EMAIL_TYPE, CERT_NAME_RDN_TYPE, CERT_NAME_ATTR_TYPE, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_FRIENDLY_DISPLAY_TYPE,
                                        CERT_NAME_DNS_TYPE, CERT_NAME_URL_TYPE, CERT_NAME_UPN_TYPE };
        static const DWORD kFl[4] = { 0, CERT_NAME_ISSUER_FLAG, CERT_NAME_SEARCH_ALL_NAMES_FLAG, CERT_NAME_DISABLE_IE4_UTF8_FLAG };
        WCHAR buf[128];
        DWORD ty = kType[c % 8], fl = kFl[(c >> 3) % 4], strt = CERT_X500_NAME_STR;
        DWORD cap = (d & 1) ? 6 : 128;
        void *para = ty == CERT_NAME_RDN_TYPE ? (void *)&strt : ty == CERT_NAME_ATTR_TYPE ? (void *)((d & 2) ? szOID_ORGANIZATION_NAME : szOID_COMMON_NAME) : NULL;
        if (!cx) { snprintf(v, vn, "getname:empty"); return; }
        wmemset(buf, L'#', 128);
        DWORD n = p_CertGetNameStringW(cx, ty, fl, para, buf, cap);
        c3_vis(buf, n <= cap ? n : cap, 1, s1, 120);
        snprintf(v, vn, "getname:%c,t%lu,f%lX,c%lu:%lu:%s", c3_id(cx), H(ty), H(fl), H(cap), H(n), s1);
    } else if (op == 16) {
        static BYTE ser[2048];
        DWORD n = sizeof(ser), type = 0;
        const void *outc = NULL;
        if (c & 1) {
            static BYTE sv[8192];
            CRYPT_DATA_BLOB blob = { 0, NULL };
            DWORD as = (c & 2) ? CERT_STORE_SAVE_AS_PKCS7 : CERT_STORE_SAVE_AS_STORE;
            SetLastError(0);
            r = p_CertSaveStore(st, C3_ENC, as, CERT_STORE_SAVE_TO_MEMORY, &blob, 0);
            e = r ? 0 : GetLastError();
            DWORD need = blob.cbData;
            blob.pbData = sv;
            blob.cbData = need <= sizeof(sv) ? need : 0;
            BOOL r2 = need <= sizeof(sv) && p_CertSaveStore(st, C3_ENC, as, CERT_STORE_SAVE_TO_MEMORY, &blob, 0);
            c3_list(st, s1, sizeof(s1));
            snprintf(v, vn, "save:%d,as%lu:%d,e%08lX,need%lu:%d,n%lu#%08X:%s", si, H(as), r, H(e), H(need), r2, H(blob.cbData), (unsigned)(r2 ? afnv(sv, blob.cbData) : 0), s1);
            return;
        }
        if (!cx) { snprintf(v, vn, "serial:empty"); return; }
        SetLastError(0);
        r = p_CertSerializeCertificateStoreElement(cx, 0, ser, &n);
        e = r ? 0 : GetLastError();
        BOOL a2 = 9;
        DWORD e2 = 0;
        if (r) {
            SetLastError(0);
            a2 = p_CertAddSerializedElementToStore(C3.st[1 - si], ser, (d & 2) ? n - 1 : n, (d & 4) ? CERT_STORE_ADD_NEW : CERT_STORE_ADD_ALWAYS, 0,
                                                    CERT_STORE_ALL_CONTEXT_FLAG, &type, &outc);
            e2 = a2 ? 0 : GetLastError();
            if (outc && type == CERT_STORE_CERTIFICATE_CONTEXT) p_CertFreeCertificateContext((PCCERT_CONTEXT)outc);
        }
        c3_list(C3.st[1 - si], s1, sizeof(s1));
        snprintf(v, vn, "serial:%c:%d,e%08lX,n%lu#%08X:add%d,e%08lX,t%lu:%s", c3_id(cx), r, H(e), H(n), (unsigned)(r ? afnv(ser, n) : 0), a2, H(e2), H(type), s1);
    } else if (op == 17) {
        static const char kPem[] = "-----BEGIN CERTIFICATE-----\r\nMIIB8zCCAZ2gAwIBAgIEEjSrzTANBgkqhkiG9w0BAQsFADBR\r\n-----END CERTIFICATE-----\r\n";
        static BYTE b64[1024];
        CERT_BLOB blob;
        DWORD enc = 0x77, content = 0x77, format = 0x77, n = sizeof(b64);
        int k = (int)(c % 6);
        if (k == 0) { blob.pbData = (BYTE *)kCertDer; blob.cbData = sizeof(kCertDer); }
        else if (k == 1) {
            p_CryptBinaryToStringA(kCertDer, sizeof(kCertDer), CRYPT_STRING_BASE64HEADER, (LPSTR)b64, &n);
            blob.pbData = b64; blob.cbData = n;
        } else if (k == 2) {
            p_CryptBinaryToStringA(kCertDer, sizeof(kCertDer), CRYPT_STRING_BASE64, (LPSTR)b64, &n);
            blob.pbData = b64; blob.cbData = n;
        } else if (k == 3) { blob.pbData = (BYTE *)kPem; blob.cbData = sizeof(kPem) - 1; }
        else if (k == 4) { blob.pbData = (BYTE *)kCertDer; blob.cbData = 100; }
        else { blob.pbData = (BYTE *)kCertDer; blob.cbData = 0; }
        SetLastError(0);
        r = p_CryptQueryObject(CERT_QUERY_OBJECT_BLOB, &blob, (d & 1) ? CERT_QUERY_CONTENT_FLAG_CERT : CERT_QUERY_CONTENT_FLAG_ALL,
                               (d & 2) ? CERT_QUERY_FORMAT_FLAG_BINARY : CERT_QUERY_FORMAT_FLAG_ALL, 0, &enc, &content, &format, NULL, NULL, NULL);
        e = r ? 0 : GetLastError();
        snprintf(v, vn, "query:k%d,c%d,f%d:%d,e%08lX:enc%lX,ct%lu,fmt%lu", k, (int)(d & 1), (int)((d >> 1) & 1), r, H(e), H(r ? enc : 0), H(r ? content : 0), H(r ? format : 0));
    } else if (op == 18) {
        static const BYTE kPlain[13] = "sw92 secret!";
        static const BYTE kEnt[4] = { 1, 2, 3, 4 }, kEnt2[4] = { 1, 2, 3, 5 };
        DATA_BLOB in = { (DWORD)((c & 1) ? 0 : sizeof(kPlain)), (BYTE *)kPlain }, out = { 0, NULL }, back = { 0, NULL };
        DATA_BLOB ent = { 4, (BYTE *)kEnt }, ent2 = { 4, (BYTE *)((d & 1) ? kEnt2 : kEnt) };
        DWORD fl = CRYPTPROTECT_UI_FORBIDDEN | ((c & 2) ? CRYPTPROTECT_LOCAL_MACHINE : 0);
        int we = (int)((c >> 2) & 1), corrupt = (int)((d >> 1) & 1);
        LPWSTR descr = NULL;
        SetLastError(0);
        r = p_CryptProtectData(&in, (c & 8) ? NULL : L"sw92 descr", we ? &ent : NULL, NULL, NULL, fl, &out);
        e = r ? 0 : GetLastError();
        BOOL u = 9;
        DWORD e2 = 0;
        int same = -1;
        if (r) {
            if (corrupt && out.cbData > 40) out.pbData[out.cbData - 5] ^= 0x41;
            SetLastError(0);
            u = p_CryptUnprotectData(&out, (d & 4) ? NULL : &descr, we ? &ent2 : NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &back);
            e2 = u ? 0 : GetLastError();
            same = u && back.cbData == in.cbData && (!in.cbData || !memcmp(back.pbData, kPlain, in.cbData));
            LocalFree(out.pbData);
        }
        c3_vis(descr, descr ? wcslen(descr) : 0, 1, s1, 40);
        if (descr) LocalFree(descr);
        if (back.pbData) LocalFree(back.pbData);
        snprintf(v, vn, "dpapi:e%d,lm%d,ent%d,nd%d,bad%d,cor%d:%d,e%lu,len%lu:%d,e%lu,rt%d,d%s", in.cbData == 0, (c & 2) != 0, we, (c & 8) != 0, (int)(d & 1), corrupt, r,
                 H(e), H(out.cbData), u, H(e2), same, descr || u == TRUE ? s1 : "-");
    } else {
        static const DWORD kFl[4] = { CRYPTPROTECTMEMORY_SAME_PROCESS, CRYPTPROTECTMEMORY_CROSS_PROCESS, CRYPTPROTECTMEMORY_SAME_LOGON, 7 };
        static const DWORD kLen[4] = { 16, 32, 15, 0 };
        BYTE mem[32], ref[32], hs[32];
        DWORD fl = kFl[c % 4], len = kLen[(c >> 2) % 4], hn = sizeof(hs);
        for (int i = 0; i < 32; i++) mem[i] = ref[i] = (BYTE)(i * 9 + 3);
        SetLastError(0);
        r = p_CryptProtectMemory(mem, len, fl);
        e = r ? 0 : GetLastError();
        int changed = memcmp(mem, ref, sizeof(mem)) != 0;
        SetLastError(0);
        BOOL u = p_CryptUnprotectMemory(mem, len, (d & 1) ? kFl[(c + 1) % 3] : fl);
        DWORD e2 = u ? 0 : GetLastError();
        int rt = memcmp(mem, ref, sizeof(mem)) == 0;
        static const ALG_ID kAlg[4] = { CALG_SHA1, CALG_MD5, CALG_SHA_256, CALG_RC4 };
        ALG_ID alg = kAlg[(d >> 1) % 4];
        memset(hs, 0, sizeof(hs));
        SetLastError(0);
        BOOL h = p_CryptHashCertificate(0, alg, 0, kCertDer, sizeof(kCertDer), (d & 8) ? NULL : hs, &hn);
        DWORD e3 = h ? 0 : GetLastError();
        c3_hex(hs, h && !(d & 8) ? 8 : 0, s1, sizeof(s1));
        snprintf(v, vn, "protmem:f%lu,l%lu,x%d:%d,e%lu,ch%d:%d,e%lu,rt%d:hash%X:%d,e%08lX,n%lu:%s", H(fl), H(len), (int)(d & 1), r, H(e), changed, u, H(e2), rt,
                 (unsigned)alg, h, H(e3), H(hn), s1);
    }
}

static void fuzz_crypt_cert_store(void)
{
    const uint64_t seed = 0x9203CE57C0DE0003ULL;
    HMODULE mc = LoadLibraryA("crypt32.dll");
    int ok;
    LOAD(mc, CertOpenStore); LOAD(mc, CertCloseStore); LOAD(mc, CertCreateCertificateContext); LOAD(mc, CertFreeCertificateContext);
    LOAD(mc, CertDuplicateCertificateContext); LOAD(mc, CertAddEncodedCertificateToStore); LOAD(mc, CertAddCertificateContextToStore);
    LOAD(mc, CertEnumCertificatesInStore); LOAD(mc, CertFindCertificateInStore); LOAD(mc, CertDeleteCertificateFromStore);
    LOAD(mc, CertGetCertificateContextProperty); LOAD(mc, CertSetCertificateContextProperty); LOAD(mc, CertEnumCertificateContextProperties);
    LOAD(mc, CertGetPublicKeyLength); LOAD(mc, CertVerifyTimeValidity); LOAD(mc, CertCompareCertificate); LOAD(mc, CryptBinaryToStringW);
    LOAD(mc, CryptBinaryToStringA); LOAD(mc, CryptStringToBinaryA); LOAD(mc, CryptStringToBinaryW); LOAD(mc, CryptEncodeObjectEx);
    LOAD(mc, CryptDecodeObjectEx); LOAD(mc, CertNameToStrW); LOAD(mc, CertStrToNameW); LOAD(mc, CertGetNameStringW);
    LOAD(mc, CertSerializeCertificateStoreElement); LOAD(mc, CertAddSerializedElementToStore); LOAD(mc, CertSaveStore); LOAD(mc, CryptQueryObject);
    LOAD(mc, CryptProtectData); LOAD(mc, CryptUnprotectData); LOAD(mc, CryptProtectMemory); LOAD(mc, CryptUnprotectMemory); LOAD(mc, CryptHashCertificate);
    ok = p_CertOpenStore && p_CertCloseStore && p_CertCreateCertificateContext && p_CertFreeCertificateContext && p_CertDuplicateCertificateContext &&
         p_CertAddEncodedCertificateToStore && p_CertAddCertificateContextToStore && p_CertEnumCertificatesInStore && p_CertFindCertificateInStore &&
         p_CertDeleteCertificateFromStore && p_CertGetCertificateContextProperty && p_CertSetCertificateContextProperty &&
         p_CertEnumCertificateContextProperties && p_CertGetPublicKeyLength && p_CertVerifyTimeValidity && p_CertCompareCertificate &&
         p_CryptBinaryToStringW && p_CryptBinaryToStringA && p_CryptStringToBinaryA && p_CryptStringToBinaryW && p_CryptEncodeObjectEx &&
         p_CryptDecodeObjectEx && p_CertNameToStrW && p_CertStrToNameW && p_CertGetNameStringW && p_CertSerializeCertificateStoreElement &&
         p_CertAddSerializedElementToStore && p_CertSaveStore && p_CryptQueryObject && p_CryptProtectData && p_CryptUnprotectData &&
         p_CryptProtectMemory && p_CryptUnprotectMemory && p_CryptHashCertificate;
    memset(&C3, 0, sizeof(C3));
    memcpy(kCertB, kCertDer, sizeof(kCertB));
    kCertB[18] = 0xCE;
    if (ok) {
        C3.st[0] = p_CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        C3.st[1] = p_CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        C3.ctx[0] = p_CertCreateCertificateContext(C3_ENC, kCertDer, sizeof(kCertDer));
        C3.ctx[1] = p_CertCreateCertificateContext(C3_ENC, kCertB, sizeof(kCertB));
        if (!C3.st[0] || !C3.st[1] || !C3.ctx[0] || !C3.ctx[1]) ok = 0;
        else p_CertAddEncodedCertificateToStore(C3.st[0], C3_ENC, kCertDer, sizeof(kCertDer), CERT_STORE_ADD_ALWAYS, &C3.ctx[2]);
    }
    run_domain("crypt_cert_store", seed, 20, ok, "nocrypt", c3_step);
    for (int i = 0; i < 3; i++) if (C3.ctx[i]) p_CertFreeCertificateContext(C3.ctx[i]);
    for (int i = 0; i < 2; i++) if (C3.st[i]) p_CertCloseStore(C3.st[i], 0);
}

/* =========================================================================
 * 4. fuzz.comctl_lv_tv_tc: one hidden parent with a report-view list view, a tree view, a tab control, a trackbar, a
 *    progress bar, an up-down with an edit buddy and a header. Tree items are logged as table letters (the table is
 *    kept in sync through TVN_DELETEITEMW), never as HTREEITEM values. The parent traces WM_NOTIFY codes as
 *    "<control letter><-code>" (a list view, b tree view, c tab, ...).
 * ========================================================================= */
static LRESULT (WINAPI *p4_SendMessageW)(HWND, UINT, WPARAM, LPARAM);
static HWND (WINAPI *p4_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
static BOOL (WINAPI *p4_DestroyWindow)(HWND);
static ATOM (WINAPI *p4_RegisterClassExW)(const WNDCLASSEXW *);
static BOOL (WINAPI *p4_UnregisterClassW)(LPCWSTR, HINSTANCE);
static LRESULT (WINAPI *p4_DefWindowProcW)(HWND, UINT, WPARAM, LPARAM);
static int (WINAPI *p4_GetWindowTextW)(HWND, LPWSTR, int);
static BOOL (WINAPI *p_InitCommonControlsEx)(const INITCOMMONCONTROLSEX *);

#define T4_TV 24
static struct {
    HWND par, lv, tv, tc, tb, pb, ud, ed, hd;
    HTREEITEM ti[T4_TV];
    int ntv, lvseq;
    char tr[72];
    size_t tn;
} T4;

#define SM(h, m, w, l) p4_SendMessageW((h), (UINT)(m), (WPARAM)(w), (LPARAM)(l))

static char t4_tvid(HTREEITEM h)
{
    if (!h) return 'n';
    if (h == TVI_ROOT) return 'R';
    if (h == TVI_FIRST) return 'F';
    if (h == TVI_LAST) return 'L';
    if (h == TVI_SORT) return 'S';
    for (int i = 0; i < T4_TV; i++) if (T4.ti[i] == h) return (char)('a' + i);
    return 'x';
}

static LRESULT CALLBACK t4_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NOTIFY && lp) {
        const NMHDR *nh = (const NMHDR *)lp;
        int code = -(int)nh->code;
        if (nh->code == TVN_DELETEITEMW) {
            HTREEITEM gone = ((const NMTREEVIEWW *)lp)->itemOld.hItem;
            for (int i = 0; i < T4_TV; i++) if (T4.ti[i] == gone) T4.ti[i] = NULL;
        }
        if (T4.tn + 8 < sizeof(T4.tr)) {
            int n = snprintf(T4.tr + T4.tn, sizeof(T4.tr) - T4.tn, "%c%d", (char)('a' + (nh->idFrom >= 1 && nh->idFrom <= 8 ? nh->idFrom - 1 : 25)), code);
            if (n > 0) T4.tn += (size_t)n;
        }
        return 0;
    }
    return p4_DefWindowProcW(h, m, wp, lp);
}

static const char *t4_trace(void) { return T4.tn ? T4.tr : "-"; }

static int CALLBACK t4_cmp(LPARAM l1, LPARAM l2, LPARAM how)
{
    if (how == 1) return (int)(l2 - l1);
    if (how == 2) return (int)(l1 % 3) - (int)(l2 % 3);
    return (int)(l1 - l2);
}

/* lParams of the list-view items in index order */
static void t4_lvorder(char *o, size_t on)
{
    int n = (int)SM(T4.lv, LVM_GETITEMCOUNT, 0, 0);
    size_t k = 0;
    for (int i = 0; i < n && k + 4 < on; i++) {
        LVITEMW it;
        memset(&it, 0, sizeof(it));
        it.mask = LVIF_PARAM | LVIF_STATE;
        it.iItem = i;
        it.stateMask = LVIS_SELECTED | LVIS_FOCUSED;
        SM(T4.lv, LVM_GETITEMW, 0, &it);
        k += (size_t)snprintf(o + k, on - k, "%ld%s,", (long)it.lParam, (it.state & LVIS_SELECTED) ? "s" : (it.state & LVIS_FOCUSED) ? "f" : "");
    }
    o[k] = 0;
    if (!k) snprintf(o, on, "-");
}

static void t4_tvitem(HTREEITEM h, char *o, size_t on)
{
    TVITEMW it;
    WCHAR tx[32];
    char ta[32];
    memset(&it, 0, sizeof(it));
    it.mask = TVIF_TEXT | TVIF_STATE | TVIF_CHILDREN | TVIF_PARAM;
    it.hItem = h;
    it.stateMask = 0xFF;
    it.pszText = tx;
    it.cchTextMax = 32;
    tx[0] = 0;
    LRESULT r = SM(T4.tv, TVM_GETITEMW, 0, &it);
    w2a(tx, 31, ta, sizeof(ta));
    snprintf(o, on, "%c:%d,st%X,ch%d,lp%ld,%s", t4_tvid(h), (int)r, it.state, it.cChildren, (long)it.lParam, r ? ta : "-");
}

static HTREEITEM t4_tvpick(uint32_t k)
{
    for (int i = 0; i < T4_TV; i++) { HTREEITEM h = T4.ti[(k + (uint32_t)i) % T4_TV]; if (h) return h; }
    return NULL;
}

static void t4_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    static const WCHAR *const kTxt[8] = { L"alpha", L"Beta", L"gamma", L"ALPHA", L"alp", L"", L"delta item", L"beta" };
    char s1[200], s2[200];
    WCHAR buf[80];
    LRESULT r = -77;
    T4.tn = 0;
    T4.tr[0] = 0;
    if (op == 0) {
        LVCOLUMNW col;
        memset(&col, 0, sizeof(col));
        col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_FMT | ((c & 1) ? LVCF_SUBITEM : 0);
        col.fmt = (int)(c >> 1) % 3; /* LEFT/RIGHT/CENTER */
        col.cx = (int)(d % 200) - 10;
        col.pszText = (LPWSTR)kTxt[b % 8];
        col.iSubItem = (int)(b % 4);
        r = SM(T4.lv, LVM_INSERTCOLUMNW, (int)(a % 6) - 1, &col);
        HWND hh = (HWND)SM(T4.lv, LVM_GETHEADER, 0, 0);
        LRESULT w = SM(T4.lv, LVM_GETCOLUMNWIDTH, r >= 0 ? r : 0, 0);
        snprintf(v, vn, "lvcol:at%d,cx%d,f%d:%ld:w%ld,hdr%ld:%s", (int)(a % 6) - 1, col.cx, col.fmt, (long)r, (long)w, (long)(hh ? SM(hh, HDM_GETITEMCOUNT, 0, 0) : -1),
                 t4_trace());
    } else if (op == 1) {
        LVITEMW it;
        memset(&it, 0, sizeof(it));
        it.mask = LVIF_TEXT | LVIF_PARAM | ((c & 1) ? LVIF_STATE : 0);
        it.iItem = (c & 2) ? 0x7FFF : (int)(a % 8) - 1;
        it.pszText = (LPWSTR)kTxt[b % 8];
        it.lParam = ++T4.lvseq;
        it.state = LVIS_SELECTED;
        it.stateMask = LVIS_SELECTED;
        r = SM(T4.lv, LVM_INSERTITEMW, 0, &it);
        t4_lvorder(s1, sizeof(s1));
        snprintf(v, vn, "lvins:at%d,t%u,st%d:%ld:n%ld:%s:%s", it.iItem, b % 8, (int)(c & 1), (long)r, (long)SM(T4.lv, LVM_GETITEMCOUNT, 0, 0), s1, t4_trace());
    } else if (op == 2) {
        LVITEMW it;
        int k = (int)(c % 3);
        memset(&it, 0, sizeof(it));
        it.iItem = (int)(a % 10) - 1;
        it.iSubItem = (int)(b % 3);
        if (k == 0) { it.mask = LVIF_TEXT; it.pszText = (LPWSTR)kTxt[d % 8]; r = SM(T4.lv, LVM_SETITEMW, 0, &it); }
        else if (k == 1) { it.pszText = (LPWSTR)kTxt[d % 8]; r = SM(T4.lv, LVM_SETITEMTEXTW, it.iItem, &it); }
        else { it.mask = LVIF_PARAM; it.lParam = 100 + (LPARAM)(d % 50); r = SM(T4.lv, LVM_SETITEMW, 0, &it); }
        t4_lvorder(s1, sizeof(s1));
        snprintf(v, vn, "lvset:k%d,i%d,s%d,t%u:%ld:%s:%s", k, it.iItem, it.iSubItem, d % 8, (long)r, s1, t4_trace());
    } else if (op == 3) {
        static const int kCap[4] = { 0, 3, 64, 1 };
        LVITEMW it;
        memset(&it, 0, sizeof(it));
        wmemset(buf, L'#', 80);
        it.mask = LVIF_TEXT | LVIF_PARAM | LVIF_STATE;
        it.iItem = (int)(a % 10) - 1;
        it.iSubItem = (int)(b % 3);
        it.pszText = buf;
        it.cchTextMax = kCap[c % 4];
        it.stateMask = 0xFFFF;
        r = SM(T4.lv, LVM_GETITEMW, 0, &it);
        w2a(it.pszText == buf ? buf : L"<moved>", it.cchTextMax > 0 ? (size_t)it.cchTextMax : 1, s1, sizeof(s1));
        LRESULT tl = SM(T4.lv, LVM_GETITEMTEXTW, it.iItem, &it);
        snprintf(v, vn, "lvget:i%d,s%d,cap%d:%ld:lp%ld,st%X,%s:gt%ld", it.iItem, it.iSubItem, kCap[c % 4], (long)r, (long)it.lParam, it.state, s1, (long)tl);
    } else if (op == 4) {
        int all = (c & 3) == 3;
        int i = (int)(a % 10) - 1;
        r = all ? SM(T4.lv, LVM_DELETEALLITEMS, 0, 0) : SM(T4.lv, LVM_DELETEITEM, i, 0);
        t4_lvorder(s1, sizeof(s1));
        snprintf(v, vn, "lvdel:all%d,i%d:%ld:%s:%s", all, i, (long)r, s1, t4_trace());
    } else if (op == 5) {
        static const UINT kSt[4] = { LVIS_SELECTED, LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED, LVIS_CUT };
        LVITEMW it;
        memset(&it, 0, sizeof(it));
        it.stateMask = kSt[c % 4];
        it.state = (d & 1) ? it.stateMask : 0;
        int i = (int)(a % 9) - 1;
        r = SM(T4.lv, LVM_SETITEMSTATE, i, &it);
        LRESULT sel = SM(T4.lv, LVM_GETSELECTEDCOUNT, 0, 0), mark = SM(T4.lv, LVM_GETSELECTIONMARK, 0, 0);
        t4_lvorder(s1, sizeof(s1));
        snprintf(v, vn, "lvstate:i%d,m%X,s%X:%ld:sel%ld,mark%ld:%s:%s", i, it.stateMask, it.state, (long)r, (long)sel, (long)mark, s1, t4_trace());
    } else if (op == 6) {
        static const UINT kFl[7] = { LVNI_ALL, LVNI_SELECTED, LVNI_FOCUSED, LVNI_BELOW, LVNI_ABOVE, LVNI_CUT, LVNI_SELECTED | LVNI_FOCUSED };
        int start = (int)(a % 9) - 1;
        UINT fl = kFl[c % 7];
        size_t k = 0;
        int cur = start;
        for (int g = 0; g < 12 && k + 5 < sizeof(s1); g++) {
            LRESULT nx = SM(T4.lv, LVM_GETNEXTITEM, cur, fl);
            k += (size_t)snprintf(s1 + k, sizeof(s1) - k, "%ld,", (long)nx);
            if (nx < 0 || nx == cur) break;
            cur = (int)nx;
        }
        s1[k] = 0;
        snprintf(v, vn, "lvnext:s%d,f%X:%s", start, fl, s1);
    } else if (op == 7) {
        static const UINT kFl[5] = { LVFI_STRING, LVFI_PARTIAL | LVFI_STRING, LVFI_STRING | LVFI_WRAP, LVFI_PARAM, LVFI_PARTIAL | LVFI_WRAP | LVFI_STRING };
        LVFINDINFOW fi;
        memset(&fi, 0, sizeof(fi));
        fi.flags = kFl[c % 5];
        fi.psz = kTxt[b % 8];
        fi.lParam = (LPARAM)(d % 12);
        int start = (int)(a % 9) - 1;
        r = SM(T4.lv, LVM_FINDITEMW, start, &fi);
        snprintf(v, vn, "lvfind:s%d,f%X,t%u,lp%ld:%ld", start, fi.flags, b % 8, (long)fi.lParam, (long)r);
    } else if (op == 8) {
        int how = (int)(c % 3), ex = (int)((c >> 2) & 1);
        r = SM(T4.lv, ex ? LVM_SORTITEMSEX : LVM_SORTITEMS, how, t4_cmp);
        t4_lvorder(s1, sizeof(s1));
        snprintf(v, vn, "lvsort:h%d,ex%d:%ld:%s:%s", how, ex, (long)r, s1, t4_trace());
    } else if (op == 9) {
        static const int kW[5] = { LVSCW_AUTOSIZE, LVSCW_AUTOSIZE_USEHEADER, 0, 50, -7 };
        int col = (int)(a % 4), k = (int)(c % 3);
        RECT rc = { LVIR_BOUNDS, 0, 0, 0 };
        if (k == 0) r = SM(T4.lv, LVM_SETCOLUMNWIDTH, col, kW[d % 5]);
        else if (k == 1) r = SM(T4.lv, LVM_SETVIEW, (int)(d % 6), 0);
        else { rc.left = (int)(d % 4); r = SM(T4.lv, LVM_GETITEMRECT, (int)(a % 4), &rc); }
        LRESULT w = SM(T4.lv, LVM_GETCOLUMNWIDTH, col, 0), view = SM(T4.lv, LVM_GETVIEW, 0, 0);
        snprintf(v, vn, "lvgeo:k%d,c%d,%lu:%ld:w%ld,view%ld:rc%ld,%ld,%ld,%ld", k, col, H(d % 6), (long)r, (long)w, (long)view, (long)rc.left, (long)rc.top, (long)rc.right,
                 (long)rc.bottom);
    } else if (op == 10) {
        static const int kAfter[4] = { 0, 1, 2, 3 };
        TVINSERTSTRUCTW is;
        int slot = -1;
        for (int i = 0; i < T4_TV; i++) if (!T4.ti[i]) { slot = i; break; }
        memset(&is, 0, sizeof(is));
        is.hParent = (c & 3) == 0 ? TVI_ROOT : t4_tvpick(a);
        if (!is.hParent) is.hParent = TVI_ROOT;
        switch (kAfter[(c >> 2) % 4]) {
        case 0: is.hInsertAfter = TVI_FIRST; break;
        case 1: is.hInsertAfter = TVI_LAST; break;
        case 2: is.hInsertAfter = TVI_SORT; break;
        default: is.hInsertAfter = t4_tvpick(b); if (!is.hInsertAfter) is.hInsertAfter = TVI_LAST; break;
        }
        is.item.mask = TVIF_TEXT | TVIF_PARAM | ((d & 1) ? TVIF_CHILDREN : 0);
        is.item.pszText = (LPWSTR)kTxt[d % 8];
        is.item.lParam = (LPARAM)(d % 1000);
        is.item.cChildren = 1;
        char pid = t4_tvid(is.hParent), aid = t4_tvid(is.hInsertAfter);
        HTREEITEM h = slot >= 0 ? (HTREEITEM)SM(T4.tv, TVM_INSERTITEMW, 0, &is) : NULL;
        if (h) T4.ti[slot] = h;
        snprintf(v, vn, "tvins:p%c,a%c,t%u:%c:n%ld:%s", pid, aid, d % 8, t4_tvid(h), (long)SM(T4.tv, TVM_GETCOUNT, 0, 0), t4_trace());
    } else if (op == 11) {
        int k = (int)(c % 4);
        HTREEITEM h = t4_tvpick(a);
        if (k == 1 && h) {
            TVITEMW it;
            memset(&it, 0, sizeof(it));
            it.mask = TVIF_TEXT | TVIF_STATE;
            it.hItem = h;
            it.pszText = (LPWSTR)kTxt[d % 8];
            it.state = (d & 8) ? TVIS_BOLD : 0;
            it.stateMask = TVIS_BOLD;
            r = SM(T4.tv, TVM_SETITEMW, 0, &it);
        } else if (k == 2) r = SM(T4.tv, TVM_SORTCHILDREN, (d & 1), h ? h : TVI_ROOT);
        else if (k == 3) r = SM(T4.tv, TVM_SETINDENT, (int)(d % 40), 0);
        t4_tvitem(h, s1, sizeof(s1));
        snprintf(v, vn, "tvitem:k%d:%ld:%s:st%lX:ind%ld,n%ld", k, (long)r, s1, H(h ? SM(T4.tv, TVM_GETITEMSTATE, h, 0xFF) : 0), (long)SM(T4.tv, TVM_GETINDENT, 0, 0),
                 (long)SM(T4.tv, TVM_GETCOUNT, 0, 0));
    } else if (op == 12) {
        static const UINT kGn[11] = { TVGN_ROOT, TVGN_NEXT, TVGN_PREVIOUS, TVGN_PARENT, TVGN_CHILD, TVGN_CARET, TVGN_FIRSTVISIBLE, TVGN_NEXTVISIBLE,
                                      TVGN_PREVIOUSVISIBLE, TVGN_DROPHILITE, TVGN_LASTVISIBLE };
        HTREEITEM h = t4_tvpick(a);
        size_t k = 0;
        for (int i = 0; i < 11 && k + 2 < sizeof(s1); i++) s1[k++] = t4_tvid((HTREEITEM)SM(T4.tv, TVM_GETNEXTITEM, kGn[i], h));
        s1[k] = 0;
        snprintf(v, vn, "tvnext:%c:%s", t4_tvid(h), s1);
    } else if (op == 13) {
        static const UINT kE[5] = { TVE_EXPAND, TVE_COLLAPSE, TVE_TOGGLE, TVE_COLLAPSE | TVE_COLLAPSERESET, TVE_EXPAND | TVE_EXPANDPARTIAL };
        HTREEITEM h = (c & 15) == 15 ? NULL : t4_tvpick(a);
        UINT e = kE[(c >> 4) % 5];
        r = SM(T4.tv, TVM_EXPAND, e, h);
        t4_tvitem(h, s1, sizeof(s1));
        snprintf(v, vn, "tvexpand:e%X:%ld:%s:%s", e, (long)r, s1, t4_trace());
    } else if (op == 14) {
        static const UINT kSel[3] = { TVGN_CARET, TVGN_DROPHILITE, TVGN_FIRSTVISIBLE };
        HTREEITEM h = (d & 7) == 7 ? NULL : t4_tvpick(a);
        UINT how = kSel[c % 3];
        r = SM(T4.tv, TVM_SELECTITEM, how, h);
        char car = t4_tvid((HTREEITEM)SM(T4.tv, TVM_GETNEXTITEM, TVGN_CARET, 0));
        snprintf(v, vn, "tvsel:%c,g%u:%ld:caret%c:%s", t4_tvid(h), how, (long)r, car, t4_trace());
    } else if (op == 15) {
        int all = (c & 7) == 7;
        HTREEITEM h = all ? TVI_ROOT : t4_tvpick(a);
        char hid = t4_tvid(h); /* the table entry is cleared by TVN_DELETEITEMW */
        r = SM(T4.tv, TVM_DELETEITEM, 0, h);
        int live = 0;
        for (int i = 0; i < T4_TV; i++) live += T4.ti[i] != NULL;
        snprintf(v, vn, "tvdel:%c:%ld:n%ld,live%d:%s", hid, (long)r, (long)SM(T4.tv, TVM_GETCOUNT, 0, 0), live, t4_trace());
    } else if (op == 16) {
        int k = (int)(c % 4), i = (int)(a % 7) - 1;
        if (k <= 1) {
            TCITEMW it;
            memset(&it, 0, sizeof(it));
            it.mask = TCIF_TEXT | TCIF_PARAM;
            it.pszText = (LPWSTR)kTxt[b % 8];
            it.lParam = (LPARAM)(d % 100);
            r = SM(T4.tc, TCM_INSERTITEMW, (c & 4) ? 99 : i, &it);
        } else if (k == 2) r = SM(T4.tc, TCM_DELETEITEM, i, 0);
        else r = SM(T4.tc, TCM_DELETEALLITEMS, 0, 0);
        snprintf(v, vn, "tcitem:k%d,i%d:%ld:n%ld,cur%ld,rows%ld:%s", k, (c & 4) && k <= 1 ? 99 : i, (long)r, (long)SM(T4.tc, TCM_GETITEMCOUNT, 0, 0),
                 (long)SM(T4.tc, TCM_GETCURSEL, 0, 0), (long)SM(T4.tc, TCM_GETROWCOUNT, 0, 0), t4_trace());
    } else if (op == 17) {
        int k = (int)(c % 5), i = (int)(a % 7) - 1;
        TCITEMW it;
        memset(&it, 0, sizeof(it));
        wmemset(buf, L'#', 80);
        if (k == 0) r = SM(T4.tc, TCM_SETCURSEL, i, 0);
        else if (k == 1) { SM(T4.tc, TCM_SETCURFOCUS, i, 0); r = SM(T4.tc, TCM_GETCURFOCUS, 0, 0); }
        else if (k == 2) r = SM(T4.tc, TCM_HIGHLIGHTITEM, i, (d & 1));
        else if (k == 3) { it.mask = TCIF_TEXT; it.pszText = (LPWSTR)kTxt[d % 8]; r = SM(T4.tc, TCM_SETITEMW, i, &it); }
        else r = SM(T4.tc, TCM_DESELECTALL, (d & 1), 0);
        memset(&it, 0, sizeof(it));
        it.mask = TCIF_TEXT | TCIF_PARAM | TCIF_STATE;
        it.pszText = buf;
        it.cchTextMax = (d & 2) ? 3 : 80;
        it.dwStateMask = TCIS_BUTTONPRESSED | TCIS_HIGHLIGHTED;
        LRESULT g = SM(T4.tc, TCM_GETITEMW, i, &it);
        w2a(it.pszText == buf ? buf : L"<moved>", (size_t)it.cchTextMax, s1, sizeof(s1));
        snprintf(v, vn, "tcsel:k%d,i%d:%ld:cur%ld:get%ld,st%lX,lp%ld,%s:%s", k, i, (long)r, (long)SM(T4.tc, TCM_GETCURSEL, 0, 0), (long)g, H(it.dwState), (long)it.lParam,
                 g ? s1 : "-", t4_trace());
    } else if (op == 18) {
        RECT rc = { 10, 20, 210, 170 }, ir = { 0, 0, 0, 0 };
        int k = (int)(c % 3);
        if (k == 0) r = SM(T4.tc, TCM_ADJUSTRECT, (d & 1), &rc);
        else if (k == 1) r = SM(T4.tc, TCM_SETITEMSIZE, 0, MAKELPARAM(20 + d % 80, 10 + (d >> 8) % 30));
        else r = SM(T4.tc, TCM_SETMINTABWIDTH, 0, (int)(d % 120) - 1);
        LRESULT g = SM(T4.tc, TCM_GETITEMRECT, (int)(a % 4), &ir);
        snprintf(v, vn, "tcgeo:k%d,%lu:%ld(%d,%d):rc%ld,%ld,%ld,%ld:ir%ld:%ld,%ld,%ld,%ld", k, H(d & 1), (long)r, (short)LOWORD(r), (short)HIWORD(r), (long)rc.left,
                 (long)rc.top, (long)rc.right, (long)rc.bottom, (long)g, (long)ir.left, (long)ir.top, (long)ir.right, (long)ir.bottom);
    } else if (op == 19) {
        int k = (int)(c % 6);
        int lo = (int)(a % 50) - 10, hi = lo + (int)(b % 120) - 20, pos = (int)(d % 200) - 40;
        if (k == 0) r = SM(T4.tb, TBM_SETRANGE, TRUE, MAKELPARAM(lo, hi));
        else if (k == 1) { SM(T4.tb, TBM_SETRANGEMIN, FALSE, lo); r = SM(T4.tb, TBM_SETRANGEMAX, TRUE, hi); }
        else if (k == 2) r = SM(T4.tb, TBM_SETPOS, TRUE, pos);
        else if (k == 3) r = SM(T4.tb, TBM_SETSEL, TRUE, MAKELPARAM(lo, hi));
        else if (k == 4) r = SM(T4.tb, TBM_SETTICFREQ, (int)(d % 25), 0);
        else { r = SM(T4.tb, TBM_SETPAGESIZE, 0, (int)(d % 30)); SM(T4.tb, TBM_SETLINESIZE, 0, (int)(d % 7)); }
        snprintf(v, vn, "trackbar:k%d,%d,%d,%d:%ld:rng%ld..%ld,pos%ld,sel%ld..%ld,tics%ld,pg%ld,ln%ld:%s", k, lo, hi, pos, (long)r, (long)SM(T4.tb, TBM_GETRANGEMIN, 0, 0),
                 (long)SM(T4.tb, TBM_GETRANGEMAX, 0, 0), (long)SM(T4.tb, TBM_GETPOS, 0, 0), (long)SM(T4.tb, TBM_GETSELSTART, 0, 0), (long)SM(T4.tb, TBM_GETSELEND, 0, 0),
                 (long)SM(T4.tb, TBM_GETNUMTICS, 0, 0), (long)SM(T4.tb, TBM_GETPAGESIZE, 0, 0), (long)SM(T4.tb, TBM_GETLINESIZE, 0, 0), t4_trace());
    } else if (op == 20) {
        PBRANGE pr = { -77, -77 };
        int k = (int)(c % 6);
        int lo = (int)(a % 60) - 20, hi = lo + (int)(b % 150) - 30, x = (int)(d % 300) - 60;
        if (k == 0) r = SM(T4.pb, PBM_SETRANGE32, lo, hi);
        else if (k == 1) r = SM(T4.pb, PBM_SETRANGE, 0, MAKELPARAM(lo, hi));
        else if (k == 2) r = SM(T4.pb, PBM_SETPOS, x, 0);
        else if (k == 3) r = SM(T4.pb, PBM_DELTAPOS, x, 0);
        else if (k == 4) r = SM(T4.pb, PBM_SETSTEP, x % 40, 0);
        else r = SM(T4.pb, PBM_STEPIT, 0, 0);
        LRESULT lo2 = SM(T4.pb, PBM_GETRANGE, TRUE, &pr);
        snprintf(v, vn, "progress:k%d,%d,%d,%d:%ld(%d,%d):rng%ld,%d..%d,pos%ld", k, lo, hi, x, (long)r, (short)LOWORD(r), (short)HIWORD(r), (long)lo2, pr.iLow, pr.iHigh,
                 (long)SM(T4.pb, PBM_GETPOS, 0, 0));
    } else if (op == 21) {
        int k = (int)(c % 6), lo = (int)(a % 200) - 100, hi = (int)(b % 400) - 100, x = (int)(d % 500) - 200;
        BOOL err = 7;
        UDACCEL acc[2] = { { 0, 1 }, { 2, 5 } }, ga[3];
        memset(ga, 0, sizeof(ga));
        if (k == 0) r = SM(T4.ud, UDM_SETRANGE32, lo, hi);
        else if (k == 1) r = SM(T4.ud, UDM_SETPOS32, 0, x);
        else if (k == 2) r = SM(T4.ud, UDM_SETPOS, 0, MAKELPARAM(x, 0));
        else if (k == 3) r = SM(T4.ud, UDM_SETBASE, (d & 1) ? 16 : (d & 2) ? 3 : 10, 0);
        else if (k == 4) r = SM(T4.ud, UDM_SETACCEL, 1 + (d & 1), acc);
        else r = SM(T4.ud, UDM_SETRANGE, 0, MAKELPARAM(hi, lo));
        LRESULT p32 = SM(T4.ud, UDM_GETPOS32, 0, &err);
        int rlo = -77, rhi = -77;
        SM(T4.ud, UDM_GETRANGE32, &rlo, &rhi);
        LRESULT na = SM(T4.ud, UDM_GETACCEL, 3, ga);
        int tl = p4_GetWindowTextW(T4.ed, buf, 40);
        w2a(buf, tl > 0 ? (size_t)tl : 0, s1, sizeof(s1));
        snprintf(v, vn, "updown:k%d,%d,%d,%d:%ld:pos%ld,err%d:rng%d..%d:base%ld:acc%ld,%u/%u:ed%s", k, lo, hi, x, (long)r, (long)p32, err, rlo, rhi,
                 (long)SM(T4.ud, UDM_GETBASE, 0, 0), (long)na, ga[0].nInc, ga[1].nInc, s1);
    } else {
        int k = (int)(c % 6), i = (int)(a % 6) - 1;
        HDITEMW hi;
        int ord[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
        memset(&hi, 0, sizeof(hi));
        if (k <= 1) {
            hi.mask = HDI_TEXT | HDI_WIDTH | HDI_LPARAM | HDI_FORMAT;
            hi.cxy = (int)(d % 150);
            hi.pszText = (LPWSTR)kTxt[b % 8];
            hi.fmt = HDF_STRING | ((d & 1) ? HDF_RIGHT : HDF_LEFT);
            hi.lParam = (LPARAM)(d % 77);
            r = SM(T4.hd, HDM_INSERTITEMW, (c & 8) ? 50 : i, &hi);
        } else if (k == 2) r = SM(T4.hd, HDM_DELETEITEM, i, 0);
        else if (k == 3) {
            int n = (int)SM(T4.hd, HDM_GETITEMCOUNT, 0, 0);
            int cnt = (d & 1) ? n : n + 1;
            for (int j = 0; j < 8; j++) ord[j] = (d & 2) ? (n - 1 - j) : j;
            if (d & 4) ord[0] = ord[1 < n ? 1 : 0];
            r = SM(T4.hd, HDM_SETORDERARRAY, cnt > 8 ? 8 : cnt, ord);
        } else if (k == 4) {
            hi.mask = HDI_WIDTH | HDI_TEXT;
            hi.cxy = (int)(d % 90) - 5;
            hi.pszText = (LPWSTR)kTxt[d % 8];
            r = SM(T4.hd, HDM_SETITEMW, i, &hi);
        } else {
            RECT rc = { 0, 0, 300, 200 };
            WINDOWPOS wp;
            HDLAYOUT lay = { &rc, &wp };
            memset(&wp, 0, sizeof(wp));
            r = SM(T4.hd, HDM_LAYOUT, 0, &lay);
            snprintf(s2, sizeof(s2), "rc%ld,%ld,%ld,%ld:wp%d,%d,%d,%d", (long)rc.left, (long)rc.top, (long)rc.right, (long)rc.bottom, wp.x, wp.y, wp.cx, wp.cy);
        }
        int n = (int)SM(T4.hd, HDM_GETITEMCOUNT, 0, 0);
        int got[8] = { -1, -1, -1, -1, -1, -1, -1, -1 };
        LRESULT go = SM(T4.hd, HDM_GETORDERARRAY, n < 8 ? n : 8, got);
        size_t q = 0;
        for (int j = 0; j < n && j < 8 && q + 4 < sizeof(s1); j++) q += (size_t)snprintf(s1 + q, sizeof(s1) - q, "%d,", got[j]);
        s1[q] = 0;
        memset(&hi, 0, sizeof(hi));
        wmemset(buf, L'#', 80);
        hi.mask = HDI_TEXT | HDI_WIDTH | HDI_ORDER | HDI_LPARAM;
        hi.pszText = buf;
        hi.cchTextMax = 80;
        LRESULT g = SM(T4.hd, HDM_GETITEMW, 0, &hi);
        char t0[40];
        w2a(buf, 30, t0, sizeof(t0));
        snprintf(v, vn, "header:k%d,i%d:%ld:n%d,ord%ld:%s:o2i%ld:get%ld,w%d,o%d,lp%ld,%s%s%s", k, i, (long)r, n, (long)go, q ? s1 : "-",
                 (long)SM(T4.hd, HDM_ORDERTOINDEX, 0, 0), (long)g, hi.cxy, hi.iOrder, (long)hi.lParam, g ? t0 : "-", k == 5 ? ":" : "", k == 5 ? s2 : "");
    }
}

static void fuzz_comctl_lv_tv_tc(void)
{
    const uint64_t seed = 0x9204C0C7111C0004ULL;
    HMODULE mu = LoadLibraryA("user32.dll"), mc = LoadLibraryA("comctl32.dll");
    HINSTANCE hi = GetModuleHandleW(NULL);
    int ok, wc = 0;
    char stage[48] = "noapi";
    FARPROC fp;
#define LOAD4(mod, fn) do { fp = (mod) ? GetProcAddress((mod), #fn) : NULL; memcpy(&p4_##fn, &fp, sizeof(fp)); } while (0)
    LOAD4(mu, SendMessageW); LOAD4(mu, CreateWindowExW); LOAD4(mu, DestroyWindow); LOAD4(mu, RegisterClassExW); LOAD4(mu, UnregisterClassW);
    LOAD4(mu, DefWindowProcW); LOAD4(mu, GetWindowTextW);
#undef LOAD4
    LOAD(mc, InitCommonControlsEx);
    ok = p4_SendMessageW && p4_CreateWindowExW && p4_DestroyWindow && p4_RegisterClassExW && p4_UnregisterClassW && p4_DefWindowProcW && p4_GetWindowTextW &&
         p_InitCommonControlsEx;
    memset(&T4, 0, sizeof(T4));
    if (ok) {
        INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_TREEVIEW_CLASSES | ICC_TAB_CLASSES | ICC_BAR_CLASSES | ICC_PROGRESS_CLASS |
                                                  ICC_UPDOWN_CLASS };
        WNDCLASSEXW w;
        BOOL ic = p_InitCommonControlsEx(&icc);
        memset(&w, 0, sizeof(w));
        w.cbSize = sizeof(w);
        w.lpfnWndProc = t4_proc;
        w.hInstance = hi;
        w.lpszClassName = L"SW92P4";
        wc = p4_RegisterClassExW(&w) != 0;
        T4.par = wc ? p4_CreateWindowExW(0, L"SW92P4", L"sw92", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, 0, 0, 640, 480, NULL, NULL, hi, NULL) : NULL;
        if (T4.par) {
            const DWORD ch = WS_CHILD | WS_VISIBLE;
            T4.lv = p4_CreateWindowExW(0, WC_LISTVIEWW, NULL, ch | LVS_REPORT | LVS_SHOWSELALWAYS, 0, 0, 300, 200, T4.par, (HMENU)1, hi, NULL);
            T4.tv = p4_CreateWindowExW(0, WC_TREEVIEWW, NULL, ch | TVS_HASBUTTONS | TVS_HASLINES | TVS_LINESATROOT | TVS_NOTOOLTIPS, 300, 0, 200, 200, T4.par,
                                       (HMENU)2, hi, NULL);
            T4.tc = p4_CreateWindowExW(0, WC_TABCONTROLW, NULL, ch, 0, 200, 300, 120, T4.par, (HMENU)3, hi, NULL);
            T4.tb = p4_CreateWindowExW(0, TRACKBAR_CLASSW, NULL, ch | TBS_AUTOTICKS | TBS_ENABLESELRANGE, 300, 200, 200, 30, T4.par, (HMENU)4, hi, NULL);
            T4.pb = p4_CreateWindowExW(0, PROGRESS_CLASSW, NULL, ch, 300, 240, 200, 20, T4.par, (HMENU)5, hi, NULL);
            T4.ed = p4_CreateWindowExW(0, L"Edit", L"0", ch | ES_LEFT, 300, 270, 80, 20, T4.par, (HMENU)8, hi, NULL);
            T4.ud = p4_CreateWindowExW(0, UPDOWN_CLASSW, NULL, ch | UDS_SETBUDDYINT | UDS_NOTHOUSANDS | UDS_ALIGNRIGHT | UDS_ARROWKEYS, 0, 0, 0, 0, T4.par,
                                       (HMENU)6, hi, NULL);
            T4.hd = p4_CreateWindowExW(0, WC_HEADERW, NULL, ch | HDS_HORZ | HDS_DRAGDROP, 0, 330, 300, 24, T4.par, (HMENU)7, hi, NULL);
            if (T4.ud && T4.ed) SM(T4.ud, UDM_SETBUDDY, T4.ed, 0);
        }
        if (!T4.lv || !T4.tv || !T4.tc || !T4.tb || !T4.pb || !T4.ud || !T4.ed || !T4.hd) {
            ok = 0;
            snprintf(stage, sizeof(stage), "noctl:%d%d%d%d%d%d%d%d,i%d", T4.par != NULL, T4.lv != NULL, T4.tv != NULL, T4.tc != NULL, T4.tb != NULL, T4.pb != NULL,
                     T4.ud != NULL, T4.hd != NULL, ic);
        }
    }
    run_domain("comctl_lv_tv_tc", seed, 23, ok, stage, t4_step);
    if (T4.par) p4_DestroyWindow(T4.par);
    if (wc) p4_UnregisterClassW(L"SW92P4", hi);
}

/* =========================================================================
 * 5. fuzz.crt_stdio_fmt: every step picks one runtime (d & 1: 0 ucrtbase.dll, 1 msvcrt.dll) and only calls that DLL's
 *    exports; the pack's own CRT is never measured. Both get a no-op invalid-parameter handler, so misuse returns
 *    EINVAL instead of terminating. Each runtime owns one FILE on its own temp file (path never logged); the file's raw
 *    bytes are read back through kernel32 after fflush. Doubles are logged as bit patterns, %p only with fixed values.
 * ========================================================================= */
typedef void (__cdecl *SW5_IPH)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned int, uintptr_t);

static struct SW5_CRT {
    HMODULE m;
    const char *tag;
    int *(__cdecl *errno_)(void);
    SW5_IPH (__cdecl *set_iph)(SW5_IPH);
    SW5_IPH old_iph;
    /* ucrtbase */
    int (__cdecl *vsprintf_c)(unsigned long long, char *, size_t, const char *, void *, va_list);
    int (__cdecl *vswprintf_c)(unsigned long long, wchar_t *, size_t, const wchar_t *, void *, va_list);
    int (__cdecl *vsscanf_c)(unsigned long long, const char *, size_t, const char *, void *, va_list);
    int (__cdecl *vswscanf_c)(unsigned long long, const wchar_t *, size_t, const wchar_t *, void *, va_list);
    /* msvcrt */
    int (__cdecl *snprintf_)(char *, size_t, const char *, ...);
    int (__cdecl *scprintf_)(const char *, ...);
    int (__cdecl *snwprintf_)(wchar_t *, size_t, const wchar_t *, ...);
    int (__cdecl *sscanf_)(const char *, const char *, ...);
    int (__cdecl *swscanf_)(const wchar_t *, const wchar_t *, ...);
    /* both */
    FILE *(__cdecl *fopen_)(const char *, const char *);
    FILE *(__cdecl *freopen_)(const char *, const char *, FILE *);
    int (__cdecl *fclose_)(FILE *);
    size_t (__cdecl *fread_)(void *, size_t, size_t, FILE *);
    size_t (__cdecl *fwrite_)(const void *, size_t, size_t, FILE *);
    int (__cdecl *fseek_)(FILE *, long, int);
    long (__cdecl *ftell_)(FILE *);
    int (__cdecl *fseeki64_)(FILE *, long long, int);
    long long (__cdecl *ftelli64_)(FILE *);
    int (__cdecl *ungetc_)(int, FILE *);
    int (__cdecl *fgetc_)(FILE *);
    char *(__cdecl *fgets_)(char *, int, FILE *);
    int (__cdecl *fputs_)(const char *, FILE *);
    int (__cdecl *fgetpos_)(FILE *, long long *);
    int (__cdecl *fsetpos_)(FILE *, const long long *);
    int (__cdecl *fflush_)(FILE *);
    int (__cdecl *setvbuf_)(FILE *, char *, int, size_t);
    int (__cdecl *feof_)(FILE *);
    int (__cdecl *ferror_)(FILE *);
    void (__cdecl *clearerr_)(FILE *);
    int (__cdecl *fileno_)(FILE *);
    int (__cdecl *setmode_)(int, int);
    double (__cdecl *strtod_)(const char *, char **);
    double (__cdecl *wcstod_)(const wchar_t *, wchar_t **);
    long long (__cdecl *strtoll_)(const char *, char **, int);
    unsigned long long (__cdecl *strtoull_)(const char *, char **, int);
    long (__cdecl *strtol_)(const char *, char **, int);
    unsigned long (__cdecl *strtoul_)(const char *, char **, int);
    FILE *f;
    int fmode;
    char path[MAX_PATH + 32];
    char vbuf[600];
} K5[2];

static void __cdecl k5_iph(const wchar_t *e, const wchar_t *f, const wchar_t *file, unsigned int line, uintptr_t r)
{
    (void)e; (void)f; (void)file; (void)line; (void)r;
}

static int k5_errno(struct SW5_CRT *k) { return k->errno_ ? *k->errno_() : -1; }
static void k5_errno0(struct SW5_CRT *k) { if (k->errno_) *k->errno_() = 0; }

/* ucrtbase __stdio_common_* entry points take a va_list; these shims build it. */
static int k5_usprintf(struct SW5_CRT *k, unsigned long long o, char *b, size_t n, const char *f, ...)
{
    va_list ap;
    va_start(ap, f);
    int r = k->vsprintf_c(o, b, n, f, NULL, ap);
    va_end(ap);
    return r;
}
static int k5_uswprintf(struct SW5_CRT *k, unsigned long long o, wchar_t *b, size_t n, const wchar_t *f, ...)
{
    va_list ap;
    va_start(ap, f);
    int r = k->vswprintf_c(o, b, n, f, NULL, ap);
    va_end(ap);
    return r;
}
static int k5_usscanf(struct SW5_CRT *k, unsigned long long o, const char *s, const char *f, ...)
{
    va_list ap;
    va_start(ap, f);
    int r = k->vsscanf_c(o, s, (size_t)-1, f, NULL, ap);
    va_end(ap);
    return r;
}
static int k5_uswscanf(struct SW5_CRT *k, unsigned long long o, const wchar_t *s, const wchar_t *f, ...)
{
    va_list ap;
    va_start(ap, f);
    int r = k->vswscanf_c(o, s, (size_t)-1, f, NULL, ap);
    va_end(ap);
    return r;
}

static void k5_dbits(double x, char *o, size_t on) { hex64(&x, o, on); }

/* NUL as '~', untouched filler '#' kept, CR '<', LF '|', others ASCII or '?' */
static void k5_buf(const void *p, size_t n, int wide, char *o, size_t on)
{
    size_t i = 0;
    for (; i < n && i + 1 < on; i++) {
        unsigned ch = wide ? ((const wchar_t *)p)[i] : ((const unsigned char *)p)[i];
        o[i] = ch == 0 ? '~' : ch == '\r' ? '<' : ch == '\n' ? '|' : (ch >= 0x20 && ch < 0x7F && ch != '\t') ? (char)ch : '?';
    }
    o[i] = 0;
}

static const struct { const char *f; char kind; long long i; uint64_t d; } kK5Fmt[32] = {
    { "%a", 'd', 0, 0x3FF8000000000000ULL }, { "%A", 'd', 0, 0x8000000000000000ULL }, { "%.1a", 'd', 0, 0x3FFFFFFFFFFFFFFFULL },
    { "%e", 'd', 0, 0x7FF0000000000000ULL }, { "%E", 'd', 0, 0xFFF8000000000000ULL }, { "%g", 'd', 0, 0x0000000000000001ULL },
    { "%G", 'd', 0, 0x7FF8000000000001ULL }, { "%.2f", 'd', 0, 0x4005666666666666ULL }, { "%.0f", 'd', 0, 0x4004000000000000ULL },
    { "%f", 'd', 0, 0x8000000000000000ULL }, { "%#.0e", 'd', 0, 0x3FF0000000000000ULL }, { "%010.3f", 'd', 0, 0xC00921FB54442D18ULL },
    { "%I64d", 'l', -9223372036854775807LL - 1, 0 }, { "%lld", 'l', 1234567890123LL, 0 }, { "%zu", 'z', 4000000000LL, 0 },
    { "%td", 'z', -5, 0 }, { "%p", 'p', 0x1234, 0 }, { "%p", 'p', 0, 0 }, { "%hhd", 'i', 0x1FF, 0 }, { "%#o", 'i', 8, 0 },
    { "%+.0d", 'i', 0, 0 }, { "%-6.3s|", 's', 0, 0 }, { "%ls", 'w', 0, 0 }, { "%hs", 's', 0, 0 }, { "%S", 'w', 0, 0 }, { "%C", 'i', 0x41, 0 },
    { "%n", 'n', 0, 0 }, { "%5.1g", 'd', 0, 0x40F869F000000000ULL }, { "%.3e", 'd', 0, 0x3F50624DD2F1A9FCULL }, { "%x%%", 'i', -1, 0 },
    { "%s", 'N', 0, 0 }, { "%I32x", 'i', 0xBEEF, 0 },
};
/* both a terminated wide string and (read as bytes) the terminated narrow string "A" */
static const wchar_t kK5Wide[3] = { 0x41, 0x62, 0 };

static void k5_printf(struct SW5_CRT *k, int ucrt, int wide, uint32_t a, uint32_t c, uint32_t d, char *v, size_t vn)
{
    static const size_t kBuf[5] = { 0, 1, 4, 16, 64 };
    static const unsigned long long kOpt[4] = { 2 /* STANDARD_SNPRINTF */, 0, 1 /* LEGACY_VSPRINTF_NULL_TERMINATION */, 2 | 16 /* THREE_DIGIT_EXP */ };
    int fi = (int)(a % 32);
    size_t bs = kBuf[c % 5];
    unsigned long long opt = kOpt[(c >> 3) % 4] | (unsigned long long)(wide && (d & 2) ? 4 /* LEGACY_WIDE_SPECIFIERS */ : 0);
    int count_only = (c & 0x40) != 0; /* NULL buffer */
    char nb[72], out[96];
    wchar_t wb[72], wf[16];
    int r = -77, cntn = -5;
    const char *f = kK5Fmt[fi].f;
    size_t fl = strlen(f);
    for (size_t i = 0; i <= fl; i++) wf[i] = (wchar_t)(unsigned char)f[i];
    memset(nb, '#', sizeof(nb));
    for (size_t i = 0; i < 72; i++) wb[i] = '#';
    k5_errno0(k);
    double dv;
    memcpy(&dv, &kK5Fmt[fi].d, 8);
    long long lv = kK5Fmt[fi].i;
    int iv = (int)kK5Fmt[fi].i;
    size_t zv = (size_t)kK5Fmt[fi].i;
    void *pv = (void *)(uintptr_t)kK5Fmt[fi].i;
    char *nbp = count_only ? NULL : nb;
    wchar_t *wbp = count_only ? NULL : wb;
    size_t bn = count_only ? 0 : bs;
#define K5_CALL(CALL) do { switch (kK5Fmt[fi].kind) { \
    case 'd': r = CALL(dv); break; case 'l': r = CALL(lv); break; case 'z': r = CALL(zv); break; case 'p': r = CALL(pv); break; \
    case 's': r = CALL("abcdef"); break; case 'w': r = CALL(kK5Wide); break; case 'n': r = CALL(&cntn); break; \
    case 'N': r = CALL((const char *)NULL); break; default: r = CALL(iv); break; } } while (0)
    if (!wide) {
        if (ucrt && k->vsprintf_c) {
#define K5_U0(x) k5_usprintf(k, opt, nbp, bn, f, x)
            K5_CALL(K5_U0);
        } else if (!ucrt && k->snprintf_ && k->scprintf_) {
#define K5_M0(x) (count_only ? k->scprintf_(f, x) : k->snprintf_(nb, bs, f, x))
            K5_CALL(K5_M0);
        } else { snprintf(v, vn, "%s.printf:noexp", k->tag); return; }
        k5_buf(nb, count_only ? 0 : bs, 0, out, sizeof(out));
    } else {
        if (ucrt && k->vswprintf_c) {
#define K5_U1(x) k5_uswprintf(k, opt, wbp, bn, wf, x)
            K5_CALL(K5_U1);
        } else if (!ucrt && k->snwprintf_) {
#define K5_M1(x) k->snwprintf_(wbp, bn, wf, x)
            K5_CALL(K5_M1);
        } else { snprintf(v, vn, "%s.wprintf:noexp", k->tag); return; }
        k5_buf(wb, count_only ? 0 : bs, 1, out, sizeof(out));
    }
#undef K5_CALL
    snprintf(v, vn, "%s.%s:f%d,b%lu,o%llu,c%d:%d,e%d,n%d:%s", k->tag, wide ? "wprintf" : "printf", fi, (unsigned long)bs, ucrt ? opt : 0ULL, count_only, r,
             k5_errno(k), cntn, out);
}

static void k5_scanf(struct SW5_CRT *k, int ucrt, int wide, uint32_t a, uint32_t c, char *v, size_t vn)
{
    static const struct { const char *in, *f; } kS[16] = {
        { "42 rest", "%d%n" }, { "12345 678", "%3d%d" }, { "abcabd xyz", "%[a-c]%7s" }, { "foo,17", "%[^,],%d" }, { "1f 17", "%x %o" },
        { "3.5 -2e3", "%lf %le" }, { "hello world", "%5c" }, { "9 8", "%*d %d" }, { "0x1A", "%i" }, { "-1", "%u" },
        { "-9223372036854775808", "%I64d" }, { "123456789012", "%lld" }, { "300", "%hhd" }, { "", "%d" }, { "abc", "%d" }, { "  7", "%2d%n" },
    };
    static const unsigned long long kOpt[3] = { 0, 4 /* LEGACY_MSVCRT_COMPATIBILITY */, 2 /* LEGACY_WIDE_SPECIFIERS */ };
    int si = (int)(a % 16);
    unsigned long long opt = kOpt[(c >> 2) % 3];
    /* 8-byte zeroed targets absorb width mismatches (e.g. msvcrt without hh); strings always carry a width */
    union { char s[32]; wchar_t w[16]; uint64_t q[4]; } t1, t2;
    int r = -77;
    char h1[24], h2[24], st1[40];
    memset(&t1, 0, sizeof(t1));
    memset(&t2, 0, sizeof(t2));
    k5_errno0(k);
    const char *f = kS[si].f, *in = kS[si].in;
    int strfmt = si == 2 || si == 3 || si == 6;
    if (!wide) {
        if (ucrt && k->vsscanf_c) r = k5_usscanf(k, opt, in, f, &t1, &t2);
        else if (!ucrt && k->sscanf_) r = k->sscanf_(in, f, &t1, &t2);
        else { snprintf(v, vn, "%s.scanf:noexp", k->tag); return; }
    } else {
        wchar_t wi[40], wfm[16];
        /* wide scansets/strings are only used with wide targets: the narrow-only formats are mapped to %d pairs */
        const char *ff = strfmt ? "%d%d" : f;
        size_t il = strlen(in), fl = strlen(ff);
        for (size_t i = 0; i <= il; i++) wi[i] = (wchar_t)(unsigned char)in[i];
        for (size_t i = 0; i <= fl; i++) wfm[i] = (wchar_t)(unsigned char)ff[i];
        strfmt = 0;
        if (ucrt && k->vswscanf_c) r = k5_uswscanf(k, opt & ~2ULL, wi, wfm, &t1, &t2);
        else if (!ucrt && k->swscanf_) r = k->swscanf_(wi, wfm, &t1, &t2);
        else { snprintf(v, vn, "%s.wscanf:noexp", k->tag); return; }
    }
    hex64(&t1, h1, sizeof(h1));
    hex64(&t2, h2, sizeof(h2));
    k5_buf(t1.s, strfmt ? 12 : 0, 0, st1, sizeof(st1));
    snprintf(v, vn, "%s.%s:s%d,o%llu:%d,e%d:%s,%s:%s", k->tag, wide ? "wscanf" : "scanf", si, ucrt ? opt : 0ULL, r, k5_errno(k), h1, h2, st1);
}

/* raw bytes of the runtime's temp file (after fflush), read through kernel32 */
static void k5_file(struct SW5_CRT *k, char *o, size_t on)
{
    BYTE b[512];
    DWORD n = 0;
    if (k->f) k->fflush_(k->f);
    HANDLE h = CreateFileA(k->path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) { snprintf(o, on, "nofile"); return; }
    DWORD sz = GetFileSize(h, NULL);
    if (!ReadFile(h, b, sizeof(b), &n, NULL)) n = 0;
    CloseHandle(h);
    char vis[40];
    k5_buf(b, n < 24 ? n : 24, 0, vis, sizeof(vis));
    snprintf(o, on, "sz%lu#%08X:%s", H(sz), (unsigned)afnv(b, n), vis);
}

static void k5_fileop(struct SW5_CRT *k, uint32_t op, uint32_t c, uint32_t d, char *v, size_t vn)
{
    static const char *const kMode[10] = { "w+", "w+b", "r", "a+", "r+b", "wt+", "wx", "rw", "w+,ccs=UTF-8", "r+t" };
    char s1[160], s2[160];
    int r = -77;
    k5_errno0(k);
    s2[0] = 0;
    if (op == 0) {
        int mi = (int)(c % 10);
        if (k->f) { k->fclose_(k->f); k->f = NULL; }
        k5_errno0(k);
        k->f = k->fopen_(k->path, kMode[mi]);
        k->fmode = mi;
        k5_file(k, s1, sizeof(s1));
        snprintf(v, vn, "%s.fopen:%s:%d,e%d:%s", k->tag, kMode[mi], k->f != NULL, k5_errno(k), s1);
        return;
    }
    int reopened = 0;
    if (!k->f) { k->f = k->fopen_(k->path, "w+"); k->fmode = 0; reopened = 1; k5_errno0(k); } /* closed: start over with an empty file */
    if (!k->f) { snprintf(v, vn, "%s.f%lu:closed", k->tag, H(op)); return; }
    const char *pre = reopened ? "re:" : "";
    if (op == 1) {
        static const char kData[] = "ab\ncd\r\nef\x1Agh\n";
        int k2 = (int)(c % 3);
        if (k2 == 0) r = k->fputs_("line1\nline2\r\n", k->f);
        else if (k2 == 1) r = (int)k->fwrite_(kData, 1, sizeof(kData) - 1 - (size_t)(d % 4), k->f);
        else r = (int)k->fwrite_(kData, 2, 3, k->f);
        snprintf(s2, sizeof(s2), "write:k%d:%d", k2, r);
    } else if (op == 2) {
        static const int kOr[4] = { SEEK_SET, SEEK_CUR, SEEK_END, 7 };
        long off = (long)(d % 40) - 10;
        int big = (int)(c & 1), org = kOr[(c >> 1) % 4];
        r = big ? k->fseeki64_(k->f, off, org) : k->fseek_(k->f, off, org);
        snprintf(s2, sizeof(s2), "seek:b%d,%ld,o%d:%d", big, off, org, r);
    } else if (op == 3) {
        long long fp = -77;
        long t = k->ftell_(k->f);
        long long t64 = k->ftelli64_(k->f);
        r = k->fgetpos_(k->f, &fp);
        snprintf(s2, sizeof(s2), "tell:%ld,%lld:gp%d,%lld", t, t64, r, fp);
    } else if (op == 4) {
        BYTE b[40];
        char vis[48];
        int k2 = (int)(c % 3);
        size_t n = 0;
        memset(b, 0, sizeof(b));
        if (k2 == 0) { n = k->fread_(b, 1, 1 + (size_t)(d % 30), k->f); r = (int)n; }
        else if (k2 == 1) { char *g = k->fgets_((char *)b, 1 + (int)(d % 20), k->f); r = g ? (g == (char *)b) : -1; n = g ? strlen((char *)b) + 1 : 0; }
        else { r = k->fgetc_(k->f); n = 0; }
        k5_buf(b, n < 30 ? n : 30, 0, vis, sizeof(vis));
        snprintf(s2, sizeof(s2), "read:k%d,%lu:%d:%s:eof%d,err%d", k2, H(d % 30), r, vis, k->feof_(k->f) != 0, k->ferror_(k->f) != 0);
    } else if (op == 5) {
        int ch = (c & 3) == 3 ? EOF : (c & 1) ? '\n' : 'Z';
        r = k->ungetc_(ch, k->f);
        long t = k->ftell_(k->f);
        int g = k->fgetc_(k->f);
        snprintf(s2, sizeof(s2), "ungetc:%d:%d:tell%ld:get%d", ch, r, t, g);
    } else if (op == 6) {
        static const int kM[4] = { _IOFBF, _IOLBF, _IONBF, 7 };
        static const size_t kS[4] = { 0, 2, 512, 1 };
        int m = kM[c % 4];
        size_t sz = kS[(c >> 2) % 4];
        r = k->setvbuf_(k->f, (d & 1) ? k->vbuf : NULL, m, sz);
        snprintf(s2, sizeof(s2), "setvbuf:m%d,s%lu,own%d:%d", m, (unsigned long)sz, (int)(d & 1), r);
    } else if (op == 7) {
        int k2 = (int)(c % 5);
        if (k2 == 0) r = k->fflush_(k->f);
        else if (k2 == 1) { k->clearerr_(k->f); r = k->ferror_(k->f); }
        else if (k2 == 2) {
            long long pos = (long long)(d % 12);
            r = k->fsetpos_(k->f, &pos);
        } else if (k2 == 3) r = k->setmode_ ? k->setmode_(k->fileno_(k->f), (d & 1) ? 0x8000 /* _O_BINARY */ : 0x4000 /* _O_TEXT */) : -99;
        else {
            /* never a NULL path: the MS CRTs reject it before closing the stream, so ownership would become ambiguous */
            static const char *const kRe[4] = { "r", "a+b", "w", "zz" };
            FILE *nf = k->freopen_(k->path, kRe[d % 4], k->f);
            r = nf != NULL;
            k->f = nf; /* the old stream is closed either way */
        }
        snprintf(s2, sizeof(s2), "ctl:k%d,%lu:%d", k2, H(d % 12), r);
    } else {
        k5_file(k, s1, sizeof(s1));
        long t = k->f ? k->ftell_(k->f) : -1;
        snprintf(v, vn, "%s.%sfstate:m%d:tell%ld,e%d:%s", k->tag, pre, k->fmode, t, k5_errno(k), s1);
        return;
    }
    long t = k->f ? k->ftell_(k->f) : -1;
    int en = k5_errno(k);
    k5_file(k, s1, sizeof(s1));
    snprintf(v, vn, "%s.%s%s:m%d:e%d,tell%ld:%s", k->tag, pre, s2, k->fmode, en, t, s1);
}

static void k5_strto(struct SW5_CRT *k, int ucrt, int ints, uint32_t a, uint32_t c, char *v, size_t vn)
{
    char s1[40], *end = NULL;
    k5_errno0(k);
    if (!ints) {
        static const char *const kIn[16] = { "0x1.8p3", "0X.8P-1", "1e400", "1e-400", "-0", "nan", "NAN(123)", "inf", "infinity", "  +4.5e+2x", "0x", ".e1", "1.5e",
                                             "4.9406564584124654e-324", "2.2250738585072011e-308", "-0x1p-1074" };
        int i = (int)(a % 16), w = (int)(c & 1);
        double x;
        if (w) {
            wchar_t wi[40], *we = NULL;
            size_t l = strlen(kIn[i]);
            for (size_t j = 0; j <= l; j++) wi[j] = (wchar_t)(unsigned char)kIn[i][j];
            x = k->wcstod_ ? k->wcstod_(wi, &we) : 0.0;
            end = we ? (char *)kIn[i] + (we - wi) : NULL;
        } else x = k->strtod_ ? k->strtod_(kIn[i], &end) : 0.0;
        k5_dbits(x, s1, sizeof(s1));
        snprintf(v, vn, "%s.strtod:w%d,%d:%s,end%ld,e%d", k->tag, w, i, s1, end ? (long)(end - kIn[i]) : -1L, k5_errno(k));
        return;
    }
    static const char *const kIn[10] = { "9223372036854775808", "-9223372036854775809", "18446744073709551616", "-1", "0x", "0xg", "  -0x7fffffff", "z", "1",
                                         "4294967296" };
    static const int kBase[6] = { 0, 10, 16, 36, 1, 37 };
    int i = (int)(a % 10), b = kBase[(c >> 1) % 6], fn = (int)((c >> 4) % 4);
    unsigned long long u = 0;
    if (fn == 0 && k->strtoll_) u = (unsigned long long)k->strtoll_(kIn[i], &end, b);
    else if (fn == 1 && k->strtoull_) u = k->strtoull_(kIn[i], &end, b);
    else if (fn == 2 && k->strtol_) u = (unsigned long long)(long long)k->strtol_(kIn[i], &end, b);
    else if (fn == 3 && k->strtoul_) u = (unsigned long long)k->strtoul_(kIn[i], &end, b);
    (void)ucrt;
    snprintf(v, vn, "%s.strtoi:f%d,b%d,%d:%08lX%08lX,end%ld,e%d", k->tag, fn, b, i, H(u >> 32), H(u & 0xFFFFFFFFu), end ? (long)(end - kIn[i]) : -1L, k5_errno(k));
}

static void k5_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    int ucrt = !(d & 1);
    struct SW5_CRT *k = &K5[ucrt ? 0 : 1];
    (void)b;
    if (!k->m) { snprintf(v, vn, "%s:nodll", ucrt ? "ucrt" : "msvcrt"); return; }
    d >>= 1;
    if (op <= 8) {
        if (!k->fopen_ || !k->fclose_ || !k->fread_ || !k->fwrite_ || !k->fseek_ || !k->ftell_ || !k->fseeki64_ || !k->ftelli64_ || !k->ungetc_ || !k->fgetc_ ||
            !k->fgets_ || !k->fputs_ || !k->fgetpos_ || !k->fsetpos_ || !k->fflush_ || !k->setvbuf_ || !k->feof_ || !k->ferror_ || !k->clearerr_ || !k->fileno_ ||
            !k->freopen_) { snprintf(v, vn, "%s.file:noexp", k->tag); return; }
        k5_fileop(k, op, c, d, v, vn);
    } else if (op <= 12) k5_printf(k, ucrt, (int)(op & 1), a, c, d, v, vn);
    else if (op <= 14) k5_scanf(k, ucrt, op == 14, a, c, v, vn);
    else k5_strto(k, ucrt, op == 16, a, c, v, vn);
}

static void k5_load(struct SW5_CRT *k, const char *dll, int ucrt)
{
    FARPROC fp;
    char tmp[MAX_PATH];
#define K5LOAD(field, name) do { fp = k->m ? GetProcAddress(k->m, name) : NULL; memcpy(&k->field, &fp, sizeof(fp)); } while (0)
    memset(k, 0, sizeof(*k));
    k->tag = ucrt ? "ucrt" : "msvcrt";
    k->m = LoadLibraryA(dll);
    K5LOAD(errno_, "_errno"); K5LOAD(set_iph, "_set_invalid_parameter_handler");
    if (ucrt) {
        K5LOAD(vsprintf_c, "__stdio_common_vsprintf"); K5LOAD(vswprintf_c, "__stdio_common_vswprintf"); K5LOAD(vsscanf_c, "__stdio_common_vsscanf");
        K5LOAD(vswscanf_c, "__stdio_common_vswscanf"); K5LOAD(strtoll_, "strtoll"); K5LOAD(strtoull_, "strtoull");
    } else {
        K5LOAD(snprintf_, "_snprintf"); K5LOAD(scprintf_, "_scprintf"); K5LOAD(snwprintf_, "_snwprintf"); K5LOAD(sscanf_, "sscanf"); K5LOAD(swscanf_, "swscanf");
        K5LOAD(strtoll_, "_strtoi64"); K5LOAD(strtoull_, "_strtoui64");
    }
    K5LOAD(fopen_, "fopen"); K5LOAD(freopen_, "freopen"); K5LOAD(fclose_, "fclose"); K5LOAD(fread_, "fread"); K5LOAD(fwrite_, "fwrite"); K5LOAD(fseek_, "fseek");
    K5LOAD(ftell_, "ftell"); K5LOAD(fseeki64_, "_fseeki64"); K5LOAD(ftelli64_, "_ftelli64"); K5LOAD(ungetc_, "ungetc"); K5LOAD(fgetc_, "fgetc");
    K5LOAD(fgets_, "fgets"); K5LOAD(fputs_, "fputs"); K5LOAD(fgetpos_, "fgetpos"); K5LOAD(fsetpos_, "fsetpos"); K5LOAD(fflush_, "fflush");
    K5LOAD(setvbuf_, "setvbuf"); K5LOAD(feof_, "feof"); K5LOAD(ferror_, "ferror"); K5LOAD(clearerr_, "clearerr"); K5LOAD(fileno_, "_fileno");
    K5LOAD(setmode_, "_setmode"); K5LOAD(strtod_, "strtod"); K5LOAD(wcstod_, "wcstod"); K5LOAD(strtol_, "strtol"); K5LOAD(strtoul_, "strtoul");
#undef K5LOAD
    if (k->set_iph) k->old_iph = k->set_iph(k5_iph);
    if (!GetTempPathA(MAX_PATH, tmp)) tmp[0] = 0;
    snprintf(k->path, sizeof(k->path), "%s%ssw92_crt_%s.txt", tmp, tmp[0] && tmp[strlen(tmp) - 1] != '\\' ? "\\" : "", k->tag);
    DeleteFileA(k->path);
}

static void fuzz_crt_stdio_fmt(void)
{
    const uint64_t seed = 0x9205C57D10F00005ULL;
    k5_load(&K5[0], "ucrtbase.dll", 1);
    k5_load(&K5[1], "msvcrt.dll", 0);
    run_domain("crt_stdio_fmt", seed, 17, K5[0].m || K5[1].m, "nodll", k5_step);
    for (int i = 0; i < 2; i++) {
        if (K5[i].f) K5[i].fclose_(K5[i].f);
        K5[i].f = NULL;
        if (K5[i].set_iph) K5[i].set_iph(K5[i].old_iph);
        if (K5[i].path[0]) DeleteFileA(K5[i].path);
    }
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_WerSetFlags)(DWORD);
    PFN_WerSetFlags pWer = NULL;
    FARPROC fp = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "WerSetFlags");
    setvbuf(stdout, NULL, _IONBF, 0); /* a crash must never lose buffered rows */
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    memcpy(&pWer, &fp, sizeof(fp));
    if (pWer) pWer(0x20 /* WER_FAULT_REPORTING_NO_UI */);
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, step_veh);
#endif
    norm_init();
    printf("# sweep92_oracle: 5 stateful K32-ActCtx-Loader/Shlwapi-Urlmon-URI-Assoc/Crypt32-CertStore-ASN1-DPAPI/"
           "ComCtl32-ListView-TreeView-Tab/CRT-Stdio-Format fuzzers x 200 steps = 1000 transitions\n");
    fuzz_k32_actctx_ldr();
    fuzz_sh_assoc_uri();
    fuzz_crypt_cert_store();
    fuzz_comctl_lv_tv_tc();
    fuzz_crt_stdio_fmt();
    fflush(stdout);
    return 0;
}
