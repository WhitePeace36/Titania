/*
 * sweep109_oracle.c - Wave #25 Sweep Pack 109:
 *                     Final 10 P3 Zero-Empty Builtin DLLs
 *                     (5 domains x 200 steps = 1,000 stateful Win11 26100 probes)
 *
 * Five stateful domains (200 x 5 = 1,000 steps), headless, offline, deterministic:
 *   1. fuzz.s109_adsldpc          (200 steps): adsldpc.dll (ADs/LDAP path/type codecs,
 *                                              CLexer, SID/BER, SortAndRemoveDuplicateOIDs,
 *                                              intcmp, ADSIPrint, NULL-arg schema/ADSI codes).
 *   2. fuzz.s109_d3d8thk          (200 steps): d3d8thk.dll (56-export surface, OsThunkDd* /
 *                                              OsThunkD3d* NULL/invalid-handle error codes &
 *                                              surface/context lifecycle).
 *   3. fuzz.s109_msdelta          (200 steps): msdelta.dll (CreateDelta/ApplyDelta/GetDeltaInfo/
 *                                              GetDeltaSignature A/W/B, ApplyDeltaProvidedB,
 *                                              DeltaNormalizeProvidedB, DeltaFree, NULL/invalid-arg).
 *   4. fuzz.s109_svrapi_olethk32  (200 steps): svrapi.dll (LanMan 2.0 NetShare/NetAccess/NetServer
 *                                              read-only & invalid-arg) + olethk32.dll (HRESULT
 *                                              16<->32, ThkMgr/IntOp, ConvertObjDescriptor, compat).
 *   5. fuzz.s109_inseng_prxy_svc  (200 steps): inseng.dll (COM IInstallEngine2, ICifFile/ICifRWFile,
 *                                              NULL-arg codes) + ieproxy.dll + qmgrprxy.dll
 *                                              (GetProxyDllInfo, DllGetClassObject, IPSFactoryBuffer)
 *                                              + schedsvc.dll + wevtsvc.dll (exports/PE only, never ServiceMain).
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs via LoadLibraryA/GetProcAddress).
 * Compiles cleanly with MSVC (/O2 /std:c11) and MinGW-w64 (x64 & x86, -O2 -Wall -Wextra -Werror).
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <setjmp.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#if defined(_MSC_VER) && defined(_M_IX86)
#pragma optimize("y", off)
#endif

#ifdef _MSC_VER
#define SW_NOINLINE __declspec(noinline)
#else
#define SW_NOINLINE __attribute__((noinline))
#endif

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

static int step_catch(DWORD c)
{
    if (c == EXCEPTION_STACK_OVERFLOW || c == EXCEPTION_BREAKPOINT ||
        c == EXCEPTION_SINGLE_STEP || c == EXCEPTION_GUARD_PAGE)
        return 0;
    if ((c & 0xE0000000u) == 0xC0000000u) return 1;
    if ((c & 0xF0000000u) == 0x80000000u) return 1;
    if (c >= 1u && c <= 0xFFFFu) return 1;
    return 0;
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
#define GUARD_TRY __try { for (int gonce_ = 1; gonce_; gonce_ = 0) {
#define GUARD_END } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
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
#define GUARD_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int gonce_ = 1; gonce_; gonce_ = 0) {
#define GUARD_END } g_step_armed = 0; }
#endif

#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)
#define LOAD_AS(mod, name, var) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), (name)) : NULL; \
                                     memcpy(&(var), &fp_, sizeof(fp_)); } while (0)
#define H(x) ((unsigned long)(x))
#define VSLOT(obj, idx) ((*(void ***)(obj))[(idx)])

static const GUID G_BOGUS             = { 0xDEADBEEF, 0x4242, 0x1090, { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 } };
static const GUID G_IID_IClassFactory = { 0x00000001, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID G_IID_IPSFactoryBuf = { 0xD5F569D0, 0x593B, 0x101A, { 0xB5,0x69,0x08,0x00,0x2B,0x2D,0xBF,0x7A } };
static const GUID G_CLSID_InstallEng  = { 0x6E449686, 0xC509, 0x11CF, { 0xAA,0xFA,0x00,0xAA,0x00,0xB6,0x01,0x5C } };
static const GUID G_CLSID_DlSiteMgr   = { 0xBFC880F1, 0x7484, 0x11D0, { 0x83,0x09,0x00,0xAA,0x00,0xB6,0x01,0x5C } };
static const GUID G_IID_IInstallEng   = { 0x6E449684, 0xC509, 0x11CF, { 0xAA,0xFA,0x00,0xAA,0x00,0xB6,0x01,0x5C } };
static const GUID G_IID_IInstallEng2  = { 0x6E449689, 0xC509, 0x11CF, { 0xAA,0xFA,0x00,0xAA,0x00,0xB6,0x01,0x5C } };
static const GUID G_CLSID_IEProxyPS   = { 0xA4A1A128, 0x768F, 0x41E0, { 0xBF,0x75,0xE4,0xFD,0xDD,0x70,0x1C,0xBA } };
static const GUID G_CLSID_BITSPS      = { 0x5CE34C0D, 0x0DC9, 0x4C1F, { 0x89,0x7C,0xDA,0xA1,0xB7,0x8C,0xEE,0x7C } };

static HMODULE g_ole32;
static HRESULT (WINAPI *p_CoInitializeEx)(LPVOID, DWORD);
static void    (WINAPI *p_CoUninitialize)(void);
static void    (WINAPI *p_CoTaskMemFree)(LPVOID);

static WCHAR g_scratch_w[MAX_PATH];
static char  g_scratch_a[MAX_PATH];

static void com_release(void *p)
{
    if (p) IUnknown_Release((IUnknown *)p);
}

static unsigned long probe_exports_mask(HMODULE m, const char *const *names, int count)
{
    unsigned long mask = 0;
    int i;
    if (!m) return 0;
    for (i = 0; i < count && i < 31; i++) {
        if (GetProcAddress(m, names[i]) != NULL) mask |= (1UL << i);
    }
    return mask;
}

static void delete_dir_files(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH], path[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    if (!dir || !dir[0]) return;
    _snwprintf(pat, MAX_PATH, L"%s\\*", dir);
    pat[MAX_PATH - 1] = 0;
    h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            _snwprintf(path, MAX_PATH, L"%s\\%s", dir, fd.cFileName);
            path[MAX_PATH - 1] = 0;
            DeleteFileW(path);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir);
}

static void common_init(void)
{
    WCHAR tmp[MAX_PATH];
    DWORD pid = GetCurrentProcessId();
    tmp[0] = 0;
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(g_scratch_w, MAX_PATH, L"%ssw109_%lu", tmp, (unsigned long)pid);
    g_scratch_w[MAX_PATH - 1] = 0;
    CreateDirectoryW(g_scratch_w, NULL);
    WideCharToMultiByte(CP_ACP, 0, g_scratch_w, -1, g_scratch_a, MAX_PATH, NULL, NULL);

    g_ole32 = LoadLibraryA("ole32.dll");
    LOAD(g_ole32, CoInitializeEx);
    LOAD(g_ole32, CoUninitialize);
    LOAD(g_ole32, CoTaskMemFree);
    if (p_CoInitializeEx) p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
}

static void common_cleanup(void)
{
    if (p_CoUninitialize) p_CoUninitialize();
    delete_dir_files(g_scratch_w);
}

typedef void (*SW_STEPFN)(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap);

static void run_domain(const char *dom, uint64_t seed, uint32_t nops, int ok, const char *stage, SW_STEPFN fn)
{
    volatile int step;
    for (step = 0; step < 200; step++) {
        char k[64], v[360];
        snprintf(k, sizeof(k), "fuzz.%s.%03d", dom, step);
        step_seed(seed, step);
        {
            volatile uint32_t op = rng_u32(nops), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
            STEP_TRY
            if (!ok) { emit(k, stage, "0", "-"); continue; }
            v[0] = 0;
            fn(op, a, b, c, d, v, sizeof(v));
            emit(k, v, "0", "-");
            STEP_END(k)
        }
    }
}

/* ============================================================================
 * DOMAIN 1: fuzz.s109_adsldpc (200 steps) - adsldpc.dll (offline, zero DNS)
 * ============================================================================ */

typedef struct { DWORD dwLength; BYTE *lpValue; } S109_ADS_OCTET;
typedef struct { DWORD dwLength; BYTE *lpBinaryValue; LPWSTR pszDNString; } S109_ADS_DN_BIN;
typedef struct { LPWSTR pszStringValue; LPWSTR pszDNString; } S109_ADS_DN_STR;
typedef struct {
    DWORD dwType;
    union {
        LPWSTR DNString;
        LPWSTR CaseIgnoreString;
        DWORD Boolean;
        LONG Integer;
        S109_ADS_OCTET OctetString;
        SYSTEMTIME UTCTime;
        INT64 LargeInteger;
        S109_ADS_DN_BIN *pDNWithBinary;
        S109_ADS_DN_STR *pDNWithString;
    } u;
} S109_ADSVALUE;
typedef struct { ULONG bv_len; char *bv_val; } S109_BERVAL;
typedef struct { union { LPWSTR strVal; S109_BERVAL bvVal; } u; } S109_LDAPOBJ;
typedef struct { BOOL fIsString; DWORD dwCount; S109_LDAPOBJ *pLdapObjects; } S109_LDAPOBJARR;

static HMODULE g_adsldpc;
static void   *(WINAPI *p_AllocADsMem)(DWORD);
static void   *(WINAPI *p_ReallocADsMem)(void *, DWORD, DWORD);
static BOOL    (WINAPI *p_FreeADsMem)(void *);
static LPWSTR  (WINAPI *p_AllocADsStr)(LPCWSTR);
static BOOL    (WINAPI *p_ReallocADsStr)(LPWSTR *, LPCWSTR);
static BOOL    (WINAPI *p_FreeADsStr)(LPWSTR);
static void    (WINAPI *p_ADsSetLastError)(DWORD, LPCWSTR, LPCWSTR);
static HRESULT (WINAPI *p_ADsGetLastError)(DWORD *, LPWSTR, DWORD, LPWSTR, DWORD);
static HRESULT (WINAPI *p_ADsEncodeBinaryData)(const BYTE *, DWORD, LPWSTR *);
static HRESULT (WINAPI *p_ADsDecodeBinaryData)(LPCWSTR, BYTE **, DWORD *);
static HRESULT (WINAPI *p_BuildADsPathFromLDAPPath)(LPCWSTR, LPCWSTR, LPWSTR *);
static HRESULT (WINAPI *p_BuildADsPathFromLDAPPath2)(BOOL, LPCWSTR, LPCWSTR, DWORD, LPCWSTR, LPWSTR *);
static HRESULT (WINAPI *p_BuildLDAPPathFromADsPath)(LPCWSTR, LPWSTR *);
static HRESULT (WINAPI *p_BuildLDAPPathFromADsPath2)(LPCWSTR, LPWSTR *, LPWSTR *, void *);
static HRESULT (WINAPI *p_BuildADsParentPath)(LPCWSTR, LPWSTR *, LPWSTR *);
static HRESULT (WINAPI *p_BuildADsPathFromParent)(LPCWSTR, LPCWSTR, LPWSTR *);
static BOOL    (WINAPI *p_IsGCNamespace)(LPCWSTR);
static DWORD   (WINAPI *p_MapADSTypeToLDAPType)(DWORD);
static DWORD   (WINAPI *p_MapLDAPTypeToADSType)(DWORD);
static HRESULT (WINAPI *p_AdsTypeToLdapTypeCopyConstruct)(const S109_ADSVALUE *, DWORD, S109_LDAPOBJARR *, DWORD *, BOOL);
static HRESULT (WINAPI *p_LdapTypeToAdsTypeCopyConstruct)(const S109_LDAPOBJARR *, DWORD, S109_ADSVALUE **, DWORD *, DWORD *, LPCWSTR, DWORD);
static void    (WINAPI *p_LdapTypeFreeLdapObjects)(S109_LDAPOBJARR *);
static void    (WINAPI *p_AdsTypeFreeAdsObjects)(S109_ADSVALUE *, DWORD);
static HRESULT (WINAPI *p_SortAndRemoveDuplicateOIDs)(void *, void *);
static int     (__cdecl *p_intcmp)(const void *, const void *);
static void    (__cdecl *p_ADSIPrint)(DWORD, DWORD, const char *, ...);
static HRESULT (WINAPI *p_ConvertSidToString)(const BYTE *, LPWSTR, DWORD *);
static HRESULT (WINAPI *p_BerEncodingQuotaControl)(const BYTE *, DWORD, S109_BERVAL **);
static void    (WINAPI *p_BerBvFree)(S109_BERVAL *);
static HRESULT (WINAPI *p_SchemaGetObjectCount)(void *, DWORD *, DWORD *);
static HRESULT (WINAPI *p_SchemaIsClassAContainer)(void *, LPCWSTR, BOOL *);
static HRESULT (WINAPI *p_ADSIOpenDSObject)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, void **);
static HRESULT (WINAPI *p_ADSIExecuteSearch)(void *, LPCWSTR, LPWSTR *, DWORD, void **);
static int     (WINAPI *p_LdapCountEntries)(void *, void *);
#ifdef _WIN64
static void   *(WINAPI *p_lex_ctor)(void *);
static void    (WINAPI *p_lex_dtor)(void *);
static HRESULT (WINAPI *p_lex_init)(void *, LPWSTR);
static HRESULT (WINAPI *p_lex_next)(void *, LPWSTR, DWORD *);
static void    (WINAPI *p_lex_fslash)(void *, BOOL);
#endif

static SW_NOINLINE HRESULT call_sort_oids(void *a, void *b) { return p_SortAndRemoveDuplicateOIDs ? p_SortAndRemoveDuplicateOIDs(a, b) : E_NOTIMPL; }
static SW_NOINLINE void    call_adsi_print(DWORD lvl, DWORD fl, const char *fmt, int v) { if (p_ADSIPrint) p_ADSIPrint(lvl, fl, fmt, v); }
static SW_NOINLINE HRESULT call_schema_cnt(void *h, DWORD *c, DWORD *p) { return p_SchemaGetObjectCount ? p_SchemaGetObjectCount(h, c, p) : E_NOTIMPL; }
static SW_NOINLINE HRESULT call_schema_cont(void *h, LPCWSTR n, BOOL *b) { return p_SchemaIsClassAContainer ? p_SchemaIsClassAContainer(h, n, b) : E_NOTIMPL; }
static SW_NOINLINE HRESULT call_adsi_open_null(void **out) { return p_ADSIOpenDSObject ? p_ADSIOpenDSObject(NULL, NULL, NULL, 0, out) : E_NOTIMPL; }
static SW_NOINLINE HRESULT call_adsi_exec_null(void **out) { return p_ADSIExecuteSearch ? p_ADSIExecuteSearch(NULL, NULL, NULL, 0, out) : E_NOTIMPL; }

static void d1_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)c; (void)d;
    switch (op) {
    case 0: { /* Export surface + CLexer mangled export presence */
        static const char *const core[20] = {
            "AllocADsMem", "FreeADsMem", "AllocADsStr", "FreeADsStr",
            "ADsSetLastError", "ADsGetLastError", "ADsEncodeBinaryData", "ADsDecodeBinaryData",
            "BuildADsPathFromLDAPPath2", "BuildLDAPPathFromADsPath2", "BuildADsParentPath", "IsGCNamespace",
            "AdsTypeToLdapTypeCopyConstruct", "LdapTypeToAdsTypeCopyConstruct",
            "SortAndRemoveDuplicateOIDs", "ADSIPrint", "intcmp",
            "ConvertSidToString", "BerEncodingQuotaControl", "SchemaOpen"
        };
#ifdef _WIN64
        static const char *const lex[5] = {
            "??0CLexer@@QEAA@XZ", "??1CLexer@@QEAA@XZ",
            "?InitializePath@CLexer@@QEAAJPEAG@Z", "?GetNextToken@CLexer@@QEAAJPEAGPEAK@Z",
            "?SetFSlashDisabler@CLexer@@QEAAXH@Z"
        };
#else
        static const char *const lex[5] = {
            "??0CLexer@@QAE@XZ", "??1CLexer@@QAE@XZ",
            "?InitializePath@CLexer@@QAEJPAG@Z", "?GetNextToken@CLexer@@QAEJPAGPAK@Z",
            "?SetFSlashDisabler@CLexer@@QAEXH@Z"
        };
#endif
        snprintf(out, cap, "exp:%05lX:%02lX",
                 probe_exports_mask(g_adsldpc, core, 20),
                 probe_exports_mask(g_adsldpc, lex, 5));
        return;
    }
    case 1: { /* AllocADsMem / ReallocADsMem / FreeADsMem / AllocADsStr / ReallocADsStr / FreeADsStr */
        DWORD sz = 16u + (a % 128u);
        void *m = p_AllocADsMem ? p_AllocADsMem(sz) : NULL;
        if (m) memset(m, 0x5A, sz);
        void *m2 = (m && p_ReallocADsMem) ? p_ReallocADsMem(m, sz, sz + 32u) : m;
        int kept = (m2 && ((BYTE *)m2)[0] == 0x5A && ((BYTE *)m2)[sz - 1] == 0x5A) ? 1 : 0;
        BOOL f1 = (m2 && p_FreeADsMem) ? p_FreeADsMem(m2) : FALSE;
        BOOL f0 = p_FreeADsMem ? p_FreeADsMem(NULL) : FALSE;
        LPWSTR s = p_AllocADsStr ? p_AllocADsStr(L"adsldpc_probe") : NULL;
        BOOL rs = (s && p_ReallocADsStr) ? p_ReallocADsStr(&s, L"reallocated_ok") : FALSE;
        int smatch = (s && wcscmp(s, L"reallocated_ok") == 0) ? 1 : 0;
        BOOL fs = (s && p_FreeADsStr) ? p_FreeADsStr(s) : FALSE;
        snprintf(out, cap, "mem:%d:%d:%d:%d:%d:%d:%d",
                 m != NULL, kept, f1 ? 1 : 0, f0 ? 1 : 0, rs ? 1 : 0, smatch, fs ? 1 : 0);
        return;
    }
    case 2: { /* ADsSetLastError / ADsGetLastError + ADsEncode/DecodeBinaryData */
        DWORD code = 0x100u + (a % 50u), got_c = 0;
        WCHAR ebuf[64] = {0}, pbuf[32] = {0};
        if (p_ADsSetLastError) p_ADsSetLastError(code, L"s109_err", L"LDAP");
        HRESULT hrg = p_ADsGetLastError ? p_ADsGetLastError(&got_c, ebuf, 64, pbuf, 32) : E_NOTIMPL;
        BYTE raw[4] = { 0x00, 0x2A, (BYTE)(a & 0xFF), 0xFF };
        LPWSTR enc = NULL;
        BYTE *dec = NULL;
        DWORD dlen = 0;
        HRESULT hre = p_ADsEncodeBinaryData ? p_ADsEncodeBinaryData(raw, 4, &enc) : E_NOTIMPL;
        HRESULT hrd = (SUCCEEDED(hre) && enc && p_ADsDecodeBinaryData) ? p_ADsDecodeBinaryData(enc, &dec, &dlen) : E_FAIL;
        int bmatch = (SUCCEEDED(hrd) && dec && dlen == 4 && memcmp(dec, raw, 4) == 0) ? 1 : 0;
        if (enc && p_FreeADsMem) p_FreeADsMem(enc);
        if (dec && p_FreeADsMem) p_FreeADsMem(dec);
        HRESULT hre_null = p_ADsEncodeBinaryData ? p_ADsEncodeBinaryData(NULL, 4, NULL) : E_NOTIMPL;
        snprintf(out, cap, "errbin:%08lX:%d:%d:%08lX:%08lX:%d:%08lX",
                 H(hrg), got_c == code, wcscmp(ebuf, L"s109_err") == 0, H(hre), H(hrd), bmatch, H(hre_null));
        return;
    }
    case 3: { /* Path builders & splitters + IsGCNamespace */
        DWORD port = (a & 1) ? 636u : 389u;
        LPCWSTR ns = (b & 1) ? L"GC" : L"LDAP";
        LPWSTR path = NULL, srv = NULL, dn = NULL, par = NULL, cn = NULL, joined = NULL;
        DWORD out_port_buf[4] = {0, 0, 0, 0};
        HRESULT h1 = p_BuildADsPathFromLDAPPath2 ? p_BuildADsPathFromLDAPPath2(TRUE, L"dc1.local", ns, port, L"CN=Alice,DC=local", &path) : E_NOTIMPL;
        HRESULT h2 = (SUCCEEDED(h1) && path && p_BuildLDAPPathFromADsPath2) ? p_BuildLDAPPathFromADsPath2(path, &srv, &dn, out_port_buf) : E_FAIL;
        HRESULT h3 = (SUCCEEDED(h1) && path && p_BuildADsParentPath) ? p_BuildADsParentPath(path, &par, &cn) : E_FAIL;
        HRESULT h4 = (SUCCEEDED(h3) && par && cn && p_BuildADsPathFromParent) ? p_BuildADsPathFromParent(par, cn, &joined) : E_FAIL;
        BOOL gc1 = p_IsGCNamespace ? p_IsGCNamespace(L"GC://dc1/DC=local") : FALSE;
        BOOL gc2 = p_IsGCNamespace ? p_IsGCNamespace(L"LDAP://dc1/DC=local") : FALSE;
        int srv_ok = (srv && _wcsicmp(srv, L"dc1.local") == 0) ? 1 : 0;
        int dn_ok  = (dn && _wcsicmp(dn, L"CN=Alice,DC=local") == 0) ? 1 : 0;
        int cn_ok  = (cn && _wcsicmp(cn, L"CN=Alice") == 0) ? 1 : 0;
        if (path && p_FreeADsStr) p_FreeADsStr(path);
        if (srv && p_FreeADsStr) p_FreeADsStr(srv);
        if (dn && p_FreeADsStr) p_FreeADsStr(dn);
        if (par && p_FreeADsStr) p_FreeADsStr(par);
        if (cn && p_FreeADsStr) p_FreeADsStr(cn);
        if (joined && p_FreeADsStr) p_FreeADsStr(joined);
        snprintf(out, cap, "path:%08lX:%08lX:%d:%d:%lu:%08lX:%d:%08lX:%d:%d",
                 H(h1), H(h2), srv_ok, dn_ok, H(out_port_buf[0]), H(h3), cn_ok, H(h4), gc1 ? 1 : 0, gc2 ? 1 : 0);
        return;
    }
    case 4: { /* MapADSTypeToLDAPType / MapLDAPTypeToADSType + AdsType<->LdapType round-trip */
        DWORD ads_t = a % 16u;
        DWORD ldap_t = p_MapADSTypeToLDAPType ? p_MapADSTypeToLDAPType(ads_t) : 0xFFFFu;
        DWORD back_t = p_MapLDAPTypeToADSType ? p_MapLDAPTypeToADSType(ldap_t) : 0xFFFFu;
        S109_ADSVALUE av;
        memset(&av, 0, sizeof(av));
        av.dwType = 9u; /* ADSTYPE_UTC_TIME */
        av.u.UTCTime.wYear = 2026; av.u.UTCTime.wMonth = 12; av.u.UTCTime.wDay = 18;
        av.u.UTCTime.wHour = (WORD)(a % 24u); av.u.UTCTime.wMinute = 30; av.u.UTCTime.wSecond = 45;
        S109_LDAPOBJARR lo;
        memset(&lo, 0, sizeof(lo));
        DWORD syn = 0, nback = 0;
        S109_ADSVALUE *av_back = NULL;
        HRESULT h1 = p_AdsTypeToLdapTypeCopyConstruct ? p_AdsTypeToLdapTypeCopyConstruct(&av, 1, &lo, &syn, TRUE) : E_NOTIMPL;
        HRESULT h2 = (SUCCEEDED(h1) && p_LdapTypeToAdsTypeCopyConstruct) ? p_LdapTypeToAdsTypeCopyConstruct(&lo, 11, &av_back, &nback, NULL, NULL, 389) : E_FAIL;
        int rt_ok = (SUCCEEDED(h2) && av_back && nback == 1 && av_back[0].u.UTCTime.wYear == 2026 && av_back[0].u.UTCTime.wHour == av.u.UTCTime.wHour) ? 1 : 0;
        if (SUCCEEDED(h1) && p_LdapTypeFreeLdapObjects) p_LdapTypeFreeLdapObjects(&lo);
        if (av_back && p_AdsTypeFreeAdsObjects) p_AdsTypeFreeAdsObjects(av_back, nback);
        snprintf(out, cap, "type:%lu:%lu:%lu:%08lX:%08lX:%d",
                 H(ads_t), H(ldap_t), H(back_t), H(h1), H(h2), rt_ok);
        return;
    }
    case 5: { /* SortAndRemoveDuplicateOIDs (NULL/zero-safe) + intcmp + ADSIPrint */
        DWORD zero = 0;
        HRESULT hs0 = call_sort_oids(NULL, &zero);
        int x = (int)(a % 100u) - 50, y = (int)(b % 100u) - 50;
        int cmp = p_intcmp ? p_intcmp(&x, &y) : 99;
        int sgn = (cmp > 0) ? 1 : ((cmp < 0) ? -1 : 0);
        call_adsi_print(0, 0, "s109=%d", (int)(a % 10u));
        snprintf(out, cap, "oidcmp:%08lX:%d:print=ok", H(hs0), sgn);
        return;
    }
    case 6: { /* ConvertSidToString + BerEncodingQuotaControl + BerBvFree */
        BYTE sid[12] = { 1, 1, 0,0,0,0,0,5, (BYTE)(18u + (a % 5u)), 0,0,0 };
        WCHAR sbuf[128] = {0};
        DWORD slen = 128;
        HRESULT h1 = p_ConvertSidToString ? p_ConvertSidToString(sid, sbuf, &slen) : E_NOTIMPL;
        int s_ok = (SUCCEEDED(h1) && wcsncmp(sbuf, L"S-1-5-", 6) == 0) ? 1 : 0;
        S109_BERVAL *bv = NULL;
        HRESULT h2 = p_BerEncodingQuotaControl ? p_BerEncodingQuotaControl(sid, 12, &bv) : E_NOTIMPL;
        int b_ok = (SUCCEEDED(h2) && bv && bv->bv_len >= 14 && bv->bv_val && (BYTE)bv->bv_val[0] == 0x30) ? 1 : 0;
        if (bv && p_BerBvFree) p_BerBvFree(bv);
        HRESULT h1_null = p_ConvertSidToString ? p_ConvertSidToString(NULL, sbuf, &slen) : E_NOTIMPL;
        snprintf(out, cap, "sidber:%08lX:%d:%08lX:%d:%08lX", H(h1), s_ok, H(h2), b_ok, H(h1_null));
        return;
    }
    case 7: { /* CLexer (x64 safe invoke; x86 export-presence only to avoid __thiscall ABI issues in C) */
#ifdef _WIN64
        if (!p_lex_ctor || !p_lex_dtor || !p_lex_init || !p_lex_next || !p_lex_fslash) {
            snprintf(out, cap, "lex:missing"); return;
        }
        BYTE lbuf[256];
        WCHAR lp[] = L"LDAP://dc01/CN=Users,DC=local";
        memset(lbuf, 0, sizeof(lbuf));
        p_lex_ctor(lbuf);
        HRESULT hi = p_lex_init(lbuf, lp);
        WCHAR t1[64] = {0}, t2[64] = {0};
        DWORD ty1 = 0, ty2 = 0;
        HRESULT hn1 = SUCCEEDED(hi) ? p_lex_next(lbuf, t1, &ty1) : E_FAIL;
        HRESULT hn2 = SUCCEEDED(hn1) ? p_lex_next(lbuf, t2, &ty2) : E_FAIL;
        p_lex_fslash(lbuf, TRUE);
        p_lex_dtor(lbuf);
        snprintf(out, cap, "lex64:%08lX:%08lX:%d:%lu:%08lX:%d:%lu",
                 H(hi), H(hn1), wcscmp(t1, L"LDAP") == 0, H(ty1), H(hn2), wcscmp(t2, L":") == 0, H(ty2));
#else
        snprintf(out, cap, "lex32:skip_thiscall");
#endif
        return;
    }
    case 8: { /* Schema / ADSI / LDAP NULL-arg error codes (strictly offline, zero network) */
        DWORD nc = 0, np = 0;
        BOOL ic = FALSE;
        void *ho = NULL, *hs = NULL;
        HRESULT h_sc1 = (a & 1) ? call_schema_cnt(NULL, &nc, &np) : call_schema_cont(NULL, L"user", &ic);
        HRESULT h_ao  = call_adsi_open_null(&ho);
        HRESULT h_ae  = call_adsi_exec_null(&hs);
        int lc = p_LdapCountEntries ? p_LdapCountEntries(NULL, NULL) : -99;
        snprintf(out, cap, "nullarg:%08lX:%08lX:%08lX:%d", H(h_sc1), H(h_ao), H(h_ae), lc);
        return;
    }
    case 9: { /* Path NULL/bad-input error codes */
        LPWSTR p1 = NULL, p2 = NULL, p3 = NULL;
        HRESULT h1 = p_BuildADsPathFromLDAPPath ? p_BuildADsPathFromLDAPPath(NULL, NULL, NULL) : E_NOTIMPL;
        HRESULT h2 = p_BuildLDAPPathFromADsPath ? p_BuildLDAPPathFromADsPath(L"not_a_path", &p1) : E_NOTIMPL;
        HRESULT h3 = p_BuildADsParentPath ? p_BuildADsParentPath(NULL, &p2, &p3) : E_NOTIMPL;
        if (p1 && p_FreeADsStr) p_FreeADsStr(p1);
        if (p2 && p_FreeADsStr) p_FreeADsStr(p2);
        if (p3 && p_FreeADsStr) p_FreeADsStr(p3);
        snprintf(out, cap, "badpath:%08lX:%08lX:%08lX", H(h1), H(h2), H(h3));
        return;
    }
    }
}

static void fuzz_s109_adsldpc(void)
{
    GUARD_TRY
    g_adsldpc = LoadLibraryA("adsldpc.dll");
    if (g_adsldpc) {
        LOAD(g_adsldpc, AllocADsMem);
        LOAD(g_adsldpc, ReallocADsMem);
        LOAD(g_adsldpc, FreeADsMem);
        LOAD(g_adsldpc, AllocADsStr);
        LOAD(g_adsldpc, ReallocADsStr);
        LOAD(g_adsldpc, FreeADsStr);
        LOAD(g_adsldpc, ADsSetLastError);
        LOAD(g_adsldpc, ADsGetLastError);
        LOAD(g_adsldpc, ADsEncodeBinaryData);
        LOAD(g_adsldpc, ADsDecodeBinaryData);
        LOAD(g_adsldpc, BuildADsPathFromLDAPPath);
        LOAD(g_adsldpc, BuildADsPathFromLDAPPath2);
        LOAD(g_adsldpc, BuildLDAPPathFromADsPath);
        LOAD(g_adsldpc, BuildLDAPPathFromADsPath2);
        LOAD(g_adsldpc, BuildADsParentPath);
        LOAD(g_adsldpc, BuildADsPathFromParent);
        LOAD(g_adsldpc, IsGCNamespace);
        LOAD(g_adsldpc, MapADSTypeToLDAPType);
        LOAD(g_adsldpc, MapLDAPTypeToADSType);
        LOAD(g_adsldpc, AdsTypeToLdapTypeCopyConstruct);
        LOAD(g_adsldpc, LdapTypeToAdsTypeCopyConstruct);
        LOAD(g_adsldpc, LdapTypeFreeLdapObjects);
        LOAD(g_adsldpc, AdsTypeFreeAdsObjects);
        LOAD(g_adsldpc, SortAndRemoveDuplicateOIDs);
        LOAD(g_adsldpc, intcmp);
        LOAD(g_adsldpc, ADSIPrint);
        LOAD(g_adsldpc, ConvertSidToString);
        LOAD(g_adsldpc, BerEncodingQuotaControl);
        LOAD(g_adsldpc, BerBvFree);
        LOAD(g_adsldpc, SchemaGetObjectCount);
        LOAD(g_adsldpc, SchemaIsClassAContainer);
        LOAD(g_adsldpc, ADSIOpenDSObject);
        LOAD(g_adsldpc, ADSIExecuteSearch);
        LOAD(g_adsldpc, LdapCountEntries);
#ifdef _WIN64
        LOAD_AS(g_adsldpc, "??0CLexer@@QEAA@XZ", p_lex_ctor);
        LOAD_AS(g_adsldpc, "??1CLexer@@QEAA@XZ", p_lex_dtor);
        LOAD_AS(g_adsldpc, "?InitializePath@CLexer@@QEAAJPEAG@Z", p_lex_init);
        LOAD_AS(g_adsldpc, "?GetNextToken@CLexer@@QEAAJPEAGPEAK@Z", p_lex_next);
        LOAD_AS(g_adsldpc, "?SetFSlashDisabler@CLexer@@QEAAXH@Z", p_lex_fslash);
#endif
    }
    GUARD_END

    run_domain("s109_adsldpc", 0x1090101ULL, 10, g_adsldpc != NULL, "MISSING_DLL", d1_step);
}

/* ============================================================================
 * DOMAIN 2: fuzz.s109_d3d8thk (200 steps) - d3d8thk.dll
 * ============================================================================ */

typedef struct { void *lpDD; DWORD c1, c2, c3, c4, dwTotal, dwFree; HRESULT ddRVal; void *fn; } S109_DD_AVAIL;
typedef struct { void *lpDD, *lpDDSurface; DWORD bHasRect; RECT rArea; void *lpSurfData; HRESULT ddRVal; void *Lock; DWORD dwFlags; } S109_DD_LOCK;
typedef struct { void *lpDD, *lpDDSurface; HRESULT ddRVal; void *Unlock; } S109_DD_UNLOCK;
typedef struct { void *lpDD, *lpDDSurfaceDesc, **lplpSList; DWORD dwSCnt; HRESULT ddRVal; void *CreateSurface; } S109_DD_CREATESURF;
typedef struct { void *lpDDGbl, *lpDDS, *lpDDSZ; DWORD dwPID; ULONG_PTR dwhContext; HRESULT ddrval; } S109_D3D_CTXCREATE;
typedef struct { ULONG_PTR dwhContext; HRESULT ddrval; } S109_D3D_CTXDESTROY;
typedef struct { ULONG_PTR dwhContext; DWORD dwFlags; ULONG_PTR dwReserved; DWORD dwNumPasses; HRESULT ddrval; } S109_D3D_VALTSS;

static HMODULE g_d3d8thk;
static HANDLE (WINAPI *p_OsThunkDdCreateDirectDrawObject)(HDC);
static BOOL   (WINAPI *p_OsThunkDdDeleteDirectDrawObject)(HANDLE);
static BOOL   (WINAPI *p_OsThunkDdDeleteSurfaceObject)(HANDLE);
static DWORD  (WINAPI *p_OsThunkDdDestroySurface)(HANDLE, BOOL);
static DWORD  (WINAPI *p_OsThunkDdDestroyD3DBuffer)(HANDLE);
static BOOL   (WINAPI *p_OsThunkDdAttachSurface)(HANDLE, HANDLE);
static DWORD  (WINAPI *p_OsThunkDdCanCreateSurface)(HANDLE, void *);
static DWORD  (WINAPI *p_OsThunkDdGetAvailDriverMemory)(HANDLE, S109_DD_AVAIL *);
static DWORD  (WINAPI *p_OsThunkDdCreateSurface)(HANDLE, HANDLE *, void *, void *, void *, void *, S109_DD_CREATESURF *, HANDLE *);
static DWORD  (WINAPI *p_OsThunkDdLock)(HANDLE, S109_DD_LOCK *, HDC);
static DWORD  (WINAPI *p_OsThunkDdUnlock)(HANDLE, S109_DD_UNLOCK *);
static DWORD  (WINAPI *p_OsThunkDdLockD3D)(HANDLE, S109_DD_LOCK *);
static DWORD  (WINAPI *p_OsThunkDdUnlockD3D)(HANDLE, S109_DD_UNLOCK *);
static HDC    (WINAPI *p_OsThunkDdGetDC)(HANDLE, void *);
static BOOL   (WINAPI *p_OsThunkDdReleaseDC)(HANDLE);
static DWORD  (WINAPI *p_OsThunkDdGetBltStatus)(HANDLE, void *);
static DWORD  (WINAPI *p_OsThunkDdGetFlipStatus)(HANDLE, void *);
static DWORD  (WINAPI *p_OsThunkDdGetScanLine)(HANDLE, void *);
static DWORD  (WINAPI *p_OsThunkDdWaitForVerticalBlank)(HANDLE, void *);
static DWORD  (WINAPI *p_OsThunkDdGetDriverInfo)(HANDLE, void *);
static DWORD  (WINAPI *p_OsThunkDdGetDriverState)(void *);
static HANDLE (WINAPI *p_OsThunkDdGetDxHandle)(HANDLE, HANDLE, BOOL);
static BOOL   (WINAPI *p_OsThunkDdResetVisrgn)(HANDLE, HWND);
static DWORD  (WINAPI *p_OsThunkD3dContextCreate)(HANDLE, HANDLE, HANDLE, S109_D3D_CTXCREATE *);
static DWORD  (WINAPI *p_OsThunkD3dContextDestroy)(S109_D3D_CTXDESTROY *);
static DWORD  (WINAPI *p_OsThunkD3dContextDestroyAll)(void *);
static DWORD  (WINAPI *p_OsThunkD3dValidateTextureStageState)(S109_D3D_VALTSS *);
static DWORD  (WINAPI *p_OsThunkDdGetMoCompGuids)(HANDLE, void *);
static DWORD  (WINAPI *p_OsThunkDdDestroyMoComp)(HANDLE, void *);

static void d2_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)b; (void)c; (void)d;
    HANDLE bad_h = (a & 1) ? NULL : (HANDLE)(uintptr_t)0xBAD00004u;
    switch (op) {
    case 0: { /* 56-export surface check (split across two 28-bit masks) */
        static const char *const e1[28] = {
            "OsThunkD3dContextCreate", "OsThunkD3dContextDestroy", "OsThunkD3dContextDestroyAll",
            "OsThunkD3dDrawPrimitives2", "OsThunkD3dValidateTextureStageState", "OsThunkDdAddAttachedSurface",
            "OsThunkDdAlphaBlt", "OsThunkDdAttachSurface", "OsThunkDdBeginMoCompFrame", "OsThunkDdBlt",
            "OsThunkDdCanCreateD3DBuffer", "OsThunkDdCanCreateSurface", "OsThunkDdColorControl",
            "OsThunkDdCreateD3DBuffer", "OsThunkDdCreateDirectDrawObject", "OsThunkDdCreateMoComp",
            "OsThunkDdCreateSurface", "OsThunkDdCreateSurfaceEx", "OsThunkDdCreateSurfaceObject",
            "OsThunkDdDeleteDirectDrawObject", "OsThunkDdDeleteSurfaceObject", "OsThunkDdDestroyD3DBuffer",
            "OsThunkDdDestroyMoComp", "OsThunkDdDestroySurface", "OsThunkDdEndMoCompFrame", "OsThunkDdFlip",
            "OsThunkDdFlipToGDISurface", "OsThunkDdGetAvailDriverMemory"
        };
        static const char *const e2[28] = {
            "OsThunkDdGetBltStatus", "OsThunkDdGetDC", "OsThunkDdGetDriverInfo", "OsThunkDdGetDriverState",
            "OsThunkDdGetDxHandle", "OsThunkDdGetFlipStatus", "OsThunkDdGetInternalMoCompInfo",
            "OsThunkDdGetMoCompBuffInfo", "OsThunkDdGetMoCompFormats", "OsThunkDdGetMoCompGuids",
            "OsThunkDdGetScanLine", "OsThunkDdLock", "OsThunkDdLockD3D", "OsThunkDdQueryDirectDrawObject",
            "OsThunkDdQueryMoCompStatus", "OsThunkDdReenableDirectDrawObject", "OsThunkDdReleaseDC",
            "OsThunkDdRenderMoComp", "OsThunkDdResetVisrgn", "OsThunkDdSetColorKey",
            "OsThunkDdSetExclusiveMode", "OsThunkDdSetGammaRamp", "OsThunkDdSetOverlayPosition",
            "OsThunkDdUnattachSurface", "OsThunkDdUnlock", "OsThunkDdUnlockD3D",
            "OsThunkDdUpdateOverlay", "OsThunkDdWaitForVerticalBlank"
        };
        snprintf(out, cap, "exp:%07lX:%07lX",
                 probe_exports_mask(g_d3d8thk, e1, 28),
                 probe_exports_mask(g_d3d8thk, e2, 28));
        return;
    }
    case 1: { /* NULL/bad handle delete & destroy checks */
        BOOL r1 = p_OsThunkDdDeleteDirectDrawObject ? p_OsThunkDdDeleteDirectDrawObject(bad_h) : FALSE;
        BOOL r2 = p_OsThunkDdDeleteSurfaceObject ? p_OsThunkDdDeleteSurfaceObject(bad_h) : FALSE;
        DWORD r3 = p_OsThunkDdDestroySurface ? p_OsThunkDdDestroySurface(bad_h, TRUE) : 0xFFFFu;
        DWORD r4 = p_OsThunkDdDestroyD3DBuffer ? p_OsThunkDdDestroyD3DBuffer(bad_h) : 0xFFFFu;
        BOOL r5 = p_OsThunkDdAttachSurface ? p_OsThunkDdAttachSurface(bad_h, bad_h) : FALSE;
        snprintf(out, cap, "del:%d:%d:%d:%lu:%lu:%d", bad_h != NULL, r1 ? 1 : 0, r2 ? 1 : 0, H(r3), H(r4), r5 ? 1 : 0);
        return;
    }
    case 2: { /* NULL/bad handle lock/unlock/DC checks */
        S109_DD_LOCK ld;
        S109_DD_UNLOCK ud;
        memset(&ld, 0, sizeof(ld));
        memset(&ud, 0, sizeof(ud));
        DWORD r1 = p_OsThunkDdLock ? p_OsThunkDdLock(bad_h, &ld, NULL) : 0xFFFFu;
        DWORD r2 = p_OsThunkDdUnlock ? p_OsThunkDdUnlock(bad_h, &ud) : 0xFFFFu;
        DWORD r3 = p_OsThunkDdLockD3D ? p_OsThunkDdLockD3D(bad_h, &ld) : 0xFFFFu;
        DWORD r4 = p_OsThunkDdUnlockD3D ? p_OsThunkDdUnlockD3D(bad_h, &ud) : 0xFFFFu;
        HDC dc = p_OsThunkDdGetDC ? p_OsThunkDdGetDC(bad_h, NULL) : NULL;
        BOOL r5 = p_OsThunkDdReleaseDC ? p_OsThunkDdReleaseDC(bad_h) : FALSE;
        snprintf(out, cap, "lock:%d:%lu:%lu:%lu:%lu:%d:%d",
                 bad_h != NULL, H(r1), H(r2), H(r3), H(r4), dc != NULL, r5 ? 1 : 0);
        return;
    }
    case 3: { /* NULL/bad handle status & driver queries */
        BYTE zbuf[64];
        memset(zbuf, 0, sizeof(zbuf));
        DWORD r1 = p_OsThunkDdCanCreateSurface ? p_OsThunkDdCanCreateSurface(bad_h, zbuf) : 0xFFFFu;
        DWORD r2 = p_OsThunkDdGetBltStatus ? p_OsThunkDdGetBltStatus(bad_h, zbuf) : 0xFFFFu;
        DWORD r3 = p_OsThunkDdGetFlipStatus ? p_OsThunkDdGetFlipStatus(bad_h, zbuf) : 0xFFFFu;
        DWORD r4 = p_OsThunkDdGetScanLine ? p_OsThunkDdGetScanLine(bad_h, zbuf) : 0xFFFFu;
        DWORD r5 = p_OsThunkDdWaitForVerticalBlank ? p_OsThunkDdWaitForVerticalBlank(bad_h, zbuf) : 0xFFFFu;
        snprintf(out, cap, "stat:%d:%lu:%lu:%lu:%lu:%lu", bad_h != NULL, H(r1), H(r2), H(r3), H(r4), H(r5));
        return;
    }
    case 4: { /* NULL/bad handle driver info/state/dxhandle/visrgn/mocomp */
        BYTE zbuf[64];
        memset(zbuf, 0, sizeof(zbuf));
        DWORD r1 = p_OsThunkDdGetDriverInfo ? p_OsThunkDdGetDriverInfo(bad_h, zbuf) : 0xFFFFu;
        DWORD r2 = p_OsThunkDdGetDriverState ? p_OsThunkDdGetDriverState(NULL) : 0xFFFFu;
        HANDLE hdx = p_OsThunkDdGetDxHandle ? p_OsThunkDdGetDxHandle(bad_h, bad_h, FALSE) : NULL;
        BOOL r3 = p_OsThunkDdResetVisrgn ? p_OsThunkDdResetVisrgn(bad_h, NULL) : FALSE;
        DWORD r4 = p_OsThunkDdGetMoCompGuids ? p_OsThunkDdGetMoCompGuids(bad_h, zbuf) : 0xFFFFu;
        DWORD r5 = p_OsThunkDdDestroyMoComp ? p_OsThunkDdDestroyMoComp(bad_h, zbuf) : 0xFFFFu;
        snprintf(out, cap, "drv:%d:%lu:%lu:%d:%d:%lu:%lu",
                 bad_h != NULL, H(r1), H(r2), hdx != NULL, r3 ? 1 : 0, H(r4), H(r5));
        return;
    }
    case 5: { /* D3D context NULL/invalid-handle error codes */
        S109_D3D_CTXCREATE cc;
        S109_D3D_CTXDESTROY cd;
        S109_D3D_VALTSS vt;
        memset(&cc, 0, sizeof(cc));
        memset(&cd, 0, sizeof(cd));
        memset(&vt, 0, sizeof(vt));
        cc.dwPID = GetCurrentProcessId();
        cd.dwhContext = (a & 1) ? 0u : 0xBAD0u;
        vt.dwhContext = cd.dwhContext;
        DWORD r1 = p_OsThunkD3dContextCreate ? p_OsThunkD3dContextCreate(bad_h, bad_h, NULL, &cc) : 0xFFFFu;
        DWORD r2 = p_OsThunkD3dContextDestroy ? p_OsThunkD3dContextDestroy(&cd) : 0xFFFFu;
        DWORD r3 = p_OsThunkD3dContextDestroyAll ? p_OsThunkD3dContextDestroyAll(NULL) : 0xFFFFu;
        DWORD r4 = p_OsThunkD3dValidateTextureStageState ? p_OsThunkD3dValidateTextureStageState(&vt) : 0xFFFFu;
        snprintf(out, cap, "d3d:%d:%lu:%lu:%lu:%lu", bad_h != NULL, H(r1), H(r2), H(r3), H(r4));
        return;
    }
    case 6: { /* OsThunkDdCreateDirectDrawObject(NULL) + lifecycle if supported */
        HANDLE hdd = p_OsThunkDdCreateDirectDrawObject ? p_OsThunkDdCreateDirectDrawObject(NULL) : NULL;
        if (!hdd) {
            snprintf(out, cap, "life:no_dd");
            return;
        }
        S109_DD_AVAIL am;
        memset(&am, 0, sizeof(am));
        DWORD rav = p_OsThunkDdGetAvailDriverMemory ? p_OsThunkDdGetAvailDriverMemory(hdd, &am) : 0xFFFFu;
        DWORD desc[32];
        memset(desc, 0, sizeof(desc));
        desc[0] = 108; desc[1] = 6; desc[2] = 16; desc[3] = 16;
        S109_DD_CREATESURF csd;
        memset(&csd, 0, sizeof(csd));
        HANDLE s1 = NULL;
        DWORD rcs = p_OsThunkDdCreateSurface ? p_OsThunkDdCreateSurface(hdd, &s1, desc, NULL, NULL, NULL, &csd, NULL) : 0xFFFFu;
        DWORD rlk = 0xFFFFu, rul = 0xFFFFu, rds = 0xFFFFu;
        int lp_ok = 0;
        if (s1) {
            S109_DD_LOCK ld; S109_DD_UNLOCK ud;
            memset(&ld, 0, sizeof(ld)); memset(&ud, 0, sizeof(ud));
            rlk = p_OsThunkDdLock ? p_OsThunkDdLock(s1, &ld, NULL) : 0xFFFFu;
            lp_ok = (ld.lpSurfData != NULL) ? 1 : 0;
            rul = p_OsThunkDdUnlock ? p_OsThunkDdUnlock(s1, &ud) : 0xFFFFu;
            rds = p_OsThunkDdDestroySurface ? p_OsThunkDdDestroySurface(s1, TRUE) : 0xFFFFu;
        }
        BOOL rdd = p_OsThunkDdDeleteDirectDrawObject ? p_OsThunkDdDeleteDirectDrawObject(hdd) : FALSE;
        snprintf(out, cap, "life:dd=1:%lu:%d:%lu:%d:%lu:%d:%lu:%lu:%d",
                 H(rav), am.dwTotal > 0, H(rcs), s1 != NULL, H(rlk), lp_ok, H(rul), H(rds), rdd ? 1 : 0);
        return;
    }
    case 7: { /* NULL data pointer checks */
        DWORD r1 = p_OsThunkDdGetAvailDriverMemory ? p_OsThunkDdGetAvailDriverMemory(NULL, NULL) : 0xFFFFu;
        DWORD r2 = p_OsThunkDdLock ? p_OsThunkDdLock(NULL, NULL, NULL) : 0xFFFFu;
        DWORD r3 = p_OsThunkDdUnlock ? p_OsThunkDdUnlock(NULL, NULL) : 0xFFFFu;
        DWORD r4 = p_OsThunkD3dContextDestroy ? p_OsThunkD3dContextDestroy(NULL) : 0xFFFFu;
        DWORD r5 = p_OsThunkD3dValidateTextureStageState ? p_OsThunkD3dValidateTextureStageState(NULL) : 0xFFFFu;
        snprintf(out, cap, "nptr:%lu:%lu:%lu:%lu:%lu", H(r1), H(r2), H(r3), H(r4), H(r5));
        return;
    }
    }
}

static void fuzz_s109_d3d8thk(void)
{
    GUARD_TRY
    g_d3d8thk = LoadLibraryA("d3d8thk.dll");
    if (g_d3d8thk) {
        LOAD(g_d3d8thk, OsThunkDdCreateDirectDrawObject);
        LOAD(g_d3d8thk, OsThunkDdDeleteDirectDrawObject);
        LOAD(g_d3d8thk, OsThunkDdDeleteSurfaceObject);
        LOAD(g_d3d8thk, OsThunkDdDestroySurface);
        LOAD(g_d3d8thk, OsThunkDdDestroyD3DBuffer);
        LOAD(g_d3d8thk, OsThunkDdAttachSurface);
        LOAD(g_d3d8thk, OsThunkDdCanCreateSurface);
        LOAD(g_d3d8thk, OsThunkDdGetAvailDriverMemory);
        LOAD(g_d3d8thk, OsThunkDdCreateSurface);
        LOAD(g_d3d8thk, OsThunkDdLock);
        LOAD(g_d3d8thk, OsThunkDdUnlock);
        LOAD(g_d3d8thk, OsThunkDdLockD3D);
        LOAD(g_d3d8thk, OsThunkDdUnlockD3D);
        LOAD(g_d3d8thk, OsThunkDdGetDC);
        LOAD(g_d3d8thk, OsThunkDdReleaseDC);
        LOAD(g_d3d8thk, OsThunkDdGetBltStatus);
        LOAD(g_d3d8thk, OsThunkDdGetFlipStatus);
        LOAD(g_d3d8thk, OsThunkDdGetScanLine);
        LOAD(g_d3d8thk, OsThunkDdWaitForVerticalBlank);
        LOAD(g_d3d8thk, OsThunkDdGetDriverInfo);
        LOAD(g_d3d8thk, OsThunkDdGetDriverState);
        LOAD(g_d3d8thk, OsThunkDdGetDxHandle);
        LOAD(g_d3d8thk, OsThunkDdResetVisrgn);
        LOAD(g_d3d8thk, OsThunkD3dContextCreate);
        LOAD(g_d3d8thk, OsThunkD3dContextDestroy);
        LOAD(g_d3d8thk, OsThunkD3dContextDestroyAll);
        LOAD(g_d3d8thk, OsThunkD3dValidateTextureStageState);
        LOAD(g_d3d8thk, OsThunkDdGetMoCompGuids);
        LOAD(g_d3d8thk, OsThunkDdDestroyMoComp);
    }
    GUARD_END

    run_domain("s109_d3d8thk", 0x1090202ULL, 8, g_d3d8thk != NULL, "MISSING_DLL", d2_step);
}

/* ============================================================================
 * DOMAIN 3: fuzz.s109_msdelta (200 steps) - msdelta.dll
 * ============================================================================ */

typedef INT64 S109_DELTA_FT;
typedef INT64 S109_DELTA_FL;
typedef struct { const void *lpcStart; SIZE_T uSize; BOOL Editable; } S109_DELTA_IN;
typedef struct { void *lpStart; SIZE_T uSize; } S109_DELTA_OUT;
typedef struct { DWORD HashSize; BYTE HashValue[32]; } S109_DELTA_HASH;
typedef struct {
    S109_DELTA_FT FileTypeSet, FileType;
    S109_DELTA_FL Flags;
    SIZE_T TargetSize;
    FILETIME TargetFileTime;
    DWORD TargetHashAlgId;
    S109_DELTA_HASH TargetHash;
} S109_DELTA_HDR;

static HMODULE g_msdelta;
static BOOL (WINAPI *p_CreateDeltaB)(S109_DELTA_FT, S109_DELTA_FL, S109_DELTA_FL,
                                     S109_DELTA_IN, S109_DELTA_IN, S109_DELTA_IN, S109_DELTA_IN, S109_DELTA_IN,
                                     const FILETIME *, DWORD, S109_DELTA_OUT *);
static BOOL (WINAPI *p_CreateDeltaA)(S109_DELTA_FT, S109_DELTA_FL, S109_DELTA_FL,
                                     LPCSTR, LPCSTR, LPCSTR, LPCSTR, S109_DELTA_IN,
                                     const FILETIME *, DWORD, LPCSTR);
static BOOL (WINAPI *p_CreateDeltaW)(S109_DELTA_FT, S109_DELTA_FL, S109_DELTA_FL,
                                     LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, S109_DELTA_IN,
                                     const FILETIME *, DWORD, LPCWSTR);
static BOOL (WINAPI *p_ApplyDeltaB)(S109_DELTA_FL, S109_DELTA_IN, S109_DELTA_IN, S109_DELTA_OUT *);
static BOOL (WINAPI *p_ApplyDeltaProvidedB)(S109_DELTA_FL, S109_DELTA_IN, S109_DELTA_IN, void *, SIZE_T);
static BOOL (WINAPI *p_ApplyDeltaA)(S109_DELTA_FL, LPCSTR, LPCSTR, LPCSTR);
static BOOL (WINAPI *p_ApplyDeltaW)(S109_DELTA_FL, LPCWSTR, LPCWSTR, LPCWSTR);
static BOOL (WINAPI *p_GetDeltaInfoB)(S109_DELTA_IN, S109_DELTA_HDR *);
static BOOL (WINAPI *p_GetDeltaInfoA)(LPCSTR, S109_DELTA_HDR *);
static BOOL (WINAPI *p_GetDeltaInfoW)(LPCWSTR, S109_DELTA_HDR *);
static BOOL (WINAPI *p_GetDeltaSignatureB)(S109_DELTA_FT, DWORD, S109_DELTA_IN, S109_DELTA_HASH *);
static BOOL (WINAPI *p_GetDeltaSignatureA)(S109_DELTA_FT, DWORD, LPCSTR, S109_DELTA_HASH *);
static BOOL (WINAPI *p_GetDeltaSignatureW)(S109_DELTA_FT, DWORD, LPCWSTR, S109_DELTA_HASH *);
static BOOL (WINAPI *p_DeltaNormalizeProvidedB)(S109_DELTA_FT, S109_DELTA_FL, S109_DELTA_IN, void *, SIZE_T);
static BOOL (WINAPI *p_DeltaFree)(void *);

static void d3_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)c; (void)d;
    static const DWORD algs[3] = { 0x800Cu /* SHA256 */, 0x8004u /* SHA1 */, 0x8003u /* MD5 */ };
    S109_DELTA_IN empty_in = { NULL, 0, FALSE };
    switch (op) {
    case 0: { /* All 15 documented exports + HashBuffer presence check */
        static const char *const exps[16] = {
            "ApplyDeltaA", "ApplyDeltaB", "ApplyDeltaProvidedB", "ApplyDeltaW",
            "CreateDeltaA", "CreateDeltaB", "CreateDeltaW", "DeltaFree",
            "DeltaNormalizeProvidedB", "GetDeltaInfoA", "GetDeltaInfoB", "GetDeltaInfoW",
            "GetDeltaSignatureA", "GetDeltaSignatureB", "GetDeltaSignatureW", "HashBuffer"
        };
        snprintf(out, cap, "exp:%04lX", probe_exports_mask(g_msdelta, exps, 16));
        return;
    }
    case 1: { /* CreateDeltaB -> GetDeltaInfoB -> GetDeltaSignatureB -> ApplyDeltaB -> ApplyDeltaProvidedB -> DeltaFree */
        char src[64], tgt[72];
        snprintf(src, sizeof(src), "SRC_HEADER_%04u_SHARED_PAYLOAD_ABCDEFGH_TAIL", (unsigned)(a % 1000u));
        snprintf(tgt, sizeof(tgt), "SRC_HEADER_%04u_PATCHED_PAYLOAD_ABCDEFGH_TAIL_%02u", (unsigned)(a % 1000u), (unsigned)(b % 99u));
        DWORD alg = algs[b % 3u];
        S109_DELTA_IN s_in = { src, strlen(src), FALSE };
        S109_DELTA_IN t_in = { tgt, strlen(tgt), FALSE };
        S109_DELTA_OUT d_out = { NULL, 0 }, r_out = { NULL, 0 };
        FILETIME ft = { 0x12345678u, 0x01DB0000u };
        SetLastError(0);
        BOOL c_ok = p_CreateDeltaB ? p_CreateDeltaB(1 /* RAW */, 0, 0, s_in, t_in, empty_in, empty_in, empty_in, &ft, alg, &d_out) : FALSE;
        DWORD ec = c_ok ? 0u : GetLastError();
        int magic = (c_ok && d_out.lpStart && d_out.uSize >= 4 && memcmp(d_out.lpStart, "PA30", 4) == 0) ? 1 : 0;
        S109_DELTA_IN d_in = { d_out.lpStart, d_out.uSize, FALSE };
        S109_DELTA_HDR hdr;
        S109_DELTA_HASH sig;
        memset(&hdr, 0, sizeof(hdr));
        memset(&sig, 0, sizeof(sig));
        BOOL i_ok = (c_ok && p_GetDeltaInfoB) ? p_GetDeltaInfoB(d_in, &hdr) : FALSE;
        BOOL s_ok = (c_ok && p_GetDeltaSignatureB) ? p_GetDeltaSignatureB(1, alg, t_in, &sig) : FALSE;
        int hmatch = (i_ok && s_ok && sig.HashSize == hdr.TargetHash.HashSize && sig.HashSize > 0 &&
                      memcmp(sig.HashValue, hdr.TargetHash.HashValue, sig.HashSize) == 0) ? 1 : 0;
        BOOL a_ok = (c_ok && p_ApplyDeltaB) ? p_ApplyDeltaB(0, s_in, d_in, &r_out) : FALSE;
        int amatch = (a_ok && r_out.lpStart && r_out.uSize == strlen(tgt) && memcmp(r_out.lpStart, tgt, r_out.uSize) == 0) ? 1 : 0;
        char small_b[4] = {0}, full_b[96] = {0};
        SetLastError(0);
        BOOL p_sm = (c_ok && p_ApplyDeltaProvidedB) ? p_ApplyDeltaProvidedB(0, s_in, d_in, small_b, sizeof(small_b)) : FALSE;
        DWORD ep_sm = p_sm ? 0u : GetLastError();
        BOOL p_ok = (c_ok && p_ApplyDeltaProvidedB) ? p_ApplyDeltaProvidedB(0, s_in, d_in, full_b, sizeof(full_b)) : FALSE;
        int pmatch = (p_ok && memcmp(full_b, tgt, strlen(tgt)) == 0) ? 1 : 0;
        BOOL fr1 = (r_out.lpStart && p_DeltaFree) ? p_DeltaFree(r_out.lpStart) : FALSE;
        BOOL fr2 = (d_out.lpStart && p_DeltaFree) ? p_DeltaFree(d_out.lpStart) : FALSE;
        snprintf(out, cap, "rt:%04lX:%d:%lu:%d:%d:%d:%lu:%d:%d:%d:%d:%lu:%d:%d:%d",
                 H(alg), c_ok ? 1 : 0, H(ec), magic, i_ok ? 1 : 0,
                 hdr.TargetSize == strlen(tgt), H(hdr.TargetHash.HashSize),
                 hmatch, a_ok ? 1 : 0, amatch, p_sm ? 1 : 0, H(ep_sm), pmatch, fr1 ? 1 : 0, fr2 ? 1 : 0);
        return;
    }
    case 2: { /* GetDeltaInfoA / GetDeltaInfoW / GetDeltaInfoB NULL & corrupt-input error codes */
        S109_DELTA_HDR hdr;
        memset(&hdr, 0, sizeof(hdr));
        SetLastError(0);
        BOOL r1 = p_GetDeltaInfoA ? p_GetDeltaInfoA(NULL, &hdr) : FALSE;
        DWORD e1 = GetLastError();
        SetLastError(0);
        BOOL r2 = p_GetDeltaInfoW ? p_GetDeltaInfoW(NULL, &hdr) : FALSE;
        DWORD e2 = GetLastError();
        SetLastError(0);
        BOOL r3 = p_GetDeltaInfoA ? p_GetDeltaInfoA("C:\\no_such_s109_delta.bin", &hdr) : FALSE;
        DWORD e3 = GetLastError();
        static const BYTE junk[16] = { 'B','A','D','!',1,2,3,4,5,6,7,8,9,10,11,12 };
        S109_DELTA_IN jin = { junk, sizeof(junk), FALSE };
        SetLastError(0);
        BOOL r4 = p_GetDeltaInfoB ? p_GetDeltaInfoB(jin, &hdr) : FALSE;
        DWORD e4 = GetLastError();
        SetLastError(0);
        BOOL r5 = p_GetDeltaInfoB ? p_GetDeltaInfoB(jin, NULL) : FALSE;
        DWORD e5 = GetLastError();
        snprintf(out, cap, "infoerr:%d:%lu:%d:%lu:%d:%lu:%d:%lu:%d:%lu",
                 r1 ? 1 : 0, H(e1), r2 ? 1 : 0, H(e2), r3 ? 1 : 0, H(e3), r4 ? 1 : 0, H(e4), r5 ? 1 : 0, H(e5));
        return;
    }
    case 3: { /* CreateDeltaB / ApplyDeltaB NULL & invalid-arg error codes */
        S109_DELTA_OUT dout = { NULL, 0 };
        static const char msg[] = "hello";
        S109_DELTA_IN ok_in = { msg, 5, FALSE };
        S109_DELTA_IN bad_in = { NULL, 10, FALSE };
        SetLastError(0);
        BOOL r1 = p_CreateDeltaB ? p_CreateDeltaB(0, 0, 0, ok_in, ok_in, empty_in, empty_in, empty_in, NULL, 0x800C, &dout) : FALSE;
        DWORD e1 = GetLastError();
        SetLastError(0);
        BOOL r2 = p_CreateDeltaB ? p_CreateDeltaB(1, 0, 0, bad_in, ok_in, empty_in, empty_in, empty_in, NULL, 0x800C, &dout) : FALSE;
        DWORD e2 = GetLastError();
        SetLastError(0);
        BOOL r3 = p_CreateDeltaB ? p_CreateDeltaB(1, 0, 0, ok_in, ok_in, empty_in, empty_in, empty_in, NULL, 0x800C, NULL) : FALSE;
        DWORD e3 = GetLastError();
        SetLastError(0);
        BOOL r4 = p_ApplyDeltaB ? p_ApplyDeltaB(0, ok_in, empty_in, &dout) : FALSE;
        DWORD e4 = GetLastError();
        SetLastError(0);
        BOOL r5 = p_ApplyDeltaB ? p_ApplyDeltaB(0, ok_in, ok_in, NULL) : FALSE;
        DWORD e5 = GetLastError();
        if (dout.lpStart && p_DeltaFree) p_DeltaFree(dout.lpStart);
        snprintf(out, cap, "cberr:%d:%lu:%d:%lu:%d:%lu:%d:%lu:%d:%lu",
                 r1 ? 1 : 0, H(e1), r2 ? 1 : 0, H(e2), r3 ? 1 : 0, H(e3), r4 ? 1 : 0, H(e4), r5 ? 1 : 0, H(e5));
        return;
    }
    case 4: { /* GetDeltaSignatureB/A/W valid + invalid-arg error codes */
        static const char data[] = "msdelta_sig_probe_payload";
        S109_DELTA_IN in = { data, sizeof(data) - 1, FALSE };
        S109_DELTA_HASH h1;
        memset(&h1, 0, sizeof(h1));
        SetLastError(0);
        BOOL r1 = p_GetDeltaSignatureB ? p_GetDeltaSignatureB(1, algs[a % 3u], in, &h1) : FALSE;
        DWORD e1 = r1 ? 0u : GetLastError();
        SetLastError(0);
        BOOL r2 = p_GetDeltaSignatureB ? p_GetDeltaSignatureB(0, 0x800C, in, &h1) : FALSE;
        DWORD e2 = GetLastError();
        SetLastError(0);
        BOOL r3 = p_GetDeltaSignatureB ? p_GetDeltaSignatureB(1, 0x800C, in, NULL) : FALSE;
        DWORD e3 = GetLastError();
        SetLastError(0);
        BOOL r4 = p_GetDeltaSignatureA ? p_GetDeltaSignatureA(1, 0x800C, NULL, &h1) : FALSE;
        DWORD e4 = GetLastError();
        SetLastError(0);
        BOOL r5 = p_GetDeltaSignatureW ? p_GetDeltaSignatureW(1, 0x800C, L"C:\\no_such_s109.bin", &h1) : FALSE;
        DWORD e5 = GetLastError();
        snprintf(out, cap, "sig:%d:%lu:%lu:%02X:%d:%lu:%d:%lu:%d:%lu:%d:%lu",
                 r1 ? 1 : 0, H(e1), H(h1.HashSize), (unsigned)h1.HashValue[0],
                 r2 ? 1 : 0, H(e2), r3 ? 1 : 0, H(e3), r4 ? 1 : 0, H(e4), r5 ? 1 : 0, H(e5));
        return;
    }
    case 5: { /* DeltaNormalizeProvidedB valid RAW/PE + NULL/invalid-arg + DeltaFree(NULL) */
        BYTE raw[32];
        memset(raw, (int)(a & 0x7Fu), sizeof(raw));
        SetLastError(0);
        BOOL r1 = p_DeltaNormalizeProvidedB ? p_DeltaNormalizeProvidedB(1 /* RAW */, 0, empty_in, raw, sizeof(raw)) : FALSE;
        DWORD e1 = r1 ? 0u : GetLastError();
        SetLastError(0);
        BOOL r2 = p_DeltaNormalizeProvidedB ? p_DeltaNormalizeProvidedB(0, 0, empty_in, raw, sizeof(raw)) : FALSE;
        DWORD e2 = GetLastError();
        SetLastError(0);
        BOOL r3 = p_DeltaNormalizeProvidedB ? p_DeltaNormalizeProvidedB(1, 0, empty_in, NULL, 16) : FALSE;
        DWORD e3 = GetLastError();
        SetLastError(0);
        BOOL r4 = p_DeltaFree ? p_DeltaFree(NULL) : FALSE;
        DWORD e4 = r4 ? 0u : GetLastError();
        snprintf(out, cap, "norm:%d:%lu:%d:%lu:%d:%lu:%d:%lu",
                 r1 ? 1 : 0, H(e1), r2 ? 1 : 0, H(e2), r3 ? 1 : 0, H(e3), r4 ? 1 : 0, H(e4));
        return;
    }
    case 6: { /* File-based CreateDeltaA/W -> GetDeltaInfoA/W -> ApplyDeltaA/W round-trip */
        char fsrc[MAX_PATH + 32], ftgt[MAX_PATH + 32], fdel[MAX_PATH + 32], fout[MAX_PATH + 32];
        snprintf(fsrc, sizeof(fsrc), "%s\\s_%u.bin", g_scratch_a, (unsigned)(a % 16u));
        snprintf(ftgt, sizeof(ftgt), "%s\\t_%u.bin", g_scratch_a, (unsigned)(a % 16u));
        snprintf(fdel, sizeof(fdel), "%s\\d_%u.bin", g_scratch_a, (unsigned)(a % 16u));
        snprintf(fout, sizeof(fout), "%s\\o_%u.bin", g_scratch_a, (unsigned)(a % 16u));
        const char *sd = "FILE_SRC_PAYLOAD_0123456789_SHARED";
        const char *td = "FILE_SRC_PAYLOAD_0123456789_MODIFIED!";
        HANDLE hf = CreateFileA(fsrc, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD wr = 0;
        if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, sd, (DWORD)strlen(sd), &wr, NULL); CloseHandle(hf); }
        hf = CreateFileA(ftgt, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, td, (DWORD)strlen(td), &wr, NULL); CloseHandle(hf); }
        BOOL r1 = p_CreateDeltaA ? p_CreateDeltaA(1, 0, 0, fsrc, ftgt, NULL, NULL, empty_in, NULL, 0x800C, fdel) : FALSE;
        S109_DELTA_HDR hdr;
        memset(&hdr, 0, sizeof(hdr));
        BOOL r2 = (r1 && p_GetDeltaInfoA) ? p_GetDeltaInfoA(fdel, &hdr) : FALSE;
        BOOL r3 = (r1 && p_ApplyDeltaA) ? p_ApplyDeltaA(0, fsrc, fdel, fout) : FALSE;
        S109_DELTA_HASH sig;
        memset(&sig, 0, sizeof(sig));
        BOOL r4 = (r3 && p_GetDeltaSignatureA) ? p_GetDeltaSignatureA(1, 0x800C, fout, &sig) : FALSE;
        int sm = (r2 && r4 && sig.HashSize == 32 && memcmp(sig.HashValue, hdr.TargetHash.HashValue, 32) == 0) ? 1 : 0;
        DeleteFileA(fsrc); DeleteFileA(ftgt); DeleteFileA(fdel); DeleteFileA(fout);
        snprintf(out, cap, "fileA:%d:%d:%d:%d:%d", r1 ? 1 : 0, r2 ? 1 : 0, hdr.TargetSize == strlen(td), r3 ? 1 : 0, sm);
        return;
    }
    case 7: { /* CreateDeltaW / ApplyDeltaW NULL-arg error codes */
        SetLastError(0);
        BOOL r1 = p_CreateDeltaW ? p_CreateDeltaW(1, 0, 0, NULL, NULL, NULL, NULL, empty_in, NULL, 0x800C, NULL) : FALSE;
        DWORD e1 = GetLastError();
        SetLastError(0);
        BOOL r2 = p_ApplyDeltaW ? p_ApplyDeltaW(0, NULL, NULL, NULL) : FALSE;
        DWORD e2 = GetLastError();
        SetLastError(0);
        BOOL r3 = p_ApplyDeltaA ? p_ApplyDeltaA(0, NULL, NULL, NULL) : FALSE;
        DWORD e3 = GetLastError();
        snprintf(out, cap, "fnerr:%d:%lu:%d:%lu:%d:%lu", r1 ? 1 : 0, H(e1), r2 ? 1 : 0, H(e2), r3 ? 1 : 0, H(e3));
        return;
    }
    }
}

static void fuzz_s109_msdelta(void)
{
    GUARD_TRY
    g_msdelta = LoadLibraryA("msdelta.dll");
    if (g_msdelta) {
        LOAD(g_msdelta, CreateDeltaB);
        LOAD(g_msdelta, CreateDeltaA);
        LOAD(g_msdelta, CreateDeltaW);
        LOAD(g_msdelta, ApplyDeltaB);
        LOAD(g_msdelta, ApplyDeltaProvidedB);
        LOAD(g_msdelta, ApplyDeltaA);
        LOAD(g_msdelta, ApplyDeltaW);
        LOAD(g_msdelta, GetDeltaInfoB);
        LOAD(g_msdelta, GetDeltaInfoA);
        LOAD(g_msdelta, GetDeltaInfoW);
        LOAD(g_msdelta, GetDeltaSignatureB);
        LOAD(g_msdelta, GetDeltaSignatureA);
        LOAD(g_msdelta, GetDeltaSignatureW);
        LOAD(g_msdelta, DeltaNormalizeProvidedB);
        LOAD(g_msdelta, DeltaFree);
    }
    GUARD_END

    run_domain("s109_msdelta", 0x1090303ULL, 8, g_msdelta != NULL, "MISSING_DLL", d3_step);
}

/* ============================================================================
 * DOMAIN 4: fuzz.s109_svrapi_olethk32 (200 steps) - svrapi.dll + olethk32.dll
 * ============================================================================ */

static HMODULE g_svrapi;
static DWORD (WINAPI *p_NetServerGetInfo)(LPCSTR, short, char *, WORD, WORD *);
static DWORD (WINAPI *p_NetSecurityGetInfo)(LPCSTR, short, char *, WORD, WORD *);
static DWORD (WINAPI *p_NetShareEnum)(LPCSTR, short, char *, WORD, WORD *, WORD *);
static DWORD (WINAPI *p_NetShareGetInfo)(LPCSTR, LPCSTR, short, char *, WORD, WORD *);
static DWORD (WINAPI *p_NetShareAdd)(LPCSTR, short, LPCSTR, WORD);
static DWORD (WINAPI *p_NetShareDel)(LPCSTR, LPCSTR, WORD);
static DWORD (WINAPI *p_NetAccessEnum)(LPCSTR, char *, short, short, char *, WORD, WORD *, WORD *);
static DWORD (WINAPI *p_NetAccessGetInfo)(LPCSTR, char *, short, char *, WORD, WORD *);
static DWORD (WINAPI *p_NetAccessGetUserPerms)(char *, char *, char *, WORD *);
static DWORD (WINAPI *p_NetAccessCheck)(char *, char *, char *, WORD, WORD *);
static DWORD (WINAPI *p_NetAccessAdd)(LPCSTR, short, char *, WORD);
static DWORD (WINAPI *p_NetAccessDel)(LPCSTR, char *);

static HMODULE g_olethk32;
static HRESULT (WINAPI *p_ThkMgrInitialize)(DWORD, DWORD, DWORD);
static HRESULT (WINAPI *p_ThkMgrUninitialize)(DWORD, DWORD, DWORD);
static HRESULT (WINAPI *p_IntOpInitialize)(void *, DWORD, DWORD);
static HRESULT (WINAPI *p_IntOpUninitialize)(void *, DWORD, DWORD);
static HRESULT (WINAPI *p_TransformHRESULT_1632)(HRESULT);
static HRESULT (WINAPI *p_TransformHRESULT_3216)(HRESULT);
static HRESULT (WINAPI *p_ConvertHr1632Thunk)(HRESULT, DWORD, DWORD);
static HRESULT (WINAPI *p_ConvertHr3216Thunk)(HRESULT, DWORD, DWORD);
static HRESULT (WINAPI *p_ConvertObjDescriptor)(const void *, void **);
static HRESULT (WINAPI *p_InvokeOn32)(DWORD, void *, void *);
static HRESULT (WINAPI *p_CallbackProcessing_3216)(DWORD, void *, void *);
static HRESULT (WINAPI *p_IUnknownObj32)(void *, DWORD, void *);
static HRESULT (WINAPI *p_CSm16ReleaseHandler_Release32)(void *, DWORD, DWORD);
static DWORD   (WINAPI *p_ThkAddAppCompatFlag)(DWORD);

typedef struct {
    ULONG cbSize;
    GUID clsid;
    DWORD dwDrawAspect;
    LONG sizel_cx, sizel_cy;
    LONG pointl_x, pointl_y;
    DWORD dwStatus;
    DWORD dwFullUserTypeName;
    DWORD dwSrcOfCopy;
} S109_OBJDESC;

static SW_NOINLINE HRESULT call_thk_inv(void)  { return p_InvokeOn32 ? p_InvokeOn32(0, NULL, NULL) : E_NOTIMPL; }
static SW_NOINLINE HRESULT call_thk_cb(void)   { return p_CallbackProcessing_3216 ? p_CallbackProcessing_3216(0, NULL, NULL) : E_NOTIMPL; }
static SW_NOINLINE HRESULT call_thk_unk(void)  { return p_IUnknownObj32 ? p_IUnknownObj32(NULL, 0, NULL) : E_NOTIMPL; }
static SW_NOINLINE HRESULT call_thk_rel(void)  { return p_CSm16ReleaseHandler_Release32 ? p_CSm16ReleaseHandler_Release32(NULL, 0, 0) : E_NOTIMPL; }

static void d4_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)b; (void)c; (void)d;
    if (op < 4) {
        if (!g_svrapi) { snprintf(out, cap, "svr:MISSING_DLL"); return; }
        switch (op) {
        case 0: {
            static const char *const exps[16] = {
                "NetShareAdd", "NetShareDel", "NetShareEnum", "NetShareGetInfo", "NetShareSetInfo",
                "NetAccessAdd", "NetAccessDel", "NetAccessEnum", "NetAccessGetInfo", "NetAccessSetInfo",
                "NetAccessGetUserPerms", "NetAccessCheck", "NetServerGetInfo", "NetSecurityGetInfo",
                "NetSessionEnum", "NetFileEnum"
            };
            char buf[512] = {0};
            WORD avail = 0;
            DWORD r1 = p_NetServerGetInfo ? p_NetServerGetInfo(NULL, 1, buf, sizeof(buf), &avail) : 0xFFFFu;
            DWORD r2 = p_NetServerGetInfo ? p_NetServerGetInfo(NULL, 99, buf, sizeof(buf), &avail) : 0xFFFFu;
            DWORD r3 = p_NetSecurityGetInfo ? p_NetSecurityGetInfo(NULL, 1, buf, sizeof(buf), &avail) : 0xFFFFu;
            snprintf(out, cap, "svr0:%04lX:%lu:%d:%lu:%lu",
                     probe_exports_mask(g_svrapi, exps, 16), H(r1), avail > 0, H(r2), H(r3));
            return;
        }
        case 1: { /* NetShare* read-only & invalid-arg checks (zero host share mutations) */
            char buf[512] = {0};
            WORD read = 0, tot = 0, avail = 0;
            DWORD r1 = p_NetShareEnum ? p_NetShareEnum(NULL, 1, buf, sizeof(buf), &read, &tot) : 0xFFFFu;
            DWORD r2 = p_NetShareGetInfo ? p_NetShareGetInfo(NULL, "NO_SUCH_S109", 1, buf, sizeof(buf), &avail) : 0xFFFFu;
            DWORD r3 = p_NetShareAdd ? p_NetShareAdd(NULL, 99, NULL, 0) : 0xFFFFu;
            DWORD r4 = p_NetShareDel ? p_NetShareDel(NULL, "NO_SUCH_S109", 0) : 0xFFFFu;
            snprintf(out, cap, "svr1:%lu:%d:%lu:%lu:%lu", H(r1), read == tot, H(r2), H(r3), H(r4));
            return;
        }
        case 2: { /* NetAccess* read-only & invalid-arg checks */
            char buf[512] = {0};
            WORD read = 0, tot = 0, avail = 0, perms = 0, chk = 0;
            DWORD r1 = p_NetAccessEnum ? p_NetAccessEnum(NULL, NULL, 0, 1, buf, sizeof(buf), &read, &tot) : 0xFFFFu;
            DWORD r2 = p_NetAccessGetInfo ? p_NetAccessGetInfo(NULL, (char *)"C:\\NO_SUCH_S109", 1, buf, sizeof(buf), &avail) : 0xFFFFu;
            DWORD r3 = p_NetAccessGetUserPerms ? p_NetAccessGetUserPerms(NULL, (char *)"nobody", (char *)"C:\\NO_SUCH_S109", &perms) : 0xFFFFu;
            DWORD r4 = p_NetAccessCheck ? p_NetAccessCheck(NULL, (char *)"nobody", (char *)"C:\\NO_SUCH_S109", 1, &chk) : 0xFFFFu;
            snprintf(out, cap, "svr2:%lu:%lu:%lu:%lu", H(r1), H(r2), H(r3), H(r4));
            return;
        }
        case 3: { /* NetAccessAdd/Del & NetServerGetInfo NULL/small-buffer error codes */
            WORD avail = 0;
            DWORD r1 = p_NetServerGetInfo ? p_NetServerGetInfo(NULL, 1, NULL, 0, &avail) : 0xFFFFu;
            DWORD r2 = p_NetAccessAdd ? p_NetAccessAdd(NULL, 99, NULL, 0) : 0xFFFFu;
            DWORD r3 = p_NetAccessDel ? p_NetAccessDel(NULL, (char *)"C:\\NO_SUCH_S109") : 0xFFFFu;
            DWORD r4 = p_NetShareGetInfo ? p_NetShareGetInfo(NULL, NULL, 1, NULL, 0, &avail) : 0xFFFFu;
            snprintf(out, cap, "svr3:%lu:%lu:%lu:%lu", H(r1), H(r2), H(r3), H(r4));
            return;
        }
        }
    }

    if (!g_olethk32) { snprintf(out, cap, "thk:MISSING_DLL"); return; }
    switch (op - 4) {
    case 0: { /* Export surface + ordinal #11 match */
        static const char *const exps[14] = {
            "InvokeOn32", "IntOpInitialize", "CallbackProcessing_3216", "IUnknownObj32",
            "CSm16ReleaseHandler_Release32", "ThkMgrInitialize", "ThkMgrUninitialize",
            "TransformHRESULT_1632", "TransformHRESULT_3216", "ConvertObjDescriptor",
            "ConvertHr1632Thunk", "ConvertHr3216Thunk", "IntOpUninitialize", "ThkAddAppCompatFlag"
        };
        FARPROC o11 = GetProcAddress(g_olethk32, (LPCSTR)(ULONG_PTR)11);
        FARPROC n11 = GetProcAddress(g_olethk32, "TransformHRESULT_1632");
        snprintf(out, cap, "thk0:%04lX:%d", probe_exports_mask(g_olethk32, exps, 14), (o11 && o11 == n11));
        return;
    }
    case 1: { /* TransformHRESULT_1632 / 3216 / ConvertHr*Thunk round-trips */
        static const HRESULT hrs16[10] = {
            S_OK, S_FALSE, (HRESULT)0x80000002, (HRESULT)0x80000003, (HRESULT)0x80000004,
            (HRESULT)0x80000005, (HRESULT)0x80000006, (HRESULT)0x80000007, (HRESULT)0x80000008, (HRESULT)0x80000009
        };
        HRESULT h16 = hrs16[a % 10u];
        HRESULT h32 = p_TransformHRESULT_1632 ? p_TransformHRESULT_1632(h16) : E_NOTIMPL;
        HRESULT back = p_TransformHRESULT_3216 ? p_TransformHRESULT_3216(h32) : E_NOTIMPL;
        HRESULT t32 = p_ConvertHr1632Thunk ? p_ConvertHr1632Thunk(h16, 0, 0) : E_NOTIMPL;
        HRESULT t16 = p_ConvertHr3216Thunk ? p_ConvertHr3216Thunk(h32, 0, 0) : E_NOTIMPL;
        snprintf(out, cap, "thk1:%08lX:%08lX:%08lX:%d:%d", H(h16), H(h32), H(back), t32 == h32, t16 == back);
        return;
    }
    case 2: { /* ThkMgrInitialize/Uninitialize + IntOpInitialize/Uninitialize + ThkAddAppCompatFlag */
        HRESULT h1 = p_ThkMgrInitialize ? p_ThkMgrInitialize(0, 0, 0) : E_NOTIMPL;
        HRESULT h2 = p_ThkMgrUninitialize ? p_ThkMgrUninitialize(0, 0, 0) : E_NOTIMPL;
        DWORD d1 = 0, d2 = 0;
        HRESULT h3 = p_IntOpInitialize ? p_IntOpInitialize(&d1, 0, 0) : E_NOTIMPL;
        HRESULT h4 = p_IntOpUninitialize ? p_IntOpUninitialize(&d2, 0, 0) : E_NOTIMPL;
        DWORD fl = p_ThkAddAppCompatFlag ? p_ThkAddAppCompatFlag(0) : 0xFFFFu;
        snprintf(out, cap, "thk2:%08lX:%08lX:%08lX:%08lX:%08lX", H(h1), H(h2), H(h3), H(h4), H(fl));
        return;
    }
    case 3: { /* ConvertObjDescriptor + NULL-arg thunk probes */
        S109_OBJDESC src;
        memset(&src, 0, sizeof(src));
        src.cbSize = sizeof(src);
        src.clsid = G_BOGUS;
        src.dwDrawAspect = 1;
        void *dst = NULL;
        HRESULT h1 = p_ConvertObjDescriptor ? p_ConvertObjDescriptor(&src, &dst) : E_NOTIMPL;
        int ok_cp = (SUCCEEDED(h1) && dst && ((S109_OBJDESC *)dst)->cbSize == sizeof(src)) ? 1 : 0;
        if (dst && p_CoTaskMemFree) p_CoTaskMemFree(dst);
        HRESULT h2 = p_ConvertObjDescriptor ? p_ConvertObjDescriptor(NULL, &dst) : E_NOTIMPL;
        HRESULT h3 = call_thk_inv();
        HRESULT h4 = call_thk_cb();
        HRESULT h5 = call_thk_unk();
        HRESULT h6 = call_thk_rel();
        snprintf(out, cap, "thk3:%08lX:%d:%08lX:%08lX:%08lX:%08lX:%08lX",
                 H(h1), ok_cp, H(h2), H(h3), H(h4), H(h5), H(h6));
        return;
    }
    }
}

static void fuzz_s109_svrapi_olethk32(void)
{
    GUARD_TRY
    g_svrapi = LoadLibraryA("svrapi.dll");
    if (g_svrapi) {
        LOAD(g_svrapi, NetServerGetInfo);
        LOAD(g_svrapi, NetSecurityGetInfo);
        LOAD(g_svrapi, NetShareEnum);
        LOAD(g_svrapi, NetShareGetInfo);
        LOAD(g_svrapi, NetShareAdd);
        LOAD(g_svrapi, NetShareDel);
        LOAD(g_svrapi, NetAccessEnum);
        LOAD(g_svrapi, NetAccessGetInfo);
        LOAD(g_svrapi, NetAccessGetUserPerms);
        LOAD(g_svrapi, NetAccessCheck);
        LOAD(g_svrapi, NetAccessAdd);
        LOAD(g_svrapi, NetAccessDel);
    }
    g_olethk32 = LoadLibraryA("olethk32.dll");
    if (g_olethk32) {
        LOAD(g_olethk32, ThkMgrInitialize);
        LOAD(g_olethk32, ThkMgrUninitialize);
        LOAD(g_olethk32, IntOpInitialize);
        LOAD(g_olethk32, IntOpUninitialize);
        LOAD(g_olethk32, TransformHRESULT_1632);
        LOAD(g_olethk32, TransformHRESULT_3216);
        LOAD(g_olethk32, ConvertHr1632Thunk);
        LOAD(g_olethk32, ConvertHr3216Thunk);
        LOAD(g_olethk32, ConvertObjDescriptor);
        LOAD(g_olethk32, InvokeOn32);
        LOAD(g_olethk32, CallbackProcessing_3216);
        LOAD(g_olethk32, IUnknownObj32);
        LOAD(g_olethk32, CSm16ReleaseHandler_Release32);
        LOAD(g_olethk32, ThkAddAppCompatFlag);
    }
    GUARD_END

    run_domain("s109_svrapi_olethk32", 0x1090404ULL, 8, 1, "MISSING_DLL", d4_step);
}

/* ============================================================================
 * DOMAIN 5: fuzz.s109_inseng_prxy_svc (200 steps)
 *           inseng.dll + ieproxy.dll + qmgrprxy.dll + schedsvc.dll + wevtsvc.dll
 *           (NEVER call ServiceMain or DllRegisterServer/DllUnregisterServer!)
 * ============================================================================ */

static HMODULE g_inseng, g_ieproxy, g_qmgrprxy, g_schedsvc, g_wevtsvc;

static HRESULT (WINAPI *p_ins_GCO)(REFCLSID, REFIID, void **);
static HRESULT (WINAPI *p_ins_CU)(void);
static HRESULT (WINAPI *p_GetICifFileFromFile)(void **, LPCSTR);
static HRESULT (WINAPI *p_GetICifRWFileFromFile)(void **, LPCSTR);
static HRESULT (WINAPI *p_CheckForVersionConflict)(LPCSTR, DWORD, DWORD);
static HRESULT (WINAPI *p_CheckTrust)(LPCSTR, HWND, DWORD);
static BOOL    (WINAPI *p_CheckTrustEx)(void *, void *, void *, void *, void *);
static HRESULT (WINAPI *p_DownloadFile)(LPCSTR, LPCSTR, HWND, BOOL);
static HRESULT (WINAPI *p_PurgeDownloadDirectory)(LPCSTR);

static void    (WINAPI *p_iep_Info)(const void ***, const GUID **);
static HRESULT (WINAPI *p_iep_GCO)(REFCLSID, REFIID, void **);
static HRESULT (WINAPI *p_iep_CU)(void);

static void    (WINAPI *p_qmp_Info)(const void ***, const GUID **);
static HRESULT (WINAPI *p_qmp_GCO)(REFCLSID, REFIID, void **);
static HRESULT (WINAPI *p_qmp_CU)(void);

static SW_NOINLINE HRESULT call_ins_ver(void)   { return p_CheckForVersionConflict ? p_CheckForVersionConflict(NULL, 0, 0) : E_NOTIMPL; }
static SW_NOINLINE HRESULT call_ins_tr(void)    { return p_CheckTrust ? p_CheckTrust(NULL, NULL, 0) : E_NOTIMPL; }
static SW_NOINLINE BOOL    call_ins_trex(void)  { return p_CheckTrustEx ? p_CheckTrustEx(NULL, NULL, NULL, NULL, NULL) : FALSE; }
static SW_NOINLINE HRESULT call_ins_dl(void)    { return p_DownloadFile ? p_DownloadFile(NULL, NULL, NULL, FALSE) : E_NOTIMPL; }
static SW_NOINLINE HRESULT call_ins_purge(void) { return p_PurgeDownloadDirectory ? p_PurgeDownloadDirectory(NULL) : E_NOTIMPL; }

static void probe_proxy_dll(const char *tag, HMODULE mod,
                            void (WINAPI *pInfo)(const void ***, const GUID **),
                            HRESULT (WINAPI *pGCO)(REFCLSID, REFIID, void **),
                            HRESULT (WINAPI *pCU)(void),
                            const GUID *expected_clsid,
                            uint32_t a, char *out, size_t cap)
{
    if (!mod) { snprintf(out, cap, "%s:MISSING_DLL", tag); return; }
    static const char *const exps[5] = {
        "GetProxyDllInfo", "DllGetClassObject", "DllCanUnloadNow", "DllRegisterServer", "DllUnregisterServer"
    };
    unsigned long mask = probe_exports_mask(mod, exps, 5);
    const void **pfi = NULL;
    const GUID *clsid = NULL;
    if (pInfo) pInfo(&pfi, &clsid);
    int eq_clsid = (clsid && IsEqualGUID(clsid, expected_clsid)) ? 1 : 0;
    void *bog_out = NULL;
    HRESULT hcu = pCU ? pCU() : E_NOTIMPL;
    HRESULT hbog = pGCO ? pGCO(&G_BOGUS, &G_IID_IClassFactory, &bog_out) : E_NOTIMPL;
    com_release(bog_out);
    const GUID *use_clsid = clsid ? clsid : expected_clsid;
    IClassFactory *cf = NULL;
    void *ps = NULL;
    HRESULT hcf = pGCO ? pGCO(use_clsid, &G_IID_IClassFactory, (void **)&cf) : E_NOTIMPL;
    HRESULT hps = (SUCCEEDED(hcf) && cf) ? IClassFactory_CreateInstance(cf, NULL, &G_IID_IPSFactoryBuf, &ps) : E_FAIL;
    HRESULT hcp = E_FAIL;
    if (SUCCEEDED(hps) && ps) {
        typedef HRESULT (WINAPI *fn_cp_t)(void *, void *, REFIID, void **, void **);
        typedef HRESULT (WINAPI *fn_cs_t)(void *, REFIID, void *, void **);
        void *o1 = NULL, *o2 = NULL;
        if (a & 1) {
            fn_cp_t fn = NULL;
            void *vp = VSLOT(ps, 3);
            memcpy(&fn, &vp, sizeof(vp));
            hcp = fn(ps, NULL, &G_BOGUS, &o1, &o2);
            com_release(o1);
            com_release(o2);
        } else {
            fn_cs_t fn = NULL;
            void *vp = VSLOT(ps, 4);
            memcpy(&fn, &vp, sizeof(vp));
            hcp = fn(ps, &G_BOGUS, NULL, &o1);
            com_release(o1);
        }
        com_release(ps);
    }
    com_release(cf);
    snprintf(out, cap, "%s:%02lX:%d:%d:%08lX:%08lX:%08lX:%08lX:%08lX",
             tag, mask, clsid != NULL, eq_clsid, H(hcu), H(hbog), H(hcf), H(hps), H(hcp));
}

static void probe_svc_pe(const char *tag, HMODULE mod, char *out, size_t cap)
{
    if (!mod) { snprintf(out, cap, "%s:MISSING_DLL", tag); return; }
    static const char *const exps[4] = {
        "ServiceMain", "SvchostPushServiceGlobals", "DllGetClassObject", "DllCanUnloadNow"
    };
    unsigned long mask = probe_exports_mask(mod, exps, 4);
    const BYTE *b = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
    int mz = (dos->e_magic == IMAGE_DOS_SIGNATURE) ? 1 : 0;
    int pe = 0, secs = 0;
    if (mz && dos->e_lfanew >= 0x40 && dos->e_lfanew < 0x1000) {
        const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
        pe = (nt->Signature == IMAGE_NT_SIGNATURE) ? 1 : 0;
        secs = (pe && nt->FileHeader.NumberOfSections > 0) ? 1 : 0;
    }
    snprintf(out, cap, "%s:%02lX:mz=%d:pe=%d:sec=%d", tag, mask, mz, pe, secs);
}

static void d5_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)b; (void)c; (void)d;
    switch (op) {
    case 0: { /* inseng exports + DllCanUnloadNow + DllGetClassObject */
        if (!g_inseng) { snprintf(out, cap, "ins0:MISSING_DLL"); return; }
        static const char *const exps[12] = {
            "CheckForVersionConflict", "CheckTrust", "CheckTrustEx", "DownloadFile",
            "GetICifFileFromFile", "GetICifRWFileFromFile", "PurgeDownloadDirectory",
            "DllGetClassObject", "DllCanUnloadNow", "DllRegisterServer", "DllUnregisterServer", "DllInstall"
        };
        void *tmp = NULL;
        HRESULT hcu = p_ins_CU ? p_ins_CU() : E_NOTIMPL;
        HRESULT hbg = p_ins_GCO ? p_ins_GCO(&G_BOGUS, &G_IID_IClassFactory, &tmp) : E_NOTIMPL;
        IClassFactory *cf1 = NULL, *cf2 = NULL;
        HRESULT h1 = p_ins_GCO ? p_ins_GCO(&G_CLSID_InstallEng, &G_IID_IClassFactory, (void **)&cf1) : E_NOTIMPL;
        HRESULT h2 = p_ins_GCO ? p_ins_GCO(&G_CLSID_DlSiteMgr, &G_IID_IClassFactory, (void **)&cf2) : E_NOTIMPL;
        com_release(cf1);
        com_release(cf2);
        snprintf(out, cap, "ins0:%03lX:%08lX:%08lX:%08lX:%08lX",
                 probe_exports_mask(g_inseng, exps, 12), H(hcu), H(hbg), H(h1), H(h2));
        return;
    }
    case 1: { /* inseng IInstallEngine2 create + read-only GetEngineStatus + QI */
        if (!g_inseng || !p_ins_GCO) { snprintf(out, cap, "ins1:MISSING_DLL"); return; }
        IClassFactory *cf = NULL;
        void *eng = NULL, *unk = NULL, *bog = NULL;
        HRESULT hcf = p_ins_GCO(&G_CLSID_InstallEng, &G_IID_IClassFactory, (void **)&cf);
        HRESULT hei = (SUCCEEDED(hcf) && cf) ? IClassFactory_CreateInstance(cf, NULL, &G_IID_IInstallEng2, &eng) : E_FAIL;
        DWORD st = 0xDEADu;
        HRESULT hst = E_FAIL, hqi1 = E_FAIL, hqi2 = E_FAIL;
        if (SUCCEEDED(hei) && eng) {
            typedef HRESULT (WINAPI *fn_st_t)(void *, DWORD *);
            fn_st_t fn_st = NULL;
            void *vp = VSLOT(eng, 3);
            memcpy(&fn_st, &vp, sizeof(vp));
            hst = fn_st(eng, &st);
            hqi1 = IUnknown_QueryInterface((IUnknown *)eng, &G_IID_IInstallEng, &unk);
            hqi2 = IUnknown_QueryInterface((IUnknown *)eng, &G_BOGUS, &bog);
            com_release(unk);
            com_release(bog);
            com_release(eng);
        }
        com_release(cf);
        snprintf(out, cap, "ins1:%08lX:%08lX:%08lX:%lu:%08lX:%08lX",
                 H(hcf), H(hei), H(hst), H(st), H(hqi1), H(hqi2));
        return;
    }
    case 2: { /* inseng ICifRWFile / ICifFile round-trip in scratch dir + NULL-arg codes */
        if (!g_inseng) { snprintf(out, cap, "ins2:MISSING_DLL"); return; }
        char fcif[MAX_PATH + 32];
        snprintf(fcif, sizeof(fcif), "%s\\c_%u.cif", g_scratch_a, (unsigned)(a % 16u));
        void *rw = NULL, *ro = NULL, *comp = NULL;
        HRESULT h_rw = p_GetICifRWFileFromFile ? p_GetICifRWFileFromFile(&rw, fcif) : E_NOTIMPL;
        HRESULT h_sd = E_FAIL, h_cc = E_FAIL, h_fl = E_FAIL;
        if (SUCCEEDED(h_rw) && rw) {
            typedef HRESULT (WINAPI *fn_sd_t)(void *, LPCSTR);
            typedef HRESULT (WINAPI *fn_cc_t)(void *, LPCSTR, void **);
            typedef HRESULT (WINAPI *fn_fl_t)(void *);
            fn_sd_t f_sd = NULL; fn_cc_t f_cc = NULL; fn_fl_t f_fl = NULL;
            void *v11 = VSLOT(rw, 11), *v12 = VSLOT(rw, 12), *v18 = VSLOT(rw, 18);
            memcpy(&f_sd, &v11, sizeof(v11));
            memcpy(&f_cc, &v12, sizeof(v12));
            memcpy(&f_fl, &v18, sizeof(v18));
            h_sd = f_sd(rw, "S109 Pack");
            h_cc = f_cc(rw, "CompA", &comp);
            com_release(comp);
            h_fl = f_fl(rw);
            com_release(rw);
        }
        HRESULT h_ro = (SUCCEEDED(h_fl) && p_GetICifFileFromFile) ? p_GetICifFileFromFile(&ro, fcif) : E_FAIL;
        int dmatch = 0;
        if (SUCCEEDED(h_ro) && ro) {
            typedef HRESULT (WINAPI *fn_gd_t)(void *, char *, DWORD);
            fn_gd_t f_gd = NULL;
            void *v9 = VSLOT(ro, 9);
            memcpy(&f_gd, &v9, sizeof(v9));
            char dsc[64] = {0};
            if (SUCCEEDED(f_gd(ro, dsc, sizeof(dsc))) && strcmp(dsc, "S109 Pack") == 0) dmatch = 1;
            com_release(ro);
        }
        DeleteFileA(fcif);
        HRESULT h_n1 = p_GetICifFileFromFile ? p_GetICifFileFromFile(NULL, NULL) : E_NOTIMPL;
        snprintf(out, cap, "ins2:%08lX:%08lX:%08lX:%08lX:%08lX:%d:%08lX",
                 H(h_rw), H(h_sd), H(h_cc), H(h_fl), H(h_ro), dmatch, H(h_n1));
        return;
    }
    case 3: { /* inseng NULL-arg error codes (CheckForVersionConflict/CheckTrust/DownloadFile/Purge) */
        if (!g_inseng) { snprintf(out, cap, "ins3:MISSING_DLL"); return; }
        HRESULT h1 = call_ins_ver();
        HRESULT h2 = call_ins_tr();
        BOOL    b3 = call_ins_trex();
        HRESULT h4 = call_ins_dl();
        HRESULT h5 = call_ins_purge();
        snprintf(out, cap, "ins3:%08lX:%08lX:%d:%08lX:%08lX", H(h1), H(h2), b3 ? 1 : 0, H(h4), H(h5));
        return;
    }
    case 4: { /* ieproxy.dll */
        probe_proxy_dll("iep", g_ieproxy, p_iep_Info, p_iep_GCO, p_iep_CU, &G_CLSID_IEProxyPS, a, out, cap);
        return;
    }
    case 5: { /* qmgrprxy.dll */
        probe_proxy_dll("qmp", g_qmgrprxy, p_qmp_Info, p_qmp_GCO, p_qmp_CU, &G_CLSID_BITSPS, a, out, cap);
        return;
    }
    case 6: { /* schedsvc.dll (exports & PE only — NEVER call ServiceMain!) */
        probe_svc_pe("sch", g_schedsvc, out, cap);
        return;
    }
    case 7: { /* wevtsvc.dll (exports & PE only — NEVER call ServiceMain!) */
        probe_svc_pe("wev", g_wevtsvc, out, cap);
        return;
    }
    }
}

static void fuzz_s109_inseng_prxy_svc(void)
{
    GUARD_TRY
    g_inseng = LoadLibraryA("inseng.dll");
    if (g_inseng) {
        LOAD_AS(g_inseng, "DllGetClassObject", p_ins_GCO);
        LOAD_AS(g_inseng, "DllCanUnloadNow", p_ins_CU);
        LOAD(g_inseng, GetICifFileFromFile);
        LOAD(g_inseng, GetICifRWFileFromFile);
        LOAD(g_inseng, CheckForVersionConflict);
        LOAD(g_inseng, CheckTrust);
        LOAD(g_inseng, CheckTrustEx);
        LOAD(g_inseng, DownloadFile);
        LOAD(g_inseng, PurgeDownloadDirectory);
    }
    g_ieproxy = LoadLibraryA("ieproxy.dll");
    if (g_ieproxy) {
        LOAD_AS(g_ieproxy, "GetProxyDllInfo", p_iep_Info);
        LOAD_AS(g_ieproxy, "DllGetClassObject", p_iep_GCO);
        LOAD_AS(g_ieproxy, "DllCanUnloadNow", p_iep_CU);
    }
    g_qmgrprxy = LoadLibraryA("qmgrprxy.dll");
    if (g_qmgrprxy) {
        LOAD_AS(g_qmgrprxy, "GetProxyDllInfo", p_qmp_Info);
        LOAD_AS(g_qmgrprxy, "DllGetClassObject", p_qmp_GCO);
        LOAD_AS(g_qmgrprxy, "DllCanUnloadNow", p_qmp_CU);
    }
    g_schedsvc = LoadLibraryA("schedsvc.dll");
    g_wevtsvc  = LoadLibraryA("wevtsvc.dll");
    GUARD_END

    run_domain("s109_inseng_prxy_svc", 0x1090505ULL, 8, 1, "MISSING_DLL", d5_step);
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_WerSetFlags)(DWORD);
    PFN_WerSetFlags pWer = NULL;
    FARPROC fp = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "WerSetFlags");
    setvbuf(stdout, NULL, _IONBF, 0);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    memcpy(&pWer, &fp, sizeof(fp));
    if (pWer) pWer(0x20 /* WER_FAULT_REPORTING_NO_UI */);
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, step_veh);
#endif
    common_init();
    printf("# sweep109_oracle: 5 stateful Wave #25 P3-zero-empty domains x 200 steps = 1000 transitions\n");
    fuzz_s109_adsldpc();
    fuzz_s109_d3d8thk();
    fuzz_s109_msdelta();
    fuzz_s109_svrapi_olethk32();
    fuzz_s109_inseng_prxy_svc();
    common_cleanup();
    fflush(stdout);
    return 0;
}
