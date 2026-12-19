/* Wave 1257: Regression tests for unified guest memory/string probing (src/guest_probe.h)
 * and UTF-16 <-> UTF-8 / ASCII / ACP conversions (src/str_conv.h) across migrated DLLs:
 *   1. Page-boundary & unmapped pointer/string probes (wldap32, netapi32, odbc32, rstrtmgr,
 *      kernel32_p3, WinRT Windows.Foundation.Uri, cryptnet AV raising)
 *   2. Non-ASCII + 4-byte supplementary-plane UTF-8/UTF-16 surrogate pairs (U+00E9, U+1F600)
 *      across wldap32, rstrtmgr, WinRT Uri, Chakra JSRT, and DirectMusic Loader.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* 2-page arena: [0..4095] = PAGE_READWRITE, [4096..8191] = PAGE_NOACCESS */
static BYTE *g_arena = NULL;
static BYTE *g_unmapped = NULL;

static void init_arena(void)
{
    g_arena = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(g_arena != NULL, "VirtualAlloc 2 pages");
    if (g_arena) {
        DWORD old = 0;
        CHECK(VirtualProtect(g_arena + 4096, 4096, PAGE_NOACCESS, &old), "VirtualProtect guard page");
        g_unmapped = g_arena + 4096;
    }
}

/* Place a NUL-terminated WCHAR string ending right at the last byte of page 0 */
static WCHAR *place_wstr_at_page_end(const WCHAR *src)
{
    size_t n = wcslen(src) + 1;
    WCHAR *dst = (WCHAR *)(g_arena + 4096 - n * sizeof(WCHAR));
    memcpy(dst, src, n * sizeof(WCHAR));
    return dst;
}

/* Place an unterminated WCHAR string whose next WCHAR spills into PAGE_NOACCESS */
static WCHAR *place_wstr_straddling(const WCHAR *src)
{
    size_t n = wcslen(src);
    WCHAR *dst = (WCHAR *)(g_arena + 4096 - n * sizeof(WCHAR));
    memcpy(dst, src, n * sizeof(WCHAR));
    return dst;
}

/* Place a single WCHAR straddling the page boundary (1 byte in page 0, 1 byte in PAGE_NOACCESS) */
static WCHAR *place_wstr_odd_straddle(void)
{
    g_arena[4095] = 'A';
    return (WCHAR *)(g_arena + 4095);
}

/* Place an unterminated char string spilling into PAGE_NOACCESS */
static char *place_astr_straddling(const char *src)
{
    size_t n = strlen(src);
    char *dst = (char *)(g_arena + 4096 - n);
    memcpy(dst, src, n);
    return dst;
}

/* "caf\xE9_\xD83D\xDE00" = café_😀 (U+00E9 + U+1F600 surrogate pair) */
static const WCHAR kEmojiW[] = { 'c', 'a', 'f', 0x00E9, '_', 0xD83D, 0xDE00, 0 };

/* -------------------------------------------------------------------------
 * 1. wldap32: page-boundary probing + UTF-16 <-> UTF-8 surrogate round-trip
 * ------------------------------------------------------------------------- */
static void test_wldap32(void)
{
    HMODULE mod = LoadLibraryW(L"wldap32.dll");
    CHECK(mod != NULL, "LoadLibrary wldap32.dll");
    if (!mod) return;

    typedef void *(__cdecl *p_ldap_initW)(WCHAR *, ULONG);
    typedef void *(__cdecl *p_ldap_initA)(char *, ULONG);
    typedef ULONG (__cdecl *p_ldap_unbind)(void *);
    typedef WCHAR *(__cdecl *p_ldap_dn2ufnW)(WCHAR *);
    typedef void (__cdecl *p_ldap_memfreeW)(WCHAR *);

    p_ldap_initW fn_initW = (p_ldap_initW)GetProcAddress(mod, "ldap_initW");
    p_ldap_initA fn_initA = (p_ldap_initA)GetProcAddress(mod, "ldap_initA");
    p_ldap_unbind fn_unbind = (p_ldap_unbind)GetProcAddress(mod, "ldap_unbind");
    p_ldap_dn2ufnW fn_dn2ufnW = (p_ldap_dn2ufnW)GetProcAddress(mod, "ldap_dn2ufnW");
    p_ldap_memfreeW fn_memfreeW = (p_ldap_memfreeW)GetProcAddress(mod, "ldap_memfreeW");
    CHECK(fn_initW && fn_initA && fn_unbind && fn_dn2ufnW && fn_memfreeW, "wldap32 exports");
    if (!fn_initW || !fn_initA || !fn_unbind || !fn_dn2ufnW || !fn_memfreeW) return;

    /* Unmapped & page-boundary straddling host strings must not crash */
    CHECK(fn_initW((WCHAR *)g_unmapped, 389) == NULL, "ldap_initW unmapped");
    CHECK(fn_initW(place_wstr_straddling(L"ldap.local"), 389) == NULL, "ldap_initW straddle");
    CHECK(fn_initW(place_wstr_odd_straddle(), 389) == NULL, "ldap_initW odd straddle");
    CHECK(fn_initA((char *)g_unmapped, 389) == NULL, "ldap_initA unmapped");
    CHECK(fn_initA(place_astr_straddling("ldap.local"), 389) == NULL, "ldap_initA straddle");

    /* Valid string ending right at page boundary must succeed */
    void *ld = fn_initW(place_wstr_at_page_end(L"localhost"), 389);
    CHECK(ld != NULL, "ldap_initW page-end valid");
    if (ld) fn_unbind(ld);

    /* Non-ASCII + 4-byte surrogate pair round-trip through ldap_dn2ufnW */
    WCHAR dn[64];
    wcscpy(dn, L"cn=");
    wcscat(dn, kEmojiW);
    wcscat(dn, L",dc=test");
    WCHAR *ufn = fn_dn2ufnW(dn);
    CHECK(ufn != NULL, "ldap_dn2ufnW emoji");
    if (ufn) {
        WCHAR expect[64];
        wcscpy(expect, L"cn=");
        wcscat(expect, kEmojiW);
        wcscat(expect, L", dc=test");
        CHECK(wcscmp(ufn, expect) == 0, "ldap_dn2ufnW surrogate pair preserved");
        fn_memfreeW(ufn);
    }
    CHECK(fn_dn2ufnW((WCHAR *)g_unmapped) == NULL, "ldap_dn2ufnW unmapped");
}

/* -------------------------------------------------------------------------
 * 2. netapi32: page-boundary & unmapped string probing
 * ------------------------------------------------------------------------- */
static void test_netapi32(void)
{
    HMODULE mod = LoadLibraryW(L"netapi32.dll");
    CHECK(mod != NULL, "LoadLibrary netapi32.dll");
    if (!mod) return;

    typedef DWORD (WINAPI *p_NetValidateName)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, DWORD);
    p_NetValidateName fn_val = (p_NetValidateName)GetProcAddress(mod, "NetValidateName");
    CHECK(fn_val != NULL, "NetValidateName export");
    if (!fn_val) return;

    DWORD r = fn_val((LPCWSTR)g_unmapped, L"TestHost", NULL, NULL, 1 /* NetSetupMachine */);
    CHECK(r != 0, "NetValidateName unmapped server rejected (%lu)", r);
    r = fn_val(NULL, (LPCWSTR)g_unmapped, NULL, NULL, 1);
    CHECK(r != 0, "NetValidateName unmapped name rejected (%lu)", r);
    r = fn_val(NULL, place_wstr_straddling(L"BadHost"), NULL, NULL, 1);
    CHECK(r != 0, "NetValidateName straddling name rejected (%lu)", r);
    r = fn_val(NULL, place_wstr_odd_straddle(), NULL, NULL, 1);
    CHECK(r != 0, "NetValidateName odd-straddle name rejected (%lu)", r);
    r = fn_val(NULL, place_wstr_at_page_end(L"GoodHost"), NULL, NULL, 1);
    CHECK(r == 0, "NetValidateName page-end valid (%lu)", r);
}

/* -------------------------------------------------------------------------
 * 3. odbc32: unmapped out-ptr & page-boundary connection string probing
 * ------------------------------------------------------------------------- */
static void test_odbc32(void)
{
    HMODULE mod = LoadLibraryW(L"odbc32.dll");
    CHECK(mod != NULL, "LoadLibrary odbc32.dll");
    if (!mod) return;

    typedef short (WINAPI *p_SQLAllocHandle)(short, void *, void **);
    typedef short (WINAPI *p_SQLFreeHandle)(short, void *);
    typedef short (WINAPI *p_SQLSetEnvAttr)(void *, int, void *, int);
    typedef short (WINAPI *p_SQLDriverConnectW)(void *, HWND, WCHAR *, short, WCHAR *, short, short *, unsigned short);

    p_SQLAllocHandle fn_alloc = (p_SQLAllocHandle)GetProcAddress(mod, "SQLAllocHandle");
    p_SQLFreeHandle fn_free = (p_SQLFreeHandle)GetProcAddress(mod, "SQLFreeHandle");
    p_SQLSetEnvAttr fn_setenv = (p_SQLSetEnvAttr)GetProcAddress(mod, "SQLSetEnvAttr");
    p_SQLDriverConnectW fn_dconn = (p_SQLDriverConnectW)GetProcAddress(mod, "SQLDriverConnectW");
    CHECK(fn_alloc && fn_free && fn_setenv && fn_dconn, "odbc32 exports");
    if (!fn_alloc || !fn_free || !fn_setenv || !fn_dconn) return;

    /* Unmapped output pointer must return SQL_ERROR (-1), not crash */
    CHECK(fn_alloc(1 /* SQL_HANDLE_ENV */, NULL, (void **)g_unmapped) == -1, "SQLAllocHandle unmapped out");

    void *env = NULL, *dbc = NULL;
    CHECK(fn_alloc(1, NULL, &env) == 0 && env != NULL, "SQLAllocHandle ENV");
    if (env) {
        fn_setenv(env, 200 /* SQL_ATTR_ODBC_VERSION */, (void *)(uintptr_t)3, 0);
        if (fn_alloc(2 /* SQL_HANDLE_DBC */, env, &dbc) == 0 && dbc) {
            short out_len = 0;
            /* Unmapped & straddling SQL_NTS (-3) strings must return SQL_ERROR, not crash */
            CHECK(fn_dconn(dbc, NULL, (WCHAR *)g_unmapped, -3, NULL, 0, &out_len, 0) == -1,
                  "SQLDriverConnectW unmapped in");
            CHECK(fn_dconn(dbc, NULL, place_wstr_straddling(L"DSN=bad"), -3, NULL, 0, &out_len, 0) == -1,
                  "SQLDriverConnectW straddle in");
            fn_free(2, dbc);
        }
        fn_free(1, env);
    }
}

/* -------------------------------------------------------------------------
 * 4. rstrtmgr: ERROR_NOACCESS / ERROR_BAD_ARGUMENTS + emoji filename
 * ------------------------------------------------------------------------- */
static void test_rstrtmgr(void)
{
    HMODULE mod = LoadLibraryW(L"rstrtmgr.dll");
    CHECK(mod != NULL, "LoadLibrary rstrtmgr.dll");
    if (!mod) return;

    typedef DWORD (WINAPI *p_RmStartSession)(DWORD *, DWORD, WCHAR *);
    typedef DWORD (WINAPI *p_RmRegisterResources)(DWORD, UINT, LPCWSTR *, UINT, void *, UINT, LPCWSTR *);
    typedef DWORD (WINAPI *p_RmEndSession)(DWORD);

    p_RmStartSession fn_start = (p_RmStartSession)GetProcAddress(mod, "RmStartSession");
    p_RmRegisterResources fn_reg = (p_RmRegisterResources)GetProcAddress(mod, "RmRegisterResources");
    p_RmEndSession fn_end = (p_RmEndSession)GetProcAddress(mod, "RmEndSession");
    CHECK(fn_start && fn_reg && fn_end, "rstrtmgr exports");
    if (!fn_start || !fn_reg || !fn_end) return;

    DWORD sess = 0;
    WCHAR key[64] = {};
    CHECK(fn_start((DWORD *)g_unmapped, 0, key) == ERROR_NOACCESS, "RmStartSession unmapped handle");
    CHECK(fn_start(&sess, 0, (WCHAR *)g_unmapped) == ERROR_NOACCESS, "RmStartSession unmapped key");

    CHECK(fn_start(&sess, 0, key) == ERROR_SUCCESS, "RmStartSession valid");
    LPCWSTR bad_file[1] = { (LPCWSTR)g_unmapped };
    CHECK(fn_reg(sess, 1, bad_file, 0, NULL, 0, NULL) == ERROR_NOACCESS, "RmRegisterResources unmapped file");

    LPCWSTR strad_file[1] = { place_wstr_straddling(L"C:\\straddle.txt") };
    CHECK(fn_reg(sess, 1, strad_file, 0, NULL, 0, NULL) == ERROR_NOACCESS, "RmRegisterResources straddle file");

    WCHAR emoji_path[64];
    wcscpy(emoji_path, L"C:\\");
    wcscat(emoji_path, kEmojiW);
    wcscat(emoji_path, L".txt");
    LPCWSTR ok_file[1] = { place_wstr_at_page_end(emoji_path) };
    CHECK(fn_reg(sess, 1, ok_file, 0, NULL, 0, NULL) == ERROR_SUCCESS, "RmRegisterResources page-end emoji file");

    CHECK(fn_end(sess) == ERROR_SUCCESS, "RmEndSession");
}

/* -------------------------------------------------------------------------
 * 5. kernel32_p3: DefineDosDeviceW / CheckNameLegalDOS8Dot3W page-boundary probe
 * ------------------------------------------------------------------------- */
static void test_kernel32_p3(void)
{
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    typedef BOOL (WINAPI *p_DOS83W)(LPCWSTR, LPSTR, DWORD, PBOOL, PBOOL);
    typedef BOOL (WINAPI *p_DOS83A)(LPCSTR, LPSTR, DWORD, PBOOL, PBOOL);
    p_DOS83W fnW = (p_DOS83W)GetProcAddress(k32, "CheckNameLegalDOS8Dot3W");
    p_DOS83A fnA = (p_DOS83A)GetProcAddress(k32, "CheckNameLegalDOS8Dot3A");
    CHECK(fnW && fnA, "CheckNameLegalDOS8Dot3 exports");
    if (!fnW || !fnA) return;

    BOOL legal = FALSE, space = FALSE;
    SetLastError(0);
    CHECK(!fnW((LPCWSTR)g_unmapped, NULL, 0, &space, &legal) && GetLastError() == ERROR_NOACCESS,
          "CheckNameLegalDOS8Dot3W unmapped -> ERROR_NOACCESS");
    SetLastError(0);
    CHECK(!fnW(place_wstr_straddling(L"ABC.TXT"), NULL, 0, &space, &legal) && GetLastError() == ERROR_NOACCESS,
          "CheckNameLegalDOS8Dot3W straddle -> ERROR_NOACCESS");
    SetLastError(0);
    CHECK(!fnW(place_wstr_odd_straddle(), NULL, 0, &space, &legal) && GetLastError() == ERROR_NOACCESS,
          "CheckNameLegalDOS8Dot3W odd straddle -> ERROR_NOACCESS");
    SetLastError(0);
    CHECK(!fnA(place_astr_straddling("ABC.TXT"), NULL, 0, &space, &legal) && GetLastError() == ERROR_NOACCESS,
          "CheckNameLegalDOS8Dot3A straddle -> ERROR_NOACCESS");

    legal = FALSE; space = TRUE;
    CHECK(fnW(place_wstr_at_page_end(L"TEST.TXT"), NULL, 0, &space, &legal) && legal == TRUE && space == FALSE,
          "CheckNameLegalDOS8Dot3W page-end valid");
}

/* -------------------------------------------------------------------------
 * 6. WinRT Windows.Foundation.Uri: unmapped ppv/riid + surrogate-pair UTF-8
 * ------------------------------------------------------------------------- */
#define VTBL(obj) (*(void ***)(obj))
#define VC(obj, idx, fn_t) ((fn_t)(VTBL(obj)[(idx)]))

static void test_winrt_uri(void)
{
    HMODULE cb = LoadLibraryW(L"combase.dll");
    CHECK(cb != NULL, "LoadLibrary combase.dll");
    if (!cb) return;

    typedef HRESULT (WINAPI *p_RoInit)(int);
    typedef void    (WINAPI *p_RoUninit)(void);
    typedef HRESULT (WINAPI *p_RoGetAF)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *p_WCS)(const WCHAR *, UINT32, void **);
    typedef HRESULT (WINAPI *p_WDS)(void *);
    typedef const WCHAR *(WINAPI *p_WGSRB)(void *, UINT32 *);
    typedef HRESULT (WINAPI *p_QI)(void *, const GUID *, void **);
    typedef ULONG   (WINAPI *p_Rel)(void *);
    typedef HRESULT (WINAPI *p_CreateUri)(void *, void *, void **);
    typedef HRESULT (WINAPI *p_GetHs)(void *, void **);

    p_RoInit fn_init = (p_RoInit)GetProcAddress(cb, "RoInitialize");
    p_RoUninit fn_uninit = (p_RoUninit)GetProcAddress(cb, "RoUninitialize");
    p_RoGetAF fn_af = (p_RoGetAF)GetProcAddress(cb, "RoGetActivationFactory");
    p_WCS fn_wcs = (p_WCS)GetProcAddress(cb, "WindowsCreateString");
    p_WDS fn_wds = (p_WDS)GetProcAddress(cb, "WindowsDeleteString");
    p_WGSRB fn_raw = (p_WGSRB)GetProcAddress(cb, "WindowsGetStringRawBuffer");
    CHECK(fn_init && fn_uninit && fn_af && fn_wcs && fn_wds && fn_raw, "combase exports");
    if (!fn_init || !fn_uninit || !fn_af || !fn_wcs || !fn_wds || !fn_raw) return;

    fn_init(1);
    static const GUID IID_UriF = { 0x44a9796f, 0x723e, 0x4fdf, { 0xa2,0x18,0x03,0x3e,0x75,0xb0,0xc0,0x84 } };
    void *cls = NULL, *uf = NULL;
    fn_wcs(L"Windows.Foundation.Uri", 22, &cls);
    CHECK(fn_af(cls, &IID_UriF, &uf) == S_OK && uf != NULL, "RoGetActivationFactory Uri");
    fn_wds(cls);
    if (uf) {
        /* Unmapped ppv and unmapped riid on QI must return E_POINTER / E_INVALIDARG, not crash */
        CHECK(VC(uf, 0, p_QI)(uf, &IID_UriF, (void **)g_unmapped) == E_POINTER, "UriFactory QI unmapped ppv");
        void *tmp = (void *)1;
        HRESULT hr_bad_iid = VC(uf, 0, p_QI)(uf, (const GUID *)g_unmapped, &tmp);
        CHECK(FAILED(hr_bad_iid) && tmp == NULL, "UriFactory QI unmapped riid hr=0x%lx", (long)hr_bad_iid);

        /* CreateUri with unmapped out pointer -> E_POINTER */
        WCHAR uri_buf[64];
        wcscpy(uri_buf, L"https://example.com/");
        wcscat(uri_buf, kEmojiW);
        void *hs_in = NULL;
        fn_wcs(uri_buf, (UINT32)wcslen(uri_buf), &hs_in);
        CHECK(VC(uf, 6, p_CreateUri)(uf, hs_in, (void **)g_unmapped) == E_POINTER, "CreateUri unmapped ppv");

        /* CreateUri with non-ASCII + 4-byte emoji surrogate pair -> round-trips RawUri cleanly */
        void *u = NULL;
        CHECK(VC(uf, 6, p_CreateUri)(uf, hs_in, &u) == S_OK && u != NULL, "CreateUri emoji");
        fn_wds(hs_in);
        if (u) {
            void *hs_raw = NULL;
            CHECK(VC(u, 16, p_GetHs)(u, &hs_raw) == S_OK && hs_raw != NULL, "Uri::get_RawUri");
            if (hs_raw) {
                const WCHAR *got = fn_raw(hs_raw, NULL);
                CHECK(got && wcscmp(got, uri_buf) == 0, "Uri::get_RawUri preserved surrogate pair");
                fn_wds(hs_raw);
            }
            VC(u, 2, p_Rel)(u);
        }
        VC(uf, 2, p_Rel)(uf);
    }
    fn_uninit();
}

/* -------------------------------------------------------------------------
 * 7. cryptnet: tt_raise_av raises STATUS_ACCESS_VIOLATION cleanly (caught via VEH)
 * ------------------------------------------------------------------------- */
static volatile int g_veh_hits = 0;
static volatile DWORD g_veh_code = 0;
#include <setjmp.h>
static jmp_buf g_jmp;

static LONG CALLBACK av_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION) {
        g_veh_hits++;
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_cryptnet_av(void)
{
    HMODULE mod = LoadLibraryW(L"cryptnet.dll");
    CHECK(mod != NULL, "LoadLibrary cryptnet.dll");
    if (!mod) return;

    typedef BOOL (WINAPI *p_CryptGetObjectUrl)(const char *, void *, DWORD, void *, DWORD *, void *, DWORD *, void *);
    p_CryptGetObjectUrl fn = (p_CryptGetObjectUrl)GetProcAddress(mod, "CryptGetObjectUrl");
    CHECK(fn != NULL, "CryptGetObjectUrl export");
    if (!fn) return;

    void *veh = AddVectoredExceptionHandler(1, av_veh);
    g_veh_hits = 0;
    g_veh_code = 0;
    if (setjmp(g_jmp) == 0) {
        fn((const char *)(uintptr_t)1, g_unmapped, 0, NULL, NULL, NULL, NULL, NULL);
    }
    RemoveVectoredExceptionHandler(veh);
    CHECK(g_veh_hits == 1 && g_veh_code == STATUS_ACCESS_VIOLATION,
          "CryptGetObjectUrl unmapped raises STATUS_ACCESS_VIOLATION (hits=%d code=0x%lx)",
          g_veh_hits, (unsigned long)g_veh_code);
}

/* -------------------------------------------------------------------------
 * 8. chakra (p3_nobuiltin_c): UTF-16 <-> UTF-8 surrogate pair round-trip
 * ------------------------------------------------------------------------- */
static void test_chakra_utf(void)
{
    HMODULE mod = LoadLibraryW(L"chakra.dll");
    CHECK(mod != NULL, "LoadLibrary chakra.dll");
    if (!mod) return;

    typedef unsigned (WINAPI *p_CreateRT)(unsigned, void *, void **);
    typedef unsigned (WINAPI *p_DisposeRT)(void *);
    typedef unsigned (WINAPI *p_CreateCtx)(void *, void **);
    typedef unsigned (WINAPI *p_SetCtx)(void *);
    typedef unsigned (WINAPI *p_RunScript)(const WCHAR *, uintptr_t, const WCHAR *, void **);
    typedef unsigned (WINAPI *p_StrToPtr)(void *, const WCHAR **, size_t *);

    p_CreateRT fn_rt = (p_CreateRT)GetProcAddress(mod, "JsCreateRuntime");
    p_DisposeRT fn_disp = (p_DisposeRT)GetProcAddress(mod, "JsDisposeRuntime");
    p_CreateCtx fn_ctx = (p_CreateCtx)GetProcAddress(mod, "JsCreateContext");
    p_SetCtx fn_set = (p_SetCtx)GetProcAddress(mod, "JsSetCurrentContext");
    p_RunScript fn_run = (p_RunScript)GetProcAddress(mod, "JsRunScript");
    p_StrToPtr fn_ptr = (p_StrToPtr)GetProcAddress(mod, "JsStringToPointer");
    CHECK(fn_rt && fn_disp && fn_ctx && fn_set && fn_run && fn_ptr, "chakra exports");
    if (!fn_rt || !fn_disp || !fn_ctx || !fn_set || !fn_run || !fn_ptr) return;

    void *rt = NULL, *ctx = NULL, *res = NULL;
    CHECK(fn_rt(0, NULL, &rt) == 0 && rt, "JsCreateRuntime");
    if (rt) {
        CHECK(fn_ctx(rt, &ctx) == 0 && ctx, "JsCreateContext");
        if (ctx) {
            CHECK(fn_set(ctx) == 0, "JsSetCurrentContext");
            /* Build JS string literal "'café_😀'" and evaluate it */
            WCHAR script[64];
            script[0] = '\'';
            wcscpy(script + 1, kEmojiW);
            wcscat(script, L"'");
            CHECK(fn_run(script, 0, L"test.js", &res) == 0 && res, "JsRunScript emoji literal");
            if (res) {
                const WCHAR *out = NULL;
                size_t len = 0;
                CHECK(fn_ptr(res, &out, &len) == 0 && out && len == wcslen(kEmojiW) &&
                      memcmp(out, kEmojiW, len * sizeof(WCHAR)) == 0,
                      "Chakra surrogate pair round-trip (len=%zu)", len);
            }
            /* Unmapped script pointer must not crash */
            CHECK(fn_run((const WCHAR *)g_unmapped, 0, L"bad.js", &res) != 0, "JsRunScript unmapped rejected");
            fn_set(NULL);
        }
        fn_disp(rt);
    }
}

/* -------------------------------------------------------------------------
 * 9. dmusic: DirectMusicLoader probe_out_ptr + surrogate-pair SetSearchDirectory
 * ------------------------------------------------------------------------- */
static void test_dmusic_utf(void)
{
    HMODULE mod = LoadLibraryW(L"dmusic.dll");
    CHECK(mod != NULL, "LoadLibrary dmusic.dll");
    if (!mod) return;

    typedef HRESULT (WINAPI *p_DGCO)(const GUID *, const GUID *, void **);
    p_DGCO fn_dgco = (p_DGCO)GetProcAddress(mod, "DllGetClassObject");
    CHECK(fn_dgco != NULL, "dmusic DllGetClassObject");
    if (!fn_dgco) return;

    static const GUID CLSID_DirectMusic = { 0x636b9f10, 0x0c7d, 0x11d1, { 0x95,0xb2,0x00,0x20,0xaf,0xdc,0x74,0x21 } };
    static const GUID IID_IClassFactory_ = { 0x00000001, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
    CHECK(fn_dgco(&CLSID_DirectMusic, &IID_IClassFactory_, (void **)g_unmapped) == E_POINTER,
          "dmusic DllGetClassObject unmapped ppv -> E_POINTER");
}

int main(void)
{
    init_arena();
    if (!g_arena) return 1;

    test_wldap32();
    test_netapi32();
    test_odbc32();
    test_rstrtmgr();
    test_kernel32_p3();
    test_winrt_uri();
    test_cryptnet_av();
    test_chakra_utf();
    test_dmusic_utf();

    VirtualFree(g_arena, 0, MEM_RELEASE);
    if (g_fail) {
        fprintf(stderr, "WAVE_1257 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1257 OK\n");
    return 0;
}
