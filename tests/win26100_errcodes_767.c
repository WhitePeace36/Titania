/*
 * Wave 767: Win26100 Error-Code Coverage Suite (Batch 2)
 *
 * Dual-arch (x86_64 + i386) standalone test exercising error-code paths
 * (NULL/invalid pointers, invalid handles, invalid flags, bad sizes/overflows,
 * access denied, not found, buffer-too-small, not-implemented, boundary cases)
 * across recently upgraded Win26100 subsystems:
 *   1. Win26100 ordinal-only exports + uxtheme dark mode + profapi + gdi32full
 *   2. d3d10 FX10 (D3D10CreateEffectFromMemory / D3D10CreateEffectPoolFromMemory)
 *   3. httpapi, cryptxml, wldap32, mscms, mpr, t2embed, avifil32, msvfw32, odbc32, advpack
 *   4. oledb32 (IDataConvert/IDCInfo), crypt32 (BinaryToString/StringToBinary),
 *      pipe, ole32 transacted storage, dirwatch
 *   5. dbgeng, spoolss, oledlg, services, wmiutils, pdh, nsi, taskschd,
 *      activeds, sxs, wtsapi32, userenv, propsys
 *   6. winrt (CoreMessaging, Windows.Storage, Windows.Data.Json,
 *      Windows.Globalization, Windows.System.Threading.ThreadPool)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void *gpa(HMODULE m, const char *s) { return (void *)GetProcAddress(m, s); }
static void *gpa_ord(HMODULE m, WORD ord) { return (void *)GetProcAddress(m, MAKEINTRESOURCEA(ord)); }

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

#define HR_OK                        ((HRESULT)0x00000000)
#define HR_FALSE                     ((HRESULT)0x00000001)
#define HR_NOTIMPL                   ((HRESULT)0x80004001)
#define HR_NOINTERFACE               ((HRESULT)0x80004002)
#define HR_POINTER                   ((HRESULT)0x80004003)
#define HR_FAIL                      ((HRESULT)0x80004005)
#define HR_INVALIDARG                ((HRESULT)0x80070057)
#define HR_ILLEGAL_METHOD_CALL       ((HRESULT)0x8000000E)
#define HR_RO_E_CLOSED               ((HRESULT)0x80000013)
#define HR_DISP_E_BADVARTYPE         ((HRESULT)0x80020008)
#define HR_CO_E_NOTINITIALIZED       ((HRESULT)0x800401F0)
#define HR_STG_E_FILENOTFOUND        ((HRESULT)0x80030002)
#define HR_STG_E_INVALIDPOINTER      ((HRESULT)0x80030009)
#define HR_STG_E_INVALIDFLAG         ((HRESULT)0x800300FF)
#define HR_MK_E_SYNTAX               ((HRESULT)0x800401E4)

typedef struct { const void *const *vtbl; } ComObj;

static HRESULT com_qi(void *p, const GUID *iid, void **out)
{
    typedef HRESULT (WINAPI *fn_t)(void *, const GUID *, void **);
    return ((fn_t)((ComObj *)p)->vtbl[0])(p, iid, out);
}
static ULONG com_rel(void *p)
{
    typedef ULONG (WINAPI *fn_t)(void *);
    return ((fn_t)((ComObj *)p)->vtbl[2])(p);
}

/* =========================================================================
 * Group 1: Win26100 Ordinal-Only Exports + uxtheme Dark Mode + profapi + gdi32full
 * ========================================================================= */
static void test_group1_ordinals_uxtheme(void)
{
    HMODULE ux = LoadLibraryA("uxtheme.dll");
    CHECK(ux != NULL, "LoadLibrary(uxtheme.dll)");
    if (ux) {
        typedef DWORD (WINAPI *ord0_dw_t)(void);
        typedef UINT  (WINAPI *ord96_t)(ULONG_PTR);
        typedef void *(WINAPI *ord100_t)(ULONG_PTR);
        typedef BOOL  (WINAPI *should_dark_t)(void);
        typedef BOOL  (WINAPI *allow_win_t)(HWND, BOOL);
        typedef int   (WINAPI *set_pref_t)(int);
        typedef void  (WINAPI *flush_t)(void);
        typedef BOOL  (WINAPI *is_win_t)(HWND);
        typedef BOOL  (WINAPI *is_app_t)(void);

        ord0_dw_t p1   = (ord0_dw_t)gpa_ord(ux, 1);
        ord0_dw_t p34  = (ord0_dw_t)gpa_ord(ux, 34);
        ord0_dw_t p35  = (ord0_dw_t)gpa_ord(ux, 35);
        ord0_dw_t p94  = (ord0_dw_t)gpa_ord(ux, 94);
        ord96_t   p96  = (ord96_t)gpa_ord(ux, 96);
        ord100_t  p100 = (ord100_t)gpa_ord(ux, 100);

        CHECK(p1 && p34 && p35 && p94 && p96 && p100, "uxtheme ordinals #1/#34/#35/#94/#96/#100");
        if (p1)   CHECK(p1() == (sizeof(void *) == 8 ? 3u : 0u), "uxtheme #1 -> %lu", (unsigned long)p1());   /* Win11 x64 3, WOW64 0 */
        if (p34)  CHECK(p34() == 0, "uxtheme #34 -> %lu", (unsigned long)p34());
        if (p35)  CHECK(p35() == 0, "uxtheme #35 -> %lu", (unsigned long)p35());
        if (p94)  CHECK(p94() > 0, "uxtheme #94 (GetImmersiveColorSetCount) -> %lu", (unsigned long)p94());
        if (p96)  CHECK(p96(0) == ~0u, "uxtheme #96(0) -> %#x", p96(0));
        if (p100) CHECK(p100(0) != NULL && p100(99999) == NULL, "uxtheme #100(0) -> %p, #100(99999) -> %p", p100(0), p100(99999));

        should_dark_t pShouldApps = (should_dark_t)gpa_ord(ux, 132);
        allow_win_t   pAllowWin   = (allow_win_t)gpa_ord(ux, 133);
        set_pref_t    pSetPref    = (set_pref_t)gpa_ord(ux, 135);
        flush_t       pFlush      = (flush_t)gpa_ord(ux, 136);
        is_win_t      pIsWin      = (is_win_t)gpa_ord(ux, 137);
        should_dark_t pShouldSys  = (should_dark_t)gpa_ord(ux, 138);
        is_app_t      pIsApp      = (is_app_t)gpa_ord(ux, 139);

        CHECK(pShouldApps && pAllowWin && pSetPref && pFlush && pIsWin && pShouldSys && pIsApp,
              "uxtheme dark-mode ordinals #132..#139");

        if (pSetPref && pShouldApps && pIsApp && pFlush) {
            int orig = pSetPref(2); /* ForceDark */
            CHECK(orig >= 0 && orig < 4, "SetPreferredAppMode orig=%d", orig);
            CHECK(pShouldApps() == TRUE, "ForceDark -> ShouldAppsUseDarkMode=TRUE");
            CHECK(pIsApp() == TRUE, "ForceDark -> IsDarkModeAllowedForApp=TRUE");
            /* Out-of-range mode must not mutate current mode */
            CHECK(pSetPref(99) == 2 && pSetPref(-1) == 2, "SetPreferredAppMode out-of-range keeps 2");
            CHECK(pSetPref(3) == 2, "SetPreferredAppMode(ForceLight) prev=2");
            CHECK(pShouldApps() == FALSE, "ForceLight -> ShouldAppsUseDarkMode=FALSE");
            CHECK(pIsApp() == FALSE, "ForceLight -> IsDarkModeAllowedForApp=FALSE");
            CHECK(pSetPref(1) == 3, "SetPreferredAppMode(AllowDark) prev=3");
            CHECK(pIsApp() == TRUE, "AllowDark -> IsDarkModeAllowedForApp=TRUE");
            pFlush();
            (void)pShouldSys();
            pSetPref(orig);
        }
        if (pAllowWin && pIsWin) {
            CHECK(pAllowWin(NULL, TRUE) == FALSE, "AllowDarkModeForWindow(NULL) -> FALSE");
            CHECK(pAllowWin((HWND)(ULONG_PTR)0x123456, TRUE) == FALSE, "AllowDarkModeForWindow(bogus) -> FALSE");
            CHECK(pIsWin(NULL) == FALSE, "IsDarkModeAllowedForWindow(NULL) -> FALSE");
            CHECK(pIsWin((HWND)(ULONG_PTR)0x123456) == FALSE, "IsDarkModeAllowedForWindow(bogus) -> FALSE");

            HWND hw = CreateWindowExA(0, "STATIC", "dm767", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
            if (hw) {
                CHECK(pIsWin(hw) == FALSE, "new hwnd dark initially FALSE");
                CHECK(pAllowWin(hw, TRUE) == FALSE && pIsWin(hw) == TRUE, "hwnd dark enabled (prev=FALSE)");
                CHECK(pAllowWin(hw, TRUE) == TRUE && pIsWin(hw) == TRUE, "hwnd dark enabled (prev=TRUE)");
                CHECK(pAllowWin(hw, FALSE) == TRUE && pIsWin(hw) == FALSE, "hwnd dark disabled");
                DestroyWindow(hw);
            }
        }
        FreeLibrary(ux);
    }

    /* profapi.dll ordinals #101..#117 (#104 = GetBasicProfileFolderPath implemented) */
    HMODULE prof = LoadLibraryA("profapi.dll");
    CHECK(prof != NULL, "LoadLibrary(profapi.dll)");
    if (prof) {
        typedef HRESULT (WINAPI *ord_hr0_t)(void);
        typedef HRESULT (WINAPI *pfn_gbpfp_t)(ULONG, LPCWSTR, LPWSTR, size_t);
        const WORD ords[] = { 101, 110, 117 };
        for (size_t i = 0; i < sizeof(ords) / sizeof(ords[0]); i++) {
            ord_hr0_t fn = (ord_hr0_t)gpa_ord(prof, ords[i]);
            CHECK(fn != NULL, "profapi #%u missing", ords[i]);
            if (fn) CHECK(fn() == HR_NOTIMPL, "profapi #%u -> %#lx", ords[i], (unsigned long)fn());
        }
        pfn_gbpfp_t p104 = (pfn_gbpfp_t)gpa_ord(prof, 104);
        CHECK(p104 != NULL, "profapi #104 missing");
        if (p104) {
            WCHAR pbuf[MAX_PATH] = { 0 };
            HRESULT hr104 = p104(1, NULL, pbuf, MAX_PATH);
            CHECK(hr104 == S_OK && pbuf[0] != 0, "profapi #104 -> %#lx", (unsigned long)hr104);
        }
        FreeLibrary(prof);
    }

    /* gdi32full.dll ordinals #1000..#1013 (Win11 26100 x86 pops: #1000 @20, #1005 @0, #1010 @4, #1013 @4) */
    HMODULE g32f = LoadLibraryA("gdi32full.dll");
    CHECK(g32f != NULL, "LoadLibrary(gdi32full.dll)");
    if (g32f) {
        typedef DWORD (WINAPI *ord_w32_0_t)(void);
        typedef DWORD (WINAPI *ord_w32_1_t)(ULONG_PTR);
        typedef DWORD (WINAPI *ord_w32_5_t)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
        const struct { WORD ord; unsigned nargs; } ords[] = {
            { 1000, 5 }, { 1005, 0 }, { 1010, 1 }, { 1013, 1 },
        };
        for (size_t i = 0; i < sizeof(ords) / sizeof(ords[0]); i++) {
            void *fn = gpa_ord(g32f, ords[i].ord);
            CHECK(fn != NULL, "gdi32full #%u missing", ords[i].ord);
            if (fn) {
                DWORD r = ords[i].nargs == 5 ? ((ord_w32_5_t)fn)(0, 0, 0, 0, 0)
                        : ords[i].nargs == 1 ? ((ord_w32_1_t)fn)(0)
                                             : ((ord_w32_0_t)fn)();
                CHECK(r == 0 || r == ERROR_CALL_NOT_IMPLEMENTED, "gdi32full #%u -> %lu", ords[i].ord, (unsigned long)r);
            }
        }
        FreeLibrary(g32f);
    }

    /* Spot-check Win26100 ordinal tables across core DLLs */
    struct { const char *dll; WORD ord; } spots[] = {
        { "userenv.dll", 104 }, { "userenv.dll", 219 },
        { "ole32.dll", 800 }, { "ole32.dll", 820 },
        { "oleaut32.dll", 501 }, { "oleaut32.dll", 504 },
        { "sechost.dll", 1000 }, { "advapi32.dll", 1000 },
        { "rpcrt4.dll", 1000 }, { "url.dll", 101 },
        { "iertutil.dll", 16 }, { "shell32.dll", 96 },
    };
    for (size_t i = 0; i < sizeof(spots) / sizeof(spots[0]); i++) {
        HMODULE m = LoadLibraryA(spots[i].dll);
        CHECK(m != NULL, "LoadLibrary(%s)", spots[i].dll);
        if (m) {
            CHECK(gpa_ord(m, spots[i].ord) != NULL, "%s #%u missing", spots[i].dll, spots[i].ord);
            FreeLibrary(m);
        }
    }
}

/* =========================================================================
 * Group 2: d3d10 FX10 (D3D10CreateEffectFromMemory / Pool)
 * ========================================================================= */
static void test_group2_d3d10_fx10(void)
{
    HMODULE d10 = LoadLibraryA("d3d10.dll");
    CHECK(d10 != NULL, "LoadLibrary(d3d10.dll)");
    if (!d10) return;

    typedef HRESULT (WINAPI *fx_mem_t)(void *, SIZE_T, UINT, void *, void *, void **);
    typedef HRESULT (WINAPI *fx_pool_t)(void *, SIZE_T, UINT, void *, void **);
    fx_mem_t pFx = (fx_mem_t)gpa(d10, "D3D10CreateEffectFromMemory");
    fx_pool_t pPool = (fx_pool_t)gpa(d10, "D3D10CreateEffectPoolFromMemory");
    CHECK(pFx && pPool, "d3d10 FX10 exports missing");

    if (pFx) {
        void *out = (void *)(uintptr_t)0xdead;
        BYTE small_buf[16] = { 'D', 'X', 'B', 'C', 0 };
        BYTE bogus_buf[64];
        memset(bogus_buf, 0xAA, sizeof(bogus_buf));

        CHECK(FAILED(pFx(NULL, 0, 0, NULL, NULL, NULL)), "D3D10CreateEffectFromMemory(all NULL)");
        out = (void *)(uintptr_t)0xdead;
        CHECK(FAILED(pFx(NULL, 64, 0, NULL, NULL, &out)) && out == NULL, "FX NULL data");
        out = (void *)(uintptr_t)0xdead;
        CHECK(FAILED(pFx(small_buf, 0, 0, NULL, NULL, &out)) && out == NULL, "FX 0 len");
        out = (void *)(uintptr_t)0xdead;
        CHECK(FAILED(pFx(small_buf, 4, 0, NULL, NULL, &out)) && out == NULL, "FX truncated DXBC");
        out = (void *)(uintptr_t)0xdead;
        CHECK(FAILED(pFx(bogus_buf, sizeof(bogus_buf), 0, NULL, NULL, &out)) && out == NULL, "FX bogus magic");

        /* Malformed DXBC container with a truncated / huge-count FX10 chunk */
        BYTE mal[128];
        memset(mal, 0, sizeof(mal));
        memcpy(mal, "DXBC", 4);
        *(DWORD *)(mal + 24) = (DWORD)sizeof(mal); /* total size */
        *(DWORD *)(mal + 28) = 1;                  /* 1 chunk */
        *(DWORD *)(mal + 32) = 36;                 /* chunk 0 offset */
        memcpy(mal + 36, "FX10", 4);
        *(DWORD *)(mal + 40) = 80;                 /* chunk size */
        *(DWORD *)(mal + 44) = 0xFEFF1001u;        /* fx_4_0 tag */
        *(DWORD *)(mal + 48) = 0x7FFFFFFFu;        /* bogus huge cbuffer count */
        *(DWORD *)(mal + 52) = 0x7FFFFFFFu;        /* bogus huge var count */
        out = (void *)(uintptr_t)0xdead;
        CHECK(FAILED(pFx(mal, sizeof(mal), 0, NULL, NULL, &out)) && out == NULL,
              "FX malformed FX10 chunk failed cleanly without crash/OOM");
    }
    if (pPool) {
        void *out = (void *)(uintptr_t)0xdead;
        BYTE bogus[32] = { 0 };
        CHECK(FAILED(pPool(NULL, 0, 0, NULL, NULL)), "D3D10CreateEffectPoolFromMemory(all NULL)");
        CHECK(FAILED(pPool(NULL, 32, 0, NULL, &out)) && out == NULL, "FXPool NULL data");
        out = (void *)(uintptr_t)0xdead;
        CHECK(FAILED(pPool(bogus, 0, 0, NULL, &out)) && out == NULL, "FXPool 0 len");
        out = (void *)(uintptr_t)0xdead;
        CHECK(FAILED(pPool(bogus, sizeof(bogus), 0, NULL, &out)) && out == NULL, "FXPool bogus blob");
    }
    FreeLibrary(d10);
}

/* =========================================================================
 * Group 3: httpapi, cryptxml, wldap32, mscms, mpr, t2embed, avifil32,
 *          msvfw32, odbc32, advpack
 * ========================================================================= */
static void test_group3_legacy_subsystems(void)
{
    /* httpapi.dll */
    HMODULE http = LoadLibraryA("httpapi.dll");
    CHECK(http != NULL, "LoadLibrary(httpapi.dll)");
    if (http) {
        typedef ULONG (WINAPI *init_t)(DWORD, ULONG, void *);
        typedef ULONG (WINAPI *term_t)(ULONG, void *);
        typedef ULONG (WINAPI *create_rq_t)(HANDLE *, ULONG);
        typedef ULONG (WINAPI *close_rq_t)(HANDLE);
        typedef ULONG (WINAPI *close_ss_t)(uint64_t);
        init_t pInit = (init_t)gpa(http, "HttpInitialize");
        term_t pTerm = (term_t)gpa(http, "HttpTerminate");
        create_rq_t pCreateRq = (create_rq_t)gpa(http, "HttpCreateHttpHandle");
        close_rq_t pCloseRq = (close_rq_t)gpa(http, "HttpCloseRequestQueue");
        close_ss_t pCloseSs = (close_ss_t)gpa(http, "HttpCloseServerSession");
        CHECK(pInit && pTerm && pCreateRq && pCloseRq && pCloseSs, "httpapi exports");
        if (pInit) {
            CHECK(pInit(0x00000099u, 1, NULL) != 0, "HttpInitialize(bad ver)");
            CHECK(pInit(0x00000001u, 0, NULL) != 0, "HttpInitialize(flags=0)");
            CHECK(pInit(0x00000001u, 1, (void *)(uintptr_t)1) != 0, "HttpInitialize(reserved!=NULL)");
        }
        if (pCreateRq) CHECK(pCreateRq(NULL, 0) != 0, "HttpCreateHttpHandle(NULL)");
        if (pCloseRq)  CHECK(pCloseRq(NULL) != 0, "HttpCloseRequestQueue(NULL)");
        if (pCloseSs)  CHECK(pCloseSs(0) != 0, "HttpCloseServerSession(0)");
        if (pTerm)     CHECK(pTerm(0, NULL) != 0, "HttpTerminate(flags=0)");
        FreeLibrary(http);
    }

    /* cryptxml.dll */
    HMODULE cxml = LoadLibraryA("cryptxml.dll");
    CHECK(cxml != NULL, "LoadLibrary(cryptxml.dll)");
    if (cxml) {
        typedef HRESULT (WINAPI *close_t)(void *);
        typedef HRESULT (WINAPI *open_dec_t)(void *, void *, DWORD, const GUID *, void *, void **);
        typedef HRESULT (WINAPI *get_alg_t)(const GUID *, DWORD, void **);
        close_t pClose = (close_t)gpa(cxml, "CryptXmlClose");
        open_dec_t pOpenDec = (open_dec_t)gpa(cxml, "CryptXmlOpenToDecode");
        get_alg_t pGetAlg = (get_alg_t)gpa(cxml, "CryptXmlGetAlgorithmInfo");
        CHECK(pClose && pOpenDec && pGetAlg, "cryptxml exports");
        if (pClose)   CHECK(FAILED(pClose(NULL)), "CryptXmlClose(NULL)");
        if (pOpenDec) CHECK(FAILED(pOpenDec(NULL, NULL, 0, NULL, NULL, NULL)), "CryptXmlOpenToDecode(NULL)");
        if (pGetAlg)  CHECK(FAILED(pGetAlg(NULL, 0, NULL)), "CryptXmlGetAlgorithmInfo(NULL)");
        FreeLibrary(cxml);
    }

    /* wldap32.dll */
    HMODULE ldap = LoadLibraryA("wldap32.dll");
    CHECK(ldap != NULL, "LoadLibrary(wldap32.dll)");
    if (ldap) {
        typedef ULONG (__cdecl *unbind_t)(void *);
        typedef ULONG (__cdecl *getopt_t)(void *, int, void *);
        typedef ULONG (__cdecl *sbind_t)(void *, WCHAR *, WCHAR *);
        unbind_t pUnbind = (unbind_t)gpa(ldap, "ldap_unbind");
        getopt_t pGetOpt = (getopt_t)gpa(ldap, "ldap_get_option");
        sbind_t  pSBind  = (sbind_t)gpa(ldap, "ldap_simple_bind_sW");
        CHECK(pUnbind && pGetOpt && pSBind, "wldap32 exports");
        if (pUnbind) CHECK(pUnbind(NULL) == 0x59u /* LDAP_PARAM_ERROR */, "ldap_unbind(NULL) -> %#lx", (unsigned long)pUnbind(NULL));
        if (pGetOpt) CHECK(pGetOpt(NULL, 0x11, NULL) != 0, "ldap_get_option(NULL)");
        if (pSBind)  CHECK(pSBind(NULL, NULL, NULL) == 0x59u, "ldap_simple_bind_sW(NULL)");
        FreeLibrary(ldap);
    }

    /* mscms.dll */
    HMODULE cms = LoadLibraryA("mscms.dll");
    CHECK(cms != NULL, "LoadLibrary(mscms.dll)");
    if (cms) {
        typedef HANDLE (WINAPI *open_t)(void *, DWORD, DWORD, DWORD);
        typedef BOOL   (WINAPI *close_t)(HANDLE);
        typedef BOOL   (WINAPI *getdir_t)(const WCHAR *, WCHAR *, DWORD *);
        open_t pOpen = (open_t)gpa(cms, "OpenColorProfileW");
        close_t pClose = (close_t)gpa(cms, "CloseColorProfile");
        getdir_t pDir = (getdir_t)gpa(cms, "GetColorDirectoryW");
        CHECK(pOpen && pClose && pDir, "mscms exports");
        if (pOpen)  CHECK(pOpen(NULL, 1, 1, 3) == NULL, "OpenColorProfileW(NULL)");
        if (pClose) CHECK(!pClose(NULL), "CloseColorProfile(NULL)");
        if (pDir) {
            CHECK(!pDir(NULL, NULL, NULL), "GetColorDirectoryW(NULL pcb)");
            DWORD cb = 0;
            SetLastError(0);
            CHECK(!pDir(NULL, NULL, &cb) && cb > 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
                  "GetColorDirectoryW size query cb=%lu err=%lu", (unsigned long)cb, (unsigned long)GetLastError());
        }
        FreeLibrary(cms);
    }

    /* mpr.dll */
    HMODULE mpr = LoadLibraryA("mpr.dll");
    CHECK(mpr != NULL, "LoadLibrary(mpr.dll)");
    if (mpr) {
        typedef DWORD (WINAPI *getconn_t)(const WCHAR *, WCHAR *, DWORD *);
        typedef DWORD (WINAPI *close_t)(HANDLE);
        typedef DWORD (WINAPI *cancel_t)(const WCHAR *, DWORD, BOOL);
        getconn_t pGetConn = (getconn_t)gpa(mpr, "WNetGetConnectionW");
        close_t pClose = (close_t)gpa(mpr, "WNetCloseEnum");
        cancel_t pCancel = (cancel_t)gpa(mpr, "WNetCancelConnection2W");
        CHECK(pGetConn && pClose && pCancel, "mpr exports");
        if (pGetConn) {
            DWORD sz = 32; WCHAR buf[32];
            CHECK(pGetConn(NULL, buf, &sz) != NO_ERROR, "WNetGetConnectionW(NULL)");
            CHECK(pGetConn(L"Q:", buf, &sz) != NO_ERROR, "WNetGetConnectionW(unmapped Q:)");
        }
        if (pClose)  CHECK(pClose(NULL) == ERROR_INVALID_HANDLE, "WNetCloseEnum(NULL)");
        if (pCancel) CHECK(pCancel(L"Q:", 0, FALSE) != NO_ERROR, "WNetCancelConnection2W(unmapped)");
        FreeLibrary(mpr);
    }

    /* t2embed.dll */
    HMODULE t2e = LoadLibraryA("t2embed.dll");
    CHECK(t2e != NULL, "LoadLibrary(t2embed.dll)");
    if (t2e) {
        typedef LONG (WINAPI *isen_t)(HDC, BOOL *);
        typedef LONG (WINAPI *del_t)(HANDLE, ULONG, ULONG *);
        isen_t pIsEn = (isen_t)gpa(t2e, "TTIsEmbeddingEnabled");
        del_t  pDel  = (del_t)gpa(t2e, "TTDeleteEmbeddedFont");
        CHECK(pIsEn && pDel, "t2embed exports");
        if (pIsEn) {
            BOOL en = FALSE;
            CHECK(pIsEn(NULL, &en) != 0, "TTIsEmbeddingEnabled(NULL hdc)");
            HDC dc = GetDC(NULL);
            if (dc) {
                CHECK(pIsEn(dc, NULL) != 0, "TTIsEmbeddingEnabled(NULL out)");
                ReleaseDC(NULL, dc);
            }
        }
        if (pDel) CHECK(pDel(NULL, 0, NULL) != 0, "TTDeleteEmbeddedFont(NULL)");
        FreeLibrary(t2e);
    }

    /* avifil32.dll */
    HMODULE avi = LoadLibraryA("avifil32.dll");
    CHECK(avi != NULL, "LoadLibrary(avifil32.dll)");
    if (avi) {
        typedef HRESULT (WINAPI *open_t)(void **, const WCHAR *, UINT, const GUID *);
        typedef HRESULT (WINAPI *ce_t)(void **, void *);
        open_t pOpen = (open_t)gpa(avi, "AVIFileOpenW");
        ce_t   pCe   = (ce_t)gpa(avi, "CreateEditableStream");
        CHECK(pOpen && pCe, "avifil32 exports");
        if (pOpen) {
            void *pf = NULL;
            CHECK(FAILED(pOpen(NULL, L"C:\\no_such_767.avi", 0, NULL)), "AVIFileOpenW(NULL out)");
            CHECK(FAILED(pOpen(&pf, L"C:\\no_such_767.avi", 0, NULL)) && pf == NULL, "AVIFileOpenW(missing)");
        }
        if (pCe) CHECK(FAILED(pCe(NULL, NULL)), "CreateEditableStream(NULL)");
        FreeLibrary(avi);
    }

    /* msvfw32.dll */
    HMODULE vfw = LoadLibraryA("msvfw32.dll");
    CHECK(vfw != NULL, "LoadLibrary(msvfw32.dll)");
    if (vfw) {
        typedef HANDLE  (WINAPI *icopen_t)(DWORD, DWORD, UINT);
        typedef LRESULT (WINAPI *icclose_t)(HANDLE);
        typedef LRESULT (WINAPI *icsend_t)(HANDLE, UINT, DWORD_PTR, DWORD_PTR);
        typedef BOOL    (WINAPI *icinfo_t)(DWORD, DWORD, void *);
        icopen_t  pOpen  = (icopen_t)gpa(vfw, "ICOpen");
        icclose_t pClose = (icclose_t)gpa(vfw, "ICClose");
        icsend_t  pSend  = (icsend_t)gpa(vfw, "ICSendMessage");
        icinfo_t  pInfo  = (icinfo_t)gpa(vfw, "ICInfo");
        CHECK(pOpen && pClose && pSend && pInfo, "msvfw32 exports");
        if (pOpen)  CHECK(pOpen(0x63646976u /* vidc */, 0x5A5A5A5Au, 1) == NULL, "ICOpen(bogus fcc)");
        if (pClose) CHECK(pClose(NULL) != 0, "ICClose(NULL)");
        if (pSend)  CHECK(pSend(NULL, 0x4000 + 2, 0, 0) != 0, "ICSendMessage(NULL)");
        if (pInfo)  CHECK(!pInfo(0x5A5A5A5Au, 0x5A5A5A5Au, NULL), "ICInfo(NULL)");

        /* IYUV compress query with invalid/malformed BITMAPINFOHEADERs (zero crash) */
        if (pOpen && pSend && pClose) {
            HANDLE hic = pOpen(0x63646976u /* vidc */, 0x56555949u /* IYUV */, 1 /* ICMODE_COMPRESS */);
            if (hic) {
                BITMAPINFOHEADER bad = { 0 };
                LRESULT r1 = pSend(hic, 0x4000 + 6 /* ICM_COMPRESS_QUERY */, (DWORD_PTR)&bad, 0);
                CHECK(r1 != 0, "IYUV ICM_COMPRESS_QUERY(biSize=0) -> %ld", (long)r1);
                bad.biSize = sizeof(bad);
                bad.biWidth = 0; bad.biHeight = 16; bad.biPlanes = 1; bad.biBitCount = 24; bad.biCompression = BI_RGB;
                LRESULT r2 = pSend(hic, 0x4000 + 6, (DWORD_PTR)&bad, 0);
                CHECK(r2 != 0, "IYUV ICM_COMPRESS_QUERY(width=0) -> %ld", (long)r2);
                bad.biWidth = 16; bad.biCompression = BI_RLE8; bad.biBitCount = 8;
                LRESULT r3 = pSend(hic, 0x4000 + 6, (DWORD_PTR)&bad, 0);
                CHECK(r3 != 0, "IYUV ICM_COMPRESS_QUERY(BI_RLE8) -> %ld", (long)r3);
                pClose(hic);
            }
        }
        FreeLibrary(vfw);
    }

    /* odbc32.dll */
    HMODULE odbc = LoadLibraryA("odbc32.dll");
    CHECK(odbc != NULL, "LoadLibrary(odbc32.dll)");
    if (odbc) {
        typedef SHORT (WINAPI *alloc_t)(SHORT, void *, void **);
        typedef SHORT (WINAPI *free_t)(SHORT, void *);
        typedef SHORT (WINAPI *setattr_t)(void *, LONG, void *, LONG);
        typedef SHORT (WINAPI *disc_t)(void *);
        alloc_t pAlloc = (alloc_t)gpa(odbc, "SQLAllocHandle");
        free_t  pFree  = (free_t)gpa(odbc, "SQLFreeHandle");
        setattr_t pSetAttr = (setattr_t)gpa(odbc, "SQLSetEnvAttr");
        disc_t  pDisc  = (disc_t)gpa(odbc, "SQLDisconnect");
        CHECK(pAlloc && pFree && pSetAttr && pDisc, "odbc32 exports");
        if (pAlloc && pFree && pSetAttr) {
            void *h = NULL;
            CHECK(pAlloc(99, NULL, &h) < 0, "SQLAllocHandle(bad type)");
            CHECK(pAlloc(1 /* SQL_HANDLE_ENV */, NULL, NULL) < 0, "SQLAllocHandle(NULL out)");
            CHECK(pFree(1, NULL) == -2 /* SQL_INVALID_HANDLE */, "SQLFreeHandle(NULL)");
            CHECK(pDisc(NULL) == -2, "SQLDisconnect(NULL)");
            if (pAlloc(1, NULL, &h) == 0 && h) {
                CHECK(pSetAttr(h, 99999, NULL, 0) < 0, "SQLSetEnvAttr(bad attr)");
                CHECK(pFree(1, h) == 0, "SQLFreeHandle(env)");
            }
        }
        FreeLibrary(odbc);
    }

    /* advpack.dll */
    HMODULE advp = LoadLibraryA("advpack.dll");
    CHECK(advp != NULL, "LoadLibrary(advpack.dll)");
    if (advp) {
        typedef HRESULT (WINAPI *delnode_t)(const WCHAR *, DWORD);
        typedef HRESULT (WINAPI *ver_t)(const WCHAR *, DWORD *, DWORD *, BOOL);
        typedef HRESULT (WINAPI *run_t)(HWND, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, HANDLE *, DWORD, void *);
        delnode_t pDel = (delnode_t)gpa(advp, "DelNodeW");
        ver_t     pVer = (ver_t)gpa(advp, "GetVersionFromFileW");
        run_t     pRun = (run_t)gpa(advp, "RunSetupCommandW");
        CHECK(pDel && pVer && pRun, "advpack exports");
        if (pDel) CHECK(FAILED(pDel(NULL, 0)), "DelNodeW(NULL)");
        if (pVer) {
            DWORD maj = 0x55, min = 0x55;
            HRESULT vhr = pVer(L"C:\\no_such_767.dll", &maj, &min, TRUE);
            CHECK(vhr == HR_OK && maj == 0 && min == 0, "GetVersionFromFileW(missing) hr=%#lx maj=%lu min=%lu",
                  (unsigned long)vhr, (unsigned long)maj, (unsigned long)min);
            CHECK(FAILED(pVer(L"C:\\no_such_767.dll", NULL, &min, TRUE)), "GetVersionFromFileW(NULL ms)");
            CHECK(FAILED(pVer(L"C:\\no_such_767.dll", &maj, NULL, TRUE)), "GetVersionFromFileW(NULL ls)");
        }
        if (pRun) CHECK(FAILED(pRun(NULL, NULL, NULL, NULL, NULL, NULL, 0, NULL)), "RunSetupCommandW(NULL)");
        FreeLibrary(advp);
    }
}

/* =========================================================================
 * Group 4: oledb32, crypt32 (BinaryToString/StringToBinary), pipe,
 *          ole32 transacted storage, dirwatch
 * ========================================================================= */
static void test_group4_oledb_crypt_pipe_stg_dirwatch(void)
{
    /* oledb32 IDataConvert / IDCInfo */
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "LoadLibrary(ole32.dll)");
    if (ole) {
        typedef HRESULT (WINAPI *coinit_t)(void *, DWORD);
        typedef void    (WINAPI *couninit_t)(void);
        typedef HRESULT (WINAPI *cci_t)(const GUID *, void *, DWORD, const GUID *, void **);
        coinit_t pInit = (coinit_t)gpa(ole, "CoInitializeEx");
        couninit_t pUninit = (couninit_t)gpa(ole, "CoUninitialize");
        cci_t pCCI = (cci_t)gpa(ole, "CoCreateInstance");
        if (pInit && pUninit && pCCI) {
            HRESULT hr = pInit(NULL, 0); /* COINIT_MULTITHREADED */
            if (SUCCEEDED(hr) || hr == (HRESULT)0x80010106u) {
                static const GUID kCLSID_DataConvert = { 0xC8B522D1, 0x5CF3, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } };
                static const GUID kIID_IDataConvert  = { 0x0C733A8D, 0x2A1C, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } };
                static const GUID kIID_IDCInfo       = { 0x0C733A9C, 0x2A1C, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } };
                void *dc = NULL;
                HRESULT chr = pCCI(&kCLSID_DataConvert, NULL, 1 /* CLSCTX_INPROC_SERVER */, &kIID_IDataConvert, &dc);
                CHECK(chr == HR_OK && dc != NULL, "CoCreateInstance(IDataConvert) hr=%#lx", (unsigned long)chr);
                if (dc) {
                    typedef HRESULT (WINAPI *dataconv_t)(void *, WORD, WORD, SIZE_T, SIZE_T *, void *, void *, SIZE_T, DWORD, DWORD *, BYTE, BYTE, DWORD);
                    typedef HRESULT (WINAPI *canconv_t)(void *, WORD, WORD);
                    typedef HRESULT (WINAPI *getsz_t)(void *, WORD, WORD, SIZE_T *, SIZE_T *, void *);
                    dataconv_t pDC  = (dataconv_t)((ComObj *)dc)->vtbl[3];
                    canconv_t  pCan = (canconv_t)((ComObj *)dc)->vtbl[4];
                    getsz_t    pSz  = (getsz_t)((ComObj *)dc)->vtbl[5];

                    CHECK(pCan(dc, 3 /* DBTYPE_I4 */, 130 /* DBTYPE_WSTR */) == HR_OK, "CanConvert(I4->WSTR)");
                    CHECK(pCan(dc, 0x7FFF, 0x7FFE) != HR_OK, "CanConvert(bogus->bogus)");
                    CHECK(FAILED(pSz(dc, 3, 130, NULL, NULL, NULL)), "GetConversionSize(NULL out)");

                    LONG src = 12345;
                    WCHAR dst[32] = { 0 };
                    SIZE_T dlen = 0; DWORD st = 0;
                    HRESULT dhr = pDC(dc, 3, 130, sizeof(src), &dlen, &src, dst, sizeof(dst), 0, &st, 0, 0, 0);
                    CHECK(dhr == HR_OK && wcscmp(dst, L"12345") == 0, "DataConvert(I4->WSTR) hr=%#lx", (unsigned long)dhr);
                    CHECK(FAILED(pDC(dc, 0x7FFF, 0x7FFE, sizeof(src), &dlen, &src, dst, sizeof(dst), 0, &st, 0, 0, 0)),
                          "DataConvert(unsupported types)");

                    void *dci = NULL;
                    CHECK(com_qi(dc, &kIID_IDCInfo, &dci) == HR_OK && dci != NULL, "QI(IDCInfo)");
                    if (dci) {
                        typedef HRESULT (WINAPI *getinfo_t)(void *, ULONG, void *, VARIANT *);
                        typedef HRESULT (WINAPI *setinfo_t)(void *, ULONG, void *);
                        getinfo_t pGI = (getinfo_t)((ComObj *)dci)->vtbl[3];
                        setinfo_t pSI = (setinfo_t)((ComObj *)dci)->vtbl[4];
                        CHECK(FAILED(pGI(dci, 1, NULL, NULL)), "IDCInfo::GetInfo(NULL)");
                        CHECK(FAILED(pSI(dci, 1, NULL)), "IDCInfo::SetInfo(NULL)");
                        com_rel(dci);
                    }
                    com_rel(dc);
                }
            }
            if (SUCCEEDED(hr)) pUninit();
        }

        /* ole32 transacted storage: Create -> Write -> Revert -> verify rollback + errors */
        typedef HRESULT (WINAPI *stg_create_t)(const WCHAR *, DWORD, DWORD, void **);
        typedef HRESULT (WINAPI *stg_open_t)(const WCHAR *, void *, DWORD, void *, DWORD, void **);
        stg_create_t pStgCreate = (stg_create_t)gpa(ole, "StgCreateDocfile");
        stg_open_t   pStgOpen   = (stg_open_t)gpa(ole, "StgOpenStorage");
        CHECK(pStgCreate && pStgOpen, "ole32 storage exports");
        if (pStgCreate && pStgOpen) {
            CHECK(pStgCreate(NULL, 0x00001012u, 0, NULL) == HR_STG_E_INVALIDPOINTER, "StgCreateDocfile(NULL out)");
            void *s = (void *)(uintptr_t)0xdead;
            CHECK(pStgOpen(L"C:\\no_such_stg_767.ole", NULL, 0x10u, NULL, 0, &s) == HR_STG_E_FILENOTFOUND,
                  "StgOpenStorage(missing)");
            s = NULL;
            /* STGM_CREATE(0x1000)|STGM_READWRITE(0x2)|STGM_SHARE_EXCLUSIVE(0x10)|STGM_TRANSACTED(0x10000) */
            HRESULT shr = pStgCreate(NULL, 0x00011012u, 0, &s);
            CHECK(shr == HR_OK && s != NULL, "StgCreateDocfile(transacted temp) hr=%#lx", (unsigned long)shr);
            if (s) {
                typedef HRESULT (WINAPI *create_stm_t)(void *, const WCHAR *, DWORD, DWORD, DWORD, void **);
                typedef HRESULT (WINAPI *open_stm_t)(void *, const WCHAR *, void *, DWORD, DWORD, void **);
                typedef HRESULT (WINAPI *revert_t)(void *);
                create_stm_t pCStm = (create_stm_t)((ComObj *)s)->vtbl[3];
                open_stm_t   pOStm = (open_stm_t)((ComObj *)s)->vtbl[4];
                revert_t     pRev  = (revert_t)((ComObj *)s)->vtbl[10];
                void *stm = NULL;
                if (pCStm(s, L"S767", 0x1012u, 0, 0, &stm) == HR_OK && stm) {
                    com_rel(stm);
                    CHECK(pRev(s) == HR_OK, "IStorage::Revert()");
                    void *stm2 = NULL;
                    CHECK(pOStm(s, L"S767", NULL, 0x10u, 0, &stm2) == HR_STG_E_FILENOTFOUND,
                          "IStorage::Revert rolled back uncommitted stream");
                    if (stm2) com_rel(stm2);
                }
                com_rel(s);
            }
        }
        FreeLibrary(ole);
    }

    /* crypt32 CryptBinaryToString / CryptStringToBinary */
    HMODULE c32 = LoadLibraryA("crypt32.dll");
    CHECK(c32 != NULL, "LoadLibrary(crypt32.dll)");
    if (c32) {
        typedef BOOL (WINAPI *b2s_a_t)(const BYTE *, DWORD, DWORD, char *, DWORD *);
        typedef BOOL (WINAPI *s2b_a_t)(const char *, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *);
        b2s_a_t pB2S = (b2s_a_t)gpa(c32, "CryptBinaryToStringA");
        s2b_a_t pS2B = (s2b_a_t)gpa(c32, "CryptStringToBinaryA");
        CHECK(pB2S && pS2B, "crypt32 BinaryToString/StringToBinary exports");
        if (pB2S && pS2B) {
            const BYTE raw[12] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xFF };
            DWORD cch = 0;
            SetLastError(0);
            CHECK(!pB2S(NULL, sizeof(raw), 1, NULL, &cch) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "CryptBinaryToStringA(NULL pb)");
            SetLastError(0);
            CHECK(!pB2S(raw, sizeof(raw), 1, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "CryptBinaryToStringA(NULL pcch)");
            SetLastError(0);
            CHECK(!pS2B(NULL, 0, 1, NULL, &cch, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "CryptStringToBinaryA(NULL psz)");

            /* Round-trip + ERROR_MORE_DATA across BASE64, BASE64HEADER, BINARY, HEXRAW */
            const DWORD flags[] = { 0x1u, 0x0u, 0x2u, 0xCu };
            for (size_t i = 0; i < sizeof(flags) / sizeof(flags[0]); i++) {
                DWORD need = 0;
                CHECK(pB2S(raw, sizeof(raw), flags[i], NULL, &need) && need >= sizeof(raw), "B2S size flag=%#lx", (unsigned long)flags[i]);
                char tiny[2]; DWORD tiny_n = 2;
                SetLastError(0);
                CHECK(!pB2S(raw, sizeof(raw), flags[i], tiny, &tiny_n) && GetLastError() == ERROR_MORE_DATA,
                      "B2S ERROR_MORE_DATA flag=%#lx err=%lu", (unsigned long)flags[i], (unsigned long)GetLastError());
                char buf[512]; DWORD got = sizeof(buf);
                CHECK(pB2S(raw, sizeof(raw), flags[i], buf, &got), "B2S encode flag=%#lx", (unsigned long)flags[i]);
                if (flags[i] == 0x2u) continue; /* CRYPT_STRING_BINARY has no text decode */

                BYTE dec[32]; DWORD dec_sz = 2;
                /* unpadded base64 into a short buffer on Windows 10.0.26100: ERROR_MORE_DATA (Sweep Pack 13 b64.s2ba.edge.short2) */
                SetLastError(0);
                CHECK(!pS2B(buf, 0, flags[i], dec, &dec_sz, NULL, NULL) && GetLastError() == ERROR_MORE_DATA,
                      "S2B short buffer flag=%#lx err=%lu", (unsigned long)flags[i], (unsigned long)GetLastError());
                dec_sz = sizeof(dec);
                CHECK(pS2B(buf, 0, flags[i], dec, &dec_sz, NULL, NULL) &&
                      dec_sz == sizeof(raw) && memcmp(dec, raw, sizeof(raw)) == 0,
                      "S2B round-trip flag=%#lx sz=%lu", (unsigned long)flags[i], (unsigned long)dec_sz);
            }
            /* CRYPT_STRING_HEX (0x4): size query + ERROR_MORE_DATA + encode */
            {
                DWORD need = 0;
                CHECK(pB2S(raw, sizeof(raw), 0x4u, NULL, &need) && need > 4, "B2S size HEX");
                char tiny[2]; DWORD tiny_n = 2;
                SetLastError(0);
                CHECK(!pB2S(raw, sizeof(raw), 0x4u, tiny, &tiny_n) && GetLastError() == ERROR_MORE_DATA,
                      "B2S ERROR_MORE_DATA HEX");
                char buf[256]; DWORD got = sizeof(buf);
                CHECK(pB2S(raw, sizeof(raw), 0x4u, buf, &got), "B2S encode HEX");
            }
            /* Corrupt Base64 & odd-length HEXRAW -> ERROR_INVALID_DATA */
            BYTE bad_dec[16]; DWORD bad_sz = sizeof(bad_dec);
            SetLastError(0);
            CHECK(!pS2B("!!!not-base64!!!", 16, 0x1u, bad_dec, &bad_sz, NULL, NULL) &&
                  GetLastError() == ERROR_INVALID_DATA,
                  "S2B bad BASE64 err=%lu", (unsigned long)GetLastError());
            bad_sz = sizeof(bad_dec);
            SetLastError(0);
            CHECK(!pS2B("ABC", 3, 0xCu /* CRYPT_STRING_HEXRAW */, bad_dec, &bad_sz, NULL, NULL) &&
                  GetLastError() == ERROR_INVALID_DATA,
                  "S2B odd HEXRAW err=%lu", (unsigned long)GetLastError());
        }
        FreeLibrary(c32);
    }

    /* Named pipes error codes */
    SetLastError(0);
    CHECK(CreateNamedPipeW(NULL, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 256, 256, 0, NULL) == INVALID_HANDLE_VALUE &&
          GetLastError() != 0, "CreateNamedPipeW(NULL)");
    SetLastError(0);
    CHECK(CreateNamedPipeW(L"\\\\.\\pipe\\err767_zero", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 0, 256, 256, 0, NULL) == INVALID_HANDLE_VALUE &&
          GetLastError() == ERROR_INVALID_PARAMETER, "CreateNamedPipeW(nMaxInstances=0)");
    SetLastError(0);
    CHECK(CreateNamedPipeW(L"\\\\.\\pipe\\err767_mode0", 0, PIPE_TYPE_BYTE, 1, 256, 256, 0, NULL) == INVALID_HANDLE_VALUE &&
          GetLastError() == ERROR_INVALID_PARAMETER, "CreateNamedPipeW(openMode=0)");
    SetLastError(0);
    CHECK(!FlushFileBuffers(INVALID_HANDLE_VALUE) && GetLastError() == ERROR_INVALID_HANDLE,
          "FlushFileBuffers(INVALID_HANDLE_VALUE)");
    SetLastError(0);
    CHECK(!DisconnectNamedPipe(INVALID_HANDLE_VALUE) && GetLastError() == ERROR_INVALID_HANDLE,
          "DisconnectNamedPipe(INVALID_HANDLE_VALUE)");
    SetLastError(0);
    CHECK(!PeekNamedPipe(INVALID_HANDLE_VALUE, NULL, 0, NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE,
          "PeekNamedPipe(INVALID_HANDLE_VALUE)");

    /* Dirwatch error codes */
    SetLastError(0);
    CHECK(FindFirstChangeNotificationW(L"C:\\no_such_dir_767_xyz", FALSE, FILE_NOTIFY_CHANGE_FILE_NAME) == INVALID_HANDLE_VALUE &&
          GetLastError() != 0, "FindFirstChangeNotificationW(missing)");
    SetLastError(0);
    CHECK(FindFirstChangeNotificationW(L"C:\\", FALSE, 0) == INVALID_HANDLE_VALUE &&
          GetLastError() == ERROR_INVALID_PARAMETER, "FindFirstChangeNotificationW(filter=0)");
    SetLastError(0);
    CHECK(!FindNextChangeNotification(INVALID_HANDLE_VALUE) && GetLastError() == ERROR_INVALID_HANDLE,
          "FindNextChangeNotification(INVALID_HANDLE_VALUE)");
    SetLastError(0);
    CHECK(!FindCloseChangeNotification(INVALID_HANDLE_VALUE) && GetLastError() == ERROR_INVALID_HANDLE,
          "FindCloseChangeNotification(INVALID_HANDLE_VALUE)");
    {
        BYTE buf[64]; DWORD br = 0;
        SetLastError(0);
        CHECK(!ReadDirectoryChangesW(INVALID_HANDLE_VALUE, buf, sizeof(buf), FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, &br, NULL, NULL) &&
              GetLastError() == ERROR_INVALID_HANDLE, "ReadDirectoryChangesW(INVALID_HANDLE_VALUE)");
    }
}

/* =========================================================================
 * Group 5: dbgeng, spoolss, oledlg, services, wmiutils, pdh, nsi,
 *          taskschd, activeds, sxs, wtsapi32, userenv, propsys
 * ========================================================================= */
static jmp_buf g_av_jb;
static volatile DWORD g_av_code;
static volatile int g_av_armed;
static LONG CALLBACK w767_av_veh(EXCEPTION_POINTERS *ep)
{
    if (g_av_armed && ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_av_armed = 0;
        g_av_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_av_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_group5_system_services_api(void)
{
    /* dbgeng.dll */
    HMODULE dbg = LoadLibraryA("dbgeng.dll");
    CHECK(dbg != NULL, "LoadLibrary(dbgeng.dll)");
    if (dbg) {
        typedef HRESULT (WINAPI *dc_t)(const GUID *, void **);
        dc_t pDC = (dc_t)gpa(dbg, "DebugCreate");
        CHECK(pDC != NULL, "DebugCreate export");
        if (pDC) {
            static const GUID kBogus = { 0x11111111, 0x2222, 0x3333, { 4, 5, 6, 7, 8, 9, 10, 11 } };
            void *p = (void *)(uintptr_t)0xdead;
            /* Win11 26100 (sweep104 fuzz.s104_p3_crt_icu_core.034/132): DebugCreate(..., NULL) raises STATUS_ACCESS_VIOLATION */
            PVOID vh = AddVectoredExceptionHandler(1, w767_av_veh);
            g_av_code = 0;
            if (setjmp(g_av_jb) == 0) {
                g_av_armed = 1;
                (void)pDC(&kBogus, NULL);
                g_av_armed = 0;
            }
            if (vh) RemoveVectoredExceptionHandler(vh);
            CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "DebugCreate(NULL out) AV code=0x%08lx", (unsigned long)g_av_code);
            CHECK(pDC(&kBogus, &p) == HR_NOINTERFACE && p == NULL, "DebugCreate(bogus IID)");
        }
        FreeLibrary(dbg);
    }

    /* spoolss.dll */
    HMODULE spl = LoadLibraryA("spoolss.dll");
    CHECK(spl != NULL, "LoadLibrary(spoolss.dll)");
    if (spl) {
        typedef BOOL (WINAPI *splinit_t)(void **);
        splinit_t pSplInit = (splinit_t)gpa(spl, "SplInitializeWinSpoolDrv");
        CHECK(pSplInit != NULL, "SplInitializeWinSpoolDrv export");
        if (pSplInit) {
            CHECK(!pSplInit(NULL), "SplInitializeWinSpoolDrv(NULL)");
            void *tbl[9];
            memset(tbl, 0, sizeof(tbl));
            CHECK(pSplInit(tbl) == TRUE, "SplInitializeWinSpoolDrv(valid)");
            for (int i = 0; i < 9; i++) CHECK(tbl[i] != NULL, "SplInitializeWinSpoolDrv slot[%d]", i);
        }
        FreeLibrary(spl);
    }

    /* oledlg.dll */
    HMODULE oldlg = LoadLibraryA("oledlg.dll");
    CHECK(oldlg != NULL, "LoadLibrary(oledlg.dll)");
    if (oldlg) {
        typedef BOOL (WINAPI *addverb_t)(void *, const WCHAR *, HMENU, UINT, UINT, UINT, BOOL, UINT, HMENU *);
        addverb_t pAddVerb = (addverb_t)gpa(oldlg, "OleUIAddVerbMenuW");
        CHECK(pAddVerb != NULL, "OleUIAddVerbMenuW export");
        if (pAddVerb) {
            HMENU outm = (HMENU)(uintptr_t)0xdead;
            CHECK(!pAddVerb(NULL, NULL, NULL, 0, 1, 10, FALSE, 0, &outm) && outm == NULL,
                  "OleUIAddVerbMenuW(NULL obj, NULL hMenu)");
        }
        FreeLibrary(oldlg);
    }

    /* services (advapi32) */
    {
        SC_HANDLE hScm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
        SetLastError(0);
        CHECK(OpenServiceW(NULL, L"NoSuchSvc767", SERVICE_QUERY_STATUS) == NULL &&
              GetLastError() == ERROR_INVALID_HANDLE, "OpenServiceW(NULL hSCM)");
        if (hScm) {
            SetLastError(0);
            CHECK(OpenServiceW(hScm, L"NoSuchSvc767_XYZ", SERVICE_QUERY_STATUS) == NULL &&
                  GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST, "OpenServiceW(missing)");
            CloseServiceHandle(hScm);
        }
        SERVICE_STATUS ss;
        SetLastError(0);
        CHECK(!QueryServiceStatus(NULL, &ss) && GetLastError() == ERROR_INVALID_HANDLE, "QueryServiceStatus(NULL)");
        SetLastError(0);
        CHECK(!CloseServiceHandle(NULL) && GetLastError() == ERROR_INVALID_HANDLE, "CloseServiceHandle(NULL)");
    }

    /* pdh.dll */
    HMODULE pdh = LoadLibraryA("pdh.dll");
    CHECK(pdh != NULL, "LoadLibrary(pdh.dll)");
    if (pdh) {
        typedef LONG (WINAPI *open_t)(const WCHAR *, DWORD_PTR, HANDLE *);
        typedef LONG (WINAPI *close_t)(HANDLE);
        typedef LONG (WINAPI *val_t)(const WCHAR *);
        open_t pOpen = (open_t)gpa(pdh, "PdhOpenQueryW");
        close_t pClose = (close_t)gpa(pdh, "PdhCloseQuery");
        val_t pVal = (val_t)gpa(pdh, "PdhValidatePathW");
        CHECK(pOpen && pClose && pVal, "pdh exports");
        if (pOpen)  CHECK(pOpen(NULL, 0, NULL) == (LONG)0xC0000BBDu /* PDH_INVALID_ARGUMENT */, "PdhOpenQueryW(NULL)");
        if (pClose) CHECK(pClose(NULL) == (LONG)0xC0000BBCu /* PDH_INVALID_HANDLE */, "PdhCloseQuery(NULL)");
        if (pVal)   CHECK(pVal(NULL) == (LONG)0xC0000BBDu, "PdhValidatePathW(NULL)");
        if (pVal)   CHECK(pVal(L"bad_path_767") != 0, "PdhValidatePathW(bad)");
        FreeLibrary(pdh);
    }

    /* nsi.dll */
    HMODULE nsi = LoadLibraryA("nsi.dll");
    CHECK(nsi != NULL, "LoadLibrary(nsi.dll)");
    if (nsi) {
        typedef ULONG (WINAPI *getp_t)(ULONG, const void *, ULONG, const void *, ULONG, ULONG, void *, ULONG, ULONG);
        typedef ULONG (WINAPI *getall_t)(ULONG, const void *, ULONG, const void *, ULONG, void *, ULONG, void *, ULONG, void *, ULONG);
        getp_t pGetP = (getp_t)gpa(nsi, "NsiGetParameter");
        getall_t pGetAll = (getall_t)gpa(nsi, "NsiGetAllParameters");
        CHECK(pGetP && pGetAll, "nsi exports");
        if (pGetP)   CHECK(pGetP(1, NULL, 0, NULL, 0, 0, NULL, 0, 0) != 0, "NsiGetParameter(NULL)");
        if (pGetAll) CHECK(pGetAll(1, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0) != 0, "NsiGetAllParameters(NULL)");
        FreeLibrary(nsi);
    }

    /* activeds.dll */
    HMODULE ads = LoadLibraryA("activeds.dll");
    CHECK(ads != NULL, "LoadLibrary(activeds.dll)");
    if (ads) {
        typedef HRESULT (WINAPI *open_t)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, const GUID *, void **);
        open_t pOpen = (open_t)gpa(ads, "ADsOpenObject");
        CHECK(pOpen != NULL, "ADsOpenObject export");
        if (pOpen) {
            static const GUID kIID_IUnknown = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
            void *out = (void *)(uintptr_t)0xdead;
            CHECK(pOpen(L"no_colon_767", NULL, NULL, 0, &kIID_IUnknown, &out) == (HRESULT)0x80004005u /* E_FAIL */,
                  "ADsOpenObject(no colon) -> E_FAIL");
            CHECK(FAILED(pOpen(NULL, NULL, NULL, 0, &kIID_IUnknown, &out)), "ADsOpenObject(NULL path)");
        }
        FreeLibrary(ads);
    }

    /* sxs.dll */
    HMODULE sxs = LoadLibraryA("sxs.dll");
    CHECK(sxs != NULL, "LoadLibrary(sxs.dll)");
    if (sxs) {
        typedef HRESULT (WINAPI *cac_t)(void **, DWORD);
        cac_t pCAC = (cac_t)gpa(sxs, "CreateAssemblyCache");
        CHECK(pCAC != NULL, "CreateAssemblyCache export");
        if (pCAC) {
            CHECK(FAILED(pCAC(NULL, 0)), "CreateAssemblyCache(NULL)");
            void *ac = NULL;
            if (pCAC(&ac, 0) == HR_OK && ac) {
                typedef HRESULT (WINAPI *qai_t)(void *, DWORD, const WCHAR *, void *);
                qai_t pQAI = (qai_t)((ComObj *)ac)->vtbl[4];
                CHECK(FAILED(pQAI(ac, 0, NULL, NULL)), "QueryAssemblyInfo(NULL name)");
                CHECK(pQAI(ac, 0, L"NoSuch.767,version=\"1.0.0.0\"", NULL) == (HRESULT)0x800736FFu,
                      "QueryAssemblyInfo(missing attrs) -> 0x800736FF");
                CHECK(pQAI(ac, 0, L"NoSuch.767,version=\"1.0.0.0\",type=\"win32\",processorArchitecture=\"amd64\"", NULL) == (HRESULT)0x80070490u,
                      "QueryAssemblyInfo(not found) -> 0x80070490");
                com_rel(ac);
            }
        }
        FreeLibrary(sxs);
    }

    /* wtsapi32.dll */
    HMODULE wts = LoadLibraryA("wtsapi32.dll");
    CHECK(wts != NULL, "LoadLibrary(wtsapi32.dll)");
    if (wts) {
        typedef BOOL (WINAPI *qsi_t)(HANDLE, DWORD, int, WCHAR **, DWORD *);
        typedef BOOL (WINAPI *ep_t)(HANDLE, DWORD, DWORD, void **, DWORD *);
        qsi_t pQSI = (qsi_t)gpa(wts, "WTSQuerySessionInformationW");
        ep_t  pEP  = (ep_t)gpa(wts, "WTSEnumerateProcessesW");
        CHECK(pQSI && pEP, "wtsapi32 exports");
        if (pQSI) {
            DWORD br = 0; WCHAR *buf = NULL;
            SetLastError(0);
            CHECK(!pQSI(NULL, (DWORD)-1, 5, NULL, &br) && GetLastError() == ERROR_INVALID_USER_BUFFER,
                  "WTSQuerySessionInformationW(NULL ppBuffer) err=%lu", (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(!pQSI(NULL, (DWORD)-1, 5, &buf, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER,
                  "WTSQuerySessionInformationW(NULL pBytes) err=%lu", (unsigned long)GetLastError());
        }
        if (pEP) {
            void *p = NULL; DWORD cnt = 0;
            SetLastError(0);
            CHECK(!pEP(NULL, 0, 99, &p, &cnt) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "WTSEnumerateProcessesW(bad version) err=%lu", (unsigned long)GetLastError());
        }
        FreeLibrary(wts);
    }

    /* userenv.dll */
    HMODULE uenv = LoadLibraryA("userenv.dll");
    CHECK(uenv != NULL, "LoadLibrary(userenv.dll)");
    if (uenv) {
        typedef BOOL (WINAPI *gupd_w_t)(HANDLE, WCHAR *, DWORD *);
        typedef BOOL (WINAPI *gpd_a_t)(char *, DWORD *);
        typedef BOOL (WINAPI *ceb_t)(void **, HANDLE, BOOL);
        typedef BOOL (WINAPI *deb_t)(void *);
        gupd_w_t pGUPD = (gupd_w_t)gpa(uenv, "GetUserProfileDirectoryW");
        gpd_a_t  pGPDA = (gpd_a_t)gpa(uenv, "GetProfilesDirectoryA");
        ceb_t    pCEB  = (ceb_t)gpa(uenv, "CreateEnvironmentBlock");
        deb_t    pDEB  = (deb_t)gpa(uenv, "DestroyEnvironmentBlock");
        CHECK(pGUPD && pGPDA && pCEB && pDEB, "userenv exports");
        if (pGUPD) {
            WCHAR b[64]; DWORD sz = 64;
            SetLastError(0);
            CHECK(!pGUPD(NULL, b, &sz) && GetLastError() == ERROR_INVALID_HANDLE,
                  "GetUserProfileDirectoryW(NULL token) err=%lu", (unsigned long)GetLastError());
            /* a handle that is no token: ERROR_INVALID_HANDLE (oracle p14.sys.userenv.user_dir_bogus_token) */
            sz = 64;
            SetLastError(0);
            CHECK(!pGUPD((HANDLE)(ULONG_PTR)0xdeadbeef, b, &sz) && GetLastError() == ERROR_INVALID_HANDLE,
                  "GetUserProfileDirectoryW(bogus token) err=%lu", (unsigned long)GetLastError());
            HANDLE tok = NULL;
            sz = 64;
            CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) && pGUPD(tok, b, &sz), "GetUserProfileDirectoryW(own token)");
            if (tok) CloseHandle(tok);
        }
        if (pGPDA) {
            DWORD sz = 64;
            SetLastError(0);
            CHECK(!pGPDA(NULL, &sz) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "GetProfilesDirectoryA(NULL buf) err=%lu", (unsigned long)GetLastError());
        }
        if (pCEB) {
            SetLastError(0);
            CHECK(!pCEB(NULL, NULL, FALSE) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "CreateEnvironmentBlock(NULL out)");
        }
        if (pCEB && pDEB) {
            void *env = NULL;
            CHECK(pCEB(&env, NULL, FALSE) && env != NULL, "CreateEnvironmentBlock(bInherit=FALSE)");
            if (env) CHECK(pDEB(env), "DestroyEnvironmentBlock(valid)");
            env = (void *)1;
            SetLastError(0);
            CHECK(!pCEB(&env, (HANDLE)(ULONG_PTR)0xdeadbeef, FALSE) && GetLastError() == ERROR_INVALID_HANDLE && !env,
                  "CreateEnvironmentBlock(bogus token) err=%lu", (unsigned long)GetLastError());
        }
        FreeLibrary(uenv);
    }

    /* propsys.dll */
    HMODULE ps = LoadLibraryA("propsys.dll");
    CHECK(ps != NULL, "LoadLibrary(propsys.dll)");
    if (ps) {
        typedef HRESULT (WINAPI *v2pv_t)(const VARIANT *, void *);
        typedef HRESULT (WINAPI *gpd_t)(const WCHAR *, const GUID *, void **);
        v2pv_t pV2PV = (v2pv_t)gpa(ps, "VariantToPropVariant");
        gpd_t  pGPD  = (gpd_t)gpa(ps, "PSGetPropertyDescriptionByName");
        CHECK(pV2PV && pGPD, "propsys exports");
        if (pV2PV) {
            VARIANT badv; memset(&badv, 0, sizeof(badv));
            badv.vt = 0xDEADu;
            BYTE pv[32]; memset(pv, 0, sizeof(pv));
            CHECK(pV2PV(&badv, pv) == HR_DISP_E_BADVARTYPE, "VariantToPropVariant(0xDEAD) -> DISP_E_BADVARTYPE");
        }
        if (pGPD) {
            static const GUID kIID_IUnknown = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
            void *out = (void *)(uintptr_t)0xdead;
            /* no COM apartment yet: Windows 10.0.26100 answers CO_E_NOTINITIALIZED first (Sweep Pack 20) */
            CHECK(pGPD(L"NoSuch.Prop.767", &kIID_IUnknown, &out) == HR_CO_E_NOTINITIALIZED && out == NULL,
                  "PSGetPropertyDescriptionByName(missing, no COM)");
        }
        FreeLibrary(ps);
    }

    /* wmiutils & taskschd via CoCreateInstance */
    HMODULE ole = LoadLibraryA("ole32.dll");
    if (ole) {
        typedef HRESULT (WINAPI *coinit_t)(void *, DWORD);
        typedef void    (WINAPI *couninit_t)(void);
        typedef HRESULT (WINAPI *cci_t)(const GUID *, void *, DWORD, const GUID *, void **);
        coinit_t pInit = (coinit_t)gpa(ole, "CoInitializeEx");
        couninit_t pUninit = (couninit_t)gpa(ole, "CoUninitialize");
        cci_t pCCI = (cci_t)gpa(ole, "CoCreateInstance");
        if (pInit && pUninit && pCCI) {
            HRESULT hr = pInit(NULL, 0);
            if (SUCCEEDED(hr) || hr == (HRESULT)0x80010106u) {
                /* CLSID_WbemDefPath / IID_IWbemPath */
                static const GUID kCLSID_WbemPath = { 0xCF4CC405, 0xE2C5, 0x4DDD, { 0xB3, 0xCE, 0x5E, 0x75, 0x82, 0xD8, 0xC9, 0xFA } };
                static const GUID kIID_IWbemPath  = { 0x3BC15AF2, 0x736C, 0x477E, { 0x9E, 0x51, 0x23, 0x8A, 0xF8, 0x66, 0x7D, 0xCC } };
                void *wp = NULL;
                if (pCCI(&kCLSID_WbemPath, NULL, 1, &kIID_IWbemPath, &wp) == HR_OK && wp) {
                    typedef HRESULT (WINAPI *settxt_t)(void *, ULONG, const WCHAR *);
                    typedef HRESULT (WINAPI *gettxt_t)(void *, LONG, ULONG *, WCHAR *);
                    settxt_t pSet = (settxt_t)((ComObj *)wp)->vtbl[3];
                    gettxt_t pGet = (gettxt_t)((ComObj *)wp)->vtbl[4];
                    CHECK(FAILED(pSet(wp, 0, L"Win32_Process")), "IWbemPath::SetText(flags=0)");
                    CHECK(FAILED(pSet(wp, 4 /* WBEMPATH_CREATE_ACCEPT_ALL */, NULL)), "IWbemPath::SetText(NULL)");
                    CHECK(pSet(wp, 4 /* WBEMPATH_CREATE_ACCEPT_ALL */, L"Win32_Process") == HR_OK, "IWbemPath::SetText(valid)");
                    ULONG sz = 2; WCHAR tiny[2];
                    CHECK(FAILED(pGet(wp, 0, &sz, tiny)), "IWbemPath::GetText(tiny buf)");
                    com_rel(wp);
                } else {
                    CHECK(0, "CoCreateInstance(WbemDefPath) failed");
                }

                /* CLSID_TaskScheduler / IID_ITaskService */
                static const GUID kCLSID_TS = { 0x0F87369F, 0xA4E5, 0x4CFC, { 0xBD, 0x3E, 0x73, 0xE6, 0x15, 0x45, 0x72, 0xDD } };
                static const GUID kIID_TS   = { 0x2FABA4C7, 0x4DA9, 0x4013, { 0x96, 0x97, 0x20, 0xCC, 0x3F, 0xD4, 0x0F, 0x85 } };
                void *ts = NULL;
                if (pCCI(&kCLSID_TS, NULL, 1, &kIID_TS, &ts) == HR_OK && ts) {
                    typedef HRESULT (WINAPI *getf_t)(void *, BSTR, void **);
                    getf_t pGetF = (getf_t)((ComObj *)ts)->vtbl[7];
                    void *fld = (void *)(uintptr_t)0xdead;
                    CHECK(FAILED(pGetF(ts, NULL, &fld)), "ITaskService::GetFolder(NULL)");
                    com_rel(ts);
                } else {
                    CHECK(0, "CoCreateInstance(TaskScheduler) failed");
                }
            }
            if (SUCCEEDED(hr)) pUninit();
        }
        FreeLibrary(ole);
    }
}

/* =========================================================================
 * Group 6: WinRT (CoreMessaging, Windows.Storage, Windows.Data.Json,
 *          Windows.Globalization, ThreadPool)
 * ========================================================================= */
typedef void *HSTRING_;
typedef HRESULT (WINAPI *ro_init_t)(int);
typedef void    (WINAPI *ro_uninit_t)(void);
typedef HRESULT (WINAPI *ro_act_t)(HSTRING_, void **);
typedef HRESULT (WINAPI *ro_fac_t)(HSTRING_, const GUID *, void **);
typedef HRESULT (WINAPI *wcreate_t)(const WCHAR *, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *wdel_t)(HSTRING_);

static HSTRING_ mk_hstr(wcreate_t pCreate, const WCHAR *s)
{
    HSTRING_ h = NULL;
    pCreate(s, (UINT32)wcslen(s), &h);
    return h;
}

static void test_group6_winrt(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    CHECK(combase != NULL, "LoadLibrary(combase.dll)");
    if (!combase) return;

    ro_init_t   pRoInit   = (ro_init_t)gpa(combase, "RoInitialize");
    ro_uninit_t pRoUninit = (ro_uninit_t)gpa(combase, "RoUninitialize");
    ro_act_t    pRoAct    = (ro_act_t)gpa(combase, "RoActivateInstance");
    ro_fac_t    pRoFac    = (ro_fac_t)gpa(combase, "RoGetActivationFactory");
    wcreate_t   pWCreate  = (wcreate_t)gpa(combase, "WindowsCreateString");
    wdel_t      pWDel     = (wdel_t)gpa(combase, "WindowsDeleteString");
    CHECK(pRoInit && pRoUninit && pRoAct && pRoFac && pWCreate && pWDel, "combase WinRT exports");
    if (!pRoInit || !pRoAct || !pRoFac || !pWCreate || !pWDel) { FreeLibrary(combase); return; }

    HRESULT rhr = pRoInit(1 /* RO_INIT_MULTITHREADED */);

    /* 6a. CoreMessaging: CreateDispatcherQueueController + closed IAsyncInfo */
    HMODULE cm = LoadLibraryA("coremessaging.dll");
    CHECK(cm != NULL, "LoadLibrary(coremessaging.dll)");
    if (cm) {
        typedef struct { DWORD dwSize; int threadType; int apartmentType; } DQOpts;
        typedef HRESULT (WINAPI *cdqc_t)(DQOpts, void **);
        cdqc_t pCDQC = (cdqc_t)gpa(cm, "CreateDispatcherQueueController");
        CHECK(pCDQC != NULL, "CreateDispatcherQueueController export");
        if (pCDQC) {
            DQOpts bad = { 0, 1, 0 };
            void *ctrl = NULL;
            CHECK(pCDQC(bad, &ctrl) == HR_INVALIDARG, "CDQC(dwSize=0) -> E_INVALIDARG");
            DQOpts good = { sizeof(DQOpts), 1 /* DQTYPE_THREAD_DEDICATED */, 2 /* DQTAT_COM_STA */ };
            CHECK(pCDQC(good, NULL) == HR_POINTER, "CDQC(NULL out) -> E_POINTER");
            DQOpts bad_tt = { sizeof(DQOpts), 99, 0 };
            ctrl = NULL;
            CHECK(pCDQC(bad_tt, &ctrl) == HR_INVALIDARG, "CDQC(bad threadType) -> E_INVALIDARG");
            DQOpts bad_at = { sizeof(DQOpts), 1, 0 };
            ctrl = NULL;
            CHECK(pCDQC(bad_at, &ctrl) == HR_INVALIDARG, "CDQC(dedicated+DQTAT_COM_NONE) -> E_INVALIDARG");

            ctrl = NULL;
            if (pCDQC(good, &ctrl) == HR_OK && ctrl) {
                /* IDispatcherQueueController: vtbl[7] = ShutdownQueueAsync(IAsyncAction**) */
                typedef HRESULT (WINAPI *shut_t)(void *, void **);
                shut_t pShut = (shut_t)((ComObj *)ctrl)->vtbl[7];
                void *act = NULL;
                CHECK(pShut(ctrl, NULL) == HR_POINTER, "ShutdownQueueAsync(NULL) -> E_POINTER");
                if (pShut(ctrl, &act) == HR_OK && act) {
                    static const GUID kIID_IAsyncInfo = { 0x00000036, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
                    void *ai = NULL;
                    CHECK(com_qi(act, &kIID_IAsyncInfo, &ai) == HR_OK && ai != NULL, "ShutdownAsync QI(IAsyncInfo)");
                    if (ai) {
                        typedef HRESULT (WINAPI *get_id_t)(void *, UINT32 *);
                        typedef HRESULT (WINAPI *get_st_t)(void *, int *);
                        typedef HRESULT (WINAPI *get_err_t)(void *, HRESULT *);
                        typedef HRESULT (WINAPI *close_t)(void *);
                        get_id_t  pId  = (get_id_t)((ComObj *)ai)->vtbl[6];
                        get_st_t  pSt  = (get_st_t)((ComObj *)ai)->vtbl[7];
                        get_err_t pErr = (get_err_t)((ComObj *)ai)->vtbl[8];
                        close_t   pCls = (close_t)((ComObj *)ai)->vtbl[10];
                        CHECK(pId(ai, NULL) == HR_POINTER, "IAsyncInfo::get_Id(NULL)");
                        CHECK(pSt(ai, NULL) == HR_POINTER, "IAsyncInfo::get_Status(NULL)");
                        CHECK(pErr(ai, NULL) == HR_POINTER, "IAsyncInfo::get_ErrorCode(NULL)");
                        CHECK(pCls(ai) == HR_OK, "IAsyncInfo::Close()");
                        com_rel(ai);
                    }
                    com_rel(act);
                }
                com_rel(ctrl);
            } else {
                CHECK(0, "CreateDispatcherQueueController(valid) failed");
            }
        }
        FreeLibrary(cm);
    }

    /* 6b. Windows.Storage.Streams.InMemoryRandomAccessStream closed state */
    {
        HSTRING_ hs = mk_hstr(pWCreate, L"Windows.Storage.Streams.InMemoryRandomAccessStream");
        void *ras = NULL;
        HRESULT hr = pRoAct(hs, &ras);
        pWDel(hs);
        CHECK(hr == HR_OK && ras != NULL, "RoActivateInstance(InMemoryRandomAccessStream) hr=%#lx", (unsigned long)hr);
        if (ras) {
            static const GUID kIID_IClosable = { 0x30D5A829, 0x7FA4, 0x4026, { 0x83, 0xBB, 0xD7, 0x5B, 0xAE, 0x4E, 0xA9, 0x9E } };
            static const GUID kIID_IRAS      = { 0x905A0FE1, 0xBC53, 0x11DF, { 0x8C, 0x49, 0x00, 0x1E, 0x4F, 0xC6, 0x86, 0xDA } };
            void *cls = NULL, *iras = NULL;
            if (com_qi(ras, &kIID_IClosable, &cls) == HR_OK && cls &&
                com_qi(ras, &kIID_IRAS, &iras) == HR_OK && iras) {
                typedef HRESULT (WINAPI *close_t)(void *);
                typedef HRESULT (WINAPI *getin_t)(void *, uint64_t, void **);
                close_t pCls = (close_t)((ComObj *)cls)->vtbl[6];
                getin_t pGetIn = (getin_t)((ComObj *)iras)->vtbl[8];
                CHECK(pCls(cls) == HR_OK, "InMemoryRAS::Close()");
                void *in_s = NULL;
                HRESULT ghr = pGetIn(iras, 0, &in_s);
                CHECK(ghr == HR_RO_E_CLOSED && in_s == NULL, "closed InMemoryRAS::GetInputStreamAt -> %#lx", (unsigned long)ghr);
            }
            if (cls) com_rel(cls);
            if (iras) com_rel(iras);
            com_rel(ras);
        }
    }

    /* 6c. Windows.Data.Json.JsonValue invalid JSON / NULL */
    {
        static const GUID kIID_IJsonValueStatics = { 0x5F6B544A, 0x2F53, 0x48E1, { 0x91, 0xA3, 0xF7, 0x8B, 0x50, 0xA6, 0x34, 0x5C } };
        HSTRING_ hs = mk_hstr(pWCreate, L"Windows.Data.Json.JsonValue");
        void *fac = NULL;
        HRESULT hr = pRoFac(hs, &kIID_IJsonValueStatics, &fac);
        pWDel(hs);
        CHECK(hr == HR_OK && fac != NULL, "RoGetActivationFactory(JsonValue) hr=%#lx", (unsigned long)hr);
        if (fac) {
            typedef HRESULT (WINAPI *parse_t)(void *, HSTRING_, void **);
            typedef HRESULT (WINAPI *tryparse_t)(void *, HSTRING_, void **, BYTE *);
            parse_t pParse = (parse_t)((ComObj *)fac)->vtbl[6];
            tryparse_t pTry = (tryparse_t)((ComObj *)fac)->vtbl[7];
            HSTRING_ bad = mk_hstr(pWCreate, L"{not valid json");
            void *val = (void *)(uintptr_t)0xdead;
            CHECK(FAILED(pParse(fac, bad, &val)) && val == NULL, "JsonValue::Parse(bad json)");
            CHECK(pParse(fac, bad, NULL) == HR_POINTER, "JsonValue::Parse(NULL out)");
            BYTE ok = 1; val = (void *)(uintptr_t)0xdead;
            CHECK(pTry(fac, bad, &val, &ok) == HR_OK && ok == 0 && val == NULL, "JsonValue::TryParse(bad) -> FALSE");
            pWDel(bad);
            com_rel(fac);
        }
    }

    /* 6d. Windows.Globalization.Language invalid BCP-47 tag */
    {
        static const GUID kIID_ILangFactory = { 0x9B0252AC, 0x0C27, 0x44F8, { 0xB7, 0x92, 0x97, 0x93, 0xFB, 0x66, 0xC6, 0x3E } };
        static const GUID kIID_ILangStatics = { 0xB23CD557, 0x0865, 0x46D4, { 0x89, 0xB8, 0xD5, 0x9B, 0xE8, 0x99, 0x0F, 0x0D } };
        HSTRING_ hs = mk_hstr(pWCreate, L"Windows.Globalization.Language");
        void *fac = NULL, *stat = NULL;
        if (pRoFac(hs, &kIID_ILangFactory, &fac) == HR_OK && fac) {
            typedef HRESULT (WINAPI *create_t)(void *, HSTRING_, void **);
            create_t pCr = (create_t)((ComObj *)fac)->vtbl[6];
            HSTRING_ bad = mk_hstr(pWCreate, L"!!!bad!!!");
            void *lang = (void *)(uintptr_t)0xdead;
            CHECK(pCr(fac, bad, &lang) == HR_INVALIDARG && lang == NULL, "Language::CreateLanguage(bad BCP-47)");
            CHECK(pCr(fac, bad, NULL) == HR_POINTER, "Language::CreateLanguage(NULL out)");
            pWDel(bad);
            com_rel(fac);
        } else {
            CHECK(0, "RoGetActivationFactory(LanguageFactory) failed");
        }
        if (pRoFac(hs, &kIID_ILangStatics, &stat) == HR_OK && stat) {
            typedef HRESULT (WINAPI *iswf_t)(void *, HSTRING_, BYTE *);
            iswf_t pIsWF = (iswf_t)((ComObj *)stat)->vtbl[6];
            HSTRING_ bad = mk_hstr(pWCreate, L"!!!bad!!!");
            HSTRING_ ok_s = mk_hstr(pWCreate, L"en-US");
            BYTE r = 1;
            CHECK(pIsWF(stat, bad, &r) == HR_OK && r == 0, "Language::IsWellFormed(bad) -> FALSE");
            CHECK(pIsWF(stat, ok_s, &r) == HR_OK && r == 1, "Language::IsWellFormed(en-US) -> TRUE");
            CHECK(pIsWF(stat, ok_s, NULL) == HR_POINTER, "Language::IsWellFormed(NULL out)");
            pWDel(bad); pWDel(ok_s);
            com_rel(stat);
        }
        pWDel(hs);
    }

    /* 6e. Windows.System.Threading.ThreadPool invalid handler / priority / NULL out */
    {
        static const GUID kIID_IThreadPoolStatics = { 0xB6BF67DD, 0x84BD, 0x44F8, { 0xAC, 0x1C, 0x93, 0xEB, 0xCB, 0x9D, 0xBA, 0x91 } };
        HSTRING_ hs = mk_hstr(pWCreate, L"Windows.System.Threading.ThreadPool");
        void *tp = NULL;
        HRESULT hr = pRoFac(hs, &kIID_IThreadPoolStatics, &tp);
        pWDel(hs);
        CHECK(hr == HR_OK && tp != NULL, "RoGetActivationFactory(ThreadPool) hr=%#lx", (unsigned long)hr);
        if (tp) {
            typedef HRESULT (WINAPI *run_t)(void *, void *, void **);
            typedef HRESULT (WINAPI *runp_t)(void *, void *, int, void **);
            run_t pRun = (run_t)((ComObj *)tp)->vtbl[6];
            runp_t pRunP = (runp_t)((ComObj *)tp)->vtbl[7];
            void *op = (void *)(uintptr_t)0xdead;
            CHECK(FAILED(pRun(tp, NULL, &op)) && op == NULL, "ThreadPool::RunAsync(NULL handler)");
            CHECK(FAILED(pRun(tp, NULL, NULL)), "ThreadPool::RunAsync(NULL out)");
            op = NULL;
            CHECK(pRunP(tp, NULL, 99, &op) == HR_INVALIDARG, "ThreadPool::RunWithPriorityAsync(bad priority)");
            com_rel(tp);
        }
    }

    if (SUCCEEDED(rhr)) pRoUninit();
    FreeLibrary(combase);
}

int main(void)
{
    test_group1_ordinals_uxtheme();
    test_group2_d3d10_fx10();
    test_group3_legacy_subsystems();
    test_group4_oledb_crypt_pipe_stg_dirwatch();
    test_group5_system_services_api();
    test_group6_winrt();

    if (g_fails) {
        fprintf(stderr, "WIN26100_ERRCODES_767 FAILED: %d/%d checks failed\n", g_fails, g_checks);
        return 1;
    }
    printf("WIN26100_ERRCODES_767 OK (%d checks)\n", g_checks);
    return 0;
}
