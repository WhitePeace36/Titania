/*
 * Focused dual-arch regression test for Hunt 66 P0 H66-AV-01 (+ crypto.cpp:3651 & file_path.cpp:2225-2240):
 *   - Post-registration fault-safe output writes + ABA-safe rollbacks (SSL/ncrypt, PDH, MLang, GameStatisticsMgr, GetDesktopID)
 *   - GetFullPathNameA / GetFullPathNameW fault-safe buf & file pointer probe/poke + host-buffer walk
 *   - Guarded locked container insertions smoke (cfgmgr32, wlanapi, user32 BeginDeferWindowPos,
 *     FindFirstFileW pipe map, comctl32 DPA_CreateEx, crypt32 CryptMsgOpenToEncode/Decode,
 *     DDE connect, odbc32 SQLAllocHandle, devobj DevObjCreateDeviceInfoList)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

typedef struct {
    void *page;
    volatile LONG stop;
    volatile LONG pause;
    volatile LONG paused;
} FlipArg;

static DWORD WINAPI flip_prot_thread(void *arg)
{
    FlipArg *fa = (FlipArg *)arg;
    DWORD oldp = 0;
    int iter = 0;
    while (!InterlockedCompareExchange(&fa->stop, 0, 0)) {
        if (InterlockedCompareExchange(&fa->pause, 0, 0)) {
            VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
            InterlockedExchange(&fa->paused, 1);
            while (InterlockedCompareExchange(&fa->pause, 0, 0) && !InterlockedCompareExchange(&fa->stop, 0, 0))
                SwitchToThread();
            InterlockedExchange(&fa->paused, 0);
            continue;
        }
        VirtualProtect(fa->page, 4096, (iter++ & 1) ? PAGE_READWRITE : PAGE_NOACCESS, &oldp);
    }
    VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void flip_pause(FlipArg *fa)
{
    InterlockedExchange(&fa->pause, 1);
    while (!InterlockedCompareExchange(&fa->paused, 0, 0)) SwitchToThread();
}

static void flip_resume(FlipArg *fa)
{
    InterlockedExchange(&fa->pause, 0);
}

/* ---- 1. SSL (ncrypt.dll) ---- */
static void test_ssl(FlipArg *fa, void *flip_page)
{
    HMODULE h = LoadLibraryA("ncrypt.dll");
    CHECK(h != NULL, "LoadLibraryA(ncrypt.dll)");
    if (!h) return;

    typedef LONG (WINAPI *fn_open_t)(ULONG_PTR *, const WCHAR *, DWORD);
    typedef LONG (WINAPI *fn_free_t)(ULONG_PTR, DWORD);
    typedef LONG (WINAPI *fn_enum_groups_t)(ULONG_PTR, DWORD *, void **, DWORD);
    typedef LONG (WINAPI *fn_enum_provs_t)(DWORD *, void **, DWORD);
    typedef LONG (WINAPI *fn_enum_curves_t)(ULONG_PTR, DWORD *, void **, DWORD);
    typedef LONG (WINAPI *fn_create_hash_t)(ULONG_PTR, ULONG_PTR *, DWORD, DWORD, DWORD);
    typedef LONG (WINAPI *fn_dup_hash_t)(ULONG_PTR, ULONG_PTR, ULONG_PTR *, DWORD);
    typedef LONG (WINAPI *fn_create_auth_hash_t)(ULONG_PTR, ULONG_PTR *, DWORD, DWORD, const WCHAR *, DWORD);
    typedef LONG (WINAPI *fn_gen_pmk_t)(ULONG_PTR, ULONG_PTR *, DWORD, DWORD, BYTE *, DWORD, BYTE *, DWORD, DWORD *, DWORD);
    typedef LONG (WINAPI *fn_gen_mk_t)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR *, DWORD, DWORD, void *, BYTE *, DWORD, DWORD *, DWORD);
    typedef LONG (WINAPI *fn_gen_sk_t)(ULONG_PTR, ULONG_PTR, ULONG_PTR *, ULONG_PTR *, void *, DWORD);
    typedef LONG (WINAPI *fn_export_key_t)(ULONG_PTR, ULONG_PTR, const WCHAR *, BYTE *, DWORD, DWORD *, DWORD);
    typedef LONG (WINAPI *fn_import_key_t)(ULONG_PTR, ULONG_PTR *, const WCHAR *, BYTE *, DWORD, DWORD);
    typedef LONG (WINAPI *fn_extract_early_t)(ULONG_PTR, ULONG_PTR, const WCHAR *, ULONG_PTR, const BYTE *, ULONG_PTR *, DWORD);
    typedef LONG (WINAPI *fn_expand_traffic_t)(ULONG_PTR, ULONG_PTR, const WCHAR *, ULONG_PTR, ULONG_PTR *, ULONG_PTR *, DWORD);

    fn_open_t pOpen = (fn_open_t)(void *)GetProcAddress(h, "SslOpenProvider");
    fn_free_t pFree = (fn_free_t)(void *)GetProcAddress(h, "SslFreeObject");
    fn_enum_groups_t pGroups = (fn_enum_groups_t)(void *)GetProcAddress(h, "SslEnumGroups");
    fn_enum_provs_t pProvs = (fn_enum_provs_t)(void *)GetProcAddress(h, "SslEnumProtocolProviders");
    fn_enum_curves_t pCurves = (fn_enum_curves_t)(void *)GetProcAddress(h, "SslEnumEccCurves");
    fn_create_hash_t pHash = (fn_create_hash_t)(void *)GetProcAddress(h, "SslCreateHandshakeHash");
    fn_dup_hash_t pDupHash = (fn_dup_hash_t)(void *)GetProcAddress(h, "SslDuplicateTranscriptHash");
    fn_create_auth_hash_t pAuthHash = (fn_create_auth_hash_t)(void *)GetProcAddress(h, "SslCreateClientAuthHash");
    fn_gen_pmk_t pGenPmk = (fn_gen_pmk_t)(void *)GetProcAddress(h, "SslGeneratePreMasterKey");
    fn_gen_mk_t pGenMk = (fn_gen_mk_t)(void *)GetProcAddress(h, "SslGenerateMasterKey");
    fn_gen_sk_t pGenSk = (fn_gen_sk_t)(void *)GetProcAddress(h, "SslGenerateSessionKeys");
    fn_export_key_t pExpKey = (fn_export_key_t)(void *)GetProcAddress(h, "SslExportKey");
    fn_import_key_t pImpKey = (fn_import_key_t)(void *)GetProcAddress(h, "SslImportKey");
    fn_extract_early_t pEarly = (fn_extract_early_t)(void *)GetProcAddress(h, "SslExtractEarlyKey");
    fn_expand_traffic_t pExpand = (fn_expand_traffic_t)(void *)GetProcAddress(h, "SslExpandTrafficKeys");

    CHECK(pOpen && pFree && pGroups && pProvs && pCurves && pHash && pDupHash && pAuthHash &&
          pGenPmk && pGenMk && pGenSk && pExpKey && pImpKey && pEarly && pExpand, "SSL exports resolved");
    if (!pOpen || !pFree) return;

    /* Static RO/NA bad output pointers */
    CHECK(pOpen((ULONG_PTR *)g_ro_page, NULL, 0) != 0, "SslOpenProvider RO rejected");
    CHECK(pOpen((ULONG_PTR *)g_na_page, NULL, 0) != 0, "SslOpenProvider NA rejected");

    ULONG_PTR prov = 0;
    CHECK(pOpen(&prov, NULL, 0) == 0 && prov != 0, "SslOpenProvider valid");
    if (!prov) return;

    DWORD cnt = 0;
    void *list = NULL;
    CHECK(pGroups(prov, (DWORD *)g_ro_page, &list, 0) != 0, "SslEnumGroups RO count");
    CHECK(pGroups(prov, &cnt, (void **)g_na_page, 0) != 0, "SslEnumGroups NA list");
    CHECK(pGroups(prov, &cnt, &list, 0) == 0 && cnt == 4 && list != NULL, "SslEnumGroups valid");
    if (list) LocalFree(list);

    list = NULL; cnt = 0;
    CHECK(pProvs((DWORD *)g_ro_page, &list, 0) != 0, "SslEnumProtocolProviders RO");
    CHECK(pProvs(&cnt, &list, 0) == 0 && cnt >= 1 && list != NULL, "SslEnumProtocolProviders valid");
    if (list) LocalFree(list);

    list = NULL; cnt = 0;
    CHECK(pCurves(prov, &cnt, (void **)g_ro_page, 0) != 0, "SslEnumEccCurves RO");
    CHECK(pCurves(prov, &cnt, &list, 0) == 0 && cnt >= 1 && list != NULL, "SslEnumEccCurves valid");
    if (list) LocalFree(list);

    CHECK(pHash(prov, (ULONG_PTR *)g_ro_page, 0x0303, 0xC02F, 0) != 0, "SslCreateHandshakeHash RO");
    ULONG_PTR hh = 0, hh2 = 0;
    CHECK(pHash(prov, &hh, 0x0303, 0xC02F, 0) == 0 && hh != 0, "SslCreateHandshakeHash valid");
    CHECK(pDupHash(prov, hh, (ULONG_PTR *)g_na_page, 0) != 0, "SslDuplicateTranscriptHash NA");
    CHECK(pDupHash(prov, hh, &hh2, 0) == 0 && hh2 != 0, "SslDuplicateTranscriptHash valid");
    if (hh2) pFree(hh2, 0);

    CHECK(pAuthHash(prov, (ULONG_PTR *)g_ro_page, 0x0303, 0xC02F, L"SHA256", 0) != 0, "SslCreateClientAuthHash RO");
    ULONG_PTR ah = 0;
    CHECK(pAuthHash(prov, &ah, 0x0303, 0xC02F, L"SHA256", 0) == 0 && ah != 0, "SslCreateClientAuthHash valid");
    if (ah) pFree(ah, 0);

    CHECK(pGenPmk(prov, (ULONG_PTR *)g_ro_page, 0x0303, 0xC02F, NULL, 0, NULL, 0, NULL, 0) != 0, "SslGeneratePreMasterKey RO");
    ULONG_PTR pmk = 0, mk = 0, rk = 0, wk = 0;
    CHECK(pGenPmk(prov, &pmk, 0x0303, 0xC02F, NULL, 0, NULL, 0, NULL, 0) == 0 && pmk != 0, "SslGeneratePreMasterKey valid");
    CHECK(pGenMk(prov, pmk, 0, &mk, 0x0303, 0xC02F, NULL, NULL, 0, NULL, 0) == 0 && mk != 0, "SslGenerateMasterKey valid");
    CHECK(pGenSk(prov, mk, (ULONG_PTR *)g_ro_page, &wk, NULL, 0) != 0, "SslGenerateSessionKeys RO read");
    CHECK(pGenSk(prov, mk, &rk, (ULONG_PTR *)g_na_page, NULL, 0) != 0, "SslGenerateSessionKeys NA write");
    CHECK(pGenSk(prov, mk, &rk, &wk, NULL, 0) == 0 && rk != 0 && wk != 0, "SslGenerateSessionKeys valid");

    BYTE blob[512];
    DWORD blen = 0;
    if (rk && pExpKey(prov, rk, L"OPAQUEKEYBLOB", blob, sizeof(blob), &blen, 0) == 0 && blen > 0) {
        CHECK(pImpKey(prov, (ULONG_PTR *)g_ro_page, L"OPAQUEKEYBLOB", blob, blen, 0) != 0, "SslImportKey RO");
        ULONG_PTR ik = 0;
        CHECK(pImpKey(prov, &ik, L"OPAQUEKEYBLOB", blob, blen, 0) == 0 && ik != 0, "SslImportKey valid");
        if (ik) pFree(ik, 0);
    }

    CHECK(pEarly(prov, 0, L"SHA256", 0, NULL, (ULONG_PTR *)g_ro_page, 0) != 0, "SslExtractEarlyKey RO");
    ULONG_PTR ek = 0, ck = 0, sk = 0;
    CHECK(pEarly(prov, 0, L"SHA256", 0, NULL, &ek, 0) == 0 && ek != 0, "SslExtractEarlyKey valid");
    if (ek) {
        CHECK(pExpand(prov, ek, L"SHA256", hh, (ULONG_PTR *)g_ro_page, &sk, 0) != 0, "SslExpandTrafficKeys RO");
        CHECK(pExpand(prov, ek, L"SHA256", hh, &ck, &sk, 0) == 0 && ck != 0 && sk != 0, "SslExpandTrafficKeys valid");
        if (ck) pFree(ck, 0);
        if (sk) pFree(sk, 0);
        pFree(ek, 0);
    }

    /* Concurrent VirtualProtect race on SSL post-registration outputs */
    flip_resume(fa);
    for (int i = 0; i < 40; i++) {
        ULONG_PTR *fp_h = (ULONG_PTR *)flip_page;
        if (pOpen(fp_h, NULL, 0) == 0) {
            flip_pause(fa);
            ULONG_PTR v = *fp_h;
            *fp_h = 0;
            flip_resume(fa);
            if (v) pFree(v, 0);
        }
        DWORD *fp_cnt = (DWORD *)flip_page;
        void **fp_list = (void **)((char *)flip_page + 64);
        if (pGroups(prov, fp_cnt, fp_list, 0) == 0) {
            flip_pause(fa);
            void *lv = *fp_list;
            *fp_list = NULL;
            flip_resume(fa);
            if (lv) LocalFree(lv);
        }
        if (pDupHash(prov, hh, fp_h, 0) == 0) {
            flip_pause(fa);
            ULONG_PTR v = *fp_h;
            *fp_h = 0;
            flip_resume(fa);
            if (v) pFree(v, 0);
        }
        if (pEarly(prov, 0, L"SHA256", 0, NULL, fp_h, 0) == 0) {
            flip_pause(fa);
            ULONG_PTR v = *fp_h;
            *fp_h = 0;
            flip_resume(fa);
            if (v) pFree(v, 0);
        }
    }
    flip_pause(fa);

    if (rk) pFree(rk, 0);
    if (wk) pFree(wk, 0);
    if (mk) pFree(mk, 0);
    if (pmk) pFree(pmk, 0);
    if (hh) pFree(hh, 0);
    pFree(prov, 0);
}

/* ---- 2. PDH (pdh.dll) ---- */
static void test_pdh(FlipArg *fa, void *flip_page)
{
    HMODULE h = LoadLibraryA("pdh.dll");
    CHECK(h != NULL, "LoadLibraryA(pdh.dll)");
    if (!h) return;

    typedef LONG (WINAPI *fn_open_w_t)(const WCHAR *, DWORD, DWORD *, void *, DWORD, const WCHAR *, void **);
    typedef LONG (WINAPI *fn_close_t)(void *, DWORD);
    fn_open_w_t pOpenW = (fn_open_w_t)(void *)GetProcAddress(h, "PdhOpenLogW");
    fn_close_t pClose = (fn_close_t)(void *)GetProcAddress(h, "PdhCloseLog");
    CHECK(pOpenW && pClose, "PDH exports resolved");
    if (!pOpenW || !pClose) return;

    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(path, L"%sh66_av1_%lu.csv", tmpdir, (unsigned long)GetCurrentProcessId());

    DWORD lt = 1; /* PDH_LOG_TYPE_CSV */
    void *hlog = NULL;
    CHECK(pOpenW(path, 0x00020002u /* WRITE|CREATE_ALWAYS */, (DWORD *)g_ro_page, NULL, 0, NULL, &hlog) != 0, "PdhOpenLogW RO log_type");
    CHECK(pOpenW(path, 0x00020002u, &lt, NULL, 0, NULL, (void **)g_na_page) != 0, "PdhOpenLogW NA ph_log");
    CHECK(pOpenW(path, 0x00020002u, &lt, NULL, 0, NULL, &hlog) == 0 && hlog != NULL, "PdhOpenLogW valid");
    if (hlog) CHECK(pClose(hlog, 0) == 0, "PdhCloseLog valid");

    flip_resume(fa);
    for (int i = 0; i < 30; i++) {
        DWORD *fp_lt = (DWORD *)flip_page;
        void **fp_h = (void **)((char *)flip_page + 64);
        DWORD local_lt = 1;
        if (pOpenW(path, 0x00020002u, &local_lt, NULL, 0, NULL, fp_h) == 0) {
            flip_pause(fa);
            void *lh = *fp_h;
            *fp_h = NULL;
            flip_resume(fa);
            if (lh) pClose(lh, 0);
        }
        void *local_h = NULL;
        if (pOpenW(path, 0x00020002u, fp_lt, NULL, 0, NULL, &local_h) == 0 && local_h) {
            pClose(local_h, 0);
        }
    }
    flip_pause(fa);
    DeleteFileW(path);
}

/* ---- 3. MLang FontLink (mlang.dll) ---- */
static const GUID kCLSID_CMultiLanguage = { 0x275C23E2, 0x3747, 0x11D0, { 0x9F, 0xEA, 0x00, 0xAA, 0x00, 0x3F, 0x86, 0x46 } };
static const GUID kIID_IMLangFontLink   = { 0x359F3441, 0xBD4A, 0x11D0, { 0xB1, 0x88, 0x00, 0xAA, 0x00, 0x38, 0xC9, 0x69 } };

typedef struct IMLangFontLinkVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCharCodePages)(void *, WCHAR, DWORD *);
    HRESULT (WINAPI *GetStrCodePages)(void *, const WCHAR *, LONG, DWORD, DWORD *, LONG *);
    HRESULT (WINAPI *CodePageToCodePages)(void *, UINT, DWORD *);
    HRESULT (WINAPI *CodePagesToCodePage)(void *, DWORD, UINT, UINT *);
    HRESULT (WINAPI *GetFontCodePages)(void *, HDC, HFONT, DWORD *);
    HRESULT (WINAPI *MapFont)(void *, HDC, DWORD, HFONT, HFONT *);
    HRESULT (WINAPI *ReleaseFont)(void *, HFONT);
    HRESULT (WINAPI *ResetFontMapping)(void *);
} IMLangFontLinkVtbl_;
typedef struct { IMLangFontLinkVtbl_ *lpVtbl; } IMLangFontLink_;

static void test_mlang(FlipArg *fa, void *flip_page)
{
    IMLangFontLink_ *fl = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CMultiLanguage, NULL, CLSCTX_INPROC_SERVER, &kIID_IMLangFontLink, (void **)&fl);
    CHECK(SUCCEEDED(hr) && fl != NULL, "CoCreateInstance(IMLangFontLink) hr=0x%08lx", (unsigned long)hr);
    if (!fl) return;

    HDC hdc = CreateCompatibleDC(NULL);
    HFONT src = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
    CHECK(fl->lpVtbl->MapFont(fl, hdc, 1u, src, (HFONT *)g_ro_page) == E_POINTER, "MapFont RO -> E_POINTER");
    CHECK(fl->lpVtbl->MapFont(fl, hdc, 1u, src, (HFONT *)g_na_page) == E_POINTER, "MapFont NA -> E_POINTER");

    HFONT dst = NULL;
    hr = fl->lpVtbl->MapFont(fl, hdc, 1u, src, &dst);
    CHECK(SUCCEEDED(hr) && dst != NULL, "MapFont valid hr=0x%08lx", (unsigned long)hr);
    if (dst) CHECK(fl->lpVtbl->ReleaseFont(fl, dst) == S_OK, "ReleaseFont valid");

    flip_resume(fa);
    for (int i = 0; i < 40; i++) {
        HFONT *fp_f = (HFONT *)flip_page;
        if (SUCCEEDED(fl->lpVtbl->MapFont(fl, hdc, 1u, src, fp_f))) {
            flip_pause(fa);
            HFONT f = *fp_f;
            *fp_f = NULL;
            flip_resume(fa);
            if (f) fl->lpVtbl->ReleaseFont(fl, f);
        }
    }
    flip_pause(fa);

    CHECK(fl->lpVtbl->ResetFontMapping(fl) == S_OK, "ResetFontMapping valid");
    if (hdc) DeleteDC(hdc);
    fl->lpVtbl->Release(fl);
}

/* ---- 4. GameStatisticsMgr (p4_com_classes.cpp) ---- */
static const GUID kCLSID_GameStatistics   = { 0xDBC85A2C, 0xC0DC, 0x4961, { 0xB6, 0xE2, 0xD2, 0x8B, 0x62, 0xC1, 0x1A, 0xD4 } };
static const GUID kIID_IGameStatisticsMgr = { 0xAFF3EA11, 0xE70E, 0x407D, { 0x95, 0xDD, 0x35, 0xE6, 0x12, 0xC4, 0x1C, 0xE2 } };

typedef struct IGameStatisticsMgrVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetGameStatistics)(void *, const WCHAR *, DWORD, DWORD *, IUnknown **);
    HRESULT (WINAPI *RemoveGameStatistics)(void *, const WCHAR *);
} IGameStatisticsMgrVtbl_;
typedef struct { IGameStatisticsMgrVtbl_ *lpVtbl; } IGameStatisticsMgr_;

static void test_game_stats(FlipArg *fa, void *flip_page)
{
    IGameStatisticsMgr_ *mgr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_GameStatistics, NULL, CLSCTX_INPROC_SERVER, &kIID_IGameStatisticsMgr, (void **)&mgr);
    CHECK(SUCCEEDED(hr) && mgr != NULL, "CoCreateInstance(IGameStatisticsMgr) hr=0x%08lx", (unsigned long)hr);
    if (!mgr) return;

    const WCHAR *gdf = L"C:\\h66_av1_test_game.exe";
    DWORD res = 0;
    IUnknown *stats = NULL;
    CHECK(FAILED(mgr->lpVtbl->GetGameStatistics(mgr, gdf, 0, &res, (IUnknown **)g_ro_page)), "GetGameStatistics RO ppiStats");
    CHECK(FAILED(mgr->lpVtbl->GetGameStatistics(mgr, gdf, 0, (DWORD *)g_na_page, &stats)), "GetGameStatistics NA pOpenResult");

    hr = mgr->lpVtbl->GetGameStatistics(mgr, gdf, 0, &res, &stats);
    CHECK(SUCCEEDED(hr) && stats != NULL, "GetGameStatistics valid hr=0x%08lx", (unsigned long)hr);
    if (stats) stats->lpVtbl->Release(stats);

    flip_resume(fa);
    for (int i = 0; i < 30; i++) {
        DWORD *fp_res = (DWORD *)flip_page;
        IUnknown **fp_st = (IUnknown **)((char *)flip_page + 64);
        if (SUCCEEDED(mgr->lpVtbl->GetGameStatistics(mgr, gdf, 0, fp_res, fp_st))) {
            flip_pause(fa);
            IUnknown *s = *fp_st;
            *fp_st = NULL;
            flip_resume(fa);
            if (s) s->lpVtbl->Release(s);
        }
    }
    flip_pause(fa);

    mgr->lpVtbl->RemoveGameStatistics(mgr, gdf);
    mgr->lpVtbl->Release(mgr);
}

/* ---- 5. GetDesktopID & BeginDeferWindowPos (user32.dll) ---- */
static void test_user32(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    typedef BOOL (WINAPI *fn_get_desk_id_t)(HDESK, ULONG_PTR *);
    fn_get_desk_id_t pGetDeskId = (fn_get_desk_id_t)(void *)GetProcAddress(u32, "GetDesktopID");
    HDESK hd = GetThreadDesktop(GetCurrentThreadId());
    if (pGetDeskId) {
        SetLastError(0);
        CHECK(!pGetDeskId(hd, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "GetDesktopID(NULL)");
        SetLastError(0);
        CHECK(!pGetDeskId(hd, (ULONG_PTR *)g_ro_page) && GetLastError() == ERROR_NOACCESS, "GetDesktopID(RO)");
        SetLastError(0);
        CHECK(!pGetDeskId(hd, (ULONG_PTR *)g_na_page) && GetLastError() == ERROR_NOACCESS, "GetDesktopID(NA)");
    }
    HDWP dwp = BeginDeferWindowPos(4);
    CHECK(dwp != NULL, "BeginDeferWindowPos valid");
    if (dwp) EndDeferWindowPos(dwp);
}

/* ---- 6. GetFullPathNameA / W & FindFirstFileW pipe (kernel32.dll) ---- */
static void test_file_path(FlipArg *fa, void *flip_page)
{
    char abuf[MAX_PATH];
    LPSTR afile = NULL;
    SetLastError(0);
    CHECK(GetFullPathNameA("h66_test.txt", MAX_PATH, (LPSTR)g_ro_page, &afile) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetFullPathNameA RO buf err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(GetFullPathNameA("h66_test.txt", MAX_PATH, abuf, (LPSTR *)g_ro_page) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetFullPathNameA RO file err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(GetFullPathNameA("h66_test.txt", MAX_PATH, abuf, (LPSTR *)g_na_page) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetFullPathNameA NA file err=%lu", (unsigned long)GetLastError());
    DWORD alen = GetFullPathNameA("h66_test.txt", MAX_PATH, abuf, &afile);
    CHECK(alen > 0 && afile != NULL && strcmp(afile, "h66_test.txt") == 0, "GetFullPathNameA valid");
    /* In-place buf == in */
    strcpy(abuf, "h66_inplace.txt");
    alen = GetFullPathNameA(abuf, MAX_PATH, abuf, &afile);
    CHECK(alen > 0 && afile != NULL && strcmp(afile, "h66_inplace.txt") == 0, "GetFullPathNameA in-place");

    WCHAR wbuf[MAX_PATH];
    LPWSTR wfile = NULL;
    /* Too-small n=2 hitting buf[0] = 0 with RO/NA buf */
    SetLastError(0);
    CHECK(GetFullPathNameW(L"h66_test.txt", 2, (LPWSTR)g_ro_page, NULL) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetFullPathNameW too-small RO buf err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(GetFullPathNameW(L"h66_test.txt", 2, (LPWSTR)g_na_page, NULL) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetFullPathNameW too-small NA buf err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(GetFullPathNameW(L"h66_test.txt", MAX_PATH, (LPWSTR)g_ro_page, &wfile) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetFullPathNameW full RO buf err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(GetFullPathNameW(L"h66_test.txt", MAX_PATH, wbuf, (LPWSTR *)g_ro_page) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetFullPathNameW RO file err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(GetFullPathNameW(L"h66_test.txt", 2, wbuf, (LPWSTR *)g_na_page) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetFullPathNameW too-small NA file err=%lu", (unsigned long)GetLastError());
    DWORD wlen = GetFullPathNameW(L"h66_test.txt", MAX_PATH, wbuf, &wfile);
    CHECK(wlen > 0 && wfile != NULL && wcscmp(wfile, L"h66_test.txt") == 0, "GetFullPathNameW valid");

    flip_resume(fa);
    for (int i = 0; i < 40; i++) {
        GetFullPathNameA("h66_race.txt", 256, (LPSTR)flip_page, (LPSTR *)((char *)flip_page + 512));
        GetFullPathNameW(L"h66_race.txt", 256, (LPWSTR)flip_page, (LPWSTR *)((char *)flip_page + 1024));
        GetFullPathNameW(L"h66_race.txt", 2, (LPWSTR)flip_page, (LPWSTR *)((char *)flip_page + 1024));
    }
    flip_pause(fa);

    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(L"\\\\.\\pipe\\*", &fd);
    if (hf != INVALID_HANDLE_VALUE) FindClose(hf);
}

/* ---- 7. Smoke tests for DPA / ODBC / DDE / Wlan / CryptMsg / CfgMgr32 / DevObj ---- */
static HDDEDATA CALLBACK dde_cb(UINT type, UINT fmt, HCONV hconv, HSZ hsz1, HSZ hsz2, HDDEDATA hdata, ULONG_PTR d1, ULONG_PTR d2)
{
    (void)fmt; (void)hconv; (void)hsz1; (void)hsz2; (void)hdata; (void)d1; (void)d2;
    if (type == 0x1062 /* XTYP_CONNECT */) return (HDDEDATA)(uintptr_t)1;
    return NULL;
}

static void test_smoke_containers(FlipArg *fa, void *flip_page)
{
    /* DPA_CreateEx */
    HMODULE cc = LoadLibraryA("comctl32.dll");
    if (cc) {
        typedef void *(WINAPI *fn_dpa_create_ex_t)(int, HANDLE);
        typedef BOOL (WINAPI *fn_dpa_destroy_t)(void *);
        fn_dpa_create_ex_t pCr = (fn_dpa_create_ex_t)(void *)GetProcAddress(cc, "DPA_CreateEx");
        fn_dpa_destroy_t pDs = (fn_dpa_destroy_t)(void *)GetProcAddress(cc, "DPA_Destroy");
        CHECK(pCr && pDs, "DPA exports resolved");
        if (pCr && pDs) {
            void *d = pCr(8, NULL);
            CHECK(d != NULL, "DPA_CreateEx valid");
            if (d) CHECK(pDs(d), "DPA_Destroy valid");
        }
    }

    /* ODBC SQLAllocHandle */
    HMODULE odbc = LoadLibraryA("odbc32.dll");
    if (odbc) {
        typedef short (WINAPI *fn_alloc_t)(short, void *, void **);
        typedef short (WINAPI *fn_set_env_t)(void *, int, void *, int);
        typedef short (WINAPI *fn_free_t)(short, void *);
        fn_alloc_t pAlloc = (fn_alloc_t)(void *)GetProcAddress(odbc, "SQLAllocHandle");
        fn_set_env_t pSetEnv = (fn_set_env_t)(void *)GetProcAddress(odbc, "SQLSetEnvAttr");
        fn_free_t pFree = (fn_free_t)(void *)GetProcAddress(odbc, "SQLFreeHandle");
        CHECK(pAlloc && pSetEnv && pFree, "ODBC exports resolved");
        if (pAlloc && pSetEnv && pFree) {
            void *env = NULL, *dbc = NULL;
            CHECK(pAlloc(1 /* ENV */, NULL, &env) == 0 && env != NULL, "SQLAllocHandle ENV");
            if (env) {
                CHECK(pSetEnv(env, 200 /* SQL_ATTR_ODBC_VERSION */, (void *)(uintptr_t)3, 0) == 0, "SQLSetEnvAttr v3");
                CHECK(pAlloc(2 /* DBC */, env, &dbc) == 0 && dbc != NULL, "SQLAllocHandle DBC");
                if (dbc) pFree(2, dbc);
                pFree(1, env);
            }
        }
    }

    /* DDE connect */
    DWORD inst = 0;
    if (DdeInitializeW(&inst, dde_cb, 0, 0) == 0 /* DMLERR_NO_ERROR */) {
        HSZ svc = DdeCreateStringHandleW(inst, L"H66Svc", CP_WINUNICODE);
        HSZ top = DdeCreateStringHandleW(inst, L"H66Top", CP_WINUNICODE);
        if (svc && top) {
            DdeNameService(inst, svc, 0, DNS_REGISTER);
            HCONV conv = DdeConnect(inst, svc, top, NULL);
            CHECK(conv != NULL, "DdeConnect valid");
            if (conv) DdeDisconnect(conv);
            DdeNameService(inst, svc, 0, DNS_UNREGISTER);
        }
        if (svc) DdeFreeStringHandle(inst, svc);
        if (top) DdeFreeStringHandle(inst, top);
        DdeUninitialize(inst);
    }

    /* WlanOpenHandle */
    HMODULE wlan = LoadLibraryA("wlanapi.dll");
    if (wlan) {
        typedef DWORD (WINAPI *fn_wopen_t)(DWORD, void *, DWORD *, HANDLE *);
        typedef DWORD (WINAPI *fn_wclose_t)(HANDLE, void *);
        fn_wopen_t pWOpen = (fn_wopen_t)(void *)GetProcAddress(wlan, "WlanOpenHandle");
        fn_wclose_t pWClose = (fn_wclose_t)(void *)GetProcAddress(wlan, "WlanCloseHandle");
        CHECK(pWOpen && pWClose, "Wlan exports resolved");
        if (pWOpen && pWClose) {
            DWORD neg = 0;
            HANDLE wh = NULL;
            CHECK(pWOpen(2, NULL, (DWORD *)g_ro_page, &wh) == ERROR_NOACCESS, "WlanOpenHandle RO neg");
            CHECK(pWOpen(2, NULL, &neg, (HANDLE *)g_na_page) == ERROR_NOACCESS, "WlanOpenHandle NA handle");
            CHECK(pWOpen(2, NULL, &neg, &wh) == ERROR_SUCCESS && wh != NULL, "WlanOpenHandle valid");
            if (wh) CHECK(pWClose(wh, NULL) == ERROR_SUCCESS, "WlanCloseHandle valid");

            flip_resume(fa);
            for (int i = 0; i < 30; i++) {
                DWORD *fp_neg = (DWORD *)flip_page;
                HANDLE *fp_wh = (HANDLE *)((char *)flip_page + 64);
                if (pWOpen(2, NULL, fp_neg, fp_wh) == ERROR_SUCCESS) {
                    flip_pause(fa);
                    HANDLE hv = *fp_wh;
                    *fp_wh = NULL;
                    flip_resume(fa);
                    if (hv) pWClose(hv, NULL);
                }
            }
            flip_pause(fa);
        }
    }

    /* CryptMsgOpenToEncode / Decode */
    HMODULE cr32 = LoadLibraryA("crypt32.dll");
    if (cr32) {
        typedef void *(WINAPI *fn_cmsg_dec_t)(DWORD, DWORD, DWORD, ULONG_PTR, void *, void *);
        typedef BOOL (WINAPI *fn_cmsg_close_t)(void *);
        fn_cmsg_dec_t pDec = (fn_cmsg_dec_t)(void *)GetProcAddress(cr32, "CryptMsgOpenToDecode");
        fn_cmsg_close_t pCls = (fn_cmsg_close_t)(void *)GetProcAddress(cr32, "CryptMsgClose");
        CHECK(pDec && pCls, "CryptMsg exports resolved");
        if (pDec && pCls) {
            void *m = pDec(0x00010001 /* X509_ASN|PKCS7_ASN */, 0, 0, 0, NULL, NULL);
            CHECK(m != NULL, "CryptMsgOpenToDecode valid");
            if (m) CHECK(pCls(m), "CryptMsgClose valid");
        }
    }

    /* CfgMgr32 CM_Disable_DevNode / CM_Set_DevNode_Problem */
    HMODULE cm = LoadLibraryA("cfgmgr32.dll");
    if (cm) {
        typedef DWORD (WINAPI *fn_loc_t)(DWORD *, const WCHAR *, ULONG);
        typedef DWORD (WINAPI *fn_dis_t)(DWORD, ULONG);
        typedef DWORD (WINAPI *fn_ena_t)(DWORD, ULONG);
        typedef DWORD (WINAPI *fn_prob_t)(DWORD, ULONG, ULONG);
        fn_loc_t pLoc = (fn_loc_t)(void *)GetProcAddress(cm, "CM_Locate_DevNodeW");
        fn_dis_t pDis = (fn_dis_t)(void *)GetProcAddress(cm, "CM_Disable_DevNode");
        fn_ena_t pEna = (fn_ena_t)(void *)GetProcAddress(cm, "CM_Enable_DevNode");
        fn_prob_t pProb = (fn_prob_t)(void *)GetProcAddress(cm, "CM_Set_DevNode_Problem");
        if (pLoc && pDis && pEna && pProb) {
            DWORD dn = 0;
            if (pLoc(&dn, NULL, 0) == 0 && dn != 0) {
                CHECK(pDis(dn, 0) == 0, "CM_Disable_DevNode valid");
                CHECK(pProb(dn, 22, 0) == 0, "CM_Set_DevNode_Problem valid");
                CHECK(pEna(dn, 0) == 0, "CM_Enable_DevNode valid");
            }
        }
    }

    /* DevObjCreateDeviceInfoList */
    HMODULE dobj = LoadLibraryA("devobj.dll");
    if (dobj) {
        typedef HANDLE (WINAPI *fn_cr_t)(const GUID *, HWND, LPCWSTR, LPCWSTR, void *);
        typedef BOOL (WINAPI *fn_ds_t)(HANDLE);
        fn_cr_t pCr = (fn_cr_t)(void *)GetProcAddress(dobj, "DevObjCreateDeviceInfoList");
        fn_ds_t pDs = (fn_ds_t)(void *)GetProcAddress(dobj, "DevObjDestroyDeviceInfoList");
        CHECK(pCr && pDs, "DevObj exports resolved");
        if (pCr && pDs) {
            HANDLE dh = pCr(NULL, NULL, NULL, NULL, NULL);
            CHECK(dh != INVALID_HANDLE_VALUE && dh != NULL, "DevObjCreateDeviceInfoList valid");
            if (dh != INVALID_HANDLE_VALUE && dh != NULL) CHECK(pDs(dh), "DevObjDestroyDeviceInfoList valid");
        }
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *flip_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_ro_page && g_na_page && flip_page, "VirtualAlloc test pages");
    if (!g_ro_page || !g_na_page || !flip_page) return 1;

    FlipArg fa = { flip_page, 0, 1, 0 };
    HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
    CHECK(th != NULL, "CreateThread flip_prot_thread");
    while (th && !InterlockedCompareExchange(&fa.paused, 0, 0)) SwitchToThread();

    test_ssl(&fa, flip_page);
    test_pdh(&fa, flip_page);
    test_mlang(&fa, flip_page);
    test_game_stats(&fa, flip_page);
    test_user32();
    test_file_path(&fa, flip_page);
    test_smoke_containers(&fa, flip_page);

    if (th) {
        InterlockedExchange(&fa.stop, 1);
        InterlockedExchange(&fa.pause, 0);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }

    VirtualFree(flip_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H66_P0_AV1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H66_P0_AV1_1440 OK\n");
    return 0;
}
