/*
 * Focused dual-arch regression tests for Hunt 64:
 *   - H64-AV-01 (P0): Missing !tt_poke rollback & post-registration raw writes
 *     (JsCreateContext, RmStartSession/RmJoinSession, WerStoreOpen/WerReportCreate,
 *      UiaAddEvent, slbcsp CPCreateHash/CPHashData/CPDuplicateHash,
 *      WfpFilterListIpsecTransportV4Create, SLInstallLicense/SLGetLicenseFileId/SLInstallProofOfPurchase,
 *      TestCreate/WilFailureWatcherSubscribe/RegisterGPNotificationInternal,
 *      SetFileBandwidthReservation, DsGetDcOpenW/A, WdsEnumFirstCollectionValue/BlackboardItem,
 *      Rtl*PointerMapping/PropertyStore/MemoryBlockLookaside/MemoryZone, GdiGetSpoolFileHandle,
 *      MsgBlobCreateShared/RegisterAppStateChangeNotification/BiPtCreateEvent/PsmTimerInitialize)
 *   - H64-AV-03 (P1, kernelbase_state_ext.cpp): Post-probe TOCTOU raw memcpy/memset
 *     (TestOpen, TestQueryData, write_wstr_buf / write_enum_items / GetRoamingLastObservedChangeTime)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stddef.h>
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

static void init_bad_pages(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc bad pages");
}

typedef struct {
    void *page;
    volatile LONG stop;
} FlipArg;

static DWORD WINAPI flip_prot_thread(void *arg)
{
    FlipArg *fa = (FlipArg *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&fa->stop, 0, 0)) {
        VirtualProtect(fa->page, 4096, PAGE_READONLY, &oldp);
        VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static DWORD WINAPI flip_na_thread(void *arg)
{
    FlipArg *fa = (FlipArg *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&fa->stop, 0, 0)) {
        VirtualProtect(fa->page, 4096, PAGE_NOACCESS, &oldp);
        VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

/* ---- 1. Chakra JsCreateContext rollback ---- */
static void test_chakra_context_rollback(void)
{
    HMODULE h = LoadLibraryA("chakra.dll");
    CHECK(h != NULL, "LoadLibraryA(chakra.dll)");
    if (!h) return;
    typedef DWORD (WINAPI *create_rt_t)(DWORD, void *, void **);
    typedef DWORD (WINAPI *create_ctx_t)(void *, void **);
    typedef DWORD (WINAPI *dispose_rt_t)(void *);
    create_rt_t pCreateRt = (create_rt_t)GetProcAddress(h, "JsCreateRuntime");
    create_ctx_t pCreateCtx = (create_ctx_t)GetProcAddress(h, "JsCreateContext");
    dispose_rt_t pDisposeRt = (dispose_rt_t)GetProcAddress(h, "JsDisposeRuntime");
    CHECK(pCreateRt && pCreateCtx && pDisposeRt, "chakra exports");
    if (!pCreateRt || !pCreateCtx || !pDisposeRt) return;

    void *rt = NULL;
    CHECK(pCreateRt(0, NULL, &rt) == 0 && rt != NULL, "JsCreateRuntime");
    if (!rt) return;

    CHECK(pCreateCtx(rt, (void **)g_ro_page) == 0x10002 /* JsErrorNullArgument */, "JsCreateContext RO");
    CHECK(pCreateCtx(rt, (void **)g_na_page) == 0x10002 /* JsErrorNullArgument */, "JsCreateContext NA");

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    FlipArg fa = { page, 0 };
    HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
    for (int i = 0; i < 120; i++) {
        (void)pCreateCtx(rt, (void **)page);
    }
    InterlockedExchange(&fa.stop, 1);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    VirtualFree(page, 0, MEM_RELEASE);

    CHECK(pDisposeRt(rt) == 0, "JsDisposeRuntime after rollback race");
}

/* ---- 2. Restart Manager RmStartSession / RmJoinSession rollback (no RM_MAX_SESSIONS leak) ---- */
static void test_rstrtmgr_rollback(void)
{
    HMODULE h = LoadLibraryA("rstrtmgr.dll");
    CHECK(h != NULL, "LoadLibraryA(rstrtmgr.dll)");
    if (!h) return;
    typedef DWORD (WINAPI *start_t)(DWORD *, DWORD, WCHAR *);
    typedef DWORD (WINAPI *join_t)(DWORD *, const WCHAR *);
    typedef DWORD (WINAPI *end_t)(DWORD);
    start_t pStart = (start_t)GetProcAddress(h, "RmStartSession");
    join_t pJoin = (join_t)GetProcAddress(h, "RmJoinSession");
    end_t pEnd = (end_t)GetProcAddress(h, "RmEndSession");
    CHECK(pStart && pJoin && pEnd, "rstrtmgr exports");
    if (!pStart || !pJoin || !pEnd) return;

    DWORD sess = 0;
    WCHAR key[64] = {0};
    CHECK(pStart((DWORD *)g_ro_page, 0, key) == ERROR_NOACCESS, "RmStartSession RO handle");
    CHECK(pStart(&sess, 0, (WCHAR *)g_ro_page) == ERROR_NOACCESS, "RmStartSession RO key");
    CHECK(pStart((DWORD *)g_na_page, 0, key) == ERROR_NOACCESS, "RmStartSession NA handle");

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    FlipArg fa = { page, 0 };
    HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
    int hit_max = 0;
    for (int i = 0; i < 200; i++) {
        DWORD rc = pStart((DWORD *)page, 0, (WCHAR *)((BYTE *)page + 64));
        if (rc == 353 /* ERROR_MAX_SESSIONS_REACHED */) hit_max++;
        if (rc == ERROR_SUCCESS) {
            DWORD oldp = 0;
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            DWORD sh = *(DWORD *)page;
            pEnd(sh);
        }
    }
    InterlockedExchange(&fa.stop, 1);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    CHECK(hit_max == 0, "RmStartSession rollback did not leak RM_MAX_SESSIONS slots (hit_max=%d)", hit_max);

    /* RmJoinSession race */
    DWORD primary = 0;
    memset(key, 0, sizeof(key));
    CHECK(pStart(&primary, 0, key) == ERROR_SUCCESS, "RmStartSession valid");
    CHECK(pJoin((DWORD *)g_ro_page, key) == ERROR_NOACCESS, "RmJoinSession RO");
    fa.stop = 0;
    th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
    for (int i = 0; i < 150; i++) {
        DWORD rc = pJoin((DWORD *)page, key);
        if (rc == ERROR_SUCCESS) {
            DWORD oldp = 0;
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            pEnd(*(DWORD *)page);
        }
    }
    InterlockedExchange(&fa.stop, 1);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    CHECK(pEnd(primary) == ERROR_SUCCESS, "RmEndSession primary");
    VirtualFree(page, 0, MEM_RELEASE);
}

/* ---- 3. WER WerStoreOpen / WerReportCreate rollback & info TOCTOU ---- */
static void test_wer_rollback(void)
{
    HMODULE h = LoadLibraryA("wer.dll");
    CHECK(h != NULL, "LoadLibraryA(wer.dll)");
    if (!h) return;
    typedef LONG (WINAPI *store_open_t)(DWORD, HANDLE *);
    typedef void (WINAPI *store_close_t)(HANDLE);
    typedef LONG (WINAPI *rep_create_t)(const WCHAR *, int, void *, HANDLE *);
    typedef LONG (WINAPI *rep_close_t)(HANDLE);
    store_open_t pStoreOpen = (store_open_t)GetProcAddress(h, "WerStoreOpen");
    store_close_t pStoreClose = (store_close_t)GetProcAddress(h, "WerStoreClose");
    rep_create_t pRepCreate = (rep_create_t)GetProcAddress(h, "WerReportCreate");
    rep_close_t pRepClose = (rep_close_t)GetProcAddress(h, "WerReportCloseHandle");
    CHECK(pStoreOpen && pStoreClose && pRepCreate && pRepClose, "wer exports");
    if (!pStoreOpen || !pStoreClose || !pRepCreate || !pRepClose) return;

    CHECK(pStoreOpen(1, (HANDLE *)g_ro_page) == (LONG)0x80070057u, "WerStoreOpen RO");
    CHECK(pRepCreate(L"H64TestEvent", 0, NULL, (HANDLE *)g_ro_page) == (LONG)0x80070057u, "WerReportCreate RO");
    CHECK(pRepCreate(L"H64TestEvent", 0, g_na_page, NULL) == (LONG)0x80070057u, "WerReportCreate NA info");

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    FlipArg fa = { page, 0 };
    HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
    for (int i = 0; i < 150; i++) {
        if (pStoreOpen(1, (HANDLE *)page) == 0) {
            DWORD oldp = 0;
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            HANDLE sh = *(HANDLE *)page;
            if (sh) pStoreClose(sh);
        }
        if (pRepCreate(L"H64Race", 0, NULL, (HANDLE *)page) == 0) {
            DWORD oldp = 0;
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            HANDLE rh = *(HANDLE *)page;
            if (rh) pRepClose(rh);
        }
    }
    InterlockedExchange(&fa.stop, 1);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    VirtualFree(page, 0, MEM_RELEASE);
}

/* ---- 4. SmartCard CSP slbcsp CPCreateHash / CPHashData / CPDuplicateHash ---- */
static void test_slbcsp_hash_rollback(void)
{
    HMODULE h = LoadLibraryA("slbcsp.dll");
    CHECK(h != NULL, "LoadLibraryA(slbcsp.dll)");
    if (!h) return;
    typedef BOOL (WINAPI *acq_t)(ULONG_PTR *, const char *, DWORD, void *);
    typedef BOOL (WINAPI *rel_t)(ULONG_PTR, DWORD);
    typedef BOOL (WINAPI *create_h_t)(ULONG_PTR, DWORD, ULONG_PTR, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *hash_d_t)(ULONG_PTR, ULONG_PTR, const BYTE *, DWORD, DWORD);
    typedef BOOL (WINAPI *dup_h_t)(ULONG_PTR, ULONG_PTR, DWORD *, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *dest_h_t)(ULONG_PTR, ULONG_PTR);
    acq_t pAcq = (acq_t)GetProcAddress(h, "CPAcquireContext");
    rel_t pRel = (rel_t)GetProcAddress(h, "CPReleaseContext");
    create_h_t pCh = (create_h_t)GetProcAddress(h, "CPCreateHash");
    hash_d_t pHd = (hash_d_t)GetProcAddress(h, "CPHashData");
    dup_h_t pDup = (dup_h_t)GetProcAddress(h, "CPDuplicateHash");
    dest_h_t pDh = (dest_h_t)GetProcAddress(h, "CPDestroyHash");
    CHECK(pAcq && pRel && pCh && pHd && pDup && pDh, "slbcsp exports");
    if (!pAcq || !pRel || !pCh || !pHd || !pDup || !pDh) return;

    ULONG_PTR prov = 0;
    CHECK(pAcq(&prov, NULL, 0xF0000000u /* CRYPT_VERIFYCONTEXT */, NULL) && prov != 0, "CPAcquireContext");
    if (!prov) return;

    CHECK(!pCh(prov, 0x8004 /* CALG_SHA1 */, 0, 0, (ULONG_PTR *)g_ro_page), "CPCreateHash RO");
    ULONG_PTR base_h = 0;
    CHECK(pCh(prov, 0x8004, 0, 0, &base_h) && base_h != 0, "CPCreateHash valid");
    CHECK(!pHd(prov, base_h, (const BYTE *)g_na_page, 16, 0), "CPHashData NA");
    CHECK(!pDup(prov, base_h, NULL, 0, (ULONG_PTR *)g_ro_page), "CPDuplicateHash RO");

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *na_race = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    FlipArg fa = { page, 0 };
    FlipArg fa_na = { na_race, 0 };
    HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
    HANDLE th_na = CreateThread(NULL, 0, flip_na_thread, &fa_na, 0, NULL);
    for (int i = 0; i < 150; i++) {
        if (pCh(prov, 0x8004, 0, 0, (ULONG_PTR *)page)) {
            pDh(prov, *(ULONG_PTR *)page);
        }
        (void)pHd(prov, base_h, (const BYTE *)na_race, 32, 0);
        if (pDup(prov, base_h, NULL, 0, (ULONG_PTR *)page)) {
            pDh(prov, *(ULONG_PTR *)page);
        }
    }
    InterlockedExchange(&fa.stop, 1);
    InterlockedExchange(&fa_na.stop, 1);
    WaitForSingleObject(th, INFINITE);
    WaitForSingleObject(th_na, INFINITE);
    CloseHandle(th);
    CloseHandle(th_na);
    VirtualFree(page, 0, MEM_RELEASE);
    VirtualFree(na_race, 0, MEM_RELEASE);

    CHECK(pDh(prov, base_h), "CPDestroyHash base");
    CHECK(pRel(prov, 0), "CPReleaseContext");
}

/* ---- 5. WFP WfpFilterListIpsecTransportV4Create rollback ---- */
static void test_fwpuclnt_filter_list_rollback(void)
{
    HMODULE h = LoadLibraryA("fwpuclnt.dll");
    CHECK(h != NULL, "LoadLibraryA(fwpuclnt.dll)");
    if (!h) return;
    typedef DWORD (WINAPI *create_t)(void *, void *, void *, void *);
    typedef void (WINAPI *destroy_t)(void *);
    create_t pCreate = (create_t)GetProcAddress(h, "WfpFilterListIpsecTransportV4Create");
    destroy_t pDestroy = (destroy_t)GetProcAddress(h, "WfpFilterListDestroy");
    CHECK(pCreate && pDestroy, "fwpuclnt filter list exports");
    if (!pCreate || !pDestroy) return;

    UINT32 flags = 1;
    void *out = NULL;
    CHECK(pCreate(&flags, NULL, NULL, g_ro_page) != 0, "WfpFilterListIpsecTransportV4Create RO");
    CHECK(pCreate(g_na_page, NULL, NULL, &out) != 0, "WfpFilterListIpsecTransportV4Create NA a1");

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    FlipArg fa = { page, 0 };
    HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
    for (int i = 0; i < 150; i++) {
        if (pCreate(&flags, NULL, NULL, page) == 0) {
            DWORD oldp = 0;
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            void *lst = *(void **)page;
            if (lst) pDestroy(lst);
        }
    }
    InterlockedExchange(&fa.stop, 1);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    VirtualFree(page, 0, MEM_RELEASE);
}

/* ---- 6. Licensing SLInstallLicense / SLGetLicenseFileId / SLInstallProofOfPurchase ---- */
static void test_licensing_rollback(void)
{
    HMODULE h = LoadLibraryA("slc.dll");
    CHECK(h != NULL, "LoadLibraryA(slc.dll)");
    if (!h) return;
    typedef HRESULT (WINAPI *open_t)(HANDLE *);
    typedef HRESULT (WINAPI *close_t)(HANDLE);
    typedef HRESULT (WINAPI *inst_lic_t)(HANDLE, UINT, const BYTE *, GUID *);
    typedef HRESULT (WINAPI *uninst_lic_t)(HANDLE, const GUID *);
    typedef HRESULT (WINAPI *get_id_t)(HANDLE, UINT, const BYTE *, GUID *);
    typedef HRESULT (WINAPI *inst_pk_t)(HANDLE, LPCWSTR, LPCWSTR, UINT, const BYTE *, GUID *);
    typedef HRESULT (WINAPI *uninst_pk_t)(HANDLE, const GUID *);
    open_t pOpen = (open_t)GetProcAddress(h, "SLOpen");
    close_t pClose = (close_t)GetProcAddress(h, "SLClose");
    inst_lic_t pInstLic = (inst_lic_t)GetProcAddress(h, "SLInstallLicense");
    uninst_lic_t pUninstLic = (uninst_lic_t)GetProcAddress(h, "SLUninstallLicense");
    get_id_t pGetId = (get_id_t)GetProcAddress(h, "SLGetLicenseFileId");
    inst_pk_t pInstPk = (inst_pk_t)GetProcAddress(h, "SLInstallProofOfPurchase");
    uninst_pk_t pUninstPk = (uninst_pk_t)GetProcAddress(h, "SLUninstallProofOfPurchase");
    CHECK(pOpen && pClose && pInstLic && pUninstLic && pGetId && pInstPk && pUninstPk, "slc exports");
    if (!pOpen || !pClose || !pInstLic || !pUninstLic || !pGetId || !pInstPk || !pUninstPk) return;

    HANDLE hslc = NULL;
    CHECK(pOpen(&hslc) == S_OK && hslc != NULL, "SLOpen");
    if (!hslc) return;

    static const BYTE blob[] = "<license>h64-test</license>";
    CHECK(pInstLic(hslc, sizeof(blob), blob, (GUID *)g_ro_page) == E_POINTER, "SLInstallLicense RO");
    CHECK(pInstPk(hslc, L"msft:rm/algorithm/pkey/2009", L"AAAAA-BBBBB-CCCCC-DDDDD-EEEEE", 0, NULL, (GUID *)g_ro_page) == E_POINTER, "SLInstallProofOfPurchase RO");

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    FlipArg fa = { page, 0 };
    HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
    for (int i = 0; i < 120; i++) {
        if (pInstLic(hslc, sizeof(blob), blob, (GUID *)page) == S_OK) {
            DWORD oldp = 0;
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            GUID id = *(GUID *)page;
            pUninstLic(hslc, &id);
        }
        if (pInstPk(hslc, L"msft:rm/algorithm/pkey/2009", L"11111-22222-33333-44444-55555", 0, NULL, (GUID *)page) == S_OK) {
            DWORD oldp = 0;
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            GUID pkid = *(GUID *)page;
            pUninstPk(hslc, &pkid);
        }
    }
    InterlockedExchange(&fa.stop, 1);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    VirtualFree(page, 0, MEM_RELEASE);
    pClose(hslc);
}

/* ---- 7. kernelbase_state_ext.cpp (H64-AV-01 + H64-AV-03) ---- */
static void WINAPI dummy_wil_cb(void *ctx, const void *info) { (void)ctx; (void)info; }

static void test_kernelbase_state_ext(void)
{
    HMODULE h = GetModuleHandleA("kernelbase.dll");
    if (!h) h = LoadLibraryA("kernelbase.dll");
    CHECK(h != NULL, "kernelbase.dll handle");
    if (!h) return;

    typedef HANDLE (WINAPI *tc_t)(DWORD, DWORD, DWORD, DWORD, const void *, void *);
    typedef HANDLE (WINAPI *to_t)(DWORD, DWORD, DWORD, DWORD *, void *);
    typedef BOOL (WINAPI *tq_t)(HANDLE, DWORD, DWORD, void *);
    typedef void (WINAPI *tx_t)(HANDLE);
    typedef LONG (WINAPI *ws_t)(void (WINAPI *)(void *, const void *), void *, DWORD, void **);
    typedef void (WINAPI *wu_t)(void *);
    typedef BOOL (WINAPI *rgp_t)(HANDLE, BOOL);
    typedef BOOL (WINAPI *ugp_t)(HANDLE);
    tc_t pTC = (tc_t)GetProcAddress(h, "TestCreate");
    to_t pTO = (to_t)GetProcAddress(h, "TestOpen");
    tq_t pTQ = (tq_t)GetProcAddress(h, "TestQueryData");
    tx_t pTX = (tx_t)GetProcAddress(h, "TestClose");
    ws_t pWS = (ws_t)GetProcAddress(h, "WilFailureWatcherSubscribe");
    wu_t pWU = (wu_t)GetProcAddress(h, "WilFailureWatcherUnsubscribe");
    rgp_t pRGP = (rgp_t)GetProcAddress(h, "RegisterGPNotificationInternal");
    ugp_t pUGP = (ugp_t)GetProcAddress(h, "UnregisterGPNotificationInternal");
    CHECK(pTC && pTO && pTQ && pTX && pWS && pWU && pRGP && pUGP, "kernelbase_state_ext exports");
    if (!pTC || !pTO || !pTQ || !pTX || !pWS || !pWU || !pRGP || !pUGP) return;

    CHECK(pWS(dummy_wil_cb, NULL, 0, (void **)g_ro_page) == (LONG)0x80070057u, "WilFailureWatcherSubscribe RO");

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    FlipArg fa = { page, 0 };
    HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
    for (int i = 0; i < 150; i++) {
        HANDLE ht = pTC(0x6401 + (DWORD)i, 0, 0, 0, NULL, page);
        if (ht) {
            (void)pTO(0x6401 + (DWORD)i, 0, 0, NULL, page);
            (void)pTQ(ht, 0, 0, page);
            pTX(ht);
        }
        if (pWS(dummy_wil_cb, NULL, 0, (void **)page) == 0) {
            DWORD oldp = 0;
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            void *sub = *(void **)page;
            if (sub) pWU(sub);
        }
    }
    InterlockedExchange(&fa.stop, 1);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    VirtualFree(page, 0, MEM_RELEASE);

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL && pRGP(ev, FALSE) && pUGP(ev), "Register/UnregisterGPNotificationInternal");
    if (ev) CloseHandle(ev);
}

/* ---- 8. kernel32_win10_txf SetFileBandwidthReservation + netapi32 DsGetDcOpenW/A ---- */
static void test_txf_and_netapi(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef BOOL (WINAPI *set_bw_t)(HANDLE, DWORD, DWORD, BOOL, DWORD *, DWORD *);
    set_bw_t pSetBw = (set_bw_t)GetProcAddress(k32, "SetFileBandwidthReservation");
    CHECK(pSetBw != NULL, "SetFileBandwidthReservation export");
    if (pSetBw) {
        WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
        GetTempPathW(MAX_PATH, tdir);
        GetTempFileNameW(tdir, L"h64", 0, tfile);
        HANDLE hf = CreateFileW(tfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp");
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD a = 0;
            SetLastError(0);
            CHECK(!pSetBw(hf, 1000, 8192, FALSE, (DWORD *)g_ro_page, &a) && GetLastError() == ERROR_NOACCESS,
                  "SetFileBandwidthReservation RO");
            void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            FlipArg fa = { page, 0 };
            HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
            for (int i = 0; i < 150; i++) {
                (void)pSetBw(hf, 1000, 8192, FALSE, (DWORD *)page, (DWORD *)((BYTE *)page + 8));
            }
            InterlockedExchange(&fa.stop, 1);
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
            VirtualFree(page, 0, MEM_RELEASE);
            CloseHandle(hf);
        }
        DeleteFileW(tfile);
    }

    HMODULE hNet = LoadLibraryA("netapi32.dll");
    CHECK(hNet != NULL, "LoadLibraryA(netapi32.dll)");
    if (hNet) {
        typedef DWORD (WINAPI *open_w_t)(LPCWSTR, ULONG, LPCWSTR, void *, LPCWSTR, ULONG, HANDLE *);
        typedef DWORD (WINAPI *open_a_t)(LPCSTR, ULONG, LPCSTR, void *, LPCSTR, ULONG, HANDLE *);
        typedef void (WINAPI *close_t)(HANDLE);
        open_w_t pOpenW = (open_w_t)GetProcAddress(hNet, "DsGetDcOpenW");
        open_a_t pOpenA = (open_a_t)GetProcAddress(hNet, "DsGetDcOpenA");
        close_t pClose = (close_t)GetProcAddress(hNet, "DsGetDcCloseW");
        CHECK(pOpenW && pOpenA && pClose, "netapi32 DsGetDcOpen exports");
        if (pOpenW && pOpenA && pClose) {
            CHECK(pOpenW(L"example.local", 0, NULL, NULL, NULL, 0, (HANDLE *)g_ro_page) == ERROR_NOACCESS, "DsGetDcOpenW RO");
            CHECK(pOpenA("example.local", 0, NULL, NULL, NULL, 0, (HANDLE *)g_ro_page) == ERROR_NOACCESS, "DsGetDcOpenA RO");
            void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            FlipArg fa = { page, 0 };
            HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
            for (int i = 0; i < 150; i++) {
                if (pOpenW(L"example.local", 0, NULL, NULL, NULL, 0, (HANDLE *)page) == 0) {
                    DWORD oldp = 0;
                    VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
                    HANDLE ctx = *(HANDLE *)page;
                    if (ctx) pClose(ctx);
                }
                if (pOpenA("example.local", 0, NULL, NULL, NULL, 0, (HANDLE *)page) == 0) {
                    DWORD oldp = 0;
                    VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
                    HANDLE ctx = *(HANDLE *)page;
                    if (ctx) pClose(ctx);
                }
            }
            InterlockedExchange(&fa.stop, 1);
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
            VirtualFree(page, 0, MEM_RELEASE);
        }
    }
}

/* ---- 9. ntdll_rtl_range PointerMapping / PropertyStore / Lookaside / Zone + gdi_ext Spool ---- */
static void test_ntdll_range_and_gdi_spool(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *cmpx_pm_t)(void *, void *, void *, void **);
    typedef LONG (WINAPI *qry_pm_t)(void *, void **);
    typedef LONG (WINAPI *rem_pm_t)(void *, void **);
    typedef LONG (WINAPI *cmpx_ps_t)(const ULONG *, void *, void *, void **);
    typedef LONG (WINAPI *qry_ps_t)(const ULONG *, void **);
    typedef LONG (WINAPI *rem_ps_t)(const ULONG *, void **);
    cmpx_pm_t pCmpxPm = (cmpx_pm_t)GetProcAddress(nt, "RtlCompareExchangePointerMapping");
    qry_pm_t pQryPm = (qry_pm_t)GetProcAddress(nt, "RtlQueryPointerMapping");
    rem_pm_t pRemPm = (rem_pm_t)GetProcAddress(nt, "RtlRemovePointerMapping");
    cmpx_ps_t pCmpxPs = (cmpx_ps_t)GetProcAddress(nt, "RtlCompareExchangePropertyStore");
    qry_ps_t pQryPs = (qry_ps_t)GetProcAddress(nt, "RtlQueryPropertyStore");
    rem_ps_t pRemPs = (rem_ps_t)GetProcAddress(nt, "RtlRemovePropertyStore");
    CHECK(pCmpxPm && pQryPm && pRemPm && pCmpxPs && pQryPs && pRemPs, "ntdll_rtl_range exports");
    if (pCmpxPm && pQryPm && pRemPm && pCmpxPs && pQryPs && pRemPs) {
        ULONG pk = 0x64001u;
        CHECK(pQryPm((void *)(uintptr_t)0x6401, (void **)g_ro_page) == (LONG)0xC0000005u, "RtlQueryPointerMapping RO");
        CHECK(pQryPs(&pk, (void **)g_ro_page) == (LONG)0xC0000005u, "RtlQueryPropertyStore RO");

        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        FlipArg fa = { page, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        for (int i = 0; i < 150; i++) {
            (void)pCmpxPm((void *)(uintptr_t)0x6401, (void *)(uintptr_t)0x1234, NULL, (void **)page);
            (void)pQryPm((void *)(uintptr_t)0x6401, (void **)page);
            (void)pRemPm((void *)(uintptr_t)0x6401, (void **)page);
            (void)pCmpxPs(&pk, (void *)(uintptr_t)0x5678, NULL, (void **)page);
            (void)pQryPs(&pk, (void **)page);
            (void)pRemPs(&pk, (void **)page);
        }
        InterlockedExchange(&fa.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualFree(page, 0, MEM_RELEASE);
    }

    HMODULE gdi = LoadLibraryA("gdi32.dll");
    if (gdi) {
        typedef HANDLE (WINAPI *get_sp_t)(LPWSTR, void *, LPWSTR);
        typedef BOOL (WINAPI *del_sp_t)(HANDLE);
        get_sp_t pGetSp = (get_sp_t)GetProcAddress(gdi, "GdiGetSpoolFileHandle");
        del_sp_t pDelSp = (del_sp_t)GetProcAddress(gdi, "GdiDeleteSpoolFileHandle");
        CHECK(pGetSp && pDelSp, "GdiGetSpoolFileHandle exports");
        if (pGetSp && pDelSp) {
            void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            WORD *dm = (WORD *)page;
            dm[34] = 220; /* dmSize */
            dm[35] = 16;  /* dmDriverExtra */
            FlipArg fa = { page, 0 };
            HANDLE th = CreateThread(NULL, 0, flip_na_thread, &fa, 0, NULL);
            for (int i = 0; i < 120; i++) {
                HANDLE hs = pGetSp(L"Printer", page, L"Doc");
                if (hs) pDelSp(hs);
            }
            InterlockedExchange(&fa.stop, 1);
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
            VirtualFree(page, 0, MEM_RELEASE);
        }
    }
}

/* ---- 10. coremessaging / twinapi.appcore + wdscore ---- */
static void test_coremessaging_and_wdscore(void)
{
    HMODULE hCm = LoadLibraryA("coremessaging.dll");
    if (hCm) {
        typedef HRESULT (WINAPI *mbc_t)(const void *, DWORD, void **);
        typedef HRESULT (WINAPI *mr_t)(void *);
        mbc_t pCreate = (mbc_t)GetProcAddress(hCm, "MsgBlobCreateShared");
        mr_t pRel = (mr_t)GetProcAddress(hCm, "MsgRelease");
        CHECK(pCreate && pRel, "coremessaging MsgBlob exports");
        if (pCreate && pRel) {
            const char msg[] = "h64";
            void *b = NULL;
            CHECK(pCreate(msg, sizeof(msg), &b) == S_OK && b != NULL, "MsgBlobCreateShared valid");
            if (b) pRel(b);
            CHECK(pCreate(msg, sizeof(msg), (void **)g_ro_page) == E_POINTER, "MsgBlobCreateShared RO");
        }
    }

    HMODULE hTw = LoadLibraryA("twinapi.appcore.dll");
    if (hTw) {
        typedef LONG (WINAPI *pti_t)(void **);
        pti_t pPti = (pti_t)GetProcAddress(hTw, "PsmTimerInitialize");
        if (pPti) {
            CHECK(pPti((void **)g_ro_page) == (LONG)0xC000000Du, "PsmTimerInitialize RO");
            void *t = (void *)(uintptr_t)1;
            CHECK(pPti(&t) == 0 && t == NULL, "PsmTimerInitialize valid");
        }
    }

    HMODULE hWds = LoadLibraryA("wdscore.dll");
    if (hWds) {
        typedef void *(WINAPI *cb_t)(const WCHAR *, DWORD, DWORD);
        typedef BOOL (WINAPI *db_t)(void *);
        cb_t pCb = (cb_t)GetProcAddress(hWds, "WdsCreateBlackboard");
        db_t pDb = (db_t)GetProcAddress(hWds, "WdsDestroyBlackboard");
        CHECK(pCb && pDb, "wdscore Blackboard exports");
        if (pCb && pDb) {
            void *bb = pCb(L"h64_bb", 1, 0);
            CHECK(bb != NULL, "WdsCreateBlackboard valid");
            if (bb) CHECK(pDb(bb), "WdsDestroyBlackboard valid");
        }
    }
}

int main(void)
{
    init_bad_pages();
    test_chakra_context_rollback();
    test_rstrtmgr_rollback();
    test_wer_rollback();
    test_slbcsp_hash_rollback();
    test_fwpuclnt_filter_list_rollback();
    test_licensing_rollback();
    test_kernelbase_state_ext();
    test_txf_and_netapi();
    test_ntdll_range_and_gdi_spool();
    test_coremessaging_and_wdscore();

    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_na_page) VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H64_P0_AV1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H64_P0_AV1_1440 OK\n");
    return 0;
}
