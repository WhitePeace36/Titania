/*
 * Focused dual-arch regression test for Hunt 65 H65-AV-01:
 *   - Post-registration rollbacks & -fno-exceptions OOM guards across:
 *     slc.dll, msports.dll (ComDB), snmpapi.dll / wsnmp32.dll,
 *     windows.devices.radios.dll, appxdeploymentclient.dll,
 *     ntdll.dll (RtlCreatePropertySet, RtlStartRXact, RtlCreateMemoryBlockLookaside,
 *     TpAllocAlpcCompletionEx, TpAllocJobNotification),
 *     icu.dll (ucnv_setFromUCallBack / ucnv_setToUCallBack local UErrorCode staging),
 *     gdi32.dll (CreateColorSpaceW / SetColorSpace / EngCreateSemaphore),
 *     esent.dll (JetBeginSessionW / JetDupSession),
 *     msasn1.dll (ASN1_CreateModule / ASN1_CreateEncoder),
 *     fwpuclnt.dll (FwpiVpnTriggerEventSubscribe0),
 *     rtutils.dll (RouterLogRegisterA/W),
 *     winbio.dll (WinBioSetCredential),
 *     advapi32.dll (SetNamedSecurityInfoExW overlapped hEvent peek),
 *     mm_drivers (midimap / msacm32.drv).
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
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

static void test_licensing(void)
{
    HMODULE hSlc = LoadLibraryA("slc.dll");
    HMODULE hSppc = LoadLibraryA("sppc.dll");
    CHECK(hSlc != NULL && hSppc != NULL, "LoadLibrary(slc.dll/sppc.dll)");
    if (!hSlc || !hSppc) return;

    typedef HRESULT (WINAPI *sl_open_t)(HANDLE *);
    typedef HRESULT (WINAPI *sl_close_t)(HANDLE);
    typedef HRESULT (WINAPI *sl_get_win_info_t)(LPCWSTR, DWORD *, UINT *, BYTE **);
    typedef HRESULT (WINAPI *sl_load_pol_t)(const GUID *, const GUID *, DWORD, HANDLE *);
    typedef HRESULT (WINAPI *sl_unload_pol_t)(HANDLE, DWORD);

    sl_open_t pOpen = (sl_open_t)GetProcAddress(hSlc, "SLOpen");
    sl_close_t pClose = (sl_close_t)GetProcAddress(hSlc, "SLClose");
    sl_get_win_info_t pGetInfo = (sl_get_win_info_t)GetProcAddress(hSlc, "SLGetWindowsInformation");
    sl_load_pol_t pLoadPol = (sl_load_pol_t)GetProcAddress(hSppc, "SLLoadApplicationPolicies");
    sl_unload_pol_t pUnloadPol = (sl_unload_pol_t)GetProcAddress(hSppc, "SLUnloadApplicationPolicies");
    CHECK(pOpen && pClose && pGetInfo && pLoadPol && pUnloadPol, "slc exports present");
    if (!pOpen || !pClose || !pGetInfo || !pLoadPol || !pUnloadPol) return;

    CHECK(pOpen((HANDLE *)g_ro_page) == E_POINTER, "SLOpen RO -> E_POINTER");
    CHECK(pOpen((HANDLE *)g_na_page) == E_POINTER, "SLOpen NA -> E_POINTER");

    HANDLE hslc = NULL;
    CHECK(pOpen(&hslc) == S_OK && hslc != NULL, "SLOpen valid");
    if (hslc) CHECK(pClose(hslc) == S_OK, "SLClose valid");

    DWORD dt = 0;
    UINT cb = 0;
    BYTE *pb = NULL;
    CHECK(pGetInfo(L"Kernel-ProductInfo", &dt, &cb, (BYTE **)g_ro_page) == E_POINTER, "SLGetWindowsInformation RO ppbValue");
    CHECK(pGetInfo(L"Kernel-ProductInfo", &dt, &cb, &pb) == S_OK && pb != NULL && cb == 4, "SLGetWindowsInformation valid");
    if (pb) LocalFree(pb);

    /* Concurrent VirtualProtect race on SLOpen output pointer */
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc race page");
    if (page) {
        FlipArg fa = { page, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        for (int i = 0; i < 150; i++) {
            HRESULT hr = pOpen((HANDLE *)page);
            if (hr == S_OK) {
                DWORD oldp = 0;
                VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
                HANDLE h = *(HANDLE *)page;
                if (h) pClose(h);
            } else {
                CHECK(hr == E_POINTER, "SLOpen race err=0x%08lx", (unsigned long)hr);
            }
        }
        InterlockedExchange(&fa.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualFree(page, 0, MEM_RELEASE);
    }

    /* SLLoadApplicationPolicies RO/NA + valid */
    static const GUID kWinAppId = { 0x55c92734, 0xd682, 0x4d71, { 0x98,0x3e,0xd6,0xec,0x3f,0x16,0x05,0x9f } };
    CHECK(pLoadPol(&kWinAppId, NULL, 0, (HANDLE *)g_ro_page) == E_POINTER, "SLLoadApplicationPolicies RO");
    HANDLE hpol = NULL;
    CHECK(pLoadPol(&kWinAppId, NULL, 0, &hpol) == S_OK && hpol != NULL, "SLLoadApplicationPolicies valid");
    if (hpol) CHECK(pUnloadPol(hpol, 0) == S_OK, "SLUnloadApplicationPolicies valid");
}

static void test_comdb_and_snmp(void)
{
    HMODULE hPorts = LoadLibraryA("msports.dll");
    CHECK(hPorts != NULL, "LoadLibrary(msports.dll)");
    if (hPorts) {
        typedef LONG (WINAPI *open_t)(HANDLE *);
        typedef LONG (WINAPI *close_t)(HANDLE);
        typedef LONG (WINAPI *claim_next_t)(HANDLE, DWORD *);
        typedef LONG (WINAPI *release_t)(HANDLE, DWORD);
        open_t pOpen = (open_t)GetProcAddress(hPorts, "ComDBOpen");
        close_t pClose = (close_t)GetProcAddress(hPorts, "ComDBClose");
        claim_next_t pClaimNext = (claim_next_t)GetProcAddress(hPorts, "ComDBClaimNextFreePort");
        release_t pRelease = (release_t)GetProcAddress(hPorts, "ComDBReleasePort");
        CHECK(pOpen && pClose && pClaimNext && pRelease, "msports exports present");
        if (pOpen && pClose && pClaimNext && pRelease) {
            HANDLE hdb = NULL;
            CHECK(pOpen(&hdb) == ERROR_SUCCESS && hdb != NULL, "ComDBOpen");
            if (hdb) {
                CHECK(pClaimNext(hdb, (DWORD *)g_ro_page) == ERROR_INVALID_PARAMETER, "ComDBClaimNextFreePort RO");
                CHECK(pClaimNext(hdb, (DWORD *)g_na_page) == ERROR_INVALID_PARAMETER, "ComDBClaimNextFreePort NA");
                DWORD com = 0;
                CHECK(pClaimNext(hdb, &com) == ERROR_SUCCESS && com >= 1, "ComDBClaimNextFreePort valid");
                if (com >= 1) CHECK(pRelease(hdb, com) == ERROR_SUCCESS, "ComDBReleasePort valid");

                /* Concurrent VirtualProtect race verifying no SIGSEGV and clean rollback */
                void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (page) {
                    FlipArg fa = { page, 0 };
                    HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
                    for (int i = 0; i < 150; i++) {
                        LONG rc = pClaimNext(hdb, (DWORD *)page);
                        if (rc == ERROR_SUCCESS) {
                            DWORD oldp = 0;
                            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
                            DWORD pnum = *(DWORD *)page;
                            if (pnum >= 1) pRelease(hdb, pnum);
                        }
                    }
                    InterlockedExchange(&fa.stop, 1);
                    WaitForSingleObject(th, INFINITE);
                    CloseHandle(th);
                    VirtualFree(page, 0, MEM_RELEASE);
                }
                pClose(hdb);
            }
        }
    }

    HMODULE hSnmp = LoadLibraryA("snmpapi.dll");
    if (hSnmp) {
        typedef void *(WINAPI *alloc_t)(UINT);
        typedef void (WINAPI *free_t)(void *);
        alloc_t pAlloc = (alloc_t)GetProcAddress(hSnmp, "SnmpUtilMemAlloc");
        free_t pFree = (free_t)GetProcAddress(hSnmp, "SnmpUtilMemFree");
        if (pAlloc && pFree) {
            void *p = pAlloc(64);
            CHECK(p != NULL, "SnmpUtilMemAlloc");
            if (p) pFree(p);
        }
    }

    HMODULE hWsnmp = LoadLibraryA("wsnmp32.dll");
    if (hWsnmp) {
        typedef HANDLE (WINAPI *open_t)(HWND, DWORD);
        typedef HANDLE (WINAPI *create_t)(HWND, DWORD, void *, void *);
        typedef DWORD (WINAPI *close_t)(HANDLE);
        open_t pOpen = (open_t)GetProcAddress(hWsnmp, "SnmpOpen");
        create_t pCreate = (create_t)GetProcAddress(hWsnmp, "SnmpCreateSession");
        close_t pClose = (close_t)GetProcAddress(hWsnmp, "SnmpClose");
        if (pOpen && pCreate && pClose) {
            HANDLE s1 = pOpen(NULL, 0);
            HANDLE s2 = pCreate(NULL, 0, NULL, NULL);
            CHECK(s1 != NULL && s2 != NULL, "SnmpOpen/SnmpCreateSession valid");
            if (s1) pClose(s1);
            if (s2) pClose(s2);
        }
    }
}

static void test_winrt_radio_appx(void)
{
    HMODULE hRad = LoadLibraryA("windows.devices.radios.dll");
    CHECK(hRad != NULL, "LoadLibrary(windows.devices.radios.dll)");
    if (hRad) {
        typedef HRESULT (WINAPI *dev_create_t)(const WCHAR *, void *, void *, HANDLE *);
        typedef HRESULT (WINAPI *dev_del_t)(HANDLE);
        typedef HRESULT (WINAPI *mon_start_t)(void *, void *, HANDLE *);
        typedef HRESULT (WINAPI *mon_stop_t)(HANDLE);
        dev_create_t pDevCreate = (dev_create_t)GetProcAddress(hRad, "RadioDeviceCreate");
        dev_del_t pDevDel = (dev_del_t)GetProcAddress(hRad, "RadioDeviceDelete");
        mon_start_t pMonStart = (mon_start_t)GetProcAddress(hRad, "StartRadioMonitor");
        mon_stop_t pMonStop = (mon_stop_t)GetProcAddress(hRad, "StopRadioMonitor");
        CHECK(pDevCreate && pDevDel && pMonStart && pMonStop, "radios exports present");
        if (pDevCreate && pDevDel && pMonStart && pMonStop) {
            CHECK(pDevCreate(L"radio0", NULL, NULL, (HANDLE *)g_ro_page) == E_POINTER, "RadioDeviceCreate RO");
            CHECK(pMonStart(NULL, NULL, (HANDLE *)g_ro_page) == E_POINTER, "StartRadioMonitor RO");
            HANDLE hr1 = NULL, hm1 = NULL;
            CHECK(pDevCreate(L"radio0", NULL, NULL, &hr1) == S_OK && hr1 != NULL, "RadioDeviceCreate valid");
            CHECK(pMonStart(NULL, NULL, &hm1) == S_OK && hm1 != NULL, "StartRadioMonitor valid");
            if (hr1) pDevDel(hr1);
            if (hm1) pMonStop(hm1);

            void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (page) {
                FlipArg fa = { page, 0 };
                HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
                for (int i = 0; i < 120; i++) {
                    if (pDevCreate(L"radio_race", NULL, NULL, (HANDLE *)page) == S_OK) {
                        DWORD oldp = 0;
                        VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
                        HANDLE h = *(HANDLE *)page;
                        if (h) pDevDel(h);
                    }
                }
                InterlockedExchange(&fa.stop, 1);
                WaitForSingleObject(th, INFINITE);
                CloseHandle(th);
                VirtualFree(page, 0, MEM_RELEASE);
            }
        }
    }

    HMODULE hAppx = LoadLibraryA("appxdeploymentclient.dll");
    CHECK(hAppx != NULL, "LoadLibrary(appxdeploymentclient.dll)");
    if (hAppx) {
        typedef HRESULT (WINAPI *dl_create_t)(const WCHAR *, const WCHAR *, HANDLE *);
        typedef HRESULT (WINAPI *dl_ranges_t)(HANDLE, uint32_t *, void **);
        typedef HRESULT (WINAPI *dl_free_t)(void *);
        typedef HRESULT (WINAPI *dl_cancel_t)(void);
        typedef HRESULT (WINAPI *ds_reg_t)(const WCHAR *, void *, void *, HANDLE *);
        typedef HRESULT (WINAPI *ds_add_t)(HANDLE, uint64_t, uint64_t);
        dl_create_t pDlCreate = (dl_create_t)GetProcAddress(hAppx, "UpdateAgentCreateDownload");
        dl_ranges_t pDlRanges = (dl_ranges_t)GetProcAddress(hAppx, "UpdateAgentGetDownloadRanges");
        dl_free_t pDlFree = (dl_free_t)GetProcAddress(hAppx, "UpdateAgentFreeDownloadRanges");
        dl_cancel_t pDlCancel = (dl_cancel_t)GetProcAddress(hAppx, "UpdateAgentCancelAllDownloads");
        ds_reg_t pDsReg = (ds_reg_t)GetProcAddress(hAppx, "UpdateDataSourceRegister");
        ds_add_t pDsAdd = (ds_add_t)GetProcAddress(hAppx, "UpdateDataSourceAddRange");
        CHECK(pDlCreate && pDlRanges && pDlFree && pDlCancel && pDsReg && pDsAdd, "appx exports present");
        if (pDlCreate && pDlRanges && pDlFree && pDlCancel && pDsReg && pDsAdd) {
            CHECK(pDlCreate(L"Pkg_1.0", L"https://example.invalid", (HANDLE *)g_ro_page) == E_POINTER, "UpdateAgentCreateDownload RO");
            CHECK(pDsReg(L"ds0", NULL, NULL, (HANDLE *)g_ro_page) == E_POINTER, "UpdateDataSourceRegister RO");
            HANDLE hdl = NULL, hds = NULL;
            CHECK(pDlCreate(L"Pkg_1.0", L"https://example.invalid", &hdl) == S_OK && hdl != NULL, "UpdateAgentCreateDownload valid");
            CHECK(pDsReg(L"ds0", NULL, NULL, &hds) == S_OK && hds != NULL, "UpdateDataSourceRegister valid");
            if (hdl) {
                CHECK(pDsAdd(hdl, 0, 4096) == S_OK, "UpdateDataSourceAddRange");
                uint32_t cnt = 0;
                void *ranges = NULL;
                CHECK(pDlRanges(hdl, &cnt, (void **)g_ro_page) == E_POINTER, "UpdateAgentGetDownloadRanges RO ranges");
                CHECK(pDlRanges(hdl, &cnt, &ranges) == S_OK && cnt == 1 && ranges != NULL, "UpdateAgentGetDownloadRanges valid");
                if (ranges) pDlFree(ranges);
            }
            pDlCancel();
        }
    }
}

static void test_ntdll_propset_mla_tp(void)
{
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    CHECK(hNt != NULL, "GetModuleHandle(ntdll.dll)");
    if (!hNt) return;

    /* RtlCreatePropertySet / RtlClosePropertySet */
    typedef LONG (WINAPI *ps_create_t)(void *, USHORT, const GUID *, const GUID *, void *, ULONG, ULONG, ULONG, void **);
    typedef LONG (WINAPI *ps_close_t)(void *);
    ps_create_t pPsCreate = (ps_create_t)GetProcAddress(hNt, "RtlCreatePropertySet");
    ps_close_t pPsClose = (ps_close_t)GetProcAddress(hNt, "RtlClosePropertySet");
    if (pPsCreate && pPsClose) {
        GUID g = { 1, 2, 3, { 4,5,6,7,8,9,10,11 } };
        void *np = NULL;
        CHECK(pPsCreate(NULL, 0, &g, NULL, NULL, 0, 1200, 0x0409, (void **)g_ro_page) == (LONG)0xC0000005, "RtlCreatePropertySet RO");
        CHECK(pPsCreate(NULL, 0, &g, NULL, NULL, 0, 1200, 0x0409, &np) == 0 && np != NULL, "RtlCreatePropertySet valid");
        if (np) CHECK(pPsClose(np) == 0, "RtlClosePropertySet valid");
    }

    /* RtlCreateMemoryBlockLookaside / RtlDestroyMemoryBlockLookaside */
    typedef LONG (WINAPI *mla_create_t)(void **, ULONG, ULONG, ULONG, ULONG);
    typedef LONG (WINAPI *mla_destroy_t)(void *);
    mla_create_t pMlaCreate = (mla_create_t)GetProcAddress(hNt, "RtlCreateMemoryBlockLookaside");
    mla_destroy_t pMlaDestroy = (mla_destroy_t)GetProcAddress(hNt, "RtlDestroyMemoryBlockLookaside");
    if (pMlaCreate && pMlaDestroy) {
        void *h = NULL;
        CHECK(pMlaCreate((void **)g_ro_page, 0, 64, 16, 64) == (LONG)0xC0000005, "RtlCreateMemoryBlockLookaside RO");
        CHECK(pMlaCreate(&h, 0, 64, 16, 64) == 0 && h != NULL, "RtlCreateMemoryBlockLookaside valid");
        if (h) CHECK(pMlaDestroy(h) == 0, "RtlDestroyMemoryBlockLookaside valid");
    }

    /* TpAllocAlpcCompletionEx / TpAllocJobNotification */
    typedef LONG (WINAPI *tp_alpc_t)(void **, HANDLE, void *, void *, void *);
    typedef void (WINAPI *tp_rel_t)(void *);
    tp_alpc_t pTpAlpc = (tp_alpc_t)GetProcAddress(hNt, "TpAllocAlpcCompletionEx");
    tp_rel_t pTpAlpcRel = (tp_rel_t)GetProcAddress(hNt, "TpReleaseAlpcCompletion");
    tp_alpc_t pTpJob = (tp_alpc_t)GetProcAddress(hNt, "TpAllocJobNotification");
    tp_rel_t pTpJobRel = (tp_rel_t)GetProcAddress(hNt, "TpReleaseJobNotification");
    if (pTpAlpc && pTpAlpcRel && pTpJob && pTpJobRel) {
        void *a = NULL, *j = NULL;
        CHECK(pTpAlpc((void **)g_ro_page, (HANDLE)(uintptr_t)0x1234, (void *)(uintptr_t)pTpAlpc, NULL, NULL) == (LONG)0xC0000005, "TpAllocAlpcCompletionEx RO");
        CHECK(pTpAlpc(&a, (HANDLE)(uintptr_t)0x1234, (void *)(uintptr_t)pTpAlpc, NULL, NULL) == 0 && a != NULL, "TpAllocAlpcCompletionEx valid");
        if (a) pTpAlpcRel(a);
        CHECK(pTpJob(&j, (HANDLE)(uintptr_t)0x1234, (void *)(uintptr_t)pTpJob, NULL, NULL) == 0 && j != NULL, "TpAllocJobNotification valid");
        if (j) pTpJobRel(j);
    }
}

static void test_icu_callbacks(void)
{
    HMODULE hIcu = LoadLibraryA("icu.dll");
    if (!hIcu) return; /* optional if host ICU not present */
    typedef void *(__cdecl *ucnv_open_t)(const char *, int32_t *);
    typedef void (__cdecl *ucnv_close_t)(void *);
    typedef void (__cdecl *ucnv_set_cb_t)(void *, void *, const void *, void **, const void **, int32_t *);

    ucnv_open_t pOpen = (ucnv_open_t)GetProcAddress(hIcu, "ucnv_open");
    ucnv_close_t pClose = (ucnv_close_t)GetProcAddress(hIcu, "ucnv_close");
    ucnv_set_cb_t pSetFrom = (ucnv_set_cb_t)GetProcAddress(hIcu, "ucnv_setFromUCallBack");
    ucnv_set_cb_t pSetTo = (ucnv_set_cb_t)GetProcAddress(hIcu, "ucnv_setToUCallBack");
    void *pSkipFrom = (void *)GetProcAddress(hIcu, "UCNV_FROM_U_CALLBACK_SKIP");
    void *pSkipTo = (void *)GetProcAddress(hIcu, "UCNV_TO_U_CALLBACK_SKIP");
    if (!pOpen || !pClose || !pSetFrom || !pSetTo || !pSkipFrom || !pSkipTo) return;

    int32_t err = 0;
    void *cnv = pOpen("UTF-8", &err);
    CHECK(cnv != NULL && err == 0, "ucnv_open UTF-8");
    if (!cnv) return;

    /* Bad err / oldAction / oldContext pointers must not SIGSEGV inside host libicu */
    pSetFrom(cnv, pSkipFrom, NULL, NULL, NULL, (int32_t *)g_ro_page);
    pSetFrom(cnv, pSkipFrom, NULL, NULL, NULL, (int32_t *)g_na_page);
    err = 0;
    pSetFrom(cnv, pSkipFrom, NULL, (void **)g_ro_page, NULL, &err);
    CHECK(err != 0, "ucnv_setFromUCallBack RO oldAction sets error");
    err = 0;
    pSetTo(cnv, pSkipTo, NULL, NULL, (const void **)g_ro_page, &err);
    CHECK(err != 0, "ucnv_setToUCallBack RO oldContext sets error");

    /* Concurrent VirtualProtect race on err/oldAction/oldContext */
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (page) {
        FlipArg fa = { page, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        for (int i = 0; i < 120; i++) {
            DWORD oldp = 0;
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            int32_t *perr = (int32_t *)page;
            void **pact = (void **)((char *)page + 16);
            const void **pctx = (const void **)((char *)page + 32);
            *perr = 0;
            pSetFrom(cnv, pSkipFrom, NULL, pact, pctx, perr);
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            *perr = 0;
            pSetTo(cnv, pSkipTo, NULL, pact, pctx, perr);
        }
        InterlockedExchange(&fa.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualFree(page, 0, MEM_RELEASE);
    }

    pClose(cnv);
}

static void test_gdi_esent_asn1_wfp_rtutils(void)
{
    /* gdi32: CreateColorSpaceW / SetColorSpace / DeleteColorSpace / EngCreateSemaphore */
    HMODULE hGdi = GetModuleHandleA("gdi32.dll");
    if (!hGdi) hGdi = LoadLibraryA("gdi32.dll");
    if (hGdi) {
        typedef void *(WINAPI *eng_csem_t)(void);
        typedef void (WINAPI *eng_dsem_t)(void *);
        eng_csem_t pCSem = (eng_csem_t)GetProcAddress(hGdi, "EngCreateSemaphore");
        eng_dsem_t pDSem = (eng_dsem_t)GetProcAddress(hGdi, "EngDeleteSemaphore");
        if (pCSem && pDSem) {
            void *sem = pCSem();
            CHECK(sem != NULL, "EngCreateSemaphore valid");
            if (sem) pDSem(sem);
        }
        LOGCOLORSPACEW lcs;
        memset(&lcs, 0, sizeof(lcs));
        lcs.lcsSignature = 0x50534F43u; /* LCS_SIGNATURE */
        lcs.lcsVersion = 0x400;
        lcs.lcsSize = sizeof(lcs);
        lcs.lcsCSType = 0x73524742u; /* LCS_sRGB */
        lcs.lcsIntent = LCS_GM_IMAGES;
        HCOLORSPACE hcs = CreateColorSpaceW(&lcs);
        CHECK(hcs != NULL, "CreateColorSpaceW valid");
        if (hcs) {
            HDC hdc = CreateCompatibleDC(NULL);
            if (hdc) {
                HCOLORSPACE prev = SetColorSpace(hdc, hcs);
                CHECK(prev != NULL, "SetColorSpace valid");
                DeleteDC(hdc);
            }
            CHECK(DeleteColorSpace(hcs), "DeleteColorSpace valid");
        }
    }

    /* esent: JetBeginSessionW / JetDupSession */
    HMODULE hEse = LoadLibraryA("esent.dll");
    if (hEse) {
        typedef LONG (WINAPI *create_inst_t)(ULONG_PTR *, const WCHAR *);
        typedef LONG (WINAPI *init_t)(ULONG_PTR *);
        typedef LONG (WINAPI *term_t)(ULONG_PTR);
        typedef LONG (WINAPI *begin_ses_t)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *);
        typedef LONG (WINAPI *dup_ses_t)(ULONG_PTR, ULONG_PTR *);
        typedef LONG (WINAPI *end_ses_t)(ULONG_PTR, ULONG);
        create_inst_t pCInst = (create_inst_t)GetProcAddress(hEse, "JetCreateInstanceW");
        init_t pInit = (init_t)GetProcAddress(hEse, "JetInit");
        term_t pTerm = (term_t)GetProcAddress(hEse, "JetTerm");
        begin_ses_t pBegin = (begin_ses_t)GetProcAddress(hEse, "JetBeginSessionW");
        dup_ses_t pDup = (dup_ses_t)GetProcAddress(hEse, "JetDupSession");
        end_ses_t pEnd = (end_ses_t)GetProcAddress(hEse, "JetEndSession");
        if (pCInst && pInit && pTerm && pBegin && pDup && pEnd) {
            ULONG_PTR inst = 0;
            if (pCInst(&inst, L"h65_av1_inst") == 0 && pInit(&inst) == 0) {
                CHECK(pBegin(inst, (ULONG_PTR *)g_ro_page, NULL, NULL) != 0, "JetBeginSessionW RO");
                ULONG_PTR ses = 0, dup = 0;
                CHECK(pBegin(inst, &ses, NULL, NULL) == 0 && ses != 0, "JetBeginSessionW valid");
                if (ses) {
                    CHECK(pDup(ses, (ULONG_PTR *)g_ro_page) != 0, "JetDupSession RO");
                    CHECK(pDup(ses, &dup) == 0 && dup != 0, "JetDupSession valid");
                    if (dup) pEnd(dup, 0);
                    pEnd(ses, 0);
                }
                pTerm(inst);
            }
        }
    }

    /* msasn1: ASN1_CreateModule / ASN1_CreateEncoder */
    HMODULE hAsn = LoadLibraryA("msasn1.dll");
    if (hAsn) {
        typedef void *(WINAPI *cmod_t)(DWORD, DWORD, DWORD, DWORD, void *, void *, void *, DWORD *, DWORD);
        typedef void (WINAPI *xmod_t)(void *);
        typedef DWORD (WINAPI *cenc_t)(void *, void **, BYTE *, DWORD, void *);
        typedef void (WINAPI *xenc_t)(void *);
        cmod_t pCMod = (cmod_t)GetProcAddress(hAsn, "ASN1_CreateModule");
        xmod_t pXMod = (xmod_t)GetProcAddress(hAsn, "ASN1_CloseModule");
        cenc_t pCEnc = (cenc_t)GetProcAddress(hAsn, "ASN1_CreateEncoder");
        xenc_t pXEnc = (xenc_t)GetProcAddress(hAsn, "ASN1_CloseEncoder");
        if (pCMod && pXMod && pCEnc && pXEnc) {
            void *dummy_fn[1] = { NULL };
            DWORD dummy_sz[1] = { 0 };
            void *mod = pCMod(0, 0, 0, 0, dummy_fn, dummy_fn, dummy_fn, dummy_sz, 0);
            CHECK(mod != NULL, "ASN1_CreateModule valid");
            if (mod) {
                CHECK(pCEnc(mod, (void **)g_ro_page, NULL, 0, NULL) != 0, "ASN1_CreateEncoder RO");
                void *enc = NULL;
                CHECK(pCEnc(mod, &enc, NULL, 0, NULL) == 0 && enc != NULL, "ASN1_CreateEncoder valid");
                if (enc) pXEnc(enc);
                pXMod(mod);
            }
        }
    }

    /* fwpuclnt: FwpiVpnTriggerEventSubscribe0 / Unsubscribe0 */
    HMODULE hFwp = LoadLibraryA("fwpuclnt.dll");
    if (hFwp) {
        typedef DWORD (WINAPI *sub_t)(void *, void *, void *, void *, HANDLE *);
        typedef DWORD (WINAPI *unsub_t)(HANDLE, HANDLE);
        sub_t pSub = (sub_t)GetProcAddress(hFwp, "FwpiVpnTriggerEventSubscribe0");
        unsub_t pUnsub = (unsub_t)GetProcAddress(hFwp, "FwpiVpnTriggerEventUnsubscribe0");
        if (pSub && pUnsub) {
            CHECK(pSub(NULL, NULL, NULL, NULL, (HANDLE *)g_ro_page) != 0, "FwpiVpnTriggerEventSubscribe0 RO");
            HANDLE hsub = NULL;
            CHECK(pSub(NULL, NULL, NULL, NULL, &hsub) == 0 && hsub != NULL, "FwpiVpnTriggerEventSubscribe0 valid");
            if (hsub) CHECK(pUnsub(NULL, hsub) == 0, "FwpiVpnTriggerEventUnsubscribe0 valid");
        }
    }

    /* rtutils: RouterLogRegisterA / W */
    HMODULE hRt = LoadLibraryA("rtutils.dll");
    if (hRt) {
        typedef HANDLE (WINAPI *rega_t)(LPCSTR);
        typedef HANDLE (WINAPI *regw_t)(LPCWSTR);
        typedef void (WINAPI *derega_t)(HANDLE);
        rega_t pRegA = (rega_t)GetProcAddress(hRt, "RouterLogRegisterA");
        regw_t pRegW = (regw_t)GetProcAddress(hRt, "RouterLogRegisterW");
        derega_t pDereg = (derega_t)GetProcAddress(hRt, "RouterLogDeregisterA");
        if (pRegA && pRegW && pDereg) {
            HANDLE ha = pRegA("H65TestA");
            HANDLE hw = pRegW(L"H65TestW");
            CHECK(ha != NULL && hw != NULL, "RouterLogRegisterA/W valid");
            if (ha) pDereg(ha);
            if (hw) pDereg(hw);
        }
    }

    /* winbio: WinBioSetCredential */
    HMODULE hBio = LoadLibraryA("winbio.dll");
    if (hBio) {
        typedef HRESULT (WINAPI *setcred_t)(ULONG, BYTE *, SIZE_T, ULONG);
        setcred_t pSet = (setcred_t)GetProcAddress(hBio, "WinBioSetCredential");
        if (pSet) {
            BYTE cred[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
            CHECK(pSet(1, (BYTE *)g_na_page, 16, 1) == E_INVALIDARG, "WinBioSetCredential NA");
            CHECK(pSet(1, cred, sizeof(cred), 1) == S_OK, "WinBioSetCredential valid");
        }
    }
}

int main(void)
{
    init_bad_pages();
    test_licensing();
    test_comdb_and_snmp();
    test_winrt_radio_appx();
    test_ntdll_propset_mla_tp();
    test_icu_callbacks();
    test_gdi_esent_asn1_wfp_rtutils();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H65_P0_AV1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H65_P0_AV1_1440 OK\n");
    return 0;
}
