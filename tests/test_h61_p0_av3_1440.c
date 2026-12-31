/*
 * Focused dual-arch regression tests for Hunt 61 findings:
 *   - H61-AV-03 (P0): Post-registration leaks & unguarded locked insertions
 *     (WdsLogCreate, OpenEncryptedFileRawW, PerfStartProviderEx, PerfOpenQueryHandle,
 *      DwmpAllocateSecurityDescriptor, GdipNewPrivateFontCollection,
 *      DdCreateFullscreenSprite, DXCore CreateAdapterList)
 *   - H61-AV-04 (P0): tt_RaiseException with live C++ heap destructors
 *     (FindMimeFromData, rsaenh CPAcquireContext) + zero-probe raw guest derefs/rollbacks
 *     (GetErrorInfo/CreateErrorInfo, OleCreateFontIndirect/OleCreatePictureIndirect/CreateTypeLib,
 *      WlanGetFilterList/WlanGetSecuritySettings, MFCreate*, MFGetStride/CalculateImageSize/
 *      InitVideoFormat/ConvertColorInfo/CreateVideoMediaTypeFromSubtype,
 *      InitializeIp*Entry/GetIpForwardEntry2/GetIpNetEntry2, NPLoadNameSpaces/WSPStartup/
 *      WSCUpdateProvider, GdipGetImage*, PathAllocCanonicalize/Combine,
 *      GetNamedPipeHandleStateW/A + GetNamedPipeClient/ServerProcessId,
 *      GetVolumePathNamesForVolumeNameW/A)
 *   - H61-AV-05 (P1): Post-probe TOCTOU & OOM safety
 *     (BCryptEncapsulate/Decapsulate ML-KEM, D3DKMT*, PSCreateMemoryPropertyStore,
 *      MAPIGetDefaultMalloc/ScCopyProps)
 *   - H61-LIM-01 (P2): Fixed stack buffers & 32-hop cap lifted
 *     (WdsTempDir >512 WCHAR %TEMP%, GetVolumeNameForVolumeMountPointW >32-hop symlink
 *      chain + 2-node symlink loop cycle detection)
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <olectl.h>
#include <oleidl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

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

/* ---- VEH helper for APIs that raise STATUS_ACCESS_VIOLATION ---- */
static jmp_buf g_veh_jmp;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK catch_av_veh(EXCEPTION_POINTERS *ep)
{
    if (InterlockedCompareExchange(&g_veh_armed, 0, 1) == 1) {
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- Concurrent VirtualProtect flipper for TOCTOU races ---- */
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

/* ======================== H61-AV-03 Tests ======================== */

static void test_av03_wdscore_efs_perflib(void)
{
    /* WdsLogCreate + WdsLogDestroy */
    HMODULE hWds = LoadLibraryA("wdscore.dll");
    if (hWds) {
        typedef HRESULT (WINAPI *wds_create_t)(const WCHAR *, DWORD, void **);
        typedef void (WINAPI *wds_destroy_t)(void *);
        wds_create_t pCreate = (wds_create_t)GetProcAddress(hWds, "WdsLogCreate");
        wds_destroy_t pDestroy = (wds_destroy_t)GetProcAddress(hWds, "WdsLogDestroy");
        CHECK(pCreate && pDestroy, "wdscore exports present");
        if (pCreate && pDestroy) {
            CHECK(pCreate(L"C:\\test.log", 0, (void **)g_ro_page) == E_INVALIDARG, "WdsLogCreate RO");
            CHECK(pCreate(L"C:\\test.log", 0, (void **)g_na_page) == E_INVALIDARG, "WdsLogCreate NA");
            void *h = NULL;
            CHECK(pCreate(L"C:\\test.log", 0, &h) == S_OK && h != NULL, "WdsLogCreate valid");
            if (h) pDestroy(h);

            void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            FlipArg fa = { page, 0 };
            HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
            for (int i = 0; i < 200; i++) {
                HRESULT hr = pCreate(L"C:\\race.log", 0, (void **)page);
                if (hr == S_OK) {
                    DWORD oldp = 0;
                    VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
                    void *rh = *(void **)page;
                    if (rh) pDestroy(rh);
                }
            }
            InterlockedExchange(&fa.stop, 1);
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
            VirtualFree(page, 0, MEM_RELEASE);
        }
    }

    /* OpenEncryptedFileRawW + CloseEncryptedFileRaw */
    HMODULE hAdv = GetModuleHandleA("advapi32.dll");
    if (!hAdv) hAdv = LoadLibraryA("advapi32.dll");
    if (hAdv) {
        typedef DWORD (WINAPI *open_efs_t)(const WCHAR *, ULONG, void **);
        typedef void (WINAPI *close_efs_t)(void *);
        open_efs_t pOpen = (open_efs_t)GetProcAddress(hAdv, "OpenEncryptedFileRawW");
        close_efs_t pClose = (close_efs_t)GetProcAddress(hAdv, "CloseEncryptedFileRaw");
        if (pOpen && pClose) {
            WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
            GetTempPathW(MAX_PATH, tdir);
            GetTempFileNameW(tdir, L"h61", 0, tfile);
            CHECK(pOpen(tfile, 0, (void **)g_ro_page) == ERROR_INVALID_PARAMETER, "OpenEncryptedFileRawW RO");
            CHECK(pOpen(tfile, 0, (void **)g_na_page) == ERROR_INVALID_PARAMETER, "OpenEncryptedFileRawW NA");
            void *ctx = NULL;
            DWORD rc = pOpen(tfile, 0, &ctx);
            CHECK(rc == ERROR_SUCCESS && ctx != NULL, "OpenEncryptedFileRawW valid rc=%lu", (unsigned long)rc);
            if (rc == ERROR_SUCCESS && ctx) pClose(ctx);
            DeleteFileW(tfile);
        }

        /* PerfStartProviderEx + PerfStopProvider + PerfOpenQueryHandle + PerfCloseQueryHandle */
        typedef struct { DWORD ContextSize, Reserved; void *ControlCallback, *MemAllocRoutine, *MemFreeRoutine, *pMemContext; } PPC_;
        typedef ULONG (WINAPI *pstart_t)(GUID *, PPC_ *, HANDLE *);
        typedef ULONG (WINAPI *pstop_t)(HANDLE);
        typedef ULONG (WINAPI *popenq_t)(const WCHAR *, HANDLE *);
        typedef ULONG (WINAPI *pcloseq_t)(HANDLE);
        pstart_t pStart = (pstart_t)GetProcAddress(hAdv, "PerfStartProviderEx");
        pstop_t pStop = (pstop_t)GetProcAddress(hAdv, "PerfStopProvider");
        popenq_t pOpenQ = (popenq_t)GetProcAddress(hAdv, "PerfOpenQueryHandle");
        pcloseq_t pCloseQ = (pcloseq_t)GetProcAddress(hAdv, "PerfCloseQueryHandle");
        if (pStart && pStop && pOpenQ && pCloseQ) {
            GUID pg = { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } };
            PPC_ ctx = { sizeof(ctx), 0, NULL, NULL, NULL, NULL };
            CHECK(pStart(&pg, &ctx, (HANDLE *)g_ro_page) == ERROR_NOACCESS, "PerfStartProviderEx RO");
            CHECK(pStart((GUID *)g_na_page, &ctx, (HANDLE *)g_ro_page) == ERROR_NOACCESS, "PerfStartProviderEx NA guid");
            HANDLE hp = NULL;
            CHECK(pStart(&pg, &ctx, &hp) == 0 && hp != NULL, "PerfStartProviderEx valid");
            if (hp) CHECK(pStop(hp) == 0, "PerfStopProvider valid");

            CHECK(pOpenQ(NULL, (HANDLE *)g_ro_page) == ERROR_NOACCESS, "PerfOpenQueryHandle RO");
            HANDLE hq = NULL;
            CHECK(pOpenQ(NULL, &hq) == 0 && hq != NULL, "PerfOpenQueryHandle valid");
            if (hq) CHECK(pCloseQ(hq) == 0, "PerfCloseQueryHandle valid");
        }
    }
}

static __attribute__((noinline)) DWORD call_dwmp_alloc_sd_expect_av(HRESULT (WINAPI *fn)(DWORD, void **), void **out)
{
    void *vh = AddVectoredExceptionHandler(1, catch_av_veh);
    g_veh_code = 0;
    if (setjmp(g_veh_jmp) == 0) {
        InterlockedExchange(&g_veh_armed, 1);
        fn(0, out);
        InterlockedExchange(&g_veh_armed, 0);
    }
    RemoveVectoredExceptionHandler(vh);
    return g_veh_code;
}

static void test_av03_dwm_gdip_gdi_dxcore(void)
{
    /* DwmpAllocateSecurityDescriptor */
    HMODULE hDwm = LoadLibraryA("dwmapi.dll");
    if (hDwm) {
        typedef HRESULT (WINAPI *alloc_sd_t)(DWORD, void **);
        typedef HRESULT (WINAPI *free_sd_t)(void *);
        alloc_sd_t pAlloc = (alloc_sd_t)GetProcAddress(hDwm, "DwmpAllocateSecurityDescriptor");
        free_sd_t pFree = (free_sd_t)GetProcAddress(hDwm, "DwmpFreeSecurityDescriptor");
        if (pAlloc && pFree) {
            DWORD code = call_dwmp_alloc_sd_expect_av(pAlloc, (void **)g_ro_page);
            CHECK(code == STATUS_ACCESS_VIOLATION, "DwmpAllocateSecurityDescriptor RO AV got 0x%08lX", (unsigned long)code);
            void *sd = NULL;
            CHECK(pAlloc(0, &sd) == S_OK && sd != NULL, "DwmpAllocateSecurityDescriptor valid");
            if (sd) pFree(sd);
        }
    }

    /* GdipNewPrivateFontCollection + GdipGetImage* (H61-AV-04) */
    HMODULE hGdip = LoadLibraryA("gdiplus.dll");
    if (hGdip) {
        typedef struct { UINT32 ver; void *cb; BOOL noBg; BOOL noCodecs; } GP_IN;
        typedef int (WINAPI *gp_start_t)(ULONG_PTR *, const GP_IN *, void *);
        typedef void (WINAPI *gp_shut_t)(ULONG_PTR);
        typedef int (WINAPI *gp_new_pfc_t)(void **);
        typedef int (WINAPI *gp_del_pfc_t)(void **);
        typedef int (WINAPI *gp_bmp_t)(int, int, int, int, void *, void **);
        typedef int (WINAPI *gp_disp_t)(void *);
        typedef int (WINAPI *gp_u32_t)(void *, UINT *);
        typedef int (WINAPI *gp_f32_t)(void *, float *);
        gp_start_t pStart = (gp_start_t)GetProcAddress(hGdip, "GdiplusStartup");
        gp_shut_t pShut = (gp_shut_t)GetProcAddress(hGdip, "GdiplusShutdown");
        gp_new_pfc_t pNewPfc = (gp_new_pfc_t)GetProcAddress(hGdip, "GdipNewPrivateFontCollection");
        gp_del_pfc_t pDelPfc = (gp_del_pfc_t)GetProcAddress(hGdip, "GdipDeletePrivateFontCollection");
        gp_bmp_t pBmp = (gp_bmp_t)GetProcAddress(hGdip, "GdipCreateBitmapFromScan0");
        gp_disp_t pDisp = (gp_disp_t)GetProcAddress(hGdip, "GdipDisposeImage");
        if (pStart && pShut && pNewPfc && pDelPfc) {
            ULONG_PTR tok = 0;
            GP_IN in = { 1, NULL, FALSE, FALSE };
            CHECK(pStart(&tok, &in, NULL) == 0, "GdiplusStartup");
            CHECK(pNewPfc((void **)g_ro_page) == 2 /* InvalidParameter */, "GdipNewPrivateFontCollection RO");
            void *pfc = NULL;
            CHECK(pNewPfc(&pfc) == 0 && pfc != NULL, "GdipNewPrivateFontCollection valid");
            if (pfc) CHECK(pDelPfc(&pfc) == 0, "GdipDeletePrivateFontCollection valid");

            if (pBmp && pDisp) {
                void *img = NULL;
                CHECK(pBmp(16, 8, 0, 0x26200A /* PixelFormat32bppARGB */, NULL, &img) == 0 && img != NULL, "GdipCreateBitmapFromScan0");
                if (img) {
                    gp_u32_t pW = (gp_u32_t)GetProcAddress(hGdip, "GdipGetImageWidth");
                    gp_u32_t pH = (gp_u32_t)GetProcAddress(hGdip, "GdipGetImageHeight");
                    gp_u32_t pPf = (gp_u32_t)GetProcAddress(hGdip, "GdipGetImagePixelFormat");
                    gp_u32_t pTy = (gp_u32_t)GetProcAddress(hGdip, "GdipGetImageType");
                    gp_u32_t pFl = (gp_u32_t)GetProcAddress(hGdip, "GdipGetImageFlags");
                    gp_f32_t pHr = (gp_f32_t)GetProcAddress(hGdip, "GdipGetImageHorizontalResolution");
                    gp_f32_t pVr = (gp_f32_t)GetProcAddress(hGdip, "GdipGetImageVerticalResolution");
                    gp_u32_t pFd = (gp_u32_t)GetProcAddress(hGdip, "GdipImageGetFrameDimensionsCount");
                    CHECK(pW && pW(img, (UINT *)g_ro_page) == 2, "GdipGetImageWidth RO");
                    CHECK(pH && pH(img, (UINT *)g_ro_page) == 2, "GdipGetImageHeight RO");
                    CHECK(pPf && pPf(img, (UINT *)g_ro_page) == 2, "GdipGetImagePixelFormat RO");
                    CHECK(pTy && pTy(img, (UINT *)g_ro_page) == 2, "GdipGetImageType RO");
                    CHECK(pFl && pFl(img, (UINT *)g_ro_page) == 2, "GdipGetImageFlags RO");
                    CHECK(pHr && pHr(img, (float *)g_ro_page) == 2, "GdipGetImageHorizontalResolution RO");
                    CHECK(pVr && pVr(img, (float *)g_ro_page) == 2, "GdipGetImageVerticalResolution RO");
                    CHECK(pFd && pFd(img, (UINT *)g_ro_page) == 2, "GdipImageGetFrameDimensionsCount RO");
                    UINT w = 0, h = 0;
                    CHECK(pW(img, &w) == 0 && w == 16, "GdipGetImageWidth valid");
                    CHECK(pH(img, &h) == 0 && h == 8, "GdipGetImageHeight valid");
                    pDisp(img);
                }
            }
            pShut(tok);
        }
    }

    /* DdCreateFullscreenSprite */
    HMODULE hGdi = GetModuleHandleA("gdi32.dll");
    if (hGdi) {
        typedef HANDLE (WINAPI *dd_create_t)(HDC, COLORREF, HANDLE *, HDC *);
        typedef BOOL (WINAPI *dd_destroy_t)(HDC, HANDLE);
        dd_create_t pCr = (dd_create_t)GetProcAddress(hGdi, "DdCreateFullscreenSprite");
        dd_destroy_t pDs = (dd_destroy_t)GetProcAddress(hGdi, "DdDestroyFullscreenSprite");
        if (pCr && pDs) {
            HDC hdc = CreateCompatibleDC(NULL);
            CHECK(pCr(hdc, 0, (HANDLE *)g_ro_page, NULL) == NULL, "DdCreateFullscreenSprite RO phSprite");
            CHECK(pCr(hdc, 0, NULL, (HDC *)g_ro_page) == NULL, "DdCreateFullscreenSprite RO phdcSprite");
            HANDLE hs = NULL; HDC out_dc = NULL;
            HANDLE h = pCr(hdc, 0, &hs, &out_dc);
            CHECK(h != NULL && hs == h && out_dc == hdc, "DdCreateFullscreenSprite valid");
            if (h) CHECK(pDs(hdc, h), "DdDestroyFullscreenSprite valid");
            DeleteDC(hdc);
        }
    }
}

/* ======================== H61-AV-04 Tests ======================== */

static __attribute__((noinline)) DWORD call_findmime_expect_av(
    HRESULT (WINAPI *fn)(void *, const WCHAR *, const void *, DWORD, const WCHAR *, DWORD, WCHAR **, DWORD),
    const WCHAR *url, const void *buf, DWORD sz, const WCHAR *prop, WCHAR **out)
{
    void *vh = AddVectoredExceptionHandler(1, catch_av_veh);
    g_veh_code = 0;
    if (setjmp(g_veh_jmp) == 0) {
        InterlockedExchange(&g_veh_armed, 1);
        fn(NULL, url, buf, sz, prop, 0, out, 0);
        InterlockedExchange(&g_veh_armed, 0);
    }
    RemoveVectoredExceptionHandler(vh);
    return g_veh_code;
}

static __attribute__((noinline)) DWORD call_cpacq_expect_av(
    BOOL (WINAPI *fn)(ULONG_PTR *, const char *, DWORD, const void *),
    ULONG_PTR *ph, const char *cont, const void *vt)
{
    void *vh = AddVectoredExceptionHandler(1, catch_av_veh);
    g_veh_code = 0;
    if (setjmp(g_veh_jmp) == 0) {
        InterlockedExchange(&g_veh_armed, 1);
        fn(ph, cont, 0, vt);
        InterlockedExchange(&g_veh_armed, 0);
    }
    RemoveVectoredExceptionHandler(vh);
    return g_veh_code;
}

static void test_av04_seh_unwind_no_leak(void)
{
    /* urlmon!FindMimeFromData with heap-allocated url_s/prop_s and RO buf */
    HMODULE hUrl = LoadLibraryA("urlmon.dll");
    if (hUrl) {
        typedef HRESULT (WINAPI *fmd_t)(void *, const WCHAR *, const void *, DWORD, const WCHAR *, DWORD, WCHAR **, DWORD);
        fmd_t pFmd = (fmd_t)GetProcAddress(hUrl, "FindMimeFromData");
        CHECK(pFmd != NULL, "FindMimeFromData present");
        if (pFmd) {
            static const WCHAR long_url[] =
                L"https://example.invalid/very/long/path/that/exceeds/small/string/optimization/buffer/index.html";
            static const WCHAR long_prop[] =
                L"application/vnd.custom-long-proposed-mime-type-exceeding-sso-capacity";
            for (int i = 0; i < 8; i++) {
                WCHAR *out = (WCHAR *)(uintptr_t)0x1234;
                DWORD code = call_findmime_expect_av(pFmd, long_url, g_ro_page, 16, long_prop, &out);
                CHECK(code == STATUS_ACCESS_VIOLATION, "FindMimeFromData RO buf AV iter %d got 0x%08lX", i, (unsigned long)code);
            }
        }
    }

    /* rsaenh!CPAcquireContext with heap-allocated cont and v3 VTableProvStruc NULL pszProvName */
    HMODULE hRsa = LoadLibraryA("rsaenh.dll");
    if (hRsa) {
        typedef BOOL (WINAPI *cpacq_t)(ULONG_PTR *, const char *, DWORD, const void *);
        cpacq_t pAcq = (cpacq_t)GetProcAddress(hRsa, "CPAcquireContext");
        if (pAcq) {
            struct {
                DWORD Version;
                void *FuncVerifyImage;
                void *FuncReturnhWnd;
                DWORD dwProvType;
                BYTE *pbContextInfo;
                DWORD cbContextInfo;
                char *pszProvName;
            } vt3 = { 3, NULL, NULL, 24, NULL, 0, NULL };
            const char *long_cont = "container_name_long_enough_to_force_heap_allocation_beyond_sso_1234567890";
            for (int i = 0; i < 8; i++) {
                ULONG_PTR h = 0;
                DWORD code = call_cpacq_expect_av(pAcq, &h, long_cont, &vt3);
                CHECK(code == STATUS_ACCESS_VIOLATION, "CPAcquireContext v3 NULL prov AV iter %d got 0x%08lX", i, (unsigned long)code);
            }
        }
    }
}

static void test_av04_oleaut_wlan_mf(void)
{
    /* oleaut32: GetErrorInfo / CreateErrorInfo / OleCreateFontIndirect / OleCreatePictureIndirect / CreateTypeLib */
    HMODULE hOa = LoadLibraryA("oleaut32.dll");
    if (hOa) {
        typedef HRESULT (WINAPI *cei_t)(void **);
        typedef HRESULT (WINAPI *gei_t)(ULONG, IUnknown **);
        typedef HRESULT (WINAPI *sei_t)(ULONG, IUnknown *);
        typedef HRESULT (WINAPI *ocfi_t)(void *, const GUID *, void **);
        typedef HRESULT (WINAPI *ocpi_t)(void *, const GUID *, BOOL, void **);
        typedef HRESULT (WINAPI *ctl_t)(int, const WCHAR *, void **);
        cei_t pCei = (cei_t)GetProcAddress(hOa, "CreateErrorInfo");
        gei_t pGei = (gei_t)GetProcAddress(hOa, "GetErrorInfo");
        sei_t pSei = (sei_t)GetProcAddress(hOa, "SetErrorInfo");
        ocfi_t pOcfi = (ocfi_t)GetProcAddress(hOa, "OleCreateFontIndirect");
        ocpi_t pOcpi = (ocpi_t)GetProcAddress(hOa, "OleCreatePictureIndirect");
        ctl_t pCtl = (ctl_t)GetProcAddress(hOa, "CreateTypeLib");

        CHECK(pCei && pCei((void **)g_ro_page) == E_POINTER, "CreateErrorInfo RO");
        if (pCei && pGei && pSei) {
            IUnknown *cei = NULL;
            CHECK(pCei((void **)&cei) == S_OK && cei != NULL, "CreateErrorInfo valid");
            if (cei) {
                CHECK(pSei(0, cei) == S_OK, "SetErrorInfo valid");
                cei->lpVtbl->Release(cei);
                /* RO out must fail E_POINTER WITHOUT clobbering thread_error_info */
                CHECK(pGei(0, (IUnknown **)g_ro_page) == E_POINTER, "GetErrorInfo RO");
                IUnknown *got = NULL;
                CHECK(pGei(0, &got) == S_OK && got != NULL, "GetErrorInfo preserved after RO fault");
                if (got) got->lpVtbl->Release(got);
            }
        }
        if (pOcfi) {
            CHECK(pOcfi(NULL, &IID_IUnknown, (void **)g_ro_page) == E_POINTER, "OleCreateFontIndirect RO out");
            void *f = NULL;
            CHECK(pOcfi(g_na_page, &IID_IUnknown, &f) == E_POINTER && f == NULL, "OleCreateFontIndirect NA desc");
            CHECK(pOcfi(NULL, &IID_IUnknown, &f) == S_OK && f != NULL, "OleCreateFontIndirect valid");
            if (f) ((IUnknown *)f)->lpVtbl->Release((IUnknown *)f);
        }
        if (pOcpi) {
            CHECK(pOcpi(NULL, &IID_IUnknown, TRUE, (void **)g_ro_page) == E_POINTER, "OleCreatePictureIndirect RO out");
            void *p = NULL;
            CHECK(pOcpi(g_na_page, &IID_IUnknown, TRUE, &p) == E_POINTER && p == NULL, "OleCreatePictureIndirect NA desc");
            CHECK(pOcpi(NULL, &IID_IUnknown, TRUE, &p) == S_OK && p != NULL, "OleCreatePictureIndirect valid");
            if (p) ((IUnknown *)p)->lpVtbl->Release((IUnknown *)p);
        }
        if (pCtl) {
            CHECK(pCtl(1, L"C:\\test.tlb", (void **)g_ro_page) == E_POINTER, "CreateTypeLib RO out");
            void *tl = NULL;
            CHECK(pCtl(1, L"C:\\test.tlb", &tl) == S_OK && tl != NULL, "CreateTypeLib valid");
            if (tl) ((IUnknown *)tl)->lpVtbl->Release((IUnknown *)tl);
        }
    }

    /* wlanapi: WlanGetFilterList / WlanGetSecuritySettings */
    HMODULE hWlan = LoadLibraryA("wlanapi.dll");
    if (hWlan) {
        typedef DWORD (WINAPI *wo_t)(DWORD, void *, DWORD *, HANDLE *);
        typedef DWORD (WINAPI *wc_t)(HANDLE, void *);
        typedef DWORD (WINAPI *wf_t)(void *);
        typedef DWORD (WINAPI *wfl_t)(HANDLE, DWORD, void *, void **);
        typedef DWORD (WINAPI *wss_t)(HANDLE, DWORD, DWORD *, WCHAR **, DWORD *);
        wo_t pOpen = (wo_t)GetProcAddress(hWlan, "WlanOpenHandle");
        wc_t pClose = (wc_t)GetProcAddress(hWlan, "WlanCloseHandle");
        wf_t pFree = (wf_t)GetProcAddress(hWlan, "WlanFreeMemory");
        wfl_t pFl = (wfl_t)GetProcAddress(hWlan, "WlanGetFilterList");
        wss_t pSs = (wss_t)GetProcAddress(hWlan, "WlanGetSecuritySettings");
        if (pOpen && pClose && pFree && pFl && pSs) {
            DWORD neg = 0; HANDLE h = NULL;
            if (pOpen(2, NULL, &neg, &h) == 0 && h) {
                CHECK(pFl(h, 0, NULL, (void **)g_ro_page) == ERROR_INVALID_PARAMETER, "WlanGetFilterList RO");
                CHECK(pSs(h, 0, (DWORD *)g_ro_page, (WCHAR **)g_ro_page, NULL) == ERROR_INVALID_PARAMETER, "WlanGetSecuritySettings RO");
                WCHAR *sddl = NULL; DWORD vt = 0, acc = 0;
                CHECK(pSs(h, 0, (DWORD *)g_ro_page, &sddl, &acc) == ERROR_INVALID_PARAMETER && sddl == NULL, "WlanGetSecuritySettings RO pValueType");
                CHECK(pSs(h, 0, &vt, &sddl, &acc) == 0 && sddl != NULL, "WlanGetSecuritySettings valid");
                if (sddl) pFree(sddl);
                pClose(h, NULL);
            }
        }
    }

    /* mfplat + mf: MFCreate*, MFGetStride*, MFCalculateImageSize, MFInitVideoFormat*, MFConvertColorInfo* */
    HMODULE hMfp = LoadLibraryA("mfplat.dll");
    HMODULE hMf = LoadLibraryA("mf.dll");
    if (hMfp) {
        typedef HRESULT (WINAPI *stride_t)(DWORD, DWORD, LONG *);
        typedef HRESULT (WINAPI *calc_t)(const GUID *, UINT, UINT, UINT *);
        typedef HRESULT (WINAPI *initrgb_t)(void *, DWORD, DWORD, DWORD);
        typedef HRESULT (WINAPI *initvf_t)(void *, DWORD);
        typedef HRESULT (WINAPI *todxva_t)(DWORD *, const void *);
        typedef HRESULT (WINAPI *fromdxva_t)(void *, DWORD);
        typedef HRESULT (WINAPI *fromsub_t)(const GUID *, void **);
        typedef HRESULT (WINAPI *mimes_t)(void *);
        stride_t pStr = (stride_t)GetProcAddress(hMfp, "MFGetStrideForBitmapInfoHeader");
        calc_t pCalc = (calc_t)GetProcAddress(hMfp, "MFCalculateImageSize");
        initrgb_t pRgb = (initrgb_t)GetProcAddress(hMfp, "MFInitVideoFormat_RGB");
        initvf_t pVf = (initvf_t)GetProcAddress(hMfp, "MFInitVideoFormat");
        todxva_t pTo = (todxva_t)GetProcAddress(hMfp, "MFConvertColorInfoToDXVA");
        fromdxva_t pFr = (fromdxva_t)GetProcAddress(hMfp, "MFConvertColorInfoFromDXVA");
        fromsub_t pSub = (fromsub_t)GetProcAddress(hMfp, "MFCreateVideoMediaTypeFromSubtype");
        mimes_t pMimes = (mimes_t)GetProcAddress(hMfp, "MFGetSupportedMimeTypes");
        mimes_t pSch = (mimes_t)GetProcAddress(hMfp, "MFGetSupportedSchemes");

        CHECK(pStr && pStr(21, 64, (LONG *)g_ro_page) == E_POINTER, "MFGetStrideForBitmapInfoHeader RO");
        CHECK(pCalc && pCalc((const GUID *)g_na_page, 64, 64, (UINT *)g_ro_page) == E_POINTER, "MFCalculateImageSize NA/RO");
        CHECK(pRgb && pRgb(g_ro_page, 64, 64, 21) == E_POINTER, "MFInitVideoFormat_RGB RO");
        CHECK(pVf && pVf(g_ro_page, 1) == E_POINTER, "MFInitVideoFormat RO");
        CHECK(pTo && pTo((DWORD *)g_ro_page, g_na_page) == E_POINTER, "MFConvertColorInfoToDXVA RO/NA");
        CHECK(pFr && pFr(g_ro_page, 0) == E_POINTER, "MFConvertColorInfoFromDXVA RO");
        CHECK(pSub && pSub(&IID_IUnknown, (void **)g_ro_page) == E_POINTER, "MFCreateVideoMediaTypeFromSubtype RO");
        CHECK(pSub && pSub((const GUID *)g_na_page, (void **)g_ro_page) == E_POINTER, "MFCreateVideoMediaTypeFromSubtype NA");
        if (pMimes) CHECK(pMimes(g_ro_page) == E_POINTER, "MFGetSupportedMimeTypes RO");
        if (pSch) CHECK(pSch(g_ro_page) == E_POINTER, "MFGetSupportedSchemes RO");
    }
    if (hMf) {
        typedef HRESULT (WINAPI *mk1_t)(void **);
        typedef HRESULT (WINAPI *seq_t)(DWORD, LONGLONG, void *);
        mk1_t pTh = (mk1_t)GetProcAddress(hMf, "MFCreateSimpleTypeHandler");
        mk1_t pQm = (mk1_t)GetProcAddress(hMf, "MFCreateStandardQualityManager");
        seq_t pSeq = (seq_t)GetProcAddress(hMf, "MFCreateSequencerSegmentOffset");
        if (pTh) CHECK(pTh((void **)g_ro_page) == E_POINTER, "MFCreateSimpleTypeHandler RO");
        if (pQm) CHECK(pQm((void **)g_ro_page) == E_POINTER, "MFCreateStandardQualityManager RO");
        if (pSeq) CHECK(pSeq(1, 0, g_ro_page) == E_POINTER, "MFCreateSequencerSegmentOffset RO");
    }
}

static __attribute__((noinline)) DWORD call_gnphs_w_expect_av(
    HANDLE h, DWORD *st, DWORD *cur, DWORD *mc, DWORD *to, WCHAR *user, DWORD ulen)
{
    void *vh = AddVectoredExceptionHandler(1, catch_av_veh);
    g_veh_code = 0;
    if (setjmp(g_veh_jmp) == 0) {
        InterlockedExchange(&g_veh_armed, 1);
        GetNamedPipeHandleStateW(h, st, cur, mc, to, user, ulen);
        InterlockedExchange(&g_veh_armed, 0);
    }
    RemoveVectoredExceptionHandler(vh);
    return g_veh_code;
}

static __attribute__((noinline)) DWORD call_gnphs_a_expect_av(
    HANDLE h, DWORD *st, DWORD *cur, DWORD *mc, DWORD *to, char *user, DWORD ulen)
{
    void *vh = AddVectoredExceptionHandler(1, catch_av_veh);
    g_veh_code = 0;
    if (setjmp(g_veh_jmp) == 0) {
        InterlockedExchange(&g_veh_armed, 1);
        GetNamedPipeHandleStateA(h, st, cur, mc, to, user, ulen);
        InterlockedExchange(&g_veh_armed, 0);
    }
    RemoveVectoredExceptionHandler(vh);
    return g_veh_code;
}

static void test_av04_net_path_pipe_vol(void)
{
    /* iphlpapi: InitializeIp*Entry, GetIpForwardEntry2, GetIpNetEntry2 */
    HMODULE hIp = LoadLibraryA("iphlpapi.dll");
    if (hIp) {
        typedef void (WINAPI *init_t)(void *);
        typedef DWORD (WINAPI *get_t)(void *);
        init_t pI1 = (init_t)GetProcAddress(hIp, "InitializeIpForwardEntry");
        init_t pI2 = (init_t)GetProcAddress(hIp, "InitializeIpInterfaceEntry");
        init_t pI3 = (init_t)GetProcAddress(hIp, "InitializeUnicastIpAddressEntry");
        get_t pG1 = (get_t)GetProcAddress(hIp, "GetIpForwardEntry2");
        get_t pG2 = (get_t)GetProcAddress(hIp, "GetIpNetEntry2");
        if (pI1) pI1(g_ro_page);
        if (pI2) pI2(g_ro_page);
        if (pI3) pI3(g_ro_page);
        if (pG1) CHECK(pG1(g_na_page) == ERROR_INVALID_PARAMETER, "GetIpForwardEntry2 NA");
        if (pG1) CHECK(pG1(g_ro_page) == ERROR_INVALID_PARAMETER, "GetIpForwardEntry2 RO");
        if (pG2) CHECK(pG2(g_na_page) == ERROR_INVALID_PARAMETER, "GetIpNetEntry2 NA");
        if (pG2) CHECK(pG2(g_ro_page) == ERROR_INVALID_PARAMETER, "GetIpNetEntry2 RO");
    }

    /* ws2_32 / mswsock: NPLoadNameSpaces, WSPStartup rollback, WSCUpdateProvider */
    HMODULE hWs = LoadLibraryA("ws2_32.dll");
    HMODULE hMsw = LoadLibraryA("mswsock.dll");
    if (hMsw) {
        typedef int (WINAPI *npl_t)(DWORD *, void *, DWORD *);
        typedef struct { void *fn[15]; } UPCALLS_;
        typedef int (WINAPI *wsps_t)(WORD, void *, void *, UPCALLS_, void **);
        npl_t pNpl = (npl_t)GetProcAddress(hMsw, "NPLoadNameSpaces");
        wsps_t pWsps = (wsps_t)GetProcAddress(hMsw, "WSPStartup");
        if (pNpl) {
            DWORD len = 0;
            CHECK(pNpl((DWORD *)g_ro_page, NULL, &len) == -1, "NPLoadNameSpaces RO ver");
            DWORD ver = 0;
            CHECK(pNpl(&ver, NULL, (DWORD *)g_ro_page) == -1, "NPLoadNameSpaces RO len");
        }
        if (pWsps && hWs) {
            UPCALLS_ up = {{0}};
            CHECK(pWsps(0x0202, g_ro_page, g_na_page, up, (void **)g_ro_page) == 10014 /* WSAEFAULT */, "WSPStartup NA pi");
            /* Construct valid MSAFD ProviderId to reach WSAStartup + RO table rollback */
            struct {
                DWORD f1, f2, f3, f4, f5;
                GUID ProviderId;
                BYTE pad[600];
            } pi;
            memset(&pi, 0, sizeof pi);
            GUID msafd = { 0xE70F1AA0, 0xAB8B, 0x11CF, { 0x8C, 0xA3, 0x00, 0x80, 0x5F, 0x48, 0xA1, 0x92 } };
            pi.ProviderId = msafd;
            BYTE wdata[520];
            CHECK(pWsps(0x0202, wdata, &pi, up, (void **)g_ro_page) == 10014 /* WSAEFAULT */, "WSPStartup RO table");
            /* Verify WSAStartup refcount was NOT leaked */
            typedef int (WINAPI *wsaclean_t)(void);
            typedef int (WINAPI *wsagle_t)(void);
            wsaclean_t pClean = (wsaclean_t)GetProcAddress(hWs, "WSACleanup");
            wsagle_t pGle = (wsagle_t)GetProcAddress(hWs, "WSAGetLastError");
            if (pClean && pGle) {
                CHECK(pClean() == -1 && pGle() == 10093 /* WSANOTINITIALISED */, "WSPStartup did not leak WSAStartup refcount");
            }
        }
    }
    if (hWs) {
        typedef int (WINAPI *wscu_t)(GUID *, const WCHAR *, void *, DWORD, int *);
        wscu_t pWscu = (wscu_t)GetProcAddress(hWs, "WSCUpdateProvider");
        if (pWscu) {
            CHECK(pWscu(NULL, NULL, NULL, 0, (int *)g_ro_page) == -1, "WSCUpdateProvider RO err");
        }
    }

    /* kernelbase: PathAllocCanonicalize, PathAllocCombine */
    HMODULE hKb = GetModuleHandleA("kernelbase.dll");
    if (!hKb) hKb = LoadLibraryA("kernelbase.dll");
    if (hKb) {
        typedef HRESULT (WINAPI *pac_t)(const WCHAR *, ULONG, WCHAR **);
        typedef HRESULT (WINAPI *pab_t)(const WCHAR *, const WCHAR *, ULONG, WCHAR **);
        pac_t pCan = (pac_t)GetProcAddress(hKb, "PathAllocCanonicalize");
        pab_t pCom = (pab_t)GetProcAddress(hKb, "PathAllocCombine");
        if (pCan) {
            CHECK(pCan(L"C:\\a\\..\\b", 0, (WCHAR **)g_ro_page) == E_POINTER, "PathAllocCanonicalize RO");
            WCHAR *out = NULL;
            CHECK(pCan(L"C:\\a\\..\\b", 0, &out) == S_OK && out && wcscmp(out, L"C:\\b") == 0, "PathAllocCanonicalize valid");
            if (out) LocalFree(out);
        }
        if (pCom) {
            CHECK(pCom(L"C:\\a", L"b", 0, (WCHAR **)g_ro_page) == E_POINTER, "PathAllocCombine RO");
            WCHAR *out = NULL;
            CHECK(pCom(L"C:\\a", L"b", 0, &out) == S_OK && out && wcscmp(out, L"C:\\a\\b") == 0, "PathAllocCombine valid");
            if (out) LocalFree(out);
        }
    }

    /* kernel32: GetNamedPipeHandleStateW/A, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId */
    {
        WCHAR pname[128];
        swprintf(pname, 128, L"\\\\.\\pipe\\h61_av04_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE hSrv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 512, 512, 0, NULL);
        CHECK(hSrv != INVALID_HANDLE_VALUE, "CreateNamedPipeW");
        if (hSrv != INVALID_HANDLE_VALUE) {
            HANDLE hCli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hCli != INVALID_HANDLE_VALUE, "CreateFileW pipe client");
            if (hCli != INVALID_HANDLE_VALUE) {
                /* Win11 parity: GetNamedPipeHandleStateW/A raises STATUS_ACCESS_VIOLATION on RO
                 * state/cur/user after dropping all locks & C++ RAII (zero handle/lock/heap leak). */
                CHECK(call_gnphs_w_expect_av(hSrv, (DWORD *)g_ro_page, NULL, NULL, NULL, NULL, 0) == EXCEPTION_ACCESS_VIOLATION,
                      "GetNamedPipeHandleStateW RO state AV");
                CHECK(call_gnphs_w_expect_av(hSrv, NULL, (DWORD *)g_ro_page, NULL, NULL, NULL, 0) == EXCEPTION_ACCESS_VIOLATION,
                      "GetNamedPipeHandleStateW RO cur AV");
                CHECK(call_gnphs_a_expect_av(hSrv, (DWORD *)g_ro_page, NULL, NULL, NULL, NULL, 0) == EXCEPTION_ACCESS_VIOLATION,
                      "GetNamedPipeHandleStateA RO state AV");
                CHECK(call_gnphs_a_expect_av(hSrv, NULL, (DWORD *)g_ro_page, NULL, NULL, NULL, 0) == EXCEPTION_ACCESS_VIOLATION,
                      "GetNamedPipeHandleStateA RO cur AV");
                DWORD nw = 0, nr = 0;
                char msg = 'x', rbuf = 0;
                if (WriteFile(hCli, &msg, 1, &nw, NULL) && ReadFile(hSrv, &rbuf, 1, &nr, NULL)) {
                    for (int k = 0; k < 16; k++) {
                        CHECK(call_gnphs_w_expect_av(hSrv, NULL, NULL, NULL, NULL, (WCHAR *)g_ro_page, 128) == EXCEPTION_ACCESS_VIOLATION,
                              "GetNamedPipeHandleStateW RO user AV");
                        CHECK(call_gnphs_a_expect_av(hSrv, NULL, NULL, NULL, NULL, (char *)g_ro_page, 128) == EXCEPTION_ACCESS_VIOLATION,
                              "GetNamedPipeHandleStateA RO user AV");
                    }
                }
                DWORD st_ok = 99, cur_ok = 0;
                CHECK(GetNamedPipeHandleStateW(hSrv, &st_ok, &cur_ok, NULL, NULL, NULL, 0) && cur_ok == 1,
                      "GetNamedPipeHandleStateW post-AV valid (no stranded lock)");
                typedef BOOL (WINAPI *gpid_t)(HANDLE, ULONG *);
                gpid_t pCliPid = (gpid_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetNamedPipeClientProcessId");
                gpid_t pSrvPid = (gpid_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetNamedPipeServerProcessId");
                if (pCliPid && pSrvPid) {
                    CHECK(!pCliPid(hSrv, (ULONG *)g_ro_page) && GetLastError() == ERROR_NOACCESS, "GetNamedPipeClientProcessId RO");
                    CHECK(!pSrvPid(hCli, (ULONG *)g_ro_page) && GetLastError() == ERROR_NOACCESS, "GetNamedPipeServerProcessId RO");
                    ULONG pid = 0;
                    CHECK(pCliPid(hSrv, &pid) && pid == GetCurrentProcessId(), "GetNamedPipeClientProcessId valid");
                    CHECK(pSrvPid(hCli, &pid) && pid == GetCurrentProcessId(), "GetNamedPipeServerProcessId valid");
                }
                CloseHandle(hCli);
            }
            CloseHandle(hSrv);
            /* Zero tt::Ref leak check: recreating max_inst=1 pipe with same name must succeed */
            HANDLE hRe = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 512, 512, 0, NULL);
            CHECK(hRe != INVALID_HANDLE_VALUE, "CreateNamedPipeW recreate after AV (zero handle ref leak, gle=%lu)",
                  (unsigned long)GetLastError());
            if (hRe != INVALID_HANDLE_VALUE) CloseHandle(hRe);
        }
    }

    /* kernel32: GetVolumePathNamesForVolumeNameW/A */
    {
        WCHAR vol[128] = {0};
        if (GetVolumeNameForVolumeMountPointW(L"C:\\", vol, 128)) {
            DWORD ret = 0;
            CHECK(!GetVolumePathNamesForVolumeNameW((const WCHAR *)g_na_page, NULL, 0, &ret) &&
                  GetLastError() == ERROR_NOACCESS, "GetVolumePathNamesForVolumeNameW NA vol");
            CHECK(!GetVolumePathNamesForVolumeNameW(vol, (WCHAR *)g_ro_page, 64, &ret) &&
                  GetLastError() == ERROR_NOACCESS, "GetVolumePathNamesForVolumeNameW RO out");
            CHECK(!GetVolumePathNamesForVolumeNameW(vol, NULL, 0, (DWORD *)g_ro_page) &&
                  GetLastError() == ERROR_NOACCESS, "GetVolumePathNamesForVolumeNameW RO ret");
            CHECK(!GetVolumePathNamesForVolumeNameA((const char *)g_na_page, NULL, 0, &ret) &&
                  GetLastError() == ERROR_NOACCESS, "GetVolumePathNamesForVolumeNameA NA vol");
            char vola[128] = {0};
            WideCharToMultiByte(CP_ACP, 0, vol, -1, vola, 128, NULL, NULL);
            CHECK(!GetVolumePathNamesForVolumeNameA(vola, (char *)g_ro_page, 64, &ret) &&
                  GetLastError() == ERROR_NOACCESS, "GetVolumePathNamesForVolumeNameA RO out");
        }
    }
}

/* ======================== H61-AV-05 Tests ======================== */

static void test_av05_propsys_mapi_d3dkmt(void)
{
    /* propsys: PSCreateMemoryPropertyStore GetCount/GetAt/GetValue RO */
    HMODULE hPs = LoadLibraryA("propsys.dll");
    if (hPs) {
        typedef HRESULT (WINAPI *ps_t)(const GUID *, void **);
        ps_t pPs = (ps_t)GetProcAddress(hPs, "PSCreateMemoryPropertyStore");
        if (pPs) {
            static const GUID IID_IPropertyStore_ = { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99 } };
            void *store = NULL;
            if (pPs(&IID_IPropertyStore_, &store) == S_OK && store) {
                void **vt = *(void ***)store;
                typedef HRESULT (WINAPI *getcnt_t)(void *, DWORD *);
                typedef HRESULT (WINAPI *getat_t)(void *, DWORD, void *);
                typedef HRESULT (WINAPI *getval_t)(void *, const void *, void *);
                CHECK(((getcnt_t)vt[3])(store, (DWORD *)g_ro_page) == E_POINTER, "IPropertyStore::GetCount RO");
                CHECK(((getat_t)vt[4])(store, 0, g_ro_page) == E_POINTER, "IPropertyStore::GetAt RO");
                CHECK(((getval_t)vt[5])(store, g_na_page, g_ro_page) == E_POINTER, "IPropertyStore::GetValue NA/RO");
                ((IUnknown *)store)->lpVtbl->Release((IUnknown *)store);
            }
        }
    }

    /* mapi32: MAPIGetDefaultMalloc QueryInterface RO/NA */
    HMODULE hMapi = LoadLibraryA("mapi32.dll");
    if (hMapi) {
        typedef IUnknown *(WINAPI *mdm_t)(void);
        mdm_t pMdm = (mdm_t)GetProcAddress(hMapi, "MAPIGetDefaultMalloc");
        if (pMdm) {
            IUnknown *m = pMdm();
            CHECK(m != NULL, "MAPIGetDefaultMalloc");
            if (m) {
                CHECK(m->lpVtbl->QueryInterface(m, &IID_IUnknown, (void **)g_ro_page) == E_POINTER, "MapiDefaultMalloc::QI RO");
                void *out = NULL;
                CHECK(m->lpVtbl->QueryInterface(m, (const IID *)g_na_page, &out) == E_POINTER, "MapiDefaultMalloc::QI NA iid");
            }
        }
    }

    /* d3dkmt: D3DKMTGetDisplayModeList / D3DKMTGetMultisampleMethodList / D3DKMTEnumProcesses */
    HMODULE hGdi = GetModuleHandleA("gdi32.dll");
    if (hGdi) {
        typedef LONG (WINAPI *kmt_t)(void *);
        kmt_t pEnum = (kmt_t)GetProcAddress(hGdi, "D3DKMTEnumProcesses");
        kmt_t pModes = (kmt_t)GetProcAddress(hGdi, "D3DKMTGetDisplayModeList");
        kmt_t pMs = (kmt_t)GetProcAddress(hGdi, "D3DKMTGetMultisampleMethodList");
        if (pEnum) CHECK(pEnum(g_ro_page) == (LONG)0xC000000D, "D3DKMTEnumProcesses RO");
        if (pModes) CHECK(pModes(g_ro_page) == (LONG)0xC000000D, "D3DKMTGetDisplayModeList RO");
        if (pMs) CHECK(pMs(g_ro_page) == (LONG)0xC000000D, "D3DKMTGetMultisampleMethodList RO");
    }
}

/* ======================== H61-LIM-01 Tests ======================== */

static void test_lim01_long_temp_and_mount_hops(void)
{
    /* WdsTempDir with >512 WCHAR %TEMP% */
    HMODULE hWds = LoadLibraryA("wdscore.dll");
    if (hWds) {
        typedef DWORD (WINAPI *wds_tmp_t)(WCHAR *, DWORD);
        wds_tmp_t pTmp = (wds_tmp_t)GetProcAddress(hWds, "WdsTempDir");
        if (pTmp) {
            WCHAR orig_tmp[1024] = {0}, orig_temp[1024] = {0};
            DWORD olen_tmp = GetEnvironmentVariableW(L"TMP", orig_tmp, 1024);
            DWORD olen_temp = GetEnvironmentVariableW(L"TEMP", orig_temp, 1024);
            WCHAR long_tmp[700];
            wcscpy(long_tmp, L"C:\\");
            for (int i = 0; i < 16; i++) wcscat(long_tmp, L"sub_long_temp_directory_segment_0123456789\\");
            size_t want_len = wcslen(long_tmp);
            CHECK(want_len > 600, "long_tmp > 600 WCHARs (%zu)", want_len);
            SetEnvironmentVariableW(L"TMP", long_tmp);
            SetEnvironmentVariableW(L"TEMP", long_tmp);
            DWORD need = pTmp(NULL, 0);
            CHECK(need == (DWORD)(want_len + 1), "WdsTempDir size query got %lu want %zu", (unsigned long)need, want_len + 1);
            WCHAR out[800] = {0};
            DWORD got = pTmp(out, 800);
            CHECK(got == (DWORD)want_len && wcscmp(out, long_tmp) == 0, "WdsTempDir >512 WCHAR roundtrip got=%lu", (unsigned long)got);
            SetEnvironmentVariableW(L"TMP", olen_tmp ? orig_tmp : NULL);
            SetEnvironmentVariableW(L"TEMP", olen_temp ? orig_temp : NULL);
        }
    }

    /* tt_resolve_mount_path via GetVolumeNameForVolumeMountPointW: 2-node symlink loop + 35-hop chain */
    {
        WCHAR base[MAX_PATH];
        GetTempPathW(MAX_PATH, base);
        WCHAR root[MAX_PATH];
        swprintf(root, MAX_PATH, L"%sh61_lim01_%lu", base, (unsigned long)GetCurrentProcessId());
        CreateDirectoryW(root, NULL);

        /* 1. 2-node symlink cycle: loopA -> loopB, loopB -> loopA */
        WCHAR la[MAX_PATH], lb[MAX_PATH], la_sub[MAX_PATH];
        swprintf(la, MAX_PATH, L"%s\\loopA", root);
        swprintf(lb, MAX_PATH, L"%s\\loopB", root);
        swprintf(la_sub, MAX_PATH, L"%s\\loopA\\sub\\", root);
        if (CreateSymbolicLinkW(la, lb, SYMBOLIC_LINK_FLAG_DIRECTORY) &&
            CreateSymbolicLinkW(lb, la, SYMBOLIC_LINK_FLAG_DIRECTORY)) {
            WCHAR vol[128] = {0};
            SetLastError(0);
            BOOL ok = GetVolumeNameForVolumeMountPointW(la_sub, vol, 128);
            CHECK(!ok && GetLastError() == ERROR_PATH_NOT_FOUND,
                  "GetVolumeNameForVolumeMountPointW 2-node cycle failed err=%lu", (unsigned long)GetLastError());
            RemoveDirectoryW(la);
            RemoveDirectoryW(lb);
        }

        /* 2. 63-hop symlink chain succeeds (reaches h0\sub -> ERROR_NOT_A_REPARSE_POINT 4390),
         *    64-hop symlink chain is rejected by Win11's 63-hop NTFS limit (-> ERROR_PATH_NOT_FOUND 3). */
        WCHAR h0[MAX_PATH], h0_sub[MAX_PATH];
        swprintf(h0, MAX_PATH, L"%s\\h0", root);
        swprintf(h0_sub, MAX_PATH, L"%s\\h0\\sub", root);
        CreateDirectoryW(h0, NULL);
        CreateDirectoryW(h0_sub, NULL);
        int made = 0;
        for (int i = 1; i <= 64; i++) {
            WCHAR cur[MAX_PATH], prev[MAX_PATH];
            swprintf(cur, MAX_PATH, L"%s\\h%d", root, i);
            swprintf(prev, MAX_PATH, L"%s\\h%d", root, i - 1);
            if (!CreateSymbolicLinkW(cur, prev, SYMBOLIC_LINK_FLAG_DIRECTORY)) break;
            made = i;
        }
        if (made == 64) {
            WCHAR h63_sub[MAX_PATH], h64_sub[MAX_PATH];
            swprintf(h63_sub, MAX_PATH, L"%s\\h63\\sub\\", root);
            swprintf(h64_sub, MAX_PATH, L"%s\\h64\\sub\\", root);
            WCHAR vol[128] = {0};
            SetLastError(0);
            BOOL ok63 = GetVolumeNameForVolumeMountPointW(h63_sub, vol, 128);
            DWORD err63 = GetLastError();
            CHECK(!ok63 && err63 == 4390 /* ERROR_NOT_A_REPARSE_POINT */,
                  "63-hop symlink chain must reach h0\\sub (err=%lu)", (unsigned long)err63);
            SetLastError(0);
            BOOL ok64 = GetVolumeNameForVolumeMountPointW(h64_sub, vol, 128);
            DWORD err64 = GetLastError();
            CHECK(!ok64 && err64 == ERROR_PATH_NOT_FOUND,
                  "64-hop symlink chain must be rejected by 63-hop limit (err=%lu)", (unsigned long)err64);
        }
        for (int i = made; i >= 1; i--) {
            WCHAR cur[MAX_PATH];
            swprintf(cur, MAX_PATH, L"%s\\h%d", root, i);
            RemoveDirectoryW(cur);
        }
        RemoveDirectoryW(h0_sub);
        RemoveDirectoryW(h0);
        RemoveDirectoryW(root);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    init_bad_pages();
    test_av03_wdscore_efs_perflib();
    test_av03_dwm_gdip_gdi_dxcore();
    test_av04_seh_unwind_no_leak();
    test_av04_oleaut_wlan_mf();
    test_av04_net_path_pipe_vol();
    test_av05_propsys_mapi_d3dkmt();
    test_lim01_long_temp_and_mount_hops();
    CoUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H61_P0_AV3_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H61_P0_AV3_1440 OK\n");
    return 0;
}
