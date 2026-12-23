/*
 * gdi_ddi_local_561.c: comprehensive test for Topic 561 — gdi32.dll Wave GDI-3 (74 exports,
 * closing gdi32.dll to 100.0% real / 0 stubs / 0 missing).
 * Exercises all 74 exports (GdiEntry1..12,14..16, GdiDci*, GdiWinWatch*, GdiConvert*,
 * GdiCreateLocal*, GdiGetLocal*, GdiDeleteLocal*, GdiReleaseLocalDC, GdiCleanCacheDC,
 * GdiAssociateObject, SelectBrushLocal, SelectFontLocal, GdiValidateHandle, GdiFixUpHandle,
 * GdiTrackH*, GdiHandleBeingTracked, GdiQueryTable, UMPD sandboxing, GdiBatchLimit,
 * GdiSetLastError, GdiSetAttrs, GdiSetServerAttr, GdiProcessSetup, Gdi32DllInitialize,
 * pstackConnect, ByeByeGDI), real behavior, PAGE_NOACCESS probes, and i386 ESP balance.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ddrawi.h>
#include <dciman.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#if defined(__i386__)
static uintptr_t get_esp(void)
{
    uintptr_t sp;
    __asm__ __volatile__("mov %%esp, %0" : "=r"(sp));
    return sp;
}
#define ESP_BEGIN() do { _sp0 = get_esp(); } while (0)
#define ESP_END(tag) do { \
    uintptr_t _sp1 = get_esp(); \
    CHECK(_sp0 == _sp1, "i386 ESP drift in %s: before=%p after=%p", (tag), (void *)_sp0, (void *)_sp1); \
} while (0)
#else
#define ESP_BEGIN() do {} while (0)
#define ESP_END(tag) do { (void)(tag); } while (0)
#endif

typedef struct _GDI_TABLE_ENTRY_T {
    uint64_t KernelData;
    WORD     ProcessId;
    WORD     Count;
    WORD     Upper;
    BYTE     Type;
    BYTE     Flags;
    uint64_t UserData;
} GDI_TABLE_ENTRY_T;
_Static_assert(sizeof(GDI_TABLE_ENTRY_T) == 24, "GDI_TABLE_ENTRY_T WOW64/x64 size");

static const char *const kAll74Exports[74] = {
    /* Group 1: GdiEntry1..12, 14..16 (15) */
    "GdiEntry1", "GdiEntry2", "GdiEntry3", "GdiEntry4", "GdiEntry5",
    "GdiEntry6", "GdiEntry7", "GdiEntry8", "GdiEntry9", "GdiEntry10",
    "GdiEntry11", "GdiEntry12", "GdiEntry14", "GdiEntry15", "GdiEntry16",
    /* Group 2: DCI + WinWatch (15) */
    "GdiDciBeginAccess", "GdiDciCreateOffscreenSurface", "GdiDciCreateOverlaySurface",
    "GdiDciCreatePrimarySurface", "GdiDciDestroySurface", "GdiDciDrawSurface",
    "GdiDciEndAccess", "GdiDciEnumSurface", "GdiDciInitialize", "GdiDciSetClipList",
    "GdiDciSetDestination", "GdiWinWatchClose", "GdiWinWatchDidStatusChange",
    "GdiWinWatchGetClipList", "GdiWinWatchOpen",
    /* Group 3: Local handle conversion / cache helpers (26) */
    "GdiAssociateObject", "GdiCleanCacheDC", "GdiConvertAndCheckDC",
    "GdiConvertBitmap", "GdiConvertBitmapV5", "GdiConvertBrush", "GdiConvertDC",
    "GdiConvertEnhMetaFile", "GdiConvertFont", "GdiConvertMetaFilePict",
    "GdiConvertPalette", "GdiConvertRegion", "GdiCreateLocalBitmap",
    "GdiCreateLocalBrush", "GdiCreateLocalEnhMetaFile", "GdiCreateLocalFont",
    "GdiCreateLocalMetaFilePict", "GdiCreateLocalPalette", "GdiCreateLocalRegion",
    "GdiDeleteLocalDC", "GdiDeleteLocalObject", "GdiGetLocalBitmap",
    "GdiGetLocalBrush", "GdiGetLocalDC", "GdiGetLocalFont", "GdiReleaseLocalDC",
    /* Group 4: Selection, tracking, UMPD, init & batch/error (18) */
    "ByeByeGDI", "Gdi32DllInitialize", "GdiBatchLimit", "GdiDisableUMPDSandboxing",
    "GdiFixUpHandle", "GdiHandleBeingTracked", "GdiIsUMPDSandboxingEnabled",
    "GdiProcessSetup", "GdiQueryTable", "GdiSetAttrs", "GdiSetLastError",
    "GdiSetServerAttr", "GdiTrackHCreate", "GdiTrackHDelete", "GdiValidateHandle",
    "SelectBrushLocal", "SelectFontLocal", "pstackConnect"
};

static void CALLBACK dummy_dci_enum_cb(LPDCISURFACEINFO info, LPVOID ctx)
{
    (void)info; (void)ctx;
}

static void *gp(HMODULE h, const char *name)
{
    void *p = (void *)GetProcAddress(h, name);
    CHECK(p != NULL, "GetProcAddress(gdi32, %s) returned NULL", name);
    return p;
}

int main(void)
{
#if defined(__i386__)
    uintptr_t _sp0 = 0;
#endif
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    if (!gdi) gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "failed to load gdi32.dll");
    if (!gdi) return 1;

    /* 0. Verify all 74 exports exist */
    for (int i = 0; i < 74; i++) {
        (void)gp(gdi, kAll74Exports[i]);
    }

    /* Allocate a PAGE_NOACCESS page for pointer-probe tests */
    void *noacc = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS failed");

    /* Create a real test window for DdResetVisrgn & GdiWinWatch* */
    WNDCLASSA wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "GdiDdiLocal561Wnd";
    RegisterClassA(&wc);
    HWND hwnd = CreateWindowExA(0, wc.lpszClassName, "GDI3", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                20, 30, 200, 150, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExA failed");

    HDC hdcScreen = CreateDCA("DISPLAY", NULL, NULL, NULL);
    CHECK(hdcScreen != NULL, "CreateDCA(DISPLAY) failed");

    /* ========================================================================
     * 1. DirectDraw Kernel-Mode Thunk Entries (GdiEntry1..12, 14..16)
     * ======================================================================== */
    typedef BOOL (WINAPI *ge1_t)(LPDDRAWI_DIRECTDRAW_GBL, HDC);
    typedef BOOL (WINAPI *ge2_t)(LPDDRAWI_DIRECTDRAW_GBL, LPDDHALINFO, LPDDHAL_DDCALLBACKS,
                                 LPDDHAL_DDSURFACECALLBACKS, LPDDHAL_DDPALETTECALLBACKS,
                                 void *, void *, LPDDHAL_DDEXEBUFCALLBACKS,
                                 LPDDSURFACEDESC, LPDWORD, LPVIDMEM);
    typedef BOOL (WINAPI *ge3_t)(LPDDRAWI_DIRECTDRAW_GBL);
    typedef BOOL (WINAPI *ge4_t)(LPDDRAWI_DDRAWSURFACE_LCL, BOOL);
    typedef BOOL (WINAPI *ge5_t)(LPDDRAWI_DDRAWSURFACE_LCL);
    typedef BOOL (WINAPI *ge6_t)(LPDDRAWI_DDRAWSURFACE_LCL, HWND);
    typedef HDC  (WINAPI *ge7_t)(LPDDRAWI_DDRAWSURFACE_LCL, LPPALETTEENTRY);
    typedef BOOL (WINAPI *ge8_t)(LPDDRAWI_DDRAWSURFACE_LCL);
    typedef HBITMAP (WINAPI *ge9_t)(HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD);
    typedef BOOL (WINAPI *ge10_t)(LPDDRAWI_DIRECTDRAW_GBL, BOOL *);
    typedef BOOL (WINAPI *ge11_t)(LPDDRAWI_DDRAWSURFACE_LCL, LPDDRAWI_DDRAWSURFACE_LCL);
    typedef void (WINAPI *ge12_t)(LPDDRAWI_DDRAWSURFACE_LCL, LPDDRAWI_DDRAWSURFACE_LCL);
    typedef HANDLE (WINAPI *ge14_t)(LPDDRAWI_DIRECTDRAW_LCL, LPDDRAWI_DDRAWSURFACE_LCL, BOOL);
    typedef BOOL (WINAPI *ge15_t)(LPDDRAWI_DIRECTDRAW_LCL, HDC, void *);
    typedef DWORD (WINAPI *ge16_t)(LPDDRAWI_DIRECTDRAW_LCL, LPDDRAWI_DDRAWSURFACE_LCL, LPDDRAWI_DDRAWSURFACE_LCL);

    ge1_t  pGe1  = (ge1_t)gp(gdi, "GdiEntry1");
    ge2_t  pGe2  = (ge2_t)gp(gdi, "GdiEntry2");
    ge3_t  pGe3  = (ge3_t)gp(gdi, "GdiEntry3");
    ge4_t  pGe4  = (ge4_t)gp(gdi, "GdiEntry4");
    ge5_t  pGe5  = (ge5_t)gp(gdi, "GdiEntry5");
    ge6_t  pGe6  = (ge6_t)gp(gdi, "GdiEntry6");
    ge7_t  pGe7  = (ge7_t)gp(gdi, "GdiEntry7");
    ge8_t  pGe8  = (ge8_t)gp(gdi, "GdiEntry8");
    ge9_t  pGe9  = (ge9_t)gp(gdi, "GdiEntry9");
    ge10_t pGe10 = (ge10_t)gp(gdi, "GdiEntry10");
    ge11_t pGe11 = (ge11_t)gp(gdi, "GdiEntry11");
    ge12_t pGe12 = (ge12_t)gp(gdi, "GdiEntry12");
    ge14_t pGe14 = (ge14_t)gp(gdi, "GdiEntry14");
    ge15_t pGe15 = (ge15_t)gp(gdi, "GdiEntry15");
    ge16_t pGe16 = (ge16_t)gp(gdi, "GdiEntry16");

    DDRAWI_DIRECTDRAW_GBL ddGbl;
    memset(&ddGbl, 0, sizeof ddGbl);
    DDRAWI_DIRECTDRAW_LCL ddLcl;
    memset(&ddLcl, 0, sizeof ddLcl);
    ddLcl.lpGbl = &ddGbl;

    ESP_BEGIN();
    CHECK(!pGe1((LPDDRAWI_DIRECTDRAW_GBL)noacc, hdcScreen), "GdiEntry1 PAGE_NOACCESS should fail");
    CHECK(pGe1(&ddGbl, hdcScreen), "GdiEntry1 create failed (err=%lu)", GetLastError());
    ESP_END("GdiEntry1");
    CHECK(ddGbl.hDD != 0, "GdiEntry1 did not populate hDD");
    ddLcl.hDD = ddGbl.hDD;

    DDHALINFO halInfo;
    DDHAL_DDCALLBACKS ddCb;
    DDHAL_DDSURFACECALLBACKS surfCb;
    DDHAL_DDPALETTECALLBACKS palCb;
    DDHAL_DDEXEBUFCALLBACKS exeCb;
    memset(&halInfo, 0, sizeof halInfo);
    memset(&ddCb, 0, sizeof ddCb);
    memset(&surfCb, 0, sizeof surfCb);
    memset(&palCb, 0, sizeof palCb);
    memset(&exeCb, 0, sizeof exeCb);

    ESP_BEGIN();
    CHECK(!pGe2(&ddGbl, (LPDDHALINFO)noacc, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL),
          "GdiEntry2 PAGE_NOACCESS should fail");
    /* M1 regression: place exact sizeof(VIDMEM) (40B x64 / 24B i386) right before a PAGE_NOACCESS guard page */
    {
        BYTE *guardPair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        DWORD oldProt = 0;
        CHECK(guardPair != NULL && VirtualProtect(guardPair + 4096, 4096, PAGE_NOACCESS, &oldProt),
              "guardPair VirtualAlloc/Protect");
        if (guardPair) {
            LPVIDMEM pvmExact = (LPVIDMEM)(guardPair + 4096 - sizeof(VIDMEM));
            CHECK(pGe2(&ddGbl, &halInfo, &ddCb, &surfCb, &palCb, NULL, NULL, &exeCb, NULL, NULL, pvmExact),
                  "GdiEntry2 with exact VIDMEM at guard boundary failed (err=%lu)", GetLastError());
            VirtualFree(guardPair, 0, MEM_RELEASE);
        }
    }
    ESP_END("GdiEntry2");
    CHECK(halInfo.dwSize == sizeof(DDHALINFO), "GdiEntry2 halInfo.dwSize=%lu", halInfo.dwSize);
    CHECK(halInfo.vmiData.dwDisplayWidth > 0 && halInfo.vmiData.dwDisplayHeight > 0, "GdiEntry2 display dims");
    CHECK(halInfo.ddCaps.dwSize == sizeof(DDCORECAPS), "GdiEntry2 ddCaps.dwSize=%lu", halInfo.ddCaps.dwSize);
    CHECK((halInfo.ddCaps.dwCaps & 0x88000000u) == 0x80000000u /* DDCAPS_CANBLTSYSMEM, not BANKSWITCHED (CONST-103) */,
          "GdiEntry2 ddCaps.dwCaps=%08lx", halInfo.ddCaps.dwCaps);
    CHECK(ddCb.dwSize == sizeof(DDHAL_DDCALLBACKS), "GdiEntry2 ddCb.dwSize");

    BOOL newMode = TRUE;
    ESP_BEGIN();
    CHECK(!pGe10(&ddGbl, (BOOL *)noacc), "GdiEntry10 PAGE_NOACCESS should fail");
    CHECK(pGe10(&ddGbl, &newMode), "GdiEntry10 reenable failed");
    ESP_END("GdiEntry10");
    CHECK(newMode == FALSE, "GdiEntry10 unexpected mode change");

    DDRAWI_DDRAWSURFACE_GBL sGbl1, sGbl2;
    DDRAWI_DDRAWSURFACE_MORE sMore1, sMore2;
    DDRAWI_DDRAWSURFACE_LCL sLcl1, sLcl2;
    memset(&sGbl1, 0, sizeof sGbl1); memset(&sGbl2, 0, sizeof sGbl2);
    memset(&sMore1, 0, sizeof sMore1); memset(&sMore2, 0, sizeof sMore2);
    memset(&sLcl1, 0, sizeof sLcl1); memset(&sLcl2, 0, sizeof sLcl2);
    sGbl1.lpDD = &ddGbl; sGbl1.wWidth = 64; sGbl1.wHeight = 48; sGbl1.ddpfSurface.dwRGBBitCount = 32;
    sGbl2.lpDD = &ddGbl; sGbl2.wWidth = 32; sGbl2.wHeight = 32; sGbl2.ddpfSurface.dwRGBBitCount = 32;
    sMore1.lpDD_lcl = &ddLcl; sMore1.dwSurfaceHandle = 0x1111;
    sMore2.lpDD_lcl = &ddLcl; sMore2.dwSurfaceHandle = 0x2222;
    sLcl1.lpGbl = &sGbl1; sLcl1.lpSurfMore = &sMore1;
    sLcl2.lpGbl = &sGbl2; sLcl2.lpSurfMore = &sMore2;

    ESP_BEGIN();
    CHECK(!pGe4((LPDDRAWI_DDRAWSURFACE_LCL)noacc, TRUE), "GdiEntry4 PAGE_NOACCESS should fail");
    CHECK(pGe4(&sLcl1, TRUE), "GdiEntry4 surface 1 failed");
    CHECK(pGe4(&sLcl2, FALSE), "GdiEntry4 surface 2 failed");
    ESP_END("GdiEntry4");
    CHECK(sLcl1.hDDSurface != 0 && sLcl2.hDDSurface != 0 && sLcl1.hDDSurface != sLcl2.hDDSurface,
          "GdiEntry4 surface handles invalid");

    ESP_BEGIN();
    CHECK(pGe6(&sLcl1, hwnd), "GdiEntry6 valid hwnd failed");
    CHECK(!pGe6(&sLcl1, (HWND)(uintptr_t)0xDEADBEEF), "GdiEntry6 invalid hwnd should fail");
    ESP_END("GdiEntry6");

    ESP_BEGIN();
    HDC surfDc = pGe7(&sLcl1, NULL);
    CHECK(surfDc != NULL, "GdiEntry7 DdGetDC failed (err=%lu)", GetLastError());
    CHECK((sLcl1.dwFlags & DDRAWISURF_HASDC) != 0 && sLcl1.hDC == (ULONG_PTR)surfDc, "GdiEntry7 flags/hDC");
    CHECK(pGe7(&sLcl1, NULL) == NULL, "GdiEntry7 double GetDC should fail with BUSY");
    CHECK(pGe7(&sLcl2, (LPPALETTEENTRY)noacc) == NULL, "GdiEntry7 PAGE_NOACCESS palette should fail");
    ESP_END("GdiEntry7");

    if (surfDc) {
        SetPixel(surfDc, 5, 5, RGB(0x12, 0x34, 0x56));
        COLORREF px = GetPixel(surfDc, 5, 5);
        CHECK(px == RGB(0x12, 0x34, 0x56), "GdiEntry7 DC pixel roundtrip got 0x%08lx", (unsigned long)px);
    }

    ESP_BEGIN();
    CHECK(pGe8(&sLcl1), "GdiEntry8 DdReleaseDC failed");
    CHECK(!pGe8(&sLcl1), "GdiEntry8 double ReleaseDC should fail");
    ESP_END("GdiEntry8");
    CHECK((sLcl1.dwFlags & DDRAWISURF_HASDC) == 0 && sLcl1.hDC == 0, "GdiEntry8 cleared hDC/flags");

    ESP_BEGIN();
    CHECK(pGe11(&sLcl1, &sLcl2), "GdiEntry11 DdAttachSurface failed");
    CHECK(!pGe11(&sLcl1, &sLcl1), "GdiEntry11 self-attach should fail");
    ESP_END("GdiEntry11");

    ESP_BEGIN();
    pGe12(&sLcl1, &sLcl2);
    ESP_END("GdiEntry12");

    ESP_BEGIN();
    HANDLE dxH = pGe14(&ddLcl, &sLcl1, FALSE);
    CHECK(dxH != NULL, "GdiEntry14 acquire surface handle failed");
    CHECK(pGe14(&ddLcl, &sLcl1, TRUE) == NULL, "GdiEntry14 release should return NULL");
    HANDLE dxDd = pGe14(&ddLcl, NULL, FALSE);
    CHECK(dxDd != NULL, "GdiEntry14 acquire dd handle failed");
    ESP_END("GdiEntry14");

    WORD ramp[3 * 256];
    for (int c = 0; c < 3; c++)
        for (int i = 0; i < 256; i++)
            ramp[c * 256 + i] = (WORD)(i * 257);
    ESP_BEGIN();
    CHECK(!pGe15(NULL, NULL, ramp), "GdiEntry15(NULL, NULL, ramp) should fail");
    CHECK(pGe15(&ddLcl, hdcScreen, ramp), "GdiEntry15 identity gamma ramp failed");
    ramp[10] = 0xFFFF;
    CHECK(!pGe15(&ddLcl, hdcScreen, ramp), "GdiEntry15 non-identity ramp should fail");
    CHECK(!pGe15(&ddLcl, hdcScreen, noacc), "GdiEntry15 PAGE_NOACCESS ramp should fail");
    ESP_END("GdiEntry15");

    ESP_BEGIN();
    CHECK(pGe16(&ddLcl, &sLcl1, &sLcl2) != 0, "GdiEntry16 swap failed");
    ESP_END("GdiEntry16");
    CHECK(sMore1.dwSurfaceHandle == 0x2222 && sMore2.dwSurfaceHandle == 0x1111,
          "GdiEntry16 did not swap dwSurfaceHandle (0x%lx, 0x%lx)", sMore1.dwSurfaceHandle, sMore2.dwSurfaceHandle);

    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof bmi);
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 8;
    bmi.bmiHeader.biHeight = -8;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void *dibBits = NULL;
    ESP_BEGIN();
    CHECK(pGe9(hdcScreen, (const BITMAPINFO *)noacc, DIB_RGB_COLORS, &dibBits, NULL, 0) == NULL,
          "GdiEntry9 PAGE_NOACCESS pbmi should fail");
    CHECK(pGe9(hdcScreen, &bmi, DIB_RGB_COLORS, (void **)noacc, NULL, 0) == NULL,
          "GdiEntry9 PAGE_NOACCESS ppvBits should fail");
    HBITMAP hDib = pGe9(hdcScreen, &bmi, DIB_RGB_COLORS, &dibBits, NULL, 0);
    ESP_END("GdiEntry9");
    CHECK(hDib != NULL && dibBits != NULL, "GdiEntry9 DdCreateDIBSection failed");
    if (hDib) {
        ((DWORD *)dibBits)[0] = 0x00AABBCC;
        CHECK(((DWORD *)dibBits)[0] == 0x00AABBCC, "GdiEntry9 DIB pixel write");
        DeleteObject(hDib);
    }

    ESP_BEGIN();
    CHECK(pGe5(&sLcl1), "GdiEntry5 delete surf 1 failed");
    CHECK(pGe5(&sLcl2), "GdiEntry5 delete surf 2 failed");
    CHECK(!pGe5(&sLcl1), "GdiEntry5 double delete should fail");
    ESP_END("GdiEntry5");

    ESP_BEGIN();
    CHECK(pGe3(&ddGbl), "GdiEntry3 delete dd failed");
    CHECK(!pGe3(&ddGbl), "GdiEntry3 double delete should fail");
    ESP_END("GdiEntry3");

    /* ========================================================================
     * 2. DCI Surface & WinWatch Legacy APIs (15 exports)
     * ======================================================================== */
    typedef BOOL (WINAPI *dci_init_t)(HDC);
    typedef int  (WINAPI *dci_prim_t)(HDC, LPDCISURFACEINFO *);
    typedef int  (WINAPI *dci_off_t)(HDC, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, LPDCIOFFSCREEN *);
    typedef int  (WINAPI *dci_ovr_t)(HDC, LPVOID, LPDCIOVERLAY *);
    typedef void (WINAPI *dci_dest_t)(LPDCISURFACEINFO);
    typedef int  (WINAPI *dci_beg_t)(LPDCISURFACEINFO, int, int, int, int);
    typedef void (WINAPI *dci_end_t)(LPDCISURFACEINFO);
    typedef int  (WINAPI *dci_draw_t)(LPDCIOFFSCREEN);
    typedef int  (WINAPI *dci_enum_t)(HDC, LPRECT, LPRECT, LPVOID, LPVOID);
    typedef int  (WINAPI *dci_clip_t)(LPDCIOFFSCREEN, LPRGNDATA);
    typedef int  (WINAPI *dci_dst_t)(LPDCIOFFSCREEN, LPRECT, LPRECT);
    typedef HANDLE (WINAPI *ww_open_t)(HWND);
    typedef void   (WINAPI *ww_close_t)(HANDLE);
    typedef BOOL   (WINAPI *ww_chg_t)(HANDLE);
    typedef UINT   (WINAPI *ww_clip_t)(HANDLE, LPRECT, UINT, LPRGNDATA);

    dci_init_t pDciInit = (dci_init_t)gp(gdi, "GdiDciInitialize");
    dci_prim_t pDciPrim = (dci_prim_t)gp(gdi, "GdiDciCreatePrimarySurface");
    dci_off_t  pDciOff  = (dci_off_t)gp(gdi, "GdiDciCreateOffscreenSurface");
    dci_ovr_t  pDciOvr  = (dci_ovr_t)gp(gdi, "GdiDciCreateOverlaySurface");
    dci_dest_t pDciDest = (dci_dest_t)gp(gdi, "GdiDciDestroySurface");
    dci_beg_t  pDciBeg  = (dci_beg_t)gp(gdi, "GdiDciBeginAccess");
    dci_end_t  pDciEnd  = (dci_end_t)gp(gdi, "GdiDciEndAccess");
    dci_draw_t pDciDraw = (dci_draw_t)gp(gdi, "GdiDciDrawSurface");
    dci_enum_t pDciEnum = (dci_enum_t)gp(gdi, "GdiDciEnumSurface");
    dci_clip_t pDciClip = (dci_clip_t)gp(gdi, "GdiDciSetClipList");
    dci_dst_t  pDciDst  = (dci_dst_t)gp(gdi, "GdiDciSetDestination");
    ww_open_t  pWwOpen  = (ww_open_t)gp(gdi, "GdiWinWatchOpen");
    ww_close_t pWwClose = (ww_close_t)gp(gdi, "GdiWinWatchClose");
    ww_chg_t   pWwChg   = (ww_chg_t)gp(gdi, "GdiWinWatchDidStatusChange");
    ww_clip_t  pWwClip  = (ww_clip_t)gp(gdi, "GdiWinWatchGetClipList");

    ESP_BEGIN();
    CHECK(pDciInit(hdcScreen), "GdiDciInitialize failed");
    CHECK(!pDciInit(NULL), "GdiDciInitialize(NULL) should fail");
    ESP_END("GdiDciInitialize");

    LPDCISURFACEINFO pSurf = (LPDCISURFACEINFO)(uintptr_t)0x1234;
    ESP_BEGIN();
    CHECK(pDciPrim(hdcScreen, &pSurf) == DCI_FAIL_UNSUPPORTED && pSurf == NULL, "GdiDciCreatePrimarySurface");
    CHECK(pDciPrim(hdcScreen, (LPDCISURFACEINFO *)noacc) == DCI_FAIL_GENERIC, "GdiDciCreatePrimarySurface noacc");
    ESP_END("GdiDciCreatePrimarySurface");

    LPDCIOFFSCREEN pOff = NULL;
    ESP_BEGIN();
    CHECK(pDciOff(hdcScreen, BI_RGB, 0, 0, 0, 64, 64, 0, 32, &pOff) == DCI_FAIL_UNSUPPORTED, "GdiDciCreateOffscreenSurface");
    CHECK(pDciOff(hdcScreen, BI_RGB, 0, 0, 0, 0, 64, 0, 32, &pOff) == DCI_ERR_INVALIDRECT, "GdiDciCreateOffscreenSurface 0w");
    CHECK(pDciOff(hdcScreen, BI_RGB, 0, 0, 0, 64, 64, 0, 13, &pOff) == DCI_ERR_UNSUPPORTEDFORMAT, "GdiDciCreateOffscreenSurface bad bpp");
    ESP_END("GdiDciCreateOffscreenSurface");

    LPDCIOVERLAY pOvr = NULL;
    ESP_BEGIN();
    CHECK(pDciOvr(hdcScreen, NULL, &pOvr) == DCI_FAIL_UNSUPPORTED, "GdiDciCreateOverlaySurface");
    CHECK(pDciOvr(hdcScreen, noacc, &pOvr) == DCI_FAIL_GENERIC, "GdiDciCreateOverlaySurface noacc");
    ESP_END("GdiDciCreateOverlaySurface");

    DCIOFFSCREEN fakeDci;
    memset(&fakeDci, 0, sizeof fakeDci);
    fakeDci.dciInfo.dwSize = sizeof(DCISURFACEINFO);
    RECT rcValid = { 0, 0, 32, 32 };
    RECT rcBad = { 40, 40, 10, 10 };
    RGNDATAHEADER rdh;
    memset(&rdh, 0, sizeof rdh);
    rdh.dwSize = sizeof(RGNDATAHEADER);
    rdh.iType = RDH_RECTANGLES;

    ESP_BEGIN();
    CHECK(pDciBeg(&fakeDci.dciInfo, 0, 0, 16, 16) == DCI_FAIL_UNSUPPORTED, "GdiDciBeginAccess");
    CHECK(pDciBeg(&fakeDci.dciInfo, 0, 0, 0, 16) == DCI_ERR_INVALIDRECT, "GdiDciBeginAccess 0dx");
    CHECK(pDciBeg((LPDCISURFACEINFO)noacc, 0, 0, 16, 16) == DCI_FAIL_GENERIC, "GdiDciBeginAccess noacc");
    ESP_END("GdiDciBeginAccess");

    ESP_BEGIN();
    pDciEnd(&fakeDci.dciInfo);
    pDciEnd((LPDCISURFACEINFO)noacc);
    ESP_END("GdiDciEndAccess");

    ESP_BEGIN();
    pDciDest(&fakeDci.dciInfo);
    pDciDest((LPDCISURFACEINFO)noacc);
    ESP_END("GdiDciDestroySurface");

    ESP_BEGIN();
    CHECK(pDciDraw(&fakeDci) == DCI_FAIL_UNSUPPORTED, "GdiDciDrawSurface");
    CHECK(pDciDraw((LPDCIOFFSCREEN)noacc) == DCI_FAIL_GENERIC, "GdiDciDrawSurface noacc");
    ESP_END("GdiDciDrawSurface");

    ESP_BEGIN();
    CHECK(pDciEnum(hdcScreen, &rcValid, &rcValid, (LPVOID)dummy_dci_enum_cb, NULL) == DCI_OK, "GdiDciEnumSurface");
    CHECK(pDciEnum(hdcScreen, &rcBad, &rcValid, (LPVOID)dummy_dci_enum_cb, NULL) == DCI_ERR_INVALIDRECT, "GdiDciEnumSurface bad rect");
    CHECK(pDciEnum(hdcScreen, (LPRECT)noacc, &rcValid, (LPVOID)dummy_dci_enum_cb, NULL) == DCI_FAIL_GENERIC, "GdiDciEnumSurface noacc");
    ESP_END("GdiDciEnumSurface");

    ESP_BEGIN();
    CHECK(pDciClip(&fakeDci, (LPRGNDATA)&rdh) == DCI_FAIL_UNSUPPORTED, "GdiDciSetClipList");
    CHECK(pDciClip(&fakeDci, (LPRGNDATA)noacc) == DCI_ERR_INVALIDCLIPLIST, "GdiDciSetClipList noacc");
    ESP_END("GdiDciSetClipList");

    ESP_BEGIN();
    CHECK(pDciDst(&fakeDci, &rcValid, &rcValid) == DCI_FAIL_UNSUPPORTED, "GdiDciSetDestination");
    CHECK(pDciDst(&fakeDci, &rcBad, &rcValid) == DCI_ERR_INVALIDRECT, "GdiDciSetDestination bad rect");
    CHECK(pDciDst(&fakeDci, (LPRECT)noacc, &rcValid) == DCI_FAIL_GENERIC, "GdiDciSetDestination noacc");
    ESP_END("GdiDciSetDestination");

    ESP_BEGIN();
    HANDLE hWW = pWwOpen(hwnd);
    CHECK(hWW != NULL, "GdiWinWatchOpen failed");
    CHECK(pWwOpen((HWND)(uintptr_t)0xDEADBEEF) == NULL, "GdiWinWatchOpen bad hwnd should fail");
    ESP_END("GdiWinWatchOpen");

    ESP_BEGIN();
    CHECK(!pWwChg(hWW), "GdiWinWatchDidStatusChange should be FALSE initially");
    MoveWindow(hwnd, 40, 50, 220, 160, FALSE);
    CHECK(pWwChg(hWW), "GdiWinWatchDidStatusChange should be TRUE after MoveWindow");
    CHECK(!pWwChg(hWW), "GdiWinWatchDidStatusChange should reset to FALSE");
    ESP_END("GdiWinWatchDidStatusChange");

    BYTE rgnBuf[128];
    memset(rgnBuf, 0xAA, sizeof rgnBuf);
    ESP_BEGIN();
    UINT needRgn = pWwClip(hWW, NULL, 0, NULL);
    CHECK(needRgn == sizeof(RGNDATAHEADER) + sizeof(RECT), "GdiWinWatchGetClipList size=%u", needRgn);
    /* M3 regression: short buffer (0 < size < need) returns required size 'need' and sets ERROR_INSUFFICIENT_BUFFER */
    SetLastError(0);
    UINT shortRet = pWwClip(hWW, NULL, 16, (LPRGNDATA)rgnBuf);
    CHECK(shortRet == needRgn && GetLastError() == ERROR_INSUFFICIENT_BUFFER && rgnBuf[0] == 0xAA,
          "GdiWinWatchGetClipList short buf ret=%u need=%u err=%lu", shortRet, needRgn, GetLastError());
    CHECK(pWwClip(hWW, NULL, needRgn, (LPRGNDATA)noacc) == 0, "GdiWinWatchGetClipList noacc should fail");
    UINT gotRgn = pWwClip(hWW, NULL, sizeof rgnBuf, (LPRGNDATA)rgnBuf);
    ESP_END("GdiWinWatchGetClipList");
    CHECK(gotRgn == needRgn, "GdiWinWatchGetClipList got=%u need=%u", gotRgn, needRgn);
    if (gotRgn >= sizeof(RGNDATAHEADER)) {
        RGNDATAHEADER *rh = (RGNDATAHEADER *)rgnBuf;
        CHECK(rh->dwSize == sizeof(RGNDATAHEADER) && rh->iType == RDH_RECTANGLES && rh->nCount == 1,
              "GdiWinWatchGetClipList header invalid");
    }

    ESP_BEGIN();
    pWwClose(hWW);
    CHECK(!pWwChg(hWW), "GdiWinWatchDidStatusChange after close should be FALSE");
    ESP_END("GdiWinWatchClose");

    /* ========================================================================
     * 3. Client-Side Local Handle Conversion / Cache Helpers (26 exports)
     * ======================================================================== */
    typedef HGDIOBJ (WINAPI *h1_t)(HGDIOBJ);
    typedef HDC     (WINAPI *dc1_t)(HDC);
    typedef HANDLE  (WINAPI *mfp_t)(HANDLE);
    typedef HANDLE  (WINAPI *convv5_t)(const void *, DWORD, HANDLE, DWORD);
    typedef BOOL    (WINAPI *b_dc_t)(HDC);
    typedef BOOL    (WINAPI *b_obj_t)(HGDIOBJ);
    typedef BOOL    (WINAPI *assoc_t)(HGDIOBJ, ULONG_PTR);

    h1_t     pConvBm    = (h1_t)gp(gdi, "GdiConvertBitmap");
    h1_t     pConvBr    = (h1_t)gp(gdi, "GdiConvertBrush");
    dc1_t    pConvDc    = (dc1_t)gp(gdi, "GdiConvertDC");
    dc1_t    pConvChkDc = (dc1_t)gp(gdi, "GdiConvertAndCheckDC");
    h1_t     pConvFont  = (h1_t)gp(gdi, "GdiConvertFont");
    h1_t     pConvPal   = (h1_t)gp(gdi, "GdiConvertPalette");
    h1_t     pConvRgn   = (h1_t)gp(gdi, "GdiConvertRegion");
    h1_t     pConvEmf   = (h1_t)gp(gdi, "GdiConvertEnhMetaFile");
    mfp_t    pConvMfp   = (mfp_t)gp(gdi, "GdiConvertMetaFilePict");
    convv5_t pConvV5    = (convv5_t)gp(gdi, "GdiConvertBitmapV5");
    h1_t     pCrBm      = (h1_t)gp(gdi, "GdiCreateLocalBitmap");
    h1_t     pCrBr      = (h1_t)gp(gdi, "GdiCreateLocalBrush");
    h1_t     pCrFont    = (h1_t)gp(gdi, "GdiCreateLocalFont");
    h1_t     pCrPal     = (h1_t)gp(gdi, "GdiCreateLocalPalette");
    h1_t     pCrRgn     = (h1_t)gp(gdi, "GdiCreateLocalRegion");
    h1_t     pCrEmf     = (h1_t)gp(gdi, "GdiCreateLocalEnhMetaFile");
    mfp_t    pCrMfp     = (mfp_t)gp(gdi, "GdiCreateLocalMetaFilePict");
    h1_t     pGetBm     = (h1_t)gp(gdi, "GdiGetLocalBitmap");
    h1_t     pGetBr     = (h1_t)gp(gdi, "GdiGetLocalBrush");
    dc1_t    pGetDc     = (dc1_t)gp(gdi, "GdiGetLocalDC");
    h1_t     pGetFont   = (h1_t)gp(gdi, "GdiGetLocalFont");
    b_dc_t   pDelDc     = (b_dc_t)gp(gdi, "GdiDeleteLocalDC");
    b_obj_t  pDelObj    = (b_obj_t)gp(gdi, "GdiDeleteLocalObject");
    b_dc_t   pRelDc     = (b_dc_t)gp(gdi, "GdiReleaseLocalDC");
    b_dc_t   pCleanDc   = (b_dc_t)gp(gdi, "GdiCleanCacheDC");
    assoc_t  pAssoc     = (assoc_t)gp(gdi, "GdiAssociateObject");

    HDC memDc = CreateCompatibleDC(hdcScreen);
    HBITMAP locBm = (HBITMAP)pCrBm(NULL);
    HBRUSH locBr = (HBRUSH)pCrBr(NULL);
    HFONT locFont = (HFONT)pCrFont(NULL);
    HPALETTE locPal = (HPALETTE)pCrPal(NULL);
    HRGN locRgn = (HRGN)pCrRgn(NULL);
    CHECK(memDc && locBm && locBr && locFont && locPal && locRgn, "GdiCreateLocal*(NULL) failed");

    HDC emfDc = CreateEnhMetaFileA(hdcScreen, NULL, NULL, NULL);
    Rectangle(emfDc, 0, 0, 10, 10);
    HENHMETAFILE hemf = CloseEnhMetaFile(emfDc);
    CHECK(hemf != NULL, "CloseEnhMetaFile failed");

    HDC wmfDc = CreateMetaFileA(NULL);
    Rectangle(wmfDc, 0, 0, 10, 10);
    HMETAFILE hwmf = CloseMetaFile(wmfDc);
    CHECK(hwmf != NULL, "CloseMetaFile failed");

    ESP_BEGIN();
    CHECK(pConvBm(locBm) == locBm && pConvBm(locBr) == NULL, "GdiConvertBitmap");
    CHECK(pConvBr(locBr) == locBr && pConvBr(locBm) == NULL, "GdiConvertBrush");
    CHECK(pConvDc(memDc) == memDc && pConvDc((HDC)locBm) == NULL, "GdiConvertDC");
    CHECK(pConvChkDc(memDc) == memDc && pConvChkDc(NULL) == NULL, "GdiConvertAndCheckDC");
    CHECK(pConvFont(locFont) == locFont && pConvFont(locBr) == NULL, "GdiConvertFont");
    CHECK(pConvPal(locPal) == locPal && pConvPal(locBr) == NULL, "GdiConvertPalette");
    CHECK(pConvRgn(locRgn) == locRgn && pConvRgn(locBr) == NULL, "GdiConvertRegion");
    CHECK(pConvEmf(hemf) == hemf && pConvEmf(locBr) == NULL, "GdiConvertEnhMetaFile");
    CHECK(pConvMfp(hwmf) == hwmf && pConvMfp(locBr) == NULL, "GdiConvertMetaFilePict");
    CHECK(pGetBm(locBm) == locBm && pGetBr(locBr) == locBr &&
          pGetDc(memDc) == memDc && pGetFont(locFont) == locFont, "GdiGetLocal*");
    CHECK(pAssoc(locBm, 0xCAFEBABE) && pAssoc(locBm, 0) && !pAssoc(NULL, 1), "GdiAssociateObject");
    CHECK(pCleanDc(memDc) && !pCleanDc(NULL), "GdiCleanCacheDC");
    CHECK(pRelDc(memDc) && !pRelDc(NULL), "GdiReleaseLocalDC");
    ESP_END("GdiConvert+GetLocal+Cache");

    ESP_BEGIN();
    HENHMETAFILE hemf2 = (HENHMETAFILE)pCrEmf(hemf);
    CHECK(hemf2 != NULL && hemf2 != hemf, "GdiCreateLocalEnhMetaFile failed");
    if (hemf2) DeleteEnhMetaFile(hemf2);
    HGLOBAL hMfp = (HGLOBAL)pCrMfp(hwmf);
    CHECK(hMfp != NULL, "GdiCreateLocalMetaFilePict failed");
    if (hMfp) {
        CHECK(pConvMfp(hMfp) == hMfp, "GdiConvertMetaFilePict on HGLOBAL failed");
        METAFILEPICT *pMfp = (METAFILEPICT *)GlobalLock(hMfp);
        CHECK(pMfp != NULL && pMfp->hMF != NULL, "METAFILEPICT content");
        if (pMfp && pMfp->hMF) DeleteMetaFile(pMfp->hMF);
        GlobalUnlock(hMfp);
        GlobalFree(hMfp);
    }
    ESP_END("GdiCreateLocalMeta");

    /* GdiConvertBitmapV5: CF_DIB, CF_DIBV5, CF_BITMAP, MS15-072 overflow & PAGE_NOACCESS */
    struct {
        BITMAPV5HEADER hdr;
        DWORD pixels[4 * 4];
    } v5;
    memset(&v5, 0, sizeof v5);
    v5.hdr.bV5Size = sizeof(BITMAPV5HEADER);
    v5.hdr.bV5Width = 4;
    v5.hdr.bV5Height = -4;
    v5.hdr.bV5Planes = 1;
    v5.hdr.bV5BitCount = 32;
    v5.hdr.bV5Compression = BI_RGB;
    v5.hdr.bV5SizeImage = sizeof(v5.pixels);
    v5.hdr.bV5CSType = 0x73524742u;
    for (int i = 0; i < 16; i++) v5.pixels[i] = 0x00112200u + (DWORD)i;

    ESP_BEGIN();
    CHECK(pConvV5(noacc, sizeof v5, NULL, CF_DIB) == NULL, "GdiConvertBitmapV5 noacc should fail");
    HGLOBAL hDibOut = (HGLOBAL)pConvV5(&v5, sizeof v5, NULL, CF_DIB);
    CHECK(hDibOut != NULL, "GdiConvertBitmapV5(CF_DIB) failed");
    if (hDibOut) {
        BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)GlobalLock(hDibOut);
        CHECK(bih != NULL && bih->biSize == 40 && bih->biWidth == 4 && bih->biHeight == -4,
              "CF_DIB converted header invalid");
        if (bih) {
            DWORD *px = (DWORD *)((BYTE *)bih + 40);
            CHECK(px[0] == 0x00112200u && px[15] == 0x0011220Fu, "CF_DIB pixel mismatch");
        }
        GlobalUnlock(hDibOut);
        GlobalFree(hDibOut);
    }
    v5.hdr.bV5ProfileData = 0x1234;
    v5.hdr.bV5ProfileSize = 0x5678;
    HGLOBAL hV5Out = (HGLOBAL)pConvV5(&v5, sizeof v5, NULL, CF_DIBV5);
    CHECK(hV5Out != NULL, "GdiConvertBitmapV5(CF_DIBV5) failed");
    if (hV5Out) {
        BITMAPV5HEADER *ov5 = (BITMAPV5HEADER *)GlobalLock(hV5Out);
        /* M4 regression: dangling embedded ICC profile offsets must be cleared */
        CHECK(ov5 != NULL && ov5->bV5ProfileData == 0 && ov5->bV5ProfileSize == 0,
              "CF_DIBV5 must clear dangling bV5ProfileData/Size");
        GlobalUnlock(hV5Out);
        GlobalFree(hV5Out);
    }
    v5.hdr.bV5ProfileData = 0;
    v5.hdr.bV5ProfileSize = 0;
    HBITMAP hBmOut = (HBITMAP)pConvV5(&v5, sizeof v5, NULL, CF_BITMAP);
    CHECK(hBmOut != NULL && GetObjectType(hBmOut) == OBJ_BITMAP, "GdiConvertBitmapV5(CF_BITMAP) failed");
    if (hBmOut) DeleteObject(hBmOut);
    /* M4 regression: preserve non-zero bV4CSType when promoting 108-byte BITMAPV4HEADER to CF_DIBV5 */
    {
        struct {
            BITMAPV4HEADER hdr;
            DWORD pixels[4 * 4];
        } v4;
        memset(&v4, 0, sizeof v4);
        v4.hdr.bV4Size = sizeof(BITMAPV4HEADER);
        v4.hdr.bV4Width = 4;
        v4.hdr.bV4Height = -4;
        v4.hdr.bV4Planes = 1;
        v4.hdr.bV4BitCount = 32;
        v4.hdr.bV4V4Compression = BI_RGB;
        v4.hdr.bV4CSType = 0x57696E20u; /* LCS_WINDOWS_COLOR_SPACE */
        HGLOBAL hV4Out = (HGLOBAL)pConvV5(&v4, sizeof v4, NULL, CF_DIBV5);
        CHECK(hV4Out != NULL, "GdiConvertBitmapV5 V4->V5 failed");
        if (hV4Out) {
            BITMAPV5HEADER *ov5 = (BITMAPV5HEADER *)GlobalLock(hV4Out);
            CHECK(ov5 != NULL && ov5->bV5Size == sizeof(BITMAPV5HEADER) && ov5->bV5CSType == 0x57696E20u,
                  "CF_DIBV5 clobbered V4 bV4CSType (got 0x%lx)", ov5 ? (unsigned long)ov5->bV5CSType : 0ul);
            GlobalUnlock(hV4Out);
            GlobalFree(hV4Out);
        }
    }
    /* M4 regression: reject 8bpp BI_BITFIELDS and >8bpp biClrUsed > 256 */
    {
        struct {
            BITMAPV5HEADER hdr;
            DWORD pal[256];
            BYTE pixels[16];
        } bad8;
        memset(&bad8, 0, sizeof bad8);
        bad8.hdr.bV5Size = sizeof(BITMAPV5HEADER);
        bad8.hdr.bV5Width = 4;
        bad8.hdr.bV5Height = -4;
        bad8.hdr.bV5Planes = 1;
        bad8.hdr.bV5BitCount = 8;
        bad8.hdr.bV5Compression = BI_BITFIELDS;
        bad8.hdr.bV5RedMask = 0xE0; bad8.hdr.bV5GreenMask = 0x1C; bad8.hdr.bV5BlueMask = 0x03;
        CHECK(pConvV5(&bad8, sizeof bad8, NULL, CF_DIB) == NULL, "GdiConvertBitmapV5 8bpp BI_BITFIELDS must fail");
    }
    v5.hdr.bV5ClrUsed = 300;
    CHECK(pConvV5(&v5, sizeof v5, NULL, CF_DIB) == NULL, "GdiConvertBitmapV5 32bpp biClrUsed=300 must fail");
    v5.hdr.bV5ClrUsed = 0;
    /* Truncated / overflow header rejection */
    v5.hdr.bV5Width = 30000;
    v5.hdr.bV5Height = 30000;
    CHECK(pConvV5(&v5, sizeof v5, NULL, CF_DIB) == NULL, "GdiConvertBitmapV5 huge dims should fail");
    ESP_END("GdiConvertBitmapV5");

    /* ========================================================================
     * 4. Selection, Handle Tracking, UMPD, Init & Batch/Error (18 exports)
     * ======================================================================== */
    typedef BOOL    (WINAPI *b_v_t)(void);
    typedef BOOL    (WINAPI *dllinit_t)(HINSTANCE, DWORD, void *);
    typedef DWORD   (WINAPI *dw_v_t)(void);
    typedef void    (WINAPI *v_v_t)(void);
    typedef void   *(WINAPI *p_v_t)(void);
    typedef void    (WINAPI *sle_t)(DWORD);
    typedef BOOL    (WINAPI *ssa_t)(HDC, void *);
    typedef HGDIOBJ (WINAPI *sel_t)(HDC, HGDIOBJ);

    b_v_t     pByeBye   = (b_v_t)gp(gdi, "ByeByeGDI");
    dllinit_t pDllInit  = (dllinit_t)gp(gdi, "Gdi32DllInitialize");
    dw_v_t    pBatchLim = (dw_v_t)gp(gdi, "GdiBatchLimit");
    b_v_t     pDisUmpd  = (b_v_t)gp(gdi, "GdiDisableUMPDSandboxing");
    h1_t      pFixUp    = (h1_t)gp(gdi, "GdiFixUpHandle");
    b_obj_t   pTracked  = (b_obj_t)gp(gdi, "GdiHandleBeingTracked");
    b_v_t     pIsUmpd   = (b_v_t)gp(gdi, "GdiIsUMPDSandboxingEnabled");
    v_v_t     pProcSet  = (v_v_t)gp(gdi, "GdiProcessSetup");
    p_v_t     pQueryTbl = (p_v_t)gp(gdi, "GdiQueryTable");
    b_dc_t    pSetAttrs = (b_dc_t)gp(gdi, "GdiSetAttrs");
    sle_t     pSetLast  = (sle_t)gp(gdi, "GdiSetLastError");
    ssa_t     pSetSrv   = (ssa_t)gp(gdi, "GdiSetServerAttr");
    h1_t      pTrkAdd   = (h1_t)gp(gdi, "GdiTrackHCreate");
    b_obj_t   pTrkDel   = (b_obj_t)gp(gdi, "GdiTrackHDelete");
    b_obj_t   pValHnd   = (b_obj_t)gp(gdi, "GdiValidateHandle");
    sel_t     pSelBr    = (sel_t)gp(gdi, "SelectBrushLocal");
    sel_t     pSelFont  = (sel_t)gp(gdi, "SelectFontLocal");
    b_v_t     pPstack   = (b_v_t)gp(gdi, "pstackConnect");

    ESP_BEGIN();
    pProcSet();
    CHECK(pDllInit(gdi, DLL_THREAD_ATTACH, NULL), "Gdi32DllInitialize failed");
    CHECK(!pDllInit(gdi, 99, NULL), "Gdi32DllInitialize bad reason should fail");
    CHECK(pPstack(), "pstackConnect failed");
    ESP_END("GdiInit+pstack");

    ESP_BEGIN();
    DWORD prevLim = GdiSetBatchLimit(7);
    CHECK(pBatchLim() == 7, "GdiBatchLimit expected 7 got %lu", pBatchLim());
    GdiSetBatchLimit(prevLim ? prevLim : 20);
    ESP_END("GdiBatchLimit");

    ESP_BEGIN();
    CHECK(pIsUmpd() == TRUE, "GdiIsUMPDSandboxingEnabled should default TRUE");
    CHECK(pDisUmpd() == TRUE, "GdiDisableUMPDSandboxing failed");
    CHECK(pIsUmpd() == FALSE, "GdiIsUMPDSandboxingEnabled should be FALSE after disable");
    ESP_END("GdiUMPD");

    ESP_BEGIN();
    pSetLast(0x00012345u);
    CHECK(GetLastError() == 0x00012345u, "GdiSetLastError failed (got 0x%lx)", GetLastError());
    ESP_END("GdiSetLastError");

    ESP_BEGIN();
    CHECK(pValHnd(locBr) && !pValHnd(NULL), "GdiValidateHandle");
    HGDIOBJ truncated = (HGDIOBJ)((uintptr_t)locBr & 0xFFFFu);
    CHECK(pFixUp(locBr) == locBr, "GdiFixUpHandle exact");
    CHECK(pFixUp(truncated) == locBr, "GdiFixUpHandle slot reconstruction got %p want %p",
          pFixUp(truncated), locBr);
    /* M2 regression: non-zero stale generation must NEVER resurrect a deleted handle into a live slot */
    HGDIOBJ staleGen = (HGDIOBJ)(((uintptr_t)locBr ^ 0x01000000u) | 0x02000000u);
    CHECK(pFixUp(staleGen) == NULL, "GdiFixUpHandle must reject stale non-zero gen %p", staleGen);
    CHECK(pFixUp(NULL) == NULL, "GdiFixUpHandle(NULL)");
    ESP_END("GdiValidate+FixUp");

    ESP_BEGIN();
    CHECK(!pTracked(locBr), "handle should not be tracked initially");
    CHECK(pTrkAdd(locBr) == locBr, "GdiTrackHCreate failed");
    CHECK(pTracked(locBr), "GdiHandleBeingTracked should be TRUE");
    CHECK(pTrkDel(locBr), "GdiTrackHDelete failed");
    CHECK(!pTracked(locBr), "GdiHandleBeingTracked should be FALSE after delete");
    CHECK(!pTrkDel(locBr), "GdiTrackHDelete second call should fail");
    /* m4 regression: GdiDeleteLocalObject on a stock object must not untrack it */
    HGDIOBJ stockBr = GetStockObject(WHITE_BRUSH);
    CHECK(pTrkAdd(stockBr) == stockBr && pTracked(stockBr), "track stock brush");
    CHECK(pDelObj(stockBr) == TRUE && pTracked(stockBr), "GdiDeleteLocalObject must keep stock brush tracked");
    CHECK(pTrkDel(stockBr) == TRUE && !pTracked(stockBr), "untrack stock brush");
    ESP_END("GdiTrack");

    ESP_BEGIN();
    GDI_TABLE_ENTRY_T *tbl = (GDI_TABLE_ENTRY_T *)pQueryTbl();
    CHECK(tbl != NULL, "GdiQueryTable returned NULL");
    if (tbl) {
        DWORD idx = (DWORD)((uintptr_t)locBr & 0xFFFFu);
        if (idx > 0 && idx < 0x10000u) {
            CHECK(tbl[idx].Type == 0x10u, "GdiQueryTable[%lu].Type=0x%x want 0x10 (NTGDI_OBJ_BRUSH)", idx, tbl[idx].Type);
            CHECK(tbl[idx].ProcessId == (WORD)GetCurrentProcessId(), "GdiQueryTable pid mismatch");
        }
    }
    ESP_END("GdiQueryTable");

    ESP_BEGIN();
    CHECK(pSetAttrs(memDc) && !pSetAttrs(NULL), "GdiSetAttrs");
    CHECK(pSetSrv(memDc, (void *)(uintptr_t)0x1000) && !pSetSrv(NULL, NULL), "GdiSetServerAttr");
    ESP_END("GdiAttrs");

    ESP_BEGIN();
    HGDIOBJ oldBr = pSelBr(memDc, locBr);
    CHECK(oldBr != NULL, "SelectBrushLocal failed");
    CHECK(pSelBr(memDc, locRgn) == NULL, "SelectBrushLocal must reject HRGN");
    if (oldBr) pSelBr(memDc, oldBr);
    HGDIOBJ oldFt = pSelFont(memDc, locFont);
    CHECK(oldFt != NULL, "SelectFontLocal failed");
    CHECK(pSelFont(memDc, locBr) == NULL, "SelectFontLocal must reject HBRUSH");
    if (oldFt) pSelFont(memDc, oldFt);
    ESP_END("SelectLocal");

    ESP_BEGIN();
    CHECK(pDelObj(locBm) && !pValHnd(locBm), "GdiDeleteLocalObject bitmap");
    CHECK(pDelObj(locBr) && pDelObj(locFont) && pDelObj(locPal) && pDelObj(locRgn), "GdiDeleteLocalObject others");
    CHECK(pDelDc(memDc) && !pValHnd(memDc), "GdiDeleteLocalDC");
    ESP_END("GdiDeleteLocal");

    DeleteEnhMetaFile(hemf);
    DeleteMetaFile(hwmf);
    DeleteDC(hdcScreen);
    if (hwnd) DestroyWindow(hwnd);
    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);

    ESP_BEGIN();
    CHECK(pByeBye(), "ByeByeGDI failed");
    ESP_END("ByeByeGDI");

    if (g_fail == 0) {
        printf("GDI_DDI_LOCAL_561 OK\n");
        return 0;
    }
    fprintf(stderr, "GDI_DDI_LOCAL_561 FAILED (%d failures)\n", g_fail);
    return 1;
}
