/*
 * gdi_opm_icm_555.c: comprehensive test for Topic 555 — gdi32.dll Wave GDI-1 (50 exports).
 * Covers export resolution (including ordinal 1014), real semantics across ICM, OPM/COPP/Certs,
 * Physical Monitors, DX/DWM surfaces & Session DIBs, DPI scaling, Bitmap/Brush attributes,
 * PolyPatBlt, SetLayoutWidth, and Display/Screen DC internals, plus NULL/invalid-handle/
 * PAGE_NOACCESS probing and i386 ESP stdcall arity verification.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

typedef LONG NTSTATUS;

typedef struct _UNICODE_STRING_T {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING_T;

typedef struct _POLYPATBLT_T {
    int    nXLeft;
    int    nYLeft;
    int    nWidth;
    int    nHeight;
    HBRUSH hBrush;
} POLYPATBLT_T;

typedef struct _GDI_DPI_INFO_T {
    int32_t relative_scale;
    int32_t min_relative_scale;
    int32_t max_relative_scale;
    UINT    cur_dpi;
    UINT    scale_factor;
    UINT    min_scale_factor;
    UINT    max_scale_factor;
    UINT    reserved;
} GDI_DPI_INFO_T;

#define ST_SUCCESS                                  ((NTSTATUS)0x00000000L)
#define ST_ACCESS_VIOLATION                         ((NTSTATUS)0xC0000005L)
#define ST_INVALID_HANDLE                           ((NTSTATUS)0xC0000008L)
#define ST_INVALID_PARAMETER                        ((NTSTATUS)0xC000000DL)
#define ST_BUFFER_TOO_SMALL                         ((NTSTATUS)0xC0000023L)
#define ST_NOT_SUPPORTED                            ((NTSTATUS)0xC00000BBL)
#define ST_GRAPHICS_INVALID_DISPLAY_ADAPTER         ((NTSTATUS)0xC01E0002L)
#define ST_GRAPHICS_MONITOR_NOT_CONNECTED           ((NTSTATUS)0xC01E0338L)
#define ST_GRAPHICS_OPM_NOT_SUPPORTED               ((NTSTATUS)0xC01E0500L)
#define ST_GRAPHICS_COPP_NOT_SUPPORTED              ((NTSTATUS)0xC01E0501L)
#define ST_GRAPHICS_UAB_NOT_SUPPORTED               ((NTSTATUS)0xC01E0502L)
#define ST_GRAPHICS_OPM_PARAMETER_ARRAY_TOO_SMALL   ((NTSTATUS)0xC01E0504L)
#define ST_GRAPHICS_OPM_INVALID_HANDLE              ((NTSTATUS)0xC01E050CL)
#define ST_GRAPHICS_INVALID_PHYSICAL_MONITOR_HANDLE ((NTSTATUS)0xC01E058CL)

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* On i386, verify stdcall stack cleanup leaves ESP completely balanced across indirect calls. */
#if defined(__i386__)
static uintptr_t get_esp(void)
{
    uintptr_t sp;
    __asm__ __volatile__("mov %%esp, %0" : "=r"(sp));
    return sp;
}
#define ESP_BEGIN() uintptr_t _sp0 = get_esp()
#define ESP_END(tag) do { \
    uintptr_t _sp1 = get_esp(); \
    CHECK(_sp0 == _sp1, "i386 ESP drift in %s: before=%p after=%p", (tag), (void *)_sp0, (void *)_sp1); \
} while (0)
#else
#define ESP_BEGIN() do {} while (0)
#define ESP_END(tag) do { (void)(tag); } while (0)
#endif

static HMONITOR g_primary_mon = NULL;
static WCHAR g_primary_dev[64] = L"\\\\.\\DISPLAY1";

static BOOL CALLBACK enum_mon_cb(HMONITOR hMon, HDC hdc, LPRECT lprc, LPARAM data)
{
    (void)hdc; (void)lprc; (void)data;
    MONITORINFOEXW mi;
    memset(&mi, 0, sizeof mi);
    mi.cbSize = sizeof mi;
    if (GetMonitorInfoW(hMon, (LPMONITORINFO)&mi)) {
        if (!g_primary_mon || (mi.dwFlags & MONITORINFOF_PRIMARY)) {
            g_primary_mon = hMon;
            wcsncpy(g_primary_dev, mi.szDevice, 63);
            g_primary_dev[63] = 0;
        }
    }
    return TRUE;
}

static void init_us(UNICODE_STRING_T *u, WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = s;
}

static const char *const kAll50Exports[50] = {
    "CheckColorsInGamut", "ColorCorrectPalette", "ColorMatchToTarget",
    "FreeImageColorMatcher", "LoadImageColorMatcherA", "LoadImageColorMatcherW",
    "ConfigureOPMProtectedOutput", "CreateOPMProtectedOutput", "CreateOPMProtectedOutputs",
    "DestroyOPMProtectedOutput", "GetCOPPCompatibleOPMInformation", "GetCertificate",
    "GetCertificateByHandle", "GetCertificateSize", "GetCertificateSizeByHandle",
    "GetOPMInformation", "GetOPMRandomNumber", "GetSuggestedOPMProtectedOutputArraySize",
    "SetOPMSigningKeyAndSequenceNumbers",
    "DestroyPhysicalMonitorInternal", "GetNumberOfPhysicalMonitors",
    "GetPhysicalMonitorDescription", "GetPhysicalMonitorFromTargetInternal",
    "GetPhysicalMonitors",
    "BeginGdiRendering", "CreateBitmapFromDxSurface", "CreateBitmapFromDxSurface2",
    "CreateSessionMappedDIBSection", "DwmCreatedBitmapRemotingOutput", "EndGdiRendering",
    "ClearBitmapAttributes", "ClearBrushAttributes", "CreateDPIScaledDIBSection",
    "CreateScaledCompatibleBitmap", "GetBitmapAttributes", "GetBitmapDpiScaleValue",
    "GetBrushAttributes", "GetCurrentDpiInfo", "GetDCDpiScaleValue", "PolyPatBlt",
    "ScaleRgn", "ScaleValues", "SetBitmapAttributes", "SetBrushAttributes",
    "SetLayoutWidth",
    "GdiFullscreenControl", "GdiGetBitmapBitsSize", "GdiGetDC", "GdiIsScreenDC",
    "GdiReleaseDC",
};

int main(void)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    if (!gdi) gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "LoadLibrary(gdi32.dll)");
    if (!gdi) return 1;

    /* 0. Verify all 50 exports resolve + ordinal 1014 */
    for (int i = 0; i < 50; i++) {
        FARPROC p = GetProcAddress(gdi, kAll50Exports[i]);
        CHECK(p != NULL, "GetProcAddress(gdi32, %s) returned NULL", kAll50Exports[i]);
    }
    FARPROC pOrd1014 = GetProcAddress(gdi, (LPCSTR)(uintptr_t)1014);
    FARPROC pDwmName = GetProcAddress(gdi, "DwmCreatedBitmapRemotingOutput");
    CHECK(pOrd1014 != NULL && pOrd1014 == pDwmName, "ordinal 1014 == DwmCreatedBitmapRemotingOutput (%p vs %p)", pOrd1014, pDwmName);

    /* Allocate a PAGE_NOACCESS page for pointer-probe tests */
    BYTE *bad_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(bad_page != NULL, "VirtualAlloc(PAGE_NOACCESS)");

    /* Enumerate display monitor */
    EnumDisplayMonitors(NULL, NULL, enum_mon_cb, 0);
    CHECK(g_primary_mon != NULL, "EnumDisplayMonitors found primary monitor");

    /* Typedefs for all 50 exports */
    typedef BOOL (WINAPI *pCheckColorsInGamut)(HDC, const void *, void *, DWORD);
    typedef BOOL (WINAPI *pColorCorrectPalette)(HDC, HPALETTE, DWORD, DWORD);
    typedef BOOL (WINAPI *pColorMatchToTarget)(HDC, HDC, DWORD);
    typedef HANDLE (WINAPI *pLoadImageColorMatcherW)(LPCWSTR);
    typedef HANDLE (WINAPI *pLoadImageColorMatcherA)(LPCSTR);
    typedef BOOL (WINAPI *pFreeImageColorMatcher)(HANDLE);

    typedef NTSTATUS (WINAPI *pGetSuggestedOPM)(const UNICODE_STRING_T *, DWORD *);
    typedef NTSTATUS (WINAPI *pCreateOPMs)(const UNICODE_STRING_T *, DWORD, DWORD, DWORD *, HANDLE *);
    typedef NTSTATUS (WINAPI *pCreateOPM)(const UNICODE_STRING_T *, HANDLE *);
    typedef NTSTATUS (WINAPI *pDestroyOPM)(HANDLE);
    typedef NTSTATUS (WINAPI *pGetCertSize)(const UNICODE_STRING_T *, DWORD, ULONG *);
    typedef NTSTATUS (WINAPI *pGetCert)(const UNICODE_STRING_T *, DWORD, BYTE *, ULONG);
    typedef NTSTATUS (WINAPI *pGetCertSizeByH)(HANDLE, DWORD, ULONG *);
    typedef NTSTATUS (WINAPI *pGetCertByH)(HANDLE, DWORD, BYTE *, ULONG);
    typedef NTSTATUS (WINAPI *pGetOPMRand)(HANDLE, void *);
    typedef NTSTATUS (WINAPI *pSetOPMKey)(HANDLE, const void *);
    typedef NTSTATUS (WINAPI *pConfigOPM)(HANDLE, const void *, ULONG, const BYTE *);
    typedef NTSTATUS (WINAPI *pGetOPMInfo)(HANDLE, const void *, void *);
    typedef NTSTATUS (WINAPI *pGetCOPPInfo)(HANDLE, const void *, void *);

    typedef NTSTATUS (WINAPI *pGetNumPhysMon)(const UNICODE_STRING_T *, DWORD *);
    typedef NTSTATUS (WINAPI *pGetPhysMons)(const UNICODE_STRING_T *, DWORD, DWORD *, HANDLE *);
    typedef NTSTATUS (WINAPI *pGetPhysMonDesc)(HANDLE, DWORD, LPWSTR);
    typedef NTSTATUS (WINAPI *pDestroyPhysMon)(HANDLE);
    typedef NTSTATUS (WINAPI *pGetPhysMonFromTarget)(const LUID *, DWORD, DWORD, HANDLE *);

    typedef HBITMAP (WINAPI *pCreateBmDx)(HDC, UINT, UINT, DWORD, HANDLE);
    typedef HBITMAP (WINAPI *pCreateBmDx2)(HDC, UINT, UINT, DWORD, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *pBeginGdi)(HBITMAP, BOOL, ULONG_PTR);
    typedef BOOL (WINAPI *pEndGdi)(HBITMAP, BOOL, BOOL *, ULONG_PTR);
    typedef HBITMAP (WINAPI *pCreateSessDib)(HDC, HANDLE, DWORD, const BITMAPINFO *, UINT);
    typedef BOOL (WINAPI *pDwmRemoting)(void);

    typedef HBITMAP (WINAPI *pSetBmAttr)(HBITMAP, DWORD);
    typedef HBITMAP (WINAPI *pClrBmAttr)(HBITMAP, DWORD);
    typedef DWORD (WINAPI *pGetBmAttr)(HBITMAP);
    typedef HBRUSH (WINAPI *pSetBrAttr)(HBRUSH, DWORD);
    typedef HBRUSH (WINAPI *pClrBrAttr)(HBRUSH, DWORD);
    typedef DWORD (WINAPI *pGetBrAttr)(HBRUSH);
    typedef UINT (WINAPI *pGetDcDpiScale)(HDC);
    typedef UINT (WINAPI *pGetBmDpiScale)(HBITMAP);
    typedef HBITMAP (WINAPI *pCreateScaledBm)(HDC, int, int, UINT);
    typedef HBITMAP (WINAPI *pCreateDpiDib)(HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD, UINT);
    typedef NTSTATUS (WINAPI *pGetCurDpiInfo)(HMONITOR, GDI_DPI_INFO_T *);
    typedef BOOL (WINAPI *pScaleRgn)(HDC, HRGN);
    typedef BOOL (WINAPI *pScaleValues)(HDC, LONG *, UINT);
    typedef BOOL (WINAPI *pPolyPatBlt)(HDC, DWORD, const POLYPATBLT_T *, DWORD, DWORD);
    typedef DWORD (WINAPI *pSetLayoutWidth)(HDC, LONG, DWORD);

    typedef NTSTATUS (WINAPI *pFullscreenCtrl)(DWORD, void *, DWORD, void *, ULONG *);
    typedef DWORD (WINAPI *pGetBmBitsSize)(const BITMAPINFOHEADER *);
    typedef HDC (WINAPI *pGdiGetDC)(HANDLE);
    typedef BOOL (WINAPI *pGdiIsScreenDC)(HDC);
    typedef BOOL (WINAPI *pGdiReleaseDC)(HDC);
    typedef HANDLE (WINAPI *pGdiGetSpoolFileHandle)(LPWSTR, void *, LPWSTR);
    typedef BOOL (WINAPI *pGdiDeleteSpoolFileHandle)(HANDLE);

    #define LOAD(var, type, name) type var = (type)GetProcAddress(gdi, name)
    LOAD(fnCheckGamut, pCheckColorsInGamut, "CheckColorsInGamut");
    LOAD(fnCorrectPal, pColorCorrectPalette, "ColorCorrectPalette");
    LOAD(fnMatchTarget, pColorMatchToTarget, "ColorMatchToTarget");
    LOAD(fnLoadCMW, pLoadImageColorMatcherW, "LoadImageColorMatcherW");
    LOAD(fnLoadCMA, pLoadImageColorMatcherA, "LoadImageColorMatcherA");
    LOAD(fnFreeCM, pFreeImageColorMatcher, "FreeImageColorMatcher");

    LOAD(fnSuggOPM, pGetSuggestedOPM, "GetSuggestedOPMProtectedOutputArraySize");
    LOAD(fnCreateOPMs, pCreateOPMs, "CreateOPMProtectedOutputs");
    LOAD(fnCreateOPM, pCreateOPM, "CreateOPMProtectedOutput");
    LOAD(fnDestroyOPM, pDestroyOPM, "DestroyOPMProtectedOutput");
    LOAD(fnGetCertSize, pGetCertSize, "GetCertificateSize");
    LOAD(fnGetCert, pGetCert, "GetCertificate");
    LOAD(fnGetCertSizeH, pGetCertSizeByH, "GetCertificateSizeByHandle");
    LOAD(fnGetCertH, pGetCertByH, "GetCertificateByHandle");
    LOAD(fnGetOPMRand, pGetOPMRand, "GetOPMRandomNumber");
    LOAD(fnSetOPMKey, pSetOPMKey, "SetOPMSigningKeyAndSequenceNumbers");
    LOAD(fnConfigOPM, pConfigOPM, "ConfigureOPMProtectedOutput");
    LOAD(fnGetOPMInfo, pGetOPMInfo, "GetOPMInformation");
    LOAD(fnGetCOPPInfo, pGetCOPPInfo, "GetCOPPCompatibleOPMInformation");

    LOAD(fnGetNumPM, pGetNumPhysMon, "GetNumberOfPhysicalMonitors");
    LOAD(fnGetPMs, pGetPhysMons, "GetPhysicalMonitors");
    LOAD(fnGetPMDesc, pGetPhysMonDesc, "GetPhysicalMonitorDescription");
    LOAD(fnDestroyPM, pDestroyPhysMon, "DestroyPhysicalMonitorInternal");
    LOAD(fnGetPMTarget, pGetPhysMonFromTarget, "GetPhysicalMonitorFromTargetInternal");

    LOAD(fnCreateBmDx, pCreateBmDx, "CreateBitmapFromDxSurface");
    LOAD(fnCreateBmDx2, pCreateBmDx2, "CreateBitmapFromDxSurface2");
    LOAD(fnBeginGdi, pBeginGdi, "BeginGdiRendering");
    LOAD(fnEndGdi, pEndGdi, "EndGdiRendering");
    LOAD(fnCreateSessDib, pCreateSessDib, "CreateSessionMappedDIBSection");
    LOAD(fnDwmRemoting, pDwmRemoting, "DwmCreatedBitmapRemotingOutput");

    LOAD(fnSetBmAttr, pSetBmAttr, "SetBitmapAttributes");
    LOAD(fnClrBmAttr, pClrBmAttr, "ClearBitmapAttributes");
    LOAD(fnGetBmAttr, pGetBmAttr, "GetBitmapAttributes");
    LOAD(fnSetBrAttr, pSetBrAttr, "SetBrushAttributes");
    LOAD(fnClrBrAttr, pClrBrAttr, "ClearBrushAttributes");
    LOAD(fnGetBrAttr, pGetBrAttr, "GetBrushAttributes");
    LOAD(fnGetDcDpi, pGetDcDpiScale, "GetDCDpiScaleValue");
    LOAD(fnGetBmDpi, pGetBmDpiScale, "GetBitmapDpiScaleValue");
    LOAD(fnCreateScaledBm, pCreateScaledBm, "CreateScaledCompatibleBitmap");
    LOAD(fnCreateDpiDib, pCreateDpiDib, "CreateDPIScaledDIBSection");
    LOAD(fnGetCurDpi, pGetCurDpiInfo, "GetCurrentDpiInfo");
    LOAD(fnScaleRgn, pScaleRgn, "ScaleRgn");
    LOAD(fnScaleVals, pScaleValues, "ScaleValues");
    LOAD(fnPolyPatBlt, pPolyPatBlt, "PolyPatBlt");
    LOAD(fnSetLayoutW, pSetLayoutWidth, "SetLayoutWidth");

    LOAD(fnFullCtrl, pFullscreenCtrl, "GdiFullscreenControl");
    LOAD(fnGetBmBitsSz, pGetBmBitsSize, "GdiGetBitmapBitsSize");
    LOAD(fnGdiGetDC, pGdiGetDC, "GdiGetDC");
    LOAD(fnGdiIsScreenDC, pGdiIsScreenDC, "GdiIsScreenDC");
    LOAD(fnGdiRelDC, pGdiReleaseDC, "GdiReleaseDC");
    LOAD(fnGetSpool, pGdiGetSpoolFileHandle, "GdiGetSpoolFileHandle");
    LOAD(fnDelSpool, pGdiDeleteSpoolFileHandle, "GdiDeleteSpoolFileHandle");

    HDC memdc = CreateCompatibleDC(NULL);
    HDC memdc2 = CreateCompatibleDC(NULL);
    CHECK(memdc != NULL && memdc2 != NULL, "CreateCompatibleDC");

    /* ================================================================
     * 1. ICM / Color Management (6 exports)
     * ================================================================ */
    {
        ESP_BEGIN();
        RGBTRIPLE triples[3] = { { 0, 0, 255 }, { 0, 255, 0 }, { 128, 128, 128 } };
        BYTE res[3] = { 0xFF, 0xFF, 0xFF };
        CHECK(fnCheckGamut(memdc, triples, res, 3) == TRUE, "CheckColorsInGamut default sRGB");
        CHECK(res[0] == 0 && res[1] == 0 && res[2] == 0, "sRGB triples are in-gamut");
        CHECK(fnCheckGamut(memdc, triples, res, 0) == TRUE, "CheckColorsInGamut nCount=0");
        CHECK(fnCheckGamut(NULL, triples, res, 3) == FALSE, "CheckColorsInGamut NULL DC");
        CHECK(fnCheckGamut(memdc, NULL, res, 3) == FALSE, "CheckColorsInGamut NULL src");
        CHECK(fnCheckGamut(memdc, bad_page, res, 3) == FALSE, "CheckColorsInGamut PAGE_NOACCESS src");
        CHECK(fnCheckGamut(memdc, triples, bad_page, 3) == FALSE, "CheckColorsInGamut PAGE_NOACCESS dst");

        /* Calibrated wide-gamut color space should flag out-of-gamut primary */
        LOGCOLORSPACEW lcs;
        memset(&lcs, 0, sizeof lcs);
        lcs.lcsSignature = 0x50534F43u; /* 'PSOC' */
        lcs.lcsVersion = 0x400;
        lcs.lcsSize = sizeof lcs;
        lcs.lcsCSType = 0; /* LCS_CALIBRATED_RGB */
        lcs.lcsIntent = 4;
        /* Super-wide red primary X=1.2, Y=0.2, Z=0.0 -> exceeds sRGB gamut */
        lcs.lcsEndpoints.ciexyzRed.ciexyzX = (LONG)(1.2 * 1073741824.0);
        lcs.lcsEndpoints.ciexyzRed.ciexyzY = (LONG)(0.2 * 1073741824.0);
        lcs.lcsEndpoints.ciexyzRed.ciexyzZ = 0;
        lcs.lcsEndpoints.ciexyzGreen.ciexyzX = (LONG)(0.3 * 1073741824.0);
        lcs.lcsEndpoints.ciexyzGreen.ciexyzY = (LONG)(0.7 * 1073741824.0);
        lcs.lcsEndpoints.ciexyzGreen.ciexyzZ = (LONG)(0.1 * 1073741824.0);
        lcs.lcsEndpoints.ciexyzBlue.ciexyzX = (LONG)(0.15 * 1073741824.0);
        lcs.lcsEndpoints.ciexyzBlue.ciexyzY = (LONG)(0.06 * 1073741824.0);
        lcs.lcsEndpoints.ciexyzBlue.ciexyzZ = (LONG)(0.9 * 1073741824.0);
        lcs.lcsGammaRed = lcs.lcsGammaGreen = lcs.lcsGammaBlue = 0x00020000u; /* 2.0 */
        HCOLORSPACE hcs = CreateColorSpaceW(&lcs);
        CHECK(hcs != NULL, "CreateColorSpaceW");
        if (hcs) {
            HCOLORSPACE old_cs = SetColorSpace(memdc, hcs);
            res[0] = 0;
            CHECK(fnCheckGamut(memdc, triples, res, 3) == TRUE, "CheckColorsInGamut calibrated");
            CHECK(res[0] > 0, "Wide-gamut red flagged out-of-gamut (got %u)", res[0]);
            SetColorSpace(memdc, old_cs);
            DeleteColorSpace(hcs);
        }

        /* ColorCorrectPalette */
        struct { WORD ver; WORD num; PALETTEENTRY ent[4]; } lp;
        lp.ver = 0x300; lp.num = 4;
        for (int i = 0; i < 4; i++) {
            lp.ent[i].peRed = (BYTE)(40 + i * 40);
            lp.ent[i].peGreen = (BYTE)(60 + i * 30);
            lp.ent[i].peBlue = (BYTE)(80 + i * 20);
            lp.ent[i].peFlags = (BYTE)i;
        }
        HPALETTE hpal = CreatePalette((const LOGPALETTE *)&lp);
        CHECK(hpal != NULL, "CreatePalette");
        CHECK(fnCorrectPal(memdc, hpal, 0, 4) == TRUE, "ColorCorrectPalette default");
        COLORADJUSTMENT ca;
        memset(&ca, 0, sizeof ca);
        CHECK(GetColorAdjustment(memdc, &ca) == TRUE, "GetColorAdjustment");
        ca.caBrightness = 40;
        CHECK(SetColorAdjustment(memdc, &ca) == TRUE, "SetColorAdjustment");
        CHECK(fnCorrectPal(memdc, hpal, 0, 4) == TRUE, "ColorCorrectPalette with brightness");
        PALETTEENTRY after[4];
        CHECK(GetPaletteEntries(hpal, 0, 4, after) == 4, "GetPaletteEntries");
        CHECK(after[0].peRed > lp.ent[0].peRed && after[2].peFlags == 2, "ColorCorrectPalette brightened and kept peFlags");
        ca.caBrightness = 0;
        SetColorAdjustment(memdc, &ca);
        CHECK(fnCorrectPal(memdc, hpal, 3, 5) == FALSE, "ColorCorrectPalette OOB range");
        CHECK(fnCorrectPal(memdc, hpal, 0xFFFFFFFEu, 4) == FALSE, "ColorCorrectPalette overflow range");
        CHECK(fnCorrectPal(memdc, (HPALETTE)GetStockObject(DEFAULT_PALETTE), 0, 4) == FALSE, "ColorCorrectPalette stock pal");
        CHECK(fnCorrectPal(NULL, hpal, 0, 4) == FALSE, "ColorCorrectPalette NULL DC");
        DeleteObject(hpal);

        /* ColorMatchToTarget */
        CHECK(fnMatchTarget(memdc, memdc2, CS_ENABLE) == TRUE, "ColorMatchToTarget CS_ENABLE");
        CHECK(fnMatchTarget(memdc, NULL, CS_DISABLE) == TRUE, "ColorMatchToTarget CS_DISABLE");
        CHECK(fnMatchTarget(memdc, NULL, CS_DELETE_TRANSFORM) == TRUE, "ColorMatchToTarget CS_DELETE_TRANSFORM");
        CHECK(fnMatchTarget(memdc, NULL, CS_ENABLE) == FALSE, "ColorMatchToTarget CS_ENABLE NULL target");
        CHECK(fnMatchTarget(memdc, memdc2, 99) == FALSE, "ColorMatchToTarget invalid action");
        CHECK(fnMatchTarget(NULL, memdc2, CS_ENABLE) == FALSE, "ColorMatchToTarget NULL DC");

        /* LoadImageColorMatcherW/A + FreeImageColorMatcher */
        HANDLE cmw = fnLoadCMW(L"icm32.dll");
        CHECK(cmw != NULL, "LoadImageColorMatcherW(icm32.dll)");
        CHECK(fnFreeCM(cmw) == TRUE, "FreeImageColorMatcher(cmw)");
        CHECK(fnFreeCM(cmw) == FALSE, "FreeImageColorMatcher double-free rejected");
        HANDLE cma = fnLoadCMA("mscms.dll");
        CHECK(cma != NULL, "LoadImageColorMatcherA(mscms.dll)");
        CHECK(fnFreeCM(cma) == TRUE, "FreeImageColorMatcher(cma)");
        CHECK(fnLoadCMW(NULL) == NULL, "LoadImageColorMatcherW(NULL)");
        CHECK(fnLoadCMA(NULL) == NULL, "LoadImageColorMatcherA(NULL)");
        CHECK(fnLoadCMW((LPCWSTR)bad_page) == NULL, "LoadImageColorMatcherW(PAGE_NOACCESS)");
        CHECK(fnLoadCMA((LPCSTR)bad_page) == NULL, "LoadImageColorMatcherA(PAGE_NOACCESS)");
        CHECK(fnLoadCMW(L"no_such_cmm_555.dll") == NULL, "LoadImageColorMatcherW(nonexistent)");
        CHECK(fnFreeCM(NULL) == FALSE, "FreeImageColorMatcher(NULL)");
        ESP_END("ICM");
    }

    /* ================================================================
     * 2. OPM / COPP / HDCP Certificates (13 exports)
     * ================================================================ */
    {
        ESP_BEGIN();
        UNICODE_STRING_T dev_ok, dev_bad;
        WCHAR bad_name[] = L"\\\\.\\DISPLAY99";
        init_us(&dev_ok, g_primary_dev);
        init_us(&dev_bad, bad_name);

        DWORD sugg = 0;
        CHECK(fnSuggOPM(&dev_ok, &sugg) == ST_SUCCESS && sugg == 1, "GetSuggestedOPMProtectedOutputArraySize valid");
        CHECK(fnSuggOPM(&dev_bad, &sugg) == ST_GRAPHICS_INVALID_DISPLAY_ADAPTER, "GetSuggestedOPM invalid display");
        CHECK(fnSuggOPM(&dev_ok, NULL) == ST_INVALID_PARAMETER, "GetSuggestedOPM NULL out");
        CHECK(fnSuggOPM(&dev_ok, (DWORD *)bad_page) == ST_ACCESS_VIOLATION, "GetSuggestedOPM PAGE_NOACCESS");

        DWORD nout = 99;
        HANDLE out_h[2] = { NULL, NULL };
        CHECK(fnCreateOPMs(&dev_ok, 1, 2, &nout, out_h) == ST_GRAPHICS_OPM_NOT_SUPPORTED && nout == 0, "CreateOPMProtectedOutputs OPM");
        CHECK(fnCreateOPMs(&dev_ok, 0, 2, &nout, out_h) == ST_GRAPHICS_COPP_NOT_SUPPORTED, "CreateOPMProtectedOutputs COPP");
        CHECK(fnCreateOPMs(&dev_ok, 1, 0, &nout, out_h) == ST_GRAPHICS_OPM_PARAMETER_ARRAY_TOO_SMALL, "CreateOPMProtectedOutputs size=0");
        CHECK(fnCreateOPMs(&dev_ok, 9, 2, &nout, out_h) == ST_INVALID_PARAMETER, "CreateOPMProtectedOutputs bad vos");
        CHECK(fnCreateOPMs(&dev_ok, 1, 2, &nout, (HANDLE *)bad_page) == ST_ACCESS_VIOLATION, "CreateOPMProtectedOutputs PAGE_NOACCESS");

        HANDLE single_h = (HANDLE)(uintptr_t)0x1234;
        CHECK(fnCreateOPM(&dev_ok, &single_h) == ST_GRAPHICS_OPM_NOT_SUPPORTED && single_h == NULL, "CreateOPMProtectedOutput@8 valid");
        CHECK(fnCreateOPM(&dev_bad, &single_h) == ST_GRAPHICS_INVALID_DISPLAY_ADAPTER, "CreateOPMProtectedOutput@8 bogus dev");
        CHECK(fnCreateOPM(&dev_ok, NULL) == ST_INVALID_PARAMETER, "CreateOPMProtectedOutput@8 NULL");
        CHECK(fnCreateOPM(&dev_ok, (HANDLE *)bad_page) == ST_ACCESS_VIOLATION, "CreateOPMProtectedOutput@8 PAGE_NOACCESS");

        CHECK(fnDestroyOPM(NULL) == ST_GRAPHICS_OPM_INVALID_HANDLE, "DestroyOPMProtectedOutput NULL");
        CHECK(fnDestroyOPM((HANDLE)(uintptr_t)0xBAD0) == ST_GRAPHICS_OPM_INVALID_HANDLE, "DestroyOPMProtectedOutput bogus");

        ULONG cert_sz = 99;
        BYTE cert_buf[64];
        CHECK(fnGetCertSize(&dev_ok, 0, &cert_sz) == ST_GRAPHICS_OPM_NOT_SUPPORTED && cert_sz == 0, "GetCertificateSize OPM");
        CHECK(fnGetCertSize(&dev_ok, 1, &cert_sz) == ST_GRAPHICS_COPP_NOT_SUPPORTED, "GetCertificateSize COPP");
        CHECK(fnGetCertSize(&dev_ok, 2, &cert_sz) == ST_GRAPHICS_UAB_NOT_SUPPORTED, "GetCertificateSize UAB");
        CHECK(fnGetCertSize(&dev_ok, 5, &cert_sz) == ST_INVALID_PARAMETER, "GetCertificateSize bad type");
        CHECK(fnGetCertSize(&dev_ok, 0, (ULONG *)bad_page) == ST_ACCESS_VIOLATION, "GetCertificateSize PAGE_NOACCESS");

        CHECK(fnGetCert(&dev_ok, 0, cert_buf, sizeof cert_buf) == ST_GRAPHICS_OPM_NOT_SUPPORTED, "GetCertificate OPM");
        CHECK(fnGetCert(&dev_ok, 1, cert_buf, sizeof cert_buf) == ST_GRAPHICS_COPP_NOT_SUPPORTED, "GetCertificate COPP");
        CHECK(fnGetCert(&dev_ok, 0, bad_page, 16) == ST_ACCESS_VIOLATION, "GetCertificate PAGE_NOACCESS");

        HANDLE fake_opm = (HANDLE)(uintptr_t)0xBEEF;
        CHECK(fnGetCertSizeH(fake_opm, 0, &cert_sz) == ST_GRAPHICS_OPM_INVALID_HANDLE, "GetCertificateSizeByHandle invalid");
        CHECK(fnGetCertH(fake_opm, 0, cert_buf, sizeof cert_buf) == ST_GRAPHICS_OPM_INVALID_HANDLE, "GetCertificateByHandle invalid");

        BYTE rand_buf[16];
        BYTE enc_buf[256];
        static BYTE big_in[4112], big_out[4096];
        memset(enc_buf, 0, sizeof enc_buf);
        memset(big_in, 0, sizeof big_in);
        CHECK(fnGetOPMRand(fake_opm, rand_buf) == ST_GRAPHICS_OPM_INVALID_HANDLE, "GetOPMRandomNumber invalid handle");
        CHECK(fnGetOPMRand(fake_opm, bad_page) == ST_ACCESS_VIOLATION, "GetOPMRandomNumber PAGE_NOACCESS");
        CHECK(fnSetOPMKey(fake_opm, enc_buf) == ST_GRAPHICS_OPM_INVALID_HANDLE, "SetOPMSigningKey invalid handle");
        CHECK(fnSetOPMKey(fake_opm, bad_page) == ST_ACCESS_VIOLATION, "SetOPMSigningKey PAGE_NOACCESS");
        CHECK(fnConfigOPM(fake_opm, big_in, 0, NULL) == ST_GRAPHICS_OPM_INVALID_HANDLE, "ConfigureOPM invalid handle");
        CHECK(fnConfigOPM(fake_opm, bad_page, 0, NULL) == ST_ACCESS_VIOLATION, "ConfigureOPM PAGE_NOACCESS");
        CHECK(fnGetOPMInfo(fake_opm, big_in, big_out) == ST_GRAPHICS_OPM_INVALID_HANDLE, "GetOPMInformation 4112B invalid handle");
        CHECK(fnGetOPMInfo(fake_opm, big_in, bad_page) == ST_ACCESS_VIOLATION, "GetOPMInformation PAGE_NOACCESS");
        CHECK(fnGetCOPPInfo(fake_opm, big_in, big_out) == ST_GRAPHICS_OPM_INVALID_HANDLE, "GetCOPPCompatibleOPMInfo invalid handle");
        CHECK(fnGetCOPPInfo(fake_opm, bad_page, big_out) == ST_ACCESS_VIOLATION, "GetCOPPCompatibleOPMInfo PAGE_NOACCESS");

        /* M3 regression: 4096B RW page + 4096B PAGE_NOACCESS page -> GetOPMInformation (4112B)
         * must return ST_ACCESS_VIOLATION while GetCOPPCompatibleOPMInformation (4096B) reaches handle check. */
        BYTE *two_pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(two_pages != NULL, "VirtualAlloc 8192 for M3");
        if (two_pages) {
            DWORD old_prot = 0;
            CHECK(VirtualProtect(two_pages + 4096, 4096, PAGE_NOACCESS, &old_prot), "VirtualProtect guard page");
            CHECK(fnGetOPMInfo(fake_opm, two_pages, big_out) == ST_ACCESS_VIOLATION, "GetOPMInformation 4112B boundary probe");
            CHECK(fnGetCOPPInfo(fake_opm, two_pages, big_out) == ST_GRAPHICS_OPM_INVALID_HANDLE, "GetCOPPCompatibleOPMInfo 4096B boundary probe");
            VirtualFree(two_pages, 0, MEM_RELEASE);
        }
        ESP_END("OPM");
    }

    /* ================================================================
     * 3. Physical Monitors (5 exports)
     * ================================================================ */
    {
        ESP_BEGIN();
        UNICODE_STRING_T dev_ok, dev_bad;
        WCHAR bad_name[] = L"\\\\.\\DISPLAY99";
        init_us(&dev_ok, g_primary_dev);
        init_us(&dev_bad, bad_name);

        DWORD npm = 0;
        CHECK(fnGetNumPM(&dev_ok, &npm) == ST_SUCCESS && npm == 1, "GetNumberOfPhysicalMonitors valid");
        CHECK(fnGetNumPM(&dev_bad, &npm) == ST_GRAPHICS_INVALID_DISPLAY_ADAPTER, "GetNumberOfPhysicalMonitors bogus");
        CHECK(fnGetNumPM(&dev_ok, NULL) == ST_INVALID_PARAMETER, "GetNumberOfPhysicalMonitors NULL");

        HANDLE pm_arr[2] = { NULL, NULL };
        DWORD got_pm = 0;
        CHECK(fnGetPMs(&dev_ok, 0, &got_pm, pm_arr) == ST_BUFFER_TOO_SMALL, "GetPhysicalMonitors size=0");
        CHECK(fnGetPMs(&dev_ok, 1, &got_pm, pm_arr) == ST_SUCCESS && got_pm == 1 && pm_arr[0] != NULL, "GetPhysicalMonitors valid");

        WCHAR desc[128];
        memset(desc, 0, sizeof desc);
        CHECK(fnGetPMDesc(pm_arr[0], 0, desc) == ST_BUFFER_TOO_SMALL, "GetPhysicalMonitorDescription size=0");
        CHECK(fnGetPMDesc(pm_arr[0], 2, desc) == ST_BUFFER_TOO_SMALL, "GetPhysicalMonitorDescription tiny buf");
        CHECK(fnGetPMDesc(pm_arr[0], 128, desc) == ST_SUCCESS && desc[0] != 0, "GetPhysicalMonitorDescription valid");
        CHECK(fnGetPMDesc(pm_arr[0], 128, (LPWSTR)bad_page) == ST_ACCESS_VIOLATION, "GetPhysicalMonitorDescription PAGE_NOACCESS");
        CHECK(fnGetPMDesc(NULL, 128, (LPWSTR)bad_page) == ST_ACCESS_VIOLATION, "GetPhysicalMonitorDescription probe-before-handle");
        CHECK(fnDestroyPM(pm_arr[0]) == ST_SUCCESS, "DestroyPhysicalMonitorInternal valid");
        CHECK(fnDestroyPM(pm_arr[0]) == ST_GRAPHICS_INVALID_PHYSICAL_MONITOR_HANDLE, "DestroyPhysicalMonitorInternal double-destroy");
        CHECK(fnGetPMDesc(pm_arr[0], 128, desc) == ST_GRAPHICS_INVALID_PHYSICAL_MONITOR_HANDLE, "GetPhysicalMonitorDescription after destroy");

        /* GetPhysicalMonitorFromTargetInternal with primary adapter LUID (0x54540001, 0) */
        LUID luid_ok = { 0x54540001u, 0 };
        LUID luid_bad = { 0xDEADBEEFu, 0 };
        HANDLE pm_t = NULL;
        CHECK(fnGetPMTarget(&luid_ok, 0, 0, &pm_t) == ST_SUCCESS && pm_t != NULL, "GetPhysicalMonitorFromTargetInternal valid");
        if (pm_t) {
            CHECK(fnGetPMDesc(pm_t, 128, desc) == ST_SUCCESS && desc[0] != 0, "Target monitor desc valid");
            CHECK(fnDestroyPM(pm_t) == ST_SUCCESS, "Destroy target monitor");
        }
        CHECK(fnGetPMTarget(&luid_bad, 0, 0, &pm_t) == ST_GRAPHICS_INVALID_DISPLAY_ADAPTER, "GetPhysicalMonitorFromTargetInternal bad LUID");
        CHECK(fnGetPMTarget(&luid_ok, 99, 0, &pm_t) == ST_GRAPHICS_MONITOR_NOT_CONNECTED, "GetPhysicalMonitorFromTargetInternal bad target");
        CHECK(fnGetPMTarget((const LUID *)bad_page, 0, 0, &pm_t) == ST_ACCESS_VIOLATION, "GetPhysicalMonitorFromTargetInternal PAGE_NOACCESS");
        ESP_END("PhysicalMonitor");
    }

    /* ================================================================
     * 4. DX / DWM Surface Rendering & Session DIBs (6 exports)
     * ================================================================ */
    {
        ESP_BEGIN();
        HBITMAP dx1 = fnCreateBmDx(memdc, 64, 32, 87 /* DXGI_FORMAT_B8G8R8A8_UNORM */, NULL);
        CHECK(dx1 != NULL, "CreateBitmapFromDxSurface");
        BITMAP bm_info;
        memset(&bm_info, 0, sizeof bm_info);
        CHECK(GetObjectW(dx1, sizeof bm_info, &bm_info) == sizeof bm_info, "GetObjectW on DxSurface bitmap");
        CHECK(bm_info.bmWidth == 64 && bm_info.bmHeight == 32 && bm_info.bmBitsPixel == 32, "DxSurface dims 64x32x32");
        CHECK(fnCreateBmDx(memdc, 0, 32, 87, NULL) == NULL, "CreateBitmapFromDxSurface width=0");

        HBITMAP dx2 = fnCreateBmDx2(memdc, 16, 24, 87, 0, 0, NULL);
        CHECK(dx2 != NULL, "CreateBitmapFromDxSurface2");

        BOOL dev_rem = TRUE;
        CHECK(fnEndGdi(dx1, FALSE, &dev_rem, 0) == FALSE, "EndGdiRendering@16 before Begin fails");
        CHECK(fnBeginGdi(dx1, TRUE, 0) == TRUE, "BeginGdiRendering@12");
        CHECK(fnBeginGdi(dx1, FALSE, 0) == FALSE, "BeginGdiRendering@12 double-begin fails");
        CHECK(fnEndGdi(dx1, FALSE, (BOOL *)bad_page, 0) == FALSE, "EndGdiRendering@16 PAGE_NOACCESS");
        CHECK(fnEndGdi(dx1, FALSE, &dev_rem, 0) == TRUE && dev_rem == FALSE, "EndGdiRendering@16 succeeds");
        CHECK(fnEndGdi(dx1, FALSE, &dev_rem, 0) == FALSE, "EndGdiRendering@16 double-end fails");
        CHECK(fnBeginGdi(NULL, FALSE, 0) == FALSE, "BeginGdiRendering@12 NULL");
        DeleteObject(dx1);
        DeleteObject(dx2);

        /* M5 regression: 135 create/BeginGdiRendering/delete cycles (wraps 7-bit GDI gen) */
        for (int iter = 0; iter < 135; iter++) {
            HBITMAP tbm = CreateCompatibleBitmap(memdc, 4, 4);
            CHECK(tbm != NULL, "M5 iter %d CreateCompatibleBitmap", iter);
            CHECK(fnBeginGdi(tbm, FALSE, 0) == TRUE, "M5 iter %d BeginGdiRendering not poisoned by stale gen", iter);
            DeleteObject(tbm); /* delete while in_gdi_render == true */
        }

        BITMAPINFO bmi;
        memset(&bmi, 0, sizeof bmi);
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = 32;
        bmi.bmiHeader.biHeight = -16;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        HBITMAP sdib = fnCreateSessDib(memdc, NULL, 0, &bmi, DIB_RGB_COLORS);
        CHECK(sdib != NULL, "CreateSessionMappedDIBSection@20 anonymous");
        if (sdib) {
            memset(&bm_info, 0, sizeof bm_info);
            CHECK(GetObjectW(sdib, sizeof bm_info, &bm_info) == sizeof bm_info && bm_info.bmWidth == 32 && bm_info.bmHeight == 16, "SessionMappedDIB dims");
            DeleteObject(sdib);
        }
        CHECK(fnCreateSessDib(memdc, NULL, 0, (const BITMAPINFO *)bad_page, DIB_RGB_COLORS) == NULL, "CreateSessionMappedDIBSection@20 PAGE_NOACCESS");

        CHECK(fnDwmRemoting() == TRUE, "DwmCreatedBitmapRemotingOutput");
        CHECK(((pDwmRemoting)pOrd1014)() == TRUE, "DwmCreatedBitmapRemotingOutput ord 1014");
        ESP_END("DX_DWM_SessionDIB");
    }

    /* ================================================================
     * 5. DPI Scaling, Bitmap/Brush Attributes, PolyPatBlt, SetLayoutWidth (15)
     * ================================================================ */
    {
        ESP_BEGIN();
        /* M1: Bitmap attributes (SC_BB_STOCKOBJ = 1 toggles gdi_obj::stock + rejects invalid flags) */
        HBITMAP hb = CreateCompatibleBitmap(memdc, 16, 16);
        CHECK(hb != NULL, "CreateCompatibleBitmap");
        CHECK(fnGetBmAttr(hb) == 0, "GetBitmapAttributes initial 0");
        CHECK(fnSetBmAttr(hb, 0x2) == NULL, "SetBitmapAttributes invalid flag 0x2 rejected");
        CHECK(fnClrBmAttr(hb, 0x4) == NULL, "ClearBitmapAttributes invalid flag 0x4 rejected");
        CHECK(fnSetBmAttr(hb, 0x1) == hb && fnGetBmAttr(hb) == 0x1, "SetBitmapAttributes SC_BB_STOCKOBJ");
        CHECK(DeleteObject(hb) == TRUE && GetObjectType(hb) == OBJ_BITMAP, "Stock-promoted bitmap survives DeleteObject");
        CHECK(fnClrBmAttr(hb, 0x1) == hb && fnGetBmAttr(hb) == 0x0, "ClearBitmapAttributes SC_BB_STOCKOBJ -> 0");
        CHECK(DeleteObject(hb) == TRUE && GetObjectType(hb) == 0, "Cleared bitmap deleted by DeleteObject");
        CHECK(fnSetBmAttr(NULL, 1) == NULL && fnClrBmAttr(NULL, 1) == NULL && fnGetBmAttr(NULL) == 0, "BitmapAttributes NULL");

        /* M1: Brush attributes (SC_BB_STOCKOBJ = 1 toggles gdi_obj::stock + protects system stock brush) */
        HBRUSH hbr = CreateSolidBrush(RGB(10, 20, 30));
        CHECK(hbr != NULL, "CreateSolidBrush");
        CHECK(fnGetBrAttr(hbr) == 0, "GetBrushAttributes initial 0");
        CHECK(fnSetBrAttr(hbr, 0x2) == NULL, "SetBrushAttributes invalid flag 0x2 rejected");
        CHECK(fnSetBrAttr(hbr, 0x1) == hbr && fnGetBrAttr(hbr) == 0x1, "SetBrushAttributes SC_BB_STOCKOBJ");
        CHECK(DeleteObject(hbr) == TRUE && GetObjectType(hbr) == OBJ_BRUSH, "Stock-promoted brush survives DeleteObject");
        CHECK(fnClrBrAttr(hbr, 0x1) == hbr && fnGetBrAttr(hbr) == 0x0, "ClearBrushAttributes SC_BB_STOCKOBJ -> 0");
        CHECK(DeleteObject(hbr) == TRUE && GetObjectType(hbr) == 0, "Cleared brush deleted by DeleteObject");
        HBRUSH stock_white = (HBRUSH)GetStockObject(WHITE_BRUSH);
        CHECK(fnGetBrAttr(stock_white) == 1u, "Stock brush has SC_BB_STOCKOBJ");
        CHECK(fnClrBrAttr(stock_white, 1u) == NULL && fnGetBrAttr(stock_white) == 1u, "System stock brush protected from ClearBrushAttributes");
        CHECK(fnSetBrAttr(NULL, 1) == NULL && fnClrBrAttr(NULL, 1) == NULL && fnGetBrAttr(NULL) == 0, "BrushAttributes NULL");

        /* DPI Scale values & Scaled bitmaps */
        UINT dc_scale = fnGetDcDpi(memdc);
        CHECK(dc_scale >= 1, "GetDCDpiScaleValue >= 1 (got %u)", dc_scale);
        CHECK(fnGetDcDpi(NULL) == 0, "GetDCDpiScaleValue(NULL) == 0");

        HBITMAP sbm = fnCreateScaledBm(memdc, 20, 10, 2);
        CHECK(sbm != NULL, "CreateScaledCompatibleBitmap 2x");
        BITMAP bm_info;
        memset(&bm_info, 0, sizeof bm_info);
        CHECK(GetObjectW(sbm, sizeof bm_info, &bm_info) == sizeof bm_info && bm_info.bmWidth == 40 && bm_info.bmHeight == 20, "ScaledCompatibleBitmap dims 40x20");
        CHECK(fnGetBmDpi(sbm) == 2, "GetBitmapDpiScaleValue == 2");
        CHECK(fnGetBmDpi(NULL) == 0, "GetBitmapDpiScaleValue(NULL) == 0");
        CHECK(fnCreateScaledBm(memdc, 20, 10, 99) == NULL, "CreateScaledCompatibleBitmap bad scale");
        DeleteObject(sbm);

        BITMAPINFO bmi;
        memset(&bmi, 0, sizeof bmi);
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = 16;
        bmi.bmiHeader.biHeight = -16;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        void *bits = NULL;
        HBITMAP dib2x = fnCreateDpiDib(memdc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0, 2);
        CHECK(dib2x != NULL && bits != NULL, "CreateDPIScaledDIBSection 2x");
        if (dib2x) {
            memset(&bm_info, 0, sizeof bm_info);
            CHECK(GetObjectW(dib2x, sizeof bm_info, &bm_info) == sizeof bm_info && bm_info.bmWidth == 32 && bm_info.bmHeight == 32, "DPIScaledDIBSection dims 32x32");
            CHECK(fnGetBmDpi(dib2x) == 2, "DPIScaledDIBSection scale == 2");
            DeleteObject(dib2x);
        }
        CHECK(fnCreateDpiDib(memdc, (const BITMAPINFO *)bad_page, DIB_RGB_COLORS, &bits, NULL, 0, 2) == NULL, "CreateDPIScaledDIBSection PAGE_NOACCESS bmi");
        CHECK(fnCreateDpiDib(memdc, &bmi, DIB_RGB_COLORS, (void **)bad_page, NULL, 0, 2) == NULL, "CreateDPIScaledDIBSection PAGE_NOACCESS bits");

        /* GetCurrentDpiInfo */
        GDI_DPI_INFO_T dinfo;
        memset(&dinfo, 0, sizeof dinfo);
        CHECK(fnGetCurDpi(g_primary_mon, &dinfo) == ST_SUCCESS && dinfo.cur_dpi >= 96 && dinfo.scale_factor >= 100,
              "GetCurrentDpiInfo valid (dpi=%u, sf=%u)", dinfo.cur_dpi, dinfo.scale_factor);
        CHECK(fnGetCurDpi(NULL, &dinfo) == ST_INVALID_PARAMETER, "GetCurrentDpiInfo NULL monitor");
        CHECK(fnGetCurDpi(g_primary_mon, (GDI_DPI_INFO_T *)bad_page) == ST_ACCESS_VIOLATION, "GetCurrentDpiInfo PAGE_NOACCESS");

        /* ScaleRgn + ScaleValues */
        HRGN rgn = CreateRectRgn(2, 4, 12, 24);
        CHECK(rgn != NULL, "CreateRectRgn");
        CHECK(fnScaleRgn(memdc, rgn) == TRUE, "ScaleRgn valid");
        CHECK(fnScaleRgn(NULL, rgn) == FALSE && fnScaleRgn(memdc, NULL) == FALSE, "ScaleRgn invalid");
        DeleteObject(rgn);

        LONG vals[4] = { 10, -20, 30, 40 };
        CHECK(fnScaleVals(memdc, vals, 4) == TRUE, "ScaleValues valid");
        CHECK(fnScaleVals(memdc, vals, 0) == TRUE, "ScaleValues count=0");
        CHECK(fnScaleVals(NULL, vals, 4) == FALSE, "ScaleValues NULL DC");
        CHECK(fnScaleVals(memdc, (LONG *)bad_page, 4) == FALSE, "ScaleValues PAGE_NOACCESS");

        /* PolyPatBlt pixel-level verification */
        BITMAPINFO pbmi;
        memset(&pbmi, 0, sizeof pbmi);
        pbmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        pbmi.bmiHeader.biWidth = 32;
        pbmi.bmiHeader.biHeight = -32;
        pbmi.bmiHeader.biPlanes = 1;
        pbmi.bmiHeader.biBitCount = 32;
        pbmi.bmiHeader.biCompression = BI_RGB;
        uint32_t *px = NULL;
        HBITMAP canvas = CreateDIBSection(memdc, &pbmi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
        CHECK(canvas != NULL && px != NULL, "CreateDIBSection for PolyPatBlt");
        HGDIOBJ old_bm = SelectObject(memdc, canvas);
        HBRUSH red_br = CreateSolidBrush(RGB(255, 0, 0));
        HBRUSH grn_br = CreateSolidBrush(RGB(0, 255, 0));
        HBRUSH orig_br = (HBRUSH)GetCurrentObject(memdc, OBJ_BRUSH);
        POLYPATBLT_T rects[2] = {
            { 0, 0, 16, 16, red_br },
            { 16, 0, 16, 16, grn_br },
        };
        CHECK(fnPolyPatBlt(memdc, PATCOPY, rects, 2, 0) == TRUE, "PolyPatBlt 2 rects");
        CHECK((px[2 * 32 + 2] & 0xFFFFFFu) == 0xFF0000u, "PolyPatBlt rect0 pixel red (got 0x%08x)", px[2 * 32 + 2]);
        CHECK((px[2 * 32 + 18] & 0xFFFFFFu) == 0x00FF00u, "PolyPatBlt rect1 pixel green (got 0x%08x)", px[2 * 32 + 18]);
        CHECK(GetCurrentObject(memdc, OBJ_BRUSH) == orig_br, "PolyPatBlt preserved DC brush");
        CHECK(fnPolyPatBlt(memdc, PATCOPY, rects, 2, 1) == FALSE, "PolyPatBlt nonzero mode rejected");
        CHECK(fnPolyPatBlt(memdc, PATCOPY, (const POLYPATBLT_T *)bad_page, 2, 0) == FALSE, "PolyPatBlt PAGE_NOACCESS");
        /* M2 regression: HRGN passed as hBrush must be rejected and must NOT clobber clip region */
        HRGN clip_orig = CreateRectRgn(0, 0, 20, 20);
        HRGN bogus_rgn = CreateRectRgn(1, 1, 5, 5);
        SelectClipRgn(memdc, clip_orig);
        POLYPATBLT_T bad_rect = { 0, 0, 8, 8, (HBRUSH)bogus_rgn };
        CHECK(fnPolyPatBlt(memdc, PATCOPY, &bad_rect, 1, 0) == FALSE, "PolyPatBlt rejects HRGN as hBrush");
        RECT cbox = { 0, 0, 0, 0 };
        GetClipBox(memdc, &cbox);
        CHECK(cbox.left == 0 && cbox.top == 0 && cbox.right == 20 && cbox.bottom == 20,
              "PolyPatBlt with HRGN did not clobber clip region (got %ld,%ld,%ld,%ld)",
              cbox.left, cbox.top, cbox.right, cbox.bottom);
        SelectClipRgn(memdc, NULL);
        DeleteObject(clip_orig);
        DeleteObject(bogus_rgn);
        SelectObject(memdc, old_bm);
        DeleteObject(red_br);
        DeleteObject(grn_br);
        DeleteObject(canvas);

        /* SetLayoutWidth */
        DWORD old_l = fnSetLayoutW(memdc, 640, LAYOUT_RTL);
        CHECK(old_l == 0 && GetLayout(memdc) == LAYOUT_RTL, "SetLayoutWidth sets LAYOUT_RTL");
        CHECK(fnSetLayoutW(memdc, 0, 0) == LAYOUT_RTL && GetLayout(memdc) == 0, "SetLayoutWidth restores 0");
        CHECK(fnSetLayoutW(NULL, 100, 1) == GDI_ERROR, "SetLayoutWidth NULL DC");
        ESP_END("DPI_Attrs_PolyPatBlt_Layout");
    }

    /* ================================================================
     * 6. Display / Fullscreen / Screen DC Internals (5 exports)
     * ================================================================ */
    {
        ESP_BEGIN();
        /* GdiFullscreenControl */
        DWORD fin = 0;
        ULONG fout_len = sizeof(DWORD);
        DWORD fout = 0;
        CHECK(fnFullCtrl(0, &fin, sizeof fin, &fout, &fout_len) == ST_NOT_SUPPORTED, "GdiFullscreenControl cmd=0");
        CHECK(fnFullCtrl(99, NULL, 0, NULL, NULL) == ST_INVALID_PARAMETER, "GdiFullscreenControl invalid cmd");
        CHECK(fnFullCtrl(0, bad_page, 16, NULL, NULL) == ST_ACCESS_VIOLATION, "GdiFullscreenControl PAGE_NOACCESS in");
        CHECK(fnFullCtrl(0, NULL, 0, bad_page, &fout_len) == ST_ACCESS_VIOLATION, "GdiFullscreenControl PAGE_NOACCESS out");

        /* GdiGetBitmapBitsSize */
        BITMAPINFOHEADER h32;
        memset(&h32, 0, sizeof h32);
        h32.biSize = sizeof h32; h32.biWidth = 10; h32.biHeight = -10; h32.biPlanes = 1; h32.biBitCount = 32;
        CHECK(fnGetBmBitsSz(&h32) == 400u, "GdiGetBitmapBitsSize 32bpp 10x10 == 400");
        BITMAPINFOHEADER h24 = h32;
        h24.biWidth = 3; h24.biHeight = 2; h24.biBitCount = 24; /* stride = align4(9) = 12, total = 24 */
        CHECK(fnGetBmBitsSz(&h24) == 24u, "GdiGetBitmapBitsSize 24bpp 3x2 == 24");
        BITMAPINFOHEADER hrle = h32;
        hrle.biBitCount = 8; hrle.biCompression = BI_RLE8; hrle.biSizeImage = 1234;
        CHECK(fnGetBmBitsSz(&hrle) == 1234u, "GdiGetBitmapBitsSize BI_RLE8 == biSizeImage");
        BITMAPINFOHEADER hovf = h32;
        hovf.biWidth = 0x40000000; hovf.biHeight = 16;
        CHECK(fnGetBmBitsSz(&hovf) == 0u, "GdiGetBitmapBitsSize overflow -> 0");
        CHECK(fnGetBmBitsSz(NULL) == 0u, "GdiGetBitmapBitsSize NULL -> 0");
        CHECK(fnGetBmBitsSz((const BITMAPINFOHEADER *)bad_page) == 0u, "GdiGetBitmapBitsSize PAGE_NOACCESS -> 0");

        /* GdiGetDC / GdiIsScreenDC / GdiReleaseDC */
        CHECK(fnGdiGetDC(NULL) == NULL, "GdiGetDC(NULL) == NULL");
        CHECK(fnGdiGetDC((HANDLE)(uintptr_t)0x12345) == NULL, "GdiGetDC(bogus) == NULL");
        HANDLE hspool = fnGetSpool ? fnGetSpool(L"TestPrinter", NULL, L"Doc") : NULL;
        CHECK(hspool != NULL, "GdiGetSpoolFileHandle");
        if (hspool) {
            HDC sdc = fnGdiGetDC(hspool);
            CHECK(sdc != NULL, "GdiGetDC(hspool)");
            CHECK(fnGdiGetDC(hspool) == sdc, "GdiGetDC returns cached DC for spool handle");
            CHECK(fnGdiIsScreenDC(sdc) == FALSE, "GdiIsScreenDC(spoolDC) == FALSE");
            /* M4 regression: deleting cached DC via DeleteDC must evict stale entry so next GdiGetDC returns a live DC */
            CHECK(DeleteDC(sdc) == TRUE, "DeleteDC(spoolDC)");
            HDC sdc2 = fnGdiGetDC(hspool);
            CHECK(sdc2 != NULL && GetObjectType(sdc2) != 0, "GdiGetDC after DeleteDC allocates fresh live DC");
            CHECK(fnGdiRelDC(sdc2) == TRUE, "GdiReleaseDC(spoolDC) == TRUE");
            fnDelSpool(hspool);
        }
        HDC scr = GetDC(NULL);
        CHECK(scr != NULL, "GetDC(NULL)");
        CHECK(fnGdiIsScreenDC(scr) == TRUE, "GdiIsScreenDC(screenDC) == TRUE");
        CHECK(fnGdiIsScreenDC(memdc) == FALSE, "GdiIsScreenDC(memDC) == FALSE");
        CHECK(fnGdiIsScreenDC(NULL) == FALSE, "GdiIsScreenDC(NULL) == FALSE");
        CHECK(fnGdiRelDC(scr) == TRUE, "GdiReleaseDC(screenDC) == TRUE");
        CHECK(fnGdiRelDC(memdc) == FALSE, "GdiReleaseDC(memDC) == FALSE");
        CHECK(fnGdiRelDC(NULL) == FALSE, "GdiReleaseDC(NULL) == FALSE");
        ESP_END("Display_ScreenDC");
    }

    DeleteDC(memdc);
    DeleteDC(memdc2);
    VirtualFree(bad_page, 0, MEM_RELEASE);

    if (g_fail) {
        printf("GDI_OPM_ICM_555 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("GDI_OPM_ICM_555 OK\n");
    return 0;
}
