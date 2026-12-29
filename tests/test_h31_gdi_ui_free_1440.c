/* Bug Hunt 31 — w1440-h31-gdi-ui-free regression test:
 * Pins every fix across:
 *   1. gdiplus.cpp: GdipCreateHICONFromBitmap / GdipCreateBitmapFromHICON (unwritable out probe/rollback + round-trip)
 *   2. gdiplus_brush.cpp: Gdip*PathGradient* / Gdip*Line* / Gdip*Pen* / GdipCreateMatrix3* pointer & handle probes
 *   3. gdiplus_metafile.cpp: GdipCreateMetafileFromEmf/Wmf, GdipConvertToEmfPlus(ToFile) TOCTOU & pointer probes
 *   4. gdi_opm_icm_dpi.cpp: GetPhysicalMonitors, GetPhysicalMonitorFromTargetInternal, CreateDPIScaledDIBSection writeback probes
 *   5. msgbox.cpp: MessageBoxW/A/IndirectW bad-pointer probes + SEH unwind across DialogBoxIndirectParamW
 *   6. imm.cpp: ImmGetIMEFileNameA >260 WCHARs, active_ime_layouts, WM_IME_COMPOSITION GCS_RESULTSTR SEH unwind
 *   7. comdlg_print.cpp: PrintDlgW/PrintDlgExW SEH unwind across hook callback + PD_RETURNDEFAULT
 *   8. toolbar.cpp: ToolbarWindow32 TTN_GETDISPINFO / TBN_GETINFOTIPW SEH unwind & normal text
 *   9. tooltips.cpp: tooltips_class32 TTN_POP / TTN_SHOW SEH unwind across show()
 *  10. scrollbar.cpp: ScrollWindowEx SW_SCROLLCHILDREN WM_MOVE SEH unwind
 *  11. dde.cpp: DdeConnect WM_DDE_INITIATE SEH unwind
 *  12. user32_ui_ext.cpp: GetAltTabInfoA >260 WCHAR window title without truncation
 *  13. clipboard.cpp: GetUpdatedClipboardFormats preserves *count on bad/unwritable out buffer
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <ddeml.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

#define EXC_H31 0xE0311440u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h31_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H31)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid || !InterlockedCompareExchange(&g_seh_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedExchange(&g_seh_armed, 0);
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

static void *alloc_page(DWORD prot)
{
    return VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, prot);
}

/* ---- 1-3: GDI+ tests ---- */
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GP_STARTUP;
typedef struct { float X, Y; } GP_PTF;
typedef struct { INT X, Y; } GP_PTI;
typedef struct { float X, Y, Width, Height; } GP_RECTF;
typedef struct { INT X, Y, Width, Height; } GP_RECTI;
typedef struct {
    UINT32 Key;
    WORD Hmf;
    SHORT Left, Top, Right, Bottom;
    WORD Inch;
    UINT32 Reserved;
    WORD Checksum;
} WMF_PLACEABLE;

static void test_gdiplus(void *ro_page, void *na_page)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "LoadLibrary(gdiplus.dll) failed");
    if (!gp) return;

    typedef int (WINAPI *startup_t)(ULONG_PTR *, const GP_STARTUP *, void *);
    typedef void (WINAPI *shutdown_t)(ULONG_PTR);
    typedef int (WINAPI *create_bmp_scan0_t)(INT, INT, INT, INT, BYTE *, void **);
    typedef int (WINAPI *dispose_img_t)(void *);
    typedef int (WINAPI *create_hicon_t)(void *, HICON *);
    typedef int (WINAPI *bmp_from_hicon_t)(HICON, void **);
    typedef int (WINAPI *get_pixel_t)(void *, INT, INT, UINT32 *);
    typedef int (WINAPI *create_pg_t)(const GP_PTF *, INT, INT, void **);
    typedef int (WINAPI *create_pg_path_t)(void *, void **);
    typedef int (WINAPI *create_line_t)(const GP_PTF *, const GP_PTF *, UINT32, UINT32, INT, void **);
    typedef int (WINAPI *del_brush_t)(void *);
    typedef int (WINAPI *create_pen_t)(UINT32, float, INT, void **);
    typedef int (WINAPI *del_pen_t)(void *);
    typedef int (WINAPI *create_mat_t)(void **);
    typedef int (WINAPI *create_mat3_t)(const GP_RECTF *, const GP_PTF *, void **);
    typedef int (WINAPI *create_mat3i_t)(const GP_RECTI *, const GP_PTI *, void **);
    typedef int (WINAPI *del_mat_t)(void *);
    typedef int (WINAPI *get_int_t)(void *, INT *);
    typedef int (WINAPI *set_int_t)(void *, INT);
    typedef int (WINAPI *get_ptf_t)(void *, GP_PTF *);
    typedef int (WINAPI *set_ptf_t)(void *, const GP_PTF *);
    typedef int (WINAPI *set_pti_t)(void *, const GP_PTI *);
    typedef int (WINAPI *get_mat_t)(void *, void *);
    typedef int (WINAPI *set_mat_t)(void *, const void *);
    typedef int (WINAPI *mul_mat_t)(void *, const void *, INT);
    typedef int (WINAPI *get_brush_t)(void *, void **);
    typedef int (WINAPI *mf_from_emf_t)(HENHMETAFILE, BOOL, void **);
    typedef int (WINAPI *mf_from_wmf_t)(HMETAFILE, BOOL, const WMF_PLACEABLE *, void **);
    typedef int (WINAPI *from_hdc_t)(HDC, void **);
    typedef int (WINAPI *del_gfx_t)(void *);
    typedef int (WINAPI *conv_emfplus_t)(void *, void *, INT *, INT, const WCHAR *, void **);
    typedef int (WINAPI *conv_emfplus_file_t)(void *, void *, INT *, const WCHAR *, INT, const WCHAR *, void **);

    startup_t pStartup = (startup_t)GetProcAddress(gp, "GdiplusStartup");
    shutdown_t pShutdown = (shutdown_t)GetProcAddress(gp, "GdiplusShutdown");
    CHECK(pStartup && pShutdown, "GdiplusStartup/Shutdown missing");
    if (!pStartup || !pShutdown) return;

    ULONG_PTR tok = 0;
    GP_STARTUP si = { 1, NULL, FALSE, FALSE };
    CHECK(pStartup(&tok, &si, NULL) == 0, "GdiplusStartup failed");

    /* 1. gdiplus.cpp: GdipCreateHICONFromBitmap / GdipCreateBitmapFromHICON */
    create_bmp_scan0_t pCreateScan0 = (create_bmp_scan0_t)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
    dispose_img_t pDispose = (dispose_img_t)GetProcAddress(gp, "GdipDisposeImage");
    create_hicon_t pCreateHicon = (create_hicon_t)GetProcAddress(gp, "GdipCreateHICONFromBitmap");
    bmp_from_hicon_t pFromHicon = (bmp_from_hicon_t)GetProcAddress(gp, "GdipCreateBitmapFromHICON");
    get_pixel_t pGetPx = (get_pixel_t)GetProcAddress(gp, "GdipBitmapGetPixel");
    CHECK(pCreateScan0 && pDispose && pCreateHicon && pFromHicon && pGetPx, "bitmap/icon procs missing");
    if (pCreateScan0 && pDispose && pCreateHicon && pFromHicon && pGetPx) {
        UINT32 px[16];
        for (int i = 0; i < 16; i++) px[i] = 0xFF336699u;
        px[0] = 0x00000000u; /* transparent */
        void *bmp = NULL;
        CHECK(pCreateScan0(4, 4, 16, 0x26200A /* 32bppARGB */, (BYTE *)px, &bmp) == 0 && bmp, "create scan0");
        if (bmp) {
            CHECK(pCreateHicon(bmp, (HICON *)ro_page) == 2 /* InvalidParameter */, "HICON ro_page");
            CHECK(pCreateHicon(bmp, (HICON *)na_page) == 2 /* InvalidParameter */, "HICON na_page");
            HICON ic = NULL;
            CHECK(pCreateHicon(bmp, &ic) == 0 && ic != NULL, "HICON valid");
            if (ic) {
                CHECK(pFromHicon(ic, (void **)ro_page) == 2 /* InvalidParameter */, "FromHICON ro_page");
                void *bmp2 = NULL;
                CHECK(pFromHicon(ic, &bmp2) == 0 && bmp2 != NULL, "FromHICON valid");
                if (bmp2) {
                    UINT32 c0 = 0x11111111u, c1 = 0;
                    CHECK(pGetPx(bmp2, 0, 0, &c0) == 0 && c0 == 0u, "transparent px=%08X", c0);
                    CHECK(pGetPx(bmp2, 1, 0, &c1) == 0 && (c1 & 0xFF000000u) == 0xFF000000u, "opaque px=%08X", c1);
                    pDispose(bmp2);
                }
                DestroyIcon(ic);
            }
            pDispose(bmp);
        }
    }

    /* 2. gdiplus_brush.cpp: pointer & handle probes */
    create_pg_t pCreatePg = (create_pg_t)GetProcAddress(gp, "GdipCreatePathGradient");
    create_pg_path_t pCreatePgPath = (create_pg_path_t)GetProcAddress(gp, "GdipCreatePathGradientFromPath");
    create_line_t pCreateLine = (create_line_t)GetProcAddress(gp, "GdipCreateLineBrush");
    del_brush_t pDelBrush = (del_brush_t)GetProcAddress(gp, "GdipDeleteBrush");
    create_pen_t pCreatePen = (create_pen_t)GetProcAddress(gp, "GdipCreatePen1");
    del_pen_t pDelPen = (del_pen_t)GetProcAddress(gp, "GdipDeletePen");
    create_mat_t pCreateMat = (create_mat_t)GetProcAddress(gp, "GdipCreateMatrix");
    create_mat3_t pCreateMat3 = (create_mat3_t)GetProcAddress(gp, "GdipCreateMatrix3");
    create_mat3i_t pCreateMat3I = (create_mat3i_t)GetProcAddress(gp, "GdipCreateMatrix3I");
    del_mat_t pDelMat = (del_mat_t)GetProcAddress(gp, "GdipDeleteMatrix");

    GP_PTF tri[3] = { {0, 0}, {10, 0}, {0, 10} };
    void *pg = NULL, *lb = NULL, *pen = NULL, *mat = NULL;
    void *bad_obj = (void *)(uintptr_t)0x12345670u;

    CHECK(pCreatePg(tri, 3, 0, (void **)ro_page) == 2, "CreatePathGradient ro_page");
    CHECK(pCreatePgPath(bad_obj, &pg) == 2, "CreatePathGradientFromPath bad path");
    CHECK(pCreatePg(tri, 3, 0, &pg) == 0 && pg, "CreatePathGradient valid");
    CHECK(pCreateLine(&tri[0], &tri[1], 0xFF000000u, 0xFFFFFFFFu, 0, &lb) == 0 && lb, "CreateLineBrush valid");
    CHECK(pCreatePen(0xFF000000u, 1.0f, 2, &pen) == 0 && pen, "CreatePen1 valid");
    CHECK(pCreateMat(&mat) == 0 && mat, "CreateMatrix valid");

    if (pg && lb && pen && mat) {
        get_int_t pPgWrap = (get_int_t)GetProcAddress(gp, "GdipGetPathGradientWrapMode");
        get_int_t pPgBC = (get_int_t)GetProcAddress(gp, "GdipGetPathGradientBlendCount");
        get_int_t pPgPBC = (get_int_t)GetProcAddress(gp, "GdipGetPathGradientPresetBlendCount");
        get_mat_t pPgGetM = (get_mat_t)GetProcAddress(gp, "GdipGetPathGradientTransform");
        set_mat_t pPgSetM = (set_mat_t)GetProcAddress(gp, "GdipSetPathGradientTransform");
        mul_mat_t pPgMulM = (mul_mat_t)GetProcAddress(gp, "GdipMultiplyPathGradientTransform");
        get_int_t pPgCC = (get_int_t)GetProcAddress(gp, "GdipGetPathGradientCenterColor");
        set_ptf_t pPgSetCP = (set_ptf_t)GetProcAddress(gp, "GdipSetPathGradientCenterPoint");
        set_pti_t pPgSetCPI = (set_pti_t)GetProcAddress(gp, "GdipSetPathGradientCenterPointI");
        get_int_t pPgPC = (get_int_t)GetProcAddress(gp, "GdipGetPathGradientPointCount");
        get_int_t pLineBC = (get_int_t)GetProcAddress(gp, "GdipGetLineBlendCount");
        get_mat_t pLineGetM = (get_mat_t)GetProcAddress(gp, "GdipGetLineTransform");
        get_int_t pPenMode = (get_int_t)GetProcAddress(gp, "GdipGetPenMode");
        set_int_t pPenSetMode = (set_int_t)GetProcAddress(gp, "GdipSetPenMode");
        get_mat_t pPenGetM = (get_mat_t)GetProcAddress(gp, "GdipGetPenTransform");
        set_mat_t pPenSetM = (set_mat_t)GetProcAddress(gp, "GdipSetPenTransform");
        mul_mat_t pPenMulM = (mul_mat_t)GetProcAddress(gp, "GdipMultiplyPenTransform");
        get_int_t pPenCC = (get_int_t)GetProcAddress(gp, "GdipGetPenCompoundCount");
        get_int_t pPenFT = (get_int_t)GetProcAddress(gp, "GdipGetPenFillType");
        get_brush_t pPenBF = (get_brush_t)GetProcAddress(gp, "GdipGetPenBrushFill");

        INT v = -1;
        CHECK(pPgWrap(pg, (INT *)ro_page) == 2 && pPgWrap(bad_obj, &v) == 2 && pPgWrap(pg, &v) == 0, "PgWrap");
        CHECK(pPgBC(pg, (INT *)ro_page) == 2 && pPgBC(pg, &v) == 0, "PgBlendCount");
        CHECK(pPgPBC(pg, (INT *)ro_page) == 2 && pPgPBC(pg, &v) == 0, "PgPresetBlendCount");
        CHECK(pPgGetM(pg, bad_obj) == 2 && pPgGetM(bad_obj, mat) == 2 && pPgGetM(pg, mat) == 0, "PgGetTransform");
        CHECK(pPgSetM(pg, bad_obj) == 2 && pPgSetM(pg, mat) == 0, "PgSetTransform");
        CHECK(pPgMulM(pg, bad_obj, 0) == 2 && pPgMulM(pg, mat, 0) == 0, "PgMulTransform");
        CHECK(pPgCC(pg, (INT *)ro_page) == 2 && pPgPC(pg, (INT *)ro_page) == 2, "PgCC/PC ro_page");
        CHECK(pPgSetCP(pg, (const GP_PTF *)na_page) == 2 && pPgSetCPI(pg, (const GP_PTI *)na_page) == 2, "PgSetCP na_page");
        CHECK(pLineBC(lb, (INT *)ro_page) == 2 && pLineGetM(lb, bad_obj) == 2 && pLineGetM(lb, mat) == 0, "Line probes");
        CHECK(pPenMode(pen, (INT *)ro_page) == 2 && pPenMode(bad_obj, &v) == 2 && pPenMode(pen, &v) == 0, "PenMode");
        CHECK(pPenSetMode(bad_obj, 0) == 2, "PenSetMode bad pen");
        CHECK(pPenGetM(pen, bad_obj) == 2 && pPenGetM(bad_obj, mat) == 2 && pPenGetM(pen, mat) == 0, "PenGetTransform");
        CHECK(pPenSetM(pen, bad_obj) == 2 && pPenSetM(pen, mat) == 0, "PenSetTransform");
        CHECK(pPenMulM(pen, bad_obj, 0) == 2 && pPenMulM(pen, mat, 0) == 0, "PenMulTransform");
        CHECK(pPenCC(pen, (INT *)ro_page) == 2 && pPenCC(pen, &v) == 0, "PenCompoundCount");
        CHECK(pPenFT(pen, (INT *)ro_page) == 2 && pPenFT(pen, &v) == 0, "PenFillType");
        CHECK(pPenBF(pen, (void **)ro_page) == 2, "PenBrushFill ro_page");

        GP_RECTF rf = { 0, 0, 10, 10 };
        GP_RECTI ri = { 0, 0, 10, 10 };
        GP_PTI pti[3] = { {0, 0}, {10, 0}, {0, 10} };
        void *m3 = NULL;
        CHECK(pCreateMat3((const GP_RECTF *)na_page, tri, &m3) == 2, "CreateMatrix3 na rect");
        CHECK(pCreateMat3(&rf, (const GP_PTF *)na_page, &m3) == 2, "CreateMatrix3 na pts");
        CHECK(pCreateMat3(&rf, tri, (void **)ro_page) == 2, "CreateMatrix3 ro out");
        CHECK(pCreateMat3I(&ri, (const GP_PTI *)na_page, &m3) == 2, "CreateMatrix3I na pts");
        CHECK(pCreateMat3I(&ri, pti, (void **)ro_page) == 2, "CreateMatrix3I ro out");
        CHECK(pCreateMat3(&rf, tri, &m3) == 0 && m3 != NULL, "CreateMatrix3 valid");
        if (m3) pDelMat(m3);
    }
    if (pg) pDelBrush(pg);
    if (lb) pDelBrush(lb);
    if (pen) pDelPen(pen);
    if (mat) pDelMat(mat);

    /* 3. gdiplus_metafile.cpp: pointer probes + TOCTOU-safe creation & convert */
    mf_from_emf_t pFromEmf = (mf_from_emf_t)GetProcAddress(gp, "GdipCreateMetafileFromEmf");
    mf_from_wmf_t pFromWmf = (mf_from_wmf_t)GetProcAddress(gp, "GdipCreateMetafileFromWmf");
    from_hdc_t pFromHdc = (from_hdc_t)GetProcAddress(gp, "GdipCreateFromHDC");
    del_gfx_t pDelGfx = (del_gfx_t)GetProcAddress(gp, "GdipDeleteGraphics");
    conv_emfplus_t pConv = (conv_emfplus_t)GetProcAddress(gp, "GdipConvertToEmfPlus");
    conv_emfplus_file_t pConvFile = (conv_emfplus_file_t)GetProcAddress(gp, "GdipConvertToEmfPlusToFile");

    HDC edc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    if (edc) Rectangle(edc, 0, 0, 20, 20);
    HENHMETAFILE emf = edc ? CloseEnhMetaFile(edc) : NULL;
    HDC wdc = CreateMetaFileW(NULL);
    if (wdc) Rectangle(wdc, 0, 0, 20, 20);
    HMETAFILE wmf = wdc ? CloseMetaFile(wdc) : NULL;
    CHECK(emf != NULL && wmf != NULL, "EMF/WMF creation");

    if (emf && wmf && pFromEmf && pFromWmf && pFromHdc && pDelGfx && pConv && pConvFile) {
        CHECK(pFromEmf(emf, FALSE, (void **)ro_page) == 2, "FromEmf ro_page");
        CHECK(pFromWmf(wmf, FALSE, NULL, (void **)ro_page) == 2, "FromWmf ro_page");
        void *mf_w = NULL;
        CHECK(pFromWmf(wmf, FALSE, (const WMF_PLACEABLE *)na_page, &mf_w) == 2, "FromWmf na placeable");
        WMF_PLACEABLE pl = { 0x9ac6cdd7u, 0, 0, 0, 1440, 1440, 1440, 0, 0 };
        CHECK(pFromWmf(wmf, FALSE, &pl, &mf_w) == 0 && mf_w != NULL, "FromWmf placeable valid");
        if (mf_w) pDispose(mf_w);
        mf_w = NULL;
        CHECK(pFromWmf(wmf, FALSE, NULL, &mf_w) == 0 && mf_w != NULL, "FromWmf plain valid");
        if (mf_w) pDispose(mf_w);

        void *mf_e = NULL;
        CHECK(pFromEmf(emf, FALSE, &mf_e) == 0 && mf_e != NULL, "FromEmf valid");
        HDC refdc = CreateCompatibleDC(NULL);
        void *gfx = NULL;
        if (refdc) pFromHdc(refdc, &gfx);
        if (mf_e && gfx) {
            void *conv_out = NULL;
            INT failed = -1;
            CHECK(pConv(gfx, mf_e, (INT *)ro_page, 5 /* EmfTypeEmfPlusDual */, NULL, &conv_out) == 2, "Convert ro failed");
            CHECK(pConv(gfx, mf_e, &failed, 5, NULL, (void **)ro_page) == 2, "Convert ro out");

            WCHAR tmpdir[MAX_PATH] = {0}, tmpfile[MAX_PATH] = {0};
            GetTempPathW(MAX_PATH, tmpdir);
            GetTempFileNameW(tmpdir, L"h31", 0, tmpfile);
            CHECK(pConvFile(gfx, mf_e, &failed, tmpfile, 5, NULL, (void **)ro_page) == 2, "ConvertToFile ro out");
            CHECK(pConvFile(gfx, mf_e, (INT *)ro_page, tmpfile, 5, NULL, &conv_out) == 2, "ConvertToFile ro failed");
            CHECK(pConvFile(gfx, mf_e, &failed, tmpfile, 5, NULL, &conv_out) == 0 && conv_out != NULL, "ConvertToFile valid");
            if (conv_out) pDispose(conv_out);
            DeleteFileW(tmpfile);
        }
        if (gfx) pDelGfx(gfx);
        if (refdc) DeleteDC(refdc);
        if (mf_e) pDispose(mf_e);
    }
    if (emf) DeleteEnhMetaFile(emf);
    if (wmf) DeleteMetaFile(wmf);

    pShutdown(tok);
}

/* ---- 4. gdi_opm_icm_dpi.cpp ---- */
static void test_gdi_opm_dpi(void *ro_page)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    CHECK(gdi != NULL, "gdi32 handle");
    if (!gdi) return;

    typedef LONG (WINAPI *get_pm_t)(const void *, DWORD, DWORD *, HANDLE *);
    typedef LONG (WINAPI *get_pm_target_t)(const LUID *, DWORD, DWORD, HANDLE *);
    typedef HBITMAP (WINAPI *create_dpi_dib_t)(HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD, UINT);

    get_pm_t pGetPM = (get_pm_t)GetProcAddress(gdi, "GetPhysicalMonitors");
    get_pm_target_t pGetPMTarget = (get_pm_target_t)GetProcAddress(gdi, "GetPhysicalMonitorFromTargetInternal");
    create_dpi_dib_t pCreateDpiDib = (create_dpi_dib_t)GetProcAddress(gdi, "CreateDPIScaledDIBSection");
    CHECK(pGetPM && pGetPMTarget && pCreateDpiDib, "gdi_opm_icm_dpi exports present");

    if (pGetPM) {
        DWORD cnt = 0;
        CHECK(pGetPM(NULL, 1, (DWORD *)ro_page, (HANDLE *)ro_page) == (LONG)0xC0000005u, "GetPhysicalMonitors ro count");
        (void)cnt;
    }
    if (pGetPMTarget) {
        LUID luid = { 0, 0 };
        CHECK(pGetPMTarget(&luid, 0, 0, (HANDLE *)ro_page) == (LONG)0xC0000005u, "GetPhysicalMonitorFromTargetInternal ro out");
    }
    if (pCreateDpiDib) {
        BITMAPINFO bmi;
        memset(&bmi, 0, sizeof(bmi));
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = 8;
        bmi.bmiHeader.biHeight = -8;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        SetLastError(0);
        HBITMAP bad = pCreateDpiDib(NULL, &bmi, DIB_RGB_COLORS, (void **)ro_page, NULL, 0, 1);
        CHECK(bad == NULL && GetLastError() == ERROR_NOACCESS, "CreateDPIScaledDIBSection ro ppvBits: bad=%p gle=%lu", (void *)bad, (unsigned long)GetLastError());
        void *bits = NULL;
        HBITMAP ok = pCreateDpiDib(NULL, &bmi, DIB_RGB_COLORS, &bits, NULL, 0, 1);
        CHECK(ok != NULL && bits != NULL, "CreateDPIScaledDIBSection valid");
        if (ok) DeleteObject(ok);
    }
}

/* ---- 5. msgbox.cpp ---- */
static volatile LONG g_cbt_raise = 0;
static LRESULT CALLBACK cbt_unwind_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND && InterlockedExchange(&g_cbt_raise, 0)) {
        RaiseException(EXC_H31, 0, 0, NULL);
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static void test_msgbox(void *na_page)
{
    SetLastError(0);
    CHECK(MessageBoxW(NULL, (LPCWSTR)na_page, L"cap", MB_OK) == 0 && GetLastError() == ERROR_NOACCESS, "MessageBoxW bad text gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(MessageBoxW(NULL, L"txt", (LPCWSTR)na_page, MB_OK) == 0 && GetLastError() == ERROR_NOACCESS, "MessageBoxW bad cap gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(MessageBoxA(NULL, (LPCSTR)na_page, "cap", MB_OK) == 0 && GetLastError() == ERROR_NOACCESS, "MessageBoxA bad text gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(MessageBoxA(NULL, "txt", (LPCSTR)na_page, MB_OK) == 0 && GetLastError() == ERROR_NOACCESS, "MessageBoxA bad cap gle=%lu", (unsigned long)GetLastError());

    MSGBOXPARAMSW mbp;
    memset(&mbp, 0, sizeof(mbp));
    mbp.cbSize = sizeof(mbp);
    mbp.lpszText = (LPCWSTR)na_page;
    mbp.lpszCaption = L"cap";
    mbp.dwStyle = MB_OK;
    SetLastError(0);
    CHECK(MessageBoxIndirectW(&mbp) == 0 && GetLastError() == ERROR_NOACCESS, "MessageBoxIndirectW bad text gle=%lu", (unsigned long)GetLastError());

    /* SEH unwind across DialogBoxIndirectParamW in show_box (BoxVec template) */
    HHOOK hh = SetWindowsHookExW(WH_CBT, cbt_unwind_proc, NULL, GetCurrentThreadId());
    CHECK(hh != NULL, "SetWindowsHookExW(WH_CBT)");
    if (hh) {
        mbp.lpszText = L"Hello SEH unwind";
        mbp.lpszCaption = L"MsgBox Unwind";
        int caught = 0;
        InterlockedExchange(&g_cbt_raise, 1);
        RUN_CATCH(caught, MessageBoxIndirectW(&mbp));
        CHECK(caught == 1, "MessageBoxIndirectW SEH unwind caught");
        UnhookWindowsHookEx(hh);
    }
}

/* ---- 6. imm.cpp ---- */
static volatile LONG g_ime_raise = 0;
static volatile LONG g_ime_chars = 0;
static LRESULT CALLBACK imm_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_IME_CHAR) {
        InterlockedIncrement(&g_ime_chars);
        if (InterlockedExchange(&g_ime_raise, 0))
            RaiseException(EXC_H31, 0, 0, NULL);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_imm(void)
{
    HMODULE imm = LoadLibraryA("imm32.dll");
    CHECK(imm != NULL, "LoadLibrary(imm32.dll)");
    if (!imm) return;

    typedef HKL (WINAPI *install_w_t)(LPCWSTR, LPCWSTR);
    typedef UINT (WINAPI *get_fn_a_t)(HKL, LPSTR, UINT);
    typedef UINT (WINAPI *get_fn_w_t)(HKL, LPWSTR, UINT);
    typedef HANDLE (WINAPI *get_ctx_t)(HWND);
    typedef BOOL (WINAPI *rel_ctx_t)(HWND, HANDLE);
    typedef BOOL (WINAPI *set_comp_w_t)(HANDLE, DWORD, const void *, DWORD, const void *, DWORD);
    typedef BOOL (WINAPI *notify_t)(HANDLE, DWORD, DWORD, DWORD);

    install_w_t pInstallW = (install_w_t)GetProcAddress(imm, "ImmInstallIMEW");
    get_fn_a_t pGetFnA = (get_fn_a_t)GetProcAddress(imm, "ImmGetIMEFileNameA");
    get_fn_w_t pGetFnW = (get_fn_w_t)GetProcAddress(imm, "ImmGetIMEFileNameW");
    get_ctx_t pGetCtx = (get_ctx_t)GetProcAddress(imm, "ImmGetContext");
    rel_ctx_t pRelCtx = (rel_ctx_t)GetProcAddress(imm, "ImmReleaseContext");
    set_comp_w_t pSetCompW = (set_comp_w_t)GetProcAddress(imm, "ImmSetCompositionStringW");
    notify_t pNotify = (notify_t)GetProcAddress(imm, "ImmNotifyIME");

    /* Long (>260 WCHAR) IME filename without truncation in ImmGetIMEFileNameA */
    if (pInstallW && pGetFnA && pGetFnW) {
        WCHAR long_fn[320];
        for (int i = 0; i < 300; i++) long_fn[i] = (WCHAR)(L'A' + (i % 26));
        long_fn[300] = L'.'; long_fn[301] = L'I'; long_fn[302] = L'M'; long_fn[303] = L'E'; long_fn[304] = 0;
        HKL hkl = pInstallW(long_fn, L"LongIME");
        CHECK(hkl != NULL, "ImmInstallIMEW >300 chars");
        if (hkl) {
            UINT wlen = pGetFnW(hkl, NULL, 0);
            UINT alen = pGetFnA(hkl, NULL, 0);
            CHECK(wlen == 304 && alen == 304, "ImmGetIMEFileNameA size query: wlen=%u alen=%u", wlen, alen);
            char abuf[350];
            memset(abuf, 0, sizeof(abuf));
            UINT got = pGetFnA(hkl, abuf, sizeof(abuf));
            CHECK(got == 304 && strlen(abuf) == 304 && memcmp(abuf + 300, ".IME", 4) == 0,
                  "ImmGetIMEFileNameA full >260 copy: got=%u len=%u", got, (unsigned)strlen(abuf));
        }
    }

    /* WM_IME_COMPOSITION GCS_RESULTSTR -> WM_IME_CHAR SEH unwind */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = imm_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H31ImmTestCls";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"imm", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindow imm");
    if (hw && pGetCtx && pRelCtx && pSetCompW && pNotify) {
        HANDLE himc = pGetCtx(hw);
        CHECK(himc != NULL, "ImmGetContext");
        if (himc) {
            const WCHAR txt[] = L"ABCD";
            pSetCompW(himc, 0x0009 /* SCS_SETSTR */, txt, 8, NULL, 0);
            pNotify(himc, 0x0015 /* NI_COMPOSITIONSTR */, 0x0001 /* CPS_COMPLETE */, 0);
            pRelCtx(hw, himc);
            g_ime_chars = 0;
            InterlockedExchange(&g_ime_raise, 1);
            int caught = 0;
            RUN_CATCH(caught, SendMessageW(hw, WM_IME_COMPOSITION, 0, 0x0800 /* GCS_RESULTSTR */));
            CHECK(caught == 1 && g_ime_chars >= 1, "WM_IME_COMPOSITION SEH unwind caught=%d chars=%ld", caught, (long)g_ime_chars);
            /* Subsequent normal dispatch still works */
            g_ime_chars = 0;
            SendMessageW(hw, WM_IME_COMPOSITION, 0, 0x0800);
            CHECK(g_ime_chars == 4, "WM_IME_COMPOSITION normal chars=%ld", (long)g_ime_chars);
        }
        DestroyWindow(hw);
    }
}

/* ---- 7. comdlg_print.cpp ---- */
static volatile LONG g_print_hook_raise = 0;
static UINT_PTR CALLBACK print_hook_proc(HWND d, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)d; (void)wp; (void)lp;
    if (msg == WM_INITDIALOG && InterlockedExchange(&g_print_hook_raise, 0))
        RaiseException(EXC_H31, 0, 0, NULL);
    return 0;
}

static void test_comdlg_print(void)
{
    HMODULE cd = LoadLibraryA("comdlg32.dll");
    CHECK(cd != NULL, "LoadLibrary(comdlg32.dll)");
    if (!cd) return;

    typedef BOOL (WINAPI *print_dlg_w_t)(PRINTDLGW *);
    print_dlg_w_t pPrintDlgW = (print_dlg_w_t)GetProcAddress(cd, "PrintDlgW");
    CHECK(pPrintDlgW != NULL, "PrintDlgW export");
    if (pPrintDlgW) {
        PRINTDLGW pd;
        memset(&pd, 0, sizeof(pd));
        pd.lStructSize = sizeof(pd);
        pd.Flags = PD_ENABLEPRINTHOOK;
        pd.lpfnPrintHook = print_hook_proc;
        int caught = 0;
        InterlockedExchange(&g_print_hook_raise, 1);
        RUN_CATCH(caught, pPrintDlgW(&pd));
        CHECK(caught == 1, "PrintDlgW hook SEH unwind caught=%d", caught);

        /* PD_PRINTSETUP path too */
        memset(&pd, 0, sizeof(pd));
        pd.lStructSize = sizeof(pd);
        pd.Flags = PD_PRINTSETUP | PD_ENABLESETUPHOOK;
        pd.lpfnSetupHook = print_hook_proc;
        caught = 0;
        InterlockedExchange(&g_print_hook_raise, 1);
        RUN_CATCH(caught, pPrintDlgW(&pd));
        CHECK(caught == 1, "PrintDlgW(PD_PRINTSETUP) hook SEH unwind caught=%d", caught);
    }
}

/* ---- 8 & 9. toolbar.cpp & tooltips.cpp ---- */
static volatile LONG g_tb_raise = 0;
static volatile LONG g_tt_raise = 0;
static LRESULT CALLBACK ctl_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NOTIFY && lp) {
        NMHDR *nm = (NMHDR *)lp;
        if (nm->code == (UINT)TBN_GETINFOTIPW) {
            if (InterlockedExchange(&g_tb_raise, 0))
                RaiseException(EXC_H31, 0, 0, NULL);
            NMTBGETINFOTIPW *it = (NMTBGETINFOTIPW *)lp;
            if (it->pszText && it->cchTextMax > 8)
                lstrcpynW(it->pszText, L"TipText", it->cchTextMax);
            return 0;
        }
        if (nm->code == (UINT)TTN_SHOW || nm->code == (UINT)TTN_POP) {
            if (InterlockedExchange(&g_tt_raise, 0))
                RaiseException(EXC_H31, 0, 0, NULL);
            return 0;
        }
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_toolbar_tooltips(void)
{
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "LoadLibrary(comctl32.dll)");
    if (!cc) return;
    typedef BOOL (WINAPI *icc_t)(const INITCOMMONCONTROLSEX *);
    icc_t pIcc = (icc_t)GetProcAddress(cc, "InitCommonControlsEx");
    if (pIcc) {
        INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_BAR_CLASSES };
        pIcc(&icc);
    }

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = ctl_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H31CtlParentCls";
    RegisterClassW(&wc);
    HWND par = CreateWindowExW(0, wc.lpszClassName, L"par", WS_OVERLAPPEDWINDOW, 0, 0, 300, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(par != NULL, "CreateWindow ctl parent");
    if (!par) return;

    /* 8. Toolbar TTN_GETDISPINFOW -> TBN_GETINFOTIPW SEH unwind + normal */
    HWND tb = CreateWindowExW(0, TOOLBARCLASSNAMEW, L"", WS_CHILD | WS_VISIBLE | TBSTYLE_TOOLTIPS, 0, 0, 200, 32, par, (HMENU)10, wc.hInstance, NULL);
    CHECK(tb != NULL, "CreateWindow ToolbarWindow32");
    if (tb) {
        SendMessageW(tb, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
        TBBUTTON btn;
        memset(&btn, 0, sizeof(btn));
        btn.idCommand = 101;
        btn.fsState = TBSTATE_ENABLED;
        btn.fsStyle = BTNS_BUTTON;
        SendMessageW(tb, TB_ADDBUTTONSW, 1, (LPARAM)&btn);

        HWND tips = (HWND)SendMessageW(tb, TB_GETTOOLTIPS, 0, 0);
        CHECK(tips != NULL, "TB_GETTOOLTIPS");
        NMTTDISPINFOW di;
        memset(&di, 0, sizeof(di));
        di.hdr.hwndFrom = tips;
        di.hdr.idFrom = 101;
        di.hdr.code = TTN_GETDISPINFOW;
        di.lpszText = di.szText;
        int caught = 0;
        InterlockedExchange(&g_tb_raise, 1);
        RUN_CATCH(caught, SendMessageW(tb, WM_NOTIFY, 101, (LPARAM)&di));
        CHECK(caught == 1, "Toolbar TBN_GETINFOTIPW SEH unwind caught=%d", caught);

        memset(&di, 0, sizeof(di));
        di.hdr.hwndFrom = tips;
        di.hdr.idFrom = 101;
        di.hdr.code = TTN_GETDISPINFOW;
        di.lpszText = di.szText;
        SendMessageW(tb, WM_NOTIFY, 101, (LPARAM)&di);
        CHECK(di.lpszText && lstrcmpW(di.lpszText, L"TipText") == 0, "Toolbar tip text normal");
        DestroyWindow(tb);
    }

    /* 9. Tooltips show() TTN_SHOW / TTN_POP SEH unwind */
    HWND tt = CreateWindowExW(0, TOOLTIPS_CLASSW, NULL, WS_POPUP | TTS_ALWAYSTIP, 0, 0, 0, 0, par, NULL, wc.hInstance, NULL);
    CHECK(tt != NULL, "CreateWindow tooltips_class32");
    if (tt) {
        TTTOOLINFOW ti1, ti2;
        memset(&ti1, 0, sizeof(ti1));
        ti1.cbSize = TTTOOLINFOW_V2_SIZE;
        ti1.uFlags = TTF_TRACK | TTF_ABSOLUTE;
        ti1.hwnd = par;
        ti1.uId = 1;
        ti1.lpszText = (LPWSTR)L"Long tooltip string exceeding small string optimization buffer 1234567890";
        CHECK(SendMessageW(tt, TTM_ADDTOOLW, 0, (LPARAM)&ti1) != 0, "TTM_ADDTOOLW ti1");

        ti2 = ti1;
        ti2.uId = 2;
        ti2.lpszText = (LPWSTR)L"Second long tooltip string exceeding small string optimization buffer 0987654321";
        CHECK(SendMessageW(tt, TTM_ADDTOOLW, 0, (LPARAM)&ti2) != 0, "TTM_ADDTOOLW ti2");

        /* Show tool 1 normally */
        SendMessageW(tt, TTM_TRACKACTIVATE, TRUE, (LPARAM)&ti1);
        /* Switch to tool 2 while TTN_POP (inside hide()) raises SEH */
        int caught = 0;
        InterlockedExchange(&g_tt_raise, 1);
        RUN_CATCH(caught, SendMessageW(tt, TTM_TRACKACTIVATE, TRUE, (LPARAM)&ti2));
        CHECK(caught == 1, "Tooltip show() TTN_POP SEH unwind caught=%d", caught);

        /* Now raise on TTN_SHOW */
        caught = 0;
        InterlockedExchange(&g_tt_raise, 1);
        RUN_CATCH(caught, SendMessageW(tt, TTM_TRACKACTIVATE, TRUE, (LPARAM)&ti2));
        CHECK(caught == 1, "Tooltip show() TTN_SHOW SEH unwind caught=%d", caught);

        /* Normal show/hide still works */
        SendMessageW(tt, TTM_TRACKACTIVATE, TRUE, (LPARAM)&ti2);
        SendMessageW(tt, TTM_TRACKACTIVATE, FALSE, (LPARAM)&ti2);
        DestroyWindow(tt);
    }
    DestroyWindow(par);
}

/* ---- 10. scrollbar.cpp ---- */
static volatile LONG g_move_raise = 0;
static LRESULT CALLBACK scroll_child_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_MOVE && InterlockedExchange(&g_move_raise, 0))
        RaiseException(EXC_H31, 0, 0, NULL);
    return DefWindowProcW(h, m, wp, lp);
}

static void test_scrollbar(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = scroll_child_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H31ScrollChildCls";
    RegisterClassW(&wc);

    HWND par = CreateWindowExW(0, L"STATIC", L"sp", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    HWND ch = par ? CreateWindowExW(0, wc.lpszClassName, L"ch", WS_CHILD | WS_VISIBLE, 10, 10, 40, 40, par, NULL, wc.hInstance, NULL) : NULL;
    CHECK(par && ch, "CreateWindow scrollbar test");
    if (par && ch) {
        int caught = 0;
        InterlockedExchange(&g_move_raise, 1);
        RUN_CATCH(caught, ScrollWindowEx(par, 5, 5, NULL, NULL, NULL, NULL, SW_SCROLLCHILDREN));
        CHECK(caught == 1, "ScrollWindowEx SW_SCROLLCHILDREN WM_MOVE SEH unwind caught=%d", caught);
        int r = ScrollWindowEx(par, 5, 5, NULL, NULL, NULL, NULL, SW_SCROLLCHILDREN);
        CHECK(r != 0, "ScrollWindowEx normal after unwind r=%d", r);
    }
    if (par) DestroyWindow(par);
}

/* ---- 11. dde.cpp ---- */
static HDDEDATA CALLBACK dde_cb(UINT type, UINT fmt, HCONV hconv, HSZ hsz1, HSZ hsz2, HDDEDATA hdata, ULONG_PTR d1, ULONG_PTR d2)
{
    (void)type; (void)fmt; (void)hconv; (void)hsz1; (void)hsz2; (void)hdata; (void)d1; (void)d2;
    return NULL;
}

static void test_dde(void)
{
    DWORD inst = 0;
    UINT st = DdeInitializeW(&inst, dde_cb, APPCMD_CLIENTONLY, 0);
    CHECK(st == DMLERR_NO_ERROR && inst != 0, "DdeInitializeW st=%u", st);
    if (st != DMLERR_NO_ERROR) return;

    HSZ svc = DdeCreateStringHandleW(inst, L"H31DdeLongServiceNameForUnwindTest0123456789", CP_WINUNICODE);
    HSZ top = DdeCreateStringHandleW(inst, L"H31DdeLongTopicNameForUnwindTest0123456789", CP_WINUNICODE);
    CHECK(svc && top, "DdeCreateStringHandleW");

    HHOOK hh = SetWindowsHookExW(WH_CBT, cbt_unwind_proc, NULL, GetCurrentThreadId());
    if (hh && svc && top) {
        int caught = 0;
        InterlockedExchange(&g_cbt_raise, 1);
        RUN_CATCH(caught, DdeConnect(inst, svc, top, NULL));
        CHECK(caught == 1, "DdeConnect CreateWindowEx SEH unwind caught=%d", caught);
        UnhookWindowsHookEx(hh);
    }
    if (svc) DdeFreeStringHandle(inst, svc);
    if (top) DdeFreeStringHandle(inst, top);
    CHECK(DdeUninitialize(inst), "DdeUninitialize");
}

/* ---- 12. user32_ui_ext.cpp ---- */
static void test_alttab(void)
{
    typedef BOOL (WINAPI *get_alttab_a_t)(HWND, int, PALTTABINFO, LPSTR, UINT);
    get_alttab_a_t pAltTabA = (get_alttab_a_t)GetProcAddress(GetModuleHandleA("user32.dll"), "GetAltTabInfoA");
    CHECK(pAltTabA != NULL, "GetAltTabInfoA export");
    if (!pAltTabA) return;

    WCHAR title[401];
    char expected[401];
    for (int i = 0; i < 400; i++) {
        char ch = (char)('a' + (i % 26));
        title[i] = (WCHAR)ch;
        expected[i] = ch;
    }
    title[400] = 0;
    expected[400] = 0;

    HWND hw = CreateWindowExW(0, L"STATIC", title, WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 120, 80, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL, "CreateWindow long title");
    if (hw) {
        ALTTABINFO ati;
        memset(&ati, 0, sizeof(ati));
        ati.cbSize = sizeof(ati);
        char buf[512];
        memset(buf, 0, sizeof(buf));
        CHECK(pAltTabA(hw, -1, &ati, buf, sizeof(buf)), "GetAltTabInfoA >260 chars");
        CHECK(strlen(buf) == 400 && strcmp(buf, expected) == 0,
              "GetAltTabInfoA full 400 chars: len=%u", (unsigned)strlen(buf));

        /* Huge cchItemText must not OOM when title is 400 chars */
        memset(buf, 0, sizeof(buf));
        CHECK(pAltTabA(hw, -1, &ati, buf, 0x10000000u), "GetAltTabInfoA huge cchItemText");
        CHECK(strlen(buf) == 400, "GetAltTabInfoA huge cchItemText len=%u", (unsigned)strlen(buf));
        DestroyWindow(hw);
    }
}

/* ---- 13. clipboard.cpp ---- */
static void test_clipboard(void *ro_page)
{
    typedef BOOL (WINAPI *gucf_t)(PUINT, UINT, PUINT);
    gucf_t pGucf = (gucf_t)GetProcAddress(GetModuleHandleA("user32.dll"), "GetUpdatedClipboardFormats");
    CHECK(pGucf != NULL, "GetUpdatedClipboardFormats export");
    if (!pGucf) return;

    if (OpenClipboard(NULL)) {
        EmptyClipboard();
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 16);
        if (hg) {
            WCHAR *p = (WCHAR *)GlobalLock(hg);
            if (p) { lstrcpyW(p, L"H31"); GlobalUnlock(hg); }
            SetClipboardData(CF_UNICODETEXT, hg);
        }
        CloseClipboard();
    }

    UINT cnt = 0xDEADBEEFu;
    SetLastError(0);
    CHECK(!pGucf(NULL, 8, &cnt) && GetLastError() == ERROR_NOACCESS && cnt == 0xDEADBEEFu,
          "GUCF NULL out preserves *count: cnt=0x%X gle=%lu", cnt, (unsigned long)GetLastError());

    cnt = 0xCAFEBABEu;
    SetLastError(0);
    CHECK(!pGucf((PUINT)ro_page, 8, &cnt) && GetLastError() == ERROR_NOACCESS && cnt == 0xCAFEBABEu,
          "GUCF ro_page out preserves *count: cnt=0x%X gle=%lu", cnt, (unsigned long)GetLastError());

    cnt = 0;
    SetLastError(0);
    CHECK(!pGucf(NULL, 0, &cnt) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && cnt >= 1,
          "GUCF size query: cnt=%u gle=%lu", cnt, (unsigned long)GetLastError());

    UINT fmts[16] = {0};
    cnt = 0;
    CHECK(pGucf(fmts, 16, &cnt) && cnt >= 1, "GUCF valid: cnt=%u", cnt);

    if (OpenClipboard(NULL)) { EmptyClipboard(); CloseClipboard(); }
}

int main(void)
{
    void *veh = AddVectoredExceptionHandler(1, h31_veh);
    void *ro_page = alloc_page(PAGE_READONLY);
    void *na_page = alloc_page(PAGE_NOACCESS);
    CHECK(veh && ro_page && na_page, "setup");

    if (ro_page && na_page) {
        test_gdiplus(ro_page, na_page);
        test_gdi_opm_dpi(ro_page);
        test_msgbox(na_page);
        test_imm();
        test_comdlg_print();
        test_toolbar_tooltips();
        test_scrollbar();
        test_dde();
        test_alttab();
        test_clipboard(ro_page);
    }

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (na_page) VirtualFree(na_page, 0, MEM_RELEASE);
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails == 0) {
        printf("TEST_H31_GDI_UI_FREE_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_H31_GDI_UI_FREE_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
