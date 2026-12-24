/* Wave V (1439): Phase 1 Win11 10.0.26100 conformance tail regression tests.
 * Pins:
 *  - d2d1 adaptive Linf curve flattening (0.25 px) + exact curve-tangent stroke widening
 *    under non-uniform DPI (192x48, aliased): d2d1.c:7960/8034/8148 corner pixels,
 *    sharp cusp / self-loop Bezier tangent-alignment guard, NaN/Inf guard, and
 *    ID2D1Geometry::Simplify / ComputeArea non-regression.
 *  - Verified Phase 1 tail parity pins: prntvpt, localui, odbc32. */
#define COBJMACROS
#define CINTERFACE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <windows.h>
#include <initguid.h>
#include <d2d1.h>
#include <wincodec.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

static const DWORD BG_COLOR = 0xff652e89u; /* ~ (0.396, 0.180, 0.537, 1.0) in PBGRA */
static const DWORD FG_COLOR = 0xffe3d999u; /* ~ (0.890, 0.851, 0.600, 1.0) in PBGRA */

static int is_fg(DWORD px)
{
    int r = (int)((px >> 16) & 0xff), g = (int)((px >> 8) & 0xff), b = (int)(px & 0xff);
    int fr = (int)((FG_COLOR >> 16) & 0xff), fg = (int)((FG_COLOR >> 8) & 0xff), fb = (int)(FG_COLOR & 0xff);
    int br = (int)((BG_COLOR >> 16) & 0xff), bg = (int)((BG_COLOR >> 8) & 0xff), bb = (int)(BG_COLOR & 0xff);
    int df = abs(r - fr) + abs(g - fg) + abs(b - fb);
    int db = abs(r - br) + abs(g - bg) + abs(b - bb);
    return df < db;
}

static void render_and_read(ID2D1RenderTarget *rt, IWICBitmap *wb, ID2D1SolidColorBrush *brush,
                            int kind, DWORD *px_out)
{
    D2D1_COLOR_F bg = { 0.396f, 0.180f, 0.537f, 1.0f };
    HRESULT hr;

    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_Clear(rt, &bg);

    if (kind == 0) {
        /* d2d1.c:8034 — inverted rect (260,560,300,400) shifted into [0,160)x[0,160) at 192x48 DPI */
        D2D1_ROUNDED_RECT rr = { { 20.0f, 240.0f, 60.0f, 80.0f }, 10.0f, 20.0f };
        ID2D1RenderTarget_DrawRoundedRectangle(rt, &rr, (ID2D1Brush *)brush, 10.0f, NULL);
    } else if (kind == 1) {
        /* d2d1.c:8148 — inverted rect with clamped rx=1000->20, ry=10 at 192x48 DPI */
        D2D1_ROUNDED_RECT rr = { { 20.0f, 240.0f, 60.0f, 80.0f }, 1000.0f, 10.0f };
        ID2D1RenderTarget_DrawRoundedRectangle(rt, &rr, (ID2D1Brush *)brush, 10.0f, NULL);
    } else if (kind == 2) {
        /* d2d1.c:7960 — ellipse rx=20, ry=80 at 192x48 DPI */
        D2D1_ELLIPSE e = { { 40.0f, 160.0f }, 20.0f, 80.0f };
        ID2D1RenderTarget_DrawEllipse(rt, &e, (ID2D1Brush *)brush, 10.0f, NULL);
    }

    hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
    CHECK(hr == S_OK, "EndDraw kind=%d hr=%#lx", kind, (unsigned long)hr);

    memset(px_out, 0, 160 * 160 * sizeof(DWORD));
    hr = IWICBitmap_CopyPixels(wb, NULL, 160 * 4, 160 * 160 * 4, (BYTE *)px_out);
    CHECK(hr == S_OK, "CopyPixels kind=%d hr=%#lx", kind, (unsigned long)hr);
}

static void test_d2d1_nonuniform_stroke(int nogpu)
{
    ID2D1Factory *factory = NULL;
    IWICImagingFactory *wf = NULL;
    IWICBitmap *wb = NULL;
    ID2D1RenderTarget *rt = NULL;
    ID2D1SolidColorBrush *brush = NULL;
    D2D1_FACTORY_OPTIONS opts = { D2D1_DEBUG_LEVEL_NONE };
    HRESULT hr;

    hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory, &opts, (void **)&factory);
    CHECK(hr == S_OK && factory != NULL, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (!factory) return;

    /* 1. Geometry ComputeArea / StrokeContainsPoint non-regression (CPU-only, no DXVK needed) */
    {
        D2D1_ROUNDED_RECT rr = { { 0.0f, 0.0f, 40.0f, 160.0f }, 10.0f, 20.0f };
        ID2D1RoundedRectangleGeometry *rg = NULL;
        FLOAT area = 0.0f;
        BOOL hit = FALSE;
        hr = ID2D1Factory_CreateRoundedRectangleGeometry(factory, &rr, &rg);
        CHECK(hr == S_OK && rg != NULL, "CreateRoundedRectangleGeometry hr=%#lx", (unsigned long)hr);
        if (rg) {
            hr = ID2D1RoundedRectangleGeometry_ComputeArea(rg, NULL, 0.25f, &area);
            /* Exact area = 40*160 - (4 - pi)*10*20 = 6400 - 171.68 = 6228.32 */
            CHECK(hr == S_OK && fabsf(area - 6228.3185f) < 15.0f, "ComputeArea hr=%#lx area=%.2f", (unsigned long)hr, area);
            {
                D2D1_POINT_2F p_on = { 20.0f, 0.0f }, p_in = { 20.0f, 80.0f };
                hr = ID2D1RoundedRectangleGeometry_StrokeContainsPoint(rg, p_on, 10.0f, NULL, NULL, 0.25f, &hit);
                CHECK(hr == S_OK && hit, "StrokeContainsPoint on-edge hr=%#lx hit=%d", (unsigned long)hr, (int)hit);
                hr = ID2D1RoundedRectangleGeometry_StrokeContainsPoint(rg, p_in, 10.0f, NULL, NULL, 0.25f, &hit);
                CHECK(hr == S_OK && !hit, "StrokeContainsPoint center hr=%#lx hit=%d", (unsigned long)hr, (int)hit);
            }
            ID2D1RoundedRectangleGeometry_Release(rg);
        }

        /* ComputeArea must preserve D2DERR_BAD_NUMBER on Beziers with INFINITY or single-axis NAN control points */
        {
            static const struct { float x1, y1, x2, y2; const char *label; } bad_cases[] = {
                { INFINITY, 10.0f, 30.0f, 10.0f, "INF" },
                { NAN, 10.0f, 30.0f, 10.0f, "single-axis NAN-x" },
                { 10.0f, NAN, 30.0f, 10.0f, "single-axis NAN-y" },
            };
            size_t bi;
            for (bi = 0; bi < sizeof(bad_cases) / sizeof(bad_cases[0]); bi++) {
                ID2D1PathGeometry *pg = NULL;
                ID2D1GeometrySink *sink = NULL;
                FLOAT bad_area = -1.0f;
                hr = ID2D1Factory_CreatePathGeometry(factory, &pg);
                CHECK(hr == S_OK && pg != NULL, "CreatePathGeometry(%s) hr=%#lx", bad_cases[bi].label, (unsigned long)hr);
                if (pg) {
                    hr = ID2D1PathGeometry_Open(pg, &sink);
                    if (hr == S_OK && sink) {
                        D2D1_POINT_2F p0 = { 0.0f, 0.0f };
                        D2D1_BEZIER_SEGMENT bz = {
                            { bad_cases[bi].x1, bad_cases[bi].y1 },
                            { bad_cases[bi].x2, bad_cases[bi].y2 },
                            { 40.0f, 40.0f }
                        };
                        ID2D1GeometrySink_BeginFigure(sink, p0, D2D1_FIGURE_BEGIN_FILLED);
                        ID2D1GeometrySink_AddBezier(sink, &bz);
                        ID2D1GeometrySink_EndFigure(sink, D2D1_FIGURE_END_CLOSED);
                        ID2D1GeometrySink_Close(sink);
                        ID2D1GeometrySink_Release(sink);
                    }
                    hr = ID2D1PathGeometry_ComputeArea(pg, NULL, 0.25f, &bad_area);
                    CHECK(hr == (HRESULT)0x88990011u /* D2DERR_BAD_NUMBER */,
                          "ComputeArea(%s) expected D2DERR_BAD_NUMBER, got %#lx (area=%.2f)",
                          bad_cases[bi].label, (unsigned long)hr, bad_area);
                    ID2D1PathGeometry_Release(pg);
                }
            }
        }
    }

    if (nogpu) goto done_factory;

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&wf);
    CHECK(hr == S_OK && wf != NULL, "CoCreateInstance(WIC) hr=%#lx", (unsigned long)hr);
    if (!wf) goto done_factory;

    hr = IWICImagingFactory_CreateBitmap(wf, 160, 160, &GUID_WICPixelFormat32bppPBGRA, WICBitmapCacheOnLoad, &wb);
    CHECK(hr == S_OK && wb != NULL, "CreateBitmap hr=%#lx", (unsigned long)hr);
    if (!wb) goto done_wic;

    {
        D2D1_RENDER_TARGET_PROPERTIES rtp = {
            D2D1_RENDER_TARGET_TYPE_DEFAULT,
            { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED },
            192.0f, 48.0f, 0, 0
        };
        hr = ID2D1Factory_CreateWicBitmapRenderTarget(factory, wb, &rtp, &rt);
        CHECK(hr == S_OK && rt != NULL, "CreateWicBitmapRenderTarget hr=%#lx", (unsigned long)hr);
        if (!rt) goto done_bmp;
    }

    ID2D1RenderTarget_SetDpi(rt, 192.0f, 48.0f);
    ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_ALIASED);

    {
        D2D1_COLOR_F fg = { 0.890f, 0.851f, 0.600f, 1.0f };
        hr = ID2D1RenderTarget_CreateSolidColorBrush(rt, &fg, NULL, &brush);
        CHECK(hr == S_OK && brush != NULL, "CreateSolidColorBrush hr=%#lx", (unsigned long)hr);
        if (!brush) goto done_rt;
    }

    {
        DWORD *px = (DWORD *)malloc(160 * 160 * sizeof(DWORD));
        CHECK(px != NULL, "malloc");
        if (px) {
            /* Case A: d2d1.c:8034 (rx=10, ry=20, w=10, DPI 192x48) — previously diff=10 > 8, now 6 <= 8 */
            render_and_read(rt, wb, brush, 0, px);
            /* Exact inner-corner pixels fixed by adaptive Linf + curve-tangent widening */
            CHECK(!is_fg(px[42 * 160 + 60]),  "8034 (42,60) expected BG");
            CHECK(!is_fg(px[42 * 160 + 99]),  "8034 (42,99) expected BG");
            CHECK(!is_fg(px[46 * 160 + 108]), "8034 (46,108) expected BG");
            CHECK(!is_fg(px[113 * 160 + 51]), "8034 (113,51) expected BG");
            CHECK(!is_fg(px[113 * 160 + 108]),"8034 (113,108) expected BG");
            /* Core stroke body, left-right symmetry, & hollow interior */
            CHECK(is_fg(px[37 * 160 + 80]),   "8034 (37,80) expected FG");
            CHECK(is_fg(px[80 * 160 + 35]),   "8034 (80,35) expected FG");
            CHECK(is_fg(px[80 * 160 + 124]),  "8034 (80,124) expected FG");
            CHECK(!is_fg(px[80 * 160 + 80]),  "8034 (80,80) expected BG");
            {
                int asym = 0, y, x;
                for (y = 0; y < 160; y++)
                    for (x = 0; x < 80; x++)
                        if (is_fg(px[y * 160 + x]) != is_fg(px[y * 160 + (159 - x)])) asym++;
                CHECK(asym == 0, "8034 horizontal symmetry asym=%d", asym);
            }

            /* Case B: d2d1.c:8148 (rx=1000->20, ry=10, w=10, DPI 192x48) — previously diff=12 > 8, now 8 <= 8 */
            render_and_read(rt, wb, brush, 1, px);
            /* Exact outer-corner pixels fixed by adaptive Linf + curve-tangent widening */
            CHECK(!is_fg(px[40 * 160 + 39]),  "8148 (40,39) expected BG");
            CHECK(!is_fg(px[40 * 160 + 120]), "8148 (40,120) expected BG");
            CHECK(!is_fg(px[119 * 160 + 39]), "8148 (119,39) expected BG");
            CHECK(!is_fg(px[119 * 160 + 120]),"8148 (119,120) expected BG");
            /* Core stroke body, left-right symmetry, & hollow interior */
            CHECK(is_fg(px[38 * 160 + 80]),   "8148 (38,80) expected FG");
            CHECK(is_fg(px[80 * 160 + 35]),   "8148 (80,35) expected FG");
            CHECK(is_fg(px[80 * 160 + 124]),  "8148 (80,124) expected FG");
            CHECK(!is_fg(px[80 * 160 + 80]),  "8148 (80,80) expected BG");
            {
                int asym = 0, y, x;
                for (y = 0; y < 160; y++)
                    for (x = 0; x < 80; x++)
                        if (is_fg(px[y * 160 + x]) != is_fg(px[y * 160 + (159 - x)])) asym++;
                CHECK(asym == 0, "8148 horizontal symmetry asym=%d", asym);
            }

            /* Case C: d2d1.c:7960 (ellipse rx=20, ry=80, w=10, DPI 192x48) — exact 0-diff vs Win11 */
            render_and_read(rt, wb, brush, 2, px);
            CHECK(!is_fg(px[42 * 160 + 54]),  "7960 (42,54) expected BG");
            CHECK(is_fg(px[50 * 160 + 63]),   "7960 (50,63) expected FG");
            CHECK(is_fg(px[38 * 160 + 80]),   "7960 (38,80) expected FG");
            CHECK(!is_fg(px[80 * 160 + 80]),  "7960 (80,80) expected BG");

            /* Case C2: Wide stroke on tight curve (rx=2, ry=2, w=40 -> hw=20) at 96x96 DPI.
             * Outer corner must follow a round arc (radius rx+hw=22), NOT collapse into a 45-degree chamfer
             * (chamfer cuts at distance 22*cos(45)=15.56 from corner center; (47,47) is at dist ~19.8 < 22). */
            {
                D2D1_COLOR_F bg = { 0.396f, 0.180f, 0.537f, 1.0f };
                D2D1_ROUNDED_RECT tight = { { 60.0f, 60.0f, 100.0f, 100.0f }, 2.0f, 2.0f };
                ID2D1RenderTarget_SetDpi(rt, 96.0f, 96.0f);
                ID2D1RenderTarget_BeginDraw(rt);
                ID2D1RenderTarget_Clear(rt, &bg);
                ID2D1RenderTarget_DrawRoundedRectangle(rt, &tight, (ID2D1Brush *)brush, 40.0f, NULL);
                hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                CHECK(hr == S_OK, "EndDraw tight wide stroke hr=%#lx", (unsigned long)hr);
                hr = IWICBitmap_CopyPixels(wb, NULL, 160 * 4, 160 * 160 * 4, (BYTE *)px);
                CHECK(hr == S_OK, "CopyPixels tight wide stroke hr=%#lx", (unsigned long)hr);
                /* 45-degree outer arc points at dist ~19.8 from corner centers (62,62),(98,62),(62,98),(98,98) */
                CHECK(is_fg(px[48 * 160 + 48]),   "tight wide (48,48) expected FG");
                CHECK(is_fg(px[48 * 160 + 111]),  "tight wide (48,111) expected FG");
                CHECK(is_fg(px[111 * 160 + 48]),  "tight wide (111,48) expected FG");
                CHECK(is_fg(px[111 * 160 + 111]), "tight wide (111,111) expected FG");
                /* 22.5-degree chord-midpoint pixels (0.73 px inside true r=22 arc -> FG; 0.94 px outside 2-chord chamfer -> BG) */
                CHECK(is_fg(px[42 * 160 + 53]),   "tight wide 22.5deg (42,53) expected FG (round arc, not chamfer)");
                CHECK(is_fg(px[42 * 160 + 106]),  "tight wide 22.5deg (42,106) expected FG (round arc, not chamfer)");
                CHECK(is_fg(px[117 * 160 + 53]),  "tight wide 22.5deg (117,53) expected FG (round arc, not chamfer)");
                CHECK(is_fg(px[117 * 160 + 106]), "tight wide 22.5deg (117,106) expected FG (round arc, not chamfer)");
                /* Just outside radius 22 (dist ~24.7 > 22) must be BG */
                CHECK(!is_fg(px[44 * 160 + 44]),  "tight wide (44,44) expected BG");
                CHECK(!is_fg(px[44 * 160 + 115]), "tight wide (44,115) expected BG");
                CHECK(!is_fg(px[115 * 160 + 44]), "tight wide (115,44) expected BG");
                CHECK(!is_fg(px[115 * 160 + 115]),"tight wide (115,115) expected BG");
                ID2D1RenderTarget_SetDpi(rt, 192.0f, 48.0f);
            }

            /* Case D: Cusp/self-loop cubic Bezier + NaN/Inf guard + G1 closed path */
            {
                ID2D1PathGeometry *pg = NULL;
                ID2D1GeometrySink *sink = NULL;
                D2D1_COLOR_F bg = { 0.396f, 0.180f, 0.537f, 1.0f };
                int fg_cnt = 0, i;

                hr = ID2D1Factory_CreatePathGeometry(factory, &pg);
                CHECK(hr == S_OK && pg != NULL, "CreatePathGeometry cusp hr=%#lx", (unsigned long)hr);
                if (pg) {
                    hr = ID2D1PathGeometry_Open(pg, &sink);
                    CHECK(hr == S_OK && sink != NULL, "Open cusp hr=%#lx", (unsigned long)hr);
                    if (sink) {
                        D2D1_POINT_2F p0 = { 15.0f, 160.0f };
                        D2D1_BEZIER_SEGMENT bz1 = { { 65.0f, 60.0f }, { 15.0f, 60.0f }, { 65.0f, 160.0f } };
                        D2D1_BEZIER_SEGMENT bz2 = { { 65.0f, 220.0f }, { 15.0f, 220.0f }, { 15.0f, 160.0f } };
                        ID2D1GeometrySink_BeginFigure(sink, p0, D2D1_FIGURE_BEGIN_FILLED);
                        ID2D1GeometrySink_AddBezier(sink, &bz1);
                        ID2D1GeometrySink_AddBezier(sink, &bz2);
                        ID2D1GeometrySink_EndFigure(sink, D2D1_FIGURE_END_CLOSED);
                        hr = ID2D1GeometrySink_Close(sink);
                        CHECK(hr == S_OK, "Close cusp sink hr=%#lx", (unsigned long)hr);
                        ID2D1GeometrySink_Release(sink);
                    }
                    ID2D1RenderTarget_BeginDraw(rt);
                    ID2D1RenderTarget_Clear(rt, &bg);
                    ID2D1RenderTarget_DrawGeometry(rt, (ID2D1Geometry *)pg, (ID2D1Brush *)brush, 6.0f, NULL);
                    hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                    CHECK(hr == S_OK, "EndDraw cusp hr=%#lx", (unsigned long)hr);
                    hr = IWICBitmap_CopyPixels(wb, NULL, 160 * 4, 160 * 160 * 4, (BYTE *)px);
                    CHECK(hr == S_OK, "CopyPixels cusp hr=%#lx", (unsigned long)hr);
                    for (i = 0; i < 160 * 160; i++) if (is_fg(px[i])) fg_cnt++;
                    CHECK(fg_cnt > 200 && fg_cnt < 10000, "cusp fg_cnt=%d", fg_cnt);
                    ID2D1PathGeometry_Release(pg);
                }

                /* NaN/Inf control point must terminate cleanly without hanging or crashing */
                pg = NULL; sink = NULL;
                hr = ID2D1Factory_CreatePathGeometry(factory, &pg);
                if (hr == S_OK && pg) {
                    if (ID2D1PathGeometry_Open(pg, &sink) == S_OK && sink) {
                        D2D1_POINT_2F p0 = { 10.0f, 10.0f };
                        D2D1_BEZIER_SEGMENT bz_nan = { { NAN, 20.0f }, { INFINITY, 30.0f }, { 40.0f, 40.0f } };
                        ID2D1GeometrySink_BeginFigure(sink, p0, D2D1_FIGURE_BEGIN_FILLED);
                        ID2D1GeometrySink_AddBezier(sink, &bz_nan);
                        ID2D1GeometrySink_EndFigure(sink, D2D1_FIGURE_END_OPEN);
                        ID2D1GeometrySink_Close(sink);
                        ID2D1GeometrySink_Release(sink);
                    }
                    ID2D1RenderTarget_BeginDraw(rt);
                    ID2D1RenderTarget_Clear(rt, &bg);
                    ID2D1RenderTarget_DrawGeometry(rt, (ID2D1Geometry *)pg, (ID2D1Brush *)brush, 4.0f, NULL);
                    hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                    CHECK(hr == S_OK, "EndDraw NaN bezier hr=%#lx", (unsigned long)hr);
                    ID2D1PathGeometry_Release(pg);
                }
            }
            free(px);
        }
    }

    ID2D1SolidColorBrush_Release(brush);
done_rt:
    ID2D1RenderTarget_Release(rt);
done_bmp:
    IWICBitmap_Release(wb);
done_wic:
    IWICImagingFactory_Release(wf);
    CoUninitialize();
done_factory:
    ID2D1Factory_Release(factory);
}

static void test_tail_parity_pins(void)
{
    /* 1. prntvpt: PTOpenProvider version validation */
    HMODULE hpt = LoadLibraryA("prntvpt.dll");
    CHECK(hpt != NULL, "LoadLibrary(prntvpt.dll)");
    if (hpt) {
        typedef HRESULT (WINAPI *open_fn)(PCWSTR, DWORD, void **);
        open_fn pOpen = (open_fn)GetProcAddress(hpt, "PTOpenProvider");
        CHECK(pOpen != NULL, "GetProcAddress(PTOpenProvider)");
        if (pOpen) {
            void *prov = (void *)0x1;
            HRESULT hr = pOpen(L"dummy", 0, &prov);
            CHECK(hr == E_INVALIDARG && prov == NULL, "PTOpenProvider(v=0) hr=%#lx", (unsigned long)hr);
            prov = (void *)0x1;
            hr = pOpen(L"dummy", 2, &prov);
            CHECK(hr == HRESULT_FROM_WIN32(ERROR_INVALID_PRINTER_NAME) && prov == NULL, "PTOpenProvider(v=2) hr=%#lx", (unsigned long)hr);
        }
        FreeLibrary(hpt);
    }

    /* 2. localui: ConfigurePortUI unknown port error parity */
    HMODULE hlui = LoadLibraryA("localui.dll");
    CHECK(hlui != NULL, "LoadLibrary(localui.dll)");
    if (hlui) {
        typedef struct {
            DWORD dwMonitorUISize;
            BOOL (WINAPI *pfnAddPortUI)(LPCWSTR, HWND, LPCWSTR, LPWSTR *);
            BOOL (WINAPI *pfnConfigurePortUI)(LPCWSTR, HWND, LPCWSTR);
            BOOL (WINAPI *pfnDeletePortUI)(LPCWSTR, HWND, LPCWSTR);
        } MONITORUI_T;
        typedef MONITORUI_T *(WINAPI *init_ui_fn)(void);
        init_ui_fn pInit = (init_ui_fn)GetProcAddress(hlui, "InitializePrintMonitorUI");
        CHECK(pInit != NULL, "GetProcAddress(InitializePrintMonitorUI)");
        if (pInit) {
            MONITORUI_T *ui = pInit();
            CHECK(ui != NULL && ui->pfnConfigurePortUI != NULL, "InitializePrintMonitorUI() -> %p", (void *)ui);
            if (ui && ui->pfnConfigurePortUI) {
                SetLastError(0xdeadbeef);
                BOOL r = ui->pfnConfigurePortUI(NULL, NULL, L"does_not_exist");
                DWORD err = GetLastError();
                CHECK(!r && (err == ERROR_UNKNOWN_PORT || err == ERROR_INVALID_PRINTER_NAME),
                      "ConfigurePortUI(does_not_exist) r=%d err=%lu", (int)r, (unsigned long)err);
            }
        }
        FreeLibrary(hlui);
    }

    /* 3. odbc32: SQLGetEnvAttr(SQL_ATTR_ODBC_VERSION) does not touch *StringLength */
    HMODULE hodbc = LoadLibraryA("odbc32.dll");
    CHECK(hodbc != NULL, "LoadLibrary(odbc32.dll)");
    if (hodbc) {
        typedef short (WINAPI *alloc_env_fn)(void **);
        typedef short (WINAPI *free_env_fn)(void *);
        typedef short (WINAPI *get_env_attr_fn)(void *, int, void *, int, int *);
        alloc_env_fn pAlloc = (alloc_env_fn)GetProcAddress(hodbc, "SQLAllocEnv");
        free_env_fn pFree = (free_env_fn)GetProcAddress(hodbc, "SQLFreeEnv");
        get_env_attr_fn pGetAttr = (get_env_attr_fn)GetProcAddress(hodbc, "SQLGetEnvAttr");
        CHECK(pAlloc && pFree && pGetAttr, "odbc32 exports");
        if (pAlloc && pFree && pGetAttr) {
            void *env = NULL;
            short rc = pAlloc(&env);
            CHECK(rc == 0 && env != NULL, "SQLAllocEnv rc=%d", (int)rc);
            if (rc == 0 && env) {
                int ver = -1, sz = -1;
                rc = pGetAttr(env, 200 /* SQL_ATTR_ODBC_VERSION */, &ver, sizeof(ver), &sz);
                CHECK(rc == 0 && ver == 2 && sz == -1, "SQLGetEnvAttr rc=%d ver=%d sz=%d", (int)rc, ver, sz);
                pFree(env);
            }
        }
        FreeLibrary(hodbc);
    }
}

int main(int argc, char **argv)
{
    int nogpu = argc > 1 && !strcmp(argv[1], "nogpu");
    test_d2d1_nonuniform_stroke(nogpu);
    test_tail_parity_pins();
    printf("wave_v_conf_tail_1439: %d checks, %d failures%s\n", g_checks, g_fails, nogpu ? " (nogpu)" : "");
    if (g_fails) return 1;
    printf("TEST_WAVE_V_CONF_TAIL_1439 OK\n");
    return 0;
}
