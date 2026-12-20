/* wave_1313_track2_pass2_ddraw_ui: Wave 1313 Track 2 Pass-2 P0/P1 audit + DD1-DD4 & DestroyWindow ordering
 * Pins:
 *  1. P2-S2: WM_NCCREATE/WM_CREATE NULL & PAGE_NOACCESS CREATESTRUCTW across 10 control classes (no crash)
 *  2. P2-S7: GDI+ unaligned Scan0 bitmap DrawImage (endian-safe unaligned reads/writes)
 *  3. P2-L10: D2D1 SVG SetAttributeObj/SetRoot/InsertChildBefore/ReplaceChild/Serialize unlocked COM QI/Release
 *  4. P2-L11: Concurrent GDI font creation/metrics + non-text GDI ops across threads (no deadlock/corruption)
 *  5. P2-P8: IDWriteFontSet1::GetFirstFontResources O(N) deduplication
 *  6. P2-P1 / P2-P2a: Hot UI exports (Get/SetWindowLong*, IsChar*W, InSendMessage*, Caret) & SetTimer
 *  7. DD1 & DD3: SetForegroundWindow message ordering (WM_ACTIVATE before active_hwnd swap, WM_KILLFOCUS after),
 *                background thread SetActiveWindow & SetFocus isolation (never steals global foreground)
 *  8. DD2: ChangeDisplaySettingsExW sync WM_DISPLAYCHANGE, CDS_NORESET/CDS_UPDATEREGISTRY, ENUM_REGISTRY_SETTINGS
 *  9. DD4: D3DKMTCreateDCFromMemory 32bpp formats 31/32/33/35 + GetObject(DIBSECTION) biSizeImage == 0
 * 10. DestroyWindow Win11 ordering: WM_SHOWWINDOW(FALSE) -> WM_WINDOWPOSCHANGING -> WM_WINDOWPOSCHANGED
 *     (no spurious WM_MOVE/WM_SIZE) -> WM_KILLFOCUS -> WM_DESTROY -> WM_NCDESTROY
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <objbase.h>
#include <dwrite_3.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

#define SLOT(o, i) ((*(void ***)(o))[i])

/* ---- 1. P2-S2: WM_NCCREATE / WM_CREATE probing across 10 controls ---- */
static void test_p2_s2_createstruct_probing(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), 0xFFFF };
    InitCommonControlsEx(&icc);
    LoadLibraryW(L"riched20.dll");

    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS failed");

    HWND host = CreateWindowExW(0, L"Static", L"host", WS_OVERLAPPEDWINDOW,
                                0, 0, 240, 180, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(host != NULL, "host window failed");

    const WCHAR *classes[] = {
        L"ComboBoxEx32", L"SysTabControl32", L"msctls_statusbar32", L"ToolbarWindow32",
        L"msctls_updown32", L"RichEdit20W", L"SysListView32", L"ComboBox",
        L"ScrollBar", L"Static"
    };
    int tested = 0;
    for (size_t i = 0; i < sizeof(classes) / sizeof(classes[0]); i++) {
        HWND c = CreateWindowExW(0, classes[i], L"t", WS_CHILD,
                                 0, 0, 100, 30, host, (HMENU)(UINT_PTR)(100 + i),
                                 GetModuleHandleW(NULL), NULL);
        if (!c) continue;
        tested++;
        SendMessageW(c, WM_NCCREATE, 0, 0);
        SendMessageW(c, WM_CREATE, 0, 0);
        SendMessageW(c, WM_NCCREATE, 0, (LPARAM)noacc);
        SendMessageW(c, WM_CREATE, 0, (LPARAM)noacc);
        DestroyWindow(c);
    }
    CHECK(tested >= 9, "expected >=9 controls created, got %d", tested);
    DestroyWindow(host);
    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
}

/* ---- 2. P2-S7: GDI+ unaligned Scan0 ---- */
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GP_IN;
static void test_p2_s7_gdiplus_unaligned(void)
{
    HMODULE gp = LoadLibraryW(L"gdiplus.dll");
    CHECK(gp != NULL, "LoadLibrary gdiplus.dll failed");
    if (!gp) return;
    typedef int (WINAPI *startup_t)(ULONG_PTR *, const GP_IN *, void *);
    typedef void (WINAPI *shutdown_t)(ULONG_PTR);
    typedef int (WINAPI *from_scan0_t)(INT, INT, INT, INT, BYTE *, void **);
    typedef int (WINAPI *get_gfx_t)(void *, void **);
    typedef int (WINAPI *draw_img_t)(void *, void *, INT, INT);
    typedef int (WINAPI *del_gfx_t)(void *);
    typedef int (WINAPI *disp_img_t)(void *);
    startup_t pStartup = (startup_t)GetProcAddress(gp, "GdiplusStartup");
    shutdown_t pShutdown = (shutdown_t)GetProcAddress(gp, "GdiplusShutdown");
    from_scan0_t pFromScan0 = (from_scan0_t)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
    get_gfx_t pGetGfx = (get_gfx_t)GetProcAddress(gp, "GdipGetImageGraphicsContext");
    draw_img_t pDrawImg = (draw_img_t)GetProcAddress(gp, "GdipDrawImageI");
    del_gfx_t pDelGfx = (del_gfx_t)GetProcAddress(gp, "GdipDeleteGraphics");
    disp_img_t pDispImg = (disp_img_t)GetProcAddress(gp, "GdipDisposeImage");
    CHECK(pStartup && pShutdown && pFromScan0 && pGetGfx && pDrawImg && pDelGfx && pDispImg, "gdiplus exports missing");
    if (!pStartup || !pShutdown || !pFromScan0 || !pGetGfx || !pDrawImg || !pDelGfx || !pDispImg) return;

    ULONG_PTR tok = 0;
    GP_IN in = { 1, NULL, FALSE, FALSE };
    CHECK(pStartup(&tok, &in, NULL) == 0, "GdiplusStartup failed");

    BYTE src_raw[64], dst_raw[64];
    memset(src_raw, 0, sizeof(src_raw));
    memset(dst_raw, 0, sizeof(dst_raw));
    /* Odd-aligned Scan0 pointers (stride 8, multiple of 4 as GDI+ requires) */
    BYTE *src = src_raw + 1;
    BYTE *dst = dst_raw + 3;
    const BYTE px[4] = { 0x33, 0x66, 0x99, 0xFF };
    for (int y = 0; y < 2; y++)
        for (int x = 0; x < 2; x++)
            memcpy(src + y * 8 + x * 4, px, 4);

    void *bmp_src = NULL, *bmp_dst = NULL, *gfx = NULL;
    int s1 = pFromScan0(2, 2, 8, 0x26200A /* PixelFormat32bppARGB */, src, &bmp_src);
    int s2 = pFromScan0(2, 2, 8, 0x26200A, dst, &bmp_dst);
    CHECK(s1 == 0 && bmp_src && s2 == 0 && bmp_dst, "GdipCreateBitmapFromScan0 unaligned failed: %d %d", s1, s2);
    if (bmp_src && bmp_dst) {
        int s3 = pGetGfx(bmp_dst, &gfx);
        CHECK(s3 == 0 && gfx, "GdipGetImageGraphicsContext failed: %d", s3);
        if (gfx) {
            int s4 = pDrawImg(gfx, bmp_src, 0, 0);
            CHECK(s4 == 0, "GdipDrawImageI failed: %d", s4);
            CHECK(dst[0] == 0x33 && dst[1] == 0x66 && dst[2] == 0x99 && dst[3] == 0xFF,
                  "unaligned dst pixel mismatch: %02x %02x %02x %02x", dst[0], dst[1], dst[2], dst[3]);
            pDelGfx(gfx);
        }
        pDispImg(bmp_src);
        pDispImg(bmp_dst);
    }
    pShutdown(tok);
}

/* ---- 3. P2-L10: D2D1 SVG COM re-entrancy / unlocked QI & Release ---- */
typedef struct FakeComObj {
    void **vtbl;
    LONG refs;
    int qi_calls;
} FakeComObj;
static HRESULT WINAPI fake_qi(FakeComObj *self, REFIID riid, void **ppv)
{
    (void)riid;
    self->qi_calls++;
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fake_addref(FakeComObj *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI fake_release(FakeComObj *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static void *g_fake_vtbl[3] = { (void *)fake_qi, (void *)fake_addref, (void *)fake_release };

static void test_p2_l10_d2d1_svg_unlocked_qi(void)
{
    HMODULE d2d = LoadLibraryW(L"d2d1.dll");
    HMODULE d3d = LoadLibraryW(L"d3d11.dll");
    if (!d2d || !d3d) return;

    typedef HRESULT (WINAPI *d3d_create_t)(void *, int, HMODULE, UINT, const UINT *, UINT, UINT, void **, UINT *, void **);
    typedef HRESULT (WINAPI *d2d_create_t)(int, REFIID, const void *, void **);
    d3d_create_t pD3D = (d3d_create_t)GetProcAddress(d3d, "D3D11CreateDevice");
    d2d_create_t pD2D = (d2d_create_t)GetProcAddress(d2d, "D2D1CreateFactory");
    if (!pD3D || !pD2D) return;

    static const GUID IID_DXGIDev = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };
    static const GUID IID_Fac7 = { 0xbdc2bdd3, 0xb96c, 0x4de6, { 0xbd, 0xf7, 0x99, 0xd4, 0x74, 0x54, 0x54, 0xde } };
    void *dev = NULL, *ctx = NULL, *dxgi = NULL, *fac = NULL, *d2d_dev = NULL, *dc = NULL;
    HRESULT hr = pD3D(NULL, 1 /* D3D_DRIVER_TYPE_HARDWARE */, NULL, 0x20 /* BGRA */, NULL, 0, 7, &dev, NULL, &ctx);
    if (FAILED(hr) || !dev) hr = pD3D(NULL, 5 /* WARP */, NULL, 0x20, NULL, 0, 7, &dev, NULL, &ctx);
    if (FAILED(hr) || !dev) return; /* headless without GPU/WARP: skip cleanly */

    hr = IUnknown_QueryInterface((IUnknown *)dev, &IID_DXGIDev, &dxgi);
    if (SUCCEEDED(hr) && dxgi) hr = pD2D(1 /* MULTI_THREADED */, &IID_Fac7, NULL, &fac);
    if (SUCCEEDED(hr) && fac) {
        typedef HRESULT (WINAPI *cdev_t)(void *, void *, void **);
        typedef HRESULT (WINAPI *cdc_t)(void *, UINT, void **);
        typedef HRESULT (WINAPI *csvg_t)(void *, void *, float, float, void **);
        hr = ((cdev_t)SLOT(fac, 17))(fac, dxgi, &d2d_dev);
        if (SUCCEEDED(hr) && d2d_dev) hr = ((cdc_t)SLOT(d2d_dev, 4))(d2d_dev, 0, &dc);
        if (SUCCEEDED(hr) && dc) {
            void *doc = NULL;
            /* ID2D1DeviceContext has 92 slots (0..91); DC5::CreateSvgDocument is slot 92 + 23 = 115 */
            typedef struct { float w, h; } SIZE2F;
            typedef HRESULT (WINAPI *csvg2_t)(void *, void *, SIZE2F, void **);
            SIZE2F vp = { 64.0f, 64.0f };
            hr = ((csvg2_t)SLOT(dc, 115))(dc, NULL, vp, &doc);
            if (SUCCEEDED(hr) && doc) {
                void *root = NULL;
                typedef void (WINAPI *get_root_t)(void *, void **);
                typedef HRESULT (WINAPI *set_root_t)(void *, void *);
                typedef HRESULT (WINAPI *set_attr_t)(void *, const WCHAR *, void *);
                typedef HRESULT (WINAPI *ins_t)(void *, void *, void *);
                ((get_root_t)SLOT(doc, 7))(doc, &root);
                FakeComObj fake = { g_fake_vtbl, 1, 0 };
                HRESULT r1 = ((set_root_t)SLOT(doc, 6))(doc, &fake);
                CHECK(FAILED(r1) && fake.qi_calls >= 1, "SVG SetRoot(foreign) hr=%#lx qi=%d", (unsigned long)r1, fake.qi_calls);
                if (root) {
                    int before = fake.qi_calls;
                    HRESULT r2 = ((set_attr_t)SLOT(root, 27))(root, L"fill", &fake);
                    HRESULT r3 = ((ins_t)SLOT(root, 14))(root, &fake, NULL);
                    CHECK(FAILED(r2) && FAILED(r3) && fake.qi_calls > before,
                          "SVG SetAttributeObj/InsertChildBefore(foreign) hr=%#lx/%#lx qi=%d",
                          (unsigned long)r2, (unsigned long)r3, fake.qi_calls);
                    IUnknown_Release((IUnknown *)root);
                }
                IUnknown_Release((IUnknown *)doc);
            }
            IUnknown_Release((IUnknown *)dc);
        }
        if (d2d_dev) IUnknown_Release((IUnknown *)d2d_dev);
        if (fac) IUnknown_Release((IUnknown *)fac);
    }
    if (dxgi) IUnknown_Release((IUnknown *)dxgi);
    if (ctx) IUnknown_Release((IUnknown *)ctx);
    IUnknown_Release((IUnknown *)dev);
}

/* ---- 4. P2-L11: Concurrent GDI font realization + non-text GDI ops ---- */
static volatile LONG g_gdi_ok = 0;
static DWORD WINAPI gdi_font_worker(void *arg)
{
    int id = (int)(INT_PTR)arg;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateCompatibleBitmap(dc, 32, 32);
    HGDIOBJ oldb = SelectObject(dc, bm);
    const WCHAR *faces[4] = { L"Arial", L"Tahoma", L"Courier New", L"Segoe UI" };
    int ok_all = 1;
    for (int i = 0; i < 16; i++) {
        HFONT f = CreateFontW(-(10 + ((id + i) % 8)), 0, 0, 0, (i & 1) ? FW_BOLD : FW_NORMAL,
                              (i & 2) ? TRUE : FALSE, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, faces[(id + i) & 3]);
        HGDIOBJ oldf = SelectObject(dc, f);
        TEXTMETRICW tm;
        SIZE sz = { 0, 0 };
        if (!GetTextMetricsW(dc, &tm) || tm.tmHeight <= 0) ok_all = 0;
        if (!GetTextExtentPoint32W(dc, L"Hello", 5, &sz) || sz.cx <= 0) ok_all = 0;
        SelectObject(dc, oldf);
        DeleteObject(f);
    }
    SelectObject(dc, oldb);
    DeleteObject(bm);
    DeleteDC(dc);
    if (ok_all) InterlockedIncrement(&g_gdi_ok);
    return 0;
}
static DWORD WINAPI gdi_brush_worker(void *arg)
{
    (void)arg;
    HDC dc = CreateCompatibleDC(NULL);
    BITMAPINFO bmi = { 0 };
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 16; bmi.bmiHeader.biHeight = -16;
    bmi.bmiHeader.biPlanes = 1; bmi.bmiHeader.biBitCount = 32;
    void *bits = NULL;
    HBITMAP bm = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    HGDIOBJ oldb = SelectObject(dc, bm);
    int ok_all = (bm && bits);
    for (int i = 0; i < 64 && ok_all; i++) {
        HBRUSH br = CreateSolidBrush(RGB(0x10 + (i & 0x3F), 0x40, 0x80));
        RECT rc = { 0, 0, 16, 16 };
        FillRect(dc, &rc, br);
        if (GetPixel(dc, 4, 4) != RGB(0x10 + (i & 0x3F), 0x40, 0x80)) ok_all = 0;
        DeleteObject(br);
    }
    SelectObject(dc, oldb);
    DeleteObject(bm);
    DeleteDC(dc);
    if (ok_all) InterlockedIncrement(&g_gdi_ok);
    return 0;
}
static void test_p2_l11_gdi_concurrent_fonts(void)
{
    HANDLE th[4];
    th[0] = CreateThread(NULL, 0, gdi_font_worker, (void *)0, 0, NULL);
    th[1] = CreateThread(NULL, 0, gdi_font_worker, (void *)1, 0, NULL);
    th[2] = CreateThread(NULL, 0, gdi_brush_worker, NULL, 0, NULL);
    th[3] = CreateThread(NULL, 0, gdi_brush_worker, NULL, 0, NULL);
    DWORD wr = WaitForMultipleObjects(4, th, TRUE, 15000);
    CHECK(wr == WAIT_OBJECT_0, "concurrent GDI font/brush threads wait=%lu", (unsigned long)wr);
    CHECK(g_gdi_ok == 4, "concurrent GDI workers passed=%ld/4", (long)g_gdi_ok);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
}

/* ---- 5. P2-P8: IDWriteFontSet1::GetFirstFontResources ---- */
static void test_p2_p8_dwrite_fontset_dedup(void)
{
    HMODULE dw = LoadLibraryW(L"dwrite.dll");
    CHECK(dw != NULL, "LoadLibrary dwrite.dll failed");
    if (!dw) return;
    typedef HRESULT (WINAPI *dw_create_t)(int, REFIID, IUnknown **);
    dw_create_t pCreate = (dw_create_t)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory missing");
    if (!pCreate) return;

    static const GUID IID_DWriteFac3 = { 0x9a1b41c3, 0xd3bb, 0x466a, { 0x87, 0xfc, 0xfe, 0x67, 0x55, 0x6a, 0x3b, 0x65 } };
    static const GUID IID_DWriteFS1  = { 0x7e9fda85, 0x6c92, 0x4053, { 0xbc, 0x47, 0x7a, 0xe3, 0x53, 0x0d, 0xb4, 0xd3 } };
    IDWriteFactory3 *fac3 = NULL;
    HRESULT hr = pCreate(0 /* DWRITE_FACTORY_TYPE_SHARED */, &IID_DWriteFac3, (IUnknown **)&fac3);
    CHECK(SUCCEEDED(hr) && fac3, "DWriteCreateFactory(IDWriteFactory3) hr=%#lx", (unsigned long)hr);
    if (!fac3) return;

    IDWriteFontSet *fs0 = NULL;
    IDWriteFontSet1 *fs1 = NULL, *first = NULL;
    hr = IDWriteFactory3_GetSystemFontSet(fac3, &fs0);
    CHECK(SUCCEEDED(hr) && fs0, "GetSystemFontSet hr=%#lx", (unsigned long)hr);
    if (fs0) {
        hr = IDWriteFontSet_QueryInterface(fs0, &IID_DWriteFS1, (void **)&fs1);
        CHECK(SUCCEEDED(hr) && fs1, "QI IDWriteFontSet1 hr=%#lx", (unsigned long)hr);
        if (fs1) {
            UINT32 total = IDWriteFontSet1_GetFontCount(fs1);
            hr = IDWriteFontSet1_GetFirstFontResources(fs1, &first);
            CHECK(SUCCEEDED(hr) && first, "GetFirstFontResources hr=%#lx", (unsigned long)hr);
            if (first) {
                UINT32 dedup = IDWriteFontSet1_GetFontCount(first);
                CHECK(dedup > 0 && dedup <= total, "GetFirstFontResources count=%u total=%u", dedup, total);
                IDWriteFontSet1_Release(first);
            }
            IDWriteFontSet1_Release(fs1);
        }
        IDWriteFontSet_Release(fs0);
    }
    IDWriteFactory3_Release(fac3);
}

/* ---- 6. P2-P1 & P2-P2a: Hot UI exports + timer ---- */
static void test_p2_p1_p2a_hot_exports_and_timer(void)
{
    CHECK(IsCharAlphaW(L'A') && IsCharAlphaW(L'z') && !IsCharAlphaW(L'5') && IsCharAlphaW(0x00C4 /* Ä */), "IsCharAlphaW");
    CHECK(IsCharAlphaNumericW(L'9') && IsCharAlphaNumericW(L'K') && !IsCharAlphaNumericW(L'!'), "IsCharAlphaNumericW");
    CHECK(IsCharUpperW(L'Z') && !IsCharUpperW(L'a') && IsCharUpperW(0x00C4), "IsCharUpperW");
    CHECK(IsCharLowerW(L'm') && !IsCharLowerW(L'M') && IsCharLowerW(0x00E4 /* ä */), "IsCharLowerW");
    CHECK(!InSendMessage() && InSendMessageEx(NULL) == ISMEX_NOSEND, "InSendMessage/Ex outside send");
    CHECK(!ReplyMessage(0), "ReplyMessage outside send");
    InitCommonControls();

    HWND w = CreateWindowExW(0, L"Static", L"hot", WS_OVERLAPPEDWINDOW,
                             0, 0, 120, 90, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(w != NULL, "hot window failed");
    SetWindowLongPtrW(w, GWLP_USERDATA, (LONG_PTR)0x12345678);
    CHECK(GetWindowLongPtrW(w, GWLP_USERDATA) == (LONG_PTR)0x12345678, "Get/SetWindowLongPtrW");
    CHECK(GetWindowLongW(w, GWLP_USERDATA) == 0x12345678, "GetWindowLongW");
    SetWindowLongA(w, GWLP_USERDATA, 0x22334455);
    CHECK(GetWindowLongA(w, GWLP_USERDATA) == 0x22334455, "Get/SetWindowLongA");

    CHECK(CreateCaret(w, NULL, 2, 12), "CreateCaret");
    CHECK(SetCaretPos(5, 6), "SetCaretPos");
    CHECK(ShowCaret(w), "ShowCaret");
    CHECK(DestroyCaret(), "DestroyCaret");

    UINT_PTR tid = SetTimer(w, 42, 15, NULL);
    CHECK(tid != 0, "SetTimer failed");
    DWORD t0 = GetTickCount();
    BOOL got_timer = FALSE;
    MSG msg;
    while (GetTickCount() - t0 < 2000) {
        if (PeekMessageW(&msg, w, WM_TIMER, WM_TIMER, PM_REMOVE)) {
            if (msg.wParam == 42) { got_timer = TRUE; break; }
        }
        Sleep(5);
    }
    CHECK(got_timer, "WM_TIMER 42 not delivered");
    KillTimer(w, 42);
    DestroyWindow(w);
}

/* ---- 7. DD1 & DD3: SetForegroundWindow ordering & background-thread isolation ---- */
static HWND g_fg_during_inact = NULL, g_fg_during_kill = NULL;
static int g_got_ncact_f = 0, g_got_act_inact = 0, g_got_killfocus = 0;
static LRESULT CALLBACK fg_probe_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCACTIVATE && !wp) g_got_ncact_f++;
    else if (m == WM_ACTIVATE && LOWORD(wp) == WA_INACTIVE) {
        g_got_act_inact++;
        g_fg_during_inact = GetForegroundWindow();
    } else if (m == WM_KILLFOCUS) {
        g_got_killfocus++;
        g_fg_during_kill = GetForegroundWindow();
    }
    return DefWindowProcW(h, m, wp, lp);
}

typedef struct {
    HANDLE ready, go, done;
    HWND bg_hwnd;
    HWND bg_active_after;
    HWND fg_seen_by_bg;
    HWND setfocus_ret;
} BgThreadCtx;

static DWORD WINAPI bg_thread_fn(void *p)
{
    BgThreadCtx *c = (BgThreadCtx *)p;
    c->bg_hwnd = CreateWindowExW(0, L"Static", L"bg", WS_OVERLAPPEDWINDOW,
                                 0, 0, 100, 80, NULL, NULL, GetModuleHandleW(NULL), NULL);
    SetEvent(c->ready);
    WaitForSingleObject(c->go, 5000);
    SetActiveWindow(c->bg_hwnd);
    c->bg_active_after = GetActiveWindow();
    c->fg_seen_by_bg = GetForegroundWindow();
    c->setfocus_ret = SetFocus(c->bg_hwnd);
    SetEvent(c->done);
    /* Wait briefly for main thread to inspect before destroying bg_hwnd */
    Sleep(50);
    DestroyWindow(c->bg_hwnd);
    return 0;
}

static void test_dd1_dd3_foreground_and_bg_thread(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = fg_probe_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1313FgProbe";
    RegisterClassW(&wc);

    HWND h1 = CreateWindowExW(0, L"W1313FgProbe", L"h1", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              0, 0, 120, 90, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND h2 = CreateWindowExW(0, L"Static", L"h2", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              20, 20, 120, 90, NULL, NULL, GetModuleHandleW(NULL), NULL);
    SetForegroundWindow(h1);
    SetFocus(h1);
    g_got_ncact_f = g_got_act_inact = g_got_killfocus = 0;
    g_fg_during_inact = g_fg_during_kill = NULL;

    SetForegroundWindow(h2);
    CHECK(GetForegroundWindow() == h2, "SetForegroundWindow(h2) failed");
    CHECK(g_got_ncact_f == 1 && g_got_act_inact == 1 && g_got_killfocus == 1,
          "DD1 msgs ncact=%d inact=%d kill=%d", g_got_ncact_f, g_got_act_inact, g_got_killfocus);
    CHECK(g_fg_during_inact == h1, "DD1 GetForegroundWindow inside WM_ACTIVATE(WA_INACTIVE) expected h1=%p got %p", h1, g_fg_during_inact);
    CHECK(g_fg_during_kill == h2, "DD1 GetForegroundWindow inside WM_KILLFOCUS expected h2=%p got %p", h2, g_fg_during_kill);

    /* DD3: background thread SetActiveWindow/SetFocus must NOT steal main thread's foreground */
    SetForegroundWindow(h1);
    SetFocus(h1);
    g_got_killfocus = 0;
    BgThreadCtx bc = { 0 };
    bc.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    bc.go = CreateEventW(NULL, TRUE, FALSE, NULL);
    bc.done = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, bg_thread_fn, &bc, 0, NULL);
    WaitForSingleObject(bc.ready, 5000);
    SetEvent(bc.go);
    WaitForSingleObject(bc.done, 5000);
    CHECK(bc.bg_active_after == bc.bg_hwnd, "DD3 bg GetActiveWindow expected %p got %p", bc.bg_hwnd, bc.bg_active_after);
    CHECK(bc.fg_seen_by_bg == h1 && GetForegroundWindow() == h1,
          "DD3 bg SetActiveWindow stole foreground: bg_fg=%p main_fg=%p expected %p",
          bc.fg_seen_by_bg, GetForegroundWindow(), h1);
    CHECK(bc.setfocus_ret == NULL && g_got_killfocus == 0,
          "DD3 bg SetFocus stole focus: ret=%p kill=%d", bc.setfocus_ret, g_got_killfocus);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(bc.ready); CloseHandle(bc.go); CloseHandle(bc.done);
    DestroyWindow(h2);
    DestroyWindow(h1);
}

/* ---- 8. DD2: ChangeDisplaySettingsExW sync WM_DISPLAYCHANGE + CDS_UPDATEREGISTRY|CDS_NORESET ---- */
static int g_disp_sync_cnt = 0;
static DWORD g_disp_sync_w = 0, g_disp_sync_h = 0;
static LRESULT CALLBACK disp_probe_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_DISPLAYCHANGE) {
        (void)wp;
        g_disp_sync_cnt++;
        g_disp_sync_w = LOWORD(lp);
        g_disp_sync_h = HIWORD(lp);
    }
    return DefWindowProcW(h, m, wp, lp);
}
static void test_dd2_display_settings(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = disp_probe_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1313DispProbe";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"W1313DispProbe", L"disp", WS_OVERLAPPEDWINDOW,
                              0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL, "disp probe window failed");

    DEVMODEW orig = { 0 };
    orig.dmSize = sizeof(orig);
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &orig), "EnumDisplaySettings current failed");

    /* CDS_NORESET without CDS_UPDATEREGISTRY -> DISP_CHANGE_BADFLAGS (-4) */
    DEVMODEW dm = orig;
    dm.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT;
    dm.dmPelsWidth = 800; dm.dmPelsHeight = 600;
    LONG r_bad = ChangeDisplaySettingsExW(NULL, &dm, NULL, CDS_NORESET, NULL);
    CHECK(r_bad == DISP_CHANGE_BADFLAGS, "CDS_NORESET alone expected -4 got %ld", (long)r_bad);

    /* CDS_UPDATEREGISTRY | CDS_NORESET updates ENUM_REGISTRY_SETTINGS without changing current mode */
    LONG r_reg = ChangeDisplaySettingsExW(NULL, &dm, NULL, CDS_UPDATEREGISTRY | CDS_NORESET, NULL);
    CHECK(r_reg == DISP_CHANGE_SUCCESSFUL, "CDS_UPDATEREGISTRY|CDS_NORESET ret=%ld", (long)r_reg);
    DEVMODEW cur = { 0 }, reg = { 0 };
    cur.dmSize = sizeof(cur); reg.dmSize = sizeof(reg);
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &cur) && cur.dmPelsWidth == orig.dmPelsWidth,
          "current mode changed despite CDS_NORESET: %lu vs %lu", (unsigned long)cur.dmPelsWidth, (unsigned long)orig.dmPelsWidth);
    CHECK(EnumDisplaySettingsW(NULL, ENUM_REGISTRY_SETTINGS, &reg) && reg.dmPelsWidth == 800 && reg.dmPelsHeight == 600,
          "registry mode expected 800x600 got %lux%lu", (unsigned long)reg.dmPelsWidth, (unsigned long)reg.dmPelsHeight);

    /* Sync WM_DISPLAYCHANGE delivery before ChangeDisplaySettingsExW returns */
    g_disp_sync_cnt = 0; g_disp_sync_w = g_disp_sync_h = 0;
    DEVMODEW dm640 = orig;
    dm640.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT;
    dm640.dmPelsWidth = 640; dm640.dmPelsHeight = 480;
    LONG r_set = ChangeDisplaySettingsExW(NULL, &dm640, NULL, 0, NULL);
    CHECK(r_set == DISP_CHANGE_SUCCESSFUL, "CDS 640x480 ret=%ld", (long)r_set);
    CHECK(g_disp_sync_cnt >= 1 && g_disp_sync_w == 640 && g_disp_sync_h == 480,
          "sync WM_DISPLAYCHANGE expected 640x480 cnt>=1 got %lux%lu cnt=%d",
          (unsigned long)g_disp_sync_w, (unsigned long)g_disp_sync_h, g_disp_sync_cnt);

    /* Restore original registry & current mode cleanly */
    ChangeDisplaySettingsExW(NULL, &orig, NULL, CDS_UPDATEREGISTRY | CDS_NORESET, NULL);
    ChangeDisplaySettingsExW(NULL, NULL, NULL, 0, NULL);
    DestroyWindow(hw);
}

/* ---- 9. DD4: D3DKMTCreateDCFromMemory 32bpp formats 31/32/33/35 ---- */
typedef struct {
    void *pMemory;
    UINT Format, Width, Height, Pitch;
    HDC hDeviceDc;
    const void *pColorTable;
    HDC hDc;
    HBITMAP hBitmap;
} KMT_CREATE_DC;
typedef struct { HDC hDc; HBITMAP hBitmap; } KMT_DESTROY_DC;

static void test_dd4_kmt_formats(void)
{
    HMODULE gdi = GetModuleHandleW(L"gdi32.dll");
    typedef LONG (WINAPI *kmt_create_t)(KMT_CREATE_DC *);
    typedef LONG (WINAPI *kmt_destroy_t)(const KMT_DESTROY_DC *);
    kmt_create_t pCreate = (kmt_create_t)GetProcAddress(gdi, "D3DKMTCreateDCFromMemory");
    kmt_destroy_t pDestroy = (kmt_destroy_t)GetProcAddress(gdi, "D3DKMTDestroyDCFromMemory");
    CHECK(pCreate && pDestroy, "D3DKMT*DCFromMemory exports missing");
    if (!pCreate || !pDestroy) return;

    HDC scr = GetDC(NULL);
    UINT32 pixels[16 * 16];
    memset(pixels, 0, sizeof(pixels));
    /* Win11 10.0.26100 rejects 31/32/33/35 (A2B10G10R10/A8B8G8R8/X8B8G8R8/A2R10G10B10) with STATUS_INVALID_PARAMETER */
    const UINT bad_fmts[4] = { 31, 32, 33, 35 };
    for (int i = 0; i < 4; i++) {
        KMT_CREATE_DC d = { 0 };
        d.pMemory = pixels; d.Format = bad_fmts[i]; d.Width = 16; d.Height = 16; d.Pitch = 64; d.hDeviceDc = scr;
        LONG st = pCreate(&d);
        CHECK((DWORD)st == 0xC000000Du && !d.hDc && !d.hBitmap,
              "D3DKMTCreateDCFromMemory fmt=%u expected 0xC000000D, got st=%#lx", bad_fmts[i], (unsigned long)st);
    }
    /* Supported 32bpp formats 21 (A8R8G8B8) & 22 (X8R8G8B8) succeed with biSizeImage == 0 */
    const UINT ok_fmts[2] = { 21, 22 };
    for (int i = 0; i < 2; i++) {
        KMT_CREATE_DC d = { 0 };
        d.pMemory = pixels; d.Format = ok_fmts[i]; d.Width = 16; d.Height = 16; d.Pitch = 64; d.hDeviceDc = scr;
        LONG st = pCreate(&d);
        CHECK(st == 0 && d.hDc && d.hBitmap, "D3DKMTCreateDCFromMemory fmt=%u st=%#lx", ok_fmts[i], (unsigned long)st);
        if (st == 0 && d.hDc && d.hBitmap) {
            DIBSECTION ds;
            memset(&ds, 0xCC, sizeof(ds));
            int n = GetObjectW(d.hBitmap, sizeof(ds), &ds);
            CHECK(n == (int)sizeof(ds) && ds.dsBmih.biSizeImage == 0,
                  "KMT fmt=%u GetObject(DIBSECTION) n=%d biSizeImage=%lu", ok_fmts[i], n, (unsigned long)ds.dsBmih.biSizeImage);
            KMT_DESTROY_DC dd = { d.hDc, d.hBitmap };
            CHECK(pDestroy(&dd) == 0, "D3DKMTDestroyDCFromMemory fmt=%u failed", ok_fmts[i]);
        }
    }
    ReleaseDC(NULL, scr);
}

/* ---- 10. DestroyWindow Win11 ordering ---- */
static UINT g_dlog[32];
static int g_dlog_n = 0;
static LRESULT CALLBACK destroy_order_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_SHOWWINDOW || m == WM_WINDOWPOSCHANGING || m == WM_WINDOWPOSCHANGED ||
        m == WM_MOVE || m == WM_SIZE || m == WM_KILLFOCUS || m == WM_DESTROY || m == WM_NCDESTROY) {
        if (g_dlog_n < 32) g_dlog[g_dlog_n++] = m;
    }
    return DefWindowProcW(h, m, wp, lp);
}
static void test_destroy_window_ordering(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = destroy_order_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1313DestroyOrder";
    RegisterClassW(&wc);

    HWND parent = CreateWindowExW(0, L"Static", L"p", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                  0, 0, 200, 150, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND child = CreateWindowExW(0, L"W1313DestroyOrder", L"c", WS_CHILD | WS_VISIBLE,
                                 10, 10, 80, 40, parent, (HMENU)1, GetModuleHandleW(NULL), NULL);
    SetForegroundWindow(parent);
    SetFocus(child);
    g_dlog_n = 0;
    DestroyWindow(child);

    int i_show = -1, i_wpc = -1, i_wpcd = -1, i_kf = -1, i_dest = -1, i_ncd = -1, bad_ms = 0;
    for (int i = 0; i < g_dlog_n; i++) {
        if (g_dlog[i] == WM_SHOWWINDOW && i_show < 0) i_show = i;
        else if (g_dlog[i] == WM_WINDOWPOSCHANGING && i_wpc < 0) i_wpc = i;
        else if (g_dlog[i] == WM_WINDOWPOSCHANGED && i_wpcd < 0) i_wpcd = i;
        else if (g_dlog[i] == WM_KILLFOCUS && i_kf < 0) i_kf = i;
        else if (g_dlog[i] == WM_DESTROY && i_dest < 0) i_dest = i;
        else if (g_dlog[i] == WM_NCDESTROY && i_ncd < 0) i_ncd = i;
        else if (g_dlog[i] == WM_MOVE || g_dlog[i] == WM_SIZE) bad_ms++;
    }
    CHECK(i_show >= 0 && i_wpc > i_show && i_wpcd > i_wpc && i_kf > i_wpcd && i_dest > i_kf && i_ncd > i_dest,
          "DestroyWindow order show=%d wpc=%d wpcd=%d kf=%d dest=%d ncd=%d",
          i_show, i_wpc, i_wpcd, i_kf, i_dest, i_ncd);
    CHECK(bad_ms == 0, "DestroyWindow emitted %d spurious WM_MOVE/WM_SIZE", bad_ms);
    CHECK(GetFocus() == parent, "DestroyWindow(focused child) should move focus to parent");
    DestroyWindow(parent);
}

/* ---- 11. Review pins: re-entrant SetForegroundWindow inside WM_ACTIVATE(WA_INACTIVE),
 *          DestroyWindow inside ShowWindow's WM_WINDOWPOSCHANGED, and active_hwnd cleared before WM_KILLFOCUS/WM_DESTROY ---- */
static HWND g_reent_target = NULL;
static LRESULT CALLBACK reent_fg_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ACTIVATE && LOWORD(wp) == WA_INACTIVE && g_reent_target) {
        HWND tgt = g_reent_target;
        g_reent_target = NULL;
        SetForegroundWindow(tgt);
    }
    return DefWindowProcW(h, m, wp, lp);
}
static int g_wpcd_arm = 0, g_wpcd_destroyed = 0;
static LRESULT CALLBACK self_destroy_wpcd_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_WINDOWPOSCHANGED && g_wpcd_arm && !g_wpcd_destroyed) {
        g_wpcd_destroyed = 1;
        DestroyWindow(h);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}
static HWND g_fg_on_top_kill = (HWND)(ULONG_PTR)1;
static HWND g_fg_on_top_dest = (HWND)(ULONG_PTR)1;
static LRESULT CALLBACK top_destroy_fg_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_KILLFOCUS) g_fg_on_top_kill = GetForegroundWindow();
    else if (m == WM_DESTROY) g_fg_on_top_dest = GetForegroundWindow();
    return DefWindowProcW(h, m, wp, lp);
}
static void test_reentrant_activation_and_show_destroy(void)
{
    HINSTANCE inst = GetModuleHandleW(NULL);
    WNDCLASSW wc = { 0 };
    wc.hInstance = inst;
    wc.lpfnWndProc = reent_fg_proc; wc.lpszClassName = L"W1313ReentFg"; RegisterClassW(&wc);
    wc.lpfnWndProc = self_destroy_wpcd_proc; wc.lpszClassName = L"W1313WpcdDest"; RegisterClassW(&wc);
    wc.lpfnWndProc = top_destroy_fg_proc; wc.lpszClassName = L"W1313TopDestFg"; RegisterClassW(&wc);

    /* #3: SetForegroundWindow(B) triggers WM_ACTIVATE(WA_INACTIVE) on A, which re-entrantly activates C -> C must stay foreground */
    HWND ha = CreateWindowExW(0, L"W1313ReentFg", L"A", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 120, 80, NULL, NULL, inst, NULL);
    HWND hb = CreateWindowExW(0, L"Static", L"B", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 120, 80, NULL, NULL, inst, NULL);
    HWND hc = CreateWindowExW(0, L"Static", L"C", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 20, 20, 120, 80, NULL, NULL, inst, NULL);
    SetForegroundWindow(ha);
    g_reent_target = hc;
    SetForegroundWindow(hb);
    CHECK(GetForegroundWindow() == hc, "re-entrant SetForegroundWindow(C) clobbered: got %p want C=%p (B=%p)",
          GetForegroundWindow(), hc, hb);
    DestroyWindow(hc); DestroyWindow(hb); DestroyWindow(ha);

    /* #4: Destroying window inside ShowWindow's WM_WINDOWPOSCHANGED must not UAF */
    g_wpcd_arm = 0; g_wpcd_destroyed = 0;
    HWND hd = CreateWindowExW(0, L"W1313WpcdDest", L"D", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 120, 80, NULL, NULL, inst, NULL);
    g_wpcd_arm = 1;
    ShowWindow(hd, SW_MINIMIZE);
    g_wpcd_arm = 0;
    CHECK(g_wpcd_destroyed == 1 && !IsWindow(hd), "ShowWindow self-destroy in WM_WINDOWPOSCHANGED: hit=%d alive=%d",
          g_wpcd_destroyed, IsWindow(hd));

    /* #5: DestroyWindow on active top-level clears active_hwnd before WM_KILLFOCUS/WM_DESTROY */
    HWND he = CreateWindowExW(0, L"W1313TopDestFg", L"E", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 120, 80, NULL, NULL, inst, NULL);
    SetForegroundWindow(he);
    SetFocus(he);
    g_fg_on_top_kill = (HWND)(ULONG_PTR)1;
    g_fg_on_top_dest = (HWND)(ULONG_PTR)1;
    DestroyWindow(he);
    CHECK(g_fg_on_top_kill == NULL && g_fg_on_top_dest == NULL,
          "DestroyWindow active_hwnd not cleared before WM_KILLFOCUS/WM_DESTROY: kill=%p dest=%p",
          g_fg_on_top_kill, g_fg_on_top_dest);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_p2_s2_createstruct_probing();
    test_p2_s7_gdiplus_unaligned();
    test_p2_l10_d2d1_svg_unlocked_qi();
    test_p2_l11_gdi_concurrent_fonts();
    test_p2_p8_dwrite_fontset_dedup();
    test_p2_p1_p2a_hot_exports_and_timer();
    test_dd1_dd3_foreground_and_bg_thread();
    test_dd2_display_settings();
    test_dd4_kmt_formats();
    test_destroy_window_ordering();
    test_reentrant_activation_and_show_destroy();
    CoUninitialize();

    printf("wave_1313_track2_pass2_ddraw_ui: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("WAVE_1313_TRACK2_PASS2_DDRAW_UI OK\n");
    return g_fail ? 1 : 0;
}
