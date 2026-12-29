/*
 * Dual-arch regression test for Hunt 37+38 P1 GDI Region/Draw/Misc + IEFrame + ProcessEnv Batch:
 *   1. src/gdi_region.cpp (H37-SC-04): paint_carets indexed by (dc, tid) with amortized dead-window pruning
 *      (basic hide/restore, LastError preservation, CS_OWNDC nested LIFO, parent/child caret, 48 destroyed windows)
 *   2. src/gdi_misc.cpp (H37-SC-07): ExtFloodFill/FloodFill bitset seen + overflow-checked >64M-pixel surface
 *   3. src/gdi_draw.cpp (H37-PERF-12): 0-BB0-XMM BeginPath/EndPath/AbortPath/CloseFigure, FillPath/StrokePath/
 *      StrokeAndFillPath, Arc/Chord/Pie/ArcTo, Polyline fast path + partial-unmapped pts atomic failure, Polygon
 *   4. src/ieframe_webbrowser.cpp (H37-AV-05): tt::Box unwind safety across guest TranslateUrl AppCalls in both
 *      navigate_from_put_href (IHTMLLocation::put_href) and complete_navigation_async (WM_WB_NAVIGATE_COMPLETE)
 *   5. src/process_env.cpp (H37-ABI-06, H37-CIO-06, H37-UNIFY-06): CRT errno preservation, cert.pem durability,
 *      and mkdirs EEXIST-on-file rejection
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <exdisp.h>
#include <errno.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

#ifdef _WIN64
typedef struct { uint64_t lo, hi; } xmm128_t;
typedef struct {
    void *fn;
    uintptr_t a0, a1, a2, ret;
    xmm128_t want[10], got[10], saved[10];
} xmm_call_ctx;

static __attribute__((noinline)) uintptr_t call_check_xmm(void *fn, uintptr_t a0, uintptr_t a1, uintptr_t a2, uint64_t seed, int *xmm_ok)
{
    xmm_call_ctx ctx;
    ctx.fn = fn; ctx.a0 = a0; ctx.a1 = a1; ctx.a2 = a2; ctx.ret = 0;
    for (int i = 0; i < 10; i++) {
        ctx.want[i].lo = seed ^ (0x1111111111111111ULL * (uint64_t)(i + 1));
        ctx.want[i].hi = (~seed) ^ (0x2222222222222222ULL * (uint64_t)(i + 1));
    }
    xmm_call_ctx *p = &ctx;
    __asm__ volatile(
        "push %%rbx\n\t"
        "mov %[p], %%rbx\n\t"
        "movdqu %%xmm6,  0x168(%%rbx)\n\t"
        "movdqu %%xmm7,  0x178(%%rbx)\n\t"
        "movdqu %%xmm8,  0x188(%%rbx)\n\t"
        "movdqu %%xmm9,  0x198(%%rbx)\n\t"
        "movdqu %%xmm10, 0x1a8(%%rbx)\n\t"
        "movdqu %%xmm11, 0x1b8(%%rbx)\n\t"
        "movdqu %%xmm12, 0x1c8(%%rbx)\n\t"
        "movdqu %%xmm13, 0x1d8(%%rbx)\n\t"
        "movdqu %%xmm14, 0x1e8(%%rbx)\n\t"
        "movdqu %%xmm15, 0x1f8(%%rbx)\n\t"
        "movdqu 0x028(%%rbx), %%xmm6\n\t"
        "movdqu 0x038(%%rbx), %%xmm7\n\t"
        "movdqu 0x048(%%rbx), %%xmm8\n\t"
        "movdqu 0x058(%%rbx), %%xmm9\n\t"
        "movdqu 0x068(%%rbx), %%xmm10\n\t"
        "movdqu 0x078(%%rbx), %%xmm11\n\t"
        "movdqu 0x088(%%rbx), %%xmm12\n\t"
        "movdqu 0x098(%%rbx), %%xmm13\n\t"
        "movdqu 0x0a8(%%rbx), %%xmm14\n\t"
        "movdqu 0x0b8(%%rbx), %%xmm15\n\t"
        "sub $40, %%rsp\n\t"
        "mov 0x08(%%rbx), %%rcx\n\t"
        "mov 0x10(%%rbx), %%rdx\n\t"
        "mov 0x18(%%rbx), %%r8\n\t"
        "call *0x00(%%rbx)\n\t"
        "add $40, %%rsp\n\t"
        "mov %%rax, 0x20(%%rbx)\n\t"
        "movdqu %%xmm6,  0x0c8(%%rbx)\n\t"
        "movdqu %%xmm7,  0x0d8(%%rbx)\n\t"
        "movdqu %%xmm8,  0x0e8(%%rbx)\n\t"
        "movdqu %%xmm9,  0x0f8(%%rbx)\n\t"
        "movdqu %%xmm10, 0x108(%%rbx)\n\t"
        "movdqu %%xmm11, 0x118(%%rbx)\n\t"
        "movdqu %%xmm12, 0x128(%%rbx)\n\t"
        "movdqu %%xmm13, 0x138(%%rbx)\n\t"
        "movdqu %%xmm14, 0x148(%%rbx)\n\t"
        "movdqu %%xmm15, 0x158(%%rbx)\n\t"
        "movdqu 0x168(%%rbx), %%xmm6\n\t"
        "movdqu 0x178(%%rbx), %%xmm7\n\t"
        "movdqu 0x188(%%rbx), %%xmm8\n\t"
        "movdqu 0x198(%%rbx), %%xmm9\n\t"
        "movdqu 0x1a8(%%rbx), %%xmm10\n\t"
        "movdqu 0x1b8(%%rbx), %%xmm11\n\t"
        "movdqu 0x1c8(%%rbx), %%xmm12\n\t"
        "movdqu 0x1d8(%%rbx), %%xmm13\n\t"
        "movdqu 0x1e8(%%rbx), %%xmm14\n\t"
        "movdqu 0x1f8(%%rbx), %%xmm15\n\t"
        "pop %%rbx\n\t"
        : : [p] "r"(p)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "cc", "memory");
    *xmm_ok = (memcmp(ctx.want, ctx.got, sizeof ctx.want) == 0);
    return ctx.ret;
}
#endif

/* ======================================================================
 * 1. gdi_region.cpp (H37-SC-04): paint_carets indexed map + amortized prune
 * ====================================================================== */
static LRESULT CALLBACK caret_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

static int caret_is_visible(void)
{
    GUITHREADINFO gti;
    memset(&gti, 0, sizeof gti);
    gti.cbSize = sizeof gti;
    if (!GetGUIThreadInfo(GetCurrentThreadId(), &gti)) return -1;
    if (!gti.hwndCaret) return -2;
    return (gti.flags & GUI_CARETBLINKING) ? 1 : 0;
}

static void test_gdi_region_paint_carets(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = caret_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H38CaretNormCls";
    RegisterClassW(&wc);

    wc.style = CS_OWNDC;
    wc.lpszClassName = L"H38CaretOwnDcCls";
    RegisterClassW(&wc);

    HWND hw = CreateWindowExW(0, L"H38CaretNormCls", L"norm", WS_OVERLAPPEDWINDOW,
                              10, 10, 120, 120, NULL, NULL, wc.hInstance, NULL);
    HWND child = CreateWindowExW(0, L"H38CaretNormCls", L"child", WS_CHILD | WS_VISIBLE,
                                 5, 5, 40, 40, hw, NULL, wc.hInstance, NULL);
    HWND own = CreateWindowExW(0, L"H38CaretOwnDcCls", L"own", WS_OVERLAPPEDWINDOW,
                               140, 10, 120, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw && child && own, "created test windows");
    if (!hw || !child || !own) return;

    /* Basic hide/restore + LastError preservation */
    CHECK(CreateCaret(hw, NULL, 2, 12), "CreateCaret(hw)");
    CHECK(ShowCaret(hw), "ShowCaret(hw)");
    CHECK(caret_is_visible() == 1, "caret visible before BeginPaint");

    PAINTSTRUCT ps;
    SetLastError(0x14401);
    HDC dc = BeginPaint(hw, &ps);
    DWORD gle1 = GetLastError();
    CHECK(dc != NULL, "BeginPaint(hw) ok");
    CHECK(gle1 == 0x14401, "BeginPaint preserves LastError (%#lx)", (unsigned long)gle1);
    CHECK(caret_is_visible() == 0, "BeginPaint hid caret");

    SetLastError(0x14402);
    CHECK(EndPaint(hw, &ps), "EndPaint(hw) ok");
    DWORD gle2 = GetLastError();
    CHECK(gle2 == 0x14402, "EndPaint preserves LastError (%#lx)", (unsigned long)gle2);
    CHECK(caret_is_visible() == 1, "EndPaint restored caret");

    /* Parent BeginPaint hides child's caret and EndPaint restores it */
    CHECK(CreateCaret(child, NULL, 2, 10), "CreateCaret(child)");
    CHECK(ShowCaret(child), "ShowCaret(child)");
    CHECK(caret_is_visible() == 1, "child caret visible");
    dc = BeginPaint(hw, &ps);
    CHECK(dc != NULL && caret_is_visible() == 0, "parent BeginPaint hid child caret");
    CHECK(EndPaint(hw, &ps) && caret_is_visible() == 1, "parent EndPaint restored child caret");

    /* Nested BeginPaint on CS_OWNDC (same (dc, tid) key -> slot.extra LIFO) */
    CHECK(CreateCaret(own, NULL, 2, 10), "CreateCaret(own)");
    CHECK(ShowCaret(own), "ShowCaret(own)");
    PAINTSTRUCT ps1, ps2;
    HDC dc1 = BeginPaint(own, &ps1);
    HDC dc2 = BeginPaint(own, &ps2);
    CHECK(dc1 != NULL && dc2 == dc1, "CS_OWNDC nested BeginPaint returns same HDC");
    CHECK(caret_is_visible() == 0, "nested BeginPaint hid caret");
    CHECK(EndPaint(own, &ps2), "inner EndPaint ok");
    CHECK(caret_is_visible() == 0, "caret still hidden after inner EndPaint");
    CHECK(EndPaint(own, &ps1), "outer EndPaint ok");
    CHECK(caret_is_visible() == 1, "caret restored after outer EndPaint");

    /* Amortized dead-window pruning past threshold 32: leak 48 destroyed windows mid-BeginPaint */
    for (int i = 0; i < 48; i++) {
        HWND tmp = CreateWindowExW(0, L"H38CaretNormCls", L"tmp", WS_OVERLAPPEDWINDOW,
                                   0, 0, 40, 40, NULL, NULL, wc.hInstance, NULL);
        if (tmp) {
            CreateCaret(tmp, NULL, 1, 8);
            ShowCaret(tmp);
            PAINTSTRUCT tps;
            BeginPaint(tmp, &tps);
            DestroyWindow(tmp);
        }
    }
    /* Trigger prune on next live BeginPaint and verify live restore works cleanly */
    CHECK(CreateCaret(hw, NULL, 2, 12), "CreateCaret(hw) after 48 dead windows");
    CHECK(ShowCaret(hw), "ShowCaret(hw) after 48 dead windows");
    dc = BeginPaint(hw, &ps);
    CHECK(dc != NULL && caret_is_visible() == 0, "BeginPaint after prune hid live caret");
    CHECK(EndPaint(hw, &ps) && caret_is_visible() == 1, "EndPaint after prune restored live caret");

    DestroyCaret();
    DestroyWindow(own);
    DestroyWindow(child);
    DestroyWindow(hw);
}

/* ======================================================================
 * 2. gdi_misc.cpp (H37-SC-07): ExtFloodFill bitset + >64M-pixel surface
 * ====================================================================== */
static HBITMAP make_dib32(int w, int h, uint32_t **out_bits)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP hb = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (out_bits) *out_bits = (uint32_t *)bits;
    return hb;
}

static void test_gdi_misc_floodfill(void)
{
    /* Odd dimensions 41x37 to exercise bitset non-byte-aligned row offsets */
    uint32_t *px = NULL;
    HBITMAP hb = make_dib32(41, 37, &px);
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(hb && px && dc, "32bpp floodfill DIB created");
    if (!hb || !px || !dc) return;
    HGDIOBJ oldb = SelectObject(dc, hb);
    memset(px, 0, 41u * 37u * 4u);

    /* Draw closed red border box [4..20] x [4..20] */
    HPEN rpen = CreatePen(PS_SOLID, 1, RGB(255, 0, 0));
    HBRUSH nbrush = (HBRUSH)GetStockObject(NULL_BRUSH);
    HGDIOBJ oldp = SelectObject(dc, rpen);
    HGDIOBJ oldbr = SelectObject(dc, nbrush);
    Rectangle(dc, 4, 4, 21, 21);

    /* FLOODFILLBORDER with green brush */
    HBRUSH gbrush = CreateSolidBrush(RGB(0, 255, 0));
    SelectObject(dc, gbrush);
    CHECK(ExtFloodFill(dc, 10, 10, RGB(255, 0, 0), FLOODFILLBORDER), "ExtFloodFill(FLOODFILLBORDER)");
    CHECK((px[10 * 41 + 10] & 0xFFFFFFu) == 0x00FF00u, "interior (10,10) filled green (%#x)", px[10 * 41 + 10]);
    CHECK((px[5 * 41 + 5] & 0xFFFFFFu) == 0x00FF00u, "interior (5,5) filled green");
    CHECK((px[19 * 41 + 19] & 0xFFFFFFu) == 0x00FF00u, "interior (19,19) filled green");
    CHECK((px[4 * 41 + 4] & 0xFFFFFFu) == 0xFF0000u, "border (4,4) untouched red");
    CHECK((px[2 * 41 + 2] & 0xFFFFFFu) == 0x000000u, "exterior (2,2) untouched black");

    /* FLOODFILLSURFACE with blue brush */
    HBRUSH bbrush = CreateSolidBrush(RGB(0, 0, 255));
    SelectObject(dc, bbrush);
    CHECK(ExtFloodFill(dc, 10, 10, RGB(0, 255, 0), FLOODFILLSURFACE), "ExtFloodFill(FLOODFILLSURFACE)");
    CHECK((px[10 * 41 + 10] & 0xFFFFFFu) == 0x0000FFu, "interior re-filled blue");
    CHECK((px[4 * 41 + 4] & 0xFFFFFFu) == 0xFF0000u, "border still red");

    /* Start pixel matches border -> FALSE */
    CHECK(!FloodFill(dc, 10, 10, RGB(0, 0, 255)), "FloodFill on border color returns FALSE");

    SelectObject(dc, oldbr);
    SelectObject(dc, oldp);
    SelectObject(dc, oldb);
    DeleteObject(bbrush);
    DeleteObject(gbrush);
    DeleteObject(rpen);
    DeleteObject(hb);

    /* Large >64M-pixel surface (8200 x 8200 = 67,240,000 > 67,108,864 = 1<<26) */
    struct {
        BITMAPINFOHEADER bmiHeader;
        RGBQUAD bmiColors[2];
    } bi1;
    memset(&bi1, 0, sizeof bi1);
    bi1.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi1.bmiHeader.biWidth = 8200;
    bi1.bmiHeader.biHeight = -8200;
    bi1.bmiHeader.biPlanes = 1;
    bi1.bmiHeader.biBitCount = 1;
    bi1.bmiHeader.biCompression = BI_RGB;
    bi1.bmiColors[1].rgbRed = 255;
    bi1.bmiColors[1].rgbGreen = 255;
    bi1.bmiColors[1].rgbBlue = 255;
    void *bits1 = NULL;
    HBITMAP hb1 = CreateDIBSection(NULL, (BITMAPINFO *)&bi1, DIB_RGB_COLORS, &bits1, NULL, 0);
    if (hb1 && bits1) {
        HGDIOBJ ob1 = SelectObject(dc, hb1);
        HPEN wpen = CreatePen(PS_SOLID, 1, RGB(255, 255, 255));
        HBRUSH wbr = CreateSolidBrush(RGB(255, 255, 255));
        HGDIOBJ op1 = SelectObject(dc, wpen);
        HGDIOBJ obr1 = SelectObject(dc, GetStockObject(NULL_BRUSH));
        Rectangle(dc, 4, 4, 17, 17);
        SelectObject(dc, wbr);
        SetLastError(0);
        BOOL ok = ExtFloodFill(dc, 10, 10, RGB(255, 255, 255), FLOODFILLBORDER);
        DWORD err = GetLastError();
#ifdef _WIN64
        CHECK(ok, "x64 >64M-pixel (8200x8200) ExtFloodFill succeeded (gle=%lu)", (unsigned long)err);
        if (ok) {
            CHECK(GetPixel(dc, 10, 10) == RGB(255, 255, 255), "x64 >64M interior filled");
            CHECK(GetPixel(dc, 2, 2) == RGB(0, 0, 0), "x64 >64M exterior untouched");
        }
#else
        /* On 32-bit VA, 8200x8200x4 (268MB) may succeed or return clean OOM without crashing */
        CHECK(ok || err == ERROR_NOT_ENOUGH_MEMORY, "i386 >64M ExtFloodFill ok=%d gle=%lu", (int)ok, (unsigned long)err);
        if (ok) CHECK(GetPixel(dc, 10, 10) == RGB(255, 255, 255), "i386 >64M interior filled");
#endif
        SelectObject(dc, obr1);
        SelectObject(dc, op1);
        SelectObject(dc, ob1);
        DeleteObject(wbr);
        DeleteObject(wpen);
        DeleteObject(hb1);
    } else {
#ifdef _WIN64
        CHECK(0, "x64 1bpp 8200x8200 CreateDIBSection failed");
#endif
    }
    DeleteDC(dc);
}

/* ======================================================================
 * 3. gdi_draw.cpp (H37-PERF-12): 0-BB0-XMM paths, arcs, Polyline, Polygon
 * ====================================================================== */
static void test_gdi_draw_perf12(void)
{
    uint32_t *px = NULL;
    HBITMAP hb = make_dib32(64, 64, &px);
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(hb && px && dc, "gdi_draw DIB created");
    if (!hb || !px || !dc) return;
    HGDIOBJ oldb = SelectObject(dc, hb);
    HPEN pen = CreatePen(PS_SOLID, 1, RGB(0, 255, 0));
    HBRUSH br = CreateSolidBrush(RGB(255, 0, 0));
    HGDIOBJ oldp = SelectObject(dc, pen);
    HGDIOBJ oldbr = SelectObject(dc, br);

    /* Path lifecycle: BeginPath -> MoveToEx/LineTo -> CloseFigure -> EndPath -> StrokeAndFillPath */
    memset(px, 0, 64u * 64u * 4u);
#ifdef _WIN64
    int xok = 0;
    CHECK(call_check_xmm((void *)BeginPath, (uintptr_t)dc, 0, 0, 0xA1ULL, &xok) != 0 && xok, "BeginPath 0-XMM");
#else
    CHECK(BeginPath(dc), "BeginPath");
#endif
    MoveToEx(dc, 8, 8, NULL);
    LineTo(dc, 28, 8);
    LineTo(dc, 28, 28);
    LineTo(dc, 8, 28);
#ifdef _WIN64
    CHECK(call_check_xmm((void *)CloseFigure, (uintptr_t)dc, 0, 0, 0xA2ULL, &xok) != 0 && xok, "CloseFigure 0-XMM");
    CHECK(call_check_xmm((void *)EndPath, (uintptr_t)dc, 0, 0, 0xA3ULL, &xok) != 0 && xok, "EndPath 0-XMM");
    CHECK(call_check_xmm((void *)StrokeAndFillPath, (uintptr_t)dc, 0, 0, 0xA4ULL, &xok) != 0 && xok, "StrokeAndFillPath 0-XMM");
#else
    CHECK(CloseFigure(dc), "CloseFigure");
    CHECK(EndPath(dc), "EndPath");
    CHECK(StrokeAndFillPath(dc), "StrokeAndFillPath");
#endif
    CHECK((px[18 * 64 + 18] & 0xFFFFFFu) == 0xFF0000u, "StrokeAndFillPath filled interior");
    CHECK((px[8 * 64 + 18] & 0xFFFFFFu) == 0x00FF00u, "StrokeAndFillPath stroked top edge");

    /* Reuse path + FillPath / StrokePath / AbortPath + error state */
    CHECK(BeginPath(dc), "BeginPath reuse 2");
    Rectangle(dc, 32, 8, 52, 28);
    CHECK(EndPath(dc), "EndPath reuse 2");
#ifdef _WIN64
    CHECK(call_check_xmm((void *)FillPath, (uintptr_t)dc, 0, 0, 0xA5ULL, &xok) != 0 && xok, "FillPath 0-XMM");
#else
    CHECK(FillPath(dc), "FillPath");
#endif
    CHECK((px[18 * 64 + 42] & 0xFFFFFFu) == 0xFF0000u, "FillPath filled rect interior");

    CHECK(BeginPath(dc), "BeginPath reuse 3");
    MoveToEx(dc, 4, 40, NULL);
    LineTo(dc, 30, 40);
    CHECK(EndPath(dc), "EndPath reuse 3");
#ifdef _WIN64
    CHECK(call_check_xmm((void *)StrokePath, (uintptr_t)dc, 0, 0, 0xA6ULL, &xok) != 0 && xok, "StrokePath 0-XMM");
#else
    CHECK(StrokePath(dc), "StrokePath");
#endif
    CHECK((px[40 * 64 + 15] & 0xFFFFFFu) == 0x00FF00u, "StrokePath drew line");

    CHECK(BeginPath(dc), "BeginPath before AbortPath");
    MoveToEx(dc, 0, 0, NULL);
    LineTo(dc, 10, 10);
#ifdef _WIN64
    CHECK(call_check_xmm((void *)AbortPath, (uintptr_t)dc, 0, 0, 0xA7ULL, &xok) != 0 && xok, "AbortPath 0-XMM");
#else
    CHECK(AbortPath(dc), "AbortPath");
#endif
    CHECK(!EndPath(dc), "EndPath fails after AbortPath");
    CHECK(!CloseFigure(dc), "CloseFigure fails when path closed");
    SetLastError(0);
    CHECK(!BeginPath((HDC)(ULONG_PTR)0xDEAD) && GetLastError() == ERROR_INVALID_HANDLE, "BeginPath invalid HDC");

    /* Arc / Chord / Pie / ArcTo */
    memset(px, 0, 64u * 64u * 4u);
    CHECK(Arc(dc, 4, 4, 30, 30, 30, 17, 17, 4), "Arc ok");
    CHECK(Chord(dc, 32, 4, 60, 30, 60, 17, 32, 17), "Chord ok");
    CHECK(Pie(dc, 4, 32, 30, 60, 30, 46, 17, 32), "Pie ok");
    MoveToEx(dc, 35, 45, NULL);
    CHECK(ArcTo(dc, 32, 32, 60, 60, 60, 46, 46, 32), "ArcTo ok");
    POINT cur = { 0, 0 };
    CHECK(GetCurrentPositionEx(dc, &cur) && (cur.x != 35 || cur.y != 45), "ArcTo updated current pos (%ld,%ld)", (long)cur.x, (long)cur.y);
    int lit = 0;
    for (int i = 0; i < 64 * 64; i++) if (px[i] & 0xFFFFFFu) lit++;
    CHECK(lit > 30, "Arc/Chord/Pie/ArcTo drew %d pixels", lit);

    /* Polyline: fast cosmetic 1px path + slow path (>64) + error paths + partial-unmapped atomic failure */
    memset(px, 0, 64u * 64u * 4u);
    POINT poly4[4] = { { 5, 5 }, { 25, 5 }, { 25, 25 }, { 5, 25 } };
#ifdef _WIN64
    CHECK(call_check_xmm((void *)Polyline, (uintptr_t)dc, (uintptr_t)poly4, 4, 0xA8ULL, &xok) != 0 && xok, "Polyline fast 0-XMM");
#else
    CHECK(Polyline(dc, poly4, 4), "Polyline fast");
#endif
    CHECK((px[5 * 64 + 15] & 0xFFFFFFu) == 0x00FF00u, "Polyline top seg drawn");
    CHECK((px[15 * 64 + 25] & 0xFFFFFFu) == 0x00FF00u, "Polyline right seg drawn");
    CHECK((px[25 * 64 + 15] & 0xFFFFFFu) == 0x00FF00u, "Polyline bottom seg drawn");
    CHECK((px[25 * 64 + 5] & 0xFFFFFFu) == 0x000000u, "Polyline excludes last endpoint (GDI parity)");

    /* Polyline > 64 points (slow path) */
    POINT poly70[70];
    for (int i = 0; i < 70; i++) { poly70[i].x = i % 60; poly70[i].y = 50 + (i & 1); }
    CHECK(Polyline(dc, poly70, 70), "Polyline >64 slow path");
    CHECK((px[50 * 64 + 10] & 0xFFFFFFu) == 0x00FF00u, "Polyline slow path drew pixels");

    /* Polyline error cases: NULL pts, n < 2, invalid HDC, straddling unmapped pts */
    SetLastError(0x7777);
    CHECK(!Polyline(dc, NULL, 2) && GetLastError() == 0x7777, "Polyline(NULL) leaves LastError untouched");
    CHECK(!Polyline((HDC)(ULONG_PTR)0xDEAD, poly4, 1) && GetLastError() == 0x7777, "Polyline(bad HDC, n=1) leaves LastError");
    CHECK(!Polyline(dc, poly4, 1) && GetLastError() == ERROR_INVALID_PARAMETER, "Polyline(n=1) sets ERROR_INVALID_PARAMETER");

    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldprot = 0;
    CHECK(pg && VirtualProtect(pg + 4096, 4096, PAGE_NOACCESS, &oldprot), "VirtualProtect NOACCESS for Polyline");
    if (pg) {
        memset(px, 0, 64u * 64u * 4u);
        POINT *straddle = (POINT *)(pg + 4096) - 2;
        straddle[0].x = 2; straddle[0].y = 2;
        straddle[1].x = 30; straddle[1].y = 2;
        SetLastError(0x8888);
        CHECK(!Polyline(dc, straddle, 3) && GetLastError() == 0x8888, "Polyline(straddle unmapped) returns FALSE cleanly");
        CHECK((px[2 * 64 + 10] & 0xFFFFFFu) == 0x000000u, "Polyline(straddle unmapped) drew zero partial pixels");
        VirtualFree(pg, 0, MEM_RELEASE);
    }

    /* Polygon */
    memset(px, 0, 64u * 64u * 4u);
    POINT tri[3] = { { 10, 10 }, { 50, 10 }, { 30, 50 } };
#ifdef _WIN64
    CHECK(call_check_xmm((void *)Polygon, (uintptr_t)dc, (uintptr_t)tri, 3, 0xA9ULL, &xok) != 0 && xok, "Polygon 0-XMM");
#else
    CHECK(Polygon(dc, tri, 3), "Polygon");
#endif
    CHECK((px[20 * 64 + 30] & 0xFFFFFFu) == 0xFF0000u, "Polygon filled interior");
    SetLastError(0x9999);
    CHECK(!Polygon(dc, NULL, 3) && GetLastError() == 0x9999, "Polygon(NULL) leaves LastError");
    CHECK(!Polygon(dc, tri, 1) && GetLastError() == ERROR_INVALID_PARAMETER, "Polygon(n=1) sets ERROR_INVALID_PARAMETER");

    SelectObject(dc, oldbr);
    SelectObject(dc, oldp);
    SelectObject(dc, oldb);
    DeleteObject(br);
    DeleteObject(pen);
    DeleteObject(hb);
    DeleteDC(dc);
}

/* ======================================================================
 * 4. ieframe_webbrowser.cpp (H37-AV-05): TranslateUrl SEH unwind safety
 * ====================================================================== */
static const GUID MY_IID_IDocHostUIHandler = {
    0xbd3f23c0, 0xd43e, 0x11cf, { 0x89, 0x3b, 0x00, 0xaa, 0x00, 0xbd, 0xce, 0x1a }
};
static const GUID MY_IID_IHTMLDocument2 = {
    0x332c4425, 0x26cb, 0x11d0, { 0xb4, 0x83, 0x00, 0xc0, 0x4f, 0xd9, 0x01, 0x19 }
};
static const GUID MY_IID_IHTMLLocation = {
    0x163bb1e0, 0x6e00, 0x11cf, { 0x83, 0x7a, 0x48, 0xdc, 0x04, 0xc1, 0x00, 0x00 }
};

typedef struct MyIHTMLLocation MyIHTMLLocation;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MyIHTMLLocation *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MyIHTMLLocation *);
    ULONG   (WINAPI *Release)(MyIHTMLLocation *);
    HRESULT (WINAPI *GetTypeInfoCount)(MyIHTMLLocation *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(MyIHTMLLocation *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(MyIHTMLLocation *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(MyIHTMLLocation *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *put_href)(MyIHTMLLocation *, BSTR);
    HRESULT (WINAPI *get_href)(MyIHTMLLocation *, BSTR *);
    HRESULT (WINAPI *put_protocol)(MyIHTMLLocation *, BSTR);
    HRESULT (WINAPI *get_protocol)(MyIHTMLLocation *, BSTR *);
    HRESULT (WINAPI *put_host)(MyIHTMLLocation *, BSTR);
    HRESULT (WINAPI *get_host)(MyIHTMLLocation *, BSTR *);
    HRESULT (WINAPI *put_hostname)(MyIHTMLLocation *, BSTR);
    HRESULT (WINAPI *get_hostname)(MyIHTMLLocation *, BSTR *);
    HRESULT (WINAPI *put_port)(MyIHTMLLocation *, BSTR);
    HRESULT (WINAPI *get_port)(MyIHTMLLocation *, BSTR *);
    HRESULT (WINAPI *put_pathname)(MyIHTMLLocation *, BSTR);
    HRESULT (WINAPI *get_pathname)(MyIHTMLLocation *, BSTR *);
    HRESULT (WINAPI *put_search)(MyIHTMLLocation *, BSTR);
    HRESULT (WINAPI *get_search)(MyIHTMLLocation *, BSTR *);
    HRESULT (WINAPI *put_hash)(MyIHTMLLocation *, BSTR);
    HRESULT (WINAPI *get_hash)(MyIHTMLLocation *, BSTR *);
} MyIHTMLLocationVtbl;
struct MyIHTMLLocation { const MyIHTMLLocationVtbl *lpVtbl; };

typedef struct MyDocHostUI MyDocHostUI;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MyDocHostUI *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MyDocHostUI *);
    ULONG   (WINAPI *Release)(MyDocHostUI *);
    HRESULT (WINAPI *ShowContextMenu)(MyDocHostUI *, DWORD, POINT *, IUnknown *, IDispatch *);
    HRESULT (WINAPI *GetHostInfo)(MyDocHostUI *, void *);
    HRESULT (WINAPI *ShowUI)(MyDocHostUI *, DWORD, void *, void *, void *, void *);
    HRESULT (WINAPI *HideUI)(MyDocHostUI *);
    HRESULT (WINAPI *UpdateUI)(MyDocHostUI *);
    HRESULT (WINAPI *EnableModeless)(MyDocHostUI *, BOOL);
    HRESULT (WINAPI *OnDocWindowActivate)(MyDocHostUI *, BOOL);
    HRESULT (WINAPI *OnFrameWindowActivate)(MyDocHostUI *, BOOL);
    HRESULT (WINAPI *ResizeBorder)(MyDocHostUI *, const RECT *, void *, BOOL);
    HRESULT (WINAPI *TranslateAccelerator)(MyDocHostUI *, MSG *, const GUID *, DWORD);
    HRESULT (WINAPI *GetOptionKeyPath)(MyDocHostUI *, LPOLESTR *, DWORD);
    HRESULT (WINAPI *GetDropTarget)(MyDocHostUI *, void *, void **);
    HRESULT (WINAPI *GetExternal)(MyDocHostUI *, IDispatch **);
    HRESULT (WINAPI *TranslateUrl)(MyDocHostUI *, DWORD, OLECHAR *, OLECHAR **);
    HRESULT (WINAPI *FilterDataObject)(MyDocHostUI *, IDataObject *, IDataObject **);
} MyDocHostUIVtbl;

typedef struct MockHostSite MockHostSite;
struct MyDocHostUI { const MyDocHostUIVtbl *lpVtbl; MockHostSite *owner; };

struct MockHostSite {
    IOleClientSite site;
    MyDocHostUI ui;
    LONG ref;
    int throw_translate;
    int throw_update_ui;
    int translate_calls;
    int update_ui_calls;
    int rewrite_to_ok;
};

#define MY_UNWIND_CODE 0xE0001440u
static jmp_buf g_unwind_jb;
static volatile int g_unwind_armed = 0;
static volatile DWORD g_unwind_caught = 0;

static LONG CALLBACK unwind_veh(PEXCEPTION_POINTERS ep)
{
    if (g_unwind_armed && ep->ExceptionRecord->ExceptionCode == MY_UNWIND_CODE) {
        g_unwind_armed = 0;
        g_unwind_caught = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_unwind_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static HRESULT WINAPI site_qi(IOleClientSite *iface, REFIID riid, void **ppv)
{
    MockHostSite *s = (MockHostSite *)iface;
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IOleClientSite)) {
        *ppv = &s->site; InterlockedIncrement(&s->ref); return S_OK;
    }
    if (IsEqualIID(riid, &MY_IID_IDocHostUIHandler)) {
        *ppv = &s->ui; InterlockedIncrement(&s->ref); return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI site_addref(IOleClientSite *iface) { return (ULONG)InterlockedIncrement(&((MockHostSite *)iface)->ref); }
static ULONG WINAPI site_release(IOleClientSite *iface) { return (ULONG)InterlockedDecrement(&((MockHostSite *)iface)->ref); }
static HRESULT WINAPI site_stub0(IOleClientSite *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI site_stub1(IOleClientSite *i, DWORD a, DWORD b, IMoniker **c) { (void)i;(void)a;(void)b; if(c)*c=NULL; return E_NOTIMPL; }
static HRESULT WINAPI site_stub2(IOleClientSite *i, IOleContainer **c) { (void)i; if(c)*c=NULL; return E_NOINTERFACE; }
static HRESULT WINAPI site_stub3(IOleClientSite *i, BOOL b) { (void)i;(void)b; return S_OK; }

static const IOleClientSiteVtbl kSiteVtbl = {
    site_qi, site_addref, site_release, site_stub0, site_stub1, site_stub2, site_stub0, site_stub3, site_stub0
};

static HRESULT WINAPI ui_qi(MyDocHostUI *iface, REFIID riid, void **ppv) { return site_qi(&iface->owner->site, riid, ppv); }
static ULONG WINAPI ui_addref(MyDocHostUI *iface) { return site_addref(&iface->owner->site); }
static ULONG WINAPI ui_release(MyDocHostUI *iface) { return site_release(&iface->owner->site); }
static HRESULT WINAPI ui_ctx(MyDocHostUI *u, DWORD a, POINT *b, IUnknown *c, IDispatch *d) { (void)u;(void)a;(void)b;(void)c;(void)d; return S_FALSE; }
static HRESULT WINAPI ui_info(MyDocHostUI *u, void *p) { (void)u;(void)p; return E_NOTIMPL; }
static HRESULT WINAPI ui_show(MyDocHostUI *u, DWORD a, void *b, void *c, void *d, void *e) { (void)u;(void)a;(void)b;(void)c;(void)d;(void)e; return S_FALSE; }
static HRESULT WINAPI ui_ret0(MyDocHostUI *u) { (void)u; return S_OK; }
static HRESULT WINAPI ui_update_ui(MyDocHostUI *u)
{
    MockHostSite *s = u->owner;
    s->update_ui_calls++;
    if (s->throw_update_ui) RaiseException(MY_UNWIND_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI ui_bool(MyDocHostUI *u, BOOL b) { (void)u;(void)b; return S_OK; }
static HRESULT WINAPI ui_resize(MyDocHostUI *u, const RECT *r, void *a, BOOL b) { (void)u;(void)r;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI ui_accel(MyDocHostUI *u, MSG *m, const GUID *g, DWORD d) { (void)u;(void)m;(void)g;(void)d; return S_FALSE; }
static HRESULT WINAPI ui_opt(MyDocHostUI *u, LPOLESTR *p, DWORD d) { (void)u;(void)d; if(p)*p=NULL; return E_NOTIMPL; }
static HRESULT WINAPI ui_drop(MyDocHostUI *u, void *a, void **b) { (void)u;(void)a; if(b)*b=NULL; return E_NOTIMPL; }
static HRESULT WINAPI ui_ext(MyDocHostUI *u, IDispatch **p) { (void)u; if(p)*p=NULL; return E_NOTIMPL; }
static HRESULT WINAPI ui_filter(MyDocHostUI *u, IDataObject *a, IDataObject **b) { (void)u;(void)a; if(b)*b=NULL; return S_FALSE; }
static HRESULT WINAPI ui_translate_url(MyDocHostUI *u, DWORD fl, OLECHAR *in_url, OLECHAR **out_url)
{
    (void)fl;
    MockHostSite *s = u->owner;
    s->translate_calls++;
    if (out_url) *out_url = NULL;
    if (s->throw_translate) {
        RaiseException(MY_UNWIND_CODE, 0, 0, NULL);
    }
    if (s->rewrite_to_ok && out_url && in_url) {
        const WCHAR *rep = L"about:blank?translated=1";
        size_t bytes = (wcslen(rep) + 1) * sizeof(WCHAR);
        OLECHAR *copy = (OLECHAR *)CoTaskMemAlloc(bytes);
        if (copy) {
            memcpy(copy, rep, bytes);
            *out_url = copy;
            return S_OK;
        }
    }
    return S_FALSE;
}

static const MyDocHostUIVtbl kUiVtbl = {
    ui_qi, ui_addref, ui_release, ui_ctx, ui_info, ui_show, ui_ret0, ui_update_ui,
    ui_bool, ui_bool, ui_bool, ui_resize, ui_accel, ui_opt, ui_drop, ui_ext,
    ui_translate_url, ui_filter
};

static void pump_wb_msgs(int max_iters)
{
    MSG msg;
    for (int i = 0; i < max_iters; i++) {
        int got = 0;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
            got = 1;
        }
        if (!got) break;
    }
}

static void test_ieframe_translate_url_unwind(void)
{
    IWebBrowser2 *wb = NULL;
    IOleObject *ole = NULL;
    CHECK(CoCreateInstance(&CLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IWebBrowser2, (void **)&wb) == S_OK && wb,
          "CLSID_WebBrowser CoCreateInstance");
    if (!wb) return;
    CHECK(IWebBrowser2_QueryInterface(wb, &IID_IOleObject, (void **)&ole) == S_OK && ole, "QI IOleObject");
    if (!ole) { IWebBrowser2_Release(wb); return; }

    MockHostSite host;
    memset(&host, 0, sizeof host);
    host.site.lpVtbl = (IOleClientSiteVtbl *)&kSiteVtbl;
    host.ui.lpVtbl = &kUiVtbl;
    host.ui.owner = &host;
    host.ref = 1;

    CHECK(IOleObject_SetClientSite(ole, &host.site) == S_OK, "SetClientSite");

    /* Initial navigation to establish document & clear is_first_load_ */
    VARIANT empty;
    VariantInit(&empty);
    BSTR u0 = SysAllocString(L"about:blank");
    CHECK(IWebBrowser2_Navigate(wb, u0, &empty, &empty, &empty, &empty) == S_OK, "initial Navigate(about:blank)");
    SysFreeString(u0);
    pump_wb_msgs(20);

    /* Obtain IHTMLLocation via IWebBrowser2::get_Document -> IDispatch::Invoke(DISPID for location) */
    IDispatch *doc_disp = NULL;
    CHECK(IWebBrowser2_get_Document(wb, &doc_disp) == S_OK && doc_disp, "get_Document");
    MyIHTMLLocation *loc = NULL;
    if (doc_disp) {
        LPOLESTR lname = (LPOLESTR)L"location";
        DISPID ldid = 0;
        if (SUCCEEDED(IDispatch_GetIDsOfNames(doc_disp, &IID_NULL, &lname, 1, 0, &ldid))) {
            DISPPARAMS dp = { NULL, NULL, 0, 0 };
            VARIANT res;
            VariantInit(&res);
            if (SUCCEEDED(IDispatch_Invoke(doc_disp, ldid, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL))) {
                if (res.vt == VT_DISPATCH && res.pdispVal)
                    IDispatch_QueryInterface(res.pdispVal, &MY_IID_IHTMLLocation, (void **)&loc);
                VariantClear(&res);
            }
        }
        IDispatch_Release(doc_disp);
    }
    CHECK(loc != NULL, "obtained IHTMLLocation");

    void *veh = AddVectoredExceptionHandler(1, unwind_veh);

    /* Site 1: navigate_from_put_href (IHTMLLocation::put_href -> TranslateUrl unwinds!) */
    if (loc) {
        host.throw_translate = 1;
        host.translate_calls = 0;
        g_unwind_caught = 0;
        BSTR long_u1 = SysAllocString(L"about:blank?site1_unwind_payload_0123456789_abcdef0123456789");
        if (setjmp(g_unwind_jb) == 0) {
            g_unwind_armed = 1;
            loc->lpVtbl->put_href(loc, long_u1);
            g_unwind_armed = 0;
        }
        SysFreeString(long_u1);
        CHECK(g_unwind_caught == MY_UNWIND_CODE && host.translate_calls >= 1,
              "Site 1 (navigate_from_put_href) TranslateUrl unwound cleanly (caught=%#lx calls=%d)",
              (unsigned long)g_unwind_caught, host.translate_calls);

        /* Subsequent normal put_href with URL rewrite succeeds cleanly */
        host.throw_translate = 0;
        host.rewrite_to_ok = 1;
        BSTR ok_u1 = SysAllocString(L"about:blank?after_site1");
        CHECK(loc->lpVtbl->put_href(loc, ok_u1) == S_OK, "put_href succeeds after Site 1 unwind");
        SysFreeString(ok_u1);
        pump_wb_msgs(20);
        host.rewrite_to_ok = 0;

        BSTR cur_href = NULL;
        CHECK(loc->lpVtbl->get_href(loc, &cur_href) == S_OK && cur_href &&
              wcscmp(cur_href, L"about:blank?translated=1") == 0,
              "Site 1 post-unwind translated href=%ls", cur_href ? cur_href : L"(null)");
        if (cur_href) SysFreeString(cur_href);

        /* fwd_loc_put (put_hash -> navigate_from_put_href -> TranslateUrl SEH unwind) */
        host.throw_translate = 1;
        host.translate_calls = 0;
        g_unwind_caught = 0;
        BSTR hval = SysAllocString(L"#fwd_loc_put_unwind_payload_0123456789");
        if (setjmp(g_unwind_jb) == 0) {
            g_unwind_armed = 1;
            loc->lpVtbl->put_hash(loc, hval);
            g_unwind_armed = 0;
        }
        SysFreeString(hval);
        host.throw_translate = 0;
        CHECK(g_unwind_caught == MY_UNWIND_CODE && host.translate_calls >= 1,
              "fwd_loc_put (put_hash) unwound cleanly (caught=%#lx calls=%d)",
              (unsigned long)g_unwind_caught, host.translate_calls);

        loc->lpVtbl->Release(loc);
    }

    /* Site 2: complete_navigation_async (second Navigate -> WM_WB_NAVIGATE_COMPLETE -> TranslateUrl unwinds!) */
    host.throw_translate = 1;
    host.translate_calls = 0;
    g_unwind_caught = 0;
    BSTR long_u2 = SysAllocString(L"about:blank?site2_unwind_payload_0123456789_abcdef0123456789");
    CHECK(IWebBrowser2_Navigate(wb, long_u2, &empty, &empty, &empty, &empty) == S_OK, "Navigate for Site 2");
    SysFreeString(long_u2);
    if (setjmp(g_unwind_jb) == 0) {
        g_unwind_armed = 1;
        pump_wb_msgs(20);
        g_unwind_armed = 0;
    }
    CHECK(g_unwind_caught == MY_UNWIND_CODE && host.translate_calls >= 1,
          "Site 2 (complete_navigation_async) TranslateUrl unwound cleanly (caught=%#lx calls=%d)",
          (unsigned long)g_unwind_caught, host.translate_calls);

    /* finish_navigation_on_ui unwind via IDocHostUIHandler::UpdateUI + Navigate2 + GoBack/GoForward + put_StatusText */
    host.throw_translate = 0;
    host.throw_update_ui = 1;
    host.update_ui_calls = 0;
    g_unwind_caught = 0;
    VARIANT vurl;
    VariantInit(&vurl);
    vurl.vt = VT_BSTR;
    vurl.bstrVal = SysAllocString(L"about:blank?nav2_updateui_unwind_0123456789");
    CHECK(IWebBrowser2_Navigate2(wb, &vurl, &empty, &empty, &empty, &empty) == S_OK, "Navigate2 for UpdateUI unwind");
    VariantClear(&vurl);
    if (setjmp(g_unwind_jb) == 0) {
        g_unwind_armed = 1;
        pump_wb_msgs(20);
        g_unwind_armed = 0;
    }
    host.throw_update_ui = 0;
    CHECK(g_unwind_caught == MY_UNWIND_CODE && host.update_ui_calls >= 1,
          "finish_navigation_on_ui (UpdateUI) unwound cleanly (caught=%#lx calls=%d)",
          (unsigned long)g_unwind_caught, host.update_ui_calls);

    /* Subsequent normal Navigate, put_StatusText, GoBack, GoForward all work cleanly */
    BSTR stxt = SysAllocString(L"status_text_boxed_0123456789_abcdef");
    CHECK(IWebBrowser2_put_StatusText(wb, stxt) == S_OK, "put_StatusText boxed");
    SysFreeString(stxt);

    BSTR ok_u2 = SysAllocString(L"about:blank?site2_recovered");
    CHECK(IWebBrowser2_Navigate(wb, ok_u2, &empty, &empty, &empty, &empty) == S_OK, "Navigate after Site 2 unwind");
    SysFreeString(ok_u2);
    pump_wb_msgs(20);
    BSTR got_u2 = NULL;
    CHECK(IWebBrowser2_get_LocationURL(wb, &got_u2) == S_OK && got_u2 &&
          wcscmp(got_u2, L"about:blank?site2_recovered") == 0,
          "Site 2 post-unwind LocationURL=%ls", got_u2 ? got_u2 : L"(null)");
    if (got_u2) SysFreeString(got_u2);

    CHECK(IWebBrowser2_GoBack(wb) == S_OK, "GoBack boxed");
    pump_wb_msgs(20);
    CHECK(IWebBrowser2_GoForward(wb) == S_OK, "GoForward boxed");
    pump_wb_msgs(20);

    RemoveVectoredExceptionHandler(veh);
    IOleObject_SetClientSite(ole, NULL);
    IOleObject_Release(ole);
    IWebBrowser2_Release(wb);
    CHECK(host.ref == 1, "MockHostSite refcount clean (%ld)", (long)host.ref);
}

/* ======================================================================
 * 5. process_env.cpp (H37-ABI-06, H37-CIO-06, H37-UNIFY-06)
 * ====================================================================== */
static void test_process_env_fixes(void)
{
    /* CRT errno preservation across Win32 env/dir operations */
    errno = EINVAL;
    WCHAR buf[256];
    CHECK(SetEnvironmentVariableW(L"TT_H38_ENV_PROBE", L"val1440"), "SetEnvironmentVariableW");
    CHECK(GetEnvironmentVariableW(L"TT_H38_ENV_PROBE", buf, 256) == 7 && wcscmp(buf, L"val1440") == 0,
          "GetEnvironmentVariableW");
    SetEnvironmentVariableW(L"TT_H38_ENV_PROBE", NULL);
    CHECK(GetCurrentDirectoryW(256, buf) > 0, "GetCurrentDirectoryW");
    CHECK(errno == EINVAL, "CRT errno preserved (%d)", errno);

    /* Prefix cert.pem sanity check: if host CA bundle exists, prefix cert.pem must be non-empty */
    HANDLE hca = CreateFileW(L"C:\\Program Files\\Common Files\\SSL\\cert.pem",
                             GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hca != INVALID_HANDLE_VALUE) {
        DWORD sz = GetFileSize(hca, NULL);
        CHECK(sz > 0 && sz != INVALID_FILE_SIZE, "prefix cert.pem non-empty (%lu B)", (unsigned long)sz);
        CloseHandle(hca);
    }

    /* Regular file occupying directory path cannot be accepted as directory */
    WCHAR tdir[MAX_PATH], fpath[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tdir) > 0, "GetTempPathW");
    swprintf(fpath, MAX_PATH, L"%ls\\tt_h38_notadir_%lu.tmp", tdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "created file blocking dir");
    if (hf != INVALID_HANDLE_VALUE) {
        CloseHandle(hf);
        SetLastError(0);
        CHECK(!CreateDirectoryW(fpath, NULL) && GetLastError() == ERROR_ALREADY_EXISTS,
              "CreateDirectoryW on regular file fails with ERROR_ALREADY_EXISTS");
        DeleteFileW(fpath);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_gdi_region_paint_carets();
    test_gdi_misc_floodfill();
    test_gdi_draw_perf12();
    test_ieframe_translate_url_unwind();
    test_process_env_fixes();

    CoUninitialize();

    if (g_fail) {
        printf("TEST_H38_P1_GDIRGN_IEF_ENV_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H38_P1_GDIRGN_IEF_ENV_1440 OK (%d checks)\n", g_pass);
    return 0;
}
