/* Focused dual-arch stress & parity test for parallel GDI BitBlt / DC churn locking.
 * Verifies:
 *  1. Top-down & bottom-up 32bpp DIB BitBlt parity (contiguous, sub-rect, clipped, self-overlap)
 *  2. Immediate g_dc_blt invalidation on clip, meta-rgn, window/viewport org, world xform, RTL layout, bounds tracking
 *  3. Concurrent BitBlt + SelectObject + DeleteObject (including doomed selected bitmaps) + DeleteDC lifetime safety
 *  4. Concurrent SelectObject(dc_i, shared_bmp) single-DC exclusivity
 *  5. 8-thread DC churn + thread-exit pool reclamation with exact GetGuiResources(GR_GDIOBJECTS) parity
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fail = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fail); \
        printf("FAIL: %s (line %d, gle=%lu)\n", (msg), __LINE__, (unsigned long)GetLastError()); \
    } \
} while (0)

static HBITMAP make_dib(int w, int h_signed, uint32_t **out_bits)
{
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = w;
    bmi.bmiHeader.biHeight = h_signed;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP hb = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    DeleteDC(hdc);
    if (out_bits) *out_bits = (uint32_t *)bits;
    return hb;
}

static void fill_pattern(uint32_t *px, int w, int h, uint32_t tag)
{
    for (int y = 0; y < h; y++)
        for (int x = 0; x < w; x++)
            px[y * w + x] = (tag & 0x00FF0000u) | ((uint32_t)(y & 0xFF) << 8) | (uint32_t)(x & 0xFF);
}

/* 1. Top-down/bottom-up, clipping, self-overlap, and state-change invalidation parity */
static void test_blt_parity_and_invalidation(void)
{
    const int W = 32, H = 32;
    uint32_t *td_src = NULL, *td_dst = NULL, *bu_src = NULL, *bu_dst = NULL;
    HBITMAP h_td_src = make_dib(W, -H, &td_src);
    HBITMAP h_td_dst = make_dib(W, -H, &td_dst);
    HBITMAP h_bu_src = make_dib(W,  H, &bu_src);
    HBITMAP h_bu_dst = make_dib(W,  H, &bu_dst);
    CHECK(h_td_src && h_td_dst && h_bu_src && h_bu_dst, "make_dib 32x32");

    fill_pattern(td_src, W, H, 0x00AA0000u);
    /* Bottom-up row 0 is bottom scanline (y=H-1), row H-1 is top scanline (y=0). */
    for (int y = 0; y < H; y++)
        for (int x = 0; x < W; x++)
            bu_src[(H - 1 - y) * W + x] = 0x00550000u | ((uint32_t)y << 8) | (uint32_t)x;

    HDC sdc = CreateCompatibleDC(NULL);
    HDC ddc = CreateCompatibleDC(NULL);
    HGDIOBJ os = SelectObject(sdc, h_td_src);
    HGDIOBJ od = SelectObject(ddc, h_td_dst);

    /* Full top-down -> top-down contiguous fast path */
    memset(td_dst, 0, W * H * 4);
    CHECK(BitBlt(ddc, 0, 0, W, H, sdc, 0, 0, SRCCOPY), "BitBlt td->td");
    CHECK(memcmp(td_dst, td_src, W * H * 4) == 0, "td->td exact pixels");

    /* Bottom-up -> bottom-up contiguous fast path */
    SelectObject(sdc, h_bu_src);
    SelectObject(ddc, h_bu_dst);
    memset(bu_dst, 0, W * H * 4);
    CHECK(BitBlt(ddc, 0, 0, W, H, sdc, 0, 0, SRCCOPY), "BitBlt bu->bu");
    CHECK(memcmp(bu_dst, bu_src, W * H * 4) == 0, "bu->bu exact pixels");

    /* Bottom-up -> top-down (opposite pitch signs) + negative source offset clipping */
    SelectObject(ddc, h_td_dst);
    memset(td_dst, 0xCC, W * H * 4);
    CHECK(BitBlt(ddc, 4, 5, 10, 8, sdc, -2, -1, SRCCOPY), "BitBlt bu->td clipped neg src");
    /* Pixels (4..5, 5..12) and (4..13, 5) are clipped by negative sx/sy -> untouched (0xCCCCCCCC). */
    CHECK(td_dst[5 * W + 4] == 0xCCCCCCCCu, "neg src clipped corner untouched");
    CHECK(td_dst[6 * W + 6] == 0x00550000u, "neg src clipped origin pixel (0,0) mapped to (6,6)");
    CHECK(td_dst[12 * W + 13] == (0x00550000u | (6u << 8) | 7u), "neg src clipped inner pixel");

    /* Same-bitmap overlapping BitBlt (must fall back safely without corruption) */
    SelectObject(sdc, h_td_src);
    SelectObject(ddc, h_td_dst);
    CHECK(BitBlt(ddc, 0, 0, W, H, sdc, 0, 0, SRCCOPY), "prime td_dst");
    CHECK(BitBlt(ddc, 2, 1, 16, 16, ddc, 0, 0, SRCCOPY), "self-overlap BitBlt");
    CHECK((td_dst[1 * W + 2] & 0x00FFFFFFu) == 0x00AA0000u, "self-overlap (2,1)==old(0,0)");
    CHECK((td_dst[16 * W + 17] & 0x00FFFFFFu) == (0x00AA0000u | (15u << 8) | 15u), "self-overlap (17,16)==old(15,15)");

    /* SelectClipRgn invalidates g_dc_blt immediately */
    memset(td_dst, 0, W * H * 4);
    HRGN rgn = CreateRectRgn(4, 4, 12, 12);
    CHECK(SelectClipRgn(ddc, rgn) != ERROR, "SelectClipRgn");
    CHECK(BitBlt(ddc, 0, 0, W, H, sdc, 0, 0, SRCCOPY), "clipped BitBlt");
    CHECK(td_dst[0] == 0u && (td_dst[4 * W + 4] & 0x00FFFFFFu) == (0x00AA0000u | (4u << 8) | 4u) &&
          td_dst[12 * W + 12] == 0u, "clip region honored after fast publish");
    SelectClipRgn(ddc, NULL);
    DeleteObject(rgn);

    /* SetWindowOrgEx invalidates g_dc_blt immediately */
    memset(td_dst, 0, W * H * 4);
    CHECK(SetWindowOrgEx(ddc, -3, -2, NULL), "SetWindowOrgEx");
    CHECK(BitBlt(ddc, 0, 0, 8, 8, sdc, 0, 0, SRCCOPY), "window-org BitBlt");
    CHECK(td_dst[0] == 0u && (td_dst[2 * W + 3] & 0x00FFFFFFu) == 0x00AA0000u, "window org honored");
    SetWindowOrgEx(ddc, 0, 0, NULL);

    /* SetWorldTransform invalidates g_dc_blt immediately */
    memset(td_dst, 0, W * H * 4);
    SetGraphicsMode(ddc, GM_ADVANCED);
    XFORM xf = { 1.0f, 0.0f, 0.0f, 1.0f, 5.0f, 6.0f };
    CHECK(SetWorldTransform(ddc, &xf), "SetWorldTransform");
    CHECK(BitBlt(ddc, 0, 0, 8, 8, sdc, 0, 0, SRCCOPY), "world-xform BitBlt");
    CHECK(td_dst[0] == 0u && (td_dst[6 * W + 5] & 0x00FFFFFFu) == 0x00AA0000u, "world xform honored");
    ModifyWorldTransform(ddc, NULL, MWT_IDENTITY);
    SetGraphicsMode(ddc, GM_COMPATIBLE);

    /* SetBoundsRect(DCB_ENABLE) invalidates g_dc_blt immediately so bounds accumulate */
    SetBoundsRect(ddc, NULL, DCB_RESET | DCB_ENABLE);
    CHECK(BitBlt(ddc, 3, 4, 10, 11, sdc, 0, 0, SRCCOPY), "bounds-tracked BitBlt");
    RECT br = { 0, 0, 0, 0 };
    UINT bs = GetBoundsRect(ddc, &br, 0);
    CHECK((bs & DCB_SET) == DCB_SET && br.left == 3 && br.top == 4 && br.right == 13 && br.bottom == 15,
          "SetBoundsRect accumulated after BitBlt");
    SetBoundsRect(ddc, NULL, DCB_RESET | DCB_DISABLE);

    /* SetLayout(LAYOUT_RTL) invalidates g_dc_blt immediately */
    memset(td_dst, 0, W * H * 4);
    SetLayout(ddc, LAYOUT_RTL);
    CHECK(BitBlt(ddc, 0, 0, 8, 4, sdc, 0, 0, SRCCOPY), "RTL BitBlt");
    CHECK(td_dst[0] == 0u && (td_dst[0 * W + (W - 1)] & 0x00FFFFFFu) != 0u, "RTL layout honored");
    SetLayout(ddc, 0);

    SelectObject(sdc, os);
    SelectObject(ddc, od);
    DeleteDC(sdc);
    DeleteDC(ddc);
    DeleteObject(h_td_src);
    DeleteObject(h_td_dst);
    DeleteObject(h_bu_src);
    DeleteObject(h_bu_dst);
}

/* 2. Concurrent BitBlt + SelectObject + DeleteObject (doomed & live) + DeleteDC lifetime stress */
typedef struct {
    volatile LONG stop;
    HDC shared_src_dc;
    HDC shared_dst_dc;
    HBITMAP shared_src_bmp;
    HBITMAP shared_dst_bmp;
} RaceCtx;

static DWORD WINAPI race_blitter_proc(LPVOID arg)
{
    RaceCtx *ctx = (RaceCtx *)arg;
    HDC local_dc = CreateCompatibleDC(NULL);
    uint32_t *bits = NULL;
    HBITMAP local_bmp = make_dib(64, -64, &bits);
    HGDIOBJ old = SelectObject(local_dc, local_bmp);
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        HDC sd = (HDC)InterlockedCompareExchangePointer((PVOID *)&ctx->shared_src_dc, NULL, NULL);
        HDC dd = (HDC)InterlockedCompareExchangePointer((PVOID *)&ctx->shared_dst_dc, NULL, NULL);
        if (sd) BitBlt(local_dc, 0, 0, 64, 64, sd, 0, 0, SRCCOPY);
        if (dd && sd) BitBlt(dd, 0, 0, 64, 64, sd, 0, 0, SRCCOPY);
        if (dd) BitBlt(dd, 0, 0, 64, 64, local_dc, 0, 0, SRCCOPY);
    }
    SelectObject(local_dc, old);
    DeleteDC(local_dc);
    DeleteObject(local_bmp);
    return 0;
}

static DWORD WINAPI race_mutator_proc(LPVOID arg)
{
    RaceCtx *ctx = (RaceCtx *)arg;
    for (int iter = 0; iter < 600; iter++) {
        HDC ndc = CreateCompatibleDC(NULL);
        uint32_t *bits = NULL;
        HBITMAP nbmp = make_dib(64, (iter & 1) ? 64 : -64, &bits);
        if (bits) memset(bits, (iter & 0x7F) + 1, 64 * 64 * 4);
        HGDIOBJ old = SelectObject(ndc, nbmp);

        /* Publish into shared slots while blitters hammer them */
        HDC prev_dc = (HDC)InterlockedExchangePointer((PVOID *)((iter & 1) ? &ctx->shared_src_dc : &ctx->shared_dst_dc), ndc);
        if (prev_dc) {
            /* Alternate between DeleteObject-while-selected (doomed) and normal deselect+delete */
            HGDIOBJ cur_bmp = GetCurrentObject(prev_dc, OBJ_BITMAP);
            if (iter & 2) {
                if (cur_bmp) DeleteObject(cur_bmp);   /* doom while selected! */
                DeleteDC(prev_dc);                    /* frees doomed bitmap on detach */
            } else {
                DeleteDC(prev_dc);
                if (cur_bmp) DeleteObject(cur_bmp);
            }
        }
        (void)old;
    }
    return 0;
}

static void test_concurrent_blt_delete_race(void)
{
    RaceCtx ctx;
    memset(&ctx, 0, sizeof(ctx));

    HANDLE threads[8];
    for (int i = 0; i < 6; i++) threads[i] = CreateThread(NULL, 0, race_blitter_proc, &ctx, 0, NULL);
    for (int i = 6; i < 8; i++) threads[i] = CreateThread(NULL, 0, race_mutator_proc, &ctx, 0, NULL);

    WaitForMultipleObjects(2, &threads[6], TRUE, INFINITE);
    InterlockedExchange(&ctx.stop, 1);
    WaitForMultipleObjects(6, &threads[0], TRUE, INFINITE);
    for (int i = 0; i < 8; i++) CloseHandle(threads[i]);

    /* Clean up final published DCs + their selected bitmaps */
    HDC rem[2] = { ctx.shared_src_dc, ctx.shared_dst_dc };
    for (int i = 0; i < 2; i++) {
        if (rem[i]) {
            HGDIOBJ b = GetCurrentObject(rem[i], OBJ_BITMAP);
            DeleteDC(rem[i]);
            if (b) DeleteObject(b);
        }
    }
}

/* 3. Concurrent SelectObject(dc_i, shared_bmp) single-DC exclusivity */
typedef struct {
    HBITMAP shared_bmp;
    volatile LONG holders;
    volatile LONG max_holders;
    volatile LONG successes;
} ExclCtx;

static DWORD WINAPI excl_worker_proc(LPVOID arg)
{
    ExclCtx *ctx = (ExclCtx *)arg;
    HDC dc = CreateCompatibleDC(NULL);
    for (int i = 0; i < 4000; i++) {
        HGDIOBJ old = SelectObject(dc, ctx->shared_bmp);
        if (old && old != HGDI_ERROR) {
            LONG h = InterlockedIncrement(&ctx->holders);
            if (h > ctx->max_holders) InterlockedExchange(&ctx->max_holders, h);
            InterlockedIncrement(&ctx->successes);
            /* Brief work while holding */
            if ((i & 31) == 0) Sleep(0);
            InterlockedDecrement(&ctx->holders);
            HGDIOBJ r = SelectObject(dc, old);
            CHECK(r == ctx->shared_bmp, "deselect returned shared_bmp");
        }
    }
    DeleteDC(dc);
    return 0;
}

static void test_select_bitmap_exclusivity(void)
{
    ExclCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    uint32_t *bits = NULL;
    ctx.shared_bmp = make_dib(16, -16, &bits);
    CHECK(ctx.shared_bmp != NULL, "make_dib excl");

    HANDLE th[8];
    for (int i = 0; i < 8; i++) th[i] = CreateThread(NULL, 0, excl_worker_proc, &ctx, 0, NULL);
    WaitForMultipleObjects(8, th, TRUE, INFINITE);
    for (int i = 0; i < 8; i++) CloseHandle(th[i]);

    CHECK(ctx.max_holders == 1, "shared bitmap selected into at most 1 DC concurrently");
    CHECK(ctx.successes > 100, "shared bitmap acquired multiple times");
    CHECK(DeleteObject(ctx.shared_bmp), "DeleteObject shared_bmp");
}

/* 4. 8-thread DC churn + thread-exit slot reclamation + exact GetGuiResources check */
static DWORD WINAPI churn_worker_proc(LPVOID arg)
{
    int tid = (int)(intptr_t)arg;
    uint32_t magic = 0x00224466u ^ (uint32_t)(tid * 0x010203u);
    uint32_t *sbits = NULL, *dbits = NULL;
    HBITMAP sb = make_dib(64, -64, &sbits);
    HBITMAP db = make_dib(64, -64, &dbits);
    for (int i = 0; i < 64 * 64; i++) sbits[i] = magic;

    HDC sdc = CreateCompatibleDC(NULL);
    HGDIOBJ os = SelectObject(sdc, sb);
    for (int i = 0; i < 2000; i++) {
        HDC tmp = CreateCompatibleDC(NULL);
        HGDIOBJ od = SelectObject(tmp, db);
        CHECK(tmp && od && od != HGDI_ERROR, "churn CreateCompatibleDC+SelectObject");
        CHECK(BitBlt(tmp, 0, 0, 64, 64, sdc, 0, 0, SRCCOPY), "churn BitBlt");
        CHECK(SelectObject(tmp, od) == db, "churn restore bitmap");
        CHECK(DeleteDC(tmp), "churn DeleteDC");
    }
    CHECK((dbits[0] & 0x00FFFFFFu) == (magic & 0x00FFFFFFu) &&
          (dbits[64 * 64 - 1] & 0x00FFFFFFu) == (magic & 0x00FFFFFFu), "churn pixel check");
    SelectObject(sdc, os);
    DeleteDC(sdc);
    DeleteObject(sb);
    DeleteObject(db);
    return 0;
}

static void test_churn_and_gui_resources(void)
{
    DWORD before = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
    HANDLE th[8];
    for (int i = 0; i < 8; i++) th[i] = CreateThread(NULL, 0, churn_worker_proc, (LPVOID)(intptr_t)i, 0, NULL);
    WaitForMultipleObjects(8, th, TRUE, INFINITE);
    for (int i = 0; i < 8; i++) CloseHandle(th[i]);
    DWORD after = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
    CHECK(after == before, "GetGuiResources(GR_GDIOBJECTS) exact after 8T churn + thread exit");
}

/* 5. PAGE_NOACCESS & PAGE_GUARD DIB BitBlt SEH recovery (must not hit tt_host_fault_fatal or leak stripe) */
static jmp_buf g_seh_jmp;
static volatile DWORD g_seh_code = 0;
static volatile LONG g_seh_armed = 0;

static LONG CALLBACK blt_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (InterlockedCompareExchange(&g_seh_armed, 0, 1) == 1 &&
        (c == EXCEPTION_ACCESS_VIOLATION || c == STATUS_GUARD_PAGE_VIOLATION)) {
        g_seh_code = c;
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_dib_seh_recovery(void)
{
    void *veh = AddVectoredExceptionHandler(1, blt_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    uint32_t *sbits = NULL, *dbits = NULL;
    HBITMAP sb = make_dib(64, -64, &sbits);
    HBITMAP db = make_dib(64, -64, &dbits);
    HDC sdc = CreateCompatibleDC(NULL);
    HDC ddc = CreateCompatibleDC(NULL);
    HGDIOBJ os = SelectObject(sdc, sb);
    HGDIOBJ od = SelectObject(ddc, db);
    for (int i = 0; i < 64 * 64; i++) sbits[i] = 0x00123456u;

    /* Prime g_dc_blt with a normal fast-path BitBlt */
    CHECK(BitBlt(ddc, 0, 0, 64, 64, sdc, 0, 0, SRCCOPY), "SEH prime BitBlt");

    DWORD oldp = 0;
    /* (a) PAGE_NOACCESS on source DIB */
    CHECK(VirtualProtect(sbits, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect src PAGE_NOACCESS");
    g_seh_code = 0;
    InterlockedExchange(&g_seh_armed, 1);
    if (setjmp(g_seh_jmp) == 0) {
        BitBlt(ddc, 0, 0, 64, 64, sdc, 0, 0, SRCCOPY);
        InterlockedExchange(&g_seh_armed, 0);
    }
    CHECK(g_seh_code == EXCEPTION_ACCESS_VIOLATION, "PAGE_NOACCESS src DIB raised ACCESS_VIOLATION");
    CHECK(VirtualProtect(sbits, 4096, PAGE_READWRITE, &oldp), "restore src PAGE_READWRITE");

    /* (b) PAGE_NOACCESS on dest DIB */
    CHECK(VirtualProtect(dbits, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect dst PAGE_NOACCESS");
    g_seh_code = 0;
    InterlockedExchange(&g_seh_armed, 1);
    if (setjmp(g_seh_jmp) == 0) {
        BitBlt(ddc, 0, 0, 64, 64, sdc, 0, 0, SRCCOPY);
        InterlockedExchange(&g_seh_armed, 0);
    }
    CHECK(g_seh_code == EXCEPTION_ACCESS_VIOLATION, "PAGE_NOACCESS dst DIB raised ACCESS_VIOLATION");
    CHECK(VirtualProtect(dbits, 4096, PAGE_READWRITE, &oldp), "restore dst PAGE_READWRITE");

    /* (c) PAGE_GUARD on dest DIB */
    CHECK(VirtualProtect(dbits, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect dst PAGE_GUARD");
    g_seh_code = 0;
    InterlockedExchange(&g_seh_armed, 1);
    if (setjmp(g_seh_jmp) == 0) {
        BitBlt(ddc, 0, 0, 64, 64, sdc, 0, 0, SRCCOPY);
        InterlockedExchange(&g_seh_armed, 0);
    }
    CHECK(g_seh_code == STATUS_GUARD_PAGE_VIOLATION, "PAGE_GUARD dst DIB raised GUARD_PAGE_VIOLATION");

    /* (d) PAGE_GUARD on source DIB */
    CHECK(VirtualProtect(sbits, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect src PAGE_GUARD");
    g_seh_code = 0;
    InterlockedExchange(&g_seh_armed, 1);
    if (setjmp(g_seh_jmp) == 0) {
        BitBlt(ddc, 0, 0, 64, 64, sdc, 0, 0, SRCCOPY);
        InterlockedExchange(&g_seh_armed, 0);
    }
    CHECK(g_seh_code == STATUS_GUARD_PAGE_VIOLATION, "PAGE_GUARD src DIB raised GUARD_PAGE_VIOLATION");

    /* Verify exclusive gdi_lock() and fast BitBlt both still work cleanly (zero leaked stripe count) */
    HPEN pen = CreatePen(PS_SOLID, 1, RGB(1, 2, 3));
    CHECK(pen != NULL && DeleteObject(pen), "exclusive gdi_lock clean after SEH recovery");
    CHECK(BitBlt(ddc, 0, 0, 64, 64, sdc, 0, 0, SRCCOPY), "post-SEH BitBlt succeeds");
    CHECK((dbits[0] & 0x00FFFFFFu) == 0x00123456u, "post-SEH BitBlt pixel check");

    SelectObject(sdc, os);
    SelectObject(ddc, od);
    DeleteDC(sdc);
    DeleteDC(ddc);
    DeleteObject(sb);
    DeleteObject(db);
    RemoveVectoredExceptionHandler(veh);
}

/* 6. GR_GDIOBJECTS_PEAK exactness across shared pool reuse + doomed-prev SelectObject + DDB BITSPIXEL parity */
static void test_peak_doomed_and_ddb_parity(void)
{
    /* (a) GR_GDIOBJECTS_PEAK must rise when CreateCompatibleDC(NULL) re-activates a pooled slot */
    HANDLE me = GetCurrentProcess();
    DWORD cur = GetGuiResources(me, GR_GDIOBJECTS);
    DWORD pk = GetGuiResources(me, GR_GDIOBJECTS_PEAK);
    DWORD need = (pk > cur ? (pk - cur) : 0) + 4;
    if (need > 512) need = 512;
    HPEN *pens = (HPEN *)calloc(need + 2, sizeof(HPEN));
    CHECK(pens != NULL, "calloc pens");
    for (DWORD i = 0; i < need; i++) pens[i] = CreatePen(PS_SOLID, 1, RGB(i & 255, 0, 0));

    HDC dc1 = CreateCompatibleDC(NULL);
    CHECK(dc1 != NULL, "peak dc1");
    DWORD pk_before = GetGuiResources(me, GR_GDIOBJECTS_PEAK);
    CHECK(DeleteDC(dc1), "DeleteDC dc1 into pool");

    /* Push live count up by +2 via slow-path pens (now live == pk_before + 1) */
    pens[need]     = CreatePen(PS_SOLID, 1, RGB(10, 20, 30));
    pens[need + 1] = CreatePen(PS_SOLID, 1, RGB(40, 50, 60));
    DWORD pk_after_pens = GetGuiResources(me, GR_GDIOBJECTS_PEAK);
    CHECK(pk_after_pens >= pk_before + 1, "GR_GDIOBJECTS_PEAK advanced by slow pens");

    /* Now CreateCompatibleDC(NULL) hits the shared pool path -> live becomes pk_after_pens + 1 */
    HDC dc2 = CreateCompatibleDC(NULL);
    CHECK(dc2 != NULL, "peak dc2 from shared pool");
    CHECK(DeleteDC(dc2), "DeleteDC dc2 back to pool");
    DWORD pk_after_shared = GetGuiResources(me, GR_GDIOBJECTS_PEAK);
    CHECK(pk_after_shared >= pk_after_pens + 1, "GR_GDIOBJECTS_PEAK updated by gdi_add_memdc_shared");

    for (DWORD i = 0; i < need + 2; i++) if (pens[i]) DeleteObject(pens[i]);
    free(pens);

    /* (b) SelectObject replacing a doomed bitmap destroys it cleanly without losing the new bitmap */
    uint32_t *b1 = NULL, *b2 = NULL;
    HBITMAP hb1 = make_dib(16, -16, &b1);
    HBITMAP hb2 = make_dib(16, -16, &b2);
    HDC dc = CreateCompatibleDC(NULL);
    HGDIOBJ def = SelectObject(dc, hb1);
    CHECK(def != NULL && DeleteObject(hb1), "doom selected hb1");
    CHECK(GetObjectType(hb1) == OBJ_BITMAP, "doomed hb1 stays alive while selected");
    CHECK(SelectObject(dc, hb2) == hb1, "SelectObject over doomed hb1 succeeds");
    CHECK(GetObjectType(hb1) == 0, "doomed hb1 destroyed upon deselect");
    CHECK(SelectObject(dc, def) == hb2, "deselect hb2");
    CHECK(DeleteDC(dc) && DeleteObject(hb2), "cleanup doomed test");

    /* (c) Non-DIB 32bpp vs 16bpp DDB SelectObject depth compatibility + 32bpp DDB BitBlt */
    HBITMAP ddb32 = CreateBitmap(16, 16, 1, 32, NULL);
    HBITMAP ddb16 = CreateBitmap(16, 16, 1, 16, NULL);
    HDC ddc = CreateCompatibleDC(NULL);
    CHECK(ddb32 != NULL && ddb16 != NULL, "CreateBitmap 32bpp & 16bpp DDBs");
    CHECK(SelectObject(ddc, ddb16) == NULL, "16bpp DDB rejected on 32bpp memDC");
    HGDIOBJ o32 = SelectObject(ddc, ddb32);
    CHECK(o32 != NULL && o32 != HGDI_ERROR, "32bpp DDB accepted on 32bpp memDC");
    uint32_t *spx = NULL;
    HBITMAP sdib = make_dib(16, -16, &spx);
    for (int i = 0; i < 16 * 16; i++) spx[i] = 0x00ABCDEFu;
    HDC sdc = CreateCompatibleDC(NULL);
    HGDIOBJ os = SelectObject(sdc, sdib);
    CHECK(BitBlt(ddc, 0, 0, 16, 16, sdc, 0, 0, SRCCOPY), "BitBlt DIB -> 32bpp DDB");
    CHECK((GetPixel(ddc, 5, 5) & 0x00FFFFFFu) == RGB(0xAB, 0xCD, 0xEF), "32bpp DDB pixel parity");
    SelectObject(sdc, os);
    SelectObject(ddc, o32);
    DeleteDC(sdc);
    DeleteDC(ddc);
    DeleteObject(sdib);
    DeleteObject(ddb32);
    DeleteObject(ddb16);
}

int main(void)
{
    test_blt_parity_and_invalidation();
    test_concurrent_blt_delete_race();
    test_select_bitmap_exclusivity();
    test_churn_and_gui_resources();
    test_dib_seh_recovery();
    test_peak_doomed_and_ddb_parity();

    if (g_fail != 0) {
        printf("TEST_GDI_BLT_LOCK_STRESS_1440 FAILED (%ld failures)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_GDI_BLT_LOCK_STRESS_1440 OK\n");
    return 0;
}
