/* Regression test for Hunt 65/66 P3 DirectShow & GDI fixes (deduped scope):
 * 1. dshow_render.cpp: tls_in_threaded_graph -> tt::FiberVal<bool> across SwitchToFiber
 * 2. gdi_dc.cpp: tt_CombineTransform 0-spill fast path, parity, aliasing, boundary & fault-safe probe
 * 3. gdi_region.cpp: tt_GdiFlush 0-spill leaf when win_dc_head==NULL + active window DC slow path */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <dshow.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;

static __attribute__((noinline)) int check_xmm6_15_preserved(void (*fn)(void *), void *ctx)
{
    xmm128_t init[10], after[10];
    for (int i = 0; i < 10; i++) {
        init[i].lo = 0x1122334455667700ULL | (uint64_t)(i + 6);
        init[i].hi = 0xAABBCCDDEEFF0000ULL | (uint64_t)((i + 6) * 17);
    }
    __asm__ volatile(
        "movdqu 0x00(%0), %%xmm6\n\t"
        "movdqu 0x10(%0), %%xmm7\n\t"
        "movdqu 0x20(%0), %%xmm8\n\t"
        "movdqu 0x30(%0), %%xmm9\n\t"
        "movdqu 0x40(%0), %%xmm10\n\t"
        "movdqu 0x50(%0), %%xmm11\n\t"
        "movdqu 0x60(%0), %%xmm12\n\t"
        "movdqu 0x70(%0), %%xmm13\n\t"
        "movdqu 0x80(%0), %%xmm14\n\t"
        "movdqu 0x90(%0), %%xmm15\n\t"
        : : "r"(init)
        : "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15", "memory");
    fn(ctx);
    __asm__ volatile(
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        : : "r"(after) : "memory");
    return memcmp(init, after, sizeof(init)) == 0;
}
#endif

/* ---- 1. DirectShow FiberVal<bool> tls_in_threaded_graph ---- */

typedef struct {
    void *main_fiber;
    DWORD vr_tid_nothread;
    DWORD self_tid;
    int ok;
} FiberDshowCtx;

static DWORD find_vr_window_tid(IBaseFilter *vr)
{
    IVideoWindow *vw = NULL;
    if (IBaseFilter_QueryInterface(vr, &IID_IVideoWindow, (void **)&vw) != S_OK || !vw)
        return 0;
    LONG vis = 0;
    IVideoWindow_get_Visible(vw, &vis);
    HWND h = FindWindowW(L"VideoRenderer", NULL);
    DWORD tid = h ? GetWindowThreadProcessId(h, NULL) : 0;
    IVideoWindow_Release(vw);
    return tid;
}

static VOID WINAPI fiber_nothread_proc(LPVOID arg)
{
    FiberDshowCtx *ctx = (FiberDshowCtx *)arg;
    ctx->self_tid = GetCurrentThreadId();
    IBaseFilter *vr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_VideoRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vr);
    if (hr == S_OK && vr) {
        ctx->vr_tid_nothread = find_vr_window_tid(vr);
        IBaseFilter_Release(vr);
        ctx->ok = 1;
    }
    SwitchToFiber(ctx->main_fiber);
}

static void test_dshow_fiber_threaded_graph(void)
{
    void *main_f = ConvertThreadToFiber(NULL);
    CHECK(main_f != NULL);
    if (!main_f) return;

    IGraphBuilder *g = NULL;
    CHECK(CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&g) == S_OK && g);

    FiberDshowCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.main_fiber = main_f;
    void *sub_f = CreateFiber(0, fiber_nothread_proc, &ctx);
    CHECK(sub_f != NULL);
    if (sub_f) {
        SwitchToFiber(sub_f);
        CHECK(ctx.ok == 1);
        CHECK(ctx.vr_tid_nothread == 0 || ctx.vr_tid_nothread == ctx.self_tid);
        DeleteFiber(sub_f);
    }

    if (g) IGraphBuilder_Release(g);
    CHECK(ConvertFiberToThread() != FALSE);
}

/* ---- 2. GDI CombineTransform ---- */

typedef struct {
    XFORM *out;
    const XFORM *a;
    const XFORM *b;
    BOOL ret;
} CombineCall;

static void call_combine(void *p)
{
    CombineCall *c = (CombineCall *)p;
    c->ret = CombineTransform(c->out, c->a, c->b);
}

static void test_combine_transform(void)
{
    /* Diagonal fast path */
    XFORM a = { 2.0f, 0.0f, 0.0f, 3.0f, 10.0f, 20.0f };
    XFORM b = { 4.0f, 0.0f, 0.0f, 5.0f, 1.0f, 2.0f };
    XFORM out = { 0 };
    CHECK(CombineTransform(&out, &a, &b) == TRUE);
    CHECK(out.eM11 == 8.0f && out.eM12 == 0.0f && out.eM21 == 0.0f && out.eM22 == 15.0f);
    CHECK(out.eDx == 41.0f && out.eDy == 102.0f);

    /* Zero offset through INFINITY stays 0 (Win11 off_term parity) */
    XFORM zoff = { 1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f };
    XFORM infb = { INFINITY, 0.0f, 0.0f, INFINITY, 7.0f, 9.0f };
    CHECK(CombineTransform(&out, &zoff, &infb) == TRUE);
    CHECK(out.eDx == 7.0f && out.eDy == 9.0f);

    /* General off-diagonal path */
    XFORM ga = { 1.0f, 2.0f, 3.0f, 4.0f, 5.0f, 6.0f };
    XFORM gb = { 7.0f, 8.0f, 9.0f, 10.0f, 11.0f, 12.0f };
    CHECK(CombineTransform(&out, &ga, &gb) == TRUE);
    CHECK(out.eM11 == 25.0f && out.eM12 == 28.0f && out.eM21 == 57.0f && out.eM22 == 64.0f);
    CHECK(out.eDx == 100.0f && out.eDy == 112.0f);

    /* Aliasing out == a and out == b */
    XFORM alias = ga;
    CHECK(CombineTransform(&alias, &alias, &gb) == TRUE);
    CHECK(alias.eM11 == 25.0f && alias.eM22 == 64.0f && alias.eDx == 100.0f && alias.eDy == 112.0f);
    alias = gb;
    CHECK(CombineTransform(&alias, &ga, &alias) == TRUE);
    CHECK(alias.eM11 == 25.0f && alias.eM22 == 64.0f && alias.eDx == 100.0f && alias.eDy == 112.0f);

    /* Win11 2^32 first-offset limit */
    XFORM big = { 1.0f, 0.0f, 0.0f, 1.0f, 4294967296.0f, 0.0f };
    CHECK(CombineTransform(&out, &big, &b) == FALSE);
    CHECK(CombineTransform(&out, &a, &big) == TRUE);

    /* NULL / NOACCESS / READONLY fault safety */
    CHECK(CombineTransform(NULL, &a, &b) == FALSE);
    CHECK(CombineTransform(&out, NULL, &b) == FALSE);
    CHECK(CombineTransform(&out, &a, NULL) == FALSE);

    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(noacc && ro);
    if (noacc && ro) {
        DWORD oldp = 0;
        memcpy(ro, &a, sizeof(a));
        CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp) != FALSE);
        CHECK(CombineTransform((XFORM *)noacc, &a, &b) == FALSE);
        CHECK(CombineTransform(&out, (const XFORM *)noacc, &b) == FALSE);
        CHECK(CombineTransform(&out, &a, (const XFORM *)noacc) == FALSE);
        CHECK(CombineTransform((XFORM *)ro, &a, &b) == FALSE);
        CHECK(CombineTransform(&out, (const XFORM *)ro, &b) == TRUE);
        VirtualFree(noacc, 0, MEM_RELEASE);
        VirtualFree(ro, 0, MEM_RELEASE);
    }

#ifdef __x86_64__
    CombineCall cc = { &out, &a, &b, FALSE };
    CHECK(check_xmm6_15_preserved(call_combine, &cc) && cc.ret == TRUE);
    cc.a = &ga; cc.b = &gb; cc.ret = FALSE;
    CHECK(check_xmm6_15_preserved(call_combine, &cc) && cc.ret == TRUE);
#endif
}

/* ---- 3. GDI GdiFlush fast leaf & slow active-DC path ---- */

static void call_gdi_flush(void *p) { *(BOOL *)p = GdiFlush(); }

static void test_gdi_flush(void)
{
    /* Fast leaf path when no window DCs are open */
    CHECK(GdiFlush() == TRUE);
#ifdef __x86_64__
    BOOL fl = FALSE;
    CHECK(check_xmm6_15_preserved(call_gdi_flush, &fl) && fl == TRUE);
#endif

    /* Slow path with an active window DC */
    HWND hw = CreateWindowExW(0, L"STATIC", L"fl", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL);
    if (hw) {
        HDC dc = GetDC(hw);
        CHECK(dc != NULL);
        if (dc) {
            PatBlt(dc, 0, 0, 16, 16, WHITENESS);
            CHECK(GdiFlush() == TRUE);
#ifdef __x86_64__
            fl = FALSE;
            CHECK(check_xmm6_15_preserved(call_gdi_flush, &fl) && fl == TRUE);
#endif
            ReleaseDC(hw, dc);
        }
        DestroyWindow(hw);
    }
    /* Back to fast leaf path */
    CHECK(GdiFlush() == TRUE);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_dshow_fiber_threaded_graph();
    test_combine_transform();
    test_gdi_flush();
    CoUninitialize();
    if (fails) {
        printf("TEST_H65_66_P3_DSHOW_GDI_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H65_66_P3_DSHOW_GDI_1440 OK\n");
    return 0;
}
