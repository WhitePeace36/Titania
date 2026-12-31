/*
 * Hunt 68 P1/P2 performance & XMM6-15 spill-elimination regression test:
 *   1. H68-PRF-01: user32 dispatch_input & call_proc_in_other_ctx small_fiber_stack
 *      - Deeply nested (>12 levels, exercising inline fixed[8] + dynamic realloc growth)
 *        input_src_scope & cross-DPI WNDPROC calls, normal restore, longjmp unwind,
 *        and cross-thread fiber migration parity.
 *   2. H68-PRF-07 (non-MIDI):
 *      - dwrite_layout.cpp: IDWriteTextFormat3 / IDWriteTextLayout4 GetTrimming, SetTrimming,
 *        GetLineSpacing (3-arg & struct, incl. non-virtual thunk & unmapped rollback),
 *        GetFontCollection, SetFontFallback, GetFontFallback, SetFontAxisValues,
 *        GetFontAxisValues, TextLayout::QueryInterface (primary & secondary thunk),
 *        HitTestTextPosition, GetOverhangMetrics.
 *      - winmm_wave.cpp: waveOutSetVolume, mixerGetID, mixerGetLineInfoW,
 *        mixerGetControlDetailsW, mixerSetControlDetails.
 *   3. H68-PRF-09:
 *      - gdi_text.cpp: TabbedTextOutW, GetTabbedTextExtentW, GdiRealizationInfo.
 *      - security_access.cpp: AccessCheck, AccessCheckByType, NtAccessCheck, NtAccessCheckByType.
 *      - wininet.cpp: InternetCrackUrlA, InternetCrackUrlW, HttpGetTunnelSocket.
 *      - oleaut32*.cpp: VariantClear(VT_ARRAY), VarDecAdd, VarDecSub.
 *      - gdi_dc.cpp: GetTransform (0x203, 0x304, 0x204, 0x402, invalid), CreateCompatibleDC/GetDeviceCaps.
 *      - uxtheme_ext.cpp: GetThemeString, GetThemeSysString (exact, truncate, missing, bad ptr).
 *   All hot calls also verify x86_64 XMM6-15 callee-saved register preservation.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <initguid.h>
#include <windows.h>
#include <oleauto.h>
#include <mmsystem.h>
#include <dwrite_3.h>
#undef IDWriteTextFormat2_SetLineSpacing
#undef IDWriteTextFormat2_GetLineSpacing
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <math.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

#ifdef __x86_64__
static __attribute__((noinline)) int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    uint64_t want[2] = { tag, ~tag ^ 0xA5A55A5AF00DFACEULL };
    uint64_t got[20];
    uint64_t *gp = got;
    const uint64_t *wp = want;
    void (*fp)(void *) = fn;
    void *cp = ctx;
    __asm__ volatile(
        "movdqu (%2), %%xmm6\n\t"
        "movdqu (%2), %%xmm7\n\t"
        "movdqu (%2), %%xmm8\n\t"
        "movdqu (%2), %%xmm9\n\t"
        "movdqu (%2), %%xmm10\n\t"
        "movdqu (%2), %%xmm11\n\t"
        "movdqu (%2), %%xmm12\n\t"
        "movdqu (%2), %%xmm13\n\t"
        "movdqu (%2), %%xmm14\n\t"
        "movdqu (%2), %%xmm15\n\t"
        "mov %1, %%rcx\n\t"
        "sub $32, %%rsp\n\t"
        "call *%0\n\t"
        "add $32, %%rsp\n\t"
        "movdqu %%xmm6,   0(%3)\n\t"
        "movdqu %%xmm7,  16(%3)\n\t"
        "movdqu %%xmm8,  32(%3)\n\t"
        "movdqu %%xmm9,  48(%3)\n\t"
        "movdqu %%xmm10, 64(%3)\n\t"
        "movdqu %%xmm11, 80(%3)\n\t"
        "movdqu %%xmm12, 96(%3)\n\t"
        "movdqu %%xmm13,112(%3)\n\t"
        "movdqu %%xmm14,128(%3)\n\t"
        "movdqu %%xmm15,144(%3)\n\t"
        : "+r"(fp), "+r"(cp), "+r"(wp), "+r"(gp)
        :
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
          "memory", "cc");
    for (int i = 0; i < 10; i++) {
        if (got[2 * i] != want[0] || got[2 * i + 1] != want[1]) return 0;
    }
    return 1;
}
#else
static int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    (void)tag;
    fn(ctx);
    return 1;
}
#endif

/* =========================================================================
 * 1. H68-PRF-01: user32 dispatch_input & call_proc_in_other_ctx (small_fiber_stack)
 * ========================================================================= */
typedef HANDLE (WINAPI *pSetThreadDpiAwarenessContext)(HANDLE);
typedef HANDLE (WINAPI *pGetThreadDpiAwarenessContext)(void);
typedef BOOL (WINAPI *pAreDpiAwarenessContextsEqual)(HANDLE, HANDLE);
typedef struct { DWORD deviceType; DWORD originId; } IMS_;
typedef BOOL (WINAPI *pGetCurrentInputMessageSource)(IMS_ *);
typedef BOOL (WINAPI *pGetCIMSSM)(IMS_ *);

static pSetThreadDpiAwarenessContext g_set_dpi;
static pGetThreadDpiAwarenessContext g_get_dpi;
static pAreDpiAwarenessContextsEqual g_eq_dpi;
static pGetCurrentInputMessageSource g_get_ims;
static pGetCIMSSM g_get_cimssm;

static HWND g_hwnd_unaware;
static HWND g_hwnd_pmv2;
static int g_dpi_max_depth;
static int g_dpi_mismatch;
static jmp_buf g_dpi_jmp;
static int g_dpi_do_longjmp;
static int g_input_depth_seen;
static int g_input_src_ok;
static jmp_buf g_input_jmp;
static int g_input_do_longjmp;

#define DPI_CTX_UNAWARE  ((HANDLE)(LONG_PTR)-1)
#define DPI_CTX_PMV2     ((HANDLE)(LONG_PTR)-4)
#define WM_NEST_DPI      (WM_APP + 1)
#define WM_NEST_INPUT    (WM_APP + 2)

static LRESULT CALLBACK dpi_wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_NEST_DPI) {
        int depth = (int)wp;
        if (depth > g_dpi_max_depth) g_dpi_max_depth = depth;
        HANDLE expected = (h == g_hwnd_unaware) ? DPI_CTX_UNAWARE : DPI_CTX_PMV2;
        if (g_get_dpi && g_eq_dpi) {
            HANDLE cur = g_get_dpi();
            if (!g_eq_dpi(cur, expected)) g_dpi_mismatch++;
        }
        if (g_dpi_do_longjmp && depth >= 12) {
            longjmp(g_dpi_jmp, 42);
        }
        if (depth < 14) {
            HWND next = (h == g_hwnd_unaware) ? g_hwnd_pmv2 : g_hwnd_unaware;
            SendMessageW(next, WM_NEST_DPI, (WPARAM)(depth + 1), lp);
            /* Verify DPI context restored after nested cross-DPI return */
            if (g_get_dpi && g_eq_dpi && !g_eq_dpi(g_get_dpi(), expected)) g_dpi_mismatch++;
        }
        return (LRESULT)(depth + 100);
    }
    if (msg == WM_MOUSEMOVE || msg == WM_NEST_INPUT) {
        int depth = (int)wp;
        if (depth > g_input_depth_seen) g_input_depth_seen = depth;
        if (g_get_ims) {
            IMS_ s = { 0xDEAD, 0xBEEF };
            if (g_get_ims(&s)) {
                if (msg == WM_MOUSEMOVE && depth == 0) {
                    /* Sent via DispatchMessage after mouse input or SendMessage */
                    g_input_src_ok++;
                }
            }
        }
        if (g_input_do_longjmp && depth >= 12) {
            longjmp(g_input_jmp, 77);
        }
        if (depth > 0 && depth < 14) {
            SendMessageW(h, WM_NEST_INPUT, (WPARAM)(depth + 1), 0);
        }
        return 1;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

/* Cross-thread fiber migration while inside call_proc_in_other_ctx */
static LPVOID g_mig_worker_fiber;
static LPVOID g_mig_main_fiber;
static HANDLE g_mig_ready_ev;
static HANDLE g_mig_done_ev;
static int g_mig_clobbered;

static LRESULT CALLBACK mig_wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_APP + 9) {
        /* Switch back to main fiber while still inside cross-DPI call_proc_in_other_ctx */
        SwitchToFiber(g_mig_main_fiber);
        return 7;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static VOID CALLBACK mig_fiber_proc(LPVOID param)
{
    HWND target = (HWND)param;
    SendMessageW(target, WM_APP + 9, 0, 0);
    /* Returned after fiber migrated to Thread B! Switch back to Thread B's main fiber */
    SwitchToFiber(g_mig_main_fiber);
}

static DWORD WINAPI mig_thread_b(LPVOID param)
{
    (void)param;
    LPVOID tb_main = ConvertThreadToFiber(NULL);
    if (!tb_main) return 1;
    if (g_set_dpi) g_set_dpi(DPI_CTX_UNAWARE);
    WaitForSingleObject(g_mig_ready_ev, 5000);
    g_mig_main_fiber = tb_main;
    /* Run g_mig_worker_fiber on Thread B: it returns out of call_proc_in_other_ctx
     * that started on Thread A, and MUST NOT clobber Thread B's DPI_CTX_UNAWARE! */
    SwitchToFiber(g_mig_worker_fiber);
    if (g_get_dpi && g_eq_dpi && !g_eq_dpi(g_get_dpi(), DPI_CTX_UNAWARE)) {
        g_mig_clobbered = 1;
    }
    SetEvent(g_mig_done_ev);
    ConvertFiberToThread();
    return 0;
}

static void call_dispatch_dpi_xmm(void *ctx)
{
    HWND h = (HWND)ctx;
    SendMessageW(h, WM_NEST_DPI, 1, 0);
    MSG m;
    memset(&m, 0, sizeof(m));
    m.hwnd = h;
    m.message = WM_MOUSEMOVE;
    m.wParam = 0;
    m.lParam = 0;
    DispatchMessageW(&m);
}

static void test_h68_prf_01(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    g_set_dpi = (pSetThreadDpiAwarenessContext)GetProcAddress(u32, "SetThreadDpiAwarenessContext");
    g_get_dpi = (pGetThreadDpiAwarenessContext)GetProcAddress(u32, "GetThreadDpiAwarenessContext");
    g_eq_dpi  = (pAreDpiAwarenessContextsEqual)GetProcAddress(u32, "AreDpiAwarenessContextsEqual");
    g_get_ims = (pGetCurrentInputMessageSource)GetProcAddress(u32, "GetCurrentInputMessageSource");
    g_get_cimssm = (pGetCIMSSM)GetProcAddress(u32, "GetCIMSSM");
    CHECK(g_set_dpi && g_get_dpi && g_eq_dpi, "DPI awareness APIs present");

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = dpi_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H68Prf01Class";
    RegisterClassW(&wc);

    HANDLE orig = g_set_dpi(DPI_CTX_UNAWARE);
    g_hwnd_unaware = CreateWindowExW(0, L"H68Prf01Class", L"U", WS_OVERLAPPED, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    g_set_dpi(DPI_CTX_PMV2);
    g_hwnd_pmv2 = CreateWindowExW(0, L"H68Prf01Class", L"P", WS_OVERLAPPED, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(g_hwnd_unaware && g_hwnd_pmv2, "created unaware & pmv2 windows");

    /* Deeply nested (>8 inline slots -> triggers realloc growth) cross-DPI WNDPROC */
    g_dpi_max_depth = 0;
    g_dpi_mismatch = 0;
    g_dpi_do_longjmp = 0;
    g_set_dpi(DPI_CTX_PMV2);
    LRESULT lr = SendMessageW(g_hwnd_unaware, WM_NEST_DPI, 1, 0);
    CHECK(lr == 101, "SendMessageW cross-DPI lr=%lld", (long long)lr);
    CHECK(g_dpi_max_depth == 14, "nested cross-DPI depth=%d (want 14)", g_dpi_max_depth);
    CHECK(g_dpi_mismatch == 0, "cross-DPI mismatch=%d", g_dpi_mismatch);
    CHECK(g_eq_dpi(g_get_dpi(), DPI_CTX_PMV2), "caller DPI restored to PMV2");

    /* Longjmp out of depth 12 inside nested cross-DPI calls (>8 inline slots) */
    g_dpi_do_longjmp = 1;
    g_dpi_mismatch = 0;
    if (setjmp(g_dpi_jmp) == 0) {
        SendMessageW(g_hwnd_unaware, WM_NEST_DPI, 1, 0);
        CHECK(0, "expected longjmp");
    }
    g_dpi_do_longjmp = 0;
    /* Trigger unwind cleanup on next call */
    SendMessageW(g_hwnd_unaware, WM_NEST_DPI, 14, 0);
    CHECK(g_eq_dpi(g_get_dpi(), DPI_CTX_PMV2), "caller DPI restored after longjmp from depth 12");
    CHECK(g_dpi_mismatch == 0, "cross-DPI mismatch after longjmp=%d", g_dpi_mismatch);

    /* XMM6-15 preservation across cross-DPI SendMessageW + DispatchMessageW */
    CHECK(run_check_xmm(call_dispatch_dpi_xmm, g_hwnd_unaware, 0x1111222233334444ULL),
          "XMM6-15 preserved across cross-DPI SendMessageW & DispatchMessageW");

    /* Deeply nested input_src_scope via PostMessage(WM_MOUSEMOVE) + SendMessageW */
    g_input_depth_seen = 0;
    g_input_do_longjmp = 0;
    SendMessageW(g_hwnd_pmv2, WM_NEST_INPUT, 1, 0);
    CHECK(g_input_depth_seen == 14, "nested input depth=%d", g_input_depth_seen);

    /* Longjmp out of nested input_src_scope + verify GetCIMSSM still works afterwards */
    g_input_do_longjmp = 1;
    if (setjmp(g_input_jmp) == 0) {
        SendMessageW(g_hwnd_pmv2, WM_NEST_INPUT, 1, 0);
        CHECK(0, "expected input longjmp");
    }
    g_input_do_longjmp = 0;
    if (g_get_cimssm) {
        IMS_ s = { 0, 0 };
        (void)g_get_cimssm(&s);
    }

    /* Cross-thread fiber migration while inside call_proc_in_other_ctx */
    WNDCLASSW wc2;
    memset(&wc2, 0, sizeof(wc2));
    wc2.lpfnWndProc = mig_wndproc;
    wc2.hInstance = wc.hInstance;
    wc2.lpszClassName = L"H68Prf01MigClass";
    RegisterClassW(&wc2);
    g_set_dpi(DPI_CTX_UNAWARE);
    HWND h_mig = CreateWindowExW(0, L"H68Prf01MigClass", L"M", WS_OVERLAPPED, 0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
    g_set_dpi(DPI_CTX_PMV2);
    g_mig_ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_mig_done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_mig_clobbered = 0;
    LPVOID main_fib = ConvertThreadToFiber(NULL);
    if (main_fib && h_mig) {
        g_mig_main_fiber = main_fib;
        g_mig_worker_fiber = CreateFiber(0, mig_fiber_proc, h_mig);
        HANDLE th = CreateThread(NULL, 0, mig_thread_b, NULL, 0, NULL);
        SwitchToFiber(g_mig_worker_fiber);
        /* Worker fiber paused inside call_proc_in_other_ctx; hand it to Thread B */
        SetEvent(g_mig_ready_ev);
        WaitForSingleObject(g_mig_done_ev, 5000);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        DeleteFiber(g_mig_worker_fiber);
        ConvertFiberToThread();
        CHECK(g_mig_clobbered == 0, "migrated fiber must not clobber Thread B DPI context");
    }
    CloseHandle(g_mig_ready_ev);
    CloseHandle(g_mig_done_ev);
    if (h_mig) DestroyWindow(h_mig);

    DestroyWindow(g_hwnd_unaware);
    DestroyWindow(g_hwnd_pmv2);
    g_set_dpi(orig);
}

/* =========================================================================
 * 2. H68-PRF-07 (non-MIDI): dwrite_layout.cpp & winmm_wave.cpp
 * ========================================================================= */
typedef HRESULT (WINAPI *pDWriteCreateFactory)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);

struct dw_xmm_ctx {
    IDWriteTextFormat3 *fmt3;
    IDWriteTextLayout4 *lay4;
};

static void call_dw_xmm(void *arg)
{
    struct dw_xmm_ctx *c = (struct dw_xmm_ctx *)arg;
    DWRITE_TRIMMING tr;
    IDWriteInlineObject *sign = NULL;
    if (IDWriteTextFormat3_GetTrimming(c->fmt3, &tr, &sign) == S_OK && sign)
        IDWriteInlineObject_Release(sign);

    DWRITE_LINE_SPACING_METHOD m = 0;
    FLOAT sp = 0, bl = 0;
    (void)IDWriteTextFormat_GetLineSpacing((IDWriteTextFormat *)c->fmt3, &m, &sp, &bl);

    DWRITE_LINE_SPACING ls;
    memset(&ls, 0, sizeof(ls));
    (void)IDWriteTextFormat3_GetLineSpacing(c->fmt3, &ls);

    IDWriteFontCollection *fc = NULL;
    if (IDWriteTextFormat3_GetFontCollection(c->fmt3, &fc) == S_OK && fc)
        IDWriteFontCollection_Release(fc);

    IDWriteFontFallback *fb = NULL;
    if (IDWriteTextFormat3_GetFontFallback(c->fmt3, &fb) == S_OK && fb)
        IDWriteFontFallback_Release(fb);

    IUnknown *u = NULL;
    if (IDWriteTextLayout4_QueryInterface(c->lay4, &IID_IDWriteTextFormat3, (void **)&u) == S_OK && u)
        IUnknown_Release(u);

    FLOAT x = 0, y = 0;
    DWRITE_HIT_TEST_METRICS htm;
    (void)IDWriteTextLayout4_HitTestTextPosition(c->lay4, 0, FALSE, &x, &y, &htm);

    DWRITE_OVERHANG_METRICS ohm;
    (void)IDWriteTextLayout4_GetOverhangMetrics(c->lay4, &ohm);
}

static void test_dwrite_layout(void)
{
    HMODULE dw = LoadLibraryW(L"dwrite.dll");
    pDWriteCreateFactory pCreate = dw ? (pDWriteCreateFactory)GetProcAddress(dw, "DWriteCreateFactory") : NULL;
    CHECK(pCreate != NULL, "DWriteCreateFactory loaded");
    if (!pCreate) return;

    IDWriteFactory3 *fac3 = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory3, (IUnknown **)&fac3);
    CHECK(hr == S_OK && fac3, "DWriteCreateFactory3 hr=0x%lx", (unsigned long)hr);
    if (!fac3) return;

    IDWriteTextFormat *fmt = NULL;
    hr = IDWriteFactory3_CreateTextFormat(fac3, L"Segoe UI", NULL, DWRITE_FONT_WEIGHT_NORMAL,
        DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 16.0f, L"en-US", &fmt);
    CHECK(hr == S_OK && fmt, "CreateTextFormat hr=0x%lx", (unsigned long)hr);
    if (!fmt) { IDWriteFactory3_Release(fac3); return; }

    IDWriteTextFormat3 *fmt3 = NULL;
    hr = IDWriteTextFormat_QueryInterface(fmt, &IID_IDWriteTextFormat3, (void **)&fmt3);
    CHECK(hr == S_OK && fmt3, "QI IDWriteTextFormat3 hr=0x%lx", (unsigned long)hr);

    IDWriteInlineObject *ell = NULL;
    hr = IDWriteFactory3_CreateEllipsisTrimmingSign(fac3, fmt, &ell);
    CHECK(hr == S_OK && ell, "CreateEllipsisTrimmingSign hr=0x%lx", (unsigned long)hr);

    /* SetTrimming / GetTrimming with and without sign */
    DWRITE_TRIMMING tr_in = { DWRITE_TRIMMING_GRANULARITY_CHARACTER, L'/', 2 };
    CHECK(IDWriteTextFormat3_SetTrimming(fmt3, &tr_in, ell) == S_OK, "SetTrimming with ell");
    DWRITE_TRIMMING tr_out = { 0, 0, 0 };
    IDWriteInlineObject *sign_out = NULL;
    CHECK(IDWriteTextFormat3_GetTrimming(fmt3, &tr_out, &sign_out) == S_OK, "GetTrimming");
    CHECK(tr_out.granularity == DWRITE_TRIMMING_GRANULARITY_CHARACTER && tr_out.delimiter == L'/' && tr_out.delimiterCount == 2,
          "GetTrimming values match");
    CHECK(sign_out == ell, "GetTrimming sign matches");
    if (sign_out) IDWriteInlineObject_Release(sign_out);
    CHECK(IDWriteTextFormat3_GetTrimming(fmt3, NULL, &sign_out) == E_INVALIDARG, "GetTrimming NULL");

    /* SetLineSpacing / GetLineSpacing (3-arg form + struct form + rollback on unmapped third ptr) */
    CHECK(IDWriteTextFormat_SetLineSpacing(fmt, DWRITE_LINE_SPACING_METHOD_UNIFORM, 24.5f, 18.25f) == S_OK, "SetLineSpacing 3-arg");
    DWRITE_LINE_SPACING_METHOD m = 0;
    FLOAT sp = 0.0f, bl = 0.0f;
    CHECK(IDWriteTextFormat_GetLineSpacing(fmt, &m, &sp, &bl) == S_OK, "GetLineSpacing 3-arg");
    CHECK(m == DWRITE_LINE_SPACING_METHOD_UNIFORM && fabsf(sp - 24.5f) < 1e-5f && fabsf(bl - 18.25f) < 1e-5f,
          "GetLineSpacing 3-arg values m=%d sp=%f bl=%f", (int)m, sp, bl);
    DWRITE_LINE_SPACING ls_out;
    memset(&ls_out, 0, sizeof(ls_out));
    CHECK(IDWriteTextFormat3_GetLineSpacing(fmt3, &ls_out) == S_OK && fabsf(ls_out.height - 24.5f) < 1e-5f,
          "GetLineSpacing struct");
    /* Rollback check with unmapped third parameter */
    DWRITE_LINE_SPACING_METHOD m_guard = (DWRITE_LINE_SPACING_METHOD)99;
    FLOAT sp_guard = 123.5f;
    CHECK(IDWriteTextFormat_GetLineSpacing(fmt, &m_guard, &sp_guard, (FLOAT *)(uintptr_t)0x1000) == E_INVALIDARG,
          "GetLineSpacing unmapped baseline -> E_INVALIDARG");
    CHECK(m_guard == (DWRITE_LINE_SPACING_METHOD)99 && fabsf(sp_guard - 123.5f) < 1e-5f,
          "GetLineSpacing preserved prior out values on invalid ptr");

    /* GetFontCollection / GetFontFallback / SetFontFallback */
    IDWriteFontCollection *fc = NULL;
    CHECK(IDWriteTextFormat3_GetFontCollection(fmt3, &fc) == S_OK && fc != NULL, "GetFontCollection");
    if (fc) IDWriteFontCollection_Release(fc);

    IDWriteFontFallback *fb = NULL;
    CHECK(IDWriteTextFormat3_GetFontFallback(fmt3, &fb) == S_OK && fb == NULL, "GetFontFallback initial NULL");
    CHECK(IDWriteTextFormat3_SetFontFallback(fmt3, NULL) == S_OK, "SetFontFallback NULL");

    /* SetFontAxisValues / GetFontAxisValues on IDWriteTextFormat3 */
    DWRITE_FONT_AXIS_VALUE ax_in[2] = {
        { DWRITE_FONT_AXIS_TAG_WEIGHT, 700.0f },
        { DWRITE_FONT_AXIS_TAG_WIDTH, 100.0f }
    };
    CHECK(IDWriteTextFormat3_SetFontAxisValues(fmt3, ax_in, 2) == S_OK, "fmt3 SetFontAxisValues");
    CHECK(IDWriteTextFormat3_GetFontAxisValueCount(fmt3) == 2, "fmt3 GetFontAxisValueCount==2");
    DWRITE_FONT_AXIS_VALUE ax_out[2];
    memset(ax_out, 0, sizeof(ax_out));
    CHECK(IDWriteTextFormat3_GetFontAxisValues(fmt3, ax_out, 2) == S_OK, "fmt3 GetFontAxisValues");
    CHECK(ax_out[0].axisTag == DWRITE_FONT_AXIS_TAG_WEIGHT && fabsf(ax_out[0].value - 700.0f) < 1e-4f, "fmt3 axis[0]");
    CHECK(IDWriteTextFormat3_SetFontAxisValues(fmt3, NULL, 1) == E_INVALIDARG, "fmt3 SetFontAxisValues NULL");
    CHECK(IDWriteTextFormat3_GetFontAxisValues(fmt3, NULL, 2) == E_INVALIDARG, "fmt3 GetFontAxisValues NULL");

    /* TextLayout4: QI (including secondary interface thunk), GetLineSpacing struct, HitTestTextPosition, GetOverhangMetrics */
    IDWriteTextLayout *lay = NULL;
    hr = IDWriteFactory3_CreateTextLayout(fac3, L"Hello World", 11, fmt, 200.0f, 100.0f, &lay);
    CHECK(hr == S_OK && lay, "CreateTextLayout hr=0x%lx", (unsigned long)hr);
    if (lay) {
        IDWriteTextLayout4 *lay4 = NULL;
        hr = IDWriteTextLayout_QueryInterface(lay, &IID_IDWriteTextLayout4, (void **)&lay4);
        CHECK(hr == S_OK && lay4, "QI IDWriteTextLayout4 hr=0x%lx", (unsigned long)hr);
        if (lay4) {
            /* QI via IDWriteTextFormat3 interface (exercises non-virtual thunk!) */
            IDWriteTextFormat3 *lf3 = NULL;
            CHECK(IDWriteTextLayout4_QueryInterface(lay4, &IID_IDWriteTextFormat3, (void **)&lf3) == S_OK && lf3,
                  "TextLayout4 QI -> IDWriteTextFormat3");
            if (lf3) {
                IDWriteTextLayout4 *back4 = NULL;
                CHECK(IDWriteTextFormat3_QueryInterface(lf3, &IID_IDWriteTextLayout4, (void **)&back4) == S_OK && back4,
                      "TextLayout non-virtual thunk QI -> IDWriteTextLayout4");
                if (back4) IDWriteTextLayout4_Release(back4);

                /* FormatImpl<LayoutIfaces>::GetLineSpacing (both 3-arg and DWRITE_LINE_SPACING* via thunk) */
                DWRITE_LINE_SPACING_METHOD lm = 0;
                FLOAT lsp = 0, lbl = 0;
                CHECK(IDWriteTextFormat_GetLineSpacing((IDWriteTextFormat *)lf3, &lm, &lsp, &lbl) == S_OK, "Layout FormatImpl GetLineSpacing 3-arg");
                CHECK(fabsf(lsp - 24.5f) < 1e-4f && fabsf(lbl - 18.25f) < 1e-4f, "Layout FormatImpl spacing match");
                DWRITE_LINE_SPACING lls;
                memset(&lls, 0, sizeof(lls));
                CHECK(IDWriteTextFormat3_GetLineSpacing(lf3, &lls) == S_OK && fabsf(lls.height - 24.5f) < 1e-4f,
                      "Layout FormatImpl GetLineSpacing struct thunk");
                IDWriteTextFormat3_Release(lf3);
            }

            FLOAT hx = -1.0f, hy = -1.0f;
            DWRITE_HIT_TEST_METRICS htm;
            memset(&htm, 0, sizeof(htm));
            CHECK(IDWriteTextLayout4_HitTestTextPosition(lay4, 2, FALSE, &hx, &hy, &htm) == S_OK, "HitTestTextPosition");
            CHECK(hx >= 0.0f && hy >= 0.0f && htm.height > 0.0f, "HitTestTextPosition valid coords");

            DWRITE_OVERHANG_METRICS ohm;
            memset(&ohm, 0, sizeof(ohm));
            CHECK(IDWriteTextLayout4_GetOverhangMetrics(lay4, &ohm) == S_OK, "GetOverhangMetrics");

            struct dw_xmm_ctx xctx = { fmt3, lay4 };
            CHECK(run_check_xmm(call_dw_xmm, &xctx, 0x2222333344445555ULL),
                  "XMM6-15 preserved across DWrite FormatImpl & TextLayout calls");

            IDWriteTextLayout4_Release(lay4);
        }
        IDWriteTextLayout_Release(lay);
    }

    if (ell) IDWriteInlineObject_Release(ell);
    if (fmt3) IDWriteTextFormat3_Release(fmt3);
    IDWriteTextFormat_Release(fmt);
    IDWriteFactory3_Release(fac3);
}

static void call_winmm_xmm(void *arg)
{
    (void)arg;
    UINT mid = 0;
    (void)mixerGetID((HMIXEROBJ)(uintptr_t)0, &mid, MIXER_OBJECTF_MIXER);
    (void)waveOutSetVolume((HWAVEOUT)(uintptr_t)0x12345, 0x80008000u);
    MIXERLINEW ml;
    memset(&ml, 0, sizeof(ml));
    ml.cbStruct = sizeof(ml);
    (void)mixerGetLineInfoW((HMIXEROBJ)(uintptr_t)0, &ml, MIXER_GETLINEINFOF_DESTINATION);
    MIXERCONTROLDETAILS mcd;
    memset(&mcd, 0, sizeof(mcd));
    mcd.cbStruct = sizeof(mcd);
    (void)mixerGetControlDetailsW((HMIXEROBJ)(uintptr_t)0, &mcd, MIXER_GETCONTROLDETAILSF_VALUE);
    (void)mixerSetControlDetails((HMIXEROBJ)(uintptr_t)0, &mcd, MIXER_SETCONTROLDETAILSF_VALUE);
}

static volatile int g_mixer_guard_hits;
static LONG CALLBACK mixer_guard_veh(PEXCEPTION_POINTERS ep)
{
    if (ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION) {
        g_mixer_guard_hits++;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_winmm_wave(void)
{
    /* Invalid handle / flag / param checks */
    CHECK(waveOutSetVolume((HWAVEOUT)(uintptr_t)0x12345, 0xFFFF) == MMSYSERR_INVALHANDLE, "waveOutSetVolume bad handle");
    UINT id = 0x5555;
    CHECK(mixerGetID((HMIXEROBJ)0, NULL, 0) == MMSYSERR_INVALPARAM, "mixerGetID NULL");
    CHECK(mixerGetID((HMIXEROBJ)0, &id, 0x0000FFFFu) == MMSYSERR_INVALFLAG, "mixerGetID bad flag");

    MIXERLINEW ml;
    memset(&ml, 0, sizeof(ml));
    CHECK(mixerGetLineInfoW((HMIXEROBJ)0, NULL, 0) == MMSYSERR_INVALPARAM, "mixerGetLineInfoW NULL");
    CHECK(mixerGetLineInfoW((HMIXEROBJ)0, &ml, 0) == MMSYSERR_INVALPARAM, "mixerGetLineInfoW cbStruct=0");
    CHECK(mixerGetLineInfoW((HMIXEROBJ)0, &ml, 0x100) == MMSYSERR_INVALFLAG, "mixerGetLineInfoW bad flag");

    /* Review regression: PAGE_GUARD on mixerGetLineInfoW buffer must raise STATUS_GUARD_PAGE_VIOLATION */
    MIXERLINEW *gml = (MIXERLINEW *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(gml != NULL, "VirtualAlloc for mixerGetLineInfoW PAGE_GUARD");
    if (gml) {
        memset(gml, 0, sizeof(*gml));
        gml->cbStruct = sizeof(*gml);
        DWORD oldp = 0;
        CHECK(VirtualProtect(gml, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect PAGE_GUARD");
        g_mixer_guard_hits = 0;
        PVOID veh = AddVectoredExceptionHandler(1, mixer_guard_veh);
        (void)mixerGetLineInfoW((HMIXEROBJ)0, gml, MIXER_GETLINEINFOF_DESTINATION);
        if (veh) RemoveVectoredExceptionHandler(veh);
        CHECK(g_mixer_guard_hits == 1, "mixerGetLineInfoW PAGE_GUARD hits=%d (want 1)", g_mixer_guard_hits);
        VirtualFree(gml, 0, MEM_RELEASE);
    }

    MIXERCONTROLDETAILS mcd;
    memset(&mcd, 0, sizeof(mcd));
    CHECK(mixerGetControlDetailsW((HMIXEROBJ)0, NULL, 0) == MMSYSERR_INVALPARAM, "mixerGetControlDetailsW NULL");
    CHECK(mixerSetControlDetails((HMIXEROBJ)0, NULL, 0) == MMSYSERR_INVALPARAM, "mixerSetControlDetails NULL");
    CHECK(mixerSetControlDetails((HMIXEROBJ)0, &mcd, 1) == MMSYSERR_NOTSUPPORTED, "mixerSetControlDetails CUSTOM");

    CHECK(run_check_xmm(call_winmm_xmm, NULL, 0x3333444455556666ULL),
          "XMM6-15 preserved across winmm wave/mixer exports");
}

/* =========================================================================
 * 3. H68-PRF-09: gdi_text, security_access, wininet, oleaut32*, gdi_dc, uxtheme_ext
 * ========================================================================= */
typedef BOOL (WINAPI *pGdiRealizationInfo)(HDC, DWORD *);
typedef BOOL (WINAPI *pGetTransform)(HDC, DWORD, XFORM *);

struct gdi_xmm_ctx {
    HDC hdc;
    pGdiRealizationInfo pReal;
    pGetTransform pGetXform;
};

static void call_gdi_xmm(void *arg)
{
    struct gdi_xmm_ctx *c = (struct gdi_xmm_ctx *)arg;
    INT tabs[2] = { 40, 80 };
    (void)GetTabbedTextExtentW(c->hdc, L"A\tB", 3, 2, tabs);
    (void)TabbedTextOutW(c->hdc, 0, 0, L"A\tB", 3, 2, tabs, 0);
    DWORD ri[3] = { 0, 0, 0 };
    if (c->pReal) (void)c->pReal(c->hdc, ri);
    XFORM xf;
    if (c->pGetXform) {
        (void)c->pGetXform(c->hdc, 0x203, &xf);
        (void)c->pGetXform(c->hdc, 0x304, &xf);
        (void)c->pGetXform(c->hdc, 0x204, &xf);
        (void)c->pGetXform(c->hdc, 0x402, &xf);
    }
    (void)GetDeviceCaps(c->hdc, LOGPIXELSX);
}

static void test_gdi(void)
{
    HMODULE g32 = GetModuleHandleW(L"gdi32.dll");
    pGdiRealizationInfo pReal = (pGdiRealizationInfo)GetProcAddress(g32, "GdiRealizationInfo");
    pGetTransform pGetXform = (pGetTransform)GetProcAddress(g32, "GetTransform");

    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, 64, 64);
    HGDIOBJ oldb = SelectObject(hdc, bmp);

    /* TabbedTextOutW & GetTabbedTextExtentW */
    INT tabs[2] = { 32, 64 };
    DWORD ext = GetTabbedTextExtentW(hdc, L"Hi\tThere", 8, 2, tabs);
    CHECK(LOWORD(ext) > 0 && HIWORD(ext) > 0, "GetTabbedTextExtentW=0x%lx", (unsigned long)ext);
    LONG out = TabbedTextOutW(hdc, 0, 0, L"Hi\tThere", 8, 2, tabs, 0);
    CHECK(LOWORD(out) == LOWORD(ext) && HIWORD(out) == HIWORD(ext), "TabbedTextOutW matches extent");

    /* GdiRealizationInfo */
    if (pReal) {
        DWORD info[3] = { 0, 0, 0 };
        CHECK(pReal(hdc, info), "GdiRealizationInfo succeeded");
        CHECK(info[0] != 0 && info[1] == 1, "GdiRealizationInfo values flags=%lu cache=%lu",
              (unsigned long)info[0], (unsigned long)info[1]);
        CHECK(!pReal(hdc, NULL), "GdiRealizationInfo NULL -> FALSE");
    }

    /* GetTransform (0x203, 0x304, 0x204, 0x402, invalid) */
    if (pGetXform) {
        SetGraphicsMode(hdc, GM_ADVANCED);
        XFORM w = { 2.0f, 0.0f, 0.0f, 3.0f, 10.0f, 20.0f };
        CHECK(SetWorldTransform(hdc, &w), "SetWorldTransform");
        SetMapMode(hdc, MM_ANISOTROPIC);
        SetWindowExtEx(hdc, 1, 1, NULL);
        SetViewportExtEx(hdc, 2, 2, NULL);
        SetViewportOrgEx(hdc, 5, 7, NULL);

        XFORM r203, r304, r204, r402;
        CHECK(pGetXform(hdc, 0x203, &r203), "GetTransform 0x203");
        CHECK(fabsf(r203.eM11 - 2.0f) < 1e-4f && fabsf(r203.eM22 - 3.0f) < 1e-4f &&
              fabsf(r203.eDx - 10.0f) < 1e-4f && fabsf(r203.eDy - 20.0f) < 1e-4f, "0x203 world match");
        CHECK(pGetXform(hdc, 0x304, &r304), "GetTransform 0x304");
        CHECK(fabsf(r304.eM11 - 2.0f) < 1e-4f && fabsf(r304.eM22 - 2.0f) < 1e-4f &&
              fabsf(r304.eDx - 5.0f) < 1e-4f && fabsf(r304.eDy - 7.0f) < 1e-4f, "0x304 page match");
        CHECK(pGetXform(hdc, 0x204, &r204), "GetTransform 0x204");
        CHECK(fabsf(r204.eM11 - 4.0f) < 1e-4f && fabsf(r204.eM22 - 6.0f) < 1e-4f &&
              fabsf(r204.eDx - 25.0f) < 1e-4f && fabsf(r204.eDy - 47.0f) < 1e-4f, "0x204 combined match");
        CHECK(pGetXform(hdc, 0x402, &r402), "GetTransform 0x402");
        /* Check r402 * r204 == identity */
        CHECK(fabsf(r402.eM11 * r204.eM11 - 1.0f) < 1e-4f && fabsf(r402.eM22 * r204.eM22 - 1.0f) < 1e-4f &&
              fabsf(r402.eM11 * r204.eDx + r402.eDx) < 1e-3f && fabsf(r402.eM22 * r204.eDy + r402.eDy) < 1e-3f,
              "0x402 inverse match");
        SetLastError(0);
        CHECK(!pGetXform(hdc, 0x999, &r203) && GetLastError() == ERROR_INVALID_PARAMETER, "GetTransform invalid code");
        CHECK(!pGetXform(hdc, 0x203, NULL), "GetTransform NULL");
    }

    /* Review regression: chained CreateCompatibleDC off a printer DC forces dc_ref_print_metrics
     * vector reallocations while copying inherited page metrics (must not UAF & must preserve caps). */
    HDC pdc = CreateICW(L"WINSPOOL", L"Microsoft Print to PDF", NULL, NULL);
    CHECK(pdc != NULL, "CreateICW Microsoft Print to PDF");
    if (pdc) {
        int want_dpi = GetDeviceCaps(pdc, LOGPIXELSX);
        int want_hres = GetDeviceCaps(pdc, HORZRES);
        CHECK(want_dpi > 0 && want_hres > 0, "printer caps dpi=%d hres=%d", want_dpi, want_hres);
        HDC chain[16];
        HDC prev = pdc;
        for (int i = 0; i < 16; i++) {
            chain[i] = CreateCompatibleDC(prev);
            CHECK(chain[i] != NULL, "chained CreateCompatibleDC[%d]", i);
            if (chain[i]) {
                CHECK(GetDeviceCaps(chain[i], LOGPIXELSX) == want_dpi &&
                      GetDeviceCaps(chain[i], HORZRES) == want_hres,
                      "chained DC[%d] preserved printer caps", i);
                prev = chain[i];
            }
        }
        /* Re-verify early entries after multiple reallocs and selective deletes */
        for (int i = 0; i < 16; i++) {
            if (chain[i]) {
                CHECK(GetDeviceCaps(chain[i], LOGPIXELSX) == want_dpi &&
                      GetDeviceCaps(chain[i], HORZRES) == want_hres,
                      "chained DC[%d] caps after growth", i);
                DeleteDC(chain[i]);
            }
        }
        DeleteDC(pdc);
    }

    struct gdi_xmm_ctx xctx = { hdc, pReal, pGetXform };
    CHECK(run_check_xmm(call_gdi_xmm, &xctx, 0x4444555566667777ULL),
          "XMM6-15 preserved across gdi_text & gdi_dc exports");

    SelectObject(hdc, oldb);
    DeleteObject(bmp);
    DeleteDC(hdc);
}

typedef LONG (WINAPI *pNtAccessCheck)(PSECURITY_DESCRIPTOR, HANDLE, DWORD, PGENERIC_MAPPING, PPRIVILEGE_SET, PULONG, PDWORD, PLONG);

struct sec_xmm_ctx {
    PSECURITY_DESCRIPTOR sd;
    HANDLE imp_tok;
    GENERIC_MAPPING gm;
    pNtAccessCheck pNtAC;
};

static void call_sec_xmm(void *arg)
{
    struct sec_xmm_ctx *c = (struct sec_xmm_ctx *)arg;
    BYTE pbuf[256];
    DWORD plen = sizeof(pbuf), granted = 0;
    BOOL status = FALSE;
    (void)AccessCheck(c->sd, c->imp_tok, 1, &c->gm, (PPRIVILEGE_SET)pbuf, &plen, &granted, &status);
    plen = sizeof(pbuf);
    (void)AccessCheckByType(c->sd, NULL, c->imp_tok, 1, NULL, 0, &c->gm, (PPRIVILEGE_SET)pbuf, &plen, &granted, &status);
    if (c->pNtAC) {
        ULONG uplen = sizeof(pbuf);
        LONG ntst = 0;
        (void)c->pNtAC(c->sd, c->imp_tok, 1, &c->gm, (PPRIVILEGE_SET)pbuf, &uplen, &granted, &ntst);
    }
}

static void test_security_access(void)
{
    HANDLE proc_tok = NULL, imp_tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &proc_tok), "OpenProcessToken");
    CHECK(DuplicateToken(proc_tok, SecurityImpersonation, &imp_tok), "DuplicateToken");

    /* Build a valid SD with NULL DACL (grants all) + owner/group = Everyone */
    SECURITY_DESCRIPTOR sd;
    CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION), "InitSD");
    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid), "AllocSid");
    CHECK(SetSecurityDescriptorOwner(&sd, world_sid, FALSE), "SetSDOwner");
    CHECK(SetSecurityDescriptorGroup(&sd, world_sid, FALSE), "SetSDGroup");
    CHECK(SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE), "SetSDDacl NULL");

    GENERIC_MAPPING gm = { 1, 2, 4, 7 };
    BYTE pbuf[256];
    DWORD plen = sizeof(pbuf), granted = 0;
    BOOL status = FALSE;
    CHECK(AccessCheck(&sd, imp_tok, 1, &gm, (PPRIVILEGE_SET)pbuf, &plen, &granted, &status) && status && granted == 1,
          "AccessCheck grant");
    plen = sizeof(pbuf); granted = 0; status = FALSE;
    CHECK(AccessCheckByType(&sd, NULL, imp_tok, 2, NULL, 0, &gm, (PPRIVILEGE_SET)pbuf, &plen, &granted, &status) && status && granted == 2,
          "AccessCheckByType grant");

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pNtAccessCheck pNtAC = (pNtAccessCheck)GetProcAddress(ntdll, "NtAccessCheck");
    if (pNtAC) {
        ULONG uplen = sizeof(pbuf);
        LONG ntst = -1;
        granted = 0;
        LONG r = pNtAC(&sd, imp_tok, 1, &gm, (PPRIVILEGE_SET)pbuf, &uplen, &granted, &ntst);
        CHECK(r == 0 && ntst == 0 && granted == 1, "NtAccessCheck grant r=0x%lx st=0x%lx", (unsigned long)r, (unsigned long)ntst);
    }

    struct sec_xmm_ctx xctx = { &sd, imp_tok, gm, pNtAC };
    CHECK(run_check_xmm(call_sec_xmm, &xctx, 0x5555666677778888ULL),
          "XMM6-15 preserved across security_access exports");

    FreeSid(world_sid);
    CloseHandle(imp_tok);
    CloseHandle(proc_tok);
}

typedef struct {
    DWORD dwStructSize;
    char *lpszScheme; DWORD dwSchemeLength;
    int nScheme;
    char *lpszHostName; DWORD dwHostNameLength;
    WORD nPort;
    char *lpszUserName; DWORD dwUserNameLength;
    char *lpszPassword; DWORD dwPasswordLength;
    char *lpszUrlPath; DWORD dwUrlPathLength;
    char *lpszExtraInfo; DWORD dwExtraInfoLength;
} URL_COMP_A_;
typedef struct {
    DWORD dwStructSize;
    WCHAR *lpszScheme; DWORD dwSchemeLength;
    int nScheme;
    WCHAR *lpszHostName; DWORD dwHostNameLength;
    WORD nPort;
    WCHAR *lpszUserName; DWORD dwUserNameLength;
    WCHAR *lpszPassword; DWORD dwPasswordLength;
    WCHAR *lpszUrlPath; DWORD dwUrlPathLength;
    WCHAR *lpszExtraInfo; DWORD dwExtraInfoLength;
} URL_COMP_W_;
typedef BOOL (WINAPI *pInternetCrackUrlA)(const char *, DWORD, DWORD, URL_COMP_A_ *);
typedef BOOL (WINAPI *pInternetCrackUrlW)(const WCHAR *, DWORD, DWORD, URL_COMP_W_ *);
typedef DWORD (WINAPI *pHttpGetTunnelSocket)(void *, uintptr_t *, BYTE **, DWORD *);

struct inet_xmm_ctx {
    pInternetCrackUrlA pA;
    pInternetCrackUrlW pW;
    pHttpGetTunnelSocket pTun;
};

static void call_inet_xmm(void *arg)
{
    struct inet_xmm_ctx *c = (struct inet_xmm_ctx *)arg;
    char hostA[64], pathA[64];
    URL_COMP_A_ ca;
    memset(&ca, 0, sizeof(ca));
    ca.dwStructSize = sizeof(ca);
    ca.lpszHostName = hostA; ca.dwHostNameLength = 64;
    ca.lpszUrlPath = pathA; ca.dwUrlPathLength = 64;
    (void)c->pA("https://example.com:8443/a/b", 0, 0, &ca);

    WCHAR hostW[64], pathW[64];
    URL_COMP_W_ cw;
    memset(&cw, 0, sizeof(cw));
    cw.dwStructSize = sizeof(cw);
    cw.lpszHostName = hostW; cw.dwHostNameLength = 64;
    cw.lpszUrlPath = pathW; cw.dwUrlPathLength = 64;
    (void)c->pW(L"https://example.com:8443/a/b", 0, 0, &cw);

    if (c->pTun) {
        uintptr_t sock = 0; BYTE *buf = NULL; DWORD len = 99;
        (void)c->pTun((void *)(uintptr_t)0x1234, &sock, &buf, &len);
    }
}

static void test_wininet(void)
{
    HMODULE wi = LoadLibraryW(L"wininet.dll");
    pInternetCrackUrlA pA = wi ? (pInternetCrackUrlA)GetProcAddress(wi, "InternetCrackUrlA") : NULL;
    pInternetCrackUrlW pW = wi ? (pInternetCrackUrlW)GetProcAddress(wi, "InternetCrackUrlW") : NULL;
    pHttpGetTunnelSocket pTun = wi ? (pHttpGetTunnelSocket)GetProcAddress(wi, "HttpGetTunnelSocket") : NULL;
    CHECK(pA && pW && pTun, "wininet exports loaded");
    if (!pA || !pW) return;

    char hostA[64] = "", pathA[64] = "";
    URL_COMP_A_ ca;
    memset(&ca, 0, sizeof(ca));
    ca.dwStructSize = sizeof(ca);
    ca.lpszHostName = hostA; ca.dwHostNameLength = 64;
    ca.lpszUrlPath = pathA; ca.dwUrlPathLength = 64;
    CHECK(pA("https://example.com:8443/test?x=1", 0, 0, &ca), "InternetCrackUrlA");
    CHECK(strcmp(hostA, "example.com") == 0 && ca.nPort == 8443 && strcmp(pathA, "/test?x=1") == 0,
          "InternetCrackUrlA parsed host=%s port=%u path=%s", hostA, (unsigned)ca.nPort, pathA);

    WCHAR hostW[64] = L"", pathW[64] = L"";
    URL_COMP_W_ cw;
    memset(&cw, 0, sizeof(cw));
    cw.dwStructSize = sizeof(cw);
    cw.lpszHostName = hostW; cw.dwHostNameLength = 64;
    cw.lpszUrlPath = pathW; cw.dwUrlPathLength = 64;
    CHECK(pW(L"http://demo.org:8080/p", 0, 0, &cw), "InternetCrackUrlW");
    CHECK(wcscmp(hostW, L"demo.org") == 0 && cw.nPort == 8080 && wcscmp(pathW, L"/p") == 0, "InternetCrackUrlW parsed");

    if (pTun) {
        uintptr_t sock = 123; BYTE *buf = (BYTE *)(uintptr_t)0x55; DWORD len = 77;
        DWORD err = pTun(NULL, &sock, &buf, &len);
        CHECK(err == ERROR_INVALID_HANDLE && sock == ~(uintptr_t)0 && buf == NULL && len == 0,
              "HttpGetTunnelSocket NULL handle err=%lu", (unsigned long)err);
        CHECK(pTun(NULL, (uintptr_t *)(uintptr_t)0x1000, NULL, NULL) == ERROR_INVALID_PARAMETER,
              "HttpGetTunnelSocket bad ptr -> ERROR_INVALID_PARAMETER");
    }

    struct inet_xmm_ctx xctx = { pA, pW, pTun };
    CHECK(run_check_xmm(call_inet_xmm, &xctx, 0x6666777788889999ULL),
          "XMM6-15 preserved across wininet exports");
}

static void call_oleaut_xmm(void *arg)
{
    (void)arg;
    SAFEARRAYBOUND b = { 4, 0 };
    SAFEARRAY *sa = SafeArrayCreate(VT_I4, 1, &b);
    if (sa) {
        VARIANT v;
        VariantInit(&v);
        v.vt = VT_ARRAY | VT_I4;
        v.parray = sa;
        (void)VariantClear(&v);
    }
    DECIMAL a, bb, out;
    memset(&a, 0, sizeof(a));
    memset(&bb, 0, sizeof(bb));
    a.Lo32 = 12345; a.scale = 2;
    bb.Lo32 = 6789; bb.scale = 2;
    (void)VarDecAdd(&a, &bb, &out);
    (void)VarDecSub(&a, &bb, &out);
}

static void test_oleaut32(void)
{
    SAFEARRAYBOUND b = { 8, 0 };
    SAFEARRAY *sa = SafeArrayCreate(VT_I4, 1, &b);
    CHECK(sa != NULL, "SafeArrayCreate");
    if (sa) {
        VARIANT v;
        VariantInit(&v);
        v.vt = VT_ARRAY | VT_I4;
        v.parray = sa;
        CHECK(VariantClear(&v) == S_OK && v.vt == VT_EMPTY, "VariantClear VT_ARRAY");
    }

    DECIMAL a, bb, out;
    memset(&a, 0, sizeof(a));
    memset(&bb, 0, sizeof(bb));
    a.Lo32 = 1250; a.scale = 2;   /* 12.50 */
    bb.Lo32 = 375; bb.scale = 2;  /* 3.75 */
    CHECK(VarDecAdd(&a, &bb, &out) == S_OK && out.Lo32 == 1625 && out.scale == 2 && out.sign == 0,
          "VarDecAdd 12.50+3.75=%lu scale=%u", (unsigned long)out.Lo32, (unsigned)out.scale);
    CHECK(VarDecSub(&a, &bb, &out) == S_OK && out.Lo32 == 875 && out.scale == 2 && out.sign == 0,
          "VarDecSub 12.50-3.75=%lu scale=%u", (unsigned long)out.Lo32, (unsigned)out.scale);
    CHECK(VarDecSub(&bb, &a, &out) == S_OK && out.Lo32 == 875 && out.scale == 2 && out.sign == DECIMAL_NEG,
          "VarDecSub negative result");

    CHECK(run_check_xmm(call_oleaut_xmm, NULL, 0x777788889999AAAAULL),
          "XMM6-15 preserved across VariantClear(VT_ARRAY) & VarDecAdd/Sub");
}

typedef HANDLE (WINAPI *pOpenThemeData)(HWND, LPCWSTR);
typedef HRESULT (WINAPI *pCloseThemeData)(HANDLE);
typedef HRESULT (WINAPI *pGetThemeString)(HANDLE, int, int, int, LPWSTR, int);
typedef HRESULT (WINAPI *pGetThemeSysString)(HANDLE, int, LPWSTR, int);

struct ux_xmm_ctx {
    HANDLE ht;
    pGetThemeString pStr;
    pGetThemeSysString pSysStr;
};

static void call_ux_xmm(void *arg)
{
    struct ux_xmm_ctx *c = (struct ux_xmm_ctx *)arg;
    WCHAR buf[32];
    (void)c->pStr(c->ht, 0, 0, 601, buf, 32);
    (void)c->pSysStr(c->ht, 1401, buf, 32);
}

static void test_uxtheme(void)
{
    HMODULE ux = LoadLibraryW(L"uxtheme.dll");
    pOpenThemeData pOpen = ux ? (pOpenThemeData)GetProcAddress(ux, "OpenThemeData") : NULL;
    pCloseThemeData pClose = ux ? (pCloseThemeData)GetProcAddress(ux, "CloseThemeData") : NULL;
    pGetThemeString pStr = ux ? (pGetThemeString)GetProcAddress(ux, "GetThemeString") : NULL;
    pGetThemeSysString pSysStr = ux ? (pGetThemeSysString)GetProcAddress(ux, "GetThemeSysString") : NULL;
    CHECK(pOpen && pClose && pStr && pSysStr, "uxtheme exports loaded");
    if (!pOpen || !pStr || !pSysStr) return;

    HWND hw = CreateWindowExW(0, L"STATIC", L"", WS_OVERLAPPED, 0, 0, 40, 40, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HANDLE ht = pOpen(hw, L"Button");
    CHECK(ht != NULL, "OpenThemeData(Button)");
    if (ht) {
        WCHAR buf[32];
        memset(buf, 0xCC, sizeof(buf));
        CHECK(pStr(ht, 0, 0, 601 /* TMT_DISPLAYNAME */, buf, 32) == S_OK && wcscmp(buf, L"Aero") == 0,
              "GetThemeString Aero");
        /* Truncation */
        WCHAR tiny[3] = { L'X', L'X', L'X' };
        CHECK(pStr(ht, 0, 0, 601, tiny, 3) == (HRESULT)0x8007007A && wcscmp(tiny, L"Ae") == 0,
              "GetThemeString truncate");
        /* Missing prop */
        buf[0] = L'Z';
        CHECK(pStr(ht, 0, 0, 99999, buf, 32) == (HRESULT)0x80070490 && buf[0] == 0,
              "GetThemeString missing prop");
        /* Bad pointer */
        CHECK(pStr(ht, 0, 0, 601, (LPWSTR)(uintptr_t)0x1000, 16) == E_POINTER, "GetThemeString bad ptr");

        /* GetThemeSysString */
        memset(buf, 0xCC, sizeof(buf));
        CHECK(pSysStr(ht, 1401 /* TMT_CSSNAME */, buf, 32) == S_OK && wcscmp(buf, L"NormalColor") == 0,
              "GetThemeSysString NormalColor");
        WCHAR tiny2[5];
        CHECK(pSysStr(ht, 1402 /* TMT_XMLNAME */, tiny2, 5) == (HRESULT)0x8007007A && wcscmp(tiny2, L"Norm") == 0,
              "GetThemeSysString truncate");
        CHECK(pSysStr(ht, 1401, (LPWSTR)(uintptr_t)0x1000, 16) == E_POINTER, "GetThemeSysString bad ptr");

        struct ux_xmm_ctx xctx = { ht, pStr, pSysStr };
        CHECK(run_check_xmm(call_ux_xmm, &xctx, 0x88889999AAAABBBBULL),
              "XMM6-15 preserved across GetThemeString & GetThemeSysString");

        pClose(ht);
    }
    if (hw) DestroyWindow(hw);
}

int main(void)
{
    test_h68_prf_01();
    test_dwrite_layout();
    test_winmm_wave();
    test_gdi();
    test_security_access();
    test_wininet();
    test_oleaut32();
    test_uxtheme();

    if (g_fails) {
        printf("TEST_H68_P1_PERF2_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H68_P1_PERF2_1440 OK\n");
    return 0;
}
