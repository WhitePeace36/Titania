/*
 * Hunt 66 Perf Wave 1 (H66-PRF-01, H66-PRF-03, H66-PRF-04) regression test:
 *   1. H66-PRF-01: CallWindowProcW / CallWindowProcA fast (non-translated, non-handle) &
 *                  slow (translated WM_SETTEXT/WM_GETTEXT/WM_CHAR + cross-kind proc handle + NULL/invalid handle) paths.
 *   2. H66-PRF-03: d2d::pin_release fast path (outside factory lock) & deferred slow path (inside ID2D1Multithread::Enter);
 *                  tt_object_new TLS freelist hit + inline zeroing + global freelist refill + multi-threaded burst.
 *   3. H66-PRF-04: DComp HoldState bounded freelist across Commit() bursts (single + concurrent threads);
 *                  NtQueueApcThread / NtQueueApcThreadEx / NtQueueApcThreadEx2 apc3 bounded freelist (>64 burst + reuse +
 *                  reserve object + drop on unalerted thread exit + error fast paths).
 *   All hot paths also verify x86_64 XMM6-15 callee-saved register preservation.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

typedef LONG NTSTATUS;
#define NT_SUCCESS_L(s) ((NTSTATUS)(s) >= 0)
#define STATUS_SUCCESS_L            ((NTSTATUS)0x00000000)
#define STATUS_ALERTED_L            ((NTSTATUS)0x00000101)
#define STATUS_UNSUCCESSFUL_L       ((NTSTATUS)0xC0000001)
#define STATUS_INVALID_HANDLE_L     ((NTSTATUS)0xC0000008)
#define STATUS_INVALID_PARAMETER_L  ((NTSTATUS)0xC000000D)
#define STATUS_OBJECT_TYPE_MISMATCH_L ((NTSTATUS)0xC0000024)
#define STATUS_INVALID_PARAMETER_2_L  ((NTSTATUS)0xC00000F0)

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static void *vt_slot(void *obj, int slot) { return (*(void ***)obj)[slot]; }
static ULONG com_rel(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 2))(p) : 0; }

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
        "sub $32, %%rsp\n\t"
        "mov %1, %%rcx\n\t"
        "call *%0\n\t"
        "add $32, %%rsp\n\t"
        "movdqu %%xmm6,    0(%3)\n\t"
        "movdqu %%xmm7,   16(%3)\n\t"
        "movdqu %%xmm8,   32(%3)\n\t"
        "movdqu %%xmm9,   48(%3)\n\t"
        "movdqu %%xmm10,  64(%3)\n\t"
        "movdqu %%xmm11,  80(%3)\n\t"
        "movdqu %%xmm12,  96(%3)\n\t"
        "movdqu %%xmm13, 112(%3)\n\t"
        "movdqu %%xmm14, 128(%3)\n\t"
        "movdqu %%xmm15, 144(%3)\n\t"
        : "+r"(fp), "+r"(cp), "+r"(wp), "+r"(gp)
        :
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "memory",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    for (int i = 0; i < 10; i++)
        if (got[2 * i] != want[0] || got[2 * i + 1] != want[1]) return 0;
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

/* ---------------- 1. H66-PRF-01: CallWindowProcW / CallWindowProcA ---------------- */
static WCHAR g_last_wtext[64];
static char g_last_atext[64];
static int g_w_calls, g_a_calls;

static LRESULT CALLBACK w_test_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    g_w_calls++;
    if (m == WM_USER + 11) return (LRESULT)(w * 3 + (WPARAM)l);
    if (m == WM_SETTEXT && l) {
        wcsncpy(g_last_wtext, (const WCHAR *)l, 63);
        g_last_wtext[63] = 0;
        return 1;
    }
    return DefWindowProcW(h, m, w, l);
}

static LRESULT CALLBACK a_test_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    g_a_calls++;
    if (m == WM_USER + 12) return (LRESULT)(w * 5 + (WPARAM)l);
    if (m == WM_SETTEXT && l) {
        strncpy(g_last_atext, (const char *)l, 63);
        g_last_atext[63] = 0;
        return 1;
    }
    return DefWindowProcA(h, m, w, l);
}

typedef struct CallProcXmmCtx {
    WNDPROC wp, ap, whandle;
    HWND hw, ha;
    LRESULT r1, r2, r3, r4, r5, r6, r7;
} CallProcXmmCtx;

static void call_proc_xmm(void *p)
{
    CallProcXmmCtx *c = (CallProcXmmCtx *)p;
    c->r1 = CallWindowProcW(NULL, c->hw, WM_USER + 11, 1, 2);
    c->r2 = CallWindowProcA(NULL, c->ha, WM_SETTEXT, 0, (LPARAM)"ignored");
    c->r3 = CallWindowProcW(c->wp, c->hw, WM_USER + 11, 10, 7);
    c->r4 = CallWindowProcA(c->ap, c->ha, WM_USER + 12, 6, 4);
    c->r5 = CallWindowProcW(c->wp, NULL, WM_USER + 11, 20, 1);
    c->r6 = CallWindowProcA(c->whandle, c->hw, WM_SETTEXT, 0, (LPARAM)"HelloH66");
    c->r7 = CallWindowProcW((WNDPROC)(uintptr_t)0xFFFFDEADu, c->hw, WM_USER + 11, 1, 1);
}

static void test_call_window_proc(void)
{
    WNDCLASSW wcw;
    memset(&wcw, 0, sizeof wcw);
    wcw.lpfnWndProc = w_test_proc;
    wcw.hInstance = GetModuleHandleW(NULL);
    wcw.lpszClassName = L"H66PerfClsW";
    CHECK(RegisterClassW(&wcw) != 0, "RegisterClassW");

    WNDCLASSA wca;
    memset(&wca, 0, sizeof wca);
    wca.lpfnWndProc = a_test_proc;
    wca.hInstance = GetModuleHandleA(NULL);
    wca.lpszClassName = "H66PerfClsA";
    CHECK(RegisterClassA(&wca) != 0, "RegisterClassA");

    HWND hw = CreateWindowExW(0, L"H66PerfClsW", L"W", WS_OVERLAPPED, 0, 0, 64, 64, NULL, NULL, wcw.hInstance, NULL);
    HWND ha = CreateWindowExA(0, "H66PerfClsA", "A", WS_OVERLAPPED, 0, 0, 64, 64, NULL, NULL, wca.hInstance, NULL);
    CHECK(hw != NULL && ha != NULL, "CreateWindowExW/A");
    if (!hw || !ha) return;

    WNDPROC whandle = (WNDPROC)GetWindowLongPtrA(hw, GWLP_WNDPROC);
    CHECK(((uintptr_t)whandle >> 16) == 0xFFFF, "GetWindowLongPtrA on W window yields proc handle (%p)", (void *)whandle);

    CallProcXmmCtx xc;
    memset(&xc, 0, sizeof xc);
    xc.wp = w_test_proc;
    xc.ap = a_test_proc;
    xc.whandle = whandle;
    xc.hw = hw;
    xc.ha = ha;
    CHECK(run_check_xmm(call_proc_xmm, &xc, 0x6601C411ULL), "CallWindowProcW/A XMM6-15 preserved");
    CHECK(xc.r1 == 0 && xc.r2 == 0, "NULL WNDPROC returns 0 (%ld, %ld)", (long)xc.r1, (long)xc.r2);
    CHECK(xc.r3 == 37, "CallWindowProcW fast path r3=%ld", (long)xc.r3);
    CHECK(xc.r4 == 34, "CallWindowProcA fast path r4=%ld", (long)xc.r4);
    CHECK(xc.r5 == 61, "CallWindowProcW NULL hwnd fast path r5=%ld", (long)xc.r5);
    CHECK(xc.r6 == 1 && wcscmp(g_last_wtext, L"HelloH66") == 0, "CallWindowProcA->W handle translate WM_SETTEXT");
    CHECK(xc.r7 == 0, "invalid proc handle returns 0 (%ld)", (long)xc.r7);

    /* Burst non-translated fast path */
    for (int i = 0; i < 500; i++) {
        LRESULT rw = CallWindowProcW(w_test_proc, hw, WM_USER + 11, (WPARAM)i, 3);
        LRESULT ra = CallWindowProcA(a_test_proc, ha, WM_USER + 12, (WPARAM)i, 2);
        if (rw != (LRESULT)(i * 3 + 3) || ra != (LRESULT)(i * 5 + 2)) {
            CHECK(0, "burst mismatch at %d", i);
            break;
        }
    }

    /* Cross-kind A->W proc handle fast non-translated message */
    CHECK(CallWindowProcA(whandle, hw, WM_USER + 11, 9, 2) == 29, "proc handle non-xlate msg");

    DestroyWindow(ha);
    DestroyWindow(hw);
}

/* ---------------- 2. H66-PRF-03a: d2d::pin_release fast & deferred paths ---------------- */
static const GUID IID_ID2D1Factory1_    = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID IID_ID2D1Multithread_ = { 0x31e6e7bc, 0xe0ff, 0x4d46, { 0x8c, 0x64, 0xa0, 0xa8, 0xc4, 0x1c, 0x15, 0xd3 } };
typedef HRESULT (WINAPI *pfn_D2D1CreateFactory)(UINT32, const GUID *, const void *, void **);
typedef struct D2D1_RECT_F_ { float left, top, right, bottom; } D2D1_RECT_F_;

typedef struct D2DXmmCtx {
    void *g1, *g2, *mt;
    UINT32 rel_fast, rel_locked;
} D2DXmmCtx;

static void d2d_pin_release_xmm(void *p)
{
    D2DXmmCtx *c = (D2DXmmCtx *)p;
    HRESULT (WINAPI *cmp_geom)(void *, void *, const void *, float, UINT32 *) =
        (HRESULT (WINAPI *)(void *, void *, const void *, float, UINT32 *))vt_slot(c->g1, 8);
    void (WINAPI *mt_enter)(void *) = (void (WINAPI *)(void *))vt_slot(c->mt, 4);
    void (WINAPI *mt_leave)(void *) = (void (WINAPI *)(void *))vt_slot(c->mt, 5);
    /* Fast path: t_flock_factory == nullptr (outside MT lock) */
    for (int i = 0; i < 64; i++)
        cmp_geom(c->g1, c->g2, NULL, 0.25f, &c->rel_fast);
    /* Deferred slow path: t_flock_factory != nullptr (inside MT lock) */
    mt_enter(c->mt);
    for (int i = 0; i < 32; i++)
        cmp_geom(c->g1, c->g2, NULL, 0.25f, &c->rel_locked);
    mt_leave(c->mt);
}

static void test_d2d_pin_release(void)
{
    HMODULE d2d = LoadLibraryA("d2d1.dll");
    CHECK(d2d != NULL, "LoadLibrary(d2d1.dll)");
    if (!d2d) return;
    pfn_D2D1CreateFactory fn = (pfn_D2D1CreateFactory)GetProcAddress(d2d, "D2D1CreateFactory");
    CHECK(fn != NULL, "GetProcAddress(D2D1CreateFactory)");
    if (!fn) return;
    void *fac = NULL;
    HRESULT hr = fn(1 /* MULTI_THREADED */, &IID_ID2D1Factory1_, NULL, &fac);
    CHECK(hr == S_OK && fac, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;
    void *mt = NULL;
    hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(fac, 0))(fac, &IID_ID2D1Multithread_, &mt);
    CHECK(hr == S_OK && mt, "QI ID2D1Multithread hr=%#lx", (unsigned long)hr);
    HRESULT (WINAPI *create_rect)(void *, const D2D1_RECT_F_ *, void **) =
        (HRESULT (WINAPI *)(void *, const D2D1_RECT_F_ *, void **))vt_slot(fac, 5);
    D2D1_RECT_F_ r1 = { 0.f, 0.f, 20.f, 20.f }, r2 = { 4.f, 4.f, 12.f, 12.f };
    D2DXmmCtx xc;
    memset(&xc, 0, sizeof xc);
    xc.mt = mt;
    CHECK(create_rect(fac, &r1, &xc.g1) == S_OK && create_rect(fac, &r2, &xc.g2) == S_OK, "CreateRectangleGeometry");
    if (xc.g1 && xc.g2 && xc.mt) {
        CHECK(run_check_xmm(d2d_pin_release_xmm, &xc, 0x6603D2D1ULL), "d2d::pin_release fast+deferred XMM6-15 preserved");
        CHECK(xc.rel_fast == 3 && xc.rel_locked == 3, "CompareWithGeometry rel=(%u,%u)", xc.rel_fast, xc.rel_locked);
    }
    com_rel(xc.g2);
    com_rel(xc.g1);
    com_rel(mt);
    com_rel(fac);
}

/* ---------------- 3. H66-PRF-03b: tt_object_new burst + clean zeroing ---------------- */
typedef struct ObjXmmCtx {
    int ok;
} ObjXmmCtx;

static void obj_burst_xmm(void *p)
{
    ObjXmmCtx *c = (ObjXmmCtx *)p;
    c->ok = 1;
    /* Burst create/close to populate TLS freelist, then verify recycled objects are cleanly zeroed. */
    HANDLE batch[40];
    for (int i = 0; i < 40; i++) {
        batch[i] = CreateEventW(NULL, TRUE, TRUE, NULL);
        if (!batch[i]) { c->ok = 0; return; }
    }
    for (int i = 0; i < 40; i++) CloseHandle(batch[i]); /* fills TLS (16) and flushes rest to global */

    /* Reallocate from TLS freelist (fast path) and global freelist (slow refill) and check zeroed state! */
    for (int i = 0; i < 64; i++) {
        HANDLE h = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!h || WaitForSingleObject(h, 0) != WAIT_TIMEOUT) { c->ok = 0; if (h) CloseHandle(h); return; }
        SetEvent(h);
        if (WaitForSingleObject(h, 0) != WAIT_OBJECT_0) { c->ok = 0; CloseHandle(h); return; }
        CloseHandle(h);
    }
}

static DWORD WINAPI obj_mt_worker(LPVOID arg)
{
    (void)arg;
    for (int round = 0; round < 32; round++) {
        HANDLE hs[24];
        for (int i = 0; i < 24; i++) {
            hs[i] = CreateEventW(NULL, TRUE, (i & 1) ? TRUE : FALSE, NULL);
            if (!hs[i]) return 1;
            DWORD w = WaitForSingleObject(hs[i], 0);
            if (w != ((i & 1) ? WAIT_OBJECT_0 : WAIT_TIMEOUT)) return 2;
        }
        for (int i = 0; i < 24; i++) CloseHandle(hs[i]);
    }
    return 0;
}

static void test_object_new_burst(void)
{
    /* Named event recycled -> unnamed event must not retain stale name/name_released */
    HANDLE hn = CreateEventW(NULL, TRUE, TRUE, L"Local\\H66PerfNamedEvt");
    CHECK(hn != NULL, "CreateEventW named");
    CloseHandle(hn);
    HANDLE hu = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(hu != NULL && WaitForSingleObject(hu, 0) == WAIT_TIMEOUT, "recycled event clean");
    CloseHandle(hu);

    ObjXmmCtx xc = { 0 };
    CHECK(run_check_xmm(obj_burst_xmm, &xc, 0x66030B10ULL), "tt_object_new burst XMM6-15 preserved");
    CHECK(xc.ok == 1, "tt_object_new burst state clean");

    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, obj_mt_worker, NULL, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 10000);
    for (int i = 0; i < 4; i++) {
        DWORD ec = 99;
        GetExitCodeThread(th[i], &ec);
        CHECK(ec == 0, "obj_mt_worker %d exit=%lu", i, (unsigned long)ec);
        CloseHandle(th[i]);
    }
}

/* ---------------- 4. H66-PRF-04a: DComp HoldState freelist (show_targets / Commit) ---------------- */
static const GUID IID_IDCompositionDevice_ = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };
typedef HRESULT (WINAPI *pfn_DCompositionCreateDevice)(void *, const GUID *, void **);

typedef struct DCompCommitCtx {
    void *dev;
    int iters;
    int ok;
} DCompCommitCtx;

static DWORD WINAPI dcomp_commit_worker(LPVOID arg)
{
    DCompCommitCtx *c = (DCompCommitCtx *)arg;
    HRESULT (WINAPI *commit)(void *) = (HRESULT (WINAPI *)(void *))vt_slot(c->dev, 3);
    c->ok = 1;
    for (int i = 0; i < c->iters; i++) {
        if (commit(c->dev) != S_OK) { c->ok = 0; break; }
    }
    return 0;
}

static void test_dcomp_hold_state_pool(void)
{
    HMODULE dcomp = LoadLibraryA("dcomp.dll");
    CHECK(dcomp != NULL, "LoadLibrary(dcomp.dll)");
    if (!dcomp) return;
    pfn_DCompositionCreateDevice fn = (pfn_DCompositionCreateDevice)GetProcAddress(dcomp, "DCompositionCreateDevice");
    CHECK(fn != NULL, "GetProcAddress(DCompositionCreateDevice)");
    if (!fn) return;

    HWND hwnd = CreateWindowExA(0, "STATIC", "H66DComp", WS_OVERLAPPED, 0, 0, 64, 64, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(hwnd != NULL, "CreateWindowExA for dcomp");
    if (!hwnd) return;

    void *dev = NULL, *target = NULL, *vis = NULL;
    HRESULT hr = fn(NULL, &IID_IDCompositionDevice_, &dev);
    CHECK(hr == S_OK && dev, "DCompositionCreateDevice hr=%#lx", (unsigned long)hr);
    if (dev) {
        HRESULT (WINAPI *commit)(void *) = (HRESULT (WINAPI *)(void *))vt_slot(dev, 3);
        HRESULT (WINAPI *create_target)(void *, HWND, BOOL, void **) =
            (HRESULT (WINAPI *)(void *, HWND, BOOL, void **))vt_slot(dev, 6);
        HRESULT (WINAPI *create_vis)(void *, void **) =
            (HRESULT (WINAPI *)(void *, void **))vt_slot(dev, 7);
        CHECK(create_target(dev, hwnd, TRUE, &target) == S_OK && target, "CreateTargetForHwnd");
        CHECK(create_vis(dev, &vis) == S_OK && vis, "CreateVisual");
        if (target && vis) {
            HRESULT (WINAPI *set_root)(void *, void *) = (HRESULT (WINAPI *)(void *, void *))vt_slot(target, 3);
            CHECK(set_root(target, vis) == S_OK, "SetRoot");
            /* Repeated Commit() exercises show_targets() -> HoldState alloc/free reuse */
            for (int i = 0; i < 64; i++)
                CHECK(commit(dev) == S_OK, "DComp Commit #%d", i);

            /* Concurrent Commit() across 2 threads */
            DCompCommitCtx c1 = { dev, 40, 0 }, c2 = { dev, 40, 0 };
            HANDLE th[2] = {
                CreateThread(NULL, 0, dcomp_commit_worker, &c1, 0, NULL),
                CreateThread(NULL, 0, dcomp_commit_worker, &c2, 0, NULL)
            };
            WaitForMultipleObjects(2, th, TRUE, 10000);
            CloseHandle(th[0]);
            CloseHandle(th[1]);
            CHECK(c1.ok == 1 && c2.ok == 1, "concurrent DComp Commit");
        }
        com_rel(vis);
        com_rel(target);
        com_rel(dev);
    }
    DestroyWindow(hwnd);
}

/* ---------------- 5. H66-PRF-04b: NtQueueApcThread* apc3 pool + 0-spill ---------------- */
typedef NTSTATUS (WINAPI *pfn_NtQueueApcThread)(HANDLE, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR);
typedef NTSTATUS (WINAPI *pfn_NtQueueApcThreadEx)(HANDLE, HANDLE, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR);
typedef NTSTATUS (WINAPI *pfn_NtQueueApcThreadEx2)(HANDLE, HANDLE, ULONG, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR);
typedef NTSTATUS (WINAPI *pfn_NtAllocateReserveObject)(HANDLE *, void *, ULONG);
typedef NTSTATUS (WINAPI *pfn_NtTestAlert)(void);

static volatile LONG g_apc_count;
static volatile ULONG_PTR g_apc_xor;

static void WINAPI test_apc_fn(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3)
{
    InterlockedIncrement(&g_apc_count);
    g_apc_xor ^= (a1 ^ (a2 << 3) ^ (a3 << 7));
}

typedef struct ApcCbd {
    ULONG_PTR Parameter;
    CONTEXT *ContextRecord;
    ULONG_PTR Reserved0, Reserved1;
} ApcCbd;

static volatile LONG g_cbd_ok;
static void WINAPI test_apc_cbd_fn(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3)
{
    ApcCbd *cbd = (ApcCbd *)a2;
    if (a1 == 0x1111 && cbd && cbd->Parameter == 0x2222 && cbd->ContextRecord != NULL && a3 == 0x3333)
        InterlockedIncrement(&g_cbd_ok);
}

typedef struct ApcXmmCtx {
    pfn_NtQueueApcThread q0;
    pfn_NtQueueApcThreadEx q1;
    pfn_NtQueueApcThreadEx2 q2;
    HANDLE self;
    HANDLE reserve;
    NTSTATUS st_bad_h, st_null_fn, st_bad_fl, st_q0, st_q1, st_q1_busy, st_q2;
} ApcXmmCtx;

static void apc_queue_xmm(void *p)
{
    ApcXmmCtx *c = (ApcXmmCtx *)p;
    c->st_bad_h = c->q0((HANDLE)(uintptr_t)0xDEADBEE0u, (void *)test_apc_fn, 1, 2, 3);
    c->st_null_fn = c->q0(c->self, NULL, 0, 0, 0);
    c->st_bad_fl = c->q2(c->self, NULL, 0x2u, (void *)test_apc_fn, 1, 2, 3);
    c->st_q0 = c->q0(c->self, (void *)test_apc_fn, 10, 20, 30);
    c->st_q1 = c->q1(c->self, c->reserve, (void *)test_apc_fn, 40, 50, 60);
    c->st_q1_busy = c->q1(c->self, c->reserve, (void *)test_apc_fn, 1, 2, 3);
    c->st_q2 = c->q2(c->self, NULL, 0x00010000u, (void *)test_apc_cbd_fn, 0x1111, 0x2222, 0x3333);
}

static DWORD WINAPI unalerted_exit_thread(LPVOID arg)
{
    HANDLE ev = (HANDLE)arg;
    WaitForSingleObject(ev, 5000); /* non-alertable wait -> queued APCs dropped via apc3_drop on exit */
    return 0;
}

static void test_nt_queue_apc_pool(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pfn_NtQueueApcThread q0 = (pfn_NtQueueApcThread)GetProcAddress(ntdll, "NtQueueApcThread");
    pfn_NtQueueApcThreadEx q1 = (pfn_NtQueueApcThreadEx)GetProcAddress(ntdll, "NtQueueApcThreadEx");
    pfn_NtQueueApcThreadEx2 q2 = (pfn_NtQueueApcThreadEx2)GetProcAddress(ntdll, "NtQueueApcThreadEx2");
    pfn_NtAllocateReserveObject alloc_res = (pfn_NtAllocateReserveObject)GetProcAddress(ntdll, "NtAllocateReserveObject");
    pfn_NtTestAlert test_alert = (pfn_NtTestAlert)GetProcAddress(ntdll, "NtTestAlert");
    CHECK(q0 && q1 && q2 && alloc_res && test_alert, "resolve ntdll APC APIs");
    if (!q0 || !q1 || !q2 || !alloc_res || !test_alert) return;

    HANDLE reserve = NULL;
    NTSTATUS st = alloc_res(&reserve, NULL, 0 /* MemoryReserveObjectTypeUserApc */);
    CHECK(st == STATUS_SUCCESS_L && reserve, "NtAllocateReserveObject st=%#lx", (unsigned long)st);

    g_apc_count = 0;
    g_apc_xor = 0;
    g_cbd_ok = 0;
    ApcXmmCtx xc;
    memset(&xc, 0, sizeof xc);
    xc.q0 = q0; xc.q1 = q1; xc.q2 = q2;
    xc.self = GetCurrentThread();
    xc.reserve = reserve;
    CHECK(run_check_xmm(apc_queue_xmm, &xc, 0x6604A9C0ULL), "NtQueueApcThread* XMM6-15 preserved");
    CHECK(xc.st_bad_h == STATUS_INVALID_HANDLE_L, "bad handle st=%#lx", (unsigned long)xc.st_bad_h);
    CHECK(xc.st_null_fn == STATUS_SUCCESS_L, "NULL fn st=%#lx", (unsigned long)xc.st_null_fn);
    CHECK(xc.st_bad_fl == STATUS_INVALID_PARAMETER_L, "bad flags st=%#lx", (unsigned long)xc.st_bad_fl);
    CHECK(xc.st_q0 == STATUS_SUCCESS_L && xc.st_q1 == STATUS_SUCCESS_L && xc.st_q2 == STATUS_SUCCESS_L,
          "queue q0/q1/q2 st=(%#lx,%#lx,%#lx)", (unsigned long)xc.st_q0, (unsigned long)xc.st_q1, (unsigned long)xc.st_q2);
    CHECK(xc.st_q1_busy == STATUS_INVALID_PARAMETER_2_L, "busy reserve st=%#lx", (unsigned long)xc.st_q1_busy);

    test_alert();
    ULONG_PTR expect_xor = (10u ^ (20u << 3) ^ (30u << 7)) ^ (40u ^ (50u << 3) ^ (60u << 7));
    CHECK(g_apc_count == 2 && g_apc_xor == expect_xor && g_cbd_ok == 1,
          "initial APC drain count=%ld xor=%#lx cbd=%ld", (long)g_apc_count, (unsigned long)g_apc_xor, (long)g_cbd_ok);

    /* Burst > 64 (APC3_POOL_CAP) to exercise pool overflow free + subsequent pool reuse */
    for (int round = 0; round < 3; round++) {
        g_apc_count = 0;
        g_apc_xor = 0;
        ULONG_PTR want_x = 0;
        for (int i = 0; i < 100; i++) {
            ULONG_PTR a1 = (ULONG_PTR)(round * 1000 + i + 1);
            ULONG_PTR a2 = (ULONG_PTR)(i * 7 + 3);
            ULONG_PTR a3 = (ULONG_PTR)(i * 11 + 5);
            want_x ^= (a1 ^ (a2 << 3) ^ (a3 << 7));
            NTSTATUS qst = (i & 1)
                ? q0(GetCurrentThread(), (void *)test_apc_fn, a1, a2, a3)
                : q2(GetCurrentThread(), NULL, 0, (void *)test_apc_fn, a1, a2, a3);
            if (qst != STATUS_SUCCESS_L) { CHECK(0, "burst queue fail r=%d i=%d st=%#lx", round, i, (unsigned long)qst); break; }
        }
        SleepEx(0, TRUE);
        CHECK(g_apc_count == 100 && g_apc_xor == want_x, "burst round %d count=%ld", round, (long)g_apc_count);
    }

#ifdef __x86_64__
    /* Special user APC on x86_64 (flag=1) via NtQueueApcThreadEx2 */
    g_apc_count = 0;
    st = q2(GetCurrentThread(), NULL, 1u, (void *)test_apc_fn, 7, 8, 9);
    CHECK(st == STATUS_SUCCESS_L && g_apc_count == 1, "x64 special APC st=%#lx count=%ld", (unsigned long)st, (long)g_apc_count);
#endif

    /* Drop path (apc3_drop) when target thread exits without alerting, releasing reserve object */
    HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, unalerted_exit_thread, go, 0, NULL);
    CHECK(go && th, "CreateThread for apc3_drop");
    if (go && th) {
        st = q1(th, reserve, (void *)test_apc_fn, 1, 2, 3);
        CHECK(st == STATUS_SUCCESS_L, "queue reserve APC to unalerted thread st=%#lx", (unsigned long)st);
        for (int i = 0; i < 8; i++)
            CHECK(q0(th, (void *)test_apc_fn, (ULONG_PTR)i, 0, 0) == STATUS_SUCCESS_L, "queue drop APC #%d", i);
        SetEvent(go);
        WaitForSingleObject(th, 5000);
        /* Finished thread returns STATUS_UNSUCCESSFUL and reserve is no longer busy */
        CHECK(q0(th, (void *)test_apc_fn, 1, 2, 3) == STATUS_UNSUCCESSFUL_L, "ended thread returns STATUS_UNSUCCESSFUL");
        g_apc_count = 0;
        CHECK(q1(GetCurrentThread(), reserve, (void *)test_apc_fn, 1, 2, 3) == STATUS_SUCCESS_L,
              "reserve reusable after apc3_drop");
        test_alert();
        CHECK(g_apc_count == 1, "reused reserve APC ran");
        CloseHandle(th);
    }
    if (go) CloseHandle(go);
    if (reserve) CloseHandle(reserve);
}

int main(void)
{
    test_call_window_proc();
    test_d2d_pin_release();
    test_object_new_burst();
    test_dcomp_hold_state_pool();
    test_nt_queue_apc_pool();
    if (g_fails) {
        printf("TEST_H66_P1_PERF1_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H66_P1_PERF1_1440 OK\n");
    return 0;
}
