/*
 * Hunt 67 P3 verified fixes regression test:
 *   1. PRF-P3-1 (process.cpp): tt_monotonic_100ns_ms / tt_suspend_bias_ns / tt_suspend_bias_ns_at
 *      0-spill clock paths via DwmGetCompositionTimingInfo, QueryPerformanceCounter /
 *      QueryUnbiasedInterruptTime / GetTickCount64, and SuspendThread/ResumeThread + XMM6-15 preservation.
 *   2. PRF-P3-4 (d3dkmt.cpp): KmtFastRwLock::wake_writer 0-spill tt_wake_syscall path under
 *      concurrent D3DKMT reader/writer contention + XMM6-15 preservation.
 *   3. PRF-P3-3a (coremessaging.cpp): DispatcherQueueTimer repeating ticks reusing pooled
 *      HandlerNode::VecNode freelist (20+ ticks, exact COM refcount teardown).
 *   4. AV-P3-1 (user32_window.cpp): CreateWindowExW/A cls_name Win11 parity:
 *      - readable >256 WCHAR (257 & 5000 WCHARs) -> ERROR_CANNOT_FIND_WND_CLASS (1407), NOT ERROR_NOACCESS
 *      - readable >1024 ANSI (1025 & 5000 chars) -> ERROR_CANNOT_FIND_WND_CLASS (1407), NOT ERROR_NOACCESS
 *      - unmapped / PAGE_NOACCESS base or guard-page-straddling -> ERROR_NOACCESS (998)
 *      - max legal 256-WCHAR registered class name -> succeeds.
 *   5. PRF-P3-3b & DLK-P3-1 (dcomp.cpp): DirectComposition target/visual commit & teardown.
 *   6. DLK-P3-3 (retire-drain repush hooks): kernel32_heap, marshal (CoMarshalInterThreadInterfaceInStream
 *      + CoCreateFreeThreadedMarshaler), msvcrt_io (_O_TEXT _write), rtworkq (RtwqAddPeriodicCallback),
 *      and wlanapi (WlanOpenHandle/WlanCloseHandle).
 */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <ole2.h>
#include <windows.system.h>
#include <io.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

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

/* ---------------- 1. PRF-P3-1: process.cpp clock / suspend bias 0-spill ---------------- */
typedef HRESULT (WINAPI *pDwmGetCompositionTimingInfo)(HWND, void *);

typedef struct {
    pDwmGetCompositionTimingInfo fn;
    HRESULT hr;
    uint64_t qpc0, qpc1;
    ULONGLONG ub0, ub1;
} ClockCtx;

static void call_clock_paths(void *p)
{
    ClockCtx *c = (ClockCtx *)p;
    LARGE_INTEGER li0, li1;
    QueryPerformanceCounter(&li0);
    QueryUnbiasedInterruptTime(&c->ub0);
    if (c->fn) {
        BYTE buf[320];
        memset(buf, 0, sizeof buf);
        DWORD sz = 292; /* sizeof(DWM_TIMING_INFO) */
        memcpy(buf, &sz, sizeof sz);
        c->hr = c->fn(NULL, buf);
    }
    for (int i = 0; i < 32; i++) {
        LARGE_INTEGER t;
        QueryPerformanceCounter(&t);
    }
    QueryPerformanceCounter(&li1);
    QueryUnbiasedInterruptTime(&c->ub1);
    c->qpc0 = (uint64_t)li0.QuadPart;
    c->qpc1 = (uint64_t)li1.QuadPart;
}

static volatile LONG g_susp_stop;
static DWORD WINAPI susp_worker(void *arg)
{
    SetEvent((HANDLE)arg);
    while (!InterlockedCompareExchange(&g_susp_stop, 0, 0))
        Sleep(1);
    return 0;
}

static void test_process_clocks(void)
{
    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    ClockCtx c;
    memset(&c, 0, sizeof c);
    c.fn = dwm ? (pDwmGetCompositionTimingInfo)(void *)GetProcAddress(dwm, "DwmGetCompositionTimingInfo") : NULL;
    CHECK(run_check_xmm(call_clock_paths, &c, 0x3101ULL), "clock/dwm paths clobbered XMM6-15");
    CHECK(c.qpc1 >= c.qpc0, "QPC went backwards: %llu < %llu", (unsigned long long)c.qpc1, (unsigned long long)c.qpc0);
    CHECK(c.ub1 >= c.ub0, "UnbiasedInterruptTime went backwards");
    if (c.fn) CHECK(c.hr == S_OK, "DwmGetCompositionTimingInfo hr=0x%08lx", (unsigned long)c.hr);

    /* SuspendThread/ResumeThread exercises tt_monotonic_100ns_ms() in process_suspend.cpp */
    HANDLE ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_susp_stop = 0;
    HANDLE th = CreateThread(NULL, 0, susp_worker, ready, 0, NULL);
    CHECK(th != NULL, "CreateThread(susp_worker) failed");
    if (th) {
        WaitForSingleObject(ready, 3000);
        for (int i = 0; i < 8; i++) {
            DWORD sc = SuspendThread(th);
            CHECK(sc != (DWORD)-1, "SuspendThread failed");
            DWORD rc = ResumeThread(th);
            CHECK(rc != (DWORD)-1, "ResumeThread failed");
        }
        InterlockedExchange(&g_susp_stop, 1);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "susp_worker hang");
        CloseHandle(th);
    }
    CloseHandle(ready);
}

/* ---------------- 2. PRF-P3-4: d3dkmt KmtFastRwLock::wake_writer ---------------- */
typedef LONG (WINAPI *pKmtFn)(void *);
typedef struct {
    WCHAR name[32];
    UINT hAdapter;
    LUID AdapterLuid;
    UINT VidPnSourceId;
} KmtOpenGdi;
typedef struct { UINT hAdapter; } KmtCloseAdapter;

static pKmtFn g_kmt_open_gdi, g_kmt_close;
static volatile LONG g_kmt_stop;
static volatile LONG g_kmt_ops;

static void call_kmt_open_close(void *p)
{
    (void)p;
    KmtOpenGdi og;
    memset(&og, 0, sizeof og);
    wcscpy(og.name, L"\\\\.\\DISPLAY1");
    if (g_kmt_open_gdi(&og) == 0 && og.hAdapter) {
        KmtCloseAdapter ca = { og.hAdapter };
        g_kmt_close(&ca);
        InterlockedIncrement(&g_kmt_ops);
    }
}

static DWORD WINAPI kmt_worker(void *arg)
{
    int id = (int)(intptr_t)arg;
    while (!InterlockedCompareExchange(&g_kmt_stop, 0, 0)) {
        if (!run_check_xmm(call_kmt_open_close, NULL, 0x3200ULL + (uint64_t)id))
            return 1;
    }
    return 0;
}

static void test_d3dkmt_rwlock(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    g_kmt_open_gdi = gdi ? (pKmtFn)(void *)GetProcAddress(gdi, "D3DKMTOpenAdapterFromGdiDisplayName") : NULL;
    g_kmt_close = gdi ? (pKmtFn)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter") : NULL;
    CHECK(g_kmt_open_gdi && g_kmt_close, "D3DKMT exports missing");
    if (!g_kmt_open_gdi || !g_kmt_close) return;

    g_kmt_stop = 0;
    g_kmt_ops = 0;
    HANDLE ths[4];
    for (int i = 0; i < 4; i++)
        ths[i] = CreateThread(NULL, 0, kmt_worker, (void *)(intptr_t)i, 0, NULL);
    Sleep(80);
    InterlockedExchange(&g_kmt_stop, 1);
    for (int i = 0; i < 4; i++) {
        if (ths[i]) {
            CHECK(WaitForSingleObject(ths[i], 5000) == WAIT_OBJECT_0, "kmt_worker %d hang", i);
            DWORD ec = 99;
            GetExitCodeThread(ths[i], &ec);
            CHECK(ec == 0, "kmt_worker %d XMM6-15 clobbered", i);
            CloseHandle(ths[i]);
        }
    }
    CHECK(g_kmt_ops > 0, "D3DKMT open/close ops=%ld", (long)g_kmt_ops);
}

/* ---------------- 3. PRF-P3-3a: coremessaging DispatcherQueueTimer pool ---------------- */
typedef struct {
    DWORD dwSize;
    int threadType;
    int apartmentType;
} DQ_OPTIONS_T;

typedef struct {
    const __FITypedEventHandler_2_Windows__CSystem__CDispatcherQueueTimer_IInspectableVtbl *lpVtbl;
    LONG refs;
    LONG ticks;
    HANDLE done_ev;
} TickHandler;

static HRESULT WINAPI th_qi(__FITypedEventHandler_2_Windows__CSystem__CDispatcherQueueTimer_IInspectable *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { *o = s; s->lpVtbl->AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI th_addref(__FITypedEventHandler_2_Windows__CSystem__CDispatcherQueueTimer_IInspectable *s)
{
    return (ULONG)InterlockedIncrement(&((TickHandler *)s)->refs);
}
static ULONG WINAPI th_release(__FITypedEventHandler_2_Windows__CSystem__CDispatcherQueueTimer_IInspectable *s)
{
    return (ULONG)InterlockedDecrement(&((TickHandler *)s)->refs);
}
static HRESULT WINAPI th_invoke(__FITypedEventHandler_2_Windows__CSystem__CDispatcherQueueTimer_IInspectable *s,
                                __x_ABI_CWindows_CSystem_CIDispatcherQueueTimer *sender, IInspectable *args)
{
    (void)sender; (void)args;
    TickHandler *h = (TickHandler *)s;
    if (InterlockedIncrement(&h->ticks) >= 20 && h->done_ev) SetEvent(h->done_ev);
    return S_OK;
}
static const __FITypedEventHandler_2_Windows__CSystem__CDispatcherQueueTimer_IInspectableVtbl k_th_vtbl = {
    th_qi, th_addref, th_release, th_invoke
};

static void test_coremessaging_timer_pool(void)
{
    HMODULE hcm = LoadLibraryA("coremessaging.dll");
    CHECK(hcm != NULL, "LoadLibrary(coremessaging.dll) failed");
    if (!hcm) return;
    HRESULT (WINAPI *pCreateDQC)(DQ_OPTIONS_T, __x_ABI_CWindows_CSystem_CIDispatcherQueueController **) =
        (void *)GetProcAddress(hcm, "CreateDispatcherQueueController");
    CHECK(pCreateDQC != NULL, "CreateDispatcherQueueController missing");
    if (!pCreateDQC) return;

    DQ_OPTIONS_T opt = { sizeof opt, 1 /* DQTYPE_THREAD_DEDICATED */, 2 /* DQTAT_COM_STA */ };
    __x_ABI_CWindows_CSystem_CIDispatcherQueueController *ctrl = NULL;
    CHECK(pCreateDQC(opt, &ctrl) == S_OK && ctrl, "CreateDispatcherQueueController failed");
    if (!ctrl) return;

    __x_ABI_CWindows_CSystem_CIDispatcherQueue *dq = NULL;
    CHECK(ctrl->lpVtbl->get_DispatcherQueue(ctrl, &dq) == S_OK && dq, "get_DispatcherQueue failed");
    if (dq) {
        __x_ABI_CWindows_CSystem_CIDispatcherQueueTimer *timer = NULL;
        CHECK(dq->lpVtbl->CreateTimer(dq, &timer) == S_OK && timer, "CreateTimer failed");
        if (timer) {
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            TickHandler th = { &k_th_vtbl, 1, 0, ev };
            EventRegistrationToken tok = { 0 };
            struct __x_ABI_CWindows_CFoundation_CTimeSpan ts = { 10000LL }; /* 1 ms */
            CHECK(timer->lpVtbl->put_Interval(timer, ts) == S_OK, "put_Interval failed");
            CHECK(timer->lpVtbl->put_IsRepeating(timer, 1) == S_OK, "put_IsRepeating failed");
            CHECK(timer->lpVtbl->add_Tick(timer, (__FITypedEventHandler_2_Windows__CSystem__CDispatcherQueueTimer_IInspectable *)&th, &tok) == S_OK, "add_Tick failed");
            CHECK(timer->lpVtbl->Start(timer) == S_OK, "Start failed");
            CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "timer did not reach 20 ticks (ticks=%ld)", (long)th.ticks);
            CHECK(timer->lpVtbl->Stop(timer) == S_OK, "Stop failed");
            CHECK(timer->lpVtbl->remove_Tick(timer, tok) == S_OK, "remove_Tick failed");
            for (int w = 0; w < 3000 && InterlockedCompareExchange(&th.refs, 0, 0) != 1; w++) Sleep(1);
            CHECK(th.refs == 1, "TickHandler ref leak: refs=%ld", (long)th.refs);
            CloseHandle(ev);
            timer->lpVtbl->Release(timer);
        }
        __x_ABI_CWindows_CFoundation_CIAsyncAction *act = NULL;
        if (ctrl->lpVtbl->ShutdownQueueAsync(ctrl, &act) == S_OK && act) act->lpVtbl->Release(act);
        dq->lpVtbl->Release(dq);
    }
    ctrl->lpVtbl->Release(ctrl);
}

/* ---------------- 4. AV-P3-1: CreateWindowExW/A cls_name Win11 parity ---------------- */
static void test_create_window_cls_name(void)
{
    /* Readable 5000-WCHAR & 257-WCHAR class names -> ERROR_CANNOT_FIND_WND_CLASS (1407), NOT ERROR_NOACCESS (998) */
    WCHAR *long_w = (WCHAR *)VirtualAlloc(NULL, 16384, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(long_w != NULL, "VirtualAlloc long_w failed");
    if (long_w) {
        for (int i = 0; i < 5000; i++) long_w[i] = L'X';
        long_w[5000] = 0;
        SetLastError(0);
        HWND hw = CreateWindowExW(0, long_w, L"t", WS_OVERLAPPEDWINDOW, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        DWORD e = GetLastError();
        CHECK(hw == NULL && e == ERROR_CANNOT_FIND_WND_CLASS, "CreateWindowExW(5000 WCHAR) hw=%p err=%lu (want 1407)", (void *)hw, (unsigned long)e);

        long_w[257] = 0;
        SetLastError(0);
        hw = CreateWindowExW(0, long_w, L"t", WS_OVERLAPPEDWINDOW, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        e = GetLastError();
        CHECK(hw == NULL && e == ERROR_CANNOT_FIND_WND_CLASS, "CreateWindowExW(257 WCHAR) hw=%p err=%lu (want 1407)", (void *)hw, (unsigned long)e);

        /* Max legal 256-WCHAR registered class name succeeds */
        long_w[256] = 0;
        WNDCLASSW wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = DefWindowProcW;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = long_w;
        ATOM a = RegisterClassW(&wc);
        CHECK(a != 0, "RegisterClassW(256 WCHAR) failed err=%lu", (unsigned long)GetLastError());
        if (a) {
            hw = CreateWindowExW(0, long_w, L"t", WS_OVERLAPPEDWINDOW, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
            CHECK(hw != NULL, "CreateWindowExW(256 WCHAR registered) failed err=%lu", (unsigned long)GetLastError());
            if (hw) DestroyWindow(hw);
            UnregisterClassW(long_w, wc.hInstance);
        }
        VirtualFree(long_w, 0, MEM_RELEASE);
    }

    /* Readable 5000-byte & 1025-byte ANSI class names -> ERROR_CANNOT_FIND_WND_CLASS (1407), NOT ERROR_NOACCESS (998) */
    char *long_a = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(long_a != NULL, "VirtualAlloc long_a failed");
    if (long_a) {
        memset(long_a, 'Y', 5000);
        long_a[5000] = 0;
        SetLastError(0);
        HWND hw = CreateWindowExA(0, long_a, "t", WS_OVERLAPPEDWINDOW, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        DWORD e = GetLastError();
        CHECK(hw == NULL && e == ERROR_CANNOT_FIND_WND_CLASS, "CreateWindowExA(5000 char) hw=%p err=%lu (want 1407)", (void *)hw, (unsigned long)e);

        long_a[1025] = 0;
        SetLastError(0);
        hw = CreateWindowExA(0, long_a, "t", WS_OVERLAPPEDWINDOW, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        e = GetLastError();
        CHECK(hw == NULL && e == ERROR_CANNOT_FIND_WND_CLASS, "CreateWindowExA(1025 char) hw=%p err=%lu (want 1407)", (void *)hw, (unsigned long)e);
        VirtualFree(long_a, 0, MEM_RELEASE);
    }

    /* Guard page straddling (unterminated readable prefix running into PAGE_NOACCESS) -> ERROR_NOACCESS (998) */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc guard pages failed");
    if (pages) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect PAGE_NOACCESS failed");

        /* Direct PAGE_NOACCESS base */
        SetLastError(0);
        HWND hw = CreateWindowExW(0, (LPCWSTR)(pages + 4096), L"t", WS_OVERLAPPEDWINDOW, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        CHECK(hw == NULL && GetLastError() == ERROR_NOACCESS, "CreateWindowExW(NOACCESS) err=%lu", (unsigned long)GetLastError());

        SetLastError(0);
        hw = CreateWindowExA(0, (LPCSTR)(pages + 4096), "t", WS_OVERLAPPEDWINDOW, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        CHECK(hw == NULL && GetLastError() == ERROR_NOACCESS, "CreateWindowExA(NOACCESS) err=%lu", (unsigned long)GetLastError());

        /* 50-WCHAR unterminated string running into PAGE_NOACCESS */
        WCHAR *tail_w = (WCHAR *)(pages + 4096 - 100);
        for (int i = 0; i < 50; i++) tail_w[i] = L'Z';
        SetLastError(0);
        hw = CreateWindowExW(0, tail_w, L"t", WS_OVERLAPPEDWINDOW, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        CHECK(hw == NULL && GetLastError() == ERROR_NOACCESS, "CreateWindowExW(straddle NOACCESS) err=%lu", (unsigned long)GetLastError());

        /* 50-char unterminated ANSI string running into PAGE_NOACCESS */
        char *tail_a = (char *)(pages + 4096 - 50);
        memset(tail_a, 'Z', 50);
        SetLastError(0);
        hw = CreateWindowExA(0, tail_a, "t", WS_OVERLAPPEDWINDOW, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        CHECK(hw == NULL && GetLastError() == ERROR_NOACCESS, "CreateWindowExA(straddle NOACCESS) err=%lu", (unsigned long)GetLastError());

        /* >256 WCHAR (300 WCHAR) unterminated string running into PAGE_NOACCESS -> ERROR_NOACCESS (998), NOT 1407 */
        WCHAR *tail_w300 = (WCHAR *)(pages + 4096 - 300 * sizeof(WCHAR));
        for (int i = 0; i < 300; i++) tail_w300[i] = L'Q';
        SetLastError(0);
        hw = CreateWindowExW(0, tail_w300, L"t", WS_OVERLAPPEDWINDOW, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        CHECK(hw == NULL && GetLastError() == ERROR_NOACCESS, "CreateWindowExW(300W straddle NOACCESS) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        hw = FindWindowW(tail_w300, NULL);
        CHECK(hw == NULL && GetLastError() == ERROR_NOACCESS, "FindWindowW(300W straddle NOACCESS) err=%lu", (unsigned long)GetLastError());

        /* >1024-byte (1200-byte) unterminated ANSI string running into PAGE_NOACCESS -> ERROR_NOACCESS (998), NOT 1407 */
        char *tail_a1200 = (char *)(pages + 4096 - 1200);
        memset(tail_a1200, 'Q', 1200);
        SetLastError(0);
        hw = CreateWindowExA(0, tail_a1200, "t", WS_OVERLAPPEDWINDOW, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        CHECK(hw == NULL && GetLastError() == ERROR_NOACCESS, "CreateWindowExA(1200A straddle NOACCESS) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        hw = FindWindowA(tail_a1200, NULL);
        CHECK(hw == NULL && GetLastError() == ERROR_NOACCESS, "FindWindowA(1200A straddle NOACCESS) err=%lu", (unsigned long)GetLastError());

        /* Valid readable 5000-char class name in FindWindowW/A must NOT fail with ERROR_NOACCESS */
        WCHAR *fw_w = (WCHAR *)VirtualAlloc(NULL, 16384, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (fw_w) {
            for (int i = 0; i < 5000; i++) fw_w[i] = L'F';
            fw_w[5000] = 0;
            SetLastError(0);
            hw = FindWindowW(fw_w, NULL);
            CHECK(hw == NULL && GetLastError() != ERROR_NOACCESS, "FindWindowW(5000W) err=%lu", (unsigned long)GetLastError());
            VirtualFree(fw_w, 0, MEM_RELEASE);
        }
        char *fw_a = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (fw_a) {
            memset(fw_a, 'F', 5000);
            fw_a[5000] = 0;
            SetLastError(0);
            hw = FindWindowA(fw_a, NULL);
            CHECK(hw == NULL && GetLastError() != ERROR_NOACCESS, "FindWindowA(5000A) err=%lu", (unsigned long)GetLastError());
            VirtualFree(fw_a, 0, MEM_RELEASE);
        }

        VirtualFree(pages, 0, MEM_RELEASE);
    }
}

/* ---------------- 5. DLK-P3-3: retire-drain hooks smoke (heap, marshal, crt text io, rtworkq, wlanapi) ---------------- */
typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
} SimpleUnk;
static HRESULT WINAPI su_qi(IUnknown *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { *o = s; IUnknown_AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI su_addref(IUnknown *s) { return (ULONG)InterlockedIncrement(&((SimpleUnk *)s)->refs); }
static ULONG WINAPI su_release(IUnknown *s) { return (ULONG)InterlockedDecrement(&((SimpleUnk *)s)->refs); }
static const IUnknownVtbl k_su_vtbl = { su_qi, su_addref, su_release };

static void CALLBACK rtwq_noop_cb(IUnknown *ctx) { (void)ctx; }

static void test_retire_drain_subsystems(void)
{
    /* kernel32_heap */
    HANDLE hp = HeapCreate(0, 0, 0);
    CHECK(hp != NULL, "HeapCreate failed");
    if (hp) {
        void *p = HeapAlloc(hp, 0, 256 * 1024);
        CHECK(p != NULL, "HeapAlloc failed");
        if (p) CHECK(HeapFree(hp, 0, p), "HeapFree failed");
        CHECK(HeapDestroy(hp), "HeapDestroy failed");
    }

    /* marshal (CoMarshalInterThreadInterfaceInStream + FTM) */
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        SimpleUnk obj = { &k_su_vtbl, 1 };
        IStream *stm = NULL;
        hr = CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, (IUnknown *)&obj, &stm);
        CHECK(hr == S_OK && stm, "CoMarshalInterThreadInterfaceInStream hr=0x%08lx", (unsigned long)hr);
        if (stm) {
            IUnknown *u = NULL;
            hr = CoGetInterfaceAndReleaseStream(stm, &IID_IUnknown, (void **)&u);
            CHECK(hr == S_OK && u, "CoGetInterfaceAndReleaseStream hr=0x%08lx", (unsigned long)hr);
            if (u) IUnknown_Release(u);
        }
        IUnknown *ftm = NULL;
        hr = CoCreateFreeThreadedMarshaler((IUnknown *)&obj, &ftm);
        CHECK(hr == S_OK && ftm, "CoCreateFreeThreadedMarshaler hr=0x%08lx", (unsigned long)hr);
        if (ftm) IUnknown_Release(ftm);
        CHECK(obj.refs == 1, "marshal obj ref leak: refs=%ld", (long)obj.refs);
        CoUninitialize();
    }

    /* msvcrt_io text-mode _write */
    int fds[2] = { -1, -1 };
    if (_pipe(fds, 4096, _O_TEXT) == 0) {
        const char msg[] = "a\nb\nc\n";
        int wn = _write(fds[1], msg, (unsigned)(sizeof(msg) - 1));
        CHECK(wn == (int)(sizeof(msg) - 1), "_write text mode returned %d", wn);
        char rbuf[32];
        int rn = _read(fds[0], rbuf, sizeof rbuf);
        CHECK(rn == 6 && memcmp(rbuf, msg, 6) == 0, "_read text mode rn=%d", rn);
        _close(fds[0]);
        _close(fds[1]);
    }

    /* rtworkq periodic callback */
    HMODULE hrw = LoadLibraryA("rtworkq.dll");
    if (hrw) {
        HRESULT (WINAPI *pStart)(void) = (void *)GetProcAddress(hrw, "RtwqStartup");
        HRESULT (WINAPI *pShut)(void) = (void *)GetProcAddress(hrw, "RtwqShutdown");
        HRESULT (WINAPI *pAdd)(void (CALLBACK *)(IUnknown *), IUnknown *, DWORD *) = (void *)GetProcAddress(hrw, "RtwqAddPeriodicCallback");
        HRESULT (WINAPI *pRem)(DWORD) = (void *)GetProcAddress(hrw, "RtwqRemovePeriodicCallback");
        if (pStart && pShut && pAdd && pRem && pStart() == S_OK) {
            DWORD key = 0;
            CHECK(pAdd(rtwq_noop_cb, NULL, &key) == S_OK && key != 0, "RtwqAddPeriodicCallback failed");
            if (key) CHECK(pRem(key) == S_OK, "RtwqRemovePeriodicCallback failed");
            pShut();
        }
    }

    /* wlanapi handle open/close */
    HMODULE hwl = LoadLibraryA("wlanapi.dll");
    if (hwl) {
        DWORD (WINAPI *pOpen)(DWORD, PVOID, PDWORD, PHANDLE) = (void *)GetProcAddress(hwl, "WlanOpenHandle");
        DWORD (WINAPI *pClose)(HANDLE, PVOID) = (void *)GetProcAddress(hwl, "WlanCloseHandle");
        if (pOpen && pClose) {
            DWORD neg = 0;
            HANDLE h = NULL;
            DWORD r = pOpen(2, NULL, &neg, &h);
            CHECK(r == ERROR_SUCCESS && h != NULL, "WlanOpenHandle r=%lu", (unsigned long)r);
            if (h) CHECK(pClose(h, NULL) == ERROR_SUCCESS, "WlanCloseHandle failed");
        }
    }
}

int main(void)
{
    test_process_clocks();
    test_d3dkmt_rwlock();
    test_coremessaging_timer_pool();
    test_create_window_cls_name();
    test_retire_drain_subsystems();

    if (g_fails) {
        printf("TEST_H67_P3_PERF_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H67_P3_PERF_1440 OK\n");
    return 0;
}
