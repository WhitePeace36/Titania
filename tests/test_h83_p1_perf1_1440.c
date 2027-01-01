/*
 * Focused dual-arch regression test for Bug Hunt 83 Domain 3 (H83-PRF-01..04, 06..10)
 * + H83-AV-04 #2 (user32_misc.cpp CreateWindowStationA/OpenWindowStationA/CreateDesktopA):
 *   - H83-PRF-01: rtworkq.cpp single-spill AsyncResult create/publish + PutWorkItem + ScheduleWorkItem
 *   - H83-PRF-02: threadpool.cpp 0-spill FastRwLock submit fast-path + inline injector_ticking check
 *   - H83-PRF-03: tt::SysvScopedLock across iocp, ws2_32, gdi_text, ntdll, rtworkq, kuser
 *   - H83-PRF-04: kuser.cpp TT_NOSP tt_kuser_until_100ns / tt_kuser_reach fast & slow paths
 *   - H83-PRF-06: dwrite_layout.cpp SysV analyze_changed/renew/leave/get_range_multi
 *   - H83-PRF-07: msvcrt.cpp atomic-ready UCRT/MSVCRT __p___argc/argv/wargv & msvcrt_io.cpp _chsize/_chsize_s
 *   - H83-PRF-08 + H83-AV-04 #2: user32_geom ReleaseCapture/SetActiveWindow, user32_misc RealGetWindowClassA/W
 *     + CreateWindowStationA/OpenWindowStationA/CreateDesktopA bad-pointer ERROR_NOACCESS,
 *     user32_hooks SetWindowsHookEx/UnhookWindowsHookEx
 *   - H83-PRF-10: iocp port_remove_wait, ntdll_sec_ext acl_snap_ok, msxml DispEx GetDispID/GetMemberProperties
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <io.h>
#include <fcntl.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
static __thread xmm128_t g_xs[10];
#define XMM_BEGIN() load_xmm_canary(g_xs)
#define XMM_END(tag) CHECK(check_xmm_canary(g_xs), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_BEGIN() ((void)0)
#define XMM_END(tag) ((void)0)
#endif

/* ================================================================== H83-PRF-01: rtworkq.cpp */
typedef struct RtwqCb RtwqCb;
typedef struct RtwqCbVtbl {
    HRESULT (WINAPI *QueryInterface)(RtwqCb *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(RtwqCb *);
    ULONG   (WINAPI *Release)(RtwqCb *);
    HRESULT (WINAPI *GetParameters)(RtwqCb *, DWORD *, DWORD *);
    HRESULT (WINAPI *Invoke)(RtwqCb *, IUnknown *);
} RtwqCbVtbl;
struct RtwqCb {
    const RtwqCbVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG hits;
    HANDLE ev;
};
static HRESULT WINAPI rtwq_cb_qi(RtwqCb *s, REFIID iid, void **out)
{
    (void)iid;
    if (!out) return E_POINTER;
    *out = s;
    InterlockedIncrement(&s->refs);
    return S_OK;
}
static ULONG WINAPI rtwq_cb_addref(RtwqCb *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI rtwq_cb_release(RtwqCb *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI rtwq_cb_getparams(RtwqCb *s, DWORD *flags, DWORD *q)
{
    (void)s;
    if (flags) *flags = 0;
    if (q) *q = 1;
    return S_OK;
}
static HRESULT WINAPI rtwq_cb_invoke(RtwqCb *s, IUnknown *ar)
{
    (void)ar;
    if (InterlockedIncrement(&s->hits) >= 4) SetEvent(s->ev);
    return S_OK;
}
static const RtwqCbVtbl g_rtwq_cb_vtbl = {
    rtwq_cb_qi, rtwq_cb_addref, rtwq_cb_release, rtwq_cb_getparams, rtwq_cb_invoke
};

static void test_prf01_rtworkq(void)
{
    HMODULE mod = LoadLibraryA("rtworkq.dll");
    HMODULE mf = LoadLibraryA("mfplat.dll");
    CHECK(mod != NULL && mf != NULL, "load rtworkq/mfplat");
    if (!mod || !mf) return;
    HRESULT (WINAPI *pStartup)(void) = (HRESULT (WINAPI *)(void))GetProcAddress(mod, "RtwqStartup");
    HRESULT (WINAPI *pShutdown)(void) = (HRESULT (WINAPI *)(void))GetProcAddress(mod, "RtwqShutdown");
    HRESULT (WINAPI *pCreateAR)(IUnknown *, void *, IUnknown *, IUnknown **) =
        (HRESULT (WINAPI *)(IUnknown *, void *, IUnknown *, IUnknown **))GetProcAddress(mod, "RtwqCreateAsyncResult");
    HRESULT (WINAPI *pPutWI)(DWORD, LONG, IUnknown *) =
        (HRESULT (WINAPI *)(DWORD, LONG, IUnknown *))GetProcAddress(mod, "RtwqPutWorkItem");
    HRESULT (WINAPI *pSchedWI)(IUnknown *, LONGLONG, ULONGLONG *) =
        (HRESULT (WINAPI *)(IUnknown *, LONGLONG, ULONGLONG *))GetProcAddress(mod, "RtwqScheduleWorkItem");
    HRESULT (WINAPI *pAllocSerial)(DWORD, DWORD *) =
        (HRESULT (WINAPI *)(DWORD, DWORD *))GetProcAddress(mod, "RtwqAllocateSerialWorkQueue");
    HRESULT (WINAPI *pUnlockQ)(DWORD) = (HRESULT (WINAPI *)(DWORD))GetProcAddress(mod, "RtwqUnlockWorkQueue");
    HRESULT (WINAPI *pMFPutCB)(DWORD, void *, IUnknown *) =
        (HRESULT (WINAPI *)(DWORD, void *, IUnknown *))GetProcAddress(mf, "MFPutWorkItem");
    HRESULT (WINAPI *pMFSchedCB)(void *, IUnknown *, LONGLONG, ULONGLONG *) =
        (HRESULT (WINAPI *)(void *, IUnknown *, LONGLONG, ULONGLONG *))GetProcAddress(mf, "MFScheduleWorkItem");
    CHECK(pStartup && pShutdown && pCreateAR && pPutWI && pSchedWI && pAllocSerial && pUnlockQ && pMFPutCB && pMFSchedCB,
          "rtworkq/mfplat exports");
    if (!pStartup || !pShutdown || !pCreateAR || !pPutWI || !pSchedWI || !pAllocSerial || !pUnlockQ || !pMFPutCB || !pMFSchedCB) return;

    CHECK(pStartup() == S_OK, "RtwqStartup");
    RtwqCb cb = { &g_rtwq_cb_vtbl, 1, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
    IUnknown *ar1 = NULL, *ar2 = NULL;

    XMM_BEGIN();
    HRESULT hr_bad = pCreateAR(NULL, &cb, NULL, NULL);
    HRESULT hr1 = pCreateAR(NULL, &cb, NULL, &ar1);
    HRESULT hr2 = pCreateAR(NULL, &cb, NULL, &ar2);
    XMM_END("RtwqCreateAsyncResult");
    CHECK(hr_bad == E_POINTER, "CreateAsyncResult NULL -> E_POINTER (0x%08lx)", (unsigned long)hr_bad);
    CHECK(hr1 == S_OK && ar1 != NULL && hr2 == S_OK && ar2 != NULL, "CreateAsyncResult ok");

    DWORD sq = 0;
    CHECK(pAllocSerial(1, &sq) == S_OK && sq != 0, "RtwqAllocateSerialWorkQueue");

    ULONGLONG k1 = 0, k2 = 0;
    XMM_BEGIN();
    HRESULT hp1 = pPutWI(sq, 0, ar1);
    HRESULT hp2 = pMFPutCB(sq, &cb, NULL);
    HRESULT hs1 = pSchedWI(ar2, 5, &k1);
    HRESULT hs2 = pMFSchedCB(&cb, NULL, 5, &k2);
    XMM_END("RtwqPut/ScheduleWorkItem");
    CHECK(hp1 == S_OK && hp2 == S_OK && hs1 == S_OK && hs2 == S_OK && k1 != 0 && k2 != 0,
          "Put/ScheduleWorkItem ok (hp1=0x%lx hp2=0x%lx hs1=0x%lx hs2=0x%lx)",
          (unsigned long)hp1, (unsigned long)hp2, (unsigned long)hs1, (unsigned long)hs2);

    DWORD w = WaitForSingleObject(cb.ev, 5000);
    CHECK(w == WAIT_OBJECT_0 && cb.hits == 4, "all 4 rtworkq callbacks ran (w=%lu hits=%ld)", (unsigned long)w, (long)cb.hits);

    if (ar1) IUnknown_Release(ar1);
    if (ar2) IUnknown_Release(ar2);
    CHECK(pUnlockQ(sq) == S_OK, "RtwqUnlockWorkQueue");
    CHECK(pShutdown() == S_OK, "RtwqShutdown");
    CloseHandle(cb.ev);
}

/* ================================================================== H83-PRF-02: threadpool.cpp */
static volatile LONG g_tp_done = 0;
static HANDLE g_tp_ev = NULL;
static void CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)work;
    int idx = (int)(intptr_t)ctx;
    if (idx == 0) CallbackMayRunLong(inst);
    if (InterlockedIncrement(&g_tp_done) == 200) SetEvent(g_tp_ev);
}
static void CALLBACK tp_simple_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx)
{
    (void)inst;
    HANDLE ev = (HANDLE)ctx;
    SetEvent(ev);
}
static DWORD WINAPI tp_quwi_cb(LPVOID ctx)
{
    SetEvent((HANDLE)ctx);
    return 0;
}
static void test_prf02_threadpool(void)
{
    PTP_POOL pool = CreateThreadpool(NULL);
    CHECK(pool != NULL, "CreateThreadpool");
    if (!pool) return;
    CHECK(SetThreadpoolThreadMinimum(pool, 4), "SetThreadpoolThreadMinimum(4)");
    SetThreadpoolThreadMaximum(pool, 8);
    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackPool(&env, pool);

    g_tp_done = 0;
    g_tp_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    PTP_WORK w = CreateThreadpoolWork(tp_work_cb, (PVOID)(intptr_t)1, &env);
    PTP_WORK w_long = CreateThreadpoolWork(tp_work_cb, (PVOID)(intptr_t)0, &env);
    CHECK(w != NULL && w_long != NULL, "CreateThreadpoolWork");

    XMM_BEGIN();
    SubmitThreadpoolWork(w_long);
    for (int i = 1; i < 200; i++) SubmitThreadpoolWork(w);
    XMM_END("SubmitThreadpoolWork burst");

    DWORD wr = WaitForSingleObject(g_tp_ev, 5000);
    CHECK(wr == WAIT_OBJECT_0 && g_tp_done == 200, "200 threadpool work items finished (wr=%lu done=%ld)", (unsigned long)wr, (long)g_tp_done);
    WaitForThreadpoolWorkCallbacks(w, FALSE);
    WaitForThreadpoolWorkCallbacks(w_long, FALSE);
    CloseThreadpoolWork(w);
    CloseThreadpoolWork(w_long);

    HANDLE sev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE qev = CreateEventW(NULL, TRUE, FALSE, NULL);
    XMM_BEGIN();
    BOOL ok1 = TrySubmitThreadpoolCallback(tp_simple_cb, sev, &env);
    BOOL ok2 = QueueUserWorkItem(tp_quwi_cb, qev, WT_EXECUTEDEFAULT);
    XMM_END("TrySubmit/QueueUserWorkItem");
    CHECK(ok1 && ok2, "TrySubmit + QueueUserWorkItem");
    CHECK(WaitForSingleObject(sev, 5000) == WAIT_OBJECT_0, "TrySubmit ran");
    CHECK(WaitForSingleObject(qev, 5000) == WAIT_OBJECT_0, "QueueUserWorkItem ran");

    DestroyThreadpoolEnvironment(&env);
    CloseThreadpool(pool);
    CloseHandle(g_tp_ev);
    CloseHandle(sev);
    CloseHandle(qev);
}

/* ================================================================== H83-PRF-03 & 10: iocp + ws2_32 + gdi_text */
static void test_prf03_sysv_locks(void)
{
    /* IOCP timed wait (port_remove_wait, H83-PRF-10) + post/get */
    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    CHECK(iocp != NULL, "CreateIoCompletionPort");
    if (iocp) {
        DWORD bytes = 0; ULONG_PTR key = 0; LPOVERLAPPED ov = NULL;
        XMM_BEGIN();
        BOOL to_r = GetQueuedCompletionStatus(iocp, &bytes, &key, &ov, 5);
        BOOL post_r = PostQueuedCompletionStatus(iocp, 42, 0x1234, (LPOVERLAPPED)(uintptr_t)0x5678);
        BOOL get_r = GetQueuedCompletionStatus(iocp, &bytes, &key, &ov, 1000);
        XMM_END("IOCP wait/post/get");
        CHECK(!to_r && GetLastError() == WAIT_TIMEOUT, "IOCP timed wait timeout");
        CHECK(post_r && get_r && bytes == 42 && key == 0x1234 && ov == (LPOVERLAPPED)(uintptr_t)0x5678, "IOCP post/get ok");
        CloseHandle(iocp);
    }

    /* Winsock TCP loopback (ws2_32 + ws2_32_sock SysvScopedLock) */
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "listen socket");
    if (ls != INVALID_SOCKET) {
        int one = 1;
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        XMM_BEGIN();
        int sr = setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
        int br = bind(ls, (struct sockaddr *)&sa, sizeof sa);
        int lr = listen(ls, 4);
        int opt = 0, olen = sizeof opt;
        int gr = getsockopt(ls, SOL_SOCKET, SO_REUSEADDR, (char *)&opt, &olen);
        XMM_END("ws2_32 setsockopt/bind/listen/getsockopt");
        CHECK(sr == 0 && br == 0 && lr == 0 && gr == 0 && opt != 0, "ws2_32 ops ok");
        int slen = sizeof sa;
        CHECK(getsockname(ls, (struct sockaddr *)&sa, &slen) == 0 && sa.sin_port != 0, "getsockname");
        SOCKET cs = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(cs != INVALID_SOCKET && connect(cs, (struct sockaddr *)&sa, sizeof sa) == 0, "loopback connect");
        SOCKET as = accept(ls, NULL, NULL);
        CHECK(as != INVALID_SOCKET, "loopback accept");
        const char msg[] = "h83";
        char rbuf[8] = {0};
        CHECK(send(cs, msg, 3, 0) == 3 && recv(as, rbuf, 3, 0) == 3 && memcmp(rbuf, "h83", 3) == 0, "loopback send/recv");
        closesocket(as);
        closesocket(cs);
        closesocket(ls);
    }
    WSACleanup();

    /* gdi_text (SysvScopedLock) */
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (dc) {
        HFONT f = CreateFontW(-16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                              OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY, DEFAULT_PITCH, L"Arial");
        HGDIOBJ old = f ? SelectObject(dc, f) : NULL;
        TEXTMETRICW tm;
        GLYPHMETRICS gm;
        MAT2 m2 = { {0,1}, {0,0}, {0,0}, {0,1} };
        XMM_BEGIN();
        BOOL tmr = GetTextMetricsW(dc, &tm);
        DWORD ggr = GetGlyphOutlineW(dc, 'A', GGO_METRICS, &gm, 0, NULL, &m2);
        XMM_END("gdi_text GetTextMetricsW/GetGlyphOutlineW");
        CHECK(tmr && tm.tmHeight > 0, "GetTextMetricsW");
        CHECK(ggr != GDI_ERROR, "GetGlyphOutlineW");
        if (old) SelectObject(dc, old);
        if (f) DeleteObject(f);
        DeleteDC(dc);
    }
}

/* ================================================================== H83-PRF-04: kuser.cpp */
static void test_prf04_kuser(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    LONG (WINAPI *pNtWait)(HANDLE, BOOLEAN, const LARGE_INTEGER *) =
        (LONG (WINAPI *)(HANDLE, BOOLEAN, const LARGE_INTEGER *))GetProcAddress(nt, "NtWaitForSingleObject");
    CHECK(pNtWait != NULL, "NtWaitForSingleObject export");
    if (!pNtWait) return;

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW");
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER now;
    now.LowPart = ft.dwLowDateTime;
    now.HighPart = ft.dwHighDateTime;

    /* Past absolute FILETIME -> 0-spill fast path returns STATUS_TIMEOUT immediately */
    LARGE_INTEGER past;
    past.QuadPart = (LONGLONG)(now.QuadPart - 10000000ULL);
    XMM_BEGIN();
    LONG st_past = pNtWait(ev, FALSE, &past);
    XMM_END("NtWaitForSingleObject past abs FILETIME");
    CHECK(st_past == 0x102 /* STATUS_TIMEOUT */, "past abs wait -> STATUS_TIMEOUT (0x%lx)", (unsigned long)st_past);

    /* Near-future absolute FILETIME (+15ms) -> after timeout, SystemTime >= due */
    GetSystemTimeAsFileTime(&ft);
    now.LowPart = ft.dwLowDateTime;
    now.HighPart = ft.dwHighDateTime;
    LARGE_INTEGER fut;
    fut.QuadPart = (LONGLONG)(now.QuadPart + 150000ULL);
    XMM_BEGIN();
    LONG st_fut = pNtWait(ev, FALSE, &fut);
    XMM_END("NtWaitForSingleObject future abs FILETIME");
    FILETIME after_ft;
    GetSystemTimeAsFileTime(&after_ft);
    ULARGE_INTEGER after;
    after.LowPart = after_ft.dwLowDateTime;
    after.HighPart = after_ft.dwHighDateTime;
    CHECK(st_fut == 0x102 && after.QuadPart >= (ULONGLONG)fut.QuadPart,
          "future abs wait reached SystemTime (st=0x%lx after=%llu fut=%llu)",
          (unsigned long)st_fut, (unsigned long long)after.QuadPart, (unsigned long long)fut.QuadPart);
    CloseHandle(ev);
}

/* ================================================================== H83-PRF-06: dwrite_layout.cpp */
static void test_prf06_dwrite_layout(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "load dwrite.dll");
    if (!dw) return;
    typedef HRESULT (WINAPI *dw_create_t)(int, REFIID, IUnknown **);
    dw_create_t pCreate = (dw_create_t)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory");
    if (!pCreate) return;
    static const GUID IID_IDWriteFactory_ = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
    IUnknown *fac = NULL;
    CHECK(pCreate(0, &IID_IDWriteFactory_, &fac) == S_OK && fac != NULL, "DWriteCreateFactory ok");
    if (!fac) return;
    void **fvt = *(void ***)fac;
    /* IDWriteFactory::CreateTextFormat = slot 15, CreateTextLayout = slot 18 */
    typedef HRESULT (WINAPI *ctf_t)(void *, const WCHAR *, void *, int, int, int, float, const WCHAR *, void **);
    typedef HRESULT (WINAPI *ctl_t)(void *, const WCHAR *, UINT32, void *, float, float, void **);
    void *fmt = NULL, *lay = NULL;
    HRESULT hr1 = ((ctf_t)fvt[15])(fac, L"Arial", NULL, 400, 0, 5, 16.0f, L"en-us", &fmt);
    CHECK(hr1 == S_OK && fmt != NULL, "CreateTextFormat");
    const WCHAR txt[] = L"Hello DirectWrite Layout!";
    HRESULT hr2 = fmt ? ((ctl_t)fvt[18])(fac, txt, (UINT32)(sizeof(txt)/sizeof(txt[0]) - 1), fmt, 200.0f, 100.0f, &lay) : E_FAIL;
    CHECK(hr2 == S_OK && lay != NULL, "CreateTextLayout");
    if (lay) {
        void **lvt = *(void ***)lay;
        /* IUnknown(3) + IDWriteTextFormat(25) = 28; SetFontWeight=32, GetFontFamilyName=46, GetMetrics=60, HitTestPoint=64, HitTestTextRange=66 */
        typedef struct { UINT32 start, len; } TR;
        typedef HRESULT (WINAPI *sfw_t)(void *, int, TR);
        typedef HRESULT (WINAPI *gffn_t)(void *, UINT32, WCHAR *, UINT32, TR *);
        typedef HRESULT (WINAPI *gm_t)(void *, void *);
        typedef HRESULT (WINAPI *htp_t)(void *, float, float, BOOL *, BOOL *, void *);
        typedef HRESULT (WINAPI *htr_t)(void *, UINT32, UINT32, float, float, void *, UINT32, UINT32 *);
        TR r1 = { 0, 5 }, r2 = { 6, 10 };
        CHECK(((sfw_t)lvt[32])(lay, 700, r1) == S_OK && ((sfw_t)lvt[32])(lay, 300, r2) == S_OK, "SetFontWeight multi-range");
        WCHAR fam[64] = {0};
        TR out_r = {0, 0};
        float metrics[16] = {0};
        BOOL trailing = FALSE, inside = FALSE;
        BYTE htm[64] = {0};
        BYTE htrs[256] = {0};
        UINT32 htc = 0;
        XMM_BEGIN();
        HRESULT hfam = ((gffn_t)lvt[46])(lay, 7, fam, 64, &out_r);
        HRESULT hmet = ((gm_t)lvt[60])(lay, metrics);
        HRESULT hhtp = ((htp_t)lvt[64])(lay, 10.0f, 5.0f, &trailing, &inside, htm);
        HRESULT hhtr = ((htr_t)lvt[66])(lay, 0, 10, 0.0f, 0.0f, htrs, 4, &htc);
        XMM_END("dwrite_layout multi-range/metrics/hittest");
        CHECK(hfam == S_OK && fam[0] != 0 && out_r.start == 6 && out_r.len == 10, "GetFontFamilyName multi-range");
        CHECK(hmet == S_OK && hhtp == S_OK && hhtr == S_OK && htc >= 1, "GetMetrics/HitTestPoint/HitTestTextRange");
        IUnknown_Release((IUnknown *)lay);
    }
    if (fmt) IUnknown_Release((IUnknown *)fmt);
    IUnknown_Release(fac);
}

/* ================================================================== H83-PRF-07: msvcrt + msvcrt_io */
static void test_prf07_crt(void)
{
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    HMODULE msvc = LoadLibraryA("msvcrt.dll");
    CHECK(ucrt != NULL && msvc != NULL, "load ucrtbase/msvcrt");
    if (ucrt) {
        int *(__cdecl *pArgc)(void) = (int *(__cdecl *)(void))GetProcAddress(ucrt, "__p___argc");
        char ***(__cdecl *pArgv)(void) = (char ***(__cdecl *)(void))GetProcAddress(ucrt, "__p___argv");
        WCHAR ***(__cdecl *pWargv)(void) = (WCHAR ***(__cdecl *)(void))GetProcAddress(ucrt, "__p___wargv");
        CHECK(pArgc && pArgv && pWargv, "ucrt __p___argc/argv/wargv exports");
        if (pArgc && pArgv && pWargv) {
            int *a1 = pArgc(); char ***v1 = pArgv(); WCHAR ***w1 = pWargv();
            XMM_BEGIN();
            int *a2 = pArgc(); char ***v2 = pArgv(); WCHAR ***w2 = pWargv();
            XMM_END("ucrt __p___argc/argv/wargv fast path");
            CHECK(a1 == a2 && a1 && *a1 >= 1 && v1 == v2 && v1 && *v1 && (*v1)[0] && w1 == w2 && w1 && *w1 && (*w1)[0],
                  "ucrt args consistent");
        }
    }
    if (msvc) {
        int *(__cdecl *pArgc)(void) = (int *(__cdecl *)(void))GetProcAddress(msvc, "__p___argc");
        int (__cdecl *pChsize)(int, long) = (int (__cdecl *)(int, long))GetProcAddress(msvc, "_chsize");
        int (__cdecl *pChsizeS)(int, int64_t) = (int (__cdecl *)(int, int64_t))GetProcAddress(msvc, "_chsize_s");
        int (__cdecl *pOpen)(const char *, int, int) = (int (__cdecl *)(const char *, int, int))GetProcAddress(msvc, "_open");
        int (__cdecl *pClose)(int) = (int (__cdecl *)(int))GetProcAddress(msvc, "_close");
        long (__cdecl *pFlen)(int) = (long (__cdecl *)(int))GetProcAddress(msvc, "_filelength");
        CHECK(pChsize && pChsizeS && pOpen && pClose && pFlen, "msvcrt io exports");
#ifndef __x86_64__
        CHECK(pArgc != NULL, "msvcrt i386 __p___argc export");
#endif
        if (pArgc) {
            int *a1 = pArgc();
            XMM_BEGIN();
            int *a2 = pArgc();
            XMM_END("msvcrt __p___argc fast path");
            CHECK(a1 == a2 && a1 && *a1 >= 1, "msvcrt __p___argc ok");
        }
        if (pChsize && pChsizeS && pOpen && pClose && pFlen) {
            char dir[MAX_PATH], path[MAX_PATH];
            GetTempPathA(sizeof dir, dir);
            GetTempFileNameA(dir, "h83", 0, path);
            int fd = pOpen(path, _O_RDWR | _O_BINARY, 0600);
            CHECK(fd >= 0, "_open temp file");
            if (fd >= 0) {
                XMM_BEGIN();
                int r1 = pChsize(fd, 128);
                int r2 = pChsizeS(fd, 64);
                int r_neg = pChsize(fd, -1);
                XMM_END("_chsize/_chsize_s");
                CHECK(r1 == 0 && r2 == 0 && pFlen(fd) == 64 && r_neg == -1, "_chsize/_chsize_s results");
                pClose(fd);
            }
            DeleteFileA(path);
        }
    }
}

/* ================================================================== H83-PRF-08 + H83-AV-04 #2: user32 */
static LRESULT CALLBACK h83_hook_proc(int code, WPARAM wp, LPARAM lp)
{
    return CallNextHookEx(NULL, code, wp, lp);
}
static void test_prf08_and_av04_user32(void)
{
    /* H83-AV-04 #2: bad pointers to CreateWindowStationA / OpenWindowStationA / CreateDesktopA -> ERROR_NOACCESS */
    const char *bad_ptr = (const char *)(uintptr_t)0x1000;
    SetLastError(0);
    HANDLE h1 = CreateWindowStationA(bad_ptr, 0, GENERIC_READ, NULL);
    DWORD e1 = GetLastError();
    CHECK(h1 == NULL && e1 == ERROR_NOACCESS, "CreateWindowStationA(bad) -> NULL/ERROR_NOACCESS (gle=%lu)", (unsigned long)e1);

    SetLastError(0);
    HANDLE h2 = OpenWindowStationA(bad_ptr, FALSE, GENERIC_READ);
    DWORD e2 = GetLastError();
    CHECK(h2 == NULL && e2 == ERROR_NOACCESS, "OpenWindowStationA(bad) -> NULL/ERROR_NOACCESS (gle=%lu)", (unsigned long)e2);

    SetLastError(0);
    HANDLE h3 = CreateDesktopA(bad_ptr, NULL, NULL, 0, GENERIC_READ, NULL);
    DWORD e3 = GetLastError();
    CHECK(h3 == NULL && e3 == ERROR_NOACCESS, "CreateDesktopA(bad name) -> NULL/ERROR_NOACCESS (gle=%lu)", (unsigned long)e3);

    SetLastError(0);
    HANDLE h4 = CreateDesktopA("H83DeskBadDev", bad_ptr, NULL, 0, GENERIC_READ, NULL);
    DWORD e4 = GetLastError();
    CHECK(h4 == NULL && e4 == ERROR_NOACCESS, "CreateDesktopA(bad dev) -> NULL/ERROR_NOACCESS (gle=%lu)", (unsigned long)e4);

    HANDLE hwsta = OpenWindowStationA("WinSta0", FALSE, WINSTA_ENUMDESKTOPS);
    CHECK(hwsta != NULL, "OpenWindowStationA(WinSta0) succeeds");
    if (hwsta) CloseWindowStation(hwsta);

    /* H83-PRF-08: SetActiveWindow, SetCapture/ReleaseCapture, RealGetWindowClassA/W, SetWindowsHookEx/UnhookWindowsHookEx */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H83PerfTestCls";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"H83PerfTestCls", L"H83", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW");
    if (hw) {
        WCHAR wcls[64] = {0};
        char acls[64] = {0};
        XMM_BEGIN();
        SetActiveWindow(hw);
        SetCapture(hw);
        BOOL rel = ReleaseCapture();
        UINT wl = RealGetWindowClassW(hw, wcls, 64);
        UINT al = RealGetWindowClassA(hw, acls, 64);
        XMM_END("user32 SetActiveWindow/ReleaseCapture/RealGetWindowClassA/W");
        CHECK(rel != FALSE, "ReleaseCapture");
        CHECK(wl == 14 && wcscmp(wcls, L"H83PerfTestCls") == 0, "RealGetWindowClassW (%u)", wl);
        CHECK(al == 14 && strcmp(acls, "H83PerfTestCls") == 0, "RealGetWindowClassA (%u)", al);
        DestroyWindow(hw);
    }
    {
        /* Win11 precedence: invalid HWND must return ERROR_INVALID_WINDOW_HANDLE before buffer/size checks */
        WCHAR tmp[4] = {0};
        HWND bad = (HWND)(uintptr_t)0xdead;
        SetLastError(0);
        CHECK(RealGetWindowClassW(bad, tmp, 0) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
              "RealGetWindowClassW(bad, buf, 0) -> ERROR_INVALID_WINDOW_HANDLE");
        SetLastError(0);
        CHECK(RealGetWindowClassW(bad, NULL, 10) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
              "RealGetWindowClassW(bad, NULL, 10) -> ERROR_INVALID_WINDOW_HANDLE");
        SetLastError(0);
        CHECK(RealGetWindowClassW(bad, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
              "RealGetWindowClassW(bad, NULL, 0) -> ERROR_INVALID_WINDOW_HANDLE");
        SetLastError(0);
        CHECK(RealGetWindowClassW(bad, tmp, 1) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
              "RealGetWindowClassW(bad, buf, 1) -> ERROR_INVALID_WINDOW_HANDLE");
    }

    XMM_BEGIN();
    HHOOK hk = SetWindowsHookExW(WH_CALLWNDPROC, h83_hook_proc, NULL, GetCurrentThreadId());
    BOOL uh1 = UnhookWindowsHookEx(hk);
    BOOL uh2 = UnhookWindowsHookEx(hk);
    XMM_END("SetWindowsHookExW/UnhookWindowsHookEx");
    CHECK(hk != NULL && uh1 && !uh2 && GetLastError() == ERROR_INVALID_HOOK_HANDLE, "Set/UnhookWindowsHookEx ok");
}

/* ================================================================== H83-PRF-10: ntdll_sec_ext acl_snap_ok */
static void test_prf10_acl(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    LONG (WINAPI *pCreateAcl)(PACL, ULONG, ULONG) = (LONG (WINAPI *)(PACL, ULONG, ULONG))GetProcAddress(nt, "RtlCreateAcl");
    BOOLEAN (WINAPI *pValidAcl)(PACL) = (BOOLEAN (WINAPI *)(PACL))GetProcAddress(nt, "RtlValidAcl");
    CHECK(pCreateAcl && pValidAcl, "RtlCreateAcl/RtlValidAcl exports");
    if (pCreateAcl && pValidAcl) {
        BYTE buf[64];
        memset(buf, 0, sizeof buf);
        CHECK(pCreateAcl((PACL)buf, sizeof buf, ACL_REVISION) == 0, "RtlCreateAcl");
        XMM_BEGIN();
        BOOLEAN v = pValidAcl((PACL)buf);
        XMM_END("RtlValidAcl");
        CHECK(v != FALSE, "RtlValidAcl valid");
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_prf01_rtworkq();
    test_prf02_threadpool();
    test_prf03_sysv_locks();
    test_prf04_kuser();
    test_prf06_dwrite_layout();
    test_prf07_crt();
    test_prf08_and_av04_user32();
    test_prf10_acl();
    CoUninitialize();
    if (g_fails == 0) {
        printf("TEST_H83_P1_PERF1_1440 OK (%ld checks)\n", (long)g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H83_P1_PERF1_1440 FAILED (%ld/%ld)\n", (long)g_fails, (long)g_checks);
    return 1;
}
