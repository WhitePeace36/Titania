/*
 * Regression test for include/titania.h P3 cleanups (w1440-titania-h-p3):
 *   1. GuestScratch<T> ungated ::tt_syscall_on_stack(p) on i386 (plus x64 parity):
 *      when a guest callback executes on the hidden SYSSTACK (e.g. user APC delivered
 *      via ntdll!NtTestAlert / NtDelayExecution), SetWindowPos / ShowWindow(SW_SHOWNA)
 *      (tt::GuestScratch<WINDOWPOS>) and common-control WM_NOTIFY (tt_ui::send_struct ->
 *      tt::GuestScratch<NMHDR>) must pass committed guest-accessible memory (VirtualQuery
 *      MEM_COMMIT), never a hidden SYSSTACK pointer (MEM_FREE).
 *   2. WINAPI tt_thread_wake / tt_thread_wake_msg (hunt60-perf-xmm P3 #1):
 *      PostQuitMessage, SetTimer, ShowWindow, cross-thread PostMessageW waking a sleeping
 *      GetMessageW waiter, cross-thread SendMessageW + ReplyMessage, and Threadpool
 *      submit/max/close must preserve XMM6-15 on x64 and deliver every wake cleanly on
 *      both x64 and i386.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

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

/* ---------------- Part 1: GuestScratch<T> on SYSSTACK (i386 & x64) ---------------- */

typedef LONG (WINAPI *pfn_NtTestAlert)(void);
typedef LONG (WINAPI *pfn_NtDelayExecution)(BOOLEAN, const LARGE_INTEGER *);

struct scratch_probe {
    HWND hwnd;
    HWND tab;
    int in_apc;
    int apc_ran;
    int apc_on_hidden_sysstack;
    uintptr_t apc_sp;
    int wp_changing_hits;
    int wp_changed_hits;
    int notify_hits;
    int bad_mbi;
    int bad_near_sys;
    int bad_fields;
};

static struct scratch_probe g_sp;

static void check_guest_ptr(const void *p, size_t sz, const char *what)
{
    if (!p) {
        g_sp.bad_fields++;
        CHECK(0, "%s: NULL pointer", what);
        return;
    }
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    SIZE_T q = VirtualQuery(p, &mbi, sizeof(mbi));
    if (q < sizeof(mbi) || mbi.State != MEM_COMMIT) {
        g_sp.bad_mbi++;
        CHECK(0, "%s: ptr=%p not MEM_COMMIT (q=%lu state=0x%lx)",
              what, p, (unsigned long)q, (unsigned long)mbi.State);
    }
    if (g_sp.apc_on_hidden_sysstack) {
        uintptr_t a = (uintptr_t)p;
        uintptr_t diff = a > g_sp.apc_sp ? (a - g_sp.apc_sp) : (g_sp.apc_sp - a);
        if (diff < 65536u) {
            g_sp.bad_near_sys++;
            CHECK(0, "%s: ptr=%p landed on hidden SYSSTACK near apc_sp=%p",
                  what, p, (void *)g_sp.apc_sp);
        }
    }
    /* Verify readable/writable memory across full struct size */
    volatile const unsigned char *b = (volatile const unsigned char *)p;
    (void)b[0];
    (void)b[sz - 1];
}

static LRESULT CALLBACK scratch_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (g_sp.in_apc) {
        if (m == WM_WINDOWPOSCHANGING) {
            const WINDOWPOS *wp = (const WINDOWPOS *)l;
            g_sp.wp_changing_hits++;
            check_guest_ptr(wp, sizeof(*wp), "WM_WINDOWPOSCHANGING");
            if (wp && wp->hwnd != h) {
                g_sp.bad_fields++;
                CHECK(0, "WM_WINDOWPOSCHANGING hwnd mismatch");
            }
        } else if (m == WM_WINDOWPOSCHANGED) {
            const WINDOWPOS *wp = (const WINDOWPOS *)l;
            g_sp.wp_changed_hits++;
            check_guest_ptr(wp, sizeof(*wp), "WM_WINDOWPOSCHANGED");
            if (wp && wp->hwnd != h) {
                g_sp.bad_fields++;
                CHECK(0, "WM_WINDOWPOSCHANGED hwnd mismatch");
            }
        } else if (m == WM_NOTIFY) {
            const NMHDR *nm = (const NMHDR *)l;
            g_sp.notify_hits++;
            check_guest_ptr(nm, sizeof(*nm), "WM_NOTIFY");
            if (nm && nm->hwndFrom != g_sp.tab) {
                g_sp.bad_fields++;
                CHECK(0, "WM_NOTIFY hwndFrom mismatch");
            }
        }
    }
    return DefWindowProcW(h, m, w, l);
}

static void CALLBACK scratch_apc(ULONG_PTR param)
{
    volatile int local_marker = (int)param;
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    SIZE_T q = VirtualQuery((LPCVOID)&local_marker, &mbi, sizeof(mbi));
    g_sp.apc_sp = (uintptr_t)&local_marker;
    g_sp.apc_on_hidden_sysstack = (q == sizeof(mbi) && mbi.State == MEM_FREE);
    g_sp.apc_ran++;
    g_sp.in_apc = 1;

    /* Triggers tt::GuestScratch<WINDOWPOS> in user32_window.cpp */
    BOOL ok = SetWindowPos(g_sp.hwnd, NULL, 12, 14, 130 + local_marker, 88, SWP_NOZORDER | SWP_NOACTIVATE);
    CHECK(ok != 0, "SetWindowPos inside APC failed (%lu)", GetLastError());
    /* Triggers tt::GuestScratch<WINDOWPOS> at show_window_ms(SW_SHOWNA) */
    ShowWindow(g_sp.hwnd, SW_SHOWNA);
    /* Triggers tt_ui::send_struct -> tt::GuestScratch<NMHDR_> in src/ui.h */
    if (g_sp.tab)
        SendMessageW(g_sp.tab, TCM_SETCURFOCUS, (WPARAM)(local_marker & 1), 0);

    g_sp.in_apc = 0;
}

static void test_guest_scratch_sysstack(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_TAB_CLASSES };
    InitCommonControlsEx(&icc);

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = scratch_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TT_H_P3_ScratchCls";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW failed");

    HWND h = CreateWindowExW(0, wc.lpszClassName, L"scratch", WS_POPUP | WS_VISIBLE,
                             0, 0, 100, 80, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "CreateWindowExW failed");
    if (!h) return;

    HWND tab = CreateWindowExW(0, WC_TABCONTROLW, L"", WS_CHILD | WS_VISIBLE,
                               0, 0, 80, 40, h, (HMENU)(UINT_PTR)101, wc.hInstance, NULL);
    if (tab) {
        TCITEMW it;
        memset(&it, 0, sizeof(it));
        it.mask = TCIF_TEXT;
        it.pszText = (LPWSTR)L"T0";
        SendMessageW(tab, TCM_INSERTITEMW, 0, (LPARAM)&it);
        it.pszText = (LPWSTR)L"T1";
        SendMessageW(tab, TCM_INSERTITEMW, 1, (LPARAM)&it);
    }

    memset(&g_sp, 0, sizeof(g_sp));
    g_sp.hwnd = h;
    g_sp.tab = tab;

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pfn_NtTestAlert pNtTestAlert = (pfn_NtTestAlert)GetProcAddress(ntdll, "NtTestAlert");
    pfn_NtDelayExecution pNtDelayExecution = (pfn_NtDelayExecution)GetProcAddress(ntdll, "NtDelayExecution");
    CHECK(pNtTestAlert != NULL && pNtDelayExecution != NULL, "ntdll exports missing");

    if (pNtTestAlert) {
        CHECK(QueueUserAPC(scratch_apc, GetCurrentThread(), 1) != 0, "QueueUserAPC(1) failed");
        pNtTestAlert();
    }
    if (pNtDelayExecution) {
        LARGE_INTEGER zero;
        zero.QuadPart = 0;
        CHECK(QueueUserAPC(scratch_apc, GetCurrentThread(), 2) != 0, "QueueUserAPC(2) failed");
        pNtDelayExecution(TRUE, &zero);
    }

    CHECK(g_sp.apc_ran == 2, "expected 2 APC runs, got %d", g_sp.apc_ran);
    CHECK(g_sp.wp_changing_hits >= 2, "expected >=2 WM_WINDOWPOSCHANGING hits, got %d", g_sp.wp_changing_hits);
    CHECK(g_sp.wp_changed_hits >= 2, "expected >=2 WM_WINDOWPOSCHANGED hits, got %d", g_sp.wp_changed_hits);
    if (tab)
        CHECK(g_sp.notify_hits >= 1, "expected >=1 WM_NOTIFY hits via send_struct, got %d", g_sp.notify_hits);
    CHECK(g_sp.bad_mbi == 0 && g_sp.bad_near_sys == 0 && g_sp.bad_fields == 0,
          "GuestScratch SYSSTACK violation: bad_mbi=%d bad_near_sys=%d bad_fields=%d",
          g_sp.bad_mbi, g_sp.bad_near_sys, g_sp.bad_fields);

    DestroyWindow(h);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

/* ---------------- Part 2: WINAPI tt_thread_wake / tt_thread_wake_msg ---------------- */

#define WM_WAKE_PING  (WM_APP + 11)
#define WM_WAKE_REPLY (WM_APP + 12)
#define WM_WAKE_STOP  (WM_APP + 13)

struct wake_worker_ctx {
    HANDLE ready_ev;
    HANDLE ping_ev;
    HANDLE reply_done_ev;
    HWND hwnd;
    DWORD tid;
    WPARAM got_ping_w;
    LPARAM got_ping_l;
    int reply_xmm_ok;
};

static void call_reply_msg(void *p)
{
    LRESULT *rv = (LRESULT *)p;
    ReplyMessage(*rv);
}

static LRESULT CALLBACK wake_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    struct wake_worker_ctx *c = (struct wake_worker_ctx *)GetWindowLongPtrW(h, GWLP_USERDATA);
    if (m == WM_WAKE_REPLY && c) {
        LRESULT ans = 0x5678;
        c->reply_xmm_ok = run_check_xmm(call_reply_msg, &ans, 0xCAFEBABE11223344ULL);
        if (c->reply_done_ev) SetEvent(c->reply_done_ev);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static DWORD WINAPI wake_worker(void *arg)
{
    struct wake_worker_ctx *c = (struct wake_worker_ctx *)arg;
    c->tid = GetCurrentThreadId();
    HWND h = CreateWindowExW(0, L"TT_H_P3_WakeCls", L"w", WS_POPUP,
                             0, 0, 16, 16, HWND_MESSAGE, NULL, GetModuleHandleW(NULL), NULL);
    c->hwnd = h;
    if (h) SetWindowLongPtrW(h, GWLP_USERDATA, (LONG_PTR)c);
    MSG msg;
    PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
    SetEvent(c->ready_ev);
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        if (msg.message == WM_WAKE_PING) {
            c->got_ping_w = msg.wParam;
            c->got_ping_l = msg.lParam;
            SetEvent(c->ping_ev);
        } else if (msg.message == WM_WAKE_STOP) {
            PostQuitMessage(0);
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    if (h) DestroyWindow(h);
    return 0;
}

static void call_post_quit(void *p) { PostQuitMessage(*(int *)p); }
static void call_set_timer(void *p)
{
    HWND h = *(HWND *)p;
    UINT_PTR id = SetTimer(h, 42, 15, NULL);
    CHECK(id != 0, "SetTimer failed");
}
static void call_show_win(void *p)
{
    HWND h = *(HWND *)p;
    ShowWindow(h, SW_SHOWNA);
    ShowWindow(h, SW_HIDE);
}

struct post_arg { HWND h; UINT m; WPARAM w; LPARAM l; BOOL ok; };
static void call_post_msg(void *p)
{
    struct post_arg *a = (struct post_arg *)p;
    a->ok = PostMessageW(a->h, a->m, a->w, a->l);
}

static LONG g_tp_runs;
static void CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)ctx; (void)work;
    InterlockedIncrement(&g_tp_runs);
}

struct tp_arg { PTP_POOL pool; PTP_WORK work; };
static void call_tp_max(void *p)
{
    struct tp_arg *a = (struct tp_arg *)p;
    SetThreadpoolThreadMaximum(a->pool, 2);
}
static void call_tp_submit(void *p)
{
    struct tp_arg *a = (struct tp_arg *)p;
    SubmitThreadpoolWork(a->work);
}
static void call_tp_close(void *p)
{
    struct tp_arg *a = (struct tp_arg *)p;
    CloseThreadpool(a->pool);
}

static void test_thread_wake_winapi(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = wake_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TT_H_P3_WakeCls";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW wake failed");

    HWND h = CreateWindowExW(0, wc.lpszClassName, L"main", WS_POPUP,
                             0, 0, 32, 32, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "CreateWindowExW main failed");

    /* 1. PostQuitMessage (calls tt_thread_wake_msg directly) */
    int qcode = 0x1337;
    CHECK(run_check_xmm(call_post_quit, &qcode, 0x1111222233334444ULL),
          "PostQuitMessage clobbered XMM6-15");
    MSG msg;
    memset(&msg, 0, sizeof(msg));
    BOOL gm = GetMessageW(&msg, NULL, 0, 0);
    CHECK(gm == 0 && msg.message == WM_QUIT && msg.wParam == 0x1337,
          "PostQuitMessage delivery failed (gm=%d msg=0x%x wp=0x%lx)",
          gm, msg.message, (unsigned long)msg.wParam);

    /* 2. SetTimer (timer_set_q -> tt_thread_wake_msg) */
    if (h) {
        CHECK(run_check_xmm(call_set_timer, &h, 0x2222333344445555ULL),
              "SetTimer clobbered XMM6-15");
        CHECK(KillTimer(h, 42) != 0, "KillTimer failed");
        /* 3. ShowWindow (show_window_ms -> tt_thread_wake) */
        CHECK(run_check_xmm(call_show_win, &h, 0x3333444455556666ULL),
              "ShowWindow clobbered XMM6-15");
    }

    /* 4. Cross-thread PostMessageW (queue_post_fast_ms -> tt_thread_wake) + ReplyMessage (tt_thread_wake) */
    struct wake_worker_ctx wctx;
    memset(&wctx, 0, sizeof(wctx));
    wctx.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    wctx.ping_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    wctx.reply_done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, wake_worker, &wctx, 0, NULL);
    CHECK(th != NULL, "CreateThread failed");
    if (th) {
        CHECK(WaitForSingleObject(wctx.ready_ev, 5000) == WAIT_OBJECT_0, "worker ready timeout");
        Sleep(20); /* let worker enter sleeping GetMessageW (msg_waiting > 0, wake_sleeping > 0) */
        struct post_arg pa = { wctx.hwnd, WM_WAKE_PING, 0xABCD, 0x123456, FALSE };
        CHECK(run_check_xmm(call_post_msg, &pa, 0x4444555566667777ULL),
              "PostMessageW (waking waiter) clobbered XMM6-15");
        CHECK(pa.ok != 0, "PostMessageW to worker failed");
        CHECK(WaitForSingleObject(wctx.ping_ev, 5000) == WAIT_OBJECT_0, "worker ping_ev timeout");

        LRESULT r = SendMessageW(wctx.hwnd, WM_WAKE_REPLY, 0, 0);
        CHECK(r == 0x5678, "SendMessageW + ReplyMessage expected 0x5678, got 0x%lx", (unsigned long)r);
        CHECK(WaitForSingleObject(wctx.reply_done_ev, 5000) == WAIT_OBJECT_0, "reply_done_ev timeout");
        CHECK(wctx.reply_xmm_ok != 0, "ReplyMessage clobbered XMM6-15");
        CHECK(wctx.got_ping_w == 0xABCD && wctx.got_ping_l == 0x123456,
              "worker missed WM_WAKE_PING (w=0x%lx l=0x%lx)",
              (unsigned long)wctx.got_ping_w, (unsigned long)wctx.got_ping_l);

        PostMessageW(wctx.hwnd, WM_WAKE_STOP, 0, 0);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "worker exit timeout");
        CloseHandle(th);
    }
    CloseHandle(wctx.ready_ev);
    CloseHandle(wctx.ping_ev);
    CloseHandle(wctx.reply_done_ev);

    /* 5. Threadpool submit / SetThreadpoolThreadMaximum / CloseThreadpool (tt_thread_wake callers) */
    PTP_POOL pool = CreateThreadpool(NULL);
    CHECK(pool != NULL, "CreateThreadpool failed");
    if (pool) {
        TP_CALLBACK_ENVIRON env;
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackPool(&env, pool);
        g_tp_runs = 0;
        PTP_WORK wk = CreateThreadpoolWork(tp_work_cb, NULL, &env);
        CHECK(wk != NULL, "CreateThreadpoolWork failed");
        if (wk) {
            struct tp_arg ta = { pool, wk };
            CHECK(run_check_xmm(call_tp_max, &ta, 0x5555666677778888ULL),
                  "SetThreadpoolThreadMaximum clobbered XMM6-15");
            for (int i = 0; i < 4; i++) {
                CHECK(run_check_xmm(call_tp_submit, &ta, 0x6666777788889999ULL + (uint64_t)i),
                      "SubmitThreadpoolWork clobbered XMM6-15");
            }
            WaitForThreadpoolWorkCallbacks(wk, FALSE);
            CHECK(g_tp_runs == 4, "expected 4 threadpool work runs, got %ld", g_tp_runs);
            CloseThreadpoolWork(wk);
            CHECK(run_check_xmm(call_tp_close, &ta, 0x777788889999AAAAULL),
                  "CloseThreadpool clobbered XMM6-15");
        } else {
            CloseThreadpool(pool);
        }
        DestroyThreadpoolEnvironment(&env);
    }

    if (h) DestroyWindow(h);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

int main(void)
{
    test_guest_scratch_sysstack();
    test_thread_wake_winapi();
    if (g_fails == 0) {
        printf("TEST_TITANIA_H_P3_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    printf("TEST_TITANIA_H_P3_1440 FAILED (%d failures)\n", g_fails);
    fflush(stdout);
    return 1;
}
