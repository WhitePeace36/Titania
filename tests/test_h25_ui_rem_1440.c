/*
 * Focused regression tests for Bug Hunt 25 remaining User32/Win32u/Clipboard/CursorIcon P1 & P2 (#8-#15):
 *   1. #8: Stack STL container SEH unwind safety in user32_window (send_destroy, destroy_children),
 *      user32_geom (set_window_pos_core, end_defer_window_pos_batch), user32_display (notify_children_dpi_msg).
 *   2. #9 & #14: Cross-process SendMessageTimeoutW SEH unwind during incoming-sent pumping + LB_GETTEXTA/W.
 *   3. #10: Clipboard notify_listeners SEH unwind in WM_DRAWCLIPBOARD & DlgDirList/DlgDirSelectEx SEH unwind.
 *   4. #11: Cursor/Icon SHM >64px HiDPI (128x128 color + 96x96 mono), >64 concurrent non-shared icons (70th),
 *      and distinct live process handle bases across concurrent processes.
 *   5. #12: AttachThreadInput BFS >64-thread connected component (70-thread chain).
 *   6. #13: GetKeyboardLayoutList & LoadKeyboardLayoutEx beyond old 32-layout cap (36+ layouts).
 *   7. #15: NtUserBuildNameList NULL/small-buffer size queries, ACCESS_VIOLATION, INVALID_HANDLE, exact buffer.
 */
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define EXC_H25_TEST 0xE0002501u

static volatile LONG g_expect_exc = 0;
static volatile DWORD g_caught_code = 0;
static jmp_buf g_jb;

static LONG CALLBACK h25_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXC_H25_TEST &&
        InterlockedCompareExchange(&g_expect_exc, 0, 1) == 1) {
        g_caught_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ============================================================================
 * 1. #8: User32 window/geom SEH unwind tests (DestroyWindow, SetWindowPos, EndDeferWindowPos)
 * ============================================================================ */
static volatile LONG g_throw_on_destroy = 0;
static volatile LONG g_throw_on_wpchanging = 0;

static LRESULT CALLBACK unwind_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_DESTROY && InterlockedCompareExchange(&g_throw_on_destroy, 0, 1) == 1)
        RaiseException(EXC_H25_TEST, 0, 0, NULL);
    if (m == WM_WINDOWPOSCHANGING && InterlockedCompareExchange(&g_throw_on_wpchanging, 0, 1) == 1)
        RaiseException(EXC_H25_TEST, 0, 0, NULL);
    return DefWindowProcW(h, m, w, l);
}

static void test_user32_seh_unwind(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = unwind_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H25UnwindCls";
    RegisterClassW(&wc);

    /* DestroyWindow with multiple children: child WM_DESTROY throws SEH */
    for (int iter = 0; iter < 4; iter++) {
        HWND parent = CreateWindowExW(0, L"H25UnwindCls", L"P", WS_OVERLAPPEDWINDOW,
                                      10, 10, 200, 200, NULL, NULL, wc.hInstance, NULL);
        CHECK(parent != NULL, "CreateWindow parent failed");
        for (int k = 0; k < 6; k++) {
            HWND c = CreateWindowExW(0, L"H25UnwindCls", L"C", WS_CHILD | WS_VISIBLE,
                                     k * 10, 0, 20, 20, parent, NULL, wc.hInstance, NULL);
            CHECK(c != NULL, "CreateWindow child failed");
        }
        HWND owned = CreateWindowExW(0, L"H25UnwindCls", L"O", WS_POPUP,
                                     20, 20, 60, 60, parent, NULL, wc.hInstance, NULL);
        CHECK(owned != NULL, "CreateWindow owned failed");

        /* SetWindowPos with owned popup throwing inside WM_WINDOWPOSCHANGING */
        InterlockedExchange(&g_throw_on_wpchanging, 1);
        InterlockedExchange(&g_expect_exc, 1);
        if (setjmp(g_jb) == 0) {
            SetWindowPos(parent, HWND_TOP, 30 + iter, 30, 210, 210, SWP_SHOWWINDOW);
            InterlockedExchange(&g_expect_exc, 0);
            CHECK(0, "SetWindowPos did not throw expected SEH");
        } else {
            CHECK(g_caught_code == EXC_H25_TEST, "SetWindowPos SEH code mismatch");
        }
        InterlockedExchange(&g_throw_on_wpchanging, 0);

        /* EndDeferWindowPos batch with WM_WINDOWPOSCHANGING throwing */
        HDWP dwp = BeginDeferWindowPos(2);
        CHECK(dwp != NULL, "BeginDeferWindowPos failed");
        if (dwp) {
            dwp = DeferWindowPos(dwp, parent, HWND_TOP, 40, 40, 220, 220, SWP_NOACTIVATE);
            if (dwp) dwp = DeferWindowPos(dwp, owned, HWND_TOP, 50, 50, 70, 70, SWP_NOACTIVATE);
            InterlockedExchange(&g_throw_on_wpchanging, 1);
            InterlockedExchange(&g_expect_exc, 1);
            if (setjmp(g_jb) == 0) {
                EndDeferWindowPos(dwp);
                InterlockedExchange(&g_expect_exc, 0);
                CHECK(0, "EndDeferWindowPos did not throw expected SEH");
            } else {
                CHECK(g_caught_code == EXC_H25_TEST, "EndDeferWindowPos SEH code mismatch");
            }
            InterlockedExchange(&g_throw_on_wpchanging, 0);
        }

        /* DestroyWindow with WM_DESTROY throwing inside send_destroy / destroy_children */
        InterlockedExchange(&g_throw_on_destroy, 1);
        InterlockedExchange(&g_expect_exc, 1);
        if (setjmp(g_jb) == 0) {
            DestroyWindow(parent);
            InterlockedExchange(&g_expect_exc, 0);
            CHECK(0, "DestroyWindow did not throw expected SEH");
        } else {
            CHECK(g_caught_code == EXC_H25_TEST, "DestroyWindow SEH code mismatch");
        }
        InterlockedExchange(&g_throw_on_destroy, 0);
        /* Subsequent DestroyWindow must succeed cleanly without wedging */
        if (IsWindow(parent)) DestroyWindow(parent);
        if (IsWindow(owned)) DestroyWindow(owned);
    }

    /* Normal SetWindowPos + EndDeferWindowPos + DestroyWindow still works cleanly */
    HWND okw = CreateWindowExW(0, L"H25UnwindCls", L"OK", WS_OVERLAPPEDWINDOW,
                               0, 0, 120, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(okw != NULL, "post-SEH CreateWindow failed");
    CHECK(SetWindowPos(okw, HWND_TOP, 12, 14, 150, 160, SWP_NOACTIVATE), "post-SEH SetWindowPos failed");
    CHECK(DestroyWindow(okw), "post-SEH DestroyWindow failed");
}

/* ============================================================================
 * 2. #10: Clipboard WM_DRAWCLIPBOARD & DlgDirList/DlgDirSelectEx SEH unwind tests
 * ============================================================================ */
static volatile LONG g_throw_on_drawclip = 0;
static LRESULT CALLBACK clip_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_DRAWCLIPBOARD && InterlockedCompareExchange(&g_throw_on_drawclip, 0, 1) == 1)
        RaiseException(EXC_H25_TEST, 0, 0, NULL);
    return DefWindowProcW(h, m, w, l);
}

static WNDPROC g_orig_lb_proc = NULL;
static volatile LONG g_throw_on_lb_msg = 0;
static LRESULT CALLBACK lb_sub_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    LONG target = InterlockedCompareExchange(&g_throw_on_lb_msg, 0, 0);
    if (target && m == (UINT)target && InterlockedCompareExchange(&g_throw_on_lb_msg, 0, target) == target)
        RaiseException(EXC_H25_TEST, 0, 0, NULL);
    return CallWindowProcW(g_orig_lb_proc, h, m, w, l);
}

static void test_clipboard_and_dlgdir_unwind(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = clip_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H25ClipCls";
    RegisterClassW(&wc);

    HWND cw = CreateWindowExW(0, L"H25ClipCls", L"Clip", WS_OVERLAPPED,
                              0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
    CHECK(cw != NULL, "CreateWindow clip failed");
    if (cw) {
        BOOL (WINAPI *pAddLst)(HWND) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "AddClipboardFormatListener");
        BOOL (WINAPI *pRemLst)(HWND) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "RemoveClipboardFormatListener");
        if (pAddLst) pAddLst(cw);
        HWND prev_v = SetClipboardViewer(cw);

        if (OpenClipboard(cw)) {
            EmptyClipboard();
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 16);
            if (hg) {
                char *p = (char *)GlobalLock(hg);
                if (p) { strcpy(p, "H25_CLIP"); GlobalUnlock(hg); }
                SetClipboardData(CF_TEXT, hg);
            }
            InterlockedExchange(&g_throw_on_drawclip, 1);
            InterlockedExchange(&g_expect_exc, 1);
            if (setjmp(g_jb) == 0) {
                CloseClipboard();
                InterlockedExchange(&g_expect_exc, 0);
                CHECK(0, "CloseClipboard WM_DRAWCLIPBOARD did not throw SEH");
            } else {
                CHECK(g_caught_code == EXC_H25_TEST, "WM_DRAWCLIPBOARD SEH code mismatch");
            }
            InterlockedExchange(&g_throw_on_drawclip, 0);
        }
        /* Clipboard must not stay wedged after WM_DRAWCLIPBOARD SEH unwind */
        CHECK(OpenClipboard(cw), "OpenClipboard after SEH failed");
        CHECK(CloseClipboard(), "CloseClipboard after SEH failed");
        ChangeClipboardChain(cw, prev_v);
        if (pRemLst) pRemLst(cw);
        DestroyWindow(cw);
    }

    /* DlgDirListW/A and DlgDirSelectExW SEH unwind */
    HWND dlg = CreateWindowExW(0, L"H25ClipCls", L"Dlg", WS_OVERLAPPED,
                               0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    HWND lb = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD | WS_VISIBLE,
                              0, 0, 150, 150, dlg, (HMENU)(INT_PTR)101, wc.hInstance, NULL);
    CHECK(dlg && lb, "CreateWindow dlg/lb failed");
    if (dlg && lb) {
        g_orig_lb_proc = (WNDPROC)(INT_PTR)SetWindowLongPtrW(lb, GWLP_WNDPROC, (LONG_PTR)lb_sub_proc);

        WCHAR wspec[64];
        lstrcpyW(wspec, L"*");
        InterlockedExchange(&g_throw_on_lb_msg, LB_DIR);
        InterlockedExchange(&g_expect_exc, 1);
        if (setjmp(g_jb) == 0) {
            DlgDirListW(dlg, wspec, 101, 0, DDL_READWRITE);
            InterlockedExchange(&g_expect_exc, 0);
            CHECK(0, "DlgDirListW did not throw SEH");
        } else {
            CHECK(g_caught_code == EXC_H25_TEST, "DlgDirListW SEH code mismatch");
        }

        char aspec[64];
        strcpy(aspec, "*");
        InterlockedExchange(&g_throw_on_lb_msg, LB_DIR);
        InterlockedExchange(&g_expect_exc, 1);
        if (setjmp(g_jb) == 0) {
            DlgDirListA(dlg, aspec, 101, 0, DDL_READWRITE);
            InterlockedExchange(&g_expect_exc, 0);
            CHECK(0, "DlgDirListA did not throw SEH");
        } else {
            CHECK(g_caught_code == EXC_H25_TEST, "DlgDirListA SEH code mismatch");
        }

        SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"sample.txt");
        SendMessageW(lb, LB_SETCURSEL, 0, 0);
        WCHAR selbuf[64] = { 0 };
        InterlockedExchange(&g_throw_on_lb_msg, LB_GETTEXT);
        InterlockedExchange(&g_expect_exc, 1);
        if (setjmp(g_jb) == 0) {
            DlgDirSelectExW(dlg, selbuf, 64, 101);
            InterlockedExchange(&g_expect_exc, 0);
            CHECK(0, "DlgDirSelectExW did not throw SEH");
        } else {
            CHECK(g_caught_code == EXC_H25_TEST, "DlgDirSelectExW SEH code mismatch");
        }

        /* Normal DlgDirSelectExW succeeds after SEH */
        InterlockedExchange(&g_throw_on_lb_msg, 0);
        memset(selbuf, 0, sizeof selbuf);
        DlgDirSelectExW(dlg, selbuf, 64, 101);
        CHECK(lstrcmpW(selbuf, L"sample.txt") == 0, "DlgDirSelectExW post-SEH mismatch");
        DestroyWindow(dlg);
    }
}

/* ============================================================================
 * 3. #12: AttachThreadInput >64-thread connected component (70 threads)
 * ============================================================================ */
#define ATTACH_N 70
typedef struct {
    HANDLE ready_ev;
    HANDLE action_ev;
    HANDLE done_ev;
    HANDLE quit_ev;
    HWND target_win;
    HWND got_focus;
    BOOL create_win;
    HWND own_win;
    DWORD tid;
} AttachThrCtx;

static DWORD WINAPI attach_worker(LPVOID arg)
{
    AttachThrCtx *c = (AttachThrCtx *)arg;
    MSG msg;
    c->tid = GetCurrentThreadId();
    PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
    if (c->create_win) {
        c->own_win = CreateWindowExW(0, L"STATIC", L"AT0", WS_POPUP | WS_VISIBLE,
                                     0, 0, 40, 40, NULL, NULL, GetModuleHandleW(NULL), NULL);
        if (c->own_win) SetFocus(c->own_win);
    }
    SetEvent(c->ready_ev);
    HANDLE waits[2] = { c->action_ev, c->quit_ev };
    for (;;) {
        DWORD w = MsgWaitForMultipleObjects(2, waits, FALSE, 5000, QS_ALLINPUT);
        if (w == WAIT_OBJECT_0) {
            ResetEvent(c->action_ev);
            if (c->target_win) {
                SetFocus(c->target_win);
                c->got_focus = GetFocus();
            }
            SetEvent(c->done_ev);
        } else if (w == WAIT_OBJECT_0 + 1 || w == WAIT_TIMEOUT) {
            break;
        } else {
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
    if (c->own_win) DestroyWindow(c->own_win);
    return 0;
}

static void test_attach_thread_input_over_64(void)
{
    AttachThrCtx ctx[ATTACH_N];
    HANDLE ths[ATTACH_N];
    memset(ctx, 0, sizeof ctx);
    memset(ths, 0, sizeof ths);

    HANDLE quit_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < ATTACH_N; i++) {
        ctx[i].ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        ctx[i].action_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        ctx[i].done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        ctx[i].quit_ev = quit_ev;
        ctx[i].create_win = (i == 0);
        ths[i] = CreateThread(NULL, 65536, attach_worker, &ctx[i], 0, NULL);
        CHECK(ths[i] != NULL, "CreateThread[%d] failed", i);
    }
    for (int i = 0; i < ATTACH_N; i++) {
        if (ths[i]) CHECK(WaitForSingleObject(ctx[i].ready_ev, 5000) == WAIT_OBJECT_0, "worker %d ready timeout", i);
    }
    CHECK(ctx[0].own_win != NULL, "worker 0 window creation failed");

    /* Chain 70 threads: T[0]-T[1]-...-T[69] (exceeds old 64-thread cap) */
    for (int i = 0; i < ATTACH_N - 1; i++) {
        CHECK(AttachThreadInput(ctx[i].tid, ctx[i + 1].tid, TRUE), "AttachThreadInput(%d,%d) failed", i, i + 1);
    }

    /* T[69] is 69 hops from T[0]: SetFocus(T[0]'s window) must succeed across the 70-thread queue */
    ctx[ATTACH_N - 1].target_win = ctx[0].own_win;
    SetEvent(ctx[ATTACH_N - 1].action_ev);
    CHECK(WaitForSingleObject(ctx[ATTACH_N - 1].done_ev, 5000) == WAIT_OBJECT_0, "T[69] action timeout");
    CHECK(ctx[ATTACH_N - 1].got_focus == ctx[0].own_win,
          "T[69] GetFocus=%p expected %p (BFS truncated at 64?)",
          (void *)ctx[ATTACH_N - 1].got_focus, (void *)ctx[0].own_win);

    /* Detach tail edge T[68]-T[69]: T[69] is no longer in T[0]'s queue */
    CHECK(AttachThreadInput(ctx[ATTACH_N - 2].tid, ctx[ATTACH_N - 1].tid, FALSE), "Detach tail failed");
    ctx[ATTACH_N - 1].got_focus = NULL;
    ResetEvent(ctx[ATTACH_N - 1].done_ev);
    SetEvent(ctx[ATTACH_N - 1].action_ev);
    CHECK(WaitForSingleObject(ctx[ATTACH_N - 1].done_ev, 5000) == WAIT_OBJECT_0, "T[69] post-detach timeout");
    CHECK(ctx[ATTACH_N - 1].got_focus == NULL,
          "T[69] unexpectedly focused T[0] after detach (%p)", (void *)ctx[ATTACH_N - 1].got_focus);

    for (int i = 0; i < ATTACH_N - 2; i++)
        AttachThreadInput(ctx[i].tid, ctx[i + 1].tid, FALSE);

    SetEvent(quit_ev);
    for (int i = 0; i < ATTACH_N; i++) {
        if (ths[i]) { WaitForSingleObject(ths[i], 5000); CloseHandle(ths[i]); }
        CloseHandle(ctx[i].ready_ev);
        CloseHandle(ctx[i].action_ev);
        CloseHandle(ctx[i].done_ev);
    }
    CloseHandle(quit_ev);
}

/* ============================================================================
 * 4. #13: GetKeyboardLayoutList & LoadKeyboardLayoutEx beyond 32 layouts
 * ============================================================================ */
static void test_kbd_layouts_over_32(void)
{
    static const WCHAR *klids[] = {
        L"00000409", L"00000407", L"00000807", L"0000040C", L"0000080C", L"00000809",
        L"00001809", L"00001009", L"0000040A", L"0000080A", L"00000816", L"00000416",
        L"00000410", L"00000413", L"0000041D", L"00000414", L"00000406", L"0000040B",
        L"0000040F", L"00000415", L"00000405", L"0000041B", L"0000040E", L"00000424",
        L"0000041A", L"0000081A", L"00000418", L"00000402", L"00000408", L"0000041F",
        L"00000419", L"00000422", L"00000423", L"00000425", L"00000426", L"00000427",
    };
    HKL loaded[36];
    int nloaded = 0;
    for (int i = 0; i < 36; i++) {
        HKL h = LoadKeyboardLayoutW(klids[i], 0);
        if (h) loaded[nloaded++] = h;
    }
    CHECK(nloaded >= 35, "LoadKeyboardLayoutW only loaded %d/36 layouts", nloaded);

    int total = GetKeyboardLayoutList(0, NULL);
    CHECK(total >= 35, "GetKeyboardLayoutList(0, NULL)=%d expected >=35 (capped at 32?)", total);

    HKL list[64];
    memset(list, 0, sizeof list);
    int got = GetKeyboardLayoutList(64, list);
    CHECK(got == total && got >= 35, "GetKeyboardLayoutList(64, list)=%d expected %d", got, total);

    /* LoadKeyboardLayoutEx must find & replace a layout at index >= 32 (past old [32] cap) */
    typedef HKL (WINAPI *pLklEx)(HKL, LPCWSTR, UINT);
    pLklEx fn_lklex = (pLklEx)(void *)GetProcAddress(GetModuleHandleA("user32.dll"), "LoadKeyboardLayoutEx");
    CHECK(fn_lklex != NULL, "LoadKeyboardLayoutEx export missing");
    if (fn_lklex && got >= 35) {
        HKL tail_hkl = list[got - 1];
        HKL repl = fn_lklex(tail_hkl, L"00000411", 0);
        CHECK(repl != NULL, "LoadKeyboardLayoutEx failed on layout at index %d (>31)", got - 1);
        if (repl) UnloadKeyboardLayout(repl);
    }

    for (int i = nloaded - 1; i >= 0; i--) UnloadKeyboardLayout(loaded[i]);
}

/* ============================================================================
 * 5. #15: NtUserBuildNameList size-query & error-code parity
 * ============================================================================ */
typedef struct {
    ULONG size;
    ULONG count;
    WCHAR strings[1];
} W32_NAME_LIST;

typedef NTSTATUS (WINAPI *pNtUserBuildNameList)(HWINSTA, ULONG, W32_NAME_LIST *, ULONG *);

static void test_ntuser_build_name_list(void)
{
    HMODULE w32 = LoadLibraryA("win32u.dll");
    CHECK(w32 != NULL, "LoadLibraryA(win32u.dll) failed");
    if (!w32) return;
    pNtUserBuildNameList fn = (pNtUserBuildNameList)(void *)GetProcAddress(w32, "NtUserBuildNameList");
    CHECK(fn != NULL, "NtUserBuildNameList missing");
    if (!fn) return;

    const ULONG hdr = (ULONG)offsetof(W32_NAME_LIST, strings[1]);

    /* NULL ret_size -> STATUS_INVALID_PARAMETER (0xC000000D) */
    CHECK(fn(NULL, 0, NULL, NULL) == (NTSTATUS)0xC000000D, "NULL ret_size should be STATUS_INVALID_PARAMETER");

    /* NULL buffer size query -> STATUS_BUFFER_TOO_SMALL (0xC0000023) with *ret_size populated */
    ULONG need = 0;
    NTSTATUS st = fn(NULL, 0, NULL, &need);
    CHECK(st == (NTSTATUS)0xC0000023, "NULL buf size query returned 0x%08lx expected 0xC0000023", (unsigned long)st);
    CHECK(need > hdr, "NULL buf size query need=%lu expected >%lu", (unsigned long)need, (unsigned long)hdr);

    /* Tiny (< hdr) buffer -> STATUS_BUFFER_TOO_SMALL + *ret_size == need, no overflow */
    struct { ULONG a; ULONG guard; } tiny = { 0x11111111u, 0xCAFEBABEu };
    ULONG need2 = 0;
    st = fn(NULL, 4, (W32_NAME_LIST *)&tiny, &need2);
    CHECK(st == (NTSTATUS)0xC0000023 && need2 == need, "tiny buf st=0x%08lx need2=%lu", (unsigned long)st, (unsigned long)need2);
    CHECK(tiny.guard == 0xCAFEBABEu, "tiny buf guard clobbered!");

    /* Exact hdr-sized buffer -> STATUS_BUFFER_TOO_SMALL + partial header filled */
    W32_NAME_LIST small_hdr;
    memset(&small_hdr, 0xAA, sizeof small_hdr);
    ULONG need3 = 0;
    st = fn(NULL, hdr, &small_hdr, &need3);
    CHECK(st == (NTSTATUS)0xC0000023 && need3 == need, "hdr buf st=0x%08lx need3=%lu", (unsigned long)st, (unsigned long)need3);
    CHECK(small_hdr.size == hdr && small_hdr.count >= 1 && small_hdr.strings[0] == 0,
          "hdr buf partial fields size=%lu count=%lu s0=%u",
          (unsigned long)small_hdr.size, (unsigned long)small_hdr.count, (unsigned)small_hdr.strings[0]);

    /* NULL buffer with nonzero size -> STATUS_ACCESS_VIOLATION (0xC0000005) */
    ULONG need_null_nz = 0;
    st = fn(NULL, 64, NULL, &need_null_nz);
    CHECK(st == (NTSTATUS)0xC0000005, "NULL buf nonzero size st=0x%08lx expected STATUS_ACCESS_VIOLATION", (unsigned long)st);

    /* Unmapped non-NULL buffer with size > 0 -> STATUS_ACCESS_VIOLATION (0xC0000005) */
    ULONG need_bad = 0;
    st = fn(NULL, 64, (W32_NAME_LIST *)(uintptr_t)0x1234, &need_bad);
    CHECK(st == (NTSTATUS)0xC0000005, "unmapped buf st=0x%08lx expected STATUS_ACCESS_VIOLATION", (unsigned long)st);

    /* Invalid winsta handle -> STATUS_INVALID_HANDLE (0xC0000008) even on size query */
    ULONG need_inv = 0;
    st = fn((HWINSTA)(uintptr_t)0xDEAD0, 0, NULL, &need_inv);
    CHECK(st == (NTSTATUS)0xC0000008, "invalid winsta st=0x%08lx expected STATUS_INVALID_HANDLE", (unsigned long)st);

    /* Exact required size -> STATUS_SUCCESS */
    if (need > hdr && need < 65536) {
        W32_NAME_LIST *full = (W32_NAME_LIST *)calloc(1, need);
        ULONG got_sz = 0;
        st = fn(NULL, need, full, &got_sz);
        CHECK(st == 0 && got_sz == need && full->count >= 1 && full->size == need,
              "exact buf st=0x%08lx got=%lu need=%lu count=%lu",
              (unsigned long)st, (unsigned long)got_sz, (unsigned long)need, (unsigned long)full->count);
        free(full);
    }

    /* Valid window station desktop list size query + NULL/nonzero probe */
    HWINSTA ws = GetProcessWindowStation();
    if (ws) {
        ULONG dneed = 0;
        st = fn(ws, 0, NULL, &dneed);
        CHECK(st == (NTSTATUS)0xC0000023 && dneed >= hdr,
              "winsta desktops size query st=0x%08lx dneed=%lu", (unsigned long)st, (unsigned long)dneed);
        ULONG dneed2 = 0;
        st = fn(ws, 64, NULL, &dneed2);
        CHECK(st == (NTSTATUS)0xC0000005,
              "winsta NULL buf nonzero size st=0x%08lx expected STATUS_ACCESS_VIOLATION", (unsigned long)st);
    }
}

/* ============================================================================
 * 6. #9, #11, #14: Cross-process SendMessageTimeoutW SEH unwind, LB_GETTEXT,
 *    and Cursor/Icon SHM >64px HiDPI + >64 concurrent slots + distinct bases
 * ============================================================================ */
#define WM_H25_PING_BACK (WM_APP + 1)
#define WM_H25_CALLBACK  (WM_APP + 2)
#define WM_H25_QUIT      (WM_APP + 3)

static HICON make_test_icon(int w, int h, int hx, int hy, BOOL is_icon, BOOL mono)
{
    ICONINFO ii;
    memset(&ii, 0, sizeof ii);
    ii.fIcon = is_icon;
    ii.xHotspot = (DWORD)hx;
    ii.yHotspot = (DWORD)hy;
    if (mono) {
        size_t stride = (((size_t)w + 15) / 16) * 2;
        BYTE *bits = (BYTE *)calloc(1, stride * (size_t)(2 * h));
        if (!bits) return NULL;
        ii.hbmMask = CreateBitmap(w, 2 * h, 1, 1, bits);
        free(bits);
        ii.hbmColor = NULL;
    } else {
        BITMAPINFO bi;
        memset(&bi, 0, sizeof bi);
        bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bi.bmiHeader.biWidth = w;
        bi.bmiHeader.biHeight = -h;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        void *px = NULL;
        ii.hbmColor = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &px, NULL, 0);
        if (px) memset(px, 0x7F, (size_t)w * (size_t)h * 4);
        ii.hbmMask = CreateBitmap(w, h, 1, 1, NULL);
    }
    HICON hi = CreateIconIndirect(&ii);
    if (ii.hbmColor) DeleteObject(ii.hbmColor);
    if (ii.hbmMask) DeleteObject(ii.hbmMask);
    return hi;
}

static LRESULT CALLBACK child_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_H25_PING_BACK) {
        HWND parent_w = (HWND)(uintptr_t)w;
        SendMessageW(parent_w, WM_H25_CALLBACK, 0x1234, 0);
        return 0x55AA;
    }
    if (m == WM_H25_QUIT) {
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static int run_child(const char *mode, const char *ev_name)
{
    if (strcmp(mode, "--slot-child") == 0) {
        HICON hi = make_test_icon(32, 32, 4, 5, TRUE, FALSE);
        printf("SLOT %08lx\n", (unsigned long)(uintptr_t)hi);
        fflush(stdout);
        HANDLE ev = OpenEventA(SYNCHRONIZE, FALSE, ev_name);
        if (ev) { WaitForSingleObject(ev, 8000); CloseHandle(ev); }
        if (hi) DestroyIcon(hi);
        return 0;
    }

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = child_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H25ChildCls";
    RegisterClassW(&wc);

    HWND hw = CreateWindowExW(0, L"H25ChildCls", L"Child", WS_OVERLAPPED,
                              0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    HWND lb = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD | LBS_HASSTRINGS,
                              0, 0, 80, 80, hw, NULL, wc.hInstance, NULL);
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"CrossProcListItem_H25");

    /* Create 70 concurrent 16x16 icons (overflowing the 64 inline slots!) + 128x128 HiDPI color + 96x96 mono */
    HICON many[70];
    for (int i = 0; i < 70; i++) many[i] = make_test_icon(16, 16, 1, 2, TRUE, FALSE);
    HICON big_color = make_test_icon(128, 128, 11, 22, FALSE, FALSE);
    HICON big_mono  = make_test_icon(96, 96, 7, 9, FALSE, TRUE);

    printf("READY %08lx %08lx %08lx %08lx %08lx\n",
           (unsigned long)(uintptr_t)hw,
           (unsigned long)(uintptr_t)lb,
           (unsigned long)(uintptr_t)many[69],
           (unsigned long)(uintptr_t)big_color,
           (unsigned long)(uintptr_t)big_mono);
    fflush(stdout);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    for (int i = 0; i < 70; i++) if (many[i]) DestroyIcon(many[i]);
    if (big_color) DestroyIcon(big_color);
    if (big_mono) DestroyCursor((HCURSOR)big_mono);
    DestroyWindow(hw);
    return 0;
}

static volatile LONG g_throw_on_cb = 0;
static LRESULT CALLBACK parent_cb_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_H25_CALLBACK && InterlockedCompareExchange(&g_throw_on_cb, 0, 1) == 1)
        RaiseException(EXC_H25_TEST, 0, 0, NULL);
    return DefWindowProcW(h, m, w, l);
}

static BOOL spawn_child_pipe(const char *args, PROCESS_INFORMATION *pi, HANDLE *rd_out)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return FALSE;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    char exe[MAX_PATH], cmd[MAX_PATH + 128];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, args);

    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    memset(pi, 0, sizeof *pi);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, pi);
    CloseHandle(wr);
    if (!ok) { CloseHandle(rd); return FALSE; }
    *rd_out = rd;
    return TRUE;
}

static BOOL read_pipe_line(HANDLE rd, char *buf, size_t cap)
{
    size_t n = 0;
    while (n + 1 < cap) {
        char ch = 0;
        DWORD got = 0;
        if (!ReadFile(rd, &ch, 1, &got, NULL) || got == 0) break;
        if (ch == '\n') break;
        if (ch != '\r') buf[n++] = ch;
    }
    buf[n] = 0;
    return n > 0;
}

static void check_foreign_icon(HICON h, int exp_w, int exp_h, int exp_hx, int exp_hy, BOOL exp_icon, BOOL exp_color, const char *label)
{
    ICONINFO ii;
    memset(&ii, 0, sizeof ii);
    BOOL ok = GetIconInfo(h, &ii);
    CHECK(ok, "%s: cross-process GetIconInfo(%p) failed (err=%lu)", label, (void *)h, GetLastError());
    if (ok) {
        CHECK(ii.fIcon == exp_icon, "%s: fIcon=%d expected %d", label, ii.fIcon, exp_icon);
        CHECK((int)ii.xHotspot == exp_hx && (int)ii.yHotspot == exp_hy,
              "%s: hotspot=(%lu,%lu) expected (%d,%d)", label, ii.xHotspot, ii.yHotspot, exp_hx, exp_hy);
        BITMAP bm;
        memset(&bm, 0, sizeof bm);
        if (exp_color) {
            CHECK(ii.hbmColor != NULL, "%s: hbmColor is NULL", label);
            if (ii.hbmColor && GetObjectW(ii.hbmColor, sizeof bm, &bm)) {
                CHECK(bm.bmWidth == exp_w && bm.bmHeight == exp_h,
                      "%s: color size=%ldx%ld expected %dx%d", label, bm.bmWidth, bm.bmHeight, exp_w, exp_h);
            }
        } else {
            CHECK(ii.hbmColor == NULL && ii.hbmMask != NULL, "%s: mono bitmaps mismatch", label);
            if (ii.hbmMask && GetObjectW(ii.hbmMask, sizeof bm, &bm)) {
                CHECK(bm.bmWidth == exp_w && bm.bmHeight == exp_h * 2,
                      "%s: mono mask size=%ldx%ld expected %dx%d", label, bm.bmWidth, bm.bmHeight, exp_w, exp_h * 2);
            }
        }
        if (ii.hbmColor) DeleteObject(ii.hbmColor);
        if (ii.hbmMask) DeleteObject(ii.hbmMask);
    }
    SetLastError(0);
    BOOL d = DestroyIcon(h);
    CHECK(!d && GetLastError() == 1435 /* ERROR_DESTROY_OBJECT_OF_OTHER_THREAD */,
          "%s: DestroyIcon(foreign) ret=%d err=%lu expected 0/1435", label, d, GetLastError());
}

static void test_xproc_and_cursor_shm(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = parent_cb_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H25ParentCbCls";
    RegisterClassW(&wc);
    HWND pw = CreateWindowExW(0, L"H25ParentCbCls", L"Par", WS_OVERLAPPED,
                              0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
    CHECK(pw != NULL, "CreateWindow parent_cb failed");

    PROCESS_INFORMATION pi;
    HANDLE rd = NULL;
    CHECK(spawn_child_pipe("--xproc-child none", &pi, &rd), "spawn --xproc-child failed");
    if (rd) {
        char line[256] = { 0 };
        CHECK(read_pipe_line(rd, line, sizeof line), "read child READY failed");
        CloseHandle(rd);

        unsigned long hw_v = 0, lb_v = 0, h70_v = 0, h128_v = 0, h96_v = 0;
        CHECK(sscanf(line, "READY %lx %lx %lx %lx %lx", &hw_v, &lb_v, &h70_v, &h128_v, &h96_v) == 5,
              "parse child READY failed: '%s'", line);

        HWND chw = (HWND)(uintptr_t)hw_v;
        HWND clb = (HWND)(uintptr_t)lb_v;
        HICON h70  = (HICON)(uintptr_t)h70_v;
        HICON h128 = (HICON)(uintptr_t)h128_v;
        HICON h96  = (HICON)(uintptr_t)h96_v;

        /* #11: Verify cross-process 70th (>64 slots), 128x128 HiDPI color (>64px), 96x96 mono (>64px) */
        check_foreign_icon(h70,  16,  16,  8,  8, TRUE,  TRUE,  "70th_overflow_icon");
        check_foreign_icon(h128, 128, 128, 11, 22, FALSE, TRUE,  "128x128_hidpi_color");
        check_foreign_icon(h96,  96,  96,  7,  9, FALSE, FALSE, "96x96_hidpi_mono");

        /* #14: Cross-process LB_GETTEXTA & LB_GETTEXTW */
        char abuf[64] = { 0 };
        LRESULT alen = SendMessageA(clb, LB_GETTEXT, 0, (LPARAM)abuf);
        CHECK(alen == 21 && strcmp(abuf, "CrossProcListItem_H25") == 0,
              "xproc LB_GETTEXTA len=%ld text='%s'", (long)alen, abuf);
        WCHAR wbuf[64] = { 0 };
        LRESULT wlen = SendMessageW(clb, LB_GETTEXT, 0, (LPARAM)wbuf);
        CHECK(wlen == 21 && lstrcmpW(wbuf, L"CrossProcListItem_H25") == 0,
              "xproc LB_GETTEXTW len=%ld", (long)wlen);

        /* #9: Cross-process SendMessageTimeoutW (no SMTO_BLOCK) pumping callback that raises SEH */
        for (int iter = 0; iter < 3; iter++) {
            DWORD_PTR res = 0;
            InterlockedExchange(&g_throw_on_cb, 1);
            InterlockedExchange(&g_expect_exc, 1);
            if (setjmp(g_jb) == 0) {
                SendMessageTimeoutW(chw, WM_H25_PING_BACK, (WPARAM)pw, 0, SMTO_NORMAL, 3000, &res);
                InterlockedExchange(&g_expect_exc, 0);
                CHECK(0, "xproc SendMessageTimeoutW callback did not throw SEH");
            } else {
                CHECK(g_caught_code == EXC_H25_TEST, "xproc SEH code mismatch");
            }
            InterlockedExchange(&g_throw_on_cb, 0);
        }
        /* Subsequent normal cross-process SendMessageTimeoutW succeeds */
        DWORD_PTR res2 = 0;
        CHECK(SendMessageTimeoutW(chw, WM_H25_PING_BACK, (WPARAM)pw, 0, SMTO_NORMAL, 3000, &res2) && res2 == 0x55AA,
              "post-SEH xproc SendMessageTimeoutW failed res=%lx", (unsigned long)res2);

        /* #11: Verify multiple concurrent processes get distinct non-overlapping icon bases */
        char ev_name[64];
        snprintf(ev_name, sizeof ev_name, "Local\\H25SlotEv_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, ev_name);
        PROCESS_INFORMATION spi[3];
        HANDLE srd[3] = { NULL, NULL, NULL };
        unsigned long bases[4] = { h70_v & ~0x7FFFu, 0, 0, 0 };
        char sargs[96];
        snprintf(sargs, sizeof sargs, "--slot-child %s", ev_name);
        for (int i = 0; i < 3; i++) {
            if (spawn_child_pipe(sargs, &spi[i], &srd[i])) {
                char sl[64] = { 0 };
                if (read_pipe_line(srd[i], sl, sizeof sl)) {
                    unsigned long hv = 0;
                    if (sscanf(sl, "SLOT %lx", &hv) == 1) bases[i + 1] = hv & ~0x7FFFu;
                }
                CloseHandle(srd[i]);
            }
        }
        for (int i = 0; i < 4; i++) {
            CHECK(bases[i] != 0, "process %d got zero icon base", i);
            for (int j = i + 1; j < 4; j++)
                CHECK(bases[i] != bases[j], "concurrent processes %d and %d collided on icon base 0x%08lx", i, j, bases[i]);
        }
        if (ev) { SetEvent(ev); CloseHandle(ev); }
        for (int i = 0; i < 3; i++) {
            if (spi[i].hProcess) {
                WaitForSingleObject(spi[i].hProcess, 5000);
                CloseHandle(spi[i].hProcess);
                CloseHandle(spi[i].hThread);
            }
        }

        PostMessageW(chw, WM_H25_QUIT, 0, 0);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }

    if (pw) DestroyWindow(pw);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && (strcmp(argv[1], "--xproc-child") == 0 || strcmp(argv[1], "--slot-child") == 0))
        return run_child(argv[1], argv[2]);

    PVOID veh = AddVectoredExceptionHandler(1, h25_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler failed");

    test_user32_seh_unwind();
    test_clipboard_and_dlgdir_unwind();
    test_attach_thread_input_over_64();
    test_kbd_layouts_over_32();
    test_ntuser_build_name_list();
    test_xproc_and_cursor_shm();

    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_fails != 0) {
        fprintf(stderr, "TEST_H25_UI_REM_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H25_UI_REM_1440 OK\n");
    return 0;
}
