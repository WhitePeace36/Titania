/*
 * test_s119_wave1_1440.c: Regression tests for Sweep-119 Wave 1 (7 confirmed Win11 26100 bugs):
 *   1. S119-OPEN-1: Synchronous sockets (WSASocket(...,0), SO_OPENTYPE) rejected by IOCP & TPIO (ERROR_INVALID_PARAMETER=87)
 *   2. S119-OPEN-2: PostThreadMessageA/W to non-GUI thread fails ERROR_INVALID_THREAD_ID (1444) without creating queue;
 *                   GDI32 entry points (CreateCompatibleDC, CreateSolidBrush, CreateRectRgn, GetDC) convert thread to GUI
 *   3. S119-OPEN-4: SHCreateThread / SHCreateThreadWithHandle honor CTF_COINIT_MTA, CTF_OLEINITIALIZE, CTF_FREELIBANDEXIT,
 *                   and always convert worker threads to GUI threads (IsGUIThread(FALSE) == 1)
 *   4. S119-OPEN-7: CreateDispatcherQueueController(DQTYPE_THREAD_DEDICATED, DQTAT_COM_NONE) -> E_INVALIDARG;
 *                   DQTYPE_THREAD_CURRENT accepts NONE/ASTA/STA/3
 *   5. S119-OPEN-12: BeginPaint hides caret, EndPaint restores hide count, DestroyWindow clears caret (LastError preserved)
 *   6. S119-OPEN-15: GdiplusStartup clears LastError to 0 on success (GdiplusShutdown preserves LastError)
 *   7. S119-OPEN-16: timeSetEvent clears LastError to 0 on success
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <shlwapi.h>
#include <mmsystem.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static const DWORD SEED = 0x13572468u;

/* =========================================================================
 * 1. S119-OPEN-1: Sync sockets rejected in IOCP / CreateThreadpoolIo / BindIoCompletionCallback
 * ========================================================================= */
static VOID CALLBACK dummy_tpio_cb(PTP_CALLBACK_INSTANCE i, void *c, void *o, ULONG r, ULONG_PTR n, PTP_IO io)
{
    (void)i; (void)c; (void)o; (void)r; (void)n; (void)io;
}
static VOID CALLBACK dummy_bind_cb(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)err; (void)bytes; (void)ov;
}

static void test_s119_open_1_sock_iocp(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    /* Default socket() and WSASocket(..., WSA_FLAG_OVERLAPPED) MUST succeed */
    for (int k = 0; k < 2; k++) {
        SOCKET s1 = (k == 0) ? socket(AF_INET, SOCK_STREAM, 0)
                             : WSASocketW(AF_INET, SOCK_STREAM, 0, NULL, 0, WSA_FLAG_OVERLAPPED);
        SOCKET s2 = (k == 0) ? socket(AF_INET, SOCK_STREAM, 0)
                             : WSASocketW(AF_INET, SOCK_STREAM, 0, NULL, 0, WSA_FLAG_OVERLAPPED);
        CHECK(s1 != INVALID_SOCKET && s2 != INVALID_SOCKET, "overlapped sock[%d]", k);
        SetLastError(SEED);
        HANDLE iocp = CreateIoCompletionPort((HANDLE)s1, NULL, 1, 0);
        CHECK(iocp != NULL && GetLastError() == SEED, "overlapped IOCP[%d] ok=%d err=%lu", k, iocp != NULL, (unsigned long)GetLastError());
        if (iocp) CloseHandle(iocp);
        SetLastError(SEED);
        PTP_IO tpio = CreateThreadpoolIo((HANDLE)s2, dummy_tpio_cb, NULL, NULL);
        CHECK(tpio != NULL && GetLastError() == SEED, "overlapped TPIO[%d] ok=%d err=%lu", k, tpio != NULL, (unsigned long)GetLastError());
        if (tpio) CloseThreadpoolIo(tpio);
        closesocket(s1);
        closesocket(s2);
    }

    /* Synchronous sockets: WSASocket(..., 0), SO_OPENTYPE=SO_SYNCHRONOUS_NONALERT, SO_OPENTYPE=SO_SYNCHRONOUS_ALERT */
    static const int open_types[3] = { -1, 0x20 /* SO_SYNCHRONOUS_NONALERT */, 0x10 /* SO_SYNCHRONOUS_ALERT */ };
    for (int k = 0; k < 3; k++) {
        int ot0 = 0;
        if (open_types[k] >= 0) {
            int ot = open_types[k];
            setsockopt(INVALID_SOCKET, SOL_SOCKET, 0x7008 /* SO_OPENTYPE */, (const char *)&ot, sizeof ot);
        }
        SOCKET s1 = (open_types[k] < 0) ? WSASocketW(AF_INET, SOCK_STREAM, 0, NULL, 0, 0) : socket(AF_INET, SOCK_STREAM, 0);
        SOCKET s2 = (open_types[k] < 0) ? WSASocketW(AF_INET, SOCK_STREAM, 0, NULL, 0, 0) : socket(AF_INET, SOCK_STREAM, 0);
        SOCKET s3 = (open_types[k] < 0) ? WSASocketW(AF_INET, SOCK_STREAM, 0, NULL, 0, 0) : socket(AF_INET, SOCK_STREAM, 0);
        if (open_types[k] >= 0) {
            setsockopt(INVALID_SOCKET, SOL_SOCKET, 0x7008, (const char *)&ot0, sizeof ot0);
        }
        CHECK(s1 != INVALID_SOCKET && s2 != INVALID_SOCKET && s3 != INVALID_SOCKET, "sync sock[%d]", k);

        SetLastError(SEED);
        HANDLE iocp = CreateIoCompletionPort((HANDLE)s1, NULL, 1, 0);
        DWORD e1 = GetLastError();
        CHECK(iocp == NULL && e1 == ERROR_INVALID_PARAMETER, "sync IOCP[%d] ok=%d err=%lu (want 87)", k, iocp != NULL, (unsigned long)e1);
        if (iocp) CloseHandle(iocp);

        SetLastError(SEED);
        PTP_IO tpio = CreateThreadpoolIo((HANDLE)s2, dummy_tpio_cb, NULL, NULL);
        DWORD e2 = GetLastError();
        CHECK(tpio == NULL && e2 == ERROR_INVALID_PARAMETER, "sync TPIO[%d] ok=%d err=%lu (want 87)", k, tpio != NULL, (unsigned long)e2);
        if (tpio) CloseThreadpoolIo(tpio);

        SetLastError(SEED);
        BOOL b = BindIoCompletionCallback((HANDLE)s3, dummy_bind_cb, 0);
        DWORD e3 = GetLastError();
        CHECK(!b && e3 == ERROR_INVALID_PARAMETER, "sync BindIo[%d] ok=%d err=%lu (want 87)", k, (int)b, (unsigned long)e3);

        closesocket(s1);
        closesocket(s2);
        closesocket(s3);
    }

    WSACleanup();
}

/* =========================================================================
 * 2. S119-OPEN-2: PostThreadMessage non-GUI rejection + GDI32 IsGUIThread conversion
 * ========================================================================= */
typedef struct {
    int kind;
    BOOL before;
    BOOL after;
    DWORD err_after;
} GuiJob;

static DWORD WINAPI gui_thread_proc(void *p)
{
    GuiJob *j = (GuiJob *)p;
    j->before = IsGUIThread(FALSE);
    SetLastError(SEED);
    if (j->kind == 0) {
        HDC dc = CreateCompatibleDC(NULL);
        j->err_after = GetLastError();
        if (dc) DeleteDC(dc);
    } else if (j->kind == 1) {
        HBRUSH br = CreateSolidBrush(RGB(1, 2, 3));
        j->err_after = GetLastError();
        if (br) DeleteObject(br);
    } else if (j->kind == 2) {
        HRGN rgn = CreateRectRgn(0, 0, 10, 10);
        j->err_after = GetLastError();
        if (rgn) DeleteObject(rgn);
    } else if (j->kind == 3) {
        HDC dc = GetDC(NULL);
        j->err_after = GetLastError();
        if (dc) ReleaseDC(NULL, dc);
    } else if (j->kind == 4) {
        BOOL ok = PostThreadMessageW(GetCurrentThreadId(), WM_APP + 5, 0, 0);
        j->err_after = ok ? SEED : GetLastError();
    }
    j->after = IsGUIThread(FALSE);
    return 0;
}

typedef struct {
    HANDLE ev_ready1, ev_go1, ev_ready2, ev_go2;
    BOOL gui_after_fail;
    int got_msg;
} PtmJob;

static DWORD WINAPI ptm_worker_proc(void *p)
{
    PtmJob *j = (PtmJob *)p;
    MSG m;
    SetEvent(j->ev_ready1);
    WaitForSingleObject(j->ev_go1, 4000);
    j->gui_after_fail = IsGUIThread(FALSE);
    PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
    SetEvent(j->ev_ready2);
    WaitForSingleObject(j->ev_go2, 4000);
    if (PeekMessageW(&m, NULL, WM_APP + 1, WM_APP + 1, PM_REMOVE)) j->got_msg = 1;
    return 0;
}

static void test_s119_open_2_gui_ptm(void)
{
    /* GDI32 + self PostThreadMessage convert thread to GUI while preserving LastError */
    static const char *const names[5] = { "CreateCompatibleDC", "CreateSolidBrush", "CreateRectRgn", "GetDC(NULL)", "PostThreadMessage(self)" };
    for (int k = 0; k < 5; k++) {
        GuiJob j = { k, -1, -1, 0 };
        HANDLE t = CreateThread(NULL, 0, gui_thread_proc, &j, 0, NULL);
        CHECK(t != NULL, "CreateThread gui[%s]", names[k]);
        if (t) { WaitForSingleObject(t, 4000); CloseHandle(t); }
        CHECK(j.before == 0 && j.after == 1, "IsGUIThread %s before=%d after=%d", names[k], j.before, j.after);
        CHECK(j.err_after == SEED, "LastError %s got=%lu want=%lu", names[k], (unsigned long)j.err_after, (unsigned long)SEED);
    }

    /* PostThreadMessageW & PostThreadMessageA to non-GUI thread fail 1444 without making target GUI */
    for (int ansi = 0; ansi < 2; ansi++) {
        PtmJob j;
        memset(&j, 0, sizeof j);
        j.ev_ready1 = CreateEventW(NULL, TRUE, FALSE, NULL);
        j.ev_go1 = CreateEventW(NULL, TRUE, FALSE, NULL);
        j.ev_ready2 = CreateEventW(NULL, TRUE, FALSE, NULL);
        j.ev_go2 = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD tid = 0;
        HANDLE t = CreateThread(NULL, 0, ptm_worker_proc, &j, 0, &tid);
        CHECK(t != NULL, "CreateThread ptm[%d]", ansi);
        WaitForSingleObject(j.ev_ready1, 4000);

        SetLastError(SEED);
        BOOL ok1 = ansi ? PostThreadMessageA(tid, WM_APP + 1, 0, 0) : PostThreadMessageW(tid, WM_APP + 1, 0, 0);
        DWORD e1 = GetLastError();
        CHECK(!ok1 && e1 == ERROR_INVALID_THREAD_ID, "PTM[%d] non-GUI ok=%d err=%lu (want 1444)", ansi, (int)ok1, (unsigned long)e1);

        /* Also WM_HOTKEY to non-GUI thread must fail 1444 without allocating queue */
        SetLastError(SEED);
        BOOL ok_hk = PostThreadMessageW(tid, WM_HOTKEY, 0, 0);
        DWORD e_hk = GetLastError();
        CHECK(!ok_hk && e_hk == ERROR_INVALID_THREAD_ID, "PTM[%d] WM_HOTKEY non-GUI ok=%d err=%lu", ansi, (int)ok_hk, (unsigned long)e_hk);

        SetEvent(j.ev_go1);
        WaitForSingleObject(j.ev_ready2, 4000);
        BOOL ok2 = ansi ? PostThreadMessageA(tid, WM_APP + 1, 0, 0) : PostThreadMessageW(tid, WM_APP + 1, 0, 0);
        CHECK(ok2 != 0, "PTM[%d] after GUI ok=%d", ansi, (int)ok2);
        SetEvent(j.ev_go2);
        WaitForSingleObject(t, 4000);
        CloseHandle(t);
        CloseHandle(j.ev_ready1); CloseHandle(j.ev_go1);
        CloseHandle(j.ev_ready2); CloseHandle(j.ev_go2);

        CHECK(j.gui_after_fail == 0, "PTM[%d] target became GUI after failed post!", ansi);
        CHECK(j.got_msg == 1, "PTM[%d] target did not receive second post", ansi);
    }
}

/* =========================================================================
 * 3. S119-OPEN-4: SHCreateThread & SHCreateThreadWithHandle flags + GUI thread
 * ========================================================================= */
typedef struct {
    HANDLE done;
    HANDLE thread;
    HRESULT apt_hr;
    int apt_type;
    int apt_qual;
    HRESULT ole_set;
    BOOL is_gui;
} ShResult;

static DWORD WINAPI sh_worker_proc(void *p)
{
    ShResult *r = (ShResult *)p;
    HMODULE hcb = LoadLibraryW(L"combase.dll");
    typedef HRESULT (WINAPI *pfn_CoGetApt)(int *, int *);
    pfn_CoGetApt fn_apt = hcb ? (pfn_CoGetApt)(void *)GetProcAddress(hcb, "CoGetApartmentType") : NULL;
    r->apt_type = -1; r->apt_qual = -1;
    r->apt_hr = fn_apt ? fn_apt(&r->apt_type, &r->apt_qual) : E_NOTIMPL;
    HMODULE ho = LoadLibraryW(L"ole32.dll");
    typedef HRESULT (WINAPI *pfn_OleSetClip)(void *);
    pfn_OleSetClip fn_set = ho ? (pfn_OleSetClip)(void *)GetProcAddress(ho, "OleSetClipboard") : NULL;
    r->ole_set = fn_set ? fn_set(NULL) : E_NOTIMPL;
    r->is_gui = IsGUIThread(FALSE);
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &r->thread, SYNCHRONIZE, FALSE, 0);
    if (r->done) SetEvent(r->done);
    return 0x42;
}

static void test_s119_open_4_shcreatethread(void)
{
    HMODULE hshl = LoadLibraryW(L"shlwapi.dll");
    HMODULE hshc = LoadLibraryW(L"shcore.dll");
    typedef BOOL (WINAPI *pfn_SHCT)(LPTHREAD_START_ROUTINE, void *, DWORD, LPTHREAD_START_ROUTINE);
    typedef BOOL (WINAPI *pfn_SHCTH)(LPTHREAD_START_ROUTINE, void *, DWORD, LPTHREAD_START_ROUTINE, HANDLE *);
    pfn_SHCT fn_shct = hshl ? (pfn_SHCT)(void *)GetProcAddress(hshl, "SHCreateThread") : NULL;
    pfn_SHCTH fn_shcth = hshc ? (pfn_SHCTH)(void *)GetProcAddress(hshc, "SHCreateThreadWithHandle") : NULL;
    CHECK(fn_shct != NULL && fn_shcth != NULL, "SHCreateThread(WithHandle) exports");
    if (!fn_shct || !fn_shcth) return;

    static const struct {
        const char *name;
        DWORD flags;
        HRESULT exp_apt_hr;
        int exp_apt_type;
        HRESULT exp_ole_set;
    } cases[] = {
        { "none",           0x0000, CO_E_NOTINITIALIZED, -1, CO_E_NOTINITIALIZED },
        { "coinit_sta",     0x0008, S_OK,                 3, CO_E_NOTINITIALIZED },
        { "coinit_mta",     0x1000, S_OK,                 1, CO_E_NOTINITIALIZED },
        { "oleinitialize",  0x0800, S_OK,                 3, S_OK                },
        { "freelibandexit", 0x0010, CO_E_NOTINITIALIZED, -1, CO_E_NOTINITIALIZED },
    };

    for (int api = 0; api < 2; api++) {
        for (int i = 0; i < (int)(sizeof cases / sizeof *cases); i++) {
            ShResult r;
            memset(&r, 0, sizeof r);
            r.done = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE th = NULL;
            SetLastError(SEED);
            BOOL ok = (api == 0) ? fn_shct(sh_worker_proc, &r, cases[i].flags, NULL)
                                 : fn_shcth(sh_worker_proc, &r, cases[i].flags, NULL, &th);
            DWORD err = GetLastError();
            CHECK(ok != 0, "SHCreateThread[%d/%s] failed err=%lu", api, cases[i].name, (unsigned long)err);
            if (api == 0) CHECK(err == 0, "SHCreateThread[%s] LastError=%lu (want 0)", cases[i].name, (unsigned long)err);
            CHECK(WaitForSingleObject(r.done, 4000) == WAIT_OBJECT_0, "SHCreateThread[%d/%s] wait", api, cases[i].name);
            if (th) {
                WaitForSingleObject(th, 4000);
                DWORD ec = 0;
                CHECK(GetExitCodeThread(th, &ec) && ec == 0x42, "SHCreateThreadWithHandle[%s] exit=%#lx", cases[i].name, (unsigned long)ec);
                CloseHandle(th);
            }
            if (r.thread) {
                CHECK(WaitForSingleObject(r.thread, 4000) == WAIT_OBJECT_0, "SHCreateThread[%d/%s] thread exit wait", api, cases[i].name);
                CloseHandle(r.thread);
            }
            CloseHandle(r.done);
            CHECK(r.apt_hr == cases[i].exp_apt_hr, "SHCT[%d/%s] apt_hr=%#lx (want %#lx)", api, cases[i].name, (unsigned long)r.apt_hr, (unsigned long)cases[i].exp_apt_hr);
            if (cases[i].exp_apt_hr == S_OK) {
                CHECK(r.apt_type == cases[i].exp_apt_type && r.apt_qual == 0,
                      "SHCT[%d/%s] apt=%d/%d (want %d/0)", api, cases[i].name, r.apt_type, r.apt_qual, cases[i].exp_apt_type);
            }
            CHECK(r.ole_set == cases[i].exp_ole_set, "SHCT[%d/%s] ole_set=%#lx (want %#lx)", api, cases[i].name, (unsigned long)r.ole_set, (unsigned long)cases[i].exp_ole_set);
            CHECK(r.is_gui == 1, "SHCT[%d/%s] is_gui=%d (want 1)", api, cases[i].name, r.is_gui);
        }
    }
}

/* =========================================================================
 * 4. S119-OPEN-7: CreateDispatcherQueueController(DEDICATED, NONE) -> E_INVALIDARG
 * ========================================================================= */
typedef struct { DWORD dwSize; int threadType; int apartmentType; } DqOpts;
typedef struct { void *const *vtbl; } ComRaw;

typedef struct {
    HRESULT (WINAPI *fn)(DqOpts, void **);
    int apt;
    HRESULT hr;
    int got_ctrl;
} DqCurJob;

static DWORD WINAPI dq_current_thread_proc(void *p)
{
    DqCurJob *j = (DqCurJob *)p;
    void *ctrl = NULL;
    DqOpts opt = { sizeof opt, 2 /* CURRENT */, j->apt };
    j->hr = j->fn(opt, &ctrl);
    j->got_ctrl = (ctrl != NULL);
    if (ctrl) ((ULONG (WINAPI *)(void *))((ComRaw *)ctrl)->vtbl[2])(ctrl);
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
    return 0;
}

static void test_s119_open_7_dq(void)
{
    HMODULE hcm = LoadLibraryW(L"coremessaging.dll");
    CHECK(hcm != NULL, "LoadLibrary coremessaging.dll");
    if (!hcm) return;
    typedef HRESULT (WINAPI *pfn_CDQC)(DqOpts, void **);
    pfn_CDQC fn = (pfn_CDQC)(void *)GetProcAddress(hcm, "CreateDispatcherQueueController");
    CHECK(fn != NULL, "GetProcAddress CreateDispatcherQueueController");
    if (!fn) return;

    /* Dedicated + NONE -> E_INVALIDARG */
    void *ctrl = (void *)(uintptr_t)0xdead;
    DqOpts opt_bad = { sizeof opt_bad, 1 /* DEDICATED */, 0 /* NONE */ };
    HRESULT hr = fn(opt_bad, &ctrl);
    CHECK(hr == E_INVALIDARG, "DQ dedicated.none hr=%#lx (want E_INVALIDARG)", (unsigned long)hr);

    /* Dedicated + ASTA / STA -> S_OK */
    for (int apt = 1; apt <= 2; apt++) {
        ctrl = NULL;
        DqOpts opt = { sizeof opt, 1 /* DEDICATED */, apt };
        hr = fn(opt, &ctrl);
        CHECK(hr == S_OK && ctrl != NULL, "DQ dedicated apt=%d hr=%#lx", apt, (unsigned long)hr);
        if (ctrl) ((ULONG (WINAPI *)(void *))((ComRaw *)ctrl)->vtbl[2])(ctrl);
    }

    /* Current + NONE / ASTA / STA / 3 -> S_OK on dedicated helper threads */
    for (int apt = 0; apt <= 3; apt++) {
        DqCurJob j = { fn, apt, E_FAIL, 0 };
        HANDLE t = CreateThread(NULL, 0, dq_current_thread_proc, &j, 0, NULL);
        CHECK(t != NULL, "CreateThread DQ current apt=%d", apt);
        if (t) { WaitForSingleObject(t, 4000); CloseHandle(t); }
        CHECK(j.hr == S_OK && j.got_ctrl == 1, "DQ current apt=%d hr=%#lx ctrl=%d", apt, (unsigned long)j.hr, j.got_ctrl);
    }
}

/* =========================================================================
 * 5. S119-OPEN-12: BeginPaint/EndPaint caret hide/restore & DestroyWindow caret cleanup
 * ========================================================================= */
static void test_s119_open_12_caret(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"S119CaretWnd";
    RegisterClassW(&wc);

    HWND w1 = CreateWindowExW(0, L"S119CaretWnd", L"C1", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 120, 90, NULL, NULL, wc.hInstance, NULL);
    HWND w2 = CreateWindowExW(0, L"S119CaretWnd", L"C2", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 140, 10, 120, 90, NULL, NULL, wc.hInstance, NULL);
    CHECK(w1 != NULL && w2 != NULL, "CreateWindow caret");
    if (!w1 || !w2) return;

    DWORD tid = GetCurrentThreadId();
    GUITHREADINFO g;
    PAINTSTRUCT ps;

    /* A: Visible caret hidden in BeginPaint, restored in EndPaint, LastError preserved */
    CHECK(CreateCaret(w1, NULL, 2, 16), "CreateCaret");
    CHECK(SetCaretPos(33, 44), "SetCaretPos");
    CHECK(ShowCaret(w1), "ShowCaret");

    memset(&g, 0, sizeof g); g.cbSize = sizeof g;
    CHECK(GetGUIThreadInfo(tid, &g), "GetGUIThreadInfo g0");
    CHECK(g.hwndCaret == w1 && (g.flags & GUI_CARETBLINKING) != 0, "g0 hwnd=%p blink=%d", (void *)g.hwndCaret, (int)((g.flags & GUI_CARETBLINKING) != 0));

    /* Painting an unrelated window w2 must NOT hide w1's caret */
    InvalidateRect(w2, NULL, FALSE);
    SetLastError(SEED);
    HDC dc2 = BeginPaint(w2, &ps);
    CHECK(dc2 != NULL && GetLastError() == SEED, "BeginPaint(w2) dc=%p err=%lu", (void *)dc2, (unsigned long)GetLastError());
    memset(&g, 0, sizeof g); g.cbSize = sizeof g;
    GetGUIThreadInfo(tid, &g);
    CHECK(g.hwndCaret == w1 && (g.flags & GUI_CARETBLINKING) != 0, "unrelated BeginPaint hid caret!");
    EndPaint(w2, &ps);

    /* Painting w1 hides w1's caret and preserves LastError */
    InvalidateRect(w1, NULL, FALSE);
    SetLastError(SEED);
    HDC dc1 = BeginPaint(w1, &ps);
    DWORD bp_err = GetLastError();
    CHECK(dc1 != NULL && bp_err == SEED, "BeginPaint(w1) dc=%p err=%lu (want SEED)", (void *)dc1, (unsigned long)bp_err);
    memset(&g, 0, sizeof g); g.cbSize = sizeof g;
    GetGUIThreadInfo(tid, &g);
    CHECK(g.hwndCaret == w1 && (g.flags & GUI_CARETBLINKING) == 0, "g1 hwnd=%p blink=%d (want 0)", (void *)g.hwndCaret, (int)((g.flags & GUI_CARETBLINKING) != 0));

    SetLastError(SEED);
    CHECK(EndPaint(w1, &ps) && GetLastError() == SEED, "EndPaint(w1) err=%lu", (unsigned long)GetLastError());
    memset(&g, 0, sizeof g); g.cbSize = sizeof g;
    GetGUIThreadInfo(tid, &g);
    CHECK(g.hwndCaret == w1 && (g.flags & GUI_CARETBLINKING) != 0, "g2 hwnd=%p blink=%d (want 1)", (void *)g.hwndCaret, (int)((g.flags & GUI_CARETBLINKING) != 0));

    /* B: Already-hidden caret stays hidden after BeginPaint/EndPaint (hide count preserved) */
    CHECK(HideCaret(w1), "HideCaret");
    InvalidateRect(w1, NULL, FALSE);
    dc1 = BeginPaint(w1, &ps);
    CHECK(dc1 != NULL, "BeginPaint hidden caret");
    EndPaint(w1, &ps);
    memset(&g, 0, sizeof g); g.cbSize = sizeof g;
    GetGUIThreadInfo(tid, &g);
    CHECK(g.hwndCaret == w1 && (g.flags & GUI_CARETBLINKING) == 0, "already-hidden caret became visible after EndPaint!");
    CHECK(ShowCaret(w1), "ShowCaret restores single HideCaret");

    /* C: Destroying unrelated window w2 does NOT destroy w1's caret */
    DestroyWindow(w2);
    memset(&g, 0, sizeof g); g.cbSize = sizeof g;
    GetGUIThreadInfo(tid, &g);
    CHECK(g.hwndCaret == w1 && (g.flags & GUI_CARETBLINKING) != 0, "DestroyWindow(w2) cleared w1's caret!");

    /* D: Destroying caret owner w1 clears caret.hwnd while keeping last GetCaretPos */
    DestroyWindow(w1);
    memset(&g, 0, sizeof g); g.cbSize = sizeof g;
    GetGUIThreadInfo(tid, &g);
    CHECK(g.hwndCaret == NULL && (g.flags & GUI_CARETBLINKING) == 0, "g3 hwnd=%p blink=%d (want NULL/0)", (void *)g.hwndCaret, (int)((g.flags & GUI_CARETBLINKING) != 0));
    POINT pt = { -1, -1 };
    CHECK(GetCaretPos(&pt) && pt.x == 33 && pt.y == 44, "GetCaretPos after DestroyWindow (%ld,%ld)", (long)pt.x, (long)pt.y);

    /* E: Deep (>64 levels) nested child caret hidden/restored by ancestor BeginPaint/EndPaint & cleared on ancestor DestroyWindow */
    HWND root = CreateWindowExW(0, L"S119CaretWnd", L"Root", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 120, 90, NULL, NULL, wc.hInstance, NULL);
    HWND cur = root;
    for (int d = 0; d < 70 && cur; d++) {
        cur = CreateWindowExW(0, L"S119CaretWnd", L"Ch", WS_CHILD | WS_VISIBLE, 0, 0, 100, 70, cur, NULL, wc.hInstance, NULL);
    }
    CHECK(root != NULL && cur != NULL && cur != root, "70-deep child chain");
    if (root && cur && cur != root) {
        CHECK(CreateCaret(cur, NULL, 2, 12) && ShowCaret(cur), "70-deep CreateCaret/ShowCaret");
        InvalidateRect(root, NULL, FALSE);
        HDC rdc = BeginPaint(root, &ps);
        CHECK(rdc != NULL, "70-deep BeginPaint(root)");
        memset(&g, 0, sizeof g); g.cbSize = sizeof g;
        GetGUIThreadInfo(tid, &g);
        CHECK(g.hwndCaret == cur && (g.flags & GUI_CARETBLINKING) == 0, "70-deep caret hidden during ancestor BeginPaint");
        EndPaint(root, &ps);
        memset(&g, 0, sizeof g); g.cbSize = sizeof g;
        GetGUIThreadInfo(tid, &g);
        CHECK(g.hwndCaret == cur && (g.flags & GUI_CARETBLINKING) != 0, "70-deep caret restored after ancestor EndPaint");
        DestroyWindow(root);
        memset(&g, 0, sizeof g); g.cbSize = sizeof g;
        GetGUIThreadInfo(tid, &g);
        CHECK(g.hwndCaret == NULL && (g.flags & GUI_CARETBLINKING) == 0, "70-deep caret cleared on ancestor DestroyWindow");
    }
}

/* =========================================================================
 * 6. S119-OPEN-15: GdiplusStartup LastError == 0 (GdiplusShutdown keeps LastError)
 * ========================================================================= */
static void test_s119_open_15_gdiplus(void)
{
    typedef struct { UINT32 ver; void *dbg; BOOL no_bg; BOOL no_ext; } GdipIn;
    HMODULE m = LoadLibraryW(L"gdiplus.dll");
    CHECK(m != NULL, "LoadLibrary gdiplus.dll");
    if (!m) return;
    typedef int (WINAPI *pfn_Up)(ULONG_PTR *, const GdipIn *, void *);
    typedef void (WINAPI *pfn_Dn)(ULONG_PTR);
    pfn_Up fn_up = (pfn_Up)(void *)GetProcAddress(m, "GdiplusStartup");
    pfn_Dn fn_dn = (pfn_Dn)(void *)GetProcAddress(m, "GdiplusShutdown");
    CHECK(fn_up != NULL && fn_dn != NULL, "GdiplusStartup/Shutdown exports");
    if (!fn_up || !fn_dn) return;

    ULONG_PTR tok = 0;
    GdipIn in = { 1, NULL, FALSE, FALSE };
    SetLastError(SEED);
    int st = fn_up(&tok, &in, NULL);
    DWORD e_up = GetLastError();
    CHECK(st == 0 && e_up == 0, "GdiplusStartup st=%d err=%lu (want 0/0)", st, (unsigned long)e_up);

    SetLastError(SEED);
    fn_dn(tok);
    DWORD e_dn = GetLastError();
    CHECK(e_dn == SEED, "GdiplusShutdown err=%lu (want kept SEED)", (unsigned long)e_dn);
}

/* =========================================================================
 * 7. S119-OPEN-16: timeSetEvent LastError == 0
 * ========================================================================= */
static void CALLBACK mm_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR d1, DWORD_PTR d2)
{
    (void)id; (void)msg; (void)d1; (void)d2;
    SetEvent((HANDLE)(ULONG_PTR)user);
}

static void test_s119_open_16_timesetevent(void)
{
    for (int round = 0; round < 2; round++) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        SetLastError(SEED);
        MMRESULT id = timeSetEvent(10, 1, mm_cb, (DWORD_PTR)(ULONG_PTR)ev, TIME_ONESHOT | TIME_CALLBACK_FUNCTION);
        DWORD err = GetLastError();
        CHECK(id != 0 && err == 0, "timeSetEvent[%d] id=%u err=%lu (want !0 / 0)", round, (unsigned)id, (unsigned long)err);
        if (id) CHECK(WaitForSingleObject(ev, 4000) == WAIT_OBJECT_0, "timeSetEvent[%d] fired", round);
        CloseHandle(ev);
    }
}

int main(void)
{
    test_s119_open_1_sock_iocp();
    test_s119_open_2_gui_ptm();
    test_s119_open_4_shcreatethread();
    test_s119_open_7_dq();
    test_s119_open_12_caret();
    test_s119_open_15_gdiplus();
    test_s119_open_16_timesetevent();
    if (g_fail) {
        printf("TEST_S119_WAVE1_1440 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_S119_WAVE1_1440 OK\n");
    return 0;
}
