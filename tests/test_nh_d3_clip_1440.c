/*
 * test_nh_d3_clip_1440.c — Dual-arch regression & end-to-end contract tests for
 * Non-Graphical Handoffs Domain 3 (Push 188: NH-20..23, NH-29..32):
 *   NH-20: TEB-less Wayland clipboard thread (tt_user_on_clip_offer / bridge_worker)
 *          delivers cross-process WM_CLIPBOARDUPDATE & WM_DRAWCLIPBOARD after SHM publish.
 *   NH-21: CloseClipboard preserves clip_owner's window thread for Wayland delayed
 *          rendering (WM_RENDERFORMAT) even when a different worker thread closes & exits.
 *   NH-22: Wayland DoDragDrop (TT_DRAG_SEND) serves image/png & image/bmp from CF_DIBV5
 *          (and CF_DIB) instead of delivering 0 bytes.
 *   NH-23: Wayland DoDragDrop preserves MK_RBUTTON/MK_MBUTTON (and MK_LBUTTON), preserves
 *          WM_QUIT during post-drop wait, and releases non-TYMED_HGLOBAL STGMEDIUMs.
 *   NH-29: Post-OleFlushClipboard & cross-process OleGetClipboard::EnumFormatEtc reads
 *          "Ole Private Data" and preserves TYMED_ISTORAGE (+ GetData IStorage round-trip).
 *   NH-30: Cross-process LB_ADDFILE succeeds on owner-drawn listboxes without LBS_HASSTRINGS
 *          while LB_ADDSTRING still passes raw item data.
 *   NH-31: Cross-process AllowSetForegroundWindow (specific PID, ASFW_ANY, errors) and
 *          LockSetForegroundWindow (LSFW_LOCK / LSFW_UNLOCK / dead-owner auto-release).
 *   NH-32: DirectInput8 Unacquire restores active app RawInput registrations in
 *          GetRegisteredRawInputDevices while respecting app-side RIDEV_REMOVE.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <objidl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

static void check_fail(int line, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "FAIL [test_nh_d3_clip_1440:%d]: ", line);
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, " (gle=%lu)\n", (unsigned long)GetLastError());
    va_end(ap);
    fflush(stderr);
    g_fails++;
}

#define CHECK(cond, ...) do { if (!(cond)) check_fail(__LINE__, __VA_ARGS__); } while (0)

static void pump(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        if (m.message == WM_QUIT) {
            PostQuitMessage((int)m.wParam);
            break;
        }
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

static void pump_for(DWORD ms)
{
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < ms) {
        MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT);
        pump();
    }
}

#define UNTIL(cond, ms) do { \
    DWORD t0_ = GetTickCount(); \
    while (!(cond) && GetTickCount() - t0_ < (DWORD)(ms)) { \
        MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT); \
        pump(); \
    } \
} while (0)

static BOOL spawn_self(const char *args, PROCESS_INFORMATION *pi)
{
    char cmd[1024];
    cmd[0] = '"';
    DWORD n = GetModuleFileNameA(NULL, cmd + 1, MAX_PATH);
    if (!n || n >= MAX_PATH) return FALSE;
    strcat(cmd, "\" ");
    strcat(cmd, args);
    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(pi, 0, sizeof *pi);
    return CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, pi);
}

static void finish_child(PROCESS_INFORMATION *pi, HWND h)
{
    if (h && IsWindow(h)) PostMessageW(h, WM_CLOSE, 0, 0);
    if (pi->hProcess) {
        if (WaitForSingleObject(pi->hProcess, 3000) != WAIT_OBJECT_0) {
            TerminateProcess(pi->hProcess, 1);
            WaitForSingleObject(pi->hProcess, 3000);
        }
        CloseHandle(pi->hProcess);
        CloseHandle(pi->hThread);
        pi->hProcess = pi->hThread = NULL;
    }
}

typedef LONG (WINAPI *TitaniaClipTest_t)(int op, void *p);
typedef LONG (WINAPI *TitaniaInjectDrag_t)(int kind, HWND top, int x, int y, const char *items, DWORD allowed, char *mime_out);

typedef struct {
    const char *mime;
    const char *data;
    uint32_t len;
    uint32_t delay_ms;
    uint32_t flags;
    uint32_t reads;
} ClipMockEntry;

typedef struct {
    uint32_t count;
    uint32_t total_reads;
    ClipMockEntry entries[8];
} ClipMockCfg;

typedef struct {
    const char *mimes;
    uint32_t pending_gen;
    uint32_t out_decided;
    uint32_t out_take_foreign;
    uint32_t clear_queued_hash;
} ClipOfferArg;

/* ================================================================== NH-20 child & test */
enum {
    M_NH20_GET_UPDATE  = WM_APP + 1,
    M_NH20_GET_DRAW    = WM_APP + 2,
    M_NH20_GET_TEXT    = WM_APP + 3,
    M_NH20_RESET       = WM_APP + 4,
    M_NH20_TAKE_CLIP   = WM_APP + 5,
    M_NH20_GET_DESTROY = WM_APP + 6,
};

static volatile LONG g_nh20_upd = 0, g_nh20_draw = 0, g_nh20_destroy = 0;
static HWND g_nh20_next_viewer = NULL;
static WCHAR g_nh20_seen[128];

static LRESULT CALLBACK nh20_child_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_DESTROYCLIPBOARD) {
        InterlockedIncrement(&g_nh20_destroy);
        return 0;
    }
    if (m == WM_CLIPBOARDUPDATE) {
        InterlockedIncrement(&g_nh20_upd);
        if (OpenClipboard(h)) {
            HANDLE hd = GetClipboardData(CF_UNICODETEXT);
            if (hd) {
                const WCHAR *s = (const WCHAR *)GlobalLock(hd);
                if (s) {
                    wcsncpy(g_nh20_seen, s, 127);
                    g_nh20_seen[127] = 0;
                    GlobalUnlock(hd);
                }
            }
            CloseClipboard();
        }
        return 0;
    }
    if (m == WM_DRAWCLIPBOARD) {
        InterlockedIncrement(&g_nh20_draw);
        if (g_nh20_next_viewer) SendMessageW(g_nh20_next_viewer, m, wp, lp);
        return 0;
    }
    if (m == WM_CHANGECBCHAIN) {
        if ((HWND)wp == g_nh20_next_viewer) g_nh20_next_viewer = (HWND)lp;
        else if (g_nh20_next_viewer) SendMessageW(g_nh20_next_viewer, m, wp, lp);
        return 0;
    }
    if (m == M_NH20_GET_UPDATE) return (LRESULT)g_nh20_upd;
    if (m == M_NH20_GET_DRAW) return (LRESULT)g_nh20_draw;
    if (m == M_NH20_GET_DESTROY) return (LRESULT)g_nh20_destroy;
    if (m == M_NH20_RESET) {
        InterlockedExchange(&g_nh20_upd, 0);
        InterlockedExchange(&g_nh20_draw, 0);
        InterlockedExchange(&g_nh20_destroy, 0);
        g_nh20_seen[0] = 0;
        return 1;
    }
    if (m == M_NH20_TAKE_CLIP) {
        if (!OpenClipboard(h)) return 0;
        if (!EmptyClipboard()) { CloseClipboard(); return 0; }
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 32);
        if (hg) {
            wcscpy((WCHAR *)GlobalLock(hg), L"NH20_PEER_OWN");
            GlobalUnlock(hg);
            SetClipboardData(CF_UNICODETEXT, hg);
        }
        return CloseClipboard() ? 1 : 0;
    }
    if (m == M_NH20_GET_TEXT) {
        /* Copy seen text via WM_SETTEXT on our own window so parent can GetWindowTextW. */
        SetWindowTextW(h, g_nh20_seen);
        return (LRESULT)wcslen(g_nh20_seen);
    }
    if (m == WM_DESTROY) {
        RemoveClipboardFormatListener(h);
        ChangeClipboardChain(h, g_nh20_next_viewer);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static int run_child_nh20(const char *ev_name, const char *cls_a)
{
    WCHAR cls[64];
    MultiByteToWideChar(CP_UTF8, 0, cls_a, -1, cls, 64);
    WNDCLASSW wc = { 0, nh20_child_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, cls };
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, cls, L"", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    if (!h) return 10;
    if (!AddClipboardFormatListener(h)) return 11;
    g_nh20_next_viewer = SetClipboardViewer(h);
    /* Reset initial WM_DRAWCLIPBOARD from SetClipboardViewer before signalling parent. */
    pump_for(10);
    InterlockedExchange(&g_nh20_upd, 0);
    InterlockedExchange(&g_nh20_draw, 0);
    g_nh20_seen[0] = 0;
    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_name);
    if (ev) { SetEvent(ev); CloseHandle(ev); }
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}

static void test_nh20(TitaniaClipTest_t clip_test)
{
    char evn[64], cls_a[64], args[160];
    WCHAR cls_w[64];
    DWORD pid = GetCurrentProcessId();
    sprintf(evn, "nh20_rdy_%lu", (unsigned long)pid);
    sprintf(cls_a, "NH20Child_%lu", (unsigned long)pid);
    MultiByteToWideChar(CP_UTF8, 0, cls_a, -1, cls_w, 64);
    HANDLE rdy = CreateEventA(NULL, FALSE, FALSE, evn);
    sprintf(args, "child_nh20 %s %s", evn, cls_a);
    PROCESS_INFORMATION pi;
    CHECK(spawn_self(args, &pi), "NH-20: spawn child failed");
    CHECK(WaitForSingleObject(rdy, 3000) == WAIT_OBJECT_0, "NH-20: child ready timeout");
    CloseHandle(rdy);
    HWND cw = FindWindowW(cls_w, NULL);
    CHECK(cw != NULL, "NH-20: child window not found");
    if (!cw) { finish_child(&pi, NULL); return; }

    /* 20a: TEB-less Wayland text offer mirrored via bridge_worker -> child gets both messages + new text */
    const char *txt = "NH20_BRIDGE_TEXT";
    ClipMockCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.count = 1;
    cfg.entries[0].mime = "text/plain;charset=utf-8";
    cfg.entries[0].data = txt;
    cfg.entries[0].len = (uint32_t)strlen(txt);
    CHECK(clip_test(10, &cfg) == 0x14400010, "NH-20: set mock failed");
    SendMessageW(cw, M_NH20_RESET, 0, 0);

    ClipOfferArg oa;
    memset(&oa, 0, sizeof oa);
    oa.mimes = "text/plain;charset=utf-8";
    CHECK(clip_test(17, &oa) == 0x14400017, "NH-20: TEB-less text offer failed");
    CHECK(clip_test(12, (void *)(intptr_t)2000) == 0x14400012, "NH-20: wait_bridge failed");

    UNTIL(SendMessageW(cw, M_NH20_GET_UPDATE, 0, 0) >= 1 && SendMessageW(cw, M_NH20_GET_DRAW, 0, 0) >= 1, 2000);
    LRESULT u1 = SendMessageW(cw, M_NH20_GET_UPDATE, 0, 0);
    LRESULT d1 = SendMessageW(cw, M_NH20_GET_DRAW, 0, 0);
    CHECK(u1 >= 1, "NH-20a: child missed WM_CLIPBOARDUPDATE from bridge_worker (got %ld)", (long)u1);
    CHECK(d1 >= 1, "NH-20a: child missed WM_DRAWCLIPBOARD from bridge_worker (got %ld)", (long)d1);
    SendMessageW(cw, M_NH20_GET_TEXT, 0, 0);
    WCHAR got[128] = { 0 };
    GetWindowTextW(cw, got, 128);
    CHECK(wcscmp(got, L"NH20_BRIDGE_TEXT") == 0, "NH-20a: child saw stale clipboard text '%ls'", got);

    /* 20b: TEB-less non-text Wayland offer (direct offer_told path without bridge text) */
    clip_test(10, NULL);
    /* First withdraw previous bridge mirror via empty offer and wait for bridge to settle */
    oa.mimes = "";
    CHECK(clip_test(17, &oa) == 0x14400017, "NH-20b: TEB-less withdraw failed");
    CHECK(clip_test(12, (void *)(intptr_t)2000) == 0x14400012, "NH-20b: wait_bridge withdraw failed");
    SendMessageW(cw, M_NH20_RESET, 0, 0);

    oa.mimes = "image/png";
    CHECK(clip_test(17, &oa) == 0x14400017, "NH-20b: TEB-less image/png offer failed");
    UNTIL(SendMessageW(cw, M_NH20_GET_UPDATE, 0, 0) >= 1 && SendMessageW(cw, M_NH20_GET_DRAW, 0, 0) >= 1, 2000);
    CHECK(SendMessageW(cw, M_NH20_GET_UPDATE, 0, 0) >= 1, "NH-20b: child missed WM_CLIPBOARDUPDATE on direct TEB-less offer");
    CHECK(SendMessageW(cw, M_NH20_GET_DRAW, 0, 0) >= 1, "NH-20b: child missed WM_DRAWCLIPBOARD on direct TEB-less offer");

    /* 20c: General cross-process SetClipboardData happy-path round-trip */
    SendMessageW(cw, M_NH20_RESET, 0, 0);
    CHECK(OpenClipboard(NULL), "NH-20c: OpenClipboard failed");
    CHECK(EmptyClipboard(), "NH-20c: EmptyClipboard failed");
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 32);
    CHECK(hg != NULL, "NH-20c: GlobalAlloc failed");
    if (hg) {
        WCHAR *p = (WCHAR *)GlobalLock(hg);
        wcscpy(p, L"NH20_NORMAL");
        GlobalUnlock(hg);
        CHECK(SetClipboardData(CF_UNICODETEXT, hg) != NULL, "NH-20c: SetClipboardData failed");
    }
    CHECK(CloseClipboard(), "NH-20c: CloseClipboard failed");
    UNTIL(SendMessageW(cw, M_NH20_GET_UPDATE, 0, 0) >= 1 && SendMessageW(cw, M_NH20_GET_DRAW, 0, 0) >= 1, 2000);
    SendMessageW(cw, M_NH20_GET_TEXT, 0, 0);
    got[0] = 0;
    GetWindowTextW(cw, got, 128);
    CHECK(wcscmp(got, L"NH20_NORMAL") == 0, "NH-20c: child read '%ls' want NH20_NORMAL", got);

    /* 20d (review #1): Peer Titania process Wayland echo ("application/x-titania-source;pid=...")
     * must NOT send WM_DESTROYCLIPBOARD to the peer's live owner or spam duplicate remote notifications. */
    CHECK(SendMessageW(cw, M_NH20_TAKE_CLIP, 0, 0) == 1, "NH-20d: child TakeClip failed");
    CHECK(GetClipboardOwner() == cw, "NH-20d: parent did not sync child clipboard owner");
    SendMessageW(cw, M_NH20_RESET, 0, 0);
    oa.mimes = "text/plain;charset=utf-8|application/x-titania-source;pid=99999";
    CHECK(clip_test(17, &oa) == 0x14400017, "NH-20d: TEB-less peer-echo offer failed");
    CHECK(clip_test(12, (void *)(intptr_t)2000) == 0x14400012, "NH-20d: wait_bridge failed");
    pump_for(30);
    CHECK(SendMessageW(cw, M_NH20_GET_DESTROY, 0, 0) == 0, "NH-20d: peer echo sent bogus WM_DESTROYCLIPBOARD to live owner");
    CHECK(SendMessageW(cw, M_NH20_GET_UPDATE, 0, 0) == 0, "NH-20d: peer echo spammed duplicate WM_CLIPBOARDUPDATE");
    CHECK(SendMessageW(cw, M_NH20_GET_DRAW, 0, 0) == 0, "NH-20d: peer echo spammed duplicate WM_DRAWCLIPBOARD");

    finish_child(&pi, cw);
}

/* ================================================================== NH-21 test */
static volatile LONG g_nh21_renders = 0;
static const WCHAR g_nh21_text[] = L"NH21_DELAYED_OK";

static LRESULT CALLBACK nh21_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_RENDERFORMAT && wp == CF_UNICODETEXT) {
        InterlockedIncrement(&g_nh21_renders);
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(g_nh21_text));
        if (hg) {
            void *p = GlobalLock(hg);
            memcpy(p, g_nh21_text, sizeof(g_nh21_text));
            GlobalUnlock(hg);
            SetClipboardData(CF_UNICODETEXT, hg);
        }
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

typedef struct { HWND owner; BOOL ok; } Nh21WorkerArg;

static DWORD WINAPI nh21_worker(void *arg)
{
    Nh21WorkerArg *a = (Nh21WorkerArg *)arg;
    a->ok = FALSE;
    if (!OpenClipboard(a->owner)) return 1;
    if (!EmptyClipboard()) { CloseClipboard(); return 2; }
    SetClipboardData(CF_UNICODETEXT, NULL); /* delayed rendering owned by hwnd1 on thread 1 */
    a->ok = CloseClipboard();
    return 0;
}

typedef struct { TitaniaClipTest_t fn; LONG got; } Nh21ReaderArg;

static DWORD WINAPI nh21_reader(void *arg)
{
    Nh21ReaderArg *a = (Nh21ReaderArg *)arg;
    a->got = a->fn(4, (void *)(intptr_t)2500);
    return 0;
}

static void test_nh21(TitaniaClipTest_t clip_test)
{
    WNDCLASSW wc = { 0, nh21_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"NH21Owner" };
    RegisterClassW(&wc);
    HWND hwnd1 = CreateWindowExW(0, L"NH21Owner", L"", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(hwnd1 != NULL, "NH-21: create hwnd1 failed");
    if (!hwnd1) return;

    /* Worker thread 2 sets delayed CF_UNICODETEXT on hwnd1 (thread 1) and exits. */
    g_nh21_renders = 0;
    Nh21WorkerArg wa = { hwnd1, FALSE };
    HANDLE wt = CreateThread(NULL, 64 * 1024, nh21_worker, &wa, 0, NULL);
    CHECK(wt != NULL && WaitForSingleObject(wt, 3000) == WAIT_OBJECT_0, "NH-21: worker thread failed");
    if (wt) CloseHandle(wt);
    CHECK(wa.ok, "NH-21: worker CloseClipboard failed");

    /* Trigger Wayland source_send after worker thread exited: thread 1 must still render! */
    clip_test(3, (void *)"text/plain;charset=utf-8");
    Nh21ReaderArg ra = { clip_test, -99 };
    HANDLE rt = CreateThread(NULL, 64 * 1024, nh21_reader, &ra, 0, NULL);
    UNTIL(WaitForSingleObject(rt, 0) == WAIT_OBJECT_0, 3000);
    CHECK(WaitForSingleObject(rt, 1000) == WAIT_OBJECT_0, "NH-21: reader timeout");
    if (rt) CloseHandle(rt);
    CHECK(g_nh21_renders == 1, "NH-21: expected 1 WM_RENDERFORMAT on UI thread, got %ld", (long)g_nh21_renders);
    CHECK(ra.got == (LONG)(wcslen(g_nh21_text)), "NH-21: Wayland source_send delivered %ld bytes (want %lu)",
          (long)ra.got, (unsigned long)wcslen(g_nh21_text));

    /* Verify clipboard now holds rendered CF_UNICODETEXT. */
    if (OpenClipboard(NULL)) {
        HANDLE h = GetClipboardData(CF_UNICODETEXT);
        CHECK(h != NULL, "NH-21: GetClipboardData NULL after delayed render");
        if (h) {
            const WCHAR *s = (const WCHAR *)GlobalLock(h);
            CHECK(s && wcscmp(s, g_nh21_text) == 0, "NH-21: rendered text mismatch '%ls'", s ? s : L"(null)");
            if (s) GlobalUnlock(h);
        }
        CloseClipboard();
    }

    /* Happy-path same-thread delayed rendering still works too. */
    g_nh21_renders = 0;
    CHECK(OpenClipboard(hwnd1) && EmptyClipboard(), "NH-21b: Open/Empty failed");
    SetClipboardData(CF_UNICODETEXT, NULL);
    CHECK(CloseClipboard(), "NH-21b: CloseClipboard failed");
    clip_test(3, (void *)"text/plain;charset=utf-8");
    Nh21ReaderArg ra2 = { clip_test, -99 };
    HANDLE rt2 = CreateThread(NULL, 64 * 1024, nh21_reader, &ra2, 0, NULL);
    UNTIL(WaitForSingleObject(rt2, 0) == WAIT_OBJECT_0, 3000);
    if (rt2) CloseHandle(rt2);
    CHECK(g_nh21_renders == 1 && ra2.got == (LONG)wcslen(g_nh21_text),
          "NH-21b: same-thread delayed render got renders=%ld bytes=%ld", (long)g_nh21_renders, (long)ra2.got);

    DestroyWindow(hwnd1);
}

/* ================================================================== NH-22 & NH-23 helpers & tests */
typedef struct {
    IStreamVtbl *lpVtbl;
    LONG refs;
    LONG *alive_counter;
} TrackStream;

static HRESULT WINAPI ts_qi(IStream *s, REFIID r, void **out)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IStream)) {
        *out = s;
        IStream_AddRef(s);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ts_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((TrackStream *)s)->refs); }
static ULONG WINAPI ts_release(IStream *s)
{
    TrackStream *t = (TrackStream *)s;
    LONG r = InterlockedDecrement(&t->refs);
    if (r == 0) InterlockedDecrement(t->alive_counter);
    return (ULONG)r;
}
static HRESULT WINAPI ts_read(IStream *s, void *pv, ULONG cb, ULONG *pcb) { (void)s; (void)pv; (void)cb; if (pcb) *pcb = 0; return S_FALSE; }
static HRESULT WINAPI ts_write(IStream *s, const void *pv, ULONG cb, ULONG *pcb) { (void)s; (void)pv; (void)cb; (void)pcb; return E_NOTIMPL; }
static HRESULT WINAPI ts_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)s; (void)d; (void)o; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI ts_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI ts_copyto(IStream *s, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ts_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI ts_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ts_lock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI ts_unlock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI ts_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)st; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI ts_clone(IStream *s, IStream **o) { (void)s; (void)o; return E_NOTIMPL; }

static IStreamVtbl g_ts_vtbl = {
    ts_qi, ts_addref, ts_release, ts_read, ts_write, ts_seek, ts_setsize,
    ts_copyto, ts_commit, ts_revert, ts_lock, ts_unlock, ts_stat, ts_clone
};

typedef struct {
    IEnumFORMATETCVtbl *lpVtbl;
    LONG refs;
    FORMATETC fmts[4];
    ULONG count;
    ULONG pos;
} SimpleEnum;

static HRESULT WINAPI se_qi(IEnumFORMATETC *e, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IEnumFORMATETC)) { *o = e; IEnumFORMATETC_AddRef(e); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI se_addref(IEnumFORMATETC *e) { return (ULONG)InterlockedIncrement(&((SimpleEnum *)e)->refs); }
static ULONG WINAPI se_release(IEnumFORMATETC *e)
{
    SimpleEnum *s = (SimpleEnum *)e;
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0) free(s);
    return (ULONG)r;
}
static HRESULT WINAPI se_next(IEnumFORMATETC *e, ULONG n, FORMATETC *out, ULONG *fetched)
{
    SimpleEnum *s = (SimpleEnum *)e;
    ULONG k = 0;
    while (k < n && s->pos < s->count) out[k++] = s->fmts[s->pos++];
    if (fetched) *fetched = k;
    return k == n ? S_OK : S_FALSE;
}
static HRESULT WINAPI se_skip(IEnumFORMATETC *e, ULONG n)
{
    SimpleEnum *s = (SimpleEnum *)e;
    if (n > s->count - s->pos) { s->pos = s->count; return S_FALSE; }
    s->pos += n; return S_OK;
}
static HRESULT WINAPI se_reset(IEnumFORMATETC *e) { ((SimpleEnum *)e)->pos = 0; return S_OK; }
static HRESULT WINAPI se_clone(IEnumFORMATETC *e, IEnumFORMATETC **out)
{
    SimpleEnum *s = (SimpleEnum *)e;
    SimpleEnum *c = (SimpleEnum *)malloc(sizeof *c);
    if (!c) return E_OUTOFMEMORY;
    *c = *s; c->refs = 1;
    *out = (IEnumFORMATETC *)c;
    return S_OK;
}
static IEnumFORMATETCVtbl g_se_vtbl = { se_qi, se_addref, se_release, se_next, se_skip, se_reset, se_clone };

typedef struct {
    IDataObjectVtbl *lpVtbl;
    LONG refs;
    WORD offer_cf;
    int return_istream_leak_test;
    TrackStream *ts;
    uint8_t dib_buf[256];
    size_t dib_len;
} DragDataObj;

static HRESULT WINAPI ddo_qi(IDataObject *d, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDataObject)) { *o = d; IDataObject_AddRef(d); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ddo_addref(IDataObject *d) { return (ULONG)InterlockedIncrement(&((DragDataObj *)d)->refs); }
static ULONG WINAPI ddo_release(IDataObject *d) { return (ULONG)InterlockedDecrement(&((DragDataObj *)d)->refs); }
static HRESULT WINAPI ddo_getdata(IDataObject *d, FORMATETC *f, STGMEDIUM *m)
{
    DragDataObj *o = (DragDataObj *)d;
    memset(m, 0, sizeof *m);
    if (o->return_istream_leak_test && f->cfFormat == CF_UNICODETEXT) {
        /* Deliberately return TYMED_ISTREAM when TYMED_HGLOBAL was requested (NH-23 leak trigger). */
        o->ts->refs = 1;
        InterlockedIncrement(o->ts->alive_counter);
        m->tymed = TYMED_ISTREAM;
        m->pstm = (IStream *)o->ts;
        m->pUnkForRelease = NULL;
        return S_OK;
    }
    if (f->cfFormat == o->offer_cf && (f->tymed & TYMED_HGLOBAL)) {
        HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, o->dib_len);
        if (!h) return E_OUTOFMEMORY;
        void *p = GlobalLock(h);
        memcpy(p, o->dib_buf, o->dib_len);
        GlobalUnlock(h);
        m->tymed = TYMED_HGLOBAL;
        m->hGlobal = h;
        return S_OK;
    }
    return DV_E_FORMATETC;
}
static HRESULT WINAPI ddo_getdatahere(IDataObject *d, FORMATETC *f, STGMEDIUM *m) { (void)d; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI ddo_querygetdata(IDataObject *d, FORMATETC *f)
{
    DragDataObj *o = (DragDataObj *)d;
    return (f->cfFormat == o->offer_cf && (f->tymed & TYMED_HGLOBAL)) ? S_OK : DV_E_FORMATETC;
}
static HRESULT WINAPI ddo_canonical(IDataObject *d, FORMATETC *i, FORMATETC *o) { (void)d; (void)i; (void)o; return DATA_S_SAMEFORMATETC; }
static HRESULT WINAPI ddo_setdata(IDataObject *d, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)d; (void)f; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI ddo_enum(IDataObject *d, DWORD dir, IEnumFORMATETC **out)
{
    DragDataObj *o = (DragDataObj *)d;
    if (dir != DATADIR_GET) return E_NOTIMPL;
    SimpleEnum *e = (SimpleEnum *)calloc(1, sizeof *e);
    if (!e) return E_OUTOFMEMORY;
    e->lpVtbl = &g_se_vtbl;
    e->refs = 1;
    e->count = 1;
    e->fmts[0].cfFormat = o->offer_cf;
    e->fmts[0].dwAspect = DVASPECT_CONTENT;
    e->fmts[0].lindex = -1;
    e->fmts[0].tymed = TYMED_HGLOBAL;
    *out = (IEnumFORMATETC *)e;
    return S_OK;
}
static HRESULT WINAPI ddo_dadvise(IDataObject *d, FORMATETC *f, DWORD fl, IAdviseSink *s, DWORD *c) { (void)d; (void)f; (void)fl; (void)s; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI ddo_dunadvise(IDataObject *d, DWORD c) { (void)d; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI ddo_enumadvise(IDataObject *d, IEnumSTATDATA **o) { (void)d; (void)o; return OLE_E_ADVISENOTSUPPORTED; }
static IDataObjectVtbl g_ddo_vtbl = {
    ddo_qi, ddo_addref, ddo_release, ddo_getdata, ddo_getdatahere, ddo_querygetdata,
    ddo_canonical, ddo_setdata, ddo_enum, ddo_dadvise, ddo_dunadvise, ddo_enumadvise
};

typedef struct {
    IDropSourceVtbl *lpVtbl;
    LONG refs;
    DWORD expect_btn;
    BOOL saw_btn_held;
    BOOL saw_wrong_lbtn;
    BOOL saw_btn_released;
    BOOL post_quit_on_drop;
    int quit_code;
} DragSrcObj;

static HRESULT WINAPI dso_qi(IDropSource *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDropSource)) { *o = s; IDropSource_AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dso_addref(IDropSource *s) { return (ULONG)InterlockedIncrement(&((DragSrcObj *)s)->refs); }
static ULONG WINAPI dso_release(IDropSource *s) { return (ULONG)InterlockedDecrement(&((DragSrcObj *)s)->refs); }
static HRESULT WINAPI dso_query(IDropSource *s, BOOL esc, DWORD keys)
{
    DragSrcObj *o = (DragSrcObj *)s;
    if (esc) return DRAGDROP_S_CANCEL;
    if (keys & o->expect_btn) {
        o->saw_btn_held = TRUE;
        if (o->expect_btn != MK_LBUTTON && (keys & MK_LBUTTON)) o->saw_wrong_lbtn = TRUE;
        return S_OK;
    }
    o->saw_btn_released = TRUE;
    if (o->post_quit_on_drop) {
        o->post_quit_on_drop = FALSE;
        PostQuitMessage(o->quit_code);
    }
    return DRAGDROP_S_DROP;
}
static HRESULT WINAPI dso_feedback(IDropSource *s, DWORD eff) { (void)s; (void)eff; return DRAGDROP_S_USEDEFAULTCURSORS; }
static IDropSourceVtbl g_dso_vtbl = { dso_qi, dso_addref, dso_release, dso_query, dso_feedback };

static size_t build_dibv5_2x2(uint8_t out[256])
{
    memset(out, 0, 256);
    BITMAPV5HEADER h;
    memset(&h, 0, sizeof h);
    h.bV5Size = sizeof h; /* 124 */
    h.bV5Width = 2;
    h.bV5Height = 2;
    h.bV5Planes = 1;
    h.bV5BitCount = 32;
    h.bV5Compression = BI_RGB;
    h.bV5SizeImage = 16;
    h.bV5CSType = 0x73524742u; /* LCS_sRGB */
    memcpy(out, &h, sizeof h);
    uint32_t px[4] = { 0xFF112233u, 0xFF445566u, 0xFF778899u, 0xFFAABBCCu };
    memcpy(out + sizeof h, px, sizeof px);
    return sizeof h + sizeof px;
}

static size_t build_dib_2x2(uint8_t out[256])
{
    memset(out, 0, 256);
    BITMAPINFOHEADER h;
    memset(&h, 0, sizeof h);
    h.biSize = sizeof h; /* 40 */
    h.biWidth = 2;
    h.biHeight = 2;
    h.biPlanes = 1;
    h.biBitCount = 32;
    h.biCompression = BI_RGB;
    h.biSizeImage = 16;
    memcpy(out, &h, sizeof h);
    uint32_t px[4] = { 0xFF112233u, 0xFF445566u, 0xFF778899u, 0xFFAABBCCu };
    memcpy(out + sizeof h, px, sizeof px);
    return sizeof h + sizeof px;
}

typedef struct {
    TitaniaInjectDrag_t inj;
    const char *send_mime1;
    const char *send_mime2;
    DWORD release_mouse_flag; /* optional SendInput flag to release button mid-drag */
    int delay_finish_ms;
    LONG len1, len2;
    uint8_t hdr1[8], hdr2[8];
    LONG has_png, has_bmp;
} DragDriverArg;

static DWORD WINAPI drag_driver(void *arg)
{
    DragDriverArg *a = (DragDriverArg *)arg;
    Sleep(25);
    if (a->release_mouse_flag) {
        INPUT in;
        memset(&in, 0, sizeof in);
        in.type = INPUT_MOUSE;
        in.mi.dwFlags = a->release_mouse_flag;
        SendInput(1, &in, sizeof in);
        Sleep(25); /* Let wayland_drag run at least one QueryContinueDrag after button up */
    }
    a->has_png = a->inj(14, NULL, 0, 0, "image/png", 0, NULL);
    a->has_bmp = a->inj(14, NULL, 0, 0, "image/bmp", 0, NULL);
    /* TT_DRAG_ACTION = 1 -> DROPEFFECT_COPY */
    a->inj(12, NULL, 1, 0, NULL, DROPEFFECT_COPY, NULL);
    /* TT_DRAG_DROPPED = 2 */
    a->inj(12, NULL, 2, 0, NULL, 0, NULL);
    if (a->delay_finish_ms) Sleep((DWORD)a->delay_finish_ms);
    if (a->send_mime1) {
        a->inj(11, NULL, 0, 0, a->send_mime1, 0, NULL);
        a->len1 = a->inj(13, NULL, 0, 0, NULL, sizeof a->hdr1, (char *)a->hdr1);
    }
    if (a->send_mime2) {
        a->inj(11, NULL, 0, 0, a->send_mime2, 0, NULL);
        a->len2 = a->inj(13, NULL, 0, 0, NULL, sizeof a->hdr2, (char *)a->hdr2);
    }
    /* TT_DRAG_FINISHED = 3 */
    a->inj(12, NULL, 3, 0, NULL, 0, NULL);
    return 0;
}

static void test_nh22_nh23(TitaniaInjectDrag_t inj)
{
    /* NH-22a: CF_DIBV5-only IDataObject -> image/png & image/bmp must deliver valid non-empty image bytes */
    {
        DragDataObj dobj;
        memset(&dobj, 0, sizeof dobj);
        dobj.lpVtbl = &g_ddo_vtbl; dobj.refs = 1;
        dobj.offer_cf = CF_DIBV5;
        dobj.dib_len = build_dibv5_2x2(dobj.dib_buf);

        DragSrcObj src;
        memset(&src, 0, sizeof src);
        src.lpVtbl = &g_dso_vtbl; src.refs = 1; src.expect_btn = MK_LBUTTON;

        CHECK(inj(10, NULL, 0, 0, NULL, 1, NULL) == 1, "NH-22a: arm fake Wayland drag failed");
        DragDriverArg drv;
        memset(&drv, 0, sizeof drv);
        drv.inj = inj; drv.send_mime1 = "image/png"; drv.send_mime2 = "image/bmp";
        HANDLE th = CreateThread(NULL, 64 * 1024, drag_driver, &drv, 0, NULL);
        DWORD eff = 0;
        HRESULT hr = DoDragDrop((IDataObject *)&dobj, (IDropSource *)&src, DROPEFFECT_COPY, &eff);
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
        CHECK(hr == DRAGDROP_S_DROP && eff == DROPEFFECT_COPY, "NH-22a: DoDragDrop hr=%#lx eff=%lu", (unsigned long)hr, (unsigned long)eff);
        CHECK(drv.has_png == 1 && drv.has_bmp == 1, "NH-22a: CF_DIBV5 did not advertise png/bmp (%ld/%ld)", (long)drv.has_png, (long)drv.has_bmp);
        static const uint8_t png_sig[8] = { 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A };
        CHECK(drv.len1 > 20 && memcmp(drv.hdr1, png_sig, 8) == 0, "NH-22a: CF_DIBV5 image/png len=%ld bad sig", (long)drv.len1);
        CHECK(drv.len2 == (LONG)(14 + dobj.dib_len) && drv.hdr2[0] == 'B' && drv.hdr2[1] == 'M',
              "NH-22a: CF_DIBV5 image/bmp len=%ld want %lu", (long)drv.len2, (unsigned long)(14 + dobj.dib_len));
    }

    /* NH-22b: Happy-path CF_DIB IDataObject -> image/png & image/bmp */
    {
        DragDataObj dobj;
        memset(&dobj, 0, sizeof dobj);
        dobj.lpVtbl = &g_ddo_vtbl; dobj.refs = 1;
        dobj.offer_cf = CF_DIB;
        dobj.dib_len = build_dib_2x2(dobj.dib_buf);
        DragSrcObj src;
        memset(&src, 0, sizeof src);
        src.lpVtbl = &g_dso_vtbl; src.refs = 1; src.expect_btn = MK_LBUTTON;
        inj(10, NULL, 0, 0, NULL, 1, NULL);
        DragDriverArg drv;
        memset(&drv, 0, sizeof drv);
        drv.inj = inj; drv.send_mime1 = "image/png"; drv.send_mime2 = "image/bmp";
        HANDLE th = CreateThread(NULL, 64 * 1024, drag_driver, &drv, 0, NULL);
        DWORD eff = 0;
        HRESULT hr = DoDragDrop((IDataObject *)&dobj, (IDropSource *)&src, DROPEFFECT_COPY, &eff);
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
        CHECK(hr == DRAGDROP_S_DROP && drv.len1 > 20 && drv.len2 == (LONG)(14 + dobj.dib_len),
              "NH-22b: CF_DIB drag hr=%#lx png=%ld bmp=%ld", (unsigned long)hr, (long)drv.len1, (long)drv.len2);
    }

    /* NH-23a: Right-button drag preserves MK_RBUTTON (never forces MK_LBUTTON), survives button-up mid-drag, drops cleanly.
     * NH-23b: WM_QUIT posted on drop is preserved across the post-drop wait loop without breaking data send. */
    {
        DragDataObj dobj;
        memset(&dobj, 0, sizeof dobj);
        dobj.lpVtbl = &g_ddo_vtbl; dobj.refs = 1;
        dobj.offer_cf = CF_UNICODETEXT;
        wcscpy((WCHAR *)dobj.dib_buf, L"RBTN_OK");
        dobj.dib_len = 16;

        DragSrcObj src;
        memset(&src, 0, sizeof src);
        src.lpVtbl = &g_dso_vtbl; src.refs = 1;
        src.expect_btn = MK_RBUTTON;
        src.post_quit_on_drop = TRUE;
        src.quit_code = 0x42;

        INPUT down;
        memset(&down, 0, sizeof down);
        down.type = INPUT_MOUSE;
        down.mi.dwFlags = MOUSEEVENTF_RIGHTDOWN;
        SendInput(1, &down, sizeof down);
        CHECK((GetAsyncKeyState(VK_RBUTTON) & 0x8000) != 0, "NH-23a: VK_RBUTTON not down after SendInput");

        inj(10, NULL, 0, 0, NULL, 1, NULL);
        DragDriverArg drv;
        memset(&drv, 0, sizeof drv);
        drv.inj = inj;
        drv.release_mouse_flag = MOUSEEVENTF_RIGHTUP;
        drv.delay_finish_ms = 40;
        drv.send_mime1 = "text/plain;charset=utf-8";
        HANDLE th = CreateThread(NULL, 64 * 1024, drag_driver, &drv, 0, NULL);
        DWORD eff = 0;
        HRESULT hr = DoDragDrop((IDataObject *)&dobj, (IDropSource *)&src, DROPEFFECT_COPY, &eff);
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
        CHECK(hr == DRAGDROP_S_DROP && eff == DROPEFFECT_COPY, "NH-23a: right-button drag failed hr=%#lx eff=%lu", (unsigned long)hr, (unsigned long)eff);
        CHECK(src.saw_btn_held && !src.saw_wrong_lbtn && src.saw_btn_released,
              "NH-23a: btn held=%d wrong_lbtn=%d released=%d", src.saw_btn_held, src.saw_wrong_lbtn, src.saw_btn_released);
        CHECK(drv.len1 == 7 && memcmp(drv.hdr1, "RBTN_OK", 7) == 0, "NH-23b: text send during WM_QUIT wait got len=%ld", (long)drv.len1);

        MSG qm;
        memset(&qm, 0, sizeof qm);
        BOOL has_quit = PeekMessageW(&qm, NULL, 0, 0, PM_REMOVE);
        CHECK(has_quit && qm.message == WM_QUIT && qm.wParam == 0x42,
              "NH-23b: WM_QUIT lost in post-drop wait (got=%d msg=%#x wp=%#lx)", has_quit, qm.message, (unsigned long)qm.wParam);
    }

    /* NH-23c: data_bytes releases non-TYMED_HGLOBAL STGMEDIUM (zero COM refcount leak) */
    {
        LONG alive = 0;
        TrackStream ts = { &g_ts_vtbl, 0, &alive };
        DragDataObj dobj;
        memset(&dobj, 0, sizeof dobj);
        dobj.lpVtbl = &g_ddo_vtbl; dobj.refs = 1;
        dobj.offer_cf = CF_UNICODETEXT;
        dobj.return_istream_leak_test = 1;
        dobj.ts = &ts;

        DragSrcObj src;
        memset(&src, 0, sizeof src);
        src.lpVtbl = &g_dso_vtbl; src.refs = 1; src.expect_btn = MK_LBUTTON;

        inj(10, NULL, 0, 0, NULL, 1, NULL);
        DragDriverArg drv;
        memset(&drv, 0, sizeof drv);
        drv.inj = inj; drv.send_mime1 = "text/plain;charset=utf-8";
        HANDLE th = CreateThread(NULL, 64 * 1024, drag_driver, &drv, 0, NULL);
        DWORD eff = 0;
        DoDragDrop((IDataObject *)&dobj, (IDropSource *)&src, DROPEFFECT_COPY, &eff);
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
        CHECK(drv.len1 == 0, "NH-23c: expected 0 bytes for non-HGLOBAL medium, got %ld", (long)drv.len1);
        CHECK(alive == 0 && ts.refs == 0, "NH-23c: non-HGLOBAL STGMEDIUM leaked IStream (alive=%ld refs=%ld)", (long)alive, (long)ts.refs);
    }
}

/* ================================================================== NH-29 (OleClip TYMED_ISTORAGE) */
static const WCHAR g_nh29_fmt_name[] = L"Titania_NH29_StorageFmt";
static const char g_nh29_payload[] = "NH29_STG_DATA";

typedef struct {
    IDataObjectVtbl *lpVtbl;
    LONG refs;
    WORD cf_stg;
} StgClipObj;

static HRESULT WINAPI sco_qi(IDataObject *d, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDataObject)) { *o = d; IDataObject_AddRef(d); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sco_addref(IDataObject *d) { return (ULONG)InterlockedIncrement(&((StgClipObj *)d)->refs); }
static ULONG WINAPI sco_release(IDataObject *d) { return (ULONG)InterlockedDecrement(&((StgClipObj *)d)->refs); }
static HRESULT WINAPI sco_getdata(IDataObject *d, FORMATETC *f, STGMEDIUM *m)
{
    StgClipObj *o = (StgClipObj *)d;
    memset(m, 0, sizeof *m);
    if (f->cfFormat == CF_UNICODETEXT && (f->tymed & TYMED_HGLOBAL)) {
        HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, 20);
        if (!h) return E_OUTOFMEMORY;
        wcscpy((WCHAR *)GlobalLock(h), L"NH29_TXT");
        GlobalUnlock(h);
        m->tymed = TYMED_HGLOBAL; m->hGlobal = h;
        return S_OK;
    }
    if (f->cfFormat == o->cf_stg && (f->tymed & TYMED_ISTORAGE)) {
        ILockBytes *lb = NULL;
        IStorage *stg = NULL;
        IStream *stm = NULL;
        HRESULT hr = CreateILockBytesOnHGlobal(NULL, TRUE, &lb);
        if (FAILED(hr)) return hr;
        hr = StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
        ILockBytes_Release(lb);
        if (FAILED(hr)) return hr;
        hr = IStorage_CreateStream(stg, L"Payload", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
        if (SUCCEEDED(hr)) {
            ULONG wr = 0;
            IStream_Write(stm, g_nh29_payload, (ULONG)strlen(g_nh29_payload), &wr);
            IStream_Release(stm);
            IStorage_Commit(stg, STGC_DEFAULT);
        }
        m->tymed = TYMED_ISTORAGE;
        m->pstg = stg;
        return hr;
    }
    return DV_E_FORMATETC;
}
static HRESULT WINAPI sco_getdatahere(IDataObject *d, FORMATETC *f, STGMEDIUM *m) { (void)d; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI sco_querygetdata(IDataObject *d, FORMATETC *f)
{
    StgClipObj *o = (StgClipObj *)d;
    if (f->cfFormat == o->cf_stg && (f->tymed & TYMED_ISTORAGE)) return S_OK;
    if (f->cfFormat == CF_UNICODETEXT && (f->tymed & TYMED_HGLOBAL)) return S_OK;
    return DV_E_FORMATETC;
}
static HRESULT WINAPI sco_canonical(IDataObject *d, FORMATETC *i, FORMATETC *o) { (void)d; (void)i; (void)o; return DATA_S_SAMEFORMATETC; }
static HRESULT WINAPI sco_setdata(IDataObject *d, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)d; (void)f; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI sco_enum(IDataObject *d, DWORD dir, IEnumFORMATETC **out)
{
    StgClipObj *o = (StgClipObj *)d;
    if (dir != DATADIR_GET) return E_NOTIMPL;
    SimpleEnum *e = (SimpleEnum *)calloc(1, sizeof *e);
    if (!e) return E_OUTOFMEMORY;
    e->lpVtbl = &g_se_vtbl; e->refs = 1; e->count = 2;
    e->fmts[0].cfFormat = o->cf_stg; e->fmts[0].dwAspect = DVASPECT_CONTENT; e->fmts[0].lindex = -1; e->fmts[0].tymed = TYMED_ISTORAGE;
    e->fmts[1].cfFormat = CF_UNICODETEXT; e->fmts[1].dwAspect = DVASPECT_CONTENT; e->fmts[1].lindex = -1; e->fmts[1].tymed = TYMED_HGLOBAL;
    *out = (IEnumFORMATETC *)e;
    return S_OK;
}
static IDataObjectVtbl g_sco_vtbl = {
    sco_qi, sco_addref, sco_release, sco_getdata, sco_getdatahere, sco_querygetdata,
    sco_canonical, sco_setdata, sco_enum, ddo_dadvise, ddo_dunadvise, ddo_enumadvise
};

static int verify_ole_clip_storage(UINT cf_stg, const char *who)
{
    IDataObject *clip = NULL;
    HRESULT hr = OleGetClipboard(&clip);
    if (FAILED(hr) || !clip) { fprintf(stderr, "%s: OleGetClipboard hr=%#lx\n", who, (unsigned long)hr); return 1; }
    IEnumFORMATETC *en = NULL;
    hr = IDataObject_EnumFormatEtc(clip, DATADIR_GET, &en);
    if (FAILED(hr) || !en) { IDataObject_Release(clip); return 2; }
    BOOL found_stg = FALSE, found_txt = FALSE;
    FORMATETC fe;
    ULONG got = 0;
    while (IEnumFORMATETC_Next(en, 1, &fe, &got) == S_OK && got == 1) {
        if (fe.cfFormat == (WORD)cf_stg && (fe.tymed & TYMED_ISTORAGE)) found_stg = TRUE;
        if (fe.cfFormat == CF_UNICODETEXT && (fe.tymed & TYMED_HGLOBAL)) found_txt = TRUE;
    }
    IEnumFORMATETC_Release(en);
    if (!found_stg) { fprintf(stderr, "%s: EnumFormatEtc missing cf_stg TYMED_ISTORAGE\n", who); IDataObject_Release(clip); return 3; }
    if (!found_txt) { fprintf(stderr, "%s: EnumFormatEtc missing CF_UNICODETEXT\n", who); IDataObject_Release(clip); return 4; }

    /* Read back IStorage payload */
    FORMATETC q = { (WORD)cf_stg, NULL, DVASPECT_CONTENT, -1, TYMED_ISTORAGE };
    STGMEDIUM med;
    memset(&med, 0, sizeof med);
    hr = IDataObject_GetData(clip, &q, &med);
    if (FAILED(hr) || med.tymed != TYMED_ISTORAGE || !med.pstg) {
        fprintf(stderr, "%s: GetData(TYMED_ISTORAGE) hr=%#lx tymed=%lu\n", who, (unsigned long)hr, (unsigned long)med.tymed);
        IDataObject_Release(clip);
        return 5;
    }
    IStream *stm = NULL;
    hr = IStorage_OpenStream(med.pstg, L"Payload", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm);
    char buf[64] = { 0 };
    ULONG rd = 0;
    if (SUCCEEDED(hr) && stm) {
        IStream_Read(stm, buf, sizeof(buf) - 1, &rd);
        IStream_Release(stm);
    }
    ReleaseStgMedium(&med);
    IDataObject_Release(clip);
    if (FAILED(hr) || strcmp(buf, g_nh29_payload) != 0) {
        fprintf(stderr, "%s: IStorage payload mismatch '%s'\n", who, buf);
        return 6;
    }
    return 0;
}

static int run_child_nh29(void)
{
    if (FAILED(OleInitialize(NULL))) return 20;
    UINT cf_stg = RegisterClipboardFormatW(g_nh29_fmt_name);
    int r = verify_ole_clip_storage(cf_stg, "NH-29-child");
    OleUninitialize();
    return r;
}

static void test_nh29(void)
{
    UINT cf_stg = RegisterClipboardFormatW(g_nh29_fmt_name);
    CHECK(cf_stg >= 0xC000, "NH-29: RegisterClipboardFormatW failed");
    StgClipObj obj = { &g_sco_vtbl, 1, (WORD)cf_stg };
    CHECK(OleSetClipboard((IDataObject *)&obj) == S_OK, "NH-29: OleSetClipboard failed");
    CHECK(verify_ole_clip_storage(cf_stg, "NH-29-live") == 0, "NH-29: live OleGetClipboard check failed");
    CHECK(OleFlushClipboard() == S_OK, "NH-29: OleFlushClipboard failed");
    CHECK(OleIsCurrentClipboard((IDataObject *)&obj) == S_FALSE, "NH-29: OleIsCurrentClipboard still S_OK after flush");
    CHECK(verify_ole_clip_storage(cf_stg, "NH-29-flushed") == 0, "NH-29: post-flush OleGetClipboard lost TYMED_ISTORAGE");

    /* Cross-process check: child process calls OleGetClipboard::EnumFormatEtc & GetData(TYMED_ISTORAGE) */
    PROCESS_INFORMATION pi;
    CHECK(spawn_self("child_nh29", &pi), "NH-29: spawn child failed");
    CHECK(WaitForSingleObject(pi.hProcess, 3000) == WAIT_OBJECT_0, "NH-29: child timeout");
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == 0, "NH-29: cross-process child failed with rc=%lu", (unsigned long)ec);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    OleSetClipboard(NULL);
}

/* ================================================================== NH-30 (xproc LB_ADDFILE) */
enum {
    M_NH30_GET_LB_OD   = WM_APP + 20,
    M_NH30_GET_LB_STD  = WM_APP + 21,
    M_NH30_GET_ITEMDAT = WM_APP + 22,
};

static HWND g_nh30_lb_od, g_nh30_lb_std;
static WNDPROC g_nh30_orig_lb;
static WCHAR g_nh30_last_file[128];
static ULONG_PTR g_nh30_last_data;

static LRESULT CALLBACK nh30_lb_sub(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == LB_ADDFILE && lp) {
        wcsncpy(g_nh30_last_file, (const WCHAR *)lp, 127);
        g_nh30_last_file[127] = 0;
        SetWindowTextW(GetParent(h), g_nh30_last_file);
        return 7; /* synthetic success index */
    }
    if (m == LB_ADDSTRING) {
        g_nh30_last_data = (ULONG_PTR)lp;
    }
    return CallWindowProcW(g_nh30_orig_lb, h, m, wp, lp);
}

static LRESULT CALLBACK nh30_child_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == M_NH30_GET_LB_OD) return (LRESULT)g_nh30_lb_od;
    if (m == M_NH30_GET_LB_STD) return (LRESULT)g_nh30_lb_std;
    if (m == M_NH30_GET_ITEMDAT) return (LRESULT)g_nh30_last_data;
    if (m == WM_DESTROY) { PostQuitMessage(0); return 0; }
    return DefWindowProcW(h, m, wp, lp);
}

static int run_child_nh30(const char *ev_name, const char *cls_a)
{
    WCHAR cls[64];
    MultiByteToWideChar(CP_UTF8, 0, cls_a, -1, cls, 64);
    WNDCLASSW wc = { 0, nh30_child_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, cls };
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, cls, L"", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    if (!h) return 10;
    /* Owner-drawn listbox WITHOUT LBS_HASSTRINGS */
    g_nh30_lb_od = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD | WS_VISIBLE | LBS_OWNERDRAWFIXED,
                                   0, 0, 100, 100, h, NULL, NULL, NULL);
    g_nh30_lb_std = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD | WS_VISIBLE | LBS_HASSTRINGS,
                                    100, 0, 100, 100, h, NULL, NULL, NULL);
    if (!g_nh30_lb_od || !g_nh30_lb_std) return 11;
    g_nh30_orig_lb = (WNDPROC)SetWindowLongPtrW(g_nh30_lb_od, GWLP_WNDPROC, (LONG_PTR)nh30_lb_sub);
    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_name);
    if (ev) { SetEvent(ev); CloseHandle(ev); }
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    return 0;
}

static void test_nh30(void)
{
    char evn[64], cls_a[64], args[160];
    WCHAR cls_w[64];
    DWORD pid = GetCurrentProcessId();
    sprintf(evn, "nh30_rdy_%lu", (unsigned long)pid);
    sprintf(cls_a, "NH30Child_%lu", (unsigned long)pid);
    MultiByteToWideChar(CP_UTF8, 0, cls_a, -1, cls_w, 64);
    HANDLE rdy = CreateEventA(NULL, FALSE, FALSE, evn);
    sprintf(args, "child_nh30 %s %s", evn, cls_a);
    PROCESS_INFORMATION pi;
    CHECK(spawn_self(args, &pi), "NH-30: spawn failed");
    CHECK(WaitForSingleObject(rdy, 3000) == WAIT_OBJECT_0, "NH-30: child ready timeout");
    CloseHandle(rdy);
    HWND cw = FindWindowW(cls_w, NULL);
    CHECK(cw != NULL, "NH-30: child window not found");
    if (!cw) { finish_child(&pi, NULL); return; }

    HWND lb_od = (HWND)(ULONG_PTR)SendMessageW(cw, M_NH30_GET_LB_OD, 0, 0);
    HWND lb_std = (HWND)(ULONG_PTR)SendMessageW(cw, M_NH30_GET_LB_STD, 0, 0);
    CHECK(lb_od && lb_std, "NH-30: listboxes missing");

    /* Owner-drawn without LBS_HASSTRINGS: LB_ADDFILE W & A must marshal path string cleanly! */
    SetLastError(0);
    LRESULT r1 = SendMessageW(lb_od, LB_ADDFILE, 0, (LPARAM)L"C:\\test\\nh30_wide.txt");
    CHECK(r1 == 7, "NH-30: xproc LB_ADDFILE W on owner-drawn LB returned %ld (want 7)", (long)r1);
    WCHAR got[128] = { 0 };
    GetWindowTextW(cw, got, 128);
    CHECK(wcscmp(got, L"C:\\test\\nh30_wide.txt") == 0, "NH-30: LB_ADDFILE W got '%ls'", got);

    LRESULT r2 = SendMessageA(lb_od, LB_ADDFILE, 0, (LPARAM)"C:\\test\\nh30_ansi.txt");
    CHECK(r2 == 7, "NH-30: xproc LB_ADDFILE A on owner-drawn LB returned %ld (want 7)", (long)r2);
    got[0] = 0;
    GetWindowTextW(cw, got, 128);
    CHECK(wcscmp(got, L"C:\\test\\nh30_ansi.txt") == 0, "NH-30: LB_ADDFILE A got '%ls'", got);

    /* Owner-drawn without LBS_HASSTRINGS: LB_ADDSTRING still passes raw item data! */
    LRESULT r3 = SendMessageW(lb_od, LB_ADDSTRING, 0, (LPARAM)0x12345u);
    CHECK(r3 >= 0, "NH-30: xproc LB_ADDSTRING raw item data failed (%ld)", (long)r3);
    CHECK((ULONG_PTR)SendMessageW(cw, M_NH30_GET_ITEMDAT, 0, 0) == 0x12345u, "NH-30: raw item data mismatch");

    /* Standard listbox happy-path LB_ADDSTRING + LB_GETTEXT */
    LRESULT r4 = SendMessageW(lb_std, LB_ADDSTRING, 0, (LPARAM)L"std_item");
    CHECK(r4 >= 0, "NH-30: standard xproc LB_ADDSTRING failed");
    WCHAR item[64] = { 0 };
    LRESULT r5 = SendMessageW(lb_std, LB_GETTEXT, (WPARAM)r4, (LPARAM)item);
    CHECK(r5 == 8 && wcscmp(item, L"std_item") == 0, "NH-30: standard LB_GETTEXT got '%ls' (%ld)", item, (long)r5);

    finish_child(&pi, cw);
}

/* ================================================================== NH-31 (ASFW / LSFW xproc) */
enum {
    M_NH31_SETFG  = WM_APP + 30,
    M_NH31_ASFW   = WM_APP + 31,
    M_NH31_LSFW   = WM_APP + 32,
    M_NH31_GETGLE = WM_APP + 33,
};

static DWORD g_nh31_last_gle = 0;

static LRESULT CALLBACK nh31_child_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == M_NH31_SETFG) {
        SetLastError(0);
        BOOL ok = SetForegroundWindow(wp ? (HWND)wp : h);
        g_nh31_last_gle = GetLastError();
        return ok;
    }
    if (m == M_NH31_ASFW) {
        SetLastError(0);
        BOOL ok = AllowSetForegroundWindow((DWORD)wp);
        g_nh31_last_gle = GetLastError();
        return ok;
    }
    if (m == M_NH31_LSFW) {
        SetLastError(0);
        BOOL ok = LockSetForegroundWindow((UINT)wp);
        g_nh31_last_gle = GetLastError();
        return ok;
    }
    if (m == M_NH31_GETGLE) return (LRESULT)g_nh31_last_gle;
    if (m == WM_DESTROY) { PostQuitMessage(0); return 0; }
    return DefWindowProcW(h, m, wp, lp);
}

static int run_child_nh31(const char *ev_name, const char *cls_a)
{
    WCHAR cls[64];
    MultiByteToWideChar(CP_UTF8, 0, cls_a, -1, cls, 64);
    WNDCLASSW wc = { 0, nh31_child_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, cls };
    RegisterClassW(&wc);
    /* Create hidden first so child doesn't steal fg before parent tests LSFW/ASFW */
    HWND h = CreateWindowExW(0, cls, L"nh31", WS_OVERLAPPEDWINDOW, 40, 40, 200, 150, NULL, NULL, NULL, NULL);
    if (!h) return 10;
    ShowWindow(h, SW_SHOWNOACTIVATE);
    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_name);
    if (ev) { SetEvent(ev); CloseHandle(ev); }
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    return 0;
}

typedef struct { DWORD pidB; DWORD pidC; LONG errs; } Nh31StressArg;

static DWORD WINAPI nh31_stress_worker(void *arg)
{
    Nh31StressArg *a = (Nh31StressArg *)arg;
    for (int i = 0; i < 40; i++) {
        if (!AllowSetForegroundWindow((i & 1) ? a->pidB : a->pidC))
            InterlockedIncrement(&a->errs);
        if (!LockSetForegroundWindow((i & 1) ? LSFW_LOCK : LSFW_UNLOCK))
            InterlockedIncrement(&a->errs);
    }
    return 0;
}

static void test_nh31(void)
{
    WNDCLASSW wc = { 0, DefWindowProcW, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"NH31Parent" };
    RegisterClassW(&wc);
    HWND wA = CreateWindowExW(0, L"NH31Parent", L"A", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 200, 150, NULL, NULL, NULL, NULL);
    CHECK(wA != NULL, "NH-31: create wA failed");
    CHECK(SetForegroundWindow(wA), "NH-31: initial SetForegroundWindow(wA) failed");
    pump();
    CHECK(GetForegroundWindow() == wA, "NH-31: wA not foreground");

    /* Parameter validation */
    SetLastError(0);
    CHECK(!AllowSetForegroundWindow(0) && GetLastError() == ERROR_INVALID_PARAMETER, "NH-31: ASFW(0) error mismatch");
    SetLastError(0);
    CHECK(!AllowSetForegroundWindow(0x7FFFFF00u) && GetLastError() == ERROR_INVALID_PARAMETER, "NH-31: ASFW(bad pid) error mismatch");
    SetLastError(0);
    CHECK(!LockSetForegroundWindow(0) && GetLastError() == ERROR_INVALID_PARAMETER, "NH-31: LSFW(0) error mismatch");
    SetLastError(0);
    CHECK(!LockSetForegroundWindow(3) && GetLastError() == ERROR_INVALID_PARAMETER, "NH-31: LSFW(3) error mismatch");

    /* Spawn Child B and Child C */
    char evB[64], clsB_a[64], argsB[160], evC[64], clsC_a[64], argsC[160];
    WCHAR clsB_w[64], clsC_w[64];
    DWORD pid = GetCurrentProcessId();
    sprintf(evB, "nh31_B_%lu", (unsigned long)pid); sprintf(clsB_a, "NH31B_%lu", (unsigned long)pid);
    sprintf(evC, "nh31_C_%lu", (unsigned long)pid); sprintf(clsC_a, "NH31C_%lu", (unsigned long)pid);
    MultiByteToWideChar(CP_UTF8, 0, clsB_a, -1, clsB_w, 64);
    MultiByteToWideChar(CP_UTF8, 0, clsC_a, -1, clsC_w, 64);
    HANDLE rB = CreateEventA(NULL, FALSE, FALSE, evB);
    HANDLE rC = CreateEventA(NULL, FALSE, FALSE, evC);
    sprintf(argsB, "child_nh31 %s %s", evB, clsB_a);
    sprintf(argsC, "child_nh31 %s %s", evC, clsC_a);
    PROCESS_INFORMATION piB, piC;
    CHECK(spawn_self(argsB, &piB) && spawn_self(argsC, &piC), "NH-31: spawn B/C failed");
    CHECK(WaitForSingleObject(rB, 3000) == WAIT_OBJECT_0 && WaitForSingleObject(rC, 3000) == WAIT_OBJECT_0, "NH-31: child ready timeout");
    CloseHandle(rB); CloseHandle(rC);
    HWND wB = FindWindowW(clsB_w, NULL);
    HWND wC = FindWindowW(clsC_w, NULL);
    CHECK(wB && wC, "NH-31: child windows not found");
    if (!wB || !wC) { finish_child(&piB, wB); finish_child(&piC, wC); DestroyWindow(wA); return; }

    /* Ensure A is still foreground */
    CHECK(SetForegroundWindow(wA) && GetForegroundWindow() == wA, "NH-31: wA foreground before LSFW");

    /* LSFW_LOCK blocks Child B from taking foreground and from unlocking */
    CHECK(LockSetForegroundWindow(LSFW_LOCK), "NH-31: parent LSFW_LOCK failed");
    CHECK(SendMessageW(wB, M_NH31_SETFG, 0, 0) == 0, "NH-31: Child B took foreground while LSFW_LOCK active!");
    CHECK(GetForegroundWindow() == wA, "NH-31: foreground changed while LSFW_LOCK active");
    CHECK(SendMessageW(wB, M_NH31_LSFW, LSFW_UNLOCK, 0) == 0 &&
          SendMessageW(wB, M_NH31_GETGLE, 0, 0) == ERROR_ACCESS_DENIED,
          "NH-31: Child B unlocked parent's LSFW_LOCK!");
    CHECK(LockSetForegroundWindow(LSFW_UNLOCK), "NH-31: parent LSFW_UNLOCK failed");

    /* Background Child B without grant cannot call AllowSetForegroundWindow */
    CHECK(SendMessageW(wB, M_NH31_ASFW, piB.dwProcessId, 0) == 0 &&
          SendMessageW(wB, M_NH31_GETGLE, 0, 0) == ERROR_ACCESS_DENIED,
          "NH-31: background Child B ASFW should fail ERROR_ACCESS_DENIED");

    /* Parent grants ASFW specifically to Child B -> Child C blocked, Child B succeeds */
    CHECK(AllowSetForegroundWindow(piB.dwProcessId), "NH-31: AllowSetForegroundWindow(pidB) failed");
    CHECK(SendMessageW(wC, M_NH31_SETFG, 0, 0) == 0, "NH-31: Child C took fg when ASFW was granted only to B");
    CHECK(SendMessageW(wB, M_NH31_SETFG, 0, 0) != 0, "NH-31: allowed Child B SetForegroundWindow failed");
    UNTIL(GetForegroundWindow() == wB, 2000);
    CHECK(GetForegroundWindow() == wB, "NH-31: foreground did not move to Child B");

    /* Child B (now foreground) grants ASFW_ANY -> Child C succeeds */
    CHECK(SendMessageW(wB, M_NH31_ASFW, (WPARAM)ASFW_ANY, 0) != 0, "NH-31: fg Child B ASFW_ANY failed");
    CHECK(SendMessageW(wC, M_NH31_SETFG, 0, 0) != 0, "NH-31: Child C SetForegroundWindow after ASFW_ANY failed");
    UNTIL(GetForegroundWindow() == wC, 2000);
    CHECK(GetForegroundWindow() == wC, "NH-31: foreground did not move to Child C");

    /* Review #3: Foreground A grants ASFW(pidB), then A hands foreground to C via SetForegroundWindow(wC) ->
     * B's stale ASFW grant MUST be cleared! */
    CHECK(SendMessageW(wC, M_NH31_ASFW, (WPARAM)GetCurrentProcessId(), 0) != 0, "NH-31r3: C ASFW(A) failed");
    CHECK(SetForegroundWindow(wA), "NH-31r3: A SetForegroundWindow(wA) failed");
    UNTIL(GetForegroundWindow() == wA, 2000);
    CHECK(AllowSetForegroundWindow(piB.dwProcessId), "NH-31r3: A ASFW(B) failed");
    CHECK(SetForegroundWindow(wC), "NH-31r3: A cross-process SetForegroundWindow(wC) failed");
    UNTIL(GetForegroundWindow() == wC, 2000);
    CHECK(SendMessageW(wB, M_NH31_ASFW, piB.dwProcessId, 0) == 0 &&
          SendMessageW(wB, M_NH31_GETGLE, 0, 0) == ERROR_ACCESS_DENIED,
          "NH-31r3: B retained stale ASFW grant after A moved foreground to C!");
    CHECK(SendMessageW(wC, M_NH31_ASFW, (WPARAM)GetCurrentProcessId(), 0) != 0, "NH-31r3: C ASFW(A) #2 failed");
    CHECK(SendMessageW(wB, M_NH31_SETFG, 0, 0) == 0, "NH-31r3: B bypassed C's ASFW(A) grant!");
    CHECK(SetForegroundWindow(wA), "NH-31r3: A retake fg failed");
    UNTIL(GetForegroundWindow() == wA, 2000);

    /* Review #2: Multi-threaded intra-process ASFW/LSFW concurrency stress (no torn seqlock / OFD unlock race) */
    {
        Nh31StressArg sa = { piB.dwProcessId, piC.dwProcessId, 0 };
        HANDLE ths[4];
        for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 64 * 1024, nh31_stress_worker, &sa, 0, NULL);
        for (int i = 0; i < 4; i++) { WaitForSingleObject(ths[i], 3000); CloseHandle(ths[i]); }
        CHECK(sa.errs == 0, "NH-31r2: concurrent ASFW/LSFW stress saw %ld errors", (long)sa.errs);
        CHECK(LockSetForegroundWindow(LSFW_UNLOCK), "NH-31r2: final LSFW_UNLOCK failed");
        /* Leave foreground on C for dead-lock cleanup check below */
        CHECK(SetForegroundWindow(wC), "NH-31r2: move fg to C failed");
        UNTIL(GetForegroundWindow() == wC, 2000);
    }

    /* Child C locks LSFW_LOCK and exits without unlocking -> stale lock auto-clears for parent */
    CHECK(SendMessageW(wC, M_NH31_LSFW, LSFW_LOCK, 0) != 0, "NH-31: fg Child C LSFW_LOCK failed");
    CHECK(!SetForegroundWindow(wA), "NH-31: parent bypassed live Child C LSFW_LOCK");
    finish_child(&piC, wC);
    CHECK(SetForegroundWindow(wA), "NH-31: parent blocked by dead Child C stale LSFW_LOCK");
    CHECK(GetForegroundWindow() == wA, "NH-31: wA not foreground after dead-lock cleanup");

    finish_child(&piB, wB);
    DestroyWindow(wA);
}

/* ================================================================== NH-32 (DInput8 Unacquire vs RawInput) */
#ifndef DISCL_NONEXCLUSIVE
#define DISCL_NONEXCLUSIVE 0x00000002
#define DISCL_BACKGROUND   0x00000008
#endif

static const GUID MY_IID_IDirectInput8W = { 0xBF798031, 0x483A, 0x4DA2, { 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00 } };
static const GUID MY_GUID_SysMouse      = { 0x6F1D2B60, 0xD5A0, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };

typedef struct {
    const GUID *pguid;
    DWORD dwOfs;
    DWORD dwType;
    DWORD dwFlags;
} MY_DIOBJECTDATAFORMAT;

typedef struct {
    DWORD dwSize;
    DWORD dwObjSize;
    DWORD dwFlags;
    DWORD dwDataSize;
    DWORD dwNumObjs;
    MY_DIOBJECTDATAFORMAT *rgodf;
} MY_DIDATAFORMAT;

typedef struct MyIDirectInputDevice8W MyIDirectInputDevice8W;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MyIDirectInputDevice8W *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MyIDirectInputDevice8W *);
    ULONG   (WINAPI *Release)(MyIDirectInputDevice8W *);
    HRESULT (WINAPI *GetCapabilities)(MyIDirectInputDevice8W *, void *);
    HRESULT (WINAPI *EnumObjects)(MyIDirectInputDevice8W *, void *, void *, DWORD);
    HRESULT (WINAPI *GetProperty)(MyIDirectInputDevice8W *, REFGUID, void *);
    HRESULT (WINAPI *SetProperty)(MyIDirectInputDevice8W *, REFGUID, const void *);
    HRESULT (WINAPI *Acquire)(MyIDirectInputDevice8W *);
    HRESULT (WINAPI *Unacquire)(MyIDirectInputDevice8W *);
    HRESULT (WINAPI *GetDeviceState)(MyIDirectInputDevice8W *, DWORD, void *);
    HRESULT (WINAPI *GetDeviceData)(MyIDirectInputDevice8W *, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *SetDataFormat)(MyIDirectInputDevice8W *, const MY_DIDATAFORMAT *);
    HRESULT (WINAPI *SetEventNotification)(MyIDirectInputDevice8W *, HANDLE);
    HRESULT (WINAPI *SetCooperativeLevel)(MyIDirectInputDevice8W *, HWND, DWORD);
} MyIDIDev8Vtbl;
struct MyIDirectInputDevice8W { MyIDIDev8Vtbl *lpVtbl; };

typedef struct MyIDirectInput8W MyIDirectInput8W;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MyIDirectInput8W *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MyIDirectInput8W *);
    ULONG   (WINAPI *Release)(MyIDirectInput8W *);
    HRESULT (WINAPI *CreateDevice)(MyIDirectInput8W *, REFGUID, MyIDirectInputDevice8W **, IUnknown *);
} MyIDI8Vtbl;
struct MyIDirectInput8W { MyIDI8Vtbl *lpVtbl; };

typedef HRESULT (WINAPI *DirectInput8Create_t)(HINSTANCE, DWORD, REFIID, void **, IUnknown *);

static volatile LONG g_nh32_raw_mouse = 0;

static LRESULT CALLBACK nh32_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_INPUT) {
        UINT sz = 0;
        if (GetRawInputData((HRAWINPUT)lp, RID_INPUT, NULL, &sz, sizeof(RAWINPUTHEADER)) == 0 && sz >= sizeof(RAWINPUTHEADER)) {
            RAWINPUT ri;
            if (sz <= sizeof ri && GetRawInputData((HRAWINPUT)lp, RID_INPUT, &ri, &sz, sizeof(RAWINPUTHEADER)) != (UINT)-1) {
                if (ri.header.dwType == RIM_TYPEMOUSE) InterlockedIncrement(&g_nh32_raw_mouse);
            }
        }
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static BOOL has_rid(const RAWINPUTDEVICE *d, UINT n, USHORT page, USHORT usage, DWORD flags, HWND hwnd)
{
    for (UINT i = 0; i < n; i++) {
        if (d[i].usUsagePage == page && d[i].usUsage == usage &&
            d[i].dwFlags == flags && d[i].hwndTarget == hwnd)
            return TRUE;
    }
    return FALSE;
}

static void test_nh32(void)
{
    WNDCLASSW wc = { 0, nh32_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"NH32Raw" };
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"NH32Raw", L"r", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 120, 120, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "NH-32: create window failed");
    if (!hw) return;

    RAWINPUTDEVICE init_rids[2] = {
        { 1, 2, RIDEV_INPUTSINK, hw },
        { 1, 6, RIDEV_INPUTSINK, hw },
    };
    CHECK(RegisterRawInputDevices(init_rids, 2, sizeof(RAWINPUTDEVICE)), "NH-32: RegisterRawInputDevices failed");

    HMODULE hdi = LoadLibraryA("dinput8.dll");
    CHECK(hdi != NULL, "NH-32: LoadLibrary(dinput8.dll) failed");
    DirectInput8Create_t pCreate = hdi ? (DirectInput8Create_t)GetProcAddress(hdi, "DirectInput8Create") : NULL;
    CHECK(pCreate != NULL, "NH-32: DirectInput8Create not found");
    if (!pCreate) { DestroyWindow(hw); return; }

    MyIDirectInput8W *di = NULL;
    MyIDirectInputDevice8W *mouse = NULL;
    CHECK(SUCCEEDED(pCreate(GetModuleHandleW(NULL), 0x0800, &MY_IID_IDirectInput8W, (void **)&di, NULL)) && di,
          "NH-32: DirectInput8Create failed");
    CHECK(SUCCEEDED(di->lpVtbl->CreateDevice(di, &MY_GUID_SysMouse, &mouse, NULL)) && mouse,
          "NH-32: CreateDevice(SysMouse) failed");

    MY_DIOBJECTDATAFORMAT objs[2] = {
        { NULL, 0, 0x00FFFF03u /* DIDFT_AXIS | DIDFT_ANYINSTANCE */, 0 },
        { NULL, 4, 0x00FFFF03u, 0 },
    };
    MY_DIDATAFORMAT fmt = { sizeof fmt, sizeof(MY_DIOBJECTDATAFORMAT), 2 /* DIDF_RELAXIS */, 8, 2, objs };
    CHECK(SUCCEEDED(mouse->lpVtbl->SetDataFormat(mouse, &fmt)), "NH-32: SetDataFormat failed");
    CHECK(SUCCEEDED(mouse->lpVtbl->SetCooperativeLevel(mouse, hw, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND)),
          "NH-32: SetCooperativeLevel failed");
    CHECK(SUCCEEDED(mouse->lpVtbl->Acquire(mouse)), "NH-32: Acquire failed");
    CHECK(SUCCEEDED(mouse->lpVtbl->Unacquire(mouse)), "NH-32: Unacquire failed");

    /* App's mouse (1,2) AND keyboard (1,6) registrations must BOTH remain in GetRegisteredRawInputDevices! */
    RAWINPUTDEVICE got[8];
    UINT n = 8;
    UINT cnt = GetRegisteredRawInputDevices(got, &n, sizeof(RAWINPUTDEVICE));
    CHECK(cnt == 2, "NH-32: GetRegisteredRawInputDevices returned %u (want 2)", cnt);
    CHECK(cnt != (UINT)-1 && has_rid(got, cnt, 1, 2, RIDEV_INPUTSINK, hw),
          "NH-32: app mouse registration (1,2) wiped by DInput8 Unacquire!");
    CHECK(cnt != (UINT)-1 && has_rid(got, cnt, 1, 6, RIDEV_INPUTSINK, hw),
          "NH-32: app keyboard registration (1,6) missing!");

    /* App mouse target still receives WM_INPUT after DInput8 Unacquire */
    g_nh32_raw_mouse = 0;
    INPUT in;
    memset(&in, 0, sizeof in);
    in.type = INPUT_MOUSE;
    in.mi.dx = 3; in.mi.dy = -2; in.mi.dwFlags = MOUSEEVENTF_MOVE;
    SendInput(1, &in, sizeof in);
    UNTIL(g_nh32_raw_mouse >= 1, 1000);
    CHECK(g_nh32_raw_mouse >= 1, "NH-32: app stopped receiving WM_INPUT mouse after DInput8 Unacquire");

    /* Edge case: app removes (1,2) WHILE DInput8 is acquired -> DInput8 Unacquire must NOT resurrect (1,2) */
    CHECK(SUCCEEDED(mouse->lpVtbl->Acquire(mouse)), "NH-32b: re-Acquire failed");
    RAWINPUTDEVICE rem_m = { 1, 2, RIDEV_REMOVE, NULL };
    CHECK(RegisterRawInputDevices(&rem_m, 1, sizeof rem_m), "NH-32b: app RIDEV_REMOVE failed");
    CHECK(SUCCEEDED(mouse->lpVtbl->Unacquire(mouse)), "NH-32b: second Unacquire failed");
    n = 8;
    cnt = GetRegisteredRawInputDevices(got, &n, sizeof(RAWINPUTDEVICE));
    CHECK(cnt == 1 && has_rid(got, cnt, 1, 6, RIDEV_INPUTSINK, hw),
          "NH-32b: removed app mouse registration resurrected after DInput8 Unacquire (cnt=%u)", cnt);

    mouse->lpVtbl->Release(mouse);
    di->lpVtbl->Release(di);
    RAWINPUTDEVICE rem_k = { 1, 6, RIDEV_REMOVE, NULL };
    RegisterRawInputDevices(&rem_k, 1, sizeof rem_k);
    n = 8;
    cnt = GetRegisteredRawInputDevices(got, &n, sizeof(RAWINPUTDEVICE));
    CHECK(cnt == 0, "NH-32c: expected 0 registered devices after cleanup, got %u", cnt);
    DestroyWindow(hw);
}

int main(int argc, char **argv)
{
    if (argc >= 4 && strcmp(argv[1], "child_nh20") == 0) return run_child_nh20(argv[2], argv[3]);
    if (argc >= 2 && strcmp(argv[1], "child_nh29") == 0) return run_child_nh29();
    if (argc >= 4 && strcmp(argv[1], "child_nh30") == 0) return run_child_nh30(argv[2], argv[3]);
    if (argc >= 4 && strcmp(argv[1], "child_nh31") == 0) return run_child_nh31(argv[2], argv[3]);

    CHECK(SUCCEEDED(OleInitialize(NULL)), "OleInitialize failed");

    HMODULE hu32 = GetModuleHandleA("user32.dll");
    HMODULE hole = GetModuleHandleA("ole32.dll");
    TitaniaClipTest_t clip_test = (TitaniaClipTest_t)GetProcAddress(hu32, "TitaniaClipTest");
    TitaniaInjectDrag_t inj_drag = (TitaniaInjectDrag_t)GetProcAddress(hole, "TitaniaInjectDrag");
    CHECK(clip_test != NULL, "TitaniaClipTest export missing");
    CHECK(inj_drag != NULL, "TitaniaInjectDrag export missing");

    if (clip_test) {
        test_nh20(clip_test);
        test_nh21(clip_test);
    }
    if (inj_drag) {
        test_nh22_nh23(inj_drag);
    }
    test_nh29();
    test_nh30();
    test_nh31();
    test_nh32();

    OleUninitialize();
    if (g_fails) {
        printf("TEST_NH_D3_CLIP_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_NH_D3_CLIP_1440 OK\n");
    return 0;
}
