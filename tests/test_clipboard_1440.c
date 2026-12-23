/* The clipboard and drag and drop: who has the clipboard open, calls that never come back, threads that end, names of pasted
 * files (src/clipboard.cpp, src/oledrag.cpp). The order of the threads is forced with the test hook TitaniaClipTest.
 *   open     OpenClipboard of another process fails while a thread has the clipboard open, and only then
 *   poll     GetClipboardSequenceNumber and IsClipboardFormatAvailable do not wait for another process at the shared file
 *   leave    a longjmp out of WM_DRAWCLIPBOARD, QueryContinueDrag, a data object or a drop target leaves nothing behind
 *   threads  a window thread that ends without a look at its queue: the drag's source and a program that pastes get their answer
 *   names    pasted files whose names Windows changes ("foo.", a folder "R.E.M.") open the right file
 *   race     FORMATETC.cfFormat changes during GetData
 * "open?": the other process: opens the clipboard each time it is asked (other_opens); "hold": it holds the clipboard open */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <shellapi.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static LONG (WINAPI *clip_test)(int, void *);
static LONG (WINAPI *inject)(int, HWND, int, int, const char *, DWORD, char *);
static char self[MAX_PATH];

static HANDLE child(const char *arg)
{
    char cmd[MAX_PATH + 32];
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, arg);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { CHECK(!"CreateProcess"); return NULL; }
    CloseHandle(pi.hThread);
    return pi.hProcess;
}
static DWORD ended(HANDLE h) { DWORD c = ~0u; CHECK(WaitForSingleObject(h, 10000) == WAIT_OBJECT_0); GetExitCodeProcess(h, &c); CloseHandle(h); return c; }
/* one other process answers every time: 0, or the error of its OpenClipboard */
static HANDLE ask, answer;
enum { LEAVE = 0x1440 };
static volatile DWORD *answered;
static BOOL asking(void)
{
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof *answered, "clip1440 value");
    ask = CreateEventA(NULL, FALSE, FALSE, "clip1440 ask"); answer = CreateEventA(NULL, FALSE, FALSE, "clip1440 answer");
    return ask && answer && m && (answered = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0)) != NULL;
}
static DWORD other_opens(void)
{
    *answered = ~0u;
    SetEvent(ask);
    CHECK(WaitForSingleObject(answer, 10000) == WAIT_OBJECT_0);
    return *answered;
}

static int draws;
static BOOL draw_leaves;
static jmp_buf back;
static void (*on_destroy)(void);
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_DESTROY && on_destroy) on_destroy();
    if (m == WM_DRAWCLIPBOARD) { draws++; if (draw_leaves) longjmp(back, 1); return 0; }
    return DefWindowProcW(h, m, w, l);
}
static HWND window(void) { return CreateWindowExW(0, L"ClipTest1440", L"", WS_POPUP | WS_VISIBLE, 100, 100, 300, 200, NULL, NULL, NULL, NULL); }

/* ---- open ---- */
static volatile LONG gaps[4];   /* { thread id, state } twice */
static HANDLE opened, go_on;
static HWND open_wnd;
static void stop_at_gap(int i) { gaps[2 * i + 1] = 0; gaps[2 * i] = (LONG)GetCurrentThreadId(); }
static BOOL at_gap(int i, DWORD ms) { for (ULONGLONG end = GetTickCount64() + ms; gaps[2 * i + 1] != 1; Sleep(1)) if (GetTickCount64() > end) return FALSE; return TRUE; }
static void let_go(int i) { gaps[2 * i + 1] = 2; }
static DWORD WINAPI closer(void *set)   /* stopped in CloseClipboard */
{
    if (!OpenClipboard(NULL)) return 1;
    if (set) SetClipboardData(CF_PRIVATEFIRST, NULL);
    stop_at_gap(0);
    return CloseClipboard() ? 0 : 2;
}
static DWORD WINAPI opener(void *slot)   /* stopped in OpenClipboard (slot 1 or 2, or not); has it open until go_on */
{
    if (slot) stop_at_gap((int)(INT_PTR)slot - 1);
    if (!OpenClipboard(NULL)) return GetLastError();
    SetEvent(opened);
    WaitForSingleObject(go_on, 10000);
    return CloseClipboard() ? 0 : 2;
}
static DWORD WINAPI reopener(void *p)
{
    (void)p;
    if (!OpenClipboard(open_wnd)) return 1;
    stop_at_gap(0);
    OpenClipboard(open_wnd);
    CloseClipboard();
    return 0;
}
static DWORD WINAPI emptier(void *p)   /* stopped in EmptyClipboard, which it calls in the window's WM_DESTROY */
{
    (void)p;
    if (!OpenClipboard(open_wnd)) return 1;
    SetEvent(opened);
    WaitForSingleObject(go_on, 10000);
    stop_at_gap(0);
    return EmptyClipboard() ? 0 : 2;
}
static void empties(void) { SetEvent(go_on); CHECK(at_gap(0, 10000)); }
static HANDLE thread(LPTHREAD_START_ROUTINE f, void *p) { return CreateThread(NULL, 0, f, p, 0, NULL); }
static DWORD joined(HANDLE t) { DWORD c = ~0u; CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0); GetExitCodeThread(t, &c); CloseHandle(t); return c; }
static void test_open(void)
{
    opened = CreateEventW(NULL, FALSE, FALSE, NULL); go_on = CreateEventW(NULL, TRUE, FALSE, NULL);
    clip_test(0, (void *)gaps);
    CHECK(asking());
    HANDLE other = child("open?");
    CHECK(other_opens() == 0);

    /* one thread closes the clipboard while the owner's window goes with a format it never rendered */
    HWND w = window();
    CHECK(OpenClipboard(w) && EmptyClipboard() && !SetClipboardData(CF_PRIVATEFIRST + 1, NULL) && CloseClipboard());
    HANDLE a = thread(closer, (void *)1);
    CHECK(at_gap(0, 10000));
    DestroyWindow(w);
    let_go(0);
    CHECK(joined(a) == 0);
    CHECK(GetOpenClipboardWindow() == NULL && other_opens() == 0);

    /* one thread closes it, the next one opens it: it stays open, whether the first one changed it or not */
    for (int set = 0; set < 2; set++) {
        a = thread(closer, set ? (void *)1 : NULL);
        CHECK(at_gap(0, 10000));
        ResetEvent(go_on);
        HANDLE b = thread(opener, NULL);
        BOOL has = WaitForSingleObject(opened, 100) == WAIT_OBJECT_0;   /* while the first one is in the middle, or after it */
        let_go(0);
        CHECK(joined(a) == 0);
        CHECK(has || WaitForSingleObject(opened, 10000) == WAIT_OBJECT_0);
        CHECK(other_opens() == ERROR_ACCESS_DENIED);
        SetEvent(go_on);
        CHECK(joined(b) == 0);
        CHECK(other_opens() == 0);
    }

    /* two threads open it at once: one has it, and the refusal of the other changes nothing */
    ResetEvent(go_on);
    a = thread(opener, (void *)1);
    CHECK(at_gap(0, 10000));
    HANDLE b = thread(opener, (void *)2);
    at_gap(1, 100);
    let_go(0);
    CHECK(WaitForSingleObject(opened, 10000) == WAIT_OBJECT_0);
    let_go(1);
    CHECK(joined(b) == ERROR_ACCESS_DENIED);
    CHECK(other_opens() == ERROR_ACCESS_DENIED);
    SetEvent(go_on);
    CHECK(joined(a) == 0);
    CHECK(other_opens() == 0);

    /* opened again for the same window, which goes meanwhile */
    open_wnd = window();
    a = thread(reopener, NULL);
    CHECK(at_gap(0, 10000));
    DestroyWindow(open_wnd);
    let_go(0);
    CHECK(joined(a) == 0);
    CHECK(GetOpenClipboardWindow() == NULL && other_opens() == 0);

    /* emptied for a window that is going: at its WM_DESTROY it is still there, at the end it is gone */
    open_wnd = window();
    ResetEvent(go_on);
    a = thread(emptier, NULL);
    CHECK(WaitForSingleObject(opened, 10000) == WAIT_OBJECT_0);
    CHECK(other_opens() == ERROR_ACCESS_DENIED);
    on_destroy = empties;
    DestroyWindow(open_wnd);
    on_destroy = NULL;
    let_go(0);
    CHECK(joined(a) == 0);
    CHECK(GetOpenClipboardWindow() == NULL && other_opens() == 0);
    clip_test(0, NULL);

    /* the text of a Wayland program, mirrored by one process while another one has the clipboard open */
    HANDLE ready = CreateEventA(NULL, TRUE, FALSE, "clip1440 ready"), done = CreateEventA(NULL, TRUE, FALSE, "clip1440 done");
    HANDLE h = child("hold");
    CHECK(WaitForSingleObject(ready, 10000) == WAIT_OBJECT_0);
    CHECK(!OpenClipboard(NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(clip_test(1, NULL) == 1);
    CHECK(!OpenClipboard(NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    SetEvent(done);
    CHECK(ended(h) == 0);
    CHECK(OpenClipboard(NULL) && CloseClipboard());
    *answered = LEAVE;
    SetEvent(ask);
    CHECK(ended(other) == 0);
}

/* ---- poll ---- */
static DWORD WINAPI poller(void *p)
{
    DWORD seq = GetClipboardSequenceNumber();
    return seq == (DWORD)(DWORD_PTR)p && IsClipboardFormatAvailable(CF_PRIVATEFIRST) && !IsClipboardFormatAvailable(CF_PRIVATEFIRST + 2);
}
static void test_poll(void)
{
    CHECK(OpenClipboard(NULL) && EmptyClipboard());
    SetClipboardData(CF_PRIVATEFIRST, NULL);
    CHECK(CloseClipboard());
    DWORD seq = GetClipboardSequenceNumber();
    CHECK(clip_test(2, (void *)1) == 1);
    HANDLE t = thread(poller, (void *)(DWORD_PTR)seq);
    CHECK(WaitForSingleObject(t, 1000) == WAIT_OBJECT_0);
    CHECK(clip_test(2, NULL) == 1);
    CHECK(joined(t) == 1);
    /* and what another process puts there is seen by the next call */
    CHECK(ended(child("text")) == 0);
    CHECK(GetClipboardSequenceNumber() != seq);
    CHECK(IsClipboardFormatAvailable(CF_UNICODETEXT) && !IsClipboardFormatAvailable(CF_PRIVATEFIRST));
}

/* ---- leave: a source, a data object and a target that leave by longjmp ---- */
enum { AT_NONE, AT_QUERY, AT_FORMATS, AT_ENTER, AT_DROP };
static int leave_at;
static LONG target_refs = 1, data_refs = 1;
static int drops;
static void leave(int at) { if (leave_at == at) { leave_at = AT_NONE; longjmp(back, 1); } }
#define LEFT(call) __extension__({ int left_ = 1; if (!setjmp(back)) { (void)(call); left_ = 0; } left_; })
static HRESULT WINAPI any_qi(IUnknown *t, REFIID i, void **o) { (void)i; *o = t; IUnknown_AddRef(t); return S_OK; }
static ULONG WINAPI s_ref(IDropSource *t) { (void)t; return 2; }
static HRESULT WINAPI s_query(IDropSource *t, BOOL e, DWORD k) { (void)t; (void)e; (void)k; leave(AT_QUERY); return DRAGDROP_S_DROP; }
static HRESULT WINAPI s_feedback(IDropSource *t, DWORD e) { (void)t; (void)e; return DRAGDROP_S_USEDEFAULTCURSORS; }
static IDropSourceVtbl s_vtbl = { (void *)any_qi, s_ref, s_ref, s_query, s_feedback };
static IDropSource source = { &s_vtbl };
static ULONG WINAPI d_addref(IDataObject *t) { (void)t; return (ULONG)InterlockedIncrement(&data_refs); }
static ULONG WINAPI d_release(IDataObject *t) { (void)t; return (ULONG)InterlockedDecrement(&data_refs); }
static HRESULT WINAPI d_no(void) { return E_NOTIMPL; }
static HRESULT WINAPI d_query(IDataObject *t, FORMATETC *f) { (void)t; (void)f; return DV_E_FORMATETC; }
static HRESULT WINAPI d_enum(IDataObject *t, DWORD dir, IEnumFORMATETC **o) { (void)t; (void)dir; *o = NULL; leave(AT_FORMATS); return E_NOTIMPL; }
static HRESULT WINAPI d_get(IDataObject *t, FORMATETC *f, STGMEDIUM *m) { (void)t; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI d_canon(IDataObject *t, FORMATETC *f, FORMATETC *g) { (void)t; (void)f; (void)g; return E_NOTIMPL; }
static HRESULT WINAPI d_set(IDataObject *t, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)t; (void)f; (void)m; (void)r; return E_NOTIMPL; }
static IDataObjectVtbl d_vtbl = { (void *)any_qi, d_addref, d_release, d_get, d_get, d_query, d_canon, d_set, d_enum, (void *)d_no, (void *)d_no, (void *)d_no };
static IDataObject data = { &d_vtbl };

static void (*on_enter)(IDataObject *);
static ULONG WINAPI t_addref(IDropTarget *t) { (void)t; return (ULONG)InterlockedIncrement(&target_refs); }
static ULONG WINAPI t_release(IDropTarget *t) { (void)t; return (ULONG)InterlockedDecrement(&target_refs); }
static HRESULT WINAPI t_enter(IDropTarget *t, IDataObject *d, DWORD k, POINTL p, DWORD *e) { (void)t; (void)k; (void)p; leave(AT_ENTER); if (on_enter) on_enter(d); *e = DROPEFFECT_COPY; return S_OK; }
static HRESULT WINAPI t_over(IDropTarget *t, DWORD k, POINTL p, DWORD *e) { (void)t; (void)k; (void)p; *e = DROPEFFECT_COPY; return S_OK; }
static HRESULT WINAPI t_leave(IDropTarget *t) { (void)t; return S_OK; }
static HRESULT WINAPI t_drop(IDropTarget *t, IDataObject *d, DWORD k, POINTL p, DWORD *e) { (void)t; (void)d; (void)k; (void)p; drops++; leave(AT_DROP); *e = DROPEFFECT_COPY; return S_OK; }
static IDropTargetVtbl t_vtbl = { (void *)any_qi, t_addref, t_release, t_enter, t_over, t_leave, t_drop };
static IDropTarget target = { &t_vtbl };

static void pump(void) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); }
static void test_leave(void)
{
    DWORD eff;
    HWND w = window();
    CHECK(RegisterDragDrop(w, &target) == S_OK && target_refs == 2);
    SetCursorPos(200, 200);
    HCURSOR cur = GetCursor();
    static const int at[] = { AT_FORMATS, AT_QUERY, AT_ENTER, AT_DROP };
    for (int i = 0; i < 4; i++) {
        leave_at = at[i]; drops = 0;
        CHECK(LEFT(DoDragDrop(&data, &source, DROPEFFECT_COPY, &eff)));
        CHECK(GetCapture() == NULL && GetCursor() == cur && target_refs == 2 && data_refs == 1);
        CHECK(FindWindowW(L"STATIC", NULL) == NULL);   /* the drag's own window */
        /* the next drag works */
        drops = 0; eff = 0;
        CHECK(DoDragDrop(&data, &source, DROPEFFECT_COPY, &eff) == DRAGDROP_S_DROP && eff == DROPEFFECT_COPY && drops == 1);
    }
    /* a Wayland client's drag: the source gets its answer, and the next drag its DragEnter and Drop */
    static const char items[] = "text/plain;charset=utf-8\0hello\0";
    for (int i = AT_ENTER; i <= AT_DROP; i++) {
        inject(0, w, 100, 100, items, DROPEFFECT_COPY, NULL);
        leave_at = i;
        if (i == AT_DROP) { leave_at = AT_NONE; pump(); leave_at = i; }
        inject(3, w, 100, 100, NULL, DROPEFFECT_COPY, NULL);
        CHECK(LEFT(pump()));
        pump();
        CHECK(inject(5, w, 0, 0, NULL, 0, NULL) == 0 && target_refs == 2);
    }
    CHECK(RevokeDragDrop(w) == S_OK && target_refs == 1);
    /* the viewer leaves its WM_DRAWCLIPBOARD: the next change is told again */
    SetClipboardViewer(w);
    draws = 0; draw_leaves = TRUE;
    CHECK(LEFT(OpenClipboard(w) && EmptyClipboard() && CloseClipboard()) && draws == 1);
    draw_leaves = FALSE;
    CHECK(OpenClipboard(w) && EmptyClipboard() && CloseClipboard() && draws == 2);
    ChangeClipboardChain(w, NULL);
    DestroyWindow(w);
}

/* ---- threads ---- */
static HWND thread_wnd;
static HANDLE made, quit;
static DWORD WINAPI window_thread(void *delayed)
{
    OleInitialize(NULL);
    thread_wnd = window();
    RegisterDragDrop(thread_wnd, &target);
    if (delayed) { OpenClipboard(thread_wnd); EmptyClipboard(); SetClipboardData(CF_PRIVATEFIRST + 3, NULL); CloseClipboard(); pump(); }
    SetEvent(made);
    WaitForSingleObject(quit, 10000);   /* its queue is not looked at any more */
    return 0;
}
static void test_threads(void)
{
    made = CreateEventW(NULL, FALSE, FALSE, NULL); quit = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE t = thread(window_thread, NULL);
    WaitForSingleObject(made, 10000);
    inject(0, thread_wnd, 100, 100, "text/plain;charset=utf-8\0hello\0", DROPEFFECT_COPY, NULL);
    inject(3, thread_wnd, 100, 100, NULL, DROPEFFECT_COPY, NULL);
    CHECK(inject(5, thread_wnd, 0, 0, NULL, 0, NULL) == -1);
    SetEvent(quit);
    joined(t);
    CHECK(inject(5, thread_wnd, 0, 0, NULL, 0, NULL) == 0);
    /* a program that pastes a delayed format */
    t = thread(window_thread, (void *)1);
    WaitForSingleObject(made, 10000);
    char mime[64];
    snprintf(mime, sizeof mime, "application/x-titania-cf;fmt=%d", CF_PRIVATEFIRST + 3);
    CHECK(clip_test(3, mime) == 1);
    CHECK(clip_test(4, (void *)20) == -1);
    SetEvent(quit);
    joined(t);
    CHECK(clip_test(4, (void *)1000) == 0);
}

/* ---- names, race ---- */
static char content[3][8];
static int nfiles;
static void read_files(IDataObject *d)
{
    FORMATETC f = { CF_HDROP, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
    STGMEDIUM m;
    CHECK(IDataObject_GetData(d, &f, &m) == S_OK);
    nfiles = (int)DragQueryFileW((HDROP)m.hGlobal, ~0u, NULL, 0);
    for (int i = 0; i < nfiles && i < 3; i++) {
        WCHAR p[MAX_PATH]; DWORD n = 0;
        DragQueryFileW((HDROP)m.hGlobal, (UINT)i, p, MAX_PATH);
        HANDLE h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) { printf("%d: cannot open %ls (%lu)\n", i, p, GetLastError()); continue; }
        ReadFile(h, content[i], 7, &n, NULL);
        CloseHandle(h);
    }
    ReleaseStgMedium(&m);
}
static void put(const char *dir, const char *name, const char *text)
{
    char p[MAX_PATH]; DWORD n;
    snprintf(p, sizeof p, "\\\\?\\Z:%s\\%s", dir, name);
    HANDLE h = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, text, (DWORD)strlen(text), &n, NULL));
    CloseHandle(h);
}
static void drag_over(HWND w, const char *items, void (*f)(IDataObject *))
{
    on_enter = f;
    inject(0, w, 100, 100, items, DROPEFFECT_COPY, NULL); pump();
    on_enter = NULL;
    inject(2, w, 100, 100, NULL, 0, NULL); pump();
}
static void test_names(void)
{
    static const char dir[] = "\\tmp\\clip1440";
    HWND w = window();
    CreateDirectoryA("\\\\?\\Z:\\tmp\\clip1440", NULL);
    CreateDirectoryA("\\\\?\\Z:\\tmp\\clip1440\\R.E.M.", NULL);
    CreateDirectoryA("\\\\?\\Z:\\tmp\\clip1440\\R.E.M", NULL);
    put(dir, "foo", "wrong"); put(dir, "foo.", "dot");
    put(dir, "R.E.M\\x", "wrong"); put(dir, "R.E.M.\\x", "rem"); put(dir, "plain.txt", "plain");
    CHECK(RegisterDragDrop(w, &target) == S_OK);
    drag_over(w, "text/uri-list\0file:///tmp/clip1440/foo.\r\nfile:///tmp/clip1440/R.E.M./x\r\nfile:///tmp/clip1440/plain.txt\r\n\0", read_files);
    CHECK(nfiles == 3);
    CHECK(!strcmp(content[0], "dot"));
    CHECK(!strcmp(content[1], "rem"));
    CHECK(!strcmp(content[2], "plain"));
    RevokeDragDrop(w); DestroyWindow(w);
}
static FORMATETC shared = { CF_UNICODETEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
static volatile LONG racing;
static DWORD WINAPI racer(void *p) { (void)p; while (racing) { *(volatile CLIPFORMAT *)&shared.cfFormat ^= 0x4000; for (volatile int i = 0; i < 20; i++) { } } return 0; }
static void get_racing(IDataObject *d)
{
    racing = 1;
    HANDLE t = thread(racer, NULL);
    for (ULONGLONG end = GetTickCount64() + 150; GetTickCount64() < end;) {
        STGMEDIUM m = { 0 };
        HRESULT hr = IDataObject_GetData(d, &shared, &m);
        if (hr == S_OK) { if (lstrcmpW((WCHAR *)GlobalLock(m.hGlobal), L"hello")) { CHECK(!"text of another format"); racing = 0; } GlobalUnlock(m.hGlobal); ReleaseStgMedium(&m); if (!racing) break; }
        else if (hr != DV_E_FORMATETC) { CHECK(hr == DV_E_FORMATETC); break; }
    }
    racing = 0;
    joined(t);
}
static void test_race(void)
{
    HWND w = window();
    CHECK(RegisterDragDrop(w, &target) == S_OK);
    drag_over(w, "text/plain;charset=utf-8\0hello\0", get_racing);
    RevokeDragDrop(w); DestroyWindow(w);
}

int main(int argc, char **argv)
{
    const char *part = argc > 1 ? argv[1] : "";
    if (!strcmp(part, "open?")) {
        if (!asking()) return 1;
        while (WaitForSingleObject(ask, 10000) == WAIT_OBJECT_0 && *answered != LEAVE) {
            DWORD e = OpenClipboard(NULL) ? 0 : GetLastError();
            if (!e) CloseClipboard();
            *answered = e;
            SetEvent(answer);
        }
        return *answered != LEAVE;
    }
    if (!strcmp(part, "text")) {
        HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, 8);
        memcpy(GlobalLock(g), L"abc", 8); GlobalUnlock(g);
        return !(OpenClipboard(NULL) && EmptyClipboard() && SetClipboardData(CF_UNICODETEXT, g) && CloseClipboard());
    }
    if (!strcmp(part, "hold")) {
        HANDLE ready = OpenEventA(EVENT_ALL_ACCESS, FALSE, "clip1440 ready"), done = OpenEventA(EVENT_ALL_ACCESS, FALSE, "clip1440 done");
        BOOL r = OpenClipboard(NULL);
        SetEvent(ready);
        WaitForSingleObject(done, 10000);
        return !(r && CloseClipboard());
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    GetModuleFileNameA(NULL, self, MAX_PATH);
    clip_test = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaClipTest");
    inject = (void *)GetProcAddress(GetModuleHandleW(L"ole32.dll"), "TitaniaInjectDrag");
    if (!clip_test || !inject) { printf("FAIL: needs TITANIA_TEST_HOOKS=1\n"); return 1; }
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = proc; wc.lpszClassName = L"ClipTest1440";
    RegisterClassW(&wc);
    CHECK(OleInitialize(NULL) == S_OK);
    static const struct { const char *name; void (*f)(void); } parts[] = {
        { "open", test_open }, { "poll", test_poll }, { "leave", test_leave }, { "threads", test_threads }, { "names", test_names }, { "race", test_race } };
    for (size_t i = 0; i < sizeof parts / sizeof *parts; i++) {
        if (*part && strcmp(part, parts[i].name)) continue;
        int before = fails;
        ULONGLONG t = GetTickCount64();
        parts[i].f();
        printf("%s: %s, %lu ms\n", parts[i].name, fails == before ? "ok" : "FAILED", (DWORD)(GetTickCount64() - t));
    }
    if (!fails) printf("TEST_CLIPBOARD_1440 OK\n");
    return fails != 0;
}
