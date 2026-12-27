/* Windows and classes over the end of threads and modules, locks over faults in program memory (topic 585): a thread's
 * windows go with it, window classes belong to their module, an unknown class fails, menus change under their own
 * messages, a bad pointer leaves no lock of user32/gdi32/imm32 taken, font files by their realization */
#include <windows.h>
#include <imm.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define FAILS_WITH(e, code) do { SetLastError(0xdead); CHECK(!(e)); CHECK(GetLastError() == (code)); } while (0)
#define OTHER_INST ((HINSTANCE)GetModuleHandleW(L"gdi32.dll"))

static ATOM reg(const WCHAR *name, WNDPROC proc, int extra, HINSTANCE inst, UINT style)
{
    WNDCLASSW wc = { style, proc, 0, extra, inst, NULL, NULL, NULL, NULL, name };
    return RegisterClassW(&wc);
}
static HWND mk(const WCHAR *cls, DWORD style, HWND parent)
{
    return CreateWindowExW(0, cls, L"t", style, 0, 0, 100, 100, parent, NULL, NULL, NULL);
}
static BOOL in_thread(DWORD (WINAPI *f)(void *), void *arg)   /* FALSE: it hangs */
{
    HANDLE t = CreateThread(NULL, 0, f, arg, 0, NULL);
    DWORD w = WaitForSingleObject(t, 10000);
    CloseHandle(t);
    return w == WAIT_OBJECT_0;
}

/* ---- the end of a thread */
static LONG thread_destroys, child_destroys;
static LRESULT CALLBACK counting(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_DESTROY || m == WM_NCDESTROY) InterlockedIncrement(&thread_destroys);
    return DefWindowProcW(h, m, w, l);
}
static LRESULT CALLBACK child_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_DESTROY) InterlockedIncrement(&child_destroys);
    return DefWindowProcW(h, m, w, l);
}
static struct { HWND top, child, msgonly, owned; HMENU menu; HANDLE made, go; BOOL exit_in_destroy; } te;
static DWORD WINAPI windows_thread(void *arg)
{
    (void)arg;
    CHECK(reg(L"t585thread", counting, 0, NULL, 0));
    te.top = mk(L"t585thread", WS_OVERLAPPEDWINDOW | WS_VISIBLE, NULL);
    te.child = mk(L"t585thread", WS_CHILD | WS_VISIBLE, te.top);
    te.owned = mk(L"t585thread", WS_POPUP, te.top);
    te.msgonly = mk(L"t585thread", 0, HWND_MESSAGE);
    te.menu = CreateMenu();
    CHECK(te.top && te.child && te.owned && te.msgonly && SetMenu(te.top, te.menu));
    SetPropW(te.top, L"t585prop", te.top);
    SetTimer(te.top, 1, 10, NULL);
    CHECK(OpenClipboard(NULL));
    SetEvent(te.made);
    WaitForSingleObject(te.go, 10000);
    return 0;
}
static void test_thread_end(void)
{
    MSG m;
    te.made = CreateEventW(NULL, FALSE, FALSE, NULL);
    te.go = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(reg(L"t585child", child_proc, 0, NULL, 0));
    HANDLE t = CreateThread(NULL, 0, windows_thread, NULL, 0, NULL);
    CHECK(WaitForSingleObject(te.made, 10000) == WAIT_OBJECT_0);
    HWND mine = mk(L"t585child", WS_CHILD, te.top);   /* this thread's child of that thread's window */
    CHECK(mine);
    FAILS_WITH(UnregisterClassW(L"t585thread", NULL), 1412 /* ERROR_CLASS_HAS_WINDOWS */);
    CHECK(!OpenClipboard(NULL));
    SetEvent(te.go);
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0);
    CloseHandle(t);
    CHECK(!IsWindow(te.top) && !IsWindow(te.child) && !IsWindow(te.owned) && !IsWindow(te.msgonly));
    CHECK(thread_destroys == 0);   /* its windows get no messages any more */
    CHECK(!IsMenu(te.menu));
    for (int i = 0; i < 100 && IsWindow(mine); i++) { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(10); }
    CHECK(!IsWindow(mine) && child_destroys == 0);   /* a hidden child goes without a message (Win11 26100, sweep131 parent.user32_585.child_of_top) */
    CHECK(OpenClipboard(NULL) && CloseClipboard());
    CHECK(UnregisterClassW(L"t585thread", NULL));
    CHECK(reg(L"t585thread", counting, 0, NULL, 0));
    CHECK(UnregisterClassW(L"t585thread", NULL) && UnregisterClassW(L"t585child", NULL));
}
/* a thread ends while another one destroys the parent of its windows: both took the same window apart */
static struct { HWND parent, child[8]; HANDLE made, go; } pe;
static DWORD WINAPI children_thread(void *arg)
{
    (void)arg;
    for (int i = 0; i < 8; i++) {
        HWND h = pe.child[i] = mk(L"t585c2", WS_CHILD | WS_VISIBLE, pe.parent);
        SetPropW(h, L"t585prop", h);
        SetWindowRgn(h, CreateRectRgn(0, 0, 50, 50), FALSE);
        HDC dc = GetDC(h);
        SetPixel(dc, 1, 1, RGB(1, 2, 3));
        ReleaseDC(h, dc);
    }
    SetEvent(pe.made);
    WaitForSingleObject(pe.go, 10000);
    return 0;
}
static BOOL wait_pumping(HANDLE h)
{
    MSG m;
    for (DWORD end = GetTickCount() + 10000; (LONG)(end - GetTickCount()) > 0; ) {
        if (MsgWaitForMultipleObjects(1, &h, FALSE, 1000, QS_ALLINPUT) == WAIT_OBJECT_0) return TRUE;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    }
    return FALSE;
}
static void test_thread_end_race(void)
{
    pe.made = CreateEventW(NULL, FALSE, FALSE, NULL);
    pe.go = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(reg(L"t585p2", DefWindowProcW, 0, NULL, 0) && reg(L"t585c2", DefWindowProcW, 0, NULL, 0));
    for (int round = 0; round < 200 && !fails; round++) {
        pe.parent = mk(L"t585p2", WS_OVERLAPPEDWINDOW, NULL);
        HANDLE t = CreateThread(NULL, 0, children_thread, NULL, 0, NULL);
        CHECK(wait_pumping(pe.made));
        SetEvent(pe.go);
        for (volatile int spin = 0; spin < round * 200; spin++) ;   /* another moment of the thread's end each time */
        CHECK(DestroyWindow(pe.parent) && wait_pumping(t));
        CloseHandle(t);
        for (int i = 0; i < 8; i++) CHECK(pe.child[i] && !IsWindow(pe.child[i]));
        CHECK(!IsWindow(pe.parent));
    }
    CHECK(UnregisterClassW(L"t585c2", NULL) && UnregisterClassW(L"t585p2", NULL));
    CloseHandle(pe.made); CloseHandle(pe.go);
}
/* a list box, combo box and dialog whose thread ends, and the clipboard viewer whose thread ends with the clipboard open */
static LONG viewer_messages;
static LRESULT CALLBACK viewer_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_DRAWCLIPBOARD) InterlockedIncrement(&viewer_messages);
    return DefWindowProcW(h, m, w, l);
}
static DWORD WINAPI controls_thread(void *arg)
{
    HWND *h = arg;
    h[0] = mk(L"listbox", WS_POPUP, NULL);
    h[1] = mk(L"combobox", WS_POPUP, NULL);
    CHECK(h[0] && h[1] && SendMessageW(h[0], LB_ADDSTRING, 0, (LPARAM)L"a") == 0);
    h[2] = mk(L"t585view", 0, NULL);
    SetClipboardViewer(h[2]);
    viewer_messages = 0;
    CHECK(OpenClipboard(h[2]) && EmptyClipboard());
    return 0;
}
static void test_thread_end_controls(void)
{
    HWND h[3] = { 0 };
    COMBOBOXINFO ci = { sizeof ci };
    CHECK(reg(L"t585view", viewer_proc, 0, NULL, 0));
    CHECK(in_thread(controls_thread, h));
    CHECK(!IsWindow(h[0]) && !IsWindow(h[1]) && !IsWindow(h[2]));
    CHECK(!GetComboBoxInfo(h[1], &ci));
    CHECK(viewer_messages == 0 && GetClipboardOwner() == NULL && GetOpenClipboardWindow() == NULL);
    CHECK(OpenClipboard(NULL) && CloseClipboard());
    CHECK(UnregisterClassW(L"t585view", NULL));
}
/* TerminateThread and a thread that ends inside WM_DESTROY */
static HWND killed;
static LRESULT CALLBACK exiting(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_DESTROY) ExitThread(3);
    return DefWindowProcW(h, m, w, l);
}
static DWORD WINAPI exiting_thread(void *arg) { (void)arg; killed = mk(L"t585exit", 0, NULL); DestroyWindow(killed); return 0; }
static DWORD WINAPI killed_thread(void *arg) { killed = mk(L"t585exit", 0, NULL); SetEvent((HANDLE)arg); Sleep(INFINITE); return 0; }
static void test_thread_killed(void)
{
    CHECK(reg(L"t585exit", exiting, 0, NULL, 0));
    CHECK(in_thread(exiting_thread, NULL) && !IsWindow(killed));
    HANDLE t = CreateThread(NULL, 0, killed_thread, te.made, 0, NULL);
    CHECK(WaitForSingleObject(te.made, 10000) == WAIT_OBJECT_0);
    CHECK(TerminateThread(t, 1) && WaitForSingleObject(t, 10000) == WAIT_OBJECT_0);
    CloseHandle(t);
    CHECK(UnregisterClassW(L"t585exit", NULL));
    CHECK(reg(L"t585exit", exiting, 0, NULL, 0));
    CHECK(UnregisterClassW(L"t585exit", NULL));
}

/* ---- a class replaced while another thread makes windows of it */
static volatile LONG stop_race, race_windows, race_wrong;
#define RACE_EXTRA(i) (8 + (i) * 1000)
static LRESULT race_proc(int i, HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NCCREATE) {
        for (int k = 0; k < RACE_EXTRA(3); k += 8) {
            SetLastError(0);
            SetWindowLongW(h, k, 0x5A5A5A5A);
            if ((GetLastError() == 0) != (k + 4 <= RACE_EXTRA(i))) InterlockedIncrement(&race_wrong);
        }
        InterlockedIncrement(&race_windows);
    }
    return DefWindowProcW(h, m, w, l);
}
static LRESULT CALLBACK race0(HWND h, UINT m, WPARAM w, LPARAM l) { return race_proc(0, h, m, w, l); }
static LRESULT CALLBACK race1(HWND h, UINT m, WPARAM w, LPARAM l) { return race_proc(1, h, m, w, l); }
static LRESULT CALLBACK race2(HWND h, UINT m, WPARAM w, LPARAM l) { return race_proc(2, h, m, w, l); }
static DWORD WINAPI race_thread(void *arg)
{
    (void)arg;
    while (!stop_race) { HWND h = mk(L"t585race", WS_POPUP, NULL); if (h) DestroyWindow(h); }
    return 0;
}
static void test_class_race(void)
{
    static const WNDPROC procs[3] = { race0, race1, race2 };
    HANDLE t = CreateThread(NULL, 0, race_thread, NULL, 0, NULL);
    DWORD end = GetTickCount() + 1000;
    for (int i = 0; (LONG)(GetTickCount() - end) < 0; i++) {
        int k = i % 3;
        if (!reg(L"t585race", procs[k], RACE_EXTRA(k), NULL, 0)) continue;
        if (i % 2) Sleep(1);
        while (!UnregisterClassW(L"t585race", NULL)) SwitchToThread();
    }
    stop_race = 1;
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0);
    CloseHandle(t);
    CHECK(race_windows > 0 && race_wrong == 0);
}

/* ---- classes and modules */
static LRESULT CALLBACK other_proc(HWND h, UINT m, WPARAM w, LPARAM l) { return m == WM_APP ? 77 : DefWindowProcW(h, m, w, l); }
static void test_class_modules(void)
{
    HINSTANCE exe = GetModuleHandleW(NULL), dll = OTHER_INST;
    WNDCLASSW wc;
    ATOM a = reg(L"t585mod", child_proc, 0, exe, 0), b = reg(L"T585Mod", other_proc, 16, dll, 0);
    CHECK(a && b && a == b);
    FAILS_WITH(reg(L"t585mod", child_proc, 0, NULL, 0), ERROR_CLASS_ALREADY_EXISTS);   /* NULL: the exe */
    FAILS_WITH(reg(L"t585mod", child_proc, 0, dll, 0), ERROR_CLASS_ALREADY_EXISTS);
    CHECK(GetClassInfoW(exe, L"t585mod", &wc) && wc.lpfnWndProc == child_proc);
    CHECK(GetClassInfoW(dll, L"t585mod", &wc) && wc.lpfnWndProc == other_proc && wc.cbWndExtra == 16);
    HWND h = CreateWindowExW(0, L"t585mod", L"", 0, 0, 0, 1, 1, NULL, NULL, dll, NULL);
    CHECK(h && SendMessageW(h, WM_APP, 0, 0) == 77 && FindWindowW(L"t585mod", NULL) == h);
    CHECK(UnregisterClassW(L"t585mod", exe));   /* the exe's has no windows */
    FAILS_WITH(UnregisterClassW(L"t585mod", exe), ERROR_CLASS_DOES_NOT_EXIST);
    FAILS_WITH(UnregisterClassW(L"t585mod", dll), 1412);
    FAILS_WITH(GetClassInfoW(exe, L"t585mod", &wc), ERROR_CLASS_DOES_NOT_EXIST);
    CHECK(DestroyWindow(h) && UnregisterClassW(L"t585mod", dll));
    /* every module's */
    CHECK(reg(L"t585global", other_proc, 0, dll, CS_GLOBALCLASS));
    CHECK(GetClassInfoW(exe, L"t585global", &wc) && wc.lpfnWndProc == other_proc);
    FAILS_WITH(reg(L"t585global", child_proc, 0, exe, CS_GLOBALCLASS), ERROR_CLASS_ALREADY_EXISTS);
    CHECK(reg(L"t585global", child_proc, 0, exe, 0));   /* the module's own comes before it */
    CHECK(GetClassInfoW(exe, L"t585global", &wc) && wc.lpfnWndProc == child_proc);
    CHECK(UnregisterClassW(L"t585global", exe) && UnregisterClassW(L"t585global", exe));
    /* a system class's name, the class used before */
    h = mk(L"Button", WS_POPUP, NULL);
    CHECK(h && DestroyWindow(h));
    CHECK(reg(L"BUTTON", other_proc, 0, dll, 0));
    h = CreateWindowExW(0, L"Button", L"", WS_POPUP, 0, 0, 1, 1, NULL, NULL, dll, NULL);
    CHECK(h && SendMessageW(h, WM_APP, 0, 0) == 77 && DestroyWindow(h));
    h = mk(L"Button", WS_POPUP, NULL);   /* the exe's still is the system's, */
    CHECK(h && SendMessageW(h, WM_APP, 0, 0) == 0 && DestroyWindow(h));
    CHECK(UnregisterClassW(L"BUTTON", dll));
    /* also a class not used yet */
    CHECK(reg(L"ScrollBar", other_proc, 0, dll, 0));
    h = mk(L"ScrollBar", WS_POPUP, NULL);
    CHECK(h && SendMessageW(h, WM_APP, 0, 0) == 0 && DestroyWindow(h));
    CHECK(UnregisterClassW(L"ScrollBar", dll));   /* dll's local class */
    CHECK(UnregisterClassW(L"ScrollBar", dll));   /* system ScrollBar (Win11 26100) */
    FAILS_WITH(UnregisterClassW(L"ScrollBar", dll), ERROR_CLASS_DOES_NOT_EXIST);
    /* BMP non-ASCII case folding matches RtlUpcaseUnicodeChar / atom table: Sigma == sigma, final sigma distinct */
    ATOM ga1 = GlobalAddAtomW(L"t585_\x03A3"), ga2 = GlobalAddAtomW(L"t585_\x03C3"), ga3 = GlobalAddAtomW(L"t585_\x03C2");
    CHECK(ga1 && ga1 == ga2 && ga3 && ga3 != ga1);
    GlobalDeleteAtom(ga1); GlobalDeleteAtom(ga2); GlobalDeleteAtom(ga3);
    ATOM a_sig = reg(L"t585_\x03A3", child_proc, 0, exe, 0), b_sig = reg(L"t585_\x03C3", other_proc, 0, dll, 0);
    CHECK(a_sig && b_sig && a_sig == b_sig);
    CHECK(GetClassInfoW(exe, L"t585_\x03C3", &wc) && wc.lpfnWndProc == child_proc);
    FAILS_WITH(GetClassInfoW(exe, L"t585_\x03C2", &wc), ERROR_CLASS_DOES_NOT_EXIST);
    h = CreateWindowExW(0, L"t585_\x03C3", L"title_\x03A3", 0, 0, 0, 1, 1, NULL, NULL, exe, NULL);
    CHECK(h && FindWindowExW(NULL, NULL, L"t585_\x03A3", L"title_\x03C3") == h);
    CHECK(!FindWindowExW(NULL, NULL, L"t585_\x03C2", NULL) && !FindWindowExW(NULL, NULL, NULL, L"title_\x03C2"));
    CHECK(SetPropW(h, L"prop_\x03A3", (HANDLE)(INT_PTR)42));
    CHECK(GetPropW(h, L"prop_\x03C3") == (HANDLE)(INT_PTR)42 && GetPropW(h, L"prop_\x03C2") == NULL);
    CHECK(RemovePropW(h, L"prop_\x03C3") == (HANDLE)(INT_PTR)42);
    CHECK(DestroyWindow(h) && UnregisterClassW(L"t585_\x03C3", exe) && UnregisterClassW(L"t585_\x03A3", dll));
    CHECK(reg(L"t585_\x03C3", child_proc, 0, exe, 0) == a_sig && UnregisterClassW(L"t585_\x03A3", exe));
}
static void test_unknown_class(void)
{
    FAILS_WITH(mk(L"t585none", 0, NULL), ERROR_CANNOT_FIND_WND_CLASS);
    FAILS_WITH(CreateWindowExA(0, "t585none", "", 0, 0, 0, 1, 1, NULL, NULL, NULL, NULL), ERROR_CANNOT_FIND_WND_CLASS);
    FAILS_WITH(mk(NULL, 0, NULL), ERROR_INVALID_PARAMETER);
    CHECK(reg(L"t585none", child_proc, 0, NULL, 0));   /* the failure did not take the name */
    HWND h = mk(L"t585none", WS_POPUP, NULL);
    CHECK(h && DestroyWindow(h) && UnregisterClassW(L"t585none", NULL));
    static const WCHAR *const known[] = { L"MDIClient", L"IME", L"Message", L"#32769", L"#32770", (const WCHAR *)32770, L"#32771", L"#32772", L"SysListView32",
        L"msctls_progress32", L"tooltips_class32", L"ReBarWindow32", L"ListBox", L"ComboBox", L"ComboLBox", L"Edit", L"Static" };
    for (unsigned i = 0; i < sizeof known / sizeof *known; i++) {
        h = mk(known[i], WS_POPUP, NULL);
        if (!h) { printf("FAIL: no class %u\n", i); fails++; }
        DestroyWindow(h);
    }
    /* Win11 26100 (sweep119_win26100_{x64,x86}.tsv): RichEdit20W is registered only while riched20.dll is loaded */
    FAILS_WITH(mk(L"RichEdit20W", WS_POPUP, NULL), ERROR_CANNOT_FIND_WND_CLASS);
    {
        HMODULE hre = LoadLibraryW(L"riched20.dll");
        CHECK(hre != NULL);
        h = mk(L"RichEdit20W", WS_POPUP, NULL);
        CHECK(h != NULL);
        DestroyWindow(h);
        if (hre) FreeLibrary(hre);
        FAILS_WITH(mk(L"RichEdit20W", WS_POPUP, NULL), ERROR_CANNOT_FIND_WND_CLASS);
    }
    h = CreateWindowExA(0, "MDICLIENT", "a", WS_POPUP, 0, 0, 1, 1, NULL, NULL, NULL, NULL);
    CHECK(h && !IsWindowUnicode(h) && SetWindowTextA(h, "abc") && GetWindowTextLengthA(h) == 3 && DestroyWindow(h));
}
static void test_atoms(void)
{
    int zero = 0;
    for (int i = 0; i < 17000; i++) {
        WCHAR n[32];
        wsprintfW(n, L"t585atom%d", i);
        if (!reg(n, child_proc, 0, NULL, 0)) zero++;
        UnregisterClassW(n, NULL);
    }
    CHECK(zero == 0);
    ATOM a = reg(L"t585same", child_proc, 0, NULL, 0);
    UnregisterClassW(L"t585same", NULL);
    CHECK(a && reg(L"t585same", child_proc, 0, NULL, 0) == a && UnregisterClassW(L"t585same", NULL));
}

/* ---- faults in program memory, then the same lock from another thread */
static jmp_buf jb;
static volatile LONG armed;
static LONG CALLBACK veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || !InterlockedExchange(&armed, 0)) return EXCEPTION_CONTINUE_SEARCH;
    longjmp(jb, 1);
}
static void *ro;   /* a read-only page */
static DWORD WINAPI use_all(void *arg)
{
    (void)arg;
    HWND h = mk(L"Static", WS_POPUP, NULL);
    UINT n = 0;
    TRACKMOUSEEVENT t = { sizeof t, TME_QUERY, NULL, 0 };
    GetRegisteredRawInputDevices(NULL, &n, sizeof(RAWINPUTDEVICE));
    TrackMouseEvent(&t);
    SetPropW(h, L"x", h); GetPropW(h, L"x"); RemovePropW(h, L"x");
    DeleteObject(CreateSolidBrush(1));
    HDC dc = CreateCompatibleDC(NULL);
    DeleteDC(dc);
    COMPOSITIONFORM cf;
    ImmGetCompositionWindow(ImmGetContext(h), &cf);
    UINT fmt[4], count;
    GetUpdatedClipboardFormats(fmt, 4, &count);
    DestroyWindow(h);
    return 0;
}
#define FAULT(e) do { armed = 1; if (!setjmp(jb)) { (void)(e); } armed = 0; if (!in_thread(use_all, NULL)) { printf("FAIL: hang after line %d: %s\n", __LINE__, #e); fails++; return; } } while (0)
static void test_faults(void)
{
    void *bad = (void *)(ULONG_PTR)0x100;
    ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    TRACKMOUSEEVENT *t = ro;
    t->cbSize = sizeof *t; t->dwFlags = TME_QUERY;
    DWORD old;
    VirtualProtect(ro, 4096, PAGE_READONLY, &old);
    void *v = AddVectoredExceptionHandler(1, veh);
    HWND h = mk(L"Static", WS_POPUP, NULL);
    HDC dc = CreateCompatibleDC(NULL);
    HRGN rgn = CreateRectRgn(0, 0, 1, 1);
    LONG rd = 0;
    FAULT(CreateWindowExW(0, L"Static", (const WCHAR *)bad, WS_POPUP, 0, 0, 1, 1, NULL, NULL, NULL, NULL));
    FAULT(CreateWindowExA(0, "Static", (const char *)bad, WS_POPUP, 0, 0, 1, 1, NULL, NULL, NULL, NULL));
    FAULT(TrackMouseEvent(t));
    FAULT(GetRegisteredRawInputDevices(NULL, (UINT *)((char *)ro + 64), sizeof(RAWINPUTDEVICE)));
    FAULT(SetPropW(h, (const WCHAR *)((char *)bad + 0x10000), h));
    FAULT(GetPropW(h, (const WCHAR *)((char *)bad + 0x10000)));
    FAULT(Polyline(dc, (POINT *)bad, 2));
    FAULT(LPtoDP(dc, (POINT *)ro, 2));
    FAULT(GetRgnBox(rgn, (RECT *)ro));
    FAULT(GetViewportOrgEx(dc, (POINT *)ro));
    FAULT(ImmSetCompositionWindow(ImmGetContext(h), (COMPOSITIONFORM *)bad));
    FAULT(GetUpdatedClipboardFormats((UINT *)ro, 4, (UINT *)ro));
    FAULT(GetPriorityClipboardFormat((UINT *)bad, 2));
    (void)rd;
    RemoveVectoredExceptionHandler(v);
    DeleteObject(rgn); DeleteDC(dc); DestroyWindow(h);
}

/* ---- menus */
static int measure_mode;
static LRESULT CALLBACK menu_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_MEASUREITEM) {
        MEASUREITEMSTRUCT *mi = (void *)l;
        mi->itemWidth = 30; mi->itemHeight = 10;
        HMENU menu = GetMenu(h);
        if (measure_mode == 1) while (GetMenuItemCount(menu) > 0) DeleteMenu(menu, 0, MF_BYPOSITION);
        if (measure_mode == 2) { measure_mode = 0; DestroyWindow(h); }
        return TRUE;
    }
    return DefWindowProcW(h, m, w, l);
}
static void test_menus(void)
{
    CHECK(reg(L"t585menu", menu_proc, 0, NULL, 0));
    for (measure_mode = 0; measure_mode < 3; ) {
        int mode = measure_mode;
        HMENU menu = CreateMenu();
        for (UINT i = 1; i < 6; i++) AppendMenuW(menu, MF_OWNERDRAW, i, (LPCWSTR)(ULONG_PTR)i);
        measure_mode = 0;
        HWND h = mk(L"t585menu", WS_OVERLAPPEDWINDOW, NULL);
        measure_mode = mode;
        SetMenu(h, menu);
        MENUBARINFO mbi = { sizeof mbi };
        GetMenuBarInfo(h, OBJID_MENU, 3, &mbi);
        RECT r;
        GetMenuItemRect(h, menu, 2, &r);
        DrawMenuBar(h);
        SendMessageW(h, WM_NCPAINT, 1, 0);
        if (IsWindow(h)) DestroyWindow(h);
        CHECK(!IsMenu(menu));
        measure_mode = mode + 1;
    }
    measure_mode = 0;
    CHECK(UnregisterClassW(L"t585menu", NULL));
    /* a MENUEX popup without text is no separator */
    struct { WORD version, offset; DWORD help; DWORD type, state, id; WORD res, text; DWORD help2; DWORD type2, state2, id2; WORD res2; WCHAR text2[2]; } __attribute__((packed)) tpl
        = { 1, 4, 0, 0, 0, 5, 0x81, 0, 0, 0, 0, 6, 0x80, L"a" };
    HMENU menu = LoadMenuIndirectW(&tpl);
    CHECK(menu && GetMenuItemCount(menu) == 1);
    MENUITEMINFOW mii = { sizeof mii, MIIM_FTYPE | MIIM_SUBMENU };
    CHECK(GetMenuItemInfoW(menu, 0, TRUE, &mii) && !(mii.fType & MFT_SEPARATOR) && mii.hSubMenu && GetMenuItemCount(mii.hSubMenu) == 1);
    DestroyMenu(menu);
}

/* ---- text and fonts */
typedef struct { DWORD size, flags, cache_num, instance_id, file_count; WORD face_index, simulations; } REALIZATION;
static void test_fonts(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    RECT r = { 0, 0, 1, 1 };
    DrawTextExW(dc, (WCHAR *)L"a\tb", -1, &r, DT_TABSTOP | DT_CALCRECT | DT_EXPANDTABS, NULL);
    CHECK(r.right > 1 && r.bottom > 1);   /* DT_CALCRECT is in bits 8-15 */

    HMODULE gdi = GetModuleHandleW(L"gdi32.dll");
    BOOL (WINAPI *realize)(HDC, void *) = (void *)GetProcAddress(gdi, "GetFontRealizationInfo");
    BOOL (WINAPI *info)(DWORD, DWORD, void *, SIZE_T, SIZE_T *) = (void *)GetProcAddress(gdi, "GetFontFileInfo");
    BOOL (WINAPI *data)(DWORD, DWORD, UINT64, void *, SIZE_T) = (void *)GetProcAddress(gdi, "GetFontFileData");
    BOOL (WINAPI *realize3)(HDC, DWORD *) = (void *)GetProcAddress(gdi, "GdiRealizationInfo");
    struct { FILETIME time; LARGE_INTEGER size; WCHAR path[MAX_PATH]; } fi;
    REALIZATION ri = { 24 };
    DWORD three[4] = { 1, 2, 3, 0xCCCCCCCC };
    SIZE_T need = 0;
    SelectObject(dc, CreateFontW(-20, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, L"Arial"));
    CHECK(realize(dc, &ri) && (ri.flags & 3) == 3 && ri.instance_id && ri.file_count == 1);
    CHECK(realize3(dc, three) && three[0] == ri.flags && three[2] == ri.instance_id && three[3] == 0xCCCCCCCC);
    ri.size = 28;
    CHECK(!realize(dc, &ri));
    FAILS_WITH(info(0xABABABAB, 0, &fi, sizeof fi, &need), ERROR_INVALID_PARAMETER);
    FAILS_WITH(info(ri.instance_id, 0, NULL, 0, &need), ERROR_INSUFFICIENT_BUFFER);
    CHECK(need > 18 && need < sizeof fi);
    FAILS_WITH(info(ri.instance_id, 0, &fi, need - 1, NULL), ERROR_INSUFFICIENT_BUFFER);
    CHECK(info(ri.instance_id, 0, &fi, need, NULL));
    HANDLE f = CreateFileW(fi.path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    LARGE_INTEGER size = { 0 };
    FILETIME time = { 0 };
    BYTE file[16] = { 0 }, got[16] = { 1 };
    DWORD n;
    CHECK(f != INVALID_HANDLE_VALUE && GetFileSizeEx(f, &size) && GetFileTime(f, NULL, NULL, &time) && ReadFile(f, file, 16, &n, NULL));
    CloseHandle(f);
    CHECK(size.QuadPart == fi.size.QuadPart && !CompareFileTime(&time, &fi.time));
    CHECK(data(ri.instance_id, 0, 2, got, 14) && !memcmp(got, file + 2, 14));
    CHECK(data(ri.instance_id, 0, size.QuadPart - 4, got, 4));
    FAILS_WITH(data(ri.instance_id, 0, size.QuadPart - 4, got, 5), ERROR_INVALID_PARAMETER);
    FAILS_WITH(data(ri.instance_id, 0, (UINT64)-4, got, 5), ERROR_INVALID_PARAMETER);
    FAILS_WITH(data(ri.instance_id, 0, 0, got, 0), ERROR_NOACCESS);
    FAILS_WITH(data(0xABABABAB, 0, 0, got, 4), ERROR_INVALID_PARAMETER);
    DeleteObject(SelectObject(dc, GetStockObject(SYSTEM_FONT)));
    DeleteDC(dc);
}

/* GDI drew 0xAARRGGBB pixels into, and read them from, every 32 bpp bitmap whatever its masks */
static void test_dib_masks(void)
{
    struct { BITMAPINFOHEADER h; DWORD masks[3]; } bi = { { sizeof bi.h, 4, -4, 1, 32, BI_BITFIELDS }, { 0xFF, 0xFF00, 0xFF0000 } };
    DWORD *px = NULL, *std = NULL;
    HDC dc = CreateCompatibleDC(NULL), dc2 = CreateCompatibleDC(NULL);
    HBITMAP bgr = CreateDIBSection(dc, (BITMAPINFO *)&bi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
    bi.h.biCompression = BI_RGB;
    HBITMAP rgb = CreateDIBSection(dc, (BITMAPINFO *)&bi, DIB_RGB_COLORS, (void **)&std, NULL, 0);
    CHECK(bgr && rgb && SelectObject(dc, bgr) && SelectObject(dc2, rgb));
    CHECK(SetPixel(dc, 0, 0, RGB(0x12, 0x34, 0x56)) == RGB(0x12, 0x34, 0x56) && GetPixel(dc, 0, 0) == RGB(0x12, 0x34, 0x56));
    CHECK((px[0] & 0xFFFFFF) == 0x563412);
    CHECK(BitBlt(dc2, 1, 0, 1, 1, dc, 0, 0, SRCCOPY) && (std[1] & 0xFFFFFF) == 0x123456);
    CHECK(BitBlt(dc, 2, 2, 1, 1, dc2, 1, 0, SRCCOPY) && (px[10] & 0xFFFFFF) == 0x563412);
    CHECK(StretchBlt(dc2, 0, 2, 2, 2, dc, 0, 0, 1, 1, SRCCOPY) && (std[13] & 0xFFFFFF) == 0x123456);
    RECT r = { 3, 3, 4, 4 };
    HBRUSH red = CreateSolidBrush(RGB(0xFF, 0, 0));
    CHECK(FillRect(dc, &r, red) && (px[15] & 0xFFFFFF) == 0x0000FF);
    /* GetDIBits into a dirty buffer, SetDIBits, FillRect/PatBlt/SetPixel overwrite stale unmasked/low bits */
    struct { BITMAPINFOHEADER h; DWORD masks[3]; } bi_rgbx = { { sizeof bi.h, 4, -4, 1, 32, BI_BITFIELDS }, { 0xFF, 0xFF00, 0xFF0000 } };
    struct { BITMAPINFOHEADER h; DWORD masks[3]; } bi_rgb = { { sizeof bi.h, 4, -4, 1, 32, BI_RGB }, { 0, 0, 0 } };
    DWORD dirty[16], src_px[16];
    for (int i = 0; i < 16; i++) { std[i] = (i & 1) ? 0x00102030 : 0x00000000; src_px[i] = 0x00102030; }
    memset(dirty, 0xFF, sizeof dirty);
    dirty[0] = 0xFF000000; dirty[1] = 0xFF302010;
    CHECK(GetDIBits(dc2, rgb, 0, 4, dirty, (BITMAPINFO *)&bi_rgbx, DIB_RGB_COLORS) == 4);
    CHECK(dirty[0] == 0x00000000 && dirty[1] == 0x00302010 && dirty[14] == 0x00000000 && dirty[15] == 0x00302010);
    for (int i = 0; i < 16; i++) px[i] = 0xFF302010;
    CHECK(SetDIBits(dc, bgr, 0, 4, src_px, (BITMAPINFO *)&bi_rgb, DIB_RGB_COLORS) == 4);
    CHECK(px[0] == 0x00302010 && px[15] == 0x00302010);
    for (int i = 0; i < 16; i++) px[i] = 0xFF302010;
    HBRUSH same_br = CreateSolidBrush(RGB(0x10, 0x20, 0x30));
    RECT fr = { 1, 1, 3, 3 };
    CHECK(FillRect(dc, &fr, same_br));
    CHECK(px[5] == 0x00302010 && px[10] == 0x00302010 && px[0] == 0xFF302010 && px[15] == 0xFF302010);
    CHECK(SetPixel(dc, 0, 0, RGB(0x10, 0x20, 0x30)) == RGB(0x10, 0x20, 0x30));
    CHECK(px[0] == 0x00302010 && px[1] == 0xFF302010);
    px[15] = 0xFF000000;
    CHECK(PatBlt(dc, 3, 3, 1, 1, BLACKNESS) && px[15] == 0x00000000 && px[14] == 0xFF302010);
    /* what is not drawn keeps the bits that the 8 bits per channel of the drawing do not have */
    for (int i = 0; i < 16; i++) px[i] = 0xFF102030;
    HPEN pen = CreatePen(PS_SOLID, 1, RGB(0xFF, 0, 0));
    SelectObject(dc, pen);
    CHECK(MoveToEx(dc, 0, 0, NULL) && LineTo(dc, 4, 4));
    CHECK((px[5] & 0xFFFFFF) == 0x0000FF && px[1] == 0xFF102030 && px[14] == 0xFF102030);
    bi.h.biCompression = BI_BITFIELDS;
    bi.masks[0] = 0x3FF00000; bi.masks[1] = 0xFFC00; bi.masks[2] = 0x3FF;
    DWORD *ten[2] = { NULL, NULL };
    HBITMAP b10[2];
    for (int i = 0; i < 2; i++) b10[i] = CreateDIBSection(dc, (BITMAPINFO *)&bi, DIB_RGB_COLORS, (void **)&ten[i], NULL, 0);
    CHECK(SelectObject(dc, b10[0]) && SelectObject(dc2, b10[1]));
    for (int i = 0; i < 16; i++) ten[0][i] = 0x15555555 + i;
    CHECK(BitBlt(dc2, 0, 0, 4, 4, dc, 0, 0, SRCCOPY) && !memcmp(ten[0], ten[1], 64));
    CHECK(BitBlt(dc2, 1, 1, 2, 2, dc, 0, 0, SRCCOPY) && ten[1][5] == 0x15555555 && ten[1][10] == 0x1555555A && ten[1][4] == 0x15555559);
    CHECK(MoveToEx(dc, 0, 0, NULL) && LineTo(dc, 4, 4) && ten[0][5] == 0x3FF00000 && ten[0][1] == 0x15555556);
    /* 10-bit GetDIBits into dirty buffer, SetDIBits, and FillRect clear stale low/unmasked bits */
    for (int i = 0; i < 16; i++) { std[i] = (i & 1) ? 0x00FFFFFF : 0x00000000; src_px[i] = 0x00000000; }
    memset(dirty, 0xFF, sizeof dirty);
    dirty[0] = 0xC0000002;
    CHECK(GetDIBits(dc2, rgb, 0, 4, dirty, (BITMAPINFO *)&bi, DIB_RGB_COLORS) == 4);
    CHECK(dirty[0] == 0x00000000 && dirty[1] == 0x3FFFFFFF);
    for (int i = 0; i < 16; i++) ten[0][i] = 0xC0000002;
    CHECK(SetDIBits(dc, b10[0], 0, 4, src_px, (BITMAPINFO *)&bi_rgb, DIB_RGB_COLORS) == 4);
    CHECK(ten[0][0] == 0x00000000 && ten[0][15] == 0x00000000);
    for (int i = 0; i < 16; i++) ten[0][i] = 0xC0000002;
    HBRUSH blk_br = CreateSolidBrush(RGB(0, 0, 0));
    CHECK(FillRect(dc, &fr, blk_br));
    CHECK(ten[0][5] == 0x00000000 && ten[0][10] == 0x00000000 && ten[0][0] == 0xC0000002 && ten[0][15] == 0xC0000002);
    DeleteObject(blk_br); DeleteObject(same_br); DeleteObject(red); DeleteDC(dc); DeleteDC(dc2); DeleteObject(bgr); DeleteObject(rgb); DeleteObject(pen); DeleteObject(b10[0]); DeleteObject(b10[1]);
}
int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    test_thread_end();
    test_thread_end_race();
    test_thread_end_controls();
    test_thread_killed();
    test_class_race();
    test_class_modules();
    test_unknown_class();
    test_atoms();
    test_menus();
    test_fonts();
    test_dib_masks();
    test_faults();
    printf(fails ? "USER32_585: %d failures\n" : "USER32_585 OK\n", fails);
    return fails != 0;
}
