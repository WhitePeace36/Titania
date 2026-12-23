/* probe-quit-filter.c (row CM-3): which PeekMessage and GetMessage calls give the WM_QUIT of PostQuitMessage, what stays in the
 * queue; the WM_QUIT parts of Wine's ole32:compobj:3350-3450, printing which message came; CoInitializeSecurity.
 * x64 and x86, no arguments, about 15 s. One row per line: name <TAB> result. "TIMEOUT": the call did not return within 1 s.
 *   x86_64-w64-mingw32-gcc -O2 -o probe-quit-filter.exe probe-quit-filter.c -luser32 -lgdi32 -lole32 -luuid   (i686-... for x86)
 * Rows: quit.CALL.WINDOW.RANGE.STATE  = return value, message(window, wParam); second: the same Peek again; wait: does
 *       MsgWaitForMultipleObjects(0 ms) say "new input" then; left: what a loop of PeekMessage(NULL, 0, 0, PM_REMOVE) finds. */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <dde.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "uuid.lib")

typedef struct { int call, win, range, state; HANDLE thread; char name[120], out[600]; } Case;
static HWND other;
static const char *const calls[] = { "Peek_REMOVE", "Peek_NOREMOVE", "GetMessage" };
static const char *const wins[] = { "NULL", "own_window", "minus_1", "other_threads_window" };
static const char *const ranges[] = { "0_0", "DDE_FIRST_only", "KEYFIRST_KEYLAST", "QUIT_only" };
static const UINT lo[] = { 0, WM_DDE_FIRST, WM_KEYFIRST, WM_QUIT }, hi[] = { 0, WM_DDE_FIRST, WM_KEYLAST, WM_QUIT };
static const char *const states[] = { "PostQuit", "PostQuit_and_posted_WM_USER", "PostQuit_and_thread_WM_USER", "posted_WM_QUIT", "thread_WM_QUIT",
    "PostQuit_and_posted_WM_QUIT", "PostQuit_and_thread_WM_QUIT", "PostQuit_and_timer", "PostQuit_and_paint", "posted_DDE_then_PostQuit", "nothing" };

static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }
static HWND make(DWORD style) { return CreateWindowExW(0, L"q1440quit", L"", style, 0, 0, 50, 50, NULL, NULL, GetModuleHandleW(NULL), NULL); }
static void add(char *s, const MSG *m, HWND own)
{
    size_t n = strlen(s);
    if (n < 480) sprintf(s + n, " %x(%s,%d)", m->message, !m->hwnd ? "null" : m->hwnd == own ? "own" : "other", (int)m->wParam);
}
static void flush(void) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); }
static void left(char *s, HWND own)
{
    MSG m;
    int i;
    strcat(s, " left:");
    for (i = 0; i < 8 && PeekMessageW(&m, NULL, 0, 0, PM_REMOVE); i++) { add(s, &m, own); if (m.message == WM_PAINT) ValidateRect(m.hwnd, NULL); if (m.message == WM_TIMER) KillTimer(m.hwnd, m.wParam); }
}
static DWORD WINAPI run(void *p)
{
    Case *c = p;
    HWND own = make(c->state == 8 ? WS_POPUP | WS_VISIBLE : WS_POPUP), w;
    MSG m;
    int r;
    flush();
    if (c->state == 9) PostMessageW(own, WM_DDE_FIRST, 0, 0);
    if (c->state != 3 && c->state != 4 && c->state != 10) PostQuitMessage(1);
    if (c->state == 1) PostMessageW(own, WM_USER, 0, 0);
    if (c->state == 2) PostThreadMessageW(GetCurrentThreadId(), WM_USER, 0, 0);
    if (c->state == 3 || c->state == 5) PostMessageW(own, WM_QUIT, 2, 0);
    if (c->state == 4 || c->state == 6) PostThreadMessageW(GetCurrentThreadId(), WM_QUIT, 3, 0);
    if (c->state == 7) { SetTimer(own, 5, 10, NULL); Sleep(60); }
    if (c->state == 8) InvalidateRect(own, NULL, TRUE);
    w = c->win == 0 ? NULL : c->win == 1 ? own : c->win == 2 ? (HWND)(LONG_PTR)-1 : other;
    memset(&m, 0, sizeof m);
    SetLastError(0);
    r = c->call == 2 ? GetMessageW(&m, w, lo[c->range], hi[c->range]) : PeekMessageW(&m, w, lo[c->range], hi[c->range], c->call ? PM_NOREMOVE : PM_REMOVE);
    sprintf(c->out, "%d/%lu", r, r == -1 || !r ? GetLastError() : 0);
    if (r > 0 || (c->call == 2 && r != -1)) add(c->out, &m, own);
    if (c->call < 2) {
        memset(&m, 0, sizeof m);
        r = PeekMessageW(&m, w, lo[c->range], hi[c->range], c->call ? PM_NOREMOVE : PM_REMOVE);
        sprintf(c->out + strlen(c->out), " second: %d", r);
        if (r) add(c->out, &m, own);
    }
    sprintf(c->out + strlen(c->out), " wait: %lu", MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_ALLINPUT));
    left(c->out, own);
    DestroyWindow(own);
    return 0;
}

/* Wine's ole32:compobj, the four WM_QUIT cases: what is posted before the wait, what a thread does during it */
static HWND cowin;
static char handled[200];
static LRESULT CALLBACK co_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if ((m >= WM_DDE_FIRST && m <= WM_DDE_LAST) || m >= WM_USER) { sprintf(handled + strlen(handled), " %x", m); return 6; }
    return DefWindowProcW(h, m, w, l);
}
static DWORD WINAPI post_dde(void *p) { Sleep((DWORD)(ULONG_PTR)p); PostMessageW(cowin, WM_DDE_FIRST, 0, 0); return 0; }
static DWORD WINAPI send_dde(void *p) { Sleep((DWORD)(ULONG_PTR)p); SendMessageW(cowin, WM_DDE_FIRST, 0, 0); return 0; }
static void compobj(int late)
{
    static const struct { const char *name; int quit; BOOL posted, send; } t[] = { { "41_posted_QUIT_thread_posts", 41, 1, 0 }, { "42_posted_QUIT_thread_sends", 42, 1, 1 },
        { "44_PostQuit_thread_posts", 44, 0, 0 }, { "45_PostQuit_thread_sends", 45, 0, 1 } };
    HANDLE sem[2] = { CreateSemaphoreW(NULL, 0, 1, NULL), CreateSemaphoreW(NULL, 0, 1, NULL) };
    int i, k;
    for (i = 0; i < 4; i++) {
        static const UINT range[] = { WM_DDE_FIRST, WM_DDE_FIRST, WM_QUIT };   /* the three filtered peeks of the test, with its window */
        char out[600] = "";
        DWORD ix = 99;
        HRESULT hr;
        HANDLE th;
        MSG m;
        flush(); handled[0] = 0;
        PostMessageW(cowin, WM_DDE_FIRST, 0, 0);
        if (t[i].posted) PostMessageW(cowin, WM_QUIT, t[i].quit, 0); else PostQuitMessage(t[i].quit);
        th = CreateThread(NULL, 0, t[i].send ? send_dde : post_dde, (void *)(ULONG_PTR)late, 0, NULL);
        hr = CoWaitForMultipleHandles(0, 100, 2, sem, &ix);
        for (k = 0; k < 3; k++) {
            memset(&m, 0, sizeof m);
            strcat(out, k == 0 ? " peek_DDE:" : k == 1 ? " peek_DDE:" : " peek_QUIT:");
            if (PeekMessageW(&m, cowin, range[k], range[k], PM_REMOVE)) add(out, &m, cowin); else strcat(out, " none");
        }
        left(out, cowin);
        printf("compobj.%s.%s\t%08lX index=%lu handled:%s%s\n", t[i].name, late ? "during_the_wait" : "at_once", (unsigned long)hr, ix, handled, out);
        WaitForSingleObject(th, 1000);
        CloseHandle(th);
    }
    /* a program's message with the number of COM's own (WM_USER + 0x2C7), and WM_QUIT that comes during the wait */
    {
        char out[600] = "";
        DWORD ix = 99;
        HRESULT hr;
        flush(); handled[0] = 0;
        PostMessageW(cowin, WM_USER + 0x2C7, 0, 0); PostThreadMessageW(GetCurrentThreadId(), WM_USER + 0x2C7, 0, 0);
        hr = CoWaitForMultipleHandles(0, 60, 2, sem, &ix);
        left(out, cowin);
        printf("cowait.WM_USER_2C7.%d\t%08lX handled:%s%s\n", late, (unsigned long)hr, handled, out);
    }
}
static HRESULT sec(void) { return CoInitializeSecurity(NULL, -1, NULL, NULL, 0, 3, NULL, 0, NULL); }
static HANDLE go, ready;
static DWORD WINAPI sta(void *p) { (void)p; CoInitializeEx(NULL, COINIT_APARTMENTTHREADED); SetEvent(ready); WaitForSingleObject(go, 5000); CoUninitialize(); return 0; }
static void security(int n)   /* each in a process of its own */
{
    HRESULT a = 0, b = 0;
    if (n == 0) { IStream *s = NULL, *m = NULL; CoInitializeEx(NULL, COINIT_MULTITHREADED); CreateStreamOnHGlobal(NULL, TRUE, &s); a = CoMarshalInterThreadInterfaceInStream(&IID_IStream, (IUnknown *)s, &m); b = sec(); }
    if (n == 1) { CoInitializeEx(NULL, COINIT_MULTITHREADED); a = sec(); CoUninitialize(); CoInitializeEx(NULL, COINIT_MULTITHREADED); b = sec(); }
    if (n == 2) { go = CreateEventW(NULL, 0, 0, NULL); ready = CreateEventW(NULL, 0, 0, NULL); CloseHandle(CreateThread(NULL, 0, sta, NULL, 0, NULL)); WaitForSingleObject(ready, 5000); a = sec(); SetEvent(go); CoInitializeEx(NULL, COINIT_MULTITHREADED); b = sec(); }
    printf("security.%s\t%08lX %08lX\n", n == 0 ? "marshal_first" : n == 1 ? "again_after_the_last_CoUninitialize" : "only_another_thread_is_an_STA_then_own_MTA", (unsigned long)a, (unsigned long)b);
}

int main(int argc, char **argv)
{
    static Case cases[600];
    WNDCLASSW wc = { 0 };
    int n = 0, i, j, a, b, c, d;
    if (argc > 1) { security(atoi(argv[1])); return 0; }
    wc.lpfnWndProc = proc; wc.lpszClassName = L"q1440quit"; wc.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&wc);
    wc.lpfnWndProc = co_proc; wc.lpszClassName = L"q1440co";
    RegisterClassW(&wc);
    other = make(WS_POPUP);
    for (a = 0; a < 3; a++) for (b = 0; b < 4; b++) for (c = 0; c < 4; c++) for (d = 0; d < 11; d++) {
        Case *x = &cases[n++];
        x->call = a; x->win = b; x->range = c; x->state = d;
        sprintf(x->name, "quit.%s.%s.%s.%s", calls[a], wins[b], ranges[c], states[d]);
    }
    for (i = 0; i < n; i += 40) {   /* a thread, and so a queue, for each case */
        DWORD t0;
        int e = i + 40 < n ? i + 40 : n;
        for (j = i; j < e; j++) cases[j].thread = CreateThread(NULL, 0, run, &cases[j], 0, NULL);
        t0 = GetTickCount();
        for (j = i; j < e; j++) {
            DWORD el = GetTickCount() - t0;
            BOOL ok = WaitForSingleObject(cases[j].thread, el < 1000 ? 1000 - el : 0) == WAIT_OBJECT_0;
            printf("%s\t%s\n", cases[j].name, ok ? cases[j].out : "TIMEOUT");
        }
        fflush(stdout);
    }
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    cowin = CreateWindowExW(0, L"q1440co", L"", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    compobj(0);
    compobj(30);
    fflush(stdout);
    for (i = 0; i < 3; i++) {
        char exe[MAX_PATH], cmd[MAX_PATH + 16];
        STARTUPINFOA si = { sizeof si };
        PROCESS_INFORMATION pi;
        GetModuleFileNameA(NULL, exe, MAX_PATH);
        sprintf(cmd, "\"%s\" %d", exe, i);
        if (CreateProcessA(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { WaitForSingleObject(pi.hProcess, 10000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
    }
    fflush(stdout);
    ExitProcess(0);
}
