/* com_wait_1440: what CoWaitForMultipleHandles takes out of an STA's message queue and what it leaves there, a second
 * CoInitializeSecurity, package dependencies that are not there.
 * Windows 11 10.0.26100: run16/p5_sweep169 com.CoWaitForMultipleHandles.*, run4/sweep117 install.CoInitializeSecurity.* and
 * install.TryCreatePackageDependency.*; INFERRED marks what is not recorded there. */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <dde.h>
#include <objbase.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL [%s:%d]: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static HWND wnd;
static HANDLE acked;   /* the window handled a WM_DDE_ACK */
static char got[200];   /* the messages the window handled, or the ones left in the queue */
static void note(char *s, UINT m) { size_t n = strlen(s); if (n < 180) sprintf(s + n, " %x", m); }
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if ((m >= WM_DDE_FIRST && m <= WM_DDE_LAST) || m >= WM_USER) { note(got, m); if (m == WM_DDE_ACK) SetEvent(acked); return 0; }
    return DefWindowProcW(h, m, w, l);
}
/* everything still queued, WM_QUIT with its exit code */
static const char *rest(void)
{
    static char left[200];
    MSG m;
    left[0] = 0;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        if (m.hwnd && m.message != WM_QUIT && (m.hwnd != wnd || m.message < WM_DDE_FIRST)) { DispatchMessageW(&m); continue; }   /* the system's own, and COM's window's */
        note(left, m.message);
        if (m.message == WM_QUIT) sprintf(left + strlen(left), "(%d)", (int)m.wParam);
    }
    return left;
}
static DWORD main_tid;

static void test_rows(void)
{
    static const struct { DWORD flags; const char *name; } f[] = { { 0, "flags_0" }, { COWAIT_ALERTABLE, "ALERTABLE" },
        { COWAIT_INPUTAVAILABLE, "INPUTAVAILABLE" }, { 8, "DISPATCH_CALLS" }, { 0x10, "DISPATCH_WINDOW_MESSAGES" } };
    static const char *const queue[] = { "two_DDE_and_WM_QUIT", "two_DDE", "WM_QUIT_and_WM_USER" };
    HANDLE e = CreateEventW(NULL, FALSE, FALSE, NULL);
    for (int i = 0; i < 5; i++) for (int k = 0; k < 3; k++) {
        if (i == 2 && k == 2) continue;   /* Windows did not come back from this one within 15 s: nothing to compare */
        DWORD ix = 99;
        rest(); got[0] = 0;
        if (k < 2) { PostMessageW(wnd, WM_DDE_ACK, 0, 0); PostMessageW(wnd, WM_DDE_TERMINATE, 0, 0); }
        else PostMessageW(wnd, WM_USER + 1, 0, 0);
        if (k != 1) PostQuitMessage(44);
        HRESULT hr = CoWaitForMultipleHandles(f[i].flags, 30, 1, &e, &ix);
        const char *left = rest(), *handled = k < 2 && i < 4 ? " 3e4 3e1" : "";
        const char *stays = k == 2 ? " 401 12(44)" : i < 4 ? k ? "" : " 12(44)" : k ? " 3e4 3e1" : " 3e4 3e1 12(44)";
        CHECK(hr == (i < 4 ? (HRESULT)0x80010115 : (HRESULT)0x80004021) && ix == 99, "%s.%s: %#lx, index %lu", f[i].name, queue[k], hr, ix);
        CHECK(!strcmp(got, handled), "%s.%s: handled during the wait:%s, Windows:%s", f[i].name, queue[k], got, handled);
        CHECK(!strcmp(left, stays), "%s.%s: left in the queue:%s, Windows:%s", f[i].name, queue[k], left, stays);
    }
    CloseHandle(e);
}

static HANDLE done;
static DWORD WINAPI quit_then_dde(void *p)
{
    (void)p;
    Sleep(20);
    PostThreadMessageW(main_tid, WM_QUIT, 7, 0);
    SendMessageW(wnd, WM_USER + 5, 0, 0);
    PostMessageW(wnd, WM_DDE_ACK, 0, 0);
    WaitForSingleObject(acked, 2000);   /* the wait must not end before it had the chance to handle it */
    SetEvent(done);
    return 0;
}
/* a program's end that comes while it waits, and one that waits already: the loop after the wait gets it, and the wait sleeps */
static void test_quit(void)
{
    DWORD ix = 99;
    FILETIME c, x, k0, u0, k1, u1;
    MSG m;
    rest(); got[0] = 0; ResetEvent(acked);
    HANDLE t = CreateThread(NULL, 0, quit_then_dde, NULL, 0, NULL);
    HRESULT hr = CoWaitForMultipleHandles(0, 5000, 1, &done, &ix);
    CHECK(hr == S_OK && ix == 0, "WM_QUIT during the wait: %#lx, index %lu", hr, ix);
    CHECK(!strcmp(got, " 405 3e4"), "WM_QUIT during the wait: handled%s", got);
    CHECK(GetMessageW(&m, NULL, 0, 0) == 0 && m.wParam == 7, "WM_QUIT during the wait: GetMessage gave %#x", m.message);
    WaitForSingleObject(t, 5000);
    CloseHandle(t);

    PostMessageW(wnd, WM_USER + 1, 0, 0);
    PostQuitMessage(8);
    GetThreadTimes(GetCurrentThread(), &c, &x, &k0, &u0);
    hr = CoWaitForMultipleHandles(0, 150, 1, &done, &ix);
    GetThreadTimes(GetCurrentThread(), &c, &x, &k1, &u1);
    DWORD ms = (k1.dwLowDateTime - k0.dwLowDateTime + u1.dwLowDateTime - u0.dwLowDateTime) / 10000;
    CHECK(hr == (HRESULT)0x80010115 && ms < 75, "a wait of 150 ms beside WM_QUIT: %#lx, %lu ms of processor time", hr, ms);
    const char *left = rest();
    CHECK(!strcmp(left, " 401 12(8)"), "a wait beside WM_QUIT: left%s", left);
}

/* COM calls into the waiting apartment: each runs once, on its thread; a program's own message with the number COM's window uses
 * stays queued (INFERRED: WM_QUIT_and_WM_USER, no message of the program but DDE is handled) */
static int locks, wrong_thread;
static HRESULT WINAPI f_qi(IClassFactory *t, REFIID i, void **o)
{
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IClassFactory)) { *o = t; return S_OK; }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI f_ref(IClassFactory *t) { (void)t; return 2; }
static HRESULT WINAPI f_make(IClassFactory *t, IUnknown *outer, REFIID i, void **o) { (void)t; (void)outer; (void)i; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI f_lock(IClassFactory *t, BOOL l)
{
    (void)t;
    MSG m;
    locks++;
    if (GetCurrentThreadId() != main_tid) wrong_thread++;
    if (l) { PostMessageW(wnd, WM_DDE_DATA, 0, 0); PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE); }   /* seen, not handled */
    return S_OK;
}
static IClassFactoryVtbl f_vtbl = { f_qi, f_ref, f_ref, f_make, f_lock };
static IClassFactory factory = { &f_vtbl };
static DWORD WINAPI caller(void *p)
{
    IClassFactory *cf = NULL;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HRESULT hr = CoGetInterfaceAndReleaseStream((IStream *)p, &IID_IClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf, "CoGetInterfaceAndReleaseStream %#lx", hr);
    if (cf) {
        for (int i = 0; i < 20; i++) CHECK(IClassFactory_LockServer(cf, i == 10) == S_OK, "call %d", i);
        IClassFactory_Release(cf);
    }
    CoUninitialize();
    SetEvent(done);
    return 0;
}
static void test_calls(void)
{
    IStream *st = NULL;
    DWORD ix = 99;
    rest(); got[0] = 0;
    HRESULT hr = CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)&factory, &st);
    CHECK(hr == S_OK, "CoMarshalInterThreadInterfaceInStream %#lx", hr);
    if (hr) return;
    PostMessageW(wnd, WM_USER + 0x2C7, 0, 0);
    PostThreadMessageW(main_tid, WM_USER + 0x2C7, 0, 0);
    HANDLE t = CreateThread(NULL, 0, caller, st, 0, NULL);
    hr = CoWaitForMultipleHandles(0, 5000, 1, &done, &ix);
    CHECK(hr == S_OK && ix == 0, "calls during the wait: %#lx, index %lu", hr, ix);
    CHECK(locks == 20 && !wrong_thread, "%d of 20 calls, %d on another thread", locks, wrong_thread);
    CHECK(!strcmp(got, " 3e5"), "calls during the wait: handled%s", got);
    WaitForSingleObject(t, 5000);
    CloseHandle(t);
    const char *left = rest();
    CHECK(!strcmp(left, " 6c7 6c7"), "calls during the wait: left%s", left);
}

static DWORD WINAPI set_both(void *p) { Sleep(20); PostMessageW(wnd, WM_DDE_ACK, 0, 0); Sleep(10); SetEvent(((HANDLE *)p)[0]); SetEvent(((HANDLE *)p)[1]); return 0; }
/* both objects during the wait (whether the DDE message is handled before that is not recorded) */
static void test_all(void)
{
    HANDLE e[2] = { CreateEventW(NULL, FALSE, FALSE, NULL), CreateEventW(NULL, FALSE, FALSE, NULL) };
    DWORD ix = 99;
    rest();
    HANDLE t = CreateThread(NULL, 0, set_both, e, 0, NULL);
    HRESULT hr = CoWaitForMultipleHandles(COWAIT_WAITALL, 5000, 2, e, &ix);
    CHECK(hr == S_OK && ix == 0, "COWAIT_WAITALL: %#lx, index %lu", hr, ix);
    WaitForSingleObject(t, 5000);
    CloseHandle(t); CloseHandle(e[0]); CloseHandle(e[1]);
}

static HRESULT security(DWORD level) { return CoInitializeSecurity(NULL, -1, NULL, NULL, level, 3, NULL, 0, NULL); }
static void test_security(void)
{
    HRESULT hr = security(0);
    CHECK(hr == CO_E_NOTINITIALIZED, "CoInitializeSecurity.before_CoInitialize: %#lx", hr);
    for (int round = 0; round < 2; round++) {   /* INFERRED: a process that left COM starts again */
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        hr = security(0);
        CHECK(hr == S_OK, "round %d, CoInitializeSecurity.call_1: %#lx", round, hr);
        hr = security(0);
        CHECK(hr == RPC_E_TOO_LATE, "round %d, CoInitializeSecurity.call_2: %#lx", round, hr);
        hr = security(6);
        CHECK(hr == RPC_E_TOO_LATE, "round %d, CoInitializeSecurity.call_3: %#lx", round, hr);
        CoUninitialize();
    }
}

#define REPO L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\PackageRepository\\Packages\\"
#define FULL L"Q1440.There_2.3.0.0_neutral__8wekyb3d8bbwe"
static void test_packages(void)
{
    typedef HRESULT (WINAPI *try_t)(PSID, const WCHAR *, UINT64, int, int, const WCHAR *, int, WCHAR **);
    typedef HRESULT (WINAPI *add_t)(const WCHAR *, INT32, int, void **, WCHAR **);
    HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
    try_t try = (try_t)(void *)GetProcAddress(kb, "TryCreatePackageDependency");
    add_t add = (add_t)(void *)GetProcAddress(kb, "AddPackageDependency");
    WCHAR exe[MAX_PATH], *id;
    static const WCHAR none[] = L"Q1440.NotThere_8wekyb3d8bbwe", there[] = L"Q1440.There_8wekyb3d8bbwe";
    const struct { const char *name; const WCHAR *family; UINT64 version; int kind; const WCHAR *artifact; int options; BOOL out; HRESULT hr; } t[] = {
        { "not_installed", none, 0, 0, NULL, 0, 1, (HRESULT)0x80670016 },
        { "not_installed.no_check", none, 0, 0, NULL, 1, 1, S_OK },
        { "bad_family", L"no underscore!", 0, 0, NULL, 0, 1, (HRESULT)0x80670016 },
        { "null_family", NULL, 0, 0, NULL, 0, 1, E_INVALIDARG },
        { "empty_family", L"", 0, 0, NULL, 0, 1, (HRESULT)0x80670016 },
        { "null_out", none, 0, 0, NULL, 0, 0, E_INVALIDARG },
        { "file_lifetime_missing_file", none, 0, 1, L"C:\\q1440\\none.txt", 0, 1, (HRESULT)0x8007078B },
        { "registry_lifetime_missing_key", none, 0, 2, L"HKCU\\Software\\q1440none", 0, 1, (HRESULT)0x8007078B },
        { "null_artifact_for_file", none, 0, 1, NULL, 0, 1, E_INVALIDARG },
        /* INFERRED: the documented meaning of the arguments */
        { "file_lifetime.no_check", none, 0, 1, exe, 1, 1, S_OK },
        { "registry_lifetime.no_check", none, 0, 2, L"HKCU\\Software", 1, 1, S_OK },
        { "installed", there, 0x0002000300000000, 0, NULL, 0, 1, S_OK },
        { "installed.too_old", there, 0x0002000300000001, 0, NULL, 0, 1, (HRESULT)0x80670016 },
    };
    HKEY k = NULL;
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    CHECK(!RegCreateKeyExW(HKEY_LOCAL_MACHINE, REPO FULL, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL), "the package's key");
    RegCloseKey(k);
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
        id = (WCHAR *)(ULONG_PTR)0x55;
        HRESULT hr = try(NULL, t[i].family, t[i].version, 0, t[i].kind, t[i].artifact, t[i].options, t[i].out ? &id : NULL);
        CHECK(hr == t[i].hr, "TryCreatePackageDependency.%s: %#lx, Windows %#lx", t[i].name, hr, t[i].hr);
        if (!t[i].out) continue;
        CHECK(hr ? !id : id && id != (WCHAR *)(ULONG_PTR)0x55, "TryCreatePackageDependency.%s: id %p", t[i].name, (void *)id);
        if (!hr && !strcmp(t[i].name, "installed")) {
            void *cx = NULL;
            WCHAR *full = NULL;
            hr = add(id, 0, 0, &cx, &full);
            CHECK(!hr && full && !wcscmp(full, FULL), "AddPackageDependency: %#lx, %ls", hr, full ? full : L"no name");
        }
    }
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, REPO FULL);
}

int main(void)
{
    WNDCLASSW wc = { 0 };
    test_security();
    test_packages();
    main_tid = GetCurrentThreadId();
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    wc.lpfnWndProc = proc; wc.lpszClassName = L"com_wait_1440"; wc.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&wc);
    wnd = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0, NULL, NULL, wc.hInstance, NULL);
    done = CreateEventW(NULL, FALSE, FALSE, NULL);
    acked = CreateEventW(NULL, FALSE, FALSE, NULL);
    test_rows();
    test_quit();
    test_calls();
    test_all();
    DestroyWindow(wnd);
    CoUninitialize();
    if (fails) { printf("COM_WAIT_1440 FAILED (%d)\n", fails); return 1; }
    printf("COM_WAIT_1440 OK\n");
    return 0;
}
