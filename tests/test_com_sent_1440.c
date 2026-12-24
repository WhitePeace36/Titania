/* test_com_sent_1440 (SCM-1): a single-threaded apartment that waits for COM handles the messages other threads and processes
 * send to its windows, also when it is only a client: in a call, in the release of a proxy and while a server starts (a
 * LocalServer32, a service, another client's launch). What is posted stays queued, and the MTA only waits.
 *   (nothing)   all cases     calls N [queue]   N calls of a client without or with a message queue, for measuring
 *   server | start HWND | slow CLASS | service   the servers; each ends with the event `end` or after 10 s */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL [%s:%d]: ", name, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define CLSID(n) { 0x5D1B7A20 + n, 0x1440, 0x4C8E, { 0x9F, 0x61, 0x0D, 0x2B, 0x3A, 0x4C, 0x5E, 0x13 } }
enum { PLAIN, START, SLOW, SERVICE, STOPPED };
static const GUID cls[5] = { CLSID(0), CLSID(1), CLSID(2), CLSID(3), CLSID(4) };
enum { M_ANSWER = WM_USER + 1, M_NEST_CALL, M_NEST_START, M_POSTED, M_COUNT };
#define E_NO_ANSWER E_ABORT
#define SVC L"com_sent_1440"

static const char *name = "setup";
static HANDLE go, started, end;
static DWORD limit = 1500;   /* how long a server waits for its client's answer */
static HANDLE event(const WCHAR *n) { WCHAR w[60] = L"Global\\com_sent_1440_"; return CreateEventW(NULL, TRUE, FALSE, wcscat(w, n)); }
static HRESULT ask(HWND w)
{
    DWORD_PTR r = 0;
    return SendMessageTimeoutW(w, M_ANSWER, 0, 0, SMTO_NORMAL, limit, &r) && r == 77 ? S_OK : E_NO_ANSWER;
}
static HRESULT wait_go(void) { return WaitForSingleObject(go, limit) ? E_NO_ANSWER : S_OK; }

/* ---- the objects: LockServer's number says what to do */
enum { NOTHING = 1, WAIT_GO, CALL_BACK, HURRY, NOTIFY = (int)0x80000000 /* | window */ };   /* any other number: ask this window */
static IStream *back;   /* CALL_BACK: the other apartment's object */
static DWORD home;      /* the thread of `mine` */
static HRESULT WINAPI f_qi(IClassFactory *t, REFIID i, void **o)
{
    if (!IsEqualIID(i, &IID_IUnknown) && !IsEqualIID(i, &IID_IClassFactory)) { *o = NULL; return E_NOINTERFACE; }
    *o = t; IClassFactory_AddRef(t);
    return S_OK;
}
static ULONG WINAPI f_ref(IClassFactory *t) { (void)t; return 2; }
static HRESULT WINAPI f_lock(IClassFactory *t, BOOL n)
{
    (void)t;
    if (n == NOTHING) return S_OK;
    if (n == WAIT_GO) return wait_go();
    if (n == HURRY) { limit = 200; return S_OK; }
    if (n & NOTIFY) { SendNotifyMessageW((HWND)(LONG_PTR)(n & ~NOTIFY), M_NEST_CALL, 0, 0); return wait_go(); }
    if (n == CALL_BACK) {
        IClassFactory *cf = NULL;
        HRESULT hr = CoGetInterfaceAndReleaseStream(back, &IID_IClassFactory, (void **)&cf);
        if (hr == S_OK) { hr = IClassFactory_LockServer(cf, NOTHING); IClassFactory_Release(cf); }
        return hr;
    }
    return ask((HWND)(LONG_PTR)n);
}
/* an object of the server: its last Release asks the window LockServer named */
typedef struct { IClassFactory itf; LONG refs; HWND w; } Obj;
static ULONG WINAPI o_addref(IClassFactory *t) { return (ULONG)InterlockedIncrement(&((Obj *)t)->refs); }
static ULONG WINAPI o_release(IClassFactory *t)
{
    LONG r = InterlockedDecrement(&((Obj *)t)->refs);
    if (!r) { ask(((Obj *)t)->w); free(t); }
    return (ULONG)r;
}
static HRESULT WINAPI o_make(IClassFactory *t, IUnknown *u, REFIID i, void **o) { (void)t; (void)u; (void)i; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI o_lock(IClassFactory *t, BOOL w) { ((Obj *)t)->w = (HWND)(LONG_PTR)w; return S_OK; }
static IClassFactoryVtbl o_vtbl = { f_qi, o_addref, o_release, o_make, o_lock };
static HRESULT WINAPI f_make(IClassFactory *t, IUnknown *outer, REFIID i, void **o)
{
    (void)t; (void)outer;
    Obj *x = calloc(1, sizeof *x);
    x->itf.lpVtbl = &o_vtbl; x->refs = 1;
    HRESULT hr = f_qi(&x->itf, i, o);
    x->refs--;
    return hr;
}
/* the program's code, which another thread stops in between */
static volatile LONG count, counted;
static void count_up(void) { counted = 0; for (DWORD t = GetTickCount(); !counted && GetTickCount() - t < 3000; ) count++; }
static HRESULT WINAPI m_lock(IClassFactory *t, BOOL n) { (void)t; if (n != NOTHING) count_up(); return GetCurrentThreadId() == home ? S_OK : E_UNEXPECTED; }
static IClassFactoryVtbl f_vtbl = { f_qi, f_ref, f_ref, f_make, f_lock }, m_vtbl = { f_qi, f_ref, f_ref, f_make, m_lock };
static IClassFactory factory = { &f_vtbl }, mine = { &m_vtbl };

/* ---- the servers */
static int serve(int c)
{
    DWORD k;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (FAILED(CoRegisterClassObject(&cls[c], (IUnknown *)&factory, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &k))) return 1;
    WaitForSingleObject(end, 10000);
    CoRevokeClassObject(k);
    CoUninitialize();
    return 0;
}
/* registers its class after the client's window has answered and started the same class again */
static int start_server(HWND w)
{
    if (ask(w)) return 1;
    SendNotifyMessageW(w, M_NEST_START, 0, 0);
    return wait_go() ? 1 : serve(START);
}
static int slow_server(int c) { SetEvent(started); return wait_go() ? 1 : serve(c); }
static SERVICE_STATUS_HANDLE sh;
static void state(DWORD s) { SERVICE_STATUS st = { SERVICE_WIN32_OWN_PROCESS, s, 0, 0, 0, 0, 0 }; SetServiceStatus(sh, &st); }
static DWORD WINAPI on_control(DWORD c, DWORD t, void *d, void *x) { (void)c; (void)t; (void)d; (void)x; return NO_ERROR; }
static void WINAPI service_main(DWORD n, WCHAR **a)
{
    (void)n; (void)a;
    sh = RegisterServiceCtrlHandlerExW(SVC, on_control, NULL);
    state(SERVICE_RUNNING);
    slow_server(SERVICE);
    state(SERVICE_STOPPED);
}

/* ---- the client */
static HWND wnd;
static IClassFactory *cf;
static volatile LONG in_call, answers, posted, timers;   /* answers: those given during the call */
static HRESULT nested;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    IClassFactory *n = NULL;
    switch (m) {
    case M_ANSWER: answers += in_call; return 77;
    case M_NEST_CALL: nested = IClassFactory_LockServer(cf, NOTHING); SetEvent(go); return 0;
    case M_NEST_START:
        SetEvent(go);
        nested = CoGetClassObject(&cls[START], CLSCTX_LOCAL_SERVER, NULL, &IID_IClassFactory, (void **)&n);
        if (n) IClassFactory_Release(n);
        return 0;
    case M_POSTED: posted++; return 0;
    case M_COUNT: count_up(); return 0;
    case WM_TIMER: timers++; return 0;
    }
    return DefWindowProcW(h, m, w, l);
}
static HRESULT call(int n) { in_call = 1; HRESULT hr = IClassFactory_LockServer(cf, n); in_call = 0; return hr; }
static HRESULT get(int c) { in_call = 1; HRESULT hr = CoGetClassObject(&cls[c], CLSCTX_LOCAL_SERVER, NULL, &IID_IClassFactory, (void **)&cf); in_call = 0; return hr; }
static DWORD WINAPI sender(void *p) { (void)p; if (SendMessageW(wnd, M_ANSWER, 0, 0) == 77) SetEvent(go); return 0; }
static void send_go(void) { CloseHandle(CreateThread(NULL, 0, sender, NULL, 0, NULL)); }

static void c_call(void)
{
    MSG m;
    PostMessageW(wnd, M_POSTED, 0, 0);
    SetTimer(wnd, 1, 10, NULL);
    HRESULT hr = call((int)(LONG_PTR)wnd);
    CHECK(hr == S_OK && answers == 1, "the server's message: %#lx, %ld answers", hr, answers);
    CHECK(!posted && !timers, "%ld posted messages and %ld timers were handled in the call", posted, timers);
    CHECK(PeekMessageW(&m, wnd, M_POSTED, M_POSTED, PM_REMOVE), "the posted message is gone");
}
static void c_queued(void)   /* the message is there before the call */
{
    send_go();
    for (int i = 0; i < 2000 && !HIWORD(GetQueueStatus(QS_SENDMESSAGE)); i++) Sleep(1);
    HRESULT hr = call(WAIT_GO);
    CHECK(hr == S_OK && answers == 1, "a message sent before the call: %#lx, %ld answers", hr, answers);
}
static void c_nested(void)
{
    HRESULT hr = call(NOTIFY | (int)(LONG_PTR)wnd);
    CHECK(hr == S_OK && nested == S_OK, "%#lx, the call in the window procedure %#lx", hr, nested);
}
static void c_release(void)
{
    IClassFactory *o = NULL;
    HRESULT hr = IClassFactory_CreateInstance(cf, NULL, &IID_IClassFactory, (void **)&o);
    CHECK(hr == S_OK && o, "CreateInstance %#lx", hr);
    if (!o) return;
    IClassFactory_LockServer(o, (int)(LONG_PTR)wnd);
    in_call = 1; IClassFactory_Release(o); in_call = 0;
    CHECK(answers == 1, "%ld answers", answers);
}
static DWORD WINAPI other_sta(void *p)   /* an STA of this process with an object */
{
    MSG m;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)&factory, (IStream **)p);
    SetEvent(started);
    while (GetMessageW(&m, NULL, 0, 0) > 0) DispatchMessageW(&m);
    CoUninitialize();
    return 0;
}
static void c_two_stas(void)
{
    IStream *st = NULL;
    IClassFactory *was = cf;
    DWORD tid;
    HANDLE t = CreateThread(NULL, 0, other_sta, &st, 0, &tid);
    WaitForSingleObject(started, 3000);
    HRESULT hr = st ? CoGetInterfaceAndReleaseStream(st, &IID_IClassFactory, (void **)&cf) : E_FAIL;
    CHECK(hr == S_OK, "CoGetInterfaceAndReleaseStream %#lx", hr);
    if (hr == S_OK) {
        hr = call((int)(LONG_PTR)wnd);
        CHECK(hr == S_OK && answers == 1, "the other apartment's message: %#lx, %ld answers", hr, answers);
        home = GetCurrentThreadId();
        CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)&mine, &back);
        CHECK((hr = call(CALL_BACK)) == S_OK, "the other apartment calls back: %#lx", hr);
        IClassFactory_Release(cf);
    }
    cf = was;
    PostThreadMessageW(tid, WM_QUIT, 0, 0);
    CHECK(!WaitForSingleObject(t, 3000), "the other apartment does not end");
    CloseHandle(t);
}
static void c_mta(void)
{
    IClassFactory_LockServer(cf, HURRY);
    HRESULT hr = call((int)(LONG_PTR)wnd);
    CHECK(hr == E_NO_ANSWER && !answers, "a wait in the MTA handles messages: %#lx, %ld answers", hr, answers);
}
static void c_start(void)
{
    HRESULT hr = get(START);
    CHECK(hr == S_OK && answers == 1, "CoGetClassObject %#lx, %ld answers", hr, answers);
    CHECK(nested == S_OK, "CoGetClassObject in the window procedure %#lx", nested);
}
static DWORD WINAPI launcher(void *p)
{
    IClassFactory *o = NULL;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    *(HRESULT *)p = CoGetClassObject(&cls[SLOW], CLSCTX_LOCAL_SERVER, NULL, &IID_IClassFactory, (void **)&o);
    if (o) IClassFactory_Release(o);
    CoUninitialize();
    return 0;
}
static void c_lock(void)   /* another thread starts the server already */
{
    HRESULT first = E_FAIL;
    HANDLE t = CreateThread(NULL, 0, launcher, &first, 0, NULL);
    CHECK(!WaitForSingleObject(started, 5000), "the server does not start");
    send_go();
    HRESULT hr = get(SLOW);
    CHECK(hr == S_OK && answers == 1, "%#lx, %ld answers", hr, answers);
    CHECK(!WaitForSingleObject(t, 5000) && first == S_OK, "the first client: %#lx", first);
}
/* while a server starts, the program's code in the waiting thread can be suspended, in a call and in a window procedure */
static HANDLE sta;
static LONG ran_on[2];
static DWORD WINAPI stopper(void *p)
{
    LONG c = count;
    for (int i = 0; i < 2000 && count == c; i++) Sleep(1);
    SuspendThread(sta);
    c = count; Sleep(20); *(LONG *)p = count - c;
    ResumeThread(sta);
    counted = 1;
    return 0;
}
static DWORD WINAPI visitor(void *p)
{
    IClassFactory *o = NULL;
    (void)p;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CoGetInterfaceAndReleaseStream(back, &IID_IClassFactory, (void **)&o);
    WaitForSingleObject(started, 5000);
    for (int i = 0; i < 2 && o; i++) {
        HANDLE t = CreateThread(NULL, 0, stopper, &ran_on[i], 0, NULL);
        if (i) SendMessageW(wnd, M_COUNT, 0, 0); else IClassFactory_LockServer(o, CALL_BACK);
        WaitForSingleObject(t, 5000);
        CloseHandle(t);
    }
    if (o) IClassFactory_Release(o);
    CoUninitialize();
    SetEvent(go);
    return 0;
}
static void c_stopped(void)
{
    ran_on[0] = ran_on[1] = -1;
    home = GetCurrentThreadId();
    sta = OpenThread(THREAD_SUSPEND_RESUME, FALSE, home);
    CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)&mine, &back);
    HANDLE t = CreateThread(NULL, 0, visitor, NULL, 0, NULL);
    HRESULT hr = get(STOPPED);
    WaitForSingleObject(t, 5000);
    CHECK(hr == S_OK, "%#lx", hr);
    CHECK(!ran_on[0] && !ran_on[1], "a suspended thread counted on: in a call %ld, in a window procedure %ld", ran_on[0], ran_on[1]);
    CloseHandle(sta);
}
static void c_service(void)
{
    send_go();
    HRESULT hr = get(SERVICE);
    CHECK(hr == S_OK && answers == 1, "%#lx, %ld answers", hr, answers);
}

static const struct { const char *name; void (*run)(void); BOOL plain, mta; } cases[] = {
    { "call", c_call, 1, 0 }, { "queued", c_queued, 1, 0 }, { "nested", c_nested, 1, 0 }, { "release", c_release, 1, 0 },
    { "two_stas", c_two_stas, 1, 0 }, { "start", c_start, 0, 0 }, { "lock", c_lock, 0, 0 }, { "service", c_service, 0, 0 },
    { "stopped", c_stopped, 0, 0 },
    { "mta", c_mta, 1, 1 } /* the last: its server waits a shorter time from now on */ };
static void set(HKEY root, const char *fmt, int c, const char *value_name, const char *value)
{
    WCHAR g[40];
    char key[200];
    StringFromGUID2(&cls[c], g, 40);
    snprintf(key, sizeof key, fmt, g);
    RegSetKeyValueA(root, key, value_name, REG_SZ, value, (DWORD)strlen(value) + 1);
}
#define CLASS "Software\\Classes\\CLSID\\%ls"
static void reg_server(int c, const char *args)
{
    char cmd[MAX_PATH + 60] = "\"";
    GetModuleFileNameA(NULL, cmd + 1, MAX_PATH);
    strcat(strcat(cmd, "\" "), args);
    set(HKEY_CURRENT_USER, CLASS "\\LocalServer32", c, NULL, cmd);
}
static DWORD WINAPI client(void *p)   /* each case in an apartment of its own, which has exported nothing */
{
    int i = (int)(LONG_PTR)p;
    char args[40];
    CoInitializeEx(NULL, cases[i].mta ? COINIT_MULTITHREADED : COINIT_APARTMENTTHREADED);
    wnd = CreateWindowExW(0, L"com_sent_1440", L"", 0, 0, 0, 0, 0, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(wnd != NULL, "CreateWindowEx %lu", GetLastError());
    snprintf(args, sizeof args, "start %lu", (unsigned long)(ULONG_PTR)wnd);
    reg_server(START, args);
    HRESULT hr = cases[i].plain ? get(PLAIN) : S_OK;
    CHECK(hr == S_OK, "CoGetClassObject %#lx", hr);
    if (hr == S_OK) cases[i].run();
    if (cf) IClassFactory_Release(cf);
    cf = NULL;
    DestroyWindow(wnd);
    CoUninitialize();
    return 0;
}

int main(int argc, char **argv)
{
    const char *m = argc > 1 ? argv[1] : "";
    go = event(L"go"); started = event(L"started"); end = event(L"end");
    if (!strcmp(m, "server")) return serve(PLAIN);
    if (!strcmp(m, "start")) return start_server((HWND)(ULONG_PTR)strtoul(argv[2], NULL, 10));
    if (!strcmp(m, "slow")) return slow_server(atoi(argv[2]));
    if (!strcmp(m, "service")) {
        SERVICE_TABLE_ENTRYW t[] = { { (WCHAR *)SVC, service_main }, { NULL, NULL } };
        return !StartServiceCtrlDispatcherW(t);
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    reg_server(PLAIN, "server");
    reg_server(SLOW, "slow 2");
    reg_server(STOPPED, "slow 4");
    if (!strcmp(m, "calls")) {
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        MSG q;
        if (argc > 3) PeekMessageW(&q, NULL, 0, 0, PM_NOREMOVE);
        HRESULT hr = get(PLAIN);
        for (int i = atoi(argv[2]); i > 0 && hr == S_OK; i--) hr = call(NOTHING);
        SetEvent(end);
        printf("calls: %#lx\n", hr);
        return hr != S_OK;
    }
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = proc; wc.lpszClassName = L"com_sent_1440"; wc.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&wc);
    WCHAR cmd[MAX_PATH + 20] = L"\"";
    GetModuleFileNameW(NULL, cmd + 1, MAX_PATH);
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    SC_HANDLE svc = CreateServiceW(scm, SVC, NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_IGNORE,
                                   wcscat(cmd, L"\" service"), NULL, NULL, NULL, NULL, NULL);
    CHECK(svc != NULL, "CreateService %lu", GetLastError());
    set(HKEY_LOCAL_MACHINE, CLASS, SERVICE, "AppID", "{5D1B7A2F-1440-4C8E-9F61-0D2B3A4C5E13}");
    RegSetKeyValueW(HKEY_LOCAL_MACHINE, L"Software\\Classes\\AppID\\{5D1B7A2F-1440-4C8E-9F61-0D2B3A4C5E13}", L"LocalService", REG_SZ, SVC, sizeof SVC);
    for (int i = 0; i < (int)(sizeof cases / sizeof *cases); i++) {
        ResetEvent(go); ResetEvent(started);
        answers = posted = timers = 0; nested = E_FAIL; name = cases[i].name;
        HANDLE t = CreateThread(NULL, 0, client, (void *)(LONG_PTR)i, 0, NULL);
        if (WaitForSingleObject(t, 8000)) { printf("FAIL [%s]: the client hangs\n", name); SetEvent(end); return 1; }
        CloseHandle(t);
    }
    SetEvent(end);
    SERVICE_STATUS st;
    for (int i = 0; i < 300 && QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_STOPPED; i++) Sleep(10);
    DeleteService(svc);
    CloseServiceHandle(svc); CloseServiceHandle(scm);
    if (fails) { printf("TEST_COM_SENT_1440 FAILED (%d)\n", fails); return 1; }
    printf("TEST_COM_SENT_1440 OK\n");
    return 0;
}
