/* test_com_sent_1440 (SCM-1): a single-threaded apartment that waits for the answer of a COM call or of the release of a proxy
 * handles the messages other threads and processes send to its windows, also when it is only a client. What is posted stays
 * queued, and the MTA only waits.
 *   (nothing)   all cases     calls N [queue]   N calls of a client without or with a message queue, for measuring
 *   server   the LocalServer32; it ends with the event `end` or after 10 s */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL [%s:%d]: ", name, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
static const GUID cls = { 0x5D1B7A20, 0x1440, 0x4C8E, { 0x9F, 0x61, 0x0D, 0x2B, 0x3A, 0x4C, 0x5E, 0x13 } };
enum { M_ANSWER = WM_USER + 1, M_NEST_CALL, M_POSTED };
#define E_NO_ANSWER E_ABORT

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
static HRESULT WINAPI m_lock(IClassFactory *t, BOOL n) { (void)t; (void)n; return GetCurrentThreadId() == home ? S_OK : E_UNEXPECTED; }
static IClassFactoryVtbl f_vtbl = { f_qi, f_ref, f_ref, f_make, f_lock }, m_vtbl = { f_qi, f_ref, f_ref, f_make, m_lock };
static IClassFactory factory = { &f_vtbl }, mine = { &m_vtbl };

/* ---- the server */
static int serve(void)
{
    DWORD k;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (FAILED(CoRegisterClassObject(&cls, (IUnknown *)&factory, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &k))) return 1;
    WaitForSingleObject(end, 10000);
    CoRevokeClassObject(k);
    CoUninitialize();
    return 0;
}
/* ---- the client */
static HWND wnd;
static IClassFactory *cf;
static volatile LONG in_call, answers, posted, timers;   /* answers: those given during the call */
static HRESULT nested;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    switch (m) {
    case M_ANSWER: answers += in_call; return 77;
    case M_NEST_CALL: nested = IClassFactory_LockServer(cf, NOTHING); SetEvent(go); return 0;
    case M_POSTED: posted++; return 0;
    case WM_TIMER: timers++; return 0;
    }
    return DefWindowProcW(h, m, w, l);
}
static HRESULT call(int n) { in_call = 1; HRESULT hr = IClassFactory_LockServer(cf, n); in_call = 0; return hr; }
static HRESULT get(IClassFactory **o) { return CoGetClassObject(&cls, CLSCTX_LOCAL_SERVER, NULL, &IID_IClassFactory, (void **)o); }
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
/* CWR-3: a hook that calls COM when it sees a window made, COM's own of this apartment, too */
static int depth, deepest, refused;
static LRESULT CALLBACK cbt(int code, WPARAM w, LPARAM l)
{
    if (code == HCBT_CREATEWND) {
        IClassFactory *o = NULL;
        if (++depth > deepest) deepest = depth;
        if (get(&o) != S_OK) refused++;
        if (o) IClassFactory_Release(o);
        depth--;
    }
    return CallNextHookEx(NULL, code, w, l);
}
static void c_hook(void)
{
    HHOOK h = SetWindowsHookExW(WH_CBT, cbt, NULL, GetCurrentThreadId());
    HRESULT hr = get(&cf);
    DestroyWindow(CreateWindowExW(0, L"com_sent_1440", L"", 0, 0, 0, 0, 0, NULL, NULL, NULL, NULL));
    UnhookWindowsHookEx(h);
    CHECK(hr == S_OK && deepest == 1 && !refused, "%#lx, the hook inside itself %d deep, %d calls failed", hr, deepest, refused);
}

static const struct { const char *name; void (*run)(void); BOOL plain, mta; } cases[] = {
    { "call", c_call, 1, 0 }, { "queued", c_queued, 1, 0 }, { "nested", c_nested, 1, 0 }, { "release", c_release, 1, 0 },
    { "two_stas", c_two_stas, 1, 0 }, { "hook", c_hook, 0, 0 },
    { "mta", c_mta, 1, 1 } /* the last: its server waits a shorter time from now on */ };
static void reg_server(void)
{
    WCHAR g[40], key[100], cmd[MAX_PATH + 20] = L"\"";
    StringFromGUID2(&cls, g, 40);
    swprintf(key, 100, L"Software\\Classes\\CLSID\\%ls\\LocalServer32", g);
    GetModuleFileNameW(NULL, cmd + 1, MAX_PATH);
    wcscat(cmd, L"\" server");
    RegSetKeyValueW(HKEY_CURRENT_USER, key, NULL, REG_SZ, cmd, (DWORD)(wcslen(cmd) + 1) * 2);
}
static void unreg_server(void)
{
    WCHAR g[40], key[100];
    StringFromGUID2(&cls, g, 40);
    swprintf(key, 100, L"Software\\Classes\\CLSID\\%ls", g);
    RegDeleteTreeW(HKEY_CURRENT_USER, key);
}
static DWORD WINAPI client(void *p)   /* each case in an apartment of its own, which has exported nothing */
{
    int i = (int)(LONG_PTR)p;
    CoInitializeEx(NULL, cases[i].mta ? COINIT_MULTITHREADED : COINIT_APARTMENTTHREADED);
    wnd = CreateWindowExW(0, L"com_sent_1440", L"", 0, 0, 0, 0, 0, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(wnd != NULL, "CreateWindowEx %lu", GetLastError());
    HRESULT hr = cases[i].plain ? get(&cf) : S_OK;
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
    if (!strcmp(m, "server")) return serve();
    setvbuf(stdout, NULL, _IONBF, 0);
    reg_server();
    if (!strcmp(m, "calls")) {
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        MSG q;
        if (argc > 3) PeekMessageW(&q, NULL, 0, 0, PM_NOREMOVE);
        HRESULT hr = get(&cf);
        for (int i = atoi(argv[2]); i > 0 && hr == S_OK; i--) hr = call(NOTHING);
        SetEvent(end);
        unreg_server();
        printf("calls: %#lx\n", hr);
        return hr != S_OK;
    }
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = proc; wc.lpszClassName = L"com_sent_1440"; wc.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&wc);
    for (int i = 0; i < (int)(sizeof cases / sizeof *cases); i++) {
        ResetEvent(go); ResetEvent(started);
        answers = posted = timers = 0; nested = E_FAIL; name = cases[i].name;
        HANDLE t = CreateThread(NULL, 0, client, (void *)(LONG_PTR)i, 0, NULL);
        if (WaitForSingleObject(t, 8000)) { printf("FAIL [%s]: the client hangs\n", name); SetEvent(end); unreg_server(); return 1; }
        CloseHandle(t);
    }
    SetEvent(end);
    unreg_server();
    if (fails) { printf("TEST_COM_SENT_1440 FAILED (%d)\n", fails); return 1; }
    printf("TEST_COM_SENT_1440 OK\n");
    return 0;
}
