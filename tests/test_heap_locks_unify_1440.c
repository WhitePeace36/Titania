/*
 * Regression tests for HEAP-LOCKS-UNIFY-P3:
 *   ws17: WS-17 — cross-process flock held by a SIGSTOPped process fails within its time limit
 *         (credman, eventlog, taskschd_model, webauthn, rasapi32_pbk) instead of hanging forever.
 *   lpf9: LPF-9 — gated condvar wakes in kernel32_heap (mem_idle) and marshal (table_cv) under
 *         concurrent GlobalReAlloc/GlobalLock and COM cross-apartment marshal/disconnect stress.
 */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <wincred.h>
#include <taskschd.h>
#include <ras.h>
#include <raserror.h>
#include <stdio.h>
#include <string.h>

static volatile LONG g_fails = 0;

#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

/* ---- WS-17: stopped-process flock timeout checks (5 subsystems in parallel) ---- */

typedef struct {
    DWORD dwVersion;
    const WCHAR *pwszRpId;
    BOOL bBrowserInPrivateMode;
} WA_GET_CREDS_OPTS_;

typedef HRESULT (WINAPI *fn_WebAuthNGetPlatformCredentialList)(const WA_GET_CREDS_OPTS_ *, void **);
typedef void (WINAPI *fn_WebAuthNFreePlatformCredentialList)(void *);
typedef DWORD (WINAPI *fn_RasSetEntryPropertiesW)(LPCWSTR, LPCWSTR, LPRASENTRYW, DWORD, LPBYTE, DWORD);

static DWORD WINAPI ws17_credman_thread(LPVOID unused)
{
    (void)unused;
    DWORD t0 = GetTickCount();
    CREDENTIALW c;
    memset(&c, 0, sizeof c);
    c.Type = CRED_TYPE_GENERIC;
    c.TargetName = (LPWSTR)L"WS17_BlockedTarget";
    c.UserName = (LPWSTR)L"user";
    c.CredentialBlobSize = 4;
    c.CredentialBlob = (LPBYTE)"pass";
    c.Persist = CRED_PERSIST_LOCAL_MACHINE;
    SetLastError(0);
    BOOL ok = CredWriteW(&c, 0);
    DWORD dt = GetTickCount() - t0;
    CHECK(!ok && dt >= 700 && dt <= 3500, "credman CredWriteW ok=%d err=%lu dt=%lu", ok, GetLastError(), dt);
    return 0;
}

static DWORD WINAPI ws17_credman_enum_thread(LPVOID unused)
{
    (void)unused;
    DWORD t0 = GetTickCount();
    DWORD cnt = 0;
    PCREDENTIALW *creds = NULL;
    SetLastError(0);
    BOOL ok = CredEnumerateW(NULL, 0, &cnt, &creds);
    DWORD dt = GetTickCount() - t0;
    if (creds) CredFree(creds);
    CHECK(!ok && dt >= 700 && dt <= 3500, "credman CredEnumerateW ok=%d err=%lu dt=%lu", ok, GetLastError(), dt);
    return 0;
}

static DWORD WINAPI ws17_eventlog_thread(LPVOID unused)
{
    (void)unused;
    DWORD t0 = GetTickCount();
    HANDLE h = RegisterEventSourceW(NULL, L"Application");
    BOOL ok = FALSE;
    if (h) {
        const WCHAR *msg = L"ws17";
        SetLastError(0);
        ok = ReportEventW(h, EVENTLOG_INFORMATION_TYPE, 0, 1, NULL, 1, 0, &msg, NULL);
        DeregisterEventSource(h);
    }
    DWORD dt = GetTickCount() - t0;
    CHECK(!ok && dt >= 700 && dt <= 3500, "eventlog ReportEventW ok=%d err=%lu dt=%lu", ok, GetLastError(), dt);
    return 0;
}

static const WCHAR kWs17TaskXml[] =
    L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>"
    L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
    L"<Actions><Exec><Command>cmd.exe</Command></Exec></Actions></Task>";

static int run_ws17_prep(void)
{
    HRESULT ci = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    ITaskService *svc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void **)&svc);
    CHECK(SUCCEEDED(hr) && svc, "ws17-prep CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (svc) {
        VARIANT vn;
        VariantInit(&vn);
        hr = ITaskService_Connect(svc, vn, vn, vn, vn);
        CHECK(SUCCEEDED(hr), "ws17-prep Connect hr=0x%08lx", (unsigned long)hr);
        ITaskFolder *root = NULL;
        BSTR bslash = SysAllocString(L"\\");
        hr = ITaskService_GetFolder(svc, bslash, &root);
        SysFreeString(bslash);
        CHECK(SUCCEEDED(hr) && root, "ws17-prep GetFolder hr=0x%08lx", (unsigned long)hr);
        if (root) {
            BSTR bname = SysAllocString(L"\\WS17ExistingTask");
            BSTR bxml = SysAllocString(kWs17TaskXml);
            IRegisteredTask *rt = NULL;
            hr = ITaskFolder_RegisterTask(root, bname, bxml, TASK_CREATE_OR_UPDATE, vn, vn,
                                          TASK_LOGON_INTERACTIVE_TOKEN, vn, &rt);
            CHECK(SUCCEEDED(hr) && rt, "ws17-prep RegisterTask hr=0x%08lx", (unsigned long)hr);
            if (rt) IRegisteredTask_Release(rt);
            SysFreeString(bname);
            SysFreeString(bxml);
            ITaskFolder_Release(root);
        }
        ITaskService_Release(svc);
    }
    if (SUCCEEDED(ci)) CoUninitialize();
    return g_fails ? 1 : 0;
}

static DWORD WINAPI ws17_taskschd_thread(LPVOID unused)
{
    (void)unused;
    HRESULT ci = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    ITaskService *svc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void **)&svc);
    CHECK(SUCCEEDED(hr) && svc, "taskschd CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (svc) {
        VARIANT vn;
        VariantInit(&vn);
        hr = ITaskService_Connect(svc, vn, vn, vn, vn);
        CHECK(SUCCEEDED(hr), "taskschd Connect hr=0x%08lx", (unsigned long)hr);
        ITaskFolder *root = NULL;
        BSTR bslash = SysAllocString(L"\\");
        hr = ITaskService_GetFolder(svc, bslash, &root);
        SysFreeString(bslash);
        CHECK(SUCCEEDED(hr) && root, "taskschd GetFolder hr=0x%08lx", (unsigned long)hr);
        if (root) {
            BSTR bname = SysAllocString(L"\\WS17BlockedTask");
            BSTR bxml = SysAllocString(kWs17TaskXml);
            IRegisteredTask *rt = NULL;
            DWORD t0 = GetTickCount();
            hr = ITaskFolder_RegisterTask(root, bname, bxml, TASK_CREATE_OR_UPDATE, vn, vn,
                                          TASK_LOGON_INTERACTIVE_TOKEN, vn, &rt);
            DWORD dt = GetTickCount() - t0;
            if (rt) IRegisteredTask_Release(rt);
            SysFreeString(bname);
            SysFreeString(bxml);
            ITaskFolder_Release(root);
            CHECK(FAILED(hr) && dt >= 700 && dt <= 3500, "taskschd RegisterTask hr=0x%08lx dt=%lu",
                  (unsigned long)hr, dt);
        }
        ITaskService_Release(svc);
    }
    if (SUCCEEDED(ci)) CoUninitialize();
    return 0;
}

static DWORD WINAPI ws17_taskschd_sd_thread(LPVOID unused)
{
    (void)unused;
    HRESULT ci = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    ITaskService *svc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void **)&svc);
    CHECK(SUCCEEDED(hr) && svc, "taskschd_sd CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (svc) {
        VARIANT vn;
        VariantInit(&vn);
        hr = ITaskService_Connect(svc, vn, vn, vn, vn);
        CHECK(SUCCEEDED(hr), "taskschd_sd Connect hr=0x%08lx", (unsigned long)hr);
        ITaskFolder *root = NULL;
        BSTR bslash = SysAllocString(L"\\");
        hr = ITaskService_GetFolder(svc, bslash, &root);
        SysFreeString(bslash);
        CHECK(SUCCEEDED(hr) && root, "taskschd_sd GetFolder hr=0x%08lx", (unsigned long)hr);
        if (root) {
            BSTR bname = SysAllocString(L"\\WS17ExistingTask");
            IRegisteredTask *rt = NULL;
            hr = ITaskFolder_GetTask(root, bname, &rt);
            SysFreeString(bname);
            CHECK(SUCCEEDED(hr) && rt, "taskschd_sd GetTask hr=0x%08lx", (unsigned long)hr);
            if (rt) {
                BSTR bsd = SysAllocString(L"D:(A;;FA;;;WD)");
                DWORD t0 = GetTickCount();
                hr = IRegisteredTask_SetSecurityDescriptor(rt, bsd, 0);
                DWORD dt = GetTickCount() - t0;
                SysFreeString(bsd);
                IRegisteredTask_Release(rt);
                CHECK(FAILED(hr) && dt >= 700 && dt <= 3500,
                      "taskschd SetSecurityDescriptor hr=0x%08lx dt=%lu", (unsigned long)hr, dt);
            }
            ITaskFolder_Release(root);
        }
        ITaskService_Release(svc);
    }
    if (SUCCEEDED(ci)) CoUninitialize();
    return 0;
}

static DWORD WINAPI ws17_webauthn_thread(LPVOID unused)
{
    (void)unused;
    HMODULE mod = LoadLibraryA("webauthn.dll");
    CHECK(mod != NULL, "LoadLibraryA(webauthn.dll)");
    if (!mod) return 0;
    fn_WebAuthNGetPlatformCredentialList pGetList =
        (fn_WebAuthNGetPlatformCredentialList)GetProcAddress(mod, "WebAuthNGetPlatformCredentialList");
    fn_WebAuthNFreePlatformCredentialList pFreeList =
        (fn_WebAuthNFreePlatformCredentialList)GetProcAddress(mod, "WebAuthNFreePlatformCredentialList");
    CHECK(pGetList != NULL, "WebAuthNGetPlatformCredentialList");
    if (pGetList) {
        WA_GET_CREDS_OPTS_ opts = { 1, NULL, FALSE };
        void *list = NULL;
        DWORD t0 = GetTickCount();
        HRESULT hr = pGetList(&opts, &list);
        DWORD dt = GetTickCount() - t0;
        if (list && pFreeList) pFreeList(list);
        CHECK(FAILED(hr) && dt >= 700 && dt <= 3500, "webauthn GetPlatformCredentialList hr=0x%08lx dt=%lu",
              (unsigned long)hr, dt);
    }
    FreeLibrary(mod);
    return 0;
}

static DWORD WINAPI ws17_ras_thread(LPVOID param)
{
    const WCHAR *pbk = (const WCHAR *)param;
    HMODULE mod = LoadLibraryA("rasapi32.dll");
    CHECK(mod != NULL, "LoadLibraryA(rasapi32.dll)");
    if (!mod) return 0;
    fn_RasSetEntryPropertiesW pSet = (fn_RasSetEntryPropertiesW)GetProcAddress(mod, "RasSetEntryPropertiesW");
    CHECK(pSet != NULL, "RasSetEntryPropertiesW");
    if (pSet) {
        RASENTRYW e;
        memset(&e, 0, sizeof e);
        e.dwSize = sizeof e;
        e.dwType = RASET_Vpn;
        lstrcpyW(e.szLocalPhoneNumber, L"127.0.0.1");
        lstrcpyW(e.szDeviceType, L"vpn");
        lstrcpyW(e.szDeviceName, L"WAN Miniport (PPTP)");
        DWORD t0 = GetTickCount();
        DWORD r = pSet(pbk, L"WS17Entry", &e, sizeof e, NULL, 0);
        DWORD dt = GetTickCount() - t0;
        CHECK(r == ERROR_CANNOT_OPEN_PHONEBOOK && dt >= 700 && dt <= 3500,
              "ras RasSetEntryPropertiesW r=%lu dt=%lu", r, dt);
    }
    FreeLibrary(mod);
    return 0;
}

static int run_ws17(const char *pbk_utf8)
{
    WCHAR pbk[MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, pbk_utf8, -1, pbk, MAX_PATH);
    HANDLE th[7];
    th[0] = CreateThread(NULL, 0, ws17_credman_thread, NULL, 0, NULL);
    th[1] = CreateThread(NULL, 0, ws17_credman_enum_thread, NULL, 0, NULL);
    th[2] = CreateThread(NULL, 0, ws17_eventlog_thread, NULL, 0, NULL);
    th[3] = CreateThread(NULL, 0, ws17_taskschd_thread, NULL, 0, NULL);
    th[4] = CreateThread(NULL, 0, ws17_taskschd_sd_thread, NULL, 0, NULL);
    th[5] = CreateThread(NULL, 0, ws17_webauthn_thread, NULL, 0, NULL);
    th[6] = CreateThread(NULL, 0, ws17_ras_thread, pbk, 0, NULL);
    DWORD w = WaitForMultipleObjects(7, th, TRUE, 3800);
    CHECK(w == WAIT_OBJECT_0, "ws17 threads wait=%lu", w);
    for (int i = 0; i < 7; i++) CloseHandle(th[i]);
    if (!g_fails) printf("TEST_HEAP_LOCKS_UNIFY_1440 ws17 OK\n");
    return g_fails ? 1 : 0;
}

/* ---- LPF-9: gated condvar wakeups (kernel32_heap mem_idle + marshal table_cv) ---- */

static HGLOBAL g_handles[4];
static volatile LONG g_stop_heap = 0;

static DWORD WINAPI heap_realloc_worker(LPVOID arg)
{
    int idx = (int)(INT_PTR)arg;
    HGLOBAL h = g_handles[idx];
    for (int i = 0; i < 300; i++) {
        SIZE_T sz = (i & 1) ? 4096u : 32u;
        HGLOBAL r = GlobalReAlloc(h, sz, GMEM_MOVEABLE | GMEM_ZEROINIT);
        CHECK(r != NULL, "GlobalReAlloc idx=%d i=%d sz=%u gle=%lu", idx, i, (unsigned)sz, GetLastError());
    }
    return 0;
}

static DWORD WINAPI heap_lock_worker(LPVOID arg)
{
    int idx = (int)(INT_PTR)arg;
    HGLOBAL h = g_handles[idx];
    while (!InterlockedCompareExchange(&g_stop_heap, 0, 0)) {
        void *p = GlobalLock(h);
        if (p) {
            SIZE_T sz = GlobalSize(h);
            CHECK(sz == 32u || sz == 4096u, "GlobalSize idx=%d sz=%u gle=%lu", idx, (unsigned)sz, GetLastError());
            GlobalUnlock(h);
        }
    }
    return 0;
}

typedef struct {
    const IUnknownVtbl *lpVtbl;
    volatile LONG refs;
} SimpleUnk;

static HRESULT WINAPI su_qi(IUnknown *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown)) {
        self->lpVtbl->AddRef(self);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI su_addref(IUnknown *self)
{
    return (ULONG)InterlockedIncrement(&((SimpleUnk *)self)->refs);
}
static ULONG WINAPI su_release(IUnknown *self)
{
    LONG r = InterlockedDecrement(&((SimpleUnk *)self)->refs);
    if (r == 0) HeapFree(GetProcessHeap(), 0, self);
    return (ULONG)r;
}
static const IUnknownVtbl g_su_vtbl = { su_qi, su_addref, su_release };

typedef struct {
    IStream *stm;
    HANDLE ready;
} MarshalArg;

static DWORD WINAPI marshal_mta_worker(LPVOID p)
{
    MarshalArg *a = (MarshalArg *)p;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IUnknown *proxy = NULL;
    HRESULT hr = CoGetInterfaceAndReleaseStream(a->stm, &IID_IUnknown, (void **)&proxy);
    SetEvent(a->ready);
    if (SUCCEEDED(hr) && proxy) {
        for (int i = 0; i < 40; i++) {
            IUnknown *q = NULL;
            if (SUCCEEDED(proxy->lpVtbl->QueryInterface(proxy, &IID_IUnknown, (void **)&q)) && q)
                q->lpVtbl->Release(q);
        }
        proxy->lpVtbl->Release(proxy);
    } else {
        CHECK(SUCCEEDED(hr) && proxy != NULL, "CoGetInterfaceAndReleaseStream hr=%#lx proxy=%p", (unsigned long)hr, proxy);
    }
    CoUninitialize();
    return 0;
}

static int run_lpf9(void)
{
    /* 1. Uncontended + contended GlobalReAlloc/GlobalLock across mem_idle */
    for (int i = 0; i < 4; i++) {
        g_handles[i] = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 32);
        CHECK(g_handles[i] != NULL, "GlobalAlloc %d", i);
    }
    /* Zero-waiter fast loop */
    for (int i = 0; i < 200; i++) {
        HGLOBAL r = GlobalReAlloc(g_handles[0], (i & 1) ? 32 : 2048, GMEM_MOVEABLE);
        CHECK(r == g_handles[0], "zero-waiter GlobalReAlloc");
    }
    /* Contended loop hitting mem_from_handle_idle -> mem_idle_waiters > 0 -> wake */
    g_stop_heap = 0;
    HANDLE rw[4], lw[4];
    for (int i = 0; i < 4; i++) {
        rw[i] = CreateThread(NULL, 0, heap_realloc_worker, (LPVOID)(INT_PTR)i, 0, NULL);
        lw[i] = CreateThread(NULL, 0, heap_lock_worker, (LPVOID)(INT_PTR)i, 0, NULL);
    }
    CHECK(WaitForMultipleObjects(4, rw, TRUE, 3000) == WAIT_OBJECT_0, "heap_realloc_worker timeout");
    InterlockedExchange(&g_stop_heap, 1);
    CHECK(WaitForMultipleObjects(4, lw, TRUE, 3000) == WAIT_OBJECT_0, "heap_lock_worker timeout");
    for (int i = 0; i < 4; i++) {
        CloseHandle(rw[i]);
        CloseHandle(lw[i]);
        CHECK(GlobalFree(g_handles[i]) == NULL, "GlobalFree %d", i);
    }

    /* 2. COM marshal cross-apartment unpin + disconnect (table_cv) */
    HRESULT ci = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(ci), "CoInitializeEx STA");
    for (int round = 0; round < 12; round++) {
        SimpleUnk *obj = (SimpleUnk *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *obj);
        obj->lpVtbl = &g_su_vtbl;
        obj->refs = 1;
        IStream *stm = NULL;
        HRESULT hr = CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, (IUnknown *)obj, &stm);
        CHECK(SUCCEEDED(hr) && stm, "CoMarshalInterThreadInterfaceInStream hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && stm) {
            MarshalArg ma = { stm, CreateEventW(NULL, TRUE, FALSE, NULL) };
            HANDLE wt = CreateThread(NULL, 0, marshal_mta_worker, &ma, 0, NULL);
            while (WaitForSingleObject(ma.ready, 10) == WAIT_TIMEOUT) {
                MSG msg;
                while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
            }
            /* Trigger CoDisconnectObject while MTA thread may still be pinning/calling the stub */
            CoDisconnectObject((IUnknown *)obj, 0);
            while (WaitForSingleObject(wt, 10) == WAIT_TIMEOUT) {
                MSG msg;
                while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
            }
            CloseHandle(wt);
            CloseHandle(ma.ready);
        }
        obj->lpVtbl->Release((IUnknown *)obj);
    }
    CoUninitialize();

    if (!g_fails) printf("TEST_HEAP_LOCKS_UNIFY_1440 lpf9 OK\n");
    return g_fails ? 1 : 0;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "ws17-prep")) return run_ws17_prep();
    if (argc >= 3 && !strcmp(argv[1], "ws17")) return run_ws17(argv[2]);
    if (argc >= 2 && !strcmp(argv[1], "lpf9")) return run_lpf9();
    printf("usage: %s ws17 <pbk> | lpf9\n", argv[0]);
    return 2;
}
