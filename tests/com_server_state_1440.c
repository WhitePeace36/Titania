/* com_server_state_1440: what makes a process an RPC server for RpcMgmtSetServerStackSize (one fresh process per state),
 * which objects CoAllowSetForegroundWindow takes, COWAIT_DISPATCH_WINDOW_MESSAGES.
 * Windows 11 10.0.26100: run16/p5_sweep169 rpc2.* and com.*, run17/p16_sweep206 rpc755.*, run18/p19_sweep229 rpc2.*, run16/p4_sweep166 small.CoAllowSetForegroundWindow.*;
 * INFERRED marks what is not recorded there. */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <rpc.h>
#include <stdio.h>
#include <stdlib.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL [%s:%d]: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define PROC(t, dll, name) ((t)(void *)GetProcAddress(LoadLibraryA(dll), name))

static HRESULT WINAPI u_qi(IUnknown *t, REFIID i, void **o) { if (IsEqualIID(i, &IID_IUnknown)) { *o = t; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI u_ref(IUnknown *t) { (void)t; return 2; }
static IUnknownVtbl u_vtbl = { u_qi, u_ref, u_ref };
static IUnknown obj = { &u_vtbl };

/* a class of the program */
static IUnknown mine = { &u_vtbl };
static HRESULT WINAPI f_qi(IClassFactory *t, REFIID i, void **o) { (void)i; *o = t; return S_OK; }
static ULONG WINAPI f_ref(IClassFactory *t) { (void)t; return 2; }
static HRESULT WINAPI f_make(IClassFactory *t, IUnknown *outer, REFIID i, void **o) { (void)t; (void)outer; return u_qi(&mine, i, o); }
static HRESULT WINAPI f_lock(IClassFactory *t, BOOL l) { (void)t; (void)l; return S_OK; }
static IClassFactoryVtbl f_vtbl = { f_qi, f_ref, f_ref, f_make, f_lock };
static IClassFactory factory = { &f_vtbl };

typedef LONG (WINAPI *init_t)(DWORD *, HINSTANCE, void *, const WCHAR *, DWORD *, DWORD *, void *);
static LONG tapi(const char *fn, int shut)
{
    DWORD app = 0, devs = 0, ver = 0x00020000, par[10] = { sizeof par, 0, 0, 2 /* LINEINITIALIZEEXOPTION_USEEVENT */ };
    init_t init = PROC(init_t, "tapi32.dll", fn);
    LONG r = init ? init(&app, GetModuleHandleW(NULL), NULL, L"own5", &devs, &ver, par) : -1;
    return !r && shut ? PROC(LONG (WINAPI *)(DWORD), "tapi32.dll", "lineShutdown")(app) : r;
}
static LONG run_state(int n)
{
    static const GUID id = { 0x14401440, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 9 } };
    static const RPC_SYNTAX_IDENTIFIER ndr = { { 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } }, { 2, 0 } };
    RPC_SERVER_INTERFACE itf;
    IStream *st = NULL;
    WSADATA wd;
    DWORD cb = 0, c = 0;
    memset(&itf, 0, sizeof itf);
    itf.Length = sizeof itf; itf.InterfaceId.SyntaxGUID = id; itf.InterfaceId.SyntaxVersion.MajorVersion = 1; itf.TransferSyntax = ndr;
    switch (n) {
    case 0: return 0;
    case 1: return RpcServerRegisterIf(&itf, NULL, NULL);
    case 2: return RpcServerUseProtseqW((RPC_WSTR)L"ncalrpc", 10, NULL);
    case 3: return RpcServerUseProtseqEpW((RPC_WSTR)L"ncalrpc", 10, (RPC_WSTR)L"a\\b/c", NULL);
    case 4: return RpcServerUseProtseqIfW((RPC_WSTR)L"ncalrpc", 10, &itf, NULL);
    case 5: return tapi("lineInitializeExW", 0);
    case 6: return tapi("lineInitializeExW", 1);
    case 7: return tapi("phoneInitializeExW", 0);
    case 8: return (LONG)PROC(DWORD (WINAPI *)(void *, DWORD *, DWORD *), "rasapi32.dll", "RasEnumDevicesW")(NULL, &cb, &c);
    case 9: return CoInitializeEx(NULL, COINIT_MULTITHREADED);
    case 10: CoInitializeEx(NULL, COINIT_MULTITHREADED); CreateStreamOnHGlobal(NULL, TRUE, &st);
        return CoMarshalInterface(st, &IID_IUnknown, &obj, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL);
    case 11: CoInitializeEx(NULL, COINIT_APARTMENTTHREADED); return CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, &obj, &st);
    case 12: CoInitializeEx(NULL, COINIT_MULTITHREADED); return CoRegisterClassObject(&id, &obj, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &c);
    case 13: return WSAStartup(0x202, &wd);
    case 14: { ADDRINFOW *ai = NULL; WSAStartup(0x202, &wd); return GetAddrInfoW(L"localhost", NULL, NULL, &ai); }
    /* sweep206 rpc755.line_755.after.*: the calls of wave_1158 */
    case 15: { char b[5][65], *p = b[0]; memset(b, ' ', sizeof b); PROC(DWORD (WINAPI *)(DWORD, DWORD), "pdh.dll", "PdhVbCreateCounterPathList")(400, 0);
        PROC(DWORD (WINAPI *)(DWORD, char *, DWORD), "pdh.dll", "PdhVbGetCounterPathFromList")(1, p, 64); memset(b, ' ', sizeof b);
        PROC(LONG (WINAPI *)(const char *, char *, char *, char *, char *, char *, DWORD), "pdh.dll", "PdhVbGetCounterPathElements")("invalid", p, b[1], b[2], b[3], b[4], 64);
        return 0; }
    case 16: { ULONG_PTR in = 0; LONG r = PROC(LONG (WINAPI *)(ULONG_PTR *, const WCHAR *), "esent.dll", "JetCreateInstanceW")(&in, L"own5");
        if (!r) r = PROC(LONG (WINAPI *)(ULONG_PTR *), "esent.dll", "JetInit")(&in);
        if (!r) r = PROC(LONG (WINAPI *)(ULONG_PTR), "esent.dll", "JetTerm")(in);
        return r; }
    case 17: return !PROC(BOOL (WINAPI *)(HANDLE, const char *, BOOL), "dbghelp.dll", "SymInitialize")(GetCurrentProcess(), NULL, FALSE);
    /* sweep229 rpc2.*: one call each */
    case 18: { char b[256]; return PROC(DWORD (WINAPI *)(DWORD, char *, DWORD), "pdh.dll", "PdhVbGetCounterPathFromList")(1, b, 256); }
    case 19: { char b[5][65];
        memset(b, 0, sizeof b);
        return PROC(LONG (WINAPI *)(const char *, char *, char *, char *, char *, char *, DWORD), "pdh.dll", "PdhVbGetCounterPathElements")("\\Processor(_Total)\\% Processor Time", b[0], b[1], b[2], b[3], b[4], 64); }
    case 20: case 21: { HANDLE q = NULL, k; LONG r = PROC(LONG (WINAPI *)(const WCHAR *, DWORD_PTR, HANDLE *), "pdh.dll", "PdhOpenQueryW")(NULL, 0, &q);
        if (n == 21 && !r) r = PROC(LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD_PTR, HANDLE *), "pdh.dll", "PdhAddEnglishCounterW")(q, L"\\Processor(_Total)\\% Processor Time", 0, &k);
        if (n == 21 && !r) r = PROC(LONG (WINAPI *)(HANDLE), "pdh.dll", "PdhCollectQueryData")(q);
        return r; }
    case 22: return PROC(LONG (WINAPI *)(const WCHAR *, const WCHAR *, WCHAR *, DWORD *, DWORD, BOOL), "pdh.dll", "PdhEnumObjectsW")(NULL, NULL, NULL, &c, 400 /* PERF_DETAIL_WIZARD */, FALSE);
    case 23: { WCHAR p[4000]; struct { DWORD flags; HWND owner; WCHAR *source, *path; DWORD cch; void *back; DWORD_PTR arg; LONG status; DWORD detail; WCHAR *title; } d;
        memset(&d, 0, sizeof d); d.flags = 2 /* bSingleCounterPerDialog */; d.path = p; d.cch = 4000; d.detail = 400;
        return PROC(LONG (WINAPI *)(void *), "pdh.dll", "PdhBrowseCountersW")(&d); }
    case 24: { ULONG_PTR in = 0; return PROC(LONG (WINAPI *)(ULONG_PTR *, const WCHAR *), "esent.dll", "JetCreateInstanceW")(&in, L"inst293"); }
    case 25: { ULONG_PTR in = 0; return PROC(LONG (WINAPI *)(ULONG_PTR *), "esent.dll", "JetInit")(&in); }
    }
    return -1;
}
static const struct { const char *row; LONG call, size; } states[] = {
    { "nothing", 0, 0 }, { "RpcServerRegisterIf", 0, 0 }, { "UseProtseqW_ncalrpc", 0, 1764 }, { "UseProtseqEpW_ncalrpc_bad_endpoint", 1706, 0 },
    { "UseProtseqIfW_no_endpoint", 1703, 0 }, { "lineInitializeExW", 0, 1764 }, { "lineInitializeExW_and_lineShutdown", 0, 1764 },
    { "phoneInitializeExW", 0, 1764 }, { "RasEnumDevicesW", 603, 1764 }, { "CoInitialize_MTA", 0, 0 }, { "CoMarshalInterface_MTA", 0, 1764 },
    { "CoMarshalInterThreadInterfaceInStream_STA", 0, 1764 }, { "CoRegisterClassObject_LOCAL_SERVER", 0, 1764 }, { "WSAStartup", 0, 0 }, { "GetAddrInfoW", 0, 1764 },
    { "its_pdh_calls", 0, 1764 }, { "its_esent_calls", 0, 1764 }, { "its_dbghelp_calls", 0, 0 },
    { "PdhVbGetCounterPathFromList", 0, 0 }, { "PdhVbGetCounterPathElements.zeroed_buffers", (LONG)0xC0000BBD, 0 }, { "PdhOpenQueryW", 0, 0 }, { "PdhOpenQueryW_AddEnglishCounterW_CollectQueryData", 0, 1764 },
    { "PdhEnumObjectsW", (LONG)0x800007D2, 1764 }, { "PdhBrowseCountersW", (LONG)0x800007D9, 1764 }, { "JetCreateInstanceW", 0, 0 /* 1764 in 1 of 6 rounds there */ },
    { "JetInit.instance_0", 0, 1764 },
};
static int child(int n)
{
    static const ULONG v[] = { 0x10000, 0x40000, 0, 0x20000, 0x80000 };   /* the first two as recorded there; sweep165: the value does not matter */
    LONG r = run_state(n);
    CHECK(r == states[n].call, "%s: %ld", states[n].row, r);
    for (int i = 0; i < 5; i++) {
        LONG a = RpcMgmtSetServerStackSize(v[i]);
        CHECK(a == states[n].size, "rpc2.RpcMgmtSetServerStackSize.after_%s: %#lx gives %ld", states[n].row, v[i], a);
    }
    return fails;
}

static HRESULT allow(const WCHAR *clsid, DWORD ctx)
{
    CLSID c;
    IUnknown *u = NULL;
    CLSIDFromString(clsid, &c);
    HRESULT hr = CoCreateInstance(&c, NULL, ctx, &IID_IUnknown, (void **)&u);
    CHECK(hr == S_OK && u, "%ls, context %#lx: %#lx", clsid, ctx, hr);
    if (!u) return hr;
    hr = CoAllowSetForegroundWindow(u, NULL);
    IUnknown_Release(u);
    return hr;
}
/* What Windows gives depends on the machine, so either whole answer is right: the recorded refusal without an object, or an
 * object that is a proxy (to Explorer, or to the elevated server) */
static void refused_or_proxy(const char *what, HRESULT hr, IUnknown *u, HRESULT refusal)
{
    CHECK(hr == refusal ? !u : hr == S_OK && u && u != (IUnknown *)1, "%s: %#lx with %p", what, hr, (void *)u);
    if (hr != S_OK || !u || u == (IUnknown *)1) return;
    hr = CoAllowSetForegroundWindow(u, NULL);
    CHECK(hr == S_OK, "%s: CoAllowSetForegroundWindow gives %#lx", what, hr);
    IUnknown_Release(u);
}
static void test_allow(void)
{
#define LNK L"{00021401-0000-0000-C000-000000000046}"
#define AAM L"{45BA127D-10A8-46EA-8AB7-56EA9078943C}"
    IUnknown *u = NULL;
    /* recorded */
    CHECK(allow(AAM, CLSCTX_ALL) == E_NOINTERFACE, "ApplicationActivationManager in this process");
    CHECK(allow(LNK, CLSCTX_ALL) == E_NOINTERFACE, "ShellLink");
    CHECK(CoGetStandardMarshal(&IID_IUnknown, &obj, MSHCTX_LOCAL, NULL, 0, (IMarshal **)&u) == S_OK && u, "CoGetStandardMarshal");
    if (u) { CHECK(CoAllowSetForegroundWindow(u, NULL) == E_INVALIDARG, "marshaler_of_the_standard"); IUnknown_Release(u); }
    /* recorded: sweep183 q1440.front.*; servers of their own on Windows, and a service's proxy is refused */
    CHECK(allow(AAM, CLSCTX_LOCAL_SERVER) == S_OK, "ApplicationActivationManager, local server only");
    CHECK(allow(L"{0002DF01-0000-0000-C000-000000000046}", CLSCTX_ALL) == S_OK, "InternetExplorer");
    CHECK(allow(L"{4991D34B-80A1-4291-83B6-3328366B9097}", CLSCTX_ALL) == E_INVALIDARG, "BackgroundCopyManager");
    CHECK(allow(L"{B6C292BC-7C88-41EE-8B54-8EC92617E599}", CLSCTX_ALL) == E_INVALIDARG, "WiaDevMgr2");
    CHECK(allow(L"{8856F961-340A-11D0-A96B-00C04FD705A2}", CLSCTX_ALL) == E_NOINTERFACE, "the WebBrowser control is in this process");
    /* sweep183 q1440.front.ShellBrowserWindow.ALL.STA: 80004005 on the runner */
    CLSID sbw;
    HRESULT hr;
    CLSIDFromString(L"{C08AFD90-F2A1-11D1-8455-00A0C91F3880}", &sbw);
    u = (IUnknown *)1;
    hr = CoCreateInstance(&sbw, NULL, CLSCTX_ALL, &IID_IUnknown, (void **)&u);
    refused_or_proxy("ShellBrowserWindow", hr, u, E_FAIL);
    /* INFERRED: as WiaDevMgr2 */
    CHECK(allow(L"{A1F4E726-8CF1-11D1-BF92-0060081ED811}", CLSCTX_ALL) == E_INVALIDARG, "WiaDevMgr");
    u = NULL;
    CHECK(CoGetObject(L"new:" LNK, NULL, &IID_IUnknown, (void **)&u) == S_OK && u && CoAllowSetForegroundWindow(u, NULL) == E_NOINTERFACE, "new: without elevation");
    if (u) IUnknown_Release(u);
    /* sweep183 q1440.front.moniker_Elevation_Administrator.ShellLink: 80080017 (CO_E_ELEVATION_DISABLED) on the runner */
    u = (IUnknown *)1;
    hr = CoGetObject(L"Elevation:Administrator!new:" LNK, NULL, &IID_IUnknown, (void **)&u);
    refused_or_proxy("the elevation moniker", hr, u, (HRESULT)0x80080017);
    static const GUID own = { 0x14401440, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 10 } };
#define OWN L"{14401440-1111-2222-0102-03040506070A}"
    DWORD cookie = 0;
    CHECK(CoRegisterClassObject(&own, (IUnknown *)&factory, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie) == S_OK, "CoRegisterClassObject");
    CHECK(CoGetObject(L"new:" OWN, NULL, &IID_IUnknown, (void **)&u) == S_OK && u == &mine && CoAllowSetForegroundWindow(u, NULL) == E_NOINTERFACE, "new: a class of the program");
    CHECK(CoGetObject(L"Elevation:Administrator!new:" OWN, NULL, &IID_IUnknown, (void **)&u) == S_OK && u == &mine && CoAllowSetForegroundWindow(u, NULL) == S_OK,
          "the elevation moniker with a class of the program");
    CoRevokeClassObject(cookie);
}
static void test_cowait(void)
{
    HANDLE e = CreateEventW(NULL, FALSE, FALSE, NULL);
    DWORD ix = 99, t = GetTickCount();
    MSG m;
    PostThreadMessageW(GetCurrentThreadId(), WM_USER + 1, 0, 0);
    PostQuitMessage(44);
    HRESULT hr = CoWaitForMultipleHandles(0x10 /* COWAIT_DISPATCH_WINDOW_MESSAGES */, 5000, 1, &e, &ix);
    CHECK(hr == (HRESULT)0x80004021 && ix == 99 && GetTickCount() - t < 4000, "com.CoWaitForMultipleHandles.DISPATCH_WINDOW_MESSAGES: %#lx, index %lu", hr, ix);
    CHECK(PeekMessageW(&m, NULL, WM_USER + 1, WM_USER + 1, PM_REMOVE), "WM_USER + 1 is left");
    CHECK(PeekMessageW(&m, NULL, 0, 0, PM_REMOVE) && m.message == WM_QUIT && m.wParam == 44, "WM_QUIT is left");
    CloseHandle(e);
}

int main(int argc, char **argv)
{
    if (argc > 1 && argv[1][0] != '-') return child(atoi(argv[1]));
    int n = sizeof states / sizeof *states, half = argc > 1 ? atoi(argv[1]) : 0;   /* -1 and -2: half of the test each, for its run time */
    char exe[MAX_PATH], cmd[MAX_PATH + 16];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    for (int i = half == -2 ? n / 2 : 0; i < (half == -1 ? n / 2 : n); i++) {
        STARTUPINFOA si = { sizeof si };
        PROCESS_INFORMATION pi;
        DWORD rc = 99;
        snprintf(cmd, sizeof cmd, "\"%s\" %d", exe, i);
        CHECK(CreateProcessA(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "CreateProcess %lu", GetLastError());
        WaitForSingleObject(pi.hProcess, 20000);
        GetExitCodeProcess(pi.hProcess, &rc);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        CHECK(rc == 0, "state %s: exit code %lu", states[i].row, rc);
    }
    if (half != -1) {
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        test_allow();
        test_cowait();
        CoUninitialize();
    }
    if (fails) { printf("COM_SERVER_STATE_1440 FAILED (%d)\n", fails); return 1; }
    printf("COM_SERVER_STATE_1440 OK\n");
    return 0;
}
