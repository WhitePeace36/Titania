/* Wave 1429: Win11 10.0.26100 Wine conformance burn-down regression test for
 * localspl (localmon), oleacc, ddraw, and wldap32. */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleacc.h>
#include <servprov.h>
#include <commctrl.h>
#include <winspool.h>
#include <winldap.h>
#include <ddraw.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- localspl / localmon ---- */
typedef struct {
    BOOL (WINAPI *pfnEnumPorts)(LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
    BOOL (WINAPI *pfnOpenPort)(LPWSTR, PHANDLE);
    BOOL (WINAPI *pfnOpenPortEx)(LPWSTR, LPWSTR, PHANDLE, void *);
    BOOL (WINAPI *pfnStartDocPort)(HANDLE, LPWSTR, DWORD, DWORD, LPBYTE);
    BOOL (WINAPI *pfnWritePort)(HANDLE, LPBYTE, DWORD, LPDWORD);
    BOOL (WINAPI *pfnReadPort)(HANDLE, LPBYTE, DWORD, LPDWORD);
    BOOL (WINAPI *pfnEndDocPort)(HANDLE);
    BOOL (WINAPI *pfnClosePort)(HANDLE);
    BOOL (WINAPI *pfnAddPort)(LPWSTR, HWND, LPWSTR);
    BOOL (WINAPI *pfnAddPortEx)(LPWSTR, DWORD, LPBYTE, LPWSTR);
    BOOL (WINAPI *pfnConfigurePort)(LPWSTR, HWND, LPWSTR);
    BOOL (WINAPI *pfnDeletePort)(LPWSTR, HWND, LPWSTR);
    BOOL (WINAPI *pfnGetPrinterDataFromPort)(HANDLE, DWORD, LPWSTR, LPWSTR, DWORD, LPWSTR, DWORD, LPDWORD);
    BOOL (WINAPI *pfnSetPortTimeOuts)(HANDLE, void *, DWORD);
    BOOL (WINAPI *pfnXcvOpenPort)(LPCWSTR, ACCESS_MASK, PHANDLE);
    DWORD (WINAPI *pfnXcvDataPort)(HANDLE, LPCWSTR, PBYTE, DWORD, PBYTE, DWORD, PDWORD);
    BOOL (WINAPI *pfnXcvClosePort)(HANDLE);
} LMON_VTBL;

typedef struct {
    DWORD dwMonitorSize;
    LMON_VTBL Monitor;
} LMON_EX;

typedef struct {
    LMON_EX *pm;
    PVOID volatile hp;
    LONG volatile stop;
    LONG writes_ok;
    LONG writes_bad_err;
} LmonStressCtx;

static DWORD WINAPI lmon_writer_thread(LPVOID param)
{
    LmonStressCtx *c = (LmonStressCtx *)param;
    BYTE payload[32];
    memset(payload, 'A', sizeof(payload));
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        HANDLE h = (HANDLE)InterlockedCompareExchangePointer(&c->hp, NULL, NULL);
        if (!h) { Sleep(0); continue; }
        DWORD wr = 0;
        SetLastError(0);
        if (c->pm->Monitor.pfnWritePort(h, payload, sizeof(payload), &wr)) {
            if (wr == sizeof(payload)) InterlockedIncrement(&c->writes_ok);
            else InterlockedIncrement(&c->writes_bad_err);
        } else {
            DWORD gle = GetLastError();
            if (gle != ERROR_INVALID_HANDLE) InterlockedIncrement(&c->writes_bad_err);
        }
    }
    return 0;
}

static void test_localspl(void)
{
    HMODULE hm = LoadLibraryW(L"localspl.dll");
    CHECK(hm != NULL, "LoadLibrary(localspl.dll) failed (%lu)", GetLastError());
    if (!hm) return;

    LMON_EX *(WINAPI *pInit)(LPWSTR) = (void *)GetProcAddress(hm, "InitializePrintMonitor");
    CHECK(pInit != NULL, "InitializePrintMonitor missing");
    if (!pInit) { FreeLibrary(hm); return; }

    LMON_EX *pm = pInit((LPWSTR)L"Local Port");
    CHECK(pm != NULL && pm->dwMonitorSize == sizeof(LMON_VTBL), "bad MONITOREX");
    if (!pm) { FreeLibrary(hm); return; }

    /* 1. EnumPorts ignores bogus server name for level 1 and 2 */
    for (DWORD lv = 1; lv <= 2; lv++) {
        DWORD need = 0, ret = 0;
        pm->Monitor.pfnEnumPorts(NULL, lv, NULL, 0, &need, &ret);
        CHECK(need > 0, "EnumPorts lv=%lu need=0", lv);
        BYTE *buf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, need + 16);
        BOOL ok = pm->Monitor.pfnEnumPorts((LPWSTR)L"\\\\no_such_server_1429", lv, buf, need + 16, &need, &ret);
        CHECK(ok && ret > 0, "EnumPorts lv=%lu bogus server failed (%lu)", lv, GetLastError());
        HeapFree(GetProcessHeap(), 0, buf);
    }

    /* 2. OpenPort rejects unknown names without clobbering LastError */
    HANDLE hp = (HANDLE)(ULONG_PTR)0xdeadbeef;
    SetLastError(0x14290001u);
    CHECK(!pm->Monitor.pfnOpenPort((LPWSTR)L"no_such_port_1429", &hp), "OpenPort bogus succeeded");
    CHECK(GetLastError() == 0x14290001u, "OpenPort bogus clobbered GLE=%#lx", GetLastError());

    SetLastError(0x14290002u);
    CHECK(!pm->Monitor.pfnOpenPort((LPWSTR)L"FILE", &hp), "OpenPort FILE (no colon) succeeded");
    CHECK(GetLastError() == 0x14290002u, "OpenPort FILE clobbered GLE=%#lx", GetLastError());

    /* 3. FILE: port lifecycle: WritePort before StartDocPort fails, invalid DOC_INFO fails, real file write works */
    CHECK(pm->Monitor.pfnOpenPort((LPWSTR)L"FILE:", &hp), "OpenPort(FILE:) failed (%lu)", GetLastError());
    DWORD wr = 0;
    SetLastError(0xdeadbeef);
    CHECK(!pm->Monitor.pfnWritePort(hp, (BYTE *)"test", 4, &wr) && GetLastError() == ERROR_INVALID_HANDLE,
          "WritePort before StartDocPort GLE=%lu", GetLastError());

    SetLastError(0xdeadbeef);
    CHECK(!pm->Monitor.pfnStartDocPort(hp, (LPWSTR)L"prn", 1, 1, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "StartDocPort(NULL) GLE=%lu", GetLastError());

    DOC_INFO_1W di = { 0 };
    SetLastError(0xdeadbeef);
    CHECK(!pm->Monitor.pfnStartDocPort(hp, (LPWSTR)L"prn", 1, 1, (BYTE *)&di) && GetLastError() == ERROR_INVALID_PARAMETER,
          "StartDocPort(empty output) GLE=%lu", GetLastError());

    WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    GetTempFileNameW(tdir, L"w14", 0, tfile);
    di.pOutputFile = tfile;
    CHECK(pm->Monitor.pfnStartDocPort(hp, (LPWSTR)L"prn", 1, 1, (BYTE *)&di), "StartDocPort failed (%lu)", GetLastError());
    CHECK(pm->Monitor.pfnStartDocPort(hp, (LPWSTR)L"prn", 1, 1, (BYTE *)&di), "2nd StartDocPort failed (%lu)", GetLastError());
    CHECK(pm->Monitor.pfnWritePort(hp, (BYTE *)"w1429", 5, &wr) && wr == 5, "WritePort failed wr=%lu", wr);
    CHECK(pm->Monitor.pfnEndDocPort(hp), "EndDocPort failed");
    CHECK(pm->Monitor.pfnEndDocPort(hp), "2nd EndDocPort failed");
    CHECK(pm->Monitor.pfnClosePort(hp), "ClosePort failed");

    HANDLE hf = CreateFileW(tfile, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW output failed");
    if (hf != INVALID_HANDLE_VALUE) {
        char rbuf[16] = { 0 };
        DWORD rd = 0;
        CHECK(ReadFile(hf, rbuf, sizeof(rbuf), &rd, NULL) && rd == 5 && memcmp(rbuf, "w1429", 5) == 0,
              "FILE: output mismatch rd=%lu", rd);
        CloseHandle(hf);
    }
    DeleteFileW(tfile);

    /* 4. XcvDataPort vs XcvDataW: MonitorUI, DeletePort, PortIsValid page-boundary & huge cbIn */
    HANDLE hx = NULL;
    CHECK(pm->Monitor.pfnXcvOpenPort(L"", SERVER_ACCESS_ADMINISTER, &hx) && hx != NULL, "XcvOpenPort failed");
    DWORD need = 0;
    WCHAR uibuf[64] = { 0 };
    DWORD r = pm->Monitor.pfnXcvDataPort(NULL, L"MonitorUI", NULL, 0, (BYTE *)uibuf, sizeof(uibuf), &need);
    CHECK(r == ERROR_SUCCESS && wcscmp(uibuf, L"localui.dll") == 0, "MonitorUI(NULL) r=%lu", r);
    /* XcvDataW (winspool) validates hXcv BEFORE MonitorUI, unlike localspl!XcvDataPort */
    DWORD xstatus = 0xdeadbeef;
    SetLastError(0xdeadbeef);
    BOOL xok = XcvDataW(NULL, L"MonitorUI", NULL, 0, (BYTE *)uibuf, sizeof(uibuf), &need, &xstatus);
    CHECK(!xok && GetLastError() == ERROR_INVALID_HANDLE, "XcvDataW(NULL, MonitorUI) ok=%d gle=%lu", xok, GetLastError());
    r = pm->Monitor.pfnXcvDataPort(hx, L"monitorui", NULL, 0, (BYTE *)uibuf, sizeof(uibuf), &need);
    CHECK(r == ERROR_INVALID_PARAMETER, "lowercase monitorui r=%lu", r);
    r = pm->Monitor.pfnXcvDataPort(hx, L"DeletePort", (BYTE *)L"no_such_port_1429",
                                   (DWORD)((wcslen(L"no_such_port_1429") + 1) * sizeof(WCHAR)), NULL, 0, &need);
    CHECK(r == ERROR_FILE_NOT_FOUND, "DeletePort nonexistent r=%lu", r);
    r = pm->Monitor.pfnXcvDataPort(hx, L"PortIsValid", (BYTE *)L"LPT1:", 0, NULL, 0, &need);
    CHECK(r == ERROR_SUCCESS, "PortIsValid cbIn=0 r=%lu", r);
    r = pm->Monitor.pfnXcvDataPort(hx, L"PortIsValid", (BYTE *)L"LPT1:", 1, NULL, 0, &need);
    CHECK(r == ERROR_SUCCESS, "PortIsValid cbIn=1 r=%lu", r);
    /* PortIsValid with string at end of page before PAGE_NOACCESS and huge cbInputData */
    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pg != NULL, "VirtualAlloc for PortIsValid page-boundary test failed");
    if (pg) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pg + 0x1000, 0x1000, PAGE_NOACCESS, &oldp), "VirtualProtect PAGE_NOACCESS");
        WCHAR *near_end = (WCHAR *)(pg + 0x1000 - 6 * sizeof(WCHAR));
        memcpy(near_end, L"LPT1:", 6 * sizeof(WCHAR));
        r = pm->Monitor.pfnXcvDataPort(hx, L"PortIsValid", (BYTE *)near_end, 0x100000u, NULL, 0, &need);
        CHECK(r == ERROR_SUCCESS, "XcvDataPort PortIsValid page-boundary huge cbIn r=%lu", r);
        xstatus = 0xdeadbeef;
        xok = XcvDataW(hx, L"PortIsValid", (BYTE *)near_end, 0x100000u, NULL, 0, &need, &xstatus);
        CHECK(xok && xstatus == ERROR_SUCCESS, "XcvDataW PortIsValid page-boundary huge cbIn ok=%d st=%lu", xok, xstatus);
        VirtualFree(pg, 0, MEM_RELEASE);
    }
    pm->Monitor.pfnXcvClosePort(hx);

    /* 5. Concurrent WritePort + EndDocPort / ClosePort stress without handle corruption */
    WCHAR tfile2[MAX_PATH];
    GetTempFileNameW(tdir, L"w14", 0, tfile2);
    DOC_INFO_1W di2 = { 0 };
    di2.pOutputFile = tfile2;

    HANDLE hp2 = NULL;
    CHECK(pm->Monitor.pfnOpenPort((LPWSTR)L"FILE:", &hp2) && hp2 != NULL, "stress OpenPort failed");
    if (hp2) {
        LmonStressCtx ctx = { pm, hp2, 0, 0, 0 };
        HANDLE th[2] = {
            CreateThread(NULL, 0, lmon_writer_thread, &ctx, 0, NULL),
            CreateThread(NULL, 0, lmon_writer_thread, &ctx, 0, NULL)
        };
        CHECK(th[0] != NULL && th[1] != NULL, "stress CreateThread failed");
        for (int i = 0; i < 48; i++) {
            CHECK(pm->Monitor.pfnStartDocPort(hp2, (LPWSTR)L"prn", 1, 1, (BYTE *)&di2), "stress StartDocPort %d", i);
            Sleep(0);
            CHECK(pm->Monitor.pfnEndDocPort(hp2), "stress EndDocPort %d", i);
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            CHECK(ev != NULL && SetEvent(ev) && CloseHandle(ev), "EndDocPort race canary handle %d", i);
        }
        InterlockedExchange(&ctx.stop, 1);
        for (int i = 0; i < 2; i++) {
            if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }
        }
        CHECK(pm->Monitor.pfnClosePort(hp2), "stress ClosePort failed");
        CHECK(ctx.writes_bad_err == 0, "WritePort+EndDocPort unexpected errors=%ld", ctx.writes_bad_err);
    }
    {
        LmonStressCtx ctx = { pm, NULL, 0, 0, 0 };
        HANDLE th[2] = {
            CreateThread(NULL, 0, lmon_writer_thread, &ctx, 0, NULL),
            CreateThread(NULL, 0, lmon_writer_thread, &ctx, 0, NULL)
        };
        CHECK(th[0] != NULL && th[1] != NULL, "close-stress CreateThread failed");
        for (int i = 0; i < 32; i++) {
            HANDLE hcur = NULL;
            CHECK(pm->Monitor.pfnOpenPort((LPWSTR)L"FILE:", &hcur) && hcur != NULL, "close-stress OpenPort %d", i);
            if (!hcur) continue;
            CHECK(pm->Monitor.pfnStartDocPort(hcur, (LPWSTR)L"prn", 1, 1, (BYTE *)&di2), "close-stress StartDocPort %d", i);
            InterlockedExchangePointer(&ctx.hp, hcur);
            Sleep(0);
            CHECK(pm->Monitor.pfnClosePort(hcur), "close-stress ClosePort %d", i);
            InterlockedExchangePointer(&ctx.hp, NULL);
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            CHECK(ev != NULL && SetEvent(ev) && CloseHandle(ev), "ClosePort race canary handle %d", i);
        }
        InterlockedExchange(&ctx.stop, 1);
        for (int i = 0; i < 2; i++) {
            if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }
        }
        CHECK(ctx.writes_bad_err == 0, "WritePort+ClosePort unexpected errors=%ld", ctx.writes_bad_err);
    }
    DeleteFileW(tfile2);
    FreeLibrary(hm);
}

/* ---- oleacc ---- */
static const GUID kSID_AccFromDAWrapper =
    { 0x33f139ee, 0xe509, 0x47f7, { 0xbf, 0x39, 0x83, 0x76, 0x44, 0xf7, 0x45, 0x76 } };
static const GUID kIIS_IsOleaccProxy =
    { 0x902697fa, 0x80e4, 0x4560, { 0x80, 0x2a, 0xa1, 0x3f, 0x22, 0xa6, 0x47, 0x09 } };
static const GUID kSID_UnknownTest =
    { 0x14291429, 0x1429, 0x4429, { 0x80, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 } };

typedef struct TestAcc {
    IAccessible IAccessible_iface;
    IOleWindow IOleWindow_iface;
    IServiceProvider IServiceProvider_iface;
    LONG ref;
    struct TestAcc *parent;
    struct TestAcc *child;
    HWND ow_hwnd;
    HWND nav_hwnd;
    int qi_enum_cnt;
    int child_cnt_calls;
    int parent_calls;
    int nav_calls;
    int name_calls;
    int sp_calls;
} TestAcc;

static TestAcc g_acc_parent, g_acc_child;

static HRESULT WINAPI tacc_QI(IAccessible *iface, REFIID riid, void **out)
{
    TestAcc *t = (TestAcc *)iface;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch) || IsEqualIID(riid, &IID_IAccessible)) {
        *out = &t->IAccessible_iface;
        InterlockedIncrement(&t->ref);
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IOleWindow)) {
        *out = &t->IOleWindow_iface;
        InterlockedIncrement(&t->ref);
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IServiceProvider)) {
        *out = &t->IServiceProvider_iface;
        InterlockedIncrement(&t->ref);
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IEnumVARIANT)) t->qi_enum_cnt++;
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tacc_AddRef(IAccessible *iface) { return (ULONG)InterlockedIncrement(&((TestAcc *)iface)->ref); }
static ULONG WINAPI tacc_Release(IAccessible *iface) { return (ULONG)InterlockedDecrement(&((TestAcc *)iface)->ref); }
static HRESULT WINAPI tacc_GetTypeInfoCount(IAccessible *i, UINT *c) { (void)i; *c = 0; return S_OK; }
static HRESULT WINAPI tacc_GetTypeInfo(IAccessible *i, UINT a, LCID b, ITypeInfo **c) { (void)i;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI tacc_GetIDsOfNames(IAccessible *i, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)i;(void)r;(void)n;(void)c;(void)l;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI tacc_Invoke(IAccessible *i, DISPID d, REFIID r, LCID l, WORD w, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) { (void)i;(void)d;(void)r;(void)l;(void)w;(void)dp;(void)vr;(void)ei;(void)ae; return E_NOTIMPL; }
static HRESULT WINAPI tacc_get_accParent(IAccessible *iface, IDispatch **pp)
{
    TestAcc *t = (TestAcc *)iface;
    t->parent_calls++;
    if (t->parent) return IAccessible_QueryInterface(&t->parent->IAccessible_iface, &IID_IDispatch, (void **)pp);
    *pp = NULL;
    return S_FALSE;
}
static HRESULT WINAPI tacc_get_accChildCount(IAccessible *iface, LONG *c)
{
    TestAcc *t = (TestAcc *)iface;
    t->child_cnt_calls++;
    *c = 1;
    return S_OK;
}
static HRESULT WINAPI tacc_get_accChild(IAccessible *iface, VARIANT v, IDispatch **pp)
{
    TestAcc *t = (TestAcc *)iface;
    if (V_I4(&v) == 3 && t->child) {
        *pp = (IDispatch *)&t->child->IAccessible_iface;
        IDispatch_AddRef(*pp);
        return S_OK;
    }
    if (V_I4(&v) == 4 && t->child) {
        *pp = (IDispatch *)&t->child->IAccessible_iface;
        IDispatch_AddRef(*pp);
        return S_FALSE;
    }
    *pp = NULL;
    return S_OK;
}
static HRESULT WINAPI tacc_get_accName(IAccessible *iface, VARIANT v, BSTR *s)
{
    (void)v; (void)s;
    ((TestAcc *)iface)->name_calls++;
    return E_INVALIDARG;
}
static HRESULT WINAPI tacc_get_accValue(IAccessible *i, VARIANT v, BSTR *s) { (void)i;(void)v;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI tacc_get_accDescription(IAccessible *i, VARIANT v, BSTR *s) { (void)i;(void)v;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI tacc_get_accRole(IAccessible *i, VARIANT v, VARIANT *r) { (void)i;(void)v;(void)r; return E_NOTIMPL; }
static HRESULT WINAPI tacc_get_accState(IAccessible *i, VARIANT v, VARIANT *r) { (void)i;(void)v;(void)r; return E_NOTIMPL; }
static HRESULT WINAPI tacc_get_accHelp(IAccessible *i, VARIANT v, BSTR *s) { (void)i;(void)v;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI tacc_get_accHelpTopic(IAccessible *i, BSTR *f, VARIANT v, LONG *t) { (void)i;(void)f;(void)v;(void)t; return E_NOTIMPL; }
static HRESULT WINAPI tacc_get_accKeyboardShortcut(IAccessible *i, VARIANT v, BSTR *s) { (void)i;(void)v;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI tacc_get_accFocus(IAccessible *i, VARIANT *v) { (void)i;(void)v; return E_NOTIMPL; }
static HRESULT WINAPI tacc_get_accSelection(IAccessible *i, VARIANT *v) { (void)i;(void)v; return E_NOTIMPL; }
static HRESULT WINAPI tacc_get_accDefaultAction(IAccessible *i, VARIANT v, BSTR *s) { (void)i;(void)v;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI tacc_accSelect(IAccessible *i, LONG f, VARIANT v) { (void)i;(void)f;(void)v; return E_NOTIMPL; }
static HRESULT WINAPI tacc_accLocation(IAccessible *i, LONG *x, LONG *y, LONG *w, LONG *h, VARIANT v) { (void)i;(void)x;(void)y;(void)w;(void)h;(void)v; return E_NOTIMPL; }
static HRESULT WINAPI tacc_accNavigate(IAccessible *iface, LONG dir, VARIANT start, VARIANT *end)
{
    (void)start;
    TestAcc *t = (TestAcc *)iface;
    t->nav_calls++;
    if (dir == 10 /* NAVDIR_INTERNAL_HWND */) {
        V_VT(end) = VT_I4;
        V_I4(end) = (LONG)(ULONG_PTR)t->nav_hwnd;
        return V_I4(end) ? S_OK : S_FALSE;
    }
    return E_NOTIMPL;
}
static HRESULT WINAPI tacc_accHitTest(IAccessible *i, LONG x, LONG y, VARIANT *v) { (void)i;(void)x;(void)y;(void)v; return E_NOTIMPL; }
static HRESULT WINAPI tacc_accDoDefaultAction(IAccessible *i, VARIANT v) { (void)i;(void)v; return E_NOTIMPL; }
static HRESULT WINAPI tacc_put_accName(IAccessible *i, VARIANT v, BSTR s) { (void)i;(void)v;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI tacc_put_accValue(IAccessible *i, VARIANT v, BSTR s) { (void)i;(void)v;(void)s; return E_NOTIMPL; }

static IAccessibleVtbl g_tacc_vtbl = {
    tacc_QI, tacc_AddRef, tacc_Release,
    tacc_GetTypeInfoCount, tacc_GetTypeInfo, tacc_GetIDsOfNames, tacc_Invoke,
    tacc_get_accParent, tacc_get_accChildCount, tacc_get_accChild,
    tacc_get_accName, tacc_get_accValue, tacc_get_accDescription,
    tacc_get_accRole, tacc_get_accState, tacc_get_accHelp, tacc_get_accHelpTopic,
    tacc_get_accKeyboardShortcut, tacc_get_accFocus, tacc_get_accSelection,
    tacc_get_accDefaultAction, tacc_accSelect, tacc_accLocation, tacc_accNavigate,
    tacc_accHitTest, tacc_accDoDefaultAction, tacc_put_accName, tacc_put_accValue
};

static TestAcc *from_ow(IOleWindow *ow) { return (TestAcc *)((BYTE *)ow - offsetof(TestAcc, IOleWindow_iface)); }
static HRESULT WINAPI tow_QI(IOleWindow *ow, REFIID r, void **o) { return tacc_QI(&from_ow(ow)->IAccessible_iface, r, o); }
static ULONG WINAPI tow_AddRef(IOleWindow *ow) { return tacc_AddRef(&from_ow(ow)->IAccessible_iface); }
static ULONG WINAPI tow_Release(IOleWindow *ow) { return tacc_Release(&from_ow(ow)->IAccessible_iface); }
static HRESULT WINAPI tow_GetWindow(IOleWindow *ow, HWND *ph)
{
    TestAcc *t = from_ow(ow);
    *ph = t->ow_hwnd;
    return t->ow_hwnd ? S_OK : E_FAIL;
}
static HRESULT WINAPI tow_CSH(IOleWindow *ow, BOOL b) { (void)ow; (void)b; return E_NOTIMPL; }
static IOleWindowVtbl g_tow_vtbl = { tow_QI, tow_AddRef, tow_Release, tow_GetWindow, tow_CSH };

static TestAcc *from_sp(IServiceProvider *sp) { return (TestAcc *)((BYTE *)sp - offsetof(TestAcc, IServiceProvider_iface)); }
static HRESULT WINAPI tsp_QI(IServiceProvider *sp, REFIID r, void **o) { return tacc_QI(&from_sp(sp)->IAccessible_iface, r, o); }
static ULONG WINAPI tsp_AddRef(IServiceProvider *sp) { return tacc_AddRef(&from_sp(sp)->IAccessible_iface); }
static ULONG WINAPI tsp_Release(IServiceProvider *sp) { return tacc_Release(&from_sp(sp)->IAccessible_iface); }
static HRESULT WINAPI tsp_QueryService(IServiceProvider *sp, REFGUID svc, REFIID riid, void **out)
{
    TestAcc *t = from_sp(sp);
    t->sp_calls++;
    if (IsEqualGUID(svc, &kIIS_IsOleaccProxy) && IsEqualIID(riid, &IID_IUnknown)) {
        *out = &t->IAccessible_iface;
        InterlockedIncrement(&t->ref);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static IServiceProviderVtbl g_tsp_vtbl = { tsp_QI, tsp_AddRef, tsp_Release, tsp_QueryService };

static int g_qidx_hits;
static LRESULT WINAPI acc_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_GETOBJECT) {
        if (lp == OBJID_QUERYCLASSNAMEIDX) {
            if (wp == 0) g_qidx_hits++;
            return 0;
        }
        if (lp == 1)
            return LresultFromObject(&IID_IUnknown, wp, (IUnknown *)&g_acc_parent.IAccessible_iface);
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void test_oleacc(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    InitCommonControls();

    /* 1. AccessibleObjectFromWindow(NULL, OBJID_CURSOR) */
    IUnknown *unk = NULL;
    HRESULT hr = AccessibleObjectFromWindow(NULL, OBJID_CURSOR, &IID_IUnknown, (void **)&unk);
    CHECK(hr == S_OK && unk != NULL, "AOFW(NULL, OBJID_CURSOR) hr=%#lx", hr);
    if (unk) IUnknown_Release(unk);

    /* 2. AccessibleObjectFromEvent(NULL) -> E_FAIL, DA wrapper on S_OK vs direct on S_FALSE */
    memset(&g_acc_parent, 0, sizeof(g_acc_parent));
    memset(&g_acc_child, 0, sizeof(g_acc_child));
    g_acc_parent.IAccessible_iface.lpVtbl = &g_tacc_vtbl;
    g_acc_parent.IOleWindow_iface.lpVtbl = &g_tow_vtbl;
    g_acc_parent.IServiceProvider_iface.lpVtbl = &g_tsp_vtbl;
    g_acc_parent.ref = 1;
    g_acc_parent.child = &g_acc_child;
    g_acc_child.IAccessible_iface.lpVtbl = &g_tacc_vtbl;
    g_acc_child.IOleWindow_iface.lpVtbl = &g_tow_vtbl;
    g_acc_child.IServiceProvider_iface.lpVtbl = &g_tsp_vtbl;
    g_acc_child.ref = 1;
    g_acc_child.parent = &g_acc_parent;

    IAccessible *acc = NULL;
    VARIANT cid;
    VariantInit(&cid);
    hr = AccessibleObjectFromEvent(NULL, OBJID_CLIENT, CHILDID_SELF, &acc, &cid);
    CHECK(hr == E_FAIL, "AOFE(NULL) hr=%#lx", hr);

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = acc_wnd_proc;
    wc.lpszClassName = L"w1429_acc_cls";
    wc.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&wc);
    HWND host = CreateWindowW(L"w1429_acc_cls", L"host", WS_OVERLAPPEDWINDOW, 0, 0, 220, 160, NULL, NULL, wc.hInstance, NULL);
    CHECK(host != NULL, "CreateWindow host failed");

    /* child 3 (S_OK): wrapped in DA wrapper with SID_AccFromDAWrapper */
    hr = AccessibleObjectFromEvent(host, 1, 3, &acc, &cid);
    CHECK(hr == S_OK && acc != &g_acc_child.IAccessible_iface && V_VT(&cid) == VT_I4 && V_I4(&cid) == CHILDID_SELF,
          "AOFE child3 hr=%#lx", hr);
    if (acc) {
        IServiceProvider *sp = NULL;
        CHECK(IAccessible_QueryInterface(acc, &IID_IServiceProvider, (void **)&sp) == S_OK && sp != NULL, "DA QI SP");
        if (sp) {
            IAccessible *unw = NULL;
            CHECK(IServiceProvider_QueryService(sp, &kSID_AccFromDAWrapper, &IID_IAccessible, (void **)&unw) == S_OK &&
                  unw == &g_acc_child.IAccessible_iface, "SID_AccFromDAWrapper unwrap");
            if (unw) IAccessible_Release(unw);

            /* Non-SID_AccFromDAWrapper services forward to inner IServiceProvider */
            IUnknown *fwd = NULL;
            g_acc_child.sp_calls = 0;
            hr = IServiceProvider_QueryService(sp, &kIIS_IsOleaccProxy, &IID_IUnknown, (void **)&fwd);
            CHECK(hr == S_OK && fwd == (IUnknown *)&g_acc_child.IAccessible_iface && g_acc_child.sp_calls == 1,
                  "DA QueryService forward IIS_IsOleaccProxy hr=%#lx calls=%d", hr, g_acc_child.sp_calls);
            if (fwd) IUnknown_Release(fwd);
            fwd = (IUnknown *)(ULONG_PTR)0xdeadbeef;
            hr = IServiceProvider_QueryService(sp, &kSID_UnknownTest, &IID_IUnknown, (void **)&fwd);
            CHECK(hr == E_NOINTERFACE && fwd == NULL && g_acc_child.sp_calls == 2,
                  "DA QueryService forward unknown hr=%#lx calls=%d", hr, g_acc_child.sp_calls);

            IServiceProvider_Release(sp);
        }
        g_acc_child.parent_calls = 0;
        g_acc_child.name_calls = 0;
        IAccessible_get_accName(acc, cid, NULL);
        CHECK(g_acc_child.parent_calls == 1 && g_acc_child.name_calls == 1, "DA get_accName parent=%d name=%d",
              g_acc_child.parent_calls, g_acc_child.name_calls);
        IAccessible_Release(acc);
    }

    /* child 4 (S_FALSE): returned directly, not wrapped, no ref leak */
    hr = AccessibleObjectFromEvent(host, 1, 4, &acc, &cid);
    CHECK(hr == S_OK && acc == &g_acc_child.IAccessible_iface && V_I4(&cid) == CHILDID_SELF, "AOFE child4 hr=%#lx", hr);
    if (acc) IAccessible_Release(acc);
    CHECK(g_acc_parent.ref == 1 && g_acc_child.ref == 1, "AOFE ref leak p=%ld c=%ld", g_acc_parent.ref, g_acc_child.ref);

    /* 3. AccessibleChildren: NULL rgvarChildren fails even with cChildren==0; cChildren==0 still probes QI/count */
    LONG cnt = -1;
    hr = AccessibleChildren(&g_acc_parent.IAccessible_iface, 0, 0, NULL, &cnt);
    CHECK(hr == E_INVALIDARG && cnt == -1, "AccessibleChildren(NULL, 0) hr=%#lx cnt=%ld", hr, cnt);
    VARIANT kids[2];
    g_acc_parent.qi_enum_cnt = 0;
    g_acc_parent.child_cnt_calls = 0;
    hr = AccessibleChildren(&g_acc_parent.IAccessible_iface, 0, 0, kids, &cnt);
    CHECK(hr == S_OK && cnt == 0 && g_acc_parent.qi_enum_cnt == 1 && g_acc_parent.child_cnt_calls == 1,
          "AccessibleChildren(0) hr=%#lx qi=%d cc=%d", hr, g_acc_parent.qi_enum_cnt, g_acc_parent.child_cnt_calls);

    /* 4. WindowFromAccessibleObject: accNavigate(10) fallback + parent chain + S_FALSE */
    g_acc_parent.ow_hwnd = NULL;
    g_acc_parent.nav_hwnd = (HWND)(ULONG_PTR)0xdeadf00d;
    HWND got_hw = NULL;
    hr = WindowFromAccessibleObject(&g_acc_parent.IAccessible_iface, &got_hw);
    CHECK(hr == S_OK && got_hw == (HWND)(INT_PTR)(INT)0xdeadf00d, "WFAO nav hr=%#lx hw=%p", hr, got_hw);

    g_acc_parent.nav_hwnd = NULL;
    hr = WindowFromAccessibleObject(&g_acc_parent.IAccessible_iface, &got_hw);
    CHECK(hr == S_FALSE && got_hw == NULL, "WFAO none hr=%#lx hw=%p", hr, got_hw);

    g_acc_parent.ow_hwnd = (HWND)(ULONG_PTR)0xdeadf00d;
    hr = WindowFromAccessibleObject(&g_acc_child.IAccessible_iface, &got_hw);
    CHECK(hr == S_OK && got_hw == (HWND)(ULONG_PTR)0xdeadf00d, "WFAO parent hr=%#lx hw=%p", hr, got_hw);
    CHECK(g_acc_parent.ref == 1 && g_acc_child.ref == 1, "WFAO ref leak p=%ld c=%ld", g_acc_parent.ref, g_acc_child.ref);

    /* 5. CreateStdAccessibleObject OBJID_QUERYCLASSNAMEIDX + Edit accessible object + destroyed window + accHitTest */
    HWND lbl0 = CreateWindowW(L"STATIC", L"&label0:", WS_VISIBLE | WS_CHILD, 5, 5, 60, 20, host, NULL, NULL, NULL);
    HWND ed0 = CreateWindowW(L"EDIT", L"", WS_VISIBLE | WS_CHILD | ES_READONLY, 70, 5, 100, 20, host, NULL, NULL, NULL);
    HWND lbl1 = CreateWindowW(L"STATIC", L"lab&el1:", WS_VISIBLE | WS_CHILD, 5, 30, 60, 20, host, NULL, NULL, NULL);
    HWND ed1 = CreateWindowW(L"EDIT", L"", WS_VISIBLE | WS_CHILD | ES_PASSWORD, 70, 30, 100, 20, host, NULL, NULL, NULL);
    ShowWindow(lbl1, SW_HIDE);

    WNDPROC orig_ed = (WNDPROC)SetWindowLongPtrW(ed0, GWLP_WNDPROC, (LONG_PTR)acc_wnd_proc);
    g_qidx_hits = 0;
    CHECK(CreateStdAccessibleObject(ed0, OBJID_CLIENT, &IID_IAccessible, (void **)&acc) == S_OK, "CSAO ed0 client");
    CHECK(g_qidx_hits == 0, "Edit OBJID_CLIENT shouldn't query class idx (%d)", g_qidx_hits);
    if (acc) IAccessible_Release(acc);
    CHECK(CreateStdAccessibleObject(ed0, OBJID_WINDOW, &IID_IAccessible, (void **)&acc) == S_OK, "CSAO ed0 window");
    CHECK(g_qidx_hits == 1, "Edit OBJID_WINDOW should query class idx (%d)", g_qidx_hits);
    if (acc) IAccessible_Release(acc);
    SetWindowLongPtrW(ed0, GWLP_WNDPROC, (LONG_PTR)orig_ed);

    /* Edit[0]: ROLE_SYSTEM_TEXT, READONLY, no INVISIBLE despite hidden parent, put/get_accValue, label0 name/shortcut */
    CHECK(CreateStdAccessibleObject(ed0, OBJID_CLIENT, &IID_IAccessible, (void **)&acc) == S_OK, "CSAO ed0");
    if (acc) {
        VARIANT self, out;
        V_VT(&self) = VT_I4; V_I4(&self) = CHILDID_SELF;
        BSTR s = SysAllocString(L"hello-edit");
        CHECK(IAccessible_put_accValue(acc, self, s) == S_OK, "put_accValue failed");
        SysFreeString(s);
        BSTR val = NULL, name = NULL, kbd = NULL;
        CHECK(IAccessible_get_accValue(acc, self, &val) == S_OK && val && wcscmp(val, L"hello-edit") == 0, "get_accValue");
        CHECK(IAccessible_get_accName(acc, self, &name) == S_OK && name && wcscmp(name, L"label0:") == 0, "get_accName");
        CHECK(IAccessible_get_accKeyboardShortcut(acc, self, &kbd) == S_OK && kbd && wcscmp(kbd, L"Alt+l") == 0, "get_accKbd");
        SysFreeString(val); SysFreeString(name); SysFreeString(kbd);
        VariantInit(&out);
        CHECK(IAccessible_get_accRole(acc, self, &out) == S_OK && V_I4(&out) == ROLE_SYSTEM_TEXT, "role=%ld", V_I4(&out));
        CHECK(IAccessible_get_accState(acc, self, &out) == S_OK && V_I4(&out) == (STATE_SYSTEM_FOCUSABLE | STATE_SYSTEM_READONLY),
              "state=%#lx", V_I4(&out));
        IAccessible_Release(acc);
    }

    /* Edit[1] (ES_PASSWORD, hidden lbl1 -> name=label1:, shortcut=Alt+l from visible lbl0) */
    CHECK(CreateStdAccessibleObject(ed1, OBJID_CLIENT, &IID_IAccessible, (void **)&acc) == S_OK, "CSAO ed1");
    if (acc) {
        VARIANT self, out;
        V_VT(&self) = VT_I4; V_I4(&self) = CHILDID_SELF;
        BSTR val = NULL, name = NULL, kbd = NULL;
        CHECK(IAccessible_get_accValue(acc, self, &val) == E_ACCESSDENIED, "password get_accValue");
        CHECK(IAccessible_get_accName(acc, self, &name) == S_OK && name && wcscmp(name, L"label1:") == 0, "hidden label name");
        CHECK(IAccessible_get_accKeyboardShortcut(acc, self, &kbd) == S_OK && kbd && wcscmp(kbd, L"Alt+l") == 0, "visible fallback kbd");
        SysFreeString(name); SysFreeString(kbd);
        VariantInit(&out);
        CHECK(IAccessible_get_accState(acc, self, &out) == S_OK && V_I4(&out) == (STATE_SYSTEM_FOCUSABLE | STATE_SYSTEM_PROTECTED),
              "pw state=%#lx", V_I4(&out));
        IAccessible_Release(acc);
    }

    /* accHitTest on visible child + child extending past parent bounds + destroyed-window parity */
    HWND ovf = CreateWindowW(L"STATIC", L"overflow", WS_VISIBLE | WS_CHILD, 180, 10, 120, 40, host, NULL, NULL, NULL);
    ShowWindow(host, SW_SHOW);
    CHECK(CreateStdAccessibleObject(host, OBJID_CLIENT, &IID_IAccessible, (void **)&acc) == S_OK, "CSAO host");
    if (acc) {
        POINT pt = { 80, 10 };
        ClientToScreen(host, &pt);
        VARIANT hit;
        VariantInit(&hit);
        CHECK(IAccessible_accHitTest(acc, pt.x, pt.y, &hit) == S_OK && V_VT(&hit) == VT_DISPATCH && V_DISPATCH(&hit) != NULL,
              "accHitTest child vt=%d", V_VT(&hit));
        VariantClear(&hit);

        RECT hrc = { 0 }, orc = { 0 };
        CHECK(GetWindowRect(host, &hrc) && GetWindowRect(ovf, &orc), "GetWindowRect host/ovf");
        CHECK(orc.right > hrc.right, "overflow child should extend past host (%ld <= %ld)", orc.right, hrc.right);
        LONG out_x = hrc.right + 10, out_y = orc.top + 5;
        CHECK(out_x >= orc.left && out_x < orc.right && out_y >= orc.top && out_y < orc.bottom,
              "out point not inside overflow child");
        VariantInit(&hit);
        hr = IAccessible_accHitTest(acc, out_x, out_y, &hit);
        CHECK(hr == S_FALSE && V_VT(&hit) == VT_EMPTY, "accHitTest outside parent hr=%#lx vt=%d", hr, V_VT(&hit));
        VariantClear(&hit);

        DestroyWindow(host);
        host = NULL;
        LONG cc = -1;
        VARIANT self, out;
        V_VT(&self) = VT_I4; V_I4(&self) = CHILDID_SELF;
        BSTR nm = NULL;
        LONG x = 1, y = 1, w = 1, h = 1;
        CHECK(IAccessible_get_accChildCount(acc, &cc) == S_OK && cc == 0, "destroyed childCount");
        CHECK(IAccessible_get_accName(acc, self, &nm) == E_INVALIDARG, "destroyed get_accName");
        CHECK(IAccessible_get_accState(acc, self, &out) == S_OK && V_I4(&out) == STATE_SYSTEM_INVISIBLE, "destroyed state");
        CHECK(IAccessible_accHitTest(acc, 50, 50, &hit) == S_OK && V_VT(&hit) == VT_I4 && V_I4(&hit) == 0, "destroyed hitTest");
        CHECK(IAccessible_accLocation(acc, &x, &y, &w, &h, self) == S_OK && !x && !y && !w && !h, "destroyed location");
        IAccessible_Release(acc);
    }
    if (host) DestroyWindow(host);
    (void)lbl0;
    UnregisterClassW(L"w1429_acc_cls", wc.hInstance);
    CoUninitialize();
}

/* ---- ddraw ---- */
static void test_ddraw(void)
{
    HMODULE hm = LoadLibraryA("ddraw.dll");
    CHECK(hm != NULL, "LoadLibrary(ddraw.dll) failed");
    if (!hm) return;
    HRESULT (WINAPI *pDDEx)(GUID *, void **, REFIID, IUnknown *) =
        (void *)GetProcAddress(hm, "DirectDrawCreateEx");
    CHECK(pDDEx != NULL, "DirectDrawCreateEx missing");
    if (!pDDEx) { FreeLibrary(hm); return; }

    IDirectDraw7 *dd = NULL;
    HRESULT hr = pDDEx(NULL, (void **)&dd, &IID_IDirectDraw7, NULL);
    CHECK(hr == DD_OK && dd != NULL, "DirectDrawCreateEx hr=%#lx", hr);
    if (!dd) { FreeLibrary(hm); return; }
    CHECK(IDirectDraw7_SetCooperativeLevel(dd, NULL, DDSCL_NORMAL) == DD_OK, "SetCooperativeLevel");

    /* 1. Managed cubemap creation + NEGATIVEZ face priority -> DDERR_INVALIDPARAMS (no crash!) */
    DDSURFACEDESC2 sd;
    memset(&sd, 0, sizeof(sd));
    sd.dwSize = sizeof(sd);
    sd.dwFlags = DDSD_WIDTH | DDSD_HEIGHT | DDSD_CAPS;
    sd.dwWidth = 32; sd.dwHeight = 32;
    sd.ddsCaps.dwCaps = DDSCAPS_TEXTURE | DDSCAPS_COMPLEX | DDSCAPS_MIPMAP;
    sd.ddsCaps.dwCaps2 = DDSCAPS2_CUBEMAP | DDSCAPS2_CUBEMAP_ALLFACES | DDSCAPS2_TEXTUREMANAGE;
    IDirectDrawSurface7 *cube = NULL;
    hr = IDirectDraw7_CreateSurface(dd, &sd, &cube, NULL);
    CHECK(hr == DD_OK && cube != NULL, "managed cubemap CreateSurface hr=%#lx", hr);
    if (cube) {
        DWORD prio = 0xdeadbeef;
        CHECK(IDirectDrawSurface7_GetPriority(cube, &prio) == DD_OK && prio == 0, "cube root GetPriority");
        CHECK(IDirectDrawSurface7_SetPriority(cube, 2) == DD_OK, "cube root SetPriority");
        CHECK(IDirectDrawSurface7_GetPriority(cube, &prio) == DD_OK && prio == 2, "cube root prio=%lu", prio);
        DDSCAPS2 caps = { 0, DDSCAPS2_CUBEMAP_NEGATIVEZ, 0, { 0 } };
        IDirectDrawSurface7 *negz = NULL;
        CHECK(IDirectDrawSurface7_GetAttachedSurface(cube, &caps, &negz) == DD_OK && negz != NULL, "cube NEGATIVEZ");
        if (negz) {
            prio = 0xdeadbeef;
            CHECK(IDirectDrawSurface7_GetPriority(negz, &prio) == DDERR_INVALIDPARAMS && prio == 0xdeadbeef,
                  "cube NEGATIVEZ GetPriority");
            IDirectDrawSurface7_Release(negz);
        }
        IDirectDrawSurface7_Release(cube);
    }

    /* 2. Priority error codes: unmanaged texture -> INVALIDPARAMS, offscreenplain -> INVALIDOBJECT, mipmap sublevel -> INVALIDPARAMS */
    memset(&sd, 0, sizeof(sd));
    sd.dwSize = sizeof(sd);
    sd.dwFlags = DDSD_WIDTH | DDSD_HEIGHT | DDSD_CAPS;
    sd.dwWidth = 32; sd.dwHeight = 32;
    sd.ddsCaps.dwCaps = DDSCAPS_TEXTURE | DDSCAPS_SYSTEMMEMORY;
    IDirectDrawSurface7 *tex = NULL;
    CHECK(IDirectDraw7_CreateSurface(dd, &sd, &tex, NULL) == DD_OK && tex != NULL, "sysmem tex");
    if (tex) {
        DWORD prio = 0xdeadbeef;
        CHECK(IDirectDrawSurface7_GetPriority(tex, &prio) == DDERR_INVALIDPARAMS && prio == 0xdeadbeef, "unmanaged tex GetPriority");
        CHECK(IDirectDrawSurface7_SetPriority(tex, 1) == DDERR_INVALIDPARAMS, "unmanaged tex SetPriority");

        /* 3. DD7 sysmem texture Lock tolerates inverted/OOB rect */
        RECT bad = { 40, 10, 10, 40 };
        DDSURFACEDESC2 ld = { sizeof(ld) };
        CHECK(IDirectDrawSurface7_Lock(tex, &bad, &ld, DDLOCK_WAIT, NULL) == DD_OK, "DD7 sysmem tex bad rect Lock");
        IDirectDrawSurface7_Unlock(tex, NULL);
        IDirectDrawSurface7_Release(tex);
    }

    sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
    IDirectDrawSurface7 *off = NULL;
    CHECK(IDirectDraw7_CreateSurface(dd, &sd, &off, NULL) == DD_OK && off != NULL, "offscreenplain");
    if (off) {
        DWORD prio = 0xdeadbeef;
        CHECK(IDirectDrawSurface7_GetPriority(off, &prio) == DDERR_INVALIDOBJECT, "offscreenplain GetPriority");
        RECT bad = { 40, 10, 10, 40 };
        DDSURFACEDESC2 ld = { sizeof(ld) };
        CHECK(IDirectDrawSurface7_Lock(off, &bad, &ld, DDLOCK_WAIT, NULL) == DDERR_INVALIDPARAMS, "offscreenplain bad rect Lock");
        IDirectDrawSurface7_Release(off);
    }

    memset(&sd, 0, sizeof(sd));
    sd.dwSize = sizeof(sd);
    sd.dwFlags = DDSD_WIDTH | DDSD_HEIGHT | DDSD_CAPS | DDSD_MIPMAPCOUNT;
    sd.dwWidth = 32; sd.dwHeight = 32; sd.dwMipMapCount = 2;
    sd.ddsCaps.dwCaps = DDSCAPS_TEXTURE | DDSCAPS_COMPLEX | DDSCAPS_MIPMAP;
    sd.ddsCaps.dwCaps2 = DDSCAPS2_TEXTUREMANAGE;
    IDirectDrawSurface7 *mip_root = NULL;
    CHECK(IDirectDraw7_CreateSurface(dd, &sd, &mip_root, NULL) == DD_OK && mip_root != NULL, "managed mipmap");
    if (mip_root) {
        DDSCAPS2 caps = { DDSCAPS_TEXTURE, 0, 0, { 0 } };
        IDirectDrawSurface7 *sub = NULL;
        CHECK(IDirectDrawSurface7_GetAttachedSurface(mip_root, &caps, &sub) == DD_OK && sub != NULL, "mipmap sublevel");
        if (sub) {
            DWORD prio = 0xdeadbeef;
            CHECK(IDirectDrawSurface7_GetPriority(sub, &prio) == DDERR_INVALIDPARAMS && prio == 0xdeadbeef,
                  "mipmap sublevel GetPriority");
            IDirectDrawSurface7_Release(sub);
        }
        IDirectDrawSurface7_Release(mip_root);
    }

    IDirectDraw7_Release(dd);
    FreeLibrary(hm);
}

/* ---- wldap32 offline parameter checks ---- */
static void test_wldap32(void)
{
    CHECK(ldap_addA(NULL, NULL, NULL) == (ULONG)-1, "ldap_addA(NULL)");
    CHECK(ldap_add_sA(NULL, NULL, NULL) == LDAP_PARAM_ERROR, "ldap_add_sA(NULL)");
    CHECK(ldap_modifyA(NULL, NULL, NULL) == (ULONG)-1, "ldap_modifyA(NULL)");
    CHECK(ldap_modify_sA(NULL, NULL, NULL) == LDAP_PARAM_ERROR, "ldap_modify_sA(NULL)");
    CHECK(ldap_compareA(NULL, NULL, NULL, NULL) == (ULONG)-1, "ldap_compareA(NULL)");
    CHECK(ldap_compare_sA(NULL, NULL, NULL, NULL) == LDAP_PARAM_ERROR, "ldap_compare_sA(NULL)");
}

int main(void)
{
    test_localspl();
    test_oleacc();
    test_ddraw();
    test_wldap32();
    if (g_fails) {
        fprintf(stderr, "WAVE_1429_CONF_LDAP_PRINT_ACC_DDRAW FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("WAVE_1429_CONF_LDAP_PRINT_ACC_DDRAW OK\n");
    return 0;
}
