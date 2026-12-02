/* Out-of-process COM (src/orpc.cpp, src/orpc_types.cpp): LocalServer32 activation of comlocal_server.exe,
 * calls through the type library marshaller (ITestAuto: dual, ITestCallback) and a MIDL proxy/stub DLL
 * (ITestCustom: comlocal_ps.dll), IDispatch late binding with by-reference arguments, callbacks into this
 * single-threaded apartment while it waits (reentrancy), MTA threads, single- and multiple-use class
 * objects, CoReleaseServerProcess ending the server, a dead server, the running object table across
 * processes (RegisterActiveObject / GetActiveObject), marshalling into a stream, misuse, and the
 * round-trip time of a call. "comlocal.exe cross": the server is the other architecture's. */
#define COBJMACROS
#include <stdio.h>
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <exdisp.h>
#include <shldisp.h>
#include <shlobj.h>
#include <shobjidl.h>
#include "comlocal.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECK_HR(e, want) do { HRESULT h_ = (e); if (h_ != (HRESULT)(want)) { printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #e, (unsigned long)h_, (unsigned long)(want)); fails++; } } while (0)

const GUID CLSID_TestSingle = { 0x7a3c1e21, 0x5b2d, 0x4c8e, { 0x9f, 0x61, 0x0d, 0x2b, 0x3a, 0x4c, 0x5e, 0x01 } };
const GUID CLSID_TestFail = { 0x7a3c1e22, 0x5b2d, 0x4c8e, { 0x9f, 0x61, 0x0d, 0x2b, 0x3a, 0x4c, 0x5e, 0x01 } };
const GUID CLSID_TestMissing = { 0x7a3c1e23, 0x5b2d, 0x4c8e, { 0x9f, 0x61, 0x0d, 0x2b, 0x3a, 0x4c, 0x5e, 0x01 } };
const GUID CLSID_TestMta = { 0x7a3c1e25, 0x5b2d, 0x4c8e, { 0x9f, 0x61, 0x0d, 0x2b, 0x3a, 0x4c, 0x5e, 0x01 } };
const GUID CLSID_TestPS = { 0x7a3c1e24, 0x5b2d, 0x4c8e, { 0x9f, 0x61, 0x0d, 0x2b, 0x3a, 0x4c, 0x5e, 0x01 } };
static const GUID IID_Unregistered = { 0x7a3c1e2f, 0x5b2d, 0x4c8e, { 0x9f, 0x61, 0x0d, 0x2b, 0x3a, 0x4c, 0x5e, 0x01 } };

/* in both registry views: CLSID and Interface keys are redirected for 32-bit programs, as on Windows */
static void set_value(const char *key, const char *name, const char *value)
{
    static const REGSAM views[2] = { KEY_WOW64_64KEY, KEY_WOW64_32KEY };
    for (int i = 0; i < 2; i++) {
        HKEY k;
        CHECK(RegCreateKeyExA(HKEY_CURRENT_USER, key, 0, NULL, 0, KEY_ALL_ACCESS | views[i], NULL, &k, NULL) == ERROR_SUCCESS);
        CHECK(RegSetValueExA(k, name, 0, REG_SZ, (const BYTE *)value, (DWORD)strlen(value) + 1) == ERROR_SUCCESS);
        RegCloseKey(k);
    }
}
static void guid_a(const GUID *g, char *out) { WCHAR w[40]; StringFromGUID2(g, w, 40); WideCharToMultiByte(CP_ACP, 0, w, -1, out, 40, NULL, NULL); }
static void reg_class(const GUID *clsid, const char *cmd)
{
    char g[40], key[200]; guid_a(clsid, g);
    snprintf(key, sizeof key, "Software\\Classes\\CLSID\\%s\\LocalServer32", g);
    set_value(key, NULL, cmd);
}
static void reg_itf(const GUID *iid, const GUID *ps, BOOL tlb)
{
    char g[40], p[40], key[200]; guid_a(iid, g); guid_a(ps, p);
    snprintf(key, sizeof key, "Software\\Classes\\Interface\\%s\\ProxyStubClsid32", g); set_value(key, NULL, p);
    if (!tlb) return;
    guid_a(&LIBID_TestLocalLib, p);
    snprintf(key, sizeof key, "Software\\Classes\\Interface\\%s\\TypeLib", g); set_value(key, NULL, p); set_value(key, "Version", "1.0");
}
static const GUID CLSID_PSOAInterface_ = { 0x00020424, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

/* the server's registration: LocalServer32 (this or the other architecture), the proxy/stub DLL, the type library */
static void register_all(BOOL cross)
{
    char dir[MAX_PATH], other[MAX_PATH + 40], cmd[MAX_PATH * 2], g[40], key[200];
    GetModuleFileNameA(NULL, dir, MAX_PATH);
    *strrchr(dir, '\\') = 0;
    BOOL is64 = sizeof(void *) == 8;
    snprintf(other, sizeof other, "%s\\..\\..\\%s\\tests", dir, is64 ? "build32" : "build");
    snprintf(cmd, sizeof cmd, "\"%s\\comlocal_server.exe\"", cross ? other : dir);
    reg_class(&CLSID_TestLocal, cmd);
    reg_class(&CLSID_TestSingle, cmd);
    snprintf(cmd, sizeof cmd, "\"%s\\comlocal_server.exe\" -mta", cross ? other : dir);
    reg_class(&CLSID_TestMta, cmd);
    snprintf(cmd, sizeof cmd, "\"%s\\comlocal_server.exe\" -noregister", dir);
    reg_class(&CLSID_TestFail, cmd);
    guid_a(&CLSID_TestPS, g);
    snprintf(key, sizeof key, "Software\\Classes\\CLSID\\%s\\InprocServer32", g);
    set_value(key, NULL, "comlocal_ps.dll");   /* each process loads its architecture's, next to its program */
    reg_itf(&IID_ITestCustom, &CLSID_TestPS, FALSE);
    reg_itf(&IID_ITestAuto, &CLSID_PSOAInterface_, TRUE);
    reg_itf(&IID_ITestCallback, &CLSID_PSOAInterface_, TRUE);
    guid_a(&LIBID_TestLocalLib, g);
    snprintf(key, sizeof key, "Software\\Classes\\TypeLib\\%s\\1.0\\0\\%s", g, is64 ? "win64" : "win32");
    snprintf(cmd, sizeof cmd, "%s\\comlocal_server.exe", dir); set_value(key, NULL, cmd);
    snprintf(key, sizeof key, "Software\\Classes\\TypeLib\\%s\\1.0\\0\\%s", g, is64 ? "win32" : "win64");
    snprintf(cmd, sizeof cmd, "%s\\comlocal_server.exe", other); set_value(key, NULL, cmd);
}

/* ---- a callback object of this apartment ---- */
static DWORD main_tid;
static LONG cb_calls, cb_wrong_thread;
static HRESULT WINAPI cb_qi(ITestCallback *i, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITestCallback)) { *out = i; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cb_addref(ITestCallback *i) { return 2; }
static ULONG WINAPI cb_release(ITestCallback *i) { return 1; }
static HRESULT WINAPI cb_call(ITestCallback *i, LONG n, LONG *r)
{
    cb_calls++;
    if (GetCurrentThreadId() != main_tid) cb_wrong_thread++;   /* STA objects are called on their thread */
    *r = n * 2;
    return S_OK;
}
static ITestCallbackVtbl cb_vtbl = { cb_qi, cb_addref, cb_release, cb_call };
static ITestCallback callback = { &cb_vtbl };

static ITestAuto *mta_obj;
static LONG mta_bad;
static DWORD WINAPI mta_thread(void *p)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IStream *st = p; ITestAuto *a = NULL;
    if (FAILED(CoGetInterfaceAndReleaseStream(st, &IID_ITestAuto, (void **)&a)) || !a) { mta_bad = 1000; CoUninitialize(); return 0; }
    for (int k = 0; k < 500; k++) { LONG s = 0; if (FAILED(ITestAuto_Add(a, k, 1, &s)) || s != k + 1) mta_bad++; }
    ITestAuto_Release(a);
    CoUninitialize();
    return 0;
}


/* ---- Explorer's ShellWindows: how Chromium / WebView2 start a process "as the user" from an elevated one ---- */
static const GUID SID_STopLevelBrowser_ = { 0x4C96BE40, 0x915C, 0x11CF, { 0x99, 0xD3, 0x00, 0xAA, 0x00, 0x4A, 0xE8, 0x37 } };
/* "elevation <file>": records whether this process runs elevated */
static int write_elevation(const char *file)
{
    HANDLE tok; TOKEN_ELEVATION el = { 0 }; DWORD len, n;
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok);
    GetTokenInformation(tok, TokenElevation, &el, sizeof el, &len);
    CloseHandle(tok);
    HANDLE f = CreateFileA(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(f, el.TokenIsElevated ? "elevated" : "filtered", 8, &n, NULL);
    CloseHandle(f);
    return 0;
}
/* "shellpath <file>" (run elevated): base/win/elevation_util.cc's RunDeElevated, step by step */
static int shell_path(const char *file)
{
    char exe[MAX_PATH], args[MAX_PATH + 20];
    int step = 0;
    if (!IsUserAnAdmin()) return 100;   /* the parent started this elevated (runas) */
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IShellWindows *sw = NULL; IDispatch *disp = NULL; IServiceProvider *sp = NULL; IShellBrowser *br = NULL;
    IShellView *view = NULL; IShellFolderViewDual *fv = NULL; IShellDispatch2 *sd = NULL;
    VARIANT loc, root, empty; long hwnd = 0;
    V_VT(&loc) = VT_I4; V_I4(&loc) = CSIDL_DESKTOP; VariantInit(&root); VariantInit(&empty);
    HRESULT hr = CoCreateInstance(&CLSID_ShellWindows, NULL, CLSCTX_LOCAL_SERVER, &IID_IShellWindows, (void **)&sw);
    if (FAILED(hr)) { printf("ShellWindows: %#lx\n", hr); return 101; }
    step++; if (IShellWindows_FindWindowSW(sw, &loc, &root, SWC_DESKTOP, &hwnd, SWFO_NEEDDISPATCH, &disp) != S_OK || !disp || !hwnd) return 101 + step;
    IDispatch *none = (IDispatch *)1; long h2 = 1;
    step++; if (IShellWindows_FindWindowSW(sw, &loc, &root, SWC_BROWSER, &h2, SWFO_NEEDDISPATCH, &none) != S_FALSE || none || h2) return 101 + step;
    step++; if (FAILED(IDispatch_QueryInterface(disp, &IID_IServiceProvider, (void **)&sp))) return 101 + step;
    step++; if (FAILED(IServiceProvider_QueryService(sp, &SID_STopLevelBrowser_, &IID_IShellBrowser, (void **)&br))) return 101 + step;
    step++; if (FAILED(IShellBrowser_QueryActiveShellView(br, &view)) || !view) return 101 + step;
    IDispatch_Release(disp); disp = NULL;
    step++; if (FAILED(IShellView_GetItemObject(view, SVGIO_BACKGROUND, &IID_IDispatch, (void **)&disp)) || !disp) return 101 + step;
    step++; if (FAILED(IDispatch_QueryInterface(disp, &IID_IShellFolderViewDual, (void **)&fv))) return 101 + step;
    IDispatch_Release(disp); disp = NULL;
    step++; if (FAILED(IShellFolderViewDual_get_Application(fv, &disp)) || !disp) return 101 + step;
    step++; if (FAILED(IDispatch_QueryInterface(disp, &IID_IShellDispatch2, (void **)&sd))) return 101 + step;
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(args, sizeof args, "elevation \"%s\"", file);
    WCHAR wexe[MAX_PATH], wargs[MAX_PATH + 20];
    MultiByteToWideChar(CP_ACP, 0, exe, -1, wexe, MAX_PATH); MultiByteToWideChar(CP_ACP, 0, args, -1, wargs, MAX_PATH + 20);
    VARIANT va; V_VT(&va) = VT_BSTR; V_BSTR(&va) = SysAllocString(wargs);
    BSTR bexe = SysAllocString(wexe);
    step++; if (FAILED(IShellDispatch2_ShellExecute(sd, bexe, va, empty, empty, empty))) return 101 + step;
    step++; if (IShellDispatch2_ShellExecute(sd, NULL, va, empty, empty, empty) != E_INVALIDARG) return 101 + step;   /* no file */
    SysFreeString(bexe); VariantClear(&va);
    IShellDispatch2_Release(sd); IDispatch_Release(disp); IShellFolderViewDual_Release(fv); IShellView_Release(view);
    IShellBrowser_Release(br); IServiceProvider_Release(sp); IShellWindows_Release(sw);
    CoUninitialize();
    return 0;
}
static void test_shell_windows(void)
{
    char tmp[MAX_PATH], file[MAX_PATH], exe[MAX_PATH], args[MAX_PATH + 20];
    GetTempPathA(MAX_PATH, tmp);
    snprintf(file, sizeof file, "%scomlocal-elev-%lu.txt", tmp, GetCurrentProcessId());
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(args, sizeof args, "shellpath \"%s\"", file);
    SHELLEXECUTEINFOA se = { sizeof se };
    se.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI; se.lpVerb = "runas"; se.lpFile = exe; se.lpParameters = args; se.nShow = SW_HIDE;
    CHECK(ShellExecuteExA(&se) && se.hProcess);
    if (!se.hProcess) return;
    DWORD code = 99;
    WaitForSingleObject(se.hProcess, 60000);
    GetExitCodeProcess(se.hProcess, &code);
    CloseHandle(se.hProcess);
    /* bug: CLSID_ShellWindows was not registered (REGDB_E_CLASSNOTREG): WebView2's browser could not start de-elevated */
    if (code) printf("FAIL: the ShellWindows path stopped at %lu\n", code), fails++;
    char got[16] = ""; DWORD n = 0;
    for (int i = 0; i < 200 && !got[0]; i++) {   /* the program Explorer started writes it */
        HANDLE f = CreateFileA(file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) { ReadFile(f, got, 8, &n, NULL); CloseHandle(f); got[n == 8 ? 8 : 0] = 0; }
        if (!got[0]) Sleep(50);
    }
    CHECK(!strcmp(got, "filtered"));   /* started with Explorer's (the user's) token, not the elevated caller's */
    DeleteFileA(file);
}

static BOOL wait_exit(DWORD pid, DWORD ms)
{
    HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, pid);
    if (!h) return TRUE;   /* gone already */
    BOOL r = WaitForSingleObject(h, ms) == WAIT_OBJECT_0;
    CloseHandle(h);
    return r;
}

/* the average time of an empty call */
static double round_trip(ITestCustom *c)
{
    LARGE_INTEGER f, t0, t1;
    QueryPerformanceFrequency(&f);
    for (int k = 0; k < 200; k++) ITestCustom_Ping(c);
    int n = 20000;
    QueryPerformanceCounter(&t0);
    for (int k = 0; k < n; k++) CHECK_HR(ITestCustom_Ping(c), S_OK);
    QueryPerformanceCounter(&t1);
    double us = (double)(t1.QuadPart - t0.QuadPart) * 1e6 / (double)f.QuadPart / n;
    CHECK(us < 2000);   /* the target is well under 20 us; a loaded machine (a full check) must not fail the test */
    if (us > 20) printf("NOTE: no verdict on the 20 us target (%.2f us)\n", us);
    return us;
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "elevation")) return write_elevation(argv[2]);
    if (argc > 2 && !strcmp(argv[1], "shellpath")) return shell_path(argv[2]);
    BOOL cross = argc > 1 && !strcmp(argv[1], "cross");
    main_tid = GetCurrentThreadId();
    CHECK_HR(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED), S_OK);
    register_all(cross);

    /* ---- misuse and failures ---- */
    void *p = (void *)1;
    CHECK_HR(CoCreateInstance(&CLSID_TestMissing, NULL, CLSCTX_LOCAL_SERVER, &IID_IUnknown, &p), REGDB_E_CLASSNOTREG);
    CHECK(p == NULL);
    p = (void *)1;
    /* bug: Titania answered every LocalServer32 class with CO_E_SERVER_EXEC_FAILURE; a server that exits without
     * registering still fails so */
    CHECK_HR(CoCreateInstance(&CLSID_TestFail, NULL, CLSCTX_LOCAL_SERVER, &IID_IUnknown, &p), CO_E_SERVER_EXEC_FAILURE);
    CHECK(p == NULL);
    CHECK_HR(CoCreateInstance(&CLSID_TestLocal, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, &p), REGDB_E_CLASSNOTREG);

    /* ---- activation and the type library marshaller ---- */
    ITestAuto *a = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_TestLocal, NULL, CLSCTX_LOCAL_SERVER, &IID_ITestAuto, (void **)&a);
    CHECK_HR(hr, S_OK);
    if (!a) { printf("COMLOCAL FAILED (no server)\n"); return 1; }
    LONG v = 0, pid = 0, tid = 0;
    CHECK_HR(ITestAuto_Add(a, 2, 40, &v), S_OK); CHECK(v == 42);
    CHECK_HR(ITestAuto_get_Pid(a, &pid), S_OK); CHECK(pid && (DWORD)pid != GetCurrentProcessId());
    CHECK_HR(ITestAuto_Thread(a, &tid), S_OK); CHECK(tid && (DWORD)tid != GetCurrentThreadId());
    BSTR s1 = SysAllocString(L"out-of-"), s2 = SysAllocString(L"process"), r = NULL;
    CHECK_HR(ITestAuto_Concat(a, s1, s2, &r), S_OK); CHECK(r && !wcscmp(r, L"out-of-process") && SysStringLen(r) == 14);
    SysFreeString(r); r = NULL;
    CHECK_HR(ITestAuto_Concat(a, NULL, s2, &r), S_OK); CHECK(r && !wcscmp(r, L"process"));   /* a NULL BSTR is an empty one */
    SysFreeString(r);
    double d = 0;
    CHECK_HR(ITestAuto_Scale(a, 1.5, 4.0f, &d), S_OK); CHECK(d == 6.0);   /* x64: float/double arguments in xmm registers */
    VARIANT in, out;
    V_VT(&in) = VT_BSTR; V_BSTR(&in) = s1; VariantInit(&out);
    CHECK_HR(ITestAuto_Echo(a, in, &out), S_OK); CHECK(V_VT(&out) == VT_BSTR && !wcscmp(V_BSTR(&out), L"out-of-"));
    VariantClear(&out);
    V_VT(&in) = VT_I4; V_I4(&in) = -7;
    CHECK_HR(ITestAuto_Echo(a, in, &out), S_OK); CHECK(V_VT(&out) == VT_I4 && V_I4(&out) == -7);
    V_VT(&in) = VT_UNKNOWN; V_UNKNOWN(&in) = (IUnknown *)&callback;   /* an interface in a variant comes back as our object */
    CHECK_HR(ITestAuto_Echo(a, in, &out), S_OK); CHECK(V_VT(&out) == VT_UNKNOWN && V_UNKNOWN(&out) == (IUnknown *)&callback);
    VariantClear(&out);
    SAFEARRAYBOUND b = { 4, 1 };
    SAFEARRAY *sa = SafeArrayCreate(VT_I4, 1, &b);
    LONG *data; SafeArrayAccessData(sa, (void **)&data); for (int k = 0; k < 4; k++) data[k] = k + 1; SafeArrayUnaccessData(sa);
    CHECK_HR(ITestAuto_Array(a, sa, &v), S_OK); CHECK(v == 10);
    V_VT(&in) = VT_ARRAY | VT_I4; V_ARRAY(&in) = sa;
    CHECK_HR(ITestAuto_Echo(a, in, &out), S_OK);
    CHECK(V_VT(&out) == (VT_ARRAY | VT_I4) && SafeArrayGetDim(V_ARRAY(&out)) == 1);
    if (V_VT(&out) == (VT_ARRAY | VT_I4)) { LONG lo = 0; SafeArrayGetLBound(V_ARRAY(&out), 1, &lo); CHECK(lo == 1); }
    VariantClear(&out);
    SafeArrayDestroy(sa);
    SysFreeString(s1); SysFreeString(s2);
    CHECK_HR(ITestAuto_Array(a, NULL, &v), E_INVALIDARG);   /* the server's own error comes back */

    /* ---- IDispatch: late binding, by-reference arguments, exceptions ---- */
    LPOLESTR names[2] = { (LPOLESTR)L"Add", (LPOLESTR)L"Nope" };
    DISPID ids[2] = { 0, 0 };
    CHECK_HR(ITestAuto_GetIDsOfNames(a, &IID_NULL, names, 2, 0, ids), DISP_E_UNKNOWNNAME);
    CHECK(ids[0] == 1 && ids[1] == DISPID_UNKNOWN);
    VARIANT args[2], res; LONG byref = 5; EXCEPINFO ei; UINT argerr = 0;
    V_VT(&args[1]) = VT_I4; V_I4(&args[1]) = 3;
    V_VT(&args[0]) = VT_I4 | VT_BYREF; V_I4REF(&args[0]) = &byref;
    DISPPARAMS dp = { args, NULL, 2, 0 };
    VariantInit(&res);
    CHECK_HR(ITestAuto_Invoke(a, 1, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, &argerr), S_OK);
    CHECK(V_VT(&res) == VT_I4 && V_I4(&res) == 8);
    CHECK(byref == 30);   /* the server wrote the by-reference argument */
    memset(&ei, 0, sizeof ei);
    CHECK_HR(ITestAuto_Invoke(a, 2, &IID_NULL, 0, DISPATCH_METHOD, &dp, NULL, &ei, NULL), DISP_E_EXCEPTION);
    CHECK(ei.scode == E_FAIL && ei.bstrDescription && !wcscmp(ei.bstrDescription, L"no Concat through Invoke"));
    SysFreeString(ei.bstrDescription);
    CHECK_HR(ITestAuto_Invoke(a, 99, &IID_NULL, 0, DISPATCH_METHOD, &dp, NULL, NULL, NULL), DISP_E_MEMBERNOTFOUND);

    /* ---- callbacks into this STA while it waits ---- */
    v = 0;
    CHECK_HR(ITestAuto_Callback(a, &callback, 5, &v), S_OK);
    CHECK(v == 20 && cb_calls == 5 && !cb_wrong_thread);

    /* ---- the proxy/stub DLL ---- */
    ITestCustom *c = NULL;
    CHECK_HR(ITestAuto_QueryInterface(a, &IID_ITestCustom, (void **)&c), S_OK);
    if (c) {
        LONG vals[5] = { 1, 2, 3, 4, 5 }, sum = 0;
        CHECK_HR(ITestCustom_Sum(c, 5, vals, &sum), S_OK); CHECK(sum == 15);
        CHECK_HR(ITestCustom_Sum(c, 0, vals, &sum), S_OK); CHECK(sum == 0);
        CHECK_HR(ITestCustom_Sum(c, 1, vals, NULL), HRESULT_FROM_WIN32(RPC_X_NULL_REF_POINTER));   /* [out] pointers are reference pointers */
        WCHAR *name = NULL;
        CHECK_HR(ITestCustom_Name(c, L"world", &name), S_OK); CHECK(name && !wcscmp(name, L"hello world"));
        CoTaskMemFree(name);
        BYTE buf[8] = { 0 };
        CHECK_HR(ITestCustom_Fill(c, 8, buf), S_OK); CHECK(buf[0] == 0 && buf[1] == 3 && buf[7] == 21);
        CHECK_HR(ITestCustom_Fill(c, 0, buf), S_FALSE);   /* success codes other than S_OK come through */
        RECT rc = { 1, 2, 3, 4 }, ro = { 0 };
        CHECK_HR(ITestCustom_Rect(c, &rc, &ro), S_OK); CHECK(ro.left == 2 && ro.top == 4 && ro.right == 6 && ro.bottom == 8);
        LONG io = 21; LONGLONG h = 0;
        CHECK_HR(ITestCustom_Twice(c, &io, 0x100000000LL, 3.0, &h), S_OK); CHECK(io == 42 && h == 0x200000003LL);
        ITestAuto *a2 = NULL;
        CHECK_HR(ITestCustom_GetObj(c, &IID_ITestAuto, (void **)&a2), S_OK);
        IUnknown *u1 = NULL, *u2 = NULL;
        if (a2) {
            /* one proxy (identity) per remote object */
            ITestAuto_QueryInterface(a, &IID_IUnknown, (void **)&u1); ITestAuto_QueryInterface(a2, &IID_IUnknown, (void **)&u2);
            CHECK(u1 && u1 == u2);
            if (u1) IUnknown_Release(u1);
            if (u2) IUnknown_Release(u2);
            ITestAuto_Release(a2);
        }
        a2 = (ITestAuto *)1;
        CHECK_HR(ITestCustom_GetObj(c, &IID_Unregistered, (void **)&a2), E_NOINTERFACE); CHECK(a2 == NULL);

        printf("comlocal: call round trip, single-threaded server: %.2f us%s\n", round_trip(c), cross ? " (across architectures)" : "");
        ITestCustom_Release(c);
    }
    IUnknown *none = (IUnknown *)1;
    CHECK_HR(ITestAuto_QueryInterface(a, &IID_Unregistered, (void **)&none), E_NOINTERFACE); CHECK(none == NULL);
    CHECK_HR(ITestAuto_QueryInterface(a, &IID_IPersist, (void **)&none), E_NOINTERFACE);   /* the object has no IPersist */

    /* ---- MTA threads use the object at the same time ---- */
    IStream *st1, *st2;
    CHECK_HR(CoMarshalInterThreadInterfaceInStream(&IID_ITestAuto, (IUnknown *)a, &st1), S_OK);
    CHECK_HR(CoMarshalInterThreadInterfaceInStream(&IID_ITestAuto, (IUnknown *)a, &st2), S_OK);
    HANDLE th[2] = { CreateThread(NULL, 0, mta_thread, st1, 0, NULL), CreateThread(NULL, 0, mta_thread, st2, 0, NULL) };
    WaitForMultipleObjects(2, th, TRUE, 30000);
    CloseHandle(th[0]); CloseHandle(th[1]);
    CHECK(!mta_bad);

    /* ---- marshalling for another process: this process gets its own object back ---- */
    IStream *ms = NULL;
    ULONG msz = 0, msz_in = 0;
    CHECK_HR(CoGetMarshalSizeMax(&msz, &IID_ITestCallback, (IUnknown *)&callback, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL), S_OK);
    CHECK_HR(CoGetMarshalSizeMax(&msz_in, &IID_ITestCallback, (IUnknown *)&callback, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL), S_OK);
    CHECK(msz > 48 && msz_in == 48 + 16);   /* an object reference for another process; a cookie within this one */
    CHECK_HR(CreateStreamOnHGlobal(NULL, TRUE, &ms), S_OK);
    CHECK_HR(CoMarshalInterface(ms, &IID_ITestCallback, (IUnknown *)&callback, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL), S_OK);
    LARGE_INTEGER zero = { 0 };
    ULARGE_INTEGER written;
    IStream_Seek(ms, zero, STREAM_SEEK_CUR, &written);
    CHECK(written.QuadPart && written.QuadPart <= msz);
    IStream_Seek(ms, zero, STREAM_SEEK_SET, NULL);
    ITestCallback *back = NULL;
    CHECK_HR(CoUnmarshalInterface(ms, &IID_ITestCallback, (void **)&back), S_OK); CHECK(back == &callback);
    IStream_Seek(ms, zero, STREAM_SEEK_SET, NULL);
    CHECK_HR(CoMarshalInterface(ms, &IID_ITestAuto, (IUnknown *)a, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL), S_OK);   /* a proxy: the server's object */
    IStream_Seek(ms, zero, STREAM_SEEK_SET, NULL);
    CHECK_HR(CoReleaseMarshalData(ms), S_OK);
    IStream_Release(ms);

    /* ---- the running object table across processes ---- */
    IUnknown *active = NULL;
    CHECK_HR(GetActiveObject(&CLSID_TestLocal, NULL, &active), MK_E_UNAVAILABLE);
    CHECK_HR(ITestAuto_QueryInterface(a, &IID_ITestCustom, (void **)&c), S_OK);
    if (c) {
        CHECK_HR(ITestCustom_Rot(c, TRUE), S_OK);
        CHECK_HR(GetActiveObject(&CLSID_TestLocal, NULL, &active), S_OK);
        if (active) {
            ITestAuto *ra = NULL; LONG rpid = 0;
            CHECK_HR(IUnknown_QueryInterface(active, &IID_ITestAuto, (void **)&ra), S_OK);
            if (ra) { CHECK_HR(ITestAuto_get_Pid(ra, &rpid), S_OK); CHECK(rpid == pid); ITestAuto_Release(ra); }
            IUnknown_Release(active);
        }
        CHECK_HR(ITestCustom_Rot(c, FALSE), S_OK);
        active = (IUnknown *)1;
        CHECK_HR(GetActiveObject(&CLSID_TestLocal, NULL, &active), MK_E_UNAVAILABLE);
        ITestCustom_Release(c);
    }

    /* ---- multiple use: one server; single use: a server per activation ---- */
    ITestAuto *m2 = NULL, *s_a = NULL, *s_b = NULL;
    LONG pm = 0, pa = 0, pb = 0;
    CHECK_HR(CoCreateInstance(&CLSID_TestLocal, NULL, CLSCTX_LOCAL_SERVER, &IID_ITestAuto, (void **)&m2), S_OK);
    if (m2) { ITestAuto_get_Pid(m2, &pm); CHECK(pm == pid); ITestAuto_Release(m2); }
    CHECK_HR(CoCreateInstance(&CLSID_TestSingle, NULL, CLSCTX_LOCAL_SERVER, &IID_ITestAuto, (void **)&s_a), S_OK);
    CHECK_HR(CoCreateInstance(&CLSID_TestSingle, NULL, CLSCTX_LOCAL_SERVER, &IID_ITestAuto, (void **)&s_b), S_OK);
    if (s_a) ITestAuto_get_Pid(s_a, &pa);
    if (s_b) ITestAuto_get_Pid(s_b, &pb);
    CHECK(pa && pb && pa != pb);
    CHECK(pa == pid);   /* the multiple-use server registered the single-use class too: its first use was there */
    if (s_a) ITestAuto_Release(s_a);
    if (s_b) ITestAuto_Release(s_b);
    CHECK(wait_exit((DWORD)pb, 10000));   /* CoReleaseServerProcess reached zero there */

    /* ---- a multithreaded server: calls run on its COM threads ---- */
    ITestCustom *mc = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_TestMta, NULL, CLSCTX_LOCAL_SERVER, &IID_ITestCustom, (void **)&mc), S_OK);
    if (mc) {
        ITestAuto *ma = NULL; LONG mpid = 0, t1 = 0, t2 = 0;
        CHECK_HR(ITestCustom_QueryInterface(mc, &IID_ITestAuto, (void **)&ma), S_OK);
        if (ma) {
            CHECK_HR(ITestAuto_get_Pid(ma, &mpid), S_OK); CHECK(mpid && mpid != pid);
            CHECK_HR(ITestAuto_Thread(ma, &t1), S_OK); CHECK_HR(ITestAuto_Thread(ma, &t2), S_OK);
            CHECK(t1 && t1 == t2);   /* one thread serves this caller's connection */
            v = 0;
            CHECK_HR(ITestAuto_Callback(ma, &callback, 3, &v), S_OK);   /* the callback still runs on this STA's thread */
            CHECK(v == 6 && !cb_wrong_thread);
            ITestAuto_Release(ma);
        }
        printf("comlocal: call round trip, multithreaded server: %.2f us\n", round_trip(mc));
        ITestCustom_Release(mc);
        if (mpid) CHECK(wait_exit((DWORD)mpid, 10000));
    }

    /* ---- aggregation is not possible across processes ---- */
    IClassFactory *cf = NULL;
    CHECK_HR(CoGetClassObject(&CLSID_TestLocal, CLSCTX_LOCAL_SERVER, NULL, &IID_IClassFactory, (void **)&cf), S_OK);
    if (cf) {
        IUnknown *agg = (IUnknown *)1;
        CHECK_HR(IClassFactory_CreateInstance(cf, (IUnknown *)&callback, &IID_IUnknown, (void **)&agg), CLASS_E_NOAGGREGATION);
        CHECK(agg == NULL);
        IClassFactory_Release(cf);
    }

    /* ---- the last reference ends the server; its proxies then fail ---- */
    ITestAuto *keep = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_TestLocal, NULL, CLSCTX_LOCAL_SERVER, &IID_ITestAuto, (void **)&keep), S_OK);
    LONG kp = 0;
    if (keep) ITestAuto_get_Pid(keep, &kp);
    CHECK(kp == pid);
    ITestAuto_Release(a);
    CHECK(!wait_exit((DWORD)pid, 300));   /* keep still holds it */
    HANDLE ph = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, (DWORD)pid);
    CHECK(ph != NULL);
    if (ph && keep) {
        CHECK(TerminateProcess(ph, 1));
        WaitForSingleObject(ph, 10000);
        v = 1;
        CHECK_HR(ITestAuto_Add(keep, 1, 1, &v), HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE));
    }
    if (ph) CloseHandle(ph);
    if (keep) ITestAuto_Release(keep);
    CHECK(wait_exit((DWORD)pid, 10000));

    /* a fresh server after that */
    CHECK_HR(CoCreateInstance(&CLSID_TestLocal, NULL, CLSCTX_LOCAL_SERVER, &IID_ITestAuto, (void **)&a), S_OK);
    if (a) {
        LONG np = 0;
        CHECK_HR(ITestAuto_get_Pid(a, &np), S_OK); CHECK(np && np != pid);
        ITestAuto_Release(a);
        CHECK(wait_exit((DWORD)np, 10000));   /* released: that server ends by itself */
    }
    if (!cross) test_shell_windows();
    CoUninitialize();
    if (!fails) printf("COMLOCAL OK\n");
    return fails != 0;
}
