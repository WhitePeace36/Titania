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
static void reg_itf(const GUID *iid, const GUID *ps)
{
    char g[40], p[40], key[200]; guid_a(iid, g); guid_a(ps, p);
    snprintf(key, sizeof key, "Software\\Classes\\Interface\\%s\\ProxyStubClsid32", g); set_value(key, NULL, p);
}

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
    reg_itf(&IID_ITestCustom, &CLSID_TestPS);
    /* the automation interfaces and both libraries for this architecture: RegisterTypeLib through LoadTypeLibEx, as
     * an installer does (Interface\{iid}\ProxyStubClsid32 = PSOAInterface, TypeLib; TypeLib\{lib}\1.0\0\win32|64) */
    WCHAR wpath[MAX_PATH + 40]; ITypeLib *tl = NULL; char v[64]; DWORD n = sizeof v;
    swprintf(wpath, MAX_PATH + 40, L"%hs\\comlocal_imp.tlb", dir);
    CHECK_HR(LoadTypeLibEx(wpath, REGKIND_REGISTER, &tl), S_OK);
    if (tl) ITypeLib_Release(tl);
    tl = NULL;
    swprintf(wpath, MAX_PATH + 40, L"%hs\\comlocal_server.exe", dir);   /* its TYPELIB resource */
    CHECK_HR(LoadTypeLibEx(wpath, REGKIND_REGISTER, &tl), S_OK);
    if (tl) ITypeLib_Release(tl);
    guid_a(&IID_ITestAuto, g);
    snprintf(key, sizeof key, "Interface\\%s\\ProxyStubClsid32", g);
    CHECK(!RegGetValueA(HKEY_CLASSES_ROOT, key, NULL, RRF_RT_REG_SZ, NULL, v, &n) && !strcmp(v, "{00020424-0000-0000-C000-000000000046}"));
    /* the other architecture's paths (the server in cross mode loads its own platform's) */
    static const GUID LIBID_TestImportLib_ = { 0x7a3c1e30, 0x5b2d, 0x4c8e, { 0x9f, 0x61, 0x0d, 0x2b, 0x3a, 0x4c, 0x5e, 0x01 } };
    guid_a(&LIBID_TestImportLib_, g);   /* the library comlocal.tlb imports TEST_COLOR and TestMode from */
    snprintf(key, sizeof key, "Software\\Classes\\TypeLib\\%s\\1.0\\0\\%s", g, is64 ? "win32" : "win64");
    snprintf(cmd, sizeof cmd, "%s\\comlocal_imp.tlb", other); set_value(key, NULL, cmd);
    guid_a(&LIBID_TestLocalLib, g);
    snprintf(key, sizeof key, "Software\\Classes\\TypeLib\\%s\\1.0\\0\\%s", g, is64 ? "win32" : "win64");
    snprintf(cmd, sizeof cmd, "%s\\comlocal_server.exe", other); set_value(key, NULL, cmd);
}

static void delete_reg_guid(HKEY root, const char *parent, const GUID *id)
{
    static const REGSAM views[2] = { KEY_WOW64_64KEY, KEY_WOW64_32KEY };
    char g[40]; guid_a(id, g);
    for (int i = 0; i < 2; i++) {
        HKEY pk = NULL;
        if (RegOpenKeyExA(root, parent, 0, KEY_ALL_ACCESS | views[i], &pk) == ERROR_SUCCESS) {
            RegDeleteTreeA(pk, g);
            RegCloseKey(pk);
        }
    }
}

static void unregister_all(void)
{
    static const GUID LIBID_TestImportLib_ = { 0x7a3c1e30, 0x5b2d, 0x4c8e, { 0x9f, 0x61, 0x0d, 0x2b, 0x3a, 0x4c, 0x5e, 0x01 } };
    static const GUID *const clsids[] = { &CLSID_TestLocal, &CLSID_TestSingle, &CLSID_TestMta, &CLSID_TestFail, &CLSID_TestPS };
    static const GUID *const iids[] = { &IID_ITestCustom, &IID_ITestCallback, &IID_ITestAuto, &IID_ITestTlb };
    static const GUID *const libids[] = { &LIBID_TestImportLib_, &LIBID_TestLocalLib };
    BOOL is64 = sizeof(void *) == 8;
    UnRegisterTypeLib(&LIBID_TestLocalLib, 1, 0, LOCALE_NEUTRAL, is64 ? SYS_WIN64 : SYS_WIN32);
    UnRegisterTypeLib(&LIBID_TestImportLib_, 1, 0, LOCALE_NEUTRAL, is64 ? SYS_WIN64 : SYS_WIN32);
    for (size_t i = 0; i < sizeof clsids / sizeof *clsids; i++)
        delete_reg_guid(HKEY_CURRENT_USER, "Software\\Classes\\CLSID", clsids[i]);
    for (size_t i = 0; i < sizeof iids / sizeof *iids; i++) {
        delete_reg_guid(HKEY_CURRENT_USER, "Software\\Classes\\Interface", iids[i]);
        delete_reg_guid(HKEY_LOCAL_MACHINE, "Software\\Classes\\Interface", iids[i]);
    }
    for (size_t i = 0; i < sizeof libids / sizeof *libids; i++) {
        delete_reg_guid(HKEY_CURRENT_USER, "Software\\Classes\\TypeLib", libids[i]);
        delete_reg_guid(HKEY_LOCAL_MACHINE, "Software\\Classes\\TypeLib", libids[i]);
    }
}

/* ---- a callback object of this apartment ---- */
static DWORD main_tid;
static LONG cb_calls, cb_wrong_thread;
static HRESULT WINAPI cb_qi(ITestCallback *i, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITestCallback)) { *out = i; i->lpVtbl->AddRef(i); return S_OK; }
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
static LONG cb_refs;   /* references COM holds on callback */
static ULONG WINAPI cbc_addref(ITestCallback *i) { return (ULONG)InterlockedIncrement(&cb_refs) + 1; }
static ULONG WINAPI cbc_release(ITestCallback *i) { return (ULONG)InterlockedDecrement(&cb_refs) + 1; }
static ITestCallbackVtbl cb_vtbl = { cb_qi, cbc_addref, cbc_release, cb_call };
/* pumps this STA (COM releases its objects through posted messages) until *v == want, at most ms */
static BOOL pump_until(volatile LONG *v, LONG want, DWORD ms)
{
    DWORD t0 = GetTickCount();
    MSG msg;
    while (*v != want && GetTickCount() - t0 < ms) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
        if (*v != want) MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_ALLINPUT);
    }
    return *v == want;
}
static ITestCallback callback = { &cb_vtbl };

/* a callback whose QueryInterface marshals another object for another process (review 103 F7: COM ran
 * QueryInterface under its export lock, and this deadlocked) */
static LONG reent_qis;
static HRESULT WINAPI re_qi(ITestCallback *i, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_ITestCallback)) {
        IStream *st = NULL;
        if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &st))) {
            LARGE_INTEGER zero = { 0 };
            if (SUCCEEDED(CoMarshalInterface(st, &IID_ITestCallback, (IUnknown *)&callback, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL))) {
                IStream_Seek(st, zero, STREAM_SEEK_SET, NULL);
                CoReleaseMarshalData(st);
                reent_qis++;
            }
            IStream_Release(st);
        }
    }
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITestCallback)) { *out = i; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI re_call(ITestCallback *i, LONG n, LONG *r) { *r = n * 3; return S_OK; }
static ITestCallbackVtbl re_vtbl = { re_qi, cb_addref, cb_release, re_call };
static ITestCallback reentrant = { &re_vtbl };

/* an object that counts its references */
static LONG cnt_refs;
static HRESULT WINAPI cnt_qi(ITestCallback *i, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITestCallback)) { *out = i; InterlockedIncrement(&cnt_refs); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cnt_addref(ITestCallback *i) { return InterlockedIncrement(&cnt_refs); }
static ULONG WINAPI cnt_release(ITestCallback *i) { return InterlockedDecrement(&cnt_refs); }
static ITestCallbackVtbl cnt_vtbl = { cnt_qi, cnt_addref, cnt_release, cb_call };
static ITestCallback counted = { &cnt_vtbl };

#ifdef __i386__
/* calls the stdcall function fn with n dwords and returns how far esp moved: 0 when it popped exactly them
 * (review 103 F2: a proxy of a method without a description popped only `this`) */
int call_esp_delta(void *fn, const DWORD *args, int n, HRESULT *hr);
asm(".globl _call_esp_delta\n_call_esp_delta:\n"
    "pushl %ebp\nmovl %esp, %ebp\npushl %esi\npushl %edi\npushl %ebx\n"
    "movl 8(%ebp), %eax\nmovl 12(%ebp), %esi\nmovl 16(%ebp), %ecx\nmovl %esp, %ebx\n"
    "leal (%esi,%ecx,4), %edi\n"
    "1:\ntestl %ecx, %ecx\njz 2f\nsubl $4, %edi\npushl (%edi)\ndecl %ecx\njmp 1b\n"
    "2:\ncall *%eax\nmovl %esp, %ecx\nsubl %ebx, %ecx\nmovl %ebx, %esp\n"
    "movl 20(%ebp), %edx\nmovl %eax, (%edx)\nmovl %ecx, %eax\n"
    "popl %ebx\npopl %edi\npopl %esi\npopl %ebp\nret\n");
#endif
/* a method's result through its vtable slot; i386: also that the stack stayed balanced */
static HRESULT call_slot(void *itf, int slot, const DWORD *args, int n, int *delta)
{
    void *fn = (*(void ***)itf)[slot];
    *delta = 0;
#ifdef __i386__
    DWORD a[16]; HRESULT hr = 0;
    a[0] = (DWORD)itf; memcpy(a + 1, args, n * 4);
    *delta = call_esp_delta(fn, a, n + 1, &hr);
    return hr;
#else
    (void)n;
    return ((HRESULT (WINAPI *)(void *, DWORD_PTR, DWORD_PTR, DWORD_PTR, DWORD_PTR))fn)(itf, args[0], args[1], args[2], args[3]);
#endif
}

/* a callback that ends its apartment (CoUninitialize) inside the incoming call, while the thread's outer
 * call still waits for its reply (review 103 R4: the wait went on with a freed apartment record) */
static HRESULT WINAPI un_call(ITestCallback *i, LONG n, LONG *r) { CoUninitialize(); *r = n + 1; return S_OK; }
static ITestCallbackVtbl un_vtbl = { cb_qi, cb_addref, cb_release, un_call };
static ITestCallback uninit_cb = { &un_vtbl };
static volatile LONG uninit_ok;
static DWORD WINAPI uninit_thread(void *p)
{
    ITestAuto *a = NULL; LONG v = 0;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (FAILED(CoCreateInstance(&CLSID_TestLocal, NULL, CLSCTX_LOCAL_SERVER, &IID_ITestAuto, (void **)&a)) || !a) return 0;
    HRESULT hr = ITestAuto_Callback(a, &uninit_cb, 1, &v);
    uninit_ok = hr == S_OK && v == 1;
    if (!uninit_ok) printf("uninit callback: %#lx, %ld\n", hr, v);
    ITestAuto_Release(a);
    return 0;
}
/* a window of this thread that another thread sends a message to while this one waits for a COM call */
static volatile LONG in_call, sent_seen_in_call;
static HWND sm_hwnd;
static LRESULT WINAPI sm_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_USER + 7) { sent_seen_in_call = in_call; return 77; }
    return DefWindowProcW(h, m, w, l);
}
static volatile LONG sm_ok; static DWORD_PTR sm_res;
static DWORD WINAPI sm_thread(void *p)
{
    Sleep(150);
    sm_ok = SendMessageTimeoutW(sm_hwnd, WM_USER + 7, 0, 0, SMTO_NORMAL, 5000, &sm_res) != 0;
    return 0;
}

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
    if (CoAllowSetForegroundWindow((IUnknown *)sw, NULL) != S_OK) return 120;   /* Windows 11, sweep166 CoAllowSetForegroundWindow.ShellWindows */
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
    /* NameSpace(VARIANT, Folder **) has no description: E_NOTIMPL, and on i386 its 24 bytes popped (review 103 F2) */
    Folder *fo = NULL; int delta = 0;
    VARIANT ns; V_VT(&ns) = VT_I4; V_I4(&ns) = 0;
#ifdef _WIN64
    step++; if (IShellDispatch2_NameSpace(sd, ns, &fo) != E_NOTIMPL || fo) return 101 + step;
#else
    DWORD nsa[5]; memcpy(nsa, &ns, 16); nsa[4] = (DWORD)&fo;
    step++; if (call_slot(sd, 9, nsa, 5, &delta) != E_NOTIMPL || delta || fo) return 101 + step;
#endif
    (void)delta;
    IShellDispatch2_Release(sd); IDispatch_Release(disp); IShellFolderViewDual_Release(fv); IShellView_Release(view);
    IShellBrowser_Release(br); IServiceProvider_Release(sp); IShellWindows_Release(sw);
    /* bug (review 103 F12): a client that keeps only the class object did not keep Explorer: it exited after
     * 10 s without objects, and the factory's CreateInstance failed */
    IClassFactory *swf = NULL;
    step++; if (FAILED(CoGetClassObject(&CLSID_ShellWindows, CLSCTX_LOCAL_SERVER, NULL, &IID_IClassFactory, (void **)&swf)) || !swf) return 101 + step;
    Sleep(12500);
    sw = NULL;
    step++; hr = IClassFactory_CreateInstance(swf, NULL, &IID_IShellWindows, (void **)&sw);
    if (FAILED(hr) || !sw) { printf("ShellWindows factory after 12 s: %#lx\n", hr); return 101 + step; }
    IShellWindows_Release(sw); IClassFactory_Release(swf);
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

/* tests/comlocal_fuzz.py: "fuzzhost DIR" activates the server and writes the object references of an
 * ITestCustom and an ITestAuto (marshalled for another process) to DIR/custom.bin and DIR/auto.bin, waits
 * for DIR/done, then checks that the server still works. "nocom": out-of-process COM must be off (the
 * runtime directory is not private); "comok": it works. */
static BOOL write_ref(const char *dir, const char *name, REFIID iid, IUnknown *u)
{
    char f[MAX_PATH]; IStream *st = NULL; HGLOBAL hg = NULL; DWORD n = 0;
    snprintf(f, sizeof f, "%s\\%s", dir, name);
    if (FAILED(CreateStreamOnHGlobal(NULL, TRUE, &st))) return FALSE;
    BOOL ok = SUCCEEDED(CoMarshalInterface(st, iid, u, MSHCTX_LOCAL, NULL, MSHLFLAGS_TABLESTRONG)) && SUCCEEDED(GetHGlobalFromStream(st, &hg));
    if (ok) {
        STATSTG ss; IStream_Stat(st, &ss, STATFLAG_NONAME);
        HANDLE h = CreateFileA(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        ok = h != INVALID_HANDLE_VALUE && WriteFile(h, GlobalLock(hg), (DWORD)ss.cbSize.QuadPart, &n, NULL);
        GlobalUnlock(hg);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }
    if (ok) { LARGE_INTEGER zero = { 0 }; IStream_Seek(st, zero, STREAM_SEEK_SET, NULL); CoReleaseMarshalData(st); }   /* the peer only needs the numbers */
    IStream_Release(st);
    return ok;
}
static int fuzz_host(const char *dir)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    register_all(FALSE);
    ITestAuto *a = NULL; ITestCustom *c = NULL;
    if (FAILED(CoCreateInstance(&CLSID_TestLocal, NULL, CLSCTX_LOCAL_SERVER, &IID_ITestAuto, (void **)&a)) || !a) {
        unregister_all(); CoUninitialize(); printf("FUZZHOST: no server\n"); return 1;
    }
    CHECK_HR(ITestAuto_QueryInterface(a, &IID_ITestCustom, (void **)&c), S_OK);
    CHECK(c && write_ref(dir, "custom.bin", &IID_ITestCustom, (IUnknown *)c));
    CHECK(write_ref(dir, "auto.bin", &IID_ITestAuto, (IUnknown *)a));
    char f[MAX_PATH]; snprintf(f, sizeof f, "%s\\ready", dir);
    HANDLE h = CreateFileA(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); CloseHandle(h);
    snprintf(f, sizeof f, "%s\\done", dir);
    for (int i = 0; i < 6000 && GetFileAttributesA(f) == INVALID_FILE_ATTRIBUTES; i++) Sleep(50);
    LONG v = 0, vals[3] = { 1, 2, 3 };
    CHECK_HR(ITestAuto_Add(a, 2, 3, &v), S_OK); CHECK(v == 5);   /* the server survived the malformed messages */
    if (c) { CHECK_HR(ITestCustom_Sum(c, 3, vals, &v), S_OK); CHECK(v == 6); ITestCustom_Release(c); }
    ITestAuto_Release(a);
    unregister_all();
    CoUninitialize();
    printf(fails ? "FUZZHOST FAILED\n" : "FUZZHOST OK\n");
    return fails != 0;
}
static int com_mode(BOOL want_ok)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    register_all(FALSE);
    ITestAuto *a = (ITestAuto *)1;
    HRESULT hr = CoCreateInstance(&CLSID_TestLocal, NULL, CLSCTX_LOCAL_SERVER, &IID_ITestAuto, (void **)&a);
    if (want_ok) {
        LONG v = 0;
        CHECK_HR(hr, S_OK);
        if (a && hr == S_OK) { CHECK_HR(ITestAuto_Add(a, 1, 2, &v), S_OK); CHECK(v == 3); ITestAuto_Release(a); }
    } else {
        /* bug (review 103 F6): a runtime directory another user could have made or linked was used anyway */
        CHECK_HR(hr, CO_E_SERVER_EXEC_FAILURE);
        CHECK(a == NULL);
    }
    unregister_all();
    CoUninitialize();
    printf(fails ? "COMMODE FAILED\n" : "COMMODE OK\n");
    return fails != 0;
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "fuzzhost")) return fuzz_host(argv[2]);
    if (argc > 1 && !strcmp(argv[1], "nocom")) return com_mode(FALSE);
    if (argc > 1 && !strcmp(argv[1], "comok")) return com_mode(TRUE);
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
    if (!a) { unregister_all(); CoUninitialize(); printf("COMLOCAL FAILED (no server)\n"); return 1; }
    LONG v = 0, pid = 0, tid = 0;
    CHECK_HR(ITestAuto_Add(a, 2, 40, &v), S_OK); CHECK(v == 42);
    CHECK_HR(CoAllowSetForegroundWindow((IUnknown *)a, NULL), S_OK);   /* the proxy of another process's object */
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
    /* bug: the reference that came back carried no reference of its own; the server released its proxy
     * before replying, on another connection, and that release could disconnect our object before the
     * reply was unmarshalled (CO_E_OBJNOTCONNECTED, about 1 in 5 runs under load). The data keeps the
     * object connected, as on Windows; repeated, the race was lost in most runs. */
    int echo_bad = 0;
    CHECK(pump_until(&cb_refs, 0, 5000));   /* the echo above released all it took (its release is posted) */
    for (int k = 0; k < 200; k++) {
        VariantInit(&out);
        if (ITestAuto_Echo(a, in, &out) != S_OK || V_VT(&out) != VT_UNKNOWN || V_UNKNOWN(&out) != (IUnknown *)&callback) echo_bad++;
        VariantClear(&out);
    }
    CHECK(echo_bad == 0);
    if (echo_bad) printf("comlocal: %d of 200 echoes of our own object failed\n", echo_bad);
    /* review 149 F1: the reference the data carried back went to a bucket nothing reclaimed; every one is gone */
    CHECK(pump_until(&cb_refs, 0, 5000));
    if (cb_refs) printf("comlocal: callback references %ld, want 0\n", cb_refs);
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

    /* ---- type library marshalling: imported types, record cycles, unsupported methods ---- */
    ITestTlb *tl = NULL;
    CHECK_HR(ITestAuto_QueryInterface(a, &IID_ITestTlb, (void **)&tl), S_OK);
    if (tl) {
        LONG r2 = 0;
        /* bug (review 103 F9): an imported alias/enum was marshalled as an interface pointer (a crash) */
        CHECK_HR(ITestTlb_Color(tl, 0x123456, &r2), S_OK); CHECK(r2 == 0x123456);
        CHECK_HR(ITestTlb_Mode(tl, TEST_MODE_B, &r2), S_OK); CHECK(r2 == 20);
        CHECK_HR(ITestTlb_Add2(tl, 5, 6, &r2), S_OK); CHECK(r2 == 11);
        /* types imported from stdole2.tlb (bug: it was not registered: no description, E_NOTIMPL) */
        r2 = 0;
        CHECK_HR(ITestTlb_OleColor(tl, 0x00FF8040, &r2), S_OK); CHECK(r2 == 0x00FF8041);
        r2 = -1;
        CHECK_HR(ITestTlb_Font(tl, NULL, &r2), S_OK); CHECK(r2 == 0);
        /* records by value: flat (4 bytes, a register / stack word) and with a BSTR (indirect on x64) */
        TestPrio pr = { 0x80 };   /* .NET's SvcWorkerPriority: HIGH_PRIORITY_CLASS */
        r2 = 0;
        CHECK_HR(ITestTlb_Prio(tl, pr, &r2), S_OK); CHECK(r2 == 0x81);
        TestPair pa = { 10, SysAllocString(L"abc"), 200.0 };
        r2 = 0;
        CHECK_HR(ITestTlb_Pair(tl, 5, pa, &r2), S_OK); CHECK(r2 == 218);
        SysFreeString(pa.s); pa.s = NULL;
        CHECK_HR(ITestTlb_Pair(tl, 5, pa, &r2), S_OK); CHECK(r2 == 115);
        /* a self-referencing record is not marshalled (bug: the description recursed until the stack overflowed) */
        TestNode nd = { 4, NULL };
        CHECK_HR(ITestTlb_Node(tl, &nd, &r2), E_NOTIMPL);
        int delta = 0;
#ifdef _WIN64
        CHECK_HR(ITestTlb_NodeVal(tl, nd, 1, &r2), E_NOTIMPL);
#else
        DWORD na[4] = { (DWORD)nd.v, (DWORD)nd.next, 1, (DWORD)&r2 };   /* TestNode by value: 8 bytes */
        CHECK_HR(call_slot(tl, 6, na, 4, &delta), E_NOTIMPL); CHECK(delta == 0);   /* review 103 F2 */
#endif
        (void)delta;
        ITestTlb_Release(tl);
    }

    /* ---- malformed values: nesting, element types, a call that cannot be sent ---- */
    /* bug (review 103 F8): a by-reference variant chain recursed without bound (here a cycle) */
    VARIANT self; V_VT(&self) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&self) = &self;
    VariantInit(&out);
    CHECK_HR(ITestAuto_Echo(a, self, &out), HRESULT_FROM_WIN32(RPC_X_BAD_STUB_DATA));
    {   /* an array of BSTRs for SAFEARRAY(LONG): the server refuses it (bug: the callee read the pointers as numbers) */
        SAFEARRAYBOUND sb = { 2, 0 };
        SAFEARRAY *bs = SafeArrayCreate(VT_BSTR, 1, &sb);
        LONG ix = 0; BSTR e0 = SysAllocString(L"x");
        SafeArrayPutElement(bs, &ix, e0); SysFreeString(e0);
        v = 0;
        CHECK_HR(ITestAuto_Array(a, bs, &v), HRESULT_FROM_WIN32(RPC_X_BAD_STUB_DATA));
        SafeArrayDestroy(bs);
    }
    {   /* bug (review 103 F11): an object exported for a call that then failed to marshal kept its references */
        SAFEARRAYBOUND sb = { 2, 0 };
        SAFEARRAY *vs = SafeArrayCreate(VT_VARIANT, 1, &sb);
        VARIANT *el = NULL;
        SafeArrayAccessData(vs, (void **)&el);
        V_VT(&el[0]) = VT_UNKNOWN; V_UNKNOWN(&el[0]) = (IUnknown *)&counted; cnt_addref(&counted);
        V_VT(&el[1]) = VT_RECORD;   /* not marshallable: after the object */
        SafeArrayUnaccessData(vs);
        LONG before = cnt_refs;
        V_VT(&in) = VT_ARRAY | VT_VARIANT; V_ARRAY(&in) = vs;
        CHECK_HR(ITestAuto_Echo(a, in, &out), DISP_E_BADVARTYPE);
        CHECK(cnt_refs == before);
        SafeArrayAccessData(vs, (void **)&el); V_VT(&el[1]) = VT_EMPTY; SafeArrayUnaccessData(vs);
        SafeArrayDestroy(vs);
        CHECK(cnt_refs == 0);
    }
    /* the callback's QueryInterface marshals an object itself */
    v = 0;
    CHECK_HR(ITestAuto_Callback(a, &reentrant, 3, &v), S_OK);
    CHECK(v == 9 && reent_qis >= 1);

    {
        HANDLE ut = CreateThread(NULL, 0, uninit_thread, NULL, 0, NULL);
        CHECK(WaitForSingleObject(ut, 30000) == WAIT_OBJECT_0);
        CloseHandle(ut);
        CHECK(uninit_ok);
    }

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
        /* bug: an STA ran every call queued meanwhile for one posted call message, so a call that came after
         * a message the previous call had posted ran before that message (Linger below: the queued Ping ran).
         * Each call is a posted message on Windows, in order with the thread's other posted messages. */
        LONG seen = -1, mark_bad = 0, first_mark = -1;
        CHECK_HR(ITestCustom_Mark(c, 1, &first_mark), S_OK);
        for (LONG k = 2; k <= 300; k++) if (ITestCustom_Mark(c, k, &seen) != S_OK || seen != k - 1) mark_bad++;
        CHECK(mark_bad == 0);
        if (mark_bad) printf("comlocal: %ld of 299 calls ran before the message the previous call posted\n", mark_bad);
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

        /* bug (review 103 F1): MIDL's correlation operators were compared against the wrong constants:
         * size_is(*pn) took the pointer as the count, n/2, n*2, n+1, n-1 were ignored */
        BYTE b16[16]; LONG six = 6, vals8[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        memset(b16, 0xEE, sizeof b16);
        CHECK_HR(ITestCustom_Deref(c, &six, b16), S_OK);
        CHECK(b16[0] == 1 && b16[5] == 26 && b16[6] == 0xEE);
        sum = 0;
        CHECK_HR(ITestCustom_Half(c, 6, vals8, &sum), S_OK); CHECK(sum == 6);       /* 3 elements */
        sum = 0;
        CHECK_HR(ITestCustom_Dbl(c, 3, vals8, &sum), S_OK); CHECK(sum == 21);       /* 6 elements */
        memset(b16, 0xEE, sizeof b16);
        CHECK_HR(ITestCustom_Plus(c, 3, b16), S_OK); CHECK(b16[0] == 0x40 && b16[3] == 0x43 && b16[4] == 0xEE);
        memset(b16, 0xEE, sizeof b16);
        CHECK_HR(ITestCustom_Minus(c, 3, b16), S_OK); CHECK(b16[0] == 0x60 && b16[1] == 0x61 && b16[2] == 0xEE);
        /* an expression MIDL evaluates with a callback (size_is(n + 2)): the proxy DLL's routine runs on both sides */
        int delta = 0;
        memset(b16, 0xEE, sizeof b16);
        CHECK_HR(ITestCustom_Expr(c, 3, b16), S_OK); CHECK(b16[0] == 1 && b16[4] == 1 && b16[5] == 0xEE);
        /* arrays behind a top-level pointer (review 103 R1: their counts were not checked; the fuzz test sends bad ones) */
        LONG cnt = 0, *arr = NULL, *parr = vals8;
        CHECK_HR(ITestCustom_GetArr(c, &cnt, &arr), S_OK);
        CHECK(cnt == 4 && arr && arr[0] == 10 && arr[3] == 13);
        CoTaskMemFree(arr);
        sum = 0;
        CHECK_HR(ITestCustom_PutArr(c, 3, &parr, &sum), S_OK); CHECK(sum == 6);
        /* an array of pointers inside a structure (review 103 R2: it was taken for a pointer field) */
        BSTR nm = SysAllocString(L"x");
        TestNames tn = { 7, { nm, NULL } }; LONG tr = 0;
        CHECK_HR(ITestCustom_Names(c, &tn, &tr), S_OK);
        CHECK(tr == 7);
        SysFreeString(nm);
        (void)delta;
        /* the server's call context (CoGetCallContext: ICallingProcessInfo, IServerSecurity; GameInput's service asks
         * for its caller this way, and failed with RPC_E_CALL_COMPLETE when Titania had no context) */
        DWORD cpid = 0, cok = 0;
        for (int k = 0; k < 2; k++) {   /* twice: the first call ends impersonating, the second must not start so */
            cpid = 0; cok = 0;
            CHECK_HR(ITestCustom_Caller(c, &cpid, &cok), S_OK);
            CHECK(cpid == GetCurrentProcessId());
            CHECK(cok == 127);
            if (cok != 127) printf("  Caller checks 0x%lx (call %d)\n", (unsigned long)cok, k + 1);
        }

        /* bug (review 103 F10): an STA waiting for its call ran incoming COM calls but not messages
         * another thread sent to its windows (a deadlock with a thread that SendMessages it meanwhile) */
        WNDCLASSW wc = { 0 }; wc.lpfnWndProc = sm_proc; wc.lpszClassName = L"comlocal_sm"; RegisterClassW(&wc);
        sm_hwnd = CreateWindowExW(0, L"comlocal_sm", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL);
        CHECK(sm_hwnd != NULL);
        HANDLE smt = CreateThread(NULL, 0, sm_thread, NULL, 0, NULL);
        in_call = 1;
        CHECK_HR(ITestCustom_Sleep(c, 800), S_OK);
        in_call = 0;
        WaitForSingleObject(smt, 10000); CloseHandle(smt);
        CHECK(sm_ok && sm_res == 77 && sent_seen_in_call);
        DestroyWindow(sm_hwnd);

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
    CHECK(msz > 48 && msz_in == 216);   /* an object reference for another process; Windows 11's fixed in-process bound */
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
    /* review 149 F1: a proxy marshalled back to its own server for a call that then fails to marshal (a null
     * [out] pointer) never goes out: the reference the data took goes again, and the server still ends */
    ITestAuto *sf = NULL; LONG pf = 0;
    CHECK_HR(CoCreateInstance(&CLSID_TestSingle, NULL, CLSCTX_LOCAL_SERVER, &IID_ITestAuto, (void **)&sf), S_OK);
    if (sf) {
        ITestAuto_get_Pid(sf, &pf);
        VARIANT self; V_VT(&self) = VT_UNKNOWN; V_UNKNOWN(&self) = (IUnknown *)sf;
        CHECK_HR(ITestAuto_Echo(sf, self, NULL), HRESULT_FROM_WIN32(RPC_X_NULL_REF_POINTER));
        ITestAuto_Release(sf);
        CHECK(pf && wait_exit((DWORD)pf, 10000));
    }

    /* ---- an STA server ends its apartment while a call for it is queued ---- */
    /* bug (review 103 F3): CoUninitialize freed the object's stub under the dispatcher holding it */
    ITestAuto *la = NULL; ITestCustom *lc = NULL; LONG pl = 0;
    CHECK_HR(CoCreateInstance(&CLSID_TestSingle, NULL, CLSCTX_LOCAL_SERVER, &IID_ITestAuto, (void **)&la), S_OK);
    if (la) {
        ITestAuto_get_Pid(la, &pl);
        CHECK_HR(ITestAuto_QueryInterface(la, &IID_ITestCustom, (void **)&lc), S_OK);
        if (lc) {
            CHECK_HR(ITestCustom_Linger(lc, 500), S_OK);
            CHECK_HR(ITestCustom_Ping(lc), RPC_E_DISCONNECTED);   /* queued while the STA slept: never run */
            CHECK(pl && wait_exit((DWORD)pl, 10000));
            CHECK_HR(ITestCustom_Ping(lc), HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE));
            ITestCustom_Release(lc);
        }
        ITestAuto_Release(la);
    }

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
    unregister_all();
    CoUninitialize();
    if (!fails) printf("COMLOCAL OK\n");
    return fails != 0;
}
