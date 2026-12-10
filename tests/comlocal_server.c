/* tests/comlocal.c: the LocalServer32 of the out-of-process COM test. COM starts it with -Embedding; it
 * registers CLSID_TestLocal (REGCLS_MULTIPLEUSE) and CLSID_TestSingle (REGCLS_SINGLEUSE), both suspended
 * until CoResumeClassObjects, in a single-threaded apartment with a message loop, and exits when
 * CoReleaseServerProcess reaches zero. "-noregister": exits without registering (activation must fail
 * with CO_E_SERVER_EXEC_FAILURE). The type library of ITestAuto/ITestCallback is its TYPELIB resource. */
#define COBJMACROS
#include <stdio.h>
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include "comlocal.h"

const GUID CLSID_TestSingle = { 0x7a3c1e21, 0x5b2d, 0x4c8e, { 0x9f, 0x61, 0x0d, 0x2b, 0x3a, 0x4c, 0x5e, 0x01 } };
const GUID CLSID_TestMta = { 0x7a3c1e25, 0x5b2d, 0x4c8e, { 0x9f, 0x61, 0x0d, 0x2b, 0x3a, 0x4c, 0x5e, 0x01 } };
static DWORD main_tid;
static HANDLE mta_done;   /* -mta: the multithreaded server waits for this instead of running a message loop */

static void server_release(void)
{
    if (CoReleaseServerProcess()) return;
    if (mta_done) SetEvent(mta_done); else PostThreadMessageW(main_tid, WM_QUIT, 0, 0);
}

#define WM_LINGER (WM_APP + 1)   /* ITestCustom::Linger: wParam ms, then CoUninitialize */
#define WM_MARK (WM_APP + 2)     /* ITestCustom::Mark: wParam goes to marked */
static volatile LONG marked;
typedef struct { ITestAuto ITestAuto_iface; ITestCustom ITestCustom_iface; ITestTlb ITestTlb_iface; LONG ref; DWORD rot; } Obj;
static Obj *from_auto(ITestAuto *i) { return CONTAINING_RECORD(i, Obj, ITestAuto_iface); }
static Obj *from_custom(ITestCustom *i) { return CONTAINING_RECORD(i, Obj, ITestCustom_iface); }
static Obj *from_tlb(ITestTlb *i) { return CONTAINING_RECORD(i, Obj, ITestTlb_iface); }

static HRESULT obj_qi(Obj *o, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDispatch) || IsEqualIID(iid, &IID_ITestAuto)) *out = &o->ITestAuto_iface;
    else if (IsEqualIID(iid, &IID_ITestCustom)) *out = &o->ITestCustom_iface;
    else if (IsEqualIID(iid, &IID_ITestTlb)) *out = &o->ITestTlb_iface;
    else { *out = NULL; return E_NOINTERFACE; }
    InterlockedIncrement(&o->ref);
    return S_OK;
}
static ULONG obj_release(Obj *o)
{
    LONG r = InterlockedDecrement(&o->ref);
    if (!r) { HeapFree(GetProcessHeap(), 0, o); server_release(); }
    return r;
}

static HRESULT WINAPI a_qi(ITestAuto *i, REFIID iid, void **out) { return obj_qi(from_auto(i), iid, out); }
static ULONG WINAPI a_addref(ITestAuto *i) { return InterlockedIncrement(&from_auto(i)->ref); }
static ULONG WINAPI a_release(ITestAuto *i) { return obj_release(from_auto(i)); }
static HRESULT WINAPI a_gtic(ITestAuto *i, UINT *n) { *n = 0; return S_OK; }
static HRESULT WINAPI a_gti(ITestAuto *i, UINT n, LCID l, ITypeInfo **ti) { *ti = NULL; return E_NOTIMPL; }
static HRESULT WINAPI a_gidn(ITestAuto *i, REFIID iid, LPOLESTR *names, UINT n, LCID l, DISPID *ids)
{
    HRESULT hr = S_OK;
    for (UINT k = 0; k < n; k++) {
        if (!lstrcmpiW(names[k], L"Add")) ids[k] = 1;
        else if (!lstrcmpiW(names[k], L"Concat")) ids[k] = 2;
        else { ids[k] = DISPID_UNKNOWN; hr = DISP_E_UNKNOWNNAME; }
    }
    return hr;
}
/* Add(a, b): the sum; a by-reference b gets a * 10 back (the caller's variable must change) */
static HRESULT WINAPI a_invoke(ITestAuto *i, DISPID id, REFIID iid, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *err)
{
    if (id == 2) {
        if (ei) { memset(ei, 0, sizeof *ei); ei->scode = E_FAIL; ei->bstrDescription = SysAllocString(L"no Concat through Invoke"); }
        return DISP_E_EXCEPTION;
    }
    if (id != 1) return DISP_E_MEMBERNOTFOUND;
    if (!dp || dp->cArgs != 2) return DISP_E_BADPARAMCOUNT;
    VARIANT *b = &dp->rgvarg[0], *a = &dp->rgvarg[1];
    LONG av = V_VT(a) == VT_I4 ? V_I4(a) : 0, bv = V_VT(b) == VT_I4 ? V_I4(b) : V_VT(b) == (VT_I4 | VT_BYREF) ? *V_I4REF(b) : 0;
    if (V_VT(b) == (VT_I4 | VT_BYREF)) *V_I4REF(b) = av * 10;
    if (res) { V_VT(res) = VT_I4; V_I4(res) = av + bv; }
    return S_OK;
}
static HRESULT WINAPI a_add(ITestAuto *i, LONG a, LONG b, LONG *sum) { *sum = a + b; return S_OK; }
static HRESULT WINAPI a_concat(ITestAuto *i, BSTR a, BSTR b, BSTR *r)
{
    UINT la = SysStringLen(a), lb = SysStringLen(b);
    *r = SysAllocStringLen(NULL, la + lb);
    memcpy(*r, a, la * 2); memcpy(*r + la, b, lb * 2);
    return S_OK;
}
static HRESULT WINAPI a_echo(ITestAuto *i, VARIANT v, VARIANT *r) { VariantInit(r); return VariantCopy(r, &v); }
static HRESULT WINAPI a_callback(ITestAuto *i, ITestCallback *cb, LONG n, LONG *r)
{
    LONG sum = 0, x;
    for (LONG k = 0; k < n; k++) { HRESULT hr = ITestCallback_Call(cb, k, &x); if (FAILED(hr)) return hr; sum += x; }
    *r = sum;
    return S_OK;
}
static HRESULT WINAPI a_pid(ITestAuto *i, LONG *pid) { *pid = (LONG)GetCurrentProcessId(); return S_OK; }
static HRESULT WINAPI a_scale(ITestAuto *i, double d, float f, double *r) { *r = d * f; return S_OK; }
static HRESULT WINAPI a_array(ITestAuto *i, SAFEARRAY *a, LONG *sum)
{
    LONG lo, hi, *p; *sum = 0;
    if (!a || SafeArrayGetDim(a) != 1) return E_INVALIDARG;
    SafeArrayGetLBound(a, 1, &lo); SafeArrayGetUBound(a, 1, &hi);
    SafeArrayAccessData(a, (void **)&p);
    for (LONG k = 0; k <= hi - lo; k++) *sum += p[k];
    SafeArrayUnaccessData(a);
    return S_OK;
}
static HRESULT WINAPI a_thread(ITestAuto *i, LONG *tid) { *tid = (LONG)GetCurrentThreadId(); return S_OK; }
static ITestAutoVtbl auto_vtbl = { a_qi, a_addref, a_release, a_gtic, a_gti, a_gidn, a_invoke, a_add, a_concat, a_echo, a_callback, a_pid, a_scale, a_array, a_thread };

static HRESULT WINAPI c_qi(ITestCustom *i, REFIID iid, void **out) { return obj_qi(from_custom(i), iid, out); }
static ULONG WINAPI c_addref(ITestCustom *i) { return InterlockedIncrement(&from_custom(i)->ref); }
static ULONG WINAPI c_release(ITestCustom *i) { return obj_release(from_custom(i)); }
static HRESULT WINAPI c_sum(ITestCustom *i, LONG n, const LONG *v, LONG *sum) { *sum = 0; for (LONG k = 0; k < n; k++) *sum += v[k]; return S_OK; }
static HRESULT WINAPI c_name(ITestCustom *i, const WCHAR *in, WCHAR **out)
{
    size_t n = wcslen(in);
    *out = CoTaskMemAlloc((n + 7) * 2);
    memcpy(*out, L"hello ", 12); memcpy(*out + 6, in, (n + 1) * 2);
    return S_OK;
}
static HRESULT WINAPI c_fill(ITestCustom *i, LONG n, BYTE *buf) { for (LONG k = 0; k < n; k++) buf[k] = (BYTE)(k * 3); return n ? S_OK : S_FALSE; }
static HRESULT WINAPI c_rect(ITestCustom *i, const RECT *r, RECT *o) { o->left = r->left * 2; o->top = r->top * 2; o->right = r->right * 2; o->bottom = r->bottom * 2; return S_OK; }
static HRESULT WINAPI c_ping(ITestCustom *i) { return S_OK; }
static HRESULT WINAPI c_getobj(ITestCustom *i, REFIID iid, void **pp) { return obj_qi(from_custom(i), iid, pp); }
static HRESULT WINAPI c_twice(ITestCustom *i, LONG *v, LONGLONG h, double d, LONGLONG *hr) { *v *= 2; *hr = h * 2 + (LONGLONG)d; return S_OK; }
static HRESULT WINAPI c_rot(ITestCustom *i, LONG on)
{
    Obj *o = from_custom(i);
    if (on) return RegisterActiveObject((IUnknown *)&o->ITestAuto_iface, &CLSID_TestLocal, ACTIVEOBJECT_WEAK, &o->rot);
    HRESULT hr = RevokeActiveObject(o->rot, NULL);
    o->rot = 0;
    return hr;
}
static HRESULT WINAPI c_deref(ITestCustom *i, LONG *pn, BYTE *buf) { for (LONG k = 0; k < *pn; k++) buf[k] = (BYTE)(k * 5 + 1); return S_OK; }
static HRESULT WINAPI c_half(ITestCustom *i, LONG n, const LONG *v, LONG *sum) { *sum = 0; for (LONG k = 0; k < n / 2; k++) *sum += v[k]; return S_OK; }
static HRESULT WINAPI c_dbl(ITestCustom *i, LONG n, const LONG *v, LONG *sum) { *sum = 0; for (LONG k = 0; k < n * 2; k++) *sum += v[k]; return S_OK; }
static HRESULT WINAPI c_plus(ITestCustom *i, LONG n, BYTE *buf) { for (LONG k = 0; k < n + 1; k++) buf[k] = (BYTE)(0x40 + k); return S_OK; }
static HRESULT WINAPI c_minus(ITestCustom *i, LONG n, BYTE *buf) { for (LONG k = 0; k < n - 1; k++) buf[k] = (BYTE)(0x60 + k); return S_OK; }
static HRESULT WINAPI c_expr(ITestCustom *i, LONG n, BYTE *buf) { for (LONG k = 0; k < n + 2; k++) buf[k] = 1; return S_OK; }
static HRESULT WINAPI c_sleep(ITestCustom *i, LONG ms) { Sleep((DWORD)ms); return S_OK; }
static HRESULT WINAPI c_linger(ITestCustom *i, LONG ms) { return PostThreadMessageW(main_tid, WM_LINGER, (WPARAM)ms, 0) ? S_OK : E_FAIL; }
static HRESULT WINAPI c_mark(ITestCustom *i, LONG n, LONG *seen)
{
    *seen = marked;
    return PostThreadMessageW(main_tid, WM_MARK, (WPARAM)n, 0) ? S_OK : E_FAIL;
}
static HRESULT WINAPI c_getarr(ITestCustom *i, LONG *pc, LONG **pp)
{
    *pc = 4;
    *pp = CoTaskMemAlloc(4 * sizeof(LONG));
    for (LONG k = 0; k < 4; k++) (*pp)[k] = 10 + k;
    return S_OK;
}
static HRESULT WINAPI c_putarr(ITestCustom *i, LONG n, LONG **pp, LONG *sum) { *sum = 0; for (LONG k = 0; k < n; k++) *sum += (*pp)[k]; return S_OK; }
static HRESULT WINAPI c_names(ITestCustom *i, const TestNames *t, LONG *r) { *r = t->n; return S_OK; }
/* ICallingProcessInfo (Windows 10 1607+, not in mingw's headers): OpenCallerProcessHandle after IUnknown */
static const GUID IID_ICallingProcessInfo_ = { 0x68c6a1b9, 0xde39, 0x42c3, { 0x8d, 0x28, 0xbf, 0x40, 0xa5, 0x12, 0x65, 0x41 } };
typedef struct CallingProcessInfo { struct { HRESULT (WINAPI *qi)(struct CallingProcessInfo *, REFIID, void **); void *addref; ULONG (WINAPI *release)(struct CallingProcessInfo *);
    HRESULT (WINAPI *open)(struct CallingProcessInfo *, DWORD, HANDLE *); } *v; } CallingProcessInfo;
static HRESULT WINAPI c_caller(ITestCustom *i, DWORD *pid, DWORD *ok)
{
    *pid = 0; *ok = 0;
    /* review 133 F4: a callee that leaves impersonation on does not leave it to the next call on this thread */
    IServerSecurity *s0 = NULL;
    if (SUCCEEDED(CoGetCallContext(&IID_IServerSecurity, (void **)&s0)) && s0) {
        static int calls;
        if (calls++ == 0 || !IServerSecurity_IsImpersonating(s0)) *ok |= 32;
        IServerSecurity_Release(s0);
    }
    /* review 133 F4: the ICallingProcessInfo tear-off answers IUnknown with the context's identity */
    IUnknown *id = NULL, *id2 = NULL;
    CallingProcessInfo *t = NULL;
    if (SUCCEEDED(CoGetCallContext(&IID_IUnknown, (void **)&id)) && id) {
        if (SUCCEEDED(IUnknown_QueryInterface(id, &IID_ICallingProcessInfo_, (void **)&t)) && t) {
            if (t->v->qi(t, &IID_IUnknown, (void **)&id2) == S_OK && id2 == id) *ok |= 64;
            if (id2) IUnknown_Release(id2);
            t->v->release(t);
        }
        IUnknown_Release(id);
    }
    CallingProcessInfo *cpi = NULL;
    if (SUCCEEDED(CoGetCallContext(&IID_ICallingProcessInfo_, (void **)&cpi)) && cpi) {
        HANDLE h = NULL;
        if (cpi->v->open(cpi, PROCESS_QUERY_LIMITED_INFORMATION, &h) == S_OK && h) { *pid = GetProcessId(h); CloseHandle(h); }
        if (cpi->v->open(cpi, PROCESS_QUERY_LIMITED_INFORMATION, NULL) == E_POINTER) *ok |= 1;   /* NULL out */
        cpi->v->release(cpi);
    }
    IServerSecurity *ss = NULL;
    if (SUCCEEDED(CoGetCallContext(&IID_IServerSecurity, (void **)&ss)) && ss) {
        DWORD authn = 0, authz = 9, level = 0, imp = 0;
        if (IServerSecurity_QueryBlanket(ss, &authn, &authz, NULL, &level, &imp, NULL, NULL) == S_OK && authn == RPC_C_AUTHN_WINNT &&
            level == RPC_C_AUTHN_LEVEL_PKT_PRIVACY) *ok |= 2;
        if (!IServerSecurity_IsImpersonating(ss) && IServerSecurity_ImpersonateClient(ss) == S_OK && IServerSecurity_IsImpersonating(ss) &&
            IServerSecurity_RevertToSelf(ss) == S_OK && !IServerSecurity_IsImpersonating(ss)) *ok |= 4;
        IServerSecurity_Release(ss);
    }
    if (CoImpersonateClient() == S_OK && CoRevertToSelf() == S_OK) *ok |= 8;
    IUnknown *u = NULL;
    if (CoGetCallContext(&IID_IClassFactory, (void **)&u) == E_NOINTERFACE && !u) *ok |= 16;
    CoImpersonateClient();   /* not reverted: the next call starts without it (bit 32 there) */
    return S_OK;
}
static ITestCustomVtbl custom_vtbl = { c_qi, c_addref, c_release, c_sum, c_name, c_fill, c_rect, c_ping, c_getobj, c_twice, c_rot,
                                       c_deref, c_half, c_dbl, c_plus, c_minus, c_expr, c_sleep, c_linger, c_getarr, c_putarr, c_names, c_caller, c_mark };

static HRESULT WINAPI t_qi(ITestTlb *i, REFIID iid, void **out) { return obj_qi(from_tlb(i), iid, out); }
static ULONG WINAPI t_addref(ITestTlb *i) { return InterlockedIncrement(&from_tlb(i)->ref); }
static ULONG WINAPI t_release(ITestTlb *i) { return obj_release(from_tlb(i)); }
static HRESULT WINAPI t_color(ITestTlb *i, TEST_COLOR c, LONG *r) { *r = c; return S_OK; }
static HRESULT WINAPI t_mode(ITestTlb *i, TestMode m, LONG *r) { *r = (LONG)m * 10; return S_OK; }
static HRESULT WINAPI t_node(ITestTlb *i, TestNode *n, LONG *r) { *r = n ? n->v : -1; return S_OK; }
static HRESULT WINAPI t_nodeval(ITestTlb *i, TestNode n, LONG x, LONG *r) { *r = n.v + x; return S_OK; }
static HRESULT WINAPI t_add2(ITestTlb *i, LONG a, LONG b, LONG *r) { *r = a + b; return S_OK; }
static HRESULT WINAPI t_olecolor(ITestTlb *i, OLE_COLOR c, LONG *r) { *r = (LONG)c + 1; return S_OK; }
static HRESULT WINAPI t_font(ITestTlb *i, IFontDisp *f, LONG *r) { *r = f ? 1 : 0; return S_OK; }
static HRESULT WINAPI t_prio(ITestTlb *i, TestPrio p, LONG *r) { *r = p.cls + 1; return S_OK; }
static HRESULT WINAPI t_pair(ITestTlb *i, LONG x, TestPair p, LONG *r) { *r = x + p.a + (LONG)p.d + (p.s ? (LONG)SysStringLen(p.s) : -100); return S_OK; }
static ITestTlbVtbl tlb_vtbl = { t_qi, t_addref, t_release, t_color, t_mode, t_node, t_nodeval, t_add2, t_olecolor, t_font, t_prio, t_pair };

static HRESULT WINAPI cf_qi(IClassFactory *cf, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IClassFactory)) { *out = cf; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(IClassFactory *cf) { return 2; }
static ULONG WINAPI cf_release(IClassFactory *cf) { return 1; }
static HRESULT WINAPI cf_create(IClassFactory *cf, IUnknown *outer, REFIID iid, void **out)
{
    *out = NULL;
    if (outer) return CLASS_E_NOAGGREGATION;
    Obj *o = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *o);
    o->ITestAuto_iface.lpVtbl = &auto_vtbl; o->ITestCustom_iface.lpVtbl = &custom_vtbl; o->ITestTlb_iface.lpVtbl = &tlb_vtbl; o->ref = 1;
    CoAddRefServerProcess();
    HRESULT hr = obj_qi(o, iid, out);
    obj_release(o);
    return hr;
}
static HRESULT WINAPI cf_lock(IClassFactory *cf, BOOL lock) { if (lock) CoAddRefServerProcess(); else server_release(); return S_OK; }
static IClassFactoryVtbl cf_vtbl = { cf_qi, cf_addref, cf_release, cf_create, cf_lock };
static IClassFactory factory = { &cf_vtbl }, factory_single = { &cf_vtbl };

int main(int argc, char **argv)
{
    BOOL embedding = FALSE, mta = FALSE;
    for (int k = 1; k < argc; k++) {
        if (!strcmp(argv[k], "-Embedding") || !strcmp(argv[k], "/Embedding")) embedding = TRUE;
        if (!strcmp(argv[k], "-noregister")) return 0;
        if (!strcmp(argv[k], "-mta")) mta = TRUE;
    }
    if (!embedding) { printf("comlocal_server: started without -Embedding\n"); return 3; }
    WCHAR cwd[MAX_PATH], sys[MAX_PATH], wow[MAX_PATH] = L"";   /* COM starts servers in system32, not in the client's directory */
    GetSystemWow64DirectoryW(wow, MAX_PATH);   /* (what a 32-bit one may see it as) */
    if (!GetCurrentDirectoryW(MAX_PATH, cwd) || !GetSystemDirectoryW(sys, MAX_PATH) || (_wcsicmp(cwd, sys) && _wcsicmp(cwd, wow))) {
        printf("comlocal_server: started in %ls\n", cwd);
        return 8;
    }
    if (mta) {   /* calls run on COM's threads */
        DWORD c = 0;
        mta_done = CreateEventW(NULL, TRUE, FALSE, NULL);
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        if (FAILED(CoRegisterClassObject(&CLSID_TestMta, (IUnknown *)&factory, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &c))) return 7;
        WaitForSingleObject(mta_done, INFINITE);
        CoRevokeClassObject(c);
        CoUninitialize();
        return 0;
    }
    main_tid = GetCurrentThreadId();
    MSG msg;
    PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);   /* the thread's queue exists before anyone posts WM_QUIT */
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    DWORD c1 = 0, c2 = 0;
    if (FAILED(CoRegisterClassObject(&CLSID_TestLocal, (IUnknown *)&factory, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE | REGCLS_SUSPENDED, &c1))) return 4;
    if (FAILED(CoRegisterClassObject(&CLSID_TestSingle, (IUnknown *)&factory_single, CLSCTX_LOCAL_SERVER, REGCLS_SINGLEUSE | REGCLS_SUSPENDED, &c2))) return 5;
    if (FAILED(CoResumeClassObjects())) return 6;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        if (msg.message == WM_MARK && !msg.hwnd) { marked = (LONG)msg.wParam; continue; }
        if (msg.message == WM_LINGER && !msg.hwnd) {   /* a call queued meanwhile must fail, not run on a freed stub */
            /* lingers at least wParam ms and until the client's next call is queued (an incoming call is a
             * message posted to COM's window, as on Windows): a fixed sleep let a slow client's call come
             * after the exit (RPC_S_SERVER_UNAVAILABLE under load) */
            DWORD t0 = GetTickCount();
            MSG q;
            Sleep((DWORD)msg.wParam);
            while (!PeekMessageW(&q, NULL, 0, 0, PM_NOREMOVE | PM_QS_POSTMESSAGE) && GetTickCount() - t0 < 10000) Sleep(10);
            CoUninitialize();
            return 0;
        }
        TranslateMessage(&msg); DispatchMessageW(&msg);
    }
    CoRevokeClassObject(c1);
    CoRevokeClassObject(c2);
    CoUninitialize();
    return 0;
}
