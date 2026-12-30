/*
 * Regression test for wave 1440 (opus-wmi-mshtml):
 *   H12S-11-SIB1    ttwmi::variant_copy_ind (IWbemContext::SetValue, IWbemClassObject::Put) and wbemdisp's disp_arg /
 *                   disp_arg_bstr / disp_arg_disp probe every VT_VARIANT|VT_BYREF level, the VT_BYREF target and the BSTR.
 *   H11S-2E-P4      ExecNotificationQueryAsync / SWbemSinkBridge / ctx_from_disp swallow an exception out of the program's
 *                   AddRef / QueryInterface (as the other WMI sink calls): nothing leaks; CryptEncodeObjectEx refuses an
 *                   unwritable pfnAlloc block.
 *   H11W-1I-P4b-SIB document fireEvent / window dispatchEvent whose handler raises keep no EventData (with its guest
 *                   recordset / its target) alive.
 *   WIN11-ORD-2     msftedit #8 is _DisableOleinitCheck@0 on i386 (Win11 x86), DisableOleinitCheck on x64.
 * argv[1] (optional): run one section only (variant, put, disp, async, crypt, mshtml, ord).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>
#include <wbemdisp.h>
#include <wincrypt.h>
#include <mshtml.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static int g_checks, g_fails;
#define CHECK(cond, fmt, ...) do { g_checks++; if (!(cond)) { g_fails++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } } while (0)

static const CLSID kCLSID_WbemContext = { 0x674B6698, 0xEE92, 0x11D0, { 0xAD,0x71,0x00,0xC0,0x4F,0xD8,0xFD,0xFF } };
static const CLSID kCLSID_SWbemLocator = { 0x76A64158, 0xCB41, 0x11D1, { 0x8B,0x02,0x00,0x60,0x08,0x06,0xD9,0xB6 } };
static const CLSID kCLSID_SWbemNamedValueSet = { 0x9AED384E, 0xCE8B, 0x11D1, { 0x8B,0x05,0x00,0x60,0x08,0x06,0xD9,0xB6 } };
static const GUID kCLSID_HTMLDocument = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_IEventTarget = { 0x305104B9, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IDocumentEvent = { 0x305104BC, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLDocument4 = { 0x3050F69A, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

/* ------------------------------------------------------------------ an exception caught around fn (both architectures) */
struct seh_node { volatile DWORD code; };
#ifdef __x86_64__
int seh_run(void (*fn)(void *), void *arg, struct seh_node *n);
__asm__(
    ".text\n.globl seh_run\n.def seh_run; .scl 2; .type 32; .endef\n.seh_proc seh_run\nseh_run:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_run_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_run_land\nseh_run_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
extern char seh_run_land[];
__attribute__((used)) EXCEPTION_DISPOSITION seh_run_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_run_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_run_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_run(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_run_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static ULONG refs_of(IUnknown *u) { IUnknown_AddRef(u); return IUnknown_Release(u); }
static BYTE *g_rw, *g_noacc;   /* a read/write page followed by a PAGE_NOACCESS page */
static void setup_pages(void)
{
    DWORD old;
    g_rw = VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    VirtualProtect(g_rw + 0x1000, 0x1000, PAGE_NOACCESS, &old);
    g_noacc = g_rw + 0x1000;
}
static void byref_var(VARIANT *v, VARIANT *inner) { VariantInit(v); V_VT(v) = VT_VARIANT | VT_BYREF; V_VARIANTREF(v) = inner; }

/* ------------------------------------------------------------------ H12S-11-SIB1: IWbemContext::SetValue */
struct ctx_call { IWbemContext *c; VARIANT *v; HRESULT hr; };
static void call_setvalue(void *p) { struct ctx_call *c = p; c->hr = IWbemContext_SetValue(c->c, L"k", 0, c->v); }
static HRESULT ctx_set(IWbemContext *ctx, VARIANT *v, DWORD *code)
{
    struct ctx_call c = { ctx, v, 0x7fffffff };
    struct seh_node sn = { 0 };
    seh_run(call_setvalue, &c, &sn);
    *code = sn.code;
    return c.hr;
}

static void test_variant(void)
{
    IWbemContext *ctx = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_WbemContext, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemContext, (void **)&ctx);
    CHECK(hr == S_OK && ctx, "CoCreateInstance(WbemContext) hr=0x%lx", (unsigned long)hr);
    if (!ctx) return;
    DWORD code;
    VARIANT outer, mid, leaf, chain[9], got;
    BSTR hello = SysAllocString(L"hello"), bad_bstr = (BSTR)(g_noacc + 8);

    hr = ctx_set(ctx, (VARIANT *)g_noacc, &code);
    CHECK(hr == E_INVALIDARG && !code, "SetValue(unreadable VARIANT) hr=0x%lx code=0x%lx", (unsigned long)hr, (unsigned long)code);
    byref_var(&outer, (VARIANT *)g_noacc);
    hr = ctx_set(ctx, &outer, &code);
    CHECK(hr == E_INVALIDARG && !code, "SetValue(byref -> unreadable) hr=0x%lx code=0x%lx", (unsigned long)hr, (unsigned long)code);
    byref_var(&mid, (VARIANT *)g_noacc);
    byref_var(&outer, &mid);
    hr = ctx_set(ctx, &outer, &code);
    CHECK(hr == E_INVALIDARG && !code, "SetValue(byref -> byref -> unreadable) hr=0x%lx code=0x%lx", (unsigned long)hr, (unsigned long)code);
    VariantInit(&leaf); V_VT(&leaf) = VT_BSTR | VT_BYREF; V_BSTRREF(&leaf) = &bad_bstr;
    byref_var(&outer, &leaf);
    hr = ctx_set(ctx, &outer, &code);
    CHECK(hr == E_INVALIDARG && !code, "SetValue(byref -> BSTR* -> unreadable BSTR) hr=0x%lx code=0x%lx", (unsigned long)hr, (unsigned long)code);
    VariantInit(&leaf); V_VT(&leaf) = VT_BSTR; V_BSTR(&leaf) = bad_bstr;
    hr = ctx_set(ctx, &leaf, &code);
    CHECK(hr == E_INVALIDARG && !code, "SetValue(unreadable BSTR) hr=0x%lx code=0x%lx", (unsigned long)hr, (unsigned long)code);
    /* a readable length prefix whose string runs into the unreadable page */
    *(DWORD *)(g_noacc - 8) = 0x100;
    V_BSTR(&leaf) = (BSTR)(g_noacc - 4);
    hr = ctx_set(ctx, &leaf, &code);
    CHECK(hr == E_INVALIDARG && !code, "SetValue(BSTR past its page) hr=0x%lx code=0x%lx", (unsigned long)hr, (unsigned long)code);
    *(DWORD *)(g_noacc - 4) = 0xFFFFFFFEu;   /* a length whose + 2 wraps a 32-bit size_t */
    V_BSTR(&leaf) = (BSTR)g_noacc;
    hr = ctx_set(ctx, &leaf, &code);
    CHECK(hr == E_INVALIDARG && !code, "SetValue(BSTR length 0xFFFFFFFE) hr=0x%lx code=0x%lx", (unsigned long)hr, (unsigned long)code);

    /* what is valid still copies: 8 levels deep, and a BSTR by reference */
    VariantInit(&chain[8]); V_VT(&chain[8]) = VT_I4; V_I4(&chain[8]) = 42;
    for (int i = 7; i >= 0; i--) byref_var(&chain[i], &chain[i + 1]);
    hr = ctx_set(ctx, &chain[0], &code);
    VariantInit(&got);
    CHECK(hr == S_OK && !code && IWbemContext_GetValue(ctx, L"k", 0, &got) == S_OK && V_VT(&got) == VT_I4 && V_I4(&got) == 42,
          "SetValue(8 byref levels -> 42) hr=0x%lx vt=%u", (unsigned long)hr, V_VT(&got));
    VariantClear(&got);
    VARIANT deep; byref_var(&deep, &chain[0]);
    hr = ctx_set(ctx, &deep, &code);
    VariantInit(&got);
    CHECK(hr == S_OK && !code && IWbemContext_GetValue(ctx, L"k", 0, &got) == S_OK && V_VT(&got) == VT_I4 && V_I4(&got) == 42,
          "SetValue(9 byref levels -> 42) hr=0x%lx vt=%u", (unsigned long)hr, V_VT(&got));
    VariantClear(&got);
    VARIANT cyc[2];
    byref_var(&cyc[0], &cyc[1]);
    byref_var(&cyc[1], &cyc[0]);
    hr = ctx_set(ctx, &cyc[0], &code);
    CHECK(hr == E_INVALIDARG && !code, "SetValue(cyclic byref) hr=0x%lx", (unsigned long)hr);
    VariantInit(&leaf); V_VT(&leaf) = VT_BSTR | VT_BYREF; V_BSTRREF(&leaf) = &hello;
    byref_var(&outer, &leaf);
    hr = ctx_set(ctx, &outer, &code);
    CHECK(hr == S_OK && !code && IWbemContext_GetValue(ctx, L"k", 0, &got) == S_OK && V_VT(&got) == VT_BSTR &&
          !lstrcmpW(V_BSTR(&got), L"hello"), "SetValue(byref -> BSTR*) hr=0x%lx vt=%u", (unsigned long)hr, V_VT(&got));
    VariantClear(&got);
    SysFreeString(hello);
    IWbemContext_Release(ctx);
}

/* ------------------------------------------------------------------ H12S-11-SIB1: IWbemClassObject::Put */
static IWbemServices *connect_wbem(void)
{
    IWbemLocator *loc = NULL;
    IWbemServices *svc = NULL;
    if (CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc) != S_OK || !loc) return NULL;
    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    IWbemLocator_Release(loc);
    return svc;
}
struct put_call { IWbemClassObject *o; const WCHAR *name; VARIANT *v; HRESULT hr; };
static void call_put(void *p) { struct put_call *c = p; c->hr = IWbemClassObject_Put(c->o, c->name, 0, c->v, 0); }
static HRESULT obj_put(IWbemClassObject *o, const WCHAR *name, VARIANT *v, DWORD *code)
{
    struct put_call c = { o, name, v, 0x7fffffff };
    struct seh_node sn = { 0 };
    seh_run(call_put, &c, &sn);
    *code = sn.code;
    return c.hr;
}

static void test_put(void)
{
    IWbemServices *svc = connect_wbem();
    CHECK(svc != NULL, "ConnectServer");
    if (!svc) return;
    IWbemClassObject *cls = NULL, *inst = NULL;
    BSTR cn = SysAllocString(L"Win32_Process");
    HRESULT hr = IWbemServices_GetObject(svc, cn, 0, NULL, &cls, NULL);
    if (cls) IWbemClassObject_SpawnInstance(cls, 0, &inst);
    CHECK(hr == S_OK && inst, "GetObject/SpawnInstance hr=0x%lx", (unsigned long)hr);
    if (inst) {
        DWORD code;
        VARIANT outer, mid, leaf;
        byref_var(&mid, (VARIANT *)g_noacc);
        byref_var(&outer, &mid);
        hr = obj_put(inst, L"Name", &outer, &code);
        CHECK(hr == WBEM_E_TYPE_MISMATCH && !code, "Put(byref -> byref -> unreadable) hr=0x%lx code=0x%lx", (unsigned long)hr, (unsigned long)code);
        VariantInit(&leaf); V_VT(&leaf) = VT_BSTR; V_BSTR(&leaf) = (BSTR)(g_noacc + 8);
        hr = obj_put(inst, L"Name", &leaf, &code);
        CHECK(hr == WBEM_E_TYPE_MISMATCH && !code, "Put(unreadable BSTR) hr=0x%lx code=0x%lx", (unsigned long)hr, (unsigned long)code);
        hr = obj_put(inst, L"__CLASS", &outer, &code);
        CHECK(hr == WBEM_E_TYPE_MISMATCH && !code, "Put(__CLASS, unreadable chain) hr=0x%lx code=0x%lx", (unsigned long)hr, (unsigned long)code);
        BSTR nm = SysAllocString(L"opus.exe");
        VariantInit(&leaf); V_VT(&leaf) = VT_BSTR; V_BSTR(&leaf) = nm;
        byref_var(&outer, &leaf);
        hr = obj_put(inst, L"Name", &outer, &code);
        VARIANT got; VariantInit(&got);
        CHECK(hr == S_OK && !code && IWbemClassObject_Get(inst, L"Name", 0, &got, NULL, NULL) == S_OK && V_VT(&got) == VT_BSTR &&
              !lstrcmpW(V_BSTR(&got), L"opus.exe"), "Put(byref -> BSTR) hr=0x%lx", (unsigned long)hr);
        VariantClear(&got);
        SysFreeString(nm);
        IWbemClassObject_Release(inst);
    }
    if (cls) IWbemClassObject_Release(cls);
    SysFreeString(cn);
    IWbemServices_Release(svc);
}

/* ------------------------------------------------------------------ H12S-11-SIB1: wbemdisp disp_arg */
struct disp_call { IDispatch *d; DISPPARAMS *dp; HRESULT hr; };
static void call_invoke(void *p)
{
    struct disp_call *c = p;
    VARIANT res; VariantInit(&res);
    c->hr = IDispatch_Invoke(c->d, 2 /* Add */, &IID_NULL, 0, DISPATCH_METHOD, c->dp, &res, NULL, NULL);
    VariantClear(&res);
}
static void test_disp(void)
{
    IDispatch *nvs = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SWbemNamedValueSet, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&nvs);
    CHECK(hr == S_OK && nvs, "CoCreateInstance(SWbemNamedValueSet) hr=0x%lx", (unsigned long)hr);
    if (!nvs) return;
    VARIANT args[2], mid;
    VariantInit(&args[1]); V_VT(&args[1]) = VT_BSTR; V_BSTR(&args[1]) = SysAllocString(L"n");
    byref_var(&mid, (VARIANT *)g_noacc);
    byref_var(&args[0], &mid);
    DISPPARAMS dp = { args, NULL, 2, 0 };
    struct disp_call c = { nvs, &dp, 0x7fffffff };
    struct seh_node sn = { 0 };
    seh_run(call_invoke, &c, &sn);
    CHECK(c.hr == S_OK && !sn.code, "Add(n, byref -> byref -> unreadable): taken as no value (hr=0x%lx code=0x%lx)",
          (unsigned long)c.hr, (unsigned long)sn.code);
    BSTR name = V_BSTR(&args[1]);
    V_VT(&args[1]) = VT_BSTR | VT_BYREF; V_BYREF(&args[1]) = g_noacc;   /* disp_arg_bstr: the BSTR* is unreadable */
    VariantInit(&args[0]); V_VT(&args[0]) = VT_I4; V_I4(&args[0]) = 1;
    c.hr = 0x7fffffff; sn.code = 0;
    seh_run(call_invoke, &c, &sn);
    CHECK(c.hr == DISP_E_TYPEMISMATCH && !sn.code, "Add(byref -> unreadable BSTR*, 1) hr=0x%lx code=0x%lx", (unsigned long)c.hr, (unsigned long)sn.code);
    SysFreeString(name);
    IDispatch_Release(nvs);
}

/* ------------------------------------------------------------------ H11S-2E-P4: AddRef/QueryInterface of the program raises */
typedef struct { void *vtbl; LONG refs; } Obj;
static HRESULT WINAPI o_qi(IUnknown *p, REFIID r, void **v) { (void)p; (void)r; *v = NULL; return E_NOINTERFACE; }
static HRESULT WINAPI o_qi_raise(IUnknown *p, REFIID r, void **v) { (void)p; (void)r; (void)v; RaiseException(0xE0001442u, 0, 0, NULL); return E_NOINTERFACE; }
static ULONG WINAPI o_ar(IUnknown *p) { return (ULONG)InterlockedIncrement(&((Obj *)p)->refs); }
static ULONG WINAPI o_ar_raise(IUnknown *p) { (void)p; RaiseException(0xE0001441u, 0, 0, NULL); return 0; }
static ULONG WINAPI o_rl(IUnknown *p) { return (ULONG)InterlockedDecrement(&((Obj *)p)->refs); }
static HRESULT WINAPI d_tic(IDispatch *p, UINT *n) { (void)p; *n = 0; return S_OK; }
static HRESULT WINAPI d_ti(IDispatch *p, UINT i, LCID l, ITypeInfo **t) { (void)p; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI d_ids(IDispatch *p, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)p; (void)r; (void)n; (void)c; (void)l; (void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI d_inv(IDispatch *p, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae)
{
    (void)p; (void)id; (void)r; (void)l; (void)f; (void)dp; (void)vr; (void)ei; (void)ae;
    return S_OK;
}
static HRESULT WINAPI s_ind(IWbemObjectSink *p, LONG n, IWbemClassObject **o) { (void)p; (void)n; (void)o; return S_OK; }
static HRESULT WINAPI s_st(IWbemObjectSink *p, LONG f, HRESULT h, BSTR b, IWbemClassObject *o) { (void)p; (void)f; (void)h; (void)b; (void)o; return S_OK; }
static IDispatchVtbl g_disp_vtbl = { (void *)o_qi, (void *)o_ar, (void *)o_rl, d_tic, d_ti, d_ids, d_inv };
static IDispatchVtbl g_disp_ar_raise_vtbl = { (void *)o_qi, (void *)o_ar_raise, (void *)o_rl, d_tic, d_ti, d_ids, d_inv };
static IDispatchVtbl g_disp_qi_raise_vtbl = { (void *)o_qi_raise, (void *)o_ar, (void *)o_rl, d_tic, d_ti, d_ids, d_inv };
static IWbemObjectSinkVtbl g_sink_vtbl = { (void *)o_qi, (void *)o_ar, (void *)o_rl, s_ind, s_st };
static IWbemObjectSinkVtbl g_sink_ar_raise_vtbl = { (void *)o_qi, (void *)o_ar_raise, (void *)o_rl, s_ind, s_st };

struct async_call { IWbemServices *svc; ISWbemServices *sw; BSTR a, b; Obj *sink, *ctx, *nvs; HRESULT hr; };
static void call_notif(void *p) { struct async_call *c = p; c->hr = IWbemServices_ExecNotificationQueryAsync(c->svc, c->a, c->b, 0, NULL, (IWbemObjectSink *)c->sink); }
static void call_getasync(void *p) { struct async_call *c = p; c->hr = ISWbemServices_GetAsync(c->sw, (IDispatch *)c->sink, c->a, 0, (IDispatch *)c->nvs, (IDispatch *)c->ctx); }
struct get_call { IDispatch *sw; DISPPARAMS *dp; HRESULT hr; };
static void call_get_invoke(void *p)
{
    struct get_call *c = p;
    VARIANT res; VariantInit(&res);
    c->hr = IDispatch_Invoke(c->sw, 1 /* Get */, &IID_NULL, 0, DISPATCH_METHOD, c->dp, &res, NULL, NULL);
    VariantClear(&res);
}

static void test_async(void)
{
    IWbemServices *svc = connect_wbem();
    CHECK(svc != NULL, "ConnectServer");
    if (svc) {
        BSTR wql = SysAllocString(L"WQL"), nq = SysAllocString(L"SELECT * FROM Win32_ProcessStartTrace");
        Obj raise_sink = { &g_sink_ar_raise_vtbl, 1 }, sink = { &g_sink_vtbl, 1 };
        struct async_call c = { svc, NULL, wql, nq, &raise_sink, NULL, NULL, 0x7fffffff };
        struct seh_node sn = { 0 };
        seh_run(call_notif, &c, &sn);
        CHECK(!sn.code && c.hr == S_OK && raise_sink.refs == 1, "ExecNotificationQueryAsync: the sink's AddRef exception is swallowed as for the "
              "other async calls (hr=0x%lx code=0x%lx refs=%ld)", (unsigned long)c.hr, (unsigned long)sn.code, raise_sink.refs);
        c.sink = &sink; c.hr = 0x7fffffff; sn.code = 0;
        seh_run(call_notif, &c, &sn);
        CHECK(c.hr == S_OK && !sn.code && sink.refs == 2, "ExecNotificationQueryAsync hr=0x%lx refs=%ld", (unsigned long)c.hr, sink.refs);
        CHECK(IWbemServices_CancelAsyncCall(svc, (IWbemObjectSink *)&sink) == S_OK && sink.refs == 1, "CancelAsyncCall refs=%ld", sink.refs);
        SysFreeString(wql); SysFreeString(nq);
        IWbemServices_Release(svc);
    }

    ISWbemLocator *loc = NULL;
    ISWbemServices *sw = NULL;
    BSTR ns = SysAllocString(L"root\\cimv2"), path = SysAllocString(L"Win32_Process");
    if (CoCreateInstance(&kCLSID_SWbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_ISWbemLocator, (void **)&loc) == S_OK && loc)
        ISWbemLocator_ConnectServer(loc, NULL, ns, NULL, NULL, NULL, NULL, 0, NULL, &sw);
    CHECK(sw != NULL, "SWbemLocator ConnectServer");
    if (sw) {
        Obj sink = { &g_disp_vtbl, 1 }, raise_ctx = { &g_disp_ar_raise_vtbl, 1 }, raise_nvs = { &g_disp_qi_raise_vtbl, 1 };
        struct async_call c = { NULL, sw, path, NULL, &sink, &raise_ctx, NULL, 0x7fffffff };
        struct seh_node sn = { 0 };
        seh_run(call_getasync, &c, &sn);
        CHECK(!sn.code && c.hr == S_OK && sink.refs == 1 && raise_ctx.refs == 1,
              "GetAsync(context whose AddRef raises): swallowed, nothing kept (hr=0x%lx code=0x%lx sink=%ld)",
              (unsigned long)c.hr, (unsigned long)sn.code, sink.refs);
        c.ctx = NULL; c.nvs = &raise_nvs; c.hr = 0x7fffffff;
        seh_run(call_getasync, &c, &sn);
        CHECK(!sn.code && c.hr == S_OK && sink.refs == 1,
              "GetAsync(named values whose QueryInterface raises): swallowed, nothing kept (hr=0x%lx code=0x%lx sink=%ld)",
              (unsigned long)c.hr, (unsigned long)sn.code, sink.refs);
        /* H12S-11-SIB1 (disp_arg_disp): a VT_DISPATCH|VT_BYREF argument whose target is unreadable is no object */
        VARIANT args[3];
        VariantInit(&args[2]); V_VT(&args[2]) = VT_BSTR; V_BSTR(&args[2]) = path;
        VariantInit(&args[1]); V_VT(&args[1]) = VT_I4; V_I4(&args[1]) = 0;
        VariantInit(&args[0]); V_VT(&args[0]) = VT_DISPATCH | VT_BYREF; V_BYREF(&args[0]) = g_noacc;
        DISPPARAMS dp = { args, NULL, 3, 0 };
        struct get_call g = { (IDispatch *)sw, &dp, 0x7fffffff };
        sn.code = 0;
        seh_run(call_get_invoke, &g, &sn);
        CHECK(!sn.code && g.hr == S_OK, "Get(path, 0, byref -> unreadable IDispatch*) hr=0x%lx code=0x%lx", (unsigned long)g.hr, (unsigned long)sn.code);
        ISWbemServices_Release(sw);
    }
    if (loc) ISWbemLocator_Release(loc);
    SysFreeString(ns); SysFreeString(path);
}

/* ------------------------------------------------------------------ H11S-2E-P4: CryptEncodeObjectEx pfnAlloc */
static void *WINAPI alloc_unwritable(size_t n) { (void)n; return g_noacc; }
static void *WINAPI alloc_heap(size_t n) { return HeapAlloc(GetProcessHeap(), 0, n); }
static void WINAPI free_heap(void *p) { HeapFree(GetProcessHeap(), 0, p); }
struct enc_call { CRYPT_ENCODE_PARA *para; BYTE *out; DWORD len; BOOL ok; DWORD err; };
static void call_encode(void *p)
{
    struct enc_call *c = p;
    INT v = 5;
    c->ok = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, &v, CRYPT_ENCODE_ALLOC_FLAG, c->para, &c->out, &c->len);
    c->err = GetLastError();
}
static void test_crypt(void)
{
    CRYPT_ENCODE_PARA bad = { sizeof bad, alloc_unwritable, NULL }, good = { sizeof good, alloc_heap, free_heap };
    struct enc_call c = { &bad, (BYTE *)1, 0, TRUE, 0 };
    struct seh_node sn = { 0 };
    seh_run(call_encode, &c, &sn);
    CHECK(!sn.code && !c.ok && c.err == 0xC0000005u && !c.out, "CryptEncodeObjectEx(unwritable pfnAlloc block) ok=%d err=0x%lx code=0x%lx",
          c.ok, c.err, (unsigned long)sn.code);
    struct enc_call g = { &good, NULL, 0, FALSE, 0 };
    sn.code = 0;
    seh_run(call_encode, &g, &sn);
    CHECK(!sn.code && g.ok && g.out && g.len == 3 && g.out[0] == 2 && g.out[1] == 1 && g.out[2] == 5,
          "CryptEncodeObjectEx(pfnAlloc) ok=%d len=%lu", g.ok, g.len);
    if (g.out) free_heap(g.out);
}

/* ------------------------------------------------------------------ H11W-1I-P4b-SIB: document event unwind */
typedef struct { IDispatchEx dex; LONG refs; } Thrower;
static HRESULT WINAPI th_qi(IDispatchEx *p, REFIID r, void **v)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch) || IsEqualIID(r, &IID_IDispatchEx)) { IDispatchEx_AddRef(p); *v = p; return S_OK; }
    *v = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI th_ar(IDispatchEx *p) { return (ULONG)InterlockedIncrement(&((Thrower *)p)->refs); }
static ULONG WINAPI th_rl(IDispatchEx *p) { return (ULONG)InterlockedDecrement(&((Thrower *)p)->refs); }
static HRESULT WINAPI th_tic(IDispatchEx *p, UINT *n) { (void)p; *n = 0; return S_OK; }
static HRESULT WINAPI th_ti(IDispatchEx *p, UINT i, LCID l, ITypeInfo **t) { (void)p; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI th_ids(IDispatchEx *p, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)p; (void)r; (void)n; (void)c; (void)l; (void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI th_inv(IDispatchEx *p, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae)
{
    (void)p; (void)id; (void)r; (void)l; (void)f; (void)dp; (void)vr; (void)ei; (void)ae;
    RaiseException(0xE0001440u, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI th_gdi(IDispatchEx *p, BSTR b, DWORD f, DISPID *id) { (void)p; (void)b; (void)f; (void)id; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI th_iex(IDispatchEx *p, DISPID id, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, IServiceProvider *sp)
{
    (void)sp;
    return th_inv(p, id, &IID_NULL, l, f, dp, vr, ei, NULL);
}
static HRESULT WINAPI th_dn(IDispatchEx *p, BSTR b, DWORD f) { (void)p; (void)b; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI th_di(IDispatchEx *p, DISPID id) { (void)p; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI th_mp(IDispatchEx *p, DISPID id, DWORD f, DWORD *o) { (void)p; (void)id; (void)f; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI th_mn(IDispatchEx *p, DISPID id, BSTR *o) { (void)p; (void)id; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI th_nx(IDispatchEx *p, DWORD f, DISPID id, DISPID *o) { (void)p; (void)f; (void)id; (void)o; return S_FALSE; }
static HRESULT WINAPI th_ns(IDispatchEx *p, IUnknown **o) { (void)p; (void)o; return E_NOTIMPL; }
static IDispatchExVtbl g_th_vtbl = { th_qi, th_ar, th_rl, th_tic, th_ti, th_ids, th_inv, th_gdi, th_iex, th_dn, th_di, th_mp, th_mn, th_nx, th_ns };

static void pump(void)
{
    MSG m;
    for (int i = 0; i < 64 && PeekMessageW(&m, NULL, 0, 0, PM_REMOVE); i++) DispatchMessageW(&m);
}
static IHTMLDocument2 *load_doc(const char *html)
{
    IHTMLDocument2 *doc = NULL;
    IPersistStreamInit *psi = NULL;
    IStream *stm = NULL;
    if (FAILED(CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc)) || !doc) return NULL;
    if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi))) {
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, strlen(html));
        memcpy(GlobalLock(hg), html, strlen(html));
        GlobalUnlock(hg);
        if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &stm))) { IPersistStreamInit_Load(psi, stm); IStream_Release(stm); }
        IPersistStreamInit_Release(psi);
    }
    pump();
    return doc;
}
struct ev_call { IHTMLDocument4 *d4; IEventTarget *et; IDOMEvent *ev; BSTR name; VARIANT *obj; };
static void call_doc_fire(void *p) { struct ev_call *c = p; VARIANT_BOOL r; IHTMLDocument4_fireEvent(c->d4, c->name, c->obj, &r); }
static void call_dispatch(void *p) { struct ev_call *c = p; VARIANT_BOOL r; IEventTarget_dispatchEvent(c->et, c->ev, &r); }

/* (what the callers hold besides the event, the document's inner pin, is not measured: the event's guest recordset and the
 * window, its target, are held by the event only) */
static void test_mshtml(void)
{
    IHTMLDocument2 *doc = load_doc("<!DOCTYPE html><html><body><div id=\"b\">x</div></body></html>");
    CHECK(doc != NULL, "mshtml document");
    if (!doc) return;
    IHTMLDocument3 *d3 = NULL;
    IHTMLDocument4 *d4 = NULL;
    IDocumentEvent *de = NULL;
    IHTMLWindow2 *win = NULL;
    IEventTarget *wet = NULL;
    IDOMEvent *ev = NULL;
    IHTMLEventObj *eo = NULL;
    IHTMLEventObj2 *eo2 = NULL;
    BSTR onclick = SysAllocString(L"onclick"), foo = SysAllocString(L"foo"), cls = SysAllocString(L"Event");
    IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&d3);
    IHTMLDocument2_QueryInterface(doc, &kIID_IHTMLDocument4, (void **)&d4);
    IHTMLDocument2_QueryInterface(doc, &kIID_IDocumentEvent, (void **)&de);
    IHTMLDocument2_get_parentWindow(doc, &win);
    if (win) IHTMLWindow2_QueryInterface(win, &kIID_IEventTarget, (void **)&wet);
    if (de && IDocumentEvent_createEvent(de, cls, &ev) == S_OK && ev) IDOMEvent_initEvent(ev, foo, VARIANT_TRUE, VARIANT_TRUE);
    if (d4 && IHTMLDocument4_createEventObject(d4, NULL, &eo) == S_OK && eo) IHTMLEventObj_QueryInterface(eo, &IID_IHTMLEventObj2, (void **)&eo2);
    CHECK(d3 && d4 && wet && ev && eo2, "document/window interfaces and events");
    if (d3 && d4 && wet && ev && eo2) {
        Thrower th = { { &g_th_vtbl }, 1 };
        Obj rs = { &g_disp_vtbl, 1 };
        VARIANT obj; VariantInit(&obj); V_VT(&obj) = VT_DISPATCH; V_DISPATCH(&obj) = (IDispatch *)eo;
        struct ev_call c = { d4, wet, ev, onclick, &obj };
        struct seh_node sn = { 0 };
        VARIANT_BOOL ok = VARIANT_FALSE;
        CHECK(IHTMLEventObj2_putref_recordset(eo2, (IDispatch *)&rs) == S_OK && rs.refs == 2, "putref_recordset (refs=%ld)", rs.refs);
        CHECK(IHTMLDocument3_attachEvent(d3, onclick, (IDispatch *)&th.dex, &ok) == S_OK && ok, "attachEvent");
        seh_run(call_doc_fire, &c, &sn);
        CHECK(sn.code == 0xE0001440u, "fireEvent: the handler's exception came out (0x%lx)", (unsigned long)sn.code);
        IHTMLDocument3_detachEvent(d3, onclick, (IDispatch *)&th.dex);
        IHTMLEventObj2_Release(eo2); eo2 = NULL;
        IHTMLEventObj_Release(eo); eo = NULL;   /* the program's last reference: the event's data goes, its recordset with it */
        CHECK(rs.refs == 1, "fireEvent unwind kept no event data (recordset refs=%ld)", rs.refs);

        IEventTarget_addEventListener(wet, foo, (IDispatch *)&th.dex, VARIANT_FALSE);
        ULONG w0 = refs_of((IUnknown *)win);
        sn.code = 0;
        seh_run(call_dispatch, &c, &sn);
        CHECK(sn.code == 0xE0001440u, "dispatchEvent: the handler's exception came out (0x%lx)", (unsigned long)sn.code);
        IEventTarget_removeEventListener(wet, foo, (IDispatch *)&th.dex, VARIANT_FALSE);
        IDOMEvent_Release(ev); ev = NULL;   /* the event's data goes, and its target (the window) with it */
        CHECK(refs_of((IUnknown *)win) == w0, "dispatchEvent unwind kept no event on the window (%lu, want %lu)", refs_of((IUnknown *)win), w0);
    }
    if (eo2) IHTMLEventObj2_Release(eo2);
    if (eo) IHTMLEventObj_Release(eo);
    if (ev) IDOMEvent_Release(ev);
    if (wet) IEventTarget_Release(wet);
    if (win) IHTMLWindow2_Release(win);
    if (de) IDocumentEvent_Release(de);
    if (d4) IHTMLDocument4_Release(d4);
    if (d3) IHTMLDocument3_Release(d3);
    IHTMLDocument2_Release(doc);
    SysFreeString(onclick); SysFreeString(foo); SysFreeString(cls);
}

/* ------------------------------------------------------------------ WIN11-ORD-2 */
static void test_ord(void)
{
    HMODULE h = LoadLibraryA("msftedit.dll");
    CHECK(h != NULL, "LoadLibrary(msftedit)");
    if (!h) return;
    FARPROC by_ord = GetProcAddress(h, MAKEINTRESOURCEA(8));
#ifdef _WIN64
    CHECK(by_ord && by_ord == GetProcAddress(h, "DisableOleinitCheck"), "x64 msftedit #8 == DisableOleinitCheck");
    CHECK(!GetProcAddress(h, "_DisableOleinitCheck@0"), "x64 msftedit has no _DisableOleinitCheck@0");
#else
    CHECK(by_ord && by_ord == GetProcAddress(h, "_DisableOleinitCheck@0"), "x86 msftedit #8 == _DisableOleinitCheck@0");
    CHECK(!GetProcAddress(h, "DisableOleinitCheck"), "x86 msftedit has no undecorated DisableOleinitCheck");
#endif
    if (by_ord) ((void (WINAPI *)(void))by_ord)();
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*fn)(void); } sections[] = {
        { "variant", test_variant }, { "put", test_put }, { "disp", test_disp }, { "async", test_async },
        { "crypt", test_crypt }, { "mshtml", test_mshtml }, { "ord", test_ord },
    };
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    setup_pages();
    for (size_t i = 0; i < sizeof sections / sizeof sections[0]; i++)
        if (argc < 2 || !strcmp(argv[1], sections[i].name)) sections[i].fn();
    CoUninitialize();
    if (g_fails) { fprintf(stderr, "TEST_OPUS_WMI_MSHTML_1440 FAILED (%d/%d)\n", g_fails, g_checks); return 1; }
    printf("TEST_OPUS_WMI_MSHTML_1440 OK (%d checks)\n", g_checks);
    return 0;
}
