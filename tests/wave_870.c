/* Wave 870 regression test: Win11 10.0.26100 errcode_oracle parity fixes
 *  - DefaultHandler IMarshal unconnected -> CO_E_OBJNOTCONNECTED (p27.com.psfactory_marshal_release)
 *  - NtQuerySystemInformation(SystemProcessorPerformanceInformation) length validation on x64 & WoW64 x86 (p16.ntq.qsi.procperf_8)
 *  - JScript runtime error reporting (undeclared ident / null prop -> OnScriptError + SCRIPT_E_REPORTED, typeof & try/catch unaffected) (p14.xml.js.parse.runtime)
 *  - Real non-TCO stack overflow -> VEH + setjmp/longjmp + _resetstkoflw() + second stack overflow catch (p9.seh.stkoflw.*)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <activscp.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); g_fails++; } } while (0)
#define CHECK_EQ(got, want) do { \
    uint32_t _g = (uint32_t)(got), _w = (uint32_t)(want); \
    if (_g != _w) { printf("FAIL line %d: %s == 0x%08lx (want 0x%08lx)\n", __LINE__, #got, (unsigned long)_g, (unsigned long)_w); g_fails++; } \
} while (0)

/* ---- 1. DefaultHandler unconnected marshaling (p27.com.psfactory_marshal_release) ---- */
static void test_psfactory_marshal_release(void)
{
    static const GUID k_clsid_psfac = { 0x00000320, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr));

    IClassFactory *cf = NULL;
    CHECK_EQ(CoGetClassObject(&k_clsid_psfac, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf), S_OK);
    CHECK(cf != NULL);

    IUnknown *obj = NULL;
    if (cf) {
        CHECK_EQ(IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown, (void **)&obj), S_OK);
        CHECK(obj != NULL);
    }

    if (obj) {
        IMarshal *im = NULL;
        CHECK_EQ(IUnknown_QueryInterface(obj, &IID_IMarshal, (void **)&im), S_OK);
        CHECK(im != NULL);
        if (im) IMarshal_Release(im);

        ULONG sz = 0xdeadbeefu;
        CHECK_EQ(CoGetMarshalSizeMax(&sz, &IID_IUnknown, obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL), S_OK);   /* not running does not matter for the size (Windows 11, wave_870:49) */
        CHECK(sz != 0 && sz != 0xdeadbeefu);

        IStream *stm = NULL;
        CHECK_EQ(CreateStreamOnHGlobal(NULL, TRUE, &stm), S_OK);
        if (stm) {
            CHECK_EQ(CoMarshalInterface(stm, &IID_IUnknown, obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL), CO_E_OBJNOTCONNECTED);
            IStream_Release(stm);
        }
        CHECK_EQ(CoDisconnectObject(obj, 0), S_OK);
        IUnknown_Release(obj);
    }
    if (cf) IClassFactory_Release(cf);

    /* Direct OleCreateDefaultHandler unconnected check */
    IUnknown *dh = NULL;
    CHECK_EQ(OleCreateDefaultHandler(&k_clsid_psfac, NULL, &IID_IUnknown, (void **)&dh), S_OK);
    if (dh) {
        IStream *stm = NULL;
        CHECK_EQ(CreateStreamOnHGlobal(NULL, TRUE, &stm), S_OK);
        if (stm) {
            CHECK_EQ(CoMarshalInterface(stm, &IID_IUnknown, dh, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL), CO_E_OBJNOTCONNECTED);
            IStream_Release(stm);
        }
        CHECK_EQ(CoDisconnectObject(dh, 0), S_OK);
        IUnknown_Release(dh);
    }

    /* rev-870 #1: connected DefaultHandler marshaled TABLESTRONG, then IOleObject::Close() clears delegate_,
     * then CoDisconnectObject MUST still disconnect the StdMarshal entry so subsequent Unmarshal fails */
    {
        static const GUID k_clsid_clsmk = { 0x0000031A, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
        IClassFactory *cf_cmk = NULL;
        CHECK_EQ(CoGetClassObject(&k_clsid_clsmk, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf_cmk), S_OK);
        if (cf_cmk) {
            IUnknown *emb = NULL;
            CHECK_EQ(OleCreateEmbeddingHelper(&k_clsid_clsmk, NULL, 0, cf_cmk, &IID_IUnknown, (void **)&emb), S_OK);
            if (emb) {
                IRunnableObject *ro = NULL;
                IOleObject *oo = NULL;
                CHECK_EQ(IUnknown_QueryInterface(emb, &IID_IRunnableObject, (void **)&ro), S_OK);
                CHECK_EQ(IUnknown_QueryInterface(emb, &IID_IOleObject, (void **)&oo), S_OK);
                if (ro && oo) {
                    CHECK_EQ(IRunnableObject_Run(ro, NULL), S_OK);
                    CHECK(IRunnableObject_IsRunning(ro));
                    IStream *stm = NULL;
                    CHECK_EQ(CreateStreamOnHGlobal(NULL, TRUE, &stm), S_OK);
                    if (stm) {
                        LARGE_INTEGER z; z.QuadPart = 0;
                        CHECK_EQ(CoMarshalInterface(stm, &IID_IUnknown, emb, MSHCTX_INPROC, NULL, MSHLFLAGS_TABLESTRONG), S_OK);
                        CHECK_EQ(IOleObject_Close(oo, OLECLOSE_NOSAVE), S_OK);
                        CHECK(!IRunnableObject_IsRunning(ro));
                        CHECK_EQ(CoDisconnectObject(emb, 0), S_OK);
                        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
                        IUnknown *out = NULL;
                        HRESULT uhr = CoUnmarshalInterface(stm, &IID_IUnknown, (void **)&out);
                        CHECK(FAILED(uhr) && out == NULL);
                        if (out) IUnknown_Release(out);
                        IStream_Release(stm);
                    }
                }
                if (oo) IOleObject_Release(oo);
                if (ro) IRunnableObject_Release(ro);
                IUnknown_Release(emb);
            }
            IClassFactory_Release(cf_cmk);
        }
    }

    CoUninitialize();
}

/* ---- 2. NtQuerySystemInformation(SystemProcessorPerformanceInformation) (p16.ntq.qsi.procperf_8) ---- */
static void test_qsi_procperf(void)
{
    typedef LONG (WINAPI *fn_QSI)(ULONG, void *, ULONG, ULONG *);
    fn_QSI pQSI = (fn_QSI)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
    CHECK(pQSI != NULL);
    if (!pQSI) return;

    SYSTEM_INFO si;
    GetSystemInfo(&si);
    ULONG n = si.dwNumberOfProcessors;
    CHECK(n >= 1);
    ULONG need = 48u * n;

    unsigned char buf[16384];
    ULONG rl = 0;

    /* Too small (< 48) -> STATUS_INFO_LENGTH_MISMATCH */
    rl = 0xdead;
    CHECK_EQ(pQSI(8, buf, 4, &rl), 0xC0000004u);
    CHECK_EQ(rl, need);

    /* Exact 1-CPU buffer -> STATUS_SUCCESS */
    rl = 0;
    CHECK_EQ(pQSI(8, buf, 48, &rl), 0u);
    CHECK_EQ(rl, 48u);

    /* Exact all-CPU buffer -> STATUS_SUCCESS */
    rl = 0;
    CHECK_EQ(pQSI(8, buf, need, &rl), 0u);
    CHECK_EQ(rl, need);

    /* Slightly oversized non-multiple of 48 -> STATUS_INFO_LENGTH_MISMATCH (when under WoW64 64-CPU cap) */
    if (need + 2u <= 64u * 48u && need + 2u <= sizeof(buf)) {
        rl = 0;
        CHECK_EQ(pQSI(8, buf, need + 2u, &rl), 0xC0000004u);
        CHECK_EQ(rl, need);
    }

    /* 16384-byte buffer (16384 % 48 == 16): Win11 x64 rejects with 0xC0000004; WoW64 x86 caps to 64*48 -> S_OK */
    rl = 0;
    LONG st = pQSI(8, buf, sizeof(buf), &rl);
#ifdef _WIN64
    CHECK_EQ(st, 0xC0000004u);
#else
    CHECK_EQ(st, 0u);
#endif
    CHECK(rl > 0 && (rl % 48u) == 0);
}

/* ---- 3. JScript runtime error reporting (p14.xml.js.parse.runtime) ---- */
typedef struct {
    IActiveScriptSite iface;
    LONG refs;
    int errs;
    HRESULT last_scode;
    HRESULT err_ret;
} JsSite;

static const GUID k_iid_as = { 0xbb1a2ae1, 0xa4f9, 0x11cf, { 0x8f,0x20,0x00,0x80,0x5f,0x2c,0xd0,0x64 } };
static const GUID k_iid_as_site = { 0xdb01a1e3, 0xa42b, 0x11cf, { 0x8f,0x20,0x00,0x80,0x5f,0x2c,0xd0,0x64 } };
#ifdef _WIN64
static const GUID k_iid_asp = { 0xc7ef7658, 0xe1ee, 0x480e, { 0x97,0xea,0xd5,0x2c,0xb4,0xd7,0x6d,0x17 } };
#else
static const GUID k_iid_asp = { 0xbb1a2ae2, 0xa4f9, 0x11cf, { 0x8f,0x20,0x00,0x80,0x5f,0x2c,0xd0,0x64 } };
#endif

static HRESULT WINAPI js_site_qi(IActiveScriptSite *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &k_iid_as_site)) {
        *ppv = This;
        IActiveScriptSite_AddRef(This);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI js_site_addref(IActiveScriptSite *This) { return (ULONG)InterlockedIncrement(&((JsSite *)This)->refs); }
static ULONG WINAPI js_site_release(IActiveScriptSite *This) { return (ULONG)InterlockedDecrement(&((JsSite *)This)->refs); }
static HRESULT WINAPI js_site_lcid(IActiveScriptSite *This, LCID *plcid) { (void)This; *plcid = 0x0409; return S_OK; }
static HRESULT WINAPI js_site_item(IActiveScriptSite *This, LPCOLESTR name, DWORD mask, IUnknown **ppu, ITypeInfo **ppti)
{
    (void)This; (void)name; (void)mask;
    if (ppu) *ppu = NULL;
    if (ppti) *ppti = NULL;
    return TYPE_E_ELEMENTNOTFOUND;
}
static HRESULT WINAPI js_site_docver(IActiveScriptSite *This, BSTR *pbstr) { (void)This; if (pbstr) *pbstr = NULL; return E_NOTIMPL; }
static HRESULT WINAPI js_site_term(IActiveScriptSite *This, const VARIANT *r, const EXCEPINFO *ei) { (void)This; (void)r; (void)ei; return S_OK; }
static HRESULT WINAPI js_site_state(IActiveScriptSite *This, SCRIPTSTATE ss) { (void)This; (void)ss; return S_OK; }
static HRESULT WINAPI js_site_error(IActiveScriptSite *This, IActiveScriptError *err)
{
    JsSite *s = (JsSite *)This;
    s->errs++;
    if (err) {
        EXCEPINFO ei;
        memset(&ei, 0, sizeof(ei));
        if (SUCCEEDED(IActiveScriptError_GetExceptionInfo(err, &ei))) {
            s->last_scode = ei.scode;
            if (ei.bstrSource) SysFreeString(ei.bstrSource);
            if (ei.bstrDescription) SysFreeString(ei.bstrDescription);
            if (ei.bstrHelpFile) SysFreeString(ei.bstrHelpFile);
        }
    }
    return s->err_ret;
}
static HRESULT WINAPI js_site_nop(IActiveScriptSite *This) { (void)This; return S_OK; }

static IActiveScriptSiteVtbl g_js_site_vtbl = {
    js_site_qi, js_site_addref, js_site_release,
    js_site_lcid, js_site_item, js_site_docver,
    js_site_term, js_site_state, js_site_error,
    js_site_nop, js_site_nop
};

static void test_jscript_runtime_error(void)
{
    static const GUID k_clsid_jscript = { 0xf414c260, 0x6ac0, 0x11cf, { 0xb6,0xd1,0x00,0xaa,0x00,0xbb,0xbb,0x58 } };
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)));

    IActiveScript *as = NULL;
    CHECK_EQ(CoCreateInstance(&k_clsid_jscript, NULL, CLSCTX_INPROC_SERVER, &k_iid_as, (void **)&as), S_OK);
    CHECK(as != NULL);
    if (!as) { CoUninitialize(); return; }

    JsSite site;
    memset(&site, 0, sizeof(site));
    site.iface.lpVtbl = &g_js_site_vtbl;
    site.refs = 1;

    CHECK_EQ(IActiveScript_SetScriptSite(as, &site.iface), S_OK);
    IActiveScriptParse *prs = NULL;
    CHECK_EQ(IActiveScript_QueryInterface(as, &k_iid_asp, (void **)&prs), S_OK);
    CHECK(prs != NULL);
    if (prs) {
        CHECK_EQ(prs->lpVtbl->InitNew(prs), S_OK);
        CHECK_EQ(IActiveScript_SetScriptState(as, SCRIPTSTATE_STARTED), S_OK);

        VARIANT v;
        EXCEPINFO ei;

        /* 1. Undeclared identifier member access: x.y.z -> SCRIPT_E_REPORTED + OnScriptError(0x800A1391) */
        VariantInit(&v); memset(&ei, 0, sizeof(ei));
        site.errs = 0; site.last_scode = 0;
        HRESULT hr = prs->lpVtbl->ParseScriptText(prs, L"x.y.z", NULL, NULL, NULL, 0, 0, 0, &v, &ei);
        CHECK_EQ(hr, 0x80020101u);
        CHECK(site.errs == 1);
        CHECK_EQ(site.last_scode, 0x800A1391u);
        VariantClear(&v);

        /* 2. typeof undeclared identifier -> S_OK, "undefined", 0 errors */
        VariantInit(&v); memset(&ei, 0, sizeof(ei));
        site.errs = 0; site.last_scode = 0;
        hr = prs->lpVtbl->ParseScriptText(prs, L"typeof nope", NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &v, &ei);
        CHECK_EQ(hr, S_OK);
        CHECK(site.errs == 0);
        CHECK(v.vt == VT_BSTR && v.bstrVal && wcscmp(v.bstrVal, L"undefined") == 0);
        VariantClear(&v);

        /* 3. try { x.y.z; } catch (e) { ... } -> S_OK, caught without reporting to site */
        VariantInit(&v); memset(&ei, 0, sizeof(ei));
        site.errs = 0; site.last_scode = 0;
        hr = prs->lpVtbl->ParseScriptText(prs, L"var caught = 0; try { x.y.z; } catch (e) { caught = e.number; }", NULL, NULL, NULL, 0, 0, 0, &v, &ei);
        CHECK_EQ(hr, S_OK);
        CHECK(site.errs == 0);
        VariantClear(&v);
        VariantInit(&v);
        hr = prs->lpVtbl->ParseScriptText(prs, L"caught", NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &v, &ei);
        CHECK_EQ(hr, S_OK);
        CHECK(v.vt == VT_I4 && (uint32_t)v.lVal == 0x800A1391u);
        VariantClear(&v);

        /* 4. Property access on null -> SCRIPT_E_REPORTED + OnScriptError(0x800A138F) */
        VariantInit(&v); memset(&ei, 0, sizeof(ei));
        site.errs = 0; site.last_scode = 0;
        hr = prs->lpVtbl->ParseScriptText(prs, L"var o = null; o.a;", NULL, NULL, NULL, 0, 0, 0, &v, &ei);
        CHECK_EQ(hr, 0x80020101u);
        CHECK(site.errs == 1);
        CHECK_EQ(site.last_scode, 0x800A138Fu);
        VariantClear(&v);

        /* 5. rev-870 #2: typeof(undeclared) with parentheses -> S_OK, "undefined", 0 errors */
        VariantInit(&v); memset(&ei, 0, sizeof(ei));
        site.errs = 0; site.last_scode = 0;
        hr = prs->lpVtbl->ParseScriptText(prs, L"typeof(nope)", NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &v, &ei);
        CHECK_EQ(hr, S_OK);
        CHECK(site.errs == 0);
        CHECK(v.vt == VT_BSTR && v.bstrVal && wcscmp(v.bstrVal, L"undefined") == 0);
        VariantClear(&v);

        /* 6. rev-870 #3: global & unbound function `this` -> VT_DISPATCH, no JS_E_UNDEFINED */
        VariantInit(&v); memset(&ei, 0, sizeof(ei));
        site.errs = 0; site.last_scode = 0;
        hr = prs->lpVtbl->ParseScriptText(prs, L"this.w870_v = 42; function f870() { return this; }", NULL, NULL, NULL, 0, 0, 0, &v, &ei);
        CHECK_EQ(hr, S_OK);
        CHECK(site.errs == 0);
        VariantClear(&v);
        VariantInit(&v);
        hr = prs->lpVtbl->ParseScriptText(prs, L"f870().w870_v", NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &v, &ei);
        CHECK_EQ(hr, S_OK);
        CHECK(site.errs == 0);
        CHECK(v.vt == VT_I4 && v.lVal == 42);
        VariantClear(&v);

        /* 7. rev-870 #4: declining site (OnScriptError returns E_FAIL) invoked ONCE on compile error & ONCE on uncaught throw */
        site.err_ret = E_FAIL;
        VariantInit(&v); memset(&ei, 0, sizeof(ei));
        site.errs = 0; site.last_scode = 0;
        hr = prs->lpVtbl->ParseScriptText(prs, L"(", NULL, NULL, NULL, 0, 0, 0, &v, &ei);
        CHECK(FAILED(hr));
        CHECK(site.errs == 1);
        VariantClear(&v);

        VariantInit(&v); memset(&ei, 0, sizeof(ei));
        site.errs = 0; site.last_scode = 0;
        hr = prs->lpVtbl->ParseScriptText(prs, L"throw 5;", NULL, NULL, NULL, 0, 0, 0, &v, &ei);
        CHECK(FAILED(hr));
        CHECK(site.errs == 1);
        VariantClear(&v);
        site.err_ret = S_OK;

        prs->lpVtbl->Release(prs);
    }
    IActiveScript_Close(as);
    IActiveScript_Release(as);
    CoUninitialize();
}

/* ---- 4. Real non-TCO Stack Overflow + VEH/longjmp + _resetstkoflw + second catch ---- */
typedef struct {
    volatile DWORD first_exc;
    volatile int reset_ok;
    volatile DWORD second_exc;
    volatile int second_reset_ok;
} stkoflw_res_t;

static volatile int g_stk_sink = 0;
static volatile DWORD g_stk_tid = 0;
static jmp_buf g_stk_jmp;
static volatile DWORD g_stk_code = 0;

__attribute__((noinline, noclone, optimize("no-optimize-sibling-calls")))
static int burn_stack(int depth)
{
    volatile char buf[4096];
    buf[0] = (char)depth;
    g_stk_sink += buf[0];
    if (depth < 100000) {
        int r = burn_stack(depth + 1);
        __asm__ volatile("" : "+m"(buf) : : "memory");
        return buf[0] + r;
    }
    return buf[0];
}

static LONG CALLBACK stk_veh(EXCEPTION_POINTERS *ep)
{
    if (GetCurrentThreadId() == g_stk_tid &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_STACK_OVERFLOW) {
        g_stk_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_stk_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI stkoflw_worker(LPVOID param)
{
    stkoflw_res_t *r = (stkoflw_res_t *)param;
    typedef int (__cdecl *fn_resetstkoflw)(void);
    HMODULE crt = LoadLibraryA("ucrtbase.dll");
    fn_resetstkoflw pReset = crt ? (fn_resetstkoflw)GetProcAddress(crt, "_resetstkoflw") : NULL;
    if (!pReset) {
        HMODULE ms = LoadLibraryA("msvcrt.dll");
        if (ms) pReset = (fn_resetstkoflw)GetProcAddress(ms, "_resetstkoflw");
    }
    g_stk_tid = GetCurrentThreadId();
    g_stk_code = 0;
    PVOID vh = AddVectoredExceptionHandler(1, stk_veh);
    if (setjmp(g_stk_jmp) == 0) {
        g_stk_sink += burn_stack(0);
    } else {
        r->first_exc = g_stk_code;
    }
    if (r->first_exc == EXCEPTION_STACK_OVERFLOW && pReset) {
        r->reset_ok = pReset() ? 1 : 0;
        if (r->reset_ok) {
            g_stk_code = 0;
            if (setjmp(g_stk_jmp) == 0) {
                g_stk_sink += burn_stack(0);
            } else {
                r->second_exc = g_stk_code;
            }
            if (r->second_exc == EXCEPTION_STACK_OVERFLOW)
                r->second_reset_ok = pReset() ? 1 : 0;
        }
    }
    if (vh) RemoveVectoredExceptionHandler(vh);
    g_stk_tid = 0;
    return 0;
}

static void test_stack_overflow_resetstkoflw(void)
{
    stkoflw_res_t sr;
    memset(&sr, 0, sizeof(sr));
    HANDLE th = CreateThread(NULL, 262144, stkoflw_worker, &sr, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(th != NULL);
    if (th) {
        CHECK_EQ(WaitForSingleObject(th, 10000), WAIT_OBJECT_0);
        CloseHandle(th);
    }
    CHECK_EQ(sr.first_exc, EXCEPTION_STACK_OVERFLOW);
    CHECK(sr.reset_ok == 1);
    CHECK_EQ(sr.second_exc, EXCEPTION_STACK_OVERFLOW);
    CHECK(sr.second_reset_ok == 1);
}

int main(void)
{
    test_psfactory_marshal_release();
    test_qsi_procperf();
    test_jscript_runtime_error();
    test_stack_overflow_resetstkoflw();
    if (!g_fails) printf("WAVE_870 OK\n");
    else printf("WAVE_870 FAIL (%d)\n", g_fails);
    return g_fails ? 1 : 0;
}
