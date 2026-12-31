/* Regression test for Hunt 61 P0 systemic finding H61-DLK-03:
 * Callback/teardown reentrancy & ownership keyed on per-fiber ID (tt_fiber_id())
 * rather than OS-thread pthread_self() / std::this_thread::get_id() / GetCurrentThreadId():
 *   Mode A (cross-thread fiber migration): fiber enters callback on Thread A, migrates to
 *     Thread B (after Thread A exits), and performs re-entrant teardown/unsubscribe/query
 *     -> must NOT self-deadlock!
 *   Mode B (same-thread sibling fiber isolation): Fiber W enters callback on Thread A,
 *     switches to sibling Fiber S on the SAME Thread A, Thread B resumes & holds Fiber W
 *     inside the callback while Fiber S calls teardown/unsubscribe/replace on Thread A
 *     -> Fiber S must WAIT until Fiber W exits the callback (zero premature teardown UAF
 *     and zero concurrent inline strand violation)!
 *
 * Subsystems pinned:
 *   1. fwpuclnt.cpp   (FwpmProviderSubscribeChanges0 / FwpmProviderUnsubscribeChanges0)
 *   2. msxml.cpp      (IXSLProcessor get_output/put_output wait_io_unpinned_locked)
 *   3. msxml_http.cpp (IXMLHTTPRequest open/put_onreadystatechange sink_pinners)
 *   4. quartz.cpp     (FilterGraph IMediaControl::Run/GetState changers_)
 *   5. http.cpp       (WinHTTP async inline callback strand try_enter_inline)
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <msxml6.h>
#include <dshow.h>
#include <winhttp.h>
#include <stdio.h>
#include <string.h>

static volatile LONG g_fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); InterlockedIncrement(&g_fails); } } while (0)

/* ==================================================================
 * Harness 1: Cross-thread fiber migration (Mode A)
 *   Fiber W runs fn() on Thread A, calls mig_park_to_b() inside callback,
 *   Thread A exits completely, Thread B resumes Fiber W.
 * ================================================================== */
typedef void (*void_fn_t)(void);

static struct {
    void_fn_t fn;
    void *volatile work_fiber;
    void *volatile main_a;
    void *volatile main_b;
    volatile LONG parked_once;
    volatile LONG resumed_on_b;
    DWORD tid_a;
    DWORD tid_b;
} g_mig;

static void mig_park_to_b(void)
{
    if (InterlockedCompareExchange(&g_mig.parked_once, 1, 0) == 0) {
        CHECK(GetCurrentThreadId() == g_mig.tid_a);
        SwitchToFiber(g_mig.main_a);
        CHECK(GetCurrentThreadId() == g_mig.tid_b);
        CHECK(g_mig.tid_b != g_mig.tid_a);
        InterlockedExchange(&g_mig.resumed_on_b, 1);
    }
}

static void WINAPI mig_work_proc(void *p)
{
    (void)p;
    g_mig.fn();
    SwitchToFiber(g_mig.main_b ? g_mig.main_b : g_mig.main_a);
}

static DWORD WINAPI mig_thread_a(void *p)
{
    (void)p;
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));
    g_mig.tid_a = GetCurrentThreadId();
    g_mig.main_a = ConvertThreadToFiber(NULL);
    CHECK(g_mig.main_a != NULL);
    g_mig.work_fiber = CreateFiber(0, mig_work_proc, NULL);
    CHECK(g_mig.work_fiber != NULL);
    if (g_mig.main_a && g_mig.work_fiber)
        SwitchToFiber(g_mig.work_fiber);
    CHECK(ConvertFiberToThread());
    CoUninitialize();
    return 0;
}

static DWORD WINAPI mig_thread_b(void *p)
{
    (void)p;
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));
    g_mig.tid_b = GetCurrentThreadId();
    g_mig.main_b = ConvertThreadToFiber(NULL);
    CHECK(g_mig.main_b != NULL);
    if (g_mig.main_b && g_mig.work_fiber)
        SwitchToFiber(g_mig.work_fiber);
    if (g_mig.work_fiber) {
        DeleteFiber(g_mig.work_fiber);
        g_mig.work_fiber = NULL;
    }
    CHECK(ConvertFiberToThread());
    CoUninitialize();
    return 0;
}

static void run_mode_a(void_fn_t fn)
{
    memset(&g_mig, 0, sizeof g_mig);
    g_mig.fn = fn;
    HANDLE ta = CreateThread(NULL, 0, mig_thread_a, NULL, 0, NULL);
    CHECK(ta != NULL);
    CHECK(WaitForSingleObject(ta, 10000) == WAIT_OBJECT_0);
    CloseHandle(ta);
    CHECK(g_mig.parked_once == 1);

    HANDLE tb = CreateThread(NULL, 0, mig_thread_b, NULL, 0, NULL);
    CHECK(tb != NULL);
    CHECK(WaitForSingleObject(tb, 10000) == WAIT_OBJECT_0);
    CloseHandle(tb);
    CHECK(g_mig.resumed_on_b == 1);
}

/* ==================================================================
 * Harness 2: Same-thread sibling fiber isolation (Mode B)
 *   Thread A runs Fiber W -> enters callback -> calls sib_handoff_from_w()
 *   -> switches to sibling Fiber S on SAME Thread A.
 *   Fiber S spawns Thread B which resumes Fiber W on Thread B;
 *   Fiber W sets w_on_b=1 and waits on gate_release (held inside callback).
 *   Fiber S (on Thread A!) calls sib_fn() (e.g., unsubscribe / replace)
 *   which MUST block until Thread C releases gate_release (after sleeping
 *   60ms and verifying sib_done == 0 while Fiber W is still in callback).
 * ================================================================== */
static struct {
    void_fn_t w_fn;
    void_fn_t s_fn;
    void *volatile f_main_a;
    void *volatile f_work;
    void *volatile f_sib;
    void *volatile f_main_b;
    HANDLE ev_w_on_b;
    HANDLE ev_s_entered;
    HANDLE ev_w_release;
    volatile LONG handoff_once;
    volatile LONG w_leaving;
    volatile LONG s_done;
    volatile LONG s_saw_premature;
    DWORD tid_a;
    DWORD tid_b;
} g_sib;

static void sib_handoff_from_w(void)
{
    if (InterlockedCompareExchange(&g_sib.handoff_once, 1, 0) == 0) {
        CHECK(GetCurrentThreadId() == g_sib.tid_a);
        /* Switch to sibling Fiber S on the SAME Thread A */
        SwitchToFiber(g_sib.f_sib);
        /* Now resumed on Thread B! */
        CHECK(GetCurrentThreadId() == g_sib.tid_b);
        CHECK(g_sib.tid_b != g_sib.tid_a);
        SetEvent(g_sib.ev_w_on_b);
        /* Stay inside the callback until Thread C verifies Fiber S is blocked */
        CHECK(WaitForSingleObject(g_sib.ev_w_release, 10000) == WAIT_OBJECT_0);
        InterlockedExchange(&g_sib.w_leaving, 1);
    }
}

static void WINAPI sib_work_proc(void *p)
{
    (void)p;
    g_sib.w_fn();
    SwitchToFiber(g_sib.f_main_b ? g_sib.f_main_b : g_sib.f_main_a);
}

static DWORD WINAPI sib_thread_b(void *p)
{
    (void)p;
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));
    g_sib.tid_b = GetCurrentThreadId();
    g_sib.f_main_b = ConvertThreadToFiber(NULL);
    CHECK(g_sib.f_main_b != NULL);
    if (g_sib.f_main_b && g_sib.f_work)
        SwitchToFiber(g_sib.f_work);
    if (g_sib.f_work) {
        DeleteFiber(g_sib.f_work);
        g_sib.f_work = NULL;
    }
    CHECK(ConvertFiberToThread());
    CoUninitialize();
    return 0;
}

static DWORD WINAPI sib_releaser_thread(void *p)
{
    (void)p;
    CHECK(WaitForSingleObject(g_sib.ev_s_entered, 10000) == WAIT_OBJECT_0);
    Sleep(60);
    if (InterlockedCompareExchange(&g_sib.s_done, 0, 0) != 0)
        InterlockedExchange(&g_sib.s_saw_premature, 1);
    SetEvent(g_sib.ev_w_release);
    return 0;
}

static void WINAPI sib_fiber_proc(void *p)
{
    (void)p;
    CHECK(GetCurrentThreadId() == g_sib.tid_a);
    HANDLE tb = CreateThread(NULL, 0, sib_thread_b, NULL, 0, NULL);
    CHECK(tb != NULL);
    CHECK(WaitForSingleObject(g_sib.ev_w_on_b, 10000) == WAIT_OBJECT_0);

    HANDLE tc = CreateThread(NULL, 0, sib_releaser_thread, NULL, 0, NULL);
    CHECK(tc != NULL);

    /* Fiber S is on Thread A (same OS thread where Fiber W entered the callback!). */
    SetEvent(g_sib.ev_s_entered);
    g_sib.s_fn();
    InterlockedExchange(&g_sib.s_done, 1);
    CHECK(InterlockedCompareExchange(&g_sib.w_leaving, 0, 0) == 1);

    CHECK(WaitForSingleObject(tc, 10000) == WAIT_OBJECT_0);
    CloseHandle(tc);
    CHECK(WaitForSingleObject(tb, 10000) == WAIT_OBJECT_0);
    CloseHandle(tb);
    SwitchToFiber(g_sib.f_main_a);
}

static DWORD WINAPI sib_thread_a(void *p)
{
    (void)p;
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));
    g_sib.tid_a = GetCurrentThreadId();
    g_sib.f_main_a = ConvertThreadToFiber(NULL);
    g_sib.f_work = CreateFiber(0, sib_work_proc, NULL);
    g_sib.f_sib = CreateFiber(0, sib_fiber_proc, NULL);
    CHECK(g_sib.f_main_a && g_sib.f_work && g_sib.f_sib);
    if (g_sib.f_main_a && g_sib.f_work && g_sib.f_sib)
        SwitchToFiber(g_sib.f_work);
    if (g_sib.f_sib) { DeleteFiber(g_sib.f_sib); g_sib.f_sib = NULL; }
    CHECK(ConvertFiberToThread());
    CoUninitialize();
    return 0;
}

static void run_mode_b(void_fn_t w_fn, void_fn_t s_fn)
{
    memset(&g_sib, 0, sizeof g_sib);
    g_sib.w_fn = w_fn;
    g_sib.s_fn = s_fn;
    g_sib.ev_w_on_b = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_sib.ev_s_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_sib.ev_w_release = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(g_sib.ev_w_on_b && g_sib.ev_s_entered && g_sib.ev_w_release);

    HANDLE ta = CreateThread(NULL, 0, sib_thread_a, NULL, 0, NULL);
    CHECK(ta != NULL);
    CHECK(WaitForSingleObject(ta, 10000) == WAIT_OBJECT_0);
    CloseHandle(ta);
    CHECK(g_sib.handoff_once == 1);
    CHECK(g_sib.s_done == 1);
    CHECK(g_sib.s_saw_premature == 0);
    CHECK(g_sib.w_leaving == 1);

    CloseHandle(g_sib.ev_w_on_b);
    CloseHandle(g_sib.ev_s_entered);
    CloseHandle(g_sib.ev_w_release);
}

/* ==================================================================
 * 1. fwpuclnt.cpp: FwpmProviderSubscribeChanges0 / UnsubscribeChanges0
 * ================================================================== */
typedef struct { UINT32 size; UINT8 *data; } FWP_BLOB_;
typedef struct { WCHAR *name; WCHAR *description; } FWP_DISP_;
typedef struct {
    GUID providerKey;
    FWP_DISP_ displayData;
    UINT32 flags;
    FWP_BLOB_ providerData;
    WCHAR *serviceName;
} FWP_PROV0_;
typedef struct {
    void *enumTemplate;
    UINT32 flags;
    GUID sessionKey;
} FWP_PROV_SUB0_;

typedef DWORD (WINAPI *fwp_open_t)(const WCHAR *, UINT32, void *, const void *, HANDLE *);
typedef DWORD (WINAPI *fwp_close_t)(HANDLE);
typedef DWORD (WINAPI *fwp_psub_t)(HANDLE, const FWP_PROV_SUB0_ *, void *, void *, HANDLE *);
typedef DWORD (WINAPI *fwp_punsub_t)(HANDLE, HANDLE);
typedef DWORD (WINAPI *fwp_padd_t)(HANDLE, const FWP_PROV0_ *, void *);
typedef DWORD (WINAPI *fwp_pdel_t)(HANDLE, const GUID *);

static struct {
    fwp_open_t open;
    fwp_close_t close;
    fwp_psub_t psub;
    fwp_punsub_t punsub;
    fwp_padd_t padd;
    fwp_pdel_t pdel;
    HANDLE eng;
    HANDLE sub;
    int mode;
    volatile LONG cb_hits;
    DWORD unsub_rc;
} g_fwp;

static void WINAPI fwp_cb(void *ctx, const void *chg)
{
    (void)ctx; (void)chg;
    InterlockedIncrement(&g_fwp.cb_hits);
    if (g_fwp.mode == 0) {
        mig_park_to_b();
        /* Now on Thread B: reentrant unsubscribe must NOT self-deadlock */
        g_fwp.unsub_rc = g_fwp.punsub(g_fwp.eng, g_fwp.sub);
    } else {
        sib_handoff_from_w();
    }
}

static void fwp_work(void)
{
    static const GUID prov_key = { 0x61031440, 0x0001, 0x4000, { 0x80, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 } };
    static WCHAR pname[] = L"H61SibReentProv";
    FWP_PROV0_ prov;
    memset(&prov, 0, sizeof prov);
    prov.providerKey = prov_key;
    prov.providerKey.Data4[7] = (BYTE)(g_fwp.mode + 1);
    prov.displayData.name = pname;
    DWORD r = g_fwp.padd(g_fwp.eng, &prov, NULL);
    CHECK(r == 0);
    g_fwp.pdel(g_fwp.eng, &prov.providerKey);
}

static void fwp_sib_unsub(void)
{
    g_fwp.unsub_rc = g_fwp.punsub(g_fwp.eng, g_fwp.sub);
}

static void test_fwpuclnt(void)
{
    HMODULE m = LoadLibraryA("fwpuclnt.dll");
    CHECK(m != NULL);
    if (!m) return;
    g_fwp.open   = (fwp_open_t)(void *)GetProcAddress(m, "FwpmEngineOpen0");
    g_fwp.close  = (fwp_close_t)(void *)GetProcAddress(m, "FwpmEngineClose0");
    g_fwp.psub   = (fwp_psub_t)(void *)GetProcAddress(m, "FwpmProviderSubscribeChanges0");
    g_fwp.punsub = (fwp_punsub_t)(void *)GetProcAddress(m, "FwpmProviderUnsubscribeChanges0");
    g_fwp.padd   = (fwp_padd_t)(void *)GetProcAddress(m, "FwpmProviderAdd0");
    g_fwp.pdel   = (fwp_pdel_t)(void *)GetProcAddress(m, "FwpmProviderDeleteByKey0");
    CHECK(g_fwp.open && g_fwp.close && g_fwp.psub && g_fwp.punsub && g_fwp.padd && g_fwp.pdel);
    if (!g_fwp.open || !g_fwp.psub || !g_fwp.punsub || !g_fwp.padd || !g_fwp.pdel) return;

    for (int mode = 0; mode < 2; mode++) {
        g_fwp.eng = NULL;
        g_fwp.sub = NULL;
        g_fwp.mode = mode;
        g_fwp.cb_hits = 0;
        g_fwp.unsub_rc = 0xFFFFFFFFu;
        CHECK(g_fwp.open(NULL, 10, NULL, NULL, &g_fwp.eng) == 0 && g_fwp.eng != NULL);
        FWP_PROV_SUB0_ s;
        memset(&s, 0, sizeof s);
        s.flags = 1; /* NOTIFY_ON_ADD */
        CHECK(g_fwp.psub(g_fwp.eng, &s, (void *)fwp_cb, NULL, &g_fwp.sub) == 0 && g_fwp.sub != NULL);
        if (mode == 0) run_mode_a(fwp_work);
        else run_mode_b(fwp_work, fwp_sib_unsub);
        CHECK(g_fwp.cb_hits >= 1);
        CHECK(g_fwp.unsub_rc == 0);
        CHECK(g_fwp.close(g_fwp.eng) == 0);
    }
    FreeLibrary(m);
}

/* ==================================================================
 * 2. msxml.cpp: IXSLProcessor::wait_io_unpinned_locked
 * ================================================================== */
typedef struct {
    IStream iface;
    volatile LONG refs;
    int mode;
    IXSLProcessor *proc;
    volatile LONG in_addref;
    volatile LONG hook_armed;
    volatile LONG premature_rel;
} XslHookStream;

static HRESULT WINAPI xhu_qi(IStream *u, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ISequentialStream) || IsEqualIID(iid, &IID_IStream)) {
        IStream_AddRef(u); *out = u; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI xhu_addref(IStream *u)
{
    XslHookStream *s = (XslHookStream *)u;
    ULONG r = (ULONG)InterlockedIncrement(&s->refs);
    if (InterlockedCompareExchange(&s->hook_armed, 0, 1) == 1) {
        InterlockedExchange(&s->in_addref, 1);
        if (s->mode == 0) {
            mig_park_to_b();
            VARIANT emp; VariantInit(&emp);
            CHECK(IXSLProcessor_put_output(s->proc, emp) == S_OK);
        } else {
            sib_handoff_from_w();
        }
        InterlockedExchange(&s->in_addref, 0);
    }
    return r;
}

static ULONG WINAPI xhu_release(IStream *u)
{
    XslHookStream *s = (XslHookStream *)u;
    if (s->mode == 1 && InterlockedCompareExchange(&s->in_addref, 0, 0) != 0)
        InterlockedExchange(&s->premature_rel, 1);
    return (ULONG)InterlockedDecrement(&s->refs);
}

static HRESULT WINAPI xhu_read(IStream *u, void *pv, ULONG cb, ULONG *rd) { (void)u; (void)pv; (void)cb; if (rd) *rd = 0; return S_FALSE; }
static HRESULT WINAPI xhu_write(IStream *u, const void *pv, ULONG cb, ULONG *wr) { (void)u; (void)pv; if (wr) *wr = cb; return S_OK; }
static HRESULT WINAPI xhu_seek(IStream *u, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *np) { (void)u; (void)d; (void)o; if (np) np->QuadPart = 0; return S_OK; }
static HRESULT WINAPI xhu_setsize(IStream *u, ULARGE_INTEGER sz) { (void)u; (void)sz; return S_OK; }
static HRESULT WINAPI xhu_copyto(IStream *u, IStream *dst, ULARGE_INTEGER cb, ULARGE_INTEGER *rd, ULARGE_INTEGER *wr) { (void)u; (void)dst; (void)cb; (void)rd; (void)wr; return E_NOTIMPL; }
static HRESULT WINAPI xhu_commit(IStream *u, DWORD f) { (void)u; (void)f; return S_OK; }
static HRESULT WINAPI xhu_revert(IStream *u) { (void)u; return E_NOTIMPL; }
static HRESULT WINAPI xhu_lock(IStream *u, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)u; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI xhu_unlock(IStream *u, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)u; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI xhu_stat(IStream *u, STATSTG *st, DWORD f) { (void)u; (void)f; if (st) memset(st, 0, sizeof *st); return S_OK; }
static HRESULT WINAPI xhu_clone(IStream *u, IStream **o) { (void)u; if (o) *o = NULL; return E_NOTIMPL; }

static IStreamVtbl g_xhu_vtbl = {
    xhu_qi, xhu_addref, xhu_release, xhu_read, xhu_write, xhu_seek, xhu_setsize,
    xhu_copyto, xhu_commit, xhu_revert, xhu_lock, xhu_unlock, xhu_stat, xhu_clone
};

static struct {
    IXSLProcessor *proc;
    XslHookStream unk;
} g_xsl;

static void xsl_work_get_output(void)
{
    InterlockedExchange(&g_xsl.unk.hook_armed, 1);
    VARIANT out; VariantInit(&out);
    CHECK(IXSLProcessor_get_output(g_xsl.proc, &out) == S_OK);
    VariantClear(&out);
}

static void xsl_sib_put_empty(void)
{
    VARIANT emp; VariantInit(&emp);
    CHECK(IXSLProcessor_put_output(g_xsl.proc, emp) == S_OK);
}

static void test_msxml_xsl(void)
{
    IXMLDOMDocument2 *ft = NULL;
    IXSLTemplate *tpl = NULL;
    CHECK(CoCreateInstance(&CLSID_FreeThreadedDOMDocument60, NULL, CLSCTX_INPROC_SERVER,
                           &IID_IXMLDOMDocument2, (void **)&ft) == S_OK && ft);
    CHECK(CoCreateInstance(&CLSID_XSLTemplate60, NULL, CLSCTX_INPROC_SERVER,
                           &IID_IXSLTemplate, (void **)&tpl) == S_OK && tpl);
    if (!ft || !tpl) return;
    IXMLDOMDocument2_put_async(ft, VARIANT_FALSE);
    BSTR sx = SysAllocString(L"<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/Transform'>"
                             L"<xsl:template match='/'><ok/></xsl:template></xsl:stylesheet>");
    VARIANT_BOOL ok = VARIANT_FALSE;
    CHECK(IXMLDOMDocument2_loadXML(ft, sx, &ok) == S_OK && ok == VARIANT_TRUE);
    SysFreeString(sx);
    HRESULT shr = IXSLTemplate_putref_stylesheet(tpl, (IXMLDOMNode *)ft);
    if (shr != E_NOTIMPL) {
        CHECK(shr == S_OK);
        for (int mode = 0; mode < 2; mode++) {
            memset(&g_xsl, 0, sizeof g_xsl);
            CHECK(IXSLTemplate_createProcessor(tpl, &g_xsl.proc) == S_OK && g_xsl.proc);
            if (!g_xsl.proc) continue;
            g_xsl.unk.iface.lpVtbl = &g_xhu_vtbl;
            g_xsl.unk.refs = 1;
            g_xsl.unk.mode = mode;
            g_xsl.unk.proc = g_xsl.proc;

            VARIANT ov; VariantInit(&ov); ov.vt = VT_UNKNOWN; ov.punkVal = (IUnknown *)&g_xsl.unk.iface;
            CHECK(IXSLProcessor_put_output(g_xsl.proc, ov) == S_OK);
            if (mode == 0) run_mode_a(xsl_work_get_output);
            else run_mode_b(xsl_work_get_output, xsl_sib_put_empty);
            CHECK(g_xsl.unk.premature_rel == 0);
            IXSLProcessor_Release(g_xsl.proc);
            CHECK(g_xsl.unk.refs == 1);
        }
    }

    IXSLTemplate_Release(tpl);
    IXMLDOMDocument2_Release(ft);
}

/* ==================================================================
 * 3. msxml_http.cpp: IXMLHTTPRequest::put_onreadystatechange
 * ================================================================== */
typedef struct {
    IDispatch iface;
    volatile LONG refs;
    int mode;
    IXMLHTTPRequest *req;
    volatile LONG in_addref;
    volatile LONG hook_armed;
    volatile LONG premature_rel;
} XhrHookDisp;

static HRESULT WINAPI xhd_qi(IDispatch *d, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDispatch)) {
        IDispatch_AddRef(d); *out = d; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI xhd_addref(IDispatch *d)
{
    XhrHookDisp *s = (XhrHookDisp *)d;
    ULONG r = (ULONG)InterlockedIncrement(&s->refs);
    if (InterlockedCompareExchange(&s->hook_armed, 0, 1) == 1) {
        InterlockedExchange(&s->in_addref, 1);
        if (s->mode == 0) {
            mig_park_to_b();
            CHECK(IXMLHTTPRequest_put_onreadystatechange(s->req, NULL) == S_OK);
        } else {
            sib_handoff_from_w();
        }
        InterlockedExchange(&s->in_addref, 0);
    }
    return r;
}

static ULONG WINAPI xhd_release(IDispatch *d)
{
    XhrHookDisp *s = (XhrHookDisp *)d;
    if (s->mode == 1 && InterlockedCompareExchange(&s->in_addref, 0, 0) != 0)
        InterlockedExchange(&s->premature_rel, 1);
    return (ULONG)InterlockedDecrement(&s->refs);
}

static HRESULT WINAPI xhd_gtic(IDispatch *d, UINT *n) { (void)d; *n = 0; return S_OK; }
static HRESULT WINAPI xhd_gti(IDispatch *d, UINT i, LCID l, ITypeInfo **t) { (void)d; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI xhd_gid(IDispatch *d, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)d; (void)r; (void)n; (void)c; (void)l; (void)id; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI xhd_invoke(IDispatch *d, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *a)
{
    (void)d; (void)id; (void)r; (void)l; (void)f; (void)p; (void)res; (void)e; (void)a;
    return S_OK;
}

static IDispatchVtbl g_xhd_vtbl = { xhd_qi, xhd_addref, xhd_release, xhd_gtic, xhd_gti, xhd_gid, xhd_invoke };

static struct {
    IXMLHTTPRequest *req;
    XhrHookDisp disp;
} g_xhr;

static void xhr_work_open(void)
{
    InterlockedExchange(&g_xhr.disp.hook_armed, 1);
    BSTR m = SysAllocString(L"GET");
    BSTR u = SysAllocString(L"http://127.0.0.1:1/");
    VARIANT async, emp;
    VariantInit(&async); async.vt = VT_BOOL; async.boolVal = VARIANT_TRUE;
    VariantInit(&emp);
    CHECK(IXMLHTTPRequest_open(g_xhr.req, m, u, async, emp, emp) == S_OK);
    SysFreeString(m);
    SysFreeString(u);
}

static void xhr_sib_clear(void)
{
    CHECK(IXMLHTTPRequest_put_onreadystatechange(g_xhr.req, NULL) == S_OK);
}

static void test_msxml_http(void)
{
    for (int mode = 0; mode < 2; mode++) {
        memset(&g_xhr, 0, sizeof g_xhr);
        CHECK(CoCreateInstance(&CLSID_XMLHTTP60, NULL, CLSCTX_INPROC_SERVER,
                               &IID_IXMLHTTPRequest, (void **)&g_xhr.req) == S_OK && g_xhr.req);
        if (!g_xhr.req) continue;
        g_xhr.disp.iface.lpVtbl = &g_xhd_vtbl;
        g_xhr.disp.refs = 1;
        g_xhr.disp.mode = mode;
        g_xhr.disp.req = g_xhr.req;

        CHECK(IXMLHTTPRequest_put_onreadystatechange(g_xhr.req, &g_xhr.disp.iface) == S_OK);
        if (mode == 0) run_mode_a(xhr_work_open);
        else run_mode_b(xhr_work_open, xhr_sib_clear);
        CHECK(g_xhr.disp.premature_rel == 0);
        IXMLHTTPRequest_Release(g_xhr.req);
        CHECK(g_xhr.disp.refs == 1);
    }
}

/* ==================================================================
 * 4. quartz.cpp: FilterGraph changers_ (Run -> GetState)
 * ================================================================== */
typedef struct {
    IBaseFilter iface;
    volatile LONG refs;
    int mode;
    IMediaControl *mc;
    IFilterGraph *graph;
    FILTER_STATE state;
    volatile LONG run_armed;
    DWORD getstate_ms;
} QuartzHookFilter;

static ULONG WINAPI qhf_addref(IBaseFilter *f) { return (ULONG)InterlockedIncrement(&((QuartzHookFilter *)f)->refs); }
static ULONG WINAPI qhf_release(IBaseFilter *f) { return (ULONG)InterlockedDecrement(&((QuartzHookFilter *)f)->refs); }
static HRESULT WINAPI qhf_qi(IBaseFilter *f, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPersist) ||
        IsEqualIID(iid, &IID_IMediaFilter) || IsEqualIID(iid, &IID_IBaseFilter)) {
        qhf_addref(f); *out = f; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI qhf_clsid(IBaseFilter *f, CLSID *c) { (void)f; memset(c, 0x61, sizeof *c); return S_OK; }
static HRESULT WINAPI qhf_stop(IBaseFilter *f) { ((QuartzHookFilter *)f)->state = State_Stopped; return S_OK; }
static HRESULT WINAPI qhf_pause(IBaseFilter *f) { ((QuartzHookFilter *)f)->state = State_Paused; return S_OK; }
static HRESULT WINAPI qhf_run(IBaseFilter *f, REFERENCE_TIME t)
{
    (void)t;
    QuartzHookFilter *s = (QuartzHookFilter *)f;
    s->state = State_Running;
    if (InterlockedCompareExchange(&s->run_armed, 0, 1) == 1) {
        if (s->mode == 0) {
            mig_park_to_b();
            /* On Thread B: GetState must see changing_here_locked() == true (no 1000ms stall) */
            DWORD t0 = GetTickCount();
            OAFilterState st = 0;
            CHECK(SUCCEEDED(IMediaControl_GetState(s->mc, 200, &st)));
            s->getstate_ms = GetTickCount() - t0;
        } else {
            sib_handoff_from_w();
        }
    }
    return S_OK;
}
static HRESULT WINAPI qhf_state(IBaseFilter *f, DWORD ms, FILTER_STATE *st) { (void)ms; *st = ((QuartzHookFilter *)f)->state; return S_OK; }
static HRESULT WINAPI qhf_setclock(IBaseFilter *f, IReferenceClock *c) { (void)f; (void)c; return S_OK; }
static HRESULT WINAPI qhf_getclock(IBaseFilter *f, IReferenceClock **c) { (void)f; *c = NULL; return S_OK; }
static HRESULT WINAPI qep_qi(IEnumPins *e, REFIID iid, void **out) { (void)e; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI qep_ref(IEnumPins *e) { (void)e; return 1; }
static HRESULT WINAPI qep_next(IEnumPins *e, ULONG n, IPin **p, ULONG *g) { (void)e; (void)n; (void)p; if (g) *g = 0; return S_FALSE; }
static HRESULT WINAPI qep_skip(IEnumPins *e, ULONG n) { (void)e; (void)n; return S_FALSE; }
static HRESULT WINAPI qep_reset(IEnumPins *e) { (void)e; return S_OK; }
static HRESULT WINAPI qep_clone(IEnumPins *e, IEnumPins **o) { *o = e; return S_OK; }
static IEnumPinsVtbl g_qep_vtbl = { qep_qi, qep_ref, qep_ref, qep_next, qep_skip, qep_reset, qep_clone };
static IEnumPins g_qep = { &g_qep_vtbl };
static HRESULT WINAPI qhf_pins(IBaseFilter *f, IEnumPins **e) { (void)f; *e = &g_qep; return S_OK; }
static HRESULT WINAPI qhf_find(IBaseFilter *f, LPCWSTR id, IPin **p) { (void)f; (void)id; *p = NULL; return VFW_E_NOT_FOUND; }
static HRESULT WINAPI qhf_info(IBaseFilter *f, FILTER_INFO *i)
{
    lstrcpyW(i->achName, L"h61f");
    i->pGraph = ((QuartzHookFilter *)f)->graph;
    if (i->pGraph) IFilterGraph_AddRef(i->pGraph);
    return S_OK;
}
static HRESULT WINAPI qhf_join(IBaseFilter *f, IFilterGraph *g, LPCWSTR n) { (void)n; ((QuartzHookFilter *)f)->graph = g; return S_OK; }
static HRESULT WINAPI qhf_vendor(IBaseFilter *f, LPWSTR *v) { (void)f; (void)v; return E_NOTIMPL; }
static IBaseFilterVtbl g_qhf_vtbl = {
    qhf_qi, qhf_addref, qhf_release, qhf_clsid, qhf_stop, qhf_pause, qhf_run, qhf_state,
    qhf_setclock, qhf_getclock, qhf_pins, qhf_find, qhf_info, qhf_join, qhf_vendor
};

static struct {
    IGraphBuilder *gb;
    IMediaControl *mc;
    QuartzHookFilter flt;
} g_q;

static void quartz_work_run(void)
{
    InterlockedExchange(&g_q.flt.run_armed, 1);
    CHECK(SUCCEEDED(IMediaControl_Run(g_q.mc)));
}

static void quartz_sib_getstate(void)
{
    OAFilterState st = 0;
    CHECK(SUCCEEDED(IMediaControl_GetState(g_q.mc, 1000, &st)));
}

static void test_quartz(void)
{
    for (int mode = 0; mode < 2; mode++) {
        memset(&g_q, 0, sizeof g_q);
        CHECK(CoCreateInstance(&CLSID_FilterGraphNoThread, NULL, CLSCTX_INPROC_SERVER,
                               &IID_IGraphBuilder, (void **)&g_q.gb) == S_OK && g_q.gb);
        if (!g_q.gb) continue;
        CHECK(IGraphBuilder_QueryInterface(g_q.gb, &IID_IMediaControl, (void **)&g_q.mc) == S_OK && g_q.mc);
        g_q.flt.iface.lpVtbl = &g_qhf_vtbl;
        g_q.flt.refs = 1;
        g_q.flt.mode = mode;
        g_q.flt.mc = g_q.mc;
        CHECK(IGraphBuilder_AddFilter(g_q.gb, &g_q.flt.iface, L"h61f") == S_OK);

        if (mode == 0) {
            run_mode_a(quartz_work_run);
            CHECK(g_q.flt.getstate_ms < 500);
        } else {
            run_mode_b(quartz_work_run, quartz_sib_getstate);
        }

        IMediaControl_Stop(g_q.mc);
        IMediaControl_Release(g_q.mc);
        IGraphBuilder_Release(g_q.gb);
        CHECK(g_q.flt.refs == 1);
    }
}

/* ==================================================================
 * 5. http.cpp: WinHTTP async inline strand (tt_http_worker::try_enter_inline)
 *    Uses a tiny loopback TCP HTTP/1.1 server so WinHttpQueryDataAvailable +
 *    WinHttpReadData both enter WinHttpInlineStrand on the SAME hReq->worker!
 * ================================================================== */
static struct {
    SOCKET lsock;
    HINTERNET hSess;
    HINTERNET hConn;
    HINTERNET hReq;
    int mode;
    char read_buf[16];
    volatile LONG active_cbs;
    volatile LONG max_concurrent;
    volatile LONG got_read_complete;
    volatile LONG read_inline_reent;
    HANDLE ev_send_done;
    HANDLE ev_hdrs_done;
    HANDLE ev_read_done;
} g_wh;

static DWORD WINAPI wh_loopback_srv(void *p)
{
    (void)p;
    SOCKET c = accept(g_wh.lsock, NULL, NULL);
    if (c != INVALID_SOCKET) {
        char req[512];
        recv(c, req, sizeof req, 0);
        static const char resp[] = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nABCD";
        send(c, resp, (int)(sizeof(resp) - 1), 0);
        Sleep(200);
        closesocket(c);
    }
    return 0;
}

static void CALLBACK wh_cb(HINTERNET hInternet, DWORD_PTR ctx, DWORD status, void *info, DWORD infoLen)
{
    (void)hInternet; (void)ctx; (void)info; (void)infoLen;
    if (status == WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE) {
        SetEvent(g_wh.ev_send_done);
        return;
    }
    if (status == WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE) {
        SetEvent(g_wh.ev_hdrs_done);
        return;
    }
    if (status != WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE && status != WINHTTP_CALLBACK_STATUS_READ_COMPLETE)
        return;

    LONG cur = InterlockedIncrement(&g_wh.active_cbs);
    for (;;) {
        LONG prev = g_wh.max_concurrent;
        if (cur <= prev || InterlockedCompareExchange(&g_wh.max_concurrent, cur, prev) == prev) break;
    }
    if (status == WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE) {
        if (g_wh.mode == 0) {
            mig_park_to_b();
            /* On migrated Fiber W (Thread B): WinHttpReadData on the SAME hReq must see
             * try_enter_inline() == 1 (same fiber) and deliver READ_COMPLETE inline! */
            CHECK(WinHttpReadData(g_wh.hReq, g_wh.read_buf, 4, NULL));
            if (InterlockedCompareExchange(&g_wh.got_read_complete, 0, 0) == 1)
                InterlockedExchange(&g_wh.read_inline_reent, 1);
        } else {
            sib_handoff_from_w();
        }
    } else if (status == WINHTTP_CALLBACK_STATUS_READ_COMPLETE) {
        InterlockedExchange(&g_wh.got_read_complete, 1);
        SetEvent(g_wh.ev_read_done);
    }
    InterlockedDecrement(&g_wh.active_cbs);
}

static void wh_work_qda(void)
{
    CHECK(WinHttpQueryDataAvailable(g_wh.hReq, NULL));
}

static void wh_sib_read(void)
{
    /* Fiber S on Thread A calls WinHttpReadData on the SAME hReq while Fiber W is held inside
     * DATA_AVAILABLE on Thread B. Because Fiber S != Fiber W, try_enter_inline() must return 0
     * (queued onto h->worker, NOT inline st=1!), so READ_COMPLETE waits until Fiber W leaves
     * DATA_AVAILABLE and max_concurrent stays strictly 1! */
    CHECK(WinHttpReadData(g_wh.hReq, g_wh.read_buf, 4, NULL));
    CHECK(WaitForSingleObject(g_wh.ev_read_done, 10000) == WAIT_OBJECT_0);
}

static void test_winhttp_strand(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0);
    for (int mode = 0; mode < 2; mode++) {
        memset(&g_wh, 0, sizeof g_wh);
        g_wh.mode = mode;
        g_wh.lsock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(g_wh.lsock != INVALID_SOCKET);
        if (g_wh.lsock == INVALID_SOCKET) continue;
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        CHECK(bind(g_wh.lsock, (struct sockaddr *)&sa, sizeof sa) == 0);
        int salen = (int)sizeof sa;
        CHECK(getsockname(g_wh.lsock, (struct sockaddr *)&sa, &salen) == 0);
        CHECK(listen(g_wh.lsock, 1) == 0);
        INTERNET_PORT port = ntohs(sa.sin_port);
        HANDLE srv = CreateThread(NULL, 0, wh_loopback_srv, NULL, 0, NULL);
        CHECK(srv != NULL);

        g_wh.ev_send_done = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_wh.ev_hdrs_done = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_wh.ev_read_done = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_wh.hSess = WinHttpOpen(L"h61-reent", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC);
        CHECK(g_wh.hSess != NULL);
        WinHttpSetStatusCallback(g_wh.hSess, wh_cb, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
        g_wh.hConn = WinHttpConnect(g_wh.hSess, L"127.0.0.1", port, 0);
        g_wh.hReq = WinHttpOpenRequest(g_wh.hConn, L"GET", L"/test", NULL, NULL, NULL, 0);
        CHECK(g_wh.hConn && g_wh.hReq);
        CHECK(WinHttpSendRequest(g_wh.hReq, NULL, 0, NULL, 0, 0, 0));
        CHECK(WaitForSingleObject(g_wh.ev_send_done, 10000) == WAIT_OBJECT_0);
        CHECK(WinHttpReceiveResponse(g_wh.hReq, NULL));
        CHECK(WaitForSingleObject(g_wh.ev_hdrs_done, 10000) == WAIT_OBJECT_0);

        if (mode == 0) {
            run_mode_a(wh_work_qda);
            CHECK(WaitForSingleObject(g_wh.ev_read_done, 10000) == WAIT_OBJECT_0);
            CHECK(g_wh.read_inline_reent == 1);
            CHECK(memcmp(g_wh.read_buf, "ABCD", 4) == 0);
        } else {
            run_mode_b(wh_work_qda, wh_sib_read);
            CHECK(g_wh.got_read_complete == 1);
            CHECK(g_wh.max_concurrent == 1);
            CHECK(memcmp(g_wh.read_buf, "ABCD", 4) == 0);
        }

        CHECK(WinHttpCloseHandle(g_wh.hReq));
        CHECK(WinHttpCloseHandle(g_wh.hConn));
        CHECK(WinHttpCloseHandle(g_wh.hSess));
        WaitForSingleObject(srv, 5000);
        CloseHandle(srv);
        closesocket(g_wh.lsock);
        CloseHandle(g_wh.ev_send_done);
        CloseHandle(g_wh.ev_hdrs_done);
        CloseHandle(g_wh.ev_read_done);
    }
    WSACleanup();
}

int main(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));

    test_fwpuclnt();
    test_msxml_xsl();
    test_msxml_http();
    test_quartz();
    test_winhttp_strand();

    CoUninitialize();
    if (g_fails) {
        printf("TEST_H61_SIB_REENT_1440 FAILED (%ld)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H61_SIB_REENT_1440 OK\n");
    return 0;
}
