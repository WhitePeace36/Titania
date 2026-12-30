/*
 * Dual-arch regression test for Bug Hunt 49 Tail Wave A:
 *   - wmvcore: H48-AV-06 (WMCreateProfileManager guard-page/RO *out + all factories RO *out),
 *     H49-COM-05 (chained-SEH ~Writer draining multiple throwing sinks), H48-DLK-09 (sink_retired_).
 *   - com_runtime: H49-AV-07 (CreateBindCtx RO & guard-page *out).
 *   - propsys: H49-COM-05 (chained-SEH ~MemoryPropertyStore draining init_stream_ + PvBox items).
 *   - p2_launcher_ui_classes: H49-COM-05 (chained-SEH ~AccPropServicesImpl draining VARIANT + server).
 *   - uia_patterns / uiautomation: H49-COM-05 (chained-SEH ~ComEventHandlerGroup) + H48-AV-08.
 *   - urlmon: H49-COM-02 (UrlMoniker::IsEqual guards other_uri across uc->Release() SEH).
 *   - quartz: H49-COM-02 (Graph::AddSourceFilterForMoniker guards flt across mk->Release() SEH).
 *   - mfsession: H49-COM-05 (chained-SEH ~StandardQualityManager + Session smoke).
 *   - d2d1_list, oledrag, mfengine: smoke checks.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <propidl.h>
#include <dshow.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- VEH + setjmp/longjmp SEH harness (x86_64 + i386) ---- */
#define EXC_H49_TAIL 0xE0490099u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h49_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H49_TAIL) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

/* ---- Generic padded throwing COM mock (safe for up to 36 vtable slots) ---- */
typedef struct ThrowCom ThrowCom;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ThrowCom *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ThrowCom *);
    ULONG   (WINAPI *Release)(ThrowCom *);
    HRESULT (WINAPI *Slot[33])(ThrowCom *);
} ThrowComVtbl;

struct ThrowCom {
    const ThrowComVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG rel_calls;
    DWORD raise_code;
};

static HRESULT WINAPI tc_qi(ThrowCom *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tc_addref(ThrowCom *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI tc_release(ThrowCom *s)
{
    InterlockedIncrement(&s->rel_calls);
    LONG r = InterlockedDecrement(&s->refs);
    if (s->raise_code) RaiseException(s->raise_code, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI tc_stub(ThrowCom *s) { (void)s; return S_OK; }
static HRESULT WINAPI tc_stub2(ThrowCom *s, void *a) { (void)s; (void)a; return S_OK; }

static ThrowComVtbl g_tc_vtbl;
static ThrowComVtbl g_clk_vtbl;
static void init_tc_vtbl(void)
{
    g_tc_vtbl.QueryInterface = tc_qi;
    g_tc_vtbl.AddRef = tc_addref;
    g_tc_vtbl.Release = tc_release;
    for (int i = 0; i < 33; i++) g_tc_vtbl.Slot[i] = tc_stub;
    g_clk_vtbl = g_tc_vtbl;
    /* IMFPresentationClock: AddClockStateSink(11) & RemoveClockStateSink(12) take (this, sink) */
    g_clk_vtbl.Slot[11 - 3] = (HRESULT (WINAPI *)(ThrowCom *))(void *)tc_stub2;
    g_clk_vtbl.Slot[12 - 3] = (HRESULT (WINAPI *)(ThrowCom *))(void *)tc_stub2;
}

static void init_tc(ThrowCom *o, DWORD raise_code)
{
    o->lpVtbl = &g_tc_vtbl;
    o->refs = 1;
    o->rel_calls = 0;
    o->raise_code = raise_code;
}

/* ---- Local GUID definitions ---- */
static const GUID MY_IID_IWMWriterAdvanced =
    { 0x96406be3, 0x2b2b, 0x11d3, { 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff } };
static const GUID MY_IID_IPropertyStore =
    { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99 } };
static const GUID MY_IID_IInitializeWithStream =
    { 0xb824b49d, 0x22ac, 0x4161, { 0xac, 0x8a, 0x99, 0x16, 0xe8, 0xfa, 0x3f, 0x7f } };
static const GUID MY_CLSID_CAccPropServices =
    { 0xb5f8350b, 0x0548, 0x48b1, { 0xa6, 0xee, 0x88, 0xbd, 0x00, 0xb4, 0xa5, 0xe7 } };
static const GUID MY_IID_IAccPropServices =
    { 0x6e26e776, 0x04f0, 0x495d, { 0x80, 0xe4, 0x33, 0x30, 0x35, 0x2e, 0x31, 0x69 } };
static const GUID MY_CLSID_CUIAutomation8 =
    { 0xe22ad333, 0xb25f, 0x460c, { 0x83, 0xd0, 0x05, 0x81, 0x10, 0x73, 0x95, 0xc9 } };
static const GUID MY_IID_IUIAutomation6 =
    { 0xaae072da, 0x29e3, 0x413d, { 0x87, 0xa7, 0x19, 0x2d, 0xbf, 0x81, 0xed, 0x10 } };
static const GUID MY_IID_IUriContainer =
    { 0xa158a630, 0xed6f, 0x45fb, { 0xb9, 0x87, 0xf6, 0x86, 0x76, 0xf5, 0x77, 0x52 } };
static const GUID MY_CLSID_FilterGraph =
    { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID MY_IID_IGraphBuilder =
    { 0x56a868a9, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID MY_CLSID_MFMediaEngineClassFactory =
    { 0xb44392da, 0x499b, 0x446b, { 0xa4, 0xcb, 0x00, 0x5f, 0xea, 0xd0, 0xe6, 0xd5 } };
static const GUID MY_IID_IMFMediaEngineClassFactory =
    { 0x4d645ace, 0x26aa, 0x4688, { 0x9b, 0xe1, 0xdf, 0x35, 0x16, 0x99, 0x0b, 0x93 } };

#define VT(obj, idx, fn_t) ((fn_t)((*(void ***)(obj))[(idx)]))

/* =========================================================================
 * 1. wmvcore: H48-AV-06 (WMCreateProfileManager guard/RO *out + factories)
 *    & H49-COM-05 (chained-SEH ~Writer) & H48-DLK-09 (sink_retired_)
 * ========================================================================= */
static void test_wmvcore(void *ro_page, void *noacc_page)
{
    HMODULE hm = LoadLibraryA("wmvcore.dll");
    CHECK(hm != NULL, "LoadLibraryA(wmvcore.dll)");
    if (!hm) return;

    typedef HRESULT (WINAPI *fn_out1_t)(void **);
    typedef HRESULT (WINAPI *fn_writer_t)(IUnknown *, void **);
    typedef HRESULT (WINAPI *fn_reader_t)(IUnknown *, DWORD, void **);

    fn_out1_t pPM = (fn_out1_t)(void *)GetProcAddress(hm, "WMCreateProfileManager");
    fn_out1_t pEd = (fn_out1_t)(void *)GetProcAddress(hm, "WMCreateEditor");
    fn_out1_t pIdx = (fn_out1_t)(void *)GetProcAddress(hm, "WMCreateIndexer");
    fn_out1_t pFS = (fn_out1_t)(void *)GetProcAddress(hm, "WMCreateWriterFileSink");
    fn_out1_t pNS = (fn_out1_t)(void *)GetProcAddress(hm, "WMCreateWriterNetworkSink");
    fn_out1_t pPS = (fn_out1_t)(void *)GetProcAddress(hm, "WMCreateWriterPushSink");
    fn_writer_t pWr = (fn_writer_t)(void *)GetProcAddress(hm, "WMCreateWriter");
    fn_reader_t pRd = (fn_reader_t)(void *)GetProcAddress(hm, "WMCreateReader");

    CHECK(pPM && pEd && pIdx && pFS && pNS && pPS && pWr && pRd, "wmvcore exports");
    if (!pPM) return;

    /* Guard page for WMCreateProfileManager (H48-AV-06) */
    void *gp = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(gp != NULL, "VirtualAlloc guard page");
    if (gp) {
        DWORD old = 0;
        VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &old);
        HRESULT hr = pPM((void **)gp);
        CHECK(hr == E_POINTER, "WMCreateProfileManager(guard) hr=0x%08lx", (unsigned long)hr);
        VirtualFree(gp, 0, MEM_RELEASE);
    }
    CHECK(pPM(NULL) == E_INVALIDARG, "WMCreateProfileManager(NULL)");
    CHECK(pPM((void **)ro_page) == E_POINTER, "WMCreateProfileManager(RO)");
    CHECK(pPM((void **)noacc_page) == E_POINTER, "WMCreateProfileManager(NOACC)");

    void *pm = NULL;
    CHECK(pPM(&pm) == S_OK && pm != NULL, "WMCreateProfileManager normal");
    if (pm) IUnknown_Release((IUnknown *)pm);

    CHECK(FAILED(pEd((void **)ro_page)), "WMCreateEditor(RO)");
    CHECK(FAILED(pRd(NULL, 0, (void **)ro_page)), "WMCreateReader(RO)");
    CHECK(FAILED(pIdx((void **)ro_page)), "WMCreateIndexer(RO)");
    CHECK(FAILED(pFS((void **)ro_page)), "WMCreateWriterFileSink(RO)");
    CHECK(FAILED(pNS((void **)ro_page)), "WMCreateWriterNetworkSink(RO)");
    CHECK(FAILED(pPS((void **)ro_page)), "WMCreateWriterPushSink(RO)");

    /* H49-COM-05: chained-SEH ~Writer draining 2 throwing sinks */
    IUnknown *writer = NULL;
    HRESULT hr = pWr(NULL, (void **)&writer);
    CHECK(hr == S_OK && writer != NULL, "WMCreateWriter hr=0x%08lx", (unsigned long)hr);
    if (writer) {
        IUnknown *adv = NULL;
        hr = IUnknown_QueryInterface(writer, &MY_IID_IWMWriterAdvanced, (void **)&adv);
        CHECK(hr == S_OK && adv != NULL, "QI IWMWriterAdvanced hr=0x%08lx", (unsigned long)hr);
        if (adv) {
            ThrowCom s1, s2;
            init_tc(&s1, 0);
            init_tc(&s2, 0);
            typedef HRESULT (WINAPI *fn_add_sink_t)(void *, IUnknown *);
            typedef HRESULT (WINAPI *fn_get_sink_t)(void *, DWORD, IUnknown **);
            typedef HRESULT (WINAPI *fn_rem_sink_t)(void *, IUnknown *);
            hr = VT(adv, 5, fn_add_sink_t)(adv, (IUnknown *)&s1);
            CHECK(hr == S_OK, "AddSink s1 hr=0x%08lx", (unsigned long)hr);
            hr = VT(adv, 5, fn_add_sink_t)(adv, (IUnknown *)&s2);
            CHECK(hr == S_OK, "AddSink s2 hr=0x%08lx", (unsigned long)hr);

            /* Exercise GetSink + RemoveSink non-throwing smoke first */
            ThrowCom s3;
            init_tc(&s3, 0);
            CHECK(VT(adv, 5, fn_add_sink_t)(adv, (IUnknown *)&s3) == S_OK, "AddSink s3");
            IUnknown *got = NULL;
            CHECK(VT(adv, 4, fn_get_sink_t)(adv, 2, &got) == S_OK && got == (IUnknown *)&s3, "GetSink s3");
            if (got) IUnknown_Release(got);
            CHECK(VT(adv, 6, fn_rem_sink_t)(adv, (IUnknown *)&s3) == S_OK, "RemoveSink s3");
            CHECK(s3.refs == 1, "s3 refs back to 1 (got %ld)", (long)s3.refs);

            IUnknown_Release(adv);
            s1.rel_calls = 0; s2.rel_calls = 0;
            s1.raise_code = EXC_H49_TAIL;
            s2.raise_code = EXC_H49_TAIL;
            int caught = 0;
            RUN_CATCH(caught, IUnknown_Release(writer));
            CHECK(caught == 1, "Writer chained-SEH caught");
            CHECK(s1.rel_calls == 1 && s2.rel_calls == 1,
                  "Writer chained-SEH drained both sinks (s1=%ld s2=%ld)",
                  (long)s1.rel_calls, (long)s2.rel_calls);
        } else {
            IUnknown_Release(writer);
        }
    }
}

/* =========================================================================
 * 2. com_runtime: H49-AV-07 (CreateBindCtx RO & guard-page *out)
 * ========================================================================= */
static void test_com_runtime(void *ro_page, void *noacc_page)
{
    void *gp = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(gp != NULL, "VirtualAlloc guard page");
    if (gp) {
        DWORD old = 0;
        VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &old);
        HRESULT hr = CreateBindCtx(0, (IBindCtx **)gp);
        CHECK(hr == E_INVALIDARG, "CreateBindCtx(guard) hr=0x%08lx", (unsigned long)hr);
        VirtualFree(gp, 0, MEM_RELEASE);
    }
    CHECK(CreateBindCtx(0, (IBindCtx **)ro_page) == E_INVALIDARG, "CreateBindCtx(RO)");
    CHECK(CreateBindCtx(0, (IBindCtx **)noacc_page) == E_INVALIDARG, "CreateBindCtx(NOACC)");

    IBindCtx *bc = NULL;
    CHECK(CreateBindCtx(0, &bc) == S_OK && bc != NULL, "CreateBindCtx normal");
    if (bc) IBindCtx_Release(bc);
}

/* =========================================================================
 * 3. propsys: H49-COM-05 (chained-SEH ~MemoryPropertyStore)
 * ========================================================================= */
typedef struct { GUID fmtid; DWORD pid; } MY_PROPERTYKEY;

static void test_propsys(void)
{
    HMODULE hp = LoadLibraryA("propsys.dll");
    CHECK(hp != NULL, "LoadLibraryA(propsys.dll)");
    if (!hp) return;

    typedef HRESULT (WINAPI *fn_ps_create_t)(REFIID, void **);
    fn_ps_create_t pCreate = (fn_ps_create_t)(void *)GetProcAddress(hp, "PSCreateMemoryPropertyStore");
    CHECK(pCreate != NULL, "PSCreateMemoryPropertyStore");
    if (!pCreate) return;

    IUnknown *ps = NULL;
    HRESULT hr = pCreate(&MY_IID_IPropertyStore, (void **)&ps);
    CHECK(hr == S_OK && ps != NULL, "PSCreateMemoryPropertyStore hr=0x%08lx", (unsigned long)hr);
    if (!ps) return;

    ThrowCom u1, u2;
    init_tc(&u1, 0);
    init_tc(&u2, 0);

    typedef HRESULT (WINAPI *fn_setval_t)(void *, const MY_PROPERTYKEY *, const PROPVARIANT *);
    MY_PROPERTYKEY k1 = { { 0x11111111, 0x2222, 0x3333, { 1,2,3,4,5,6,7,8 } }, 2 };
    MY_PROPERTYKEY k2 = { { 0x11111111, 0x2222, 0x3333, { 1,2,3,4,5,6,7,8 } }, 3 };
    PROPVARIANT pv1, pv2;
    memset(&pv1, 0, sizeof pv1);
    memset(&pv2, 0, sizeof pv2);
    pv1.vt = VT_UNKNOWN; pv1.punkVal = (IUnknown *)&u1;
    pv2.vt = VT_UNKNOWN; pv2.punkVal = (IUnknown *)&u2;

    /* IPropertyStore: QI(0) AddRef(1) Release(2) GetCount(3) GetAt(4) GetValue(5) SetValue(6) */
    CHECK(VT(ps, 6, fn_setval_t)(ps, &k1, &pv1) == S_OK, "SetValue k1");
    CHECK(VT(ps, 6, fn_setval_t)(ps, &k2, &pv2) == S_OK, "SetValue k2");

    u1.rel_calls = 0; u2.rel_calls = 0;
    u1.raise_code = EXC_H49_TAIL;
    u2.raise_code = EXC_H49_TAIL;
    int caught = 0;
    RUN_CATCH(caught, IUnknown_Release(ps));
    CHECK(caught == 1, "MemoryPropertyStore chained-SEH caught");
    CHECK(u1.rel_calls == 1 && u2.rel_calls == 1,
          "MemoryPropertyStore drained both PvBox items (u1=%ld u2=%ld)",
          (long)u1.rel_calls, (long)u2.rel_calls);
}

/* =========================================================================
 * 4. p2_launcher_ui_classes: H49-COM-05 (chained-SEH ~AccPropServicesImpl)
 * ========================================================================= */
static void test_accprop(void)
{
    IUnknown *aps = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_CAccPropServices, NULL, CLSCTX_INPROC_SERVER,
                                  &MY_IID_IAccPropServices, (void **)&aps);
    CHECK(hr == S_OK && aps != NULL, "CoCreateInstance CAccPropServices hr=0x%08lx", (unsigned long)hr);
    if (!aps) return;

    ThrowCom u1, srv1, u2;
    init_tc(&u1, 0);
    init_tc(&srv1, 0);
    init_tc(&u2, 0);

    typedef HRESULT (WINAPI *fn_setval_t)(void *, const BYTE *, DWORD, GUID, VARIANT);
    typedef HRESULT (WINAPI *fn_setsrv_t)(void *, const BYTE *, DWORD, const GUID *, int32_t, IUnknown *, int32_t);

    static const BYTE id1[4] = { 1, 2, 3, 4 };
    static const BYTE id2[4] = { 5, 6, 7, 8 };
    GUID p1 = { 0xa1a1a1a1, 1, 2, { 1,2,3,4,5,6,7,8 } };
    GUID p2 = { 0xb2b2b2b2, 1, 2, { 1,2,3,4,5,6,7,8 } };
    GUID p3 = { 0xc3c3c3c3, 1, 2, { 1,2,3,4,5,6,7,8 } };

    VARIANT v1, v2;
    VariantInit(&v1); VariantInit(&v2);
    v1.vt = VT_UNKNOWN; v1.punkVal = (IUnknown *)&u1;
    v2.vt = VT_UNKNOWN; v2.punkVal = (IUnknown *)&u2;

    /* IAccPropServices: SetPropValue(3), SetPropServer(4) */
    CHECK(VT(aps, 3, fn_setval_t)(aps, id1, 4, p1, v1) == S_OK, "SetPropValue id1");
    CHECK(VT(aps, 4, fn_setsrv_t)(aps, id1, 4, &p3, 1, (IUnknown *)&srv1, 0) == S_OK, "SetPropServer id1");
    CHECK(VT(aps, 3, fn_setval_t)(aps, id2, 4, p2, v2) == S_OK, "SetPropValue id2");

    u1.rel_calls = 0; srv1.rel_calls = 0; u2.rel_calls = 0;
    u1.raise_code = EXC_H49_TAIL;
    srv1.raise_code = EXC_H49_TAIL;
    u2.raise_code = EXC_H49_TAIL;
    int caught = 0;
    RUN_CATCH(caught, IUnknown_Release(aps));
    CHECK(caught == 1, "AccPropServicesImpl chained-SEH caught");
    CHECK(u1.rel_calls == 1 && srv1.rel_calls == 1 && u2.rel_calls == 1,
          "AccPropServicesImpl drained all props/servers (u1=%ld srv1=%ld u2=%ld)",
          (long)u1.rel_calls, (long)srv1.rel_calls, (long)u2.rel_calls);
}

/* =========================================================================
 * 5. uiautomation / uia_patterns: H49-COM-05 (~ComEventHandlerGroup) & H48-AV-08
 * ========================================================================= */
static void test_uia_handler_group(void *ro_page)
{
    IUnknown *uia6 = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_CUIAutomation8, NULL, CLSCTX_INPROC_SERVER,
                                  &MY_IID_IUIAutomation6, (void **)&uia6);
    CHECK(hr == S_OK && uia6 != NULL, "CoCreateInstance CUIAutomation8/IUIAutomation6 hr=0x%08lx", (unsigned long)hr);
    if (!uia6) return;

    typedef HRESULT (WINAPI *fn_create_grp_t)(void *, IUnknown **);
    CHECK(VT(uia6, 70, fn_create_grp_t)(uia6, (IUnknown **)ro_page) == E_POINTER,
          "CreateEventHandlerGroup(RO)");

    IUnknown *grp = NULL;
    hr = VT(uia6, 70, fn_create_grp_t)(uia6, &grp);
    CHECK(hr == S_OK && grp != NULL, "CreateEventHandlerGroup hr=0x%08lx", (unsigned long)hr);
    if (grp) {
        ThrowCom h1, h2, h3;
        init_tc(&h1, 0);
        init_tc(&h2, 0);
        init_tc(&h3, 0);

        typedef HRESULT (WINAPI *fn_add_at_t)(void *, int, void *, IUnknown *);
        typedef HRESULT (WINAPI *fn_add_ev_t)(void *, int, int, void *, IUnknown *);
        /* slots: 3=ActiveText, 4=AutomationEvent, 6=Notification */
        CHECK(VT(grp, 3, fn_add_at_t)(grp, 4, NULL, (IUnknown *)&h1) == S_OK, "AddActiveText");
        CHECK(VT(grp, 4, fn_add_ev_t)(grp, 20001, 4, NULL, (IUnknown *)&h2) == S_OK, "AddAutomationEvent");
        CHECK(VT(grp, 6, fn_add_at_t)(grp, 4, NULL, (IUnknown *)&h3) == S_OK, "AddNotification");

        h1.rel_calls = 0; h2.rel_calls = 0; h3.rel_calls = 0;
        h1.raise_code = EXC_H49_TAIL;
        h2.raise_code = EXC_H49_TAIL;
        h3.raise_code = EXC_H49_TAIL;
        int caught = 0;
        RUN_CATCH(caught, IUnknown_Release(grp));
        CHECK(caught == 1, "ComEventHandlerGroup chained-SEH caught");
        CHECK(h1.rel_calls == 1 && h2.rel_calls == 1 && h3.rel_calls == 1,
              "ComEventHandlerGroup drained all handlers (h1=%ld h2=%ld h3=%ld)",
              (long)h1.rel_calls, (long)h2.rel_calls, (long)h3.rel_calls);
    }
    IUnknown_Release(uia6);
}

/* =========================================================================
 * 6. urlmon: H49-COM-02 (UrlMoniker::IsEqual guards other_uri across uc->Release SEH)
 * ========================================================================= */
typedef struct MockUriContainer {
    const void *lpVtbl;
    volatile LONG refs;
    volatile LONG rel_calls;
    ThrowCom *uri_to_return;
} MockUriContainer;

static HRESULT WINAPI muc_qi(MockUriContainer *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &MY_IID_IUriContainer)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI muc_addref(MockUriContainer *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI muc_release(MockUriContainer *s)
{
    InterlockedIncrement(&s->rel_calls);
    LONG r = InterlockedDecrement(&s->refs);
    RaiseException(EXC_H49_TAIL, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI muc_get_iuri(MockUriContainer *s, void **out)
{
    if (!out) return E_POINTER;
    InterlockedIncrement(&s->uri_to_return->refs);
    *out = s->uri_to_return;
    return S_OK;
}
static const void *const g_muc_vtbl[4] = {
    (const void *)muc_qi,
    (const void *)muc_addref,
    (const void *)muc_release,
    (const void *)muc_get_iuri
};

typedef struct MockUrlMon {
    const void *lpVtbl;
    volatile LONG refs;
    volatile LONG rel_calls;
    MockUriContainer *uc;
    ThrowCom *flt_to_return;
    int throw_on_rel;
} MockUrlMon;

static HRESULT WINAPI mmk_qi(MockUrlMon *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMoniker)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    if (s->uc && IsEqualIID(riid, &MY_IID_IUriContainer)) {
        InterlockedIncrement(&s->uc->refs);
        *out = s->uc;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mmk_addref(MockUrlMon *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mmk_release(MockUrlMon *s)
{
    InterlockedIncrement(&s->rel_calls);
    LONG r = InterlockedDecrement(&s->refs);
    if (s->throw_on_rel) RaiseException(EXC_H49_TAIL, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI mmk_bind_to_obj(MockUrlMon *s, void *bc, void *left, REFIID riid, void **out)
{
    (void)bc; (void)left; (void)riid;
    if (!out || !s->flt_to_return) return E_FAIL;
    InterlockedIncrement(&s->flt_to_return->refs);
    *out = s->flt_to_return;
    return S_OK;
}
static HRESULT WINAPI mmk_is_sys(MockUrlMon *s, DWORD *sys)
{
    (void)s;
    if (!sys) return E_POINTER;
    *sys = 6; /* MKSYS_URLMONIKER */
    return S_OK;
}
static HRESULT WINAPI mmk_stub(MockUrlMon *s) { (void)s; return E_NOTIMPL; }

static void *g_mmk_vtbl[23];
static void init_mmk_vtbl(void)
{
    for (int i = 0; i < 23; i++) g_mmk_vtbl[i] = (void *)mmk_stub;
    g_mmk_vtbl[0] = (void *)mmk_qi;
    g_mmk_vtbl[1] = (void *)mmk_addref;
    g_mmk_vtbl[2] = (void *)mmk_release;
    g_mmk_vtbl[8] = (void *)mmk_bind_to_obj; /* IMoniker::BindToObject */
    g_mmk_vtbl[22] = (void *)mmk_is_sys;     /* IMoniker::IsSystemMoniker */
}

static void test_urlmon_isequal(void)
{
    HMODULE hu = LoadLibraryA("urlmon.dll");
    CHECK(hu != NULL, "LoadLibraryA(urlmon.dll)");
    if (!hu) return;

    typedef HRESULT (WINAPI *fn_create_um_t)(IMoniker *, LPCWSTR, IMoniker **, DWORD);
    fn_create_um_t pCreate = (fn_create_um_t)(void *)GetProcAddress(hu, "CreateURLMonikerEx");
    CHECK(pCreate != NULL, "CreateURLMonikerEx");
    if (!pCreate) return;

    IMoniker *mk = NULL;
    HRESULT hr = pCreate(NULL, L"http://example.com/", &mk, 1 /* URL_MK_UNIFORM */);
    CHECK(hr == S_OK && mk != NULL, "CreateURLMonikerEx hr=0x%08lx", (unsigned long)hr);
    if (!mk) return;

    ThrowCom other_uri;
    init_tc(&other_uri, 0);
    MockUriContainer uc = { g_muc_vtbl, 1, 0, &other_uri };
    MockUrlMon peer = { g_mmk_vtbl, 1, 0, &uc, NULL, 0 };

    int caught = 0;
    RUN_CATCH(caught, IMoniker_IsEqual(mk, (IMoniker *)&peer));
    CHECK(caught == 1, "UrlMoniker::IsEqual caught uc->Release SEH");
    CHECK(uc.rel_calls == 1, "uc released once (got %ld)", (long)uc.rel_calls);
    CHECK(other_uri.rel_calls == 1 && other_uri.refs == 1,
          "H49-COM-02 urlmon other_uri released on uc SEH (rel=%ld refs=%ld)",
          (long)other_uri.rel_calls, (long)other_uri.refs);

    IMoniker_Release(mk);
}

/* =========================================================================
 * 7. quartz: H49-COM-02 (AddSourceFilterForMoniker guards flt across mk->Release SEH)
 * ========================================================================= */
static void test_quartz_moniker(void)
{
    IUnknown *gb = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER,
                                  &MY_IID_IGraphBuilder, (void **)&gb);
    CHECK(hr == S_OK && gb != NULL, "CoCreateInstance FilterGraph hr=0x%08lx", (unsigned long)hr);
    if (!gb) return;

    ThrowCom flt;
    init_tc(&flt, 0);
    MockUrlMon mk = { g_mmk_vtbl, 1, 0, NULL, &flt, 1 };

    /* IGraphBuilder: QI(0) AddRef(1) Release(2) AddFilter(3) RemoveFilter(4) EnumFilters(5)
     * FindFilterByName(6) ConnectDirect(7) Reconnect(8) Disconnect(9) SetDefaultSyncSource(10)
     * Connect(11) Render(12) RenderFile(13) AddSourceFilter(14) SetLogFile(15) Abort(16)
     * ShouldOperationContinue(17) AddSourceFilterForMoniker(18) */
    typedef HRESULT (WINAPI *fn_add_mon_t)(void *, IUnknown *, IUnknown *, LPCWSTR, IUnknown **);
    IUnknown *out_flt = NULL;
    int caught = 0;
    RUN_CATCH(caught, VT(gb, 18, fn_add_mon_t)(gb, (IUnknown *)&mk, NULL, L"test", &out_flt));
    CHECK(caught == 1, "AddSourceFilterForMoniker caught mk->Release SEH");
    CHECK(mk.rel_calls >= 1, "mk released (got %ld)", (long)mk.rel_calls);
    CHECK(flt.rel_calls == 1 && flt.refs == 1,
          "H49-COM-02 quartz flt released on mk SEH (rel=%ld refs=%ld)",
          (long)flt.rel_calls, (long)flt.refs);

    IUnknown_Release(gb);
}

/* =========================================================================
 * 8. mfsession: H49-COM-05 (chained-SEH ~StandardQualityManager + Session smoke)
 *    & mfengine: H49-UNI-08 smoke
 * ========================================================================= */
static void test_mfsession_and_engine(void)
{
    HMODULE hplat = LoadLibraryA("mfplat.dll");
    HMODULE hmf = LoadLibraryA("mf.dll");
    CHECK(hplat != NULL && hmf != NULL, "LoadLibraryA(mfplat/mf)");
    if (!hplat || !hmf) return;

    typedef HRESULT (WINAPI *fn_mfstartup_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *fn_mfshutdown_t)(void);
    typedef HRESULT (WINAPI *fn_qm_t)(IUnknown **);
    typedef HRESULT (WINAPI *fn_sess_t)(void *, IUnknown **);

    fn_mfstartup_t pStart = (fn_mfstartup_t)(void *)GetProcAddress(hplat, "MFStartup");
    fn_mfshutdown_t pStop = (fn_mfshutdown_t)(void *)GetProcAddress(hplat, "MFShutdown");
    fn_qm_t pQM = (fn_qm_t)(void *)GetProcAddress(hmf, "MFCreateStandardQualityManager");
    fn_sess_t pSess = (fn_sess_t)(void *)GetProcAddress(hmf, "MFCreateMediaSession");

    CHECK(pStart && pStop && pQM && pSess, "MF exports");
    if (!pStart || !pStop) return;
    CHECK(pStart(0x00020070u, 0) == S_OK, "MFStartup");

    if (pQM) {
        IUnknown *qm = NULL;
        HRESULT hr = pQM(&qm);
        CHECK(hr == S_OK && qm != NULL, "MFCreateStandardQualityManager hr=0x%08lx", (unsigned long)hr);
        if (qm) {
            ThrowCom topo, clk;
            init_tc(&topo, 0);
            init_tc(&clk, 0);
            clk.lpVtbl = &g_clk_vtbl;
            typedef HRESULT (WINAPI *fn_notify_t)(void *, IUnknown *);
            /* IMFQualityManager: NotifyTopology(3), NotifyPresentationClock(4) */
            CHECK(VT(qm, 3, fn_notify_t)(qm, (IUnknown *)&topo) == S_OK, "NotifyTopology");
            CHECK(VT(qm, 4, fn_notify_t)(qm, (IUnknown *)&clk) == S_OK, "NotifyPresentationClock");

            topo.rel_calls = 0; clk.rel_calls = 0;
            topo.raise_code = EXC_H49_TAIL;
            clk.raise_code = EXC_H49_TAIL;
            int caught = 0;
            RUN_CATCH(caught, IUnknown_Release(qm));
            CHECK(caught == 1, "StandardQualityManager chained-SEH caught");
            CHECK(topo.rel_calls == 1 && clk.rel_calls == 1,
                  "StandardQualityManager drained clock+topology (clk=%ld topo=%ld)",
                  (long)clk.rel_calls, (long)topo.rel_calls);
        }
    }

    if (pSess) {
        IUnknown *sess = NULL;
        HRESULT hr = pSess(NULL, &sess);
        CHECK(hr == S_OK && sess != NULL, "MFCreateMediaSession hr=0x%08lx", (unsigned long)hr);
        if (sess) {
            /* IMFMediaSession: Shutdown is slot 15 */
            typedef HRESULT (WINAPI *fn_shut_t)(void *);
            VT(sess, 15, fn_shut_t)(sess);
            IUnknown_Release(sess);
        }
    }

    /* mfengine smoke */
    IUnknown *cf = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &MY_IID_IMFMediaEngineClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf != NULL, "MFMediaEngineClassFactory smoke hr=0x%08lx", (unsigned long)hr);
    if (cf) IUnknown_Release(cf);

    pStop();
}

/* =========================================================================
 * 9. d2d1_list & oledrag smoke
 * ========================================================================= */
static void test_d2d1_and_oledrag_smoke(void)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibraryA(d2d1.dll)");
    if (hd2d) {
        typedef HRESULT (WINAPI *fn_d2d_t)(int, REFIID, const void *, void **);
        fn_d2d_t pCreate = (fn_d2d_t)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
        static const GUID IID_ID2D1Factory =
            { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };
        IUnknown *fac = NULL;
        if (pCreate) {
            HRESULT hr = pCreate(0, &IID_ID2D1Factory, NULL, (void **)&fac);
            CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=0x%08lx", (unsigned long)hr);
            if (fac) IUnknown_Release(fac);
        }
    }

    CHECK(RevokeDragDrop(NULL) == DRAGDROP_E_INVALIDHWND, "oledrag RevokeDragDrop(NULL)");
}

int main(void)
{
    init_tc_vtbl();
    init_mmk_vtbl();
    PVOID veh = AddVectoredExceptionHandler(1, h49_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    HRESULT hr = OleInitialize(NULL);
    CHECK(SUCCEEDED(hr), "OleInitialize hr=0x%08lx", (unsigned long)hr);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *noacc_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && noacc_page != NULL, "VirtualAlloc RO/NOACC pages");

    if (ro_page && noacc_page) {
        test_wmvcore(ro_page, noacc_page);
        test_com_runtime(ro_page, noacc_page);
        test_propsys();
        test_accprop();
        test_uia_handler_group(ro_page);
        test_urlmon_isequal();
        test_quartz_moniker();
        test_mfsession_and_engine();
        test_d2d1_and_oledrag_smoke();
    }

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (noacc_page) VirtualFree(noacc_page, 0, MEM_RELEASE);
    OleUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail) {
        fprintf(stderr, "TEST_H49_P1_TAIL_COM5_UNI9_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H49_P1_TAIL_COM5_UNI9_1440 OK (%d checks)\n", g_pass);
    return 0;
}
