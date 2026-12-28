/*
 * Regression tests for Tier 3 D2D1/Pipe + Post-Push-119 remainder fixes:
 *   - SIB-H15P6-16 (src/d2d1.h):       safe_com_vtable must reject readable non-executable (NX) vtable slots.
 *   - H15L-2       (src/msxml.cpp):    XslProcessor::wait_io_unpinned_locked suspend-safe wait (tt_cond_wait_look).
 *   - H15L-11      (src/msxml.cpp):    NodeImpl / Element guest AddRef wrapped in tt::AppCall.
 *   - H15L-16      (src/msxml.cpp):    SelfPin across tt_VariantChangeType / guest COM AppCalls (no re-entrant UAF).
 *   - H15L-28      (src/msxml.cpp):    SEH unwind safety in GetCurMoniker, SchemaCache::add, DocStream::CopyTo.
 *   - H15L-30      (src/msxml.cpp):    SAFEARRAY probes in Document::load / put_nodeTypedValue + DocStream::Write cap.
 *   - H15C-21      (src/dshow_base.cpp): PassThruPosition::put_CurrentPosition / put_StopTime NaN/Inf/overflow -> E_INVALIDARG.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <msxml2.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <control.h>
#include <math.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

#define REL(o) do { if (o) { IUnknown_Release((IUnknown *)(o)); (o) = NULL; } } while (0)
#define SLOT(o, i) ((*(void ***)(o))[i])
#define BAD_PTR ((void *)(uintptr_t)0x10)
#define TEST_SEH_CODE 0xE0001441u

DEFINE_GUID(IID_ID2D1Factory1_T,       0xbb12d362, 0xdaee, 0x4b9a, 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f);
DEFINE_GUID(CLSID_DOMDocument60_T,     0x88d96a05, 0xf192, 0x11d4, 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5);
DEFINE_GUID(CLSID_FreeThreadedDOM60_T, 0x88d96a06, 0xf192, 0x11d4, 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5);
DEFINE_GUID(CLSID_XMLSchemaCache60_T,  0x88d96a07, 0xf192, 0x11d4, 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5);
DEFINE_GUID(CLSID_XSLTemplate60_T,     0x88d96a08, 0xf192, 0x11d4, 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5);
DEFINE_GUID(IID_IXMLDOMDocument2_T,    0x2933bf95, 0x7b36, 0x11d2, 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60);
DEFINE_GUID(IID_IXMLDOMNode_T,         0x2933bf80, 0x7b36, 0x11d2, 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60);
DEFINE_GUID(IID_IXMLDOMSelection_T,    0xaa634fc7, 0x5888, 0x44a7, 0xa2, 0x57, 0x3a, 0x47, 0x15, 0x0d, 0x3a, 0x0e);
DEFINE_GUID(IID_IXSLTemplate_T,        0x2933bf93, 0x7b36, 0x11d2, 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60);
DEFINE_GUID(IID_IXMLDOMSchemaColl2_T,  0x50ea08b0, 0xdd1b, 0x4664, 0x9a, 0x50, 0xc2, 0xf4, 0x0f, 0x4b, 0xd7, 0x9a);
DEFINE_GUID(IID_IPersistMoniker_T,     0x79eac9c9, 0xbaf9, 0x11ce, 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b);
DEFINE_GUID(IID_IPersistStreamInit_T,  0x7fd52380, 0x4e07, 0x101b, 0xae, 0x2d, 0x08, 0x00, 0x2b, 0x2e, 0xc7, 0x13);
DEFINE_GUID(IID_IDispatchEx_T,         0xa6ef9860, 0xc720, 0x11d0, 0x93, 0x37, 0x00, 0xa0, 0xc9, 0x0d, 0xca, 0xa9);
DEFINE_GUID(CLSID_SampleGrabber_T,     0xc1f400a0, 0x3f08, 0x11d3, 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37);
DEFINE_GUID(IID_IBaseFilter_T,         0x56a86895, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(IID_IMediaPosition_T,      0x56a868b2, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);

/* ---- VEH + setjmp guard ---- */
static DWORD g_veh_tid = 0;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (g_veh_armed && GetCurrentThreadId() == g_veh_tid &&
        (code == TEST_SEH_CODE || code == STATUS_ACCESS_VIOLATION)) {
        g_veh_code = code;
        g_veh_armed = 0;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static ULONG get_refcount(void *unk)
{
    IUnknown_AddRef((IUnknown *)unk);
    return IUnknown_Release((IUnknown *)unk);
}

static IXMLDOMDocument2 *make_doc(const wchar_t *xml)
{
    IXMLDOMDocument2 *d = NULL;
    if (FAILED(CoCreateInstance(&CLSID_DOMDocument60_T, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2_T, (void **)&d)) || !d)
        return NULL;
    if (xml) {
        BSTR b = SysAllocString(xml);
        VARIANT_BOOL ok = VARIANT_FALSE;
        IXMLDOMDocument2_loadXML(d, b, &ok);
        SysFreeString(b);
    }
    return d;
}

/* =====================================================================
 * 1. SIB-H15P6-16: d2d::safe_com_vtable must reject non-executable (NX) vtable slots
 * ===================================================================== */
static void test_sib_h15p6_16_d2d_nx_vtable(void)
{
    ID2D1Factory1 *f1 = NULL;
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1_T, NULL, (void **)&f1);
    CHECK(hr == S_OK && f1 != NULL, "SIB-H15P6-16 D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (!f1) return;

    BYTE *nx_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx_page != NULL, "SIB-H15P6-16 VirtualAlloc RW");
    if (nx_page) {
        nx_page[0] = 0xC3; /* ret instruction in non-executable data page */
        void *vtbl[8] = { nx_page, nx_page, nx_page, nx_page, nx_page, nx_page, nx_page, nx_page };
        struct { void **lpVtbl; } fake_stream = { vtbl };
        IUnknown *gmf = NULL;
        typedef HRESULT (WINAPI *pCreateGdiMetafile)(ID2D1Factory1 *, IUnknown *, IUnknown **);
        pCreateGdiMetafile create_mf = (pCreateGdiMetafile)SLOT(f1, 21);

        g_veh_code = 0;
        hr = E_UNEXPECTED;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            hr = create_mf(f1, (IUnknown *)&fake_stream, &gmf);
            g_veh_armed = 0;
        }
        CHECK(g_veh_code == 0, "SIB-H15P6-16 CreateGdiMetafile NX vtable no DEP AV: code=%#lx", (unsigned long)g_veh_code);
        CHECK(hr == E_INVALIDARG && gmf == NULL, "SIB-H15P6-16 CreateGdiMetafile NX vtable -> E_INVALIDARG: hr=%#lx gmf=%p",
              (unsigned long)hr, gmf);
        REL(gmf);
        VirtualFree(nx_page, 0, MEM_RELEASE);
    }
    REL(f1);
}

/* =====================================================================
 * 2. H15L-2: XslProcessor::wait_io_unpinned_locked suspend-safe condvar wait
 * ===================================================================== */
typedef struct BlockingNode {
    void **lpVtbl;
    LONG refs;
    IXMLDOMNode *inner;
    HANDLE ev_in_addref;
    HANDLE ev_release_addref;
    volatile LONG block_addref;
} BlockingNode;

static HRESULT STDMETHODCALLTYPE bn_qi(IUnknown *s, REFIID iid, void **out)
{
    BlockingNode *b = (BlockingNode *)s;
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDispatch) || IsEqualIID(iid, &IID_IXMLDOMNode_T)) {
        InterlockedIncrement(&b->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE bn_ar(IUnknown *s)
{
    BlockingNode *b = (BlockingNode *)s;
    if (InterlockedCompareExchange(&b->block_addref, 0, 1) == 1) {
        SetEvent(b->ev_in_addref);
        WaitForSingleObject(b->ev_release_addref, 5000);
    }
    return (ULONG)InterlockedIncrement(&b->refs);
}
static ULONG STDMETHODCALLTYPE bn_rel(IUnknown *s)
{
    return (ULONG)InterlockedDecrement(&((BlockingNode *)s)->refs);
}
static void *g_bn_vtbl[3] = { (void *)bn_qi, (void *)bn_ar, (void *)bn_rel };

typedef struct XslThArgs {
    IXSLProcessor *proc;
    HRESULT hr;
} XslThArgs;

static DWORD WINAPI th_get_input(void *arg)
{
    XslThArgs *a = (XslThArgs *)arg;
    VARIANT v;
    VariantInit(&v);
    a->hr = IXSLProcessor_get_input(a->proc, &v);
    VariantClear(&v);
    return 0;
}
static DWORD WINAPI th_put_empty(void *arg)
{
    XslThArgs *a = (XslThArgs *)arg;
    IXMLDOMDocument2 *d2 = make_doc(L"<b/>");
    VARIANT v;
    VariantInit(&v);
    v.vt = VT_UNKNOWN;
    v.punkVal = (IUnknown *)d2;
    a->hr = IXSLProcessor_put_input(a->proc, v);
    REL(d2);
    return 0;
}
typedef struct SuspArgs {
    HANDLE target;
    HANDLE ev_done;
    DWORD prev;
} SuspArgs;
static DWORD WINAPI th_suspend(void *arg)
{
    SuspArgs *a = (SuspArgs *)arg;
    a->prev = SuspendThread(a->target);
    SetEvent(a->ev_done);
    return 0;
}

static void test_h15l_2_xsl_cond_suspend(void)
{
    IXMLDOMDocument2 *xsl = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FreeThreadedDOM60_T, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2_T, (void **)&xsl);
    IXSLTemplate *tpl = NULL;
    if (SUCCEEDED(hr) && xsl) {
        BSTR s = SysAllocString(L"<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/Transform'><xsl:template match='/'><ok/></xsl:template></xsl:stylesheet>");
        VARIANT_BOOL ok = VARIANT_FALSE;
        IXMLDOMDocument2_loadXML(xsl, s, &ok);
        SysFreeString(s);
        hr = CoCreateInstance(&CLSID_XSLTemplate60_T, NULL, CLSCTX_INPROC_SERVER, &IID_IXSLTemplate_T, (void **)&tpl);
    }
    IXSLProcessor *proc = NULL;
    if (SUCCEEDED(hr) && tpl) {
        hr = IXSLTemplate_putref_stylesheet(tpl, (IXMLDOMNode *)xsl);
        if (SUCCEEDED(hr)) hr = IXSLTemplate_createProcessor(tpl, &proc);
    }
    CHECK(SUCCEEDED(hr) && proc != NULL, "H15L-2 createProcessor hr=%#lx", (unsigned long)hr);
    if (proc) {
        BlockingNode bn = { g_bn_vtbl, 1, NULL, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
        VARIANT vin;
        VariantInit(&vin);
        vin.vt = VT_UNKNOWN;
        vin.punkVal = (IUnknown *)&bn;
        hr = IXSLProcessor_put_input(proc, vin);
        CHECK(hr == S_OK, "H15L-2 put_input guest node hr=%#lx", (unsigned long)hr);

        bn.block_addref = 1;
        XslThArgs ga = { proc, E_FAIL }, pa = { proc, E_FAIL };
        HANDLE hA = CreateThread(NULL, 0, th_get_input, &ga, 0, NULL);
        DWORD w1 = WaitForSingleObject(bn.ev_in_addref, 2000);
        CHECK(w1 == WAIT_OBJECT_0, "H15L-2 thread A reached AddRef");

        HANDLE hB = CreateThread(NULL, 0, th_put_empty, &pa, 0, NULL);
        Sleep(60); /* let thread B enter wait_io_unpinned_locked */

        SuspArgs sa = { hB, CreateEventA(NULL, TRUE, FALSE, NULL), (DWORD)-1 };
        HANDLE hS = CreateThread(NULL, 0, th_suspend, &sa, 0, NULL);
        DWORD ws = WaitForSingleObject(sa.ev_done, 1000);
        CHECK(ws == WAIT_OBJECT_0 && sa.prev != (DWORD)-1,
              "H15L-2 SuspendThread on thread waiting in wait_io_unpinned_locked did not deadlock (ws=%lu prev=%lu)",
              (unsigned long)ws, (unsigned long)sa.prev);
        if (ws == WAIT_OBJECT_0 && sa.prev != (DWORD)-1)
            ResumeThread(hB);
        SetEvent(bn.ev_release_addref);
        WaitForSingleObject(hS, 3000);
        if (ws != WAIT_OBJECT_0 && sa.prev != (DWORD)-1)
            ResumeThread(hB);
        WaitForSingleObject(hA, 3000);
        WaitForSingleObject(hB, 3000);
        CHECK(ga.hr == S_OK && pa.hr == S_OK, "H15L-2 threads completed cleanly: ga=%#lx pa=%#lx",
              (unsigned long)ga.hr, (unsigned long)pa.hr);
        CloseHandle(hS); CloseHandle(hA); CloseHandle(hB);
        CloseHandle(sa.ev_done); CloseHandle(bn.ev_in_addref); CloseHandle(bn.ev_release_addref);
        REL(proc);
    }
    REL(tpl);
    REL(xsl);
}

/* =====================================================================
 * 3. H15L-11: Guest AddRef AppCall in NodeImpl / Element
 * ===================================================================== */
typedef struct ThrowWrapNode {
    void **lpVtbl;
    LONG refs;
    IUnknown *inner;
    int throw_on_addref;
} ThrowWrapNode;

static HRESULT STDMETHODCALLTYPE twn_qi(IUnknown *s, REFIID iid, void **out)
{
    ThrowWrapNode *w = (ThrowWrapNode *)s;
    return IUnknown_QueryInterface(w->inner, iid, out);
}
static ULONG STDMETHODCALLTYPE twn_ar(IUnknown *s)
{
    ThrowWrapNode *w = (ThrowWrapNode *)s;
    if (w->throw_on_addref) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&w->refs);
}
static ULONG STDMETHODCALLTYPE twn_rel(IUnknown *s)
{
    return (ULONG)InterlockedDecrement(&((ThrowWrapNode *)s)->refs);
}
static void *g_twn_vtbl[3] = { (void *)twn_qi, (void *)twn_ar, (void *)twn_rel };

static void test_h15l_11_node_addref_appcall(void)
{
    IXMLDOMDocument2 *doc = make_doc(L"<r/>");
    CHECK(doc != NULL, "H15L-11 doc created");
    if (!doc) return;
    IXMLDOMElement *root = NULL;
    IXMLDOMDocument2_get_documentElement(doc, &root);

    BSTR tag = SysAllocString(L"c"), tag2 = SysAllocString(L"d"), aname = SysAllocString(L"a");
    IXMLDOMElement *c1 = NULL, *c2 = NULL;
    IXMLDOMAttribute *attr = NULL;
    IXMLDOMDocument2_createElement(doc, tag, &c1);
    IXMLDOMDocument2_createElement(doc, tag2, &c2);
    IXMLDOMDocument2_createAttribute(doc, aname, &attr);
    SysFreeString(tag); SysFreeString(tag2); SysFreeString(aname);

    if (root && c1 && c2 && attr) {
        ThrowWrapNode w1 = { g_twn_vtbl, 1, (IUnknown *)c1, 1 };
        IXMLDOMNode *out = NULL;
        /* appendChild */
        g_veh_code = 0;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            IXMLDOMElement_appendChild(root, (IXMLDOMNode *)&w1, &out);
            g_veh_armed = 0;
        }
        CHECK(g_veh_code == TEST_SEH_CODE, "H15L-11 appendChild guest AddRef SEH caught");

        /* replaceChild */
        g_veh_code = 0;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            IXMLDOMElement_replaceChild(root, (IXMLDOMNode *)c2, (IXMLDOMNode *)&w1, &out);
            g_veh_armed = 0;
        }
        CHECK(g_veh_code == TEST_SEH_CODE, "H15L-11 replaceChild guest AddRef SEH caught");

        /* insertBefore */
        VARIANT vref;
        VariantInit(&vref);
        vref.vt = VT_UNKNOWN;
        vref.punkVal = (IUnknown *)c2;
        g_veh_code = 0;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            IXMLDOMElement_insertBefore(root, (IXMLDOMNode *)&w1, vref, &out);
            g_veh_armed = 0;
        }
        CHECK(g_veh_code == TEST_SEH_CODE, "H15L-11 insertBefore guest AddRef SEH caught");

        /* removeChild */
        g_veh_code = 0;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            IXMLDOMElement_removeChild(root, (IXMLDOMNode *)&w1, &out);
            g_veh_armed = 0;
        }
        CHECK(g_veh_code == TEST_SEH_CODE, "H15L-11 removeChild guest AddRef SEH caught");

        /* removeAttributeNode */
        IXMLDOMAttribute *aout = NULL;
        IXMLDOMElement_setAttributeNode(root, attr, &aout);
        REL(aout);
        ThrowWrapNode wa = { g_twn_vtbl, 1, (IUnknown *)attr, 1 };
        g_veh_code = 0;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            IXMLDOMElement_removeAttributeNode(root, (IXMLDOMAttribute *)&wa, &aout);
            g_veh_armed = 0;
        }
        CHECK(g_veh_code == TEST_SEH_CODE, "H15L-11 removeAttributeNode guest AddRef SEH caught");

        /* Verify document lock/state remained usable */
        BSTR xml = NULL;
        HRESULT hr = IXMLDOMDocument2_get_xml(doc, &xml);
        CHECK(hr == S_OK && xml != NULL, "H15L-11 doc usable after guest AddRef SEH");
        SysFreeString(xml);
    }
    REL(attr); REL(c2); REL(c1); REL(root); REL(doc);
}

/* =====================================================================
 * 4. H15L-16: SelfPin across tt_VariantChangeType / guest COM AppCalls
 * ===================================================================== */
typedef struct SelfRelDisp {
    IDispatch iface;
    LONG refs;
    IUnknown *target;
    IUnknown *check_unk;
    ULONG rem_after_release;
    int released;
    const wchar_t *val_str;
    int release_on_qi;
    int release_on_ar;
} SelfRelDisp;

static void srd_drop_target(SelfRelDisp *x)
{
    if (!x->released && x->target) {
        x->released = 1;
        ULONG r = IUnknown_Release(x->target);
        x->target = NULL;
        x->rem_after_release = x->check_unk ? get_refcount(x->check_unk) : r;
    }
}

static HRESULT STDMETHODCALLTYPE srd_qi(IDispatch *s, REFIID iid, void **out)
{
    SelfRelDisp *x = (SelfRelDisp *)s;
    if (!out) return E_POINTER;
    if (x->release_on_qi) srd_drop_target(x);
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDispatch)) {
        InterlockedIncrement(&x->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE srd_ar(IDispatch *s)
{
    SelfRelDisp *x = (SelfRelDisp *)s;
    if (x->release_on_ar) srd_drop_target(x);
    return (ULONG)InterlockedIncrement(&x->refs);
}
static ULONG STDMETHODCALLTYPE srd_rel(IDispatch *s) { return (ULONG)InterlockedDecrement(&((SelfRelDisp *)s)->refs); }
static HRESULT STDMETHODCALLTYPE srd_gtic(IDispatch *s, UINT *c) { (void)s; if (c) *c = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE srd_gti(IDispatch *s, UINT i, LCID l, ITypeInfo **o) { (void)s; (void)i; (void)l; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE srd_gio(IDispatch *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)s; (void)r; (void)n; (void)c; (void)l; (void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT STDMETHODCALLTYPE srd_inv(IDispatch *s, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    SelfRelDisp *x = (SelfRelDisp *)s;
    (void)r; (void)l; (void)f; (void)dp; (void)ei; (void)ae;
    if (id != DISPID_VALUE) return DISP_E_MEMBERNOTFOUND;
    srd_drop_target(x);
    if (res) {
        VariantInit(res);
        res->vt = VT_BSTR;
        res->bstrVal = SysAllocString(x->val_str ? x->val_str : L"ok");
    }
    return S_OK;
}
static IDispatchVtbl g_srd_vtbl = { srd_qi, srd_ar, srd_rel, srd_gtic, srd_gti, srd_gio, srd_inv };

typedef struct SelfRelStream {
    IStream iface;
    LONG refs;
    IUnknown *target;
    IUnknown *check_unk;
    ULONG rem_after_release;
    int released;
    const char *data;
    ULONG len;
    ULONG pos;
    int release_on_qi;
    int raise_on_write;
} SelfRelStream;

static void sr_stm_drop_target(SelfRelStream *x)
{
    if (!x->released && x->target) {
        x->released = 1;
        ULONG r = IUnknown_Release(x->target);
        x->target = NULL;
        x->rem_after_release = x->check_unk ? get_refcount(x->check_unk) : r;
    }
}

static HRESULT STDMETHODCALLTYPE sr_stm_qi(IStream *s, REFIID iid, void **out)
{
    SelfRelStream *x = (SelfRelStream *)s;
    if (!out) return E_POINTER;
    if (x->release_on_qi) sr_stm_drop_target(x);
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ISequentialStream) || IsEqualIID(iid, &IID_IStream)) {
        InterlockedIncrement(&x->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE sr_stm_ar(IStream *s) { return (ULONG)InterlockedIncrement(&((SelfRelStream *)s)->refs); }
static ULONG STDMETHODCALLTYPE sr_stm_rel(IStream *s) { return (ULONG)InterlockedDecrement(&((SelfRelStream *)s)->refs); }
static HRESULT STDMETHODCALLTYPE sr_stm_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    SelfRelStream *x = (SelfRelStream *)s;
    sr_stm_drop_target(x);
    ULONG rem = x->pos < x->len ? x->len - x->pos : 0;
    ULONG n = cb < rem ? cb : rem;
    if (n && x->data) memcpy(pv, x->data + x->pos, n);
    x->pos += n;
    if (pcbRead) *pcbRead = n;
    return n == cb ? S_OK : S_FALSE;
}
static HRESULT STDMETHODCALLTYPE sr_stm_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    SelfRelStream *x = (SelfRelStream *)s;
    (void)pv;
    sr_stm_drop_target(x);
    if (x->raise_on_write) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE sr_stm_seek(IStream *s, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *np)
{
    SelfRelStream *x = (SelfRelStream *)s;
    int64_t b = o == STREAM_SEEK_SET ? 0 : o == STREAM_SEEK_CUR ? (int64_t)x->pos : (int64_t)x->len;
    int64_t p = b + m.QuadPart;
    if (p < 0) return STG_E_INVALIDFUNCTION;
    if ((uint64_t)p > x->len) p = x->len;
    x->pos = (ULONG)p;
    if (np) np->QuadPart = x->pos;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE sr_stm_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE sr_stm_copyto(IStream *s, IStream *d, ULARGE_INTEGER n, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)n; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE sr_stm_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE sr_stm_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE sr_stm_lock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE sr_stm_unlock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE sr_stm_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)f; if (st) memset(st, 0, sizeof *st); return S_OK; }
static HRESULT STDMETHODCALLTYPE sr_stm_clone(IStream *s, IStream **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static IStreamVtbl g_sr_stm_vtbl = {
    sr_stm_qi, sr_stm_ar, sr_stm_rel, sr_stm_read, sr_stm_write, sr_stm_seek,
    sr_stm_setsize, sr_stm_copyto, sr_stm_commit, sr_stm_revert, sr_stm_lock, sr_stm_unlock, sr_stm_stat, sr_stm_clone
};

typedef struct SelfRelWrapNode {
    void **lpVtbl;
    LONG refs;
    IUnknown *inner;
    IUnknown *target;
    ULONG rem_after_release;
    int released;
} SelfRelWrapNode;

static HRESULT STDMETHODCALLTYPE srwn_qi(IUnknown *s, REFIID iid, void **out)
{
    SelfRelWrapNode *w = (SelfRelWrapNode *)s;
    if (!w->released && w->target) {
        w->released = 1;
        w->rem_after_release = IUnknown_Release(w->target);
        w->target = NULL;
    }
    return IUnknown_QueryInterface(w->inner, iid, out);
}
static ULONG STDMETHODCALLTYPE srwn_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((SelfRelWrapNode *)s)->refs); }
static ULONG STDMETHODCALLTYPE srwn_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((SelfRelWrapNode *)s)->refs); }
static void *g_srwn_vtbl[3] = { (void *)srwn_qi, (void *)srwn_ar, (void *)srwn_rel };

static void test_h15l_16_msxml_selfpin(void)
{
    /* (a) NodeImpl::put_nodeValue */
    {
        IXMLDOMDocument2 *d = make_doc(L"<r>hi</r>");
        IXMLDOMElement *el = NULL; IXMLDOMNode *txt = NULL;
        if (d) IXMLDOMDocument2_get_documentElement(d, &el);
        if (el) IXMLDOMElement_get_firstChild(el, &txt);
        REL(el); REL(d);
        if (txt) {
            SelfRelDisp disp = { { &g_srd_vtbl }, 1, (IUnknown *)txt, NULL, 0, 0, L"new", 0, 0 };
            VARIANT v; VariantInit(&v); v.vt = VT_DISPATCH; v.pdispVal = &disp.iface;
            HRESULT hr = IXMLDOMNode_put_nodeValue(txt, v);
            CHECK(hr == S_OK && disp.released && disp.rem_after_release >= 1,
                  "H15L-16 put_nodeValue self-pin: hr=%#lx rem=%lu", (unsigned long)hr, (unsigned long)disp.rem_after_release);
        }
    }
    /* (b) Element::setAttribute */
    {
        IXMLDOMDocument2 *d = make_doc(L"<r/>");
        IXMLDOMElement *el = NULL;
        if (d) IXMLDOMDocument2_get_documentElement(d, &el);
        REL(d);
        if (el) {
            SelfRelDisp disp = { { &g_srd_vtbl }, 1, (IUnknown *)el, NULL, 0, 0, L"v1", 0, 0 };
            VARIANT v; VariantInit(&v); v.vt = VT_DISPATCH; v.pdispVal = &disp.iface;
            BSTR an = SysAllocString(L"a");
            HRESULT hr = IXMLDOMElement_setAttribute(el, an, v);
            SysFreeString(an);
            CHECK(hr == S_OK && disp.released && disp.rem_after_release >= 1,
                  "H15L-16 setAttribute self-pin: hr=%#lx rem=%lu", (unsigned long)hr, (unsigned long)disp.rem_after_release);
        }
    }
    /* (c) NodeImpl::put_nodeTypedValue */
    {
        IXMLDOMDocument2 *d = make_doc(L"<r>1</r>");
        IXMLDOMElement *el = NULL;
        if (d) IXMLDOMDocument2_get_documentElement(d, &el);
        REL(d);
        if (el) {
            SelfRelDisp disp = { { &g_srd_vtbl }, 1, (IUnknown *)el, NULL, 0, 0, L"42", 0, 0 };
            VARIANT v; VariantInit(&v); v.vt = VT_DISPATCH; v.pdispVal = &disp.iface;
            HRESULT hr = IXMLDOMElement_put_nodeTypedValue(el, v);
            CHECK(hr == S_OK && disp.released && disp.rem_after_release >= 1,
                  "H15L-16 put_nodeTypedValue self-pin: hr=%#lx rem=%lu", (unsigned long)hr, (unsigned long)disp.rem_after_release);
        }
    }
    /* (d) Document::createNode (d is the ONLY ref; releasing d mid-call must NOT UAF Document) */
    {
        IXMLDOMDocument2 *d = make_doc(NULL);
        if (d) {
            SelfRelDisp disp = { { &g_srd_vtbl }, 1, (IUnknown *)d, NULL, 0, 0, L"element", 0, 0 };
            VARIANT vt; VariantInit(&vt); vt.vt = VT_DISPATCH; vt.pdispVal = &disp.iface;
            BSTR nm = SysAllocString(L"x"), uri = SysAllocString(L"");
            IXMLDOMNode *out = NULL;
            HRESULT hr = IXMLDOMDocument2_createNode(d, vt, nm, uri, &out);
            SysFreeString(nm); SysFreeString(uri);
            CHECK(hr == S_OK && out != NULL && disp.released,
                  "H15L-16 createNode survived Document release: hr=%#lx", (unsigned long)hr);
            REL(out);
        }
    }
    /* (e) Document::setProperty */
    {
        IXMLDOMDocument2 *d = make_doc(NULL);
        if (d) {
            SelfRelDisp disp = { { &g_srd_vtbl }, 1, (IUnknown *)d, NULL, 0, 0, L"XPath", 0, 0 };
            VARIANT v; VariantInit(&v); v.vt = VT_DISPATCH; v.pdispVal = &disp.iface;
            BSTR pn = SysAllocString(L"SelectionLanguage");
            HRESULT hr = IXMLDOMDocument2_setProperty(d, pn, v);
            SysFreeString(pn);
            CHECK(hr == S_OK && disp.released,
                  "H15L-16 Document::setProperty survived release: hr=%#lx", (unsigned long)hr);
        }
    }
    /* (f) Document::put_onreadystatechange (set_event_cb) */
    {
        IXMLDOMDocument2 *d = make_doc(NULL);
        if (d) {
            SelfRelDisp disp = { { &g_srd_vtbl }, 1, (IUnknown *)d, NULL, 0, 0, NULL, 1, 0 };
            VARIANT v; VariantInit(&v); v.vt = VT_DISPATCH; v.pdispVal = &disp.iface;
            HRESULT hr = IXMLDOMDocument2_put_onreadystatechange(d, v);
            CHECK(hr == S_OK && disp.released,
                  "H15L-16 set_event_cb survived release: hr=%#lx", (unsigned long)hr);
        }
    }
    /* (g) Document::load */
    {
        IXMLDOMDocument2 *d = make_doc(NULL);
        if (d) {
            const char *xml = "<ok/>";
            SelfRelStream stm = { { &g_sr_stm_vtbl }, 1, (IUnknown *)d, NULL, 0, 0, xml, (ULONG)strlen(xml), 0, 0, 0 };
            VARIANT v; VariantInit(&v); v.vt = VT_UNKNOWN; v.punkVal = (IUnknown *)&stm.iface;
            VARIANT_BOOL ok = VARIANT_FALSE;
            HRESULT hr = IXMLDOMDocument2_load(d, v, &ok);
            CHECK(hr == S_OK && ok == VARIANT_TRUE && stm.released,
                  "H15L-16 Document::load survived release: hr=%#lx ok=%d", (unsigned long)hr, (int)ok);
        }
    }
    /* (h) Document::save */
    {
        IXMLDOMDocument2 *d = make_doc(L"<ok/>");
        if (d) {
            SelfRelStream stm = { { &g_sr_stm_vtbl }, 1, (IUnknown *)d, NULL, 0, 0, NULL, 0, 0, 0, 0 };
            VARIANT v; VariantInit(&v); v.vt = VT_UNKNOWN; v.punkVal = (IUnknown *)&stm.iface;
            HRESULT hr = IXMLDOMDocument2_save(d, v);
            CHECK(hr == S_OK && stm.released,
                  "H15L-16 Document::save survived release: hr=%#lx", (unsigned long)hr);
        }
    }
    /* (i) NodeList (IXMLDOMSelection)::setProperty */
    {
        IXMLDOMDocument2 *d = make_doc(L"<r><a/></r>");
        IXMLDOMNodeList *nl = NULL;
        IXMLDOMSelection *sel = NULL;
        if (d) {
            BSTR q = SysAllocString(L"//a");
            IXMLDOMDocument2_selectNodes(d, q, &nl);
            SysFreeString(q);
            if (nl) IXMLDOMNodeList_QueryInterface(nl, &IID_IXMLDOMSelection_T, (void **)&sel);
            REL(nl);
            REL(d);
        }
        if (sel) {
            SelfRelDisp disp = { { &g_srd_vtbl }, 1, (IUnknown *)sel, NULL, 0, 0, L"XPath", 0, 0 };
            VARIANT v; VariantInit(&v); v.vt = VT_DISPATCH; v.pdispVal = &disp.iface;
            BSTR pn = SysAllocString(L"SelectionLanguage");
            HRESULT hr = IXMLDOMSelection_setProperty(sel, pn, v);
            SysFreeString(pn);
            CHECK(hr == S_OK && disp.released && disp.rem_after_release >= 1,
                  "H15L-16 NodeList::setProperty self-pin: hr=%#lx rem=%lu", (unsigned long)hr, (unsigned long)disp.rem_after_release);
        }
    }
    /* (j, k, l) XslProcessor::put_output, transform, addParameter */
    {
        IXMLDOMDocument2 *xsl = NULL;
        IXSLTemplate *tpl = NULL;
        if (SUCCEEDED(CoCreateInstance(&CLSID_FreeThreadedDOM60_T, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2_T, (void **)&xsl)) && xsl) {
            BSTR s = SysAllocString(L"<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/Transform'><xsl:template match='/'><out/></xsl:template></xsl:stylesheet>");
            VARIANT_BOOL ok = VARIANT_FALSE;
            IXMLDOMDocument2_loadXML(xsl, s, &ok);
            SysFreeString(s);
            if (SUCCEEDED(CoCreateInstance(&CLSID_XSLTemplate60_T, NULL, CLSCTX_INPROC_SERVER, &IID_IXSLTemplate_T, (void **)&tpl)) && tpl) {
                IXSLTemplate_putref_stylesheet(tpl, (IXMLDOMNode *)xsl);
                /* put_output */
                IXSLProcessor *p1 = NULL;
                if (SUCCEEDED(IXSLTemplate_createProcessor(tpl, &p1)) && p1) {
                    SelfRelStream stm = { { &g_sr_stm_vtbl }, 1, (IUnknown *)p1, NULL, 0, 0, NULL, 0, 0, 1, 0 };
                    VARIANT v; VariantInit(&v); v.vt = VT_UNKNOWN; v.punkVal = (IUnknown *)&stm.iface;
                    HRESULT hr = IXSLProcessor_put_output(p1, v);
                    CHECK(hr == S_OK && stm.released && stm.rem_after_release >= 1,
                          "H15L-16 XslProcessor::put_output self-pin: hr=%#lx rem=%lu", (unsigned long)hr, (unsigned long)stm.rem_after_release);
                }
                /* transform */
                IXSLProcessor *p2 = NULL;
                IXMLDOMDocument2 *in_doc = make_doc(L"<r/>");
                if (in_doc && SUCCEEDED(IXSLTemplate_createProcessor(tpl, &p2)) && p2) {
                    VARIANT vi; VariantInit(&vi); vi.vt = VT_UNKNOWN; vi.punkVal = (IUnknown *)in_doc;
                    IXSLProcessor_put_input(p2, vi);
                    SelfRelStream stm = { { &g_sr_stm_vtbl }, 1, (IUnknown *)p2, NULL, 0, 0, NULL, 0, 0, 0, 0 };
                    VARIANT vo; VariantInit(&vo); vo.vt = VT_UNKNOWN; vo.punkVal = (IUnknown *)&stm.iface;
                    IXSLProcessor_put_output(p2, vo);
                    VARIANT_BOOL ok2 = VARIANT_FALSE;
                    HRESULT hr = IXSLProcessor_transform(p2, &ok2);
                    CHECK(hr == S_OK && ok2 == VARIANT_TRUE && stm.released && stm.rem_after_release >= 1,
                          "H15L-16 XslProcessor::transform self-pin: hr=%#lx ok=%d rem=%lu", (unsigned long)hr, (int)ok2, (unsigned long)stm.rem_after_release);
                }
                REL(in_doc);
                /* addParameter */
                IXSLProcessor *p3 = NULL;
                if (SUCCEEDED(IXSLTemplate_createProcessor(tpl, &p3)) && p3) {
                    SelfRelDisp disp = { { &g_srd_vtbl }, 1, (IUnknown *)p3, NULL, 0, 0, L"val", 0, 1 };
                    VARIANT v; VariantInit(&v); v.vt = VT_DISPATCH; v.pdispVal = &disp.iface;
                    BSTR pn = SysAllocString(L"p");
                    HRESULT hr = IXSLProcessor_addParameter(p3, pn, v, NULL);
                    SysFreeString(pn);
                    CHECK(hr == E_INVALIDARG && disp.released && disp.rem_after_release >= 1,
                          "H15L-16 XslProcessor::addParameter self-pin: hr=%#lx rem=%lu", (unsigned long)hr, (unsigned long)disp.rem_after_release);
                }
            }
        }
        REL(tpl); REL(xsl);
    }
    /* (m) NodeImpl::appendChild (NodeProbe QI releases parent element) */
    {
        IXMLDOMDocument2 *d = make_doc(L"<r/>");
        IXMLDOMElement *root = NULL, *child = NULL;
        if (d) {
            IXMLDOMDocument2_get_documentElement(d, &root);
            BSTR tag = SysAllocString(L"c");
            IXMLDOMDocument2_createElement(d, tag, &child);
            SysFreeString(tag);
            REL(d);
        }
        if (root && child) {
            SelfRelWrapNode wn = { g_srwn_vtbl, 1, (IUnknown *)child, (IUnknown *)root, 0, 0 };
            IXMLDOMNode *out = NULL;
            HRESULT hr = IXMLDOMElement_appendChild(root, (IXMLDOMNode *)&wn, &out);
            CHECK(hr == S_OK && wn.released && wn.rem_after_release >= 1 && out == (IXMLDOMNode *)&wn,
                  "H15L-16 appendChild NodeProbe self-pin: hr=%#lx rem=%lu", (unsigned long)hr, (unsigned long)wn.rem_after_release);
            REL(out);
        }
        REL(child);
    }
    /* (n) Element::removeAttributeNode (NodeProbe QI releases parent element) */
    {
        IXMLDOMDocument2 *d = make_doc(L"<r/>");
        IXMLDOMElement *root = NULL;
        IXMLDOMAttribute *attr = NULL, *old_a = NULL;
        if (d) {
            IXMLDOMDocument2_get_documentElement(d, &root);
            BSTR an = SysAllocString(L"k");
            IXMLDOMDocument2_createAttribute(d, an, &attr);
            SysFreeString(an);
            if (root && attr) { IXMLDOMElement_setAttributeNode(root, attr, &old_a); REL(old_a); }
            REL(d);
        }
        if (root && attr) {
            SelfRelWrapNode wn = { g_srwn_vtbl, 1, (IUnknown *)attr, (IUnknown *)root, 0, 0 };
            IXMLDOMAttribute *out = NULL;
            HRESULT hr = IXMLDOMElement_removeAttributeNode(root, (IXMLDOMAttribute *)&wn, &out);
            CHECK(hr == S_OK && wn.released && wn.rem_after_release >= 1 && out == (IXMLDOMAttribute *)&wn,
                  "H15L-16 removeAttributeNode NodeProbe self-pin: hr=%#lx rem=%lu", (unsigned long)hr, (unsigned long)wn.rem_after_release);
            REL(out);
        }
        REL(attr);
    }
    /* (o) MsxCollDispExTearOff::Invoke (VT_DISPATCH index releases NodeList) */
    {
        IXMLDOMDocument2 *d = make_doc(L"<r><a/></r>");
        IXMLDOMNodeList *nl = NULL;
        IDispatch *dex = NULL;
        if (d) {
            BSTR q = SysAllocString(L"//a");
            IXMLDOMDocument2_selectNodes(d, q, &nl);
            SysFreeString(q);
            if (nl) IXMLDOMNodeList_QueryInterface(nl, &IID_IDispatchEx_T, (void **)&dex);
            REL(nl);
            REL(d);
        }
        if (dex) {
            SelfRelDisp disp = { { &g_srd_vtbl }, 1, (IUnknown *)dex, NULL, 0, 0, L"0", 0, 0 };
            VARIANT arg, res;
            VariantInit(&arg); VariantInit(&res);
            arg.vt = VT_DISPATCH; arg.pdispVal = &disp.iface;
            DISPPARAMS dp = { &arg, NULL, 1, 0 };
            HRESULT hr = IDispatch_Invoke(dex, DISPID_VALUE, &IID_NULL, 0, DISPATCH_METHOD | DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
            CHECK(hr == S_OK && disp.released && disp.rem_after_release >= 1 && res.vt == VT_DISPATCH && res.pdispVal != NULL,
                  "H15L-16 MsxCollDispExTearOff::Invoke self-pin: hr=%#lx rem=%lu vt=%u",
                  (unsigned long)hr, (unsigned long)disp.rem_after_release, (unsigned)res.vt);
            VariantClear(&res);
        }
    }
    /* (p) PersistMonikerTearOff::SaveCompleted (moniker AddRef releases Document) */
    {
        IXMLDOMDocument2 *d = make_doc(L"<r/>");
        IUnknown *pm = NULL;
        if (d) {
            IXMLDOMDocument2_QueryInterface(d, &IID_IPersistMoniker_T, (void **)&pm);
            REL(d);
        }
        if (pm) {
            typedef HRESULT (STDMETHODCALLTYPE *save_completed_fn)(IUnknown *, IUnknown *, IUnknown *);
            SelfRelDisp mk = { { &g_srd_vtbl }, 1, pm, NULL, 0, 0, NULL, 0, 1 };
            HRESULT hr = ((save_completed_fn)SLOT(pm, 7))(pm, (IUnknown *)&mk.iface, NULL);
            CHECK(hr == S_OK && mk.released,
                  "H15L-16 SaveCompleted survived Document release: hr=%#lx", (unsigned long)hr);
        }
    }
}

/* =====================================================================
 * 5. H15L-28: SEH unwind leaks in GetCurMoniker, SchemaCache::add, DocStream::CopyTo
 * ===================================================================== */
typedef struct ThrowUnk {
    void **lpVtbl;
    LONG refs;
    int raise_on_addref;
    int raise_on_qi;
} ThrowUnk;

static HRESULT STDMETHODCALLTYPE tu_qi(IUnknown *s, REFIID iid, void **out)
{
    ThrowUnk *u = (ThrowUnk *)s;
    if (u->raise_on_qi) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { InterlockedIncrement(&u->refs); *out = s; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tu_ar(IUnknown *s)
{
    ThrowUnk *u = (ThrowUnk *)s;
    if (u->raise_on_addref) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&u->refs);
}
static ULONG STDMETHODCALLTYPE tu_rel(IUnknown *s)
{
    return (ULONG)InterlockedDecrement(&((ThrowUnk *)s)->refs);
}
static void *g_tu_vtbl[3] = { (void *)tu_qi, (void *)tu_ar, (void *)tu_rel };

static void test_h15l_28_msxml_seh_leaks(void)
{
    /* (a) PersistMoniker::GetCurMoniker SEH in mk->AddRef must not leak SiteBox */
    {
        IXMLDOMDocument2 *d = make_doc(L"<r/>");
        IUnknown *pm = NULL;
        if (d) IXMLDOMDocument2_QueryInterface(d, &IID_IPersistMoniker_T, (void **)&pm);
        CHECK(pm != NULL, "H15L-28 QI IPersistMoniker");
        if (pm) {
            ThrowUnk mk = { g_tu_vtbl, 1, 0, 0 };
            /* IPersistMoniker: 0..2 IUnknown, 3 GetClassID, 4 IsDirty, 5 Load, 6 Save, 7 SaveCompleted, 8 GetCurMoniker */
            typedef HRESULT (WINAPI *pSaveCompleted)(IUnknown *, IUnknown *, IUnknown *);
            typedef HRESULT (WINAPI *pGetCurMoniker)(IUnknown *, IUnknown **);
            ((pSaveCompleted)SLOT(pm, 7))(pm, (IUnknown *)&mk, NULL);
            mk.raise_on_addref = 1;
            IUnknown *out_mk = NULL;
            g_veh_code = 0;
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                ((pGetCurMoniker)SLOT(pm, 8))(pm, &out_mk);
                g_veh_armed = 0;
            }
            CHECK(g_veh_code == TEST_SEH_CODE, "H15L-28 GetCurMoniker SEH caught");
            REL(pm);
            REL(d);
            CHECK(mk.refs == 1, "H15L-28 GetCurMoniker no SiteBox/moniker leak: refs=%ld", (long)mk.refs);
        }
        REL(d);
    }
    /* (b) SchemaCache::add SEH in QI must not leak VARIANT v */
    {
        IXMLDOMSchemaCollection2 *sc = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_XMLSchemaCache60_T, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMSchemaColl2_T, (void **)&sc);
        CHECK(hr == S_OK && sc != NULL, "H15L-28 XMLSchemaCache60 created");
        if (sc) {
            ThrowUnk unk = { g_tu_vtbl, 1, 0, 1 };
            VARIANT v; VariantInit(&v); v.vt = VT_UNKNOWN; v.punkVal = (IUnknown *)&unk;
            BSTR ns = SysAllocString(L"urn:test");
            g_veh_code = 0;
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                IXMLDOMSchemaCollection2_add(sc, ns, v);
                g_veh_armed = 0;
            }
            SysFreeString(ns);
            CHECK(g_veh_code == TEST_SEH_CODE, "H15L-28 SchemaCache::add SEH caught");
            CHECK(unk.refs == 1, "H15L-28 SchemaCache::add no VARIANT ref leak: refs=%ld", (long)unk.refs);
            REL(sc);
        }
    }
    /* (c) DocStream::CopyTo SEH in pstm->Write must not leak DocStream ref */
    {
        IXMLDOMDocument2 *d = make_doc(L"<r>hello</r>");
        IStream *ds = NULL;
        if (d) IXMLDOMDocument2_QueryInterface(d, &IID_IStream, (void **)&ds);
        CHECK(ds != NULL, "H15L-28 QI DocStream");
        if (ds) {
            ULONG rc0 = get_refcount(ds);
            SelfRelStream dst = { { &g_sr_stm_vtbl }, 1, NULL, NULL, 0, 0, NULL, 0, 0, 0, 1 };
            ULARGE_INTEGER cb, rd, wr;
            cb.QuadPart = 1024;
            g_veh_code = 0;
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                IStream_CopyTo(ds, &dst.iface, cb, &rd, &wr);
                g_veh_armed = 0;
            }
            ULONG rc1 = get_refcount(ds);
            CHECK(g_veh_code == TEST_SEH_CODE, "H15L-28 DocStream::CopyTo SEH caught");
            CHECK(rc1 == rc0, "H15L-28 DocStream::CopyTo no DocStream ref leak: %lu vs %lu",
                  (unsigned long)rc0, (unsigned long)rc1);
            REL(ds);
        }
        REL(d);
    }
}

/* =====================================================================
 * 6. H15L-30: Unprobed SAFEARRAY derefs + DocStream::Write cap
 * ===================================================================== */
static void test_h15l_30_msxml_parray_write_cap(void)
{
    IXMLDOMDocument2 *d = make_doc(L"<r xmlns:dt='urn:schemas-microsoft-com:datatypes' dt:dt='bin.base64'/>");
    CHECK(d != NULL, "H15L-30 doc created");
    if (!d) return;

    /* (a) Document::load with unprobed BAD_PTR SAFEARRAY */
    {
        VARIANT v; VariantInit(&v);
        v.vt = VT_ARRAY | VT_UI1;
        v.parray = (SAFEARRAY *)BAD_PTR;
        VARIANT_BOOL ok = VARIANT_TRUE;
        g_veh_code = 0;
        HRESULT hr = E_UNEXPECTED;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            hr = IXMLDOMDocument2_load(d, v, &ok);
            g_veh_armed = 0;
        }
        CHECK(g_veh_code == 0 && hr == E_INVALIDARG,
              "H15L-30 Document::load BAD_PTR SAFEARRAY: av=%#lx hr=%#lx", (unsigned long)g_veh_code, (unsigned long)hr);
    }
    /* (b) Document::load with SAFEARRAY having bad pvData */
    {
        SAFEARRAY sa;
        memset(&sa, 0, sizeof sa);
        sa.cDims = 1; sa.cbElements = 1; sa.pvData = BAD_PTR; sa.rgsabound[0].cElements = 32;
        VARIANT v; VariantInit(&v);
        v.vt = VT_ARRAY | VT_UI1;
        v.parray = &sa;
        VARIANT_BOOL ok = VARIANT_TRUE;
        g_veh_code = 0;
        HRESULT hr = E_UNEXPECTED;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            hr = IXMLDOMDocument2_load(d, v, &ok);
            g_veh_armed = 0;
        }
        CHECK(g_veh_code == 0 && hr == E_INVALIDARG,
              "H15L-30 Document::load bad pvData SAFEARRAY: av=%#lx hr=%#lx", (unsigned long)g_veh_code, (unsigned long)hr);
    }
    /* (c) Node::put_nodeTypedValue with unprobed BAD_PTR SAFEARRAY & bad pvData */
    {
        IXMLDOMElement *el = NULL;
        IXMLDOMDocument2_get_documentElement(d, &el);
        if (el) {
            VARIANT v; VariantInit(&v);
            v.vt = VT_ARRAY | VT_UI1;
            v.parray = (SAFEARRAY *)BAD_PTR;
            g_veh_code = 0;
            HRESULT hr = E_UNEXPECTED;
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                hr = IXMLDOMElement_put_nodeTypedValue(el, v);
                g_veh_armed = 0;
            }
            CHECK(g_veh_code == 0 && hr == E_INVALIDARG,
                  "H15L-30 put_nodeTypedValue BAD_PTR SAFEARRAY: av=%#lx hr=%#lx", (unsigned long)g_veh_code, (unsigned long)hr);

            SAFEARRAY sa;
            memset(&sa, 0, sizeof sa);
            sa.cDims = 1; sa.cbElements = 1; sa.pvData = BAD_PTR; sa.rgsabound[0].cElements = 32;
            v.parray = &sa;
            g_veh_code = 0;
            hr = E_UNEXPECTED;
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                hr = IXMLDOMElement_put_nodeTypedValue(el, v);
                g_veh_armed = 0;
            }
            CHECK(g_veh_code == 0 && hr == E_INVALIDARG,
                  "H15L-30 put_nodeTypedValue bad pvData SAFEARRAY: av=%#lx hr=%#lx", (unsigned long)g_veh_code, (unsigned long)hr);
            REL(el);
        }
    }
    /* (d) DocStream::Write uncapped >128 MiB succeeds cleanly (SIB-ALIM-17) + BAD_PTR -> E_POINTER */
    {
        IStream *ds = NULL;
        IXMLDOMDocument2_QueryInterface(d, &IID_IStream, (void **)&ds);
        const ULONG BIG = 128u << 20;
        BYTE *buf = (BYTE *)VirtualAlloc(NULL, BIG, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ds != NULL && buf != NULL, "H15L-30 DocStream + 128MiB buf");
        if (ds && buf) {
            const char *hdr = "<ok/>";
            ULONG wr = 0;
            HRESULT hr1 = IStream_Write(ds, hdr, (ULONG)strlen(hdr), &wr);
            CHECK(hr1 == S_OK && wr == strlen(hdr), "H15L-30 DocStream small write ok: hr=%#lx wr=%lu",
                  (unsigned long)hr1, (unsigned long)wr);
            wr = 0;
            HRESULT hr_bad = IStream_Write(ds, BAD_PTR, 16, &wr);
            CHECK(hr_bad == E_POINTER && wr == 0, "H15L-30 DocStream::Write BAD_PTR -> E_POINTER: hr=%#lx",
                  (unsigned long)hr_bad);
            wr = 0;
            HRESULT hr2 = IStream_Write(ds, buf, BIG, &wr);
            CHECK(hr2 == S_OK && wr == BIG, "H15L-30 DocStream::Write >128MiB uncapped ok: hr=%#lx wr=%lu",
                  (unsigned long)hr2, (unsigned long)wr);
        }
        if (buf) VirtualFree(buf, 0, MEM_RELEASE);
        REL(ds);
    }
    REL(d);
}

/* =====================================================================
 * 7. H15C-21: dshow_base PassThruPosition put_CurrentPosition / put_StopTime NaN/Inf/overflow
 * ===================================================================== */
static void test_h15c_21_dshow_passthru_reftime(void)
{
    IUnknown *flt = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_SampleGrabber_T, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_T, (void **)&flt);
    CHECK(hr == S_OK && flt != NULL, "H15C-21 CoCreateInstance SampleGrabber hr=%#lx", (unsigned long)hr);
    if (!flt) return;
    /* IBaseFilter::FindPin is slot 11 (IUnknown 0..2, IPersist 3, IMediaFilter 4..9, EnumPins 10, FindPin 11) */
    typedef HRESULT (WINAPI *pFindPin)(IUnknown *, LPCWSTR, IUnknown **);
    IUnknown *pin = NULL;
    hr = ((pFindPin)SLOT(flt, 11))(flt, L"Out", &pin);
    IMediaPosition *mp = NULL;
    if (SUCCEEDED(hr) && pin) hr = IUnknown_QueryInterface(pin, &IID_IMediaPosition_T, (void **)&mp);
    CHECK(hr == S_OK && mp != NULL, "H15C-21 SampleGrabber Out IMediaPosition hr=%#lx", (unsigned long)hr);
    if (mp) {
        double bad_vals[] = { (double)NAN, (double)INFINITY, -(double)INFINITY, 1e20, -1e20, 9.3e11 };
        for (size_t i = 0; i < sizeof(bad_vals) / sizeof(bad_vals[0]); i++) {
            HRESULT h1 = IMediaPosition_put_CurrentPosition(mp, bad_vals[i]);
            HRESULT h2 = IMediaPosition_put_StopTime(mp, bad_vals[i]);
            CHECK(h1 == E_INVALIDARG, "H15C-21 put_CurrentPosition[%u] -> E_INVALIDARG, got=%#lx", (unsigned)i, (unsigned long)h1);
            CHECK(h2 == E_INVALIDARG, "H15C-21 put_StopTime[%u] -> E_INVALIDARG, got=%#lx", (unsigned)i, (unsigned long)h2);
        }
        REL(mp);
    }
    REL(pin);
    REL(flt);
}

int main(void)
{
    g_veh_tid = GetCurrentThreadId();
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_sib_h15p6_16_d2d_nx_vtable();
    test_h15l_2_xsl_cond_suspend();
    test_h15l_11_node_addref_appcall();
    test_h15l_16_msxml_selfpin();
    test_h15l_28_msxml_seh_leaks();
    test_h15l_30_msxml_parray_write_cap();
    test_h15c_21_dshow_passthru_reftime();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail == 0 && g_pass > 0) {
        printf("TEST_T3_D2DP_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_T3_D2DP_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
