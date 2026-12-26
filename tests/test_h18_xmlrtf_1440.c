/*
 * Regression tests for Bug Hunt 18 Slice 6 (H18F-12 msxml.cpp .rodata/host-heap IIDs
 * and H18F-14 artificial cap removals across richedit, richedit_rtf, mshtml_style,
 * mshtml_location, shelllink, winspool_ext).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <olectl.h>
#include <ocidl.h>
#include <servprov.h>
#include <shobjidl.h>
#include <shlobj.h>
#include <winspool.h>
#include <richedit.h>
#include <mshtml.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- Stack-range check for guest-visible GUIDs (works on both x64 and i386!) ---- */
static int ptr_on_current_stack(const void *p)
{
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    uintptr_t a = (uintptr_t)p;
    uintptr_t lo = (uintptr_t)tib->StackLimit;
    uintptr_t hi = (uintptr_t)tib->StackBase;
    if (a < lo || a >= hi) return 0;
#ifndef _WIN64
    if (a >= 0x80000000u) return 0;
#endif
    return 1;
}

/* ==================================================================
 * 1. H18F-12: msxml.cpp .rodata / host-heap GUIDs passed to guest COM
 * ================================================================== */
static const GUID MY_CLSID_DOMDocument60 =
    { 0x88d96a05, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID MY_CLSID_FreeThreadedDOMDocument60 =
    { 0x88d96a06, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID MY_CLSID_XSLTemplate60 =
    { 0x88d96a08, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID MY_IID_IXMLDOMNode =
    { 0x2933bf80, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };
static const GUID MY_IID_IXMLDOMDocument =
    { 0x2933bf81, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };
static const GUID MY_IID_IXMLDOMNamedNodeMap =
    { 0x2933bf83, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };
static const GUID MY_IID_IXMLDOMElement =
    { 0x2933bf86, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };
static const GUID MY_IID_IXSLTemplate =
    { 0x2933bf93, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };
static const GUID MY_IID_IXSLProcessor =
    { 0x2933bf92, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };
static const GUID MY_IID_IPersistStreamInit =
    { 0x7fd52380, 0x4e07, 0x101b, { 0xae, 0x2d, 0x08, 0x00, 0x2b, 0x2e, 0xc7, 0x13 } };
static const GUID MY_IID_IPersistMoniker =
    { 0x79eac9c9, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } };

/* Minimal IXMLDOMDocument / IXSLTemplate / IXSLProcessor vtable wrappers */
typedef struct MyXmlDocVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *GetTypeInfoCount)(void *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (STDMETHODCALLTYPE *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (STDMETHODCALLTYPE *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    /* IXMLDOMNode: 7..42 (36 methods) */
    void *node_pad[35]; /* 7..41 */
    HRESULT (STDMETHODCALLTYPE *transformNodeToObject)(void *, void *xsl, VARIANT out); /* 42 */
    /* IXMLDOMDocument: 43..75 */
    void *doc_pad0[2]; /* 43..44 */
    HRESULT (STDMETHODCALLTYPE *get_documentElement)(void *, void **elem); /* 45 */
    void *doc_pad1[12]; /* 46..57 */
    HRESULT (STDMETHODCALLTYPE *load)(void *, VARIANT src, VARIANT_BOOL *ok); /* 58 */
    void *doc_pad2[6]; /* 59..64 */
    HRESULT (STDMETHODCALLTYPE *loadXML)(void *, BSTR xml, VARIANT_BOOL *ok); /* 65 */
    HRESULT (STDMETHODCALLTYPE *save)(void *, VARIANT dst); /* 66 */
    void *doc_pad3[6]; /* 67..72 */
    HRESULT (STDMETHODCALLTYPE *put_onreadystatechange)(void *, VARIANT cb); /* 73 */
} MyXmlDocVtbl;
typedef struct MyXmlDoc { const MyXmlDocVtbl *vtbl; } MyXmlDoc;

typedef struct MyXmlNodeVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    void *disp_pad[4]; /* 3..6 */
    void *node_pad0[10]; /* 7..16 */
    HRESULT (STDMETHODCALLTYPE *get_attributes)(void *, void **map); /* 17 */
} MyXmlNodeVtbl;
typedef struct MyXmlNode { const MyXmlNodeVtbl *vtbl; } MyXmlNode;

typedef struct MyNamedNodeMapVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    void *disp_pad[4]; /* 3..6 */
    void *getNamedItem; /* 7 */
    HRESULT (STDMETHODCALLTYPE *setNamedItem)(void *, void *node, void **out); /* 8 */
} MyNamedNodeMapVtbl;
typedef struct MyNamedNodeMap { const MyNamedNodeMapVtbl *vtbl; } MyNamedNodeMap;

typedef struct MyXslTplVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    void *disp_pad[4]; /* 3..6 */
    HRESULT (STDMETHODCALLTYPE *putref_stylesheet)(void *, void *node); /* 7 */
    HRESULT (STDMETHODCALLTYPE *get_stylesheet)(void *, void **node); /* 8 */
    HRESULT (STDMETHODCALLTYPE *createProcessor)(void *, void **proc); /* 9 */
} MyXslTplVtbl;
typedef struct MyXslTpl { const MyXslTplVtbl *vtbl; } MyXslTpl;

typedef struct MyXslProcVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    void *disp_pad[4]; /* 3..6 */
    HRESULT (STDMETHODCALLTYPE *put_input)(void *, VARIANT v); /* 7 */
    HRESULT (STDMETHODCALLTYPE *get_input)(void *, VARIANT *v); /* 8 */
    void *pad[4]; /* 9..12 */
    HRESULT (STDMETHODCALLTYPE *put_output)(void *, VARIANT v); /* 13 */
    HRESULT (STDMETHODCALLTYPE *get_output)(void *, VARIANT *v); /* 14 */
    HRESULT (STDMETHODCALLTYPE *transform)(void *, VARIANT_BOOL *ok); /* 15 */
} MyXslProcVtbl;
typedef struct MyXslProc { const MyXslProcVtbl *vtbl; } MyXslProc;

/* Custom guest COM probe object: implements IStream, IServiceProvider, IDispatch, IMoniker
 * and verifies EVERY incoming REFIID / REFGUID is on the guest stack (never .rodata/host heap). */
typedef struct ProbeObj {
    void **vtbl;
    LONG refs;
    int qi_calls;
    int qi_bad;
    int qs_calls;
    int qs_bad;
    int bts_calls;
    int bts_bad;
    int inv_calls;
    int inv_bad;
    const char *xml_data;
    ULONG xml_len;
    ULONG xml_pos;
    int allow_stream;
    int allow_sp;
    int allow_disp;
} ProbeObj;

static HRESULT STDMETHODCALLTYPE probe_qi(void *iface, REFIID riid, void **out)
{
    ProbeObj *o = (ProbeObj *)iface;
    o->qi_calls++;
    if (!ptr_on_current_stack(riid)) o->qi_bad++;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        o->refs++; *out = iface; return S_OK;
    }
    if (o->allow_stream && (IsEqualGUID(riid, &IID_IStream) || IsEqualGUID(riid, &IID_ISequentialStream))) {
        o->refs++; *out = iface; return S_OK;
    }
    if (o->allow_sp && IsEqualGUID(riid, &IID_IServiceProvider)) {
        o->refs++; *out = iface; return S_OK;
    }
    if (o->allow_disp && IsEqualGUID(riid, &IID_IDispatch)) {
        o->refs++; *out = iface; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE probe_addref(void *iface) { return (ULONG)InterlockedIncrement(&((ProbeObj *)iface)->refs); }
static ULONG STDMETHODCALLTYPE probe_release(void *iface) { return (ULONG)InterlockedDecrement(&((ProbeObj *)iface)->refs); }

/* IStream slots (3..13) */
static HRESULT STDMETHODCALLTYPE pstm_read(void *iface, void *pv, ULONG cb, ULONG *pcbRead)
{
    ProbeObj *o = (ProbeObj *)iface;
    ULONG rem = o->xml_pos < o->xml_len ? o->xml_len - o->xml_pos : 0;
    ULONG take = cb < rem ? cb : rem;
    if (take && pv) memcpy(pv, o->xml_data + o->xml_pos, take);
    o->xml_pos += take;
    if (pcbRead) *pcbRead = take;
    return take < cb ? S_FALSE : S_OK;
}
static HRESULT STDMETHODCALLTYPE pstm_write(void *iface, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    (void)iface; (void)pv;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE pstm_seek(void *iface, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newPos)
{
    ProbeObj *o = (ProbeObj *)iface;
    int64_t np = 0;
    if (origin == STREAM_SEEK_SET) np = move.QuadPart;
    else if (origin == STREAM_SEEK_CUR) np = (int64_t)o->xml_pos + move.QuadPart;
    else if (origin == STREAM_SEEK_END) np = (int64_t)o->xml_len + move.QuadPart;
    if (np < 0) np = 0;
    if ((uint64_t)np > o->xml_len) np = o->xml_len;
    o->xml_pos = (ULONG)np;
    if (newPos) newPos->QuadPart = (ULONGLONG)np;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE pstm_notimpl_1(void *iface, ULARGE_INTEGER a) { (void)iface; (void)a; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE pstm_copyto(void *iface, void *a, ULARGE_INTEGER b, ULARGE_INTEGER *c, ULARGE_INTEGER *d) { (void)iface; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE pstm_commit(void *iface, DWORD a) { (void)iface; (void)a; return S_OK; }
static HRESULT STDMETHODCALLTYPE pstm_revert(void *iface) { (void)iface; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE pstm_lock(void *iface, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)iface; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE pstm_stat(void *iface, STATSTG *st, DWORD flags)
{
    ProbeObj *o = (ProbeObj *)iface;
    (void)flags;
    if (st) { memset(st, 0, sizeof(*st)); st->type = STGTY_STREAM; st->cbSize.QuadPart = o->xml_len; }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE pstm_clone(void *iface, void **pp) { (void)iface; if (pp) *pp = NULL; return E_NOTIMPL; }

static void *g_pstm_vtbl[14] = {
    (void *)probe_qi, (void *)probe_addref, (void *)probe_release,
    (void *)pstm_read, (void *)pstm_write, (void *)pstm_seek,
    (void *)pstm_notimpl_1, (void *)pstm_copyto, (void *)pstm_commit,
    (void *)pstm_revert, (void *)pstm_lock, (void *)pstm_lock,
    (void *)pstm_stat, (void *)pstm_clone
};

/* IServiceProvider vtable (slot 3 = QueryService) */
static HRESULT STDMETHODCALLTYPE psp_qs(void *iface, REFGUID sid, REFIID riid, void **out)
{
    ProbeObj *o = (ProbeObj *)iface;
    o->qs_calls++;
    if (!ptr_on_current_stack(sid) || !ptr_on_current_stack(riid)) o->qs_bad++;
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static void *g_psp_vtbl[4] = {
    (void *)probe_qi, (void *)probe_addref, (void *)probe_release, (void *)psp_qs
};

/* IDispatch vtable (slots 3..6) */
static HRESULT STDMETHODCALLTYPE pdisp_gtic(void *iface, UINT *p) { (void)iface; if (p) *p = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE pdisp_gti(void *iface, UINT i, LCID l, ITypeInfo **t) { (void)iface; (void)i; (void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE pdisp_gidon(void *iface, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *ids) { (void)iface; (void)r; (void)n; (void)c; (void)l; (void)ids; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE pdisp_inv(void *iface, DISPID id, REFIID riid, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    ProbeObj *o = (ProbeObj *)iface;
    (void)id; (void)l; (void)f; (void)dp; (void)res; (void)ei; (void)ae;
    o->inv_calls++;
    if (!ptr_on_current_stack(riid)) o->inv_bad++;
    return S_OK;
}
static void *g_pdisp_vtbl[7] = {
    (void *)probe_qi, (void *)probe_addref, (void *)probe_release,
    (void *)pdisp_gtic, (void *)pdisp_gti, (void *)pdisp_gidon, (void *)pdisp_inv
};

/* IMoniker vtable (slot 9 = BindToStorage) */
static HRESULT STDMETHODCALLTYPE pmk_stub(void *iface) { (void)iface; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE pmk_bts(void *iface, void *pbc, void *pmkLeft, REFIID riid, void **out)
{
    ProbeObj *o = (ProbeObj *)iface;
    (void)pbc; (void)pmkLeft;
    o->bts_calls++;
    if (!ptr_on_current_stack(riid)) o->bts_bad++;
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static void *g_pmk_vtbl[10] = {
    (void *)probe_qi, (void *)probe_addref, (void *)probe_release,
    (void *)pmk_stub, (void *)pmk_stub, (void *)pmk_stub,
    (void *)pmk_stub, (void *)pmk_stub, (void *)pmk_stub,
    (void *)pmk_bts
};

static void test_msxml_rodata_iids(void)
{
    MyXmlDoc *doc = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER,
                                  &MY_IID_IXMLDOMDocument, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance DOMDocument60 hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    /* 1a. Document::load(stream) + tt_msxml_read_stream */
    ProbeObj stm = { g_pstm_vtbl, 1, 0, 0, 0, 0, 0, 0, 0, 0, "<root/>", 7, 0, 1, 0, 0 };
    VARIANT v;
    VariantInit(&v);
    v.vt = VT_UNKNOWN;
    v.punkVal = (IUnknown *)&stm;
    VARIANT_BOOL ok = VARIANT_FALSE;
    hr = doc->vtbl->load(doc, v, &ok);
    CHECK(hr == S_OK && ok == VARIANT_TRUE, "msxml load(stream) hr=0x%08lx ok=%d", (unsigned long)hr, (int)ok);
    CHECK(stm.qi_calls >= 2 && stm.qi_bad == 0, "msxml load(stream) qi_calls=%d qi_bad=%d", stm.qi_calls, stm.qi_bad);

    /* 1b. Document::save(stream) */
    stm.qi_calls = 0; stm.qi_bad = 0;
    hr = doc->vtbl->save(doc, v);
    CHECK(hr == S_OK, "msxml save(stream) hr=0x%08lx", (unsigned long)hr);
    CHECK(stm.qi_calls >= 1 && stm.qi_bad == 0, "msxml save(stream) qi_calls=%d qi_bad=%d", stm.qi_calls, stm.qi_bad);

    /* 1c. IPersistStreamInit::Save(stream) */
    IPersistStreamInit *psi = NULL;
    hr = doc->vtbl->QueryInterface(doc, &MY_IID_IPersistStreamInit, (void **)&psi);
    CHECK(SUCCEEDED(hr) && psi, "QI IPersistStreamInit hr=0x%08lx", (unsigned long)hr);
    if (psi) {
        stm.qi_calls = 0; stm.qi_bad = 0;
        hr = IPersistStreamInit_Save(psi, (IStream *)&stm, FALSE);
        CHECK(hr == S_OK, "msxml PSI::Save hr=0x%08lx", (unsigned long)hr);
        CHECK(stm.qi_calls >= 1 && stm.qi_bad == 0, "msxml PSI::Save qi_calls=%d qi_bad=%d", stm.qi_calls, stm.qi_bad);
        IPersistStreamInit_Release(psi);
    }

    /* 1d. IObjectWithSite::SetSite (probes IID_Document, IHTMLDocument2, IOleClientSite, IServiceProvider + QueryService) */
    IObjectWithSite *ows = NULL;
    hr = doc->vtbl->QueryInterface(doc, &IID_IObjectWithSite, (void **)&ows);
    CHECK(SUCCEEDED(hr) && ows, "QI IObjectWithSite hr=0x%08lx", (unsigned long)hr);
    if (ows) {
        ProbeObj site = { g_psp_vtbl, 1, 0, 0, 0, 0, 0, 0, 0, 0, NULL, 0, 0, 0, 1, 0 };
        hr = IObjectWithSite_SetSite(ows, (IUnknown *)&site);
        CHECK(hr == S_OK, "msxml SetSite hr=0x%08lx", (unsigned long)hr);
        CHECK(site.qi_calls >= 4 && site.qi_bad == 0, "msxml SetSite qi_calls=%d qi_bad=%d", site.qi_calls, site.qi_bad);
        CHECK(site.qs_calls >= 2 && site.qs_bad == 0, "msxml SetSite qs_calls=%d qs_bad=%d", site.qs_calls, site.qs_bad);
        IObjectWithSite_SetSite(ows, NULL);
        IObjectWithSite_Release(ows);
    }

    /* 1e. IConnectionPoint::Advise (previously passed host-heap ConnPoint::iid!) */
    IConnectionPointContainer *cpc = NULL;
    hr = doc->vtbl->QueryInterface(doc, &IID_IConnectionPointContainer, (void **)&cpc);
    CHECK(SUCCEEDED(hr) && cpc, "QI ICPC hr=0x%08lx", (unsigned long)hr);
    if (cpc) {
        IConnectionPoint *cp = NULL;
        hr = IConnectionPointContainer_FindConnectionPoint(cpc, &IID_IDispatch, &cp);
        CHECK(SUCCEEDED(hr) && cp, "FindConnectionPoint hr=0x%08lx", (unsigned long)hr);
        if (cp) {
            ProbeObj sink = { g_pdisp_vtbl, 1, 0, 0, 0, 0, 0, 0, 0, 0, NULL, 0, 0, 0, 0, 1 };
            DWORD cookie = 0;
            hr = IConnectionPoint_Advise(cp, (IUnknown *)&sink, &cookie);
            CHECK(hr == S_OK && cookie != 0, "msxml CP::Advise hr=0x%08lx", (unsigned long)hr);
            CHECK(sink.qi_calls >= 1 && sink.qi_bad == 0, "msxml CP::Advise qi_calls=%d qi_bad=%d", sink.qi_calls, sink.qi_bad);
            if (SUCCEEDED(hr)) IConnectionPoint_Unadvise(cp, cookie);
            IConnectionPoint_Release(cp);
        }
        IConnectionPointContainer_Release(cpc);
    }

    /* 1f. put_onreadystatechange (set_event_cb QI IID_IDispatch) */
    {
        ProbeObj disp = { g_pdisp_vtbl, 1, 0, 0, 0, 0, 0, 0, 0, 0, NULL, 0, 0, 0, 0, 1 };
        VARIANT dv;
        VariantInit(&dv);
        dv.vt = VT_UNKNOWN;
        dv.punkVal = (IUnknown *)&disp;
        hr = doc->vtbl->put_onreadystatechange(doc, dv);
        CHECK(hr == S_OK, "msxml put_onreadystatechange hr=0x%08lx", (unsigned long)hr);
        CHECK(disp.qi_calls >= 1 && disp.qi_bad == 0, "msxml set_event_cb qi_calls=%d qi_bad=%d", disp.qi_calls, disp.qi_bad);
        dv.punkVal = NULL;
        doc->vtbl->put_onreadystatechange(doc, dv);
    }

    /* 1g. IPersistMoniker::Load (BindToStorage IID_IStream) */
    {
        typedef struct MyPMVtbl {
            HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
            ULONG (STDMETHODCALLTYPE *AddRef)(void *);
            ULONG (STDMETHODCALLTYPE *Release)(void *);
            HRESULT (STDMETHODCALLTYPE *GetClassID)(void *, CLSID *);
            HRESULT (STDMETHODCALLTYPE *IsDirty)(void *);
            HRESULT (STDMETHODCALLTYPE *Load)(void *, BOOL, IUnknown *, IUnknown *, DWORD);
        } MyPMVtbl;
        struct { const MyPMVtbl *vtbl; } *pm = NULL;
        hr = doc->vtbl->QueryInterface(doc, &MY_IID_IPersistMoniker, (void **)&pm);
        CHECK(SUCCEEDED(hr) && pm, "QI IPersistMoniker hr=0x%08lx", (unsigned long)hr);
        if (pm) {
            ProbeObj mk = { g_pmk_vtbl, 1, 0, 0, 0, 0, 0, 0, 0, 0, NULL, 0, 0, 0, 0, 0 };
            (void)pm->vtbl->Load(pm, FALSE, (IUnknown *)&mk, NULL, 0);
            CHECK(mk.bts_calls == 1 && mk.bts_bad == 0, "msxml PersistMoniker::Load bts_calls=%d bts_bad=%d", mk.bts_calls, mk.bts_bad);
            pm->vtbl->Release(pm);
        }
    }

    /* 1h. ITypeInfo::Invoke (msxml TypeInfo::Invoke passes GUID_NULL_ to guest IDispatch::Invoke) */
    {
        ITypeInfo *ti = NULL;
        hr = doc->vtbl->GetTypeInfo(doc, 0, 0, &ti);
        CHECK(SUCCEEDED(hr) && ti, "msxml GetTypeInfo hr=0x%08lx", (unsigned long)hr);
        if (ti) {
            ProbeObj disp = { g_pdisp_vtbl, 1, 0, 0, 0, 0, 0, 0, 0, 0, NULL, 0, 0, 0, 0, 1 };
            DISPPARAMS dp = { NULL, NULL, 0, 0 };
            hr = ITypeInfo_Invoke(ti, &disp, 0, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
            CHECK(hr == S_OK, "msxml TypeInfo::Invoke hr=0x%08lx", (unsigned long)hr);
            CHECK(disp.inv_calls == 1 && disp.inv_bad == 0, "msxml TypeInfo::Invoke inv_calls=%d inv_bad=%d", disp.inv_calls, disp.inv_bad);
            ITypeInfo_Release(ti);
        }
    }

    /* 1i. NamedNodeMap::setNamedItem (QI IID_Attribute) */
    {
        MyXmlNode *elem = NULL;
        hr = doc->vtbl->get_documentElement(doc, (void **)&elem);
        CHECK(SUCCEEDED(hr) && elem, "get_documentElement hr=0x%08lx", (unsigned long)hr);
        if (elem) {
            MyNamedNodeMap *attrs = NULL;
            hr = elem->vtbl->get_attributes(elem, (void **)&attrs);
            CHECK(SUCCEEDED(hr) && attrs, "get_attributes hr=0x%08lx", (unsigned long)hr);
            if (attrs) {
                ProbeObj fake_attr = { g_pstm_vtbl, 1, 0, 0, 0, 0, 0, 0, 0, 0, NULL, 0, 0, 0, 0, 0 };
                void *old_attr = NULL;
                (void)attrs->vtbl->setNamedItem(attrs, &fake_attr, &old_attr);
                CHECK(fake_attr.qi_calls >= 1 && fake_attr.qi_bad == 0,
                      "msxml setNamedItem qi_calls=%d qi_bad=%d", fake_attr.qi_calls, fake_attr.qi_bad);
                attrs->vtbl->Release(attrs);
            }
            elem->vtbl->Release(elem);
        }
    }

    /* 1j. transformNodeToObject + IXSLProcessor (put_input, put_output, transform) */
    {
        MyXmlDoc *xsl = NULL;
        hr = CoCreateInstance(&MY_CLSID_FreeThreadedDOMDocument60, NULL, CLSCTX_INPROC_SERVER,
                              &MY_IID_IXMLDOMDocument, (void **)&xsl);
        if (SUCCEEDED(hr) && xsl) {
            BSTR xsl_s = SysAllocString(
                L"<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/Transform'>"
                L"<xsl:template match='/'><out/></xsl:template></xsl:stylesheet>");
            VARIANT_BOOL xok = VARIANT_FALSE;
            hr = xsl->vtbl->loadXML(xsl, xsl_s, &xok);
            SysFreeString(xsl_s);
            CHECK(hr == S_OK && xok == VARIANT_TRUE, "loadXML xsl hr=0x%08lx", (unsigned long)hr);

            ProbeObj out_stm = { g_pstm_vtbl, 1, 0, 0, 0, 0, 0, 0, 0, 0, NULL, 0, 0, 1, 0, 0 };
            VARIANT ov; VariantInit(&ov); ov.vt = VT_UNKNOWN; ov.punkVal = (IUnknown *)&out_stm;
            hr = doc->vtbl->transformNodeToObject(doc, xsl, ov);
            CHECK(hr == S_OK, "transformNodeToObject hr=0x%08lx", (unsigned long)hr);
            CHECK(out_stm.qi_calls >= 1 && out_stm.qi_bad == 0,
                  "msxml transformNodeToObject qi_calls=%d qi_bad=%d", out_stm.qi_calls, out_stm.qi_bad);

            MyXslTpl *tpl = NULL;
            hr = CoCreateInstance(&MY_CLSID_XSLTemplate60, NULL, CLSCTX_INPROC_SERVER,
                                  &MY_IID_IXSLTemplate, (void **)&tpl);
            if (SUCCEEDED(hr) && tpl) {
                hr = tpl->vtbl->putref_stylesheet(tpl, xsl);
                CHECK(hr == S_OK, "putref_stylesheet hr=0x%08lx", (unsigned long)hr);
                MyXslProc *proc = NULL;
                hr = tpl->vtbl->createProcessor(tpl, (void **)&proc);
                CHECK(SUCCEEDED(hr) && proc, "createProcessor hr=0x%08lx", (unsigned long)hr);
                if (proc) {
                    /* put_input with non-node guest COM -> probes IID_Node */
                    ProbeObj fake_in = { g_pstm_vtbl, 1, 0, 0, 0, 0, 0, 0, 0, 0, NULL, 0, 0, 0, 0, 0 };
                    VARIANT iv; VariantInit(&iv); iv.vt = VT_UNKNOWN; iv.punkVal = (IUnknown *)&fake_in;
                    (void)proc->vtbl->put_input(proc, iv);
                    CHECK(fake_in.qi_calls >= 1 && fake_in.qi_bad == 0,
                          "msxml XslProc::put_input qi_calls=%d qi_bad=%d", fake_in.qi_calls, fake_in.qi_bad);

                    /* put_input real doc + put_output stream + transform */
                    iv.punkVal = (IUnknown *)doc;
                    CHECK(proc->vtbl->put_input(proc, iv) == S_OK, "XslProc::put_input doc");
                    out_stm.qi_calls = 0; out_stm.qi_bad = 0;
                    CHECK(proc->vtbl->put_output(proc, ov) == S_OK, "XslProc::put_output stream");
                    CHECK(out_stm.qi_calls >= 1 && out_stm.qi_bad == 0,
                          "msxml XslProc::put_output qi_calls=%d qi_bad=%d", out_stm.qi_calls, out_stm.qi_bad);
                    out_stm.qi_calls = 0; out_stm.qi_bad = 0;
                    VARIANT_BOOL tok = VARIANT_FALSE;
                    CHECK(proc->vtbl->transform(proc, &tok) == S_OK && tok == VARIANT_TRUE, "XslProc::transform");
                    CHECK(out_stm.qi_calls >= 1 && out_stm.qi_bad == 0,
                          "msxml XslProc::transform qi_calls=%d qi_bad=%d", out_stm.qi_calls, out_stm.qi_bad);
                    proc->vtbl->Release(proc);
                }
                tpl->vtbl->Release(tpl);
            }
            xsl->vtbl->Release(xsl);
        }
    }

    doc->vtbl->Release(doc);
}

/* ==================================================================
 * 2. H18F-14: richedit.cpp (>64 MiB EM_STREAMIN) & richedit_rtf.cpp (kInternMax*)
 * ================================================================== */
struct RtfGenCtx {
    size_t pos;
    size_t total;
    size_t pad_len;
};
static const char kRtfPrefix[] = "{\\rtf1\\ansi{\\*\\h18skip ";
static const char kRtfSuffix[] = "}OK}";

static DWORD CALLBACK rtf_big_in_cb(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    struct RtfGenCtx *c = (struct RtfGenCtx *)cookie;
    size_t pfx_len = sizeof(kRtfPrefix) - 1;
    size_t sfx_len = sizeof(kRtfSuffix) - 1;
    if (c->pos >= c->total) { *pcb = 0; return 0; }
    size_t rem = c->total - c->pos;
    size_t take = (size_t)cb < rem ? (size_t)cb : rem;
    size_t out = 0;
    while (out < take) {
        size_t cur = c->pos + out;
        if (cur < pfx_len) {
            size_t n = pfx_len - cur;
            if (n > take - out) n = take - out;
            memcpy(buf + out, kRtfPrefix + cur, n);
            out += n;
        } else if (cur < pfx_len + c->pad_len) {
            size_t n = (pfx_len + c->pad_len) - cur;
            if (n > take - out) n = take - out;
            memset(buf + out, 'a', n);
            out += n;
        } else {
            size_t off = cur - (pfx_len + c->pad_len);
            size_t n = sfx_len - off;
            if (n > take - out) n = take - out;
            memcpy(buf + out, kRtfSuffix + off, n);
            out += n;
        }
    }
    c->pos += take;
    *pcb = (LONG)take;
    return 0;
}

struct BufStreamCtx {
    char *data;
    size_t len;
    size_t cap;
    size_t pos;
};
static DWORD CALLBACK mem_in_cb(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    struct BufStreamCtx *c = (struct BufStreamCtx *)cookie;
    if (c->pos >= c->len) { *pcb = 0; return 0; }
    size_t rem = c->len - c->pos;
    size_t take = (size_t)cb < rem ? (size_t)cb : rem;
    memcpy(buf, c->data + c->pos, take);
    c->pos += take;
    *pcb = (LONG)take;
    return 0;
}
static DWORD CALLBACK mem_out_cb(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    struct BufStreamCtx *c = (struct BufStreamCtx *)cookie;
    if (cb <= 0) { *pcb = 0; return 0; }
    if (c->len + (size_t)cb + 1 > c->cap) {
        size_t ncap = c->cap ? c->cap * 2 : 65536;
        while (ncap < c->len + (size_t)cb + 1) ncap *= 2;
        char *p = (char *)realloc(c->data, ncap);
        if (!p) { *pcb = 0; return (DWORD)E_OUTOFMEMORY; }
        c->data = p;
        c->cap = ncap;
    }
    memcpy(c->data + c->len, buf, (size_t)cb);
    c->len += (size_t)cb;
    c->data[c->len] = '\0';
    *pcb = cb;
    return 0;
}

static void test_richedit_and_rtf_caps(void)
{
    HMODULE hre = LoadLibraryW(L"msftedit.dll");
    CHECK(hre != NULL, "LoadLibraryW msftedit.dll");
    if (!hre) return;

    HWND hwnd = CreateWindowExW(0, L"RICHEDIT50W", L"", WS_OVERLAPPEDWINDOW | ES_MULTILINE,
                                0, 0, 200, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hwnd != NULL, "CreateWindowExW RICHEDIT50W");
    if (!hwnd) return;

    /* 2a. EM_STREAMIN > 64 MiB (65 MiB RTF with skipped destination -> fast & low RAM) */
    {
        size_t pad = 65u * 1024u * 1024u;
        struct RtfGenCtx ctx = { 0, (sizeof(kRtfPrefix) - 1) + pad + (sizeof(kRtfSuffix) - 1), pad };
        EDITSTREAM es = { (DWORD_PTR)&ctx, 0, rtf_big_in_cb };
        LRESULT r = SendMessageW(hwnd, EM_STREAMIN, SF_RTF, (LPARAM)&es);
        WCHAR got[32] = { 0 };
        GetWindowTextW(hwnd, got, 32);
        CHECK(r > 0 && es.dwError == 0 && wcscmp(got, L"OK") == 0,
              "richedit 65 MiB EM_STREAMIN failed: r=%ld err=0x%08lx got='%ls'",
              (long)r, (unsigned long)es.dwError, got);
    }

    /* 2b. richedit_rtf.cpp kInternMaxStrLen (4096): 5000-char HYPERLINK URL round-trips */
    {
        const size_t url_len = 5000;
        char *url = (char *)malloc(url_len + 1);
        memset(url, 'x', url_len);
        memcpy(url, "https://example.org/", 20);
        memcpy(url + url_len - 8, "/END5000", 8);
        url[url_len] = '\0';

        size_t rtf_cap = url_len + 256;
        char *rtf = (char *)malloc(rtf_cap);
        int n = snprintf(rtf, rtf_cap,
                         "{\\rtf1\\ansi{\\field{\\*\\fldinst HYPERLINK \"%s\"}{\\fldrslt L}}}", url);
        struct BufStreamCtx in = { rtf, (size_t)n, rtf_cap, 0 };
        EDITSTREAM esi = { (DWORD_PTR)&in, 0, mem_in_cb };
        SendMessageW(hwnd, EM_STREAMIN, SF_RTF, (LPARAM)&esi);
        CHECK(esi.dwError == 0, "RTF 5000-char URL stream-in err=0x%lx", (unsigned long)esi.dwError);

        struct BufStreamCtx out = { NULL, 0, 0, 0 };
        EDITSTREAM eso = { (DWORD_PTR)&out, 0, mem_out_cb };
        SendMessageW(hwnd, EM_STREAMOUT, SF_RTF, (LPARAM)&eso);
        CHECK(eso.dwError == 0 && out.data != NULL && strstr(out.data, "/END5000") != NULL,
              "RTF 5000-char URL lost by kInternMaxStrLen (out_len=%zu)", out.len);
        free(out.data);
        free(rtf);
        free(url);
    }

    /* 2c. richedit_rtf.cpp kInternMaxEntries (16384) & kInternMaxBytes (4 MiB):
     * 16600 distinct 140-char HYPERLINK URLs (>16384 entries and >4.6 MiB UTF-16 bytes) */
    {
        const int count = 16600;
        size_t cap = (size_t)count * 220 + 64;
        char *rtf = (char *)malloc(cap);
        size_t pos = 0;
        pos += (size_t)snprintf(rtf + pos, cap - pos, "{\\rtf1\\ansi");
        char pad120[121];
        memset(pad120, 'p', 120);
        pad120[120] = '\0';
        for (int i = 0; i < count; i++) {
            pos += (size_t)snprintf(rtf + pos, cap - pos,
                "{\\field{\\*\\fldinst HYPERLINK \"https://u%05d.t/%s\"}{\\fldrslt a}}", i, pad120);
        }
        rtf[pos++] = '}';
        rtf[pos] = '\0';

        struct BufStreamCtx in = { rtf, pos, cap, 0 };
        EDITSTREAM esi = { (DWORD_PTR)&in, 0, mem_in_cb };
        SendMessageW(hwnd, EM_STREAMIN, SF_RTF, (LPARAM)&esi);
        CHECK(esi.dwError == 0, "RTF 16600 URLs stream-in err=0x%lx", (unsigned long)esi.dwError);

        struct BufStreamCtx out = { NULL, 0, 0, 0 };
        EDITSTREAM eso = { (DWORD_PTR)&out, 0, mem_out_cb };
        SendMessageW(hwnd, EM_STREAMOUT, SF_RTF, (LPARAM)&eso);
        CHECK(eso.dwError == 0 && out.data != NULL && strstr(out.data, "https://u16599.t/") != NULL,
              "RTF URL #16599 lost by kInternMaxEntries/kInternMaxBytes (out_len=%zu)", out.len);
        free(out.data);
        free(rtf);
    }

    /* 2d. R1 #4: TOM ITextFont::SetName > 256 WCHARs (300 chars) */
    {
        static const GUID kIID_ITextDocument =
            { 0x8CC497C0, 0xA1DF, 0x11CE, { 0x80,0x98, 0x00,0xAA,0x00,0x47,0xBE,0x5D } };
        typedef struct MyTomFontVtbl {
            HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
            ULONG (STDMETHODCALLTYPE *AddRef)(void *);
            ULONG (STDMETHODCALLTYPE *Release)(void *);
            void *disp[4]; /* 3..6 */
            void *pad0[29]; /* 7..35: GetDuplicate..SetLanguageID */
            HRESULT (STDMETHODCALLTYPE *GetName)(void *, BSTR *); /* 36 */
            HRESULT (STDMETHODCALLTYPE *SetName)(void *, BSTR);   /* 37 */
        } MyTomFontVtbl;
        typedef struct MyTomRangeVtbl {
            HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
            ULONG (STDMETHODCALLTYPE *AddRef)(void *);
            ULONG (STDMETHODCALLTYPE *Release)(void *);
            void *disp[4]; /* 3..6 */
            void *pad0[11]; /* 7..17: GetText..SetEnd */
            HRESULT (STDMETHODCALLTYPE *GetFont)(void *, void **); /* 18 */
        } MyTomRangeVtbl;
        typedef struct MyTomDocVtbl {
            HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
            ULONG (STDMETHODCALLTYPE *AddRef)(void *);
            ULONG (STDMETHODCALLTYPE *Release)(void *);
            void *disp[4]; /* 3..6 */
            void *pad0[17]; /* 7..23: GetName..Redo */
            HRESULT (STDMETHODCALLTYPE *Range)(void *, LONG, LONG, void **); /* 24 */
        } MyTomDocVtbl;
        IUnknown *ole = NULL;
        SendMessageW(hwnd, EM_GETOLEINTERFACE, 0, (LPARAM)&ole);
        if (ole) {
            struct { const MyTomDocVtbl *v; } *td = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(ole, &kIID_ITextDocument, (void **)&td)) && td) {
                SetWindowTextW(hwnd, L"Hello");
                struct { const MyTomRangeVtbl *v; } *rng = NULL;
                if (SUCCEEDED(td->v->Range(td, 0, 5, (void **)&rng)) && rng) {
                    struct { const MyTomFontVtbl *v; } *fnt = NULL;
                    if (SUCCEEDED(rng->v->GetFont(rng, (void **)&fnt)) && fnt) {
                        WCHAR lname[301];
                        for (int i = 0; i < 300; i++) lname[i] = L'F';
                        lname[300] = 0;
                        BSTR bn = SysAllocString(lname);
                        HRESULT shr = fnt->v->SetName(fnt, bn);
                        SysFreeString(bn);
                        BSTR got_n = NULL;
                        HRESULT ghr = fnt->v->GetName(fnt, &got_n);
                        CHECK(shr == S_OK && ghr == S_OK && got_n != NULL && SysStringLen(got_n) == 300,
                              "TOM ITextFont::SetName 300-char failed: shr=0x%08lx ghr=0x%08lx len=%u",
                              (unsigned long)shr, (unsigned long)ghr, got_n ? SysStringLen(got_n) : 0u);
                        if (got_n) SysFreeString(got_n);
                        fnt->v->Release(fnt);
                    }
                    rng->v->Release(rng);
                }
                td->v->Release(td);
            }
            IUnknown_Release(ole);
        }
    }

    DestroyWindow(hwnd);
}

/* ==================================================================
 * 3. H18F-14: mshtml_style.cpp & mshtml_location.cpp artificial caps
 * ================================================================== */
static const GUID MY_CLSID_HTMLDocument =
    { 0x25336920, 0x03F9, 0x11CF, { 0x8F, 0xD0, 0x00, 0xAA, 0x00, 0x68, 0x6F, 0x13 } };
static const GUID MY_IID_IHTMLDocument2 =
    { 0x332C4425, 0x26CB, 0x11D0, { 0xB4, 0x83, 0x00, 0xC0, 0x4F, 0xD9, 0x01, 0x19 } };
static const GUID MY_IID_IHTMLStyle =
    { 0x3050F25E, 0x98B5, 0x11CF, { 0xBB, 0x82, 0x00, 0xAA, 0x00, 0xBD, 0xCE, 0x0B } };
static const GUID MY_IID_IHTMLWindow2 =
    { 0x332C4427, 0x26CB, 0x11D0, { 0xB4, 0x83, 0x00, 0xC0, 0x4F, 0xD9, 0x01, 0x19 } };
static const GUID MY_IID_IHTMLLocation =
    { 0x163BB1E0, 0x6E00, 0x11CF, { 0x83, 0x7A, 0x48, 0xDC, 0x04, 0xC1, 0x00, 0x00 } };
static const GUID MY_IID_IHTMLPrivateWindow =
    { 0x3050F6DC, 0x98B5, 0x11CF, { 0xBB, 0x82, 0x00, 0xAA, 0x00, 0xBD, 0xCE, 0x0B } };
static const GUID MY_IID_IDispatchEx =
    { 0xA6EF9860, 0xC720, 0x11D0, { 0x93, 0x37, 0x00, 0xA0, 0xC9, 0x0D, 0xCA, 0xA9 } };

typedef struct MyDispExVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    void *disp_pad[4];
    HRESULT (STDMETHODCALLTYPE *GetDispID)(void *, BSTR name, DWORD grfdex, DISPID *pid);
} MyDispExVtbl;
typedef struct MyDispEx { const MyDispExVtbl *vtbl; } MyDispEx;

typedef struct MyPrivWinVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *SuperNavigate)(void *, BSTR, BSTR, BSTR, BSTR, VARIANT *, VARIANT *, ULONG);
    HRESULT (STDMETHODCALLTYPE *GetPendingUrl)(void *, BSTR *);
    void *pics[2];
    HRESULT (STDMETHODCALLTYPE *FindWindowByName)(void *, LPCWSTR, void **);
} MyPrivWinVtbl;
typedef struct MyPrivWin { const MyPrivWinVtbl *vtbl; } MyPrivWin;

static HRESULT disp_get_prop(IDispatch *d, const WCHAR *name, VARIANT *out)
{
    DISPID id = DISPID_UNKNOWN;
    LPOLESTR nm = (LPOLESTR)name;
    HRESULT hr = IDispatch_GetIDsOfNames(d, &IID_NULL, &nm, 1, 0, &id);
    if (FAILED(hr)) return hr;
    DISPPARAMS dp = { NULL, NULL, 0, 0 };
    VariantInit(out);
    return IDispatch_Invoke(d, id, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, out, NULL, NULL);
}
static HRESULT disp_put_bstr(IDispatch *d, const WCHAR *name, BSTR val)
{
    DISPID id = DISPID_UNKNOWN;
    LPOLESTR nm = (LPOLESTR)name;
    HRESULT hr = IDispatch_GetIDsOfNames(d, &IID_NULL, &nm, 1, 0, &id);
    if (FAILED(hr)) return hr;
    VARIANT arg; VariantInit(&arg); arg.vt = VT_BSTR; arg.bstrVal = val;
    DISPID putid = DISPID_PROPERTYPUT;
    DISPPARAMS dp = { &arg, &putid, 1, 1 };
    return IDispatch_Invoke(d, id, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
}
static HRESULT disp_call1_bstr(IDispatch *d, const WCHAR *name, BSTR arg_s, VARIANT *out)
{
    DISPID id = DISPID_UNKNOWN;
    LPOLESTR nm = (LPOLESTR)name;
    HRESULT hr = IDispatch_GetIDsOfNames(d, &IID_NULL, &nm, 1, 0, &id);
    if (FAILED(hr)) return hr;
    VARIANT arg; VariantInit(&arg); arg.vt = VT_BSTR; arg.bstrVal = arg_s;
    DISPPARAMS dp = { &arg, NULL, 1, 0 };
    if (out) VariantInit(out);
    return IDispatch_Invoke(d, id, &IID_NULL, 0, DISPATCH_METHOD, &dp, out, NULL, NULL);
}

static void test_mshtml_style_and_location_caps(void)
{
    IDispatch *doc = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER,
                                  &MY_IID_IHTMLDocument2, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance HTMLDocument hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    /* Create an element and get its style object */
    BSTR tag = SysAllocString(L"div");
    VARIANT vel;
    hr = disp_call1_bstr(doc, L"createElement", tag, &vel);
    SysFreeString(tag);
    CHECK(SUCCEEDED(hr) && (vel.vt == VT_DISPATCH || vel.vt == VT_UNKNOWN) && vel.pdispVal,
          "createElement hr=0x%08lx vt=%u", (unsigned long)hr, (unsigned)vel.vt);
    if (SUCCEEDED(hr) && vel.pdispVal) {
        VARIANT vst;
        hr = disp_get_prop(vel.pdispVal, L"style", &vst);
        CHECK(SUCCEEDED(hr) && vst.vt == VT_DISPATCH && vst.pdispVal, "get style hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && vst.pdispVal) {
            IHTMLStyle *st = NULL;
            hr = IDispatch_QueryInterface(vst.pdispVal, &MY_IID_IHTMLStyle, (void **)&st);
            CHECK(SUCCEEDED(hr) && st != NULL, "QI IHTMLStyle hr=0x%08lx", (unsigned long)hr);
            if (st) {
                /* 3a. mshtml_style.cpp kMaxCssLen (1u << 20): >1 MiB cssText */
                {
                    const size_t pad = (1u << 20) + 1024u;
                    const WCHAR tail[] = L"*/ color: red;";
                    size_t tot = 2 + pad + (sizeof(tail) / sizeof(WCHAR) - 1);
                    WCHAR *buf = (WCHAR *)malloc((tot + 1) * sizeof(WCHAR));
                    buf[0] = L'/'; buf[1] = L'*';
                    for (size_t i = 0; i < pad; i++) buf[2 + i] = L' ';
                    memcpy(buf + 2 + pad, tail, sizeof(tail));
                    BSTR b = SysAllocStringLen(buf, (UINT)tot);
                    free(buf);
                    hr = IHTMLStyle_put_cssText(st, b);
                    SysFreeString(b);
                    VARIANT vc; VariantInit(&vc);
                    HRESULT hr2 = IHTMLStyle_get_color(st, &vc);
                    CHECK(SUCCEEDED(hr) && SUCCEEDED(hr2) && vc.vt == VT_BSTR && vc.bstrVal &&
                          _wcsicmp(vc.bstrVal, L"red") == 0,
                          "mshtml_style >1M cssText failed: hr=0x%08lx hr2=0x%08lx color='%ls'",
                          (unsigned long)hr, (unsigned long)hr2,
                          (vc.vt == VT_BSTR && vc.bstrVal) ? vc.bstrVal : L"(null)");
                    VariantClear(&vc);
                }

                /* 3b. mshtml_style.cpp kMaxCssDecls (4096): 4200 distinct properties + color: blue */
                {
                    const int nprops = 4200;
                    size_t cap = (size_t)nprops * 20 + 64;
                    WCHAR *buf = (WCHAR *)malloc(cap * sizeof(WCHAR));
                    size_t pos = 0;
                    for (int i = 0; i < nprops; i++) {
                        pos += (size_t)swprintf(buf + pos, cap - pos, L"--p%d:%d;", i, i);
                    }
                    pos += (size_t)swprintf(buf + pos, cap - pos, L"color:blue;");
                    BSTR b = SysAllocStringLen(buf, (UINT)pos);
                    free(buf);
                    hr = IHTMLStyle_put_cssText(st, b);
                    SysFreeString(b);
                    VARIANT vc; VariantInit(&vc);
                    HRESULT hr2 = IHTMLStyle_get_color(st, &vc);
                    CHECK(SUCCEEDED(hr) && SUCCEEDED(hr2) && vc.vt == VT_BSTR && vc.bstrVal &&
                          _wcsicmp(vc.bstrVal, L"blue") == 0,
                          "mshtml_style 4200 decls lost tail color: hr=0x%08lx color='%ls'",
                          (unsigned long)hr, (vc.vt == VT_BSTR && vc.bstrVal) ? vc.bstrVal : L"(null)");
                    VariantClear(&vc);
                }

                /* 3c. mshtml_style.cpp parsed < 16384 loop cap: 16500 decls + color: green */
                {
                    const int reps = 16500;
                    const WCHAR unit[] = L"color:red;";
                    size_t ulen = sizeof(unit) / sizeof(WCHAR) - 1;
                    const WCHAR tail[] = L"color:green;";
                    size_t tlen = sizeof(tail) / sizeof(WCHAR) - 1;
                    size_t tot = (size_t)reps * ulen + tlen;
                    WCHAR *buf = (WCHAR *)malloc((tot + 1) * sizeof(WCHAR));
                    for (int i = 0; i < reps; i++) memcpy(buf + (size_t)i * ulen, unit, ulen * sizeof(WCHAR));
                    memcpy(buf + (size_t)reps * ulen, tail, (tlen + 1) * sizeof(WCHAR));
                    BSTR b = SysAllocStringLen(buf, (UINT)tot);
                    free(buf);
                    hr = IHTMLStyle_put_cssText(st, b);
                    SysFreeString(b);
                    VARIANT vc; VariantInit(&vc);
                    HRESULT hr2 = IHTMLStyle_get_color(st, &vc);
                    CHECK(SUCCEEDED(hr) && SUCCEEDED(hr2) && vc.vt == VT_BSTR && vc.bstrVal &&
                          _wcsicmp(vc.bstrVal, L"green") == 0,
                          "mshtml_style 16500 parsed decls stopped early: hr=0x%08lx color='%ls'",
                          (unsigned long)hr, (vc.vt == VT_BSTR && vc.bstrVal) ? vc.bstrVal : L"(null)");
                    VariantClear(&vc);
                }
                IHTMLStyle_Release(st);
            }
        }
        VariantClear(&vst);
    }
    VariantClear(&vel);

    /* 3d. mshtml_location.cpp caps: location.hash > 65536, window.name > 65536,
     * FindWindowByName > 256, window IDispatchEx expando > 512 */
    {
        VARIANT vwin;
        hr = disp_get_prop(doc, L"parentWindow", &vwin);
        CHECK(SUCCEEDED(hr) && vwin.vt == VT_DISPATCH && vwin.pdispVal, "get parentWindow hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && vwin.pdispVal) {
            IDispatch *win = vwin.pdispVal;

            /* location.hash > 65536 chars */
            VARIANT vloc;
            hr = disp_get_prop(win, L"location", &vloc);
            CHECK(SUCCEEDED(hr) && vloc.vt == VT_DISPATCH && vloc.pdispVal, "get location hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && vloc.pdispVal) {
                const size_t hlen = 70000;
                WCHAR *hbuf = (WCHAR *)malloc((hlen + 2) * sizeof(WCHAR));
                hbuf[0] = L'#';
                for (size_t i = 1; i <= hlen; i++) hbuf[i] = L'h';
                hbuf[hlen + 1] = 0;
                BSTR hb = SysAllocStringLen(hbuf, (UINT)(hlen + 1));
                free(hbuf);
                hr = disp_put_bstr(vloc.pdispVal, L"hash", hb);
                SysFreeString(hb);
                VARIANT vgot;
                HRESULT hr2 = disp_get_prop(vloc.pdispVal, L"hash", &vgot);
                CHECK(SUCCEEDED(hr) && SUCCEEDED(hr2) && vgot.vt == VT_BSTR && vgot.bstrVal &&
                      SysStringLen(vgot.bstrVal) == hlen + 1,
                      "mshtml_location hash >65536 failed: hr=0x%08lx len=%u",
                      (unsigned long)hr, (vgot.vt == VT_BSTR && vgot.bstrVal) ? SysStringLen(vgot.bstrVal) : 0u);
                VariantClear(&vgot);
            }
            VariantClear(&vloc);

            /* window.name > 65536 + FindWindowByName > 256 */
            {
                const size_t nlen = 70000;
                WCHAR *nbuf = (WCHAR *)malloc((nlen + 1) * sizeof(WCHAR));
                for (size_t i = 0; i < nlen; i++) nbuf[i] = L'w';
                nbuf[nlen] = 0;
                BSTR nb = SysAllocStringLen(nbuf, (UINT)nlen);
                hr = disp_put_bstr(win, L"name", nb);
                SysFreeString(nb);
                CHECK(SUCCEEDED(hr), "window.put_name 70000 hr=0x%08lx", (unsigned long)hr);
                MyPrivWin *pw = NULL;
                if (SUCCEEDED(IDispatch_QueryInterface(win, &MY_IID_IHTMLPrivateWindow, (void **)&pw)) && pw) {
                    void *found = NULL;
                    hr = pw->vtbl->FindWindowByName(pw, nbuf, &found);
                    CHECK(hr == S_OK && found != NULL,
                          "FindWindowByName 70000-char name failed: hr=0x%08lx found=%p", (unsigned long)hr, found);
                    if (found) IUnknown_Release((IUnknown *)found);
                    pw->vtbl->Release(pw);
                }
                free(nbuf);
            }

            /* window IDispatchEx::GetDispID > 512 chars */
            {
                MyDispEx *dex = NULL;
                if (SUCCEEDED(IDispatch_QueryInterface(win, &MY_IID_IDispatchEx, (void **)&dex)) && dex) {
                    WCHAR ename[601];
                    for (int i = 0; i < 600; i++) ename[i] = L'e';
                    ename[600] = 0;
                    BSTR eb = SysAllocString(ename);
                    DISPID did = -1;
                    hr = dex->vtbl->GetDispID(dex, eb, 2 /* fdexNameEnsure */, &did);
                    SysFreeString(eb);
                    CHECK(hr == S_OK && did != -1, "window GetDispID 600-char expando failed: hr=0x%08lx", (unsigned long)hr);
                    dex->vtbl->Release(dex);
                }
            }
        }
        VariantClear(&vwin);
    }

    IDispatch_Release(doc);
}

/* ==================================================================
 * 4. H18F-14: shelllink.cpp >64 MiB PersistStream::Load & PersistFile::Load
 * ================================================================== */
static void wr32_le(BYTE *p, DWORD v)
{
    p[0] = (BYTE)(v & 0xFF); p[1] = (BYTE)((v >> 8) & 0xFF);
    p[2] = (BYTE)((v >> 16) & 0xFF); p[3] = (BYTE)((v >> 24) & 0xFF);
}

/* Synthetic 65 MiB .lnk layout:
 *  [0..76):          ShellLinkHeader (HeaderSize=0x4C, CLSID_ShellLink, flags=0)
 *  [76..76+BIG):     Unknown ExtraData block (size=BIG=65 MiB, sig=0xA00000FF, zero-filled)
 *  [76+BIG..+0x314): EnvironmentVariableDataBlock (size=0x314, sig=0xA0000001, target="C:\h18_past_64m.exe")
 *  [end..+4):        Terminal block (0x00000000)
 */
#define LNK_BIG_BLK (65u * 1024u * 1024u)
#define LNK_ENV_SZ  0x314u

typedef struct BigLnkStream {
    void **vtbl;
    LONG refs;
    BYTE hdr[76 + 8];
    BYTE env[LNK_ENV_SZ + 4];
    uint64_t pos;
    uint64_t total;
} BigLnkStream;

static HRESULT STDMETHODCALLTYPE blnk_qi(void *iface, REFIID riid, void **out)
{
    BigLnkStream *s = (BigLnkStream *)iface;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IStream) || IsEqualGUID(riid, &IID_ISequentialStream)) {
        s->refs++; *out = iface; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE blnk_addref(void *iface) { return (ULONG)InterlockedIncrement(&((BigLnkStream *)iface)->refs); }
static ULONG STDMETHODCALLTYPE blnk_release(void *iface) { return (ULONG)InterlockedDecrement(&((BigLnkStream *)iface)->refs); }
static HRESULT STDMETHODCALLTYPE blnk_read(void *iface, void *pv, ULONG cb, ULONG *pcbRead)
{
    BigLnkStream *s = (BigLnkStream *)iface;
    uint64_t rem = s->pos < s->total ? s->total - s->pos : 0;
    ULONG take = (uint64_t)cb < rem ? cb : (ULONG)rem;
    BYTE *dst = (BYTE *)pv;
    ULONG done = 0;
    uint64_t env_off = 76ull + LNK_BIG_BLK;
    while (done < take) {
        uint64_t cur = s->pos + done;
        if (cur < sizeof(s->hdr)) {
            ULONG n = (ULONG)(sizeof(s->hdr) - cur);
            if (n > take - done) n = take - done;
            memcpy(dst + done, s->hdr + cur, n);
            done += n;
        } else if (cur < env_off) {
            ULONG n = (env_off - cur) > (uint64_t)(take - done) ? (take - done) : (ULONG)(env_off - cur);
            memset(dst + done, 0, n);
            done += n;
        } else {
            uint64_t eo = cur - env_off;
            ULONG n = (ULONG)(sizeof(s->env) - eo);
            if (n > take - done) n = take - done;
            memcpy(dst + done, s->env + eo, n);
            done += n;
        }
    }
    s->pos += take;
    if (pcbRead) *pcbRead = take;
    return take < cb ? S_FALSE : S_OK;
}
static HRESULT STDMETHODCALLTYPE blnk_write(void *i, const void *p, ULONG c, ULONG *w) { (void)i; (void)p; (void)c; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE blnk_seek(void *iface, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *np)
{
    BigLnkStream *s = (BigLnkStream *)iface;
    int64_t p = origin == STREAM_SEEK_SET ? move.QuadPart :
                origin == STREAM_SEEK_CUR ? (int64_t)s->pos + move.QuadPart :
                (int64_t)s->total + move.QuadPart;
    if (p < 0) p = 0;
    if ((uint64_t)p > s->total) p = (int64_t)s->total;
    s->pos = (uint64_t)p;
    if (np) np->QuadPart = s->pos;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE blnk_stat(void *iface, STATSTG *st, DWORD flags)
{
    BigLnkStream *s = (BigLnkStream *)iface;
    (void)flags;
    if (st) { memset(st, 0, sizeof(*st)); st->type = STGTY_STREAM; st->cbSize.QuadPart = s->total; }
    return S_OK;
}

static void *g_blnk_vtbl[14] = {
    (void *)blnk_qi, (void *)blnk_addref, (void *)blnk_release,
    (void *)blnk_read, (void *)blnk_write, (void *)blnk_seek,
    (void *)pstm_notimpl_1, (void *)pstm_copyto, (void *)pstm_commit,
    (void *)pstm_revert, (void *)pstm_lock, (void *)pstm_lock,
    (void *)blnk_stat, (void *)pstm_clone
};

static void init_big_lnk_stream(BigLnkStream *s)
{
    static const BYTE clsid_sl[16] = { 0x01,0x14,0x02,0x00,0x00,0x00,0x00,0x00,0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 };
    memset(s, 0, sizeof(*s));
    s->vtbl = g_blnk_vtbl;
    s->refs = 1;
    wr32_le(s->hdr + 0, 0x4C);
    memcpy(s->hdr + 4, clsid_sl, 16);
    wr32_le(s->hdr + 20, 0x00000200u /* SLDF_HAS_EXP_SZ */);
    /* Big unknown extra-data block header at offset 76 */
    wr32_le(s->hdr + 76, LNK_BIG_BLK);
    wr32_le(s->hdr + 80, 0xA00000FFu);
    /* EnvironmentVariableDataBlock past 64 MiB */
    wr32_le(s->env + 0, LNK_ENV_SZ);
    wr32_le(s->env + 4, 0xA0000001u /* EXP_SZ_LINK_SIG */);
    strcpy((char *)(s->env + 8), "C:\\h18_past_64m.exe");
    wcscpy((WCHAR *)(s->env + 8 + 260), L"C:\\h18_past_64m.exe");
    /* Terminal 0 block already zeroed at s->env + LNK_ENV_SZ */
    s->total = 76ull + LNK_BIG_BLK + LNK_ENV_SZ + 4ull;
}

static void test_shelllink_caps(void)
{
    BigLnkStream blnk;
    init_big_lnk_stream(&blnk);

    /* 4a. IPersistStream::Load > 64 MiB */
    {
        IShellLinkW *sl = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl);
        CHECK(SUCCEEDED(hr) && sl, "CoCreateInstance ShellLink hr=0x%08lx", (unsigned long)hr);
        if (sl) {
            IPersistStream *ps = NULL;
            hr = IShellLinkW_QueryInterface(sl, &IID_IPersistStream, (void **)&ps);
            CHECK(SUCCEEDED(hr) && ps, "ShellLink QI IPersistStream");
            if (ps) {
                hr = IPersistStream_Load(ps, (IStream *)&blnk);
                CHECK(hr == S_OK, "ShellLink PersistStream::Load 65 MiB failed hr=0x%08lx", (unsigned long)hr);
                IShellLinkDataList *dl = NULL;
                if (SUCCEEDED(IShellLinkW_QueryInterface(sl, &IID_IShellLinkDataList, (void **)&dl)) && dl) {
                    void *blk = NULL;
                    HRESULT bhr = IShellLinkDataList_CopyDataBlock(dl, 0xA0000001u, &blk);
                    CHECK(bhr == S_OK && blk != NULL &&
                          wcscmp((const WCHAR *)((const BYTE *)blk + 8 + 260), L"C:\\h18_past_64m.exe") == 0,
                          "ShellLink PersistStream::Load missed trailing block past 64 MiB bhr=0x%08lx",
                          (unsigned long)bhr);
                    if (blk) LocalFree(blk);
                    IShellLinkDataList_Release(dl);
                }
                IPersistStream_Release(ps);
            }
            IShellLinkW_Release(sl);
        }
    }

    /* 4b. IPersistFile::Load > 64 MiB (sparse file in %TEMP% -> instant, no 65 MiB disk write!) */
    {
        WCHAR tmpdir[MAX_PATH] = { 0 }, path[MAX_PATH] = { 0 };
        GetTempPathW(MAX_PATH, tmpdir);
        swprintf(path, MAX_PATH, L"%sh18_big_%lu.lnk", tmpdir, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW big .lnk failed err=%lu", (unsigned long)GetLastError());
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, blnk.hdr, sizeof(blnk.hdr), &wr, NULL);
            LARGE_INTEGER off;
            off.QuadPart = (LONGLONG)(76ull + LNK_BIG_BLK);
            SetFilePointerEx(hf, off, NULL, FILE_BEGIN);
            WriteFile(hf, blnk.env, sizeof(blnk.env), &wr, NULL);
            CloseHandle(hf);

            IShellLinkW *sl = NULL;
            HRESULT hr = CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl);
            if (SUCCEEDED(hr) && sl) {
                IPersistFile *pf = NULL;
                if (SUCCEEDED(IShellLinkW_QueryInterface(sl, &IID_IPersistFile, (void **)&pf)) && pf) {
                    hr = IPersistFile_Load(pf, path, STGM_READ);
                    CHECK(hr == S_OK, "ShellLink PersistFile::Load 65 MiB failed hr=0x%08lx", (unsigned long)hr);
                    IShellLinkDataList *dl = NULL;
                    if (SUCCEEDED(IShellLinkW_QueryInterface(sl, &IID_IShellLinkDataList, (void **)&dl)) && dl) {
                        void *blk = NULL;
                        HRESULT bhr = IShellLinkDataList_CopyDataBlock(dl, 0xA0000001u, &blk);
                        CHECK(bhr == S_OK && blk != NULL &&
                              wcscmp((const WCHAR *)((const BYTE *)blk + 8 + 260), L"C:\\h18_past_64m.exe") == 0,
                              "ShellLink PersistFile::Load truncated at 64 MiB bhr=0x%08lx", (unsigned long)bhr);
                        if (blk) LocalFree(blk);
                        IShellLinkDataList_Release(dl);
                    }
                    IPersistFile_Release(pf);
                }
                IShellLinkW_Release(sl);
            }
            DeleteFileW(path);
        }
    }
}

/* ==================================================================
 * 5. H18F-14: winspool_ext.cpp artificial cap removals
 * ================================================================== */
static void test_winspool_ext_caps(void)
{
    HMODULE hws = LoadLibraryW(L"winspool.drv");
    HMODULE hss = LoadLibraryW(L"spoolss.dll");
    CHECK(hws != NULL && hss != NULL, "LoadLibrary winspool.drv / spoolss.dll");
    if (!hws || !hss) return;

    /* 5a. SetPrinterDataExW / GetPrinterDataExW > 16 MiB (17 MiB REG_BINARY) */
    {
        typedef BOOL (WINAPI *op_t)(LPWSTR, HANDLE *, void *);
        typedef BOOL (WINAPI *cp_t)(HANDLE);
        typedef DWORD (WINAPI *set_t)(HANDLE, LPCWSTR, LPCWSTR, DWORD, LPBYTE, DWORD);
        typedef DWORD (WINAPI *get_t)(HANDLE, LPCWSTR, LPCWSTR, LPDWORD, LPBYTE, DWORD, LPDWORD);
        typedef DWORD (WINAPI *del_t)(HANDLE, LPCWSTR, LPCWSTR);
        op_t pOpen = (op_t)GetProcAddress(hws, "OpenPrinterW");
        cp_t pClose = (cp_t)GetProcAddress(hws, "ClosePrinter");
        set_t pSet = (set_t)GetProcAddress(hws, "SetPrinterDataExW");
        get_t pGet = (get_t)GetProcAddress(hws, "GetPrinterDataExW");
        del_t pDel = (del_t)GetProcAddress(hws, "DeletePrinterDataExW");
        HANDLE hp = NULL;
        CHECK(pOpen && pOpen((LPWSTR)L"Microsoft Print to PDF", &hp, NULL) && hp, "OpenPrinterW");
        if (hp && pSet && pGet) {
            const DWORD sz = 17u * 1024u * 1024u;
            BYTE *buf = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(buf != NULL, "VirtualAlloc 17 MiB");
            if (buf) {
                buf[0] = 0xA5; buf[sz / 2] = 0x5A; buf[sz - 1] = 0xCC;
                DWORD rc = pSet(hp, L"H18Key", L"BigBin", REG_BINARY, buf, sz);
                CHECK(rc == ERROR_SUCCESS, "SetPrinterDataExW 17 MiB failed rc=%lu", (unsigned long)rc);
                BYTE *out = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                if (out) {
                    DWORD tp = 0, need = 0;
                    rc = pGet(hp, L"H18Key", L"BigBin", &tp, out, sz, &need);
                    CHECK(rc == ERROR_SUCCESS && tp == REG_BINARY && need == sz &&
                          out[0] == 0xA5 && out[sz / 2] == 0x5A && out[sz - 1] == 0xCC,
                          "GetPrinterDataExW 17 MiB round-trip rc=%lu need=%lu", (unsigned long)rc, (unsigned long)need);
                    VirtualFree(out, 0, MEM_RELEASE);
                }
                if (pDel) pDel(hp, L"H18Key", L"BigBin");
                VirtualFree(buf, 0, MEM_RELEASE);
            }
            pClose(hp);
        }
    }

    /* 5b. spoolss AllocSplStr / ReallocSplStr > 65536 WCHARs */
    {
        typedef LPWSTR (WINAPI *allocs_t)(LPCWSTR);
        typedef BOOL (WINAPI *reallocs_t)(LPWSTR *, LPCWSTR);
        typedef BOOL (WINAPI *frees_t)(LPWSTR);
        allocs_t pAS = (allocs_t)GetProcAddress(hss, "AllocSplStr");
        reallocs_t pRS = (reallocs_t)GetProcAddress(hss, "ReallocSplStr");
        frees_t pFS = (frees_t)GetProcAddress(hss, "DllFreeSplStr");
        CHECK(pAS && pRS && pFS, "spoolss AllocSplStr/ReallocSplStr/DllFreeSplStr");
        if (pAS && pRS && pFS) {
            const size_t n = 70000;
            WCHAR *big = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
            for (size_t i = 0; i < n; i++) big[i] = L'S';
            big[n] = 0;
            LPWSTR dup = pAS(big);
            CHECK(dup != NULL && wcslen(dup) == n, "AllocSplStr 70000 failed dup=%p", (void *)dup);
            big[0] = L'R';
            BOOL rok = pRS(&dup, big);
            CHECK(rok && dup != NULL && dup[0] == L'R' && wcslen(dup) == n,
                  "ReallocSplStr 70000 failed rok=%d", (int)rok);
            if (dup) pFS(dup);
            free(big);
        }
    }

    /* 5c. spoolss RouterAllocPrinterNotifyInfo > 65536 */
    {
        typedef void *(WINAPI *ralloc_t)(DWORD);
        typedef BOOL (WINAPI *rfree_t)(void *);
        ralloc_t pRA = (ralloc_t)GetProcAddress(hss, "RouterAllocPrinterNotifyInfo");
        rfree_t pRF = (rfree_t)GetProcAddress(hss, "RouterFreePrinterNotifyInfo");
        CHECK(pRA && pRF, "RouterAllocPrinterNotifyInfo/Free");
        if (pRA && pRF) {
            void *pni = pRA(70000u);
            CHECK(pni != NULL, "RouterAllocPrinterNotifyInfo(70000) failed err=%lu", (unsigned long)GetLastError());
            if (pni) pRF(pni);
        }
    }

    /* 5d. spoolss DllAllocSplMem > 256 MiB (257 MiB) */
    {
        typedef void *(WINAPI *am_t)(DWORD);
        typedef BOOL (WINAPI *fm_t)(void *);
        am_t pAM = (am_t)GetProcAddress(hss, "DllAllocSplMem");
        fm_t pFM = (fm_t)GetProcAddress(hss, "DllFreeSplMem");
        CHECK(pAM && pFM, "DllAllocSplMem/Free");
        if (pAM && pFM) {
            void *m = pAM(257u * 1024u * 1024u);
            CHECK(m != NULL, "DllAllocSplMem(257 MiB) rejected by 256 MiB cap err=%lu", (unsigned long)GetLastError());
            if (m) pFM(m);
        }
    }

    /* 5e. spoolss FormatPrinterForRegistryKey > 32768 WCHARs */
    {
        typedef DWORD (WINAPI *fmt_t)(LPCWSTR, LPWSTR, DWORD);
        fmt_t pFmt = (fmt_t)GetProcAddress(hss, "FormatPrinterForRegistryKey");
        if (pFmt) {
            const DWORD n = 40000;
            WCHAR *src = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
            WCHAR *dst = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
            for (DWORD i = 0; i < n; i++) src[i] = (i == 100) ? L'\\' : L'P';
            src[n] = 0;
            DWORD rc = pFmt(src, dst, n + 1);
            CHECK(rc == ERROR_SUCCESS && dst[100] == L',' && dst[n] == 0,
                  "FormatPrinterForRegistryKey 40000 failed rc=%lu", (unsigned long)rc);
            free(src);
            free(dst);
        }
    }

    /* 5f. R1 #4: ConfigurePortW > 32768-char port name accepted (returns ERROR_NOT_SUPPORTED, not ERROR_INVALID_PARAMETER) */
    {
        typedef BOOL (WINAPI *cfgp_t)(LPWSTR, HWND, LPWSTR);
        cfgp_t pCfg = (cfgp_t)GetProcAddress(hws, "ConfigurePortW");
        if (pCfg) {
            const size_t n = 40000;
            WCHAR *pname = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
            for (size_t i = 0; i < n; i++) pname[i] = L'P';
            pname[n] = 0;
            SetLastError(0);
            BOOL ok = pCfg(NULL, NULL, pname);
            DWORD err = GetLastError();
            CHECK(!ok && err == ERROR_NOT_SUPPORTED,
                  "ConfigurePortW 40000-char port expected ERROR_NOT_SUPPORTED (50), got ok=%d err=%lu",
                  (int)ok, (unsigned long)err);
            free(pname);
        }
    }
}

/* R1 #1: Fresh thread with minimal initial stack commit (4 KiB guard page live) calling
 * SetPrinterDataExW and ShellLink PersistFile::Load must never skip over the stack guard page. */
static DWORD WINAPI fresh_stack_worker(LPVOID arg)
{
    const WCHAR *lnk_path = (const WCHAR *)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    HMODULE hws = GetModuleHandleW(L"winspool.drv");
    typedef BOOL (WINAPI *op_t)(LPWSTR, HANDLE *, void *);
    typedef BOOL (WINAPI *cp_t)(HANDLE);
    typedef DWORD (WINAPI *set_t)(HANDLE, LPCWSTR, LPCWSTR, DWORD, LPBYTE, DWORD);
    typedef DWORD (WINAPI *del_t)(HANDLE, LPCWSTR, LPCWSTR);
    op_t pOpen = (op_t)GetProcAddress(hws, "OpenPrinterW");
    cp_t pClose = (cp_t)GetProcAddress(hws, "ClosePrinter");
    set_t pSet = (set_t)GetProcAddress(hws, "SetPrinterDataExW");
    del_t pDel = (del_t)GetProcAddress(hws, "DeletePrinterDataExW");
    HANDLE hp = NULL;
    if (pOpen && pOpen((LPWSTR)L"Microsoft Print to PDF", &hp, NULL) && hp) {
        BYTE *b = (BYTE *)malloc(128u * 1024u);
        memset(b, 0x7E, 128u * 1024u);
        DWORD rc = pSet(hp, L"H18Guard", L"StkVal", REG_BINARY, b, 128u * 1024u);
        CHECK(rc == ERROR_SUCCESS, "fresh-stack SetPrinterDataExW failed rc=%lu", (unsigned long)rc);
        if (pDel) pDel(hp, L"H18Guard", L"StkVal");
        free(b);
        pClose(hp);
    }

    IShellLinkW *sl = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl)) && sl) {
        IPersistFile *pf = NULL;
        if (SUCCEEDED(IShellLinkW_QueryInterface(sl, &IID_IPersistFile, (void **)&pf)) && pf) {
            HRESULT hr = IPersistFile_Load(pf, lnk_path, STGM_READ);
            CHECK(hr == S_OK, "fresh-stack ShellLink PersistFile::Load failed hr=0x%08lx", (unsigned long)hr);
            IPersistFile_Release(pf);
        }
        IShellLinkW_Release(sl);
    }

    CoUninitialize();
    return 0;
}

static void test_fresh_stack_guard_page(void)
{
    static const BYTE clsid_sl[16] = { 0x01,0x14,0x02,0x00,0x00,0x00,0x00,0x00,0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 };
    BYTE lnk[80] = { 0 };
    wr32_le(lnk + 0, 0x4C);
    memcpy(lnk + 4, clsid_sl, 16);
    WCHAR tmpdir[MAX_PATH] = { 0 }, path[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(path, MAX_PATH, L"%sh18_guard_%lu.lnk", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, lnk, sizeof(lnk), &wr, NULL);
        CloseHandle(hf);
        HANDLE th = CreateThread(NULL, 4096, fresh_stack_worker, path, 0, NULL);
        CHECK(th != NULL, "CreateThread fresh_stack_worker");
        if (th) {
            DWORD w = WaitForSingleObject(th, 5000);
            DWORD ec = 0xDEADu;
            GetExitCodeThread(th, &ec);
            CHECK(w == WAIT_OBJECT_0 && ec == 0, "fresh_stack_worker w=%lu ec=0x%lx", (unsigned long)w, (unsigned long)ec);
            CloseHandle(th);
        }
        DeleteFileW(path);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_msxml_rodata_iids();
    test_richedit_and_rtf_caps();
    test_mshtml_style_and_location_caps();
    test_shelllink_caps();
    test_winspool_ext_caps();
    test_fresh_stack_guard_page();

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H18_XMLRTF_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H18_XMLRTF_1440 OK\n");
    return 0;
}
