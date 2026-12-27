/*
 * Bug Hunt 21 Slice 4 P0/P1 COM & Marshaling Regression Test (test_h21_s4_p0_com_1440)
 * Covers:
 *   1. H21-S4-01 [P0] src/msxml.cpp: CharDataImpl unprobed BSTR/LONG* under LOCK + C-locale XPath/XSLT floats
 *   2. H21-S4-02 [P0] src/ole32_ext.cpp: ClassMoniker::IsEqual & DefaultHandler::forward_advise SelfPin + SEH leaks + 11 TT_EXPORTS
 *   3. H21-S4-03 [P0] src/urlmon.cpp: UriObj::IsEqual AppCall/com_slots/BSTR probes + tear-off CallRefs SEH leaks
 *   4. H21-S4-05 [P1] src/ole32_storage.cpp: create_docfile < 4 KiB stack frame (64 KiB thread stack)
 *   5. H21-S4-16 [P1] src/usrmarshal.cpp: BSTR_User* probes (BSTR *s, header b-4, payload b[0..len])
 *   6. H21-S4-17 [P1] src/ole32_propset.cpp: ReadMultiple/WriteMultiple safe resize & bounds
 *   7. H21-S4-18 [P1] src/orpc.cpp: STA/MTA marshal/unmarshal sanity with nothrow allocs
 *   8. H21-S4-21 [P1] src/rpcproxy.cpp: CStdStubBuffer_DebugServerQueryInterface & NdrDll* probes
 *   9. H21-S4-22 [P1] src/ole32_ole.cpp: 8 unprobed OLE32 registry/advise-holder TT_EXPORTS
 */
#define _WIN32_WINNT 0x0602
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <msxml2.h>
#include <shlwapi.h>
#include <urlmon.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
static void *g_noaccess = NULL;
static void *g_ro = NULL;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- Dual-arch SEH helper ---- */
struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static const CLSID MY_CLSID_DOMDocument30 = { 0xf5078f32, 0xc551, 0x11d3, { 0x89,0xb9,0x00,0x00,0xf8,0x1f,0xe2,0x21 } };
static const IID   MY_IID_IXMLDOMDocument = { 0x2933bf81, 0x7b36, 0x11d2, { 0xb2,0x0e,0x00,0xc0,0x4f,0x98,0x3e,0x60 } };
static const CLSID MY_CLSID_ClassMoniker  = { 0x0000031a, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const IID   MY_IID_IHttpNegotiate  = { 0x79eac9d2, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };
static const IID   MY_IID_IHttpNegotiate2 = { 0x4f9f9fcb, 0xe0f4, 0x48eb, { 0xb7,0xab,0xfa,0x2e,0xa9,0x36,0x5c,0xb4 } };
static const IID   MY_IID_IAuthenticate   = { 0x79eac9d0, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };
static const IID   MY_IID_IPropertySetStorage = { 0x0000013a, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID  MY_FMTID_Test = { 0x12345678, 0x1234, 0x5678, { 0x9a,0xbc,0xde,0xf0,0x12,0x34,0x56,0x78 } };

/* ================================================================== 1. H21-S4-01 msxml */

static void test_msxml_chardata_probes(void)
{
    IXMLDOMDocument *doc = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_DOMDocument30, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IXMLDOMDocument, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance DOMDocument30 hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    BSTR init = SysAllocString(L"hello");
    IXMLDOMText *txt = NULL;
    hr = IXMLDOMDocument_createTextNode(doc, init, &txt);
    SysFreeString(init);
    CHECK(SUCCEEDED(hr) && txt != NULL, "createTextNode hr=0x%08lx", (unsigned long)hr);
    if (txt) {
        /* Unprobed LONG* and BSTR under LOCK previously aborted with tt_host_fault_fatal */
        hr = IXMLDOMText_get_length(txt, (LONG *)g_ro);
        CHECK(FAILED(hr), "get_length(g_ro) expected failure, got 0x%08lx", (unsigned long)hr);
        hr = IXMLDOMText_get_length(txt, (LONG *)g_noaccess);
        CHECK(FAILED(hr), "get_length(g_noaccess) expected failure, got 0x%08lx", (unsigned long)hr);
        hr = IXMLDOMText_appendData(txt, (BSTR)g_noaccess);
        CHECK(FAILED(hr), "appendData(g_noaccess) expected failure, got 0x%08lx", (unsigned long)hr);
        hr = IXMLDOMText_insertData(txt, 0, (BSTR)g_noaccess);
        CHECK(FAILED(hr), "insertData(g_noaccess) expected failure, got 0x%08lx", (unsigned long)hr);
        hr = IXMLDOMText_replaceData(txt, 0, 1, (BSTR)g_noaccess);
        CHECK(FAILED(hr), "replaceData(g_noaccess) expected failure, got 0x%08lx", (unsigned long)hr);
        hr = IXMLDOMText_put_data(txt, (BSTR)g_noaccess);
        CHECK(FAILED(hr), "put_data(g_noaccess) expected failure, got 0x%08lx", (unsigned long)hr);

        /* Page-aligned BSTR edge case: b readable at offset 0 of RW page, b-4 in PAGE_NOACCESS */
        char *bpair = (char *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(bpair != NULL, "VirtualAlloc bpair");
        if (bpair) {
            DWORD oldp = 0;
            memcpy(bpair + 4096, L"abc", 8);
            VirtualProtect(bpair, 4096, PAGE_NOACCESS, &oldp);
            BSTR page_b = (BSTR)(bpair + 4096);
            hr = IXMLDOMText_appendData(txt, page_b);
            CHECK(FAILED(hr), "appendData(page_b with b-4 NOACCESS) expected failure, got 0x%08lx", (unsigned long)hr);
            VirtualFree(bpair, 0, MEM_RELEASE);
        }

        /* Valid operations still work intact */
        LONG len = -1;
        CHECK(IXMLDOMText_get_length(txt, &len) == S_OK && len == 5, "valid get_length=%ld", (long)len);
        BSTR add = SysAllocString(L" world");
        CHECK(IXMLDOMText_appendData(txt, add) == S_OK, "valid appendData");
        SysFreeString(add);
        BSTR ins = SysAllocString(L"!");
        CHECK(IXMLDOMText_insertData(txt, 11, ins) == S_OK, "valid insertData");
        SysFreeString(ins);
        BSTR rep = SysAllocString(L"H");
        CHECK(IXMLDOMText_replaceData(txt, 0, 1, rep) == S_OK, "valid replaceData");
        SysFreeString(rep);
        BSTR out = NULL;
        CHECK(IXMLDOMText_get_data(txt, &out) == S_OK && out && wcscmp(out, L"Hello world!") == 0, "valid get_data");
        if (out) SysFreeString(out);
        IXMLDOMText_Release(txt);
    }

    /* Sanity check XPath numeric predicate */
    BSTR xml = SysAllocString(L"<r><a v='1.5'/><a v='2.5'/></r>");
    VARIANT_BOOL ok = VARIANT_FALSE;
    CHECK(IXMLDOMDocument_loadXML(doc, xml, &ok) == S_OK && ok == VARIANT_TRUE, "loadXML");
    SysFreeString(xml);
    BSTR xp = SysAllocString(L"/r/a[@v > 2.0]");
    IXMLDOMNode *hit = NULL;
    CHECK(IXMLDOMDocument_selectSingleNode(doc, xp, &hit) == S_OK && hit != NULL, "selectSingleNode float");
    if (hit) IXMLDOMNode_Release(hit);
    SysFreeString(xp);

    IXMLDOMDocument_Release(doc);
}

/* ================================================================== 2. H21-S4-02 ole32_ext */

struct EvilMoniker {
    IMonikerVtbl *lpVtbl;
    LONG refs;
    IMoniker *target_to_release;
    int raise_in_save;
};

static HRESULT WINAPI em_qi(IMoniker *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMoniker)) {
        *ppv = This;
        ((struct EvilMoniker *)This)->refs++;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI em_addref(IMoniker *This) { return (ULONG)InterlockedIncrement(&((struct EvilMoniker *)This)->refs); }
static ULONG WINAPI em_release(IMoniker *This) { return (ULONG)InterlockedDecrement(&((struct EvilMoniker *)This)->refs); }
static HRESULT WINAPI em_get_clsid(IMoniker *This, CLSID *p) { (void)This; *p = MY_CLSID_ClassMoniker; return S_OK; }
static HRESULT WINAPI em_is_dirty(IMoniker *This) { (void)This; return S_FALSE; }
static HRESULT WINAPI em_load(IMoniker *This, IStream *s) { (void)This; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI em_save(IMoniker *This, IStream *s, BOOL f)
{
    (void)f;
    struct EvilMoniker *m = (struct EvilMoniker *)This;
    if (m->target_to_release) {
        IMoniker *t = m->target_to_release;
        m->target_to_release = NULL;
        IMoniker_Release(t);
    }
    if (m->raise_in_save) RaiseException(0xE0001440u, 0, 0, NULL);
    GUID g = MY_FMTID_Test;
    ULONG w = 0;
    IStream_Write(s, &g, sizeof(g), &w);
    return S_OK;
}
static HRESULT WINAPI em_stub(IMoniker *This) { (void)This; return E_NOTIMPL; }
static HRESULT WINAPI em_is_sys(IMoniker *This, DWORD *sys) { (void)This; *sys = 7 /* MKSYS_CLASSMONIKER */; return S_OK; }

static IMonikerVtbl g_em_vtbl = {
    em_qi, em_addref, em_release,
    em_get_clsid, em_is_dirty, em_load, em_save,
    (void *)em_stub, (void *)em_stub, (void *)em_stub, (void *)em_stub,
    (void *)em_stub, (void *)em_stub, (void *)em_stub, (void *)em_stub,
    (void *)em_stub, (void *)em_stub, (void *)em_stub, (void *)em_stub,
    (void *)em_stub, (void *)em_stub, (void *)em_stub, em_is_sys
};

struct cm_call_ctx { IMoniker *cm; IMoniker *other; HRESULT hr; };
static void cm_isequal_wrap(void *arg)
{
    struct cm_call_ctx *c = (struct cm_call_ctx *)arg;
    c->hr = IMoniker_IsEqual(c->cm, c->other);
}

/* Mock IDataObject + IClassFactory for DefaultHandler::forward_advise SelfPin + DUnadvise SEH */
struct EvilServer {
    IDataObjectVtbl *lpVtbl;
    LONG refs;
    IUnknown *handler_to_release;
    int raise_in_dunadvise;
};
static HRESULT WINAPI es_qi(IDataObject *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDataObject)) {
        *ppv = This;
        InterlockedIncrement(&((struct EvilServer *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI es_addref(IDataObject *This) { return (ULONG)InterlockedIncrement(&((struct EvilServer *)This)->refs); }
static ULONG WINAPI es_release(IDataObject *This) { return (ULONG)InterlockedDecrement(&((struct EvilServer *)This)->refs); }
static HRESULT WINAPI es_stub(IDataObject *This) { (void)This; return E_NOTIMPL; }
static HRESULT WINAPI es_dadvise(IDataObject *This, FORMATETC *f, DWORD a, IAdviseSink *s, DWORD *c)
{
    (void)f; (void)a; (void)s;
    struct EvilServer *es = (struct EvilServer *)This;
    if (es->handler_to_release) {
        IUnknown *h = es->handler_to_release;
        es->handler_to_release = NULL;
        IUnknown_Release(h);
    }
    if (c) *c = 77;
    return S_OK;
}
static HRESULT WINAPI es_dunadvise(IDataObject *This, DWORD c)
{
    (void)c;
    struct EvilServer *es = (struct EvilServer *)This;
    if (es->raise_in_dunadvise) RaiseException(0xE0001441u, 0, 0, NULL);
    return S_OK;
}
static IDataObjectVtbl g_es_vtbl = {
    es_qi, es_addref, es_release,
    (void *)es_stub, (void *)es_stub, (void *)es_stub, (void *)es_stub,
    (void *)es_stub, (void *)es_stub, es_dadvise, es_dunadvise, (void *)es_stub
};

struct EvilCF {
    IClassFactoryVtbl *lpVtbl;
    LONG refs;
    struct EvilServer *srv;
};
static HRESULT WINAPI ecf_qi(IClassFactory *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) {
        *ppv = This; InterlockedIncrement(&((struct EvilCF *)This)->refs); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ecf_addref(IClassFactory *This) { return (ULONG)InterlockedIncrement(&((struct EvilCF *)This)->refs); }
static ULONG WINAPI ecf_release(IClassFactory *This) { return (ULONG)InterlockedDecrement(&((struct EvilCF *)This)->refs); }
static HRESULT WINAPI ecf_create(IClassFactory *This, IUnknown *outer, REFIID riid, void **ppv)
{
    (void)outer;
    return es_qi((IDataObject *)((struct EvilCF *)This)->srv, riid, ppv);
}
static HRESULT WINAPI ecf_lock(IClassFactory *This, BOOL f) { (void)This; (void)f; return S_OK; }
static IClassFactoryVtbl g_ecf_vtbl = { ecf_qi, ecf_addref, ecf_release, ecf_create, ecf_lock };

struct DummySink { IAdviseSinkVtbl *lpVtbl; LONG refs; };
static HRESULT WINAPI ds_qi(IAdviseSink *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IAdviseSink)) {
        *ppv = This; InterlockedIncrement(&((struct DummySink *)This)->refs); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ds_addref(IAdviseSink *This) { return (ULONG)InterlockedIncrement(&((struct DummySink *)This)->refs); }
static ULONG WINAPI ds_release(IAdviseSink *This) { return (ULONG)InterlockedDecrement(&((struct DummySink *)This)->refs); }
static void WINAPI ds_nop(IAdviseSink *This) { (void)This; }
static IAdviseSinkVtbl g_ds_vtbl = { ds_qi, ds_addref, ds_release, (void *)ds_nop, (void *)ds_nop, (void *)ds_nop, (void *)ds_nop, (void *)ds_nop };

struct dh_unadv_ctx { IDataObject *dobj; DWORD conn; };
static void dh_dunadvise_wrap(void *arg)
{
    struct dh_unadv_ctx *c = (struct dh_unadv_ctx *)arg;
    IDataObject_DUnadvise(c->dobj, c->conn);
}

/* Mock IDataObject for OleCreateStaticFromData iid TOCTOU (unmaps iid page inside GetData) */
struct UnmapIidObj {
    IDataObjectVtbl *lpVtbl;
    LONG refs;
    void *iid_page;
};
static HRESULT WINAPI ui_qi(IDataObject *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDataObject)) {
        *ppv = This; InterlockedIncrement(&((struct UnmapIidObj *)This)->refs); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ui_addref(IDataObject *This) { return (ULONG)InterlockedIncrement(&((struct UnmapIidObj *)This)->refs); }
static ULONG WINAPI ui_release(IDataObject *This) { return (ULONG)InterlockedDecrement(&((struct UnmapIidObj *)This)->refs); }
static HRESULT WINAPI ui_qgd(IDataObject *This, FORMATETC *f)
{
    (void)This;
    return (f && f->cfFormat == CF_DIB) ? S_OK : DV_E_FORMATETC;
}
static HRESULT WINAPI ui_getdata(IDataObject *This, FORMATETC *f, STGMEDIUM *m)
{
    struct UnmapIidObj *u = (struct UnmapIidObj *)This;
    if (!f || f->cfFormat != CF_DIB || !m) return DV_E_FORMATETC;
    if (u->iid_page) {
        VirtualFree(u->iid_page, 0, MEM_RELEASE);
        u->iid_page = NULL;
    }
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 44);
    if (!hg) return E_OUTOFMEMORY;
    BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)GlobalLock(hg);
    bih->biSize = sizeof(BITMAPINFOHEADER);
    bih->biWidth = 1;
    bih->biHeight = 1;
    bih->biPlanes = 1;
    bih->biBitCount = 32;
    GlobalUnlock(hg);
    m->tymed = TYMED_HGLOBAL;
    m->hGlobal = hg;
    m->pUnkForRelease = NULL;
    return S_OK;
}
static IDataObjectVtbl g_ui_vtbl = {
    ui_qi, ui_addref, ui_release,
    ui_getdata, (void *)es_stub, ui_qgd, (void *)es_stub,
    (void *)es_stub, (void *)es_stub, (void *)es_stub, (void *)es_stub, (void *)es_stub
};

static void test_ole32_ext_fixes(void)
{
    /* 2a. ClassMoniker::IsEqual SelfPin + SEH unwind */
    IMoniker *cm = NULL;
    CHECK(CreateClassMoniker(&MY_FMTID_Test, &cm) == S_OK && cm != NULL, "CreateClassMoniker");
    if (cm) {
        struct EvilMoniker em = { &g_em_vtbl, 1, cm, 0 };
        /* Release last external ref to cm inside other->Save -> must not UAF */
        HRESULT hr = IMoniker_IsEqual(cm, (IMoniker *)&em);
        CHECK(hr == S_OK, "ClassMoniker::IsEqual re-entrant release hr=0x%08lx", (unsigned long)hr);
    }
    cm = NULL;
    CHECK(CreateClassMoniker(&MY_FMTID_Test, &cm) == S_OK && cm != NULL, "CreateClassMoniker 2");
    if (cm) {
        struct EvilMoniker em = { &g_em_vtbl, 1, NULL, 1 };
        struct cm_call_ctx ctx = { cm, (IMoniker *)&em, E_FAIL };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(cm_isequal_wrap, &ctx, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001440u, "ClassMoniker::IsEqual SEH caught=%d code=0x%08lx", caught, (unsigned long)sn.code);
        IMoniker_Release(cm);
    }

    /* 2b. DefaultHandler::forward_advise SelfPin + DUnadvise SEH leak */
    struct EvilServer srv = { &g_es_vtbl, 1, NULL, 0 };
    struct EvilCF cf = { &g_ecf_vtbl, 1, &srv };
    struct DummySink sink = { &g_ds_vtbl, 1 };
    IDataObject *dh = NULL;
    HRESULT hr = OleCreateEmbeddingHelper(&MY_FMTID_Test, NULL, 0, (IClassFactory *)&cf, &IID_IDataObject, (void **)&dh);
    CHECK(SUCCEEDED(hr) && dh != NULL, "OleCreateEmbeddingHelper hr=0x%08lx", (unsigned long)hr);
    if (dh) {
        /* Test SEH unwind in DUnadvise does not leak srv refcount */
        FORMATETC fe = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        DWORD conn = 0;
        CHECK(IDataObject_DAdvise(dh, &fe, 0, (IAdviseSink *)&sink, &conn) == S_OK && conn != 0, "DH DAdvise");
        LONG refs_before_unadv = srv.refs;
        srv.raise_in_dunadvise = 1;
        struct dh_unadv_ctx uctx = { dh, conn };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(dh_dunadvise_wrap, &uctx, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001441u, "DH DUnadvise SEH caught=%d code=0x%08lx", caught, (unsigned long)sn.code);
        CHECK(srv.refs == refs_before_unadv, "DH DUnadvise SEH leaked srv ref (%ld vs %ld)", (long)srv.refs, (long)refs_before_unadv);
        srv.raise_in_dunadvise = 0;

        /* Test re-entrant Release of DefaultHandler inside srv->DAdvise (forward_advise SelfPin) */
        srv.handler_to_release = (IUnknown *)dh;
        conn = 0;
        hr = IDataObject_DAdvise(dh, &fe, 0, (IAdviseSink *)&sink, &conn);
        CHECK(hr == S_OK, "DH forward_advise re-entrant release hr=0x%08lx", (unsigned long)hr);
    }

    /* 2c. 11 unprobed TT_EXPORTS in src/ole32_ext.cpp */
    HMODULE ole32 = GetModuleHandleW(L"ole32.dll");
    CHECK(ole32 != NULL, "ole32.dll loaded");
    if (ole32) {
        typedef HRESULT (WINAPI *p_CoGetCallerTID)(DWORD *);
        typedef HRESULT (WINAPI *p_CoGetCurrentLogicalThreadId)(GUID *);
        typedef BOOL    (WINAPI *p_CoIsOle1Class)(const GUID *);
        typedef HRESULT (WINAPI *p_CoGetActivationState)(GUID, DWORD, DWORD *);
        typedef HRESULT (WINAPI *p_DllGetClassObject)(const GUID *, const GUID *, void **);
        typedef HGLOBAL (WINAPI *p_OleMetafilePictFromIconAndLabel)(HICON, LPOLESTR, LPOLESTR, UINT);
        p_CoGetCallerTID f_tid = (p_CoGetCallerTID)GetProcAddress(ole32, "CoGetCallerTID");
        p_CoGetCurrentLogicalThreadId f_ltid = (p_CoGetCurrentLogicalThreadId)GetProcAddress(ole32, "CoGetCurrentLogicalThreadId");
        p_CoIsOle1Class f_ole1 = (p_CoIsOle1Class)GetProcAddress(ole32, "CoIsOle1Class");
        p_CoGetActivationState f_act = (p_CoGetActivationState)GetProcAddress(ole32, "CoGetActivationState");
        p_DllGetClassObject f_dgco = (p_DllGetClassObject)GetProcAddress(ole32, "DllGetClassObject");
        p_OleMetafilePictFromIconAndLabel f_mfp = (p_OleMetafilePictFromIconAndLabel)GetProcAddress(ole32, "OleMetafilePictFromIconAndLabel");

        if (f_tid) CHECK(FAILED(f_tid((DWORD *)g_ro)), "CoGetCallerTID(g_ro)");
        if (f_ltid) CHECK(FAILED(f_ltid((GUID *)g_ro)), "CoGetCurrentLogicalThreadId(g_ro)");
        if (f_ole1) CHECK(f_ole1((const GUID *)g_noaccess) == FALSE, "CoIsOle1Class(g_noaccess)");
        if (f_act) CHECK(FAILED(f_act(GUID_NULL, 0, (DWORD *)g_ro)), "CoGetActivationState(g_ro)");
        void *pv = NULL;
        if (f_dgco) {
            CHECK(FAILED(f_dgco((const GUID *)g_noaccess, &IID_IUnknown, &pv)), "ole32 DllGetClassObject(bad clsid)");
            CHECK(FAILED(f_dgco(&GUID_NULL, &IID_IUnknown, (void **)g_ro)), "ole32 DllGetClassObject(g_ro)");
        }
        CHECK(FAILED(OleCreateDefaultHandler((const GUID *)g_noaccess, NULL, &IID_IUnknown, &pv)), "OleCreateDefaultHandler(bad clsid)");
        CHECK(FAILED(OleCreateDefaultHandler(&GUID_NULL, NULL, &IID_IUnknown, (void **)g_ro)), "OleCreateDefaultHandler(g_ro)");
        CHECK(FAILED(OleCreateLink((IMoniker *)g_ro, (const GUID *)g_noaccess, 0, NULL, NULL, (IStorage *)g_ro, &pv)), "OleCreateLink(bad iid)");
        CHECK(FAILED(OleCreateLink((IMoniker *)g_ro, &IID_IUnknown, 0, NULL, NULL, (IStorage *)g_ro, (void **)g_ro)), "OleCreateLink(g_ro)");
        CHECK(FAILED(OleCreateLinkFromData((IDataObject *)&srv, (const GUID *)g_noaccess, 0, NULL, NULL, (IStorage *)g_ro, &pv)), "OleCreateLinkFromData(bad iid)");
        CHECK(FAILED(OleCreateLinkFromData((IDataObject *)&srv, &IID_IUnknown, 0, NULL, NULL, (IStorage *)g_ro, (void **)g_ro)), "OleCreateLinkFromData(g_ro)");
        CHECK(FAILED(OleCreateLinkToFile((const WCHAR *)g_noaccess, &IID_IUnknown, 0, NULL, NULL, (IStorage *)g_ro, &pv)), "OleCreateLinkToFile(bad file)");
        CHECK(FAILED(OleCreateLinkToFile(L"C:\\x", &IID_IUnknown, 0, NULL, NULL, (IStorage *)g_ro, (void **)g_ro)), "OleCreateLinkToFile(g_ro)");
        HICON hi = LoadIconW(NULL, (LPCWSTR)IDI_APPLICATION);
        if (f_mfp && hi) CHECK(f_mfp(hi, (LPOLESTR)g_noaccess, NULL, 0) == NULL, "OleMetafilePictFromIconAndLabel(g_noaccess)");
        IEnumFORMATETC *ef = NULL;
        CHECK(FAILED(OleRegEnumFormatEtc((const GUID *)g_noaccess, 1, &ef)), "OleRegEnumFormatEtc(bad clsid)");
        CHECK(FAILED(OleRegEnumFormatEtc(&GUID_NULL, 1, (IEnumFORMATETC **)g_ro)), "OleRegEnumFormatEtc(g_ro)");

        /* R1 finding #2: OleCreateStaticFromData unmapping iid inside GetData (TOCTOU) */
        GUID *iid_mem = (GUID *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        IStorage *stg = NULL;
        CHECK(iid_mem != NULL && StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg) == S_OK && stg != NULL, "OleCreateStaticFromData setup");
        if (iid_mem && stg) {
            *iid_mem = IID_IUnknown;
            struct UnmapIidObj uobj = { &g_ui_vtbl, 1, iid_mem };
            IUnknown *out_unk = NULL;
            hr = OleCreateStaticFromData((IDataObject *)&uobj, iid_mem, OLERENDER_DRAW, NULL, NULL, stg, (void **)&out_unk);
            CHECK(SUCCEEDED(hr) && out_unk != NULL && uobj.iid_page == NULL, "OleCreateStaticFromData unmapped iid hr=0x%08lx", (unsigned long)hr);
            if (out_unk) IUnknown_Release(out_unk);
            if (uobj.iid_page) VirtualFree(uobj.iid_page, 0, MEM_RELEASE);
            IStorage_Release(stg);
        } else {
            if (iid_mem) VirtualFree(iid_mem, 0, MEM_RELEASE);
            if (stg) IStorage_Release(stg);
        }
    }
}

/* ================================================================== 3. H21-S4-03 urlmon */

struct FakeUri {
    IUriVtbl *lpVtbl;
    LONG refs;
    int mode; /* 0 = bogus BSTR, 1 = raise SEH, 2 = valid matching URL */
};
static HRESULT WINAPI fu_qi(IUri *This, REFIID riid, void **ppv) { (void)This; (void)riid; *ppv = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fu_addref(IUri *This) { return (ULONG)InterlockedIncrement(&((struct FakeUri *)This)->refs); }
static ULONG WINAPI fu_release(IUri *This) { return (ULONG)InterlockedDecrement(&((struct FakeUri *)This)->refs); }
static HRESULT WINAPI fu_get_raw(IUri *This, BSTR *out)
{
    struct FakeUri *u = (struct FakeUri *)This;
    if (u->mode == 0) { *out = (BSTR)g_noaccess; return S_OK; }
    if (u->mode == 1) { RaiseException(0xE0001442u, 0, 0, NULL); }
    *out = SysAllocString(L"http://example.com/");
    return S_OK;
}
static HRESULT WINAPI fu_get_abs(IUri *This, BSTR *out) { (void)This; *out = NULL; return S_FALSE; }
static HRESULT WINAPI fu_get_disp(IUri *This, BSTR *out) { (void)This; *out = NULL; return S_FALSE; }
static HRESULT WINAPI fu_get_scheme(IUri *This, DWORD *out) { (void)This; *out = URL_SCHEME_HTTP; return S_OK; }

/* Sparse vtable: only IUnknown + GetAbsoluteUri(7), GetDisplayUri(9), GetRawUri(18), GetScheme(24) populated */
static IUriVtbl g_fu_vtbl;

struct uri_eq_ctx { IUri *real_u; IUri *fake_u; BOOL eq; HRESULT hr; };
static void uri_eq_wrap(void *arg)
{
    struct uri_eq_ctx *c = (struct uri_eq_ctx *)arg;
    c->hr = IUri_IsEqual(c->real_u, c->fake_u, &c->eq);
}

/* Mock IBindStatusCallback + IHttpNegotiate2 + IAuthenticate to test tear-off CallRefs SEH unwind */
struct MockNeg {
    IHttpNegotiate2Vtbl *lpVtbl;
    LONG refs;
};
static HRESULT WINAPI mn_qi(IHttpNegotiate2 *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &MY_IID_IHttpNegotiate) || IsEqualIID(riid, &MY_IID_IHttpNegotiate2)) {
        *ppv = This; InterlockedIncrement(&((struct MockNeg *)This)->refs); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mn_addref(IHttpNegotiate2 *This) { return (ULONG)InterlockedIncrement(&((struct MockNeg *)This)->refs); }
static ULONG WINAPI mn_release(IHttpNegotiate2 *This) { return (ULONG)InterlockedDecrement(&((struct MockNeg *)This)->refs); }
static HRESULT WINAPI mn_begin(IHttpNegotiate2 *This, LPCWSTR a, LPCWSTR b, DWORD c, LPWSTR *d) { (void)This; (void)a; (void)b; (void)c; (void)d; RaiseException(0xE0001443u, 0, 0, NULL); return S_OK; }
static HRESULT WINAPI mn_resp(IHttpNegotiate2 *This, DWORD a, LPCWSTR b, LPCWSTR c, LPWSTR *d) { (void)This; (void)a; (void)b; (void)c; (void)d; RaiseException(0xE0001444u, 0, 0, NULL); return S_OK; }
static HRESULT WINAPI mn_secid(IHttpNegotiate2 *This, BYTE *a, DWORD *b, DWORD_PTR c) { (void)This; (void)a; (void)b; (void)c; RaiseException(0xE0001445u, 0, 0, NULL); return S_OK; }
static IHttpNegotiate2Vtbl g_mn_vtbl = { mn_qi, mn_addref, mn_release, mn_begin, mn_resp, mn_secid };

struct MockAuth {
    IAuthenticateVtbl *lpVtbl;
    LONG refs;
};
static HRESULT WINAPI ma_qi(IAuthenticate *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &MY_IID_IAuthenticate)) {
        *ppv = This; InterlockedIncrement(&((struct MockAuth *)This)->refs); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ma_addref(IAuthenticate *This) { return (ULONG)InterlockedIncrement(&((struct MockAuth *)This)->refs); }
static ULONG WINAPI ma_release(IAuthenticate *This) { return (ULONG)InterlockedDecrement(&((struct MockAuth *)This)->refs); }
static HRESULT WINAPI ma_auth(IAuthenticate *This, HWND *a, LPWSTR *b, LPWSTR *c) { (void)This; (void)a; (void)b; (void)c; RaiseException(0xE0001446u, 0, 0, NULL); return S_OK; }
static IAuthenticateVtbl g_ma_vtbl = { ma_qi, ma_addref, ma_release, ma_auth };

struct MockBsc {
    IBindStatusCallbackVtbl *lpVtbl;
    LONG refs;
    struct MockNeg *neg;
    struct MockAuth *auth;
};
static HRESULT WINAPI mb_qi(IBindStatusCallback *This, REFIID riid, void **ppv)
{
    struct MockBsc *m = (struct MockBsc *)This;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IBindStatusCallback)) {
        *ppv = This; InterlockedIncrement(&m->refs); return S_OK;
    }
    if (IsEqualIID(riid, &MY_IID_IHttpNegotiate) || IsEqualIID(riid, &MY_IID_IHttpNegotiate2))
        return mn_qi((IHttpNegotiate2 *)m->neg, riid, ppv);
    if (IsEqualIID(riid, &MY_IID_IAuthenticate))
        return ma_qi((IAuthenticate *)m->auth, riid, ppv);
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mb_addref(IBindStatusCallback *This) { return (ULONG)InterlockedIncrement(&((struct MockBsc *)This)->refs); }
static ULONG WINAPI mb_release(IBindStatusCallback *This) { return (ULONG)InterlockedDecrement(&((struct MockBsc *)This)->refs); }
static HRESULT WINAPI mb_stub(IBindStatusCallback *This) { (void)This; return E_NOTIMPL; }
static IBindStatusCallbackVtbl g_mb_vtbl = {
    mb_qi, mb_addref, mb_release,
    (void *)mb_stub, (void *)mb_stub, (void *)mb_stub, (void *)mb_stub,
    (void *)mb_stub, (void *)mb_stub, (void *)mb_stub, (void *)mb_stub
};

static void wrap_on_resp(void *arg) { LPWSTR out = NULL; IHttpNegotiate2_OnResponse((IHttpNegotiate2 *)arg, 200, L"", L"", &out); }
static void wrap_secid(void *arg) { BYTE b[16]; DWORD n = 16; IHttpNegotiate2_GetRootSecurityId((IHttpNegotiate2 *)arg, b, &n, 0); }
static void wrap_auth(void *arg) { HWND hw = NULL; LPWSTR u = NULL, p = NULL; IAuthenticate_Authenticate((IAuthenticate *)arg, &hw, &u, &p); }

static void test_urlmon_fixes(void)
{
    memset(&g_fu_vtbl, 0, sizeof(g_fu_vtbl));
    g_fu_vtbl.QueryInterface = fu_qi;
    g_fu_vtbl.AddRef = fu_addref;
    g_fu_vtbl.Release = fu_release;
    g_fu_vtbl.GetAbsoluteUri = fu_get_abs;
    g_fu_vtbl.GetDisplayUri = fu_get_disp;
    g_fu_vtbl.GetRawUri = fu_get_raw;
    g_fu_vtbl.GetScheme = fu_get_scheme;

    IUri *u = NULL;
    HRESULT hr = CreateUri(L"http://example.com/", Uri_CREATE_CANONICALIZE, 0, &u);
    CHECK(SUCCEEDED(hr) && u != NULL, "CreateUri hr=0x%08lx", (unsigned long)hr);
    if (u) {
        /* Sparse mock returning bogus BSTR: must not crash */
        struct FakeUri fu = { &g_fu_vtbl, 1, 0 };
        BOOL eq = TRUE;
        hr = IUri_IsEqual(u, (IUri *)&fu, &eq);
        CHECK(hr == S_OK && eq == FALSE, "IUri::IsEqual bogus BSTR hr=0x%08lx eq=%d", (unsigned long)hr, (int)eq);

        /* Sparse mock raising SEH: must unwind cleanly via AppCall */
        fu.mode = 1;
        struct uri_eq_ctx uctx = { u, (IUri *)&fu, FALSE, E_FAIL };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(uri_eq_wrap, &uctx, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001442u, "IUri::IsEqual SEH caught=%d code=0x%08lx", caught, (unsigned long)sn.code);

        /* Sparse mock returning matching URL */
        fu.mode = 2;
        eq = FALSE;
        hr = IUri_IsEqual(u, (IUri *)&fu, &eq);
        CHECK(hr == S_OK && eq == TRUE, "IUri::IsEqual sparse match hr=0x%08lx eq=%d", (unsigned long)hr, (int)eq);

        IUri_Release(u);
    }

    /* BindStatusCallbackHolder tear-off CallRefs SEH unwind leak test */
    IBindCtx *bc = NULL;
    CHECK(CreateBindCtx(0, &bc) == S_OK && bc != NULL, "CreateBindCtx");
    if (bc) {
        struct MockNeg neg = { &g_mn_vtbl, 1 };
        struct MockAuth auth = { &g_ma_vtbl, 1 };
        struct MockBsc bsc = { &g_mb_vtbl, 1, &neg, &auth };
        IBindStatusCallback *prev = NULL;
        hr = RegisterBindStatusCallback(bc, (IBindStatusCallback *)&bsc, &prev, 0);
        CHECK(SUCCEEDED(hr), "RegisterBindStatusCallback hr=0x%08lx", (unsigned long)hr);
        IUnknown *holder = NULL;
        hr = IBindCtx_GetObjectParam(bc, (LPOLESTR)L"_BSCB_Holder_", &holder);
        CHECK(SUCCEEDED(hr) && holder != NULL, "GetObjectParam _BSCB_Holder_ hr=0x%08lx", (unsigned long)hr);
        if (holder) {
            IHttpNegotiate2 *hn2 = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(holder, &MY_IID_IHttpNegotiate2, (void **)&hn2)) && hn2) {
                LONG base = neg.refs;
                struct seh_node sn = { 0, 0 };
                int c1 = seh_call(wrap_on_resp, hn2, &sn);
                CHECK(c1 == 1 && sn.code == 0xE0001444u, "OnResponse SEH caught=%d", c1);
                CHECK(neg.refs == base, "OnResponse SEH leaked MockNeg (%ld vs %ld)", (long)neg.refs, (long)base);
                sn.asked = 0; sn.code = 0;
                int c2 = seh_call(wrap_secid, hn2, &sn);
                CHECK(c2 == 1 && sn.code == 0xE0001445u, "GetRootSecurityId SEH caught=%d", c2);
                CHECK(neg.refs == base, "GetRootSecurityId SEH leaked MockNeg (%ld vs %ld)", (long)neg.refs, (long)base);
                IHttpNegotiate2_Release(hn2);
            }
            IAuthenticate *au = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(holder, &MY_IID_IAuthenticate, (void **)&au)) && au) {
                LONG base = auth.refs;
                struct seh_node sn = { 0, 0 };
                int c3 = seh_call(wrap_auth, au, &sn);
                CHECK(c3 == 1 && sn.code == 0xE0001446u, "Authenticate SEH caught=%d", c3);
                CHECK(auth.refs == base, "Authenticate SEH leaked MockAuth (%ld vs %ld)", (long)auth.refs, (long)base);
                IAuthenticate_Release(au);
            }
            IUnknown_Release(holder);
        }
        IBindCtx_Release(bc);
    }
}

/* ================================================================== 4. H21-S4-05 ole32_storage 64KiB stack */

static DWORD WINAPI stg_64k_thread(void *arg)
{
    int *ok = (int *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    if (SUCCEEDED(hr) && stg) {
        *ok = 1;
        IStorage_Release(stg);
    }
    CoUninitialize();
    return 0;
}

static void test_storage_small_stack(void)
{
    int ok = 0;
    HANDLE th = CreateThread(NULL, 65536, stg_64k_thread, &ok, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(th != NULL, "CreateThread 64KiB");
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "stg_64k_thread wait");
        CloseHandle(th);
    }
    CHECK(ok == 1, "StgCreateDocfile(NULL) on 64KiB stack");
}

/* ================================================================== 5. H21-S4-16 usrmarshal BSTR_User* */

struct bstr_u_ctx {
    ULONG flags;
    BYTE *buf;
    BSTR *s;
    int op; /* 0=Size, 1=Marshal, 2=Unmarshal, 3=Free */
};
static void bstr_user_wrap(void *arg)
{
    struct bstr_u_ctx *c = (struct bstr_u_ctx *)arg;
    if (c->op == 0) BSTR_UserSize(&c->flags, 0, c->s);
    else if (c->op == 1) BSTR_UserMarshal(&c->flags, c->buf, c->s);
    else if (c->op == 2) BSTR_UserUnmarshal(&c->flags, c->buf, c->s);
    else BSTR_UserFree(&c->flags, c->s);
}

static void test_usrmarshal_bstr_probes(void)
{
    BYTE wire[64] = { 0 };
    /* Prepare a valid wire null-BSTR for Unmarshal tests */
    ULONG flags = 3; /* MSHCTX_INPROC */
    BSTR null_b = NULL;
    BSTR_UserMarshal(&flags, wire, &null_b);

    /* Unmapped BSTR *s */
    for (int op = 0; op < 4; op++) {
        struct bstr_u_ctx ctx = { 3, wire, (BSTR *)g_noaccess, op };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(bstr_user_wrap, &ctx, &sn);
        CHECK(caught == 1 && sn.code == STATUS_ACCESS_VIOLATION, "BSTR_User op=%d unmapped s caught=%d code=0x%08lx", op, caught, (unsigned long)sn.code);
    }

    /* Read-only BSTR *s for Unmarshal and Free */
    for (int op = 2; op < 4; op++) {
        struct bstr_u_ctx ctx = { 3, wire, (BSTR *)g_ro, op };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(bstr_user_wrap, &ctx, &sn);
        CHECK(caught == 1 && sn.code == STATUS_ACCESS_VIOLATION, "BSTR_User op=%d ro s caught=%d code=0x%08lx", op, caught, (unsigned long)sn.code);
    }

    /* Valid BSTR *s pointing to unreadable header (b - 4 unmapped) */
    BSTR bad_hdr = (BSTR)((char *)g_noaccess + 4);
    for (int op = 0; op < 4; op++) {
        struct bstr_u_ctx ctx = { 3, wire, &bad_hdr, op };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(bstr_user_wrap, &ctx, &sn);
        CHECK(caught == 1 && sn.code == STATUS_ACCESS_VIOLATION, "BSTR_User op=%d bad hdr caught=%d code=0x%08lx", op, caught, (unsigned long)sn.code);
    }

    /* Valid header at end of RW page claiming payload crossing into adjacent NOACCESS guard page */
    char *pair = (char *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pair != NULL, "VirtualAlloc 2-page pair");
    if (pair) {
        DWORD oldp = 0;
        VirtualProtect(pair + 4096, 4096, PAGE_NOACCESS, &oldp);
        DWORD *hdr = (DWORD *)(pair + 4096 - 8);
        *hdr = 32; /* claims 32 bytes, only 4 bytes readable before NOACCESS page */
        BSTR trunc_b = (BSTR)(hdr + 1);
        BYTE big_wire[64] = { 0 };
        struct bstr_u_ctx ctx = { 3, big_wire, &trunc_b, 1 };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(bstr_user_wrap, &ctx, &sn);
        CHECK(caught == 1 && sn.code == STATUS_ACCESS_VIOLATION, "BSTR_UserMarshal truncated payload caught=%d code=0x%08lx", caught, (unsigned long)sn.code);
        VirtualFree(pair, 0, MEM_RELEASE);
    }

    /* Page-aligned BSTR edge case: b readable at offset 0 of RW page, b-4 in PAGE_NOACCESS */
    char *bpair = (char *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(bpair != NULL, "VirtualAlloc usrmarshal bpair");
    if (bpair) {
        DWORD oldp = 0;
        memcpy(bpair + 4096, L"xyz", 8);
        VirtualProtect(bpair, 4096, PAGE_NOACCESS, &oldp);
        BSTR page_b = (BSTR)(bpair + 4096);
        for (int op = 0; op < 4; op++) {
            struct bstr_u_ctx ctx = { 3, wire, &page_b, op };
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(bstr_user_wrap, &ctx, &sn);
            CHECK(caught == 1 && sn.code == STATUS_ACCESS_VIOLATION, "BSTR_User op=%d page_b(b-4 NOACCESS) caught=%d code=0x%08lx", op, caught, (unsigned long)sn.code);
        }
        VirtualFree(bpair, 0, MEM_RELEASE);
    }

    /* Normal round-trip sanity */
    BSTR orig = SysAllocString(L"hello");
    ULONG sz = BSTR_UserSize(&flags, 0, &orig);
    CHECK(sz == 12 + 10, "BSTR_UserSize normal=%lu", (unsigned long)sz);
    BYTE *end = BSTR_UserMarshal(&flags, wire, &orig);
    BSTR out = NULL;
    BYTE *uend = BSTR_UserUnmarshal(&flags, wire, &out);
    CHECK(uend == end && out && wcscmp(out, L"hello") == 0, "BSTR_UserUnmarshal normal");
    BSTR_UserFree(&flags, &out);
    CHECK(out == NULL, "BSTR_UserFree normal");
    SysFreeString(orig);
}

/* ================================================================== 6. H21-S4-17 ole32_propset */

static void test_propset_fixes(void)
{
    IStorage *stg = NULL;
    CHECK(StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg) == S_OK && stg, "StgCreateDocfile for propset");
    if (!stg) return;
    IPropertySetStorage *pss = NULL;
    HRESULT hr = StgCreatePropSetStg(stg, 0, &pss);
    CHECK(SUCCEEDED(hr) && pss != NULL, "StgCreatePropSetStg hr=0x%08lx", (unsigned long)hr);
    if (pss) {
        IPropertyStorage *ps = NULL;
        hr = IPropertySetStorage_Create(pss, &MY_FMTID_Test, NULL, PROPSETFLAG_DEFAULT, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps);
        CHECK(SUCCEEDED(hr) && ps != NULL, "IPropertySetStorage::Create hr=0x%08lx", (unsigned long)hr);
        if (ps) {
            PROPSPEC spec = { PRSPEC_PROPID, { 2 } };
            PROPVARIANT pv;
            PropVariantInit(&pv);
            pv.vt = VT_UI4;
            pv.ulVal = 0x1440u;
            CHECK(IPropertyStorage_WriteMultiple(ps, 1, &spec, &pv, 2) == S_OK, "WriteMultiple valid");
            PROPVARIANT out;
            PropVariantInit(&out);
            CHECK(IPropertyStorage_ReadMultiple(ps, 1, &spec, &out) == S_OK && out.vt == VT_UI4 && out.ulVal == 0x1440u, "ReadMultiple valid");
            PropVariantClear(&out);
            /* Huge n with unmapped array must return E_POINTER/E_OUTOFMEMORY, never abort */
            CHECK(FAILED(IPropertyStorage_ReadMultiple(ps, 0x40000000u, &spec, &out)), "ReadMultiple huge n");
            CHECK(FAILED(IPropertyStorage_WriteMultiple(ps, 0x40000000u, &spec, &pv, 2)), "WriteMultiple huge n");
            PROPID pid = 2;
            LPOLESTR pnm = (LPOLESTR)L"prop2";
            LPOLESTR rnm = NULL;
            CHECK(IPropertyStorage_WritePropertyNames(ps, 1, &pid, &pnm) == S_OK, "WritePropertyNames valid");
            CHECK(IPropertyStorage_ReadPropertyNames(ps, 1, &pid, &rnm) == S_OK && rnm && wcscmp(rnm, L"prop2") == 0, "ReadPropertyNames valid");
            if (rnm) CoTaskMemFree(rnm);
            CHECK(FAILED(IPropertyStorage_WritePropertyNames(ps, 0x40000000u, &pid, &pnm)), "WritePropertyNames huge n");
            CHECK(FAILED(IPropertyStorage_ReadPropertyNames(ps, 0x40000000u, &pid, &rnm)), "ReadPropertyNames huge n");
            CHECK(FAILED(IPropertyStorage_DeletePropertyNames(ps, 0x40000000u, &pid)), "DeletePropertyNames huge n");
            CHECK(IPropertyStorage_DeletePropertyNames(ps, 1, &pid) == S_OK, "DeletePropertyNames valid");
            IPropertyStorage_Release(ps);
        }
        IPropertySetStorage_Release(pss);
    }
    IStorage_Release(stg);
}

/* ================================================================== 7. H21-S4-18 orpc sanity */

static DWORD WINAPI orpc_unmarshal_thread(void *arg)
{
    IStream *stm = (IStream *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IMoniker *mk = NULL;
    HRESULT hr = CoGetInterfaceAndReleaseStream(stm, &IID_IMoniker, (void **)&mk);
    if (SUCCEEDED(hr) && mk) {
        IMoniker_Release(mk);
    }
    CoUninitialize();
    return SUCCEEDED(hr) ? 1u : 0u;
}

static void test_orpc_sanity(void)
{
    IMoniker *cm = NULL;
    CHECK(CreateClassMoniker(&MY_FMTID_Test, &cm) == S_OK && cm != NULL, "CreateClassMoniker for orpc");
    if (!cm) return;
    IStream *stm = NULL;
    HRESULT hr = CoMarshalInterThreadInterfaceInStream(&IID_IMoniker, (IUnknown *)cm, &stm);
    CHECK(SUCCEEDED(hr) && stm != NULL, "CoMarshalInterThreadInterfaceInStream hr=0x%08lx", (unsigned long)hr);
    if (stm) {
        HANDLE th = CreateThread(NULL, 0, orpc_unmarshal_thread, stm, 0, NULL);
        CHECK(th != NULL, "orpc thread");
        if (th) {
            DWORD code = 0;
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "orpc thread wait");
            GetExitCodeThread(th, &code);
            CHECK(code == 1u, "orpc unmarshal exit=%lu", (unsigned long)code);
            CloseHandle(th);
        }
    }
    IMoniker_Release(cm);
}

/* ================================================================== 8. H21-S4-21 rpcproxy */

struct ndr_gco_ctx {
    HRESULT (WINAPI *fn)(const GUID *, const GUID *, void **, const void **, const GUID *, void *);
    const void **list;
    void *factory;
    void *out;
    HRESULT hr;
};
static void ndr_gco_call(void *p)
{
    struct ndr_gco_ctx *c = (struct ndr_gco_ctx *)p;
    c->hr = c->fn(&GUID_NULL, &IID_IUnknown, &c->out, c->list, NULL, c->factory);
}

static void test_rpcproxy_probes(void)
{
    HMODULE rpc = LoadLibraryW(L"rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibraryW rpcrt4.dll");
    if (!rpc) return;

    typedef HRESULT (WINAPI *p_DbgQI)(void *, void **);
    typedef HRESULT (WINAPI *p_CanUnload)(void *);
    typedef HRESULT (WINAPI *p_RegProxy)(HMODULE, const void **, const GUID *);
    typedef HRESULT (WINAPI *p_GetClsObj)(const GUID *, const GUID *, void **, const void **, const GUID *, void *);
    p_DbgQI f_dbgqi = (p_DbgQI)GetProcAddress(rpc, "CStdStubBuffer_DebugServerQueryInterface");
    p_CanUnload f_unload = (p_CanUnload)GetProcAddress(rpc, "NdrDllCanUnloadNow");
    p_RegProxy f_reg = (p_RegProxy)GetProcAddress(rpc, "NdrDllRegisterProxy");
    p_RegProxy f_unreg = (p_RegProxy)GetProcAddress(rpc, "NdrDllUnregisterProxy");
    p_GetClsObj f_gco = (p_GetClsObj)GetProcAddress(rpc, "NdrDllGetClassObject");

    void *pv = NULL;
    if (f_dbgqi) {
        CHECK(FAILED(f_dbgqi(NULL, (void **)g_ro)), "DebugServerQueryInterface(g_ro)");
        CHECK(FAILED(f_dbgqi(g_noaccess, &pv)), "DebugServerQueryInterface(g_noaccess)");
    }
    if (f_unload) {
        CHECK(f_unload(g_noaccess) == S_OK, "NdrDllCanUnloadNow(g_noaccess)");
    }
    HMODULE self = GetModuleHandleW(NULL);
    const void *bad_list[2] = { g_noaccess, NULL };
    if (f_reg) {
        CHECK(FAILED(f_reg(self, (const void **)g_noaccess, &GUID_NULL)), "NdrDllRegisterProxy(bad list)");
        CHECK(FAILED(f_reg(self, bad_list, (const GUID *)g_noaccess)), "NdrDllRegisterProxy(bad clsid)");
        CHECK(FAILED(f_reg(self, bad_list, &GUID_NULL)), "NdrDllRegisterProxy(bad list[0])");
    }
    if (f_unreg) {
        CHECK(FAILED(f_unreg(self, (const void **)g_noaccess, &GUID_NULL)), "NdrDllUnregisterProxy(bad list)");
        CHECK(FAILED(f_unreg(self, bad_list, (const GUID *)g_noaccess)), "NdrDllUnregisterProxy(bad clsid)");
        CHECK(FAILED(f_unreg(self, bad_list, &GUID_NULL)), "NdrDllUnregisterProxy(bad list[0])");
    }
    /* R1 finding #3: NdrDllRegisterProxy with clsid == NULL and TableSize == 0 or (USHORT)-1 */
    struct FakePfi {
        void *pProxyVtblList;
        void *pStubVtblList;
        void *pNamesArray;
        void *pDelegatedIIDs;
        void *pIIDLookupRtn;
        USHORT TableSize, TableVersion;
        void *pAsyncIIDLookup;
        LONG_PTR Filler2, Filler3, Filler4;
    };
    if (f_reg) {
        struct FakePfi pfi0;
        memset(&pfi0, 0, sizeof(pfi0));
        pfi0.TableSize = 0;
        const void *list0[2] = { &pfi0, NULL };
        CHECK(FAILED(f_reg(self, list0, NULL)), "NdrDllRegisterProxy(clsid=NULL, TableSize=0)");

        struct FakePfi pfi_neg;
        memset(&pfi_neg, 0, sizeof(pfi_neg));
        pfi_neg.pStubVtblList = g_noaccess;
        pfi_neg.TableSize = (USHORT)-1;
        const void *list_neg[2] = { &pfi_neg, NULL };
        CHECK(FAILED(f_reg(self, list_neg, NULL)), "NdrDllRegisterProxy(clsid=NULL, TableSize=0xFFFF)");
    }
    if (f_gco) {
        struct { const void *lpVtbl; LONG RefCount; const void **pProxyFileList; LONG Filler1; } fac;
        memset(&fac, 0, sizeof(fac));
        const void *empty_list[1] = { NULL };
        CHECK(f_gco(&GUID_NULL, &IID_IUnknown, (void **)g_ro, empty_list, NULL, &fac) == E_POINTER,
              "NdrDllGetClassObject(g_ro out)");
        CHECK(f_gco((const GUID *)g_noaccess, &IID_IUnknown, &pv, empty_list, NULL, &fac) == E_INVALIDARG,
              "NdrDllGetClassObject(bad clsid)");
        CHECK(f_gco(&GUID_NULL, (const GUID *)g_noaccess, &pv, empty_list, NULL, &fac) == E_INVALIDARG,
              "NdrDllGetClassObject(bad iid)");
        CHECK(f_gco(&GUID_NULL, &IID_IUnknown, &pv, NULL, NULL, &fac) == E_INVALIDARG,
              "NdrDllGetClassObject(NULL list)");
        CHECK(f_gco(&GUID_NULL, &IID_IUnknown, &pv, empty_list, (const GUID *)g_noaccess, &fac) == E_INVALIDARG,
              "NdrDllGetClassObject(bad dll_clsid)");
        CHECK(f_gco(&GUID_NULL, &IID_IUnknown, &pv, empty_list, NULL, g_ro) == E_INVALIDARG,
              "NdrDllGetClassObject(g_ro factory)");
        struct seh_node sn = { 0, 0 };
        struct ndr_gco_ctx ctx = { f_gco, (const void **)g_noaccess, &fac, NULL, S_OK };
        int caught = seh_call(ndr_gco_call, &ctx, &sn);
        CHECK(caught == 1 && sn.code == STATUS_ACCESS_VIOLATION && fac.lpVtbl == NULL,
              "NdrDllGetClassObject(bad list) raises AV: caught=%d code=0x%08lx lpVtbl=%p",
              caught, (unsigned long)sn.code, fac.lpVtbl);
    }
}

/* ================================================================== 9. H21-S4-22 ole32_ole */

static void test_ole32_ole_probes(void)
{
    LPOLESTR ut = NULL;
    DWORD st = 0;
    GUID g = GUID_NULL;
    IDataAdviseHolder *dah = NULL;
    IOleAdviseHolder *oah = NULL;

    CHECK(FAILED(OleRegGetUserType((const GUID *)g_noaccess, 1, &ut)), "OleRegGetUserType(bad clsid)");
    CHECK(FAILED(OleRegGetUserType(&GUID_NULL, 1, (LPOLESTR *)g_ro)), "OleRegGetUserType(g_ro)");
    CHECK(FAILED(OleRegGetMiscStatus((const GUID *)g_noaccess, 1, &st)), "OleRegGetMiscStatus(bad clsid)");
    CHECK(FAILED(OleRegGetMiscStatus(&GUID_NULL, 1, (DWORD *)g_ro)), "OleRegGetMiscStatus(g_ro)");
    CHECK(FAILED(CoGetTreatAsClass((const GUID *)g_noaccess, &g)), "CoGetTreatAsClass(bad old)");
    CHECK(FAILED(CoGetTreatAsClass(&GUID_NULL, (GUID *)g_ro)), "CoGetTreatAsClass(g_ro)");
    CHECK(FAILED(CoTreatAsClass((const GUID *)g_noaccess, &GUID_NULL)), "CoTreatAsClass(bad old)");
    CHECK(FAILED(CoTreatAsClass(&GUID_NULL, (const GUID *)g_noaccess)), "CoTreatAsClass(bad new)");
    CHECK(FAILED(OleGetAutoConvert((const GUID *)g_noaccess, &g)), "OleGetAutoConvert(bad old)");
    CHECK(FAILED(OleGetAutoConvert(&GUID_NULL, (GUID *)g_ro)), "OleGetAutoConvert(g_ro)");
    CHECK(FAILED(OleSetAutoConvert((const GUID *)g_noaccess, &GUID_NULL)), "OleSetAutoConvert(bad old)");
    CHECK(FAILED(OleSetAutoConvert(&GUID_NULL, (const GUID *)g_noaccess)), "OleSetAutoConvert(bad new)");
    CHECK(FAILED(CreateDataAdviseHolder((IDataAdviseHolder **)g_ro)), "CreateDataAdviseHolder(g_ro)");
    CHECK(FAILED(CreateOleAdviseHolder((IOleAdviseHolder **)g_ro)), "CreateOleAdviseHolder(g_ro)");

    /* Valid advise holders still work */
    CHECK(CreateDataAdviseHolder(&dah) == S_OK && dah != NULL, "CreateDataAdviseHolder valid");
    if (dah) IDataAdviseHolder_Release(dah);
    CHECK(CreateOleAdviseHolder(&oah) == S_OK && oah != NULL, "CreateOleAdviseHolder valid");
    if (oah) IOleAdviseHolder_Release(oah);
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    g_ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(g_noaccess != NULL && g_ro != NULL, "VirtualAlloc probe pages");

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    test_msxml_chardata_probes();
    test_ole32_ext_fixes();
    test_urlmon_fixes();
    test_storage_small_stack();
    test_usrmarshal_bstr_probes();
    test_propset_fixes();
    test_orpc_sanity();
    test_rpcproxy_probes();
    test_ole32_ole_probes();

    CoUninitialize();

    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);
    if (g_ro) VirtualFree(g_ro, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H21_S4_P0_COM_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H21_S4_P0_COM_1440 OK\n");
    return 0;
}
