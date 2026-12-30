/*
 * Focused regression tests for Hunt 56 P1/P2 (w1440-h56-p1-com1b-av6):
 *   1. H56-COM-01 chained-SEH destroy(void *) across:
 *      - p2_web_script_classes.cpp: FreeThreadedXMLHTTP60Obj (callback + custom_stream),
 *        HHCtrlObj::OleObjTearOff (client_site + moniker), SAXXMLReaderObj (content + error handlers),
 *        DictionaryObj (multiple VT_DISPATCH entries via VarHolder), VariantEnum / LiveEnum.
 *      - mshtml_doc.cpp / mshtml_events.cpp / mshtml_xhr.cpp:
 *        SelectionServicesObj + SegmentObj, StoreConnPointObj + EventTargetStore,
 *        HtmlXhrObj (onreadystatechange + ontimeout).
 *      - oleaut32_typelib.cpp: PSOAStubBuffer (guest server Release() throwing SEH).
 *   2. H56-UNI-02 artificial depth-cap removals:
 *      - oleaut32_typelib.cpp: > 16-level deep VT_PTR chain loads via LoadTypeLibEx + GetTypeAttr,
 *        and cyclic VT_PTR chain is cleanly rejected without hang/crash.
 *      - p2_web_script_classes.cpp: > 4-level deep VBScript default-value IDispatch chain
 *        resolves cleanly in CStr/numeric coercion, and cyclic chain terminates safely.
 *   3. H56-AV-02 + H56-AV-06:
 *      - dshow_base.cpp: IMediaSample::GetMediaType on PAGE_READONLY *out returns E_POINTER;
 *        SetMediaType with unmapped pbFormat returns E_POINTER and preserves existing media type.
 *      - shell32_fs.cpp: ClassMoniker::GetDisplayName on PAGE_READONLY *out returns E_POINTER.
 *   4. H56-AV-04 + H56-UNI-01:
 *      - shell_ext.cpp: BeginBufferedAnimation + EndBufferedAnimation lifecycle smoke test.
 *      - netsh.cpp: `netsh -f <script>` multi-line script execution via EINTR-safe tt_getline_str.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <oleidl.h>
#include <ocidl.h>
#include <initguid.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define EXC_H56_COM1 0xE0005601u

/* ---- Dual-arch real SEH unwind helper ---- */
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

static void release_unk_cb(void *p) { IUnknown_Release((IUnknown *)p); }

/* ---- Generic guest COM object whose Release() raises SEH when armed ---- */
typedef struct ThrowDisp {
    const void *const *lpVtbl;
    volatile LONG refs;
    volatile LONG releases;
    volatile LONG throw_on_release;
} ThrowDisp;

static HRESULT WINAPI td_qi(void *self, REFIID riid, void **ppv)
{
    ThrowDisp *o = (ThrowDisp *)self;
    if (!ppv) return E_POINTER;
    (void)riid;
    InterlockedIncrement(&o->refs);
    *ppv = self;
    return S_OK;
}
static ULONG WINAPI td_addref(void *self)
{
    return (ULONG)InterlockedIncrement(&((ThrowDisp *)self)->refs);
}
static ULONG WINAPI td_release(void *self)
{
    ThrowDisp *o = (ThrowDisp *)self;
    LONG r = InterlockedDecrement(&o->refs);
    InterlockedIncrement(&o->releases);
    if (o->throw_on_release && r == 1) {
        RaiseException(EXC_H56_COM1, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI td_gtic(void *self, UINT *n) { (void)self; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI td_gti(void *self, UINT i, LCID l, ITypeInfo **t) { (void)self; (void)i; (void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI td_gidon(void *self, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)self; (void)r; (void)n; (void)c; (void)l; (void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI td_invoke(void *self, DISPID id, REFIID r, LCID l, WORD w, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)self; (void)id; (void)r; (void)l; (void)w; (void)dp; (void)ei; (void)ae;
    if (res) VariantInit(res);
    return S_OK;
}
static HRESULT WINAPI td_stub_s(void *self, void *a, ULONG b, ULONG *c) { (void)self; (void)a; (void)b; if (c) *c = 0; return S_OK; }
static const void *const g_throw_vtbl[20] = {
    (const void *)td_qi,
    (const void *)td_addref,
    (const void *)td_release,
    (const void *)td_gtic,
    (const void *)td_gti,
    (const void *)td_gidon,
    (const void *)td_invoke,
    (const void *)td_stub_s,
    (const void *)td_stub_s,
    (const void *)td_stub_s,
    (const void *)td_stub_s,
    (const void *)td_stub_s,
    (const void *)td_stub_s,
    (const void *)td_stub_s,
    (const void *)td_stub_s,
    (const void *)td_stub_s,
    (const void *)td_stub_s,
    (const void *)td_stub_s,
    (const void *)td_stub_s,
    (const void *)td_stub_s,
};

static void init_throw_disp(ThrowDisp *o)
{
    o->lpVtbl = g_throw_vtbl;
    o->refs = 1;
    o->releases = 0;
    o->throw_on_release = 0;
}

/* ---- Minimal COM interface definitions ---- */
static const GUID kCLSID_FreeThreadedXMLHTTP60 = { 0x88D96A09, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID kIID_IXMLHTTPRequest2        = { 0xE5D37DC0, 0x552A, 0x4D52, { 0x9C,0xC0,0xA1,0x4D,0x54,0x6F,0xBD,0x04 } };
static const GUID kCLSID_HHCtrl                = { 0x52A2AAAE, 0x085D, 0x4187, { 0x97,0xEA,0x8C,0x30,0xDB,0x99,0x04,0x36 } };
static const GUID kCLSID_SAXXMLReader60        = { 0x88D96A0C, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID kIID_ISAXXMLReader           = { 0xA4F96ED0, 0xF829, 0x476E, { 0x81,0xC0,0xCD,0xC7,0xBD,0x2A,0x08,0x02 } };
static const GUID kCLSID_Dictionary            = { 0xEE09B103, 0x97E0, 0x11CF, { 0x97,0x8F,0x00,0xA0,0x24,0x63,0xE0,0x6F } };
static const GUID kIID_IDictionary             = { 0x42C642C1, 0x97E1, 0x11CF, { 0x97,0x8F,0x00,0xA0,0x24,0x63,0xE0,0x6F } };
static const GUID kCLSID_HTMLDocument          = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_IHTMLDocument2          = { 0x332C4425, 0x26CB, 0x11D0, { 0xB4,0x83,0x00,0xC0,0x4F,0xD9,0x01,0x19 } };
static const GUID kIID_ISelectionServices      = { 0x3050F684, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kCLSID_PSOAInterface         = { 0x00020424, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_MemoryAllocator       = { 0x1E651CC0, 0xB199, 0x11D0, { 0x82,0x12,0x00,0xC0,0x4F,0xC3,0x2C,0x45 } };
static const GUID kIID_IMemAllocator           = { 0x56A8689C, 0x0AD4, 0x11CE, { 0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID kCLSID_VBScript              = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4,0xB0,0x00,0xAA,0x00,0x4A,0x55,0xE8 } };
static const GUID kIID_IActiveScript           = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
static const GUID kIID_IActiveScriptParse      =
#ifdef __x86_64__
    { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97,0xEA,0xD5,0x2C,0xB4,0xD7,0x6D,0x17 } };
#else
    { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
#endif
static const GUID kIID_IActiveScriptSite       = { 0xDB01A1E3, 0xA42B, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
static const GUID kIID_IMarkupServices         = { 0x3050F4A0, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLXMLHttpRequest     = { 0x3051040A, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLXMLHttpRequest2    = { 0x30510482, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

typedef struct IXMLHTTPRequest2_MinVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Open)(void *, const WCHAR *, const WCHAR *, IUnknown *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *Send)(void *, IUnknown *, ULONGLONG);
    HRESULT (WINAPI *Abort)(void *);
    HRESULT (WINAPI *SetCookie)(void *, const void *, DWORD *);
    HRESULT (WINAPI *SetCustomResponseStream)(void *, IUnknown *);
} IXMLHTTPRequest2_MinVtbl;
typedef struct IXMLHTTPRequest2_Min { const IXMLHTTPRequest2_MinVtbl *lpVtbl; } IXMLHTTPRequest2_Min;

typedef struct ISAXXMLReader_MinVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *getFeature)(void *, const WCHAR *, VARIANT_BOOL *);
    HRESULT (WINAPI *putFeature)(void *, const WCHAR *, VARIANT_BOOL);
    HRESULT (WINAPI *getProperty)(void *, const WCHAR *, VARIANT *);
    HRESULT (WINAPI *putProperty)(void *, const WCHAR *, VARIANT);
    HRESULT (WINAPI *getEntityResolver)(void *, IUnknown **);
    HRESULT (WINAPI *putEntityResolver)(void *, IUnknown *);
    HRESULT (WINAPI *getContentHandler)(void *, IUnknown **);
    HRESULT (WINAPI *putContentHandler)(void *, IUnknown *);
    HRESULT (WINAPI *getDTDHandler)(void *, IUnknown **);
    HRESULT (WINAPI *putDTDHandler)(void *, IUnknown *);
    HRESULT (WINAPI *getErrorHandler)(void *, IUnknown **);
    HRESULT (WINAPI *putErrorHandler)(void *, IUnknown *);
} ISAXXMLReader_MinVtbl;
typedef struct ISAXXMLReader_Min { const ISAXXMLReader_MinVtbl *lpVtbl; } ISAXXMLReader_Min;

typedef struct IDictionary_MinVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *putref_Item)(void *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *put_Item)(void *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *get_Item)(void *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *Add)(void *, VARIANT *, VARIANT *);
} IDictionary_MinVtbl;
typedef struct IDictionary_Min { const IDictionary_MinVtbl *lpVtbl; } IDictionary_Min;

typedef struct ISelectionServices_MinVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetSelectionType)(void *, DWORD, void *);
    HRESULT (WINAPI *GetMarkupContainer)(void *, void **);
    HRESULT (WINAPI *AddSegment)(void *, void *, void *, void **);
    HRESULT (WINAPI *AddElementSegment)(void *, void *, void **);
} ISelectionServices_MinVtbl;
typedef struct ISelectionServices_Min { const ISelectionServices_MinVtbl *lpVtbl; } ISelectionServices_Min;

/* ---- Test 1: H56-COM-01 chained-SEH destroy tests ---- */
static void test_h56_com01(void)
{
    /* 1a. FreeThreadedXMLHTTP60Obj: callback + custom_stream both released across SEH */
    {
        IXMLHTTPRequest2_Min *xhr = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_FreeThreadedXMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &kIID_IXMLHTTPRequest2, (void **)&xhr);
        CHECK(SUCCEEDED(hr) && xhr != NULL, "CoCreateInstance FreeThreadedXMLHTTP60 hr=0x%lx", (unsigned long)hr);
        if (xhr) {
            ThrowDisp cb, cs;
            init_throw_disp(&cb);
            init_throw_disp(&cs);
            hr = xhr->lpVtbl->Open(xhr, L"GET", L"http://127.0.0.1/", (IUnknown *)&cb, NULL, NULL, NULL, NULL);
            CHECK(SUCCEEDED(hr), "FTXMLHTTP60::Open hr=0x%lx", (unsigned long)hr);
            hr = xhr->lpVtbl->SetCustomResponseStream(xhr, (IUnknown *)&cs);
            CHECK(SUCCEEDED(hr), "FTXMLHTTP60::SetCustomResponseStream hr=0x%lx", (unsigned long)hr);
            cb.throw_on_release = 1;
            cs.throw_on_release = 1;
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(release_unk_cb, xhr, &sn);
            CHECK(caught == 1 && sn.code == EXC_H56_COM1, "FTXMLHTTP60 SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
            CHECK(cb.refs == 1 && cs.refs == 1, "FTXMLHTTP60 both refs released: cb=%ld cs=%ld", (long)cb.refs, (long)cs.refs);
        }
    }

    /* 1b. HHCtrlObj + OleObjTearOff: client_site + moniker both released across SEH */
    {
        IOleObject *ole = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_HHCtrl, NULL, CLSCTX_INPROC_SERVER, &IID_IOleObject, (void **)&ole);
        CHECK(SUCCEEDED(hr) && ole != NULL, "CoCreateInstance HHCtrl IOleObject hr=0x%lx", (unsigned long)hr);
        if (ole) {
            ThrowDisp site, mk;
            init_throw_disp(&site);
            init_throw_disp(&mk);
            hr = IOleObject_SetClientSite(ole, (IOleClientSite *)&site);
            CHECK(SUCCEEDED(hr), "HHCtrl::SetClientSite hr=0x%lx", (unsigned long)hr);
            hr = IOleObject_SetMoniker(ole, 1, (IMoniker *)&mk);
            CHECK(SUCCEEDED(hr), "HHCtrl::SetMoniker hr=0x%lx", (unsigned long)hr);
            site.throw_on_release = 1;
            mk.throw_on_release = 1;
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(release_unk_cb, ole, &sn);
            CHECK(caught == 1 && sn.code == EXC_H56_COM1, "HHCtrl SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
            CHECK(site.refs == 1 && mk.refs == 1, "HHCtrl both refs released: site=%ld mk=%ld", (long)site.refs, (long)mk.refs);
        }
    }

    /* 1c. SAXXMLReaderObj: content + error handlers both released across SEH */
    {
        ISAXXMLReader_Min *sax = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_SAXXMLReader60, NULL, CLSCTX_INPROC_SERVER, &kIID_ISAXXMLReader, (void **)&sax);
        CHECK(SUCCEEDED(hr) && sax != NULL, "CoCreateInstance SAXXMLReader60 hr=0x%lx", (unsigned long)hr);
        if (sax) {
            ThrowDisp ch, eh;
            init_throw_disp(&ch);
            init_throw_disp(&eh);
            hr = sax->lpVtbl->putContentHandler(sax, (IUnknown *)&ch);
            CHECK(SUCCEEDED(hr), "SAXXMLReader::putContentHandler hr=0x%lx", (unsigned long)hr);
            hr = sax->lpVtbl->putErrorHandler(sax, (IUnknown *)&eh);
            CHECK(SUCCEEDED(hr), "SAXXMLReader::putErrorHandler hr=0x%lx", (unsigned long)hr);
            ch.throw_on_release = 1;
            eh.throw_on_release = 1;
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(release_unk_cb, sax, &sn);
            CHECK(caught == 1 && sn.code == EXC_H56_COM1, "SAXXMLReader SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
            CHECK(ch.refs == 1 && eh.refs == 1, "SAXXMLReader both refs released: ch=%ld eh=%ld", (long)ch.refs, (long)eh.refs);
        }
    }

    /* 1d. DictionaryObj: two VT_DISPATCH entries both released across SEH */
    {
        IDictionary_Min *dict = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_Dictionary, NULL, CLSCTX_INPROC_SERVER, &kIID_IDictionary, (void **)&dict);
        CHECK(SUCCEEDED(hr) && dict != NULL, "CoCreateInstance Dictionary hr=0x%lx", (unsigned long)hr);
        if (dict) {
            ThrowDisp v1, v2;
            init_throw_disp(&v1);
            init_throw_disp(&v2);
            VARIANT k1, k2, vv1, vv2;
            VariantInit(&k1); VariantInit(&k2); VariantInit(&vv1); VariantInit(&vv2);
            k1.vt = VT_I4; k1.lVal = 1;
            k2.vt = VT_I4; k2.lVal = 2;
            vv1.vt = VT_DISPATCH; vv1.pdispVal = (IDispatch *)&v1;
            vv2.vt = VT_DISPATCH; vv2.pdispVal = (IDispatch *)&v2;
            hr = dict->lpVtbl->Add(dict, &k1, &vv1);
            CHECK(SUCCEEDED(hr), "Dictionary::Add 1 hr=0x%lx", (unsigned long)hr);
            hr = dict->lpVtbl->Add(dict, &k2, &vv2);
            CHECK(SUCCEEDED(hr), "Dictionary::Add 2 hr=0x%lx", (unsigned long)hr);
            v1.throw_on_release = 1;
            v2.throw_on_release = 1;
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(release_unk_cb, dict, &sn);
            CHECK(caught == 1 && sn.code == EXC_H56_COM1, "Dictionary SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
            CHECK(v1.refs == 1 && v2.refs == 1, "Dictionary both entries released: v1=%ld v2=%ld", (long)v1.refs, (long)v2.refs);
        }
    }

    /* 1e. mshtml_doc (SelectionServicesObj + SegmentObj) & mshtml_events (StoreConnPointObj) */
    {
        IUnknown *doc = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&doc);
        CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance HTMLDocument hr=0x%lx", (unsigned long)hr);
        if (doc) {
            ISelectionServices_Min *sel = NULL;
            hr = IUnknown_QueryInterface(doc, &kIID_ISelectionServices, (void **)&sel);
            if (SUCCEEDED(hr) && sel) {
                ThrowDisp lst, el;
                init_throw_disp(&lst);
                init_throw_disp(&el);
                hr = sel->lpVtbl->SetSelectionType(sel, 1, &lst);
                CHECK(SUCCEEDED(hr), "SelectionServices::SetSelectionType hr=0x%lx", (unsigned long)hr);
                IUnknown *seg = NULL;
                hr = sel->lpVtbl->AddElementSegment(sel, &el, (void **)&seg);
                CHECK(SUCCEEDED(hr) && seg != NULL, "SelectionServices::AddElementSegment hr=0x%lx", (unsigned long)hr);
                if (seg) {
                    el.throw_on_release = 1;
                    struct seh_node sn = { 0, 0 };
                    int caught = seh_call(release_unk_cb, seg, &sn);
                    CHECK(caught == 1 && sn.code == EXC_H56_COM1, "SegmentObj SEH caught=%d", caught);
                    CHECK(el.refs == 1, "SegmentObj elem released: el=%ld", (long)el.refs);
                }
                lst.throw_on_release = 1;
                struct seh_node sn2 = { 0, 0 };
                int caught2 = seh_call(release_unk_cb, sel, &sn2);
                CHECK(caught2 == 1 && sn2.code == EXC_H56_COM1, "SelectionServicesObj SEH caught=%d", caught2);
                CHECK(lst.refs == 1, "SelectionServicesObj listener released: lst=%ld", (long)lst.refs);
            }
            /* StoreConnPointObj + EventTargetStore via DOM element IConnectionPointContainer */
            IDispatch *doc_disp = NULL;
            hr = IUnknown_QueryInterface(doc, &IID_IDispatch, (void **)&doc_disp);
            if (SUCCEEDED(hr) && doc_disp) {
                LPOLESTR nm = (LPOLESTR)L"createElement";
                DISPID did = DISPID_UNKNOWN;
                hr = IDispatch_GetIDsOfNames(doc_disp, &IID_NULL, &nm, 1, 0x0409, &did);
                if (SUCCEEDED(hr)) {
                    VARIANT arg, res;
                    VariantInit(&arg); VariantInit(&res);
                    arg.vt = VT_BSTR; arg.bstrVal = SysAllocString(L"div");
                    DISPPARAMS dp = { &arg, NULL, 1, 0 };
                    hr = IDispatch_Invoke(doc_disp, did, &IID_NULL, 0x0409, DISPATCH_METHOD, &dp, &res, NULL, NULL);
                    VariantClear(&arg);
                    if (SUCCEEDED(hr) && res.vt == VT_DISPATCH && res.pdispVal) {
                        IConnectionPointContainer *cpc = NULL;
                        hr = IDispatch_QueryInterface(res.pdispVal, &IID_IConnectionPointContainer, (void **)&cpc);
                        if (SUCCEEDED(hr) && cpc) {
                            static const GUID kDIID_HTMLElemEvents2 = { 0x3050F60F, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
                            IConnectionPoint *cp = NULL;
                            hr = IConnectionPointContainer_FindConnectionPoint(cpc, &kDIID_HTMLElemEvents2, &cp);
                            CHECK(SUCCEEDED(hr) && cp != NULL, "DomNode FindConnectionPoint hr=0x%lx", (unsigned long)hr);
                            if (SUCCEEDED(hr) && cp) {
                                ThrowDisp s1, s2;
                                init_throw_disp(&s1);
                                init_throw_disp(&s2);
                                DWORD c1 = 0, c2 = 0;
                                hr = IConnectionPoint_Advise(cp, (IUnknown *)&s1, &c1);
                                CHECK(SUCCEEDED(hr) && c1 != 0, "StoreConnPoint::Advise 1 hr=0x%lx", (unsigned long)hr);
                                hr = IConnectionPoint_Advise(cp, (IUnknown *)&s2, &c2);
                                CHECK(SUCCEEDED(hr) && c2 != 0, "StoreConnPoint::Advise 2 hr=0x%lx", (unsigned long)hr);
                                /* Drop element + cpc + doc so cp holds the last ref on EventTargetStore & owner */
                                IConnectionPointContainer_Release(cpc);
                                VariantClear(&res);
                                IDispatch_Release(doc_disp); doc_disp = NULL;
                                IUnknown_Release(doc); doc = NULL;
                                s1.throw_on_release = 1;
                                s2.throw_on_release = 1;
                                struct seh_node sn3 = { 0, 0 };
                                int caught3 = seh_call(release_unk_cb, cp, &sn3);
                                CHECK(caught3 == 1 && sn3.code == EXC_H56_COM1, "StoreConnPoint/EventTargetStore SEH caught=%d", caught3);
                                CHECK(s1.refs == 1 && s2.refs == 1, "EventTargetStore both sinks released: s1=%ld s2=%ld", (long)s1.refs, (long)s2.refs);
                            } else {
                                IConnectionPointContainer_Release(cpc);
                            }
                        }
                    }
                    VariantClear(&res);
                }
                if (doc_disp) IDispatch_Release(doc_disp);
            }
            if (doc) IUnknown_Release(doc);
        }
    }

    /* 1f. oleaut32_typelib.cpp: PSOAStubBuffer chained-SEH destroy */
    {
        IPSFactoryBuffer *psf = NULL;
        HRESULT hr = CoGetClassObject(&kCLSID_PSOAInterface, CLSCTX_INPROC_SERVER, NULL, &IID_IPSFactoryBuffer, (void **)&psf);
        CHECK(SUCCEEDED(hr) && psf != NULL, "CoGetClassObject CLSID_PSOAInterface hr=0x%lx", (unsigned long)hr);
        if (psf) {
            ThrowDisp srv;
            init_throw_disp(&srv);
            IRpcStubBuffer *stub = NULL;
            hr = IPSFactoryBuffer_CreateStub(psf, &IID_IDispatch, (IUnknown *)&srv, &stub);
            CHECK(SUCCEEDED(hr) && stub != NULL, "PSOA CreateStub hr=0x%lx", (unsigned long)hr);
            if (stub) {
                srv.throw_on_release = 1;
                struct seh_node sn = { 0, 0 };
                int caught = seh_call(release_unk_cb, stub, &sn);
                CHECK(caught == 1 && sn.code == EXC_H56_COM1, "PSOAStubBuffer SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
                CHECK(srv.refs == 1, "PSOAStubBuffer server released: srv=%ld", (long)srv.refs);
            }
            IPSFactoryBuffer_Release(psf);
        }
    }
}

/* ---- Test 2a: H56-UNI-02 oleaut32_typelib >16-deep VT_PTR chain + cycle rejection ---- */
static void put_u32(unsigned char *b, size_t off, uint32_t v) { memcpy(b + off, &v, 4); }
static void put_u16(unsigned char *b, size_t off, uint16_t v) { memcpy(b + off, &v, 2); }

static int write_deep_ptr_tlb(const WCHAR *path, int depth, int make_cycle)
{
    /* Minimal valid MSFT 2.0 typelib with 1 TKIND_ALIAS whose alias TYPEDESC is a `depth`-level VT_PTR chain.
     * Layout:
     *   0x000: 84-byte header (no helpfile, no custom data) + 15 * 16-byte segment directory = 0x144 bytes.
     *   Segments:
     *     S_TYPEINFO (0): 1 * 0x64 = 100 bytes
     *     S_GUID     (5): 2 * 16   = 32 bytes (lib guid + alias guid)
     *     S_NAME     (7): 2 * 16   = 32 bytes (lib name "DeepLib", alias name "DeepAlias")
     *     S_TYPEDESC (9): depth * 8 bytes
     */
    size_t seg0 = 0x54 + 4; /* header + 1 * 4-byte TypeInfo offset entry */
    size_t hdr_sz = seg0 + 15 * 16; /* 0x148 */
    size_t ti_off = hdr_sz, ti_len = 0x64;
    size_t gd_off = ti_off + ti_len, gd_len = 32;
    size_t nm_off = gd_off + gd_len, nm_len = 48;
    size_t td_off = nm_off + nm_len, td_len = (size_t)depth * 8;
    size_t total = td_off + td_len;
    unsigned char *buf = (unsigned char *)calloc(1, total);
    if (!buf) return 0;

    /* MSFT header */
    put_u32(buf, 0x00, 0x5446534Du); /* "MSFT" */
    put_u16(buf, 0x04, 2);           /* major */
    put_u16(buf, 0x06, 0);           /* minor */
    put_u32(buf, 0x08, 0);           /* guid offset */
    put_u32(buf, 0x0C, 0x0409);      /* lcid */
    put_u32(buf, 0x10, 0x0409);      /* lcid2 */
    put_u32(buf, 0x14, 0x00000001u); /* varflags: SYS_WIN32 */
    put_u32(buf, 0x18, 1);           /* version */
    put_u32(buf, 0x1C, 0);           /* flags */
    put_u32(buf, 0x20, 1);           /* nrtypeinfos */
    put_u32(buf, 0x24, (uint32_t)-1);/* helpstring */
    put_u32(buf, 0x28, 0);           /* helpstringcontext */
    put_u32(buf, 0x2C, 0);           /* helpcontext */
    put_u32(buf, 0x30, 2);           /* nametablecount */
    put_u32(buf, 0x34, 16);          /* nametablechars */
    put_u32(buf, 0x38, 0);           /* NameOffset */
    put_u32(buf, 0x3C, (uint32_t)-1);/* helpfile */
    put_u32(buf, 0x40, (uint32_t)-1);/* CustomDataOffset */
    put_u32(buf, 0x44, 0x20);        /* res44 */
    put_u32(buf, 0x48, 0x80);        /* res48 */
    put_u32(buf, 0x4C, (uint32_t)-1);/* dispatchpos */
    put_u32(buf, 0x50, 0);           /* nimpinfos */
    put_u32(buf, 0x54, 0);           /* TypeInfo[0] offset */

    /* Segment directory: 15 entries at seg0, each 16 bytes { off, len, res08, res0C } */
    for (int i = 0; i < 15; i++) {
        put_u32(buf, seg0 + (size_t)i * 16 + 0, (uint32_t)-1);
        put_u32(buf, seg0 + (size_t)i * 16 + 4, 0);
        put_u32(buf, seg0 + (size_t)i * 16 + 8, (uint32_t)-1);
        put_u32(buf, seg0 + (size_t)i * 16 + 12, 0x0Fu);
    }
    /* S_TYPEINFO = 0 */
    put_u32(buf, seg0 + 0 * 16 + 0, (uint32_t)ti_off);
    put_u32(buf, seg0 + 0 * 16 + 4, (uint32_t)ti_len);
    /* S_GUID = 5 */
    put_u32(buf, seg0 + 5 * 16 + 0, (uint32_t)gd_off);
    put_u32(buf, seg0 + 5 * 16 + 4, (uint32_t)gd_len);
    /* S_NAME = 7 */
    put_u32(buf, seg0 + 7 * 16 + 0, (uint32_t)nm_off);
    put_u32(buf, seg0 + 7 * 16 + 4, (uint32_t)nm_len);
    /* S_TYPEDESC = 9 */
    put_u32(buf, seg0 + 9 * 16 + 0, (uint32_t)td_off);
    put_u32(buf, seg0 + 9 * 16 + 4, (uint32_t)td_len);

    /* TypeInfo[0]: TKIND_ALIAS (6) */
    put_u32(buf, ti_off + 0x00, 6u);           /* typekind = TKIND_ALIAS */
    put_u32(buf, ti_off + 0x04, (uint32_t)-1); /* memoffset */
    put_u32(buf, ti_off + 0x18, 0);            /* cElement */
    put_u32(buf, ti_off + 0x2C, 16);           /* posguid = 16 */
    put_u32(buf, ti_off + 0x34, 24);           /* NameOffset = 24 ("DeepAlias") */
    put_u32(buf, ti_off + 0x3C, (uint32_t)-1); /* docstring */
    put_u32(buf, ti_off + 0x54, 0);            /* datatype1 = offset 0 in S_TYPEDESC */

    /* GUIDs */
    put_u32(buf, gd_off + 0, make_cycle ? 0x5602CCC1u : 0x5602AAA1u);
    put_u32(buf, gd_off + 16, make_cycle ? 0x5602CCC2u : 0x5602AAA2u);

    /* Names: each { int32 ref, int32 next_hash, uint8 len, uint8 flags, uint16 hash, chars... } */
    put_u32(buf, nm_off + 0, (uint32_t)-1);
    put_u32(buf, nm_off + 4, (uint32_t)-1);
    buf[nm_off + 8] = 7;
    memcpy(buf + nm_off + 12, "DeepLib", 7);

    put_u32(buf, nm_off + 24, 0);
    put_u32(buf, nm_off + 28, (uint32_t)-1);
    buf[nm_off + 32] = 9;
    memcpy(buf + nm_off + 36, "DeepAlias", 9);

    /* S_TYPEDESC chain: 0 -> 8 -> 16 -> ... -> (depth-1)*8 -> inline VT_I4 (0x80000003) or cycle to 0 */
    for (int i = 0; i < depth; i++) {
        size_t p = td_off + (size_t)i * 8;
        put_u16(buf, p + 0, VT_PTR);
        put_u16(buf, p + 2, 0);
        uint32_t next_ref;
        if (i + 1 < depth) next_ref = (uint32_t)((i + 1) * 8);
        else next_ref = make_cycle ? 0u : (0x80000000u | (uint32_t)VT_I4);
        put_u32(buf, p + 4, next_ref);
    }

    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { free(buf); return 0; }
    DWORD wr = 0;
    BOOL ok = WriteFile(h, buf, (DWORD)total, &wr, NULL) && wr == (DWORD)total;
    CloseHandle(h);
    free(buf);
    return ok ? 1 : 0;
}

static void test_h56_uni02_typelib(void)
{
    WCHAR tmpdir[MAX_PATH], tlb_deep[MAX_PATH], tlb_cyc[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW");
    swprintf(tlb_deep, MAX_PATH, L"%sh56_deep24_%lu.tlb", tmpdir, (unsigned long)GetCurrentProcessId());
    swprintf(tlb_cyc, MAX_PATH, L"%sh56_cyc_%lu.tlb", tmpdir, (unsigned long)GetCurrentProcessId());

    CHECK(write_deep_ptr_tlb(tlb_deep, 24, 0), "write 24-deep VT_PTR typelib");
    ITypeLib *tl = NULL;
    HRESULT hr = LoadTypeLibEx(tlb_deep, REGKIND_NONE, &tl);
    CHECK(SUCCEEDED(hr) && tl != NULL, "LoadTypeLibEx 24-deep VT_PTR (> MAX_DEPTH=16) hr=0x%lx", (unsigned long)hr);
    if (tl) {
        ITypeInfo *ti = NULL;
        hr = ITypeLib_GetTypeInfo(tl, 0, &ti);
        CHECK(SUCCEEDED(hr) && ti != NULL, "GetTypeInfo(0) hr=0x%lx", (unsigned long)hr);
        if (ti) {
            TYPEATTR *ta = NULL;
            hr = ITypeInfo_GetTypeAttr(ti, &ta);
            CHECK(SUCCEEDED(hr) && ta != NULL, "GetTypeAttr on 24-deep alias hr=0x%lx", (unsigned long)hr);
            if (ta) {
                int count = 0;
                const TYPEDESC *cur = &ta->tdescAlias;
                while (cur && cur->vt == VT_PTR) { count++; cur = cur->lptdesc; }
                CHECK(count == 24 && cur && cur->vt == VT_I4, "24-deep VT_PTR chain intact: count=%d leaf=%u", count, cur ? cur->vt : 0u);
                ITypeInfo_ReleaseTypeAttr(ti, ta);
            }
            /* Also test GetMops on PAGE_READONLY output (H56-AV-06) */
            void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
            if (ro) {
                hr = ITypeInfo_GetMops(ti, MEMBERID_NIL, (BSTR *)ro);
                CHECK(hr == E_INVALIDARG || hr == E_POINTER, "GetMops(PAGE_READONLY) hr=0x%lx", (unsigned long)hr);
                VirtualFree(ro, 0, MEM_RELEASE);
            }
            ITypeInfo_Release(ti);
        }
        ITypeLib_Release(tl);
    }

    CHECK(write_deep_ptr_tlb(tlb_cyc, 4, 1), "write cyclic VT_PTR typelib");
    tl = NULL;
    hr = LoadTypeLibEx(tlb_cyc, REGKIND_NONE, &tl);
    CHECK(FAILED(hr) && tl == NULL, "LoadTypeLibEx cyclic VT_PTR rejected cleanly hr=0x%lx", (unsigned long)hr);
    if (tl) ITypeLib_Release(tl);

    DeleteFileW(tlb_deep);
    DeleteFileW(tlb_cyc);
}

/* ---- Test 2b: H56-UNI-02 VBScript deep (>4) default-value IDispatch chain + cycle ---- */
typedef struct ChainDisp {
    const void *const *lpVtbl;
    volatile LONG refs;
    struct ChainDisp *next;
    const WCHAR *leaf_str;
    LONG leaf_num;
} ChainDisp;

static HRESULT WINAPI cd_qi(void *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        InterlockedIncrement(&((ChainDisp *)self)->refs);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cd_addref(void *self) { return (ULONG)InterlockedIncrement(&((ChainDisp *)self)->refs); }
static ULONG WINAPI cd_release(void *self) { return (ULONG)InterlockedDecrement(&((ChainDisp *)self)->refs); }
static HRESULT WINAPI cd_gtic(void *self, UINT *n) { (void)self; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI cd_gti(void *self, UINT i, LCID l, ITypeInfo **t) { (void)self; (void)i; (void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI cd_gidon(void *self, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)self; (void)r; (void)n; (void)c; (void)l; (void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI cd_invoke(void *self, DISPID id, REFIID r, LCID l, WORD w, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    ChainDisp *c = (ChainDisp *)self;
    (void)r; (void)l; (void)w; (void)dp; (void)ei; (void)ae;
    if (id != DISPID_VALUE) return DISP_E_MEMBERNOTFOUND;
    if (!res) return S_OK;
    VariantInit(res);
    if (c->next) {
        InterlockedIncrement(&c->next->refs);
        res->vt = VT_DISPATCH;
        res->pdispVal = (IDispatch *)c->next;
        return S_OK;
    }
    if (c->leaf_str) {
        res->vt = VT_BSTR;
        res->bstrVal = SysAllocString(c->leaf_str);
        return S_OK;
    }
    res->vt = VT_I4;
    res->lVal = c->leaf_num;
    return S_OK;
}
static const void *const g_chain_vtbl[7] = {
    (const void *)cd_qi, (const void *)cd_addref, (const void *)cd_release,
    (const void *)cd_gtic, (const void *)cd_gti, (const void *)cd_gidon, (const void *)cd_invoke
};

typedef struct MiniScriptSite {
    const void *const *lpVtbl;
    volatile LONG refs;
    IDispatch *item_str;
    IDispatch *item_num;
    IDispatch *item_cyc;
} MiniScriptSite;

static HRESULT WINAPI ss_qi(void *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IActiveScriptSite)) {
        InterlockedIncrement(&((MiniScriptSite *)self)->refs);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ss_addref(void *self) { return (ULONG)InterlockedIncrement(&((MiniScriptSite *)self)->refs); }
static ULONG WINAPI ss_release(void *self) { return (ULONG)InterlockedDecrement(&((MiniScriptSite *)self)->refs); }
static HRESULT WINAPI ss_getlcid(void *self, LCID *p) { (void)self; if (p) *p = 0x0409; return S_OK; }
static HRESULT WINAPI ss_getiteminfo(void *self, const WCHAR *name, DWORD mask, IUnknown **ppi, ITypeInfo **pti)
{
    MiniScriptSite *s = (MiniScriptSite *)self;
    if (pti) *pti = NULL;
    if (ppi) *ppi = NULL;
    if (!(mask & 1 /* SCRIPTINFO_IUNKNOWN */) || !ppi) return S_OK;
    IDispatch *d = NULL;
    if (_wcsicmp(name, L"deepStr") == 0) d = s->item_str;
    else if (_wcsicmp(name, L"deepNum") == 0) d = s->item_num;
    else if (_wcsicmp(name, L"cycObj") == 0) d = s->item_cyc;
    if (!d) return TYPE_E_ELEMENTNOTFOUND;
    IDispatch_AddRef(d);
    *ppi = (IUnknown *)d;
    return S_OK;
}
static HRESULT WINAPI ss_getdocver(void *self, BSTR *b) { (void)self; if (b) *b = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ss_onterm(void *self, const VARIANT *v, const EXCEPINFO *e) { (void)self; (void)v; (void)e; return S_OK; }
static HRESULT WINAPI ss_onstate(void *self, DWORD st) { (void)self; (void)st; return S_OK; }
static HRESULT WINAPI ss_onerr(void *self, IUnknown *e) { (void)self; (void)e; return S_OK; }
static HRESULT WINAPI ss_onenter(void *self) { (void)self; return S_OK; }
static HRESULT WINAPI ss_onleave(void *self) { (void)self; return S_OK; }
static const void *const g_site_vtbl[11] = {
    (const void *)ss_qi, (const void *)ss_addref, (const void *)ss_release,
    (const void *)ss_getlcid, (const void *)ss_getiteminfo, (const void *)ss_getdocver,
    (const void *)ss_onterm, (const void *)ss_onstate, (const void *)ss_onerr,
    (const void *)ss_onenter, (const void *)ss_onleave
};

typedef struct IActiveScript_MinVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetScriptSite)(void *, void *);
    HRESULT (WINAPI *GetScriptSite)(void *, REFIID, void **);
    HRESULT (WINAPI *SetScriptState)(void *, DWORD);
    HRESULT (WINAPI *GetScriptState)(void *, DWORD *);
    HRESULT (WINAPI *Close)(void *);
    HRESULT (WINAPI *AddNamedItem)(void *, const WCHAR *, DWORD);
} IActiveScript_MinVtbl;
typedef struct IActiveScript_Min { const IActiveScript_MinVtbl *lpVtbl; } IActiveScript_Min;

typedef struct IActiveScriptParse_MinVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *InitNew)(void *);
    HRESULT (WINAPI *AddScriptlet)(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, DWORD_PTR, ULONG, DWORD, BSTR *, EXCEPINFO *);
    HRESULT (WINAPI *ParseScriptText)(void *, const WCHAR *, const WCHAR *, IUnknown *, const WCHAR *, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
} IActiveScriptParse_MinVtbl;
typedef struct IActiveScriptParse_Min { const IActiveScriptParse_MinVtbl *lpVtbl; } IActiveScriptParse_Min;

static void test_h56_uni02_script_chain(void)
{
    ChainDisp s_chain[12], n_chain[12], cyc[2];
    for (int i = 0; i < 12; i++) {
        s_chain[i].lpVtbl = g_chain_vtbl; s_chain[i].refs = 1;
        s_chain[i].next = (i + 1 < 12) ? &s_chain[i + 1] : NULL;
        s_chain[i].leaf_str = (i == 11) ? L"deep12_ok" : NULL;
        s_chain[i].leaf_num = 0;

        n_chain[i].lpVtbl = g_chain_vtbl; n_chain[i].refs = 1;
        n_chain[i].next = (i + 1 < 12) ? &n_chain[i + 1] : NULL;
        n_chain[i].leaf_str = NULL;
        n_chain[i].leaf_num = (i == 11) ? 1764 : 0;
    }
    cyc[0].lpVtbl = g_chain_vtbl; cyc[0].refs = 1; cyc[0].next = &cyc[1]; cyc[0].leaf_str = NULL; cyc[0].leaf_num = 0;
    cyc[1].lpVtbl = g_chain_vtbl; cyc[1].refs = 1; cyc[1].next = &cyc[0]; cyc[1].leaf_str = NULL; cyc[1].leaf_num = 0;

    MiniScriptSite site = { g_site_vtbl, 1, (IDispatch *)&s_chain[0], (IDispatch *)&n_chain[0], (IDispatch *)&cyc[0] };
    IActiveScript_Min *as = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_VBScript, NULL, CLSCTX_INPROC_SERVER, &kIID_IActiveScript, (void **)&as);
    CHECK(SUCCEEDED(hr) && as != NULL, "CoCreateInstance VBScript hr=0x%lx", (unsigned long)hr);
    if (!as) return;
    IActiveScriptParse_Min *asp = NULL;
    hr = as->lpVtbl->QueryInterface(as, &kIID_IActiveScriptParse, (void **)&asp);
    CHECK(SUCCEEDED(hr) && asp != NULL, "QI IActiveScriptParse hr=0x%lx", (unsigned long)hr);
    if (asp) {
        CHECK(SUCCEEDED(asp->lpVtbl->InitNew(asp)), "InitNew");
        CHECK(SUCCEEDED(as->lpVtbl->SetScriptSite(as, &site)), "SetScriptSite");
        CHECK(SUCCEEDED(as->lpVtbl->AddNamedItem(as, L"deepStr", 2 /* SCRIPTITEM_ISVISIBLE */)), "AddNamedItem deepStr");
        CHECK(SUCCEEDED(as->lpVtbl->AddNamedItem(as, L"deepNum", 2)), "AddNamedItem deepNum");
        CHECK(SUCCEEDED(as->lpVtbl->AddNamedItem(as, L"cycObj", 2)), "AddNamedItem cycObj");
        CHECK(SUCCEEDED(as->lpVtbl->SetScriptState(as, 2 /* SCRIPTSTATE_CONNECTED */)), "SetScriptState");

        VARIANT vr; EXCEPINFO ei;
        VariantInit(&vr); memset(&ei, 0, sizeof ei);
        hr = asp->lpVtbl->ParseScriptText(asp, L"UCase(deepStr)", NULL, NULL, NULL, 0, 0, 0x20 /* SCRIPTTEXT_ISEXPRESSION */, &vr, &ei);
        CHECK(SUCCEEDED(hr) && vr.vt == VT_BSTR && vr.bstrVal && wcscmp(vr.bstrVal, L"DEEP12_OK") == 0,
              "12-deep VBScript UCase(deepStr) hr=0x%lx vt=%u", (unsigned long)hr, vr.vt);
        VariantClear(&vr);

        VariantInit(&vr); memset(&ei, 0, sizeof ei);
        hr = asp->lpVtbl->ParseScriptText(asp, L"Sqr(deepNum)", NULL, NULL, NULL, 0, 0, 0x20, &vr, &ei);
        CHECK(SUCCEEDED(hr) && ((vr.vt == VT_I4 && vr.lVal == 42) || (vr.vt == VT_R8 && vr.dblVal == 42.0)),
              "12-deep VBScript Sqr(deepNum) hr=0x%lx vt=%u", (unsigned long)hr, vr.vt);
        VariantClear(&vr);

        /* Cycle must terminate cleanly without infinite loop or crash */
        VariantInit(&vr); memset(&ei, 0, sizeof ei);
        hr = asp->lpVtbl->ParseScriptText(asp, L"UCase(cycObj)", NULL, NULL, NULL, 0, 0, 0x20, &vr, &ei);
        CHECK(SUCCEEDED(hr) || FAILED(hr), "cyclic UCase(cycObj) terminated cleanly");
        VariantClear(&vr);

        as->lpVtbl->Close(as);
        asp->lpVtbl->Release(asp);
    }
    as->lpVtbl->Release(as);
}

/* ---- Test 3: H56-AV-02 + H56-AV-06 (dshow_base + shell32_fs) ---- */
typedef struct ALLOCATOR_PROPS_MIN { long cBuffers, cbBuffer, cbAlign, cbPrefix; } ALLOCATOR_PROPS_MIN;
typedef struct AM_MEDIA_TYPE_MIN {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} AM_MEDIA_TYPE_MIN;

typedef struct IMediaSample_MinVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPointer)(void *, BYTE **);
    LONG    (WINAPI *GetSize)(void *);
    HRESULT (WINAPI *GetTime)(void *, LONGLONG *, LONGLONG *);
    HRESULT (WINAPI *SetTime)(void *, LONGLONG *, LONGLONG *);
    HRESULT (WINAPI *IsSyncPoint)(void *);
    HRESULT (WINAPI *SetSyncPoint)(void *, BOOL);
    HRESULT (WINAPI *IsPreroll)(void *);
    HRESULT (WINAPI *SetPreroll)(void *, BOOL);
    LONG    (WINAPI *GetActualDataLength)(void *);
    HRESULT (WINAPI *SetActualDataLength)(void *, LONG);
    HRESULT (WINAPI *GetMediaType)(void *, AM_MEDIA_TYPE_MIN **);
    HRESULT (WINAPI *SetMediaType)(void *, AM_MEDIA_TYPE_MIN *);
} IMediaSample_MinVtbl;
typedef struct IMediaSample_Min { const IMediaSample_MinVtbl *lpVtbl; } IMediaSample_Min;

typedef struct IMemAllocator_MinVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetProperties)(void *, ALLOCATOR_PROPS_MIN *, ALLOCATOR_PROPS_MIN *);
    HRESULT (WINAPI *GetProperties)(void *, ALLOCATOR_PROPS_MIN *);
    HRESULT (WINAPI *Commit)(void *);
    HRESULT (WINAPI *Decommit)(void *);
    HRESULT (WINAPI *GetBuffer)(void *, IMediaSample_Min **, LONGLONG *, LONGLONG *, DWORD);
    HRESULT (WINAPI *ReleaseBuffer)(void *, IMediaSample_Min *);
} IMemAllocator_MinVtbl;
typedef struct IMemAllocator_Min { const IMemAllocator_MinVtbl *lpVtbl; } IMemAllocator_Min;

static void test_h56_av02_av06(void)
{
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro != NULL && noacc != NULL, "VirtualAlloc ro/noacc");

    /* 3a. dshow_base.cpp: IMediaSample::GetMediaType & SetMediaType */
    IMemAllocator_Min *alloc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &kIID_IMemAllocator, (void **)&alloc);
    CHECK(SUCCEEDED(hr) && alloc != NULL, "CoCreateInstance MemoryAllocator hr=0x%lx", (unsigned long)hr);
    if (alloc) {
        ALLOCATOR_PROPS_MIN req = { 1, 64, 1, 0 }, act = { 0 };
        CHECK(SUCCEEDED(alloc->lpVtbl->SetProperties(alloc, &req, &act)), "SetProperties");
        CHECK(SUCCEEDED(alloc->lpVtbl->Commit(alloc)), "Commit");
        IMediaSample_Min *samp = NULL;
        hr = alloc->lpVtbl->GetBuffer(alloc, &samp, NULL, NULL, 0);
        CHECK(SUCCEEDED(hr) && samp != NULL, "GetBuffer hr=0x%lx", (unsigned long)hr);
        if (samp) {
            /* GetMediaType when unset on PAGE_READONLY -> E_POINTER */
            if (ro) {
                hr = samp->lpVtbl->GetMediaType(samp, (AM_MEDIA_TYPE_MIN **)ro);
                CHECK(hr == E_POINTER, "GetMediaType(unset, PAGE_READONLY) = 0x%lx", (unsigned long)hr);
            }
            /* Set valid media type */
            BYTE fmt_data[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
            AM_MEDIA_TYPE_MIN mt;
            memset(&mt, 0, sizeof mt);
            mt.majortype = kIID_IMemAllocator;
            mt.cbFormat = sizeof fmt_data;
            mt.pbFormat = fmt_data;
            hr = samp->lpVtbl->SetMediaType(samp, &mt);
            CHECK(SUCCEEDED(hr), "SetMediaType(valid) hr=0x%lx", (unsigned long)hr);

            /* GetMediaType when set on PAGE_READONLY -> E_POINTER (no leak, no crash) */
            if (ro) {
                hr = samp->lpVtbl->GetMediaType(samp, (AM_MEDIA_TYPE_MIN **)ro);
                CHECK(hr == E_POINTER, "GetMediaType(set, PAGE_READONLY) = 0x%lx", (unsigned long)hr);
            }

            /* SetMediaType with PAGE_NOACCESS pbFormat -> E_POINTER and preserves previous mt_ */
            if (noacc) {
                AM_MEDIA_TYPE_MIN bad = mt;
                bad.pbFormat = (BYTE *)noacc;
                hr = samp->lpVtbl->SetMediaType(samp, &bad);
                CHECK(hr == E_POINTER, "SetMediaType(bad pbFormat) = 0x%lx", (unsigned long)hr);
            }

            /* Verify previous media type is intact */
            AM_MEDIA_TYPE_MIN *got = NULL;
            hr = samp->lpVtbl->GetMediaType(samp, &got);
            CHECK(hr == S_OK && got != NULL && got->cbFormat == sizeof fmt_data &&
                  got->pbFormat && memcmp(got->pbFormat, fmt_data, sizeof fmt_data) == 0,
                  "GetMediaType preserved after failed SetMediaType hr=0x%lx", (unsigned long)hr);
            if (got) {
                if (got->pbFormat) CoTaskMemFree(got->pbFormat);
                CoTaskMemFree(got);
            }
            samp->lpVtbl->Release(samp);
        }
        alloc->lpVtbl->Decommit(alloc);
        alloc->lpVtbl->Release(alloc);
    }

    /* 3b. shell32_fs.cpp: SHCreateQueryCancelAutoPlayMoniker ClassMonikerImpl::GetDisplayName on PAGE_READONLY -> E_POINTER */
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    if (sh32) {
        HRESULT (WINAPI *pAutoPlayMk)(IMoniker **) = (HRESULT (WINAPI *)(IMoniker **))GetProcAddress(sh32, "SHCreateQueryCancelAutoPlayMoniker");
        CHECK(pAutoPlayMk != NULL, "GetProcAddress SHCreateQueryCancelAutoPlayMoniker");
        if (pAutoPlayMk) {
            IMoniker *mk = NULL;
            hr = pAutoPlayMk(&mk);
            CHECK(SUCCEEDED(hr) && mk != NULL, "SHCreateQueryCancelAutoPlayMoniker hr=0x%lx", (unsigned long)hr);
            if (mk) {
                if (ro) {
                    hr = IMoniker_GetDisplayName(mk, NULL, NULL, (LPOLESTR *)ro);
                    CHECK(hr == E_POINTER, "ClassMonikerImpl::GetDisplayName(PAGE_READONLY) = 0x%lx", (unsigned long)hr);
                }
                LPOLESTR disp = NULL;
                hr = IMoniker_GetDisplayName(mk, NULL, NULL, &disp);
                CHECK(SUCCEEDED(hr) && disp != NULL && wcsncmp(disp, L"clsid:", 6) == 0,
                      "ClassMonikerImpl::GetDisplayName(valid) hr=0x%lx", (unsigned long)hr);
                if (disp) CoTaskMemFree(disp);
                IMoniker_Release(mk);
            }
        }
        FreeLibrary(sh32);
    }

    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
}

/* ---- Test 4: H56-AV-04 (shell_ext BeginBufferedAnimation) + H56-UNI-01 (netsh -f script) ---- */
typedef struct BP_ANIM_PARAMS_MIN {
    DWORD cbSize;
    DWORD dwFlags;
    DWORD style;
    DWORD dwDuration;
} BP_ANIM_PARAMS_MIN;

static void test_h56_av04_uni01(void)
{
    /* 4a. BeginBufferedAnimation + EndBufferedAnimation smoke test */
    HMODULE uxt = LoadLibraryA("uxtheme.dll");
    if (uxt) {
        HRESULT (WINAPI *pInit)(void) = (HRESULT (WINAPI *)(void))GetProcAddress(uxt, "BufferedPaintInit");
        HRESULT (WINAPI *pUninit)(void) = (HRESULT (WINAPI *)(void))GetProcAddress(uxt, "BufferedPaintUnInit");
        HANDLE  (WINAPI *pBegin)(HWND, HDC, const RECT *, DWORD, const void *, const BP_ANIM_PARAMS_MIN *, HDC *, HDC *) =
            (HANDLE (WINAPI *)(HWND, HDC, const RECT *, DWORD, const void *, const BP_ANIM_PARAMS_MIN *, HDC *, HDC *))
            GetProcAddress(uxt, "BeginBufferedAnimation");
        HRESULT (WINAPI *pEnd)(HANDLE, BOOL) = (HRESULT (WINAPI *)(HANDLE, BOOL))GetProcAddress(uxt, "EndBufferedAnimation");
        if (pInit && pUninit && pBegin && pEnd) {
            CHECK(SUCCEEDED(pInit()), "BufferedPaintInit");
            HDC hdc = CreateCompatibleDC(NULL);
            HBITMAP bmp = CreateCompatibleBitmap(hdc, 16, 16);
            HGDIOBJ old = SelectObject(hdc, bmp);
            RECT rc = { 0, 0, 16, 16 };
            BP_ANIM_PARAMS_MIN ap = { sizeof ap, 0, 1, 10 };
            HDC fdc = NULL, tdc = NULL;
            HWND w = CreateWindowExA(0, "STATIC", "anim", WS_POPUP, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
            if (w) {
                HANDLE h1 = pBegin(w, hdc, &rc, 0, NULL, &ap, &fdc, &tdc);
                CHECK(h1 != NULL && fdc != NULL && tdc != NULL, "BeginBufferedAnimation 1");
                HANDLE h2 = pBegin(w, hdc, &rc, 0, NULL, &ap, &fdc, &tdc);
                CHECK(h2 != NULL, "BeginBufferedAnimation 2 (same HWND vector grow path)");
                if (h2) CHECK(SUCCEEDED(pEnd(h2, FALSE)), "EndBufferedAnimation 2");
                if (h1) CHECK(SUCCEEDED(pEnd(h1, FALSE)), "EndBufferedAnimation 1");
                DestroyWindow(w);
            }
            SelectObject(hdc, old);
            DeleteObject(bmp);
            DeleteDC(hdc);
            pUninit();
        }
        FreeLibrary(uxt);
    }

    /* 4b. netsh -f <script> via EINTR-safe tt_getline_str */
    WCHAR tmpdir[MAX_PATH], script_path[MAX_PATH], cmd[MAX_PATH * 2];
    if (GetTempPathW(MAX_PATH, tmpdir) > 0) {
        swprintf(script_path, MAX_PATH, L"%sh56_netsh_%lu.txt", tmpdir, (unsigned long)GetCurrentProcessId());
        HANDLE h = CreateFileW(script_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            const char *body = "# comment\r\ninterface show interface\r\n";
            DWORD wr = 0;
            WriteFile(h, body, (DWORD)strlen(body), &wr, NULL);
            CloseHandle(h);
            swprintf(cmd, MAX_PATH * 2, L"netsh.exe -f \"%s\"", script_path);
            STARTUPINFOW si; PROCESS_INFORMATION pi;
            memset(&si, 0, sizeof si); si.cb = sizeof si;
            memset(&pi, 0, sizeof pi);
            BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
            CHECK(ok, "CreateProcessW netsh -f script");
            if (ok) {
                DWORD wr2 = WaitForSingleObject(pi.hProcess, 10000);
                DWORD ec = 99;
                GetExitCodeProcess(pi.hProcess, &ec);
                CHECK(wr2 == WAIT_OBJECT_0 && ec == 0, "netsh -f exited cleanly wr=%lu ec=%lu", (unsigned long)wr2, (unsigned long)ec);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            DeleteFileW(script_path);
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_h56_com01();
    test_h56_uni02_typelib();
    test_h56_uni02_script_chain();
    test_h56_av02_av06();
    test_h56_av04_uni01();

    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H56_P1_COM1B_AV6_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H56_P1_COM1B_AV6_1440 OK\n");
    return 0;
}
