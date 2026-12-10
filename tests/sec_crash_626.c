/*
 * Regression tests for Wave 626: remaining 6 conformance crashes across
 * dwrite, webservices, ole32, and gdiplus:
 *   1. dwrite:font      — CreateFontFileReference with non-NULL lastWriteTime on missing file,
 *                         canonical key matching, Analyze/CreateFontFace stream HRESULT propagation
 *   2. webservices:msg  — WsSetHeader/WsGetHeader WS_WSZ_TYPE on WS_ADDRESSING_VERSION_TRANSPORT
 *   3. webservices:reader — default xmlns='ns' attr->localName == "xmlns" (len 5), WsGetNamespaceFromPrefix out-ptr
 *   4. ole32:marshal    — ole32!DllGetClassObject(&CLSID_StdGlobalInterfaceTable / &CLSID_GlobalOptions)
 *   5. gdiplus:image    — GdipDisposeImage on zeroed stack buffer / already-disposed image returns ObjectBusy
 *   6. gdiplus:metafile — GdipCreateCustomLineCap(..., LineCapCustom, ...) returns Ok + GdipSetPenCustomStartCap/EndCap
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

/* ============================================================================
 * 1. dwrite:font
 * ============================================================================ */

DEFINE_GUID(T_IID_IDWriteFactory,        0xb859ee5a, 0xd838, 0x4b5b, 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48);
DEFINE_GUID(T_IID_IDWriteFontFileLoader, 0x727cad4e, 0xd6af, 0x4c9e, 0x8a, 0x08, 0xd6, 0x95, 0xb1, 0x1c, 0xaa, 0x49);

#define T_DWRITE_E_FILENOTFOUND ((HRESULT)0x88985003)

typedef struct T_FailLoader T_FailLoader;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_FailLoader *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_FailLoader *);
    ULONG   (WINAPI *Release)(T_FailLoader *);
    HRESULT (WINAPI *CreateStreamFromKey)(T_FailLoader *, const void *, UINT32, void **);
} T_FailLoaderVtbl;
struct T_FailLoader { T_FailLoaderVtbl *vtbl; };

static HRESULT WINAPI fail_loader_qi(T_FailLoader *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &T_IID_IDWriteFontFileLoader)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fail_loader_ar(T_FailLoader *s) { (void)s; return 2; }
static ULONG WINAPI fail_loader_rel(T_FailLoader *s) { (void)s; return 1; }
static HRESULT WINAPI fail_loader_stream(T_FailLoader *s, const void *k, UINT32 sz, void **out)
{ (void)s; (void)k; (void)sz; if (out) *out = NULL; return (HRESULT)0x8faecafe; }
static T_FailLoaderVtbl g_fail_loader_vtbl = { fail_loader_qi, fail_loader_ar, fail_loader_rel, fail_loader_stream };
static T_FailLoader g_fail_loader = { &g_fail_loader_vtbl };

static void test_dwrite_font(void)
{
    HMODULE m = LoadLibraryA("dwrite.dll");
    CHECK(m != NULL, "LoadLibrary(dwrite.dll)");
    if (!m) return;
    typedef HRESULT (WINAPI *cf_t)(int, REFIID, IUnknown **);
    cf_t pCreate = (cf_t)(void *)GetProcAddress(m, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory");
    if (!pCreate) return;

    IUnknown *fac = NULL;
    HRESULT hr = pCreate(1 /* ISOLATED */, &T_IID_IDWriteFactory, &fac);
    CHECK(hr == S_OK && fac != NULL, "DWriteCreateFactory hr=%#lx", (unsigned long)hr);
    if (FAILED(hr) || !fac) return;

    typedef HRESULT (WINAPI *cffr_t)(void *, const WCHAR *, const FILETIME *, IUnknown **);
    typedef HRESULT (WINAPI *ccffr_t)(void *, const void *, UINT32, void *, IUnknown **);
    typedef HRESULT (WINAPI *cff_t)(void *, int, UINT32, IUnknown *const *, UINT32, int, IUnknown **);
    typedef HRESULT (WINAPI *reg_t)(void *, void *);
    typedef HRESULT (WINAPI *unreg_t)(void *, void *);
    typedef HRESULT (WINAPI *getkey_t)(void *, const void **, UINT32 *);
    typedef HRESULT (WINAPI *getldr_t)(void *, IUnknown **);
    typedef HRESULT (WINAPI *analyze_t)(void *, BOOL *, int *, int *, UINT32 *);
    typedef HRESULT (WINAPI *csfk_t)(void *, const void *, UINT32, IUnknown **);

    /* Nonexistent file without timestamp -> DWRITE_E_FILENOTFOUND */
    IUnknown *f1 = (IUnknown *)(uintptr_t)0xdeadbeef, *f2 = NULL;
    hr = ((cffr_t *)(*(void ***)fac))[7](fac, L"[hello].ttf", NULL, &f1);
    CHECK(hr == T_DWRITE_E_FILENOTFOUND && f1 == NULL, "CreateFontFileReference(no ts) hr=%#lx f1=%p", (unsigned long)hr, f1);

    /* Nonexistent file WITH timestamp -> S_OK, case-folded keys match, CreateStreamFromKey -> FILENOTFOUND */
    FILETIME ts;
    memset(&ts, 0xab, sizeof(ts));
    hr = ((cffr_t *)(*(void ***)fac))[7](fac, L"[hello].ttf", &ts, &f1);
    CHECK(hr == S_OK && f1 != NULL, "CreateFontFileReference(with ts) hr=%#lx", (unsigned long)hr);
    hr = ((cffr_t *)(*(void ***)fac))[7](fac, L"[Hello].ttf", &ts, &f2);
    CHECK(hr == S_OK && f2 != NULL && f1 != f2, "CreateFontFileReference(mixed case) hr=%#lx", (unsigned long)hr);
    if (f1 && f2) {
        const void *k1 = NULL, *k2 = NULL; UINT32 s1 = 0, s2 = 0;
        CHECK(((getkey_t *)(*(void ***)f1))[3](f1, &k1, &s1) == S_OK, "GetReferenceKey 1");
        CHECK(((getkey_t *)(*(void ***)f2))[3](f2, &k2, &s2) == S_OK, "GetReferenceKey 2");
        CHECK(s1 == s2 && s1 > 8 && memcmp(k1, k2, s1) == 0, "Case-insensitive keys match s1=%u s2=%u", s1, s2);
        IUnknown *ldr = NULL;
        CHECK(((getldr_t *)(*(void ***)f1))[4](f1, &ldr) == S_OK && ldr != NULL, "GetLoader");
        if (ldr) {
            IUnknown *st = NULL;
            hr = ((csfk_t *)(*(void ***)ldr))[3](ldr, k1, s1, &st);
            CHECK(hr == T_DWRITE_E_FILENOTFOUND && st == NULL, "LocalLoader::CreateStreamFromKey missing hr=%#lx", (unsigned long)hr);
            IUnknown_Release(ldr);
        }
    }
    if (f2) IUnknown_Release(f2);
    if (f1) IUnknown_Release(f1);

    /* Custom loader returning 0x8faecafe: Analyze and CreateFontFace propagate 0x8faecafe */
    CHECK(((reg_t *)(*(void ***)fac))[13](fac, &g_fail_loader) == S_OK, "RegisterFontFileLoader");
    IUnknown *cf = NULL;
    hr = ((ccffr_t *)(*(void ***)fac))[8](fac, "test", 4, &g_fail_loader, &cf);
    CHECK(hr == S_OK && cf != NULL, "CreateCustomFontFileReference hr=%#lx", (unsigned long)hr);
    if (cf) {
        BOOL sup = TRUE; int ft = 2, fct = 1; UINT32 cnt = 1;
        hr = ((analyze_t *)(*(void ***)cf))[5](cf, &sup, &ft, &fct, &cnt);
        CHECK(hr == (HRESULT)0x8faecafe && !sup && ft == 0 && fct == 6 && cnt == 0,
              "Analyze custom loader error hr=%#lx", (unsigned long)hr);
        IUnknown *face = (IUnknown *)(uintptr_t)0xdeadbeef;
        hr = ((cff_t *)(*(void ***)fac))[9](fac, 0, 1, &cf, 0, 0, &face);
        CHECK(hr == (HRESULT)0x8faecafe && face == NULL, "CreateFontFace custom loader error hr=%#lx face=%p", (unsigned long)hr, face);
        IUnknown_Release(cf);
    }
    CHECK(((unreg_t *)(*(void ***)fac))[14](fac, &g_fail_loader) == S_OK, "UnregisterFontFileLoader");
    IUnknown_Release(fac);
}

/* ============================================================================
 * 2 & 3. webservices:msg & webservices:reader
 * ============================================================================ */

typedef struct { ULONG length; BYTE *bytes; void *dictionary; ULONG id; } T_WS_XML_STRING;
typedef struct { int nodeType; } T_WS_XML_NODE;
typedef struct { int textType; } T_WS_XML_TEXT;
typedef struct {
    BYTE singleQuote;
    BYTE isXmlNs;
    T_WS_XML_STRING *prefix;
    T_WS_XML_STRING *localName;
    T_WS_XML_STRING *ns;
    T_WS_XML_TEXT *value;
} T_WS_XML_ATTRIBUTE;
typedef struct {
    T_WS_XML_NODE node;
    T_WS_XML_STRING *prefix;
    T_WS_XML_STRING *localName;
    T_WS_XML_STRING *ns;
    ULONG attributeCount;
    T_WS_XML_ATTRIBUTE **attributes;
    BOOL isEmpty;
} T_WS_XML_ELEMENT_NODE;
typedef struct { int encodingType; } T_WS_XML_READER_ENCODING;
typedef struct { T_WS_XML_READER_ENCODING encoding; ULONG charSet; } T_WS_XML_READER_TEXT_ENCODING;
typedef struct { int inputType; } T_WS_XML_READER_INPUT;
typedef struct { T_WS_XML_READER_INPUT input; void *encodedData; ULONG encodedDataSize; } T_WS_XML_READER_BUFFER_INPUT;

static void test_webservices(void)
{
    HMODULE m = LoadLibraryA("webservices.dll");
    CHECK(m != NULL, "LoadLibrary(webservices.dll)");
    if (!m) return;

    typedef HRESULT (WINAPI *create_msg_t)(int, int, void *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *init_msg_t)(void *, int, void *, void *);
    typedef HRESULT (WINAPI *set_hdr_t)(void *, int, int, int, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *get_hdr_t)(void *, int, int, int, void *, void *, ULONG, void *);
    typedef void    (WINAPI *free_msg_t)(void *);
    typedef HRESULT (WINAPI *create_rdr_t)(void *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *set_inp_t)(void *, const void *, const void *, void *, ULONG, void *);
    typedef HRESULT (WINAPI *read_to_t)(void *, void *, void *, BOOL *, void *);
    typedef HRESULT (WINAPI *get_node_t)(void *, const T_WS_XML_NODE **, void *);
    typedef HRESULT (WINAPI *get_ns_t)(void *, const T_WS_XML_STRING *, BOOL, const T_WS_XML_STRING **, void *);
    typedef void    (WINAPI *free_rdr_t)(void *);

    create_msg_t pCreateMsg = (create_msg_t)(void *)GetProcAddress(m, "WsCreateMessage");
    init_msg_t pInitMsg = (init_msg_t)(void *)GetProcAddress(m, "WsInitializeMessage");
    set_hdr_t pSetHdr = (set_hdr_t)(void *)GetProcAddress(m, "WsSetHeader");
    get_hdr_t pGetHdr = (get_hdr_t)(void *)GetProcAddress(m, "WsGetHeader");
    free_msg_t pFreeMsg = (free_msg_t)(void *)GetProcAddress(m, "WsFreeMessage");
    create_rdr_t pCreateRdr = (create_rdr_t)(void *)GetProcAddress(m, "WsCreateReader");
    set_inp_t pSetInp = (set_inp_t)(void *)GetProcAddress(m, "WsSetInput");
    read_to_t pReadTo = (read_to_t)(void *)GetProcAddress(m, "WsReadToStartElement");
    get_node_t pGetNode = (get_node_t)(void *)GetProcAddress(m, "WsGetReaderNode");
    get_ns_t pGetNs = (get_ns_t)(void *)GetProcAddress(m, "WsGetNamespaceFromPrefix");
    free_rdr_t pFreeRdr = (free_rdr_t)(void *)GetProcAddress(m, "WsFreeReader");
    CHECK(pCreateMsg && pInitMsg && pSetHdr && pGetHdr && pFreeMsg && pCreateRdr && pSetInp && pReadTo && pGetNode && pGetNs && pFreeRdr,
          "webservices exports");
    if (!pCreateMsg || !pInitMsg || !pSetHdr || !pGetHdr || !pFreeMsg || !pCreateRdr || !pSetInp || !pReadTo || !pGetNode || !pGetNs || !pFreeRdr) return;

    /* 2. WsSetHeader / WsGetHeader WS_WSZ_TYPE with WS_ADDRESSING_VERSION_TRANSPORT (3) */
    int envs[2] = { 3 /* NONE */, 2 /* SOAP_1_2 */ };
    for (int i = 0; i < 2; i++) {
        void *msg = NULL;
        HRESULT hr = pCreateMsg(envs[i], 3 /* TRANSPORT */, NULL, 0, &msg, NULL);
        CHECK(hr == S_OK && msg != NULL, "WsCreateMessage env=%d hr=%#lx", envs[i], (unsigned long)hr);
        if (!msg) continue;
        CHECK(pInitMsg(msg, 1 /* WS_REQUEST_MESSAGE */, NULL, NULL) == S_OK, "WsInitializeMessage");
        const WCHAR *in_ptr = L"action";
        hr = pSetHdr(msg, 1 /* WS_ACTION_HEADER */, 18 /* WS_WSZ_TYPE */, 2 /* WS_WRITE_REQUIRED_POINTER */, &in_ptr, sizeof(in_ptr), NULL);
        CHECK(hr == S_OK, "WsSetHeader(TRANSPORT, WS_WSZ_TYPE) hr=%#lx", (unsigned long)hr);
        const WCHAR *out_ptr = NULL;
        hr = pGetHdr(msg, 1, 18, 2 /* WS_READ_REQUIRED_POINTER */, NULL, &out_ptr, 0, NULL);
        CHECK(hr == E_INVALIDARG, "WsGetHeader(size=0) hr=%#lx", (unsigned long)hr);
        /* M2: invalid readOption (0) and invalid non-NULL heap -> E_INVALIDARG */
        hr = pGetHdr(msg, 1, 18, 0, NULL, &out_ptr, sizeof(out_ptr), NULL);
        CHECK(hr == E_INVALIDARG, "WsGetHeader(readOption=0) hr=%#lx", (unsigned long)hr);
        hr = pGetHdr(msg, 1, 18, 2, (void *)(uintptr_t)0xdeadbeef, &out_ptr, sizeof(out_ptr), NULL);
        CHECK(hr == E_INVALIDARG, "WsGetHeader(invalid heap) hr=%#lx", (unsigned long)hr);
        hr = pGetHdr(msg, 1, 18, 2 /* WS_READ_REQUIRED_POINTER */, NULL, &out_ptr, sizeof(out_ptr), NULL);
        CHECK(hr == S_OK && out_ptr != NULL && memcmp(out_ptr, L"action", sizeof(L"action")) == 0,
              "WsGetHeader(TRANSPORT, WS_WSZ_TYPE) hr=%#lx ptr=%p", (unsigned long)hr, out_ptr);
        pFreeMsg(msg);
    }

    /* 3. Default xmlns='ns' attribute localName == "xmlns" (len 5) + WsGetNamespaceFromPrefix out-ptr */
    void *rdr = NULL;
    CHECK(pCreateRdr(NULL, 0, &rdr, NULL) == S_OK && rdr != NULL, "WsCreateReader");
    if (rdr) {
        T_WS_XML_STRING pfx = { 0, NULL, NULL, 0 };
        const T_WS_XML_STRING *ns = (const T_WS_XML_STRING *)(uintptr_t)0xdeadbeef;
        HRESULT hr = pGetNs(rdr, &pfx, TRUE, &ns, NULL);
        CHECK(hr == (HRESULT)0x803d0007 /* WS_E_INVALID_OPERATION */ && ns == (const T_WS_XML_STRING *)(uintptr_t)0xdeadbeef,
              "WsGetNamespaceFromPrefix before input hr=%#lx ns=%p", (unsigned long)hr, ns);

        static char xml[] = "<t xmlns='ns'></t>";
        T_WS_XML_READER_TEXT_ENCODING enc = { { 1 /* TEXT */ }, 1 /* UTF8 */ };
        T_WS_XML_READER_BUFFER_INPUT inp = { { 1 /* BUFFER */ }, xml, (ULONG)(sizeof(xml) - 1) };
        CHECK(pSetInp(rdr, &enc, &inp, NULL, 0, NULL) == S_OK, "WsSetInput");
        CHECK(pReadTo(rdr, NULL, NULL, NULL, NULL) == S_OK, "WsReadToStartElement");
        const T_WS_XML_NODE *node = NULL;
        CHECK(pGetNode(rdr, &node, NULL) == S_OK && node != NULL, "WsGetReaderNode");
        if (node) {
            const T_WS_XML_ELEMENT_NODE *el = (const T_WS_XML_ELEMENT_NODE *)node;
            CHECK(el->attributeCount == 1 && el->attributes != NULL, "attrCount=%lu", (unsigned long)el->attributeCount);
            if (el->attributeCount >= 1 && el->attributes) {
                const T_WS_XML_ATTRIBUTE *a = el->attributes[0];
                CHECK(a->isXmlNs != 0, "isXmlNs");
                CHECK(a->prefix && a->prefix->length == 0 && a->prefix->bytes == NULL, "xmlns prefix");
                CHECK(a->localName && a->localName->length == 5 && a->localName->bytes != NULL &&
                      memcmp(a->localName->bytes, "xmlns", 5) == 0,
                      "xmlns localName len=%lu", a->localName ? (unsigned long)a->localName->length : 999UL);
                CHECK(a->ns && a->ns->length == 2 && a->ns->bytes && memcmp(a->ns->bytes, "ns", 2) == 0, "xmlns ns");
            }
        }
        /* Missing prefix: required=TRUE preserves *ns, required=FALSE zeroes *ns */
        pfx.bytes = (BYTE *)"nope"; pfx.length = 4;
        ns = (const T_WS_XML_STRING *)(uintptr_t)0xdeadbeef;
        hr = pGetNs(rdr, &pfx, TRUE, &ns, NULL);
        CHECK(hr == (HRESULT)0x803d0000 && ns == (const T_WS_XML_STRING *)(uintptr_t)0xdeadbeef,
              "WsGetNamespaceFromPrefix(req=TRUE) hr=%#lx ns=%p", (unsigned long)hr, ns);
        ns = (const T_WS_XML_STRING *)(uintptr_t)0xdeadbeef;
        hr = pGetNs(rdr, &pfx, FALSE, &ns, NULL);
        CHECK(hr == S_FALSE && ns == NULL, "WsGetNamespaceFromPrefix(req=FALSE) hr=%#lx ns=%p", (unsigned long)hr, ns);

        /* M1: writer-generated default xmlns in WS_XML_BUFFER read back via WsSetInputToBuffer */
        typedef HRESULT (WINAPI *create_heap_t)(SIZE_T, SIZE_T, void *, ULONG, void **, void *);
        typedef void    (WINAPI *free_heap_t)(void *);
        typedef HRESULT (WINAPI *create_wtr_t)(void *, ULONG, void **, void *);
        typedef void    (WINAPI *free_wtr_t)(void *);
        typedef HRESULT (WINAPI *create_buf_t)(void *, void *, ULONG, void **, void *);
        typedef HRESULT (WINAPI *set_out_buf_t)(void *, void *, void *, ULONG, void *);
        typedef HRESULT (WINAPI *wr_start_t)(void *, const T_WS_XML_STRING *, const T_WS_XML_STRING *, const T_WS_XML_STRING *, void *);
        typedef HRESULT (WINAPI *wr_xmlns_t)(void *, const T_WS_XML_STRING *, const T_WS_XML_STRING *, BOOL, void *);
        typedef HRESULT (WINAPI *wr_end_t)(void *, void *);
        typedef HRESULT (WINAPI *set_in_buf_t)(void *, void *, void *, ULONG, void *);
        create_heap_t pCreateHeap = (create_heap_t)(void *)GetProcAddress(m, "WsCreateHeap");
        free_heap_t pFreeHeap = (free_heap_t)(void *)GetProcAddress(m, "WsFreeHeap");
        create_wtr_t pCreateWtr = (create_wtr_t)(void *)GetProcAddress(m, "WsCreateWriter");
        free_wtr_t pFreeWtr = (free_wtr_t)(void *)GetProcAddress(m, "WsFreeWriter");
        create_buf_t pCreateBuf = (create_buf_t)(void *)GetProcAddress(m, "WsCreateXmlBuffer");
        set_out_buf_t pSetOutBuf = (set_out_buf_t)(void *)GetProcAddress(m, "WsSetOutputToBuffer");
        wr_start_t pWrStart = (wr_start_t)(void *)GetProcAddress(m, "WsWriteStartElement");
        wr_xmlns_t pWrXmlns = (wr_xmlns_t)(void *)GetProcAddress(m, "WsWriteXmlnsAttribute");
        wr_end_t pWrEnd = (wr_end_t)(void *)GetProcAddress(m, "WsWriteEndElement");
        set_in_buf_t pSetInBuf = (set_in_buf_t)(void *)GetProcAddress(m, "WsSetInputToBuffer");
        if (pCreateHeap && pFreeHeap && pCreateWtr && pFreeWtr && pCreateBuf && pSetOutBuf && pWrStart && pWrXmlns && pWrEnd && pSetInBuf) {
            void *heap = NULL, *wtr = NULL, *buf = NULL;
            CHECK(pCreateHeap(65536, 0, NULL, 0, &heap, NULL) == S_OK && heap != NULL, "WsCreateHeap (M1)");
            CHECK(pCreateWtr(NULL, 0, &wtr, NULL) == S_OK && wtr != NULL, "WsCreateWriter (M1)");
            if (heap && wtr) {
                CHECK(pCreateBuf(heap, NULL, 0, &buf, NULL) == S_OK && buf != NULL, "WsCreateXmlBuffer (M1)");
                if (buf) {
                    T_WS_XML_STRING elem_loc = { 1, (BYTE *)"t", NULL, 0 };
                    T_WS_XML_STRING elem_ns  = { 2, (BYTE *)"ns", NULL, 0 };
                    T_WS_XML_STRING empty_s  = { 0, NULL, NULL, 0 };
                    CHECK(pSetOutBuf(wtr, buf, NULL, 0, NULL) == S_OK, "WsSetOutputToBuffer (M1)");
                    CHECK(pWrStart(wtr, &empty_s, &elem_loc, &elem_ns, NULL) == S_OK, "WsWriteStartElement (M1)");
                    CHECK(pWrXmlns(wtr, &empty_s, &elem_ns, FALSE, NULL) == S_OK, "WsWriteXmlnsAttribute (M1)");
                    CHECK(pWrEnd(wtr, NULL) == S_OK, "WsWriteEndElement (M1)");
                    CHECK(pSetInBuf(rdr, buf, NULL, 0, NULL) == S_OK, "WsSetInputToBuffer (M1)");
                    CHECK(pReadTo(rdr, NULL, NULL, NULL, NULL) == S_OK, "WsReadToStartElement (M1)");
                    const T_WS_XML_NODE *bnode = NULL;
                    CHECK(pGetNode(rdr, &bnode, NULL) == S_OK && bnode != NULL, "WsGetReaderNode (M1)");
                    if (bnode) {
                        const T_WS_XML_ELEMENT_NODE *bel = (const T_WS_XML_ELEMENT_NODE *)bnode;
                        CHECK(bel->attributeCount >= 1 && bel->attributes != NULL, "M1 attrCount=%lu", (unsigned long)bel->attributeCount);
                        if (bel->attributeCount >= 1 && bel->attributes) {
                            const T_WS_XML_ATTRIBUTE *ba = bel->attributes[0];
                            CHECK(ba->isXmlNs && ba->localName && ba->localName->length == 5 &&
                                  ba->localName->bytes != NULL && memcmp(ba->localName->bytes, "xmlns", 5) == 0,
                                  "M1 writer default xmlns localName == \"xmlns\"");
                        }
                    }
                }
            }
            if (wtr) pFreeWtr(wtr);
            if (heap) pFreeHeap(heap);
        }
        pFreeRdr(rdr);
    }
}

/* ============================================================================
 * 4. ole32:marshal — DllGetClassObject(&CLSID_StdGlobalInterfaceTable / &CLSID_GlobalOptions)
 * ============================================================================ */

DEFINE_GUID(T_CLSID_StdGlobalInterfaceTable, 0x00000323, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEFINE_GUID(T_CLSID_GlobalOptions,           0x0000034B, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEFINE_GUID(T_IID_IGlobalInterfaceTable,     0x00000146, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

static void test_ole32_git_cf(void)
{
    HMODULE m = LoadLibraryA("ole32.dll");
    CHECK(m != NULL, "LoadLibrary(ole32.dll)");
    if (!m) return;
    typedef HRESULT (WINAPI *dgco_t)(REFCLSID, REFIID, void **);
    dgco_t pDgco = (dgco_t)(void *)GetProcAddress(m, "DllGetClassObject");
    CHECK(pDgco != NULL, "ole32!DllGetClassObject");
    if (!pDgco) return;

    IClassFactory *cf = NULL;
    HRESULT hr = pDgco(&T_CLSID_StdGlobalInterfaceTable, &IID_IClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf != NULL, "DllGetClassObject(StdGlobalInterfaceTable) hr=%#lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && cf) {
        IUnknown *obj = (IUnknown *)(uintptr_t)0xdeadbeef;
        hr = IClassFactory_QueryInterface(cf, &T_IID_IGlobalInterfaceTable, (void **)&obj);
        CHECK(hr == E_NOINTERFACE && obj == NULL, "GIT CF QI(IGlobalInterfaceTable) hr=%#lx", (unsigned long)hr);
        IUnknown *git = NULL;
        hr = IClassFactory_CreateInstance(cf, NULL, &T_IID_IGlobalInterfaceTable, (void **)&git);
        CHECK(hr == S_OK && git != NULL, "GIT CF CreateInstance hr=%#lx", (unsigned long)hr);
        if (git) IUnknown_Release(git);
        IClassFactory_Release(cf);
    }

    cf = NULL;
    hr = pDgco(&T_CLSID_GlobalOptions, &IID_IClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf != NULL, "DllGetClassObject(GlobalOptions) hr=%#lx", (unsigned long)hr);
    if (cf) IClassFactory_Release(cf);
}

/* ============================================================================
 * 5 & 6. gdiplus:image & gdiplus:metafile
 * ============================================================================ */

typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } T_GDIPLUS_INPUT;

static void test_gdiplus(void)
{
    HMODULE m = LoadLibraryA("gdiplus.dll");
    CHECK(m != NULL, "LoadLibrary(gdiplus.dll)");
    if (!m) return;

    typedef int (WINAPI *startup_t)(ULONG_PTR *, const T_GDIPLUS_INPUT *, void *);
    typedef void (WINAPI *shutdown_t)(ULONG_PTR);
    typedef int (WINAPI *create_bmp_t)(INT, INT, INT, INT, BYTE *, void **);
    typedef int (WINAPI *dispose_img_t)(void *);
    typedef int (WINAPI *create_path_t)(INT, void **);
    typedef int (WINAPI *add_rect_t)(void *, float, float, float, float);
    typedef int (WINAPI *del_path_t)(void *);
    typedef int (WINAPI *create_pen_t)(DWORD, float, INT, void **);
    typedef int (WINAPI *del_pen_t)(void *);
    typedef int (WINAPI *create_cap_t)(void *, void *, INT, float, void **);
    typedef int (WINAPI *set_cap_t)(void *, void *);
    typedef int (WINAPI *del_cap_t)(void *);

    startup_t pStart = (startup_t)(void *)GetProcAddress(m, "GdiplusStartup");
    shutdown_t pStop = (shutdown_t)(void *)GetProcAddress(m, "GdiplusShutdown");
    create_bmp_t pCreateBmp = (create_bmp_t)(void *)GetProcAddress(m, "GdipCreateBitmapFromScan0");
    dispose_img_t pDispose = (dispose_img_t)(void *)GetProcAddress(m, "GdipDisposeImage");
    create_path_t pCreatePath = (create_path_t)(void *)GetProcAddress(m, "GdipCreatePath");
    add_rect_t pAddRect = (add_rect_t)(void *)GetProcAddress(m, "GdipAddPathRectangle");
    del_path_t pDelPath = (del_path_t)(void *)GetProcAddress(m, "GdipDeletePath");
    create_pen_t pCreatePen = (create_pen_t)(void *)GetProcAddress(m, "GdipCreatePen1");
    del_pen_t pDelPen = (del_pen_t)(void *)GetProcAddress(m, "GdipDeletePen");
    create_cap_t pCreateCap = (create_cap_t)(void *)GetProcAddress(m, "GdipCreateCustomLineCap");
    set_cap_t pSetStart = (set_cap_t)(void *)GetProcAddress(m, "GdipSetPenCustomStartCap");
    set_cap_t pSetEnd = (set_cap_t)(void *)GetProcAddress(m, "GdipSetPenCustomEndCap");
    del_cap_t pDelCap = (del_cap_t)(void *)GetProcAddress(m, "GdipDeleteCustomLineCap");
    CHECK(pStart && pStop && pCreateBmp && pDispose && pCreatePath && pAddRect && pDelPath && pCreatePen && pDelPen && pCreateCap && pSetStart && pSetEnd && pDelCap,
          "gdiplus exports");
    if (!pStart || !pStop || !pCreateBmp || !pDispose || !pCreatePath || !pAddRect || !pDelPath || !pCreatePen || !pDelPen || !pCreateCap || !pSetStart || !pSetEnd || !pDelCap) return;

    ULONG_PTR tok = 0;
    T_GDIPLUS_INPUT in = { 1, NULL, FALSE, FALSE };
    CHECK(pStart(&tok, &in, NULL) == 0, "GdiplusStartup");

    /* 5. GdipDisposeImage invalid/stack buffer & double-dispose -> ObjectBusy (4) */
    CHECK(pDispose(NULL) == 2 /* InvalidParameter */, "GdipDisposeImage(NULL)");
    void *bmp = NULL;
    CHECK(pCreateBmp(2, 2, 0, 0x26200a /* PixelFormat32bppARGB */, NULL, &bmp) == 0 && bmp != NULL, "GdipCreateBitmapFromScan0");
    if (bmp) {
        CHECK(pDispose(bmp) == 0, "GdipDisposeImage(valid)");
        CHECK(pDispose(bmp) == 4 /* ObjectBusy */, "GdipDisposeImage(double dispose)");
    }
    char invalid_img[256];
    memset(invalid_img, 0, sizeof(invalid_img));
    CHECK(pDispose(invalid_img) == 4 /* ObjectBusy */, "GdipDisposeImage(zeroed stack buf)");

    /* 6. GdipCreateCustomLineCap(..., LineCapCustom (0xff), ...) -> Ok */
    void *path = NULL, *pen = NULL, *cap = (void *)(uintptr_t)0xdeadbeef;
    CHECK(pCreatePath(0, &path) == 0 && path != NULL, "GdipCreatePath");
    CHECK(pAddRect(path, 5.0f, 5.0f, 10.0f, 10.0f) == 0, "GdipAddPathRectangle");
    CHECK(pCreatePen(0xffff0000u, 1.0f, 2 /* UnitPixel */, &pen) == 0 && pen != NULL, "GdipCreatePen1");
    CHECK(pCreateCap(NULL, path, 0x12 /* LineCapRoundAnchor */, 0.0f, &cap) == 2 && cap == (void *)(uintptr_t)0xdeadbeef,
          "GdipCreateCustomLineCap(RoundAnchor) InvalidParameter + untouched out");
    CHECK(pCreateCap(NULL, path, 0xff /* LineCapCustom */, 0.0f, &cap) == 0 && cap != NULL && cap != (void *)(uintptr_t)0xdeadbeef,
          "GdipCreateCustomLineCap(LineCapCustom) Ok");
    if (cap && cap != (void *)(uintptr_t)0xdeadbeef) {
        CHECK(pSetStart(pen, cap) == 0, "GdipSetPenCustomStartCap");
        CHECK(pSetEnd(pen, cap) == 0, "GdipSetPenCustomEndCap");
        CHECK(pDelCap(cap) == 0, "GdipDeleteCustomLineCap");
    }
    pDelPen(pen);
    pDelPath(path);

    pStop(tok);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_dwrite_font();
    test_webservices();
    test_ole32_git_cf();
    test_gdiplus();

    CoUninitialize();
    if (g_failures) {
        fprintf(stderr, "SEC_CRASH_626 FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("SEC_CRASH_626 OK\n");
    return 0;
}
