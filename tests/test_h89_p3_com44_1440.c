/* Regression test for Bug Hunt 89 P3 COM44 (H84-AV-12 Wave 44 + H87-PRF-06):
 * Fault-safe COM/export out-parameter clears & publishes, multi-out non-clobber,
 * zero refcount/alloc/position leaks, zero struct padding leaks, SysvScopedLock
 * conversion, happy-path round-trips, and x64 XMM6-15 preservation across:
 *   1. src/xmllite.cpp
 *   2. src/ndr_ext.cpp
 *   3. src/p3_zero_empty.cpp
 *   4. src/shell32_menu.cpp
 *   5. src/fusion.cpp
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_checks;
static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
static __attribute__((noinline)) void run_with_xmm_guard(void (*fn)(void), const char *tag)
{
    xmm128_t saved[10];
    void (*volatile call_fn)(void) = fn;
    load_xmm_canary(saved);
    call_fn();
    CHECK(check_xmm_canary(saved), "XMM6-15 clobbered in %s", tag);
}
#else
static void run_with_xmm_guard(void (*fn)(void), const char *tag)
{
    (void)tag;
    fn();
}
#endif

static uint8_t *g_ro_page;
static uint8_t *g_na_page;
static uint8_t g_ro_ref[4096];

static void check_ro_untouched(const char *tag)
{
    CHECK(memcmp(g_ro_page, g_ro_ref, 4096) == 0, "PAGE_READONLY mutated in %s", tag);
}

static ULONG com_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

/* ================================================================== Minimal IUnknown / IStream mock */

typedef struct {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    const uint8_t *data;
    ULONG size;
    ULONG pos;
    uint8_t out_buf[4096];
    ULONG out_len;
} MemStreamMock;

static HRESULT WINAPI ms_qi(IStream *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_ISequentialStream) || IsEqualGUID(riid, &IID_IStream)) {
        *ppv = iface;
        IStream_AddRef(iface);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(IStream *iface)
{
    MemStreamMock *m = (MemStreamMock *)iface;
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI ms_release(IStream *iface)
{
    MemStreamMock *m = (MemStreamMock *)iface;
    return (ULONG)InterlockedDecrement(&m->refs);
}
static HRESULT WINAPI ms_read(IStream *iface, void *pv, ULONG cb, ULONG *pcbRead)
{
    MemStreamMock *m = (MemStreamMock *)iface;
    ULONG avail = (m->pos < m->size) ? (m->size - m->pos) : 0;
    ULONG n = (cb < avail) ? cb : avail;
    if (n && pv) memcpy(pv, m->data + m->pos, n);
    m->pos += n;
    if (pcbRead) *pcbRead = n;
    return n < cb ? S_FALSE : S_OK;
}
static HRESULT WINAPI ms_write(IStream *iface, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    MemStreamMock *m = (MemStreamMock *)iface;
    ULONG room = (m->out_len < sizeof(m->out_buf)) ? (ULONG)(sizeof(m->out_buf) - m->out_len) : 0;
    ULONG n = (cb < room) ? cb : room;
    if (n && pv) memcpy(m->out_buf + m->out_len, pv, n);
    m->out_len += n;
    if (pcbWritten) *pcbWritten = n;
    return S_OK;
}
static HRESULT WINAPI ms_seek(IStream *i, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)i;(void)d;(void)o;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI ms_setsize(IStream *i, ULARGE_INTEGER l) { (void)i;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI ms_copyto(IStream *i, IStream *p, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)i;(void)p;(void)c;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI ms_commit(IStream *i, DWORD f) { (void)i;(void)f; return S_OK; }
static HRESULT WINAPI ms_revert(IStream *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI ms_lock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)i;(void)o;(void)c;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI ms_unlock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)i;(void)o;(void)c;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI ms_stat(IStream *i, STATSTG *s, DWORD f) { (void)i;(void)s;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI ms_clone(IStream *i, IStream **p) { (void)i;(void)p; return E_NOTIMPL; }

static const IStreamVtbl kMemStreamVtbl = {
    ms_qi, ms_addref, ms_release, ms_read, ms_write, ms_seek, ms_setsize,
    ms_copyto, ms_commit, ms_revert, ms_lock, ms_unlock, ms_stat, ms_clone
};

/* ================================================================== 1. xmllite.cpp */

DEFINE_GUID(kIID_IXmlReader,       0x7279FC81, 0x709D, 0x4095, 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30);
DEFINE_GUID(kIID_IXmlWriter,       0x7279FC88, 0x709D, 0x4095, 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30);
DEFINE_GUID(kIID_IXmlWriterLite,   0x862494C6, 0x1310, 0x4AAD, 0xB3,0xCD,0x2D,0xBE,0xEB,0xF6,0x70,0xD3);
DEFINE_GUID(kIID_IXmlReaderInput,  0x0B3CCC9B, 0x9214, 0x428B, 0xA2,0xAE,0xEF,0x3A,0xA8,0x71,0xAF,0xDA);
DEFINE_GUID(kIID_IXmlWriterOutput, 0xC1131708, 0x0F59, 0x477F, 0x93,0x59,0x7D,0x33,0x24,0x51,0xBC,0x1A);
DEFINE_GUID(kIID_DummyBogus,       0x11223344, 0x5566, 0x7788, 0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x01);

typedef struct IXmlReader_t IXmlReader_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXmlReader_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXmlReader_t *);
    ULONG   (WINAPI *Release)(IXmlReader_t *);
    HRESULT (WINAPI *SetInput)(IXmlReader_t *, IUnknown *);
    HRESULT (WINAPI *GetProperty)(IXmlReader_t *, UINT, LONG_PTR *);
    HRESULT (WINAPI *SetProperty)(IXmlReader_t *, UINT, LONG_PTR);
    HRESULT (WINAPI *Read)(IXmlReader_t *, UINT *);
    HRESULT (WINAPI *GetNodeType)(IXmlReader_t *, UINT *);
    HRESULT (WINAPI *MoveToFirstAttribute)(IXmlReader_t *);
    HRESULT (WINAPI *MoveToNextAttribute)(IXmlReader_t *);
    HRESULT (WINAPI *MoveToAttributeByName)(IXmlReader_t *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *MoveToElement)(IXmlReader_t *);
    HRESULT (WINAPI *GetQualifiedName)(IXmlReader_t *, const WCHAR **, UINT *);
    HRESULT (WINAPI *GetNamespaceUri)(IXmlReader_t *, const WCHAR **, UINT *);
    HRESULT (WINAPI *GetLocalName)(IXmlReader_t *, const WCHAR **, UINT *);
    HRESULT (WINAPI *GetPrefix)(IXmlReader_t *, const WCHAR **, UINT *);
    HRESULT (WINAPI *GetValue)(IXmlReader_t *, const WCHAR **, UINT *);
    HRESULT (WINAPI *ReadValueChunk)(IXmlReader_t *, WCHAR *, UINT, UINT *);
    HRESULT (WINAPI *GetBaseUri)(IXmlReader_t *, const WCHAR **, UINT *);
    BOOL    (WINAPI *IsDefault)(IXmlReader_t *);
    BOOL    (WINAPI *IsEmptyElement)(IXmlReader_t *);
    HRESULT (WINAPI *GetLineNumber)(IXmlReader_t *, UINT *);
    HRESULT (WINAPI *GetLinePosition)(IXmlReader_t *, UINT *);
    HRESULT (WINAPI *GetAttributeCount)(IXmlReader_t *, UINT *);
    HRESULT (WINAPI *GetDepth)(IXmlReader_t *, UINT *);
    BOOL    (WINAPI *IsEOF)(IXmlReader_t *);
} IXmlReaderVtbl_t;
struct IXmlReader_t { const IXmlReaderVtbl_t *lpVtbl; };

typedef HRESULT (WINAPI *CreateXmlReader_fn)(REFIID, void **, void *);
typedef HRESULT (WINAPI *CreateXmlWriter_fn)(REFIID, void **, void *);
typedef HRESULT (WINAPI *CreateXmlReaderInputCP_fn)(IUnknown *, void *, UINT, BOOL, const WCHAR *, IUnknown **);
typedef HRESULT (WINAPI *CreateXmlWriterOutputCP_fn)(IUnknown *, void *, UINT, IUnknown **);

static void test_xmllite(void)
{
    HMODULE hm = LoadLibraryA("xmllite.dll");
    CHECK(hm != NULL, "LoadLibrary xmllite.dll");
    if (!hm) return;

    CreateXmlReader_fn pCreateReader = (CreateXmlReader_fn)GetProcAddress(hm, "CreateXmlReader");
    CreateXmlWriter_fn pCreateWriter = (CreateXmlWriter_fn)GetProcAddress(hm, "CreateXmlWriter");
    CreateXmlReaderInputCP_fn pCreateIn = (CreateXmlReaderInputCP_fn)GetProcAddress(hm, "CreateXmlReaderInputWithEncodingCodePage");
    CreateXmlWriterOutputCP_fn pCreateOut = (CreateXmlWriterOutputCP_fn)GetProcAddress(hm, "CreateXmlWriterOutputWithEncodingCodePage");
    CHECK(pCreateReader && pCreateWriter && pCreateIn && pCreateOut, "xmllite exports");
    if (!pCreateReader || !pCreateWriter || !pCreateIn || !pCreateOut) return;

    void *pv = (void *)(uintptr_t)0xDEADBEEF;
    CHECK(pCreateReader(&kIID_IXmlReader, NULL, NULL) == E_INVALIDARG, "CreateXmlReader NULL out");
    CHECK(pCreateReader(&kIID_IXmlReader, (void **)g_ro_page, NULL) == E_INVALIDARG, "CreateXmlReader RO out");
    CHECK(pCreateReader(&kIID_IXmlReader, (void **)g_na_page, NULL) == E_INVALIDARG, "CreateXmlReader NA out");
    CHECK(pCreateReader((REFIID)g_na_page, &pv, NULL) == E_INVALIDARG && pv == NULL, "CreateXmlReader NA iid");
    CHECK(pCreateWriter(&kIID_IXmlWriter, (void **)g_ro_page, NULL) == E_INVALIDARG, "CreateXmlWriter RO out");
    CHECK(pCreateWriter((REFIID)g_na_page, &pv, NULL) == E_INVALIDARG && pv == NULL, "CreateXmlWriter NA iid");

    /* XmlWriterOutputObj QI fault safety & refcount rollback */
    const char xml_doc[] = "<root attr=\"v\">hello</root>";
    MemStreamMock stm = { &kMemStreamVtbl, 1, (const uint8_t *)xml_doc, (ULONG)(sizeof(xml_doc) - 1), 0, {0}, 0 };
    CHECK(pCreateOut((IUnknown *)&stm, NULL, 65001, (IUnknown **)g_ro_page) == E_INVALIDARG, "CreateXmlWriterOutput RO");
    CHECK(stm.refs == 1, "CreateXmlWriterOutput RO leaked stream ref (%ld)", stm.refs);
    IUnknown *wout = NULL;
    CHECK(pCreateOut((IUnknown *)&stm, NULL, 65001, &wout) == S_OK && wout != NULL, "CreateXmlWriterOutput ok");
    if (wout) {
        ULONG r0 = com_refcount(wout);
        CHECK(IUnknown_QueryInterface(wout, &kIID_IXmlWriterOutput, NULL) == E_POINTER, "XmlWriterOutput QI NULL");
        CHECK(IUnknown_QueryInterface(wout, &kIID_IXmlWriterOutput, (void **)g_ro_page) == E_POINTER, "XmlWriterOutput QI RO");
        CHECK(IUnknown_QueryInterface(wout, &kIID_IXmlWriterOutput, (void **)g_na_page) == E_POINTER, "XmlWriterOutput QI NA");
        CHECK(IUnknown_QueryInterface(wout, (REFIID)g_na_page, &pv) == E_POINTER && pv == NULL, "XmlWriterOutput QI NA iid");
        CHECK(com_refcount(wout) == r0, "XmlWriterOutput QI refcount rollback (%lu vs %lu)", com_refcount(wout), r0);
        void *wo2 = NULL;
        CHECK(IUnknown_QueryInterface(wout, &kIID_IXmlWriterOutput, &wo2) == S_OK && wo2 != NULL, "XmlWriterOutput QI ok");
        if (wo2) IUnknown_Release((IUnknown *)wo2);
        IUnknown_Release(wout);
    }
    CHECK(stm.refs == 1, "XmlWriterOutput release restored stream ref (%ld)", stm.refs);

    /* XmlWriterObj QI fault safety & refcount rollback */
    IUnknown *writer = NULL;
    CHECK(pCreateWriter(&kIID_IXmlWriter, (void **)&writer, NULL) == S_OK && writer != NULL, "CreateXmlWriter ok");
    if (writer) {
        ULONG r0 = com_refcount(writer);
        CHECK(IUnknown_QueryInterface(writer, &kIID_IXmlWriterLite, (void **)g_ro_page) == E_POINTER, "XmlWriter QI Lite RO");
        CHECK(IUnknown_QueryInterface(writer, &kIID_IXmlWriter, (void **)g_na_page) == E_POINTER, "XmlWriter QI NA");
        CHECK(IUnknown_QueryInterface(writer, (REFIID)g_na_page, &pv) == E_POINTER && pv == NULL, "XmlWriter QI NA iid");
        CHECK(com_refcount(writer) == r0, "XmlWriter QI refcount rollback (%lu vs %lu)", com_refcount(writer), r0);
        void *wl = NULL;
        CHECK(IUnknown_QueryInterface(writer, &kIID_IXmlWriterLite, &wl) == S_OK && wl != NULL, "XmlWriter QI Lite ok");
        if (wl) IUnknown_Release((IUnknown *)wl);
        IUnknown_Release(writer);
    }

    /* XmlReaderObj multi-out non-clobber + GetValue lock rollback + ReadValueChunk pos rollback */
    IXmlReader_t *rdr = NULL;
    CHECK(pCreateReader(&kIID_IXmlReader, (void **)&rdr, NULL) == S_OK && rdr != NULL, "CreateXmlReader ok");
    if (rdr) {
        IUnknown *rin = NULL;
        CHECK(pCreateIn((IUnknown *)&stm, NULL, 65001, FALSE, L"http://test/", &rin) == S_OK && rin != NULL, "CreateXmlReaderInput ok");
        CHECK(rdr->lpVtbl->SetInput(rdr, rin) == S_OK, "SetInput ok");
        if (rin) IUnknown_Release(rin);

        UINT nt = 0;
        CHECK(rdr->lpVtbl->Read(rdr, &nt) == S_OK && nt == 1 /* Element */, "Read element");

        /* Multi-out non-clobber on GetLocalName */
        const WCHAR *sent_p = (const WCHAR *)(uintptr_t)0x12345678;
        UINT sent_len = 0x55AA55AAu;
        CHECK(rdr->lpVtbl->GetLocalName(rdr, &sent_p, (UINT *)g_ro_page) == E_POINTER, "GetLocalName RO len");
        CHECK(sent_p == (const WCHAR *)(uintptr_t)0x12345678, "GetLocalName non-clobber ptr on RO len");
        CHECK(rdr->lpVtbl->GetLocalName(rdr, (const WCHAR **)g_ro_page, &sent_len) == E_POINTER, "GetLocalName RO ptr");
        CHECK(sent_len == 0x55AA55AAu, "GetLocalName non-clobber len on RO ptr");
        const WCHAR *lname = NULL;
        UINT llen = 0;
        CHECK(rdr->lpVtbl->GetLocalName(rdr, &lname, &llen) == S_OK && llen == 4 && wcscmp(lname, L"root") == 0, "GetLocalName ok");

        /* Read text node: test GetValue fault does NOT set value_locked_, and ReadValueChunk fault does NOT advance pos */
        CHECK(rdr->lpVtbl->Read(rdr, &nt) == S_OK && nt == 3 /* Text */, "Read text");
        sent_p = (const WCHAR *)(uintptr_t)0x12345678;
        CHECK(rdr->lpVtbl->GetValue(rdr, &sent_p, (UINT *)g_ro_page) == E_POINTER, "GetValue RO len");
        CHECK(sent_p == (const WCHAR *)(uintptr_t)0x12345678, "GetValue non-clobber ptr");
        WCHAR cbuf[16] = {0};
        UINT got = 0x7777u;
        CHECK(rdr->lpVtbl->ReadValueChunk(rdr, (WCHAR *)g_ro_page, 2, &got) == E_INVALIDARG, "ReadValueChunk RO buf");
        CHECK(got == 0x7777u, "ReadValueChunk non-clobber read on RO buf");
        CHECK(rdr->lpVtbl->ReadValueChunk(rdr, cbuf, 2, (UINT *)g_ro_page) == E_POINTER, "ReadValueChunk RO read");
        /* Still unlocked and at offset 0! */
        got = 0;
        CHECK(rdr->lpVtbl->ReadValueChunk(rdr, cbuf, 5, &got) == S_OK && got == 5 && wcsncmp(cbuf, L"hello", 5) == 0,
              "ReadValueChunk after faulted GetValue/ReadValueChunk (got=%u)", got);

        /* Scalar getters bad ptrs */
        CHECK(rdr->lpVtbl->GetNodeType(rdr, (UINT *)g_ro_page) == E_INVALIDARG, "GetNodeType RO");
        CHECK(rdr->lpVtbl->GetLineNumber(rdr, (UINT *)g_na_page) == E_INVALIDARG, "GetLineNumber NA");
        CHECK(rdr->lpVtbl->GetLinePosition(rdr, (UINT *)g_ro_page) == E_INVALIDARG, "GetLinePosition RO");
        CHECK(rdr->lpVtbl->GetAttributeCount(rdr, (UINT *)g_ro_page) == E_INVALIDARG, "GetAttributeCount RO");
        CHECK(rdr->lpVtbl->GetDepth(rdr, (UINT *)g_na_page) == E_INVALIDARG, "GetDepth NA");
        rdr->lpVtbl->Release(rdr);
    }
    check_ro_untouched("xmllite");
}

/* ================================================================== 2. ndr_ext.cpp */

typedef struct {
    ULONG InformationLevel;
    struct {
        void *Buffer;
        ULONG BufferSize;
        void *(WINAPI *pfnAllocate)(size_t);
        void (WINAPI *pfnFree)(void *);
        void *pRpcChannelBuffer;
        ULONG_PTR Reserved[5];
    } Level1;
} NDR_UMI_T;

typedef struct {
    void *Handle;
    ULONG DataRepresentation;
    void *Buffer;
    unsigned int BufferLength;
    unsigned int ProcNum;
    void *TransferSyntax;
    void *RpcInterfaceInformation;
    void *ReservedForRuntime;
    void *ManagerEpv;
    void *ImportContext;
    ULONG RpcFlags;
} RPC_MSG_T;

typedef struct {
    RPC_MSG_T *RpcMsg;
    unsigned char *Buffer;
    unsigned char *BufferStart;
    unsigned char *BufferEnd;
    unsigned char *BufferMark;
    ULONG BufferLength;
    ULONG MemorySize;
    unsigned char *Memory;
    int IsClient;
    int Pad;
    unsigned char pad_rest[512];
} STUB_MSG_T;

typedef struct {
    ULONG *pFlags;
    void *pStubMsg;
    const unsigned char *pReserve;
    ULONG Signature;
    int CBType;
    const unsigned char *pFormat;
    const unsigned char *pTypeFormat;
} USER_MARSHAL_CB_T;

typedef HRESULT (WINAPI *CreateProxyFromTypeInfo_fn)(void *, IUnknown *, REFIID, void **, void **);
typedef HRESULT (WINAPI *CreateStubFromTypeInfo_fn)(void *, REFIID, IUnknown *, void **);
typedef LONG (WINAPI *NdrGetUserMarshalInfo_fn)(ULONG *, ULONG, NDR_UMI_T *);
typedef LONG (WINAPI *MesEncodeFixed_fn)(char *, ULONG, ULONG *, void **);
typedef LONG (WINAPI *MesBufferReset_fn)(void *, ULONG, ULONG, char **, ULONG, ULONG *);
typedef LONG (WINAPI *MesHandleFree_fn)(void *);
typedef void *(WINAPI *NdrFPInit_fn)(ULONG, ULONG);
typedef int   (WINAPI *NdrFPQueryPtr_fn)(void *, void *, unsigned char, ULONG *);
typedef int   (WINAPI *NdrFPFree_fn)(void *, void *);
typedef void  (WINAPI *NdrFPXlatFree_fn)(void *);

static void test_ndr_ext(void)
{
    HMODULE hm = LoadLibraryA("rpcrt4.dll");
    CHECK(hm != NULL, "LoadLibrary rpcrt4.dll");
    if (!hm) return;

    CreateProxyFromTypeInfo_fn pCreateProxy = (CreateProxyFromTypeInfo_fn)GetProcAddress(hm, "CreateProxyFromTypeInfo");
    CreateStubFromTypeInfo_fn pCreateStub = (CreateStubFromTypeInfo_fn)GetProcAddress(hm, "CreateStubFromTypeInfo");
    NdrGetUserMarshalInfo_fn pGetUMI = (NdrGetUserMarshalInfo_fn)GetProcAddress(hm, "NdrGetUserMarshalInfo");
    MesEncodeFixed_fn pMesFixed = (MesEncodeFixed_fn)GetProcAddress(hm, "MesEncodeFixedBufferHandleCreate");
    MesBufferReset_fn pMesReset = (MesBufferReset_fn)GetProcAddress(hm, "MesBufferHandleReset");
    MesHandleFree_fn pMesFree = (MesHandleFree_fn)GetProcAddress(hm, "MesHandleFree");
    NdrFPInit_fn pFPInit = (NdrFPInit_fn)GetProcAddress(hm, "NdrFullPointerXlatInit");
    NdrFPQueryPtr_fn pFPQuery = (NdrFPQueryPtr_fn)GetProcAddress(hm, "NdrFullPointerQueryPointer");
    NdrFPFree_fn pFPFree = (NdrFPFree_fn)GetProcAddress(hm, "NdrFullPointerFree");
    NdrFPXlatFree_fn pFPXlatFree = (NdrFPXlatFree_fn)GetProcAddress(hm, "NdrFullPointerXlatFree");
    CHECK(pCreateProxy && pCreateStub && pGetUMI && pMesFixed && pMesReset && pMesFree && pFPInit && pFPQuery && pFPFree && pFPXlatFree, "rpcrt4 ndr_ext exports");
    if (!pCreateProxy || !pCreateStub || !pGetUMI || !pMesFixed || !pMesReset || !pMesFree || !pFPInit || !pFPQuery || !pFPFree || !pFPXlatFree) return;

    /* CreateProxyFromTypeInfo multi-out non-clobber */
    void *sent1 = (void *)(uintptr_t)0xCAFEBABE;
    void *sent2 = (void *)(uintptr_t)0xFEEDFACE;
    CHECK(pCreateProxy(NULL, NULL, &kIID_DummyBogus, &sent1, (void **)g_ro_page) == E_INVALIDARG, "CreateProxy RO ppv");
    CHECK(sent1 == (void *)(uintptr_t)0xCAFEBABE, "CreateProxy non-clobber ppProxy on RO ppv");
    CHECK(pCreateProxy(NULL, NULL, &kIID_DummyBogus, (void **)g_na_page, &sent2) == E_INVALIDARG, "CreateProxy NA ppProxy");
    CHECK(sent2 == (void *)(uintptr_t)0xFEEDFACE, "CreateProxy non-clobber ppv on NA ppProxy");
    CHECK(pCreateProxy(NULL, NULL, (REFIID)g_na_page, &sent1, &sent2) == E_INVALIDARG, "CreateProxy NA riid");
    CHECK(sent1 == NULL && sent2 == NULL, "CreateProxy clears valid out-params on bad ti/riid");
    sent1 = (void *)(uintptr_t)0xCAFEBABE;
    CHECK(pCreateStub(NULL, (REFIID)g_na_page, NULL, &sent1) == E_INVALIDARG && sent1 == NULL, "CreateStub clears valid out-param on NA riid");
    CHECK(pCreateStub(NULL, &kIID_DummyBogus, NULL, (void **)g_ro_page) == E_INVALIDARG, "CreateStub RO out");

    /* NdrGetUserMarshalInfo: no partial clobber on ERROR_INVALID_USER_BUFFER + zero padding on happy path */
    STUB_MSG_T sm;
    memset(&sm, 0, sizeof(sm));
    unsigned char wire[32] = {0};
    sm.BufferStart = wire;
    sm.BufferEnd = wire + sizeof(wire);
    sm.Buffer = wire + 64; /* out of bounds -> 1784 */
    USER_MARSHAL_CB_T cb;
    memset(&cb, 0, sizeof(cb));
    cb.Signature = 0x55535243u;
    cb.pStubMsg = &sm;
    cb.CBType = 1;
    NDR_UMI_T umi;
    memset(&umi, 0xA5, sizeof(umi));
    CHECK(pGetUMI((ULONG *)&cb, 1, &umi) == 1784, "NdrGetUserMarshalInfo OOB -> 1784");
    CHECK(umi.InformationLevel == 0xA5A5A5A5u, "NdrGetUserMarshalInfo non-clobber on error");
    CHECK(pGetUMI((ULONG *)g_na_page, 1, &umi) == RPC_S_INVALID_ARG, "NdrGetUserMarshalInfo NA pFlags");
    CHECK(pGetUMI((ULONG *)&cb, 1, (NDR_UMI_T *)g_ro_page) == RPC_S_INVALID_ARG, "NdrGetUserMarshalInfo RO info");
    sm.Buffer = wire + 4;
    CHECK(pGetUMI((ULONG *)&cb, 1, &umi) == RPC_S_OK && umi.InformationLevel == 1 && umi.Level1.BufferSize == 28,
          "NdrGetUserMarshalInfo happy path");

    /* Mes* multi-out non-clobber & reset pre-probe */
    alignas(8) char mbuf[64];
    ULONG es_sent = 0x12345678u;
    CHECK(pMesFixed(mbuf, sizeof(mbuf), &es_sent, (void **)g_ro_page) == RPC_S_INVALID_ARG, "MesFixed RO phandle");
    CHECK(es_sent == 0x12345678u, "MesFixed non-clobber encoded_size on RO phandle");
    void *mh = NULL;
    ULONG es = 99;
    CHECK(pMesFixed(mbuf, sizeof(mbuf), &es, &mh) == RPC_S_OK && mh != NULL && es == 0, "MesFixed ok");
    if (mh) {
        char *pb = mbuf;
        CHECK(pMesReset(mh, 1, 0, &pb, sizeof(mbuf), (ULONG *)g_ro_page) == RPC_S_INVALID_ARG, "MesBufferReset RO encoded_size");
        CHECK(pMesFree(mh) == RPC_S_OK, "MesHandleFree ok");
    }

    /* NdrFullPointerFree (kept 0-spill ScopedLock) happy path */
    void *fp = pFPInit(16, 0);
    CHECK(fp != NULL, "NdrFullPointerXlatInit");
    if (fp) {
        ULONG rid = 0;
        int dummy = 42;
        CHECK(pFPQuery(fp, &dummy, 1, &rid) == 0 && rid == 1, "NdrFullPointerQueryPointer");
        CHECK(pFPFree(fp, &dummy) == 1 && pFPFree(fp, &dummy) == 0, "NdrFullPointerFree");
        pFPXlatFree(fp);
    }
    check_ro_untouched("ndr_ext");
}

/* ================================================================== 3. p3_zero_empty.cpp */

DEFINE_GUID(kCLSID_InstallEngine,    0x6e449686, 0xc509, 0x11cf, 0xaa,0xfa,0x00,0xaa,0x00,0xb6,0x01,0x5c);
DEFINE_GUID(kIID_IInstallEngine2,    0x6e449689, 0xc509, 0x11cf, 0xaa,0xfa,0x00,0xaa,0x00,0xb6,0x01,0x5c);
DEFINE_GUID(kIID_ICifFile,           0x6e449688, 0xc509, 0x11cf, 0xaa,0xfa,0x00,0xaa,0x00,0xb6,0x01,0x5c);
DEFINE_GUID(kIID_ICifRWFile,         0x6e44968c, 0xc509, 0x11cf, 0xaa,0xfa,0x00,0xaa,0x00,0xb6,0x01,0x5c);
DEFINE_GUID(kIID_ICifComponent,      0x6e449687, 0xc509, 0x11cf, 0xaa,0xfa,0x00,0xaa,0x00,0xb6,0x01,0x5c);
DEFINE_GUID(kIID_IEnumCifComponents, 0x6e44968a, 0xc509, 0x11cf, 0xaa,0xfa,0x00,0xaa,0x00,0xb6,0x01,0x5c);
DEFINE_GUID(kIID_IPSFactoryBuffer,   0xd5f569d0, 0x593b, 0x101a, 0xb5,0x69,0x08,0x00,0x2b,0x2d,0xbf,0x7a);
DEFINE_GUID(kCLSID_IEProxyPS,        0xa4a1a128, 0x768f, 0x41e0, 0xbf,0x75,0xe4,0xfd,0xdd,0x70,0x1c,0xba);
DEFINE_GUID(kCLSID_BITSPS,           0x5ce34c0d, 0x0dc9, 0x4c1f, 0x89,0x7c,0xda,0xa1,0xb7,0x8c,0xee,0x7c);

typedef struct ICifComp_t ICifComp_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ICifComp_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ICifComp_t *);
    ULONG   (WINAPI *Release)(ICifComp_t *);
    HRESULT (WINAPI *GetID)(ICifComp_t *, char *, DWORD);
    HRESULT (WINAPI *GetGUID)(ICifComp_t *, char *, DWORD);
    HRESULT (WINAPI *GetDescription)(ICifComp_t *, char *, DWORD);
    HRESULT (WINAPI *GetDetails)(ICifComp_t *, char *, DWORD);
    HRESULT (WINAPI *GetUrl)(ICifComp_t *, UINT, char *, DWORD, DWORD *);
    HRESULT (WINAPI *GetFileExtractList)(ICifComp_t *, UINT, char *, DWORD);
    HRESULT (WINAPI *GetUrlCheckRange)(ICifComp_t *, UINT, DWORD *, DWORD *);
    HRESULT (WINAPI *GetCommand)(ICifComp_t *, UINT, char *, DWORD, char *, DWORD, DWORD *);
    HRESULT (WINAPI *GetVersion)(ICifComp_t *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetLocale)(ICifComp_t *, char *, DWORD);
    HRESULT (WINAPI *GetUninstallKey)(ICifComp_t *, char *, DWORD);
    HRESULT (WINAPI *GetInstalledSize)(ICifComp_t *, DWORD *, DWORD *);
    DWORD   (WINAPI *GetDownloadSize)(ICifComp_t *);
    DWORD   (WINAPI *GetExtractSize)(ICifComp_t *);
    HRESULT (WINAPI *GetSuccessKey)(ICifComp_t *, char *, DWORD);
    HRESULT (WINAPI *GetProgressKeys)(ICifComp_t *, char *, DWORD, char *, DWORD);
    HRESULT (WINAPI *IsActiveSetupAware)(ICifComp_t *);
    HRESULT (WINAPI *IsRebootRequired)(ICifComp_t *);
    HRESULT (WINAPI *IsComponentInstalled)(ICifComp_t *);
    DWORD   (WINAPI *IsComponentDownloaded)(ICifComp_t *);
    DWORD   (WINAPI *IsThisVersionInstalled)(ICifComp_t *, DWORD, DWORD, DWORD *);
} ICifCompVtbl_t;
struct ICifComp_t { const ICifCompVtbl_t *lpVtbl; };

typedef struct IEnumCif_t IEnumCif_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IEnumCif_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IEnumCif_t *);
    ULONG   (WINAPI *Release)(IEnumCif_t *);
    HRESULT (WINAPI *Next)(IEnumCif_t *, ICifComp_t **);
    HRESULT (WINAPI *Reset)(IEnumCif_t *);
} IEnumCifVtbl_t;
struct IEnumCif_t { const IEnumCifVtbl_t *lpVtbl; };

typedef struct ICifRW_t ICifRW_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ICifRW_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ICifRW_t *);
    ULONG   (WINAPI *Release)(ICifRW_t *);
    HRESULT (WINAPI *EnumComponents)(ICifRW_t *, IEnumCif_t **, DWORD, void *);
    HRESULT (WINAPI *FindComponent)(ICifRW_t *, const char *, ICifComp_t **);
    HRESULT (WINAPI *EnumGroups)(ICifRW_t *, void **, DWORD, void *);
    HRESULT (WINAPI *FindGroup)(ICifRW_t *, const char *, void **);
    HRESULT (WINAPI *EnumModes)(ICifRW_t *, void **, DWORD, void *);
    HRESULT (WINAPI *FindMode)(ICifRW_t *, const char *, void **);
    HRESULT (WINAPI *GetDescription)(ICifRW_t *, char *, DWORD);
    HRESULT (WINAPI *GetDetDlls)(ICifRW_t *, char **, DWORD);
    HRESULT (WINAPI *SetDescription)(ICifRW_t *, const char *);
    HRESULT (WINAPI *CreateComponent)(ICifRW_t *, const char *, ICifComp_t **);
} ICifRWVtbl_t;
struct ICifRW_t { const ICifRWVtbl_t *lpVtbl; };

typedef struct IPSF_t IPSF_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IPSF_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IPSF_t *);
    ULONG   (WINAPI *Release)(IPSF_t *);
    HRESULT (WINAPI *CreateProxy)(IPSF_t *, IUnknown *, REFIID, void **, void **);
    HRESULT (WINAPI *CreateStub)(IPSF_t *, REFIID, IUnknown *, void **);
} IPSFVtbl_t;
struct IPSF_t { const IPSFVtbl_t *lpVtbl; };

typedef HRESULT (WINAPI *DllGetClassObject_fn)(REFCLSID, REFIID, void **);
typedef HRESULT (WINAPI *GetICifRWFileFromFile_fn)(ICifRW_t **, const char *);
typedef void    (WINAPI *GetProxyDllInfo_fn)(const void ***, const GUID **);
typedef DWORD   (WINAPI *NetShareEnum_fn)(const char *, short, char *, unsigned short, unsigned short *, unsigned short *);
typedef DWORD   (WINAPI *NetAccessEnum_fn)(const char *, char *, short, short, char *, unsigned short, unsigned short *, unsigned short *);

static void test_p3_zero_empty(void)
{
    /* inseng.dll */
    HMODULE hins = LoadLibraryA("inseng.dll");
    CHECK(hins != NULL, "LoadLibrary inseng.dll");
    if (hins) {
        DllGetClassObject_fn pGCO = (DllGetClassObject_fn)GetProcAddress(hins, "DllGetClassObject");
        GetICifRWFileFromFile_fn pGetCifRW = (GetICifRWFileFromFile_fn)GetProcAddress(hins, "GetICifRWFileFromFile");
        CHECK(pGCO && pGetCifRW, "inseng exports");
        if (pGCO) {
            void *pv = (void *)(uintptr_t)0xCAFE;
            CHECK(pGCO((REFCLSID)g_na_page, &IID_IClassFactory, &pv) == E_POINTER, "inseng DllGetClassObject NA clsid");
            CHECK(pGCO(&kCLSID_InstallEngine, (REFIID)g_na_page, &pv) == E_POINTER, "inseng DllGetClassObject NA iid");
            CHECK(pGCO(&kCLSID_InstallEngine, &IID_IClassFactory, (void **)g_ro_page) == E_POINTER, "inseng DllGetClassObject RO ppv");
            IClassFactory *cf = NULL;
            CHECK(pGCO(&kCLSID_InstallEngine, &IID_IClassFactory, (void **)&cf) == S_OK && cf != NULL, "inseng DllGetClassObject ok");
            if (cf) {
                IUnknown *eng = NULL;
                CHECK(IClassFactory_CreateInstance(cf, NULL, &kIID_IInstallEngine2, (void **)&eng) == S_OK && eng != NULL, "CreateInstance InstallEngine2");
                if (eng) {
                    ULONG r0 = com_refcount(eng);
                    CHECK(IUnknown_QueryInterface(eng, &kIID_IInstallEngine2, (void **)g_ro_page) == E_POINTER, "InstallEngine QI RO");
                    CHECK(IUnknown_QueryInterface(eng, (REFIID)g_na_page, &pv) == E_POINTER && pv == NULL, "InstallEngine QI NA iid");
                    CHECK(com_refcount(eng) == r0, "InstallEngine QI refcount rollback");
                    IUnknown_Release(eng);
                }
                IClassFactory_Release(cf);
            }
        }
        if (pGetCifRW) {
            ICifRW_t *cif = NULL;
            CHECK(pGetCifRW(&cif, "C:\\nonexistent_com44.cif") == S_OK && cif != NULL, "GetICifRWFileFromFile ok");
            if (cif) {
                ULONG r0 = com_refcount((IUnknown *)cif);
                CHECK(cif->lpVtbl->QueryInterface(cif, &kIID_ICifRWFile, (void **)g_ro_page) == E_POINTER, "CifFile QI RO");
                CHECK(com_refcount((IUnknown *)cif) == r0, "CifFile QI refcount rollback");

                /* CreateComponent with RO out must NOT insert */
                CHECK(cif->lpVtbl->CreateComponent(cif, "ghost", (ICifComp_t **)g_ro_page) == E_POINTER, "CreateComponent RO");
                ICifComp_t *found = NULL;
                CHECK(cif->lpVtbl->FindComponent(cif, "ghost", &found) == E_FAIL && found == NULL, "CreateComponent RO rolled back");

                ICifComp_t *comp = NULL;
                CHECK(cif->lpVtbl->CreateComponent(cif, "comp1", &comp) == S_OK && comp != NULL, "CreateComponent ok");
                if (comp) {
                    ULONG cr0 = com_refcount((IUnknown *)comp);
                    CHECK(comp->lpVtbl->QueryInterface(comp, &kIID_ICifComponent, (void **)g_ro_page) == E_POINTER, "CifComp QI RO");
                    CHECK(com_refcount((IUnknown *)comp) == cr0, "CifComp QI refcount rollback");

                    /* Multi-out non-clobber on GetVersion / GetInstalledSize / GetUrlCheckRange */
                    DWORD s1 = 0x11111111u, s2 = 0x22222222u;
                    CHECK(comp->lpVtbl->GetVersion(comp, &s1, (DWORD *)g_ro_page) == E_POINTER && s1 == 0x11111111u, "GetVersion non-clobber v");
                    CHECK(comp->lpVtbl->GetVersion(comp, (DWORD *)g_na_page, &s2) == E_POINTER && s2 == 0x22222222u, "GetVersion non-clobber b");
                    CHECK(comp->lpVtbl->GetInstalledSize(comp, &s1, (DWORD *)g_ro_page) == E_POINTER && s1 == 0x11111111u, "GetInstalledSize non-clobber");
                    CHECK(comp->lpVtbl->GetUrlCheckRange(comp, 0, &s1, (DWORD *)g_ro_page) == E_POINTER && s1 == 0x11111111u, "GetUrlCheckRange non-clobber");
                    CHECK(comp->lpVtbl->IsThisVersionInstalled(comp, 1, 0, (DWORD *)g_ro_page) == (DWORD)E_POINTER, "IsThisVersionInstalled RO");
                    CHECK(comp->lpVtbl->GetVersion(comp, &s1, &s2) == S_OK && s1 == 1 && s2 == 0, "GetVersion happy path");
                    comp->lpVtbl->Release(comp);
                }

                /* EnumComponents::Next fault does NOT advance index */
                IEnumCif_t *en = NULL;
                CHECK(cif->lpVtbl->EnumComponents(cif, &en, 0, NULL) == S_OK && en != NULL, "EnumComponents ok");
                if (en) {
                    CHECK(en->lpVtbl->Next(en, (ICifComp_t **)g_ro_page) == E_POINTER, "EnumCif Next RO");
                    ICifComp_t *c0 = NULL;
                    CHECK(en->lpVtbl->Next(en, &c0) == S_OK && c0 != NULL, "EnumCif Next after RO fault still yields item 0");
                    if (c0) c0->lpVtbl->Release(c0);
                    en->lpVtbl->Release(en);
                }
                cif->lpVtbl->Release(cif);
            }
        }
    }

    /* ieproxy.dll & qmgrprxy.dll */
    const char *ps_dlls[2] = { "ieproxy.dll", "qmgrprxy.dll" };
    const GUID *ps_clsids[2] = { &kCLSID_IEProxyPS, &kCLSID_BITSPS };
    for (int i = 0; i < 2; i++) {
        HMODULE hps = LoadLibraryA(ps_dlls[i]);
        CHECK(hps != NULL, "LoadLibrary %s", ps_dlls[i]);
        if (!hps) continue;
        GetProxyDllInfo_fn pInfo = (GetProxyDllInfo_fn)GetProcAddress(hps, "GetProxyDllInfo");
        DllGetClassObject_fn pGCO = (DllGetClassObject_fn)GetProcAddress(hps, "DllGetClassObject");
        CHECK(pInfo && pGCO, "%s exports", ps_dlls[i]);
        if (pInfo) {
            const void **sent_list = (const void **)(uintptr_t)0x55555555;
            const GUID *sent_clsid = (const GUID *)(uintptr_t)0x66666666;
            pInfo(&sent_list, (const GUID **)g_ro_page);
            CHECK(sent_list == (const void **)(uintptr_t)0x55555555, "%s GetProxyDllInfo non-clobber list on RO clsid", ps_dlls[i]);
            pInfo((const void ***)g_na_page, &sent_clsid);
            CHECK(sent_clsid == (const GUID *)(uintptr_t)0x66666666, "%s GetProxyDllInfo non-clobber clsid on NA list", ps_dlls[i]);
            pInfo(&sent_list, &sent_clsid);
            CHECK(sent_list != NULL && sent_clsid != NULL && IsEqualGUID(sent_clsid, ps_clsids[i]), "%s GetProxyDllInfo ok", ps_dlls[i]);
        }
        if (pGCO) {
            IPSF_t *psf = NULL;
            CHECK(pGCO(ps_clsids[i], &kIID_IPSFactoryBuffer, (void **)g_ro_page) == E_POINTER, "%s DllGetClassObject RO", ps_dlls[i]);
            CHECK(pGCO(ps_clsids[i], &kIID_IPSFactoryBuffer, (void **)&psf) == S_OK && psf != NULL, "%s DllGetClassObject ok", ps_dlls[i]);
            if (psf) {
                ULONG r0 = com_refcount((IUnknown *)psf);
                CHECK(psf->lpVtbl->QueryInterface(psf, &kIID_IPSFactoryBuffer, (void **)g_ro_page) == E_POINTER, "%s PSF QI RO", ps_dlls[i]);
                CHECK(com_refcount((IUnknown *)psf) == r0, "%s PSF QI refcount rollback", ps_dlls[i]);
                void *s1 = (void *)(uintptr_t)0x7777;
                void *s2 = (void *)(uintptr_t)0x8888;
                CHECK(psf->lpVtbl->CreateProxy(psf, NULL, &kIID_DummyBogus, &s1, (void **)g_ro_page) == E_POINTER, "%s CreateProxy RO ppv", ps_dlls[i]);
                CHECK(s1 == (void *)(uintptr_t)0x7777, "%s CreateProxy non-clobber ppProxy on RO ppv", ps_dlls[i]);
                CHECK(psf->lpVtbl->CreateProxy(psf, NULL, &kIID_DummyBogus, (void **)g_ro_page, &s2) == E_POINTER, "%s CreateProxy RO ppProxy", ps_dlls[i]);
                CHECK(s2 == (void *)(uintptr_t)0x8888, "%s CreateProxy non-clobber ppv on RO ppProxy", ps_dlls[i]);
                CHECK(psf->lpVtbl->CreateProxy(psf, NULL, &kIID_DummyBogus, &s1, &s2) == E_NOINTERFACE, "%s CreateProxy valid outs", ps_dlls[i]);
                CHECK(s1 == NULL && s2 == NULL, "%s CreateProxy clears valid outs on E_NOINTERFACE", ps_dlls[i]);
                CHECK(psf->lpVtbl->CreateStub(psf, &kIID_DummyBogus, NULL, (void **)g_ro_page) == E_POINTER, "%s CreateStub RO", ps_dlls[i]);
                psf->lpVtbl->Release(psf);
            }
        }
    }

    /* svrapi.dll (SysvScopedLock conversion in NetShareEnum / NetAccessEnum) */
    HMODULE hsvr = LoadLibraryA("svrapi.dll");
    CHECK(hsvr != NULL, "LoadLibrary svrapi.dll");
    if (hsvr) {
        NetShareEnum_fn pSE = (NetShareEnum_fn)GetProcAddress(hsvr, "NetShareEnum");
        NetAccessEnum_fn pAE = (NetAccessEnum_fn)GetProcAddress(hsvr, "NetAccessEnum");
        CHECK(pSE && pAE, "svrapi exports");
        if (pSE && pAE) {
            char buf[512];
            unsigned short rd = 0, tot = 0;
            CHECK(pSE(NULL, 0, buf, sizeof(buf), &rd, &tot) == 0 && rd >= 1 && tot == rd, "NetShareEnum ok");
            CHECK(pAE(NULL, NULL, 1, 0, buf, sizeof(buf), &rd, &tot) == 0, "NetAccessEnum ok");
        }
    }
    check_ro_untouched("p3_zero_empty");
}

/* ================================================================== 4. shell32_menu.cpp */

DEFINE_GUID(kIID_IContextMenu,    0x000214e4, 0x0000, 0x0000, 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
DEFINE_GUID(kIID_IContextMenu3,   0xbcfce0a0, 0xec17, 0x11d0, 0x8d,0x10,0x00,0xa0,0xc9,0x0f,0x27,0x19);
DEFINE_GUID(kIID_IObjectWithSite, 0xfc4801a3, 0x2ba9, 0x11cf, 0xa2,0x29,0x00,0xaa,0x00,0x3d,0x73,0x52);

typedef struct IContextMenu3_t IContextMenu3_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IContextMenu3_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IContextMenu3_t *);
    ULONG   (WINAPI *Release)(IContextMenu3_t *);
    HRESULT (WINAPI *QueryContextMenu)(IContextMenu3_t *, HMENU, UINT, UINT, UINT, UINT);
    HRESULT (WINAPI *InvokeCommand)(IContextMenu3_t *, void *);
    HRESULT (WINAPI *GetCommandString)(IContextMenu3_t *, UINT_PTR, UINT, UINT *, char *, UINT);
    HRESULT (WINAPI *HandleMenuMsg)(IContextMenu3_t *, UINT, WPARAM, LPARAM);
    HRESULT (WINAPI *HandleMenuMsg2)(IContextMenu3_t *, UINT, WPARAM, LPARAM, LRESULT *);
} IContextMenu3Vtbl_t;
struct IContextMenu3_t { const IContextMenu3Vtbl_t *lpVtbl; };

typedef struct IObjSite_t IObjSite_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IObjSite_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IObjSite_t *);
    ULONG   (WINAPI *Release)(IObjSite_t *);
    HRESULT (WINAPI *SetSite)(IObjSite_t *, IUnknown *);
    HRESULT (WINAPI *GetSite)(IObjSite_t *, REFIID, void **);
} IObjSiteVtbl_t;
struct IObjSite_t { const IObjSiteVtbl_t *lpVtbl; };

typedef HRESULT (WINAPI *CDefFolderMenu_Create2_fn)(const void *, HWND, UINT, const void **, void *, void *, UINT, const HANDLE *, void **);
typedef HRESULT (WINAPI *SHCreateDefaultContextMenu_fn)(const void *, REFIID, void **);

static void test_shell32_menu(void)
{
    HMODULE hm = LoadLibraryA("shell32.dll");
    CHECK(hm != NULL, "LoadLibrary shell32.dll");
    if (!hm) return;

    CDefFolderMenu_Create2_fn pCreate2 = (CDefFolderMenu_Create2_fn)GetProcAddress(hm, "CDefFolderMenu_Create2");
    SHCreateDefaultContextMenu_fn pCreateDef = (SHCreateDefaultContextMenu_fn)GetProcAddress(hm, "SHCreateDefaultContextMenu");
    CHECK(pCreate2 && pCreateDef, "shell32_menu exports");
    if (!pCreate2 || !pCreateDef) return;

    CHECK(pCreate2(NULL, NULL, 0, NULL, NULL, NULL, 0, NULL, NULL) == E_POINTER, "CDefFolderMenu_Create2 NULL");
    CHECK(pCreate2(NULL, NULL, 0, NULL, NULL, NULL, 0, NULL, (void **)g_ro_page) == E_POINTER, "CDefFolderMenu_Create2 RO");
    CHECK(pCreateDef(NULL, &kIID_IContextMenu, (void **)g_na_page) == E_POINTER, "SHCreateDefaultContextMenu NA");

    IContextMenu3_t *cm = NULL;
    CHECK(pCreate2(NULL, NULL, 0, NULL, NULL, NULL, 0, NULL, (void **)&cm) == S_OK && cm != NULL, "CDefFolderMenu_Create2 ok");
    if (cm) {
        ULONG r0 = com_refcount((IUnknown *)cm);
        void *pv = (void *)(uintptr_t)0xBEEF;
        CHECK(cm->lpVtbl->QueryInterface(cm, &kIID_IContextMenu3, (void **)g_ro_page) == E_POINTER, "ContextMenu QI RO");
        CHECK(cm->lpVtbl->QueryInterface(cm, &kIID_IContextMenu3, (void **)g_na_page) == E_POINTER, "ContextMenu QI NA");
        CHECK(cm->lpVtbl->QueryInterface(cm, (REFIID)g_na_page, &pv) == E_POINTER && pv == NULL, "ContextMenu QI NA iid");
        CHECK(com_refcount((IUnknown *)cm) == r0, "ContextMenu QI refcount rollback");

        /* GetCommandString fault safety + happy path */
        CHECK(cm->lpVtbl->GetCommandString(cm, 0 /* open */, 0 /* GCS_VERBA */, NULL, (char *)g_ro_page, 16) == E_INVALIDARG, "GetCommandString RO");
        char verbA[32] = {0};
        WCHAR verbW[32] = {0};
        CHECK(cm->lpVtbl->GetCommandString(cm, 0, 0, NULL, verbA, 32) == S_OK && strcmp(verbA, "open") == 0, "GetCommandString A ok");
        CHECK(cm->lpVtbl->GetCommandString(cm, 0, 4, NULL, (char *)verbW, 32) == S_OK && wcscmp(verbW, L"open") == 0, "GetCommandString W ok");
        CHECK(cm->lpVtbl->HandleMenuMsg2(cm, 0x0117, 0, 0, (LRESULT *)g_ro_page) == E_POINTER, "HandleMenuMsg2 RO");

        /* IObjectWithSite::GetSite fault-safe guest QI & refcount rollback */
        IObjSite_t *ows = NULL;
        CHECK(cm->lpVtbl->QueryInterface(cm, &kIID_IObjectWithSite, (void **)&ows) == S_OK && ows != NULL, "QI IObjectWithSite ok");
        if (ows) {
            MemStreamMock site = { &kMemStreamVtbl, 1, NULL, 0, 0, {0}, 0 };
            CHECK(ows->lpVtbl->SetSite(ows, (IUnknown *)&site) == S_OK && site.refs == 2, "SetSite ok");
            CHECK(ows->lpVtbl->GetSite(ows, &IID_IUnknown, (void **)g_ro_page) == E_POINTER, "GetSite RO out");
            CHECK(ows->lpVtbl->GetSite(ows, (REFIID)g_na_page, &pv) == E_POINTER && pv == NULL, "GetSite NA iid");
            CHECK(site.refs == 2, "GetSite RO/NA leaked site ref (%ld)", site.refs);
            IUnknown *got_site = NULL;
            CHECK(ows->lpVtbl->GetSite(ows, &IID_IUnknown, (void **)&got_site) == S_OK && got_site == (IUnknown *)&site, "GetSite ok");
            if (got_site) IUnknown_Release(got_site);
            CHECK(ows->lpVtbl->SetSite(ows, NULL) == S_OK && site.refs == 1, "SetSite(NULL) ok");
            ows->lpVtbl->Release(ows);
        }
        cm->lpVtbl->Release(cm);
    }
    check_ro_untouched("shell32_menu");
}

/* ================================================================== 5. fusion.cpp */

DEFINE_GUID(kIID_IAssemblyName,       0xcd193bc0, 0xb4bc, 0x11d2, 0x98,0x33,0x00,0xc0,0x4f,0xc3,0x1d,0x2e);
DEFINE_GUID(kIID_IApplicationContext, 0x7c23ff90, 0x33af, 0x11d3, 0x95,0xda,0x00,0xa0,0x24,0xa8,0x5b,0x51);
DEFINE_GUID(kIID_IAssemblyCache,      0xe707dcde, 0xd1cd, 0x11d2, 0xba,0xb9,0x00,0xc0,0x4f,0x8e,0xce,0xae);
DEFINE_GUID(kIID_IAssemblyCacheItem,  0x9e3aaeb4, 0xd1cd, 0x11d2, 0xba,0xb9,0x00,0xc0,0x4f,0x8e,0xce,0xae);
DEFINE_GUID(kIID_IAssemblyEnum,       0x21b8916c, 0xf28e, 0x11d2, 0xa4,0x73,0x00,0xc0,0x4f,0x8e,0xf4,0x48);

typedef struct IAsmName_t IAsmName_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAsmName_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAsmName_t *);
    ULONG   (WINAPI *Release)(IAsmName_t *);
    HRESULT (WINAPI *SetProperty)(IAsmName_t *, DWORD, void *, DWORD);
    HRESULT (WINAPI *GetProperty)(IAsmName_t *, DWORD, void *, DWORD *);
    HRESULT (WINAPI *Finalize)(IAsmName_t *);
    HRESULT (WINAPI *GetDisplayName)(IAsmName_t *, WCHAR *, DWORD *, DWORD);
    HRESULT (WINAPI *Reserved)(IAsmName_t *, const GUID *, IUnknown *, IUnknown *, const WCHAR *, LONGLONG, void *, DWORD, void **);
    HRESULT (WINAPI *GetName)(IAsmName_t *, DWORD *, WCHAR *);
    HRESULT (WINAPI *GetVersion)(IAsmName_t *, DWORD *, DWORD *);
    HRESULT (WINAPI *IsEqual)(IAsmName_t *, IAsmName_t *, DWORD);
    HRESULT (WINAPI *Clone)(IAsmName_t *, IAsmName_t **);
} IAsmNameVtbl_t;
struct IAsmName_t { const IAsmNameVtbl_t *lpVtbl; };

typedef struct IAppCtx_t IAppCtx_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAppCtx_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAppCtx_t *);
    ULONG   (WINAPI *Release)(IAppCtx_t *);
    HRESULT (WINAPI *SetContextNameObject)(IAppCtx_t *, IAsmName_t *);
    HRESULT (WINAPI *GetContextNameObject)(IAppCtx_t *, IAsmName_t **);
    HRESULT (WINAPI *Set)(IAppCtx_t *, const WCHAR *, void *, DWORD, DWORD);
    HRESULT (WINAPI *Get)(IAppCtx_t *, const WCHAR *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetDynamicDirectory)(IAppCtx_t *, WCHAR *, DWORD *);
    HRESULT (WINAPI *GetAppCacheDirectory)(IAppCtx_t *, WCHAR *, DWORD *);
    HRESULT (WINAPI *RegisterKnownAssembly)(IAppCtx_t *, IAsmName_t *, const WCHAR *, void **);
    HRESULT (WINAPI *PrefetchAppConfigFile)(IAppCtx_t *);
    HRESULT (WINAPI *SxsActivateContext)(IAppCtx_t *, ULONG_PTR *);
    HRESULT (WINAPI *SxsDeactivateContext)(IAppCtx_t *, ULONG_PTR);
} IAppCtxVtbl_t;
struct IAppCtx_t { const IAppCtxVtbl_t *lpVtbl; };

typedef struct IAsmCache_t IAsmCache_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAsmCache_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAsmCache_t *);
    ULONG   (WINAPI *Release)(IAsmCache_t *);
    HRESULT (WINAPI *UninstallAssembly)(IAsmCache_t *, DWORD, const WCHAR *, const void *, ULONG *);
    HRESULT (WINAPI *QueryAssemblyInfo)(IAsmCache_t *, DWORD, const WCHAR *, void *);
    HRESULT (WINAPI *CreateAssemblyCacheItem)(IAsmCache_t *, DWORD, void *, void **, const WCHAR *);
    HRESULT (WINAPI *CreateAssemblyScavenger)(IAsmCache_t *, IUnknown **);
    HRESULT (WINAPI *InstallAssembly)(IAsmCache_t *, DWORD, const WCHAR *, const void *);
} IAsmCacheVtbl_t;
struct IAsmCache_t { const IAsmCacheVtbl_t *lpVtbl; };

typedef HRESULT (WINAPI *CreateAsmName_fn)(IAsmName_t **, const WCHAR *, DWORD, void *);
typedef HRESULT (WINAPI *CreateAppCtx_fn)(IAsmName_t *, IAppCtx_t **);
typedef HRESULT (WINAPI *CreateAsmCache_fn)(IAsmCache_t **, DWORD);
typedef HRESULT (WINAPI *CompareAsmId_fn)(const WCHAR *, BOOL, const WCHAR *, BOOL, BOOL *, DWORD *);

static void test_fusion(void)
{
    HMODULE hm = LoadLibraryA("fusion.dll");
    CHECK(hm != NULL, "LoadLibrary fusion.dll");
    if (!hm) return;

    CreateAsmName_fn pCreateName = (CreateAsmName_fn)GetProcAddress(hm, "CreateAssemblyNameObject");
    CreateAppCtx_fn pCreateCtx = (CreateAppCtx_fn)GetProcAddress(hm, "CreateApplicationContext");
    CreateAsmCache_fn pCreateCache = (CreateAsmCache_fn)GetProcAddress(hm, "CreateAssemblyCache");
    CompareAsmId_fn pCompare = (CompareAsmId_fn)GetProcAddress(hm, "CompareAssemblyIdentity");
    CHECK(pCreateName && pCreateCtx && pCreateCache && pCompare, "fusion exports");
    if (!pCreateName || !pCreateCtx || !pCreateCache || !pCompare) return;

    CHECK(pCreateName((IAsmName_t **)g_ro_page, L"Foo, Version=1.2.3.4", 1, NULL) == E_INVALIDARG, "CreateAssemblyNameObject RO");
    CHECK(pCreateCache((IAsmCache_t **)g_na_page, 0) == E_INVALIDARG, "CreateAssemblyCache NA");

    IAsmName_t *nm = NULL;
    CHECK(pCreateName(&nm, L"TestAsm, Version=1.2.3.4, Culture=neutral", 1, NULL) == S_OK && nm != NULL, "CreateAssemblyNameObject ok");
    if (nm) {
        ULONG r0 = com_refcount((IUnknown *)nm);
        void *pv = (void *)(uintptr_t)0xCAFE;
        CHECK(nm->lpVtbl->QueryInterface(nm, &kIID_IAssemblyName, (void **)g_ro_page) == E_POINTER, "AsmName QI RO");
        CHECK(nm->lpVtbl->QueryInterface(nm, (REFIID)g_na_page, &pv) == E_INVALIDARG && pv == NULL, "AsmName QI NA iid");
        CHECK(com_refcount((IUnknown *)nm) == r0, "AsmName QI refcount rollback");

        /* Multi-out non-clobber on GetVersion */
        DWORD hi = 0x1111u, lo = 0x2222u;
        CHECK(nm->lpVtbl->GetVersion(nm, &hi, (DWORD *)g_ro_page) == E_POINTER && hi == 0x1111u, "GetVersion non-clobber hi");
        CHECK(nm->lpVtbl->GetVersion(nm, (DWORD *)g_na_page, &lo) == E_POINTER && lo == 0x2222u, "GetVersion non-clobber lo");
        CHECK(nm->lpVtbl->GetVersion(nm, &hi, &lo) == S_OK && hi == 0x00010002u && lo == 0x00030004u, "GetVersion ok");

        /* Multi-out non-clobber on GetDisplayName & GetProperty */
        DWORD cch = 128;
        CHECK(nm->lpVtbl->GetDisplayName(nm, (WCHAR *)g_ro_page, &cch, 0) == E_POINTER && cch == 128, "GetDisplayName RO dst non-clobber cch");
        WCHAR disp[128] = {0};
        CHECK(nm->lpVtbl->GetDisplayName(nm, disp, &cch, 0) == S_OK && wcsncmp(disp, L"TestAsm", 7) == 0, "GetDisplayName ok");

        DWORD cb = 64;
        CHECK(nm->lpVtbl->GetProperty(nm, 3 /* ASM_NAME_NAME */, (void *)g_ro_page, &cb) == E_POINTER && cb == 64, "GetProperty RO dst non-clobber cb");

        CHECK(nm->lpVtbl->Clone(nm, (IAsmName_t **)g_ro_page) == E_INVALIDARG, "AsmName Clone RO");
        IAsmName_t *nm2 = NULL;
        CHECK(nm->lpVtbl->Clone(nm, &nm2) == S_OK && nm2 != NULL, "AsmName Clone ok");
        if (nm2) nm2->lpVtbl->Release(nm2);

        /* IApplicationContext */
        IAppCtx_t *ctx = NULL;
        CHECK(pCreateCtx(nm, (IAppCtx_t **)g_ro_page) == E_INVALIDARG, "CreateAppCtx RO");
        ULONG nr0 = com_refcount((IUnknown *)nm);
        CHECK(pCreateCtx(nm, &ctx) == S_OK && ctx != NULL, "CreateAppCtx ok");
        if (ctx) {
            CHECK(ctx->lpVtbl->GetContextNameObject(ctx, (IAsmName_t **)g_ro_page) == E_INVALIDARG, "GetContextNameObject RO");
            CHECK(com_refcount((IUnknown *)nm) == nr0 + 1, "GetContextNameObject RO no ref leak");
            DWORD val = 0x12345678u;
            CHECK(ctx->lpVtbl->Set(ctx, L"K1", &val, sizeof(val), 0) == S_OK, "AppCtx Set ok");
            DWORD gcb = 64;
            CHECK(ctx->lpVtbl->Get(ctx, L"K1", (void *)g_ro_page, &gcb, 0) == E_POINTER && gcb == 64, "AppCtx Get RO dst non-clobber cb");
            CHECK(ctx->lpVtbl->SxsActivateContext(ctx, (ULONG_PTR *)g_ro_page) == E_INVALIDARG, "SxsActivateContext RO");
            ULONG_PTR cookie = 99;
            CHECK(ctx->lpVtbl->SxsActivateContext(ctx, &cookie) == S_FALSE && cookie == 0, "SxsActivateContext ok");
            ctx->lpVtbl->Release(ctx);
        }
        CHECK(com_refcount((IUnknown *)nm) == nr0, "AppCtx release dropped nm ref");
        nm->lpVtbl->Release(nm);
    }

    /* CompareAssemblyIdentity multi-out non-clobber */
    BOOL eq = 0x5555;
    DWORD res = 0x6666;
    CHECK(pCompare(L"A, Version=1.0.0.0", FALSE, L"A, Version=1.0.0.0", FALSE, &eq, (DWORD *)g_ro_page) == E_INVALIDARG, "CompareAsm RO pResult");
    CHECK(eq == 0x5555, "CompareAsm non-clobber pfEquivalent on RO pResult");
    CHECK(pCompare(L"A, Version=1.0.0.0", FALSE, L"A, Version=1.0.0.0", FALSE, (BOOL *)g_na_page, &res) == E_INVALIDARG, "CompareAsm NA pfEquivalent");
    CHECK(res == 0x6666, "CompareAsm non-clobber pResult on NA pfEquivalent");
    CHECK(pCompare(L"A, Version=1.0.0.0", FALSE, L"A, Version=1.0.0.0", FALSE, &eq, &res) == S_OK && eq == TRUE, "CompareAsm ok");

    /* IAssemblyCache */
    IAsmCache_t *cache = NULL;
    CHECK(pCreateCache(&cache, 0) == S_OK && cache != NULL, "CreateAssemblyCache ok");
    if (cache) {
        ULONG r0 = com_refcount((IUnknown *)cache);
        CHECK(cache->lpVtbl->QueryInterface(cache, &kIID_IAssemblyCache, (void **)g_ro_page) == E_POINTER, "AsmCache QI RO");
        CHECK(com_refcount((IUnknown *)cache) == r0, "AsmCache QI refcount rollback");
        CHECK(cache->lpVtbl->QueryAssemblyInfo(cache, 0, L"Nope, Version=1.0.0.0", (void *)g_ro_page) == E_POINTER, "QueryAssemblyInfo RO");
        CHECK(cache->lpVtbl->CreateAssemblyCacheItem(cache, 0, NULL, (void **)g_ro_page, NULL) == E_INVALIDARG, "CreateAssemblyCacheItem RO");
        cache->lpVtbl->Release(cache);
    }
    check_ro_untouched("fusion");
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    g_ro_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc guard pages");
    if (!g_ro_page || !g_na_page) return 1;
    memset(g_ro_page, 0x5A, 4096);
    memcpy(g_ro_ref, g_ro_page, 4096);
    DWORD old_prot = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old_prot), "VirtualProtect RO");

    run_with_xmm_guard(test_xmllite, "xmllite");
    run_with_xmm_guard(test_ndr_ext, "ndr_ext");
    run_with_xmm_guard(test_p3_zero_empty, "p3_zero_empty");
    run_with_xmm_guard(test_shell32_menu, "shell32_menu");
    run_with_xmm_guard(test_fusion, "fusion");

    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H89_P3_COM44_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H89_P3_COM44_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
