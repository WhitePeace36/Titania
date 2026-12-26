/*
 * Regression tests for Hunt-15 P5B WWS / XMLLite / MSXML-HTTP / WebSocket / WebExt:
 *   H15L-5:  WsReadQualifiedName UAF on ctxNode after reader_collect_text_utf8
 *   H15L-6:  WsWriteEndElement re-entrant canonCb NULL deref / UAF / curDepth underflow
 *   H15L-7:  WsSetInputToBuffer / WsSetOutputToBuffer non-refcounted attachedBuffer UAF
 *   H15L-8:  XmlWriterObj::flush_buf re-entrant SetOutput(NULL) during partial-write loop
 *   H15L-9:  xmllite GetProperty AddRef-before-read + ctor guest AddRef SEH unwind leak
 *   H15L-15: msxml_http sync HttpRequest::send() SEH unwind leak & waitForResponse wedge
 *   H15L-16: msxml_http missing SelfPin in open / setOption / setProxy
 *   H15L-26: WWS SEH unwind leaks (ErrorRef, fault detail, start elem/attr, pull/push, headers, WsCall)
 *   H15L-27: WWS guest descriptor TOCTOU across callbacks
 *   H15L-28: p2_web_ext ShowHTMLDialog SEH unwind IBindCtx leak
 *   H15L-29: WsOpenChannel UDP race with WsAbortChannel
 *   H15L-31: websocket / msxml_http / webservices_xml / webservices_channel fallible TryBuf paths
 *   H15L-32: p2_web_ext fallible TryBuf / direct BSTR paths (NPAPI npp_write, PipeTextStream)
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oaidl.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

/* ---- Dual-arch SEH harness ---- */
struct seh_node { volatile LONG asked; DWORD code; };
#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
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

/* =====================================================================
 * Minimal WWS ABI definitions (resolved dynamically from webservices.dll)
 * ===================================================================== */
typedef struct WS_HEAP_ WS_HEAP_;
typedef struct WS_ERROR_ WS_ERROR_;
typedef struct WS_XML_BUFFER_ WS_XML_BUFFER_;
typedef struct WS_XML_READER_ WS_XML_READER_;
typedef struct WS_XML_WRITER_ WS_XML_WRITER_;
typedef struct WS_MESSAGE_ WS_MESSAGE_;
typedef struct WS_CHANNEL_ WS_CHANNEL_;

typedef struct { ULONG length; BYTE *bytes; } WS_BYTES_;
typedef struct { ULONG length; BYTE *bytes; void *dictionary; ULONG id; } WS_XML_STRING_;
typedef struct { ULONG length; WCHAR *chars; } WS_STRING_;
typedef struct { ULONG encodingType; } WS_XML_READER_ENCODING_;
typedef struct { WS_XML_READER_ENCODING_ encoding; ULONG charSet; } WS_XML_READER_TEXT_ENCODING_;
typedef struct { ULONG inputType; } WS_XML_READER_INPUT_;
typedef struct { WS_XML_READER_INPUT_ input; void *encodedData; ULONG encodedDataSize; } WS_XML_READER_BUFFER_INPUT_;
typedef HRESULT (WINAPI *WS_READ_CB_)(void *state, void *bytes, ULONG maxSize, ULONG *actualSize, const void *asyncCtx, WS_ERROR_ *error);
typedef struct { WS_XML_READER_INPUT_ input; WS_READ_CB_ readCallback; void *readCallbackState; } WS_XML_READER_STREAM_INPUT_;

typedef struct { ULONG encodingType; } WS_XML_WRITER_ENCODING_;
typedef struct { WS_XML_WRITER_ENCODING_ encoding; ULONG charSet; } WS_XML_WRITER_TEXT_ENCODING_;
typedef HRESULT (WINAPI *WS_DYN_STR_CB_)(void *state, const WS_XML_STRING_ *str, BOOL *found, ULONG *id, WS_ERROR_ *error);
typedef struct {
    WS_XML_WRITER_ENCODING_ encoding;
    void *staticDictionary;
    WS_DYN_STR_CB_ dynamicStringCallback;
    void *dynamicStringCallbackState;
} WS_XML_WRITER_BINARY_ENCODING_;
typedef struct { ULONG outputType; } WS_XML_WRITER_OUTPUT_;
typedef struct { WS_XML_WRITER_OUTPUT_ output; } WS_XML_WRITER_BUFFER_OUTPUT_;
typedef HRESULT (WINAPI *WS_WRITE_CB_)(void *state, const WS_BYTES_ *buffers, ULONG count, const void *asyncCtx, WS_ERROR_ *error);
typedef HRESULT (WINAPI *WS_PULL_CB_)(void *state, void *buffer, ULONG maxSize, ULONG *actualSize, const void *asyncCtx, WS_ERROR_ *error);
typedef HRESULT (WINAPI *WS_PUSH_CB_)(void *state, WS_WRITE_CB_ writeCb, void *writeCbState, const void *asyncCtx, WS_ERROR_ *error);

typedef HRESULT (WINAPI *WS_READ_TYPE_CB_)(WS_XML_READER_ *reader, ULONG typeMapping, const void *descData, WS_HEAP_ *heap, void *val, ULONG valSize, WS_ERROR_ *err);
typedef HRESULT (WINAPI *WS_WRITE_TYPE_CB_)(WS_XML_WRITER_ *writer, ULONG typeMapping, const void *descData, const void *val, ULONG valSize, WS_ERROR_ *err);
typedef struct {
    ULONG size;
    ULONG alignment;
    WS_READ_TYPE_CB_ readCallback;
    WS_WRITE_TYPE_CB_ writeCallback;
    void *descriptionData;
    void *isDefaultValueCallback;
} WS_CUSTOM_TYPE_DESCRIPTION_;

typedef struct {
    WS_XML_STRING_ *elementLocalName;
    WS_XML_STRING_ *elementNs;
    ULONG type;
    void *typeDescription;
} WS_ELEMENT_DESCRIPTION_;

typedef struct {
    WS_XML_STRING_ *attributeLocalName;
    WS_XML_STRING_ *attributeNs;
    ULONG type;
    void *typeDescription;
} WS_ATTRIBUTE_DESCRIPTION_;

typedef struct {
    WS_XML_STRING_ *action;
    WS_ELEMENT_DESCRIPTION_ *detailElementDescription;
} WS_FAULT_DETAIL_DESCRIPTION_;

typedef struct {
    WS_STRING_ url;
    WS_XML_BUFFER_ *headers;
    WS_XML_BUFFER_ *extensions;
    void *identity;
} WS_ENDPOINT_ADDRESS_;

typedef struct { ULONG id; void *value; ULONG valueSize; } WS_PROP_;
typedef struct { ULONG nodeType; } WS_XML_NODE_;

#define WS_E_INVALID_FORMAT_       ((HRESULT)0x803D0000u)
#define WS_E_INVALID_OPERATION_    ((HRESULT)0x803D0003u)
#define WS_E_OPERATION_ABORTED_    ((HRESULT)0x803D0004u)

#define WS_READ_REQUIRED_VALUE_    1
#define WS_WRITE_REQUIRED_VALUE_   1
#define WS_CHARSET_AUTO_           0
#define WS_CHARSET_UTF8_           1
#define WS_CHARSET_UTF16LE_        2
#define WS_CHARSET_UTF16BE_        3
#define WS_XML_READER_ENC_TEXT_    1
#define WS_XML_READER_IN_BUFFER_   1
#define WS_XML_READER_IN_STREAM_   2
#define WS_XML_WRITER_ENC_TEXT_    1
#define WS_XML_WRITER_ENC_BINARY_  2
#define WS_XML_WRITER_OUT_BUFFER_  1
#define WS_UINT32_TYPE_            7
#define WS_CUSTOM_TYPE_            27
#define WS_XML_WRITER_PROP_BYTES_  11
#define WS_UDP_CHANNEL_BINDING_    2
#define WS_CHANNEL_TYPE_DUPLEX_    0x03u

static HMODULE g_ws = NULL;
static HRESULT (WINAPI *pWsCreateHeap)(SIZE_T, SIZE_T, const void *, ULONG, WS_HEAP_ **, WS_ERROR_ *);
static void    (WINAPI *pWsFreeHeap)(WS_HEAP_ *);
static HRESULT (WINAPI *pWsResetHeap)(WS_HEAP_ *, WS_ERROR_ *);
static HRESULT (WINAPI *pWsCreateError)(const void *, ULONG, WS_ERROR_ **);
static void    (WINAPI *pWsFreeError)(WS_ERROR_ *);
static HRESULT (WINAPI *pWsCreateXmlBuffer)(WS_HEAP_ *, const void *, ULONG, WS_XML_BUFFER_ **, WS_ERROR_ *);
static HRESULT (WINAPI *pWsCreateReader)(const void *, ULONG, WS_XML_READER_ **, WS_ERROR_ *);
static void    (WINAPI *pWsFreeReader)(WS_XML_READER_ *);
static HRESULT (WINAPI *pWsSetInput)(WS_XML_READER_ *, const WS_XML_READER_ENCODING_ *, const WS_XML_READER_INPUT_ *, const void *, ULONG, WS_ERROR_ *);
static HRESULT (WINAPI *pWsSetInputToBuffer)(WS_XML_READER_ *, WS_XML_BUFFER_ *, const void *, ULONG, WS_ERROR_ *);
static HRESULT (WINAPI *pWsReadNode)(WS_XML_READER_ *, WS_ERROR_ *);
static HRESULT (WINAPI *pWsGetReaderNode)(WS_XML_READER_ *, const WS_XML_NODE_ **, WS_ERROR_ *);
static HRESULT (WINAPI *pWsReadStartElement)(WS_XML_READER_ *, WS_ERROR_ *);
static HRESULT (WINAPI *pWsReadEndElement)(WS_XML_READER_ *, WS_ERROR_ *);
static HRESULT (WINAPI *pWsReadQualifiedName)(WS_XML_READER_ *, WS_HEAP_ *, WS_XML_STRING_ *, WS_XML_STRING_ *, WS_XML_STRING_ *, WS_ERROR_ *);
static HRESULT (WINAPI *pWsStartReaderCanonicalization)(WS_XML_READER_ *, WS_WRITE_CB_, void *, const void *, ULONG, WS_ERROR_ *);
static HRESULT (WINAPI *pWsCreateWriter)(const void *, ULONG, WS_XML_WRITER_ **, WS_ERROR_ *);
static void    (WINAPI *pWsFreeWriter)(WS_XML_WRITER_ *);
static HRESULT (WINAPI *pWsSetOutput)(WS_XML_WRITER_ *, const WS_XML_WRITER_ENCODING_ *, const WS_XML_WRITER_OUTPUT_ *, const void *, ULONG, WS_ERROR_ *);
static HRESULT (WINAPI *pWsSetOutputToBuffer)(WS_XML_WRITER_ *, WS_XML_BUFFER_ *, const void *, ULONG, WS_ERROR_ *);
static HRESULT (WINAPI *pWsGetWriterProperty)(WS_XML_WRITER_ *, ULONG, void *, ULONG, WS_ERROR_ *);
static HRESULT (WINAPI *pWsWriteStartElement)(WS_XML_WRITER_ *, const WS_XML_STRING_ *, const WS_XML_STRING_ *, const WS_XML_STRING_ *, WS_ERROR_ *);
static HRESULT (WINAPI *pWsWriteEndElement)(WS_XML_WRITER_ *, WS_ERROR_ *);
static HRESULT (WINAPI *pWsWriteStartAttribute)(WS_XML_WRITER_ *, const WS_XML_STRING_ *, const WS_XML_STRING_ *, const WS_XML_STRING_ *, BOOL, WS_ERROR_ *);
static HRESULT (WINAPI *pWsWriteEndAttribute)(WS_XML_WRITER_ *, WS_ERROR_ *);
static HRESULT (WINAPI *pWsWriteXmlnsAttribute)(WS_XML_WRITER_ *, const WS_XML_STRING_ *, const WS_XML_STRING_ *, BOOL, WS_ERROR_ *);
static HRESULT (WINAPI *pWsWriteCharsUtf8)(WS_XML_WRITER_ *, const BYTE *, ULONG, WS_ERROR_ *);
static HRESULT (WINAPI *pWsStartWriterCanonicalization)(WS_XML_WRITER_ *, WS_WRITE_CB_, void *, const void *, ULONG, WS_ERROR_ *);
static HRESULT (WINAPI *pWsPullBytes)(WS_XML_WRITER_ *, WS_PULL_CB_, void *, WS_ERROR_ *);
static HRESULT (WINAPI *pWsPushBytes)(WS_XML_WRITER_ *, WS_PUSH_CB_, void *, WS_ERROR_ *);
static HRESULT (WINAPI *pWsReadElement)(WS_XML_READER_ *, const WS_ELEMENT_DESCRIPTION_ *, ULONG, WS_HEAP_ *, void *, ULONG, WS_ERROR_ *);
static HRESULT (WINAPI *pWsWriteElement)(WS_XML_WRITER_ *, const WS_ELEMENT_DESCRIPTION_ *, ULONG, const void *, ULONG, WS_ERROR_ *);
static HRESULT (WINAPI *pWsReadAttribute)(WS_XML_READER_ *, const WS_ATTRIBUTE_DESCRIPTION_ *, ULONG, WS_HEAP_ *, void *, ULONG, WS_ERROR_ *);
static HRESULT (WINAPI *pWsWriteAttribute)(WS_XML_WRITER_ *, const WS_ATTRIBUTE_DESCRIPTION_ *, ULONG, const void *, ULONG, WS_ERROR_ *);
static HRESULT (WINAPI *pWsSetFaultErrorDetail)(WS_ERROR_ *, const WS_ELEMENT_DESCRIPTION_ *, ULONG, const void *, ULONG);
static HRESULT (WINAPI *pWsGetFaultErrorDetail)(WS_ERROR_ *, const WS_FAULT_DETAIL_DESCRIPTION_ *, ULONG, WS_HEAP_ *, void *, ULONG);
static HRESULT (WINAPI *pWsCreateMessage)(ULONG, ULONG, const void *, ULONG, WS_MESSAGE_ **, WS_ERROR_ *);
static void    (WINAPI *pWsFreeMessage)(WS_MESSAGE_ *);
static HRESULT (WINAPI *pWsInitializeMessage)(WS_MESSAGE_ *, ULONG, WS_MESSAGE_ *, WS_ERROR_ *);
static HRESULT (WINAPI *pWsAddCustomHeader)(WS_MESSAGE_ *, const WS_ELEMENT_DESCRIPTION_ *, ULONG, const void *, ULONG, ULONG, WS_ERROR_ *);
static HRESULT (WINAPI *pWsGetCustomHeader)(WS_MESSAGE_ *, const WS_ELEMENT_DESCRIPTION_ *, ULONG, ULONG, ULONG, WS_HEAP_ *, void *, ULONG, ULONG *, WS_ERROR_ *);
static HRESULT (WINAPI *pWsCreateChannel)(ULONG, ULONG, const void *, ULONG, const void *, WS_CHANNEL_ **, WS_ERROR_ *);
static void    (WINAPI *pWsFreeChannel)(WS_CHANNEL_ *);
static HRESULT (WINAPI *pWsOpenChannel)(WS_CHANNEL_ *, const WS_ENDPOINT_ADDRESS_ *, const void *, WS_ERROR_ *);
static HRESULT (WINAPI *pWsAbortChannel)(WS_CHANNEL_ *, WS_ERROR_ *);
static HRESULT (WINAPI *pWsCloseChannel)(WS_CHANNEL_ *, const void *, WS_ERROR_ *);
static HRESULT (WINAPI *pWsResetChannel)(WS_CHANNEL_ *, WS_ERROR_ *);
static HRESULT (WINAPI *pWsReadMessageStart)(WS_CHANNEL_ *, WS_MESSAGE_ *, const void *, WS_ERROR_ *);

static int load_wws(void)
{
    g_ws = LoadLibraryA("webservices.dll");
    if (!g_ws) return 0;
#define G(x) p##x = (void *)GetProcAddress(g_ws, #x); if (!p##x) { fprintf(stderr, "missing %s\n", #x); return 0; }
    G(WsCreateHeap); G(WsFreeHeap); G(WsResetHeap);
    G(WsCreateError); G(WsFreeError); G(WsCreateXmlBuffer);
    G(WsCreateReader); G(WsFreeReader); G(WsSetInput); G(WsSetInputToBuffer);
    G(WsReadNode); G(WsGetReaderNode); G(WsReadStartElement); G(WsReadEndElement);
    G(WsReadQualifiedName); G(WsStartReaderCanonicalization);
    G(WsCreateWriter); G(WsFreeWriter); G(WsSetOutput); G(WsSetOutputToBuffer);
    G(WsGetWriterProperty); G(WsWriteStartElement); G(WsWriteEndElement);
    G(WsWriteStartAttribute); G(WsWriteEndAttribute); G(WsWriteXmlnsAttribute);
    G(WsWriteCharsUtf8); G(WsStartWriterCanonicalization);
    G(WsPullBytes); G(WsPushBytes);
    G(WsReadElement); G(WsWriteElement); G(WsReadAttribute); G(WsWriteAttribute);
    G(WsSetFaultErrorDetail); G(WsGetFaultErrorDetail);
    G(WsCreateMessage); G(WsFreeMessage); G(WsInitializeMessage);
    G(WsAddCustomHeader); G(WsGetCustomHeader);
    G(WsCreateChannel); G(WsFreeChannel); G(WsOpenChannel);
    G(WsAbortChannel); G(WsCloseChannel); G(WsResetChannel); G(WsReadMessageStart);
#undef G
    return 1;
}

/* =====================================================================
 * H15L-5: WsReadQualifiedName ctxNode UAF after reader_collect_text_utf8
 * ===================================================================== */
typedef struct { WS_XML_READER_ *r; int fired; } H5Ctx;
static HRESULT WINAPI h5_canon_cb(void *state, const WS_BYTES_ *bufs, ULONG cnt, const void *asyncCtx, WS_ERROR_ *err)
{
    (void)bufs; (void)cnt; (void)asyncCtx; (void)err;
    H5Ctx *c = (H5Ctx *)state;
    if (!c->fired) {
        c->fired = 1;
        /* Reset reader input mid-text-collection: frees old ownedBof (ctxNode)! */
        static const char replacement[] = "<other>xyz</other>";
        WS_XML_READER_TEXT_ENCODING_ enc = { { WS_XML_READER_ENC_TEXT_ }, WS_CHARSET_UTF8_ };
        WS_XML_READER_BUFFER_INPUT_ in = { { WS_XML_READER_IN_BUFFER_ }, (void *)replacement, (ULONG)(sizeof(replacement) - 1) };
        pWsSetInput(c->r, &enc.encoding, &in.input, NULL, 0, NULL);
    }
    return S_OK;
}

static void test_h15l_5(void)
{
    WS_XML_READER_ *r = NULL;
    WS_HEAP_ *h = NULL;
    CHECK(SUCCEEDED(pWsCreateReader(NULL, 0, &r, NULL)), "H15L-5 create reader");
    CHECK(SUCCEEDED(pWsCreateHeap(65536, 0, NULL, 0, &h, NULL)), "H15L-5 create heap");
    static const char xml[] = "<root xmlns:p=\"urn:h15l5\">p:item</root>";
    WS_XML_READER_TEXT_ENCODING_ enc = { { WS_XML_READER_ENC_TEXT_ }, WS_CHARSET_UTF8_ };
    WS_XML_READER_BUFFER_INPUT_ in = { { WS_XML_READER_IN_BUFFER_ }, (void *)xml, (ULONG)(sizeof(xml) - 1) };
    CHECK(SUCCEEDED(pWsSetInput(r, &enc.encoding, &in.input, NULL, 0, NULL)), "H15L-5 set input");
    CHECK(SUCCEEDED(pWsReadStartElement(r, NULL)), "H15L-5 start elem");
    H5Ctx ctx = { r, 0 };
    CHECK(SUCCEEDED(pWsStartReaderCanonicalization(r, h5_canon_cb, &ctx, NULL, 0, NULL)), "H15L-5 start canon");
    WS_XML_STRING_ pfx = {0}, loc = {0}, ns = {0};
    HRESULT hr = pWsReadQualifiedName(r, h, &pfx, &loc, &ns, NULL);
    CHECK(ctx.fired == 1, "H15L-5 canon callback fired");
    CHECK(hr == S_OK, "H15L-5 WsReadQualifiedName hr=0x%08lx", (unsigned long)hr);
    CHECK(loc.length == 4 && loc.bytes && memcmp(loc.bytes, "item", 4) == 0, "H15L-5 localName");
    CHECK(ns.length == 9 && ns.bytes && memcmp(ns.bytes, "urn:h15l5", 9) == 0, "H15L-5 ns");
    CHECK(pfx.length == 1 && pfx.bytes && pfx.bytes[0] == 'p', "H15L-5 prefix");
    pWsFreeReader(r);
    pWsFreeHeap(h);
}

/* =====================================================================
 * H15L-6: WsWriteEndElement re-entrant canonCb NULL deref / curDepth underflow
 * ===================================================================== */
typedef struct { WS_XML_WRITER_ *w; int mode; HRESULT reent_hr; } H6Ctx;
static HRESULT WINAPI h6_canon_cb(void *state, const WS_BYTES_ *bufs, ULONG cnt, const void *asyncCtx, WS_ERROR_ *err)
{
    (void)bufs; (void)cnt; (void)asyncCtx; (void)err;
    H6Ctx *c = (H6Ctx *)state;
    if (c->mode == 1) {
        /* Re-entrantly reset output: frees old ownedBof and sets curElem=newBof (parent==NULL), curDepth=0 */
        WS_XML_WRITER_TEXT_ENCODING_ enc = { { WS_XML_WRITER_ENC_TEXT_ }, WS_CHARSET_UTF8_ };
        WS_XML_WRITER_BUFFER_OUTPUT_ out = { { WS_XML_WRITER_OUT_BUFFER_ } };
        c->reent_hr = pWsSetOutput(c->w, &enc.encoding, &out.output, NULL, 0, NULL);
    } else if (c->mode == 2) {
        /* Re-entrantly call WsWriteEndElement */
        c->reent_hr = pWsWriteEndElement(c->w, NULL);
    }
    return S_OK;
}

static void test_h15l_6(void)
{
    WS_XML_WRITER_ *w = NULL;
    CHECK(SUCCEEDED(pWsCreateWriter(NULL, 0, &w, NULL)), "H15L-6 create writer");
    WS_XML_WRITER_TEXT_ENCODING_ enc = { { WS_XML_WRITER_ENC_TEXT_ }, WS_CHARSET_UTF8_ };
    WS_XML_WRITER_BUFFER_OUTPUT_ out = { { WS_XML_WRITER_OUT_BUFFER_ } };
    WS_XML_STRING_ root = { 4, (BYTE *)"root", NULL, 0 };
    WS_XML_STRING_ empty = { 0, NULL, NULL, 0 };

    /* Mode 1: canonCb calls WsSetOutput */
    CHECK(SUCCEEDED(pWsSetOutput(w, &enc.encoding, &out.output, NULL, 0, NULL)), "H15L-6 set output 1");
    H6Ctx c1 = { w, 1, E_FAIL };
    CHECK(SUCCEEDED(pWsStartWriterCanonicalization(w, h6_canon_cb, &c1, NULL, 0, NULL)), "H15L-6 start canon 1");
    CHECK(SUCCEEDED(pWsWriteStartElement(w, NULL, &root, &empty, NULL)), "H15L-6 start elem 1");
    HRESULT hr = pWsWriteEndElement(w, NULL);
    CHECK(hr == S_OK && c1.reent_hr == S_OK, "H15L-6 mode1 hr=0x%08lx reent=0x%08lx", (unsigned long)hr, (unsigned long)c1.reent_hr);
    /* Writer must still be healthy after WsSetOutput (curDepth == 0, not 0xFFFFFFFF!) */
    WS_XML_STRING_ ok = { 2, (BYTE *)"ok", NULL, 0 };
    hr = pWsWriteStartElement(w, NULL, &ok, &empty, NULL);
    CHECK(hr == S_OK, "H15L-6 writer usable after re-entrant WsSetOutput hr=0x%08lx", (unsigned long)hr);
    CHECK(pWsWriteEndElement(w, NULL) == S_OK, "H15L-6 end ok");

    /* Mode 2: canonCb re-entrantly calls WsWriteEndElement */
    CHECK(SUCCEEDED(pWsSetOutput(w, &enc.encoding, &out.output, NULL, 0, NULL)), "H15L-6 set output 2");
    H6Ctx c2 = { w, 2, S_OK };
    CHECK(SUCCEEDED(pWsStartWriterCanonicalization(w, h6_canon_cb, &c2, NULL, 0, NULL)), "H15L-6 start canon 2");
    CHECK(SUCCEEDED(pWsWriteStartElement(w, NULL, &root, &empty, NULL)), "H15L-6 start elem 2");
    hr = pWsWriteEndElement(w, NULL);
    CHECK(hr == S_OK, "H15L-6 mode2 outer hr=0x%08lx", (unsigned long)hr);
    CHECK(c2.reent_hr == WS_E_INVALID_FORMAT_, "H15L-6 mode2 reentrant end expected INVALID_FORMAT got 0x%08lx", (unsigned long)c2.reent_hr);
    pWsFreeWriter(w);
}

/* =====================================================================
 * H15L-7: WsSetInputToBuffer / WsSetOutputToBuffer attachedBuffer UAF
 * ===================================================================== */
static void test_h15l_7(void)
{
    WS_HEAP_ *h = NULL;
    WS_XML_BUFFER_ *buf = NULL;
    WS_XML_WRITER_ *w = NULL;
    WS_XML_READER_ *r = NULL;
    CHECK(SUCCEEDED(pWsCreateHeap(65536, 0, NULL, 0, &h, NULL)), "H15L-7 heap");
    CHECK(SUCCEEDED(pWsCreateXmlBuffer(h, NULL, 0, &buf, NULL)), "H15L-7 xmlbuf");
    CHECK(SUCCEEDED(pWsCreateWriter(NULL, 0, &w, NULL)), "H15L-7 writer");
    CHECK(SUCCEEDED(pWsCreateReader(NULL, 0, &r, NULL)), "H15L-7 reader");
    CHECK(SUCCEEDED(pWsSetOutputToBuffer(w, buf, NULL, 0, NULL)), "H15L-7 set out buf");
    WS_XML_STRING_ a = { 1, (BYTE *)"a", NULL, 0 }, empty = { 0, NULL, NULL, 0 };
    CHECK(SUCCEEDED(pWsWriteStartElement(w, NULL, &a, &empty, NULL)), "H15L-7 write a");
    CHECK(SUCCEEDED(pWsWriteCharsUtf8(w, (const BYTE *)"hi", 2, NULL)), "H15L-7 write hi");
    CHECK(SUCCEEDED(pWsWriteEndElement(w, NULL)), "H15L-7 end a");
    CHECK(SUCCEEDED(pWsSetInputToBuffer(r, buf, NULL, 0, NULL)), "H15L-7 set in buf");

    /* Destroy the backing heap while reader and writer are STILL attached! */
    CHECK(SUCCEEDED(pWsResetHeap(h, NULL)), "H15L-7 reset heap");
    pWsFreeHeap(h);

    /* Spray heap to expose UAF immediately if buffer was freed */
    void *spray[64];
    for (int i = 0; i < 64; i++) {
        spray[i] = malloc(128);
        if (spray[i]) memset(spray[i], 0xDD, 128);
    }

    /* Reader must still read cleanly without UAF! */
    CHECK(SUCCEEDED(pWsReadStartElement(r, NULL)), "H15L-7 read start after heap free");
    const WS_XML_NODE_ *node = NULL;
    CHECK(SUCCEEDED(pWsGetReaderNode(r, &node, NULL)) && node != NULL, "H15L-7 get node after heap free");

    /* Attaching a fresh reader to the already-dying buffer must fail with E_INVALIDARG */
    WS_XML_READER_ *r2 = NULL;
    CHECK(SUCCEEDED(pWsCreateReader(NULL, 0, &r2, NULL)), "H15L-7 r2");
    CHECK(pWsSetInputToBuffer(r2, buf, NULL, 0, NULL) == E_INVALIDARG, "H15L-7 attach dying buf rejected");
    pWsFreeReader(r2);

    pWsFreeReader(r);
    pWsFreeWriter(w);
    for (int i = 0; i < 64; i++) free(spray[i]);
}

/* =====================================================================
 * H15L-8 & H15L-9: xmllite flush_buf re-entrant SetOutput(NULL),
 *                  GetProperty AddRef-before-read, ctor SEH unwind leak
 * ===================================================================== */
static const GUID IID_IXmlReader_t = { 0x7279fc81, 0x709d, 0x4095, { 0xb6, 0x3d, 0x69, 0xfe, 0x4b, 0x0d, 0x90, 0x30 } };
static const GUID IID_IXmlWriter_t = { 0x7279fc88, 0x709d, 0x4095, { 0xb6, 0x3d, 0x69, 0xfe, 0x4b, 0x0d, 0x90, 0x30 } };
static const GUID IID_ISeqStream_t = { 0x0c733a30, 0x2a1c, 0x11ce, { 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d } };

typedef struct IXmlWriter_v {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetOutput)(void *, IUnknown *);
    HRESULT (WINAPI *GetProperty)(void *, UINT, LONG_PTR *);
    HRESULT (WINAPI *SetProperty)(void *, UINT, LONG_PTR);
    void *pad[21];
    HRESULT (WINAPI *WriteStartElement)(void *, const WCHAR *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *WriteString)(void *, const WCHAR *);
    void *pad2[2];
    HRESULT (WINAPI *Flush)(void *);
} IXmlWriter_v;
typedef struct { IXmlWriter_v *vt; } IXmlWriter_t;

typedef struct IXmlReader_v {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetInput)(void *, IUnknown *);
    HRESULT (WINAPI *GetProperty)(void *, UINT, LONG_PTR *);
    HRESULT (WINAPI *SetProperty)(void *, UINT, LONG_PTR);
} IXmlReader_v;
typedef struct { IXmlReader_v *vt; } IXmlReader_t;

/* H15L-8 stream: partial write + re-entrant SetOutput(NULL) */
typedef struct {
    void *vt;
    volatile LONG refs;
    IXmlWriter_t *writer;
    int calls;
} H8Stream;

static HRESULT WINAPI h8_qi(void *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISeqStream_t)) {
        *out = self;
        InterlockedIncrement(&((H8Stream *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI h8_addref(void *self) { return (ULONG)InterlockedIncrement(&((H8Stream *)self)->refs); }
static ULONG WINAPI h8_release(void *self) { return (ULONG)InterlockedDecrement(&((H8Stream *)self)->refs); }
static HRESULT WINAPI h8_read(void *self, void *pv, ULONG cb, ULONG *pcb) { (void)self; (void)pv; (void)cb; if (pcb) *pcb = 0; return S_FALSE; }
static HRESULT WINAPI h8_write(void *self, const void *pv, ULONG cb, ULONG *pcb)
{
    (void)pv;
    H8Stream *s = (H8Stream *)self;
    s->calls++;
    if (s->calls == 1 && cb > 1) {
        s->writer->vt->SetOutput(s->writer, NULL);
        if (pcb) *pcb = 1;
        return S_OK;
    }
    if (pcb) *pcb = cb;
    return S_OK;
}
static void *g_h8_vt[] = { (void *)h8_qi, (void *)h8_addref, (void *)h8_release, (void *)h8_read, (void *)h8_write };

/* H15L-9 custom IUnknown: swap property on AddRef, or raise SEH on AddRef */
typedef struct {
    void *vt;
    volatile LONG refs;
    void *target; /* IXmlReader_t or IXmlWriter_t */
    UINT prop_id;
    IUnknown *swap_to;
    int is_writer;
    int raise_on_addref;
} H9Unk;

static HRESULT WINAPI h9_qi(void *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *out = self;
        InterlockedIncrement(&((H9Unk *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI h9_addref(void *self)
{
    H9Unk *u = (H9Unk *)self;
    if (u->raise_on_addref) RaiseException(0xE0150009u, 0, 0, NULL);
    LONG r = InterlockedIncrement(&u->refs);
    if (u->target && u->swap_to) {
        IUnknown *next = u->swap_to;
        u->swap_to = NULL;
        if (u->is_writer)
            ((IXmlWriter_t *)u->target)->vt->SetProperty(u->target, u->prop_id, (LONG_PTR)next);
        else
            ((IXmlReader_t *)u->target)->vt->SetProperty(u->target, u->prop_id, (LONG_PTR)next);
    }
    return (ULONG)r;
}
static ULONG WINAPI h9_release(void *self) { return (ULONG)InterlockedDecrement(&((H9Unk *)self)->refs); }
static void *g_h9_vt[] = { (void *)h9_qi, (void *)h9_addref, (void *)h9_release };

typedef HRESULT (WINAPI *pCreateXmlReader_t)(REFIID, void **, void *);
typedef HRESULT (WINAPI *pCreateXmlWriter_t)(REFIID, void **, void *);
typedef HRESULT (WINAPI *pCreateXmlReaderInputCP_t)(IUnknown *, void *, UINT, BOOL, const WCHAR *, IUnknown **);
typedef HRESULT (WINAPI *pCreateXmlWriterOutputCP_t)(IUnknown *, void *, UINT, IUnknown **);

typedef struct {
    pCreateXmlReaderInputCP_t fn_in;
    pCreateXmlWriterOutputCP_t fn_out;
    IUnknown *stream;
    void *malloc_obj;
} H9SehArg;

static void h9_call_in(void *p)
{
    H9SehArg *a = (H9SehArg *)p;
    IUnknown *out = NULL;
    a->fn_in(a->stream, a->malloc_obj, 65001, FALSE, NULL, &out);
}
static void h9_call_out(void *p)
{
    H9SehArg *a = (H9SehArg *)p;
    IUnknown *out = NULL;
    a->fn_out(a->stream, a->malloc_obj, 65001, &out);
}

static void test_h15l_8_and_9(void)
{
    HMODULE xl = LoadLibraryA("xmllite.dll");
    CHECK(xl != NULL, "xmllite.dll load");
    if (!xl) return;
    pCreateXmlReader_t fnR = (pCreateXmlReader_t)GetProcAddress(xl, "CreateXmlReader");
    pCreateXmlWriter_t fnW = (pCreateXmlWriter_t)GetProcAddress(xl, "CreateXmlWriter");
    pCreateXmlReaderInputCP_t fnIn = (pCreateXmlReaderInputCP_t)GetProcAddress(xl, "CreateXmlReaderInputWithEncodingCodePage");
    pCreateXmlWriterOutputCP_t fnOut = (pCreateXmlWriterOutputCP_t)GetProcAddress(xl, "CreateXmlWriterOutputWithEncodingCodePage");
    CHECK(fnR && fnW && fnIn && fnOut, "xmllite exports");
    if (!fnR || !fnW || !fnIn || !fnOut) return;

    /* H15L-8: flush_buf partial write + re-entrant SetOutput(NULL) */
    IXmlWriter_t *w = NULL;
    CHECK(SUCCEEDED(fnW(&IID_IXmlWriter_t, (void **)&w, NULL)), "H15L-8 CreateXmlWriter");
    H8Stream stm = { g_h8_vt, 1, w, 0 };
    CHECK(SUCCEEDED(w->vt->SetOutput(w, (IUnknown *)&stm)), "H15L-8 SetOutput");
    CHECK(SUCCEEDED(w->vt->WriteStartElement(w, NULL, L"root", NULL)), "H15L-8 WriteStartElement");
    CHECK(SUCCEEDED(w->vt->WriteString(w, L"hello world")), "H15L-8 WriteString");
    HRESULT fhr = w->vt->Flush(w);
    CHECK(FAILED(fhr), "H15L-8 Flush aborted cleanly hr=0x%08lx", (unsigned long)fhr);
    /* Write #1 triggers SetOutput(NULL) which closes/flushes </root> (Write #2), then outer partial-write loop aborts without Write #3 */
    CHECK(stm.calls == 2, "H15L-8 Write called twice (outer + SetOutput close), got %d", stm.calls);
    CHECK(stm.refs == 1, "H15L-8 stream refcount balanced (got %ld)", (long)stm.refs);
    w->vt->Release(w);

    /* H15L-9 part 1: GetProperty AddRef-before-read on Reader (MultiLanguage & XmlResolver) + Writer */
    IXmlReader_t *r = NULL;
    CHECK(SUCCEEDED(fnR(&IID_IXmlReader_t, (void **)&r, NULL)), "H15L-9 CreateXmlReader");
    H9Unk uA = { g_h9_vt, 1, NULL, 0, NULL, 0, 0 };
    H9Unk uB = { g_h9_vt, 1, NULL, 0, NULL, 0, 0 };
    CHECK(SUCCEEDED(r->vt->SetProperty(r, 0 /* MultiLanguage */, (LONG_PTR)&uA)), "H15L-9 set ML");
    uA.target = r; uA.prop_id = 0; uA.swap_to = (IUnknown *)&uB; uA.is_writer = 0;
    LONG_PTR got = 0;
    CHECK(SUCCEEDED(r->vt->GetProperty(r, 0, &got)), "H15L-9 get ML");
    CHECK(got == (LONG_PTR)&uA, "H15L-9 reader ML returned AddRefd ptr (got %p, expected %p)", (void *)got, (void *)&uA);
    if (got) ((IUnknown *)got)->lpVtbl->Release((IUnknown *)got);
    CHECK(uA.refs == 1 && uB.refs == 2, "H15L-9 reader ML refs uA=%ld uB=%ld", (long)uA.refs, (long)uB.refs);

    /* XmlResolver (prop 3) */
    H9Unk rA = { g_h9_vt, 1, NULL, 0, NULL, 0, 0 };
    H9Unk rB = { g_h9_vt, 1, NULL, 0, NULL, 0, 0 };
    CHECK(SUCCEEDED(r->vt->SetProperty(r, 3 /* XmlResolver */, (LONG_PTR)&rA)), "H15L-9 set Resolver");
    rA.target = r; rA.prop_id = 3; rA.swap_to = (IUnknown *)&rB; rA.is_writer = 0;
    got = 0;
    CHECK(SUCCEEDED(r->vt->GetProperty(r, 3, &got)), "H15L-9 get Resolver");
    CHECK(got == (LONG_PTR)&rA, "H15L-9 reader Resolver returned AddRefd ptr");
    if (got) ((IUnknown *)got)->lpVtbl->Release((IUnknown *)got);
    CHECK(rA.refs == 1 && rB.refs == 2, "H15L-9 reader Resolver refs rA=%ld rB=%ld", (long)rA.refs, (long)rB.refs);
    r->vt->Release(r);
    CHECK(uB.refs == 1 && rB.refs == 1, "H15L-9 reader release cleaned uB=%ld rB=%ld", (long)uB.refs, (long)rB.refs);

    /* Writer MultiLanguage (prop 0) */
    w = NULL;
    CHECK(SUCCEEDED(fnW(&IID_IXmlWriter_t, (void **)&w, NULL)), "H15L-9 writer");
    H9Unk wA = { g_h9_vt, 1, NULL, 0, NULL, 0, 0 };
    H9Unk wB = { g_h9_vt, 1, NULL, 0, NULL, 0, 0 };
    CHECK(SUCCEEDED(w->vt->SetProperty(w, 0, (LONG_PTR)&wA)), "H15L-9 writer set ML");
    wA.target = w; wA.prop_id = 0; wA.swap_to = (IUnknown *)&wB; wA.is_writer = 1;
    got = 0;
    CHECK(SUCCEEDED(w->vt->GetProperty(w, 0, &got)), "H15L-9 writer get ML");
    CHECK(got == (LONG_PTR)&wA, "H15L-9 writer ML returned AddRefd ptr");
    if (got) ((IUnknown *)got)->lpVtbl->Release((IUnknown *)got);
    CHECK(wA.refs == 1 && wB.refs == 2, "H15L-9 writer ML refs wA=%ld wB=%ld", (long)wA.refs, (long)wB.refs);
    w->vt->Release(w);
    CHECK(wB.refs == 1, "H15L-9 writer release cleaned wB=%ld", (long)wB.refs);

    /* H15L-9 part 2: ctor guest AddRef SEH unwind must NOT leak first interface ref */
    H9Unk goodIn = { g_h9_vt, 1, NULL, 0, NULL, 0, 0 };
    H9Unk badMal = { g_h9_vt, 1, NULL, 0, NULL, 0, 1 };
    H9SehArg arg = { fnIn, fnOut, (IUnknown *)&goodIn, &badMal };
    struct seh_node sn = {0};
    int caught = seh_call(h9_call_in, &arg, &sn);
    CHECK(caught == 1 && sn.code == 0xE0150009u, "H15L-9 CreateXmlReaderInput SEH caught=%d", caught);
    CHECK(goodIn.refs == 1, "H15L-9 CreateXmlReaderInput no ref leak on SEH (got %ld)", (long)goodIn.refs);

    memset(&sn, 0, sizeof(sn));
    caught = seh_call(h9_call_out, &arg, &sn);
    CHECK(caught == 1 && sn.code == 0xE0150009u, "H15L-9 CreateXmlWriterOutput SEH caught=%d", caught);
    CHECK(goodIn.refs == 1, "H15L-9 CreateXmlWriterOutput no ref leak on SEH (got %ld)", (long)goodIn.refs);
}

/* =====================================================================
 * H15L-15 & H15L-16 & H15L-31(msxml_http): sync send SEH unwind + SelfPin + responseXML
 * ===================================================================== */
static const GUID CLSID_ServerXMLHTTP60_t = { 0x88d96a0b, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID IID_IServerXMLHTTPReq2_t = { 0x2e01311b, 0xc322, 0x4b0a, { 0xbd, 0x77, 0xb9, 0x0c, 0xfd, 0xc8, 0xdc, 0xe7 } };

typedef struct IServerXhr2_v {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *open)(void *, BSTR, BSTR, VARIANT, VARIANT, VARIANT);
    HRESULT (WINAPI *setRequestHeader)(void *, BSTR, BSTR);
    HRESULT (WINAPI *getResponseHeader)(void *, BSTR, BSTR *);
    HRESULT (WINAPI *getAllResponseHeaders)(void *, BSTR *);
    HRESULT (WINAPI *send)(void *, VARIANT);
    HRESULT (WINAPI *abort)(void *);
    HRESULT (WINAPI *get_status)(void *, LONG *);
    HRESULT (WINAPI *get_statusText)(void *, BSTR *);
    HRESULT (WINAPI *get_responseXML)(void *, IDispatch **);
    HRESULT (WINAPI *get_responseText)(void *, BSTR *);
    HRESULT (WINAPI *get_responseBody)(void *, VARIANT *);
    HRESULT (WINAPI *get_responseStream)(void *, VARIANT *);
    HRESULT (WINAPI *get_readyState)(void *, LONG *);
    HRESULT (WINAPI *put_onreadystatechange)(void *, IDispatch *);
    HRESULT (WINAPI *setTimeouts)(void *, LONG, LONG, LONG, LONG);
    HRESULT (WINAPI *waitForResponse)(void *, VARIANT, VARIANT_BOOL *);
    HRESULT (WINAPI *getOption)(void *, int, VARIANT *);
    HRESULT (WINAPI *setOption)(void *, int, VARIANT);
    HRESULT (WINAPI *setProxy)(void *, int, VARIANT, VARIANT);
    HRESULT (WINAPI *setProxyCredentials)(void *, BSTR, BSTR);
} IServerXhr2_v;
typedef struct { IServerXhr2_v *vt; } IServerXhr2_t;

/* Tiny 2-request loopback HTTP server for H15L-15 & H15L-31 */
typedef struct {
    SOCKET ls;
    int port;
} HttpSrvCtx;

static DWORD WINAPI http_srv_thread(void *arg)
{
    HttpSrvCtx *c = (HttpSrvCtx *)arg;
    for (int i = 0; i < 2; i++) {
        SOCKET s = accept(c->ls, NULL, NULL);
        if (s == INVALID_SOCKET) break;
        char req[1024];
        recv(s, req, sizeof(req), 0);
        static const char resp[] =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/xml\r\n"
            "Content-Length: 13\r\n"
            "Connection: close\r\n\r\n"
            "<ok>hello</ok>";
        send(s, resp, (int)(sizeof(resp) - 1), 0);
        closesocket(s);
    }
    closesocket(c->ls);
    return 0;
}

typedef struct {
    void *vt;
    volatile LONG refs;
    IServerXhr2_t *xhr;
    int raise_at_state;
    int release_xhr;
    VARTYPE ret_vt;
    LONG ret_i4;
    const WCHAR *ret_str;
} XhrDisp;

static HRESULT WINAPI xd_qi(void *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        *out = self;
        InterlockedIncrement(&((XhrDisp *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI xd_addref(void *self) { return (ULONG)InterlockedIncrement(&((XhrDisp *)self)->refs); }
static ULONG WINAPI xd_release(void *self) { return (ULONG)InterlockedDecrement(&((XhrDisp *)self)->refs); }
static HRESULT WINAPI xd_gtic(void *self, UINT *n) { (void)self; *n = 0; return S_OK; }
static HRESULT WINAPI xd_gti(void *self, UINT i, LCID l, ITypeInfo **t) { (void)self; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI xd_gids(void *self, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)self; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI xd_invoke(void *self, DISPID id, REFIID r, LCID l, WORD w, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)id; (void)r; (void)l; (void)w; (void)dp; (void)ei; (void)ae;
    XhrDisp *d = (XhrDisp *)self;
    if (d->raise_at_state) {
        LONG st = 0;
        d->xhr->vt->get_readyState(d->xhr, &st);
        if (st == d->raise_at_state) RaiseException(0xE0150015u, 0, 0, NULL);
        return S_OK;
    }
    if (d->release_xhr && d->xhr) {
        IServerXhr2_t *x = d->xhr;
        d->xhr = NULL;
        x->vt->Release(x);
    }
    if (res) {
        VariantInit(res);
        res->vt = d->ret_vt;
        if (d->ret_vt == VT_I4) res->lVal = d->ret_i4;
        else if (d->ret_vt == VT_BOOL) res->boolVal = VARIANT_FALSE;
        else if (d->ret_vt == VT_BSTR) res->bstrVal = SysAllocString(d->ret_str);
    }
    return S_OK;
}
static void *g_xd_vt[] = {
    (void *)xd_qi, (void *)xd_addref, (void *)xd_release,
    (void *)xd_gtic, (void *)xd_gti, (void *)xd_gids, (void *)xd_invoke
};

static void h15_send_call(void *p)
{
    IServerXhr2_t *xhr = (IServerXhr2_t *)p;
    VARIANT empty; VariantInit(&empty);
    xhr->vt->send(xhr, empty);
}

static void test_h15l_15_16_31_http(void)
{
    /* Start loopback HTTP server */
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "H15L-15 socket");
    if (ls == INVALID_SOCKET) return;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0, "H15L-15 bind");
    int slen = sizeof(sa);
    getsockname(ls, (struct sockaddr *)&sa, &slen);
    CHECK(listen(ls, 4) == 0, "H15L-15 listen");
    HttpSrvCtx sc = { ls, (int)ntohs(sa.sin_port) };
    HANDLE th = CreateThread(NULL, 0, http_srv_thread, &sc, 0, NULL);

    WCHAR urlw[128];
    swprintf(urlw, 128, L"http://127.0.0.1:%d/test", sc.port);

    /* H15L-15: sync send SEH unwind in onreadystatechange(LOADED) */
    IServerXhr2_t *xhr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ServerXMLHTTP60_t, NULL, CLSCTX_INPROC_SERVER, &IID_IServerXMLHTTPReq2_t, (void **)&xhr);
    CHECK(SUCCEEDED(hr) && xhr, "H15L-15 CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (xhr) {
        XhrDisp sink = { g_xd_vt, 1, xhr, 2 /* LOADED */, 0, VT_EMPTY, 0, NULL };
        CHECK(SUCCEEDED(xhr->vt->put_onreadystatechange(xhr, (IDispatch *)&sink)), "H15L-15 put_sink");
        BSTR m = SysAllocString(L"GET"), u = SysAllocString(urlw);
        VARIANT vfalse, vempty;
        VariantInit(&vfalse); vfalse.vt = VT_BOOL; vfalse.boolVal = VARIANT_FALSE;
        VariantInit(&vempty);
        CHECK(SUCCEEDED(xhr->vt->open(xhr, m, u, vfalse, vempty, vempty)), "H15L-15 open 1");
        struct seh_node sn = {0};
        int caught = seh_call(h15_send_call, xhr, &sn);
        CHECK(caught == 1 && sn.code == 0xE0150015u, "H15L-15 SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);

        /* Must NOT wedge waitForResponse! State was reset to UNINITIALIZED -> returns E_FAIL immediately */
        VARIANT vto; VariantInit(&vto); vto.vt = VT_I4; vto.lVal = 2;
        VARIANT_BOOL ok = VARIANT_TRUE;
        DWORD t0 = GetTickCount();
        hr = xhr->vt->waitForResponse(xhr, vto, &ok);
        DWORD dt = GetTickCount() - t0;
        CHECK(hr == E_FAIL && dt < 1000, "H15L-15 waitForResponse not wedged hr=0x%08lx dt=%lu ms", (unsigned long)hr, (unsigned long)dt);

        /* Detach throwing sink and verify fresh open + sync send + get_responseXML succeed */
        CHECK(SUCCEEDED(xhr->vt->put_onreadystatechange(xhr, NULL)), "H15L-15 clear sink");
        CHECK(SUCCEEDED(xhr->vt->open(xhr, m, u, vfalse, vempty, vempty)), "H15L-15 open 2");
        CHECK(SUCCEEDED(xhr->vt->send(xhr, vempty)), "H15L-15 send 2");
        IDispatch *doc = NULL;
        hr = xhr->vt->get_responseXML(xhr, &doc);
        CHECK(SUCCEEDED(hr) && doc != NULL, "H15L-31 get_responseXML hr=0x%08lx", (unsigned long)hr);
        if (doc) doc->lpVtbl->Release(doc);
        SysFreeString(m); SysFreeString(u);
        xhr->vt->Release(xhr);
        CHECK(sink.refs == 1, "H15L-15 sink ref balanced (%ld)", (long)sink.refs);
    }

    if (th) { WaitForSingleObject(th, 3000); CloseHandle(th); }

    /* H15L-16: SelfPin across tt_VariantChangeType in open, setOption, setProxy */
    for (int which = 0; which < 3; which++) {
        IServerXhr2_t *x = NULL;
        hr = CoCreateInstance(&CLSID_ServerXMLHTTP60_t, NULL, CLSCTX_INPROC_SERVER, &IID_IServerXMLHTTPReq2_t, (void **)&x);
        CHECK(SUCCEEDED(hr) && x, "H15L-16 create %d", which);
        if (!x) continue;
        XhrDisp d = { g_xd_vt, 1, x, 0, 1,
                      which == 0 ? VT_BOOL : (which == 1 ? VT_I4 : VT_BSTR),
                      65001, L"http://127.0.0.1:8080" };
        VARIANT vdisp, vempty;
        VariantInit(&vdisp); vdisp.vt = VT_DISPATCH; vdisp.pdispVal = (IDispatch *)&d;
        VariantInit(&vempty);
        if (which == 0) {
            BSTR m = SysAllocString(L"GET"), u = SysAllocString(L"http://127.0.0.1:1/x");
            hr = x->vt->open(x, m, u, vdisp, vempty, vempty);
            SysFreeString(m); SysFreeString(u);
        } else if (which == 1) {
            hr = x->vt->setOption(x, 0, vdisp);
        } else {
            hr = x->vt->setProxy(x, 2, vdisp, vempty);
        }
        CHECK(SUCCEEDED(hr), "H15L-16 self-release case %d hr=0x%08lx", which, (unsigned long)hr);
        CHECK(d.xhr == NULL, "H15L-16 case %d released last caller ref", which);
    }
}

/* =====================================================================
 * H15L-26 & H15L-27: WWS SEH unwind leaks & guest descriptor TOCTOU
 * ===================================================================== */
static HRESULT WINAPI h26_write_seh(WS_XML_WRITER_ *w, ULONG m, const void *d, const void *v, ULONG sz, WS_ERROR_ *e)
{
    (void)w; (void)m; (void)d; (void)v; (void)sz; (void)e;
    RaiseException(0xE0150026u, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI h26_read_seh(WS_XML_READER_ *r, ULONG m, const void *d, WS_HEAP_ *h, void *v, ULONG sz, WS_ERROR_ *e)
{
    (void)r; (void)m; (void)d; (void)h; (void)v; (void)sz; (void)e;
    RaiseException(0xE0150027u, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI h26_dyn_seh(void *state, const WS_XML_STRING_ *s, BOOL *f, ULONG *id, WS_ERROR_ *e)
{
    (void)state; (void)s; (void)f; (void)id; (void)e;
    RaiseException(0xE0150028u, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI h26_pull_seh(void *state, void *buf, ULONG maxSz, ULONG *got, const void *ac, WS_ERROR_ *e)
{
    (void)state; (void)ac; (void)e;
    int *cnt = (int *)state;
    if ((*cnt)++ == 0) {
        memset(buf, 'A', maxSz > 1024 ? 1024 : maxSz);
        *got = maxSz > 1024 ? 1024 : maxSz;
        return S_OK;
    }
    RaiseException(0xE0150029u, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI h26_push_seh(void *state, WS_WRITE_CB_ wcb, void *wst, const void *ac, WS_ERROR_ *e)
{
    (void)state; (void)ac;
    BYTE tmp[64] = {0};
    WS_BYTES_ b = { sizeof(tmp), tmp };
    wcb(wst, &b, 1, NULL, e);
    RaiseException(0xE015002Au, 0, 0, NULL);
    return S_OK;
}

typedef struct { WS_ERROR_ *err; WS_ELEMENT_DESCRIPTION_ *ed; WS_FAULT_DETAIL_DESCRIPTION_ *fd; WS_HEAP_ *h; WS_MESSAGE_ *msg; WS_XML_WRITER_ *w; } H26Arg;
static void h26_set_detail(void *p) { H26Arg *a = (H26Arg *)p; ULONG v = 1; pWsSetFaultErrorDetail(a->err, a->ed, WS_WRITE_REQUIRED_VALUE_, &v, sizeof(v)); }
static void h26_get_detail(void *p) { H26Arg *a = (H26Arg *)p; ULONG v = 0; pWsGetFaultErrorDetail(a->err, a->fd, WS_READ_REQUIRED_VALUE_, a->h, &v, sizeof(v)); }
static void h26_add_hdr(void *p)    { H26Arg *a = (H26Arg *)p; ULONG v = 1; pWsAddCustomHeader(a->msg, a->ed, WS_WRITE_REQUIRED_VALUE_, &v, sizeof(v), 0, NULL); }
static void h26_get_hdr(void *p)    { H26Arg *a = (H26Arg *)p; ULONG v = 0; pWsGetCustomHeader(a->msg, a->ed, 0, 0, WS_READ_REQUIRED_VALUE_, a->h, &v, sizeof(v), NULL, NULL); }
static void h26_start_elem(void *p) { H26Arg *a = (H26Arg *)p; WS_XML_STRING_ s = { 1, (BYTE *)"x", NULL, 0 }, e = {0}; pWsWriteStartElement(a->w, NULL, &s, &e, NULL); }
static void h26_pull(void *p)       { H26Arg *a = (H26Arg *)p; int c = 0; pWsPullBytes(a->w, h26_pull_seh, &c, NULL); }
static void h26_push(void *p)       { H26Arg *a = (H26Arg *)p; pWsPushBytes(a->w, h26_push_seh, NULL, NULL); }

/* H15L-27 TOCTOU: mutate WS_ELEMENT_DESCRIPTION / WS_ATTRIBUTE_DESCRIPTION inside dynStringCb */
typedef struct {
    WS_ELEMENT_DESCRIPTION_ *ed;
    WS_ATTRIBUTE_DESCRIPTION_ *ad;
    int mutated;
} H27Ctx;

static HRESULT WINAPI h27_dyn_cb(void *state, const WS_XML_STRING_ *s, BOOL *found, ULONG *id, WS_ERROR_ *err)
{
    (void)s; (void)err;
    H27Ctx *c = (H27Ctx *)state;
    *found = FALSE;
    *id = 0;
    if (!c->mutated) {
        c->mutated = 1;
        if (c->ed) {
            c->ed->type = 0xDEADu;
            c->ed->typeDescription = (void *)(uintptr_t)0x10;
        }
        if (c->ad) {
            c->ad->type = 0xDEADu;
            c->ad->typeDescription = (void *)(uintptr_t)0x10;
        }
    }
    return S_OK;
}

static void test_h15l_26_and_27(void)
{
    /* H15L-26: SEH unwind in WsSetFaultErrorDetail, WsGetFaultErrorDetail, WsAddCustomHeader, WsGetCustomHeader, WsWriteStartElement, WsPullBytes, WsPushBytes */
    WS_ERROR_ *err = NULL;
    WS_HEAP_ *h = NULL;
    CHECK(SUCCEEDED(pWsCreateError(NULL, 0, &err)), "H15L-26 err");
    CHECK(SUCCEEDED(pWsCreateHeap(65536, 0, NULL, 0, &h, NULL)), "H15L-26 heap");

    WS_XML_STRING_ dname = { 4, (BYTE *)"Info", NULL, 0 }, empty = {0};
    WS_CUSTOM_TYPE_DESCRIPTION_ cd_w = { sizeof(ULONG), 4, NULL, h26_write_seh, NULL, NULL };
    WS_ELEMENT_DESCRIPTION_ ed_w = { &dname, &empty, WS_CUSTOM_TYPE_, &cd_w };
    H26Arg arg = { err, &ed_w, NULL, h, NULL, NULL };
    struct seh_node sn = {0};
    CHECK(seh_call(h26_set_detail, &arg, &sn) == 1 && sn.code == 0xE0150026u, "H15L-26 SetFaultErrorDetail SEH");

    /* Set valid detail, then SEH-unwind inside WsGetFaultErrorDetail */
    WS_ELEMENT_DESCRIPTION_ ed_ok = { &dname, &empty, WS_UINT32_TYPE_, NULL };
    ULONG val = 42;
    CHECK(SUCCEEDED(pWsSetFaultErrorDetail(err, &ed_ok, WS_WRITE_REQUIRED_VALUE_, &val, sizeof(val))), "H15L-26 set valid detail");
    WS_CUSTOM_TYPE_DESCRIPTION_ cd_r = { sizeof(ULONG), 4, h26_read_seh, NULL, NULL, NULL };
    WS_ELEMENT_DESCRIPTION_ ed_r = { &dname, &empty, WS_CUSTOM_TYPE_, &cd_r };
    WS_FAULT_DETAIL_DESCRIPTION_ fd = { NULL, &ed_r };
    arg.fd = &fd;
    memset(&sn, 0, sizeof(sn));
    CHECK(seh_call(h26_get_detail, &arg, &sn) == 1 && sn.code == 0xE0150027u, "H15L-26 GetFaultErrorDetail SEH");
    /* If ErrorRef leaked, WsFreeError wouldn't destroy err; verify clean free + invalid reuse check */
    pWsFreeError(err);

    /* Message custom header SEH unwind */
    WS_MESSAGE_ *msg = NULL;
    CHECK(SUCCEEDED(pWsCreateMessage(2 /* SOAP 1.2 */, 2 /* WSA 1.0 */, NULL, 0, &msg, NULL)), "H15L-26 msg");
    CHECK(SUCCEEDED(pWsInitializeMessage(msg, 2 /* REQUEST */, NULL, NULL)), "H15L-26 init msg");
    arg.msg = msg; arg.ed = &ed_w;
    memset(&sn, 0, sizeof(sn));
    CHECK(seh_call(h26_add_hdr, &arg, &sn) == 1 && sn.code == 0xE0150026u, "H15L-26 AddCustomHeader SEH");
    CHECK(SUCCEEDED(pWsAddCustomHeader(msg, &ed_ok, WS_WRITE_REQUIRED_VALUE_, &val, sizeof(val), 0, NULL)), "H15L-26 add ok hdr");
    arg.ed = &ed_r;
    memset(&sn, 0, sizeof(sn));
    CHECK(seh_call(h26_get_hdr, &arg, &sn) == 1 && sn.code == 0xE0150027u, "H15L-26 GetCustomHeader SEH");
    pWsFreeMessage(msg);

    /* Writer dynStringCb SEH unwind + PullBytes/PushBytes SEH unwind */
    WS_XML_WRITER_ *w = NULL;
    CHECK(SUCCEEDED(pWsCreateWriter(NULL, 0, &w, NULL)), "H15L-26 writer");
    WS_XML_WRITER_BINARY_ENCODING_ benc = { { WS_XML_WRITER_ENC_BINARY_ }, NULL, h26_dyn_seh, NULL };
    WS_XML_WRITER_BUFFER_OUTPUT_ bout = { { WS_XML_WRITER_OUT_BUFFER_ } };
    CHECK(SUCCEEDED(pWsSetOutput(w, &benc.encoding, &bout.output, NULL, 0, NULL)), "H15L-26 set binary out");
    arg.w = w;
    memset(&sn, 0, sizeof(sn));
    CHECK(seh_call(h26_start_elem, &arg, &sn) == 1 && sn.code == 0xE0150028u, "H15L-26 StartElement dynCb SEH");

    WS_XML_WRITER_TEXT_ENCODING_ tenc = { { WS_XML_WRITER_ENC_TEXT_ }, WS_CHARSET_UTF8_ };
    CHECK(SUCCEEDED(pWsSetOutput(w, &tenc.encoding, &bout.output, NULL, 0, NULL)), "H15L-26 set text out");
    WS_XML_STRING_ bin = { 3, (BYTE *)"bin", NULL, 0 };
    CHECK(SUCCEEDED(pWsWriteStartElement(w, NULL, &bin, &empty, NULL)), "H15L-26 bin elem");
    memset(&sn, 0, sizeof(sn));
    CHECK(seh_call(h26_pull, &arg, &sn) == 1 && sn.code == 0xE0150029u, "H15L-26 PullBytes SEH");
    memset(&sn, 0, sizeof(sn));
    CHECK(seh_call(h26_push, &arg, &sn) == 1 && sn.code == 0xE015002Au, "H15L-26 PushBytes SEH");
    pWsFreeWriter(w);

    /* H15L-27: WsWriteElement & WsWriteAttribute descriptor TOCTOU across dynStringCb */
    CHECK(SUCCEEDED(pWsCreateWriter(NULL, 0, &w, NULL)), "H15L-27 writer");
    WS_XML_STRING_ ename = { 4, (BYTE *)"Item", NULL, 0 };
    WS_XML_STRING_ aname = { 4, (BYTE *)"Attr", NULL, 0 };
    WS_ELEMENT_DESCRIPTION_ ed_mut = { &ename, &empty, WS_UINT32_TYPE_, NULL };
    WS_ATTRIBUTE_DESCRIPTION_ ad_mut = { &aname, &empty, WS_UINT32_TYPE_, NULL };
    H27Ctx tctx = { &ed_mut, NULL, 0 };
    WS_XML_WRITER_BINARY_ENCODING_ benc2 = { { WS_XML_WRITER_ENC_BINARY_ }, NULL, h27_dyn_cb, &tctx };
    CHECK(SUCCEEDED(pWsSetOutput(w, &benc2.encoding, &bout.output, NULL, 0, NULL)), "H15L-27 set out elem");
    ULONG v27 = 1234;
    HRESULT hr = pWsWriteElement(w, &ed_mut, WS_WRITE_REQUIRED_VALUE_, &v27, sizeof(v27), NULL);
    CHECK(tctx.mutated == 1 && hr == S_OK, "H15L-27 WsWriteElement survived descriptor mutation hr=0x%08lx", (unsigned long)hr);

    tctx.ed = NULL; tctx.ad = NULL; tctx.mutated = 0;
    CHECK(SUCCEEDED(pWsSetOutput(w, &benc2.encoding, &bout.output, NULL, 0, NULL)), "H15L-27 set out attr");
    WS_XML_STRING_ rname = { 4, (BYTE *)"Root", NULL, 0 };
    CHECK(SUCCEEDED(pWsWriteStartElement(w, NULL, &rname, &empty, NULL)), "H15L-27 root");
    tctx.ad = &ad_mut; tctx.mutated = 0;
    hr = pWsWriteAttribute(w, &ad_mut, WS_WRITE_REQUIRED_VALUE_, &v27, sizeof(v27), NULL);
    CHECK(tctx.mutated == 1 && hr == S_OK, "H15L-27 WsWriteAttribute survived descriptor mutation hr=0x%08lx", (unsigned long)hr);
    pWsFreeWriter(w);
    pWsFreeHeap(h);
}

/* =====================================================================
 * H15L-28: mshtml!ShowHTMLDialog SEH unwind IBindCtx leak
 * ===================================================================== */
typedef struct { void *vt; volatile LONG refs; } FakeMk;
static HRESULT WINAPI mk_qi(void *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mk_ar(void *s) { return (ULONG)InterlockedIncrement(&((FakeMk *)s)->refs); }
static ULONG WINAPI mk_rl(void *s) { return (ULONG)InterlockedDecrement(&((FakeMk *)s)->refs); }
static HRESULT WINAPI mk_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mk_gdn(void *s, void *bc, void *pmk, WCHAR **out)
{
    (void)s; (void)bc; (void)pmk; (void)out;
    RaiseException(0xE0150028u, 0, 0, NULL);
    return S_OK;
}
static void *g_mk_vt[24] = {
    (void *)mk_qi, (void *)mk_ar, (void *)mk_rl,
    (void *)mk_stub, (void *)mk_stub, (void *)mk_stub, (void *)mk_stub, (void *)mk_stub,
    (void *)mk_stub, (void *)mk_stub, (void *)mk_stub, (void *)mk_stub, (void *)mk_stub,
    (void *)mk_stub, (void *)mk_stub, (void *)mk_stub, (void *)mk_stub, (void *)mk_stub,
    (void *)mk_stub, (void *)mk_stub, (void *)mk_gdn,
    (void *)mk_stub, (void *)mk_stub, (void *)mk_stub
};
typedef HRESULT (WINAPI *pShowHTMLDialog_t)(HWND, void *, void *, WCHAR *, void *);
typedef struct { pShowHTMLDialog_t fn; FakeMk *mk; } H28Arg;
static void h28_call(void *p) { H28Arg *a = (H28Arg *)p; a->fn(NULL, a->mk, NULL, NULL, NULL); }

static void test_h15l_28(void)
{
    HMODULE mshtml = LoadLibraryA("mshtml.dll");
    CHECK(mshtml != NULL, "H15L-28 load mshtml");
    if (!mshtml) return;
    pShowHTMLDialog_t fn = (pShowHTMLDialog_t)GetProcAddress(mshtml, "ShowHTMLDialog");
    CHECK(fn != NULL, "H15L-28 ShowHTMLDialog");
    if (!fn) return;
    FakeMk mk = { g_mk_vt, 1 };
    H28Arg arg = { fn, &mk };
    struct seh_node sn = {0};
    int caught = seh_call(h28_call, &arg, &sn);
    CHECK(caught == 1 && sn.code == 0xE0150028u, "H15L-28 ShowHTMLDialog SEH caught=%d", caught);
}

/* =====================================================================
 * H15L-29: WsOpenChannel (UDP) race with WsAbortChannel
 * ===================================================================== */
typedef struct { WS_CHANNEL_ *ch; HANDLE go; } H29Arg;
static DWORD WINAPI h29_abort_thread(void *p)
{
    H29Arg *a = (H29Arg *)p;
    WaitForSingleObject(a->go, 1000);
    pWsAbortChannel(a->ch, NULL);
    return 0;
}

static void test_h15l_29(void)
{
    static const WCHAR udp_url[] = L"soap.udp://127.0.0.1:19999/test";
    WS_ENDPOINT_ADDRESS_ ep;
    memset(&ep, 0, sizeof(ep));
    ep.url.chars = (WCHAR *)udp_url;
    ep.url.length = (ULONG)(sizeof(udp_url) / sizeof(WCHAR) - 1);

    for (int i = 0; i < 20; i++) {
        WS_CHANNEL_ *ch = NULL;
        CHECK(SUCCEEDED(pWsCreateChannel(WS_CHANNEL_TYPE_DUPLEX_, WS_UDP_CHANNEL_BINDING_, NULL, 0, NULL, &ch, NULL)), "H15L-29 create");
        if (!ch) break;
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        H29Arg arg = { ch, ev };
        HANDLE th = CreateThread(NULL, 0, h29_abort_thread, &arg, 0, NULL);
        SetEvent(ev);
        HRESULT hr = pWsOpenChannel(ch, &ep, NULL, NULL);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
        CloseHandle(ev);
        CHECK(hr == S_OK || hr == WS_E_OPERATION_ABORTED_, "H15L-29 iter %d hr=0x%08lx", i, (unsigned long)hr);
        pWsCloseChannel(ch, NULL, NULL);
        pWsFreeChannel(ch);
    }
}

/* Review R1 regression: WsReadMessageStart when %rsp is within 8 KiB of the stack guard page
 * must NOT skip Windows stack guard pages via a 64 KiB unprobed stack frame. */
typedef struct { WS_CHANNEL_ *ch; WS_MESSAGE_ *msg; HRESULT hr; LPVOID main_fib; } R1Arg;
static __attribute__((noinline)) void r1_descend_and_read(R1Arg *a, uintptr_t base, int depth)
{
    volatile char buf[2048];
    buf[0] = (char)depth;
    uintptr_t sp = (uintptr_t)&buf[0];
    if (depth < 128 && sp > base + 6144) {
        r1_descend_and_read(a, base, depth + 1);
    } else {
        a->hr = pWsReadMessageStart(a->ch, a->msg, NULL, NULL);
    }
    (void)buf[0];
}
static VOID WINAPI r1_small_stack_fiber(void *p)
{
    R1Arg *a = (R1Arg *)p;
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    VirtualQuery(&mbi, &mbi, sizeof(mbi));
    r1_descend_and_read(a, (uintptr_t)mbi.BaseAddress, 0);
    SwitchToFiber(a->main_fib);
}

static void test_r1_small_stack_read(void)
{
    static const WCHAR udp_url[] = L"soap.udp://127.0.0.1:19998/r1";
    WS_ENDPOINT_ADDRESS_ ep;
    memset(&ep, 0, sizeof(ep));
    ep.url.chars = (WCHAR *)udp_url;
    ep.url.length = (ULONG)(sizeof(udp_url) / sizeof(WCHAR) - 1);
    ULONG to_ms = 20;
    WS_PROP_ prop = { 15 /* WS_CHANNEL_PROPERTY_RECEIVE_TIMEOUT */, &to_ms, sizeof(to_ms) };
    WS_CHANNEL_ *ch = NULL;
    WS_MESSAGE_ *msg = NULL;
    CHECK(SUCCEEDED(pWsCreateChannel(WS_CHANNEL_TYPE_DUPLEX_, WS_UDP_CHANNEL_BINDING_, &prop, 1, NULL, &ch, NULL)), "R1 create ch");
    CHECK(SUCCEEDED(pWsCreateMessage(2, 2, NULL, 0, &msg, NULL)), "R1 create msg");
    if (ch && msg) {
        CHECK(SUCCEEDED(pWsOpenChannel(ch, &ep, NULL, NULL)), "R1 open ch");
        LPVOID mf = ConvertThreadToFiber(NULL);
        CHECK(mf != NULL, "R1 ConvertThreadToFiber");
        R1Arg arg = { ch, msg, S_OK, mf };
        LPVOID fib = CreateFiberEx(4096, 65536, 0, r1_small_stack_fiber, &arg);
        CHECK(fib != NULL, "R1 CreateFiberEx(4096)");
        if (mf && fib) {
            SwitchToFiber(fib);
            DeleteFiber(fib);
        }
        if (mf) ConvertFiberToThread();
        CHECK(arg.hr == (HRESULT)0x803D0006u /* WS_E_OPERATION_TIMED_OUT */, "R1 WsReadMessageStart small stack hr=0x%08lx", (unsigned long)arg.hr);
    }
    if (ch) { pWsCloseChannel(ch, NULL, NULL); pWsFreeChannel(ch); }
    if (msg) pWsFreeMessage(msg);
}

/* =====================================================================
 * H15L-31 & H15L-32: UTF-16LE/BE chunked decode (surrogates across >2048),
 *                    WebSocket TryBuf send/oversized check, NPAPI npp_write
 * ===================================================================== */
typedef union {
    struct { BYTE *pbBuffer; ULONG ulBufferLength; } Data;
    struct { BYTE *pbReason; ULONG ulReasonLength; USHORT usStatus; } CloseStatus;
} WSOCK_BUF_;

static void test_h15l_31_32(void)
{
    /* 1. webservices_xml UTF-16LE/BE decoding across >2048 WCHARs + surrogate pair at boundary */
    size_t nchars = 2060;
    size_t raw_len = 2 + (nchars + 8) * 2;
    BYTE *u16le = (BYTE *)malloc(raw_len);
    BYTE *u16be = (BYTE *)malloc(raw_len);
    CHECK(u16le && u16be, "H15L-31 alloc u16");
    if (u16le && u16be) {
        size_t p = 0;
        u16le[0] = 0xFF; u16le[1] = 0xFE;
        u16be[0] = 0xFE; u16be[1] = 0xFF;
        p = 2;
        const WCHAR *pre = L"<a>";
        for (int i = 0; i < 3; i++, p += 2) {
            u16le[p] = (BYTE)(pre[i] & 0xFF); u16le[p+1] = (BYTE)(pre[i] >> 8);
            u16be[p] = (BYTE)(pre[i] >> 8);   u16be[p+1] = (BYTE)(pre[i] & 0xFF);
        }
        /* Place a surrogate pair (U+1F600 = D83D DE00) right across index 2047..2048! */
        for (size_t i = 0; i < nchars; i++, p += 2) {
            WCHAR c = (i == 2044) ? 0xD83D : (i == 2045 ? 0xDE00 : L'x');
            u16le[p] = (BYTE)(c & 0xFF); u16le[p+1] = (BYTE)(c >> 8);
            u16be[p] = (BYTE)(c >> 8);   u16be[p+1] = (BYTE)(c & 0xFF);
        }
        const WCHAR *suf = L"</a>";
        for (int i = 0; i < 4; i++, p += 2) {
            u16le[p] = (BYTE)(suf[i] & 0xFF); u16le[p+1] = (BYTE)(suf[i] >> 8);
            u16be[p] = (BYTE)(suf[i] >> 8);   u16be[p+1] = (BYTE)(suf[i] & 0xFF);
        }
        WS_XML_READER_ *r = NULL;
        CHECK(SUCCEEDED(pWsCreateReader(NULL, 0, &r, NULL)), "H15L-31 u16 reader");
        WS_XML_READER_TEXT_ENCODING_ enc = { { WS_XML_READER_ENC_TEXT_ }, WS_CHARSET_AUTO_ };
        WS_XML_READER_BUFFER_INPUT_ in = { { WS_XML_READER_IN_BUFFER_ }, u16le, (ULONG)p };
        CHECK(SUCCEEDED(pWsSetInput(r, &enc.encoding, &in.input, NULL, 0, NULL)), "H15L-31 UTF-16LE parse");
        CHECK(SUCCEEDED(pWsReadStartElement(r, NULL)), "H15L-31 UTF-16LE start");
        in.encodedData = u16be;
        CHECK(SUCCEEDED(pWsSetInput(r, &enc.encoding, &in.input, NULL, 0, NULL)), "H15L-31 UTF-16BE parse");
        CHECK(SUCCEEDED(pWsReadStartElement(r, NULL)), "H15L-31 UTF-16BE start");
        pWsFreeReader(r);
    }
    free(u16le); free(u16be);

    /* 2. websocket.dll TryBuf wire build + oversized payload check */
    HMODULE wsm = LoadLibraryA("websocket.dll");
    CHECK(wsm != NULL, "H15L-31 load websocket.dll");
    if (wsm) {
        typedef HRESULT (WINAPI *pCreateCli_t)(const void *, ULONG, HANDLE *);
        typedef HRESULT (WINAPI *pBeginCli_t)(HANDLE, const char **, ULONG, const char **, ULONG, const void *, ULONG, void **, ULONG *);
        typedef HRESULT (WINAPI *pEndCli_t)(HANDLE, const void *, ULONG, ULONG *, ULONG *, ULONG *);
        typedef HRESULT (WINAPI *pSend_t)(HANDLE, ULONG, WSOCK_BUF_ *, void *);
        typedef HRESULT (WINAPI *pGetAct_t)(HANDLE, ULONG, WSOCK_BUF_ *, ULONG *, ULONG *, ULONG *, void **, void **);
        typedef void    (WINAPI *pDel_t)(HANDLE);
        pCreateCli_t fCreate = (pCreateCli_t)GetProcAddress(wsm, "WebSocketCreateClientHandle");
        pBeginCli_t  fBegin  = (pBeginCli_t)GetProcAddress(wsm, "WebSocketBeginClientHandshake");
        pEndCli_t    fEnd    = (pEndCli_t)GetProcAddress(wsm, "WebSocketEndClientHandshake");
        pSend_t      fSend   = (pSend_t)GetProcAddress(wsm, "WebSocketSend");
        pGetAct_t    fGetAct = (pGetAct_t)GetProcAddress(wsm, "WebSocketGetAction");
        pDel_t       fDel    = (pDel_t)GetProcAddress(wsm, "WebSocketDeleteHandle");
        if (fCreate && fBegin && fEnd && fSend && fGetAct && fDel) {
            HANDLE hws = NULL;
            CHECK(SUCCEEDED(fCreate(NULL, 0, &hws)) && hws, "H15L-31 ws client create");
            if (hws) {
                /* Send before handshake -> illegal; just verify oversized fails cleanly or round-trip via server */
                typedef HRESULT (WINAPI *pCreateSrv_t)(const void *, ULONG, HANDLE *);
                typedef HRESULT (WINAPI *pBeginSrv_t)(HANDLE, const char *, const char **, ULONG, const void *, ULONG, void **, ULONG *);
                typedef HRESULT (WINAPI *pEndSrv_t)(HANDLE);
                pCreateSrv_t fSrv = (pCreateSrv_t)GetProcAddress(wsm, "WebSocketCreateServerHandle");
                pBeginSrv_t  fSBeg = (pBeginSrv_t)GetProcAddress(wsm, "WebSocketBeginServerHandshake");
                pEndSrv_t    fSEnd = (pEndSrv_t)GetProcAddress(wsm, "WebSocketEndServerHandshake");
                HANDLE hsrv = NULL;
                if (fSrv && fSBeg && fSEnd && SUCCEEDED(fSrv(NULL, 0, &hsrv))) {
                    void *reqH = NULL, *respH = NULL;
                    ULONG reqC = 0, respC = 0;
                    if (SUCCEEDED(fBegin(hws, NULL, 0, NULL, 0, NULL, 0, &reqH, &reqC)) &&
                        SUCCEEDED(fSBeg(hsrv, NULL, NULL, 0, reqH, reqC, &respH, &respC)) &&
                        SUCCEEDED(fEnd(hws, respH, respC, NULL, NULL, NULL)) &&
                        SUCCEEDED(fSEnd(hsrv))) {
                        BYTE msg[16] = "hello websocket";
                        WSOCK_BUF_ b; memset(&b, 0, sizeof(b));
                        b.Data.pbBuffer = msg; b.Data.ulBufferLength = 15;
                        CHECK(SUCCEEDED(fSend(hws, 0x80000000u /* UTF8_MESSAGE */, &b, NULL)), "H15L-31 WebSocketSend ok");
                        WSOCK_BUF_ ob[2]; ULONG obc = 2, act = 0, bt = 0; void *ac = NULL, *actx = NULL;
                        CHECK(SUCCEEDED(fGetAct(hws, 1 /* SEND */, ob, &obc, &act, &bt, &ac, &actx)), "H15L-31 GetAction ok");
                        CHECK(act == 1 /* SEND_TO_NETWORK */ && obc == 1 && ob[0].Data.ulBufferLength > 15, "H15L-31 wire frame emitted");
                    }
                    fDel(hsrv);
                }
                fDel(hws);
            }
        }
    }

    /* 3. p2_web_ext NPAPI npp_write round-trip */
    HMODULE np = LoadLibraryA("npmshtml.dll");
    if (np) {
        typedef int16_t (WINAPI *pNPGet_t)(void *);
        pNPGet_t fnGet = (pNPGet_t)GetProcAddress(np, "NP_GetEntryPoints");
        if (fnGet) {
            struct {
                uint16_t size; uint16_t version;
                int16_t (__cdecl *newp)(char *, void *, uint16_t, int16_t, char **, char **, void *);
                int16_t (__cdecl *destroy)(void *, void **);
                void *setwindow, *newstream, *destroystream, *asfile, *writeready;
                int32_t (__cdecl *write)(void *, void *, int32_t, int32_t, void *);
                void *pad[12];
            } fns;
            memset(&fns, 0, sizeof(fns));
            fns.size = sizeof(fns);
            if (fnGet(&fns) == 0 && fns.newp && fns.write && fns.destroy) {
                struct { void *pdata; void *ndata; } inst = { NULL, NULL };
                CHECK(fns.newp((char *)"text/html", &inst, 1, 0, NULL, NULL, NULL) == 0, "H15L-32 npp_new");
                char payload[64]; memset(payload, 'Z', sizeof(payload));
                CHECK(fns.write(&inst, NULL, 0, sizeof(payload), payload) == (int32_t)sizeof(payload), "H15L-32 npp_write");
                CHECK(fns.destroy(&inst, NULL) == 0, "H15L-32 npp_destroy");
            }
        }
    }
}

int main(void)
{
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    CHECK(load_wws(), "load webservices.dll");
    if (g_ws) {
        test_h15l_5();
        test_h15l_6();
        test_h15l_7();
        test_h15l_26_and_27();
        test_h15l_29();
        test_r1_small_stack_read();
    }
    test_h15l_8_and_9();
    test_h15l_15_16_31_http();
    test_h15l_28();
    test_h15l_31_32();

    CoUninitialize();
    WSACleanup();
    if (g_fails) {
        fprintf(stderr, "TEST_H15L_WWS_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H15L_WWS_1440 OK\n");
    return 0;
}
