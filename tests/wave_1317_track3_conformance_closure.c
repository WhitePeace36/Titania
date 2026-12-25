/*
 * Wave 1317 regression test: Track 3 offline conformance closure
 * - webservices:reader (heap chunking & WsAlloc quota, DateTime/FileTime bounds,
 *   integer overflow codes, braced GUID, strict base64, WsGetXmlAttribute/WsFindAttribute,
 *   WsMoveReader parent walk, WsSkipNode EOF, WsReadQualifiedName, stream charset quota)
 * - webservices:writer (xmlns conflict, WsMoveWriter/WsSetWriterPosition, WsCopyNode EOF,
 *   double 1E-2 formatting, attribute escaping, WsWriteQualifiedName, binary XML dynamic
 *   dictionary callback & compact int/double/base64 chunking)
 * - inetcomm:mimeole (IMimeBody GetClassID/IsType/QP decode/IStream::Read S_OK,
 *   PID<->name SetProp/GetProp/GetPropInfo/DeleteProp, IMimeMessage CountBodies/Options,
 *   IMimeHtmlProtocol CLASS_E_NOAGGREGATION + Start/Read MHTML binding)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- Minimal WWSAPI ABI declarations (dynamic via GetProcAddress) ---- */
typedef struct _WS_HEAP WS_HEAP;
typedef struct _WS_ERROR WS_ERROR;
typedef struct _WS_XML_BUFFER WS_XML_BUFFER;
typedef struct _WS_XML_READER WS_XML_READER;
typedef struct _WS_XML_WRITER WS_XML_WRITER;
typedef struct _WS_XML_DICTIONARY WS_XML_DICTIONARY;
typedef struct _WS_XML_NODE WS_XML_NODE;

typedef struct _WS_XML_STRING {
    ULONG length;
    BYTE *bytes;
    WS_XML_DICTIONARY *dictionary;
    ULONG id;
} WS_XML_STRING;

typedef struct _WS_BYTES {
    ULONG length;
    BYTE *bytes;
} WS_BYTES;

typedef struct _WS_DATETIME {
    unsigned __int64 ticks;
    ULONG format;
} WS_DATETIME;

typedef struct _WS_XML_NODE_POSITION {
    WS_XML_BUFFER *buffer;
    WS_XML_NODE *node;
} WS_XML_NODE_POSITION;

typedef struct _WS_XML_NODE_HDR {
    ULONG nodeType;
} WS_XML_NODE_HDR;

typedef struct _WS_XML_ELEMENT_NODE {
    ULONG nodeType;
    WS_XML_STRING *prefix;
    WS_XML_STRING *localName;
    WS_XML_STRING *ns;
    ULONG attributeCount;
    void **attributes;
    BOOL isEmpty;
} WS_XML_ELEMENT_NODE;

typedef struct _WS_XML_TEXT {
    ULONG textType;
} WS_XML_TEXT;

typedef struct _WS_XML_UTF8_TEXT {
    WS_XML_TEXT text;
    WS_XML_STRING value;
} WS_XML_UTF8_TEXT;

typedef struct _WS_XML_BASE64_TEXT {
    WS_XML_TEXT text;
    BYTE *bytes;
    ULONG length;
} WS_XML_BASE64_TEXT;

typedef struct _WS_XML_INT64_TEXT {
    WS_XML_TEXT text;
    __int64 value;
} WS_XML_INT64_TEXT;

typedef struct _WS_XML_UINT64_TEXT {
    WS_XML_TEXT text;
    unsigned __int64 value;
} WS_XML_UINT64_TEXT;

typedef struct _WS_XML_DOUBLE_TEXT {
    WS_XML_TEXT text;
    double value;
} WS_XML_DOUBLE_TEXT;

typedef struct _WS_XML_READER_ENCODING { ULONG encodingType; } WS_XML_READER_ENCODING;
typedef struct _WS_XML_READER_TEXT_ENCODING {
    WS_XML_READER_ENCODING encoding;
    ULONG charSet;
} WS_XML_READER_TEXT_ENCODING;

typedef struct _WS_XML_READER_BINARY_ENCODING {
    WS_XML_READER_ENCODING encoding;
    WS_XML_DICTIONARY *staticDictionary;
    WS_XML_DICTIONARY *dynamicDictionary;
} WS_XML_READER_BINARY_ENCODING;

typedef struct _WS_XML_READER_INPUT { ULONG inputType; } WS_XML_READER_INPUT;
typedef struct _WS_XML_READER_BUFFER_INPUT {
    WS_XML_READER_INPUT input;
    void *encodedData;
    ULONG encodedDataSize;
} WS_XML_READER_BUFFER_INPUT;

typedef HRESULT (CALLBACK *WS_READ_CALLBACK)(void *, void *, ULONG, ULONG *, const void *, WS_ERROR *);
typedef struct _WS_XML_READER_STREAM_INPUT {
    WS_XML_READER_INPUT input;
    WS_READ_CALLBACK readCallback;
    void *readCallbackState;
} WS_XML_READER_STREAM_INPUT;

typedef struct _WS_XML_WRITER_ENCODING { ULONG encodingType; } WS_XML_WRITER_ENCODING;
typedef struct _WS_XML_WRITER_TEXT_ENCODING {
    WS_XML_WRITER_ENCODING encoding;
    ULONG charSet;
} WS_XML_WRITER_TEXT_ENCODING;

typedef HRESULT (CALLBACK *WS_DYNAMIC_STRING_CALLBACK)(void *, const WS_XML_STRING *, BOOL *, ULONG *, WS_ERROR *);
typedef struct _WS_XML_WRITER_BINARY_ENCODING {
    WS_XML_WRITER_ENCODING encoding;
    WS_XML_DICTIONARY *staticDictionary;
    WS_DYNAMIC_STRING_CALLBACK dynamicStringCallback;
    void *dynamicStringCallbackState;
} WS_XML_WRITER_BINARY_ENCODING;

typedef struct _WS_XML_WRITER_OUTPUT { ULONG outputType; } WS_XML_WRITER_OUTPUT;
typedef struct _WS_XML_WRITER_BUFFER_OUTPUT {
    WS_XML_WRITER_OUTPUT output;
} WS_XML_WRITER_BUFFER_OUTPUT;

#define WS_E_INVALID_FORMAT     ((HRESULT)0x803D0000L)
#define WS_E_NUMERIC_OVERFLOW   ((HRESULT)0x803D0002L)
#define WS_E_INVALID_OPERATION  ((HRESULT)0x803D0003L)
#define WS_E_QUOTA_EXCEEDED     ((HRESULT)0x803D0008L)

static HRESULT CALLBACK dummy_stream_cb(void *st, void *buf, ULONG buflen, ULONG *retlen, const void *ctx, WS_ERROR *err)
{
    const char *xml = (const char *)st;
    ULONG len = (ULONG)strlen(xml);
    (void)ctx; (void)err;
    if (buflen < len) return WS_E_QUOTA_EXCEEDED;
    memcpy(buf, xml, len);
    *retlen = len;
    return S_OK;
}

static HRESULT CALLBACK test_dyn_dict_cb(void *state, const WS_XML_STRING *str, BOOL *found, ULONG *id, WS_ERROR *err)
{
    ULONG *calls = (ULONG *)state;
    (void)err;
    (*calls)++;
    if (str->length == 1 && str->bytes[0] == 't') { *id = 1; *found = TRUE; }
    else if (str->length == 2 && !memcmp(str->bytes, "ns", 2)) { *id = 2; *found = TRUE; }
    else { *found = FALSE; }
    return S_OK;
}

static void test_webservices_closure(void)
{
    HMODULE h = LoadLibraryA("webservices.dll");
    CHECK(h != NULL, "LoadLibrary(webservices.dll) failed: %lu", GetLastError());
    if (!h) return;

#define LOAD_WS(ret, name, args) typedef ret (WINAPI *fn_##name) args; fn_##name p##name = (fn_##name)GetProcAddress(h, #name); CHECK(p##name != NULL, "GetProcAddress(" #name ")")
    LOAD_WS(HRESULT, WsCreateHeap, (SIZE_T, SIZE_T, const void *, ULONG, WS_HEAP **, WS_ERROR *));
    LOAD_WS(void,    WsFreeHeap, (WS_HEAP *));
    LOAD_WS(HRESULT, WsResetHeap, (WS_HEAP *, WS_ERROR *));
    LOAD_WS(HRESULT, WsAlloc, (WS_HEAP *, SIZE_T, void **, WS_ERROR *));
    LOAD_WS(HRESULT, WsGetHeapProperty, (WS_HEAP *, ULONG, void *, ULONG, WS_ERROR *));
    LOAD_WS(HRESULT, WsDateTimeToFileTime, (const WS_DATETIME *, FILETIME *, WS_ERROR *));
    LOAD_WS(HRESULT, WsFileTimeToDateTime, (const FILETIME *, WS_DATETIME *, WS_ERROR *));
    LOAD_WS(HRESULT, WsCreateReader, (const void *, ULONG, WS_XML_READER **, WS_ERROR *));
    LOAD_WS(void,    WsFreeReader, (WS_XML_READER *));
    LOAD_WS(HRESULT, WsSetInput, (WS_XML_READER *, const WS_XML_READER_ENCODING *, const WS_XML_READER_INPUT *, const void *, ULONG, WS_ERROR *));
    LOAD_WS(HRESULT, WsSetInputToBuffer, (WS_XML_READER *, WS_XML_BUFFER *, const void *, ULONG, WS_ERROR *));
    LOAD_WS(HRESULT, WsGetReaderProperty, (WS_XML_READER *, ULONG, void *, ULONG, WS_ERROR *));
    LOAD_WS(HRESULT, WsReadNode, (WS_XML_READER *, WS_ERROR *));
    LOAD_WS(HRESULT, WsGetReaderNode, (WS_XML_READER *, const WS_XML_NODE **, WS_ERROR *));
    LOAD_WS(HRESULT, WsReadToStartElement, (WS_XML_READER *, const WS_XML_STRING *, const WS_XML_STRING *, BOOL *, WS_ERROR *));
    LOAD_WS(HRESULT, WsReadStartElement, (WS_XML_READER *, WS_ERROR *));
    LOAD_WS(HRESULT, WsReadType, (WS_XML_READER *, ULONG, ULONG, const void *, ULONG, WS_HEAP *, void *, ULONG, WS_ERROR *));
    LOAD_WS(HRESULT, WsGetXmlAttribute, (WS_XML_READER *, const WS_XML_STRING *, WS_HEAP *, WCHAR **, ULONG *, WS_ERROR *));
    LOAD_WS(HRESULT, WsFindAttribute, (WS_XML_READER *, const WS_XML_STRING *, const WS_XML_STRING *, BOOL, ULONG *, WS_ERROR *));
    LOAD_WS(HRESULT, WsMoveReader, (WS_XML_READER *, ULONG, BOOL *, WS_ERROR *));
    LOAD_WS(HRESULT, WsSkipNode, (WS_XML_READER *, WS_ERROR *));
    LOAD_WS(HRESULT, WsGetReaderPosition, (WS_XML_READER *, WS_XML_NODE_POSITION *, WS_ERROR *));
    LOAD_WS(HRESULT, WsSetReaderPosition, (WS_XML_READER *, const WS_XML_NODE_POSITION *, WS_ERROR *));
    LOAD_WS(HRESULT, WsReadQualifiedName, (WS_XML_READER *, WS_HEAP *, WS_XML_STRING *, WS_XML_STRING *, WS_XML_STRING *, WS_ERROR *));
    LOAD_WS(HRESULT, WsCreateXmlBuffer, (WS_HEAP *, const void *, ULONG, WS_XML_BUFFER **, WS_ERROR *));
    LOAD_WS(HRESULT, WsCreateWriter, (const void *, ULONG, WS_XML_WRITER **, WS_ERROR *));
    LOAD_WS(void,    WsFreeWriter, (WS_XML_WRITER *));
    LOAD_WS(HRESULT, WsSetOutput, (WS_XML_WRITER *, const WS_XML_WRITER_ENCODING *, const WS_XML_WRITER_OUTPUT *, const void *, ULONG, WS_ERROR *));
    LOAD_WS(HRESULT, WsSetOutputToBuffer, (WS_XML_WRITER *, WS_XML_BUFFER *, const void *, ULONG, WS_ERROR *));
    LOAD_WS(HRESULT, WsGetWriterProperty, (WS_XML_WRITER *, ULONG, void *, ULONG, WS_ERROR *));
    LOAD_WS(HRESULT, WsWriteStartElement, (WS_XML_WRITER *, const WS_XML_STRING *, const WS_XML_STRING *, const WS_XML_STRING *, WS_ERROR *));
    LOAD_WS(HRESULT, WsWriteEndElement, (WS_XML_WRITER *, WS_ERROR *));
    LOAD_WS(HRESULT, WsWriteStartAttribute, (WS_XML_WRITER *, const WS_XML_STRING *, const WS_XML_STRING *, const WS_XML_STRING *, BOOL, WS_ERROR *));
    LOAD_WS(HRESULT, WsWriteEndAttribute, (WS_XML_WRITER *, WS_ERROR *));
    LOAD_WS(HRESULT, WsWriteXmlnsAttribute, (WS_XML_WRITER *, const WS_XML_STRING *, const WS_XML_STRING *, BOOL, WS_ERROR *));
    LOAD_WS(HRESULT, WsWriteText, (WS_XML_WRITER *, const WS_XML_TEXT *, WS_ERROR *));
    LOAD_WS(HRESULT, WsWriteQualifiedName, (WS_XML_WRITER *, const WS_XML_STRING *, const WS_XML_STRING *, const WS_XML_STRING *, WS_ERROR *));
    LOAD_WS(HRESULT, WsMoveWriter, (WS_XML_WRITER *, ULONG, BOOL *, WS_ERROR *));
    LOAD_WS(HRESULT, WsGetWriterPosition, (WS_XML_WRITER *, WS_XML_NODE_POSITION *, WS_ERROR *));
    LOAD_WS(HRESULT, WsSetWriterPosition, (WS_XML_WRITER *, const WS_XML_NODE_POSITION *, WS_ERROR *));
    LOAD_WS(HRESULT, WsCopyNode, (WS_XML_WRITER *, WS_XML_READER *, WS_ERROR *));
    LOAD_WS(HRESULT, WsGetDictionary, (ULONG, WS_XML_DICTIONARY **, WS_ERROR *));
#undef LOAD_WS
    if (g_fail) { FreeLibrary(h); return; }

    /* 1. Heap chunking + WsAlloc quota preserves *ptr + WsResetHeap retains 128B */
    WS_HEAP *heap = NULL;
    CHECK(pWsCreateHeap(256, 0, NULL, 0, &heap, NULL) == S_OK, "WsCreateHeap(256)");
    void *ptr = (void *)(uintptr_t)0xdeadbeef;
    CHECK(pWsAlloc(heap, 512, &ptr, NULL) == WS_E_QUOTA_EXCEEDED && ptr == (void *)(uintptr_t)0xdeadbeef,
          "WsAlloc quota must preserve *ptr (got %p)", ptr);
    ptr = NULL;
    CHECK(pWsAlloc(heap, 16, &ptr, NULL) == S_OK && ptr != NULL, "WsAlloc(16)");
    SIZE_T actual = 0;
    CHECK(pWsGetHeapProperty(heap, 3 /* ACTUAL_SIZE */, &actual, sizeof(actual), NULL) == S_OK && actual == 128,
          "actual after 16B alloc = %Iu (expected 128)", actual);
    pWsFreeHeap(heap);

    CHECK(pWsCreateHeap(65536, 0, NULL, 0, &heap, NULL) == S_OK, "WsCreateHeap(65536)");
    CHECK(pWsAlloc(heap, 128, &ptr, NULL) == S_OK, "WsAlloc(128)");
    CHECK(pWsAlloc(heap, 1, &ptr, NULL) == S_OK, "WsAlloc(1)");
    CHECK(pWsGetHeapProperty(heap, 3, &actual, sizeof(actual), NULL) == S_OK && actual == 384,
          "actual after 128+1B alloc = %Iu (expected 384)", actual);
    CHECK(pWsResetHeap(heap, NULL) == S_OK, "WsResetHeap");
    CHECK(pWsGetHeapProperty(heap, 3, &actual, sizeof(actual), NULL) == S_OK && actual == 128,
          "actual after WsResetHeap = %Iu (expected 128)", actual);

    /* Win11 26100 (run18/p27_sweep269:113-128): initial 128B chunk stays even with trim=1; 4096B chunk with trim=1 drops to 0 */
    WS_HEAP *trimHeap = NULL;
    CHECK(pWsCreateHeap(65536, 1, NULL, 0, &trimHeap, NULL) == S_OK, "WsCreateHeap(trim=1)");
    CHECK(pWsAlloc(trimHeap, 16, &ptr, NULL) == S_OK, "WsAlloc(trimHeap, 16)");
    CHECK(pWsResetHeap(trimHeap, NULL) == S_OK, "WsResetHeap(trimHeap)");
    CHECK(pWsGetHeapProperty(trimHeap, 3, &actual, sizeof(actual), NULL) == S_OK && actual == 128,
          "actual after WsResetHeap(16, trim=1) = %Iu (expected 128)", actual);
    pWsFreeHeap(trimHeap);

    trimHeap = NULL;
    CHECK(pWsCreateHeap(65536, 1, NULL, 0, &trimHeap, NULL) == S_OK, "WsCreateHeap(4096, trim=1)");
    CHECK(pWsAlloc(trimHeap, 4096, &ptr, NULL) == S_OK, "WsAlloc(trimHeap, 4096)");
    CHECK(pWsResetHeap(trimHeap, NULL) == S_OK, "WsResetHeap(trimHeap 4096)");
    CHECK(pWsGetHeapProperty(trimHeap, 3, &actual, sizeof(actual), NULL) == S_OK && actual == 0,
          "actual after WsResetHeap(4096, trim=1) = %Iu (expected 0)", actual);
    pWsFreeHeap(trimHeap);

    /* 2. DateTime <-> FileTime boundary parity */
    WS_DATETIME dt = { ~0ULL, 0 /* UTC */ };
    FILETIME ft = {0, 0};
    CHECK(pWsDateTimeToFileTime(&dt, &ft, NULL) == S_OK && ft.dwLowDateTime == 0xdd88ffff && ft.dwHighDateTime == 0xf8fe31e8,
          "WsDateTimeToFileTime(~0ULL) failed: lo=%08lx hi=%08lx", ft.dwLowDateTime, ft.dwHighDateTime);
    ft.dwLowDateTime = 0xdd890000;
    ft.dwHighDateTime = 0xf8fe31e8;
    CHECK(pWsFileTimeToDateTime(&ft, &dt, NULL) == WS_E_NUMERIC_OVERFLOW,
          "WsFileTimeToDateTime overflow should return WS_E_NUMERIC_OVERFLOW");
    ft.dwLowDateTime = 0xd1c04000;
    ft.dwHighDateTime = 0x24c85a5e;
    CHECK(pWsFileTimeToDateTime(&ft, &dt, NULL) == WS_E_INVALID_FORMAT,
          "WsFileTimeToDateTime >9999 should return WS_E_INVALID_FORMAT");

    /* 3. Reader: WsReadNode, overflow codes, GUID/base64, FindAttribute, GetXmlAttribute, SkipNode, Stream charset */
    WS_XML_READER *reader = NULL;
    CHECK(pWsCreateReader(NULL, 0, &reader, NULL) == S_OK, "WsCreateReader");
    WS_XML_READER_TEXT_ENCODING rtxt = { { 1 /* TEXT */ }, 0 /* AUTO */ };
    WS_XML_READER_BUFFER_INPUT rbuf = { { 1 /* BUFFER */ }, NULL, 0 };

    /* ReadQualifiedName before SetInput -> WS_E_INVALID_OPERATION */
    CHECK(pWsReadQualifiedName(reader, heap, NULL, NULL, NULL, NULL) == WS_E_INVALID_OPERATION,
          "WsReadQualifiedName without input should be WS_E_INVALID_OPERATION");

    /* "<<a>>" -> WS_E_INVALID_FORMAT; " <a>" -> TEXT node */
    rbuf.encodedData = (void *)"<<a>>"; rbuf.encodedDataSize = 5;
    CHECK(pWsSetInput(reader, &rtxt.encoding, &rbuf.input, NULL, 0, NULL) == S_OK, "SetInput(<<a>>)");
    CHECK(pWsReadNode(reader, NULL) == WS_E_INVALID_FORMAT, "WsReadNode(<<a>>) should fail");

    rbuf.encodedData = (void *)" <a>"; rbuf.encodedDataSize = 4;
    CHECK(pWsSetInput(reader, &rtxt.encoding, &rbuf.input, NULL, 0, NULL) == S_OK, "SetInput( <a>)");
    CHECK(pWsReadNode(reader, NULL) == S_OK, "WsReadNode( <a>)");
    const WS_XML_NODE *node = NULL;
    CHECK(pWsGetReaderNode(reader, &node, NULL) == S_OK && ((const WS_XML_NODE_HDR *)node)->nodeType == 2 /* TEXT */,
          "leading space should yield TEXT node");

    /* Integer overflow, braced GUID, 3-pad base64 */
    INT32 i32 = 0;
    rbuf.encodedData = (void *)"<t>-2147483649</t>"; rbuf.encodedDataSize = 18;
    pWsSetInput(reader, &rtxt.encoding, &rbuf.input, NULL, 0, NULL);
    pWsReadStartElement(reader, NULL);
    CHECK(pWsReadType(reader, 2 /* CONTENT */, 3 /* INT32 */, NULL, 1, heap, &i32, sizeof(i32), NULL) == WS_E_INVALID_FORMAT,
          "INT32 overflow must return WS_E_INVALID_FORMAT");

    unsigned __int64 u64 = 0;
    rbuf.encodedData = (void *)"<t>18446744073709551616</t>"; rbuf.encodedDataSize = 27;
    pWsSetInput(reader, &rtxt.encoding, &rbuf.input, NULL, 0, NULL);
    pWsReadStartElement(reader, NULL);
    CHECK(pWsReadType(reader, 2, 8 /* UINT64 */, NULL, 1, heap, &u64, sizeof(u64), NULL) == WS_E_INVALID_FORMAT,
          "UINT64 overflow must return WS_E_INVALID_FORMAT");

    GUID g = {0};
    rbuf.encodedData = (void *)"<t>{00000000-0000-0000-0000-000000000000}</t>"; rbuf.encodedDataSize = 45;
    pWsSetInput(reader, &rtxt.encoding, &rbuf.input, NULL, 0, NULL);
    pWsReadStartElement(reader, NULL);
    CHECK(pWsReadType(reader, 2, 14 /* GUID */, NULL, 1, heap, &g, sizeof(g), NULL) == WS_E_INVALID_FORMAT,
          "Braced GUID must return WS_E_INVALID_FORMAT");

    WS_BYTES bval = {0};
    rbuf.encodedData = (void *)"<t>dGVzdA===</t>"; rbuf.encodedDataSize = 16;
    pWsSetInput(reader, &rtxt.encoding, &rbuf.input, NULL, 0, NULL);
    pWsReadStartElement(reader, NULL);
    CHECK(pWsReadType(reader, 2, 18 /* BYTES */, NULL, 1, heap, &bval, sizeof(bval), NULL) == WS_E_INVALID_FORMAT,
          "Bad base64 padding must return WS_E_INVALID_FORMAT");

    /* WsFindAttribute sets ~0u, WsGetXmlAttribute returns S_FALSE, WsSkipNode at EOF returns WS_E_INVALID_OPERATION */
    rbuf.encodedData = (void *)"<t a=\"1\"/>"; rbuf.encodedDataSize = 10;
    pWsSetInput(reader, &rtxt.encoding, &rbuf.input, NULL, 0, NULL);
    pWsReadNode(reader, NULL);
    WS_XML_STRING sNone = { 4, (BYTE *)"none", NULL, 0 }, sEmpty = { 0, NULL, NULL, 0 };
    ULONG aidx = 0xdeadbeef;
    CHECK(pWsFindAttribute(reader, &sNone, &sEmpty, FALSE, &aidx, NULL) == S_FALSE && aidx == ~0u,
          "WsFindAttribute not found must set ~0u (got 0x%lx)", aidx);
    WCHAR *xstr = (WCHAR *)(uintptr_t)0xdeadbeef; ULONG xcnt = 99;
    CHECK(pWsGetXmlAttribute(reader, &sNone, heap, &xstr, &xcnt, NULL) == S_FALSE && xstr == NULL && xcnt == 0,
          "WsGetXmlAttribute not found must return S_FALSE");
    CHECK(pWsSkipNode(reader, NULL) == S_OK, "WsSkipNode(<t/>)");
    CHECK(pWsSkipNode(reader, NULL) == WS_E_INVALID_OPERATION, "WsSkipNode at EOF must return WS_E_INVALID_OPERATION");

    /* Stream input charset before WsFillReader -> WS_E_QUOTA_EXCEEDED */
    WS_XML_READER_STREAM_INPUT rstm = { { 2 /* STREAM */ }, dummy_stream_cb, (void *)"<t/>" };
    CHECK(pWsSetInput(reader, &rtxt.encoding, &rstm.input, NULL, 0, NULL) == S_OK, "SetInput(stream)");
    ULONG cs = 0;
    CHECK(pWsGetReaderProperty(reader, 4 /* CHARSET */, &cs, sizeof(cs), NULL) == WS_E_QUOTA_EXCEEDED,
          "Stream CHARSET before WsFillReader must return WS_E_QUOTA_EXCEEDED");

    /* 4. Writer: xmlns conflict, MoveWriter, SetWriterPosition, double 1E-2, attr escaping, QName, Binary XML */
    WS_XML_WRITER *writer = NULL;
    CHECK(pWsCreateWriter(NULL, 0, &writer, NULL) == S_OK, "WsCreateWriter");
    WS_XML_BUFFER *buf1 = NULL, *buf2 = NULL;
    CHECK(pWsCreateXmlBuffer(heap, NULL, 0, &buf1, NULL) == S_OK, "WsCreateXmlBuffer(1)");
    CHECK(pWsCreateXmlBuffer(heap, NULL, 0, &buf2, NULL) == S_OK, "WsCreateXmlBuffer(2)");
    CHECK(pWsSetOutputToBuffer(writer, buf1, NULL, 0, NULL) == S_OK, "SetOutputToBuffer(1)");

    WS_XML_STRING sT = { 1, (BYTE *)"t", NULL, 0 }, sU = { 1, (BYTE *)"u", NULL, 0 };
    WS_XML_STRING sP = { 1, (BYTE *)"p", NULL, 0 }, sNs = { 2, (BYTE *)"ns", NULL, 0 }, sNs2 = { 3, (BYTE *)"ns2", NULL, 0 };
    CHECK(pWsMoveWriter(writer, 10 /* EOF */, NULL, NULL) == S_OK, "MoveWriter(EOF)");
    CHECK(pWsWriteStartElement(writer, NULL, &sT, &sEmpty, NULL) == S_OK, "WriteStartElement(t)");
    WS_XML_NODE_POSITION posStart = {0};
    CHECK(pWsGetWriterPosition(writer, &posStart, NULL) == S_OK, "GetWriterPosition(start)");
    CHECK(pWsWriteStartElement(writer, NULL, &sU, &sEmpty, NULL) == S_OK, "WriteStartElement(u)");
    CHECK(pWsWriteEndElement(writer, NULL) == S_OK, "WriteEndElement(u)");
    WS_XML_NODE_POSITION posEndU = {0};
    CHECK(pWsGetWriterPosition(writer, &posEndU, NULL) == S_OK, "GetWriterPosition(end u)");
    CHECK(pWsWriteEndElement(writer, NULL) == S_OK, "WriteEndElement(t)");
    CHECK(pWsMoveWriter(writer, 0 /* ROOT */, NULL, NULL) == S_OK, "MoveWriter(ROOT)");
    CHECK(pWsMoveWriter(writer, 9 /* BOF */, NULL, NULL) == E_INVALIDARG, "MoveWriter(BOF) must be E_INVALIDARG");
    WS_XML_NODE_POSITION badPos = posStart; badPos.buffer = buf2;
    CHECK(pWsSetWriterPosition(writer, &badPos, NULL) == E_INVALIDARG, "SetWriterPosition(other buf) -> E_INVALIDARG");
    CHECK(pWsSetWriterPosition(writer, &posStart, NULL) == S_OK, "SetWriterPosition(start)");
    CHECK(pWsWriteStartElement(writer, NULL, &sT, &sEmpty, NULL) == WS_E_INVALID_FORMAT,
          "WriteStartElement at non-final root start pos -> WS_E_INVALID_FORMAT");

    /* Reader MoveReader parent walk + endPosMap round-trip + SetReaderPosition other buffer */
    CHECK(pWsSetInputToBuffer(reader, buf1, NULL, 0, NULL) == S_OK, "SetInputToBuffer");
    CHECK(pWsSetReaderPosition(reader, &badPos, NULL) == E_INVALIDARG, "SetReaderPosition(other buf) -> E_INVALIDARG");
    CHECK(pWsSetReaderPosition(reader, &posEndU, NULL) == S_OK, "SetReaderPosition(writer end u)");
    pWsGetReaderNode(reader, &node, NULL);
    CHECK(((const WS_XML_NODE_HDR *)node)->nodeType == 3 /* END_ELEMENT */,
          "SetReaderPosition(posEndU) should land on END_ELEMENT (got %lu)", ((const WS_XML_NODE_HDR *)node)->nodeType);
    WS_XML_NODE_POSITION posReadEndU = {0};
    CHECK(pWsGetReaderPosition(reader, &posReadEndU, NULL) == S_OK, "GetReaderPosition(end u)");
    CHECK(pWsMoveReader(reader, 0 /* ROOT */, NULL, NULL) == S_OK, "MoveReader(ROOT) before end round-trip");
    CHECK(pWsSetReaderPosition(reader, &posReadEndU, NULL) == S_OK, "SetReaderPosition(reader end u)");
    pWsGetReaderNode(reader, &node, NULL);
    CHECK(((const WS_XML_NODE_HDR *)node)->nodeType == 3 /* END_ELEMENT */,
          "GetReaderPosition/SetReaderPosition end round-trip should preserve END_ELEMENT");
    CHECK(pWsMoveReader(reader, 0 /* ROOT */, NULL, NULL) == S_OK, "MoveReader(ROOT)");
    CHECK(pWsMoveReader(reader, 3 /* CHILD_ELEM */, NULL, NULL) == S_OK, "MoveReader(CHILD_ELEM)");
    CHECK(pWsMoveReader(reader, 4 /* END_ELEM */, NULL, NULL) == S_OK, "MoveReader(END_ELEM)");
    CHECK(pWsMoveReader(reader, 5 /* PARENT */, NULL, NULL) == S_OK, "MoveReader(PARENT 1 -> u)");
    pWsGetReaderNode(reader, &node, NULL);
    CHECK(((const WS_XML_ELEMENT_NODE *)node)->localName->bytes[0] == 'u', "PARENT 1 should be <u>");
    CHECK(pWsMoveReader(reader, 5, NULL, NULL) == S_OK, "MoveReader(PARENT 2 -> t)");
    CHECK(pWsMoveReader(reader, 5, NULL, NULL) == S_OK, "MoveReader(PARENT 3 -> BOF)");
    pWsGetReaderNode(reader, &node, NULL);
    CHECK(((const WS_XML_NODE_HDR *)node)->nodeType == 9 /* BOF */, "PARENT 3 should be BOF");

    /* Conflicting xmlns redefinition -> WS_E_INVALID_FORMAT */
    WS_XML_WRITER_TEXT_ENCODING wtxt = { { 1 /* TEXT */ }, 1 /* UTF8 */ };
    WS_XML_WRITER_BUFFER_OUTPUT wbuf = { { 1 /* BUFFER */ } };
    pWsSetOutput(writer, &wtxt.encoding, &wbuf.output, NULL, 0, NULL);
    pWsWriteStartElement(writer, NULL, &sT, &sEmpty, NULL);
    pWsWriteXmlnsAttribute(writer, &sP, &sNs, FALSE, NULL);
    pWsWriteXmlnsAttribute(writer, &sP, &sNs2, FALSE, NULL);
    CHECK(pWsWriteEndElement(writer, NULL) == WS_E_INVALID_FORMAT, "Conflicting xmlns must fail at EndElement");

    /* Double 0.01 -> 1E-2 & single-quote attribute escaping */
    pWsSetOutput(writer, &wtxt.encoding, &wbuf.output, NULL, 0, NULL);
    pWsWriteStartElement(writer, NULL, &sT, &sEmpty, NULL);
    pWsWriteStartAttribute(writer, NULL, &sT, &sEmpty, TRUE, NULL);
    WS_XML_UTF8_TEXT ut = { { 1 /* UTF8 */ }, { 3, (BYTE *)"'\">", NULL, 0 } };
    pWsWriteText(writer, &ut.text, NULL);
    pWsWriteEndAttribute(writer, NULL);
    WS_XML_DOUBLE_TEXT dt001 = { { 9 /* DOUBLE */ }, -0.01 };
    pWsWriteText(writer, &dt001.text, NULL);
    pWsWriteEndElement(writer, NULL);
    WS_BYTES outb = {0};
    pWsGetWriterProperty(writer, 9 /* BYTES */, &outb, sizeof(outb), NULL);
    const char *expXml = "<t t='&apos;\">'>-1E-2</t>";
    CHECK(outb.length == strlen(expXml) && !memcmp(outb.bytes, expXml, outb.length),
          "Writer attr/double mismatch: got '%.*s'", (int)outb.length, (const char *)outb.bytes);

    /* WsWriteQualifiedName with NULL ns or undeclared ns */
    pWsSetOutput(writer, &wtxt.encoding, &wbuf.output, NULL, 0, NULL);
    pWsWriteStartElement(writer, &sP, &sT, &sNs, NULL);
    CHECK(pWsWriteQualifiedName(writer, NULL, &sU, &sNs2, NULL) == WS_E_INVALID_FORMAT,
          "WsWriteQualifiedName undeclared ns -> WS_E_INVALID_FORMAT");
    CHECK(pWsWriteQualifiedName(writer, &sP, &sU, NULL, NULL) == S_OK,
          "WsWriteQualifiedName prefix + NULL ns -> S_OK");

    /* Binary XML dynamic dictionary callback & compact numeric/base64 chunking */
    ULONG dynCalls = 0;
    WS_XML_WRITER_BINARY_ENCODING wbin = { { 2 /* BINARY */ }, NULL, test_dyn_dict_cb, &dynCalls };
    pWsSetOutput(writer, &wbin.encoding, &wbuf.output, NULL, 0, NULL);
    pWsWriteStartElement(writer, NULL, &sT, &sNs, NULL);
    pWsWriteEndElement(writer, NULL);
    CHECK(dynCalls == 2, "Binary XML dynStringCb call count = %lu (expected 2)", dynCalls);
    pWsGetWriterProperty(writer, 9, &outb, sizeof(outb), NULL);
    static const BYTE expDyn[] = { 0x42, 0x03, 0x0a, 0x05, 0x01 };
    CHECK(outb.length == sizeof(expDyn) && !memcmp(outb.bytes, expDyn, sizeof(expDyn)),
          "Binary XML dynString output mismatch (len %lu)", outb.length);

    wbin.dynamicStringCallback = NULL;
    pWsSetOutput(writer, &wbin.encoding, &wbuf.output, NULL, 0, NULL);
    pWsWriteStartElement(writer, NULL, &sT, &sEmpty, NULL);
    WS_XML_BASE64_TEXT b64t = { { 3 /* BASE64 */ }, (BYTE *)"test", 4 };
    pWsWriteText(writer, &b64t.text, NULL);
    pWsWriteEndElement(writer, NULL);
    pWsGetWriterProperty(writer, 9, &outb, sizeof(outb), NULL);
    static const BYTE expB64[] = { 0x40, 0x01, 't', 0x9e, 0x03, 't', 'e', 's', 0x9f, 0x01, 't' };
    CHECK(outb.length == sizeof(expB64) && !memcmp(outb.bytes, expB64, sizeof(expB64)),
          "Binary XML base64 3+1 chunking mismatch (len %lu)", outb.length);

    pWsSetOutput(writer, &wbin.encoding, &wbuf.output, NULL, 0, NULL);
    pWsWriteStartElement(writer, NULL, &sT, &sEmpty, NULL);
    WS_XML_INT64_TEXT i64t = { { 6 /* INT64 */ }, -1 };
    pWsWriteText(writer, &i64t.text, NULL);
    pWsWriteEndElement(writer, NULL);
    pWsGetWriterProperty(writer, 9, &outb, sizeof(outb), NULL);
    static const BYTE expI64[] = { 0x40, 0x01, 't', 0x89, 0xff };
    CHECK(outb.length == sizeof(expI64) && !memcmp(outb.bytes, expI64, sizeof(expI64)),
          "Binary XML compact INT64(-1) mismatch (len %lu)", outb.length);

    /* Copying non-dict ShortElement (0x40) from binary reader to binary writer preserves literal name */
    WS_XML_DICTIONARY *builtinDict = NULL;
    CHECK(pWsGetDictionary(0 /* WS_ENCODING_XML_BINARY_1 */, &builtinDict, NULL) == S_OK && builtinDict != NULL,
          "WsGetDictionary(BINARY_1)");
    static const BYTE binShortElem[] = { 0x40, 0x04, 't', 'e', 's', 't', 0x01 };
    WS_XML_READER_BINARY_ENCODING rbin = { { 2 /* BINARY */ }, builtinDict, NULL };
    rbuf.encodedData = (void *)binShortElem; rbuf.encodedDataSize = sizeof(binShortElem);
    CHECK(pWsSetInput(reader, &rbin.encoding, &rbuf.input, NULL, 0, NULL) == S_OK, "SetInput(binary ShortElement)");
    CHECK(pWsReadNode(reader, NULL) == S_OK, "WsReadNode(binary ShortElement)");
    wbin.staticDictionary = builtinDict;
    CHECK(pWsSetOutput(writer, &wbin.encoding, &wbuf.output, NULL, 0, NULL) == S_OK, "SetOutput(binary builtinDict)");
    CHECK(pWsCopyNode(writer, reader, NULL) == S_OK, "WsCopyNode(binary ShortElement)");
    pWsGetWriterProperty(writer, 9, &outb, sizeof(outb), NULL);
    CHECK(outb.length == sizeof(binShortElem) && !memcmp(outb.bytes, binShortElem, sizeof(binShortElem)),
          "Binary XML ShortElement copy must preserve literal name (len %lu)", outb.length);

    pWsFreeWriter(writer);
    pWsFreeReader(reader);
    pWsFreeHeap(heap);
    FreeLibrary(h);
}

/* ---- Minimal inetcomm / MimeOle COM ABI declarations ---- */
static const GUID CLSID_IMimeBody_t        = { 0xfd853cdb, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
static const GUID IID_IMimeBody_t          = { 0xc558834c, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
static const GUID CLSID_IMimeHtmlProto_t   = { 0x05300401, 0xbcbc, 0x11d0, { 0x85, 0xe3, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
static const GUID IID_IInternetProtocol_t  = { 0x79eac9e4, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } };

typedef struct _MIMEPROPINFO_T {
    DWORD dwMask;
    HANDLE hCharset;
    DWORD ietEncoding;
    DWORD dwRowNumber;
    DWORD dwFlags;
    DWORD dwPropId;
    DWORD cValues;
    WORD vtDefault;
    WORD vtCurrent;
} MIMEPROPINFO_T;

typedef struct IMimeBodyT IMimeBodyT;
typedef struct IMimeBodyTVtbl {
    HRESULT (WINAPI *QueryInterface)(IMimeBodyT *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMimeBodyT *);
    ULONG   (WINAPI *Release)(IMimeBodyT *);
    HRESULT (WINAPI *GetClassID)(IMimeBodyT *, CLSID *);
    HRESULT (WINAPI *IsDirty)(IMimeBodyT *);
    HRESULT (WINAPI *Load)(IMimeBodyT *, IStream *);
    HRESULT (WINAPI *Save)(IMimeBodyT *, IStream *, BOOL);
    HRESULT (WINAPI *GetSizeMax)(IMimeBodyT *, ULARGE_INTEGER *);
    HRESULT (WINAPI *InitNew)(IMimeBodyT *);
    HRESULT (WINAPI *GetPropInfo)(IMimeBodyT *, LPCSTR, MIMEPROPINFO_T *);
    HRESULT (WINAPI *SetPropInfo)(IMimeBodyT *, LPCSTR, const MIMEPROPINFO_T *);
    HRESULT (WINAPI *GetProp)(IMimeBodyT *, LPCSTR, DWORD, PROPVARIANT *);
    HRESULT (WINAPI *SetProp)(IMimeBodyT *, LPCSTR, DWORD, const PROPVARIANT *);
    HRESULT (WINAPI *AppendProp)(IMimeBodyT *, LPCSTR, DWORD, PROPVARIANT *);
    HRESULT (WINAPI *DeleteProp)(IMimeBodyT *, LPCSTR);
    HRESULT (WINAPI *CopyProps)(IMimeBodyT *, ULONG, LPCSTR *, void *);
    HRESULT (WINAPI *MoveProps)(IMimeBodyT *, ULONG, LPCSTR *, void *);
    HRESULT (WINAPI *DeleteExcept)(IMimeBodyT *, ULONG, LPCSTR *);
    HRESULT (WINAPI *QueryProp)(IMimeBodyT *, LPCSTR, LPCSTR, BYTE, BYTE);
    HRESULT (WINAPI *GetCharset)(IMimeBodyT *, HANDLE *);
    HRESULT (WINAPI *SetCharset)(IMimeBodyT *, HANDLE, DWORD);
    HRESULT (WINAPI *GetParameters)(IMimeBodyT *, LPCSTR, ULONG *, void **);
    HRESULT (WINAPI *IsContentType)(IMimeBodyT *, LPCSTR, LPCSTR);
    HRESULT (WINAPI *BindToObject)(IMimeBodyT *, REFIID, void **);
    HRESULT (WINAPI *Clone)(IMimeBodyT *, void **);
    HRESULT (WINAPI *SetOption)(IMimeBodyT *, DWORD, const PROPVARIANT *);
    HRESULT (WINAPI *GetOption)(IMimeBodyT *, DWORD, PROPVARIANT *);
    HRESULT (WINAPI *EnumProps)(IMimeBodyT *, DWORD, void **);
    HRESULT (WINAPI *IsType)(IMimeBodyT *, DWORD);
    HRESULT (WINAPI *SetDisplayName)(IMimeBodyT *, LPCSTR);
    HRESULT (WINAPI *GetDisplayName)(IMimeBodyT *, LPSTR *);
    HRESULT (WINAPI *GetOffsets)(IMimeBodyT *, void *);
    HRESULT (WINAPI *GetCurrentEncoding)(IMimeBodyT *, DWORD *);
    HRESULT (WINAPI *SetCurrentEncoding)(IMimeBodyT *, DWORD);
    HRESULT (WINAPI *GetEstimatedSize)(IMimeBodyT *, DWORD, ULONG *);
    HRESULT (WINAPI *GetDataHere)(IMimeBodyT *, DWORD, IStream *);
    HRESULT (WINAPI *GetData)(IMimeBodyT *, DWORD, IStream **);
    HRESULT (WINAPI *SetData)(IMimeBodyT *, DWORD, LPCSTR, LPCSTR, REFIID, LPVOID);
} IMimeBodyTVtbl;
struct IMimeBodyT { const IMimeBodyTVtbl *lpVtbl; };

typedef struct IMimeMessageT IMimeMessageT;
typedef struct IMimeMessageTVtbl {
    HRESULT (WINAPI *QueryInterface)(IMimeMessageT *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMimeMessageT *);
    ULONG   (WINAPI *Release)(IMimeMessageT *);
    HRESULT (WINAPI *GetClassID)(IMimeMessageT *, CLSID *);
    HRESULT (WINAPI *IsDirty)(IMimeMessageT *);
    HRESULT (WINAPI *Load)(IMimeMessageT *, IStream *);
    HRESULT (WINAPI *Save)(IMimeMessageT *, IStream *, BOOL);
    HRESULT (WINAPI *GetSizeMax)(IMimeMessageT *, ULARGE_INTEGER *);
    HRESULT (WINAPI *InitNew)(IMimeMessageT *);
    void *m_res[13];
    HRESULT (WINAPI *CountBodies)(IMimeMessageT *, HANDLE, BYTE, ULONG *);
    void *m_res2[13];
    HRESULT (WINAPI *SetOption)(IMimeMessageT *, DWORD, const PROPVARIANT *);
    HRESULT (WINAPI *GetOption)(IMimeMessageT *, DWORD, PROPVARIANT *);
} IMimeMessageTVtbl;
struct IMimeMessageT { const IMimeMessageTVtbl *lpVtbl; };

typedef struct IInetProtoT IInetProtoT;
typedef struct IInetProtoTVtbl {
    HRESULT (WINAPI *QueryInterface)(IInetProtoT *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IInetProtoT *);
    ULONG   (WINAPI *Release)(IInetProtoT *);
    HRESULT (WINAPI *Start)(IInetProtoT *, LPCWSTR, void *, void *, DWORD, ULONG_PTR);
    HRESULT (WINAPI *Continue)(IInetProtoT *, void *);
    HRESULT (WINAPI *Abort)(IInetProtoT *, HRESULT, DWORD);
    HRESULT (WINAPI *Terminate)(IInetProtoT *, DWORD);
    HRESULT (WINAPI *Suspend)(IInetProtoT *);
    HRESULT (WINAPI *Resume)(IInetProtoT *);
    HRESULT (WINAPI *Read)(IInetProtoT *, void *, ULONG, ULONG *);
} IInetProtoTVtbl;
struct IInetProtoT { const IInetProtoTVtbl *lpVtbl; };

static int g_got_bindinfo = 0, g_got_mime = 0, g_got_cache = 0, g_got_data = 0, g_got_res = 0;
static IInetProtoT *g_active_proto = NULL;

typedef struct DummyBindInfo { void **lpVtbl; } DummyBindInfo;
static HRESULT WINAPI dbi_qi(void *t, REFIID r, void **p) { (void)t; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dbi_ar(void *t) { (void)t; return 2; }
static ULONG WINAPI dbi_rl(void *t) { (void)t; return 1; }
static HRESULT WINAPI dbi_get(void *t, DWORD *grf, void *bi) {
    (void)t;
    ULONG sz = *(ULONG *)bi;
    g_got_bindinfo = (sz == sizeof(BINDINFO));
    *grf = 0;
    return S_OK;
}
static HRESULT WINAPI dbi_str(void *t, ULONG u, LPWSTR *p, ULONG c, ULONG *f) { (void)t;(void)u;(void)p;(void)c;(void)f; return E_NOTIMPL; }
static void *g_dbi_vtbl[] = { dbi_qi, dbi_ar, dbi_rl, dbi_get, dbi_str };

static HRESULT WINAPI dsink_sw(void *t, void *p) { (void)t;(void)p; return E_NOTIMPL; }
static HRESULT WINAPI dsink_prog(void *t, ULONG code, LPCWSTR txt) {
    (void)t;
    if (code == 13 && txt && !wcscmp(txt, L"text/html")) g_got_mime = 1;
    if (code == 14 && txt && txt[0]) g_got_cache = 1;
    return S_OK;
}
static HRESULT WINAPI dsink_data(void *t, DWORD bscf, ULONG p, ULONG pm) {
    char buf[64]; ULONG rd = 0;
    (void)t; (void)p; (void)pm;
    if (bscf == 0x1F && g_active_proto) {
        HRESULT hr1 = g_active_proto->lpVtbl->Read(g_active_proto, buf, sizeof(buf) - 1, &rd);
        buf[rd] = 0;
        HRESULT hr2 = g_active_proto->lpVtbl->Read(g_active_proto, buf, sizeof(buf) - 1, &rd);
        if (hr1 == S_OK && !strcmp(buf, "<HTML></HTML>") && hr2 == S_FALSE) g_got_data = 1;
    }
    return S_OK;
}
static HRESULT WINAPI dsink_res(void *t, HRESULT hr, DWORD err, LPCWSTR s) {
    (void)t; (void)err; (void)s;
    if (hr == S_OK) g_got_res = 1;
    return S_OK;
}
static void *g_dsink_vtbl[] = { dbi_qi, dbi_ar, dbi_rl, dsink_sw, dsink_prog, dsink_data, dsink_res };

static void test_inetcomm_closure(void)
{
    HMODULE h = LoadLibraryA("inetcomm.dll");
    CHECK(h != NULL, "LoadLibrary(inetcomm.dll) failed: %lu", GetLastError());
    if (!h) return;

    typedef HRESULT (WINAPI *fn_MimeOleCreateMessage)(IUnknown *, IMimeMessageT **);
    fn_MimeOleCreateMessage pCreateMsg = (fn_MimeOleCreateMessage)GetProcAddress(h, "MimeOleCreateMessage");
    CHECK(pCreateMsg != NULL, "GetProcAddress(MimeOleCreateMessage)");
    if (!pCreateMsg) { FreeLibrary(h); return; }

    /* 1. IMimeBody GetClassID, IsType(IBT_EMPTY), QP decode + IStream::Read S_OK, PID<->Name props */
    IMimeBodyT *body = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_IMimeBody_t, NULL, CLSCTX_INPROC_SERVER, &IID_IMimeBody_t, (void **)&body);
    CHECK(hr == S_OK && body != NULL, "CoCreateInstance(IMimeBody): 0x%08lx", hr);
    if (body) {
        CLSID clsid = {0};
        CHECK(body->lpVtbl->GetClassID(body, &clsid) == S_OK && IsEqualGUID(&clsid, &IID_IMimeBody_t),
              "IMimeBody::GetClassID must return IID_IMimeBody");
        CHECK(body->lpVtbl->InitNew(body) == S_OK, "InitNew");
        CHECK(body->lpVtbl->IsType(body, 2 /* IBT_EMPTY */) == S_OK, "IsType(IBT_EMPTY) before SetData == S_OK");

        /* QP decode */
        IStream *in = NULL;
        CreateStreamOnHGlobal(NULL, TRUE, &in);
        const char *qp = " =3d=3D\"one\" \t=\r\ntw=  o=\nx3\n=34\r\n5";
        IStream_Write(in, qp, (ULONG)strlen(qp), NULL);
        LARGE_INTEGER z = {{0}};
        IStream_Seek(in, z, STREAM_SEEK_SET, NULL);
        CHECK(body->lpVtbl->SetData(body, 3 /* IET_QP */, "text", "plain", &IID_IStream, in) == S_OK, "SetData(IET_QP)");
        IStream_Release(in);
        CHECK(body->lpVtbl->IsType(body, 2 /* IBT_EMPTY */) == S_FALSE, "IsType(IBT_EMPTY) after SetData == S_FALSE");

        IStream *out = NULL;
        CHECK(body->lpVtbl->GetData(body, 0 /* IET_BINARY */, &out) == S_OK && out != NULL, "GetData(IET_BINARY)");
        if (out) {
            char buf[64] = {0};
            ULONG rd = 0;
            hr = IStream_Read(out, buf, sizeof(buf), &rd);
            const char *exp = " ==\"one\" \ttw=o=3\n4\r\n5";
            CHECK(hr == S_OK && rd == 21 && !memcmp(buf, exp, 21),
                  "QP Read hr=0x%08lx rd=%lu data='%.*s'", hr, rd, (int)rd, buf);
            IStream_Release(out);
        }

        /* PID <-> Name SetProp / GetProp / GetPropInfo / DeleteProp */
        PROPVARIANT pv;
        PropVariantInit(&pv);
        CHECK(body->lpVtbl->SetProp(body, NULL, 0, &pv) == E_INVALIDARG, "SetProp(NULL) -> E_INVALIDARG");
        CHECK(body->lpVtbl->SetProp(body, "Subject", 0, NULL) == E_INVALIDARG, "SetProp(val=NULL) -> E_INVALIDARG");
        pv.vt = VT_LPSTR;
        pv.pszVal = (LPSTR)CoTaskMemAlloc(11);
        strcpy(pv.pszVal, "wine topic");
        CHECK(body->lpVtbl->SetProp(body, (LPCSTR)(uintptr_t)5 /* PID_HDR_SUBJECT */, 0, &pv) == S_OK, "SetProp(PID_HDR_SUBJECT)");
        CHECK(body->lpVtbl->SetProp(body, (LPCSTR)(uintptr_t)124, 0, &pv) == (HRESULT)0x800CCE05L, "SetProp(PID 124) -> MIME_E_NOT_FOUND");
        PropVariantClear(&pv);

        pv.vt = VT_LPWSTR;
        hr = body->lpVtbl->GetProp(body, "Subject", 0, &pv);
        CHECK(hr == S_OK && pv.vt == VT_LPWSTR && !wcscmp(pv.pwszVal, L"wine topic"),
              "GetProp(Subject, VT_LPWSTR) hr=0x%08lx vt=%u", hr, pv.vt);
        PropVariantClear(&pv);

        MIMEPROPINFO_T info;
        memset(&info, 0xfe, sizeof(info));
        info.dwMask = 0x02 | 0x08 | 0x10;
        CHECK(body->lpVtbl->GetPropInfo(body, "Subject", &info) == S_OK && info.dwPropId == 5 && info.cValues == 0xfefefefe,
              "GetPropInfo(Subject) failed: pid=%lu cValues=0x%lx", info.dwPropId, info.cValues);
        CHECK(body->lpVtbl->DeleteProp(body, (LPCSTR)(uintptr_t)5) == S_OK, "DeleteProp(PID_HDR_SUBJECT)");
        CHECK(body->lpVtbl->GetProp(body, "Subject", 0, &pv) == (HRESULT)0x800CCE05L, "GetProp after DeleteProp -> NOT_FOUND");

        /* DeleteProp("Content-Type") clears cached pri_type_/sub_type_ so GetProp returns MIME_E_NOT_FOUND */
        pv.vt = VT_LPSTR; pv.pszVal = "text/plain";
        CHECK(body->lpVtbl->SetProp(body, "Content-Type", 0, &pv) == S_OK, "SetProp(Content-Type)");
        CHECK(body->lpVtbl->DeleteProp(body, "Content-Type") == S_OK, "DeleteProp(Content-Type)");
        PropVariantInit(&pv); pv.vt = VT_LPSTR;
        CHECK(body->lpVtbl->GetProp(body, "Content-Type", 0, &pv) == (HRESULT)0x800CCE05L,
              "GetProp(Content-Type) after DeleteProp -> MIME_E_NOT_FOUND");
        body->lpVtbl->Release(body);
    }

    /* 2. IMimeMessage CountBodies == 1 & SetOption/GetOption */
    IMimeMessageT *msg = NULL;
    CHECK(pCreateMsg(NULL, &msg) == S_OK && msg != NULL, "MimeOleCreateMessage");
    if (msg) {
        ULONG cnt = 0;
        CHECK(msg->lpVtbl->CountBodies(msg, (HANDLE)(intptr_t)-1, TRUE, &cnt) == S_OK && cnt == 1,
              "Fresh IMimeMessage CountBodies=%lu (expected 1)", cnt);
        PROPVARIANT pv;
        PropVariantInit(&pv);
        pv.vt = VT_BOOL; pv.boolVal = TRUE;
        CHECK(msg->lpVtbl->SetOption(msg, 0x000e000b /* OID_HIDE_TNEF_ATTACHMENTS */, &pv) == S_OK, "SetOption(HIDE_TNEF)");
        pv.vt = VT_LPSTR; pv.pszVal = (LPSTR)CoTaskMemAlloc(2); strcpy(pv.pszVal, "0");
        CHECK(msg->lpVtbl->SetOption(msg, 0x000e000b, &pv) == S_OK, "SetOption wrong VT ignored");
        PropVariantClear(&pv);
        CHECK(msg->lpVtbl->GetOption(msg, 0x000e000b, &pv) == S_OK && pv.vt == VT_BOOL && pv.boolVal == TRUE,
              "GetOption(HIDE_TNEF) preserved TRUE (vt=%u val=%d)", pv.vt, pv.boolVal);
        CHECK(msg->lpVtbl->SetOption(msg, 0xff00000a, &pv) == (HRESULT)0x800CCE20L,
              "SetOption(invalid OID) -> MIME_E_INVALID_OPTION_ID");

        /* String option ownership: survives caller buffer overwrite and returns independent copies */
        char optBuf[32];
        strcpy(optBuf, "owned-ansi");
        pv.vt = VT_LPSTR; pv.pszVal = optBuf;
        CHECK(msg->lpVtbl->SetOption(msg, 0x0010001e /* VT_LPSTR */, &pv) == S_OK, "SetOption(VT_LPSTR)");
        strcpy(optBuf, "CLOBBERED!");
        PROPVARIANT pv1, pv2;
        PropVariantInit(&pv1); PropVariantInit(&pv2);
        CHECK(msg->lpVtbl->GetOption(msg, 0x0010001e, &pv1) == S_OK && pv1.vt == VT_LPSTR &&
              pv1.pszVal && !strcmp(pv1.pszVal, "owned-ansi"),
              "GetOption(VT_LPSTR) #1 must survive overwrite");
        CHECK(msg->lpVtbl->GetOption(msg, 0x0010001e, &pv2) == S_OK && pv2.vt == VT_LPSTR &&
              pv2.pszVal && pv2.pszVal != pv1.pszVal && !strcmp(pv2.pszVal, "owned-ansi"),
              "GetOption(VT_LPSTR) #2 must return distinct copy");
        PropVariantClear(&pv1);
        PropVariantClear(&pv2);

        WCHAR woptBuf[32];
        wcscpy(woptBuf, L"owned-wide");
        pv.vt = VT_LPWSTR; pv.pwszVal = woptBuf;
        CHECK(msg->lpVtbl->SetOption(msg, 0x0010001f /* VT_LPWSTR */, &pv) == S_OK, "SetOption(VT_LPWSTR)");
        wcscpy(woptBuf, L"CLOBBERED!");
        CHECK(msg->lpVtbl->GetOption(msg, 0x0010001f, &pv1) == S_OK && pv1.vt == VT_LPWSTR &&
              pv1.pwszVal && !wcscmp(pv1.pwszVal, L"owned-wide"),
              "GetOption(VT_LPWSTR) must survive overwrite");
        PropVariantClear(&pv1);
        msg->lpVtbl->Release(msg);
    }

    /* 3. IMimeHtmlProtocol CLASS_E_NOAGGREGATION & local MHTML binding */
    IClassFactory *cf = NULL;
    hr = CoGetClassObject(&CLSID_IMimeHtmlProto_t, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf != NULL, "CoGetClassObject(MimeHtmlProtocol): 0x%08lx", hr);
    if (cf) {
        void *unk = NULL;
        hr = IClassFactory_CreateInstance(cf, (IUnknown *)(uintptr_t)0xdeadbeef, &IID_IInternetProtocol_t, &unk);
        CHECK(hr == CLASS_E_NOAGGREGATION, "MimeHtmlProtocol agg non-IUnknown hr=0x%08lx (expected CLASS_E_NOAGGREGATION)", hr);
        IClassFactory_Release(cf);
    }

    char path[MAX_PATH];
    GetTempPathA(sizeof(path), path);
    strcat(path, "w1317_test.mht");
    const char *mht =
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/related; boundary=\"--b1317\"\r\n\r\n"
        "----b1317\r\n"
        "Content-Type: text/html\r\n"
        "Content-Transfer-Encoding: quoted-printable\r\n\r\n"
        "<HTML></HTML>\r\n"
        "----b1317--";
    HANDLE hf = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFile(%s)", path);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, mht, (DWORD)strlen(mht), &wr, NULL);
        CloseHandle(hf);

        WCHAR url[MAX_PATH + 32];
        char urla[MAX_PATH + 32];
        snprintf(urla, sizeof(urla), "mhtml:file://%s", path);
        MultiByteToWideChar(CP_ACP, 0, urla, -1, url, MAX_PATH + 32);

        IInetProtoT *proto = NULL;
        hr = CoCreateInstance(&CLSID_IMimeHtmlProto_t, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol_t, (void **)&proto);
        CHECK(hr == S_OK && proto != NULL, "CoCreateInstance(IInternetProtocol): 0x%08lx", hr);
        if (proto) {
            DummyBindInfo bi = { g_dbi_vtbl }, sink = { g_dsink_vtbl };
            g_active_proto = proto;
            hr = proto->lpVtbl->Start(proto, url, &sink, &bi, 0, 0);
            CHECK(hr == S_OK && g_got_bindinfo && g_got_mime && g_got_cache && g_got_data && g_got_res,
                  "MHTML Start hr=0x%08lx flags=%d%d%d%d%d", hr, g_got_bindinfo, g_got_mime, g_got_cache, g_got_data, g_got_res);
            proto->lpVtbl->Release(proto);
        }
        DeleteFileA(path);
    }

    FreeLibrary(h);
}

int main(void)
{
    CoInitialize(NULL);
    test_webservices_closure();
    test_inetcomm_closure();
    CoUninitialize();
    printf("wave_1317_track3_conformance_closure: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("WAVE_1317 OK\n");
    return g_fail ? 1 : 0;
}
