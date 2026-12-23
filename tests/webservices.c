/*
 * webservices.c: comprehensive Win32 test suite for webservices.dll (WWSAPI).
 * Verifies all 193 exports, heap, error/fault, DateTime/FileTime, URL,
 * XML string/NCName/whitespace/dictionary, text+binary XML reader/writer,
 * typed serialization, XML buffer, canonicalization, SOAP message, HTTP &
 * NetTCP loopback channel/listener/service proxy, metadata/policy, security
 * token, and WsAsyncExecute.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <webservices.h>
#ifndef WS_E_INVALID_FORMAT
#define WS_E_INVALID_FORMAT    ((HRESULT)0x803d0000L)
#define WS_E_INVALID_OPERATION ((HRESULT)0x803d0003L)
#define WS_E_QUOTA_EXCEEDED    ((HRESULT)0x803d0008L)
#define WS_E_ENDPOINT_FAILURE  ((HRESULT)0x803d000fL)
#endif
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <math.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static const char *const kAll193Exports[193] = {
    "WsAbandonCall", "WsAbandonMessage", "WsAbortChannel", "WsAbortListener",
    "WsAbortServiceHost", "WsAbortServiceProxy", "WsAcceptChannel", "WsAddCustomHeader",
    "WsAddErrorString", "WsAddMappedHeader", "WsAddressMessage", "WsAlloc",
    "WsAsyncExecute", "WsCall", "WsCheckMustUnderstandHeaders", "WsCloseChannel",
    "WsCloseListener", "WsCloseServiceHost", "WsCloseServiceProxy", "WsCombineUrl",
    "WsCopyError", "WsCopyNode", "WsCreateChannel", "WsCreateChannelForListener",
    "WsCreateError", "WsCreateFaultFromError", "WsCreateHeap", "WsCreateListener",
    "WsCreateMessage", "WsCreateMessageForChannel", "WsCreateMetadata", "WsCreateReader",
    "WsCreateServiceEndpointFromTemplate", "WsCreateServiceHost", "WsCreateServiceProxy",
    "WsCreateServiceProxyFromTemplate", "WsCreateWriter", "WsCreateXmlBuffer",
    "WsCreateXmlSecurityToken", "WsDateTimeToFileTime", "WsDecodeUrl", "WsEncodeUrl",
    "WsEndReaderCanonicalization", "WsEndWriterCanonicalization", "WsFileTimeToDateTime",
    "WsFillBody", "WsFillReader", "WsFindAttribute", "WsFlushBody", "WsFlushWriter",
    "WsFreeChannel", "WsFreeError", "WsFreeHeap", "WsFreeListener", "WsFreeMessage",
    "WsFreeMetadata", "WsFreeReader", "WsFreeSecurityToken", "WsFreeServiceHost",
    "WsFreeServiceProxy", "WsFreeWriter", "WsGetChannelProperty", "WsGetCustomHeader",
    "WsGetDictionary", "WsGetErrorProperty", "WsGetErrorString", "WsGetFaultErrorDetail",
    "WsGetFaultErrorProperty", "WsGetHeader", "WsGetHeaderAttributes", "WsGetHeapProperty",
    "WsGetListenerProperty", "WsGetMappedHeader", "WsGetMessageProperty",
    "WsGetMetadataEndpoints", "WsGetMetadataProperty", "WsGetMissingMetadataDocumentAddress",
    "WsGetNamespaceFromPrefix", "WsGetOperationContextProperty", "WsGetPolicyAlternativeCount",
    "WsGetPolicyProperty", "WsGetPrefixFromNamespace", "WsGetReaderNode",
    "WsGetReaderPosition", "WsGetReaderProperty", "WsGetSecurityContextProperty",
    "WsGetSecurityTokenProperty", "WsGetServiceHostProperty", "WsGetServiceProxyProperty",
    "WsGetWriterPosition", "WsGetWriterProperty", "WsGetXmlAttribute", "WsInitializeMessage",
    "WsMarkHeaderAsUnderstood", "WsMatchPolicyAlternative", "WsMoveReader", "WsMoveWriter",
    "WsOpenChannel", "WsOpenListener", "WsOpenServiceHost", "WsOpenServiceProxy",
    "WsPullBytes", "WsPushBytes", "WsReadArray", "WsReadAttribute", "WsReadBody",
    "WsReadBytes", "WsReadChars", "WsReadCharsUtf8", "WsReadElement", "WsReadEndAttribute",
    "WsReadEndElement", "WsReadEndpointAddressExtension", "WsReadEnvelopeEnd",
    "WsReadEnvelopeStart", "WsReadMessageEnd", "WsReadMessageStart", "WsReadMetadata",
    "WsReadNode", "WsReadQualifiedName", "WsReadStartAttribute", "WsReadStartElement",
    "WsReadToStartElement", "WsReadType", "WsReadValue", "WsReadXmlBuffer",
    "WsReadXmlBufferFromBytes", "WsReceiveMessage", "WsRegisterOperationForCancel",
    "WsRemoveCustomHeader", "WsRemoveHeader", "WsRemoveMappedHeader", "WsRemoveNode",
    "WsRequestReply", "WsRequestSecurityToken", "WsResetChannel", "WsResetError",
    "WsResetHeap", "WsResetListener", "WsResetMessage", "WsResetMetadata",
    "WsResetServiceHost", "WsResetServiceProxy", "WsRevokeSecurityContext",
    "WsSendFaultMessageForError", "WsSendMessage", "WsSendReplyMessage",
    "WsSetChannelProperty", "WsSetErrorProperty", "WsSetFaultErrorDetail",
    "WsSetFaultErrorProperty", "WsSetHeader", "WsSetInput", "WsSetInputToBuffer",
    "WsSetListenerProperty", "WsSetMessageProperty", "WsSetOutput", "WsSetOutputToBuffer",
    "WsSetReaderPosition", "WsSetWriterPosition", "WsShutdownSessionChannel", "WsSkipNode",
    "WsStartReaderCanonicalization", "WsStartWriterCanonicalization", "WsTrimXmlWhitespace",
    "WsVerifyXmlNCName", "WsWriteArray", "WsWriteAttribute", "WsWriteBody", "WsWriteBytes",
    "WsWriteChars", "WsWriteCharsUtf8", "WsWriteElement", "WsWriteEndAttribute",
    "WsWriteEndCData", "WsWriteEndElement", "WsWriteEndStartElement", "WsWriteEnvelopeEnd",
    "WsWriteEnvelopeStart", "WsWriteMessageEnd", "WsWriteMessageStart", "WsWriteNode",
    "WsWriteQualifiedName", "WsWriteStartAttribute", "WsWriteStartCData",
    "WsWriteStartElement", "WsWriteText", "WsWriteType", "WsWriteValue", "WsWriteXmlBuffer",
    "WsWriteXmlBufferToBytes", "WsWriteXmlnsAttribute", "WsXmlStringEquals"
};

/* Dynamic prototypes for Windows SDK exports not declared in MinGW webservices.h */
typedef HRESULT (WINAPI *PFN_WsCopyError)(WS_ERROR *, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsTrimXmlWhitespace)(WCHAR *, ULONG, WCHAR **, ULONG *, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsVerifyXmlNCName)(const WCHAR *, ULONG, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsCreateFaultFromError)(WS_ERROR *, HRESULT, ULONG, WS_HEAP *, WS_FAULT *);
typedef HRESULT (WINAPI *PFN_WsSetFaultErrorDetail)(WS_ERROR *, const WS_ELEMENT_DESCRIPTION *, WS_WRITE_OPTION, const void *, ULONG);
typedef HRESULT (WINAPI *PFN_WsReadArray)(WS_XML_READER *, const WS_XML_STRING *, const WS_XML_STRING *, WS_VALUE_TYPE, void *, ULONG, ULONG, ULONG, ULONG *, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsReadXmlBufferFromBytes)(WS_XML_READER *, const WS_XML_READER_ENCODING *, const WS_XML_READER_PROPERTY *, ULONG, const void *, ULONG, WS_HEAP *, WS_XML_BUFFER **, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsCheckMustUnderstandHeaders)(WS_MESSAGE *, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsCreateMetadata)(const void *, ULONG, void **, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsReadMetadata)(void *, WS_XML_READER *, const WS_STRING *, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsGetMetadataEndpoints)(void *, void *, WS_ERROR *);
typedef void    (WINAPI *PFN_WsFreeMetadata)(void *);
typedef HRESULT (WINAPI *PFN_WsGetPolicyAlternativeCount)(void *, ULONG *, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsMatchPolicyAlternative)(void *, ULONG, void *, BOOL, WS_HEAP *, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsCreateXmlSecurityToken)(WS_XML_BUFFER *, void *, const void *, ULONG, void **, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsGetSecurityTokenProperty)(void *, ULONG, void *, ULONG, WS_HEAP *, WS_ERROR *);
typedef void    (WINAPI *PFN_WsFreeSecurityToken)(void *);
typedef HRESULT (WINAPI *PFN_WsReadEndpointAddressExtension)(WS_XML_READER *, WS_ENDPOINT_ADDRESS *, ULONG, WS_READ_OPTION, WS_HEAP *, void *, ULONG, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsCreateServiceProxyFromTemplate)(WS_CHANNEL_TYPE, const WS_PROXY_PROPERTY *, ULONG, ULONG, void *, ULONG, const void *, ULONG, WS_SERVICE_PROXY **, WS_ERROR *);
typedef struct _TEST_ASYNC_OP TEST_ASYNC_OP;
typedef HRESULT (WINAPI *PFN_TEST_ASYNC_FN)(HRESULT, WS_CALLBACK_MODEL, void *, TEST_ASYNC_OP *, const WS_ASYNC_CONTEXT *, WS_ERROR *);
struct _TEST_ASYNC_OP { PFN_TEST_ASYNC_FN function; };
typedef struct { void *i[5]; } TEST_ASYNC_STATE;
typedef HRESULT (WINAPI *PFN_WsAsyncExecute)(TEST_ASYNC_STATE *, PFN_TEST_ASYNC_FN, WS_CALLBACK_MODEL, void *, const WS_ASYNC_CONTEXT *, WS_ERROR *);

static void test_all_exports(HMODULE hMod) {
    CHECK(hMod != NULL, "LoadLibraryA(webservices.dll) failed");
    for (int i = 0; i < 193; ++i) {
        FARPROC p = GetProcAddress(hMod, kAll193Exports[i]);
        CHECK(p != NULL, "missing export #%d: %s", i, kAll193Exports[i]);
    }
}

static void test_heap_and_error(HMODULE hMod) {
    WS_HEAP *heap = NULL;
    HRESULT hr = WsCreateHeap(256, 64, NULL, 0, &heap, NULL);
    CHECK(hr == S_OK && heap != NULL, "WsCreateHeap failed: 0x%08lx", (unsigned long)hr);

    SIZE_T maxSz = 0, reqSz = 0;
    CHECK(WsGetHeapProperty(heap, WS_HEAP_PROPERTY_MAX_SIZE, &maxSz, sizeof(maxSz), NULL) == S_OK && maxSz == 256,
          "WS_HEAP_PROPERTY_MAX_SIZE mismatch");
    void *p1 = NULL, *p2 = NULL;
    CHECK(WsAlloc(heap, 100, &p1, NULL) == S_OK && p1 != NULL, "WsAlloc(100) failed");
    CHECK(WsAlloc(heap, 200, &p2, NULL) == WS_E_QUOTA_EXCEEDED, "WsAlloc(200) should exceed quota");
    CHECK(WsGetHeapProperty(heap, WS_HEAP_PROPERTY_REQUESTED_SIZE, &reqSz, sizeof(reqSz), NULL) == S_OK && reqSz == 100,
          "WS_HEAP_PROPERTY_REQUESTED_SIZE mismatch");
    CHECK(WsResetHeap(heap, NULL) == S_OK, "WsResetHeap failed");
    CHECK(WsAlloc(heap, 200, &p2, NULL) == S_OK && p2 != NULL, "WsAlloc(200) after reset failed");
    WsFreeHeap(heap);

    /* Error & fault error */
    WS_ERROR *err = NULL, *err2 = NULL;
    WORD lang = 0x0409;
    WS_ERROR_PROPERTY ep = { WS_ERROR_PROPERTY_LANGID, &lang, sizeof(lang) };
    CHECK(WsCreateError(&ep, 1, &err) == S_OK && err != NULL, "WsCreateError failed");
    CHECK(WsSetErrorProperty(err, WS_ERROR_PROPERTY_LANGID, &lang, sizeof(lang)) == WS_E_INVALID_OPERATION,
          "setting LANGID post-create must fail with WS_E_INVALID_OPERATION");
    HRESULT orig = WS_E_INVALID_FORMAT;
    CHECK(WsSetErrorProperty(err, WS_ERROR_PROPERTY_ORIGINAL_ERROR_CODE, &orig, sizeof(orig)) == S_OK,
          "WsSetErrorProperty orig code failed");
    WCHAR msg1[] = L"First error string";
    WS_STRING s1 = WS_STRING_VALUE(msg1);
    CHECK(WsAddErrorString(err, &s1) == S_OK, "WsAddErrorString failed");
    ULONG cnt = 0;
    CHECK(WsGetErrorProperty(err, WS_ERROR_PROPERTY_STRING_COUNT, &cnt, sizeof(cnt)) == S_OK && cnt == 1,
          "error string count mismatch");
    WS_STRING got = {0};
    CHECK(WsGetErrorString(err, 0, &got) == S_OK && got.length == s1.length && memcmp(got.chars, s1.chars, s1.length * 2) == 0,
          "WsGetErrorString mismatch");

    PFN_WsCopyError pCopyError = (PFN_WsCopyError)GetProcAddress(hMod, "WsCopyError");
    CHECK(WsCreateError(NULL, 0, &err2) == S_OK, "WsCreateError 2 failed");
    CHECK(pCopyError(err, err2) == S_OK, "WsCopyError failed");
    ULONG cnt2 = 0;
    CHECK(WsGetErrorProperty(err2, WS_ERROR_PROPERTY_STRING_COUNT, &cnt2, sizeof(cnt2)) == S_OK && cnt2 == 1,
          "WsCopyError string count mismatch");

    /* Set/Get Fault Detail + CreateFaultFromError */
    PFN_WsSetFaultErrorDetail pSetDetail = (PFN_WsSetFaultErrorDetail)GetProcAddress(hMod, "WsSetFaultErrorDetail");
    PFN_WsCreateFaultFromError pCreateFault = (PFN_WsCreateFaultFromError)GetProcAddress(hMod, "WsCreateFaultFromError");
    WS_XML_STRING detLoc = WS_XML_STRING_VALUE("Code");
    WS_XML_STRING detNs = WS_XML_STRING_VALUE("urn:test");
    WS_ELEMENT_DESCRIPTION detDesc = { &detLoc, &detNs, WS_INT32_TYPE, NULL };
    int detIn = 4242, detOut = 0;
    CHECK(pSetDetail(err, &detDesc, WS_WRITE_REQUIRED_VALUE, &detIn, sizeof(detIn)) == S_OK,
          "WsSetFaultErrorDetail failed");
    WS_FAULT_DETAIL_DESCRIPTION fdd = { NULL, &detDesc };
    WS_HEAP *fheap = NULL;
    CHECK(WsCreateHeap(65536, 0, NULL, 0, &fheap, NULL) == S_OK, "fheap create");
    CHECK(WsGetFaultErrorDetail(err, &fdd, WS_READ_REQUIRED_VALUE, fheap, &detOut, sizeof(detOut)) == S_OK && detOut == 4242,
          "WsGetFaultErrorDetail mismatch: %d", detOut);
    WS_FAULT fault = {0};
    CHECK(pCreateFault(err2, WS_E_ENDPOINT_FAILURE, 1, fheap, &fault) == S_OK && fault.code != NULL && fault.reasonCount == 1,
          "WsCreateFaultFromError failed");
    WsFreeHeap(fheap);
    WsFreeError(err2);
    WsFreeError(err);
}

static void test_datetime_url_and_strings(HMODULE hMod) {
    /* DateTime <-> FileTime */
    FILETIME ftIn = { 0x12345678u, 0x01DB0000u };
    WS_DATETIME dt = {0};
    FILETIME ftOut = {0};
    CHECK(WsFileTimeToDateTime(&ftIn, &dt, NULL) == S_OK && dt.format == WS_DATETIME_FORMAT_UTC,
          "WsFileTimeToDateTime failed");
    CHECK(WsDateTimeToFileTime(&dt, &ftOut, NULL) == S_OK &&
          ftOut.dwLowDateTime == ftIn.dwLowDateTime && ftOut.dwHighDateTime == ftIn.dwHighDateTime,
          "WsDateTimeToFileTime round-trip failed");
    WS_DATETIME badDt = { 100, WS_DATETIME_FORMAT_UTC };
    CHECK(WsDateTimeToFileTime(&badDt, &ftOut, NULL) == WS_E_INVALID_FORMAT, "pre-1601 datetime should fail");

    /* URL Decode / Encode / Combine */
    WS_HEAP *heap = NULL;
    CHECK(WsCreateHeap(65536, 0, NULL, 0, &heap, NULL) == S_OK, "url heap");
    WCHAR rawUrl[] = L"http://example.com:8080/a/b/../c?k=1#frag";
    WS_STRING urlStr = WS_STRING_VALUE(rawUrl);
    WS_URL *decoded = NULL;
    CHECK(WsDecodeUrl(&urlStr, WS_URL_FLAGS_ZERO_TERMINATE, heap, &decoded, NULL) == E_INVALIDARG,
          "WsDecodeUrl with ZERO_TERMINATE must return E_INVALIDARG");
    CHECK(WsDecodeUrl(&urlStr, 0, heap, &decoded, NULL) == S_OK && decoded != NULL,
          "WsDecodeUrl failed");
    CHECK(decoded->scheme == WS_URL_HTTP_SCHEME_TYPE, "scheme mismatch");
    WS_HTTP_URL *hu = (WS_HTTP_URL *)decoded;
    CHECK(hu->port == 8080 &&
          hu->host.length == 11 && wcsncmp(hu->host.chars, L"example.com", 11) == 0 &&
          hu->path.length == 4 && wcsncmp(hu->path.chars, L"/a/c", 4) == 0 &&
          hu->query.length == 3 && wcsncmp(hu->query.chars, L"k=1", 3) == 0 &&
          hu->fragment.length == 4 && wcsncmp(hu->fragment.chars, L"frag", 4) == 0,
          "WsDecodeUrl fields mismatch");

    WS_STRING encoded = {0};
    CHECK(WsEncodeUrl(decoded, WS_URL_FLAGS_ZERO_TERMINATE, heap, &encoded, NULL) == S_OK &&
          encoded.length == 37 && wcscmp(encoded.chars, L"http://example.com:8080/a/c?k=1#frag") == 0,
          "WsEncodeUrl mismatch");

    WCHAR baseW[] = L"https://api.example.org/v1/items/list";
    WCHAR relW[] = L"../status?ok=true";
    WS_STRING baseS = WS_STRING_VALUE(baseW), relS = WS_STRING_VALUE(relW), comb = {0};
    CHECK(WsCombineUrl(&baseS, &relS, WS_URL_FLAGS_ZERO_TERMINATE, heap, &comb, NULL) == S_OK &&
          wcscmp(comb.chars, L"https://api.example.org/v1/status?ok=true") == 0,
          "WsCombineUrl mismatch");

    /* Dictionary, XmlStringEquals, TrimXmlWhitespace, VerifyXmlNCName */
    WS_XML_DICTIONARY *dict = NULL;
    CHECK(WsGetDictionary(WS_ENCODING_XML_BINARY_1, &dict, NULL) == S_OK && dict != NULL && dict->stringCount == 488,
          "WsGetDictionary failed");
    WS_XML_STRING a = WS_XML_STRING_VALUE("Envelope");
    WS_XML_STRING b = WS_XML_STRING_VALUE("Envelope");
    WS_XML_STRING c = WS_XML_STRING_VALUE("Header");
    CHECK(WsXmlStringEquals(&a, &b, NULL) == S_OK && WsXmlStringEquals(&a, &c, NULL) == S_FALSE,
          "WsXmlStringEquals mismatch");

    PFN_WsTrimXmlWhitespace pTrim = (PFN_WsTrimXmlWhitespace)GetProcAddress(hMod, "WsTrimXmlWhitespace");
    PFN_WsVerifyXmlNCName pNc = (PFN_WsVerifyXmlNCName)GetProcAddress(hMod, "WsVerifyXmlNCName");
    WCHAR padded[] = L" \t\r\nhello world  \n";
    WCHAR *trimmed = NULL; ULONG trimLen = 0;
    CHECK(pTrim(padded, (ULONG)wcslen(padded), &trimmed, &trimLen, NULL) == S_OK &&
          trimLen == 11 && wcsncmp(trimmed, L"hello world", 11) == 0,
          "WsTrimXmlWhitespace failed");
    CHECK(pNc(L"Valid_Name-1.0", 14, NULL) == S_OK, "WsVerifyXmlNCName valid failed");
    CHECK(pNc(L"bad:name", 8, NULL) == WS_E_INVALID_FORMAT, "WsVerifyXmlNCName colon must fail");
    CHECK(pNc(L"1bad", 4, NULL) == WS_E_INVALID_FORMAT, "WsVerifyXmlNCName leading digit must fail");

    WsFreeHeap(heap);
}

typedef struct {
    int id;
    WCHAR *name;
    int score;
} TestPerson;

static void test_xml_text_binary_and_serialization(HMODULE hMod) {
    WS_HEAP *heap = NULL;
    CHECK(WsCreateHeap(256 * 1024, 0, NULL, 0, &heap, NULL) == S_OK, "xml heap");

    WS_XML_WRITER *writer = NULL;
    WS_XML_READER *reader = NULL;
    CHECK(WsCreateWriter(NULL, 0, &writer, NULL) == S_OK, "WsCreateWriter");
    CHECK(WsCreateReader(NULL, 0, &reader, NULL) == S_OK, "WsCreateReader");

    /* 1. Text UTF-8 XML write + read + array + attributes + bytes */
    WS_XML_WRITER_TEXT_ENCODING wEnc = { { WS_XML_WRITER_ENCODING_TYPE_TEXT }, WS_CHARSET_UTF8 };
    WS_XML_WRITER_BUFFER_OUTPUT wOut = { { WS_XML_WRITER_OUTPUT_TYPE_BUFFER } };
    CHECK(WsSetOutput(writer, &wEnc.encoding, &wOut.output, NULL, 0, NULL) == S_OK, "WsSetOutput text");

    WS_XML_STRING rootLoc = WS_XML_STRING_VALUE("Root");
    WS_XML_STRING rootNs = WS_XML_STRING_VALUE("urn:titania:test");
    WS_XML_STRING pfxT = WS_XML_STRING_VALUE("t");
    WS_XML_STRING attrLoc = WS_XML_STRING_VALUE("ver");
    WS_XML_STRING emptyNs = { 0, NULL, NULL, 0 };
    WS_XML_STRING itemLoc = WS_XML_STRING_VALUE("N");
    WS_XML_STRING binLoc = WS_XML_STRING_VALUE("Bin");

    CHECK(WsWriteStartElement(writer, &pfxT, &rootLoc, &rootNs, NULL) == S_OK, "start Root");
    CHECK(WsWriteStartAttribute(writer, NULL, &attrLoc, &emptyNs, FALSE, NULL) == S_OK, "start attr");
    int verIn = 7;
    CHECK(WsWriteValue(writer, WS_INT32_VALUE_TYPE, &verIn, sizeof(verIn), NULL) == S_OK, "write attr val");
    CHECK(WsWriteEndAttribute(writer, NULL) == S_OK, "end attr");
    int arrIn[3] = { 10, 20, 30 };
    CHECK(WsWriteArray(writer, &itemLoc, &rootNs, WS_INT32_VALUE_TYPE, arrIn, sizeof(arrIn), 0, 3, NULL) == S_OK, "WsWriteArray");
    BYTE rawBin[5] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x42 };
    CHECK(WsWriteStartElement(writer, &pfxT, &binLoc, &rootNs, NULL) == S_OK, "start Bin");
    CHECK(WsWriteBytes(writer, rawBin, sizeof(rawBin), NULL) == S_OK, "WsWriteBytes");
    CHECK(WsWriteEndElement(writer, NULL) == S_OK, "end Bin");
    CHECK(WsWriteEndElement(writer, NULL) == S_OK, "end Root");

    WS_BYTES xmlBytes = {0};
    CHECK(WsGetWriterProperty(writer, WS_XML_WRITER_PROPERTY_BYTES, &xmlBytes, sizeof(xmlBytes), NULL) == S_OK && xmlBytes.length > 0,
          "WS_XML_WRITER_PROPERTY_BYTES failed");

    WS_XML_READER_TEXT_ENCODING rEnc = { { WS_XML_READER_ENCODING_TYPE_TEXT }, WS_CHARSET_AUTO };
    WS_XML_READER_BUFFER_INPUT rIn = { { WS_XML_READER_INPUT_TYPE_BUFFER }, xmlBytes.bytes, xmlBytes.length };
    CHECK(WsSetInput(reader, &rEnc.encoding, &rIn.input, NULL, 0, NULL) == S_OK, "WsSetInput text");
    CHECK(WsReadToStartElement(reader, &rootLoc, &rootNs, NULL, NULL) == S_OK, "WsReadToStartElement Root");
    ULONG aIdx = 999;
    CHECK(WsFindAttribute(reader, &attrLoc, &emptyNs, TRUE, &aIdx, NULL) == S_OK, "WsFindAttribute ver");
    int verOut = 0;
    CHECK(WsReadStartAttribute(reader, aIdx, NULL) == S_OK &&
          WsReadValue(reader, WS_INT32_VALUE_TYPE, &verOut, sizeof(verOut), NULL) == S_OK &&
          WsReadEndAttribute(reader, NULL) == S_OK && verOut == 7,
          "attribute int32 read mismatch: %d", verOut);
    CHECK(WsReadStartElement(reader, NULL) == S_OK, "enter Root");

    PFN_WsReadArray pReadArray = (PFN_WsReadArray)GetProcAddress(hMod, "WsReadArray");
    int arrOut[4] = {0}; ULONG actualArr = 0;
    CHECK(pReadArray(reader, &itemLoc, &rootNs, WS_INT32_VALUE_TYPE, arrOut, sizeof(arrOut), 0, 4, &actualArr, NULL) == S_OK &&
          actualArr == 3 && arrOut[0] == 10 && arrOut[1] == 20 && arrOut[2] == 30,
          "WsReadArray mismatch (count=%lu)", (unsigned long)actualArr);
    CHECK(WsReadToStartElement(reader, &binLoc, &rootNs, NULL, NULL) == S_OK &&
          WsReadStartElement(reader, NULL) == S_OK, "enter Bin");
    BYTE binOut[16] = {0}; ULONG binLen = 0;
    CHECK(WsReadBytes(reader, binOut, sizeof(binOut), &binLen, NULL) == S_OK &&
          binLen == 5 && memcmp(binOut, rawBin, 5) == 0,
          "WsReadBytes mismatch (len=%lu)", (unsigned long)binLen);
    CHECK(WsReadEndElement(reader, NULL) == S_OK && WsReadEndElement(reader, NULL) == S_OK, "close Bin & Root");

    /* 2. MC-NBFX Binary XML round-trip with static dictionary + typed values */
    WS_XML_DICTIONARY *sdict = NULL;
    WsGetDictionary(WS_ENCODING_XML_BINARY_1, &sdict, NULL);
    WS_XML_WRITER_BINARY_ENCODING wbEnc = { { WS_XML_WRITER_ENCODING_TYPE_BINARY }, sdict, NULL, NULL };
    CHECK(WsSetOutput(writer, &wbEnc.encoding, &wOut.output, NULL, 0, NULL) == S_OK, "WsSetOutput binary");

    WS_XML_STRING envLoc = WS_XML_STRING_VALUE("Envelope");
    WS_XML_STRING soapNs = WS_XML_STRING_VALUE("http://www.w3.org/2003/05/soap-envelope");
    WS_XML_STRING gLoc = WS_XML_STRING_VALUE("GuidVal");
    WS_XML_STRING dLoc = WS_XML_STRING_VALUE("DoubleVal");
    GUID gIn = { 0x11223344u, 0x5566u, 0x7788u, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    double dIn = 3.141592653589793;

    CHECK(WsWriteStartElement(writer, NULL, &envLoc, &soapNs, NULL) == S_OK, "bin start Envelope");
    CHECK(WsWriteStartElement(writer, NULL, &gLoc, &soapNs, NULL) == S_OK &&
          WsWriteValue(writer, WS_GUID_VALUE_TYPE, &gIn, sizeof(gIn), NULL) == S_OK &&
          WsWriteEndElement(writer, NULL) == S_OK, "bin write GUID");
    CHECK(WsWriteStartElement(writer, NULL, &dLoc, &soapNs, NULL) == S_OK &&
          WsWriteValue(writer, WS_DOUBLE_VALUE_TYPE, &dIn, sizeof(dIn), NULL) == S_OK &&
          WsWriteEndElement(writer, NULL) == S_OK, "bin write double");
    CHECK(WsWriteEndElement(writer, NULL) == S_OK, "bin end Envelope");

    WS_BYTES binXml = {0};
    CHECK(WsGetWriterProperty(writer, WS_XML_WRITER_PROPERTY_BYTES, &binXml, sizeof(binXml), NULL) == S_OK && binXml.length > 0,
          "binary XML bytes empty");

    WS_XML_READER_BINARY_ENCODING rbEnc = { { WS_XML_READER_ENCODING_TYPE_BINARY }, sdict, NULL };
    WS_XML_READER_BUFFER_INPUT rbIn = { { WS_XML_READER_INPUT_TYPE_BUFFER }, binXml.bytes, binXml.length };
    CHECK(WsSetInput(reader, &rbEnc.encoding, &rbIn.input, NULL, 0, NULL) == S_OK, "WsSetInput binary");
    CHECK(WsReadToStartElement(reader, &envLoc, &soapNs, NULL, NULL) == S_OK &&
          WsReadStartElement(reader, NULL) == S_OK, "bin read Envelope");
    GUID gOut = {0}; double dOut = 0.0;
    CHECK(WsReadToStartElement(reader, &gLoc, &soapNs, NULL, NULL) == S_OK &&
          WsReadStartElement(reader, NULL) == S_OK &&
          WsReadValue(reader, WS_GUID_VALUE_TYPE, &gOut, sizeof(gOut), NULL) == S_OK &&
          WsReadEndElement(reader, NULL) == S_OK && memcmp(&gIn, &gOut, sizeof(GUID)) == 0,
          "bin GUID round-trip mismatch");
    CHECK(WsReadToStartElement(reader, &dLoc, &soapNs, NULL, NULL) == S_OK &&
          WsReadStartElement(reader, NULL) == S_OK &&
          WsReadValue(reader, WS_DOUBLE_VALUE_TYPE, &dOut, sizeof(dOut), NULL) == S_OK &&
          WsReadEndElement(reader, NULL) == S_OK && fabs(dOut - dIn) < 1e-12,
          "bin double round-trip mismatch");

    /* 3. Struct Serialization + XML Buffer round-trip */
    WS_XML_STRING pLoc = WS_XML_STRING_VALUE("Person");
    WS_XML_STRING fIdLoc = WS_XML_STRING_VALUE("id");
    WS_XML_STRING fNameLoc = WS_XML_STRING_VALUE("Name");
    WS_XML_STRING fScoreLoc = WS_XML_STRING_VALUE("Score");
    WS_FIELD_DESCRIPTION fId = { WS_ATTRIBUTE_FIELD_MAPPING, &fIdLoc, &emptyNs, WS_INT32_TYPE, NULL, offsetof(TestPerson, id), 0, NULL, 0, NULL, NULL, NULL };
    WS_FIELD_DESCRIPTION fName = { WS_ELEMENT_FIELD_MAPPING, &fNameLoc, &rootNs, WS_WSZ_TYPE, NULL, offsetof(TestPerson, name), 0, NULL, 0, NULL, NULL, NULL };
    WS_FIELD_DESCRIPTION fScore = { WS_ELEMENT_FIELD_MAPPING, &fScoreLoc, &rootNs, WS_INT32_TYPE, NULL, offsetof(TestPerson, score), 0, NULL, 0, NULL, NULL, NULL };
    WS_FIELD_DESCRIPTION *pFields[3] = { &fId, &fName, &fScore };
    WS_STRUCT_DESCRIPTION pStruct = { sizeof(TestPerson), 4, pFields, 3, &pLoc, &rootNs, NULL, NULL, 0, 0 };
    WS_ELEMENT_DESCRIPTION pElem = { &pLoc, &rootNs, WS_STRUCT_TYPE, &pStruct };

    WS_XML_BUFFER *xbuf = NULL;
    CHECK(WsCreateXmlBuffer(heap, NULL, 0, &xbuf, NULL) == S_OK, "WsCreateXmlBuffer");
    CHECK(WsSetOutputToBuffer(writer, xbuf, NULL, 0, NULL) == S_OK, "WsSetOutputToBuffer");
    TestPerson personIn = { 99, L"Alice", 1337 };
    CHECK(WsWriteElement(writer, &pElem, WS_WRITE_REQUIRED_VALUE, &personIn, sizeof(personIn), NULL) == S_OK,
          "WsWriteElement struct");

    void *serBytes = NULL; ULONG serLen = 0;
    CHECK(WsWriteXmlBufferToBytes(writer, xbuf, &wEnc.encoding, NULL, 0, heap, &serBytes, &serLen, NULL) == S_OK && serLen > 0,
          "WsWriteXmlBufferToBytes");

    PFN_WsReadXmlBufferFromBytes pBufFromBytes = (PFN_WsReadXmlBufferFromBytes)GetProcAddress(hMod, "WsReadXmlBufferFromBytes");
    WS_XML_BUFFER *xbuf2 = NULL;
    CHECK(pBufFromBytes(reader, &rEnc.encoding, NULL, 0, serBytes, serLen, heap, &xbuf2, NULL) == S_OK && xbuf2 != NULL,
          "WsReadXmlBufferFromBytes");
    CHECK(WsSetInputToBuffer(reader, xbuf2, NULL, 0, NULL) == S_OK, "WsSetInputToBuffer");
    TestPerson personOut = {0};
    CHECK(WsReadElement(reader, &pElem, WS_READ_REQUIRED_VALUE, heap, &personOut, sizeof(personOut), NULL) == S_OK &&
          personOut.id == 99 && personOut.score == 1337 && personOut.name && wcscmp(personOut.name, L"Alice") == 0,
          "Struct round-trip mismatch: id=%d score=%d", personOut.id, personOut.score);

    WsFreeReader(reader);
    WsFreeWriter(writer);
    WsFreeHeap(heap);
}

static void test_soap_message(HMODULE hMod) {
    WS_MESSAGE *msgOut = NULL, *msgIn = NULL;
    CHECK(WsCreateMessage(WS_ENVELOPE_VERSION_SOAP_1_2, WS_ADDRESSING_VERSION_1_0, NULL, 0, &msgOut, NULL) == S_OK,
          "WsCreateMessage out");
    CHECK(WsInitializeMessage(msgOut, WS_REQUEST_MESSAGE, NULL, NULL) == S_OK, "WsInitializeMessage");

    WS_XML_STRING act = WS_XML_STRING_VALUE("urn:titania:Echo");
    CHECK(WsSetHeader(msgOut, WS_ACTION_HEADER, WS_XML_STRING_TYPE, WS_WRITE_REQUIRED_VALUE, &act, sizeof(act), NULL) == S_OK,
          "WsSetHeader Action");

    WCHAR toUrl[] = L"http://127.0.0.1/echo";
    WS_ENDPOINT_ADDRESS ep = { WS_STRING_VALUE(toUrl), NULL, NULL, NULL };
    CHECK(WsAddressMessage(msgOut, &ep, NULL) == S_OK, "WsAddressMessage");

    WS_XML_STRING hdrLoc = WS_XML_STRING_VALUE("Token");
    WS_XML_STRING hdrNs = WS_XML_STRING_VALUE("urn:titania:hdr");
    WS_ELEMENT_DESCRIPTION hdrDesc = { &hdrLoc, &hdrNs, WS_INT32_TYPE, NULL };
    int tokIn = 555;
    CHECK(WsAddCustomHeader(msgOut, &hdrDesc, WS_WRITE_REQUIRED_VALUE, &tokIn, sizeof(tokIn),
                            WS_MUST_UNDERSTAND_HEADER_ATTRIBUTE, NULL) == S_OK, "WsAddCustomHeader");

    WS_XML_WRITER *w = NULL;
    WS_XML_WRITER_TEXT_ENCODING wEnc = { { WS_XML_WRITER_ENCODING_TYPE_TEXT }, WS_CHARSET_UTF8 };
    WS_XML_WRITER_BUFFER_OUTPUT wOut = { { WS_XML_WRITER_OUTPUT_TYPE_BUFFER } };
    CHECK(WsCreateWriter(NULL, 0, &w, NULL) == S_OK && WsSetOutput(w, &wEnc.encoding, &wOut.output, NULL, 0, NULL) == S_OK,
          "soap writer");
    WS_XML_STRING bodyLoc = WS_XML_STRING_VALUE("EchoVal");
    WS_XML_STRING bodyNs = WS_XML_STRING_VALUE("urn:titania:body");
    WS_ELEMENT_DESCRIPTION bodyDesc = { &bodyLoc, &bodyNs, WS_INT32_TYPE, NULL };
    int valIn = 8888;
    CHECK(WsWriteEnvelopeStart(msgOut, w, NULL, NULL, NULL) == S_OK &&
          WsWriteBody(msgOut, &bodyDesc, WS_WRITE_REQUIRED_VALUE, &valIn, sizeof(valIn), NULL) == S_OK &&
          WsWriteEnvelopeEnd(msgOut, NULL) == S_OK, "soap write envelope");

    WS_BYTES envBytes = {0};
    CHECK(WsGetWriterProperty(w, WS_XML_WRITER_PROPERTY_BYTES, &envBytes, sizeof(envBytes), NULL) == S_OK, "soap bytes");

    WS_XML_READER *r = NULL;
    WS_XML_READER_TEXT_ENCODING rEnc = { { WS_XML_READER_ENCODING_TYPE_TEXT }, WS_CHARSET_AUTO };
    WS_XML_READER_BUFFER_INPUT rIn = { { WS_XML_READER_INPUT_TYPE_BUFFER }, envBytes.bytes, envBytes.length };
    CHECK(WsCreateReader(NULL, 0, &r, NULL) == S_OK && WsSetInput(r, &rEnc.encoding, &rIn.input, NULL, 0, NULL) == S_OK,
          "soap reader");
    CHECK(WsCreateMessage(WS_ENVELOPE_VERSION_SOAP_1_2, WS_ADDRESSING_VERSION_1_0, NULL, 0, &msgIn, NULL) == S_OK,
          "WsCreateMessage in");
    CHECK(WsReadEnvelopeStart(msgIn, r, NULL, NULL, NULL) == S_OK, "WsReadEnvelopeStart");

    WS_HEAP *heap = NULL;
    WsCreateHeap(65536, 0, NULL, 0, &heap, NULL);
    WS_XML_STRING actOut = {0};
    CHECK(WsGetHeader(msgIn, WS_ACTION_HEADER, WS_XML_STRING_TYPE, WS_READ_REQUIRED_VALUE, heap, &actOut, sizeof(actOut), NULL) == S_OK &&
          WsXmlStringEquals(&act, &actOut, NULL) == S_OK, "WsGetHeader Action mismatch");

    PFN_WsCheckMustUnderstandHeaders pCheckMu = (PFN_WsCheckMustUnderstandHeaders)GetProcAddress(hMod, "WsCheckMustUnderstandHeaders");
    CHECK(pCheckMu(msgIn, NULL) == WS_E_INVALID_FORMAT, "mustUnderstand header not yet read should fail");

    int tokOut = 0; ULONG hdrAttrs = 0;
    CHECK(WsGetCustomHeader(msgIn, &hdrDesc, WS_SINGLETON_HEADER, 0, WS_READ_REQUIRED_VALUE,
                            heap, &tokOut, sizeof(tokOut), &hdrAttrs, NULL) == S_OK &&
          tokOut == 555 && (hdrAttrs & WS_MUST_UNDERSTAND_HEADER_ATTRIBUTE),
          "WsGetCustomHeader mismatch: tok=%d attrs=0x%lx", tokOut, (unsigned long)hdrAttrs);
    CHECK(pCheckMu(msgIn, NULL) == S_OK, "mustUnderstand after reading should succeed");

    int valOut = 0;
    CHECK(WsReadBody(msgIn, &bodyDesc, WS_READ_REQUIRED_VALUE, heap, &valOut, sizeof(valOut), NULL) == S_OK &&
          valOut == 8888, "WsReadBody mismatch: %d", valOut);
    CHECK(WsReadEnvelopeEnd(msgIn, NULL) == S_OK, "WsReadEnvelopeEnd");

    WsFreeHeap(heap);
    WsFreeReader(r);
    WsFreeWriter(w);
    WsFreeMessage(msgIn);
    WsFreeMessage(msgOut);
}

/* a mustUnderstand that does not parse in one header does not hide the next header, nor the value beside it */
static void test_malformed_must_understand(HMODULE hMod) {
    static const char env[] =
        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:h=\"urn:titania:hdr\"><s:Header>"
        "<h:A s:mustUnderstand=\"maybe\">1</h:A><h:B s:mustUnderstand=\"1\">2</h:B></s:Header><s:Body/></s:Envelope>";
    PFN_WsCheckMustUnderstandHeaders pCheckMu = (PFN_WsCheckMustUnderstandHeaders)GetProcAddress(hMod, "WsCheckMustUnderstandHeaders");
    WS_MESSAGE *msg = NULL;
    WS_XML_READER *r = NULL;
    WS_HEAP *heap = NULL;
    WS_XML_READER_TEXT_ENCODING enc = { { WS_XML_READER_ENCODING_TYPE_TEXT }, WS_CHARSET_AUTO };
    WS_XML_READER_BUFFER_INPUT in = { { WS_XML_READER_INPUT_TYPE_BUFFER }, (void *)env, sizeof(env) - 1 };
    CHECK(WsCreateHeap(65536, 0, NULL, 0, &heap, NULL) == S_OK &&
          WsCreateReader(NULL, 0, &r, NULL) == S_OK && WsSetInput(r, &enc.encoding, &in.input, NULL, 0, NULL) == S_OK &&
          WsCreateMessage(WS_ENVELOPE_VERSION_SOAP_1_2, WS_ADDRESSING_VERSION_1_0, NULL, 0, &msg, NULL) == S_OK, "two headers: setup");
    HRESULT hr = WsReadEnvelopeStart(msg, r, NULL, NULL, NULL);
    CHECK(hr == S_OK, "two headers: WsReadEnvelopeStart %#lx", (unsigned long)hr);
    hr = pCheckMu(msg, NULL);
    CHECK(hr == WS_E_INVALID_FORMAT, "the header behind a malformed mustUnderstand is not understood: %#lx", (unsigned long)hr);

    WS_XML_STRING a = WS_XML_STRING_VALUE("A"), b = WS_XML_STRING_VALUE("B"), ns = WS_XML_STRING_VALUE("urn:titania:hdr");
    WS_ELEMENT_DESCRIPTION da = { &a, &ns, WS_INT32_TYPE, NULL }, db = { &b, &ns, WS_INT32_TYPE, NULL };
    int v = 0; ULONG attrs = 0x55;
    hr = WsGetCustomHeader(msg, &da, WS_SINGLETON_HEADER, 0, WS_READ_REQUIRED_VALUE, heap, &v, sizeof(v), &attrs, NULL);
    CHECK(hr == S_OK && v == 1 && attrs == 0, "header A: %#lx, %d, attributes %#lx", (unsigned long)hr, v, (unsigned long)attrs);
    CHECK(pCheckMu(msg, NULL) == WS_E_INVALID_FORMAT, "header B is still open");
    hr = WsGetCustomHeader(msg, &db, WS_SINGLETON_HEADER, 0, WS_READ_REQUIRED_VALUE, heap, &v, sizeof(v), &attrs, NULL);
    CHECK(hr == S_OK && v == 2 && attrs == WS_MUST_UNDERSTAND_HEADER_ATTRIBUTE, "header B: %#lx, %d, attributes %#lx", (unsigned long)hr, v, (unsigned long)attrs);
    CHECK(pCheckMu(msg, NULL) == S_OK, "both headers read");
    WsFreeMessage(msg);
    WsFreeReader(r);
    WsFreeHeap(heap);
}

/* Loopback server thread shared by HTTP, NetTCP, and ServiceProxy tests */
typedef struct {
    WS_LISTENER *listener;
    WS_CHANNEL_BINDING binding;
    int expectedRequests;
    HANDLE readyEvent;
    int serverErrors;
} LoopbackServerCtx;

static DWORD WINAPI loopback_server_thread(LPVOID param) {
    LoopbackServerCtx *ctx = (LoopbackServerCtx *)param;
    WS_XML_STRING actReq = WS_XML_STRING_VALUE("urn:titania:Add");
    WS_XML_STRING actRep = WS_XML_STRING_VALUE("urn:titania:AddResponse");
    WS_XML_STRING reqLoc = WS_XML_STRING_VALUE("AddReq");
    WS_XML_STRING repLoc = WS_XML_STRING_VALUE("AddRep");
    WS_XML_STRING ns = WS_XML_STRING_VALUE("urn:titania:calc");
    WS_ELEMENT_DESCRIPTION reqBody = { &reqLoc, &ns, WS_INT32_TYPE, NULL };
    WS_ELEMENT_DESCRIPTION repBody = { &repLoc, &ns, WS_INT32_TYPE, NULL };
    WS_MESSAGE_DESCRIPTION reqDesc = { &actReq, &reqBody };
    WS_MESSAGE_DESCRIPTION repDesc = { &actRep, &repBody };
    const WS_MESSAGE_DESCRIPTION *descs[1] = { &reqDesc };

    SetEvent(ctx->readyEvent);
    for (int i = 0; i < ctx->expectedRequests; ++i) {
        WS_CHANNEL *ch = NULL;
        if (FAILED(WsCreateChannelForListener(ctx->listener, NULL, 0, &ch, NULL))) { ctx->serverErrors++; break; }
        if (FAILED(WsAcceptChannel(ctx->listener, ch, NULL, NULL))) { WsFreeChannel(ch); ctx->serverErrors++; break; }
        WS_MESSAGE *inM = NULL, *outM = NULL;
        WsCreateMessageForChannel(ch, NULL, 0, &inM, NULL);
        WsCreateMessageForChannel(ch, NULL, 0, &outM, NULL);
        int reqVal = 0;
        HRESULT hr = WsReceiveMessage(ch, inM, descs, 1, WS_RECEIVE_REQUIRED_MESSAGE,
                                      WS_READ_REQUIRED_VALUE, NULL, &reqVal, sizeof(reqVal), NULL, NULL, NULL);
        if (SUCCEEDED(hr)) {
            int repVal = reqVal + 100;
            hr = WsSendReplyMessage(ch, outM, &repDesc, WS_WRITE_REQUIRED_VALUE, &repVal, sizeof(repVal), inM, NULL, NULL);
        }
        if (FAILED(hr)) ctx->serverErrors++;
        WsFreeMessage(outM);
        WsFreeMessage(inM);
        WsCloseChannel(ch, NULL, NULL);
        WsFreeChannel(ch);
    }
    return 0;
}

static void test_loopback_channel_and_proxy(WS_CHANNEL_BINDING binding, const WCHAR *urlFmt, USHORT basePort) {
    WCHAR urlBuf[128];
    WS_LISTENER *listener = NULL;
    WS_CHANNEL_TYPE lType = (binding == WS_TCP_CHANNEL_BINDING) ? WS_CHANNEL_TYPE_DUPLEX_SESSION : WS_CHANNEL_TYPE_REPLY;
    WS_CHANNEL_TYPE cType = (binding == WS_TCP_CHANNEL_BINDING) ? WS_CHANNEL_TYPE_DUPLEX_SESSION : WS_CHANNEL_TYPE_REQUEST;
    CHECK(WsCreateListener(lType, binding, NULL, 0, NULL, &listener, NULL) == S_OK, "WsCreateListener");

    HRESULT openHr = E_FAIL;
    USHORT boundPort = basePort;
    for (USHORT p = basePort; p < basePort + 50; ++p) {
        swprintf(urlBuf, 128, urlFmt, (unsigned)p);
        WS_STRING u = { (ULONG)wcslen(urlBuf), urlBuf };
        openHr = WsOpenListener(listener, &u, NULL, NULL);
        if (SUCCEEDED(openHr)) { boundPort = p; break; }
        WsResetListener(listener, NULL);
    }
    CHECK(SUCCEEDED(openHr), "WsOpenListener failed (binding=%d): 0x%08lx", (int)binding, (unsigned long)openHr);
    if (FAILED(openHr)) { WsFreeListener(listener); return; }

    LoopbackServerCtx sctx = { listener, binding, 2, CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
    HANDLE th = CreateThread(NULL, 0, loopback_server_thread, &sctx, 0, NULL);
    WaitForSingleObject(sctx.readyEvent, 5000);

    WS_XML_STRING actReq = WS_XML_STRING_VALUE("urn:titania:Add");
    WS_XML_STRING actRep = WS_XML_STRING_VALUE("urn:titania:AddResponse");
    WS_XML_STRING reqLoc = WS_XML_STRING_VALUE("AddReq");
    WS_XML_STRING repLoc = WS_XML_STRING_VALUE("AddRep");
    WS_XML_STRING ns = WS_XML_STRING_VALUE("urn:titania:calc");
    WS_ELEMENT_DESCRIPTION reqBody = { &reqLoc, &ns, WS_INT32_TYPE, NULL };
    WS_ELEMENT_DESCRIPTION repBody = { &repLoc, &ns, WS_INT32_TYPE, NULL };
    WS_MESSAGE_DESCRIPTION reqDesc = { &actReq, &reqBody };
    WS_MESSAGE_DESCRIPTION repDesc = { &actRep, &repBody };
    WS_ENDPOINT_ADDRESS ep = { { (ULONG)wcslen(urlBuf), urlBuf }, NULL, NULL, NULL };

    /* Client 1: direct Channel WsRequestReply */
    WS_CHANNEL *ch = NULL;
    CHECK(WsCreateChannel(cType, binding, NULL, 0, NULL, &ch, NULL) == S_OK, "WsCreateChannel");
    CHECK(WsOpenChannel(ch, &ep, NULL, NULL) == S_OK, "WsOpenChannel port %u", (unsigned)boundPort);
    WS_MESSAGE *reqM = NULL, *repM = NULL;
    WsCreateMessageForChannel(ch, NULL, 0, &reqM, NULL);
    WsCreateMessageForChannel(ch, NULL, 0, &repM, NULL);
    int inVal = 23, outVal = 0;
    CHECK(WsRequestReply(ch, reqM, &reqDesc, WS_WRITE_REQUIRED_VALUE, &inVal, sizeof(inVal),
                         repM, &repDesc, WS_READ_REQUIRED_VALUE, NULL, &outVal, sizeof(outVal), NULL, NULL) == S_OK &&
          outVal == 123, "WsRequestReply (binding=%d) mismatch: got %d", (int)binding, outVal);
    if (binding == WS_TCP_CHANNEL_BINDING) {
        CHECK(WsShutdownSessionChannel(ch, NULL, NULL) == S_OK, "WsShutdownSessionChannel");
    }
    WsFreeMessage(repM);
    WsFreeMessage(reqM);
    WsCloseChannel(ch, NULL, NULL);
    WsFreeChannel(ch);

    /* Client 2: Service Proxy WsCall (verifies input AND output value round-trip) */
    WS_SERVICE_PROXY *proxy = NULL;
    CHECK(WsCreateServiceProxy(cType, binding, NULL, NULL, 0, NULL, 0, &proxy, NULL) == S_OK, "WsCreateServiceProxy");
    CHECK(WsOpenServiceProxy(proxy, &ep, NULL, NULL) == S_OK, "WsOpenServiceProxy");
    WS_OPERATION_DESCRIPTION opDesc = { 1, &reqDesc, &repDesc, 0, 0, 2, NULL, NULL, WS_NON_RPC_LITERAL_OPERATION };
    int proxyIn = 50, proxyOut = 0;
    const void *args[2] = { &proxyIn, &proxyOut };
    WS_HEAP *pheap = NULL;
    WsCreateHeap(65536, 0, NULL, 0, &pheap, NULL);
    CHECK(WsCall(proxy, &opDesc, args, pheap, NULL, 0, NULL, NULL) == S_OK && proxyOut == 150,
          "WsCall failed (binding=%d): out=%d", (int)binding, proxyOut);
    WsFreeHeap(pheap);
    WsCloseServiceProxy(proxy, NULL, NULL);
    WsFreeServiceProxy(proxy);

    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(sctx.readyEvent);
    CHECK(sctx.serverErrors == 0, "server errors=%d (binding=%d)", sctx.serverErrors, (int)binding);
    WsCloseListener(listener, NULL, NULL);
    WsFreeListener(listener);
}

static HRESULT WINAPI async_step2(HRESULT hr, WS_CALLBACK_MODEL model, void *state,
                                  TEST_ASYNC_OP *next, const WS_ASYNC_CONTEXT *ctx, WS_ERROR *err) {
    int *counter = (int *)state;
    *counter += 10;
    next->function = NULL;
    return S_OK;
}

static HRESULT WINAPI async_step1(HRESULT hr, WS_CALLBACK_MODEL model, void *state,
                                  TEST_ASYNC_OP *next, const WS_ASYNC_CONTEXT *ctx, WS_ERROR *err) {
    int *counter = (int *)state;
    *counter += 1;
    next->function = async_step2;
    return S_OK;
}

static void test_metadata_security_and_async(HMODULE hMod) {
    /* Metadata + Policy */
    PFN_WsCreateMetadata pCreateMeta = (PFN_WsCreateMetadata)GetProcAddress(hMod, "WsCreateMetadata");
    PFN_WsReadMetadata pReadMeta = (PFN_WsReadMetadata)GetProcAddress(hMod, "WsReadMetadata");
    PFN_WsGetMetadataEndpoints pGetEps = (PFN_WsGetMetadataEndpoints)GetProcAddress(hMod, "WsGetMetadataEndpoints");
    PFN_WsFreeMetadata pFreeMeta = (PFN_WsFreeMetadata)GetProcAddress(hMod, "WsFreeMetadata");
    PFN_WsGetPolicyAlternativeCount pAltCount = (PFN_WsGetPolicyAlternativeCount)GetProcAddress(hMod, "WsGetPolicyAlternativeCount");
    PFN_WsMatchPolicyAlternative pMatchPol = (PFN_WsMatchPolicyAlternative)GetProcAddress(hMod, "WsMatchPolicyAlternative");

    const char wsdl[] =
        "<definitions xmlns=\"http://schemas.xmlsoap.org/wsdl/\" xmlns:soap=\"http://schemas.xmlsoap.org/wsdl/soap/\">"
        "<service name=\"CalcSvc\"><port name=\"CalcPort\" binding=\"CalcBind\">"
        "<soap:address location=\"http://127.0.0.1:8080/calc\"/>"
        "</port></service></definitions>";
    WS_XML_READER *r = NULL;
    WS_XML_READER_TEXT_ENCODING rEnc = { { WS_XML_READER_ENCODING_TYPE_TEXT }, WS_CHARSET_UTF8 };
    WS_XML_READER_BUFFER_INPUT rIn = { { WS_XML_READER_INPUT_TYPE_BUFFER }, (void *)wsdl, (ULONG)(sizeof(wsdl) - 1) };
    WsCreateReader(NULL, 0, &r, NULL);
    WsSetInput(r, &rEnc.encoding, &rIn.input, NULL, 0, NULL);

    void *meta = NULL;
    CHECK(pCreateMeta(NULL, 0, &meta, NULL) == S_OK && meta != NULL, "WsCreateMetadata");
    CHECK(pReadMeta(meta, r, NULL, NULL) == S_OK, "WsReadMetadata");
    struct { struct { WS_ENDPOINT_ADDRESS addr; void *policy; WS_XML_STRING *port, *svc, *svcNs, *bind, *bindNs, *pt, *ptNs; } *eps; ULONG count; } epList = {0};
    CHECK(pGetEps(meta, &epList, NULL) == S_OK && epList.count == 1 && epList.eps[0].policy != NULL,
          "WsGetMetadataEndpoints mismatch: count=%lu", (unsigned long)epList.count);
    ULONG alts = 0;
    CHECK(pAltCount(epList.eps[0].policy, &alts, NULL) == S_OK && alts == 1, "WsGetPolicyAlternativeCount");
    struct { WS_CHANNEL_BINDING binding; void *c1; ULONG n1; void *c2; void *c3; ULONG n3; } polC = { WS_HTTP_CHANNEL_BINDING, NULL, 0, NULL, NULL, 0 };
    WS_HEAP *heap = NULL;
    WsCreateHeap(65536, 0, NULL, 0, &heap, NULL);
    CHECK(pMatchPol(epList.eps[0].policy, 0, &polC, TRUE, heap, NULL) == S_OK, "WsMatchPolicyAlternative HTTP");
    polC.binding = WS_TCP_CHANNEL_BINDING;
    CHECK(pMatchPol(epList.eps[0].policy, 0, &polC, FALSE, heap, NULL) == S_FALSE, "WsMatchPolicyAlternative TCP mismatch");
    pFreeMeta(meta);
    WsFreeReader(r);

    /* Security Token */
    PFN_WsCreateXmlSecurityToken pCreateTok = (PFN_WsCreateXmlSecurityToken)GetProcAddress(hMod, "WsCreateXmlSecurityToken");
    PFN_WsGetSecurityTokenProperty pGetTokProp = (PFN_WsGetSecurityTokenProperty)GetProcAddress(hMod, "WsGetSecurityTokenProperty");
    PFN_WsFreeSecurityToken pFreeTok = (PFN_WsFreeSecurityToken)GetProcAddress(hMod, "WsFreeSecurityToken");
    WS_XML_BUFFER *tbuf = NULL;
    WsCreateXmlBuffer(heap, NULL, 0, &tbuf, NULL);
    void *tok = NULL;
    CHECK(pCreateTok(tbuf, NULL, NULL, 0, &tok, NULL) == S_OK && tok != NULL, "WsCreateXmlSecurityToken");
    WS_XML_BUFFER *outBuf = NULL;
    CHECK(pGetTokProp(tok, 4 /* WS_SECURITY_TOKEN_PROPERTY_SERIALIZED_XML */, &outBuf, sizeof(outBuf), heap, NULL) == S_OK && outBuf != NULL,
          "WsGetSecurityTokenProperty serializedXml");
    CHECK(pGetTokProp(tok, 4, &outBuf, sizeof(outBuf), (WS_HEAP *)(uintptr_t)0x1234, NULL) == E_INVALIDARG,
          "WsGetSecurityTokenProperty invalid heap should fail");
    pFreeTok(tok);
    WsFreeHeap(heap);

    /* WsAsyncExecute */
    PFN_WsAsyncExecute pAsyncExec = (PFN_WsAsyncExecute)GetProcAddress(hMod, "WsAsyncExecute");
    TEST_ASYNC_STATE st = {{0}};
    int counter = 0;
    CHECK(pAsyncExec(&st, async_step1, WS_SHORT_CALLBACK, &counter, NULL, NULL) == S_OK && counter == 11,
          "WsAsyncExecute counter mismatch: %d", counter);
}

typedef struct {
    SOCKET listenSock;
    HANDLE readyEvent;
    const char *rawResp;
} BadHttpServerCtx;

static DWORD WINAPI bad_http_server_thread(LPVOID param) {
    BadHttpServerCtx *ctx = (BadHttpServerCtx *)param;
    SetEvent(ctx->readyEvent);
    SOCKET c = accept(ctx->listenSock, NULL, NULL);
    if (c != INVALID_SOCKET) {
        char reqBuf[2048];
        recv(c, reqBuf, sizeof(reqBuf), 0);
        send(c, ctx->rawResp, (int)strlen(ctx->rawResp), 0);
        Sleep(50);
        closesocket(c);
    }
    return 0;
}

static HRESULT run_bad_http_case(const char *rawResp) {
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ls == INVALID_SOCKET) return E_FAIL;
    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(ls, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(ls, 4) != 0) {
        closesocket(ls);
        return E_FAIL;
    }
    int alen = sizeof(addr);
    getsockname(ls, (struct sockaddr *)&addr, &alen);
    USHORT port = ntohs(addr.sin_port);

    BadHttpServerCtx ctx = { ls, CreateEventW(NULL, TRUE, FALSE, NULL), rawResp };
    HANDLE th = CreateThread(NULL, 0, bad_http_server_thread, &ctx, 0, NULL);
    WaitForSingleObject(ctx.readyEvent, 5000);

    WCHAR urlBuf[128];
    swprintf(urlBuf, 128, L"http://127.0.0.1:%u/bad", (unsigned)port);
    WS_ENDPOINT_ADDRESS ep = { { (ULONG)wcslen(urlBuf), urlBuf }, NULL, NULL, NULL };

    WS_CHANNEL *ch = NULL;
    ULONG maxMsg = 4096;
    WS_CHANNEL_PROPERTY cprop = { WS_CHANNEL_PROPERTY_MAX_BUFFERED_MESSAGE_SIZE, &maxMsg, sizeof(maxMsg) };
    WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, &cprop, 1, NULL, &ch, NULL);
    WsOpenChannel(ch, &ep, NULL, NULL);
    WS_MESSAGE *reqM = NULL, *repM = NULL;
    WsCreateMessageForChannel(ch, NULL, 0, &reqM, NULL);
    WsCreateMessageForChannel(ch, NULL, 0, &repM, NULL);
    WS_XML_STRING act = WS_XML_STRING_VALUE("urn:bad");
    WS_XML_STRING loc = WS_XML_STRING_VALUE("Val");
    WS_XML_STRING ns = WS_XML_STRING_VALUE("urn:test");
    WS_ELEMENT_DESCRIPTION bd = { &loc, &ns, WS_INT32_TYPE, NULL };
    WS_MESSAGE_DESCRIPTION md = { &act, &bd };
    int inV = 1, outV = 0;
    HRESULT hr = WsRequestReply(ch, reqM, &md, WS_WRITE_REQUIRED_VALUE, &inV, sizeof(inV),
                                repM, &md, WS_READ_REQUIRED_VALUE, NULL, &outV, sizeof(outV), NULL, NULL);
    WsFreeMessage(repM);
    WsFreeMessage(reqM);
    WsCloseChannel(ch, NULL, NULL);
    WsFreeChannel(ch);

    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(ctx.readyEvent);
    closesocket(ls);
    return hr;
}

static void test_round2_regressions(HMODULE hMod) {
    /* H4: Zero-size WsAlloc loop must not exhaust RAM or violate quota */
    WS_HEAP *smallHeap = NULL;
    CHECK(WsCreateHeap(64, 0, NULL, 0, &smallHeap, NULL) == S_OK, "WsCreateHeap(64)");
    for (int i = 0; i < 5000; ++i) {
        void *z = NULL;
        HRESULT hr = WsAlloc(smallHeap, 0, &z, NULL);
        if (hr != S_OK || z == NULL) { CHECK(0, "WsAlloc(0) iter %d failed: 0x%08lx", i, (unsigned long)hr); break; }
    }
    SIZE_T actSz = 999;
    CHECK(WsGetHeapProperty(smallHeap, WS_HEAP_PROPERTY_ACTUAL_SIZE, &actSz, sizeof(actSz), NULL) == S_OK && actSz == 0,
          "WsAlloc(0) actualSize should be 0, got %lu", (unsigned long)actSz);
    WsFreeHeap(smallHeap);

    /* L2.1: WsGetErrorString pointer stability across many WsAddErrorString calls */
    WS_ERROR *err = NULL;
    CHECK(WsCreateError(NULL, 0, &err) == S_OK, "WsCreateError");
    WCHAR firstMsg[] = L"First stable error string";
    WS_STRING s0 = { (ULONG)wcslen(firstMsg), firstMsg };
    CHECK(WsAddErrorString(err, &s0) == S_OK, "WsAddErrorString(0)");
    WS_STRING out0 = {0};
    CHECK(WsGetErrorString(err, 0, &out0) == S_OK && out0.chars != NULL, "WsGetErrorString(0)");
    for (int i = 1; i <= 64; ++i) {
        WCHAR buf[32];
        swprintf(buf, 32, L"Err %d", i);
        WS_STRING si = { (ULONG)wcslen(buf), buf };
        WsAddErrorString(err, &si);
    }
    CHECK(out0.length == s0.length && wcsncmp(out0.chars, firstMsg, out0.length) == 0,
          "WsGetErrorString pointer invalidated after subsequent adds");

    /* H1: Cyclic WS_FAULT_CODE rejected cleanly without stack overflow */
    WS_FAULT_CODE cycCode;
    memset(&cycCode, 0, sizeof(cycCode));
    cycCode.value.localName = (WS_XML_STRING)WS_XML_STRING_VALUE("Sender");
    cycCode.subCode = &cycCode;
    WS_FAULT cycFault;
    memset(&cycFault, 0, sizeof(cycFault));
    cycFault.code = &cycCode;
    CHECK(WsSetFaultErrorProperty(err, WS_FAULT_ERROR_PROPERTY_FAULT, &cycFault, sizeof(cycFault)) == WS_E_QUOTA_EXCEEDED,
          "cyclic WS_FAULT_CODE should return WS_E_QUOTA_EXCEEDED");
    WsFreeError(err);

    /* M1: WsCombineUrl with empty {0, NULL} referenceUrl */
    WS_HEAP *heap = NULL;
    CHECK(WsCreateHeap(65536, 0, NULL, 0, &heap, NULL) == S_OK, "WsCreateHeap");
    WCHAR baseS[] = L"http://example.com/a/b";
    WS_STRING baseWs = { (ULONG)wcslen(baseS), baseS };
    WS_STRING emptyRef = { 0, NULL };
    WS_STRING combRes = { 0, NULL };
    CHECK(WsCombineUrl(&baseWs, &emptyRef, 0, heap, &combRes, NULL) == S_OK && combRes.length > 0,
          "WsCombineUrl empty NULL ref failed");

    /* C3.12: Forged WS_XML_NODE_POSITION rejected by WsRemoveNode / WsSetReaderPosition / WsSetWriterPosition */
    WS_XML_BUFFER *xbuf = NULL;
    CHECK(WsCreateXmlBuffer(heap, NULL, 0, &xbuf, NULL) == S_OK, "WsCreateXmlBuffer");
    WS_XML_NODE_POSITION forgedPos = { xbuf, (void *)(uintptr_t)0x1234 };
    CHECK(WsRemoveNode(&forgedPos, NULL) == WS_E_INVALID_OPERATION, "forged WsRemoveNode must fail");
    WS_XML_READER *r = NULL;
    WS_XML_WRITER *w = NULL;
    WsCreateReader(NULL, 0, &r, NULL);
    WsCreateWriter(NULL, 0, &w, NULL);
    WsSetInputToBuffer(r, xbuf, NULL, 0, NULL);
    WsSetOutputToBuffer(w, xbuf, NULL, 0, NULL);
    CHECK(WsSetReaderPosition(r, &forgedPos, NULL) == WS_E_INVALID_OPERATION, "forged WsSetReaderPosition must fail");
    CHECK(WsSetWriterPosition(w, &forgedPos, NULL) == WS_E_INVALID_OPERATION, "forged WsSetWriterPosition must fail");

    /* C3.3: Invalid inner pointer in WS_XML_UTF8_TEXT rejected by WsWriteText */
    WS_XML_UTF8_TEXT badTxt;
    badTxt.text.textType = WS_XML_TEXT_TYPE_UTF8;
    badTxt.value.length = 16;
    badTxt.value.bytes = (BYTE *)(uintptr_t)0x1000;
    badTxt.value.dictionary = NULL;
    badTxt.value.id = 0;
    CHECK(WsWriteText(w, &badTxt.text, NULL) == E_INVALIDARG, "bad WS_XML_UTF8_TEXT pointer must fail");

    /* H5: Huge indent clamped + bufferMaxSize enforced */
    ULONG hugeIndent = 0x10000000u;
    ULONG maxBufSz = 16u;
    WS_XML_WRITER_PROPERTY wProps[2] = {
        { WS_XML_WRITER_PROPERTY_INDENT, &hugeIndent, sizeof(hugeIndent) },
        { WS_XML_WRITER_PROPERTY_BUFFER_MAX_SIZE, &maxBufSz, sizeof(maxBufSz) }
    };
    WS_XML_WRITER_TEXT_ENCODING wEnc = { { WS_XML_WRITER_ENCODING_TYPE_TEXT }, WS_CHARSET_UTF8 };
    WS_XML_WRITER_BUFFER_OUTPUT wOut = { { WS_XML_WRITER_OUTPUT_TYPE_BUFFER } };
    CHECK(WsSetOutput(w, &wEnc.encoding, &wOut.output, wProps, 2, NULL) == S_OK, "WsSetOutput with indent+maxBuf");
    ULONG gotIndent = 0;
    CHECK(WsGetWriterProperty(w, WS_XML_WRITER_PROPERTY_INDENT, &gotIndent, sizeof(gotIndent), NULL) == S_OK && gotIndent <= 64,
          "indent should be clamped <= 64, got %lu", (unsigned long)gotIndent);
    WS_XML_STRING elemName = WS_XML_STRING_VALUE("LongElementName");
    WS_XML_STRING emptyNs = { 0, NULL, NULL, 0 };
    WsWriteStartElement(w, NULL, &elemName, &emptyNs, NULL);
    WsWriteCharsUtf8(w, (const BYTE *)"0123456789abcdef0123456789", 26, NULL);
    WsWriteEndElement(w, NULL);
    WS_BYTES outB = {0};
    CHECK(WsGetWriterProperty(w, WS_XML_WRITER_PROPERTY_BYTES, &outB, sizeof(outB), NULL) == WS_E_QUOTA_EXCEEDED,
          "writer bufferMaxSize should enforce WS_E_QUOTA_EXCEEDED");

    /* M2: INT64_MIN TimeSpan formatting without UB + overflow binary 0xAE TimeSpan rejected */
    ULONG bigBufSz = 65536u;
    WS_XML_WRITER_PROPERTY resetProp = { WS_XML_WRITER_PROPERTY_BUFFER_MAX_SIZE, &bigBufSz, sizeof(bigBufSz) };
    ULONG zeroIndent = 0;
    WS_XML_WRITER_PROPERTY resetProps[2] = {
        resetProp,
        { WS_XML_WRITER_PROPERTY_INDENT, &zeroIndent, sizeof(zeroIndent) }
    };
    CHECK(WsSetOutput(w, &wEnc.encoding, &wOut.output, resetProps, 2, NULL) == S_OK, "WsSetOutput reset");
    WS_XML_STRING tsElem = WS_XML_STRING_VALUE("TS");
    struct { int64_t ns; } minTs = { INT64_MIN };
    WsWriteStartElement(w, NULL, &tsElem, &emptyNs, NULL);
    CHECK(WsWriteValue(w, WS_TIMESPAN_VALUE_TYPE, &minTs, sizeof(minTs), NULL) == S_OK, "WsWriteValue INT64_MIN TimeSpan");
    WsWriteEndElement(w, NULL);
    CHECK(WsGetWriterProperty(w, WS_XML_WRITER_PROPERTY_BYTES, &outB, sizeof(outB), NULL) == S_OK && outB.length > 0,
          "serialize INT64_MIN TimeSpan");

    /* Craft binary XML <TS> with 0xAF (TimeSpan + EndElement) and INT64_MAX ticks (overflows *100) */
    BYTE badBinTs[14];
    badBinTs[0] = 0x40; badBinTs[1] = 2; badBinTs[2] = 'T'; badBinTs[3] = 'S';
    badBinTs[4] = 0xAF;
    int64_t badTicks = INT64_MAX;
    memcpy(badBinTs + 5, &badTicks, 8);
    WS_XML_READER_BINARY_ENCODING bEnc = { { WS_XML_READER_ENCODING_TYPE_BINARY }, NULL, NULL };
    WS_XML_READER_BUFFER_INPUT bIn = { { WS_XML_READER_INPUT_TYPE_BUFFER }, badBinTs, 13 };
    HRESULT binTsHr = WsSetInput(r, &bEnc.encoding, &bIn.input, NULL, 0, NULL);
    if (binTsHr == S_OK) {
        /* Win11 26100 lazily reports binary XML record errors during WsReadNode */
        binTsHr = WsReadNode(r, NULL); /* <TS> */
        if (binTsHr == S_OK) binTsHr = WsReadNode(r, NULL); /* overflow TimeSpan 0xAF */
    }
    CHECK(binTsHr == WS_E_INVALID_FORMAT,
          "overflow binary TimeSpan 0xAF should fail with WS_E_INVALID_FORMAT, got 0x%08lx", (unsigned long)binTsHr);

    /* M3.2: MTOM message with Content-ID: <root@test> header and binary part containing '>' */
    const char mtomDoc[] =
        "--uuid:test-boundary\r\n"
        "Content-ID: <root@test>\r\n"
        "Content-Type: application/xop+xml;charset=utf-8\r\n"
        "\r\n"
        "<Ping>ok</Ping>\r\n"
        "--uuid:test-boundary\r\n"
        "Content-ID: <bin@test>\r\n\r\n"
        ">>>binary-payload>>>\r\n"
        "--uuid:test-boundary--\r\n";
    struct {
        WS_XML_READER_ENCODING encoding;
        WS_XML_READER_ENCODING *textEncoding;
        BOOL readMimeHeader;
        WS_STRING startInfo;
        WS_STRING boundary;
        WS_STRING startUri;
    } mEnc;
    memset(&mEnc, 0, sizeof(mEnc));
    mEnc.encoding.encodingType = WS_XML_READER_ENCODING_TYPE_MTOM;
    WS_XML_READER_BUFFER_INPUT mIn = { { WS_XML_READER_INPUT_TYPE_BUFFER }, (void *)mtomDoc, (ULONG)(sizeof(mtomDoc) - 1) };
    CHECK(WsSetInput(r, &mEnc.encoding, &mIn.input, NULL, 0, NULL) == S_OK, "MTOM WsSetInput failed");
    WS_XML_STRING pingName = WS_XML_STRING_VALUE("Ping");
    CHECK(WsReadToStartElement(r, &pingName, &emptyNs, NULL, NULL) == S_OK, "MTOM root <Ping> not found");

    /* M3.1: EndpointAddress extension round-trip (verifies extensions are attached to bof, not eof) */
    const char epXml[] =
        "<EPR xmlns:a=\"http://www.w3.org/2005/08/addressing\">"
        "<a:Address>http://example.com/svc</a:Address>"
        "<Metadata><a:EndpointReference><a:Address>http://example.com/mex</a:Address></a:EndpointReference></Metadata>"
        "</EPR>";
    WS_XML_READER_TEXT_ENCODING rEnc = { { WS_XML_READER_ENCODING_TYPE_TEXT }, WS_CHARSET_UTF8 };
    WS_XML_READER_BUFFER_INPUT epIn = { { WS_XML_READER_INPUT_TYPE_BUFFER }, (void *)epXml, (ULONG)(sizeof(epXml) - 1) };
    CHECK(WsSetInput(r, &rEnc.encoding, &epIn.input, NULL, 0, NULL) == S_OK, "EPR WsSetInput");
    WS_ENDPOINT_ADDRESS parsedEp;
    memset(&parsedEp, 0, sizeof(parsedEp));
    CHECK(WsReadType(r, WS_ELEMENT_TYPE_MAPPING, WS_ENDPOINT_ADDRESS_TYPE, NULL,
                     WS_READ_REQUIRED_VALUE, heap, &parsedEp, sizeof(parsedEp), NULL) == S_OK &&
          parsedEp.extensions != NULL, "read EndpointAddress with extension failed");
    PFN_WsReadEndpointAddressExtension pReadExt =
        (PFN_WsReadEndpointAddressExtension)GetProcAddress(hMod, "WsReadEndpointAddressExtension");
    WS_ENDPOINT_ADDRESS *mexAddr = NULL;
    CHECK(pReadExt(NULL, &parsedEp, 1 /* WS_ENDPOINT_ADDRESS_EXTENSION_METADATA_ADDRESS */,
                   WS_READ_REQUIRED_POINTER, heap, &mexAddr, sizeof(mexAddr), NULL) == S_OK &&
          mexAddr != NULL && mexAddr->url.length > 0 && wcsstr(mexAddr->url.chars, L"/mex") != NULL,
          "WsReadEndpointAddressExtension failed to retrieve /mex extension");

    /* M3.3 + C3.10: Bogus reader/writer handles rejected even with WS_ENVELOPE_VERSION_NONE, and invalid headers in WsAddressMessage */
    WS_MESSAGE *noneMsg = NULL;
    CHECK(WsCreateMessage(WS_ENVELOPE_VERSION_NONE, WS_ADDRESSING_VERSION_TRANSPORT, NULL, 0, &noneMsg, NULL) == S_OK, "WsCreateMessage NONE");
    CHECK(WsReadEnvelopeStart(noneMsg, (WS_XML_READER *)(uintptr_t)0x1000, NULL, NULL, NULL) == E_INVALIDARG,
          "WsReadEnvelopeStart bogus reader must fail");
    WsInitializeMessage(noneMsg, WS_BLANK_MESSAGE, NULL, NULL);
    CHECK(WsWriteEnvelopeStart(noneMsg, (WS_XML_WRITER *)(uintptr_t)0x1000, NULL, NULL, NULL) == E_INVALIDARG,
          "WsWriteEnvelopeStart bogus writer must fail");
    WS_ENDPOINT_ADDRESS badHdrEp = { { (ULONG)wcslen(baseS), baseS }, (WS_XML_BUFFER *)(uintptr_t)0x1000, NULL, NULL };
    CHECK(WsAddressMessage(noneMsg, &badHdrEp, NULL) == E_INVALIDARG, "WsAddressMessage bogus headers must fail");
    WsFreeMessage(noneMsg);

    /* L2.4: Invalid templateType rejected by WsCreateServiceProxyFromTemplate */
    PFN_WsCreateServiceProxyFromTemplate pCreateProxyTmpl =
        (PFN_WsCreateServiceProxyFromTemplate)GetProcAddress(hMod, "WsCreateServiceProxyFromTemplate");
    WS_SERVICE_PROXY *badProxy = NULL;
    CHECK(pCreateProxyTmpl(WS_CHANNEL_TYPE_REQUEST, NULL, 0, 999, NULL, 0, NULL, 0, &badProxy, NULL) == E_INVALIDARG,
          "WsCreateServiceProxyFromTemplate invalid templateType must fail");

    /* C2: Malicious HTTP Content-Length (64-bit truncation) & chunked integer overflow rejected */
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        HRESULT hrCl = run_bad_http_case("HTTP/1.1 200 OK\r\nContent-Length: 4294967297\r\nConnection: close\r\n\r\n");
        CHECK(hrCl == WS_E_QUOTA_EXCEEDED, "64-bit Content-Length 4294967297 should return WS_E_QUOTA_EXCEEDED, got 0x%08lx", (unsigned long)hrCl);
        HRESULT hrCh = run_bad_http_case("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nFFFFFFFFFFFFFFFE\r\n");
        CHECK(hrCh == WS_E_QUOTA_EXCEEDED || hrCh == WS_E_INVALID_FORMAT,
              "overflow chunked length should return WS_E_QUOTA_EXCEEDED/INVALID_FORMAT, got 0x%08lx", (unsigned long)hrCh);
        WSACleanup();
    }

    WsFreeWriter(w);
    WsFreeReader(r);
    WsFreeHeap(heap);
}

/* an HTTPS request to a server that accepts the connection and never answers, timeouts disabled: WsAbortChannel ends
 * it (bug: the socket went blocking and SSL_connect waited for good, nothing could reach it) */
typedef struct { WS_CHANNEL *ch; HRESULT hr; } SilentCallCtx;
static DWORD WINAPI silent_request_thread(LPVOID param) {
    SilentCallCtx *c = (SilentCallCtx *)param;
    WS_XML_STRING act = WS_XML_STRING_VALUE("urn:titania:Add"), loc = WS_XML_STRING_VALUE("AddReq");
    WS_XML_STRING ns = WS_XML_STRING_VALUE("urn:titania:calc");
    WS_ELEMENT_DESCRIPTION body = { &loc, &ns, WS_INT32_TYPE, NULL };
    WS_MESSAGE_DESCRIPTION desc = { &act, &body };
    WS_MESSAGE *reqM = NULL, *repM = NULL;
    WsCreateMessageForChannel(c->ch, NULL, 0, &reqM, NULL);
    WsCreateMessageForChannel(c->ch, NULL, 0, &repM, NULL);
    int in = 1, out = 0;
    c->hr = WsRequestReply(c->ch, reqM, &desc, WS_WRITE_REQUIRED_VALUE, &in, sizeof(in),
                           repM, &desc, WS_READ_REQUIRED_VALUE, NULL, &out, sizeof(out), NULL, NULL);
    WsFreeMessage(repM);
    WsFreeMessage(reqM);
    return 0;
}
static void test_abort_ends_silent_handshake(void) {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa = { 0 };
    int salen = sizeof(sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(ls, 4) == 0, "silent server");
    getsockname(ls, (struct sockaddr *)&sa, &salen);
    WCHAR url[128];
    swprintf(url, 128, L"https://127.0.0.1:%u/calc", (unsigned)ntohs(sa.sin_port));
    BOOL timeouts = FALSE;
    WS_CHANNEL_PROPERTY prop = { WS_CHANNEL_PROPERTY_ENABLE_TIMEOUTS, &timeouts, sizeof(timeouts) };
    WS_CHANNEL *ch = NULL;
    struct { WS_SECURITY_BINDING binding; void *credential; } ssl = { { 1 /* WS_SSL_TRANSPORT_SECURITY_BINDING_TYPE: MinGW's enum counts from 0 */ } };
    WS_SECURITY_BINDING *bindings[] = { &ssl.binding };
    WS_SECURITY_DESCRIPTION https = { bindings, 1 };   /* (without it Windows takes no https address) */
    CHECK(WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, &prop, 1, &https, &ch, NULL) == S_OK, "WsCreateChannel (no timeouts)");
    WS_ENDPOINT_ADDRESS ep = { { (ULONG)wcslen(url), url }, NULL, NULL, NULL };
    CHECK(ch && WsOpenChannel(ch, &ep, NULL, NULL) == S_OK, "WsOpenChannel https");
    if (ch) {
        SilentCallCtx c = { ch, S_OK };
        HANDLE th = CreateThread(NULL, 0, silent_request_thread, &c, 0, NULL);
        CHECK(WaitForSingleObject(th, 500) == WAIT_TIMEOUT, "the request waits in the handshake");
        HRESULT (WINAPI *abort_ch)(WS_CHANNEL *, WS_ERROR *) =
            (HRESULT (WINAPI *)(WS_CHANNEL *, WS_ERROR *))(void *)GetProcAddress(GetModuleHandleA("webservices.dll"), "WsAbortChannel");
        CHECK(abort_ch && abort_ch(ch, NULL) == S_OK, "WsAbortChannel");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "WsAbortChannel ended the handshake");
        CHECK(FAILED(c.hr), "aborted request failed: 0x%08lx", (unsigned long)c.hr);
        CloseHandle(th);
        WsFreeChannel(ch);
    }
    closesocket(ls);
    WSACleanup();
}

/* two acceptors on one listener, one connection: the one that loses it keeps waiting, and WsAbortListener ends it
 * (bug: the listening socket was blocking, the loser could sit in accept4 where no abort reached it) */
typedef struct { WS_LISTENER *l; HRESULT hr; WS_CHANNEL *ch; } AcceptCtx;
static DWORD WINAPI accept_thread(LPVOID param) {
    AcceptCtx *a = (AcceptCtx *)param;
    if (FAILED(a->hr = WsCreateChannelForListener(a->l, NULL, 0, &a->ch, NULL))) return 0;
    a->hr = WsAcceptChannel(a->l, a->ch, NULL, NULL);
    return 0;
}
static void test_dual_acceptor_abort(void) {
    WS_LISTENER *l = NULL;
    CHECK(WsCreateListener(WS_CHANNEL_TYPE_REPLY, WS_HTTP_CHANNEL_BINDING, NULL, 0, NULL, &l, NULL) == S_OK, "WsCreateListener");
    if (!l) return;
    HRESULT hr = E_FAIL;
    USHORT port = 0;
    WCHAR url[128];
    for (USHORT p = 19300; p < 19350 && FAILED(hr); ++p) {
        swprintf(url, 128, L"http://127.0.0.1:%u/dual", (unsigned)p);
        WS_STRING u = { (ULONG)wcslen(url), url };
        hr = WsOpenListener(l, &u, NULL, NULL);
        if (SUCCEEDED(hr)) port = p; else WsResetListener(l, NULL);
    }
    CHECK(SUCCEEDED(hr), "WsOpenListener dual: 0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) { WsFreeListener(l); return; }
    AcceptCtx a[2] = { { l, S_OK, NULL }, { l, S_OK, NULL } };
    HANDLE th[2] = { CreateThread(NULL, 0, accept_thread, &a[0], 0, NULL), CreateThread(NULL, 0, accept_thread, &a[1], 0, NULL) };
    Sleep(200);
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa = { 0 };
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons(port);
    CHECK(connect(c, (struct sockaddr *)&sa, sizeof(sa)) == 0, "connect to the listener");
    DWORD first = WaitForMultipleObjects(2, th, FALSE, 5000);
    CHECK(first == WAIT_OBJECT_0 || first == WAIT_OBJECT_0 + 1, "one acceptor took the connection");
    if (first <= WAIT_OBJECT_0 + 1) {
        int w = (int)(first - WAIT_OBJECT_0);
        CHECK(a[w].hr == S_OK, "accepted: 0x%08lx", (unsigned long)a[w].hr);
        CHECK(WaitForSingleObject(th[!w], 300) == WAIT_TIMEOUT, "the other one still waits");
    }
    HRESULT (WINAPI *abort_l)(WS_LISTENER *, WS_ERROR *) =
        (HRESULT (WINAPI *)(WS_LISTENER *, WS_ERROR *))(void *)GetProcAddress(GetModuleHandleA("webservices.dll"), "WsAbortListener");
    CHECK(abort_l && abort_l(l, NULL) == S_OK, "WsAbortListener");
    CHECK(WaitForMultipleObjects(2, th, TRUE, 5000) == WAIT_OBJECT_0, "both acceptors returned");
    CHECK(FAILED(a[0].hr) != FAILED(a[1].hr), "one accepted, one aborted");
    for (int i = 0; i < 2; i++) {
        CloseHandle(th[i]);
        if (a[i].ch) { WsCloseChannel(a[i].ch, NULL, NULL); WsFreeChannel(a[i].ch); }
    }
    closesocket(c);
    WSACleanup();
    WsCloseListener(l, NULL, NULL);
    WsFreeListener(l);
}

int main(void) {
    HMODULE hMod = LoadLibraryA("webservices.dll");
    test_all_exports(hMod);
    test_heap_and_error(hMod);
    test_datetime_url_and_strings(hMod);
    test_xml_text_binary_and_serialization(hMod);
    test_soap_message(hMod);
    test_malformed_must_understand(hMod);
    test_loopback_channel_and_proxy(WS_HTTP_CHANNEL_BINDING, L"http://127.0.0.1:%u/calc", 19100);
    test_loopback_channel_and_proxy(WS_TCP_CHANNEL_BINDING, L"net.tcp://127.0.0.1:%u/calc", 19200);
    test_metadata_security_and_async(hMod);
    test_round2_regressions(hMod);
    test_abort_ends_silent_handshake();
    test_dual_acceptor_abort();

    if (g_fails == 0) {
        printf("WEBSERVICES OK\n");
        return 0;
    }
    fprintf(stderr, "WEBSERVICES FAILED (%d failures)\n", g_fails);
    return 1;
}
