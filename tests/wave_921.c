/*
 * wave_921.c: Wave 921 regression test for d3dcompiler_47/46 and webservices
 * Win11 10.0.26100 conformance & Matrix OK->EXC zero-kill.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <webservices.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#ifndef WS_E_INVALID_FORMAT
#define WS_E_INVALID_FORMAT    ((HRESULT)0x803D0000L)
#endif
#ifndef WS_E_INVALID_OPERATION
#define WS_E_INVALID_OPERATION ((HRESULT)0x803D0003L)
#endif
#ifndef WS_E_NUMERIC_OVERFLOW
#define WS_E_NUMERIC_OVERFLOW  ((HRESULT)0x803D0002L)
#endif

static int g_fail = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        g_fail++; \
    } \
} while (0)

typedef HRESULT (WINAPI *PFN_D3DCreateFunctionLinkingGraph)(UINT, void **);
typedef HRESULT (WINAPI *PFN_D3DLoadModule)(const void *, SIZE_T, void **);
typedef HRESULT (WINAPI *PFN_D3DAssemble)(const void *, SIZE_T, const char *,
                                          const void *, void *, UINT, void **, void **);

typedef struct IUnknownVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} IUnknownVtbl_;

typedef struct IUnknown_ { const IUnknownVtbl_ *lpVtbl; } IUnknown_;

static void test_d3dcompiler_47(void) {
    HMODULE mod = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(mod != NULL);
    if (!mod) return;

    PFN_D3DCreateFunctionLinkingGraph pFLG =
        (PFN_D3DCreateFunctionLinkingGraph)GetProcAddress(mod, "D3DCreateFunctionLinkingGraph");
    PFN_D3DLoadModule pLoadMod =
        (PFN_D3DLoadModule)GetProcAddress(mod, "D3DLoadModule");
    PFN_D3DAssemble pAsm =
        (PFN_D3DAssemble)GetProcAddress(mod, "D3DAssemble");
    CHECK(pFLG && pLoadMod && pAsm);
    if (!pFLG || !pLoadMod || !pAsm) return;

    /* Matrix OK->EXC zero-kill: flags != 0 returns E_INVALIDARG without touching out ptr */
    HRESULT hr = pFLG(0xdead0001u, (void **)(uintptr_t)0xdead0001u);
    CHECK(hr == E_INVALIDARG);
    CHECK(pFLG(0, NULL) == E_INVALIDARG);
    void *flg = NULL;
    CHECK(pFLG(0, &flg) == S_OK && flg != NULL);
    if (flg) ((IUnknown_ *)flg)->lpVtbl->Release(flg);

    /* D3DLoadModule Win11 26100 error-code parity: NULL/0 -> E_INVALIDARG (leaves *out untouched), short non-empty -> E_FAIL (zeroes *out) */
    void *m = (void *)(uintptr_t)0x1234;
    CHECK(pLoadMod(NULL, 0, &m) == E_INVALIDARG && m == (void *)(uintptr_t)0x1234);
    m = (void *)(uintptr_t)0x1234;
    CHECK(pLoadMod("abc", 3, &m) == E_FAIL && m == NULL);

    /* D3DAssemble valid SM1-3 cases fixed in Wave 921 */
    static const char *valid_shaders[] = {
        "vs_1_1\nmov r0, c[ 2 + a0.x ]\n",
        "vs_1_1\nmov r0, c[ 2 + a0.x + 12 ]\n",
        "ps_1_3\nmov_x2_sat r0, 1 - r1\n",
        "vs_2_0\ndefi i0, - 1, 1, 10, 0\n",
        "vs_2_x\nif_ge r0, r1\nendif\n",
        "vs_2_x\nrep i0\nbreak_ne r0, r1\nendrep\n",
        "ps_2_x\nif_ge r0, r1\nendif\n",
        "vs_3_0\nadd r0, v20[aL], r2\n",
    };
    for (size_t i = 0; i < sizeof(valid_shaders) / sizeof(valid_shaders[0]); ++i) {
        void *blob = NULL, *err = NULL;
        hr = pAsm(valid_shaders[i], strlen(valid_shaders[i]), NULL, NULL, NULL, 0, &blob, &err);
        CHECK(hr == S_OK && blob != NULL);
        if (blob) ((IUnknown_ *)blob)->lpVtbl->Release(blob);
        if (err) ((IUnknown_ *)err)->lpVtbl->Release(err);
    }

    /* D3DAssemble invalid SM1-3 rejections fixed in Wave 921 */
    static const char *invalid_shaders[] = {
        "ps_3_0\ndcl_2d s2\ntexldd_x2 r0, v1, s2, v3, v4\n",
        "vs.1.1\nadd r0.rgb, r0, r1\n+add r0.a, r0, r2\n",
        "vs_1_1\n(p0) add r0, r0, v0\n",
        "ps_3_0\nmov r0, v[ aL.x + 12 ]\n",
        "ps_1_3\nmov_x2_x2 r0, r1\n",
        "ps_1_4\ntexld r5, -r2_dz\n",
        "vs_3_0\nadd_pp r0, r0, r1\n",
        "vs_3_0\ncall l2048\n",
        "vs_3_0\nadd r0, r0[ a0.x ], r1\n",
        "vs_1_1\nmov r0, c0[ a0 ]\n",
        "vs.3.0\nadd r0, v0[aL - 3 + 5], r2\n",
        "ps_2_0\ntexm3x3vspec t3, t0\n",
        "ps_2_0\nmov oC[4], r0\n",
        "ps_2_0\nmov oC3[1], r0\n",
        "vs_3_0\nmov r[32], v0\n",
    };
    for (size_t i = 0; i < sizeof(invalid_shaders) / sizeof(invalid_shaders[0]); ++i) {
        void *blob = NULL, *err = NULL;
        hr = pAsm(invalid_shaders[i], strlen(invalid_shaders[i]), NULL, NULL, NULL, 0, &blob, &err);
        CHECK(FAILED(hr) && blob == NULL);
        if (blob) ((IUnknown_ *)blob)->lpVtbl->Release(blob);
        if (err) ((IUnknown_ *)err)->lpVtbl->Release(err);
    }
}

static HRESULT set_text_input(WS_XML_READER *r, const char *xml) {
    WS_XML_READER_TEXT_ENCODING enc = { { WS_XML_READER_ENCODING_TYPE_TEXT }, WS_CHARSET_AUTO };
    WS_XML_READER_BUFFER_INPUT in = { { WS_XML_READER_INPUT_TYPE_BUFFER }, (void *)xml, (ULONG)strlen(xml) };
    return WsSetInput(r, &enc.encoding, &in.input, NULL, 0, NULL);
}

struct chunk_stream_state {
    const char *data;
    size_t len;
    size_t pos;
};

static HRESULT CALLBACK chunk_read_cb(void *state, void *buf, ULONG maxSize, ULONG *actualSize,
                                      const WS_ASYNC_CONTEXT *asyncCtx, WS_ERROR *error) {
    struct chunk_stream_state *st = (struct chunk_stream_state *)state;
    (void)asyncCtx; (void)error;
    if (st->pos >= st->len) { *actualSize = 0; return S_OK; }
    ULONG n = (ULONG)(st->len - st->pos);
    if (n > 4) n = 4;
    if (n > maxSize) n = maxSize;
    memcpy(buf, st->data + st->pos, n);
    st->pos += n;
    *actualSize = n;
    return S_OK;
}

static void test_webservices(void) {
    /* 1. Error property validation */
    WS_ERROR *err = NULL;
    HRESULT code = E_FAIL;
    WS_ERROR_PROPERTY eprop = { WS_ERROR_PROPERTY_ORIGINAL_ERROR_CODE, &code, sizeof(code) };
    CHECK(WsCreateError(&eprop, 1, &err) == E_INVALIDARG);
    CHECK(WsCreateError(NULL, 0, &err) == S_OK && err != NULL);
    ULONG cnt = 1;
    CHECK(WsSetErrorProperty(err, WS_ERROR_PROPERTY_STRING_COUNT, &cnt, sizeof(cnt)) == E_INVALIDARG);
    WsFreeError(err);

    /* 2. Reader & writer property defaults + pre-input/output guards */
    WS_XML_READER *r = NULL;
    CHECK(WsCreateReader(NULL, 0, &r, NULL) == S_OK);
    ULONG maxDepth = 0xdeadbeefu, maxNs = 0xdeadbeefu;
    CHECK(WsGetReaderProperty(r, WS_XML_READER_PROPERTY_MAX_DEPTH, &maxDepth, sizeof(maxDepth), NULL) == WS_E_INVALID_OPERATION);
    CHECK(maxDepth == 0xdeadbeefu);
    CHECK(set_text_input(r, "<t/>") == S_OK);
    BOOL readDecl = FALSE;
    CHECK(WsGetReaderProperty(r, WS_XML_READER_PROPERTY_READ_DECLARATION, &readDecl, sizeof(readDecl), NULL) == S_OK && readDecl == TRUE);
    CHECK(WsGetReaderProperty(r, WS_XML_READER_PROPERTY_MAX_NAMESPACES, &maxNs, sizeof(maxNs), NULL) == S_OK && maxNs == 32);

    /* 3. Datetime & float/double parsing parity */
    WS_HEAP *heap = NULL;
    CHECK(WsCreateHeap(65536, 0, NULL, 0, &heap, NULL) == S_OK);
    WS_DATETIME dt;
    memset(&dt, 0, sizeof(dt));
    CHECK(set_text_input(r, "<t>0001-01-01T24:00:00Z</t>") == S_OK);
    CHECK(WsReadToStartElement(r, NULL, NULL, NULL, NULL) == S_OK);
    CHECK(WsReadStartElement(r, NULL) == S_OK);
    CHECK(WsReadType(r, WS_ELEMENT_CONTENT_TYPE_MAPPING, WS_DATETIME_TYPE, NULL, WS_READ_REQUIRED_VALUE, heap, &dt, sizeof(dt), NULL) == S_OK);
    CHECK(dt.ticks == 0xc92a69c000ULL && dt.format == WS_DATETIME_FORMAT_UTC);

    CHECK(set_text_input(r, "<t>0002-01-01T00:00:00+01:00</t>") == S_OK);
    CHECK(WsReadToStartElement(r, NULL, NULL, NULL, NULL) == S_OK);
    CHECK(WsReadStartElement(r, NULL) == S_OK);
    CHECK(WsReadType(r, WS_ELEMENT_CONTENT_TYPE_MAPPING, WS_DATETIME_TYPE, NULL, WS_READ_REQUIRED_VALUE, heap, &dt, sizeof(dt), NULL) == S_OK);
    CHECK(dt.format == WS_DATETIME_FORMAT_LOCAL);
    FILETIME ft;
    WS_DATETIME epochLocal = { 504911232000000000ULL, WS_DATETIME_FORMAT_LOCAL };
    CHECK(WsDateTimeToFileTime(&epochLocal, &ft, NULL) == S_OK && ft.dwLowDateTime == 0 && ft.dwHighDateTime == 0);

    uint64_t dbits = 0;
    CHECK(set_text_input(r, "<t>NaN</t>") == S_OK);
    CHECK(WsReadToStartElement(r, NULL, NULL, NULL, NULL) == S_OK);
    CHECK(WsReadStartElement(r, NULL) == S_OK);
    CHECK(WsReadType(r, WS_ELEMENT_CONTENT_TYPE_MAPPING, WS_DOUBLE_TYPE, NULL, WS_READ_REQUIRED_VALUE, heap, &dbits, sizeof(dbits), NULL) == S_OK);
    CHECK(dbits == 0xfff8000000000000ULL);

    CHECK(set_text_input(r, "<t>+INF</t>") == S_OK);
    CHECK(WsReadToStartElement(r, NULL, NULL, NULL, NULL) == S_OK);
    CHECK(WsReadStartElement(r, NULL) == S_OK);
    CHECK(WsReadType(r, WS_ELEMENT_CONTENT_TYPE_MAPPING, WS_DOUBLE_TYPE, NULL, WS_READ_REQUIRED_VALUE, heap, &dbits, sizeof(dbits), NULL) == WS_E_INVALID_FORMAT);

    /* 4. XML writer defaults, self-closing vs WsWriteEndStartElement, CDATA, xmlns order, uppercase E */
    WS_XML_WRITER *w = NULL;
    CHECK(WsCreateWriter(NULL, 0, &w, NULL) == S_OK);
    CHECK(WsGetWriterProperty(w, WS_XML_WRITER_PROPERTY_MAX_DEPTH, &maxDepth, sizeof(maxDepth), NULL) == WS_E_INVALID_OPERATION);
    WS_XML_WRITER_TEXT_ENCODING wenc = { { WS_XML_WRITER_ENCODING_TYPE_TEXT }, WS_CHARSET_UTF8 };
    WS_XML_WRITER_BUFFER_OUTPUT wout = { { WS_XML_WRITER_OUTPUT_TYPE_BUFFER } };
    CHECK(WsSetOutput(w, &wenc.encoding, &wout.output, NULL, 0, NULL) == S_OK);
    ULONG bufMax = 0;
    CHECK(WsGetWriterProperty(w, WS_XML_WRITER_PROPERTY_BUFFER_MAX_SIZE, &bufMax, sizeof(bufMax), NULL) == S_OK && bufMax == 65536);
    CHECK(WsGetWriterProperty(w, WS_XML_WRITER_PROPERTY_MAX_NAMESPACES, &maxNs, sizeof(maxNs), NULL) == S_OK && maxNs == 32);

    WS_XML_STRING pfxP = { 1, (BYTE *)"p" }, pfxQ = { 1, (BYTE *)"q" };
    WS_XML_STRING locT = { 1, (BYTE *)"t" }, locA = { 1, (BYTE *)"a" };
    WS_XML_STRING nsN = { 1, (BYTE *)"n" }, nsO = { 1, (BYTE *)"o" }, nsEmpty = { 0, NULL };
    CHECK(WsWriteStartElement(w, &pfxP, &locT, &nsN, NULL) == S_OK);
    CHECK(WsWriteStartAttribute(w, &pfxQ, &locA, &nsO, FALSE, NULL) == S_OK);
    CHECK(WsWriteEndAttribute(w, NULL) == S_OK);
    CHECK(WsWriteEndElement(w, NULL) == S_OK);
    WS_BYTES bytes = { 0, NULL };
    CHECK(WsGetWriterProperty(w, WS_XML_WRITER_PROPERTY_BYTES, &bytes, sizeof(bytes), NULL) == S_OK);
    const char *expXml = "<p:t q:a=\"\" xmlns:p=\"n\" xmlns:q=\"o\"/>";
    CHECK(bytes.length == strlen(expXml) && memcmp(bytes.bytes, expXml, bytes.length) == 0);

    /* Explicit WsWriteEndStartElement produces <t></t> */
    CHECK(WsSetOutput(w, &wenc.encoding, &wout.output, NULL, 0, NULL) == S_OK);
    CHECK(WsWriteStartElement(w, NULL, &locT, &nsEmpty, NULL) == S_OK);
    CHECK(WsWriteEndStartElement(w, NULL) == S_OK);
    CHECK(WsWriteEndElement(w, NULL) == S_OK);
    CHECK(WsGetWriterProperty(w, WS_XML_WRITER_PROPERTY_BYTES, &bytes, sizeof(bytes), NULL) == S_OK);
    CHECK(bytes.length == 7 && memcmp(bytes.bytes, "<t></t>", 7) == 0);

    /* CDATA does not XML-escape '<data>' */
    CHECK(WsSetOutput(w, &wenc.encoding, &wout.output, NULL, 0, NULL) == S_OK);
    CHECK(WsWriteStartElement(w, NULL, &locT, &nsEmpty, NULL) == S_OK);
    CHECK(WsWriteStartCData(w, NULL) == S_OK);
    CHECK(WsWriteCharsUtf8(w, (const BYTE *)"<data>", 6, NULL) == S_OK);
    CHECK(WsWriteEndCData(w, NULL) == S_OK);
    CHECK(WsWriteEndElement(w, NULL) == S_OK);
    CHECK(WsGetWriterProperty(w, WS_XML_WRITER_PROPERTY_BYTES, &bytes, sizeof(bytes), NULL) == S_OK);
    const char *expCd = "<t><![CDATA[<data>]]></t>";
    CHECK(bytes.length == strlen(expCd) && memcmp(bytes.bytes, expCd, bytes.length) == 0);

    /* Auto-prefix collision: existing xmlns:a must force auto-generated attr prefix past 'a' */
    CHECK(WsSetOutput(w, &wenc.encoding, &wout.output, NULL, 0, NULL) == S_OK);
    WS_XML_STRING pfxA = { 1, (BYTE *)"a" }, locAttr = { 1, (BYTE *)"x" };
    CHECK(WsWriteStartElement(w, &pfxA, &locT, &nsN, NULL) == S_OK);
    CHECK(WsWriteStartAttribute(w, NULL, &locAttr, &nsO, FALSE, NULL) == S_OK);
    CHECK(WsWriteEndAttribute(w, NULL) == S_OK);
    CHECK(WsWriteEndElement(w, NULL) == S_OK);
    CHECK(WsGetWriterProperty(w, WS_XML_WRITER_PROPERTY_BYTES, &bytes, sizeof(bytes), NULL) == S_OK);
    const char *expCol = "<a:t b:x=\"\" xmlns:a=\"n\" xmlns:b=\"o\"/>";
    CHECK(bytes.length == strlen(expCol) && memcmp(bytes.bytes, expCol, bytes.length) == 0);

    /* Unsigned integer parsing: "-abc" / "-" -> INVALID_FORMAT, "-1" -> NUMERIC_OVERFLOW */
    UINT32 u32 = 0;
    CHECK(set_text_input(r, "<t>-abc</t>") == S_OK && WsReadStartElement(r, NULL) == S_OK);
    CHECK(WsReadValue(r, WS_UINT32_VALUE_TYPE, &u32, sizeof(u32), NULL) == WS_E_INVALID_FORMAT);
    CHECK(set_text_input(r, "<t>-</t>") == S_OK && WsReadStartElement(r, NULL) == S_OK);
    CHECK(WsReadValue(r, WS_UINT32_VALUE_TYPE, &u32, sizeof(u32), NULL) == WS_E_INVALID_FORMAT);
    CHECK(set_text_input(r, "<t>-1</t>") == S_OK && WsReadStartElement(r, NULL) == S_OK);
    CHECK(WsReadValue(r, WS_UINT32_VALUE_TYPE, &u32, sizeof(u32), NULL) == WS_E_NUMERIC_OVERFLOW);

    /* Multi-chunk stream: small WsFillReader(4) followed by WsReadStartElement drains rest & no rewind */
    const char *chunkDoc = "<root><v>42</v></root>";
    struct chunk_stream_state st = { chunkDoc, strlen(chunkDoc), 0 };
    WS_XML_READER_TEXT_ENCODING senc = { { WS_XML_READER_ENCODING_TYPE_TEXT }, WS_CHARSET_AUTO };
    WS_XML_READER_STREAM_INPUT sin = { { WS_XML_READER_INPUT_TYPE_STREAM }, chunk_read_cb, &st };
    CHECK(WsSetInput(r, &senc.encoding, &sin.input, NULL, 0, NULL) == S_OK);
    CHECK(WsFillReader(r, 4, NULL, NULL) == S_OK);
    CHECK(WsReadStartElement(r, NULL) == S_OK);
    CHECK(WsFillReader(r, 64, NULL, NULL) == S_OK); /* must not rewind cursor back to BOF */
    CHECK(WsReadStartElement(r, NULL) == S_OK);
    u32 = 0;
    CHECK(WsReadValue(r, WS_UINT32_VALUE_TYPE, &u32, sizeof(u32), NULL) == S_OK && u32 == 42);

    /* 5. SOAP message envelope & header buffer parity */
    WS_MESSAGE *msg = NULL;
    CHECK(WsCreateMessage(WS_ENVELOPE_VERSION_NONE, WS_ADDRESSING_VERSION_1_0, NULL, 0, &msg, NULL) == E_INVALIDARG);
    CHECK(WsCreateMessage(WS_ENVELOPE_VERSION_SOAP_1_2, WS_ADDRESSING_VERSION_1_0, NULL, 0, &msg, NULL) == S_OK);
    WS_MESSAGE_STATE mstate = WS_MESSAGE_STATE_EMPTY;
    CHECK(WsSetMessageProperty(msg, WS_MESSAGE_PROPERTY_STATE, &mstate, sizeof(mstate), NULL) == WS_E_INVALID_OPERATION);
    CHECK(WsInitializeMessage(msg, WS_REQUEST_MESSAGE, NULL, NULL) == S_OK);
    CHECK(WsSetMessageProperty(msg, WS_MESSAGE_PROPERTY_STATE, &mstate, sizeof(mstate), NULL) == E_INVALIDARG);
    CHECK(WsAddressMessage(msg, NULL, NULL) == S_OK);
    BOOL addressed = FALSE;
    CHECK(WsGetMessageProperty(msg, WS_MESSAGE_PROPERTY_IS_ADDRESSED, &addressed, sizeof(addressed), NULL) == S_OK && addressed == TRUE);

    WS_XML_BUFFER *hbuf = NULL;
    CHECK(WsGetMessageProperty(msg, WS_MESSAGE_PROPERTY_HEADER_BUFFER, &hbuf, sizeof(hbuf), NULL) == S_OK && hbuf != NULL);
    CHECK(WsSetOutput(w, &wenc.encoding, &wout.output, NULL, 0, NULL) == S_OK);
    CHECK(WsWriteXmlBuffer(w, hbuf, NULL) == S_OK);
    CHECK(WsGetWriterProperty(w, WS_XML_WRITER_PROPERTY_BYTES, &bytes, sizeof(bytes), NULL) == S_OK);
    const char *expPrefix = "<s:Envelope xmlns:a=\"http://www.w3.org/2005/08/addressing\" xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Header><a:MessageID>urn:uuid:";
    CHECK(bytes.length > strlen(expPrefix) && memcmp(bytes.bytes, expPrefix, strlen(expPrefix)) == 0);
    WsFreeMessage(msg);

    /* 6. Channel & listener read-only properties */
    WS_CHANNEL *ch = NULL;
    CHECK(WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, NULL, &ch, NULL) == S_OK);
    ULONG dictSz = 0;
    CHECK(WsGetChannelProperty(ch, WS_CHANNEL_PROPERTY_MAX_SESSION_DICTIONARY_SIZE, &dictSz, sizeof(dictSz), NULL) == E_INVALIDARG);
    WS_CHANNEL_STATE chState = WS_CHANNEL_STATE_CREATED;
    CHECK(WsSetChannelProperty(ch, WS_CHANNEL_PROPERTY_STATE, &chState, sizeof(chState), NULL) == E_INVALIDARG);
    WsFreeChannel(ch);

    WS_LISTENER *lst = NULL;
    CHECK(WsCreateListener(WS_CHANNEL_TYPE_DUPLEX, WS_UDP_CHANNEL_BINDING, NULL, 0, NULL, &lst, NULL) == S_OK);
    WS_IP_VERSION ipv = WS_IP_VERSION_4;
    CHECK(WsSetListenerProperty(lst, WS_LISTENER_PROPERTY_IP_VERSION, &ipv, sizeof(ipv), NULL) == E_INVALIDARG);
    CHECK(WsGetListenerProperty(lst, WS_LISTENER_PROPERTY_IP_VERSION, &ipv, sizeof(ipv), NULL) == S_OK && ipv == WS_IP_VERSION_AUTO);
    WsFreeListener(lst);

    WsFreeWriter(w);
    WsFreeReader(r);
    WsFreeHeap(heap);
}

int main(void) {
    test_d3dcompiler_47();
    test_webservices();
    if (g_fail) {
        fprintf(stderr, "WAVE_921 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_921 OK\n");
    return 0;
}
