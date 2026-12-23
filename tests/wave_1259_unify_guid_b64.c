/*
 * Regression test for Wave 1259: unified src/util/guid.h, src/util/base64.h,
 * and remaining Batch-1 CRC32 / FILETIME / PE migrations.
 */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <msxml2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

static const GUID kRefGuid = {
    0x01234567u, 0x89ABu, 0xCDEFu,
    { 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF }
};

/* ---- 1. GUID parse/format (iphlpapi, propsys, msdmo, tdh) ---- */
static void test_guid_apis(void)
{
    /* iphlpapi: strict braced A/W parse + format */
    HMODULE hip = LoadLibraryA("iphlpapi.dll");
    CHECK(hip != NULL, "LoadLibrary iphlpapi");
    if (hip) {
        typedef DWORD (WINAPI *pCvtA)(const char *, GUID *);
        typedef DWORD (WINAPI *pCvtW)(const WCHAR *, GUID *);
        typedef DWORD (WINAPI *pFmtA)(const GUID *, char *, DWORD);
        typedef DWORD (WINAPI *pFmtW)(const GUID *, WCHAR *, DWORD);
        pCvtA toGuidA = (pCvtA)GetProcAddress(hip, "ConvertStringToGuidA");
        pCvtW toGuidW = (pCvtW)GetProcAddress(hip, "ConvertStringToGuidW");
        pFmtA toStrA  = (pFmtA)GetProcAddress(hip, "ConvertGuidToStringA");
        pFmtW toStrW  = (pFmtW)GetProcAddress(hip, "ConvertGuidToStringW");
        CHECK(toGuidA && toGuidW && toStrA && toStrW, "iphlpapi GUID exports missing");
        if (toGuidA && toGuidW && toStrA && toStrW) {
            GUID g = {0};
            CHECK(toGuidA("{01234567-89ab-cdef-0123-456789abcdef}", &g) == 0 &&
                  memcmp(&g, &kRefGuid, sizeof(GUID)) == 0, "ConvertStringToGuidA lowercase");
            memset(&g, 0, sizeof(g));
            CHECK(toGuidW(L"{01234567-89AB-CDEF-0123-456789ABCDEF}", &g) == 0 &&
                  memcmp(&g, &kRefGuid, sizeof(GUID)) == 0, "ConvertStringToGuidW uppercase");
            /* Unbraced, bad hex, bad hyphen, truncated must fail */
            CHECK(toGuidA("01234567-89AB-CDEF-0123-456789ABCDEF", &g) != 0, "iphlpapi must reject bare");
            CHECK(toGuidA("{0123456G-89AB-CDEF-0123-456789ABCDEF}", &g) != 0, "iphlpapi must reject bad hex");
            CHECK(toGuidA("{01234567_89AB-CDEF-0123-456789ABCDEF}", &g) != 0, "iphlpapi must reject bad hyphen");
            CHECK(toGuidA("{01234567-89AB-CDEF-0123-456789ABCDE}", &g) != 0, "iphlpapi must reject short");

            char sa[64] = {0};
            WCHAR sw[64] = {0};
            CHECK(toStrA(&kRefGuid, sa, sizeof(sa)) == 0 &&
                  _stricmp(sa, "{01234567-89AB-CDEF-0123-456789ABCDEF}") == 0, "ConvertGuidToStringA: %s", sa);
            CHECK(toStrW(&kRefGuid, sw, 64) == 0 &&
                  _wcsicmp(sw, L"{01234567-89AB-CDEF-0123-456789ABCDEF}") == 0, "ConvertGuidToStringW");
        }
        FreeLibrary(hip);
    }

    /* propsys: PSStringFromPropertyKey / PSPropertyKeyFromString */
    HMODULE hps = LoadLibraryA("propsys.dll");
    CHECK(hps != NULL, "LoadLibrary propsys");
    if (hps) {
        typedef struct { GUID fmtid; DWORD pid; } PKEY_;
        typedef HRESULT (WINAPI *pFmtPK)(const PKEY_ *, WCHAR *, UINT);
        typedef HRESULT (WINAPI *pPrsPK)(const WCHAR *, PKEY_ *);
        pFmtPK fmtPK = (pFmtPK)GetProcAddress(hps, "PSStringFromPropertyKey");
        pPrsPK prsPK = (pPrsPK)GetProcAddress(hps, "PSPropertyKeyFromString");
        CHECK(fmtPK && prsPK, "propsys property key exports missing");
        if (fmtPK && prsPK) {
            PKEY_ pk = { kRefGuid, 42 }, pk2 = { {0}, 0 };
            WCHAR buf[64] = {0};
            CHECK(fmtPK(&pk, buf, 64) == S_OK &&
                  wcscmp(buf, L"{01234567-89AB-CDEF-0123-456789ABCDEF} 42") == 0,
                  "PSStringFromPropertyKey mismatch");
            CHECK(prsPK(buf, &pk2) == S_OK &&
                  memcmp(&pk2.fmtid, &kRefGuid, sizeof(GUID)) == 0 && pk2.pid == 42,
                  "PSPropertyKeyFromString round-trip");
            CHECK(FAILED(prsPK(L"{01234567-89ZZ-CDEF-0123-456789ABCDEF} 42", &pk2)),
                  "PSPropertyKeyFromString bad hex");
        }
        FreeLibrary(hps);
    }

    /* msdmo: bare uppercase GUID registry format/parse */
    HMODULE hdmo = LoadLibraryA("msdmo.dll");
    CHECK(hdmo != NULL, "LoadLibrary msdmo");
    if (hdmo) {
        typedef HRESULT (WINAPI *pReg)(const WCHAR *, const GUID *, const GUID *, DWORD, DWORD, const void *, DWORD, const void *);
        typedef HRESULT (WINAPI *pName)(const GUID *, WCHAR *);
        typedef HRESULT (WINAPI *pUnreg)(const GUID *, const GUID *);
        pReg dmoReg = (pReg)GetProcAddress(hdmo, "DMORegister");
        pName dmoName = (pName)GetProcAddress(hdmo, "DMOGetName");
        pUnreg dmoUnreg = (pUnreg)GetProcAddress(hdmo, "DMOUnregister");
        CHECK(dmoReg && dmoName && dmoUnreg, "msdmo exports missing");
        if (dmoReg && dmoName && dmoUnreg) {
            static const GUID kCat = { 0x4A69B442u, 0x28BEu, 0x4991u, { 0x96,0x9C,0xB5,0x00,0xAD,0xF5,0xD8,0xA8 } };
            static const GUID kDmo = { 0xCAFEBABEu, 0x1259u, 0x4000u, { 0x99,0x88,0x77,0x66,0x55,0x44,0x33,0x22 } };
            WCHAR name[80] = {0};
            CHECK(dmoReg(L"Wave1259TestDMO", &kDmo, &kCat, 0, 0, NULL, 0, NULL) == S_OK, "DMORegister");
            CHECK(dmoName(&kDmo, name) == S_OK && wcscmp(name, L"Wave1259TestDMO") == 0, "DMOGetName");
            CHECK(dmoUnreg(&kDmo, &kCat) == S_OK, "DMOUnregister");
        }
        FreeLibrary(hdmo);
    }
}

/* ---- 2. MSXML bin.base64 (lenient decode + standard encode) ---- */
static void test_msxml_base64(void)
{
    static const CLSID kCLSID_DOM60 = { 0x88D96A05u, 0xF192u, 0x11D4u, { 0xA6,0x5Fu,0x00,0x40,0x96,0x32,0x51,0xE5 } };
    static const IID kIID_DOMDoc = { 0x2933BF81u, 0x7B36u, 0x11D2u, { 0xB2,0x0Eu,0x00,0xC0,0x4F,0x98,0x3E,0x60 } };
    IXMLDOMDocument *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DOM60, NULL, CLSCTX_INPROC_SERVER, &kIID_DOMDoc, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance MSXML6 hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    VARIANT_BOOL ok = VARIANT_FALSE;
    BSTR xml = SysAllocString(
        L"<r xmlns:dt='urn:schemas-microsoft-com:datatypes'>"
        L"<a dt:dt='bin.base64'> \r\n\t 3q2+ \n 70I= </a>"
        L"<b dt:dt='bin.base64'/>"
        L"</r>");
    CHECK(IXMLDOMDocument_loadXML(doc, xml, &ok) == S_OK && ok == VARIANT_TRUE, "MSXML loadXML");
    SysFreeString(xml);

    IXMLDOMNode *node = NULL;
    BSTR q = SysAllocString(L"//a");
    CHECK(IXMLDOMDocument_selectSingleNode(doc, q, &node) == S_OK && node, "selectSingleNode //a");
    SysFreeString(q);
    if (node) {
        VARIANT v;
        VariantInit(&v);
        static const BYTE want[5] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x42 };
        CHECK(IXMLDOMNode_get_nodeTypedValue(node, &v) == S_OK &&
              v.vt == (VT_ARRAY | VT_UI1) && v.parray &&
              v.parray->rgsabound[0].cElements == 5 &&
              memcmp(v.parray->pvData, want, 5) == 0, "MSXML bin.base64 whitespace decode");
        VariantClear(&v);
        IXMLDOMNode_Release(node);
    }

    /* Encode 1, 2, 3, 5-byte arrays via put_nodeTypedValue */
    static const struct { BYTE bytes[5]; ULONG len; const WCHAR *b64; } vecs[] = {
        { { 'A' }, 1, L"QQ==" },
        { { 'A', 'B' }, 2, L"QUI=" },
        { { 'A', 'B', 'C' }, 3, L"QUJD" },
        { { 0xDE, 0xAD, 0xBE, 0xEF, 0x42 }, 5, L"3q2+70I=" },
    };
    node = NULL;
    q = SysAllocString(L"//b");
    CHECK(IXMLDOMDocument_selectSingleNode(doc, q, &node) == S_OK && node, "selectSingleNode //b");
    SysFreeString(q);
    if (node) {
        for (size_t i = 0; i < sizeof(vecs) / sizeof(vecs[0]); i++) {
            SAFEARRAYBOUND sb = { vecs[i].len, 0 };
            SAFEARRAY *sa = SafeArrayCreate(VT_UI1, 1, &sb);
            memcpy(sa->pvData, vecs[i].bytes, vecs[i].len);
            VARIANT v;
            VariantInit(&v);
            v.vt = VT_ARRAY | VT_UI1;
            v.parray = sa;
            CHECK(IXMLDOMNode_put_nodeTypedValue(node, v) == S_OK, "MSXML put_nodeTypedValue[%zu]", i);
            VariantClear(&v);
            BSTR txt = NULL;
            CHECK(IXMLDOMNode_get_text(node, &txt) == S_OK && txt && wcscmp(txt, vecs[i].b64) == 0,
                  "MSXML bin.base64 encode[%zu] got %ls want %ls", i, txt ? txt : L"(null)", vecs[i].b64);
            SysFreeString(txt);
        }
        IXMLDOMNode_Release(node);
    }
    IXMLDOMDocument_Release(doc);
}

/* ---- 3. WebServices Base64 + GUID parse/format ---- */
typedef struct { ULONG length; BYTE *bytes; } WS_BYTES_;
typedef struct { ULONG length; BYTE *bytes; void *dict; ULONG id; } WS_XML_STRING_;
typedef struct { ULONG encodingType; } WS_XML_WRITER_ENCODING_;
typedef struct { WS_XML_WRITER_ENCODING_ encoding; ULONG charSet; } WS_XML_WRITER_TEXT_ENCODING_;
typedef struct { ULONG outputType; } WS_XML_WRITER_OUTPUT_;
typedef struct { ULONG encodingType; } WS_XML_READER_ENCODING_;
typedef struct { WS_XML_READER_ENCODING_ encoding; ULONG charSet; } WS_XML_READER_TEXT_ENCODING_;
typedef struct { ULONG inputType; } WS_XML_READER_INPUT_;
typedef struct { WS_XML_READER_INPUT_ input; void *encodedData; ULONG encodedDataSize; } WS_XML_READER_BUFFER_INPUT_;

static void test_webservices_guid_b64(void)
{
    HMODULE hws = LoadLibraryA("webservices.dll");
    CHECK(hws != NULL, "LoadLibrary webservices");
    if (!hws) return;

    typedef HRESULT (WINAPI *pCreateW)(const void *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *pCreateR)(const void *, ULONG, void **, void *);
    typedef void    (WINAPI *pFreeW)(void *);
    typedef void    (WINAPI *pFreeR)(void *);
    typedef HRESULT (WINAPI *pSetOut)(void *, const void *, const void *, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *pSetIn)(void *, const void *, const void *, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *pStartEl)(void *, const WS_XML_STRING_ *, const WS_XML_STRING_ *, const WS_XML_STRING_ *, void *);
    typedef HRESULT (WINAPI *pEndEl)(void *, void *);
    typedef HRESULT (WINAPI *pWriteVal)(void *, ULONG, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *pWriteBytes)(void *, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *pGetWProp)(void *, ULONG, void *, ULONG, void *);
    typedef HRESULT (WINAPI *pReadToStart)(void *, const WS_XML_STRING_ *, const WS_XML_STRING_ *, BOOL *, void *);
    typedef HRESULT (WINAPI *pReadStart)(void *, void *);
    typedef HRESULT (WINAPI *pReadEnd)(void *, void *);
    typedef HRESULT (WINAPI *pReadVal)(void *, ULONG, void *, ULONG, void *);
    typedef HRESULT (WINAPI *pReadBytes)(void *, void *, ULONG, ULONG *, void *);

    pCreateW     fnCW  = (pCreateW)GetProcAddress(hws, "WsCreateWriter");
    pCreateR     fnCR  = (pCreateR)GetProcAddress(hws, "WsCreateReader");
    pFreeW       fnFW  = (pFreeW)GetProcAddress(hws, "WsFreeWriter");
    pFreeR       fnFR  = (pFreeR)GetProcAddress(hws, "WsFreeReader");
    pSetOut      fnSO  = (pSetOut)GetProcAddress(hws, "WsSetOutput");
    pSetIn       fnSI  = (pSetIn)GetProcAddress(hws, "WsSetInput");
    pStartEl     fnSE  = (pStartEl)GetProcAddress(hws, "WsWriteStartElement");
    pEndEl       fnEE  = (pEndEl)GetProcAddress(hws, "WsWriteEndElement");
    pWriteVal    fnWV  = (pWriteVal)GetProcAddress(hws, "WsWriteValue");
    pWriteBytes  fnWB  = (pWriteBytes)GetProcAddress(hws, "WsWriteBytes");
    pGetWProp    fnGWP = (pGetWProp)GetProcAddress(hws, "WsGetWriterProperty");
    pReadToStart fnRTS = (pReadToStart)GetProcAddress(hws, "WsReadToStartElement");
    pReadStart   fnRS  = (pReadStart)GetProcAddress(hws, "WsReadStartElement");
    pReadEnd     fnRE  = (pReadEnd)GetProcAddress(hws, "WsReadEndElement");
    pReadVal     fnRV  = (pReadVal)GetProcAddress(hws, "WsReadValue");
    pReadBytes   fnRB  = (pReadBytes)GetProcAddress(hws, "WsReadBytes");

    void *w = NULL, *r = NULL;
    CHECK(fnCW(NULL, 0, &w, NULL) == S_OK && fnCR(NULL, 0, &r, NULL) == S_OK, "WsCreateWriter/Reader");
    if (w && r) {
        /* Format GUID (bare lowercase) + Base64 bytes */
        WS_XML_WRITER_TEXT_ENCODING_ we = { { 1 }, 1 /* UTF8 */ };
        WS_XML_WRITER_OUTPUT_ wo = { 1 /* BUFFER */ };
        CHECK(fnSO(w, &we, &wo, NULL, 0, NULL) == S_OK, "WsSetOutput");
        WS_XML_STRING_ root = { 1, (BYTE *)"R", NULL, 0 };
        WS_XML_STRING_ gEl  = { 1, (BYTE *)"G", NULL, 0 };
        WS_XML_STRING_ bEl  = { 1, (BYTE *)"B", NULL, 0 };
        WS_XML_STRING_ emp  = { 0, NULL, NULL, 0 };
        static const BYTE raw[5] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x42 };
        CHECK(fnSE(w, NULL, &root, &emp, NULL) == S_OK &&
              fnSE(w, NULL, &gEl, &emp, NULL) == S_OK &&
              fnWV(w, 14 /* WS_GUID_VALUE_TYPE */, &kRefGuid, sizeof(GUID), NULL) == S_OK &&
              fnEE(w, NULL) == S_OK &&
              fnSE(w, NULL, &bEl, &emp, NULL) == S_OK &&
              fnWB(w, raw, sizeof(raw), NULL) == S_OK &&
              fnEE(w, NULL) == S_OK &&
              fnEE(w, NULL) == S_OK, "WsWrite GUID+Bytes");
        WS_BYTES_ out = {0};
        CHECK(fnGWP(w, 9 /* WS_XML_WRITER_PROPERTY_BYTES */, &out, sizeof(out), NULL) == S_OK && out.length > 0,
              "WsGetWriterProperty bytes");
        if (out.bytes && out.length) {
            char *xml = (char *)malloc(out.length + 1);
            memcpy(xml, out.bytes, out.length);
            xml[out.length] = '\0';
            CHECK(strstr(xml, "01234567-89ab-cdef-0123-456789abcdef") != NULL, "WS GUID lowercase bare: %s", xml);
            CHECK(strstr(xml, "3q2+70I=") != NULL, "WS Base64 encode: %s", xml);
            free(xml);
        }

        /* "urn:uuid:{...}" is no GUID: WS_E_INVALID_FORMAT, and the reader is faulted after it (Windows 11 26100, run 5, both
         * arches); Base64 with spaces and line ends from a fresh reader; characters after '=' are refused */
        WS_XML_READER_TEXT_ENCODING_ re = { { 1 }, 0 /* AUTO */ };
        const char *good_xml =
            "<R><G>  urn:uuid:{01234567-89AB-CDEF-0123-456789ABCDEF}  </G>"
            "<B> 3q2+ \r\n 70I= </B></R>";
        WS_XML_READER_BUFFER_INPUT_ ri = { { 1 }, (void *)good_xml, (ULONG)strlen(good_xml) };
        GUID gout = {0};
        BYTE bout[16] = {0};
        ULONG blen = 0;
        CHECK(fnSI(r, &re, &ri, NULL, 0, NULL) == S_OK &&
              fnRTS(r, &root, &emp, NULL, NULL) == S_OK && fnRS(r, NULL) == S_OK &&
              fnRTS(r, &gEl, &emp, NULL, NULL) == S_OK && fnRS(r, NULL) == S_OK &&
              fnRV(r, 14 /* WS_GUID_VALUE_TYPE */, &gout, sizeof(GUID), NULL) == (HRESULT)0x803d0000, "WS urn:uuid braced GUID parse");
        CHECK(fnRTS(r, &bEl, &emp, NULL, NULL) == (HRESULT)0x803d0001 /* WS_E_OBJECT_FAULTED */, "WS reader faulted after a bad GUID");
        const char *b64_xml = "<R><B> 3q2+ \r\n 70I= </B></R>";
        WS_XML_READER_BUFFER_INPUT_ rib = { { 1 }, (void *)b64_xml, (ULONG)strlen(b64_xml) };
        CHECK(fnSI(r, &re, &rib, NULL, 0, NULL) == S_OK &&
              fnRTS(r, &root, &emp, NULL, NULL) == S_OK && fnRS(r, NULL) == S_OK, "WS a new input clears the fault");
        CHECK(fnRTS(r, &bEl, &emp, NULL, NULL) == S_OK && fnRS(r, NULL) == S_OK &&
              fnRB(r, bout, sizeof(bout), &blen, NULL) == S_OK &&
              blen == 5 && memcmp(bout, raw, 5) == 0, "WS Base64 whitespace decode");

        /* Reject bad base64 char and non-ws after '=' */
        const char *bad_b64 = "<R><B>QQ==QQ==</B></R>";
        WS_XML_READER_BUFFER_INPUT_ ri2 = { { 1 }, (void *)bad_b64, (ULONG)strlen(bad_b64) };
        CHECK(fnSI(r, &re, &ri2, NULL, 0, NULL) == S_OK &&
              fnRTS(r, &root, &emp, NULL, NULL) == S_OK && fnRS(r, NULL) == S_OK &&
              fnRTS(r, &bEl, &emp, NULL, NULL) == S_OK && fnRS(r, NULL) == S_OK &&
              FAILED(fnRB(r, bout, sizeof(bout), &blen, NULL)), "WS must reject chars after '='");

        const char *bad_guid = "<R><G>01234567-89AB-CDEF-0123-456789ABCDEG</G></R>";
        WS_XML_READER_BUFFER_INPUT_ ri3 = { { 1 }, (void *)bad_guid, (ULONG)strlen(bad_guid) };
        CHECK(fnSI(r, &re, &ri3, NULL, 0, NULL) == S_OK &&
              fnRTS(r, &root, &emp, NULL, NULL) == S_OK && fnRS(r, NULL) == S_OK &&
              fnRTS(r, &gEl, &emp, NULL, NULL) == S_OK && fnRS(r, NULL) == S_OK &&
              FAILED(fnRV(r, 14 /* WS_GUID_VALUE_TYPE */, &gout, sizeof(GUID), NULL)), "WS must reject invalid GUID hex");
    }
    if (w) fnFW(w);
    if (r) fnFR(r);
    FreeLibrary(hws);
}

/* ---- 4. WinRT CryptographicBuffer Base64 strict validation + round-trip ---- */
typedef void *HSTRING_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    void *Compare, *GenerateRandom, *GenerateRandomNumber, *CreateFromByteArray;
    HRESULT (WINAPI *CopyToByteArray)(void *, void *, UINT32 *, BYTE **);
    void *DecodeFromHexString, *EncodeToHexString;
    HRESULT (WINAPI *DecodeFromBase64String)(void *, HSTRING_, void **);
    HRESULT (WINAPI *EncodeToBase64String)(void *, void *, HSTRING_ *);
} ICryptoBufStaticsVtbl_;
typedef struct { ICryptoBufStaticsVtbl_ *v; } ICryptoBufStatics_;

static void test_winrt_base64(void)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    CHECK(hcb != NULL, "LoadLibrary combase");
    if (!hcb) return;

    typedef HRESULT (WINAPI *pRoInit)(int);
    typedef void    (WINAPI *pRoUninit)(void);
    typedef HRESULT (WINAPI *pRoGetAF)(HSTRING_, const GUID *, void **);
    typedef HRESULT (WINAPI *pWCS)(const WCHAR *, UINT32, HSTRING_ *);
    typedef HRESULT (WINAPI *pWDS)(HSTRING_);
    typedef const WCHAR *(WINAPI *pWGR)(HSTRING_, UINT32 *);

    pRoInit   roInit   = (pRoInit)GetProcAddress(hcb, "RoInitialize");
    pRoUninit roUninit = (pRoUninit)GetProcAddress(hcb, "RoUninitialize");
    pRoGetAF  roAF     = (pRoGetAF)GetProcAddress(hcb, "RoGetActivationFactory");
    pWCS      wcs      = (pWCS)GetProcAddress(hcb, "WindowsCreateString");
    pWDS      wds      = (pWDS)GetProcAddress(hcb, "WindowsDeleteString");
    pWGR      wgr      = (pWGR)GetProcAddress(hcb, "WindowsGetStringRawBuffer");
    CHECK(roInit && roAF && wcs && wds && wgr, "combase WinRT exports missing");
    if (!roInit || !roAF || !wcs || !wds || !wgr) { FreeLibrary(hcb); return; }

    roInit(1 /* RO_INIT_MULTITHREADED */);
    static const GUID kIID_ICBS = { 0x320B7E22u, 0x3CB0u, 0x4CDFu, { 0x86,0x63,0x1D,0x28,0x91,0x00,0x65,0xEB } };
    const WCHAR *cn = L"Windows.Security.Cryptography.CryptographicBuffer";
    HSTRING_ hcn = NULL;
    wcs(cn, (UINT32)wcslen(cn), &hcn);
    ICryptoBufStatics_ *cs = NULL;
    CHECK(roAF(hcn, &kIID_ICBS, (void **)&cs) == S_OK && cs, "CryptographicBuffer factory");
    wds(hcn);

    if (cs) {
        /* Round-trip: decode padded + unpadded + whitespace, re-encode */
        static const struct { const WCHAR *in; const char *bytes; UINT32 len; const WCHAR *enc; } good[] = {
            { L"QQ==", "A", 1, L"QQ==" },
            { L"QQ",   "A", 1, L"QQ==" },
            { L"QUI=", "AB", 2, L"QUI=" },
            { L"QUI",  "AB", 2, L"QUI=" },
            { L" \t SGVs \r\n bG8= ", "Hello", 5, L"SGVsbG8=" },
        };
        for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
            HSTRING_ hi = NULL, ho = NULL;
            void *buf = NULL;
            wcs(good[i].in, (UINT32)wcslen(good[i].in), &hi);
            HRESULT hr = cs->v->DecodeFromBase64String(cs, hi, &buf);
            CHECK(hr == S_OK && buf != NULL, "WinRT Decode[%zu] hr=0x%08lx", i, (unsigned long)hr);
            if (buf) {
                UINT32 n = 0;
                BYTE *raw = NULL;
                CHECK(cs->v->CopyToByteArray(cs, buf, &n, &raw) == S_OK &&
                      n == good[i].len && memcmp(raw, good[i].bytes, n) == 0,
                      "WinRT CopyToByteArray[%zu]", i);
                CoTaskMemFree(raw);
                CHECK(cs->v->EncodeToBase64String(cs, buf, &ho) == S_OK && ho != NULL, "WinRT Encode[%zu]", i);
                if (ho) {
                    UINT32 elen = 0;
                    const WCHAR *ep = wgr(ho, &elen);
                    CHECK(ep && wcscmp(ep, good[i].enc) == 0, "WinRT Encode[%zu] got %ls want %ls", i, ep ? ep : L"(null)", good[i].enc);
                    wds(ho);
                }
                ((IUnknown *)buf)->lpVtbl->Release((IUnknown *)buf);
            }
            wds(hi);
        }

        /* Whitespace-only -> S_OK + NULL buffer */
        HSTRING_ hws = NULL;
        void *wbuf = (void *)(uintptr_t)0x1234;
        wcs(L" \r\n\t ", 5, &hws);
        CHECK(cs->v->DecodeFromBase64String(cs, hws, &wbuf) == S_OK && wbuf == NULL, "WinRT ws-only returns S_OK + NULL");
        wds(hws);

        /* Strict rejections -> NTE_BAD_DATA (0x80090005) + NULL buffer */
        static const WCHAR *const bad[] = { L"A", L"!!!!", L"A=AA", L"AA=", L"QQ==QQ==", L"==" };
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            HSTRING_ hb = NULL;
            void *bbuf = (void *)(uintptr_t)0x1234;
            wcs(bad[i], (UINT32)wcslen(bad[i]), &hb);
            HRESULT hr = cs->v->DecodeFromBase64String(cs, hb, &bbuf);
            CHECK(hr == (HRESULT)0x80090005 && bbuf == NULL,
                  "WinRT bad[%zu]=%ls expected NTE_BAD_DATA, got 0x%08lx", i, bad[i], (unsigned long)hr);
            wds(hb);
        }
        cs->v->Release(cs);
    }
    if (roUninit) roUninit();
    FreeLibrary(hcb);
}

/* ---- 5. Remaining Batch-1 migrations: npptools CRC32 + netapi32 & tdh FILETIME/GUID ---- */
static void test_batch1_leftovers(void)
{
    /* p3_nobuiltin_c (npptools): MarshalBlob / UnMarshalBlob CRC32 integrity */
    HMODULE hnpp = LoadLibraryA("npptools.dll");
    CHECK(hnpp != NULL, "LoadLibrary npptools");
    if (hnpp) {
        typedef DWORD (WINAPI *pCreate)(void **);
        typedef DWORD (WINAPI *pDestroy)(void *);
        typedef DWORD (WINAPI *pSetDw)(void *, const char *, const char *, const char *, DWORD);
        typedef DWORD (WINAPI *pGetDw)(void *, const char *, const char *, const char *, DWORD *);
        typedef DWORD (WINAPI *pMarshal)(void *, DWORD *, BYTE **);
        typedef DWORD (WINAPI *pUnMarshal)(void **, DWORD, const BYTE *);
        pCreate    fnCr = (pCreate)GetProcAddress(hnpp, "CreateBlob");
        pDestroy   fnDs = (pDestroy)GetProcAddress(hnpp, "DestroyBlob");
        pSetDw     fnSD = (pSetDw)GetProcAddress(hnpp, "SetDwordInBlob");
        pGetDw     fnGD = (pGetDw)GetProcAddress(hnpp, "GetDwordFromBlob");
        pMarshal   fnM  = (pMarshal)GetProcAddress(hnpp, "MarshalBlob");
        pUnMarshal fnU  = (pUnMarshal)GetProcAddress(hnpp, "UnMarshalBlob");
        CHECK(fnCr && fnDs && fnSD && fnGD && fnM && fnU, "npptools exports missing");
        if (fnCr && fnDs && fnSD && fnGD && fnM && fnU) {
            void *b = NULL, *b2 = NULL, *bad = NULL;
            BYTE *mbuf = NULL;
            DWORD msz = 0, dw = 0;
            CHECK(fnCr(&b) == 0 && fnSD(b, "O", "S", "K", 0x1259u) == 0, "CreateBlob/SetDword");
            CHECK(fnM(b, &msz, &mbuf) == 0 && msz > 16 && mbuf, "MarshalBlob");
            if (mbuf) {
                CHECK(fnU(&b2, msz, mbuf) == 0 && b2 && fnGD(b2, "O", "S", "K", &dw) == 0 && dw == 0x1259u,
                      "UnMarshalBlob CRC32 valid");
                mbuf[msz - 1] ^= 0x01u;
                CHECK(fnU(&bad, msz, mbuf) != 0 && bad == NULL, "UnMarshalBlob rejects corrupted CRC32");
                HeapFree(GetProcessHeap(), 0, mbuf);
            }
            if (b2) fnDs(b2);
            if (b) fnDs(b);
        }
        FreeLibrary(hnpp);
    }

    /* netapi32: NetStatisticsGet workstation StatisticsStartTime FILETIME */
    HMODULE hnet = LoadLibraryA("netapi32.dll");
    CHECK(hnet != NULL, "LoadLibrary netapi32");
    if (hnet) {
        typedef DWORD (WINAPI *pNetStat)(LPCWSTR, LPCWSTR, DWORD, DWORD, BYTE **);
        typedef DWORD (WINAPI *pNetFree)(void *);
        pNetStat fnStat = (pNetStat)GetProcAddress(hnet, "NetStatisticsGet");
        pNetFree fnFree = (pNetFree)GetProcAddress(hnet, "NetApiBufferFree");
        CHECK(fnStat && fnFree, "netapi32 exports missing");
        if (fnStat && fnFree) {
            BYTE *buf = NULL;
            DWORD rc = fnStat(NULL, L"LanmanWorkstation", 0, 0, &buf);
            CHECK(rc == 0 && buf != NULL, "NetStatisticsGet(LanmanWorkstation) rc=%lu", (unsigned long)rc);
            if (buf) {
                ULONGLONG start_ft = 0;
                memcpy(&start_ft, buf, sizeof(start_ft));
                FILETIME now_ft = {0};
                GetSystemTimeAsFileTime(&now_ft);
                ULONGLONG now64 = ((ULONGLONG)now_ft.dwHighDateTime << 32) | now_ft.dwLowDateTime;
                /* Must be after 2000-01-01 and not in the future (+60s slack) */
                CHECK(start_ft >= 125911584000000000ULL && start_ft <= now64 + 600000000ULL,
                      "NetStatisticsGet FILETIME out of range: %llu", (unsigned long long)start_ft);
                fnFree(buf);
            }
        }
        FreeLibrary(hnet);
    }

    /* tdh: TdhFormatProperty for TDH_INTYPE_GUID + TDH_INTYPE_FILETIME (1970 + post-2038) */
    HMODULE htdh = LoadLibraryA("tdh.dll");
    CHECK(htdh != NULL, "LoadLibrary tdh");
    if (htdh) {
        typedef ULONG (WINAPI *pTdhFmt)(const void *, const void *, ULONG, USHORT, USHORT, USHORT, USHORT, const BYTE *, ULONG *, WCHAR *, USHORT *);
        pTdhFmt fnFmt = (pTdhFmt)GetProcAddress(htdh, "TdhFormatProperty");
        CHECK(fnFmt != NULL, "TdhFormatProperty missing");
        if (fnFmt) {
            WCHAR out[64] = {0};
            ULONG bsz = sizeof(out);
            USHORT consumed = 0;
            CHECK(fnFmt(NULL, NULL, sizeof(void *), 15 /* TDH_INTYPE_GUID */, 0, 16, 16,
                        (const BYTE *)&kRefGuid, &bsz, out, &consumed) == 0 &&
                  consumed == 16 && wcscmp(out, L"{01234567-89AB-CDEF-0123-456789ABCDEF}") == 0,
                  "TdhFormatProperty GUID: %ls", out);

            ULONGLONG ft1970 = 116444736000000000ULL;
            bsz = sizeof(out); consumed = 0;
            CHECK(fnFmt(NULL, NULL, sizeof(void *), 17 /* TDH_INTYPE_FILETIME */, 0, 8, 8,
                        (const BYTE *)&ft1970, &bsz, out, &consumed) == 0 &&
                  consumed == 8 && wcscmp(out, L"1970-01-01T00:00:00Z") == 0,
                  "TdhFormatProperty FILETIME 1970: %ls", out);

            /* 2050-01-01T00:00:00Z = (11644473600 + 2524608000) * 10^7 */
            ULONGLONG ft2050 = 141690816000000000ULL;
            bsz = sizeof(out); consumed = 0;
            CHECK(fnFmt(NULL, NULL, sizeof(void *), 17, 0, 8, 8,
                        (const BYTE *)&ft2050, &bsz, out, &consumed) == 0 &&
                  consumed == 8 && wcscmp(out, L"2050-01-01T00:00:00Z") == 0,
                  "TdhFormatProperty FILETIME 2050: %ls", out);
        }
        FreeLibrary(htdh);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_guid_apis();
    test_msxml_base64();
    test_webservices_guid_b64();
    test_winrt_base64();
    test_batch1_leftovers();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "WAVE_1259 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1259_UNIFY_GUID_B64 OK\n");
    return 0;
}
