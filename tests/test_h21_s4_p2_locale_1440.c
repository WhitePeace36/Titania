/*
 * Bug Hunt 21 Slice 4 P2 regression test:
 *   - H21-S4-23 (src/xmllite.cpp): IXmlWriterLite counted string probe/OOM
 *   - H21-S4-24 (src/wmiutils.cpp): IWbemPath unbounded string probe/OOM
 *   - H21-S4-25 (src/p4_com_classes.cpp): ADOStream::ReadText + OLEDB IDataConvert C-locale
 *   - H21-S4-26 (src/oleaut32_typelib.cpp): ClearCustData pointer probes
 *   - H21-S4-27 (src/oleclip.cpp): OleGetClipboard pointer probes
 *   - H21-S4-28 (src/combase_winrt_co_ext.cpp): >256 restricted error reference tokens
 *   - H21-S4-30 (src/winrt.cpp): RoGetParameterizedTypeInstanceIID >1024 elements/fields/name
 *   - H21-S4-32 (src/webservices_xml.cpp): WS float/double C-locale serialize & parse
 *   - H21-S4-33 (src/mshtml_style.cpp): CSS numeric/length C-locale parse & format
 *   - H21-S4-34 (src/jsproxy.cpp): Val::to_string() C-locale float formatting
 *   - H21-S4-35 (src/wmi.cpp): WQL float parse + CIM_REAL32/64 GetObjectText C-locale
 *   - H21-S4-36 (src/oleaut32_ext.cpp, oleaut32_num.cpp, oleaut32_var.cpp): C-locale formatting/parsing
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <mshtml.h>
#include <wbemidl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static BYTE *g_noacc = NULL;
static BYTE *g_ro = NULL;

/* ---- H21-S4-28: combase >256 restricted error references ---- */
typedef struct IRestrictedErrorInfo_T IRestrictedErrorInfo_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IRestrictedErrorInfo_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IRestrictedErrorInfo_T *);
    ULONG   (WINAPI *Release)(IRestrictedErrorInfo_T *);
    HRESULT (WINAPI *GetErrorDetails)(IRestrictedErrorInfo_T *, BSTR *, HRESULT *, BSTR *, BSTR *);
    HRESULT (WINAPI *GetReference)(IRestrictedErrorInfo_T *, BSTR *);
} IRestrictedErrorInfo_TVtbl;
struct IRestrictedErrorInfo_T { const IRestrictedErrorInfo_TVtbl *lpVtbl; };

static void test_h21_s4_28_ref_errors(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary(combase.dll)");
    if (!cb) return;
    HRESULT (WINAPI *fnMatch)(HRESULT, void **) = (void *)GetProcAddress(cb, "RoGetMatchingRestrictedErrorInfo");
    HRESULT (WINAPI *fnResolve)(const WCHAR *, void **) = (void *)GetProcAddress(cb, "RoResolveRestrictedErrorInfoReference");
    void (WINAPI *fnClear)(void) = (void *)GetProcAddress(cb, "RoClearError");
    CHECK(fnMatch && fnResolve && fnClear, "combase restricted error exports");
    if (!fnMatch || !fnResolve || !fnClear) return;

    enum { N = 300 };
    BSTR refs[N];
    memset(refs, 0, sizeof(refs));
    int ok_created = 0;
    for (int i = 0; i < N; i++) {
        IRestrictedErrorInfo_T *rei = NULL;
        HRESULT hr_in = (HRESULT)(0x80070001u + (unsigned)i);
        HRESULT hr = fnMatch(hr_in, (void **)&rei);
        if (hr == S_OK && rei) {
            rei->lpVtbl->GetReference(rei, &refs[i]);
            rei->lpVtbl->Release(rei);
            ok_created++;
        }
    }
    fnClear();
    CHECK(ok_created == N && refs[0] && refs[N - 1], "H21-S4-28 created=%d/300", ok_created);

    /* Entry #0 must NOT be evicted by old MAX_REF_ERRORS=256 cap */
    IRestrictedErrorInfo_T *r0 = NULL, *rLast = NULL;
    HRESULT hr0 = refs[0] ? fnResolve(refs[0], (void **)&r0) : E_FAIL;
    HRESULT hrL = refs[N - 1] ? fnResolve(refs[N - 1], (void **)&rLast) : E_FAIL;
    CHECK(hr0 == S_OK && r0 != NULL, "H21-S4-28 resolve ref[0] after 300 inserts hr=0x%08lx", (unsigned long)hr0);
    CHECK(hrL == S_OK && rLast != NULL, "H21-S4-28 resolve ref[299] hr=0x%08lx", (unsigned long)hrL);
    if (r0) {
        BSTR d = NULL, rd = NULL, sid = NULL; HRESULT ehr = S_OK;
        CHECK(r0->lpVtbl->GetErrorDetails(r0, &d, &ehr, &rd, &sid) == S_OK && ehr == (HRESULT)0x80070001u,
              "H21-S4-28 ref[0] HRESULT=0x%08lx", (unsigned long)ehr);
        SysFreeString(d); SysFreeString(rd); SysFreeString(sid);
        r0->lpVtbl->Release(r0);
    }
    if (rLast) {
        BSTR d = NULL, rd = NULL, sid = NULL; HRESULT ehr = S_OK;
        CHECK(rLast->lpVtbl->GetErrorDetails(rLast, &d, &ehr, &rd, &sid) == S_OK && ehr == (HRESULT)(0x80070001u + N - 1),
              "H21-S4-28 ref[299] HRESULT=0x%08lx", (unsigned long)ehr);
        SysFreeString(d); SysFreeString(rd); SysFreeString(sid);
        rLast->lpVtbl->Release(rLast);
    }
    for (int i = 0; i < N; i++) if (refs[i]) SysFreeString(refs[i]);
}

/* ---- H21-S4-30: winrt RoGetParameterizedTypeInstanceIID >1024 caps ---- */
typedef struct PBuilder PBuilder;
typedef struct {
    HRESULT (WINAPI *SetWinRtInterface)(PBuilder *, GUID);
    HRESULT (WINAPI *SetDelegate)(PBuilder *, GUID);
    HRESULT (WINAPI *SetInterfaceGroupSimpleDefault)(PBuilder *, const WCHAR *, const WCHAR *, const GUID *);
    HRESULT (WINAPI *SetInterfaceGroupParameterizedDefault)(PBuilder *, const WCHAR *, UINT32, const WCHAR **);
    HRESULT (WINAPI *SetRuntimeClassSimpleDefault)(PBuilder *, const WCHAR *, const WCHAR *, const GUID *);
    HRESULT (WINAPI *SetRuntimeClassParameterizedDefault)(PBuilder *, const WCHAR *, UINT32, const WCHAR **);
    HRESULT (WINAPI *SetStruct)(PBuilder *, const WCHAR *, UINT32, const WCHAR **);
    HRESULT (WINAPI *SetEnum)(PBuilder *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *SetParameterizedInterface)(PBuilder *, GUID, UINT32);
    HRESULT (WINAPI *SetParameterizedDelegate)(PBuilder *, GUID, UINT32);
} PBuilderVtbl;
struct PBuilder { const PBuilderVtbl *vt; };
typedef struct PLocator { const struct { HRESULT (WINAPI *Locate)(const struct PLocator *, const WCHAR *, PBuilder *); } *vt; } PLocator;

static const GUID kPiidBig = { 0xfaa585ea, 0x6214, 0x4217, { 0xaf, 0xda, 0x7f, 0x46, 0xde, 0x58, 0x69, 0xb3 } };
static const GUID kIidLong = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };
static WCHAR g_long_name[1600];
static const WCHAR *g_big_fields[1025];

static HRESULT WINAPI h21_locate(const PLocator *l, const WCHAR *name, PBuilder *b)
{
    (void)l;
    if (!wcscmp(name, L"Test.BigP`1024")) return b->vt->SetParameterizedInterface(b, kPiidBig, 1024);
    if (!wcscmp(name, L"Test.OneP`1"))    return b->vt->SetParameterizedInterface(b, kPiidBig, 1);
    if (!wcscmp(name, L"Test.BigStruct")) return b->vt->SetStruct(b, L"Test.BigStruct", 1025, g_big_fields);
    if (!wcscmp(name, g_long_name))       return b->vt->SetRuntimeClassSimpleDefault(b, g_long_name, L"I", &kIidLong);
    return (HRESULT)0x80070490u;
}
static const struct { HRESULT (WINAPI *Locate)(const PLocator *, const WCHAR *, PBuilder *); } h21_loc_vtbl = { h21_locate };

static void test_h21_s4_30_winrt_caps(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    if (!cb) return;
    HRESULT (WINAPI *fnGet)(UINT32, const WCHAR **, const PLocator *, GUID *, HANDLE *) =
        (void *)GetProcAddress(cb, "RoGetParameterizedTypeInstanceIID");
    void (WINAPI *fnFree)(HANDLE) = (void *)GetProcAddress(cb, "RoFreeParameterizedTypeExtra");
    const char *(WINAPI *fnSig)(HANDLE) = (void *)GetProcAddress(cb, "RoParameterizedTypeExtraGetTypeSignature");
    CHECK(fnGet && fnFree && fnSig, "RoGetParameterizedTypeInstanceIID exports");
    if (!fnGet || !fnFree || !fnSig) return;

    PLocator loc = { (void *)&h21_loc_vtbl };
    for (int i = 0; i < 1500; i++) g_long_name[i] = (WCHAR)(L'A' + (i % 26));
    g_long_name[1500] = 0;
    for (int i = 0; i < 1025; i++) g_big_fields[i] = L"Int32";

    /* 1. n = 1025 (> old 1024 cap) */
    const WCHAR *els[1025];
    els[0] = L"Test.BigP`1024";
    for (int i = 1; i < 1025; i++) els[i] = L"Int32";
    GUID g = {0}; HANDLE ex = NULL;
    HRESULT hr = fnGet(1025, els, &loc, &g, &ex);
    CHECK(hr == S_OK && ex != NULL, "H21-S4-30 n=1025 hr=0x%08lx", (unsigned long)hr);
    if (ex) fnFree(ex);

    /* 2. Type name > 1024 chars (1500 chars) */
    const WCHAR *long_els[2] = { L"Test.OneP`1", g_long_name };
    ex = NULL;
    hr = fnGet(2, long_els, &loc, &g, &ex);
    CHECK(hr == S_OK && ex != NULL && strlen(fnSig(ex)) > 1500, "H21-S4-30 long name (1500) hr=0x%08lx", (unsigned long)hr);
    if (ex) fnFree(ex);

    /* 3. Struct with 1025 fields (> old 1024 cap) */
    const WCHAR *st_els[2] = { L"Test.OneP`1", L"Test.BigStruct" };
    ex = NULL;
    hr = fnGet(2, st_els, &loc, &g, &ex);
    CHECK(hr == S_OK && ex != NULL && strlen(fnSig(ex)) > 3000, "H21-S4-30 struct 1025 fields hr=0x%08lx", (unsigned long)hr);
    if (ex) fnFree(ex);
}

/* ---- H21-S4-25: OLEDB IDataConvert + ADOStream ---- */
static const GUID kCLSID_OLEDB_CONV = {0xC8B522D1,0x5CF3,0x11CE,{0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D}};
static const GUID kIID_IDataConvert = {0x0C733A8D,0x2A1C,0x11CE,{0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D}};
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *DataConvert)(void *, WORD, WORD, SIZE_T, SIZE_T *, void *, void *, SIZE_T, DWORD, DWORD *, BYTE, BYTE, DWORD);
    HRESULT (WINAPI *CanConvert)(void *, WORD, WORD);
    HRESULT (WINAPI *GetConversionSize)(void *, WORD, WORD, SIZE_T *, SIZE_T *, void *);
} MyIDataConvertVtbl;

static void test_h21_s4_25_oledb_locale(void)
{
    void *dc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_OLEDB_CONV, NULL, CLSCTX_INPROC_SERVER, &kIID_IDataConvert, &dc);
    CHECK(hr == S_OK && dc != NULL, "CoCreateInstance(OLEDB_CONVERSIONLIBRARY) hr=0x%08lx", (unsigned long)hr);
    if (!dc) return;
    MyIDataConvertVtbl *vt = *(MyIDataConvertVtbl **)dc;

    /* R4 -> WSTR */
    float f = 1.5f;
    WCHAR wbuf[64] = {0}; SIZE_T dlen = 0; DWORD dstat = 99;
    hr = vt->DataConvert(dc, 4, 130, sizeof(f), &dlen, &f, wbuf, sizeof(wbuf), 0, &dstat, 0, 0, 0);
    CHECK(hr == S_OK && wcscmp(wbuf, L"1.5") == 0, "H21-S4-25 R4->WSTR hr=0x%08lx got='%ls'", (unsigned long)hr, wbuf);

    /* R8 -> WSTR */
    double d = 2.25;
    wbuf[0] = 0; dlen = 0; dstat = 99;
    hr = vt->DataConvert(dc, 5, 130, sizeof(d), &dlen, &d, wbuf, sizeof(wbuf), 0, &dstat, 0, 0, 0);
    CHECK(hr == S_OK && wcscmp(wbuf, L"2.25") == 0, "H21-S4-25 R8->WSTR hr=0x%08lx got='%ls'", (unsigned long)hr, wbuf);

    /* DECIMAL -> WSTR */
    DECIMAL dec;
    memset(&dec, 0, sizeof(dec));
    dec.scale = 2; dec.Lo32 = 375; /* 3.75 */
    wbuf[0] = 0; dlen = 0; dstat = 99;
    hr = vt->DataConvert(dc, 14, 130, sizeof(dec), &dlen, &dec, wbuf, sizeof(wbuf), 0, &dstat, 0, 0, 0);
    CHECK(hr == S_OK && wcscmp(wbuf, L"3.75") == 0, "H21-S4-25 DEC->WSTR hr=0x%08lx got='%ls'", (unsigned long)hr, wbuf);

    /* WSTR -> R8 */
    const WCHAR src[] = L"4.5";
    double dout = 0.0; dlen = 0; dstat = 99;
    hr = vt->DataConvert(dc, 130, 5, 6, &dlen, (void *)src, &dout, sizeof(dout), 0, &dstat, 0, 0, 0);
    CHECK(hr == S_OK && fabs(dout - 4.5) < 1e-9, "H21-S4-25 WSTR->R8 hr=0x%08lx got=%g", (unsigned long)hr, dout);

    vt->Release(dc);
}

/* ---- H21-S4-32: webservices_xml C-locale float/double ---- */
static void test_h21_s4_32_webservices_locale(void)
{
    HMODULE hw = LoadLibraryA("webservices.dll");
    CHECK(hw != NULL, "LoadLibrary(webservices.dll)");
    if (!hw) return;

    struct WS_XML_STRING_ { ULONG length; BYTE *bytes; void *dict; ULONG id; };
    struct WS_XML_WRITER_TEXT_ENCODING_ { int encodingType; int charSet; };
    struct WS_XML_WRITER_BUFFER_OUTPUT_ { int outputType; };
    struct WS_XML_READER_TEXT_ENCODING_ { int encodingType; int charSet; };
    struct WS_XML_READER_BUFFER_INPUT_ { int inputType; void *encodedData; ULONG encodedDataSize; };
    struct WS_BYTES_ { ULONG length; BYTE *bytes; };
    struct WS_ELEMENT_DESC_ { struct WS_XML_STRING_ *localName; struct WS_XML_STRING_ *ns; int type; void *typeDescription; };

    HRESULT (WINAPI *pCrW)(void *, ULONG, void **, void *) = (void *)GetProcAddress(hw, "WsCreateWriter");
    void    (WINAPI *pFrW)(void *) = (void *)GetProcAddress(hw, "WsFreeWriter");
    HRESULT (WINAPI *pSetOut)(void *, void *, void *, void *, ULONG, void *) = (void *)GetProcAddress(hw, "WsSetOutput");
    HRESULT (WINAPI *pWType)(void *, int, int, const void *, int, const void *, ULONG, void *) = (void *)GetProcAddress(hw, "WsWriteType");
    HRESULT (WINAPI *pGetWP)(void *, int, void *, ULONG, void *) = (void *)GetProcAddress(hw, "WsGetWriterProperty");
    HRESULT (WINAPI *pCrR)(void *, ULONG, void **, void *) = (void *)GetProcAddress(hw, "WsCreateReader");
    void    (WINAPI *pFrR)(void *) = (void *)GetProcAddress(hw, "WsFreeReader");
    HRESULT (WINAPI *pSetIn)(void *, void *, void *, void *, ULONG, void *) = (void *)GetProcAddress(hw, "WsSetInput");
    HRESULT (WINAPI *pRType)(void *, int, int, const void *, int, void *, void *, ULONG, void *) = (void *)GetProcAddress(hw, "WsReadType");
    HRESULT (WINAPI *pCrH)(SIZE_T, SIZE_T, void *, ULONG, void **, void *) = (void *)GetProcAddress(hw, "WsCreateHeap");
    void    (WINAPI *pFrH)(void *) = (void *)GetProcAddress(hw, "WsFreeHeap");
    HRESULT (WINAPI *pWStart)(void *, void *, void *, void *, void *) = (void *)GetProcAddress(hw, "WsWriteStartElement");
    HRESULT (WINAPI *pWEnd)(void *, void *) = (void *)GetProcAddress(hw, "WsWriteEndElement");
    HRESULT (WINAPI *pRStart)(void *, void *) = (void *)GetProcAddress(hw, "WsReadStartElement");
    HRESULT (WINAPI *pRTo)(void *, void *, void *, BOOL *, void *) = (void *)GetProcAddress(hw, "WsReadToStartElement");
    CHECK(pCrW && pSetOut && pWType && pGetWP && pCrR && pSetIn && pRType && pCrH, "webservices exports");
    if (!pCrW || !pSetOut || !pWType || !pGetWP || !pCrR || !pSetIn || !pRType || !pCrH) return;

    void *w = NULL, *r = NULL, *h = NULL;
    pCrW(NULL, 0, &w, NULL);
    pCrR(NULL, 0, &r, NULL);
    pCrH(65536, 0, NULL, 0, &h, NULL);
    if (w && r && h) {
        struct WS_XML_WRITER_TEXT_ENCODING_ wenc = { 1, 1 };
        struct WS_XML_WRITER_BUFFER_OUTPUT_ wout = { 1 };
        struct WS_XML_STRING_ ns = { 0, NULL, NULL, 0 };
        struct WS_XML_STRING_ s_f = { 1, (BYTE *)"f", NULL, 0 };
        struct WS_XML_STRING_ s_d = { 1, (BYTE *)"d", NULL, 0 };
        struct WS_XML_STRING_ s_r = { 1, (BYTE *)"r", NULL, 0 };

        /* Write float 1.5f and double 2.25 */
        pSetOut(w, &wenc, &wout, NULL, 0, NULL);
        pWStart(w, NULL, &s_r, &ns, NULL);
        float fv = 1.5f;
        double dv = 2.25;
        pWStart(w, NULL, &s_f, &ns, NULL);
        HRESULT hr1 = pWType(w, 1 /* WS_ELEMENT_TYPE_MAPPING */, 9, NULL, 1, &fv, sizeof(fv), NULL);
        pWEnd(w, NULL);
        pWStart(w, NULL, &s_d, &ns, NULL);
        HRESULT hr2 = pWType(w, 1 /* WS_ELEMENT_TYPE_MAPPING */, 10, NULL, 1, &dv, sizeof(dv), NULL);
        pWEnd(w, NULL);
        pWEnd(w, NULL);

        struct WS_BYTES_ bytes = { 0, NULL };
        pGetWP(w, 9 /* WS_XML_WRITER_PROPERTY_BYTES */, &bytes, sizeof(bytes), NULL);
        char xml[256] = {0};
        if (bytes.bytes && bytes.length < sizeof(xml)) {
            memcpy(xml, bytes.bytes, bytes.length);
            xml[bytes.length] = 0;
        }
        CHECK(hr1 == S_OK && hr2 == S_OK && strstr(xml, "<f>1.5</f>") != NULL && strstr(xml, "<d>2.25</d>") != NULL,
              "H21-S4-32 WsWriteType float/double hr1=0x%08lx hr2=0x%08lx xml='%s'",
              (unsigned long)hr1, (unsigned long)hr2, xml);

        /* Read back float 1.5f and double 2.25 from canonical dot-decimal XML */
        static const char in_xml[] = "<r><f>1.5</f><d>2.25</d></r>";
        struct WS_XML_READER_TEXT_ENCODING_ renc = { 1, 1 };
        struct WS_XML_READER_BUFFER_INPUT_ rin = { 1, (void *)in_xml, (ULONG)(sizeof(in_xml) - 1) };
        pSetIn(r, &renc, &rin, NULL, 0, NULL);
        BOOL found = FALSE;
        pRTo(r, &s_r, &ns, &found, NULL);
        pRStart(r, NULL);
        float rf = 0.0f; double rd = 0.0;
        pRTo(r, &s_f, &ns, &found, NULL);
        HRESULT rr1 = pRType(r, 1, 9, NULL, 1, h, &rf, sizeof(rf), NULL);
        pRTo(r, &s_d, &ns, &found, NULL);
        HRESULT rr2 = pRType(r, 1, 10, NULL, 1, h, &rd, sizeof(rd), NULL);
        CHECK(rr1 == S_OK && fabsf(rf - 1.5f) < 1e-6f, "H21-S4-32 WsReadType float rr1=0x%08lx rf=%g", (unsigned long)rr1, (double)rf);
        CHECK(rr2 == S_OK && fabs(rd - 2.25) < 1e-9, "H21-S4-32 WsReadType double rr2=0x%08lx rd=%g", (unsigned long)rr2, rd);
    }
    if (w) pFrW(w);
    if (r) pFrR(r);
    if (h) pFrH(h);
}

/* ---- H21-S4-33: mshtml_style C-locale CSS parse/format ---- */
static const GUID kCLSID_HTMLDoc = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };

static void test_h21_s4_33_mshtml_style_locale(void)
{
    IHTMLDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDoc, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance(HTMLDocument) hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    BSTR tag = SysAllocString(L"div");
    IHTMLElement *el = NULL;
    hr = IHTMLDocument2_createElement(doc, tag, &el);
    SysFreeString(tag);
    CHECK(hr == S_OK && el != NULL, "createElement(div) hr=0x%08lx", (unsigned long)hr);
    if (el) {
        IHTMLStyle *st = NULL;
        hr = IHTMLElement_get_style(el, &st);
        CHECK(hr == S_OK && st != NULL, "get_style hr=0x%08lx", (unsigned long)hr);
        if (st) {
            BSTR css = SysAllocString(L"width: 1.5px; opacity: 0.5");
            hr = IHTMLStyle_put_cssText(st, css);
            SysFreeString(css);
            VARIANT vw; VariantInit(&vw);
            IHTMLStyle_get_width(st, &vw);
            BSTR out_css = NULL;
            IHTMLStyle_get_cssText(st, &out_css);
            CHECK(hr == S_OK && V_VT(&vw) == VT_BSTR && V_BSTR(&vw) && wcscmp(V_BSTR(&vw), L"1.5px") == 0,
                  "H21-S4-33 CSS width hr=0x%08lx vt=%u got='%ls'", (unsigned long)hr, V_VT(&vw),
                  (V_VT(&vw) == VT_BSTR && V_BSTR(&vw)) ? V_BSTR(&vw) : L"(null)");
            CHECK(out_css && wcsstr(out_css, L"0.5") != NULL && wcschr(out_css, L',') == NULL,
                  "H21-S4-33 CSS cssText='%ls'", out_css ? out_css : L"(null)");
            VariantClear(&vw);
            if (out_css) SysFreeString(out_css);
            IHTMLStyle_Release(st);
        }
        IHTMLElement_Release(el);
    }
    IHTMLDocument2_Release(doc);
}

/* ---- H21-S4-34: jsproxy Val::to_string() C-locale ---- */
static void test_h21_s4_34_jsproxy_locale(void)
{
    HMODULE hj = LoadLibraryA("jsproxy.dll");
    CHECK(hj != NULL, "LoadLibrary(jsproxy.dll)");
    if (!hj) return;
    BOOL (WINAPI *fnInit)(DWORD, LPSTR, LPSTR, void *, DWORD_PTR) = (void *)GetProcAddress(hj, "InternetInitializeAutoProxyDllEx");
    BOOL (WINAPI *fnGet)(LPCSTR, DWORD, LPCSTR, DWORD, LPSTR *, LPDWORD) = (void *)GetProcAddress(hj, "InternetGetProxyInfoEx");
    BOOL (WINAPI *fnDeinit)(LPSTR, DWORD) = (void *)GetProcAddress(hj, "InternetDeInitializeAutoProxyDllEx");
    if (!fnInit || !fnGet || !fnDeinit) { CHECK(0, "jsproxy exports"); return; }

    char tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    GetTempFileNameA(tmpdir, "p21", 0, path);
    const char *pac =
        "function FindProxyForURL(url, host) {\n"
        "  var x = 1.5 + 0.25;\n"
        "  return \"PROXY \" + x + \":80\";\n"
        "}\n";
    HANDLE hf = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0;
    CHECK(hf != INVALID_HANDLE_VALUE && WriteFile(hf, pac, (DWORD)strlen(pac), &wr, NULL), "write pac");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    CHECK(fnInit(0, path, NULL, NULL, 0), "jsproxy init");
    LPSTR out = NULL; DWORD out_len = 0;
    BOOL ok = fnGet("http://example.com/", 19, "example.com", 11, &out, &out_len);
    CHECK(ok && out && strcmp(out, "PROXY 1.75:80") == 0,
          "H21-S4-34 jsproxy Val::to_string ok=%d out='%s'", (int)ok, out ? out : "(null)");
    if (out) GlobalFree(out);
    fnDeinit(NULL, 0);
    DeleteFileA(path);
}

/* ---- H21-S4-35: WMI C-locale float GetObjectText + WQL ---- */
static const GUID kCLSID_WbemLoc = {0x4590f811, 0x1d3a, 0x11d0, {0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24}};
static const GUID kIID_IWbemLoc  = {0xdc12a687, 0x737f, 0x11cf, {0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24}};

static void test_h21_s4_35_wmi_locale(void)
{
    IWbemLocator *loc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_WbemLoc, NULL, CLSCTX_INPROC_SERVER, &kIID_IWbemLoc, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreateInstance(WbemLocator) hr=0x%08lx", (unsigned long)hr);
    if (!loc) return;

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    IWbemServices *svc = NULL;
    hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(hr == S_OK && svc != NULL, "WMI ConnectServer hr=0x%08lx", (unsigned long)hr);
    if (svc) {
        /* Spawn a class/object with CIM_REAL64 = 1.5 and check GetObjectText has "1.5" not "1,5" */
        BSTR cls_name = SysAllocString(L"Win32_OperatingSystem");
        IWbemClassObject *obj = NULL;
        hr = IWbemServices_GetObject(svc, cls_name, 0, NULL, &obj, NULL);
        SysFreeString(cls_name);
        if (hr == S_OK && obj) {
            IWbemClassObject *inst = NULL;
            hr = IWbemClassObject_SpawnInstance(obj, 0, &inst);
            if (hr == S_OK && inst) {
                VARIANT v; VariantInit(&v);
                V_VT(&v) = VT_R8; V_R8(&v) = 1.5;
                hr = IWbemClassObject_Put(inst, L"TestReal", 0, &v, CIM_REAL64);
                BSTR txt = NULL;
                HRESULT hrt = IWbemClassObject_GetObjectText(inst, 0, &txt);
                CHECK(hr == S_OK && hrt == S_OK && txt && wcsstr(txt, L"TestReal = 1.5;") != NULL,
                      "H21-S4-35 WMI GetObjectText hr=0x%08lx hrt=0x%08lx txt='%ls'",
                      (unsigned long)hr, (unsigned long)hrt, txt ? txt : L"(null)");
                if (txt) SysFreeString(txt);
                IWbemClassObject_Release(inst);
            }
            IWbemClassObject_Release(obj);
        }
        IWbemServices_Release(svc);
    }
    IWbemLocator_Release(loc);
}

/* ---- H21-S4-36: oleaut32_ext / oleaut32_num / oleaut32_var C-locale ---- */
static void test_h21_s4_36_oleaut_locale(void)
{
    /* 1. oleaut32_num.cpp: VarDecFromR4(1.5f) & VarDecFromR8(2.25) */
    DECIMAL d4 = {0}, d8 = {0};
    double r4_back = 0.0, r8_back = 0.0;
    HRESULT hr1 = VarDecFromR4(1.5f, &d4);
    HRESULT hr2 = VarR8FromDec(&d4, &r4_back);
    CHECK(hr1 == S_OK && hr2 == S_OK && fabs(r4_back - 1.5) < 1e-6,
          "H21-S4-36 VarDecFromR4(1.5f) hr1=0x%08lx hr2=0x%08lx back=%g", (unsigned long)hr1, (unsigned long)hr2, r4_back);

    hr1 = VarDecFromR8(2.25, &d8);
    hr2 = VarR8FromDec(&d8, &r8_back);
    CHECK(hr1 == S_OK && hr2 == S_OK && fabs(r8_back - 2.25) < 1e-9,
          "H21-S4-36 VarDecFromR8(2.25) hr1=0x%08lx hr2=0x%08lx back=%g", (unsigned long)hr1, (unsigned long)hr2, r8_back);

    /* 2. oleaut32_ext.cpp: VarFormatNumber with LCID en-US */
    VARIANT v; VariantInit(&v);
    V_VT(&v) = VT_R8; V_R8(&v) = 12.5;
    BSTR fmt = NULL;
    HRESULT hrf = VarFormatNumber(&v, 2, -2, -2, 0, 0, &fmt);
    CHECK(hrf == S_OK && fmt && wcscmp(fmt, L"12.50") == 0,
          "H21-S4-36 VarFormatNumber(12.5, 2) hr=0x%08lx got='%ls'", (unsigned long)hrf, fmt ? fmt : L"(null)");
    if (fmt) SysFreeString(fmt);

    /* 3. oleaut32_var.cpp: VarR8FromStr("3.25", en-US) */
    double parsed = 0.0;
    HRESULT hrp = VarR8FromStr(L"3.25", 0x0409, 0, &parsed);
    CHECK(hrp == S_OK && fabs(parsed - 3.25) < 1e-9,
          "H21-S4-36 VarR8FromStr(3.25) hr=0x%08lx got=%g", (unsigned long)hrp, parsed);
}

/* ---- H21-S4-23 & H21-S4-24: xmllite & wmiutils sanity ---- */
static const GUID kIID_IXmlWriterLite = {0x862494C6, 0x1310, 0x4AAD, {0xB3,0xCD,0x2D,0xBE,0xEB,0xF6,0x70,0xD3}};
static const GUID kCLSID_WbemDefPath  = {0xcf4cc405, 0xe2c5, 0x4ddd, {0xb3,0xce,0x5e,0x75,0x82,0xd8,0xc9,0xfa}};
static const GUID kIID_IWbemPath      = {0x3BC15AF2, 0x736C, 0x477e, {0x9E,0x51,0x23,0x8A,0xF8,0x66,0x7D,0xCC}};

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetOutput)(void *, IUnknown *);
    HRESULT (WINAPI *GetProperty)(void *, UINT, LONG_PTR *);
    HRESULT (WINAPI *SetProperty)(void *, UINT, LONG_PTR);
    HRESULT (WINAPI *WriteAttributes)(void *, void *, BOOL);
    HRESULT (WINAPI *WriteAttributeString)(void *, const WCHAR *, UINT, const WCHAR *, UINT);
    HRESULT (WINAPI *WriteCData)(void *, const WCHAR *);
    HRESULT (WINAPI *WriteCharEntity)(void *, WCHAR);
    HRESULT (WINAPI *WriteChars)(void *, const WCHAR *, UINT);
    HRESULT (WINAPI *WriteComment)(void *, const WCHAR *);
    HRESULT (WINAPI *WriteDocType)(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *WriteElementString)(void *, const WCHAR *, UINT, const WCHAR *);
    HRESULT (WINAPI *WriteEndDocument)(void *);
    HRESULT (WINAPI *WriteEndElement)(void *, const WCHAR *, UINT);
    HRESULT (WINAPI *WriteEntityRef)(void *, const WCHAR *);
    HRESULT (WINAPI *WriteFullEndElement)(void *, const WCHAR *, UINT);
    HRESULT (WINAPI *WriteName)(void *, const WCHAR *);
    HRESULT (WINAPI *WriteNmToken)(void *, const WCHAR *);
    HRESULT (WINAPI *WriteNode)(void *, void *, BOOL);
    HRESULT (WINAPI *WriteNodeShallow)(void *, void *, BOOL);
    HRESULT (WINAPI *WriteProcessingInstruction)(void *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *WriteRaw)(void *, const WCHAR *);
    HRESULT (WINAPI *WriteRawChars)(void *, const WCHAR *, UINT);
    HRESULT (WINAPI *WriteStartDocument)(void *, UINT);
    HRESULT (WINAPI *WriteStartElement)(void *, const WCHAR *, UINT);
} MyIXmlWriterLiteVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetText)(void *, ULONG, LPCWSTR);
} MyIWbemPathVtbl;

static void test_h21_s4_23_24_xmllite_wmiutils(void)
{
    HMODULE hx = LoadLibraryA("xmllite.dll");
    if (hx) {
        HRESULT (WINAPI *fnCreate)(REFIID, void **, IMalloc *) = (void *)GetProcAddress(hx, "CreateXmlWriter");
        void *wl = NULL;
        if (fnCreate && fnCreate(&kIID_IXmlWriterLite, &wl, NULL) == S_OK && wl) {
            IStream *stm = NULL;
            CreateStreamOnHGlobal(NULL, TRUE, &stm);
            MyIXmlWriterLiteVtbl *vt = *(MyIXmlWriterLiteVtbl **)wl;
            vt->SetOutput(wl, (IUnknown *)stm);
            CHECK(vt->WriteStartElement(wl, L"root", 4) == S_OK, "H21-S4-23 IXmlWriterLite WriteStartElement valid");
            CHECK(vt->WriteStartElement(wl, (const WCHAR *)g_noacc, 4) == E_INVALIDARG, "H21-S4-23 IXmlWriterLite bad ptr");
            CHECK(vt->WriteEndElement(wl, L"root", 4) == S_OK, "H21-S4-23 IXmlWriterLite WriteEndElement valid");
            vt->Release(wl);
            if (stm) IStream_Release(stm);
        }
    }
    void *wp = NULL;
    if (CoCreateInstance(&kCLSID_WbemDefPath, NULL, CLSCTX_INPROC_SERVER, &kIID_IWbemPath, &wp) == S_OK && wp) {
        MyIWbemPathVtbl *vt = *(MyIWbemPathVtbl **)wp;
        CHECK(vt->SetText(wp, 2 /* WBEMPATH_CREATE_ACCEPT_ALL */, L"\\\\.\\ROOT\\CIMV2:Win32_Process.Handle=\"1\"") == S_OK,
              "H21-S4-24 IWbemPath SetText valid");
        CHECK(FAILED(vt->SetText(wp, 2, (const WCHAR *)g_noacc)), "H21-S4-24 IWbemPath SetText bad ptr");
        vt->Release(wp);
    }
}

/* ---- H21-S4-26 & H21-S4-27: ClearCustData & OleGetClipboard probes ---- */
static void test_h21_s4_26_27_probes(void)
{
    /* H21-S4-26: ClearCustData */
    ClearCustData(NULL);
    ClearCustData((CUSTDATA *)g_noacc);
    ClearCustData((CUSTDATA *)g_ro);

    CUSTDATA bad_cd;
    bad_cd.cCustData = 4;
    bad_cd.prgCustData = (CUSTDATAITEM *)g_noacc;
    ClearCustData(&bad_cd);
    CHECK(bad_cd.cCustData == 0 && bad_cd.prgCustData == NULL, "H21-S4-26 ClearCustData bad prgCustData zeroed");

    CUSTDATA good_cd;
    good_cd.cCustData = 1;
    good_cd.prgCustData = (CUSTDATAITEM *)CoTaskMemAlloc(sizeof(CUSTDATAITEM));
    CHECK(good_cd.prgCustData != NULL, "CoTaskMemAlloc CUSTDATAITEM");
    if (good_cd.prgCustData) {
        memset(good_cd.prgCustData, 0, sizeof(CUSTDATAITEM));
        V_VT(&good_cd.prgCustData[0].varValue) = VT_BSTR;
        V_BSTR(&good_cd.prgCustData[0].varValue) = SysAllocString(L"cust");
        ClearCustData(&good_cd);
        CHECK(good_cd.cCustData == 0 && good_cd.prgCustData == NULL, "H21-S4-26 ClearCustData valid freed");
    }

    /* H21-S4-27: OleGetClipboard */
    CHECK(OleGetClipboard(NULL) == E_INVALIDARG, "H21-S4-27 OleGetClipboard(NULL) == E_INVALIDARG");
    HRESULT hr_na = OleGetClipboard((IDataObject **)g_noacc);
    HRESULT hr_ro = OleGetClipboard((IDataObject **)g_ro);
    CHECK(FAILED(hr_na), "H21-S4-27 OleGetClipboard(NOACCESS) hr=0x%08lx", (unsigned long)hr_na);
    CHECK(FAILED(hr_ro), "H21-S4-27 OleGetClipboard(READONLY) hr=0x%08lx", (unsigned long)hr_ro);
    IDataObject *clip = NULL;
    HRESULT hr_ok = OleGetClipboard(&clip);
    CHECK(hr_ok == S_OK && clip != NULL, "H21-S4-27 OleGetClipboard valid hr=0x%08lx", (unsigned long)hr_ok);
    if (clip) IDataObject_Release(clip);
}

int main(void)
{
    OleInitialize(NULL);
    g_noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(g_noacc && g_ro, "VirtualAlloc guard pages");
    if (!g_noacc || !g_ro) return 1;

    test_h21_s4_28_ref_errors();
    test_h21_s4_30_winrt_caps();
    test_h21_s4_25_oledb_locale();
    test_h21_s4_32_webservices_locale();
    test_h21_s4_33_mshtml_style_locale();
    test_h21_s4_34_jsproxy_locale();
    test_h21_s4_35_wmi_locale();
    test_h21_s4_36_oleaut_locale();
    test_h21_s4_23_24_xmllite_wmiutils();
    test_h21_s4_26_27_probes();

    OleUninitialize();
    printf("test_h21_s4_p2_locale_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H21_S4_P2_LOCALE_1440 OK\n");
    return g_fail ? 1 : 0;
}
