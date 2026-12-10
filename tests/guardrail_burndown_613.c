/* Regression tests for Topic 613 guardrail burndown Wave 2:
 *  1. NULL-GUID WINAPI export guards (ddraw, ole32 marshal, windowscodecs).
 *  2. Locale-independent UTF-16 case folding (WICMapShortNameToGuid).
 *  3. webservices.dll WS_WSZ_TYPE in WS_REPEATING_ELEMENT_FIELD_MAPPING and
 *     WS_UNION_TYPE struct write/read round-trips.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <ole2.h>
#include <webservices.h>
#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef HRESULT (WINAPI *pfn_DirectDrawCreateEx)(GUID *, void **, const GUID *, void *);
typedef HRESULT (WINAPI *pfn_DllGetClassObject)(const GUID *, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_CoGetMarshalSizeMax)(ULONG *, const GUID *, IUnknown *, DWORD, void *, DWORD);
typedef HRESULT (WINAPI *pfn_CoMarshalInterface)(IStream *, const GUID *, IUnknown *, DWORD, void *, DWORD);
typedef HRESULT (WINAPI *pfn_CoUnmarshalInterface)(IStream *, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_CoGetStandardMarshal)(const GUID *, IUnknown *, DWORD, void *, DWORD, IMarshal **);
typedef HRESULT (WINAPI *pfn_CoMarshalInterThread)(const GUID *, IUnknown *, IStream **);
typedef HRESULT (WINAPI *pfn_CoGetIfaceRelStream)(IStream *, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_CoRegisterPSClsid)(const GUID *, const GUID *);
typedef HRESULT (WINAPI *pfn_CoGetPSClsid)(const GUID *, GUID *);

typedef HRESULT (WINAPI *pfn_WICConvertBitmapSource)(const GUID *, IUnknown *, IUnknown **);
typedef HRESULT (WINAPI *pfn_WICCreateBitmapFromSection)(UINT, UINT, const GUID *, HANDLE, UINT, UINT, IUnknown **);
typedef HRESULT (WINAPI *pfn_WICMapGuidToShortName)(const GUID *, UINT, WCHAR *, UINT *);
typedef HRESULT (WINAPI *pfn_WICMapShortNameToGuid)(const WCHAR *, GUID *);
typedef HRESULT (WINAPI *pfn_WICMapSchemaToName)(const GUID *, const WCHAR *, UINT, WCHAR *, UINT *);
typedef HRESULT (WINAPI *pfn_WICGetMetadataContentSize)(const GUID *, IUnknown *, ULARGE_INTEGER *);
typedef HRESULT (WINAPI *pfn_WICMatchMetadataContent)(const GUID *, const GUID *, IStream *, GUID *);
typedef HRESULT (WINAPI *pfn_WICSerializeMetadataContent)(const GUID *, IUnknown *, DWORD, IStream *);

/* ---- 1. NULL-GUID guards on ddraw, ole32 marshal, and windowscodecs ---- */
static void test_null_guid_exports(void)
{
    static const GUID kClsidDD7 = { 0x3c305196, 0x50db, 0x11d3, { 0x9c, 0xfe, 0x00, 0xc0, 0x4f, 0xd9, 0x30, 0xc5 } };
    static const GUID kIidUnk   = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    static const GUID kIidCF    = { 0x00000001, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    void *sentinel = (void *)(uintptr_t)0xDEADBEEF;

    /* 1a. ddraw.dll */
    HMODULE hdd = LoadLibraryA("ddraw.dll");
    CHECK(hdd != NULL, "LoadLibrary(ddraw.dll) failed");
    if (hdd) {
        pfn_DirectDrawCreateEx pDDEx = (pfn_DirectDrawCreateEx)(void *)GetProcAddress(hdd, "DirectDrawCreateEx");
        pfn_DllGetClassObject pGCO = (pfn_DllGetClassObject)(void *)GetProcAddress(hdd, "DllGetClassObject");
        CHECK(pDDEx && pGCO, "ddraw exports missing");
        if (pDDEx) {
            void *out = sentinel;
            HRESULT hr = pDDEx(NULL, &out, NULL, NULL);
            CHECK(hr == (HRESULT)0x80070057 && out == NULL,
                  "DirectDrawCreateEx(NULL iid) hr=0x%08lx out=%p", (unsigned long)hr, out);
        }
        if (pGCO) {
            void *out = sentinel;
            HRESULT hr = pGCO(NULL, &kIidCF, &out);
            CHECK(hr == E_INVALIDARG && out == NULL,
                  "ddraw DllGetClassObject(NULL clsid) hr=0x%08lx out=%p", (unsigned long)hr, out);
            out = sentinel;
            hr = pGCO(&kClsidDD7, NULL, &out);
            CHECK(hr == E_INVALIDARG && out == NULL,
                  "ddraw DllGetClassObject(NULL iid) hr=0x%08lx out=%p", (unsigned long)hr, out);
        }
        FreeLibrary(hdd);
    }

    /* 1b. ole32.dll marshal exports */
    HRESULT cohr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(cohr), "CoInitializeEx failed hr=0x%08lx", (unsigned long)cohr);
    HMODULE hole = GetModuleHandleA("ole32.dll");
    if (!hole) hole = LoadLibraryA("ole32.dll");
    CHECK(hole != NULL, "ole32.dll handle missing");
    if (hole) {
        IStream *st = NULL;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &st) == S_OK && st != NULL, "CreateStreamOnHGlobal failed");

        pfn_CoGetMarshalSizeMax pSize = (pfn_CoGetMarshalSizeMax)(void *)GetProcAddress(hole, "CoGetMarshalSizeMax");
        pfn_CoMarshalInterface pMar = (pfn_CoMarshalInterface)(void *)GetProcAddress(hole, "CoMarshalInterface");
        pfn_CoUnmarshalInterface pUnm = (pfn_CoUnmarshalInterface)(void *)GetProcAddress(hole, "CoUnmarshalInterface");
        pfn_CoGetStandardMarshal pStd = (pfn_CoGetStandardMarshal)(void *)GetProcAddress(hole, "CoGetStandardMarshal");
        pfn_CoMarshalInterThread pInter = (pfn_CoMarshalInterThread)(void *)GetProcAddress(hole, "CoMarshalInterThreadInterfaceInStream");
        pfn_CoGetIfaceRelStream pRel = (pfn_CoGetIfaceRelStream)(void *)GetProcAddress(hole, "CoGetInterfaceAndReleaseStream");
        pfn_CoRegisterPSClsid pRegPS = (pfn_CoRegisterPSClsid)(void *)GetProcAddress(hole, "CoRegisterPSClsid");
        pfn_CoGetPSClsid pGetPS = (pfn_CoGetPSClsid)(void *)GetProcAddress(hole, "CoGetPSClsid");

        if (pSize && st) {
            ULONG sz = 0x1234;
            HRESULT hr = pSize(&sz, NULL, (IUnknown *)st, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
            CHECK(hr == E_INVALIDARG && sz == 0, "CoGetMarshalSizeMax(NULL iid) hr=0x%08lx sz=%lu", (unsigned long)hr, (unsigned long)sz);
        }
        if (pMar && st) {
            HRESULT hr = pMar(st, NULL, (IUnknown *)st, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
            CHECK(hr == E_INVALIDARG, "CoMarshalInterface(NULL iid) hr=0x%08lx", (unsigned long)hr);
        }
        if (pUnm && st) {
            void *out = sentinel;
            HRESULT hr = pUnm(st, NULL, &out);
            CHECK(hr == E_INVALIDARG && out == NULL, "CoUnmarshalInterface(NULL iid) hr=0x%08lx out=%p", (unsigned long)hr, out);
        }
        if (pStd && st) {
            IMarshal *m = (IMarshal *)sentinel;
            HRESULT hr = pStd(NULL, (IUnknown *)st, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &m);
            CHECK(hr == E_INVALIDARG && m == NULL, "CoGetStandardMarshal(NULL iid) hr=0x%08lx m=%p", (unsigned long)hr, (void *)m);
        }
        if (pInter && st) {
            IStream *out = (IStream *)sentinel;
            HRESULT hr = pInter(NULL, (IUnknown *)st, &out);
            CHECK(hr == E_INVALIDARG && out == NULL, "CoMarshalInterThread(NULL iid) hr=0x%08lx out=%p", (unsigned long)hr, (void *)out);
        }
        if (pRel && st) {
            IStream_AddRef(st);
            void *out = sentinel;
            HRESULT hr = pRel(st, NULL, &out);
            CHECK(hr == E_INVALIDARG && out == NULL, "CoGetInterfaceAndReleaseStream(NULL iid) hr=0x%08lx out=%p", (unsigned long)hr, out);
            out = sentinel;
            hr = pRel(NULL, &kIidUnk, &out);
            CHECK(hr == E_INVALIDARG && out == NULL, "CoGetInterfaceAndReleaseStream(NULL st) hr=0x%08lx out=%p", (unsigned long)hr, out);
        }
        if (pRegPS) {
            CHECK(pRegPS(NULL, &kIidUnk) == E_INVALIDARG, "CoRegisterPSClsid(NULL iid)");
            CHECK(pRegPS(&kIidUnk, NULL) == E_INVALIDARG, "CoRegisterPSClsid(NULL clsid)");
        }
        if (pGetPS) {
            GUID g;
            memset(&g, 0xCC, sizeof g);
            CHECK(pGetPS(NULL, &g) == E_INVALIDARG, "CoGetPSClsid(NULL iid)");
        }
        if (st) IStream_Release(st);
    }
    if (SUCCEEDED(cohr)) CoUninitialize();

    /* 1c. windowscodecs.dll NULL-GUID + mixed-case short-name lookup */
    HMODULE hwic = LoadLibraryA("windowscodecs.dll");
    CHECK(hwic != NULL, "LoadLibrary(windowscodecs.dll) failed");
    if (hwic) {
        pfn_WICConvertBitmapSource pConv = (pfn_WICConvertBitmapSource)(void *)GetProcAddress(hwic, "WICConvertBitmapSource");
        pfn_WICCreateBitmapFromSection pSec = (pfn_WICCreateBitmapFromSection)(void *)GetProcAddress(hwic, "WICCreateBitmapFromSection");
        pfn_WICMapGuidToShortName pG2S = (pfn_WICMapGuidToShortName)(void *)GetProcAddress(hwic, "WICMapGuidToShortName");
        pfn_WICMapShortNameToGuid pS2G = (pfn_WICMapShortNameToGuid)(void *)GetProcAddress(hwic, "WICMapShortNameToGuid");
        pfn_WICMapSchemaToName pS2N = (pfn_WICMapSchemaToName)(void *)GetProcAddress(hwic, "WICMapSchemaToName");
        pfn_WICGetMetadataContentSize pMetaSz = (pfn_WICGetMetadataContentSize)(void *)GetProcAddress(hwic, "WICGetMetadataContentSize");
        pfn_WICMatchMetadataContent pMetaMatch = (pfn_WICMatchMetadataContent)(void *)GetProcAddress(hwic, "WICMatchMetadataContent");
        pfn_WICSerializeMetadataContent pMetaSer = (pfn_WICSerializeMetadataContent)(void *)GetProcAddress(hwic, "WICSerializeMetadataContent");
        pfn_DllGetClassObject pWicGCO = (pfn_DllGetClassObject)(void *)GetProcAddress(hwic, "DllGetClassObject");

        if (pConv) {
            IUnknown *out = (IUnknown *)sentinel;
            CHECK(FAILED(pConv(NULL, NULL, &out)), "WICConvertBitmapSource(NULL dst)");
        }
        if (pSec) {
            IUnknown *out = (IUnknown *)sentinel;
            CHECK(FAILED(pSec(4, 4, NULL, NULL, 16, 0, &out)), "WICCreateBitmapFromSection(NULL fmt)");
        }
        if (pG2S) {
            UINT act = 0;
            CHECK(FAILED(pG2S(NULL, 0, NULL, &act)), "WICMapGuidToShortName(NULL guid)");
        }
        if (pS2N) {
            UINT act = 0;
            CHECK(FAILED(pS2N(NULL, L"http://ns.adobe.com/xap/1.0/", 0, NULL, &act)), "WICMapSchemaToName(NULL fmt)");
        }
        if (pMetaSz) {
            ULARGE_INTEGER sz;
            CHECK(FAILED(pMetaSz(NULL, NULL, &sz)), "WICGetMetadataContentSize(NULL fmt)");
        }
        if (pMetaMatch) {
            GUID g;
            CHECK(FAILED(pMetaMatch(NULL, NULL, NULL, &g)), "WICMatchMetadataContent(NULL fmt)");
        }
        if (pMetaSer) {
            CHECK(FAILED(pMetaSer(NULL, NULL, 0, NULL)), "WICSerializeMetadataContent(NULL fmt)");
        }
        if (pWicGCO) {
            void *out = sentinel;
            CHECK(pWicGCO(NULL, &kIidCF, &out) == E_INVALIDARG && out == NULL, "wic DllGetClassObject(NULL clsid)");
        }
        if (pS2G) {
            GUID g1, g2;
            memset(&g1, 0, sizeof g1);
            memset(&g2, 0xFF, sizeof g2);
            HRESULT hr1 = pS2G(L"ifd", &g1);
            HRESULT hr2 = pS2G(L"IfD", &g2);
            CHECK(hr1 == S_OK && hr2 == S_OK && memcmp(&g1, &g2, sizeof g1) == 0,
                  "WICMapShortNameToGuid case-folding mismatch hr1=0x%08lx hr2=0x%08lx", (unsigned long)hr1, (unsigned long)hr2);
        }
        FreeLibrary(hwic);
    }
}

/* ---- 2. webservices.dll WS_WSZ_TYPE in repeating elements and unions ---- */
typedef HRESULT (WINAPI *pfn_WsCreateHeap)(SIZE_T, SIZE_T, const WS_HEAP_PROPERTY *, ULONG, WS_HEAP **, WS_ERROR *);
typedef void    (WINAPI *pfn_WsFreeHeap)(WS_HEAP *);
typedef HRESULT (WINAPI *pfn_WsCreateWriter)(const WS_XML_WRITER_PROPERTY *, ULONG, WS_XML_WRITER **, WS_ERROR *);
typedef void    (WINAPI *pfn_WsFreeWriter)(WS_XML_WRITER *);
typedef HRESULT (WINAPI *pfn_WsCreateReader)(const WS_XML_READER_PROPERTY *, ULONG, WS_XML_READER **, WS_ERROR *);
typedef void    (WINAPI *pfn_WsFreeReader)(WS_XML_READER *);
typedef HRESULT (WINAPI *pfn_WsCreateXmlBuffer)(WS_HEAP *, const WS_XML_BUFFER_PROPERTY *, ULONG, WS_XML_BUFFER **, WS_ERROR *);
typedef HRESULT (WINAPI *pfn_WsSetOutputToBuffer)(WS_XML_WRITER *, WS_XML_BUFFER *, const WS_XML_WRITER_PROPERTY *, ULONG, WS_ERROR *);
typedef HRESULT (WINAPI *pfn_WsSetInputToBuffer)(WS_XML_READER *, WS_XML_BUFFER *, const WS_XML_READER_PROPERTY *, ULONG, WS_ERROR *);
typedef HRESULT (WINAPI *pfn_WsWriteElement)(WS_XML_WRITER *, const WS_ELEMENT_DESCRIPTION *, WS_WRITE_OPTION, const void *, ULONG, WS_ERROR *);
typedef HRESULT (WINAPI *pfn_WsReadElement)(WS_XML_READER *, const WS_ELEMENT_DESCRIPTION *, WS_READ_OPTION, WS_HEAP *, void *, ULONG, WS_ERROR *);

typedef struct TagList {
    ULONG count;
    WCHAR **tags;
} TagList;

enum ChoiceTag {
    CHOICE_NONE = 0,
    CHOICE_NUM  = 1,
    CHOICE_TEXT = 2,
};

typedef struct ChoiceBox {
    int kind;
    union {
        int num;
        WCHAR *text;
    } u;
} ChoiceBox;

static WS_XML_STRING make_xml_str(const char *s)
{
    WS_XML_STRING r;
    r.length = (ULONG)strlen(s);
    r.bytes = (BYTE *)s;
    r.dictionary = NULL;
    r.id = 0;
    return r;
}

static void test_webservices_wsz_repeating_and_union(void)
{
    HMODULE hws = LoadLibraryA("webservices.dll");
    CHECK(hws != NULL, "LoadLibrary(webservices.dll) failed");
    if (!hws) return;

    pfn_WsCreateHeap pCreateHeap = (pfn_WsCreateHeap)(void *)GetProcAddress(hws, "WsCreateHeap");
    pfn_WsFreeHeap pFreeHeap = (pfn_WsFreeHeap)(void *)GetProcAddress(hws, "WsFreeHeap");
    pfn_WsCreateWriter pCreateWriter = (pfn_WsCreateWriter)(void *)GetProcAddress(hws, "WsCreateWriter");
    pfn_WsFreeWriter pFreeWriter = (pfn_WsFreeWriter)(void *)GetProcAddress(hws, "WsFreeWriter");
    pfn_WsCreateReader pCreateReader = (pfn_WsCreateReader)(void *)GetProcAddress(hws, "WsCreateReader");
    pfn_WsFreeReader pFreeReader = (pfn_WsFreeReader)(void *)GetProcAddress(hws, "WsFreeReader");
    pfn_WsCreateXmlBuffer pCreateBuf = (pfn_WsCreateXmlBuffer)(void *)GetProcAddress(hws, "WsCreateXmlBuffer");
    pfn_WsSetOutputToBuffer pSetOut = (pfn_WsSetOutputToBuffer)(void *)GetProcAddress(hws, "WsSetOutputToBuffer");
    pfn_WsSetInputToBuffer pSetIn = (pfn_WsSetInputToBuffer)(void *)GetProcAddress(hws, "WsSetInputToBuffer");
    pfn_WsWriteElement pWriteElem = (pfn_WsWriteElement)(void *)GetProcAddress(hws, "WsWriteElement");
    pfn_WsReadElement pReadElem = (pfn_WsReadElement)(void *)GetProcAddress(hws, "WsReadElement");
    CHECK(pCreateHeap && pFreeHeap && pCreateWriter && pFreeWriter && pCreateReader && pFreeReader &&
          pCreateBuf && pSetOut && pSetIn && pWriteElem && pReadElem, "webservices exports missing");
    if (!pCreateHeap || !pWriteElem || !pReadElem) { FreeLibrary(hws); return; }

    WS_HEAP *heap = NULL;
    WS_XML_WRITER *writer = NULL;
    WS_XML_READER *reader = NULL;
    CHECK(pCreateHeap(65536, 0, NULL, 0, &heap, NULL) == S_OK && heap, "WsCreateHeap");
    CHECK(pCreateWriter(NULL, 0, &writer, NULL) == S_OK && writer, "WsCreateWriter");
    CHECK(pCreateReader(NULL, 0, &reader, NULL) == S_OK && reader, "WsCreateReader");
    if (!heap || !writer || !reader) goto done;

    /* 2a. WS_WSZ_TYPE in WS_REPEATING_ELEMENT_FIELD_MAPPING */
    {
        WS_XML_STRING ns = make_xml_str("urn:titania:613");
        WS_XML_STRING rootLoc = make_xml_str("TagList");
        WS_XML_STRING wrapLoc = make_xml_str("Tags");
        WS_XML_STRING itemLoc = make_xml_str("Tag");
        WS_FIELD_DESCRIPTION fTags;
        memset(&fTags, 0, sizeof fTags);
        fTags.mapping = WS_REPEATING_ELEMENT_FIELD_MAPPING;
        fTags.localName = &wrapLoc;
        fTags.ns = &ns;
        fTags.type = WS_WSZ_TYPE;
        fTags.offset = offsetof(TagList, tags);
        fTags.countOffset = offsetof(TagList, count);
        fTags.itemLocalName = &itemLoc;
        fTags.itemNs = &ns;
        WS_FIELD_DESCRIPTION *fields[1] = { &fTags };
        WS_STRUCT_DESCRIPTION sd;
        memset(&sd, 0, sizeof sd);
        sd.size = sizeof(TagList);
        sd.alignment = sizeof(void *);
        sd.fields = fields;
        sd.fieldCount = 1;
        sd.typeLocalName = &rootLoc;
        sd.typeNs = &ns;
        WS_ELEMENT_DESCRIPTION ed = { &rootLoc, &ns, WS_STRUCT_TYPE, &sd };

        WS_XML_BUFFER *buf = NULL;
        CHECK(pCreateBuf(heap, NULL, 0, &buf, NULL) == S_OK, "WsCreateXmlBuffer (repeating)");
        CHECK(pSetOut(writer, buf, NULL, 0, NULL) == S_OK, "WsSetOutputToBuffer (repeating)");

        WCHAR s0[] = L"alpha", s1[] = L"beta", s2[] = L"gamma";
        WCHAR *arr[3] = { s0, s1, s2 };
        TagList in = { 3, arr };
        HRESULT hr = pWriteElem(writer, &ed, WS_WRITE_REQUIRED_VALUE, &in, sizeof in, NULL);
        CHECK(hr == S_OK, "WsWriteElement repeating WS_WSZ_TYPE failed hr=0x%08lx", (unsigned long)hr);

        CHECK(pSetIn(reader, buf, NULL, 0, NULL) == S_OK, "WsSetInputToBuffer (repeating)");
        TagList out;
        memset(&out, 0, sizeof out);
        hr = pReadElem(reader, &ed, WS_READ_REQUIRED_VALUE, heap, &out, sizeof out, NULL);
        CHECK(hr == S_OK && out.count == 3 && out.tags != NULL &&
              out.tags[0] && wcscmp(out.tags[0], L"alpha") == 0 &&
              out.tags[1] && wcscmp(out.tags[1], L"beta") == 0 &&
              out.tags[2] && wcscmp(out.tags[2], L"gamma") == 0,
              "repeating WS_WSZ_TYPE round-trip failed hr=0x%08lx count=%lu",
              (unsigned long)hr, (unsigned long)out.count);

        /* 2a-nil. WS_WSZ_TYPE repeating with WS_FIELD_NILLABLE_ITEM (NULL + non-NULL slots) */
        fTags.options = WS_FIELD_NILLABLE_ITEM;
        WS_XML_BUFFER *nbuf = NULL;
        CHECK(pCreateBuf(heap, NULL, 0, &nbuf, NULL) == S_OK, "WsCreateXmlBuffer (nillable repeating)");
        CHECK(pSetOut(writer, nbuf, NULL, 0, NULL) == S_OK, "WsSetOutputToBuffer (nillable repeating)");
        WCHAR *narr[3] = { s0, NULL, s2 };
        TagList nin = { 3, narr };
        hr = pWriteElem(writer, &ed, WS_WRITE_REQUIRED_VALUE, &nin, sizeof nin, NULL);
        CHECK(hr == S_OK, "WsWriteElement nillable repeating WS_WSZ_TYPE failed hr=0x%08lx", (unsigned long)hr);

        CHECK(pSetIn(reader, nbuf, NULL, 0, NULL) == S_OK, "WsSetInputToBuffer (nillable repeating)");
        TagList nout;
        memset(&nout, 0, sizeof nout);
        hr = pReadElem(reader, &ed, WS_READ_REQUIRED_VALUE, heap, &nout, sizeof nout, NULL);
        CHECK(hr == S_OK && nout.count == 3 && nout.tags != NULL &&
              nout.tags[0] && wcscmp(nout.tags[0], L"alpha") == 0 &&
              nout.tags[1] == NULL &&
              nout.tags[2] && wcscmp(nout.tags[2], L"gamma") == 0,
              "nillable repeating WS_WSZ_TYPE round-trip failed hr=0x%08lx count=%lu",
              (unsigned long)hr, (unsigned long)nout.count);
    }

    /* 2b. WS_WSZ_TYPE in WS_UNION_TYPE */
    {
        WS_XML_STRING ns = make_xml_str("urn:titania:613");
        WS_XML_STRING boxLoc = make_xml_str("ChoiceBox");
        WS_XML_STRING numLoc = make_xml_str("Num");
        WS_XML_STRING txtLoc = make_xml_str("Text");

        WS_UNION_FIELD_DESCRIPTION ufNum;
        memset(&ufNum, 0, sizeof ufNum);
        ufNum.value = CHOICE_NUM;
        ufNum.field.mapping = WS_ELEMENT_FIELD_MAPPING;
        ufNum.field.localName = &numLoc;
        ufNum.field.ns = &ns;
        ufNum.field.type = WS_INT32_TYPE;
        ufNum.field.offset = offsetof(ChoiceBox, u.num);

        WS_UNION_FIELD_DESCRIPTION ufTxt;
        memset(&ufTxt, 0, sizeof ufTxt);
        ufTxt.value = CHOICE_TEXT;
        ufTxt.field.mapping = WS_ELEMENT_FIELD_MAPPING;
        ufTxt.field.localName = &txtLoc;
        ufTxt.field.ns = &ns;
        ufTxt.field.type = WS_WSZ_TYPE;
        ufTxt.field.offset = offsetof(ChoiceBox, u.text);

        WS_UNION_FIELD_DESCRIPTION *ufields[2] = { &ufNum, &ufTxt };
        WS_UNION_DESCRIPTION ud;
        memset(&ud, 0, sizeof ud);
        ud.size = sizeof(ChoiceBox);
        ud.alignment = sizeof(void *);
        ud.fields = ufields;
        ud.fieldCount = 2;
        ud.enumOffset = offsetof(ChoiceBox, kind);
        ud.noneEnumValue = CHOICE_NONE;

        WS_ELEMENT_DESCRIPTION ed = { &boxLoc, &ns, WS_UNION_TYPE, &ud };

        WS_XML_BUFFER *buf = NULL;
        CHECK(pCreateBuf(heap, NULL, 0, &buf, NULL) == S_OK, "WsCreateXmlBuffer (union)");
        CHECK(pSetOut(writer, buf, NULL, 0, NULL) == S_OK, "WsSetOutputToBuffer (union)");

        WCHAR msg[] = L"hello-union";
        ChoiceBox in;
        memset(&in, 0, sizeof in);
        in.kind = CHOICE_TEXT;
        in.u.text = msg;
        HRESULT hr = pWriteElem(writer, &ed, WS_WRITE_REQUIRED_VALUE, &in, sizeof in, NULL);
        CHECK(hr == S_OK, "WsWriteElement union WS_WSZ_TYPE failed hr=0x%08lx", (unsigned long)hr);

        CHECK(pSetIn(reader, buf, NULL, 0, NULL) == S_OK, "WsSetInputToBuffer (union)");
        ChoiceBox out;
        memset(&out, 0, sizeof out);
        hr = pReadElem(reader, &ed, WS_READ_REQUIRED_VALUE, heap, &out, sizeof out, NULL);
        CHECK(hr == S_OK && out.kind == CHOICE_TEXT && out.u.text != NULL &&
              wcscmp(out.u.text, L"hello-union") == 0,
              "union WS_WSZ_TYPE round-trip failed hr=0x%08lx kind=%d",
              (unsigned long)hr, out.kind);
    }

done:
    if (reader) pFreeReader(reader);
    if (writer) pFreeWriter(writer);
    if (heap) pFreeHeap(heap);
    FreeLibrary(hws);
}

int main(void)
{
    test_null_guid_exports();
    test_webservices_wsz_repeating_and_union();
    if (g_fails) {
        printf("GUARDRAIL_BURNDOWN_613 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("GUARDRAIL_BURNDOWN_613 OK\n");
    return 0;
}
