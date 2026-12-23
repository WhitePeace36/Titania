/*
 * Wave 1137 regression test: microsoft/windows-rs COM/WinRT/ABI parity +
 * Wave #17 sweep93 winrt_hstring_ro parity.
 *
 * Pins every bug fixed in:
 *  - FormatMessageW / messages.inc (ERROR_NO_UNICODE_TRANSLATION, RPC_S_NOT_LISTENING,
 *    RO_E_CLOSED, STATUS_NOT_FOUND via LOAD_LIBRARY_AS_DATAFILE ntdll & HRESULT_FROM_NT)
 *  - RoOriginateError / RoSetErrorReportingFlags (CRLF retention, empty-msg fallback,
 *    SUPPRESSSETERRORINFO / NONE suppression)
 *  - propsys PropVariantTo* / VariantTo* TYPE_E_TYPEMISMATCH (0x80028CA0) & VT_BSTR
 *  - xmllite IXmlWriterLite (862494C6-1310-4AAD-B3CD-2DBEEBF670D3)
 *  - Windows.Foundation.PropertyValue (IReference`1<T> class name, numeric widening, zero out on fail)
 *  - Windows.Foundation.Uri (dot-segment normalization, CombineUri userinfo/port/file drive,
 *    bad-URI RoOriginateError message, get_QueryParsed WwwFormUrlDecoder, IWeakReferenceSource)
 *  - Windows.Foundation.MemoryBuffer (Create, CreateReference, IMemoryBufferByteAccess, Close)
 *  - Windows.Foundation.Collections.PropertySet & StringMap (IMap, IMapView, IIterable,
 *    IObservableMap MapChanged, E_CHANGED_STATE)
 *  - Windows.Storage.Streams.DataWriter (default BigEndian, put_UnicodeEncoding(3)),
 *    InMemoryRandomAccessStream, DataReader (StoreAsync / Seek / LoadAsync / ReadBytes)
 *  - Windows.Globalization.Calendar (+ CalendarIdentifiers, ClockIdentifiers)
 *  - Windows.Data.Xml.Dom.XmlDocument (LoadXml, DocumentElement, NodeName, InnerText)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_pass, g_fail;
#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); } \
} while (0)

typedef struct { const void **vtbl; } COM_O;
#define VC(o, idx, ty) ((ty)(((COM_O *)(o))->vtbl[(idx)]))
typedef HRESULT (STDMETHODCALLTYPE *PFN_QI)(void *, const GUID *, void **);
typedef ULONG   (STDMETHODCALLTYPE *PFN_AddRef)(void *);
typedef ULONG   (STDMETHODCALLTYPE *PFN_Rel)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GetHs)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Hs)(void *, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GetU32)(void *, UINT32 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GetI32)(void *, INT32 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GetI16)(void *, INT16 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GetB)(void *, BYTE *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PutI32)(void *, INT32);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PutU64)(void *, UINT64);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Void)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Obj)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_HsObj)(void *, void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_HsHsObj)(void *, void *, void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_HsB)(void *, void *, BYTE *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_U32Obj)(void *, UINT32, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Insert)(void *, void *, void *, BYTE *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WrBytes)(void *, UINT32, const BYTE *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_RdBytes)(void *, UINT32, BYTE *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_ErrDet)(void *, BSTR *, HRESULT *, BSTR *, BSTR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GetBuf)(void *, BYTE **, UINT32 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_BufPtr)(void *, BYTE **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_CrU8)(void *, BYTE, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_CrI32)(void *, INT32, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Resolve)(void *, const GUID *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AddEvt)(void *, void *, INT64 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_RemEvt)(void *, INT64);
typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateCal)(void *, void *, void *, void *, void **);

static HRESULT (WINAPI *pRoInitialize)(int);
static void    (WINAPI *pRoUninitialize)(void);
static HRESULT (WINAPI *pRoGetActivationFactory)(void *, const GUID *, void **);
static HRESULT (WINAPI *pRoActivateInstance)(void *, void **);
static BOOL    (WINAPI *pRoOriginateError)(HRESULT, void *);
static HRESULT (WINAPI *pGetRestrictedErrorInfo)(void **);
static HRESULT (WINAPI *pRoGetErrorReportingFlags)(UINT32 *);
static HRESULT (WINAPI *pRoSetErrorReportingFlags)(UINT32);
static HRESULT (WINAPI *pWindowsCreateString)(const WCHAR *, UINT32, void **);
static HRESULT (WINAPI *pWindowsDeleteString)(void *);
static const WCHAR *(WINAPI *pWindowsGetStringRawBuffer)(void *, UINT32 *);

static void *mk_hs(const WCHAR *s)
{
    void *h = NULL;
    pWindowsCreateString(s, (UINT32)wcslen(s), &h);
    return h;
}

static int hs_eq(void *h, const WCHAR *exp)
{
    UINT32 n = 0;
    const WCHAR *p = pWindowsGetStringRawBuffer(h, &n);
    return p && n == wcslen(exp) && wcscmp(p, exp) == 0;
}

/* ---- 1. FormatMessageW / messages.inc ---- */
static void test_format_messages(void)
{
    WCHAR buf[512];
    DWORD n;

    n = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                       NULL, 0x80070459u, 0, buf, 512, NULL);
    CHECK(n > 0 && wcscmp(buf, L"No mapping for the Unicode character exists in the target multi-byte code page.\r\n") == 0,
          "FormatMessageW(0x80070459) matches Win11");

    n = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                       NULL, 1715u /* RPC_S_NOT_LISTENING */, 0, buf, 512, NULL);
    CHECK(n > 0 && wcscmp(buf, L"The RPC server is not listening.\r\n") == 0,
          "FormatMessageW(RPC_S_NOT_LISTENING) matches Win11");

    n = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                       NULL, 0x80000013u /* RO_E_CLOSED */, 0, buf, 512, NULL);
    CHECK(n > 0 && wcscmp(buf, L"The object has been closed.\r\n") == 0,
          "FormatMessageW(RO_E_CLOSED) matches Win11");

    HMODULE nt = LoadLibraryExA("ntdll.dll", NULL, LOAD_LIBRARY_AS_DATAFILE);
    CHECK(nt != NULL, "LoadLibraryExA(ntdll.dll, LOAD_LIBRARY_AS_DATAFILE)");
    if (nt) {
        n = FormatMessageW(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS,
                           nt, 0xC0000225u /* STATUS_NOT_FOUND */, 0, buf, 512, NULL);
        CHECK(n > 0 && wcscmp(buf, L"The object was not found.\r\n") == 0,
              "FormatMessageW(ntdll datafile, STATUS_NOT_FOUND) matches Win11");
        FreeLibrary(nt);
    }

    n = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                       NULL, 0xD0000225u /* HRESULT_FROM_NT(STATUS_NOT_FOUND) */, 0, buf, 512, NULL);
    CHECK(n > 0 && wcscmp(buf, L"The object was not found.\r\n") == 0,
          "FormatMessageW(FROM_SYSTEM, HRESULT_FROM_NT(STATUS_NOT_FOUND))");
}

/* ---- 2. RoOriginateError & RoSetErrorReportingFlags ---- */
static void test_ro_error(void)
{
    void *empty = mk_hs(L"");
    void *rei = NULL;
    BSTR d = NULL, r = NULL, sid = NULL;
    HRESULT got = 0;

    CHECK(pRoOriginateError((HRESULT)0x80000013L, empty) == TRUE, "RoOriginateError(RO_E_CLOSED, empty)");
    CHECK(pGetRestrictedErrorInfo(&rei) == S_OK && rei != NULL, "GetRestrictedErrorInfo after RO_E_CLOSED");
    if (rei) {
        CHECK(VC(rei, 3, PFN_ErrDet)(rei, &d, &got, &r, &sid) == S_OK, "GetErrorDetails RO_E_CLOSED");
        CHECK(got == (HRESULT)0x80000013L && r && wcscmp(r, L"The object has been closed.\r\n") == 0,
              "RO_E_CLOSED restricted desc retains CRLF & falls back when empty");
        SysFreeString(d); SysFreeString(r); SysFreeString(sid);
        VC(rei, 2, PFN_Rel)(rei);
        rei = NULL;
    }

    CHECK(pRoOriginateError(E_INVALIDARG, NULL) == TRUE, "RoOriginateError(E_INVALIDARG, NULL)");
    CHECK(pGetRestrictedErrorInfo(&rei) == S_OK && rei != NULL, "GetRestrictedErrorInfo after E_INVALIDARG");
    if (rei) {
        d = r = sid = NULL; got = 0;
        CHECK(VC(rei, 3, PFN_ErrDet)(rei, &d, &got, &r, &sid) == S_OK, "GetErrorDetails E_INVALIDARG");
        CHECK(got == E_INVALIDARG && r && wcscmp(r, L"The parameter is incorrect.\r\n") == 0,
              "E_INVALIDARG restricted desc retains CRLF");
        SysFreeString(d); SysFreeString(r); SysFreeString(sid);
        VC(rei, 2, PFN_Rel)(rei);
        rei = NULL;
    }

    UINT32 orig_flags = 0x4;
    CHECK(pRoGetErrorReportingFlags(&orig_flags) == S_OK, "RoGetErrorReportingFlags");
    CHECK(pRoSetErrorReportingFlags(0x8 /* SUPPRESSSETERRORINFO */) == S_OK, "RoSetErrorReportingFlags(SUPPRESS)");
    void *msg = mk_hs(L"suppressed");   /* TRUE, but nothing is stored (Windows 11, wave_1137:169/173) */
    CHECK(pRoOriginateError(E_FAIL, msg) == TRUE, "RoOriginateError suppressed with SUPPRESSSETERRORINFO");
    CHECK(pGetRestrictedErrorInfo(&rei) == S_FALSE && rei == NULL, "No REI stored when suppressed");

    CHECK(pRoSetErrorReportingFlags(0x0 /* NONE */) == S_OK, "RoSetErrorReportingFlags(NONE)");
    CHECK(pRoOriginateError(E_FAIL, msg) == TRUE, "RoOriginateError suppressed with NONE");
    CHECK(pGetRestrictedErrorInfo(&rei) == S_FALSE && rei == NULL, "No REI stored with NONE");

    CHECK(pRoSetErrorReportingFlags(orig_flags) == S_OK, "restore RoSetErrorReportingFlags");
    pWindowsDeleteString(msg);
    pWindowsDeleteString(empty);
}

/* ---- 3. PropVariantTo* & VariantTo* TYPE_E_TYPEMISMATCH ---- */
static void test_propsys_variants(void)
{
    HMODULE ps = LoadLibraryA("propsys.dll");
    CHECK(ps != NULL, "load propsys.dll");
    if (!ps) return;
    HRESULT (WINAPI *pPVToI32)(const PROPVARIANT *, LONG *) = (void *)GetProcAddress(ps, "PropVariantToInt32");
    HRESULT (WINAPI *pPVToBool)(const PROPVARIANT *, BOOL *) = (void *)GetProcAddress(ps, "PropVariantToBoolean");
    HRESULT (WINAPI *pPVToDbl)(const PROPVARIANT *, double *) = (void *)GetProcAddress(ps, "PropVariantToDouble");
    HRESULT (WINAPI *pVarToI32)(const VARIANT *, LONG *) = (void *)GetProcAddress(ps, "VariantToInt32");
    HRESULT (WINAPI *pVarToBool)(const VARIANT *, BOOL *) = (void *)GetProcAddress(ps, "VariantToBoolean");
    HRESULT (WINAPI *pVarToDbl)(const VARIANT *, double *) = (void *)GetProcAddress(ps, "VariantToDouble");
    CHECK(pPVToI32 && pPVToBool && pPVToDbl && pVarToI32 && pVarToBool && pVarToDbl, "resolve propsys exports");
    if (!pPVToI32 || !pPVToBool || !pPVToDbl || !pVarToI32 || !pVarToBool || !pVarToDbl) return;

    VARIANT v;
    VariantInit(&v);
    v.vt = VT_BSTR;
    v.bstrVal = SysAllocString(L"hello");
    LONG i32 = 99; BOOL b = TRUE; double d = 9.0;
    CHECK(pVarToI32(&v, &i32) == (HRESULT)0x80028CA0L, "VariantToInt32(BSTR 'hello') == TYPE_E_TYPEMISMATCH");
    CHECK(pVarToBool(&v, &b) == (HRESULT)0x80020005L, "VariantToBoolean(BSTR 'hello') == DISP_E_TYPEMISMATCH");
    CHECK(pVarToDbl(&v, &d) == (HRESULT)0x80028CA0L, "VariantToDouble(BSTR 'hello') == TYPE_E_TYPEMISMATCH");
    VariantClear(&v);

    PROPVARIANT pv;
    memset(&pv, 0, sizeof(pv));
    pv.vt = VT_BSTR;
    pv.bstrVal = SysAllocString(L"hello");
    CHECK(pPVToI32(&pv, &i32) == (HRESULT)0x80028CA0L, "PropVariantToInt32(BSTR 'hello') == TYPE_E_TYPEMISMATCH");
    CHECK(pPVToBool(&pv, &b) == (HRESULT)0x80020005L, "PropVariantToBoolean(BSTR 'hello') == DISP_E_TYPEMISMATCH");
    CHECK(pPVToDbl(&pv, &d) == (HRESULT)0x80028CA0L, "PropVariantToDouble(BSTR 'hello') == TYPE_E_TYPEMISMATCH");
    SysFreeString(pv.bstrVal);

    pv.bstrVal = SysAllocString(L"42");
    CHECK(pPVToI32(&pv, &i32) == S_OK && i32 == 42, "PropVariantToInt32(BSTR '42') == 42");
    SysFreeString(pv.bstrVal);

    pv.bstrVal = SysAllocString(L"3.5");
    CHECK(pPVToDbl(&pv, &d) == S_OK && d == 3.5, "PropVariantToDouble(BSTR '3.5') == 3.5");
    SysFreeString(pv.bstrVal);

    pv.bstrVal = SysAllocString(L"true");
    CHECK(pPVToBool(&pv, &b) == S_OK && b == TRUE, "PropVariantToBoolean(BSTR 'true') == TRUE");
    SysFreeString(pv.bstrVal);
}

/* ---- 4. xmllite IXmlWriterLite ---- */
static void test_xmllite_writer_lite(void)
{
    static const GUID kIID_IXmlWriterLite = { 0x862494C6, 0x1310, 0x4AAD, { 0xB3,0xCD,0x2D,0xBE,0xEB,0xF6,0x70,0xD3 } };
    static const GUID kIID_IXmlReader     = { 0x7279FC81, 0x709D, 0x4095, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };
    HMODULE xl = LoadLibraryA("xmllite.dll");
    CHECK(xl != NULL, "load xmllite.dll");
    if (!xl) return;
    HRESULT (WINAPI *pCreateW)(const GUID *, void **, void *) = (void *)GetProcAddress(xl, "CreateXmlWriter");
    HRESULT (WINAPI *pCreateR)(const GUID *, void **, void *) = (void *)GetProcAddress(xl, "CreateXmlReader");
    CHECK(pCreateW && pCreateR, "xmllite exports");
    if (!pCreateW || !pCreateR) return;

    IStream *stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal");
    void *wl = NULL;
    CHECK(pCreateW(&kIID_IXmlWriterLite, &wl, NULL) == S_OK && wl, "CreateXmlWriter(IXmlWriterLite)");
    if (wl && stm) {
        typedef HRESULT (STDMETHODCALLTYPE *PFN_SetOut)(void *, void *);
        typedef HRESULT (STDMETHODCALLTYPE *PFN_StartEl)(void *, const WCHAR *, UINT);
        typedef HRESULT (STDMETHODCALLTYPE *PFN_Attr)(void *, const WCHAR *, UINT, const WCHAR *, UINT);
        CHECK(VC(wl, 3, PFN_SetOut)(wl, stm) == S_OK, "IXmlWriterLite::SetOutput");
        CHECK(VC(wl, 26, PFN_StartEl)(wl, L"html", 4) == S_OK, "IXmlWriterLite::WriteStartElement");
        CHECK(VC(wl, 7, PFN_Attr)(wl, L"no-value", 8, NULL, 0) == S_OK, "IXmlWriterLite::WriteAttributeString(NULL)");
        CHECK(VC(wl, 7, PFN_Attr)(wl, L"with-value", 10, L"value", 5) == S_OK, "IXmlWriterLite::WriteAttributeString(value)");
        CHECK(VC(wl, 15, PFN_StartEl)(wl, L"html", 4) == S_OK, "IXmlWriterLite::WriteEndElement");
        CHECK(VC(wl, 30, PFN_Void)(wl) == S_OK, "IXmlWriterLite::Flush");
        VC(wl, 2, PFN_Rel)(wl);

        LARGE_INTEGER z = { 0 };
        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
        void *rd = NULL;
        CHECK(pCreateR(&kIID_IXmlReader, &rd, NULL) == S_OK && rd, "CreateXmlReader");
        if (rd) {
            typedef HRESULT (STDMETHODCALLTYPE *PFN_Read)(void *, UINT *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetStr)(void *, const WCHAR **, UINT *);
            UINT nt = 0;
            const WCHAR *s = NULL; UINT sl = 0;
            CHECK(VC(rd, 3, PFN_SetOut)(rd, stm) == S_OK, "IXmlReader::SetInput");
            CHECK(VC(rd, 6, PFN_Read)(rd, &nt) == S_OK && nt == 1 /* Element */, "IXmlReader Read element");
            CHECK(VC(rd, 12, PFN_GetStr)(rd, &s, &sl) == S_OK && sl == 4 && wcsncmp(s, L"html", 4) == 0, "element == html");
            CHECK(VC(rd, 8, PFN_Void)(rd) == S_OK, "MoveToFirstAttribute");
            CHECK(VC(rd, 12, PFN_GetStr)(rd, &s, &sl) == S_OK && sl == 8 && wcsncmp(s, L"no-value", 8) == 0, "attr1 name");
            CHECK(VC(rd, 16, PFN_GetStr)(rd, &s, &sl) == S_OK && sl == 0, "attr1 empty value");
            CHECK(VC(rd, 9, PFN_Void)(rd) == S_OK, "MoveToNextAttribute");
            CHECK(VC(rd, 12, PFN_GetStr)(rd, &s, &sl) == S_OK && sl == 10 && wcsncmp(s, L"with-value", 10) == 0, "attr2 name");
            CHECK(VC(rd, 16, PFN_GetStr)(rd, &s, &sl) == S_OK && sl == 5 && wcsncmp(s, L"value", 5) == 0, "attr2 value");
            VC(rd, 2, PFN_Rel)(rd);
        }
    }
    if (stm) IStream_Release(stm);
}

/* ---- 5. PropertyValue ---- */
static void test_property_value(void)
{
    static const GUID kIID_PVS = { 0x629bdbc8, 0xd932, 0x4ff4, { 0x96,0xb9,0x8d,0x96,0xc5,0xc1,0xe8,0x58 } };
    static const GUID kIID_PV  = { 0x4bd682dd, 0x7554, 0x40e9, { 0x9a,0x9b,0x82,0x65,0x4e,0xde,0x7e,0x62 } };
    void *cls = mk_hs(L"Windows.Foundation.PropertyValue");
    void *pvs = NULL;
    CHECK(pRoGetActivationFactory(cls, &kIID_PVS, &pvs) == S_OK && pvs, "PropertyValue factory");
    pWindowsDeleteString(cls);
    if (!pvs) return;

    void *obj = NULL, *pv = NULL, *cn = NULL;
    void *hs = mk_hs(L"hello");
    CHECK(VC(pvs, 18, PFN_HsObj)(pvs, hs, &obj) == S_OK && obj, "CreateString");
    pWindowsDeleteString(hs);
    if (obj) {
        CHECK(VC(obj, 4, PFN_GetHs)(obj, &cn) == S_OK && hs_eq(cn, L"Windows.Foundation.IReference`1<String>"),
              "PropertyValue(String) GetRuntimeClassName == IReference`1<String>");
        pWindowsDeleteString(cn);
        CHECK(VC(obj, 0, PFN_QI)(obj, &kIID_PV, &pv) == S_OK && pv, "QI IPropertyValue");
        if (pv) {
            BYTE bv = 9;
            CHECK(VC(pv, 18, PFN_GetB)(pv, &bv) == (HRESULT)0x80028CA0L && bv == 0,
                  "PropertyValue(String)::GetBoolean fails with TYPE_E_TYPEMISMATCH and zeros out-param");
            VC(pv, 2, PFN_Rel)(pv);
        }
        VC(obj, 2, PFN_Rel)(obj);
    }

    obj = NULL; pv = NULL; cn = NULL;
    CHECK(VC(pvs, 17, PFN_CrU8)(pvs, 1, &obj) == S_OK && obj, "CreateBoolean");
    if (obj) {
        CHECK(VC(obj, 4, PFN_GetHs)(obj, &cn) == S_OK && hs_eq(cn, L"Windows.Foundation.IReference`1<Boolean>"),
              "PropertyValue(Boolean) GetRuntimeClassName == IReference`1<Boolean>");
        pWindowsDeleteString(cn);
        VC(obj, 2, PFN_Rel)(obj);
    }

    obj = NULL; pv = NULL;
    CHECK(VC(pvs, 7, PFN_CrU8)(pvs, 244, &obj) == S_OK && obj, "CreateUInt8(244)");
    if (obj) {
        CHECK(VC(obj, 0, PFN_QI)(obj, &kIID_PV, &pv) == S_OK && pv, "QI IPropertyValue UInt8");
        if (pv) {
            INT16 i16 = 0;
            CHECK(VC(pv, 9, PFN_GetI16)(pv, &i16) == S_OK && i16 == 244,
                  "PropertyValue(UInt8 244)::GetInt16 == 244");
            VC(pv, 2, PFN_Rel)(pv);
        }
        VC(obj, 2, PFN_Rel)(obj);
    }
    /* Double 2^63 / 2^64 boundary rejection for GetInt64 / GetUInt64 (no UB) */
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CrDbl)(void *, double, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetI64)(void *, INT64 *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetU64)(void *, UINT64 *);
    obj = NULL; pv = NULL;
    CHECK(VC(pvs, 15, PFN_CrDbl)(pvs, 9223372036854775808.0, &obj) == S_OK && obj, "CreateDouble(2^63)");
    if (obj) {
        if (VC(obj, 0, PFN_QI)(obj, &kIID_PV, &pv) == S_OK && pv) {
            INT64 i64 = 77; UINT64 u64 = 0;
            CHECK(VC(pv, 13, PFN_GetI64)(pv, &i64) == (HRESULT)0x80028CA0L && i64 == 0,
                  "PropertyValue(Double 2^63)::GetInt64 -> TYPE_E_TYPEMISMATCH");
            CHECK(VC(pv, 14, PFN_GetU64)(pv, &u64) == S_OK && u64 == 9223372036854775808ULL,
                  "PropertyValue(Double 2^63)::GetUInt64 == 2^63");
            VC(pv, 2, PFN_Rel)(pv);
        }
        VC(obj, 2, PFN_Rel)(obj);
    }
    obj = NULL; pv = NULL;
    CHECK(VC(pvs, 15, PFN_CrDbl)(pvs, 18446744073709551616.0, &obj) == S_OK && obj, "CreateDouble(2^64)");
    if (obj) {
        if (VC(obj, 0, PFN_QI)(obj, &kIID_PV, &pv) == S_OK && pv) {
            UINT64 u64 = 77;
            CHECK(VC(pv, 14, PFN_GetU64)(pv, &u64) == (HRESULT)0x80028CA0L && u64 == 0,
                  "PropertyValue(Double 2^64)::GetUInt64 -> TYPE_E_TYPEMISMATCH");
            VC(pv, 2, PFN_Rel)(pv);
        }
        VC(obj, 2, PFN_Rel)(obj);
    }
    VC(pvs, 2, PFN_Rel)(pvs);
}

/* ---- 6. Uri (dot-segments, CombineUri, bad URI error, QueryParsed, WeakReference) ---- */
static void test_uri(void)
{
    static const GUID kIID_UriF     = { 0x44a9796f, 0x723e, 0x4fdf, { 0xa2,0x18,0x03,0x3e,0x75,0xb0,0xc0,0x84 } };
    static const GUID kIID_Uri      = { 0x9e365e57, 0x48b2, 0x4160, { 0x95,0x6f,0xc7,0x38,0x51,0x20,0xbb,0xfc } };
    static const GUID kIID_WeakSrc  = { 0x00000038, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
    static const GUID kIID_VV_Www   = { 0xb1f00d3b, 0x1f06, 0x5117, { 0x93,0xea,0x2a,0x0d,0x79,0x11,0x67,0x01 } };
    static const GUID kIID_IT_Www   = { 0x876be83b, 0x7218, 0x5bfb, { 0xa1,0x69,0x83,0x15,0x2e,0xf7,0xe1,0x46 } };
    void *cls = mk_hs(L"Windows.Foundation.Uri");
    void *uf = NULL;
    CHECK(pRoGetActivationFactory(cls, &kIID_UriF, &uf) == S_OK && uf, "Uri factory");
    pWindowsDeleteString(cls);
    if (!uf) return;

    /* Bad URI originates exact restricted error message */
    void *bad = mk_hs(L"INVALID"), *u = NULL, *rei = NULL;
    CHECK(VC(uf, 6, PFN_HsObj)(uf, bad, &u) == E_INVALIDARG && u == NULL, "CreateUri(INVALID) -> E_INVALIDARG");
    pWindowsDeleteString(bad);
    CHECK(pGetRestrictedErrorInfo(&rei) == S_OK && rei != NULL, "Bad URI sets restricted error info");
    if (rei) {
        BSTR d = NULL, r = NULL, sid = NULL; HRESULT ec = 0;
        CHECK(VC(rei, 3, PFN_ErrDet)(rei, &d, &ec, &r, &sid) == S_OK, "Bad URI GetErrorDetails");
        CHECK(ec == E_INVALIDARG && r && wcscmp(r, L"INVALID is not a valid absolute URI.") == 0,
              "Bad URI message == 'INVALID is not a valid absolute URI.'");
        SysFreeString(d); SysFreeString(r); SysFreeString(sid);
        VC(rei, 2, PFN_Rel)(rei);
    }

    /* Dot-segment normalization + CombineUri userinfo/port */
    void *s1 = mk_hs(L"http://User:Pw@Example.COM:8080/a/./b/../c.txt?q=1&r=2#frag");
    CHECK(VC(uf, 6, PFN_HsObj)(uf, s1, &u) == S_OK && u, "CreateUri complex");
    pWindowsDeleteString(s1);
    if (u) {
        void *path = NULL;
        CHECK(VC(u, 13, PFN_GetHs)(u, &path) == S_OK && hs_eq(path, L"/a/c.txt"), "Uri get_Path dot-segment normalized");
        pWindowsDeleteString(path);

        void *rel = mk_hs(L"/abs"), *u2 = NULL, *abs_s = NULL;
        CHECK(VC(u, 22, PFN_HsObj)(u, rel, &u2) == S_OK && u2, "CombineUri /abs");
        pWindowsDeleteString(rel);
        if (u2) {
            CHECK(VC(u2, 6, PFN_GetHs)(u2, &abs_s) == S_OK && hs_eq(abs_s, L"http://User:Pw@example.com:8080/abs"),
                  "CombineUri preserves userinfo & port");
            pWindowsDeleteString(abs_s);
            VC(u2, 2, PFN_Rel)(u2);
        }
        VC(u, 2, PFN_Rel)(u);
    }

    /* file:///C:/sw93/x.txt + /abs -> file:///C:/abs */
    void *sf = mk_hs(L"file:///C:/sw93/x.txt");
    u = NULL;
    CHECK(VC(uf, 6, PFN_HsObj)(uf, sf, &u) == S_OK && u, "CreateUri file:///C:/sw93/x.txt");
    pWindowsDeleteString(sf);
    if (u) {
        void *rel = mk_hs(L"/abs"), *u2 = NULL, *abs_s = NULL;
        CHECK(VC(u, 22, PFN_HsObj)(u, rel, &u2) == S_OK && u2, "CombineUri file /abs");
        pWindowsDeleteString(rel);
        if (u2) {
            CHECK(VC(u2, 6, PFN_GetHs)(u2, &abs_s) == S_OK && hs_eq(abs_s, L"file:///C:/abs"),
                  "CombineUri preserves file:///C: drive");
            pWindowsDeleteString(abs_s);
            VC(u2, 2, PFN_Rel)(u2);
        }
        VC(u, 2, PFN_Rel)(u);
    }

    /* get_QueryParsed + IWeakReferenceSource */
    void *sq = mk_hs(L"http://kennykerr.ca?A=1&B=2&C=3");
    u = NULL;
    CHECK(VC(uf, 6, PFN_HsObj)(uf, sq, &u) == S_OK && u, "CreateUri query");
    pWindowsDeleteString(sq);
    if (u) {
        void *dec = NULL;
        CHECK(VC(u, 15, PFN_Obj)(u, &dec) == S_OK && dec, "Uri::get_QueryParsed");
        if (dec) {
            void *vv = NULL, *itbl = NULL;
            CHECK(VC(dec, 0, PFN_QI)(dec, &kIID_VV_Www, &vv) == S_OK && vv, "QI IVectorView<IWwwFormUrlDecoderEntry>");
            if (vv) {
                UINT32 sz = 0;
                CHECK(VC(vv, 7, PFN_GetU32)(vv, &sz) == S_OK && sz == 3, "QueryParsed Size == 3");
                void *e1 = NULL, *nm = NULL, *vl = NULL;
                CHECK(VC(vv, 6, PFN_U32Obj)(vv, 1, &e1) == S_OK && e1, "QueryParsed GetAt(1)");
                if (e1) {
                    CHECK(VC(e1, 6, PFN_GetHs)(e1, &nm) == S_OK && hs_eq(nm, L"B"), "GetAt(1).Name == B");
                    CHECK(VC(e1, 7, PFN_GetHs)(e1, &vl) == S_OK && hs_eq(vl, L"2"), "GetAt(1).Value == 2");
                    pWindowsDeleteString(nm); pWindowsDeleteString(vl);
                    VC(e1, 2, PFN_Rel)(e1);
                }
                VC(vv, 2, PFN_Rel)(vv);
            }
            CHECK(VC(dec, 0, PFN_QI)(dec, &kIID_IT_Www, &itbl) == S_OK && itbl, "QI IIterable<IWwwFormUrlDecoderEntry>");
            if (itbl) VC(itbl, 2, PFN_Rel)(itbl);
            VC(dec, 2, PFN_Rel)(dec);
        }

        void *ws = NULL, *wr = NULL, *res = NULL;
        CHECK(VC(u, 0, PFN_QI)(u, &kIID_WeakSrc, &ws) == S_OK && ws, "Uri QI IWeakReferenceSource");
        if (ws) {
            CHECK(VC(ws, 3, PFN_Obj)(ws, &wr) == S_OK && wr, "GetWeakReference");
            VC(ws, 2, PFN_Rel)(ws);
        }
        if (wr) {
            CHECK(VC(wr, 3, PFN_Resolve)(wr, &kIID_Uri, &res) == S_OK && res != NULL, "WeakReference::Resolve alive");
            if (res) VC(res, 2, PFN_Rel)(res);
        }
        VC(u, 2, PFN_Rel)(u);
        if (wr) {
            res = (void *)1;
            CHECK(VC(wr, 3, PFN_Resolve)(wr, &kIID_Uri, &res) == S_OK && res == NULL, "WeakReference::Resolve after free == S_OK, NULL");
            VC(wr, 2, PFN_Rel)(wr);
        }
    }
    VC(uf, 2, PFN_Rel)(uf);
}

/* ---- 7. MemoryBuffer ---- */
static void test_memory_buffer(void)
{
    static const GUID kIID_MBF = { 0xfbc4dd2b, 0x245b, 0x11e4, { 0xaf,0x98,0x68,0x94,0x23,0x26,0x0c,0xf8 } };
    static const GUID kIID_BA  = { 0x5b0d3235, 0x4dba, 0x4d44, { 0x86,0x5e,0x8f,0x1d,0x0e,0x4f,0xd0,0x4d } };
    static const GUID kIID_Cl  = { 0x30d5a829, 0x7fa4, 0x4026, { 0x83,0xbb,0xd7,0x5b,0xae,0x4e,0xa9,0x9e } };
    void *cls = mk_hs(L"Windows.Foundation.MemoryBuffer");
    void *mbf = NULL;
    CHECK(pRoGetActivationFactory(cls, &kIID_MBF, &mbf) == S_OK && mbf, "MemoryBuffer factory");
    pWindowsDeleteString(cls);
    if (!mbf) return;

    void *mb = NULL, *ref = NULL, *ba = NULL, *cl = NULL, *cn = NULL;
    CHECK(VC(mbf, 6, PFN_U32Obj)(mbf, 300, &mb) == S_OK && mb, "MemoryBuffer::Create(300)");
    if (mb) {
        CHECK(VC(mb, 4, PFN_GetHs)(mb, &cn) == S_OK && hs_eq(cn, L"Windows.Foundation.MemoryBuffer"), "MemoryBuffer class name");
        pWindowsDeleteString(cn);
        CHECK(VC(mb, 6, PFN_Obj)(mb, &ref) == S_OK && ref, "MemoryBuffer::CreateReference");
        if (ref) {
            UINT32 cap = 0;
            CHECK(VC(ref, 6, PFN_GetU32)(ref, &cap) == S_OK && cap == 300, "MemoryBufferReference::Capacity == 300");
            CHECK(VC(ref, 0, PFN_QI)(ref, &kIID_BA, &ba) == S_OK && ba, "QI IMemoryBufferByteAccess");
            if (ba) {
                BYTE *p = NULL; UINT32 bc = 0;
                CHECK(VC(ba, 3, PFN_GetBuf)(ba, &p, &bc) == S_OK && p != NULL && bc == 300, "GetBuffer(300)");
                if (p) { p[0] = 0x5A; CHECK(p[0] == 0x5A && p[299] == 0, "MemoryBuffer read/write"); }
                VC(ba, 2, PFN_Rel)(ba);
            }
            if (VC(ref, 0, PFN_QI)(ref, &kIID_Cl, &cl) == S_OK && cl) {
                CHECK(VC(cl, 6, PFN_Void)(cl) == S_OK, "MemoryBufferReference::Close");
                VC(cl, 2, PFN_Rel)(cl);
            }
            CHECK(VC(ref, 6, PFN_GetU32)(ref, &cap) == S_OK && cap == 0, "Capacity == 0 after Close");
            VC(ref, 2, PFN_Rel)(ref);
        }
        VC(mb, 2, PFN_Rel)(mb);
    }
    VC(mbf, 2, PFN_Rel)(mbf);
}

/* ---- 8. PropertySet & StringMap ---- */
static int g_map_evt_hits = 0;
static INT32 g_map_evt_change = -1;
static WCHAR g_map_evt_key[32];

typedef struct { const void **vtbl; LONG refs; } MapEvtHandler;
static HRESULT STDMETHODCALLTYPE meh_qi(void *t, const GUID *iid, void **out)
{
    (void)iid;
    MapEvtHandler *h = (MapEvtHandler *)t;
    InterlockedIncrement(&h->refs);
    *out = h;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE meh_add(void *t) { return (ULONG)InterlockedIncrement(&((MapEvtHandler *)t)->refs); }
static ULONG STDMETHODCALLTYPE meh_rel(void *t) { return (ULONG)InterlockedDecrement(&((MapEvtHandler *)t)->refs); }
static HRESULT STDMETHODCALLTYPE meh_inv(void *t, void *sender, void *args)
{
    (void)t; (void)sender;
    g_map_evt_hits++;
    if (args) {
        VC(args, 6, PFN_GetI32)(args, &g_map_evt_change);
        void *k = NULL;
        if (VC(args, 7, PFN_GetHs)(args, &k) == S_OK) {
            UINT32 n = 0;
            const WCHAR *p = pWindowsGetStringRawBuffer(k, &n);
            if (p && n < 31) { wcsncpy(g_map_evt_key, p, n); g_map_evt_key[n] = 0; }
            pWindowsDeleteString(k);
        }
    }
    return S_OK;
}
static const void *kMehVtbl[4] = { (const void *)meh_qi, (const void *)meh_add, (const void *)meh_rel, (const void *)meh_inv };

static void test_collections(void)
{
    static const GUID kIID_PS   = { 0x8a43ed9f, 0xf4e6, 0x4421, { 0xac,0xf9,0x1d,0xab,0x29,0x86,0x82,0x0c } };
    static const GUID kIID_MapO = { 0x1b0d3570, 0x0877, 0x5ec2, { 0x8a,0x2c,0x3b,0x95,0x39,0x50,0x6a,0xca } };
    static const GUID kIID_ObsO = { 0x236aac9d, 0xfb12, 0x5c4d, { 0xa4,0x1c,0x9e,0x44,0x5f,0xb4,0xd7,0xec } };
    static const GUID kIID_MapS = { 0xf6d1f700, 0x49c2, 0x52ae, { 0x81,0x54,0x82,0x6f,0x99,0x08,0x77,0x3c } };

    void *cls = mk_hs(L"Windows.Foundation.Collections.PropertySet");
    void *obj = NULL;
    CHECK(pRoActivateInstance(cls, &obj) == S_OK && obj, "Activate PropertySet");
    pWindowsDeleteString(cls);
    if (obj) {
        void *ps = NULL, *mp = NULL, *obs = NULL, *cn = NULL;
        CHECK(VC(obj, 4, PFN_GetHs)(obj, &cn) == S_OK && hs_eq(cn, L"Windows.Foundation.Collections.PropertySet"), "PropertySet class name");
        pWindowsDeleteString(cn);
        CHECK(VC(obj, 0, PFN_QI)(obj, &kIID_PS, &ps) == S_OK && ps, "QI IPropertySet");
        CHECK(VC(obj, 0, PFN_QI)(obj, &kIID_MapO, &mp) == S_OK && mp, "QI IMap<HSTRING, Object>");
        CHECK(VC(obj, 0, PFN_QI)(obj, &kIID_ObsO, &obs) == S_OK && obs, "QI IObservableMap<HSTRING, Object>");
        if (mp && obs) {
            MapEvtHandler h = { kMehVtbl, 1 };
            INT64 tok = 0;
            CHECK(VC(obs, 6, PFN_AddEvt)(obs, &h, &tok) == S_OK && tok != 0, "add_MapChanged");
            void *kA = mk_hs(L"A"), *kMiss = mk_hs(L"missing");
            BYTE rep = 9, has = 9;
            UINT32 sz = 0;
            CHECK(VC(mp, 10, PFN_Insert)(mp, kA, NULL, &rep) == S_OK && rep == 0, "PropertySet Insert A");
            CHECK(g_map_evt_hits == 1 && g_map_evt_change == 1 && wcscmp(g_map_evt_key, L"A") == 0,
                  "MapChanged fired ItemInserted for A");
            CHECK(VC(mp, 7, PFN_GetU32)(mp, &sz) == S_OK && sz == 1, "PropertySet Size == 1");
            CHECK(VC(mp, 8, PFN_HsB)(mp, kA, &has) == S_OK && has == 1, "PropertySet HasKey(A)");
            CHECK(VC(mp, 11, PFN_Hs)(mp, kMiss) == (HRESULT)0x8000000BL, "PropertySet Remove missing == E_BOUNDS");

            void *view = NULL;
            CHECK(VC(mp, 9, PFN_Obj)(mp, &view) == S_OK && view, "PropertySet GetView");
            CHECK(VC(mp, 11, PFN_Hs)(mp, kA) == S_OK, "PropertySet Remove(A)");
            if (view) {
                CHECK(VC(view, 7, PFN_GetU32)(view, &sz) == (HRESULT)0x8000000CL, "MapView E_CHANGED_STATE after mutation");
                VC(view, 2, PFN_Rel)(view);
            }
            CHECK(VC(obs, 7, PFN_RemEvt)(obs, tok) == S_OK, "remove_MapChanged");
            pWindowsDeleteString(kA); pWindowsDeleteString(kMiss);
        }
        if (obs) VC(obs, 2, PFN_Rel)(obs);
        if (mp) VC(mp, 2, PFN_Rel)(mp);
        if (ps) VC(ps, 2, PFN_Rel)(ps);
        VC(obj, 2, PFN_Rel)(obj);
    }

    cls = mk_hs(L"Windows.Foundation.Collections.StringMap");
    obj = NULL;
    CHECK(pRoActivateInstance(cls, &obj) == S_OK && obj, "Activate StringMap");
    pWindowsDeleteString(cls);
    if (obj) {
        void *ms = NULL;
        CHECK(VC(obj, 0, PFN_QI)(obj, &kIID_MapS, &ms) == S_OK && ms, "QI IMap<HSTRING, HSTRING>");
        if (ms) {
            void *k = mk_hs(L"hello"), *v = mk_hs(L"world"), *got = NULL;
            BYTE rep = 9, has = 0;
            CHECK(VC(ms, 10, PFN_Insert)(ms, k, v, &rep) == S_OK && rep == 0, "StringMap Insert");
            CHECK(VC(ms, 8, PFN_HsB)(ms, k, &has) == S_OK && has == 1, "StringMap HasKey");
            CHECK(VC(ms, 6, PFN_HsObj)(ms, k, &got) == S_OK && hs_eq(got, L"world"), "StringMap Lookup == world");
            pWindowsDeleteString(got); pWindowsDeleteString(k); pWindowsDeleteString(v);
            VC(ms, 2, PFN_Rel)(ms);
        }
        VC(obj, 2, PFN_Rel)(obj);
    }
}

/* ---- 9. DataWriter + InMemoryRandomAccessStream + DataReader ---- */
static void test_streams_async(void)
{
    static const GUID kIID_RAS = { 0x905a0fe1, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
    static const GUID kIID_IS  = { 0x905a0fe2, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
    static const GUID kIID_OS  = { 0x905a0fe6, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
    static const GUID kIID_DW  = { 0x64b89265, 0xd341, 0x4922, { 0xb3,0x8a,0xdd,0x4a,0xf8,0x80,0x8c,0x4e } };
    static const GUID kIID_DWF = { 0x338c67c2, 0x8b84, 0x4c2b, { 0x9c,0x50,0x7b,0x87,0x67,0x84,0x7a,0x1f } };
    static const GUID kIID_DRF = { 0xd7527847, 0x57da, 0x4e15, { 0x91,0x4c,0x06,0x80,0x66,0x99,0xa0,0x98 } };
    static const GUID kIID_BBA = { 0x905a0fef, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };

    /* DataWriter default BigEndian + put_UnicodeEncoding(3) */
    void *c_dw = mk_hs(L"Windows.Storage.Streams.DataWriter");
    void *dw_o = NULL, *dw = NULL;
    CHECK(pRoActivateInstance(c_dw, &dw_o) == S_OK && dw_o, "Activate DataWriter");
    if (dw_o && VC(dw_o, 0, PFN_QI)(dw_o, &kIID_DW, &dw) == S_OK && dw) {
        INT32 bo = -1;
        CHECK(VC(dw, 9, PFN_GetI32)(dw, &bo) == S_OK && bo == 1, "DataWriter default ByteOrder == BigEndian (1)");
        CHECK(VC(dw, 8, PFN_PutI32)(dw, 3) == S_OK, "DataWriter put_UnicodeEncoding(3) == S_OK");
        typedef HRESULT (STDMETHODCALLTYPE *PFN_WrI32)(void *, INT32);
        CHECK(VC(dw, 18, PFN_WrI32)(dw, 0x01020304) == S_OK, "DataWriter WriteInt32 default BE");
        void *buf = NULL, *ba = NULL;
        CHECK(VC(dw, 31, PFN_Obj)(dw, &buf) == S_OK && buf, "DataWriter DetachBuffer");
        if (buf && VC(buf, 0, PFN_QI)(buf, &kIID_BBA, &ba) == S_OK && ba) {
            BYTE *p = NULL;
            CHECK(VC(ba, 3, PFN_BufPtr)(ba, &p) == S_OK && p && p[0] == 1 && p[1] == 2 && p[2] == 3 && p[3] == 4,
                  "DataWriter default BE bytes == 01 02 03 04");
            VC(ba, 2, PFN_Rel)(ba);
        }
        if (buf) VC(buf, 2, PFN_Rel)(buf);
        VC(dw, 2, PFN_Rel)(dw);
    }
    if (dw_o) VC(dw_o, 2, PFN_Rel)(dw_o);

    /* InMemoryRandomAccessStream + DataWriter::StoreAsync + DataReader::LoadAsync */
    void *c_st = mk_hs(L"Windows.Storage.Streams.InMemoryRandomAccessStream");
    void *c_dr = mk_hs(L"Windows.Storage.Streams.DataReader");
    void *stm = NULL, *ras = NULL, *os = NULL, *is = NULL, *dwf = NULL, *drf = NULL;
    CHECK(pRoActivateInstance(c_st, &stm) == S_OK && stm, "Activate InMemoryRandomAccessStream");
    CHECK(pRoGetActivationFactory(c_dw, &kIID_DWF, &dwf) == S_OK && dwf, "DataWriter factory");
    CHECK(pRoGetActivationFactory(c_dr, &kIID_DRF, &drf) == S_OK && drf, "DataReader factory");
    if (stm && dwf && drf &&
        VC(stm, 0, PFN_QI)(stm, &kIID_RAS, &ras) == S_OK &&
        VC(stm, 0, PFN_QI)(stm, &kIID_OS, &os) == S_OK &&
        VC(stm, 0, PFN_QI)(stm, &kIID_IS, &is) == S_OK) {
        void *w = NULL, *r = NULL, *op = NULL;
        CHECK(VC(dwf, 6, PFN_HsObj)(dwf, os, &w) == S_OK && w, "CreateDataWriter(stream)");
        if (w) {
            static const BYTE src[3] = { 1, 2, 3 };
            UINT32 wrote = 0;
            CHECK(VC(w, 12, PFN_WrBytes)(w, 3, src) == S_OK, "WriteBytes {1,2,3}");
            CHECK(VC(w, 29, PFN_Obj)(w, &op) == S_OK && op, "StoreAsync");
            if (op) {
                CHECK(VC(op, 8, PFN_GetU32)(op, &wrote) == S_OK && wrote == 3, "StoreAsync GetResults == 3");
                VC(op, 2, PFN_Rel)(op);
            }
            void *det = NULL;
            CHECK(VC(w, 32, PFN_Obj)(w, &det) == S_OK, "DetachStream before release");
            if (det) VC(det, 2, PFN_Rel)(det);
            VC(w, 2, PFN_Rel)(w);
        }
        CHECK(VC(ras, 11, PFN_PutU64)(ras, 0) == S_OK, "Seek(0)");
        CHECK(VC(drf, 6, PFN_HsObj)(drf, is, &r) == S_OK && r, "CreateDataReader(stream)");
        if (r) {
            UINT32 loaded = 0;
            op = NULL;
            CHECK(VC(r, 29, PFN_U32Obj)(r, 3, &op) == S_OK && op, "LoadAsync(3)");
            if (op) {
                CHECK(VC(op, 8, PFN_GetU32)(op, &loaded) == S_OK && loaded == 3, "LoadAsync GetResults == 3");
                VC(op, 2, PFN_Rel)(op);
            }
            BYTE dst[3] = { 0, 0, 0 };
            CHECK(VC(r, 14, PFN_RdBytes)(r, 3, dst) == S_OK && dst[0] == 1 && dst[1] == 2 && dst[2] == 3,
                  "ReadBytes == {1, 2, 3}");
            void *oob = (void *)1;
            CHECK(VC(r, 15, PFN_U32Obj)(r, 0xFFFFFFFFu, &oob) == (HRESULT)0x8000000BL && oob == NULL,
                  "ReadBuffer(0xFFFFFFFF) on empty reader -> E_BOUNDS");
            VC(r, 2, PFN_Rel)(r);
        }
    }
    if (is) VC(is, 2, PFN_Rel)(is);
    if (os) VC(os, 2, PFN_Rel)(os);
    if (ras) VC(ras, 2, PFN_Rel)(ras);
    if (stm) VC(stm, 2, PFN_Rel)(stm);
    if (dwf) VC(dwf, 2, PFN_Rel)(dwf);
    if (drf) VC(drf, 2, PFN_Rel)(drf);
    pWindowsDeleteString(c_dw); pWindowsDeleteString(c_st); pWindowsDeleteString(c_dr);
}

/* ---- 10. Globalization Calendar & XmlDocument ---- */
typedef struct { const void **vtbl; LONG refs; int idx; } FakeStrIter;
static HRESULT STDMETHODCALLTYPE fsi_qi(void *t, const GUID *i, void **o) { (void)i; InterlockedIncrement(&((FakeStrIter *)t)->refs); *o = t; return S_OK; }
static ULONG   STDMETHODCALLTYPE fsi_add(void *t) { return (ULONG)InterlockedIncrement(&((FakeStrIter *)t)->refs); }
static ULONG   STDMETHODCALLTYPE fsi_rel(void *t) { return (ULONG)InterlockedDecrement(&((FakeStrIter *)t)->refs); }
static HRESULT STDMETHODCALLTYPE fsi_iids(void *t, ULONG *c, GUID **g) { (void)t; *c = 0; *g = NULL; return S_OK; }
static HRESULT STDMETHODCALLTYPE fsi_rcn(void *t, void **n) { (void)t; *n = NULL; return S_OK; }
static HRESULT STDMETHODCALLTYPE fsi_tl(void *t, int *l) { (void)t; *l = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE fsi_cur(void *t, void **o) { FakeStrIter *f = (FakeStrIter *)t; *o = mk_hs(f->idx == 0 ? L"en-US" : L"fr-FR"); return S_OK; }
static HRESULT STDMETHODCALLTYPE fsi_has(void *t, BYTE *h) { *h = ((FakeStrIter *)t)->idx < 2 ? 1 : 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE fsi_nxt(void *t, BYTE *h) { FakeStrIter *f = (FakeStrIter *)t; if (f->idx < 2) f->idx++; *h = f->idx < 2 ? 1 : 0; return S_OK; }
static const void *kFsiVtbl[9] = {
    (const void *)fsi_qi, (const void *)fsi_add, (const void *)fsi_rel,
    (const void *)fsi_iids, (const void *)fsi_rcn, (const void *)fsi_tl,
    (const void *)fsi_cur, (const void *)fsi_has, (const void *)fsi_nxt
};
static FakeStrIter g_fsi = { kFsiVtbl, 1, 0 };
static HRESULT STDMETHODCALLTYPE fsib_first(void *t, void **out) { (void)t; g_fsi.idx = 0; InterlockedIncrement(&g_fsi.refs); *out = &g_fsi; return S_OK; }
static const void *kFsibVtbl[7] = {
    (const void *)fsi_qi, (const void *)fsi_add, (const void *)fsi_rel,
    (const void *)fsi_iids, (const void *)fsi_rcn, (const void *)fsi_tl,
    (const void *)fsib_first
};

static void test_calendar_and_xml(void)
{
    static const GUID kIID_CalF  = { 0x83f58412, 0xe56b, 0x4c75, { 0xa6,0x6e,0x0f,0x63,0xd5,0x77,0x58,0xa6 } };
    static const GUID kIID_CalId = { 0x80653f68, 0x2cb2, 0x4c1f, { 0xb5,0x90,0xf0,0xf5,0x2b,0xf4,0xfd,0x1a } };
    static const GUID kIID_ClkId = { 0x523805bb, 0x12ec, 0x4f83, { 0xbc,0x31,0xb1,0xb4,0x37,0x6b,0x08,0x08 } };
    void *c1 = mk_hs(L"Windows.Globalization.Calendar");
    void *c2 = mk_hs(L"Windows.Globalization.CalendarIdentifiers");
    void *c3 = mk_hs(L"Windows.Globalization.ClockIdentifiers");
    void *calf = NULL, *calid = NULL, *clkid = NULL;
    CHECK(pRoGetActivationFactory(c1, &kIID_CalF, &calf) == S_OK && calf, "Calendar factory");
    CHECK(pRoGetActivationFactory(c2, &kIID_CalId, &calid) == S_OK && calid, "CalendarIdentifiers statics");
    CHECK(pRoGetActivationFactory(c3, &kIID_ClkId, &clkid) == S_OK && clkid, "ClockIdentifiers statics");
    if (calf && calid && clkid) {
        void *greg = NULL, *clk = NULL, *cal = NULL;
        CHECK(VC(calid, 6, PFN_GetHs)(calid, &greg) == S_OK && hs_eq(greg, L"GregorianCalendar"), "GregorianCalendar");
        CHECK(VC(clkid, 6, PFN_GetHs)(clkid, &clk) == S_OK && hs_eq(clk, L"12HourClock"), "12HourClock");
        FakeStrIter itbl = { kFsibVtbl, 1, 0 };
        CHECK(VC(calf, 7, PFN_CreateCal)(calf, &itbl, greg, clk, &cal) == S_OK && cal, "CreateCalendar");
        if (cal) {
            void *langs = NULL;
            CHECK(VC(cal, 9, PFN_Obj)(cal, &langs) == S_OK && langs, "Calendar::get_Languages");
            if (langs) {
                UINT32 sz = 0; void *l0 = NULL, *l1 = NULL;
                CHECK(VC(langs, 7, PFN_GetU32)(langs, &sz) == S_OK && sz == 2, "Languages Size == 2");
                CHECK(VC(langs, 6, PFN_U32Obj)(langs, 0, &l0) == S_OK && hs_eq(l0, L"en-US"), "Languages[0] == en-US");
                CHECK(VC(langs, 6, PFN_U32Obj)(langs, 1, &l1) == S_OK && hs_eq(l1, L"fr-FR"), "Languages[1] == fr-FR");
                pWindowsDeleteString(l0); pWindowsDeleteString(l1);
                VC(langs, 2, PFN_Rel)(langs);
            }
            VC(cal, 2, PFN_Rel)(cal);
        }
        pWindowsDeleteString(greg); pWindowsDeleteString(clk);
    }
    if (calf) VC(calf, 2, PFN_Rel)(calf);
    if (calid) VC(calid, 2, PFN_Rel)(calid);
    if (clkid) VC(clkid, 2, PFN_Rel)(clkid);
    pWindowsDeleteString(c1); pWindowsDeleteString(c2); pWindowsDeleteString(c3);

    /* XmlDocument */
    static const GUID kIID_XmlDoc   = { 0xf7f3a506, 0x1e87, 0x42d6, { 0xbc,0xfb,0xb8,0xc8,0x09,0xfa,0x54,0x94 } };
    static const GUID kIID_XmlDocIO = { 0x6cd0e74e, 0xee65, 0x4489, { 0x9e,0xbf,0xca,0x43,0xe8,0x7b,0xa6,0x37 } };
    static const GUID kIID_XmlNode  = { 0x1c741d59, 0x2122, 0x47d5, { 0xa8,0x56,0x83,0xf3,0xd4,0x21,0x48,0x75 } };
    static const GUID kIID_XmlSer   = { 0x5cc5b382, 0xe6dd, 0x4991, { 0xab,0xef,0x06,0xd8,0xd2,0xe7,0xbd,0x0c } };
    void *cx = mk_hs(L"Windows.Data.Xml.Dom.XmlDocument");
    void *xobj = NULL;
    CHECK(pRoActivateInstance(cx, &xobj) == S_OK && xobj, "Activate XmlDocument");
    pWindowsDeleteString(cx);
    if (xobj) {
        void *doc = NULL, *io = NULL, *root = NULL;
        CHECK(VC(xobj, 0, PFN_QI)(xobj, &kIID_XmlDoc, &doc) == S_OK && doc, "QI IXmlDocument");
        CHECK(VC(xobj, 0, PFN_QI)(xobj, &kIID_XmlDocIO, &io) == S_OK && io, "QI IXmlDocumentIO");
        if (doc && io) {
            void *xml = mk_hs(L"<html>hello world</html>");
            CHECK(VC(io, 6, PFN_Hs)(io, xml) == S_OK, "XmlDocument::LoadXml");
            pWindowsDeleteString(xml);
            CHECK(VC(doc, 8, PFN_Obj)(doc, &root) == S_OK && root, "get_DocumentElement");
            if (root) {
                void *node = NULL, *ser = NULL, *nm = NULL, *txt = NULL;
                if (VC(root, 0, PFN_QI)(root, &kIID_XmlNode, &node) == S_OK && node) {
                    CHECK(VC(node, 9, PFN_GetHs)(node, &nm) == S_OK && hs_eq(nm, L"html"), "root.NodeName == html");
                    pWindowsDeleteString(nm);
                    VC(node, 2, PFN_Rel)(node);
                }
                if (VC(root, 0, PFN_QI)(root, &kIID_XmlSer, &ser) == S_OK && ser) {
                    CHECK(VC(ser, 7, PFN_GetHs)(ser, &txt) == S_OK && hs_eq(txt, L"hello world"), "root.InnerText == hello world");
                    pWindowsDeleteString(txt);
                    VC(ser, 2, PFN_Rel)(ser);
                }
                VC(root, 2, PFN_Rel)(root);
            }
        }
        if (io) VC(io, 2, PFN_Rel)(io);
        if (doc) VC(doc, 2, PFN_Rel)(doc);
        VC(xobj, 2, PFN_Rel)(xobj);
    }
}

int main(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "load combase.dll");
    if (!cb) return 1;
    pRoInitialize              = (void *)GetProcAddress(cb, "RoInitialize");
    pRoUninitialize            = (void *)GetProcAddress(cb, "RoUninitialize");
    pRoGetActivationFactory    = (void *)GetProcAddress(cb, "RoGetActivationFactory");
    pRoActivateInstance        = (void *)GetProcAddress(cb, "RoActivateInstance");
    pRoOriginateError          = (void *)GetProcAddress(cb, "RoOriginateError");
    pGetRestrictedErrorInfo    = (void *)GetProcAddress(cb, "GetRestrictedErrorInfo");
    pRoGetErrorReportingFlags  = (void *)GetProcAddress(cb, "RoGetErrorReportingFlags");
    pRoSetErrorReportingFlags  = (void *)GetProcAddress(cb, "RoSetErrorReportingFlags");
    pWindowsCreateString       = (void *)GetProcAddress(cb, "WindowsCreateString");
    pWindowsDeleteString       = (void *)GetProcAddress(cb, "WindowsDeleteString");
    pWindowsGetStringRawBuffer = (void *)GetProcAddress(cb, "WindowsGetStringRawBuffer");
    CHECK(pRoInitialize && pRoUninitialize && pRoGetActivationFactory && pRoActivateInstance &&
          pRoOriginateError && pGetRestrictedErrorInfo && pRoGetErrorReportingFlags &&
          pRoSetErrorReportingFlags && pWindowsCreateString && pWindowsDeleteString &&
          pWindowsGetStringRawBuffer, "resolve combase WinRT exports");

    CHECK(pRoInitialize(1 /* RO_INIT_MULTITHREADED */) == S_OK, "RoInitialize(MTA)");

    test_format_messages();
    test_ro_error();
    test_propsys_variants();
    test_xmllite_writer_lite();
    test_property_value();
    test_uri();
    test_memory_buffer();
    test_collections();
    test_streams_async();
    test_calendar_and_xml();

    pRoUninitialize();
    printf("wave_1137: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("WAVE_1137 OK\n");
    return g_fail ? 1 : 0;
}
