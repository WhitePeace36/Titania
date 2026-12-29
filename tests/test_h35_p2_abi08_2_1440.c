/*
 * Bug Hunt 34 + 35 P1/P2 regression test:
 *   1. H35-ABI-08 [P2]: CRT errno preservation across:
 *      - src/wmi.cpp (WQL i64/u64/f64 parsing, CIM_UINT64/SINT64 BSTR Put, firmware tables, WMI collect)
 *      - src/wmiutils.cpp (IWbemPath::SetText signed/unsigned/overflow numeric keys)
 *      - src/propsys.cpp (PropVariantChangeType unsigned/overflow string parse, PropVariantCompareEx float parse)
 *      - src/mfplat.cpp (PropVariantToInt64/UInt64/Double string & overflow parsing)
 *      - src/winmm_mci.cpp (mciSendStringW decimal, colon-packed, hex ptr, signed & overflow parsing)
 *      - src/webservices_xml.cpp (WsReadValue INT64/UINT64/DOUBLE + overflow parsing)
 *   2. H35-UNIFY-08 + H32-ABI-06 [P2] (src/d2d1_effect.cpp):
 *      - ID2D1Effect::SetInputCount uses tt::can_alloc_hw (no /proc/meminfo fopen, rejects absurd huge counts with E_OUTOFMEMORY).
 *   3. H34-AV-04 + H34-AV-07 [P1/P2] (src/mscms.cpp):
 *      - DccwCreateDisplayProfileAssociationList / ColorCplLoadAssociationList probe/poke + rollback on read-only out-ptr
 *        and rehash stress across libstdc++ bucket boundaries on g_dccw_lists and sibling maps.
 */
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <propidl.h>
#include <wbemidl.h>
#include <webservices.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static volatile LONG g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

static const GUID kCLSID_WbemLocator = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
static const GUID kIID_IWbemLocator  = { 0xdc12a687, 0x737f, 0x11cf, { 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
static const GUID kCLSID_WbemDefPath = { 0xcf4cc405, 0xe2c5, 0x4ddd, { 0xb3, 0xce, 0x5e, 0x75, 0x82, 0xd8, 0xc9, 0xfa } };
static const GUID kIID_IWbemPath     = { 0x3bc15af2, 0x736c, 0x477e, { 0x9e, 0x51, 0x23, 0x8a, 0xf8, 0x66, 0x7d, 0xcc } };

static const GUID kIID_IUnknown            = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_ID2D1Factory1       = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID kIID_ID3D11Device        = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID kIID_ID3D11Device1       = { 0xa04bfb29, 0x08ef, 0x43d6, { 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86 } };
static const GUID kIID_ID3D11DeviceContext1= { 0xbb2c6faa, 0xb5fb, 0x4082, { 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1 } };
static const GUID kIID_IDXGIDevice         = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };
static const GUID kCLSID_D2D1Composite     = { 0x48fc9f51, 0xf6ac, 0x48f1, { 0x8b, 0x58, 0x3b, 0x28, 0xac, 0x46, 0xf7, 0x6d } };

static int guid_eq(const GUID *a, const GUID *b) { return a && b && memcmp(a, b, sizeof(GUID)) == 0; }
static void *vt_slot(void *obj, int slot) { return (*(void ***)obj)[slot]; }
static ULONG com_rel(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 2))(p) : 0; }

/* ----------------------------------------------------------------------------
 * 1. H35-ABI-08: WMI & WmiUtils errno preservation
 * ---------------------------------------------------------------------------- */
static void test_wmi_and_wmiutils_errno(void)
{
    /* Firmware tables in src/wmi.cpp */
    DWORD ids[64];
    errno = EACCES;
    UINT n = EnumSystemFirmwareTables(0x41435049u /* 'ACPI' */, ids, sizeof(ids));
    CHECK(n > 0 && errno == EACCES, "EnumSystemFirmwareTables clobbered errno=%d (n=%u)", errno, n);

    BYTE fw[64];
    errno = EACCES;
    n = GetSystemFirmwareTable(0x41435049u /* 'ACPI' */, 0, fw, sizeof(fw));
    CHECK(errno == EACCES, "GetSystemFirmwareTable(ACPI) clobbered errno=%d (n=%u)", errno, n);

    errno = EACCES;
    n = GetSystemFirmwareTable(0x52534D42u /* 'RSMB' */, 0, fw, sizeof(fw));
    CHECK(errno == EACCES, "GetSystemFirmwareTable(RSMB) clobbered errno=%d (n=%u)", errno, n);

    /* WMI WQL numeric comparisons & Put(CIM_UINT64/CIM_SINT64) */
    IWbemLocator *loc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &kIID_IWbemLocator, (void **)&loc);
    CHECK(SUCCEEDED(hr) && loc != NULL, "CoCreateInstance(WbemLocator) hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && loc) {
        BSTR ns = SysAllocString(L"ROOT\\CIMV2");
        IWbemServices *svc = NULL;
        hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
        SysFreeString(ns);
        CHECK(SUCCEEDED(hr) && svc != NULL, "ConnectServer hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && svc) {
            BSTR wql = SysAllocString(L"WQL");
            const wchar_t *queries[] = {
                L"SELECT * FROM Win32_Process WHERE ProcessId >= 0 AND WorkingSetSize >= 0",
                L"SELECT * FROM Win32_OperatingSystem WHERE BuildNumber > 0",
                L"SELECT * FROM Win32_Processor WHERE LoadPercentage >= 0",
                L"SELECT * FROM Win32_PhysicalMemory WHERE Capacity >= 0",
                L"SELECT * FROM Win32_NetworkAdapter",
                L"SELECT * FROM Win32_Bus"
            };
            for (size_t i = 0; i < sizeof(queries) / sizeof(queries[0]); ++i) {
                BSTR q = SysAllocString(queries[i]);
                IEnumWbemClassObject *en = NULL;
                errno = EACCES;
                hr = IWbemServices_ExecQuery(svc, wql, q, WBEM_FLAG_FORWARD_ONLY, NULL, &en);
                CHECK(SUCCEEDED(hr) && errno == EACCES, "WMI query[%u] hr=0x%lx errno=%d", (unsigned)i, (unsigned long)hr, errno);
                if (en) {
                    IWbemClassObject *obj = NULL;
                    ULONG got = 0;
                    errno = EACCES;
                    (void)IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &got);
                    CHECK(errno == EACCES, "WMI Next[%u] clobbered errno=%d", (unsigned)i, errno);
                    if (obj) {
                        if (i == 0) {
                            /* Exercise put_prop_from_variant CIM_UINT64/CIM_SINT64 BSTR parsing */
                            VARIANT v;
                            VariantInit(&v);
                            v.vt = VT_BSTR;
                            v.bstrVal = SysAllocString(L"18446744073709551615");
                            errno = EACCES;
                            hr = IWbemClassObject_Put(obj, L"TestU64", 0, &v, CIM_UINT64);
                            CHECK(SUCCEEDED(hr) && errno == EACCES, "Put(CIM_UINT64) hr=0x%lx errno=%d", (unsigned long)hr, errno);
                            VariantClear(&v);

                            v.vt = VT_BSTR;
                            v.bstrVal = SysAllocString(L"-9223372036854775807");
                            errno = EACCES;
                            hr = IWbemClassObject_Put(obj, L"TestS64", 0, &v, CIM_SINT64);
                            CHECK(SUCCEEDED(hr) && errno == EACCES, "Put(CIM_SINT64) hr=0x%lx errno=%d", (unsigned long)hr, errno);
                            VariantClear(&v);

                            v.vt = VT_BSTR;
                            v.bstrVal = SysAllocString(L"99999999999999999999999999999");
                            errno = EACCES;
                            hr = IWbemClassObject_Put(obj, L"TestU64Ovf", 0, &v, CIM_UINT64);
                            CHECK(FAILED(hr) && errno == EACCES, "Put(CIM_UINT64 overflow) hr=0x%lx errno=%d", (unsigned long)hr, errno);
                            VariantClear(&v);
                        }
                        IWbemClassObject_Release(obj);
                    }
                    IEnumWbemClassObject_Release(en);
                }
                SysFreeString(q);
            }
            SysFreeString(wql);
            IWbemServices_Release(svc);
        }
        IWbemLocator_Release(loc);
    }

    /* src/wmiutils.cpp: IWbemPath::SetText (vtable slot 3) */
    void *wpath = NULL;
    hr = CoCreateInstance(&kCLSID_WbemDefPath, NULL, CLSCTX_INPROC_SERVER, &kIID_IWbemPath, &wpath);
    CHECK(SUCCEEDED(hr) && wpath != NULL, "CoCreateInstance(WbemDefPath) hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && wpath) {
        typedef HRESULT (WINAPI *set_text_fn)(void *, ULONG, LPCWSTR);
        set_text_fn fn_set = (set_text_fn)vt_slot(wpath, 3);

        errno = EACCES;
        hr = fn_set(wpath, 0x0004 /* WBEMPATH_CREATE_ACCEPT_ALL */,
                    L"MyClass.Neg=-42,Big=18446744073709551615,Hex=0x1234");
        CHECK(SUCCEEDED(hr) && errno == EACCES, "IWbemPath::SetText valid hr=0x%lx errno=%d", (unsigned long)hr, errno);

        errno = EACCES;
        hr = fn_set(wpath, 0x0004, L"MyClass.Ovf=99999999999999999999999999999,NegOvf=-99999999999999999999999999999");
        CHECK(errno == EACCES, "IWbemPath::SetText overflow clobbered errno=%d (hr=0x%lx)", errno, (unsigned long)hr);

        com_rel(wpath);
    }
}

/* ----------------------------------------------------------------------------
 * 2. H35-ABI-08: propsys, mfplat, winmm_mci, webservices_xml errno preservation
 * ---------------------------------------------------------------------------- */
static void test_propsys_mfplat_mci_ws_errno(void)
{
    /* src/propsys.cpp */
    HMODULE hps = LoadLibraryA("propsys.dll");
    CHECK(hps != NULL, "LoadLibrary(propsys.dll)");
    if (hps) {
        typedef HRESULT (WINAPI *pv_change_t)(PROPVARIANT *, const PROPVARIANT *, int, VARTYPE);
        typedef int (WINAPI *pv_cmp_t)(const PROPVARIANT *, const PROPVARIANT *, int, int);
        pv_change_t fn_change = (pv_change_t)GetProcAddress(hps, "PropVariantChangeType");
        pv_cmp_t fn_cmp = (pv_cmp_t)GetProcAddress(hps, "PropVariantCompareEx");
        CHECK(fn_change != NULL && fn_cmp != NULL, "propsys exports");
        if (fn_change) {
            PROPVARIANT src, dst;
            memset(&src, 0, sizeof(src));
            memset(&dst, 0, sizeof(dst));
            src.vt = VT_LPWSTR;
            src.pwszVal = (LPWSTR)L"0x1234";
            errno = EACCES;
            HRESULT hr = fn_change(&dst, &src, 0, VT_UI8);
            CHECK(SUCCEEDED(hr) && dst.uhVal.QuadPart == 0x1234ULL && errno == EACCES,
                  "PropVariantChangeType(UI8) hr=0x%lx val=%llu errno=%d",
                  (unsigned long)hr, (unsigned long long)dst.uhVal.QuadPart, errno);

            src.pwszVal = (LPWSTR)L"99999999999999999999999999999";
            errno = EACCES;
            hr = fn_change(&dst, &src, 0, VT_UI8);
            CHECK(FAILED(hr) && errno == EACCES,
                  "PropVariantChangeType(UI8 overflow) hr=0x%lx errno=%d", (unsigned long)hr, errno);
        }
        if (fn_cmp) {
            PROPVARIANT a, b;
            memset(&a, 0, sizeof(a));
            memset(&b, 0, sizeof(b));
            a.vt = VT_LPWSTR; a.pwszVal = (LPWSTR)L"1e500";
            b.vt = VT_R8; b.dblVal = 3.14;
            errno = EACCES;
            (void)fn_cmp(&a, &b, 0, 0);
            CHECK(errno == EACCES, "PropVariantCompareEx(float overflow) clobbered errno=%d", errno);
        }
    }

    /* src/mfplat.cpp (TT_EXPORTS("propsys", propsys_convert, PropVariantTo*)) */
    if (hps) {
        typedef HRESULT (WINAPI *pv_i64_t)(const PROPVARIANT *, LONGLONG *);
        typedef HRESULT (WINAPI *pv_u64_t)(const PROPVARIANT *, ULONGLONG *);
        typedef HRESULT (WINAPI *pv_dbl_t)(const PROPVARIANT *, double *);
        pv_i64_t fn_i64 = (pv_i64_t)GetProcAddress(hps, "PropVariantToInt64");
        pv_u64_t fn_u64 = (pv_u64_t)GetProcAddress(hps, "PropVariantToUInt64");
        pv_dbl_t fn_dbl = (pv_dbl_t)GetProcAddress(hps, "PropVariantToDouble");
        CHECK(fn_i64 && fn_u64 && fn_dbl, "mfplat/propsys PropVariantTo* exports");
        if (fn_i64 && fn_u64 && fn_dbl) {
            PROPVARIANT pv;
            memset(&pv, 0, sizeof(pv));
            pv.vt = VT_LPWSTR;

            LONGLONG iv = 0;
            pv.pwszVal = (LPWSTR)L"-123456";
            errno = EACCES;
            HRESULT hr = fn_i64(&pv, &iv);
            CHECK(SUCCEEDED(hr) && iv == -123456LL && errno == EACCES, "mfplat PropVariantToInt64 errno=%d", errno);

            /* Hits ERANGE on strtoll then succeeds via strtoull */
            ULONGLONG uv = 0;
            pv.pwszVal = (LPWSTR)L"18446744073709551615";
            errno = EACCES;
            hr = fn_u64(&pv, &uv);
            CHECK(SUCCEEDED(hr) && uv == 18446744073709551615ULL && errno == EACCES, "mfplat PropVariantToUInt64 max errno=%d", errno);

            /* Overflow ERANGE on both strtoll and strtoull */
            pv.pwszVal = (LPWSTR)L"99999999999999999999999999999";
            errno = EACCES;
            hr = fn_u64(&pv, &uv);
            CHECK(FAILED(hr) && errno == EACCES, "mfplat PropVariantToUInt64 overflow errno=%d", errno);

            /* strtod ERANGE */
            double dv = 0.0;
            pv.pwszVal = (LPWSTR)L"1e500";
            errno = EACCES;
            (void)fn_dbl(&pv, &dv);
            CHECK(errno == EACCES, "mfplat PropVariantToDouble overflow errno=%d", errno);
        }
    }

    /* src/winmm_mci.cpp */
    HMODULE hmm = LoadLibraryA("winmm.dll");
    CHECK(hmm != NULL, "LoadLibrary(winmm.dll)");
    if (hmm) {
        typedef DWORD (WINAPI *mci_send_w_t)(LPCWSTR, LPWSTR, UINT, HWND);
        mci_send_w_t fn_mci = (mci_send_w_t)GetProcAddress(hmm, "mciSendStringW");
        CHECK(fn_mci != NULL, "mciSendStringW export");
        if (fn_mci) {
            const wchar_t *cmds[] = {
                L"seek nonexistent to 12345",
                L"seek nonexistent to 1:2:3",
                L"seek nonexistent to 99999999999999999999999999999",
                L"window nonexistent handle 0x1000",
                L"put nonexistent destination at -10 -20 100 100"
            };
            for (size_t i = 0; i < sizeof(cmds) / sizeof(cmds[0]); ++i) {
                errno = EACCES;
                (void)fn_mci(cmds[i], NULL, 0, NULL);
                CHECK(errno == EACCES, "mciSendStringW[%u] clobbered errno=%d", (unsigned)i, errno);
            }
        }
    }

    /* src/webservices_xml.cpp */
    HMODULE hws = LoadLibraryA("webservices.dll");
    CHECK(hws != NULL, "LoadLibrary(webservices.dll)");
    if (hws) {
        typedef HRESULT (WINAPI *cr_t)(const WS_XML_READER_PROPERTY *, ULONG, WS_XML_READER **, WS_ERROR *);
        typedef void (WINAPI *fr_t)(WS_XML_READER *);
        typedef HRESULT (WINAPI *si_t)(WS_XML_READER *, const WS_XML_READER_ENCODING *, const WS_XML_READER_INPUT *, const WS_XML_READER_PROPERTY *, ULONG, WS_ERROR *);
        typedef HRESULT (WINAPI *rts_t)(WS_XML_READER *, const WS_XML_STRING *, const WS_XML_STRING *, BOOL *, WS_ERROR *);
        typedef HRESULT (WINAPI *rse_t)(WS_XML_READER *, WS_ERROR *);
        typedef HRESULT (WINAPI *ree_t)(WS_XML_READER *, WS_ERROR *);
        typedef HRESULT (WINAPI *rv_t)(WS_XML_READER *, WS_VALUE_TYPE, void *, ULONG, WS_ERROR *);
        cr_t fn_cr = (cr_t)GetProcAddress(hws, "WsCreateReader");
        fr_t fn_fr = (fr_t)GetProcAddress(hws, "WsFreeReader");
        si_t fn_si = (si_t)GetProcAddress(hws, "WsSetInput");
        rts_t fn_rts = (rts_t)GetProcAddress(hws, "WsReadToStartElement");
        rse_t fn_rse = (rse_t)GetProcAddress(hws, "WsReadStartElement");
        ree_t fn_ree = (ree_t)GetProcAddress(hws, "WsReadEndElement");
        rv_t fn_rv = (rv_t)GetProcAddress(hws, "WsReadValue");
        CHECK(fn_cr && fn_fr && fn_si && fn_rts && fn_rse && fn_ree && fn_rv, "webservices XML exports");
        if (fn_cr && fn_fr && fn_si && fn_rts && fn_rse && fn_ree && fn_rv) {
            const char xml[] = "<r><i>-12345</i><u>18446744073709551615</u><o>999999999999999999999999999</o><f>1e500</f></r>";
            WS_XML_READER *rdr = NULL;
            HRESULT hr = fn_cr(NULL, 0, &rdr, NULL);
            CHECK(SUCCEEDED(hr) && rdr != NULL, "WsCreateReader hr=0x%lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && rdr) {
                WS_XML_READER_TEXT_ENCODING enc = { { WS_XML_READER_ENCODING_TYPE_TEXT }, WS_CHARSET_AUTO };
                WS_XML_READER_BUFFER_INPUT inp = { { WS_XML_READER_INPUT_TYPE_BUFFER }, (void *)xml, (ULONG)(sizeof(xml) - 1) };
                hr = fn_si(rdr, &enc.encoding, &inp.input, NULL, 0, NULL);
                CHECK(SUCCEEDED(hr), "WsSetInput hr=0x%lx", (unsigned long)hr);

                WS_XML_STRING ns = { 0, NULL };
                WS_XML_STRING sr = { 1, (BYTE *)"r" };
                WS_XML_STRING si = { 1, (BYTE *)"i" };
                WS_XML_STRING su = { 1, (BYTE *)"u" };
                WS_XML_STRING so = { 1, (BYTE *)"o" };
                WS_XML_STRING sf = { 1, (BYTE *)"f" };

                hr = fn_rts(rdr, &sr, &ns, NULL, NULL);
                if (SUCCEEDED(hr)) hr = fn_rse(rdr, NULL);
                CHECK(SUCCEEDED(hr), "enter <r> hr=0x%lx", (unsigned long)hr);

                int64_t iv = 0;
                hr = fn_rts(rdr, &si, &ns, NULL, NULL);
                if (SUCCEEDED(hr)) hr = fn_rse(rdr, NULL);
                errno = EACCES;
                if (SUCCEEDED(hr)) hr = fn_rv(rdr, WS_INT64_VALUE_TYPE, &iv, sizeof(iv), NULL);
                CHECK(SUCCEEDED(hr) && iv == -12345 && errno == EACCES, "WsReadValue(INT64) hr=0x%lx errno=%d", (unsigned long)hr, errno);
                if (SUCCEEDED(hr)) (void)fn_ree(rdr, NULL);

                uint64_t uv = 0;
                hr = fn_rts(rdr, &su, &ns, NULL, NULL);
                if (SUCCEEDED(hr)) hr = fn_rse(rdr, NULL);
                errno = EACCES;
                if (SUCCEEDED(hr)) hr = fn_rv(rdr, WS_UINT64_VALUE_TYPE, &uv, sizeof(uv), NULL);
                CHECK(SUCCEEDED(hr) && uv == 18446744073709551615ULL && errno == EACCES, "WsReadValue(UINT64) hr=0x%lx errno=%d", (unsigned long)hr, errno);
                if (SUCCEEDED(hr)) (void)fn_ree(rdr, NULL);

                int64_t ov = 0;
                hr = fn_rts(rdr, &so, &ns, NULL, NULL);
                if (SUCCEEDED(hr)) hr = fn_rse(rdr, NULL);
                errno = EACCES;
                if (SUCCEEDED(hr)) hr = fn_rv(rdr, WS_INT64_VALUE_TYPE, &ov, sizeof(ov), NULL);
                CHECK(FAILED(hr) && errno == EACCES, "WsReadValue(INT64 overflow) hr=0x%lx errno=%d", (unsigned long)hr, errno);

                /* Re-init reader for float overflow test after previous error */
                hr = fn_si(rdr, &enc.encoding, &inp.input, NULL, 0, NULL);
                double dv = 0.0;
                if (SUCCEEDED(hr)) hr = fn_rts(rdr, &sf, &ns, NULL, NULL);
                if (SUCCEEDED(hr)) hr = fn_rse(rdr, NULL);
                errno = EACCES;
                if (SUCCEEDED(hr)) hr = fn_rv(rdr, WS_DOUBLE_VALUE_TYPE, &dv, sizeof(dv), NULL);
                CHECK(errno == EACCES, "WsReadValue(DOUBLE overflow) clobbered errno=%d (hr=0x%lx)", errno, (unsigned long)hr);

                fn_fr(rdr);
            }
        }
    }
}

/* ----------------------------------------------------------------------------
 * 3. H35-UNIFY-08 + H32-ABI-06: d2d1_effect.cpp uses tt::can_alloc_hw
 * ---------------------------------------------------------------------------- */
typedef struct MockD3D { void **vt; LONG refs; int kind; } MockD3D;
static void *g_dev_vt[64];
static void *g_ctx_vt[140];
static void *g_res_vt[8];

static MockD3D *md3d_new(void **vt, int kind)
{
    MockD3D *o = (MockD3D *)calloc(1, sizeof *o);
    o->vt = vt; o->refs = 1; o->kind = kind;
    return o;
}
static ULONG WINAPI md3d_addref(MockD3D *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI md3d_release(MockD3D *o) { LONG r = InterlockedDecrement(&o->refs); if (!r) free(o); return (ULONG)r; }
static HRESULT WINAPI md3d_qi(MockD3D *o, const GUID *iid, void **out)
{
    *out = NULL;
    if (guid_eq(iid, &kIID_IUnknown)) { md3d_addref(o); *out = o; return S_OK; }
    if (o->kind == 1 && (guid_eq(iid, &kIID_ID3D11Device) || guid_eq(iid, &kIID_ID3D11Device1) || guid_eq(iid, &kIID_IDXGIDevice))) {
        md3d_addref(o); *out = o; return S_OK;
    }
    if (o->kind == 2 && guid_eq(iid, &kIID_ID3D11DeviceContext1)) { md3d_addref(o); *out = o; return S_OK; }
    return E_NOINTERFACE;
}
static HRESULT WINAPI md3d_create_buf(MockD3D *d, const void *desc, const void *init, void **out) { (void)d; (void)desc; (void)init; *out = md3d_new(g_res_vt, 3); return S_OK; }
static HRESULT WINAPI md3d_create_shader(MockD3D *d, const void *code, SIZE_T n, void *cl, void **out) { (void)d; (void)code; (void)n; (void)cl; *out = md3d_new(g_res_vt, 3); return S_OK; }
static HRESULT WINAPI md3d_create_state(MockD3D *d, const void *desc, void **out) { (void)d; (void)desc; *out = md3d_new(g_res_vt, 3); return S_OK; }
static UINT WINAPI md3d_fl(MockD3D *d) { (void)d; return 0xb000; }
static HRESULT WINAPI md3d_removed(MockD3D *d) { (void)d; return S_OK; }
static void WINAPI md3d_imm_ctx(MockD3D *d, void **out) { (void)d; *out = md3d_new(g_ctx_vt, 2); }
static HRESULT WINAPI md3d_ctx_state(MockD3D *d, UINT f, const UINT *fl, UINT n, UINT sdk, const GUID *iid, UINT *ch, void **out)
{ (void)d; (void)f; (void)fl; (void)n; (void)sdk; (void)iid; if (ch) *ch = 0xb000; *out = md3d_new(g_res_vt, 3); return S_OK; }

static void test_d2d1_effect_can_alloc_hw(void)
{
    g_res_vt[0] = (void *)md3d_qi; g_res_vt[1] = (void *)md3d_addref; g_res_vt[2] = (void *)md3d_release;
    g_ctx_vt[0] = (void *)md3d_qi; g_ctx_vt[1] = (void *)md3d_addref; g_ctx_vt[2] = (void *)md3d_release;
    g_dev_vt[0] = (void *)md3d_qi; g_dev_vt[1] = (void *)md3d_addref; g_dev_vt[2] = (void *)md3d_release;
    g_dev_vt[3] = (void *)md3d_create_buf; g_dev_vt[5] = (void *)md3d_create_buf;
    g_dev_vt[7] = (void *)md3d_create_buf; g_dev_vt[9] = (void *)md3d_create_buf;
    g_dev_vt[12] = (void *)md3d_create_shader; g_dev_vt[15] = (void *)md3d_create_shader;
    g_dev_vt[20] = (void *)md3d_create_state; g_dev_vt[22] = (void *)md3d_create_state;
    g_dev_vt[23] = (void *)md3d_create_state;
    g_dev_vt[37] = (void *)md3d_fl; g_dev_vt[39] = (void *)md3d_removed;
    g_dev_vt[40] = (void *)md3d_imm_ctx; g_dev_vt[47] = (void *)md3d_ctx_state;

    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibrary(d2d1.dll)");
    if (!hd2d) return;
    typedef HRESULT (WINAPI *cf_t)(int, const GUID *, const void *, void **);
    cf_t fn_cf = (cf_t)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(fn_cf != NULL, "D2D1CreateFactory export");
    if (!fn_cf) return;

    void *fac = NULL;
    HRESULT hr = fn_cf(0 /* SINGLE_THREADED */, &kIID_ID2D1Factory1, NULL, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !fac) return;

    MockD3D *dxgi = md3d_new(g_dev_vt, 1);
    void *dev = NULL;
    /* ID2D1Factory1::CreateDevice is vtable slot 17 */
    hr = ((HRESULT (WINAPI *)(void *, void *, void **))vt_slot(fac, 17))(fac, dxgi, &dev);
    CHECK(SUCCEEDED(hr) && dev != NULL, "CreateDevice hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && dev) {
        void *dc = NULL;
        /* ID2D1Device::CreateDeviceContext is vtable slot 4 */
        hr = ((HRESULT (WINAPI *)(void *, UINT32, void **))vt_slot(dev, 4))(dev, 0, &dc);
        CHECK(SUCCEEDED(hr) && dc != NULL, "CreateDeviceContext hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && dc) {
            void *eff = NULL;
            /* ID2D1DeviceContext::CreateEffect is vtable slot 63 */
            hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(dc, 63))(dc, &kCLSID_D2D1Composite, &eff);
            CHECK(SUCCEEDED(hr) && eff != NULL, "CreateEffect(Composite) hr=0x%lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && eff) {
                /* ID2D1Effect::SetInputCount is vtable slot 15; GetInputCount is slot 17 */
                typedef HRESULT (WINAPI *set_ic_t)(void *, UINT32);
                typedef UINT32 (WINAPI *get_ic_t)(void *);
                set_ic_t fn_sic = (set_ic_t)vt_slot(eff, 15);
                get_ic_t fn_gic = (get_ic_t)vt_slot(eff, 17);

                hr = fn_sic(eff, 4);
                CHECK(SUCCEEDED(hr) && fn_gic(eff) == 4, "SetInputCount(4) hr=0x%lx got=%u", (unsigned long)hr, (unsigned)fn_gic(eff));

                /* Absurd count (~100 GiB input_names + ptr vector on x64, overflow on i386) rejected cleanly by tt::can_alloc_hw */
                errno = EACCES;
                hr = fn_sic(eff, 0xFFFFFFFFu);
                CHECK(hr == E_OUTOFMEMORY && fn_gic(eff) == 4 && errno == EACCES,
                      "SetInputCount(0xFFFFFFFF) expected E_OUTOFMEMORY, got hr=0x%lx count=%u errno=%d",
                      (unsigned long)hr, (unsigned)fn_gic(eff), errno);

                com_rel(eff);
            }
            com_rel(dc);
        }
        com_rel(dev);
    }
    md3d_release(dxgi);
    com_rel(fac);
}

/* ----------------------------------------------------------------------------
 * 4. H34-AV-04 + H34-AV-07: mscms.cpp map OOM probes & tt_poke_copy rollback
 * ---------------------------------------------------------------------------- */
static void test_mscms_maps_and_poke(void)
{
    HMODULE hcms = LoadLibraryA("mscms.dll");
    CHECK(hcms != NULL, "LoadLibrary(mscms.dll)");
    if (!hcms) return;

    typedef HRESULT (WINAPI *dccw_create_t)(void **);
    typedef HRESULT (WINAPI *dccw_rel_t)(void *);
    typedef HRESULT (WINAPI *dccw_get_t)(LPCWSTR, void *, DWORD *);
    typedef HRESULT (WINAPI *dccw_set_t)(LPCWSTR, void *, DWORD);
    typedef HRESULT (WINAPI *cpl_load_t)(DWORD, LPCWSTR, DWORD, DWORD, void **);
    typedef HRESULT (WINAPI *cpl_save_t)(DWORD, LPCWSTR, DWORD, DWORD, void *);
    typedef HRESULT (WINAPI *cpl_merge_t)(void *, void *);
    typedef HRESULT (WINAPI *cpl_ovw_t)(LPCWSTR, DWORD);
    typedef HRESULT (WINAPI *cpl_rst_t)(LPCWSTR, DWORD);
    typedef HANDLE  (WINAPI *open_disp_t)(LPCWSTR, LPCWSTR, DWORD, DWORD);
    typedef BOOL    (WINAPI *close_disp_t)(HANDLE);
    typedef BOOL    (WINAPI *wcs_set_pu_t)(LPCWSTR, DWORD, BOOL);
    typedef BOOL    (WINAPI *wcs_set_dp_t)(int, LPCWSTR, int, int, DWORD, LPCWSTR);
    typedef BOOL    (WINAPI *int_set_cfg_t)(LPCWSTR, LPCWSTR, DWORD, DWORD, void *, DWORD);
    typedef BOOL    (WINAPI *int_ref_cal_t)(LPCWSTR, DWORD);

    dccw_create_t fn_create = (dccw_create_t)GetProcAddress(hcms, "DccwCreateDisplayProfileAssociationList");
    dccw_rel_t    fn_rel    = (dccw_rel_t)GetProcAddress(hcms, "DccwReleaseDisplayProfileAssociationList");
    dccw_get_t    fn_get    = (dccw_get_t)GetProcAddress(hcms, "DccwGetDisplayProfileAssociationList");
    dccw_set_t    fn_set    = (dccw_set_t)GetProcAddress(hcms, "DccwSetDisplayProfileAssociationList");
    cpl_load_t    fn_load   = (cpl_load_t)GetProcAddress(hcms, "ColorCplLoadAssociationList");
    cpl_save_t    fn_save   = (cpl_save_t)GetProcAddress(hcms, "ColorCplSaveAssociationList");
    cpl_merge_t   fn_merge  = (cpl_merge_t)GetProcAddress(hcms, "ColorCplMergeAssociationLists");
    cpl_ovw_t     fn_ovw    = (cpl_ovw_t)GetProcAddress(hcms, "ColorCplOverwritePerUserAssociationList");
    cpl_rst_t     fn_rst    = (cpl_rst_t)GetProcAddress(hcms, "ColorCplResetSystemWideAssociationListChangedWarning");
    open_disp_t   fn_odisp  = (open_disp_t)GetProcAddress(hcms, "OpenDisplay");
    close_disp_t  fn_cdisp  = (close_disp_t)GetProcAddress(hcms, "CloseDisplay");
    wcs_set_pu_t  fn_wpu    = (wcs_set_pu_t)GetProcAddress(hcms, "WcsSetUsePerUserProfiles");
    wcs_set_dp_t  fn_wdp    = (wcs_set_dp_t)GetProcAddress(hcms, "WcsSetDefaultColorProfile");
    int_set_cfg_t fn_scfg   = (int_set_cfg_t)GetProcAddress(hcms, "InternalSetDeviceConfig");
    int_ref_cal_t fn_rcal   = (int_ref_cal_t)GetProcAddress(hcms, "InternalRefreshCalibration");

    CHECK(fn_create && fn_rel && fn_get && fn_set && fn_load && fn_save && fn_merge && fn_ovw && fn_rst,
          "mscms DCCW/ColorCpl exports");
    if (!fn_create || !fn_rel || !fn_load || !fn_save) return;

    /* Read-only output pointer must fail cleanly with E_INVALIDARG */
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page");
    if (ro_page) {
        DWORD oldp = 0;
        VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);
        HRESULT hr = fn_create((void **)ro_page);
        CHECK(hr == E_INVALIDARG, "DccwCreate(RO) expected E_INVALIDARG, got 0x%lx", (unsigned long)hr);
        hr = fn_load(0, L"DISPLAY_H35", 0, 0, (void **)ro_page);
        CHECK(hr == E_INVALIDARG, "ColorCplLoad(RO) expected E_INVALIDARG, got 0x%lx", (unsigned long)hr);
        VirtualFree(ro_page, 0, MEM_RELEASE);
    }

    /* Rehash stress across libstdc++ prime bucket jumps (13 -> 29 -> 59 -> 127) */
    void *lists[96] = { 0 };
    for (int i = 0; i < 96; ++i) {
        HRESULT hr = (i & 1)
            ? fn_load(0, L"DISPLAY_H35", 0, 0, &lists[i])
            : fn_create(&lists[i]);
        CHECK(SUCCEEDED(hr) && lists[i] != NULL, "create/load list[%d] hr=0x%lx", i, (unsigned long)hr);
    }
    CHECK(SUCCEEDED(fn_save(0, L"DISPLAY_H35", 0, 0, lists[0])), "ColorCplSaveAssociationList");
    CHECK(SUCCEEDED(fn_merge(lists[0], lists[1])), "ColorCplMergeAssociationLists");
    CHECK(SUCCEEDED(fn_ovw(L"DISPLAY_H35", 0)), "ColorCplOverwritePerUserAssociationList");
    CHECK(SUCCEEDED(fn_rst(L"DISPLAY_H35", 0)), "ColorCplResetSystemWideAssociationListChangedWarning");
    CHECK(SUCCEEDED(fn_set(L"DISPLAY_H35", lists[0], 0)), "DccwSetDisplayProfileAssociationList");
    DWORD cnt = 999;
    CHECK(SUCCEEDED(fn_get(L"DISPLAY_H35", lists[1], &cnt)) && cnt == 0, "DccwGetDisplayProfileAssociationList cnt=%lu", (unsigned long)cnt);
    for (int i = 0; i < 96; ++i) {
        if (lists[i]) CHECK(SUCCEEDED(fn_rel(lists[i])), "release list[%d]", i);
    }

    /* Sibling maps in mscms.cpp */
    if (fn_odisp && fn_cdisp) {
        HANDLE disps[32] = { 0 };
        for (int i = 0; i < 32; ++i) {
            wchar_t nm[32];
            swprintf(nm, 32, L"DISP_%d", i);
            disps[i] = fn_odisp(NULL, nm, 0, 0);
            CHECK(disps[i] != NULL, "OpenDisplay[%d]", i);
        }
        for (int i = 0; i < 32; ++i) {
            if (disps[i]) CHECK(fn_cdisp(disps[i]), "CloseDisplay[%d]", i);
        }
    }
    if (fn_wpu && fn_wdp && fn_scfg && fn_rcal) {
        BYTE cfg[16] = { 1, 2, 3, 4 };
        for (int i = 0; i < 20; ++i) {
            wchar_t dev[32];
            swprintf(dev, 32, L"DEV_%d", i);
            CHECK(fn_wpu(dev, 0, TRUE), "WcsSetUsePerUserProfiles[%d]", i);
            CHECK(fn_wdp(1, dev, 0, 0, 0, L"sRGB Color Space Profile.icm"), "WcsSetDefaultColorProfile[%d]", i);
            CHECK(fn_scfg(NULL, dev, 0, 0, cfg, sizeof(cfg)), "InternalSetDeviceConfig[%d]", i);
            CHECK(fn_rcal(dev, 0), "InternalRefreshCalibration[%d]", i);
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_wmi_and_wmiutils_errno();
    test_propsys_mfplat_mci_ws_errno();
    test_d2d1_effect_can_alloc_hw();
    test_mscms_maps_and_poke();

    CoUninitialize();
    if (g_fails != 0) {
        printf("TEST_H35_P2_ABI08_2_1440 FAILED (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H35_P2_ABI08_2_1440 OK\n");
    return 0;
}
