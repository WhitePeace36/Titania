/*
 * Wave 1211: Wave #22 sweep103 Win11 26100 parity regression test (x64 & x86)
 * for all 11 DLLs in src/snmp_net_ext.cpp:
 *  - wsdapi.dll: WSDCreateHttpAddress / WSDCreateHttpMessageParameters (COM objects + NULL E_POINTER),
 *    WSDXMLGetNameFromBuiltinNamespace builtin whitelist, WSDUriEncode/Decode empty string E_INVALIDARG
 *  - snmpapi.dll: SnmpUtilAnsiToUnicode / SnmpUtilUnicodeToAnsi (pSrc, ppDst, bAlloc) order + AV on unwritable ppDst
 *  - wsnmp32.dll: SnmpStrToEntity rejects invalid hostnames ("invalid host!!")
 *  - inetmib1.dll: SnmpExtensionQuery GET 1.3.6.1.2.1.1.1.0 -> NOSUCHNAME(2), GETNEXT -> 1.3.6.1.2.1.2.1.0
 *  - clusapi.dll: GetNodeClusterState NULL pdwState AV, ClusterOpenEnum(NULL) -> ERROR_INVALID_PARAMETER,
 *    CreateClusterNotifyPort(INVALID_HANDLE_VALUE, NULL) -> ERROR_INVALID_HANDLE vs standalone INVALID_HANDLE_VALUE
 *  - traffic.dll: TcEnumerateInterfaces virtual Loopback size query (ERROR_INSUFFICIENT_BUFFER) + full read
 *  - ndfapi.dll: NDF_E_NOHELPERCLASS (0x8008F901), NDF_E_BAD_PARAM (0x8008F905), NdfCreateSharingIncident(L""),
 *    NdfCloseIncident(NULL) == S_OK
 *  - msports.dll: ComDBOpen(NULL) AV, ComDBGetCurrentPortUsage(CDB_REPORT_BYTES) preserves *MaxPortsReported
 *  - query.dll: CIState / LocateCatalogsW / LocateCatalogsA -> E_NOTIMPL, LoadIFilter -> 0x80041703,
 *    legacy Win8+-removed CI query-tree exports absent
 *  - mprapi.dll: 12-byte empty RTR_INFO_BLOCK_HEADER, MprInfoBlockAdd dup -> 87, MprInfoDelete(NULL) -> 87,
 *    MprConfigTransportGetHandle -> 902, MprConfigInterfaceGetHandle -> 905,
 *    MprConfigTransportEnum / MprConfigInterfaceEnum empty -> 259,
 *    MprAdminGetErrorString(0 / 600..999 / invalid -> 317), RasAdminGetErrorString absent
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

#define VSLOT(obj, idx) ((*(void ***)(obj))[(idx)])

static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jb;

static LONG CALLBACK w1211_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_veh_armed) return EXCEPTION_CONTINUE_SEARCH;
    g_veh_armed = 0;
    g_veh_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_veh_jb, 1);
}

#define EXPECT_AV(stmt, label) do { \
    g_veh_code = 0; \
    if (setjmp(g_veh_jb) == 0) { \
        g_veh_armed = 1; \
        stmt; \
        g_veh_armed = 0; \
        CHECK(0, "%s: expected AV, did not fault", (label)); \
    } else { \
        CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION, \
              "%s: expected AV (0xC0000005), got 0x%08lX", (label), (unsigned long)g_veh_code); \
    } \
} while (0)

#pragma pack(push, 4)
typedef struct { BYTE *stream; UINT length; BOOL dynamic; } T_AsnOctets;
typedef struct { UINT idLength; UINT *ids; } T_AsnOid;
typedef struct {
    BYTE asnType;
    union {
        int32_t     number;
        uint32_t    unsigned32;
        uint64_t    counter64;
        T_AsnOctets string;
        T_AsnOid    object;
    } asnValue;
} T_AsnAny;
typedef struct { T_AsnOid name; T_AsnAny value; } T_SnmpVb;
typedef struct { T_SnmpVb *list; UINT len; } T_SnmpVbl;
#pragma pack(pop)

static const GUID kIID_IWSDAddress =
    { 0xb9574c6c, 0x12a6, 0x4f74, { 0x93, 0xa1, 0x33, 0x18, 0xff, 0x60, 0x57, 0x59 } };
static const GUID kIID_IWSDTransportAddress =
    { 0x70d23498, 0x4ee6, 0x4340, { 0xa3, 0xdf, 0xd8, 0x45, 0xd2, 0x23, 0x54, 0x67 } };
static const GUID kIID_IWSDHttpAddress =
    { 0xd09ac7bd, 0x2a3e, 0x4b85, { 0x86, 0x05, 0x27, 0x37, 0xff, 0x3e, 0x4e, 0xa0 } };
static const GUID kIID_IWSDMessageParameters =
    { 0x1fafe8a2, 0xe6fc, 0x4b80, { 0xb6, 0xcf, 0xb7, 0xd4, 0x5c, 0x41, 0x6d, 0x7c } };
static const GUID kIID_IWSDHttpMessageParameters =
    { 0x540bd122, 0x5c83, 0x4dec, { 0xb3, 0x96, 0xea, 0x62, 0xa2, 0x69, 0x7f, 0xdf } };

static void test_wsdapi(void)
{
    HMODULE hW = LoadLibraryA("wsdapi.dll");
    CHECK(hW != NULL, "load wsdapi.dll");
    if (!hW) return;

    typedef HRESULT (WINAPI *pfn_CreateObj)(void **);
    typedef HRESULT (WINAPI *pfn_GetNm)(LPCWSTR, LPCWSTR, void **);
    typedef HRESULT (WINAPI *pfn_Uri)(LPCWSTR, DWORD, LPWSTR *, DWORD *);
    typedef void    (WINAPI *pfn_Free)(void *);

    pfn_CreateObj pHttpAddr = (pfn_CreateObj)GetProcAddress(hW, "WSDCreateHttpAddress");
    pfn_CreateObj pHttpMP = (pfn_CreateObj)GetProcAddress(hW, "WSDCreateHttpMessageParameters");
    pfn_GetNm pGetNm = (pfn_GetNm)GetProcAddress(hW, "WSDXMLGetNameFromBuiltinNamespace");
    pfn_Uri pEnc = (pfn_Uri)GetProcAddress(hW, "WSDUriEncode");
    pfn_Uri pDec = (pfn_Uri)GetProcAddress(hW, "WSDUriDecode");
    pfn_Free pFree = (pfn_Free)GetProcAddress(hW, "WSDFreeLinkedMemory");

    CHECK(pHttpAddr && pHttpMP && pGetNm && pEnc && pDec && pFree, "wsdapi exports present");
    if (!pHttpAddr || !pHttpMP || !pGetNm || !pEnc || !pDec || !pFree) return;

    /* NULL out-param -> E_POINTER */
    CHECK(pHttpAddr(NULL) == E_POINTER, "WSDCreateHttpAddress(NULL) == E_POINTER");
    CHECK(pHttpMP(NULL) == E_POINTER, "WSDCreateHttpMessageParameters(NULL) == E_POINTER");

    /* IWSDHttpAddress lifecycle & methods */
    IUnknown *ha = NULL;
    CHECK(pHttpAddr((void **)&ha) == S_OK && ha != NULL, "WSDCreateHttpAddress ok");
    if (ha) {
        IUnknown *q = NULL;
        CHECK(IUnknown_QueryInterface(ha, &kIID_IWSDAddress, (void **)&q) == S_OK && q != NULL, "HttpAddr QI IWSDAddress");
        if (q) IUnknown_Release(q);
        q = NULL;
        CHECK(IUnknown_QueryInterface(ha, &kIID_IWSDTransportAddress, (void **)&q) == S_OK && q != NULL, "HttpAddr QI IWSDTransportAddress");
        if (q) IUnknown_Release(q);
        q = NULL;
        CHECK(IUnknown_QueryInterface(ha, &kIID_IWSDHttpAddress, (void **)&q) == S_OK && q != NULL, "HttpAddr QI IWSDHttpAddress");
        if (q) IUnknown_Release(q);

        typedef HRESULT (WINAPI *pfn_GetPort)(void *, WORD *);
        typedef HRESULT (WINAPI *pfn_SetPort)(void *, WORD);
        typedef HRESULT (WINAPI *pfn_SetStr)(void *, LPCWSTR);
        typedef HRESULT (WINAPI *pfn_GetStr)(void *, LPCWSTR *);
        typedef HRESULT (WINAPI *pfn_GetSec)(void *);
        typedef HRESULT (WINAPI *pfn_SetSec)(void *, BOOL);

        WORD port = 0;
        CHECK(((pfn_GetPort)VSLOT(ha, 5))(ha, &port) == S_OK && port == 80, "HttpAddr default port=80");
        CHECK(((pfn_SetPort)VSLOT(ha, 6))(ha, 8443) == S_OK, "HttpAddr SetPort(8443)");
        CHECK(((pfn_GetPort)VSLOT(ha, 5))(ha, &port) == S_OK && port == 8443, "HttpAddr GetPort==8443");
        CHECK(((pfn_GetSec)VSLOT(ha, 10))(ha) == S_FALSE, "HttpAddr default GetSecure==S_FALSE");
        CHECK(((pfn_SetSec)VSLOT(ha, 11))(ha, TRUE) == S_OK, "HttpAddr SetSecure(TRUE)");
        CHECK(((pfn_GetSec)VSLOT(ha, 10))(ha) == S_OK, "HttpAddr GetSecure==S_OK");
        CHECK(((pfn_SetStr)VSLOT(ha, 13))(ha, L"/wsd/svc") == S_OK, "HttpAddr SetPath");
        LPCWSTR path = NULL;
        CHECK(((pfn_GetStr)VSLOT(ha, 12))(ha, &path) == S_OK && path && wcscmp(path, L"/wsd/svc") == 0, "HttpAddr GetPath");
        IUnknown_Release(ha);
    }

    /* IWSDHttpMessageParameters lifecycle & methods */
    IUnknown *mp = NULL;
    CHECK(pHttpMP((void **)&mp) == S_OK && mp != NULL, "WSDCreateHttpMessageParameters ok");
    if (mp) {
        IUnknown *q = NULL;
        CHECK(IUnknown_QueryInterface(mp, &kIID_IWSDMessageParameters, (void **)&q) == S_OK && q != NULL, "HttpMP QI IWSDMessageParameters");
        if (q) IUnknown_Release(q);
        q = NULL;
        CHECK(IUnknown_QueryInterface(mp, &kIID_IWSDHttpMessageParameters, (void **)&q) == S_OK && q != NULL, "HttpMP QI IWSDHttpMessageParameters");
        if (q) IUnknown_Release(q);

        typedef HRESULT (WINAPI *pfn_SetStr)(void *, LPCWSTR);
        typedef HRESULT (WINAPI *pfn_GetStr)(void *, LPCWSTR *);
        typedef HRESULT (WINAPI *pfn_Clear)(void *);

        LPCWSTR s = NULL;
        CHECK(((pfn_SetStr)VSLOT(mp, 8))(mp, L"X-In: 1") == S_OK, "HttpMP SetInboundHttpHeaders");
        CHECK(((pfn_GetStr)VSLOT(mp, 9))(mp, &s) == S_OK && s && wcscmp(s, L"X-In: 1") == 0, "HttpMP GetInboundHttpHeaders");
        CHECK(((pfn_SetStr)VSLOT(mp, 10))(mp, L"X-Out: 2") == S_OK, "HttpMP SetOutboundHttpHeaders");
        CHECK(((pfn_GetStr)VSLOT(mp, 11))(mp, &s) == S_OK && s && wcscmp(s, L"X-Out: 2") == 0, "HttpMP GetOutboundHttpHeaders");
        CHECK(((pfn_SetStr)VSLOT(mp, 12))(mp, L"msg-42") == S_OK, "HttpMP SetID");
        CHECK(((pfn_GetStr)VSLOT(mp, 13))(mp, &s) == S_OK && s && wcscmp(s, L"msg-42") == 0, "HttpMP GetID");
        CHECK(((pfn_Clear)VSLOT(mp, 16))(mp) == S_OK, "HttpMP Clear");
        CHECK(((pfn_GetStr)VSLOT(mp, 13))(mp, &s) == S_OK && s == NULL, "HttpMP GetID after Clear == NULL");
        IUnknown_Release(mp);
    }

    /* WSDXMLGetNameFromBuiltinNamespace whitelist */
    void *nm = NULL;
    CHECK(pGetNm(L"http://schemas.xmlsoap.org/ws/2005/04/discovery", L"Probe", &nm) == S_OK && nm != NULL,
          "WSDXMLGetNameFromBuiltinNamespace discovery builtin ok");
    if (nm) { pFree(nm); nm = NULL; }
    CHECK(pGetNm(L"http://schemas.xmlsoap.org/ws/2004/08/addressing", L"Action", &nm) == S_OK && nm != NULL,
          "WSDXMLGetNameFromBuiltinNamespace addressing builtin ok");
    if (nm) { pFree(nm); nm = NULL; }
    CHECK(pGetNm(L"http://example.com/custom", L"Foo", &nm) == E_INVALIDARG && nm == NULL,
          "WSDXMLGetNameFromBuiltinNamespace unknown ns -> E_INVALIDARG");
    CHECK(pGetNm(L"http://schemas.xmlsoap.org/ws/2004/09/transfer", L"Get", &nm) == S_OK && nm != NULL,
          "WSDXMLGetNameFromBuiltinNamespace transfer builtin ok");
    if (nm) { pFree(nm); nm = NULL; }

    /* WSDUriEncode / WSDUriDecode reject empty string with E_INVALIDARG */
    LPWSTR uout = (LPWSTR)0x1; DWORD ulen = 99;
    CHECK(pEnc(L"", 0, &uout, &ulen) == E_INVALIDARG, "WSDUriEncode(L\"\", 0) == E_INVALIDARG");
    CHECK(pDec(L"", 0, &uout, &ulen) == E_INVALIDARG, "WSDUriDecode(L\"\", 0) == E_INVALIDARG");
    uout = NULL; ulen = 0;
    CHECK(pEnc(L"http://a/b c", 12, &uout, &ulen) == S_OK && uout != NULL && wcsstr(uout, L"%20") != NULL,
          "WSDUriEncode valid");
    if (uout) {
        LPWSTR dout = NULL; DWORD dlen = 0;
        CHECK(pDec(uout, ulen, &dout, &dlen) == S_OK && dout != NULL && wcscmp(dout, L"http://a/b c") == 0,
              "WSDUriDecode valid");
        if (dout) pFree(dout);
        pFree(uout);
    }
}

static void test_snmp_wsnmp_inetmib(void)
{
    HMODULE hS = LoadLibraryA("snmpapi.dll");
    HMODULE hW = LoadLibraryA("wsnmp32.dll");
    HMODULE hI = LoadLibraryA("inetmib1.dll");
    CHECK(hS && hW && hI, "load snmpapi/wsnmp32/inetmib1");
    if (!hS || !hW || !hI) return;

    /* snmpapi: SnmpUtilAnsiToUnicode / SnmpUtilUnicodeToAnsi (pSrc, ppDst, bAlloc) + AV on unwritable ppDst */
    typedef INT  (WINAPI *pfn_A2U)(const char *, WCHAR **, BOOL);
    typedef INT  (WINAPI *pfn_U2A)(const WCHAR *, char **, BOOL);
    typedef void (WINAPI *pfn_Free)(void *);
    pfn_A2U pA2U = (pfn_A2U)GetProcAddress(hS, "SnmpUtilAnsiToUnicode");
    pfn_U2A pU2A = (pfn_U2A)GetProcAddress(hS, "SnmpUtilUnicodeToAnsi");
    pfn_Free pFree = (pfn_Free)GetProcAddress(hS, "SnmpUtilMemFree");
    CHECK(pA2U && pU2A && pFree, "snmpapi conversion exports");
    if (pA2U && pU2A && pFree) {
        WCHAR *wout = NULL;
        CHECK(pA2U("HelloSNMP", &wout, TRUE) == 0 && wout != NULL && wcscmp(wout, L"HelloSNMP") == 0,
              "SnmpUtilAnsiToUnicode alloc");
        char *aout = NULL;
        CHECK(pU2A(wout, &aout, TRUE) == 0 && aout != NULL && strcmp(aout, "HelloSNMP") == 0,
              "SnmpUtilUnicodeToAnsi alloc");
        pFree(wout);
        pFree(aout);

        /* bAlloc == FALSE writes into caller buffer */
        WCHAR wbuf[32] = {0}; WCHAR *wp = wbuf;
        char abuf[32] = {0}; char *ap = abuf;
        CHECK(pA2U("PreBuf", &wp, FALSE) == 0 && wcscmp(wbuf, L"PreBuf") == 0, "SnmpUtilAnsiToUnicode caller buf");
        CHECK(pU2A(L"PreBuf", &ap, FALSE) == 0 && strcmp(abuf, "PreBuf") == 0, "SnmpUtilUnicodeToAnsi caller buf");

        /* NULL pSrc with writable ppDst -> returns -1 cleanly (no AV) */
        wout = (WCHAR *)0x1;
        CHECK(pA2U(NULL, &wout, TRUE) == -1, "SnmpUtilAnsiToUnicode(NULL, &wout) == -1");

        /* NULL or read-only ppDst raises STATUS_ACCESS_VIOLATION (Win11 26100 parity) */
        EXPECT_AV((void)pA2U("abc", NULL, TRUE), "SnmpUtilAnsiToUnicode NULL ppDst AV");
        EXPECT_AV((void)pU2A(L"abc", NULL, TRUE), "SnmpUtilUnicodeToAnsi NULL ppDst AV");
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        if (ro) {
            EXPECT_AV((void)pA2U("abc", (WCHAR **)ro, TRUE), "SnmpUtilAnsiToUnicode RO ppDst AV");
            EXPECT_AV((void)pU2A(L"abc", (char **)ro, TRUE), "SnmpUtilUnicodeToAnsi RO ppDst AV");
            VirtualFree(ro, 0, MEM_RELEASE);
        }
    }

    /* wsnmp32: SnmpStrToEntity rejects invalid hostnames */
    typedef DWORD  (WINAPI *pfn_Start)(DWORD *, DWORD *, DWORD *, DWORD *, DWORD *);
    typedef DWORD  (WINAPI *pfn_Clean)(void);
    typedef HANDLE (WINAPI *pfn_Open)(HWND, UINT);
    typedef DWORD  (WINAPI *pfn_Close)(HANDLE);
    typedef HANDLE (WINAPI *pfn_S2E)(HANDLE, const char *);
    typedef DWORD  (WINAPI *pfn_FreeH)(HANDLE);
    DWORD maj = 0, minv = 0, lvl = 0, tm = 0, rm = 0;
    CHECK(((pfn_Start)GetProcAddress(hW, "SnmpStartup"))(&maj, &minv, &lvl, &tm, &rm) == 1, "wsnmp32 SnmpStartup");
    HANDLE sess = ((pfn_Open)GetProcAddress(hW, "SnmpOpen"))(NULL, 0);
    CHECK(sess != NULL, "wsnmp32 SnmpOpen");
    if (sess) {
        pfn_S2E pS2E = (pfn_S2E)GetProcAddress(hW, "SnmpStrToEntity");
        pfn_FreeH pFE = (pfn_FreeH)GetProcAddress(hW, "SnmpFreeEntity");
        CHECK(pS2E(sess, "invalid host!!") == NULL, "SnmpStrToEntity rejects 'invalid host!!'");
        CHECK(pS2E(sess, "") == NULL, "SnmpStrToEntity rejects empty");
        CHECK(pS2E(sess, "host with space") == NULL, "SnmpStrToEntity rejects spaces");
        HANDLE e1 = pS2E(sess, "127.0.0.1");
        CHECK(e1 != NULL, "SnmpStrToEntity accepts 127.0.0.1");
        if (e1) pFE(e1);
        HANDLE e2 = pS2E(sess, "localhost");
        CHECK(e2 != NULL, "SnmpStrToEntity accepts localhost");
        if (e2) pFE(e2);
        ((pfn_Close)GetProcAddress(hW, "SnmpClose"))(sess);
    }
    ((pfn_Clean)GetProcAddress(hW, "SnmpCleanup"))();

    /* inetmib1: GET 1.3.6.1.2.1.1.1.0 -> NOSUCHNAME(2), GETNEXT -> 1.3.6.1.2.1.2.1.0 */
    typedef BOOL (WINAPI *pfn_Query)(BYTE, T_SnmpVbl *, int32_t *, int32_t *);
    typedef void (WINAPI *pfn_OidFree)(T_AsnOid *);
    pfn_Query pQuery = (pfn_Query)GetProcAddress(hI, "SnmpExtensionQuery");
    pfn_OidFree pOidFree = (pfn_OidFree)GetProcAddress(hS, "SnmpUtilOidFree");
    if (pQuery && pOidFree) {
        UINT sysdescr[] = { 1, 3, 6, 1, 2, 1, 1, 1, 0 };
        T_SnmpVb vb; memset(&vb, 0, sizeof(vb));
        vb.name.idLength = 9; vb.name.ids = sysdescr;
        T_SnmpVbl vbl = { &vb, 1 };
        int32_t es = -1, ei = -1;
        CHECK(pQuery(0xA0, &vbl, &es, &ei) == TRUE && es == 2 && ei == 1,
              "inetmib1 GET 1.3.6.1.2.1.1.1.0 -> es=2, ei=1");

        es = -1; ei = -1;
        CHECK(pQuery(0xA1, &vbl, &es, &ei) == TRUE && es == 0 && ei == 0 &&
              vb.name.idLength == 9 && vb.name.ids[6] == 2 && vb.name.ids[7] == 1 &&
              vb.value.asnType == 0x02,
              "inetmib1 GETNEXT 1.3.6.1.2.1.1.1.0 -> 1.3.6.1.2.1.2.1.0 (ifNumber)");

        /* GET on 1.3.6.1.2.1.2.1.0 succeeds */
        es = -1; ei = -1;
        CHECK(pQuery(0xA0, &vbl, &es, &ei) == TRUE && es == 0 && ei == 0 && vb.value.asnType == 0x02,
              "inetmib1 GET 1.3.6.1.2.1.2.1.0 -> es=0");

        /* GETNEXT from 1.3.6.1.2.1.2.1.0 advances into ifTable (1.3.6.1.2.1.2.2.1.1.<ifIndex>) */
        es = -1; ei = -1;
        CHECK(pQuery(0xA1, &vbl, &es, &ei) == TRUE && es == 0 && ei == 0 &&
              vb.name.idLength == 11 && vb.name.ids[6] == 2 && vb.name.ids[7] == 2 &&
              vb.name.ids[8] == 1 && vb.name.ids[9] == 1 && vb.value.asnType == 0x02,
              "inetmib1 GETNEXT 1.3.6.1.2.1.2.1.0 -> 1.3.6.1.2.1.2.2.1.1.<ifIndex>");
        pOidFree(&vb.name);

        /* GETNEXT past end of MIB-II (1.3.6.1.2.2.0) -> NOSUCHNAME(2) */
        UINT past_mib2[] = { 1, 3, 6, 1, 2, 2, 0 };
        memset(&vb, 0, sizeof(vb));
        vb.name.idLength = 7; vb.name.ids = past_mib2;
        es = -1; ei = -1;
        CHECK(pQuery(0xA1, &vbl, &es, &ei) == TRUE && es == 2 && ei == 1,
              "inetmib1 GETNEXT past end -> es=2, ei=1");
    }
}

static void test_clus_traffic_ndf_msports(void)
{
    /* clusapi */
    HMODULE hC = LoadLibraryA("clusapi.dll");
    CHECK(hC != NULL, "load clusapi.dll");
    if (hC) {
        typedef DWORD  (WINAPI *pfn_GNCS)(LPCWSTR, DWORD *);
        typedef HANDLE (WINAPI *pfn_OpenEnum)(HANDLE, DWORD);
        typedef HANDLE (WINAPI *pfn_CreateNotify)(HANDLE, HANDLE, DWORD, uintptr_t);
        typedef BOOL   (WINAPI *pfn_CloseNotify)(HANDLE);

        pfn_GNCS pGNCS = (pfn_GNCS)GetProcAddress(hC, "GetNodeClusterState");
        pfn_OpenEnum pOE = (pfn_OpenEnum)GetProcAddress(hC, "ClusterOpenEnum");
        pfn_CreateNotify pCN = (pfn_CreateNotify)GetProcAddress(hC, "CreateClusterNotifyPort");
        pfn_CloseNotify pClN = (pfn_CloseNotify)GetProcAddress(hC, "CloseClusterNotifyPort");

        DWORD st = 0xDEAD;
        CHECK(pGNCS(NULL, &st) == ERROR_SUCCESS && st == 0, "GetNodeClusterState valid");
        EXPECT_AV((void)pGNCS(NULL, NULL), "GetNodeClusterState(NULL, NULL) AV");

        SetLastError(0);
        CHECK(pOE(NULL, 1) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "ClusterOpenEnum(NULL) -> ERROR_INVALID_PARAMETER (87)");

        SetLastError(0);
        CHECK(pCN(INVALID_HANDLE_VALUE, NULL, 0, 0) == NULL && GetLastError() == ERROR_INVALID_HANDLE,
              "CreateClusterNotifyPort(INVALID_HANDLE_VALUE, NULL) -> ERROR_INVALID_HANDLE (6)");
        HANDLE hc = pCN(INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE, 0, 0);
        CHECK(hc != NULL && pClN(hc) == TRUE, "CreateClusterNotifyPort standalone INVALID_HANDLE_VALUE");
    }

    /* traffic */
    HMODULE hT = LoadLibraryA("traffic.dll");
    CHECK(hT != NULL, "load traffic.dll");
    if (hT) {
        typedef ULONG (WINAPI *pfn_Reg)(ULONG, HANDLE, void *, HANDLE *);
        typedef ULONG (WINAPI *pfn_Enum)(HANDLE, ULONG *, void *);
        typedef ULONG (WINAPI *pfn_Dereg)(HANDLE);
        void *handlers[4] = {0}; HANDLE hCli = NULL;
        CHECK(((pfn_Reg)GetProcAddress(hT, "TcRegisterClient"))(2, NULL, handlers, &hCli) == ERROR_SUCCESS && hCli != NULL,
              "TcRegisterClient");
        if (hCli) {
            pfn_Enum pEnum = (pfn_Enum)GetProcAddress(hT, "TcEnumerateInterfaces");
            ULONG sz = 0;
            CHECK(pEnum(hCli, &sz, NULL) == ERROR_INSUFFICIENT_BUFFER && sz > 0,
                  "TcEnumerateInterfaces NULL buf -> ERROR_INSUFFICIENT_BUFFER + size=%lu", (unsigned long)sz);
            ULONG small_sz = 4;
            BYTE tiny[4] = {0};
            CHECK(pEnum(hCli, &small_sz, tiny) == ERROR_INSUFFICIENT_BUFFER && small_sz == sz,
                  "TcEnumerateInterfaces tiny buf -> ERROR_INSUFFICIENT_BUFFER");
            BYTE *buf = (BYTE *)calloc(1, sz);
            ULONG got_sz = sz;
            CHECK(buf && pEnum(hCli, &got_sz, buf) == ERROR_SUCCESS && got_sz == sz,
                  "TcEnumerateInterfaces full read succeeds");
            free(buf);
            ((pfn_Dereg)GetProcAddress(hT, "TcDeregisterClient"))(hCli);
        }
    }

    /* ndfapi */
    HMODULE hN = LoadLibraryA("ndfapi.dll");
    CHECK(hN != NULL, "load ndfapi.dll");
    if (hN) {
        typedef HRESULT (WINAPI *pfn_Inc)(LPCWSTR, ULONG, void *, HANDLE *);
        typedef HRESULT (WINAPI *pfn_Web)(LPCWSTR, HANDLE *);
        typedef HRESULT (WINAPI *pfn_Dns)(LPCWSTR, WORD, HANDLE *);
        typedef HRESULT (WINAPI *pfn_Share)(LPCWSTR, HANDLE *);
        typedef HRESULT (WINAPI *pfn_WS)(uintptr_t, LPCWSTR, USHORT, LPCWSTR, USHORT, HANDLE *);
        typedef HRESULT (WINAPI *pfn_Close)(HANDLE);

        pfn_Inc pInc = (pfn_Inc)GetProcAddress(hN, "NdfCreateIncident");
        pfn_Web pWeb = (pfn_Web)GetProcAddress(hN, "NdfCreateWebIncident");
        pfn_Dns pDns = (pfn_Dns)GetProcAddress(hN, "NdfCreateDNSIncident");
        pfn_Share pSh = (pfn_Share)GetProcAddress(hN, "NdfCreateSharingIncident");
        pfn_WS pWS = (pfn_WS)GetProcAddress(hN, "NdfCreateWinSockIncident");
        pfn_Close pClose = (pfn_Close)GetProcAddress(hN, "NdfCloseIncident");

        HANDLE h = NULL;
        CHECK(pInc(NULL, 0, NULL, &h) == (HRESULT)0x8008F901u, "NdfCreateIncident(NULL) == 0x8008F901");
        CHECK(pInc(L"", 0, NULL, &h) == (HRESULT)0x8008F901u, "NdfCreateIncident(L\"\") == 0x8008F901");
        CHECK(pWeb(NULL, &h) == (HRESULT)0x8008F905u, "NdfCreateWebIncident(NULL) == 0x8008F905");
        CHECK(pWeb(L"http://example.com", NULL) == (HRESULT)0x8008F905u, "NdfCreateWebIncident NULL out == 0x8008F905");
        CHECK(pDns(NULL, 1, &h) == (HRESULT)0x8008F905u, "NdfCreateDNSIncident(NULL) == 0x8008F905");
        CHECK(pWS(0, NULL, 0, NULL, 0, NULL) == (HRESULT)0x8008F905u, "NdfCreateWinSockIncident NULL out == 0x8008F905");
        h = NULL;
        CHECK(pWS(0, NULL, 0, NULL, 0, &h) == S_OK && h != NULL, "NdfCreateWinSockIncident optional host/appId == S_OK");
        if (h) CHECK(pClose(h) == S_OK, "NdfCloseIncident WinSock");
        CHECK(pSh(NULL, &h) == (HRESULT)0x8008F905u, "NdfCreateSharingIncident(NULL) == 0x8008F905");
        h = NULL;
        CHECK(pSh(L"", &h) == S_OK && h != NULL, "NdfCreateSharingIncident(L\"\") == S_OK");
        if (h) CHECK(pClose(h) == S_OK, "NdfCloseIncident valid");
        CHECK(pClose(NULL) == S_OK, "NdfCloseIncident(NULL) == S_OK");
    }

    /* msports */
    HMODULE hP = LoadLibraryA("msports.dll");
    CHECK(hP != NULL, "load msports.dll");
    if (hP) {
        typedef LONG (WINAPI *pfn_Open)(HANDLE *);
        typedef LONG (WINAPI *pfn_Close)(HANDLE);
        typedef LONG (WINAPI *pfn_Usage)(HANDLE, BYTE *, DWORD, ULONG, DWORD *);

        pfn_Open pOpen = (pfn_Open)GetProcAddress(hP, "ComDBOpen");
        pfn_Close pClose = (pfn_Close)GetProcAddress(hP, "ComDBClose");
        pfn_Usage pUsage = (pfn_Usage)GetProcAddress(hP, "ComDBGetCurrentPortUsage");

        EXPECT_AV((void)pOpen(NULL), "ComDBOpen(NULL) AV");

        HANDLE hDb = NULL;
        CHECK(pOpen(&hDb) == ERROR_SUCCESS && hDb != NULL, "ComDBOpen valid");
        if (hDb) {
            DWORD maxp = 0;
            CHECK(pUsage(hDb, NULL, 0, 0, &maxp) == ERROR_SUCCESS && maxp >= 256,
                  "ComDBGetCurrentPortUsage(NULL) writes MaxPortsReported");
            BYTE bytes[16] = {0};
            DWORD sentinel = 0x55AA1234u;
            CHECK(pUsage(hDb, bytes, sizeof(bytes), 1 /* CDB_REPORT_BYTES */, &sentinel) == ERROR_SUCCESS &&
                  sentinel == 0x55AA1234u,
                  "ComDBGetCurrentPortUsage(CDB_REPORT_BYTES) preserves *MaxPortsReported (got 0x%08lX)",
                  (unsigned long)sentinel);
            pClose(hDb);
        }
    }
}

static void test_query_and_mprapi(void)
{
    /* query.dll */
    HMODULE hQ = LoadLibraryA("query.dll");
    CHECK(hQ != NULL, "load query.dll");
    if (hQ) {
        typedef HRESULT (WINAPI *pfn_CIState)(LPCWSTR, LPCWSTR, void *);
        typedef HRESULT (WINAPI *pfn_LocW)(LPCWSTR, ULONG, LPWSTR, ULONG *, LPWSTR, ULONG *);
        typedef HRESULT (WINAPI *pfn_LocA)(LPCSTR, ULONG, LPSTR, ULONG *, LPSTR, ULONG *);
        typedef HRESULT (WINAPI *pfn_LoadIF)(LPCWSTR, IUnknown *, void **);

        BYTE stbuf[64] = {0};
        *(DWORD *)stbuf = sizeof(stbuf);
        CHECK(((pfn_CIState)GetProcAddress(hQ, "CIState"))(L"System", NULL, stbuf) == E_NOTIMPL,
              "query CIState == E_NOTIMPL");
        ULONG cm = 5, cc = 5;
        CHECK(((pfn_LocW)GetProcAddress(hQ, "LocateCatalogsW"))(L"C:\\", 0, NULL, &cm, NULL, &cc) == E_NOTIMPL,
              "query LocateCatalogsW == E_NOTIMPL");
        CHECK(((pfn_LocA)GetProcAddress(hQ, "LocateCatalogsA"))("C:\\", 0, NULL, &cm, NULL, &cc) == E_NOTIMPL,
              "query LocateCatalogsA == E_NOTIMPL");
        void *flt = NULL;
        CHECK(((pfn_LoadIF)GetProcAddress(hQ, "LoadIFilter"))(L"C:\\no_such_file.txt", NULL, &flt) == (HRESULT)0x80041703u,
              "query LoadIFilter == 0x80041703 (FILTER_E_ACCESS)");

        const char *removed[] = {
            "CIBuildQueryNode", "CIBuildQueryTree",
            "CITextToSelectTree", "CITextToSelectTreeEx",
            "CITextToFullTree", "CITextToFullTreeEx"
        };
        for (int i = 0; i < 6; i++) {
            CHECK(GetProcAddress(hQ, removed[i]) == NULL, "query %s absent on Win11", removed[i]);
        }
    }

    /* mprapi.dll */
    HMODULE hM = LoadLibraryA("mprapi.dll");
    CHECK(hM != NULL, "load mprapi.dll");
    if (hM) {
        typedef DWORD (WINAPI *pfn_InfoCreate)(DWORD, void **);
        typedef DWORD (WINAPI *pfn_InfoSize)(void *);
        typedef DWORD (WINAPI *pfn_InfoDup)(void *, void **);
        typedef DWORD (WINAPI *pfn_InfoAdd)(void *, DWORD, DWORD, DWORD, BYTE *, void **);
        typedef DWORD (WINAPI *pfn_InfoRemAll)(void *, void **);
        typedef DWORD (WINAPI *pfn_InfoDel)(void *);
        typedef DWORD (WINAPI *pfn_Conn)(LPCWSTR, HANDLE *);
        typedef void  (WINAPI *pfn_Disc)(HANDLE);
        typedef DWORD (WINAPI *pfn_TrGetH)(HANDLE, DWORD, HANDLE *);
        typedef DWORD (WINAPI *pfn_IfGetH)(HANDLE, LPCWSTR, HANDLE *);
        typedef DWORD (WINAPI *pfn_Enum)(HANDLE, DWORD, BYTE **, DWORD, DWORD *, DWORD *, DWORD *);
        typedef DWORD (WINAPI *pfn_GetErr)(DWORD, LPWSTR *);

        void *h0 = NULL, *hdup = NULL, *h1 = NULL, *h2 = NULL, *hemp = NULL;
        DWORD pay = 0x11223344u;
        pfn_InfoSize pQSz = (pfn_InfoSize)GetProcAddress(hM, "MprInfoBlockQuerySize");
        pfn_InfoDel pDel = (pfn_InfoDel)GetProcAddress(hM, "MprInfoDelete");
        pfn_InfoAdd pAdd = (pfn_InfoAdd)GetProcAddress(hM, "MprInfoBlockAdd");

        CHECK(((pfn_InfoCreate)GetProcAddress(hM, "MprInfoCreate"))(1, &h0) == ERROR_SUCCESS &&
              pQSz(h0) == 12, "MprInfoCreate empty size == 12");
        CHECK(((pfn_InfoDup)GetProcAddress(hM, "MprInfoDuplicate"))(h0, &hdup) == ERROR_SUCCESS &&
              pQSz(hdup) == 12, "MprInfoDuplicate empty size == 12");
        CHECK(pAdd(h0, 10, 4, 1, (BYTE *)&pay, &h1) == ERROR_SUCCESS && pQSz(h1) > 12, "MprInfoBlockAdd");
        CHECK(pAdd(h1, 10, 4, 1, (BYTE *)&pay, &h2) == ERROR_INVALID_PARAMETER,
              "MprInfoBlockAdd dup -> ERROR_INVALID_PARAMETER (87)");
        CHECK(((pfn_InfoRemAll)GetProcAddress(hM, "MprInfoRemoveAll"))(h1, &hemp) == ERROR_SUCCESS &&
              pQSz(hemp) == 12, "MprInfoRemoveAll back to 12");
        CHECK(pDel(NULL) == ERROR_INVALID_PARAMETER, "MprInfoDelete(NULL) -> ERROR_INVALID_PARAMETER (87)");
        pDel(h0); pDel(hdup); pDel(h1); pDel(hemp);

        HANDLE hCfg = NULL, hOut = NULL;
        CHECK(((pfn_Conn)GetProcAddress(hM, "MprConfigServerConnect"))(NULL, &hCfg) == ERROR_SUCCESS && hCfg != NULL,
              "MprConfigServerConnect");
        if (hCfg) {
            CHECK(((pfn_TrGetH)GetProcAddress(hM, "MprConfigTransportGetHandle"))(hCfg, 0x9999, &hOut) == 902u,
                  "MprConfigTransportGetHandle missing -> 902");
            CHECK(((pfn_IfGetH)GetProcAddress(hM, "MprConfigInterfaceGetHandle"))(hCfg, L"NoSuchIf", &hOut) == 905u,
                  "MprConfigInterfaceGetHandle missing -> 905");
            BYTE *ebuf = NULL; DWORD er = 9, et = 9;
            CHECK(((pfn_Enum)GetProcAddress(hM, "MprConfigTransportEnum"))(hCfg, 0, &ebuf, 0xFFFFFFFFu, &er, &et, NULL) == ERROR_NO_MORE_ITEMS,
                  "MprConfigTransportEnum empty -> 259");
            CHECK(((pfn_Enum)GetProcAddress(hM, "MprConfigInterfaceEnum"))(hCfg, 0, &ebuf, 0xFFFFFFFFu, &er, &et, NULL) == ERROR_NO_MORE_ITEMS,
                  "MprConfigInterfaceEnum empty -> 259");
            ((pfn_Disc)GetProcAddress(hM, "MprConfigServerDisconnect"))(hCfg);
        }

        pfn_GetErr pErr = (pfn_GetErr)GetProcAddress(hM, "MprAdminGetErrorString");
        LPWSTR es = NULL;
        CHECK(pErr(0, &es) == ERROR_SUCCESS && es != NULL, "MprAdminGetErrorString(0) == ERROR_SUCCESS");
        if (es) { LocalFree(es); es = NULL; }
        CHECK(pErr(600, &es) == ERROR_SUCCESS && es != NULL, "MprAdminGetErrorString(600) == ERROR_SUCCESS");
        if (es) { LocalFree(es); es = NULL; }
        CHECK(pErr(999, &es) == ERROR_SUCCESS && es != NULL, "MprAdminGetErrorString(999) == ERROR_SUCCESS");
        if (es) { LocalFree(es); es = NULL; }
        CHECK(pErr(1, &es) == ERROR_MR_MID_NOT_FOUND, "MprAdminGetErrorString(1) -> 317");
        CHECK(pErr(599, &es) == ERROR_MR_MID_NOT_FOUND, "MprAdminGetErrorString(599) -> 317");
        CHECK(pErr(1000, &es) == ERROR_MR_MID_NOT_FOUND, "MprAdminGetErrorString(1000) -> 317");
        CHECK(GetProcAddress(hM, "RasAdminGetErrorString") == NULL, "RasAdminGetErrorString absent on Win11");
    }
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, w1211_veh);
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx");

    test_wsdapi();
    test_snmp_wsnmp_inetmib();
    test_clus_traffic_ndf_msports();
    test_query_and_mprapi();

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fail) {
        fprintf(stderr, "WAVE_1211 FAIL (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("WAVE_1211 OK (%d checks)\n", g_pass);
    return 0;
}
