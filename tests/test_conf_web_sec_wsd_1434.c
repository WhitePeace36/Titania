/*
 * test_conf_web_sec_wsd_1434.c — Dual-arch regression tests for Win11 10.0.26100
 * Wine conformance fixes across webservices, nsi, httpapi, inetmib1, wsdapi,
 * itss/mk protocol, wintrust, and vbscript/wscript property-put error handling.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <iphlpapi.h>
#include <http.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. webservices: WS_GUID_TYPE rejects braced GUIDs ---- */
static void test_webservices_guid(void)
{
    HMODULE m = LoadLibraryA("webservices.dll");
    CHECK(m != NULL, "LoadLibrary(webservices.dll)");
    if (!m) return;

    typedef HRESULT (WINAPI *WsCreateReader_t)(void *, ULONG, void **, void *);
    typedef void    (WINAPI *WsFreeReader_t)(void *);
    typedef HRESULT (WINAPI *WsCreateHeap_t)(SIZE_T, SIZE_T, void *, ULONG, void **, void *);
    typedef void    (WINAPI *WsFreeHeap_t)(void *);
    typedef HRESULT (WINAPI *WsSetInput_t)(void *, const void *, const void *, void *, ULONG, void *);
    typedef HRESULT (WINAPI *WsReadToStartElement_t)(void *, void *, void *, int *, void *);
    typedef HRESULT (WINAPI *WsReadStartElement_t)(void *, void *);
    typedef HRESULT (WINAPI *WsReadType_t)(void *, int, int, const void *, int, void *, void *, ULONG, void *);

    WsCreateReader_t pCreateReader = (WsCreateReader_t)(void *)GetProcAddress(m, "WsCreateReader");
    WsFreeReader_t pFreeReader = (WsFreeReader_t)(void *)GetProcAddress(m, "WsFreeReader");
    WsCreateHeap_t pCreateHeap = (WsCreateHeap_t)(void *)GetProcAddress(m, "WsCreateHeap");
    WsFreeHeap_t pFreeHeap = (WsFreeHeap_t)(void *)GetProcAddress(m, "WsFreeHeap");
    WsSetInput_t pSetInput = (WsSetInput_t)(void *)GetProcAddress(m, "WsSetInput");
    WsReadToStartElement_t pReadToStart = (WsReadToStartElement_t)(void *)GetProcAddress(m, "WsReadToStartElement");
    WsReadStartElement_t pReadStart = (WsReadStartElement_t)(void *)GetProcAddress(m, "WsReadStartElement");
    WsReadType_t pReadType = (WsReadType_t)(void *)GetProcAddress(m, "WsReadType");
    CHECK(pCreateReader && pFreeReader && pCreateHeap && pFreeHeap && pSetInput && pReadToStart && pReadStart && pReadType,
          "webservices exports");
    if (!pCreateReader || !pFreeReader || !pCreateHeap || !pFreeHeap || !pSetInput || !pReadToStart || !pReadStart || !pReadType) {
        FreeLibrary(m);
        return;
    }

    void *reader = NULL, *heap = NULL;
    CHECK(pCreateReader(NULL, 0, &reader, NULL) == S_OK && reader != NULL, "WsCreateReader");
    CHECK(pCreateHeap(1u << 16, 0, NULL, 0, &heap, NULL) == S_OK && heap != NULL, "WsCreateHeap");

    struct { int encodingType; int charSet; } enc = { 1 /* WS_XML_READER_ENCODING_TYPE_TEXT */, 1 /* UTF8 */ };
    struct { int inputType; void *encodedData; ULONG encodedDataSize; } inp;
    GUID g;

    const char *bad_xml = "<t>{00000000-0000-0000-0000-000000000000}</t>";
    inp.inputType = 1 /* WS_XML_READER_INPUT_TYPE_BUFFER */;
    inp.encodedData = (void *)bad_xml;
    inp.encodedDataSize = (ULONG)strlen(bad_xml);
    CHECK(pSetInput(reader, &enc, &inp, NULL, 0, NULL) == S_OK, "WsSetInput braced");
    CHECK(pReadToStart(reader, NULL, NULL, NULL, NULL) == S_OK, "WsReadToStartElement braced");
    CHECK(pReadStart(reader, NULL) == S_OK, "WsReadStartElement braced");
    HRESULT hr = pReadType(reader, 3 /* WS_ELEMENT_CONTENT_TYPE_MAPPING */, 14 /* WS_GUID_TYPE */,
                           NULL, 1 /* WS_READ_REQUIRED_VALUE */, heap, &g, sizeof(g), NULL);
    CHECK(hr == (HRESULT)0x803D0000u /* WS_E_INVALID_FORMAT */, "braced GUID hr=%#lx", (unsigned long)hr);

    const char *ok_xml = "<t> 00000000-0000-0000-0000-0000000000a1 </t>";
    inp.encodedData = (void *)ok_xml;
    inp.encodedDataSize = (ULONG)strlen(ok_xml);
    memset(&g, 0, sizeof(g));
    CHECK(pSetInput(reader, &enc, &inp, NULL, 0, NULL) == S_OK, "WsSetInput bare");
    CHECK(pReadToStart(reader, NULL, NULL, NULL, NULL) == S_OK, "WsReadToStartElement bare");
    CHECK(pReadStart(reader, NULL) == S_OK, "WsReadStartElement bare");
    hr = pReadType(reader, 3, 14, NULL, 1, heap, &g, sizeof(g), NULL);
    CHECK(hr == S_OK && g.Data4[7] == 0xa1, "bare GUID hr=%#lx d4[7]=%#x", (unsigned long)hr, g.Data4[7]);

    pFreeHeap(heap);
    pFreeReader(reader);
    FreeLibrary(m);
}

/* ---- 2. nsi: NSI_NDIS_IFINFO_TABLE descr matches GetIfTable2 Description ---- */
typedef struct {
    USHORT Length;
    WCHAR  String[257];
} NSI_COUNTED_STR;

typedef struct {
    DWORD if_index;
    NSI_COUNTED_STR descr;
    DWORD type;
    DWORD access_type;
    DWORD unk;
    DWORD conn_type;
    GUID if_guid;
    USHORT conn_present;
    USHORT perm_phys_len;
    BYTE perm_phys_addr[32];
    DWORD flags;
    DWORD media_type;
    DWORD phys_medium_type;
} NSI_IFINFO_STAT_TEST;
_Static_assert(sizeof(NSI_IFINFO_STAT_TEST) == 600, "NSI_IFINFO_STAT_TEST must be 600 bytes");

static void test_nsi_descr_parity(void)
{
    HMODULE hnsi = LoadLibraryA("nsi.dll");
    HMODULE hip = LoadLibraryA("iphlpapi.dll");
    CHECK(hnsi && hip, "LoadLibrary nsi/iphlpapi");
    if (!hnsi || !hip) return;

    typedef DWORD (WINAPI *NsiAlloc_t)(DWORD, const void *, DWORD, void **, DWORD, void **, DWORD, void **, DWORD, void **, DWORD, DWORD *, DWORD);
    typedef void  (WINAPI *NsiFree_t)(void *, void *, void *, void *);
    typedef DWORD (WINAPI *GetIfTable2_t)(MIB_IF_TABLE2 **);
    typedef void  (WINAPI *FreeMibTable_t)(void *);

    NsiAlloc_t pNsiAlloc = (NsiAlloc_t)(void *)GetProcAddress(hnsi, "NsiAllocateAndGetTable");
    NsiFree_t pNsiFree = (NsiFree_t)(void *)GetProcAddress(hnsi, "NsiFreeTable");
    GetIfTable2_t pGetIf2 = (GetIfTable2_t)(void *)GetProcAddress(hip, "GetIfTable2");
    FreeMibTable_t pFreeMib = (FreeMibTable_t)(void *)GetProcAddress(hip, "FreeMibTable");
    CHECK(pNsiAlloc && pNsiFree && pGetIf2 && pFreeMib, "nsi/iphlpapi exports");
    if (!pNsiAlloc || !pNsiFree || !pGetIf2 || !pFreeMib) return;

    static const struct {
        USHORT len; USHORT pad; ULONG type; GUID guid;
    } ndis_mod = {
        24, 0, 1, { 0xeb004a11u, 0x9b1au, 0x11d4u, { 0x91,0x23,0x00,0x50,0x04,0x77,0x59,0xbc } }
    };

    MIB_IF_TABLE2 *tbl = NULL;
    CHECK(pGetIf2(&tbl) == 0 && tbl != NULL && tbl->NumEntries > 0, "GetIfTable2");

    ULONG64 *luids = NULL;
    NSI_IFINFO_STAT_TEST *stats = NULL;
    DWORD count = 0;
    DWORD err = pNsiAlloc(1, &ndis_mod, 0 /* NSI_NDIS_IFINFO_TABLE */,
                          (void **)&luids, sizeof(*luids),
                          NULL, 0, NULL, 0,
                          (void **)&stats, sizeof(*stats), &count, 0);
    CHECK(err == 0 && tbl && count == tbl->NumEntries, "NsiAllocateAndGetTable err=%lu count=%lu", (unsigned long)err, (unsigned long)count);
    if (err == 0 && tbl) {
        for (DWORD i = 0; i < count && i < tbl->NumEntries; i++) {
            MIB_IF_ROW2 *row = &tbl->Table[i];
            NSI_IFINFO_STAT_TEST *st = &stats[i];
            CHECK((USHORT)(lstrlenW(row->Description) * 2) == st->descr.Length,
                  "if[%lu] descr len mismatch: row=%u stat=%u", (unsigned long)i,
                  (unsigned)(lstrlenW(row->Description) * 2), (unsigned)st->descr.Length);
            CHECK(memcmp(row->Description, st->descr.String, sizeof(row->Description)) == 0,
                  "if[%lu] descr bytes mismatch", (unsigned long)i);
        }
        pNsiFree(luids, NULL, NULL, stats);
    }
    if (tbl) pFreeMib(tbl);
    FreeLibrary(hip);
    FreeLibrary(hnsi);
}

/* ---- 3. httpapi: 400 Bad Request graceful FIN without RST on late client write ---- */
static void test_httpapi_bad_request_fin(void)
{
    HMODULE m = LoadLibraryA("httpapi.dll");
    CHECK(m != NULL, "LoadLibrary(httpapi.dll)");
    if (!m) return;

    typedef ULONG (WINAPI *HttpInit_t)(HTTPAPI_VERSION, ULONG, void *);
    typedef ULONG (WINAPI *HttpTerm_t)(ULONG, void *);
    typedef ULONG (WINAPI *HttpCreate_t)(HANDLE *, ULONG);
    typedef ULONG (WINAPI *HttpAddUrl_t)(HANDLE, PCWSTR, void *);
    typedef ULONG (WINAPI *HttpRemoveUrl_t)(HANDLE, PCWSTR);

    HttpInit_t pInit = (HttpInit_t)(void *)GetProcAddress(m, "HttpInitialize");
    HttpTerm_t pTerm = (HttpTerm_t)(void *)GetProcAddress(m, "HttpTerminate");
    HttpCreate_t pCreate = (HttpCreate_t)(void *)GetProcAddress(m, "HttpCreateHttpHandle");
    HttpAddUrl_t pAdd = (HttpAddUrl_t)(void *)GetProcAddress(m, "HttpAddUrl");
    HttpRemoveUrl_t pRem = (HttpRemoveUrl_t)(void *)GetProcAddress(m, "HttpRemoveUrl");
    CHECK(pInit && pTerm && pCreate && pAdd && pRem, "httpapi exports");
    if (!pInit || !pTerm || !pCreate || !pAdd || !pRem) { FreeLibrary(m); return; }

    HTTPAPI_VERSION ver = { 1, 0 };
    CHECK(pInit(ver, HTTP_INITIALIZE_SERVER, NULL) == 0, "HttpInitialize");
    HANDLE q = NULL;
    CHECK(pCreate(&q, 0) == 0 && q != NULL, "HttpCreateHttpHandle");

    unsigned short port = 0;
    WCHAR url[128];
    for (unsigned short p = 19434; p < 19484; p++) {
        swprintf(url, 128, L"http://localhost:%u/t1434/", (unsigned)p);
        if (pAdd(q, url, NULL) == 0) { port = p; break; }
    }
    CHECK(port != 0, "HttpAddUrl bound port");
    if (port) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(port);
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(connect(s, (struct sockaddr *)&sa, sizeof(sa)) == 0, "connect httpapi");
        CHECK(send(s, "foo\r\n", 5, 0) == 5, "send bad req");
        char buf[2048];
        memset(buf, 0, sizeof(buf));
        int r = recv(s, buf, sizeof(buf) - 1, 0);
        CHECK(r > 0 && strncmp(buf, "HTTP/1.1 400 Bad Request\r\n", 26) == 0, "400 status r=%d", r);
        CHECK(strstr(buf, "\r\nConnection: close\r\n") != NULL, "Connection: close header");
        /* Send more bytes after server FIN, then expect graceful EOF (0) + WSAGetLastError() == 0 */
        CHECK(send(s, "foo\r\n", 5, 0) == 5, "send second bad req");
        WSASetLastError(0xdeadbeef);
        r = recv(s, buf, sizeof(buf), 0);
        CHECK(r == 0, "expected graceful FIN recv==0, got %d (wsa=%d)", r, WSAGetLastError());
        CHECK(WSAGetLastError() == 0, "expected WSAGetLastError()==0, got %d", WSAGetLastError());
        closesocket(s);

        /* Review finding 4: flooding peer after 400 is capped/closed and cannot stall subsequent requests */
        SOCKET flood = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(connect(flood, (struct sockaddr *)&sa, sizeof(sa)) == 0, "connect flood");
        CHECK(send(flood, "bad\r\n", 5, 0) == 5, "send flood bad req");
        memset(buf, 0, sizeof(buf));
        r = recv(flood, buf, sizeof(buf) - 1, 0);
        CHECK(r > 0 && strncmp(buf, "HTTP/1.1 400 Bad Request\r\n", 26) == 0, "flood 400 status");
        char junk[4096];
        memset(junk, 'A', sizeof(junk));
        for (int k = 0; k < 24; k++) {
            if (send(flood, junk, sizeof(junk), 0) <= 0) break;
        }
        SOCKET s2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        DWORD rto = 2000;
        setsockopt(s2, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof(rto));
        CHECK(connect(s2, (struct sockaddr *)&sa, sizeof(sa)) == 0, "connect s2 while flood open");
        CHECK(send(s2, "bar\r\n", 5, 0) == 5, "send s2");
        memset(buf, 0, sizeof(buf));
        r = recv(s2, buf, sizeof(buf) - 1, 0);
        CHECK(r > 0 && strncmp(buf, "HTTP/1.1 400 Bad Request\r\n", 26) == 0, "s2 responsive r=%d", r);
        closesocket(s2);
        closesocket(flood);

        CHECK(pRem(q, url) == 0, "HttpRemoveUrl");
    }
    CloseHandle(q);
    pTerm(HTTP_INITIALIZE_SERVER, NULL);
    FreeLibrary(m);
}

/* ---- 4. inetmib1: SnmpExtensionInit + SnmpExtensionQuery MIB-II tables ---- */
#pragma pack(push, 4)
typedef struct { BYTE *stream; UINT length; BOOL dynamic; } TEST_OCTETS;
typedef struct { UINT idLength; UINT *ids; } TEST_OID;
typedef struct {
    BYTE asnType;
    union {
        LONG number;
        TEST_OCTETS string;
        TEST_OCTETS address;
    } asnValue;
} TEST_ANY;
typedef struct { TEST_OID name; TEST_ANY value; } TEST_VB;
typedef struct { TEST_VB *list; UINT len; } TEST_VBL;
#pragma pack(pop)

static void test_inetmib1_tables(void)
{
    HMODULE hs = LoadLibraryA("snmpapi.dll");
    HMODULE hm = LoadLibraryA("inetmib1.dll");
    CHECK(hs && hm, "LoadLibrary snmpapi/inetmib1");
    if (!hs || !hm) return;

    typedef BOOL  (WINAPI *Init_t)(DWORD, HANDLE *, TEST_OID *);
    typedef BOOL  (WINAPI *Query_t)(BYTE, TEST_VBL *, LONG *, LONG *);
    typedef char *(WINAPI *OidToA_t)(TEST_OID *);
    typedef INT   (WINAPI *OidCpy_t)(TEST_OID *, TEST_OID *);
    typedef INT   (WINAPI *OidNCmp_t)(TEST_OID *, TEST_OID *, UINT);
    typedef void  (WINAPI *VbFree_t)(TEST_VB *);

    Init_t pInit = (Init_t)(void *)GetProcAddress(hm, "SnmpExtensionInit");
    Query_t pQuery = (Query_t)(void *)GetProcAddress(hm, "SnmpExtensionQuery");
    OidToA_t pOidToA = (OidToA_t)(void *)GetProcAddress(hs, "SnmpUtilOidToA");
    OidCpy_t pOidCpy = (OidCpy_t)(void *)GetProcAddress(hs, "SnmpUtilOidCpy");
    OidNCmp_t pOidNCmp = (OidNCmp_t)(void *)GetProcAddress(hs, "SnmpUtilOidNCmp");
    VbFree_t pVbFree = (VbFree_t)(void *)GetProcAddress(hs, "SnmpUtilVarBindFree");
    CHECK(pInit && pQuery && pOidToA && pOidCpy && pOidNCmp && pVbFree, "snmp/inetmib1 exports");
    if (!pInit || !pQuery || !pOidToA || !pOidCpy || !pOidNCmp || !pVbFree) return;

    HANDLE ev = NULL;
    TEST_OID first = { 0, NULL };
    CHECK(pInit(0, &ev, &first) == TRUE, "SnmpExtensionInit");
    CHECK(strcmp(pOidToA(&first), "1.3.6.1.2.1.1") == 0, "first region got %s", pOidToA(&first));

    /* Out-of-region GET -> NOERROR, index=0, unchanged OID */
    UINT bogus[] = { 1, 2, 3, 4 };
    TEST_VB vb;
    memset(&vb, 0, sizeof(vb));
    vb.name.idLength = 4; vb.name.ids = bogus;
    TEST_VBL vbl = { &vb, 1 };
    LONG err = -1, idx = -1;
    CHECK(pQuery(0xA0 /* GET */, &vbl, &err, &idx) && err == 0 && idx == 0, "out-of-region GET err=%ld idx=%ld", err, idx);
    CHECK(strcmp(pOidToA(&vb.name), "1.2.3.4") == 0, "out-of-region OID unchanged");

    /* Table OID GET -> NOSUCHNAME, index=1 */
    UINT iftbl[] = { 1, 3, 6, 1, 2, 1, 2, 2 };
    vb.name.idLength = 8; vb.name.ids = iftbl;
    CHECK(pQuery(0xA0, &vbl, &err, &idx) && err == 2 && idx == 1, "ifTable GET err=%ld idx=%ld", err, idx);

    /* Walk ifDescr (1.3.6.1.2.1.2.2.1.2), ipAdEntAddr (4.20.1.1), ipRouteDest (4.21.1.1) */
    UINT ifdescr[] = { 1, 3, 6, 1, 2, 1, 2, 2, 1, 2 };
    TEST_OID base = { 10, ifdescr };
    TEST_VB w;
    memset(&w, 0, sizeof(w));
    pOidCpy(&w.name, &base);
    vbl.list = &w; vbl.len = 1;
    int seen_if = 0;
    while (pQuery(0xA1 /* GETNEXT */, &vbl, &err, &idx) && err == 0 && idx == 0 &&
           pOidNCmp(&w.name, &base, base.idLength) == 0) {
        CHECK(w.name.idLength == 11 && w.value.asnType == 0x04 /* ASN_OCTETSTRING */, "ifDescr entry");
        seen_if++;
        if (seen_if > 64) break;
    }
    CHECK(seen_if >= 1 && err == 0 && idx == 0, "ifDescr walk seen=%d err=%ld idx=%ld", seen_if, err, idx);
    pVbFree(&w);

    UINT ipaddr[] = { 1, 3, 6, 1, 2, 1, 4, 20, 1, 1 };
    base.idLength = 10; base.ids = ipaddr;
    memset(&w, 0, sizeof(w));
    pOidCpy(&w.name, &base);
    int seen_ip = 0;
    while (pQuery(0xA1, &vbl, &err, &idx) && err == 0 && idx == 0 &&
           pOidNCmp(&w.name, &base, base.idLength) == 0) {
        CHECK(w.name.idLength == 14 && w.value.asnType == 0x40 /* ASN_IPADDRESS */ && w.value.asnValue.address.length == 4, "ipAddr entry");
        seen_ip++;
        if (seen_ip > 64) break;
    }
    CHECK(seen_ip >= 1 && err == 0 && idx == 0, "ipAddr walk seen=%d err=%ld idx=%ld", seen_ip, err, idx);
    pVbFree(&w);

    UINT iproute[] = { 1, 3, 6, 1, 2, 1, 4, 21, 1, 1 };
    base.idLength = 10; base.ids = iproute;
    memset(&w, 0, sizeof(w));
    pOidCpy(&w.name, &base);
    int seen_rt = 0;
    while (pQuery(0xA1, &vbl, &err, &idx) && err == 0 && idx == 0 &&
           pOidNCmp(&w.name, &base, base.idLength) == 0) {
        CHECK(w.name.idLength == 14 && w.value.asnType == 0x40 && w.value.asnValue.address.length == 4, "ipRoute entry");
        seen_rt++;
        if (seen_rt > 128) break;
    }
    CHECK(seen_rt >= 1 && err == 0 && idx == 0, "ipRoute walk seen=%d err=%ld idx=%ld", seen_rt, err, idx);
    pVbFree(&w);

    /* Review finding 5: GETNEXT past MIB-II (1.3.6.1.4.1) must NOT rewind to 1.3.6.1.2.2 */
    UINT ent[] = { 1, 3, 6, 1, 4, 1 };
    TEST_OID ent_oid = { 6, ent };
    memset(&w, 0, sizeof(w));
    pOidCpy(&w.name, &ent_oid);
    err = -1; idx = -1;
    CHECK(pQuery(0xA1 /* GETNEXT */, &vbl, &err, &idx) && err == 2 /* NOSUCHNAME */ && idx == 1,
          "GETNEXT past MIB-II err=%ld idx=%ld", err, idx);
    CHECK(strcmp(pOidToA(&w.name), "1.3.6.1.4.1") == 0,
          "GETNEXT past MIB-II must stay 1.3.6.1.4.1, got %s", pOidToA(&w.name));
    pVbFree(&w);

    FreeLibrary(hm);
    FreeLibrary(hs);
}

/* ---- 5. wsdapi: IWSDiscoveryPublisher lifecycle, Hello/Bye XML, ProbeHandler ---- */
typedef struct TestWsdNotify TestWsdNotify;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TestWsdNotify *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(TestWsdNotify *);
    ULONG   (WINAPI *Release)(TestWsdNotify *);
    HRESULT (WINAPI *ProbeHandler)(TestWsdNotify *, const void *, void *);
    HRESULT (WINAPI *ResolveHandler)(TestWsdNotify *, const void *, void *);
} TestWsdNotifyVtbl;

struct TestWsdNotify {
    const TestWsdNotifyVtbl *lpVtbl;
    LONG ref;
    HANDLE ev;
    int got_probe;
};

static HRESULT WINAPI wsd_n_qi(TestWsdNotify *t, REFIID r, void **p)
{
    (void)r; *p = t; InterlockedIncrement(&t->ref); return S_OK;
}
static ULONG WINAPI wsd_n_addref(TestWsdNotify *t) { return (ULONG)InterlockedIncrement(&t->ref); }
static ULONG WINAPI wsd_n_release(TestWsdNotify *t) { return (ULONG)InterlockedDecrement(&t->ref); }
static HRESULT WINAPI wsd_n_probe(TestWsdNotify *t, const void *soap, void *params)
{
    if (soap && params) {
        t->got_probe = 1;
        if (t->ev) SetEvent(t->ev);
    }
    return S_OK;
}
static HRESULT WINAPI wsd_n_resolve(TestWsdNotify *t, const void *soap, void *params)
{
    (void)t; (void)soap; (void)params; return S_OK;
}
static const TestWsdNotifyVtbl g_wsd_notify_vtbl = { wsd_n_qi, wsd_n_addref, wsd_n_release, wsd_n_probe, wsd_n_resolve };

typedef struct TestWsdPubVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetAddressFamily)(void *, DWORD);
    HRESULT (WINAPI *RegisterNotificationSink)(void *, void *);
    HRESULT (WINAPI *UnRegisterNotificationSink)(void *, void *);
    HRESULT (WINAPI *Publish)(void *, LPCWSTR, ULONGLONG, ULONGLONG, ULONGLONG, LPCWSTR, const void *, const void *, const void *);
    HRESULT (WINAPI *UnPublish)(void *, LPCWSTR, ULONGLONG, ULONGLONG, LPCWSTR, const void *);
    HRESULT (WINAPI *MatchProbe)(void *, const void *, void *, LPCWSTR, ULONGLONG, ULONGLONG, ULONGLONG, LPCWSTR, const void *, const void *, const void *);
    HRESULT (WINAPI *MatchResolve)(void *, const void *, void *, LPCWSTR, ULONGLONG, ULONGLONG, ULONGLONG, LPCWSTR, const void *, const void *, const void *);
    HRESULT (WINAPI *PublishEx)(void *, LPCWSTR, ULONGLONG, ULONGLONG, ULONGLONG, LPCWSTR, const void *, const void *, const void *, const void *, const void *, const void *, const void *, const void *);
    HRESULT (WINAPI *MatchProbeEx)(void *, const void *, void *, LPCWSTR, ULONGLONG, ULONGLONG, ULONGLONG, LPCWSTR, const void *, const void *, const void *, const void *, const void *, const void *, const void *, const void *);
    HRESULT (WINAPI *MatchResolveEx)(void *, const void *, void *, LPCWSTR, ULONGLONG, ULONGLONG, ULONGLONG, LPCWSTR, const void *, const void *, const void *, const void *, const void *, const void *, const void *, const void *);
    HRESULT (WINAPI *RegisterScopeMatchingRule)(void *, void *);
    HRESULT (WINAPI *UnRegisterScopeMatchingRule)(void *, void *);
    HRESULT (WINAPI *GetXMLContext)(void *, void **);
} TestWsdPubVtbl;

static void test_wsdapi_discovery(void)
{
    HMODULE m = LoadLibraryA("wsdapi.dll");
    CHECK(m != NULL, "LoadLibrary(wsdapi.dll)");
    if (!m) return;

    typedef HRESULT (WINAPI *CreatePub_t)(void *, void **);
    CreatePub_t pCreatePub = (CreatePub_t)(void *)GetProcAddress(m, "WSDCreateDiscoveryPublisher");
    CHECK(pCreatePub != NULL, "WSDCreateDiscoveryPublisher export");
    if (!pCreatePub) { FreeLibrary(m); return; }

    void *pub = NULL;
    CHECK(pCreatePub(NULL, &pub) == S_OK && pub != NULL, "WSDCreateDiscoveryPublisher");
    const TestWsdPubVtbl *vt = *(const TestWsdPubVtbl **)pub;

    CHECK(vt->GetXMLContext(pub, NULL) == E_INVALIDARG, "GetXMLContext(NULL) == E_INVALIDARG");
    CHECK(vt->SetAddressFamily(pub, 1 /* IPV4 */) == S_OK, "SetAddressFamily(IPV4)");
    CHECK(vt->SetAddressFamily(pub, 2 /* IPV6 */) == STG_E_INVALIDFUNCTION, "second SetAddressFamily == STG_E_INVALIDFUNCTION");

    TestWsdNotify sink = { &g_wsd_notify_vtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
    CHECK(vt->UnRegisterNotificationSink(pub, &sink) == E_FAIL, "UnRegister before Register == E_FAIL");
    CHECK(vt->RegisterNotificationSink(pub, &sink) == S_OK && sink.ref == 2, "RegisterNotificationSink ref=%ld", sink.ref);

    /* Listen on 127.0.0.1:3702 for Hello + Bye */
    SOCKET ls = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    UINT one = 1;
    DWORD rto = 1500;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
    setsockopt(ls, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof(rto));
    struct sockaddr_in ba;
    memset(&ba, 0, sizeof(ba));
    ba.sin_family = AF_INET;
    ba.sin_port = htons(3702);
    ba.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(ls, (struct sockaddr *)&ba, sizeof(ba)) == 0, "bind 127.0.0.1:3702");

    CHECK(vt->Publish(pub, L"urn:uuid:11111111-2222-3333-4444-555555555555", 1, 1, 1,
                      L"urn:uuid:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", NULL, NULL, NULL) == S_OK, "Publish");
    char rx[8192];
    memset(rx, 0, sizeof(rx));
    int n = recv(ls, rx, sizeof(rx) - 1, 0);
    CHECK(n > 0 && strstr(rx, "/discovery/Hello") != NULL &&
          strstr(rx, "<wsd:MetadataVersion>1</wsd:MetadataVersion>") != NULL, "Hello XML received n=%d", n);

    CHECK(vt->UnPublish(pub, L"urn:uuid:11111111-2222-3333-4444-555555555555", 1, 2,
                        L"urn:uuid:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", NULL) == S_OK, "UnPublish");
    memset(rx, 0, sizeof(rx));
    n = recv(ls, rx, sizeof(rx) - 1, 0);
    CHECK(n > 0 && strstr(rx, "/discovery/Bye") != NULL, "Bye XML received n=%d", n);
    closesocket(ls);

    /* Send Probe multicast and verify ProbeHandler fires */
    const char *probe_xml =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
        "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\" "
        "xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" "
        "xmlns:wsd=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\">"
        "<soap:Header><wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>"
        "<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>"
        "<wsa:MessageID>urn:uuid:99999999-8888-7777-6666-555555555555</wsa:MessageID></soap:Header>"
        "<soap:Body><wsd:Probe/></soap:Body></soap:Envelope>";
    SOCKET ps = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(3702);
    dst.sin_addr.s_addr = inet_addr("239.255.255.250");
    struct in_addr lo;
    lo.s_addr = htonl(INADDR_LOOPBACK);
    setsockopt(ps, IPPROTO_IP, IP_MULTICAST_IF, (const char *)&lo, sizeof(lo));
    sendto(ps, probe_xml, (int)strlen(probe_xml), 0, (struct sockaddr *)&dst, sizeof(dst));
    closesocket(ps);

    CHECK(WaitForSingleObject(sink.ev, 3000) == WAIT_OBJECT_0 && sink.got_probe == 1, "ProbeHandler fired");

    /* Review finding 3: reject COM sink & msgparams with NULL vtable slots via tt_probe_com_iface */
    void *bad_vtbl[6] = { (void *)wsd_n_qi, (void *)wsd_n_addref, (void *)wsd_n_release, NULL, (void *)wsd_n_resolve, NULL };
    void *bad_obj = bad_vtbl;
    CHECK(vt->RegisterNotificationSink(pub, &bad_obj) == E_INVALIDARG, "bad-vtable sink rejected");
    CHECK(vt->MatchProbeEx(pub, NULL, &bad_obj, L"urn:uuid:11111111-2222-3333-4444-555555555555",
                           1, 1, 1, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == S_OK,
          "bad-vtable msgparams ignored safely");

    CHECK(vt->Release(pub) == 0, "publisher Release == 0");
    CHECK(sink.ref == 1, "publisher released sink ref=%ld", sink.ref);

    /* Review finding 1: rapid register+release teardown loop must not race or deadlock */
    for (int it = 0; it < 12; it++) {
        void *p2 = NULL;
        CHECK(pCreatePub(NULL, &p2) == S_OK && p2 != NULL, "rapid pub[%d]", it);
        if (p2) {
            const TestWsdPubVtbl *vt2 = *(const TestWsdPubVtbl **)p2;
            CHECK(vt2->RegisterNotificationSink(p2, &sink) == S_OK, "rapid reg[%d]", it);
            CHECK(vt2->Release(p2) == 0, "rapid rel[%d]", it);
            CHECK(sink.ref == 1, "rapid sink ref[%d]=%ld", it, sink.ref);
        }
    }

    CloseHandle(sink.ev);
    FreeLibrary(m);
}

/* ---- 6. itss / urlmon MkProtocol: Read before Start, NULL SENDINGREQUEST, MSITStore ProgID ---- */
typedef struct TestMkSink TestMkSink;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TestMkSink *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(TestMkSink *);
    ULONG   (WINAPI *Release)(TestMkSink *);
    HRESULT (WINAPI *Switch)(TestMkSink *, void *);
    HRESULT (WINAPI *ReportProgress)(TestMkSink *, ULONG, LPCWSTR);
    HRESULT (WINAPI *ReportData)(TestMkSink *, DWORD, ULONG, ULONG);
    HRESULT (WINAPI *ReportResult)(TestMkSink *, HRESULT, DWORD, LPCWSTR);
} TestMkSinkVtbl;

struct TestMkSink {
    const TestMkSinkVtbl *lpVtbl;
    int got_sending_null;
    int got_mime;
    HRESULT result_hr;
    DWORD result_err;
};

static HRESULT WINAPI mk_s_qi(TestMkSink *t, REFIID r, void **p) { (void)r; *p = t; return S_OK; }
static ULONG WINAPI mk_s_ar(TestMkSink *t) { (void)t; return 2; }
static ULONG WINAPI mk_s_rel(TestMkSink *t) { (void)t; return 1; }
static HRESULT WINAPI mk_s_sw(TestMkSink *t, void *d) { (void)t; (void)d; return S_OK; }
static HRESULT WINAPI mk_s_prog(TestMkSink *t, ULONG code, LPCWSTR txt)
{
    if (code == 11 /* BINDSTATUS_SENDINGREQUEST */ && txt == NULL) t->got_sending_null = 1;
    if (code == 13 /* BINDSTATUS_MIMETYPEAVAILABLE */ && txt && wcscmp(txt, L"text/html") == 0) t->got_mime = 1;
    return S_OK;
}
static HRESULT WINAPI mk_s_data(TestMkSink *t, DWORD f, ULONG p, ULONG m) { (void)t; (void)f; (void)p; (void)m; return S_OK; }
static HRESULT WINAPI mk_s_res(TestMkSink *t, HRESULT hr, DWORD err, LPCWSTR s) { (void)s; t->result_hr = hr; t->result_err = err; return S_OK; }
static const TestMkSinkVtbl g_mk_sink_vtbl = { mk_s_qi, mk_s_ar, mk_s_rel, mk_s_sw, mk_s_prog, mk_s_data, mk_s_res };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Start)(void *, LPCWSTR, void *, void *, DWORD, ULONG_PTR);
    HRESULT (WINAPI *Continue)(void *, void *);
    HRESULT (WINAPI *Abort)(void *, HRESULT, DWORD);
    HRESULT (WINAPI *Terminate)(void *, DWORD);
    HRESULT (WINAPI *Suspend)(void *);
    HRESULT (WINAPI *Resume)(void *);
    HRESULT (WINAPI *Read)(void *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    HRESULT (WINAPI *LockRequest)(void *, DWORD);
    HRESULT (WINAPI *UnlockRequest)(void *);
} TestIProtoVtbl;

static void test_itss_mk_protocol(void)
{
    static const GUID clsid_mk = { 0x79EAC9E6, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
    static const GUID iid_iprot = { 0x79EAC9E4, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
    static const GUID clsid_msit = { 0x9D148290, 0xB9C8, 0x11D0, { 0xA4,0xCC,0x00,0x00,0xF8,0x01,0x49,0xF6 } };

    GUID g = { 0 };
    CHECK(CLSIDFromProgID(L"MSITStore", &g) == S_OK && memcmp(&g, &clsid_msit, sizeof(g)) == 0, "CLSIDFromProgID(MSITStore)");

    void *proto = NULL;
    CHECK(CoCreateInstance(&clsid_mk, NULL, CLSCTX_INPROC_SERVER, &iid_iprot, &proto) == S_OK && proto != NULL, "CoCreateInstance(MkProtocol)");
    if (!proto) return;
    const TestIProtoVtbl *vt = *(const TestIProtoVtbl **)proto;

    BYTE buf[16];
    ULONG cb = 0xdeadbeefu;
    CHECK(vt->Read(proto, buf, sizeof(buf), &cb) == E_FAIL && cb == 0xdeadbeefu, "MkProtocol Read before Start cb=%#lx", (unsigned long)cb);

    TestMkSink sink = { &g_mk_sink_vtbl, 0, 0, S_OK, 0 };
    HRESULT hr = vt->Start(proto, L"mk:/test.html", &sink, NULL, 0, 0);
    CHECK(hr == (HRESULT)0x800C0005u /* INET_E_RESOURCE_NOT_FOUND */, "MkProtocol Start bad mk hr=%#lx", (unsigned long)hr);
    CHECK(sink.got_sending_null == 1, "MkProtocol SENDINGREQUEST NULL");
    CHECK(sink.got_mime == 1, "MkProtocol MIMETYPEAVAILABLE text/html");
    CHECK(sink.result_hr == (HRESULT)0x800C0005u && sink.result_err == 2, "MkProtocol ReportResult");

    /* Review finding 2: missing CHM & empty mk: URL fail cleanly via probed moniker path */
    TestMkSink sink2 = { &g_mk_sink_vtbl, 0, 0, S_OK, 0 };
    CHECK(vt->Start(proto, L"mk:@MSITStore:no_such_1434.chm::/a.html", &sink2, NULL, 0, 0) == (HRESULT)0x800C0005u &&
          sink2.got_sending_null == 1 && sink2.got_mime == 1 && sink2.result_hr == (HRESULT)0x800C0005u,
          "MkProtocol missing CHM clean fail");
    TestMkSink sink3 = { &g_mk_sink_vtbl, 0, 0, S_OK, 0 };
    CHECK(vt->Start(proto, L"mk:", &sink3, NULL, 0, 0) == (HRESULT)0x800C0005u &&
          sink3.got_sending_null == 1 && sink3.got_mime == 0,
          "MkProtocol empty mk: clean fail");

    vt->Release(proto);
}

/* ---- 7. wintrust: CryptCATOpen non-existing-only modes accept existing non-cat file ---- */
static void test_wintrust_catopen_modes(void)
{
    HMODULE m = LoadLibraryA("wintrust.dll");
    CHECK(m != NULL, "LoadLibrary(wintrust.dll)");
    if (!m) return;

    typedef HANDLE (WINAPI *CatOpen_t)(LPWSTR, DWORD, ULONG_PTR, DWORD, DWORD);
    typedef BOOL   (WINAPI *CatClose_t)(HANDLE);
    CatOpen_t pOpen = (CatOpen_t)(void *)GetProcAddress(m, "CryptCATOpen");
    CatClose_t pClose = (CatClose_t)(void *)GetProcAddress(m, "CryptCATClose");
    CHECK(pOpen && pClose, "wintrust exports");
    if (!pOpen || !pClose) { FreeLibrary(m); return; }

    WCHAR tmp[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(path, MAX_PATH, L"%lstest_1434_cat.tmp", tmp);

    DWORD modes[3] = { 0, 2 /* OPEN_ALWAYS */, 6 /* ALWAYS|EXISTING */ };
    for (int i = 0; i < 3; i++) {
        HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD wr = 0;
        WriteFile(hf, "test text", 9, &wr, NULL);
        CloseHandle(hf);
        SetLastError(0xdeadbeef);
        HANDLE hc = pOpen(path, modes[i], 0, 0, 0);
        CHECK(hc != INVALID_HANDLE_VALUE && GetLastError() == 0, "CryptCATOpen mode=%lu gle=%lu", (unsigned long)modes[i], (unsigned long)GetLastError());
        if (hc != INVALID_HANDLE_VALUE) CHECK(pClose(hc), "CryptCATClose mode=%lu", (unsigned long)modes[i]);
        DeleteFileW(path);
    }
    FreeLibrary(m);
}

/* ---- 8. vbscript: failed IDispatch PROPERTYPUT routes through On Error Resume Next ---- */
typedef struct {
    const IDispatchVtbl *lpVtbl;
    LONG ref;
    int put_called;
    int ok_val;
} TestVbsHost;

static HRESULT WINAPI vh_qi(IDispatch *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch)) {
        *p = i; IDispatch_AddRef(i); return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI vh_ar(IDispatch *i) { return (ULONG)InterlockedIncrement(&((TestVbsHost *)i)->ref); }
static ULONG WINAPI vh_rel(IDispatch *i) { return (ULONG)InterlockedDecrement(&((TestVbsHost *)i)->ref); }
static HRESULT WINAPI vh_gti(IDispatch *i, UINT *c) { (void)i; *c = 0; return S_OK; }
static HRESULT WINAPI vh_gt(IDispatch *i, UINT idx, LCID l, ITypeInfo **t) { (void)i; (void)idx; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI vh_ids(IDispatch *i, REFIID r, LPOLESTR *names, UINT c, LCID l, DISPID *ids)
{
    (void)i; (void)r; (void)l;
    if (c < 1 || !names[0]) return DISP_E_UNKNOWNNAME;
    if (_wcsicmp(names[0], L"BadProp") == 0) { ids[0] = 1; return S_OK; }
    if (_wcsicmp(names[0], L"Report") == 0) { ids[0] = 2; return S_OK; }
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI vh_inv(IDispatch *i, DISPID id, REFIID r, LCID l, WORD fl, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    TestVbsHost *h = (TestVbsHost *)i;
    (void)r; (void)l; (void)res; (void)ei; (void)ae;
    if (id == 1 && (fl & DISPATCH_PROPERTYPUT)) {
        h->put_called = 1;
        return E_INVALIDARG;
    }
    if (id == 2 && dp && dp->cArgs == 1) {
        VARIANT v;
        VariantInit(&v);
        if (SUCCEEDED(VariantChangeType(&v, &dp->rgvarg[0], 0, VT_I4))) h->ok_val = V_I4(&v);
        VariantClear(&v);
        return S_OK;
    }
    return DISP_E_MEMBERNOTFOUND;
}
static const IDispatchVtbl g_vh_vtbl = { vh_qi, vh_ar, vh_rel, vh_gti, vh_gt, vh_ids, vh_inv };

typedef struct TestSite TestSite;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TestSite *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(TestSite *);
    ULONG   (WINAPI *Release)(TestSite *);
    HRESULT (WINAPI *GetLCID)(TestSite *, LCID *);
    HRESULT (WINAPI *GetItemInfo)(TestSite *, LPCOLESTR, DWORD, IUnknown **, ITypeInfo **);
    HRESULT (WINAPI *GetDocVersionString)(TestSite *, BSTR *);
    HRESULT (WINAPI *OnScriptTerminate)(TestSite *, const VARIANT *, const EXCEPINFO *);
    HRESULT (WINAPI *OnStateChange)(TestSite *, DWORD);
    HRESULT (WINAPI *OnScriptError)(TestSite *, void *);
    HRESULT (WINAPI *OnEnterScript)(TestSite *);
    HRESULT (WINAPI *OnLeaveScript)(TestSite *);
} TestSiteVtbl;

struct TestSite {
    const TestSiteVtbl *lpVtbl;
    LONG ref;
    TestVbsHost *host;
};

static const GUID IID_IActiveScriptSite_t = { 0xDB01A1E3, 0xA42B, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
static HRESULT WINAPI site_qi(TestSite *s, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IActiveScriptSite_t)) { *p = s; InterlockedIncrement(&s->ref); return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI site_ar(TestSite *s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI site_rel(TestSite *s) { return (ULONG)InterlockedDecrement(&s->ref); }
static HRESULT WINAPI site_lcid(TestSite *s, LCID *l) { (void)s; *l = 0x409; return S_OK; }
static HRESULT WINAPI site_item(TestSite *s, LPCOLESTR name, DWORD mask, IUnknown **unk, ITypeInfo **ti)
{
    if (ti) *ti = NULL;
    if (unk) *unk = NULL;
    if (name && _wcsicmp(name, L"host") == 0 && (mask & 1) && unk) {
        *unk = (IUnknown *)s->host;
        IDispatch_AddRef((IDispatch *)s->host);
        return S_OK;
    }
    return TYPE_E_ELEMENTNOTFOUND;
}
static HRESULT WINAPI site_ver(TestSite *s, BSTR *b) { (void)s; *b = NULL; return E_NOTIMPL; }
static HRESULT WINAPI site_term(TestSite *s, const VARIANT *v, const EXCEPINFO *e) { (void)s; (void)v; (void)e; return S_OK; }
static HRESULT WINAPI site_sc(TestSite *s, DWORD st) { (void)s; (void)st; return S_OK; }
static HRESULT WINAPI site_err(TestSite *s, void *e) { (void)s; (void)e; return S_OK; }
static HRESULT WINAPI site_ent(TestSite *s) { (void)s; return S_OK; }
static HRESULT WINAPI site_lv(TestSite *s) { (void)s; return S_OK; }
static const TestSiteVtbl g_site_vtbl = { site_qi, site_ar, site_rel, site_lcid, site_item, site_ver, site_term, site_sc, site_err, site_ent, site_lv };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetScriptSite)(void *, void *);
    HRESULT (WINAPI *GetScriptSite)(void *, REFIID, void **);
    HRESULT (WINAPI *SetScriptState)(void *, DWORD);
    HRESULT (WINAPI *GetScriptState)(void *, DWORD *);
    HRESULT (WINAPI *Close)(void *);
    HRESULT (WINAPI *AddNamedItem)(void *, LPCOLESTR, DWORD);
} TestASVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *InitNew)(void *);
    HRESULT (WINAPI *AddScriptlet)(void *, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, DWORD_PTR, ULONG, DWORD, BSTR *, EXCEPINFO *);
    HRESULT (WINAPI *ParseScriptText)(void *, LPCOLESTR, LPCOLESTR, IUnknown *, LPCOLESTR, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
} TestASPVtbl;

static void test_vbscript_propput_oern(void)
{
    static const GUID clsid_vbs = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4,0xB0,0x00,0xAA,0x00,0x4A,0x55,0xE8 } };
    static const GUID iid_as = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
    static const GUID iid_asp32 = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
    static const GUID iid_asp64 = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97,0xEA,0xD5,0x2C,0xB4,0xD7,0x6D,0x17 } };

    void *as = NULL;
    CHECK(CoCreateInstance(&clsid_vbs, NULL, CLSCTX_INPROC_SERVER, &iid_as, &as) == S_OK && as != NULL, "CoCreateInstance(VBScript)");
    if (!as) return;
    const TestASVtbl *asv = *(const TestASVtbl **)as;
    void *asp = NULL;
    CHECK(asv->QueryInterface(as, sizeof(void *) == 8 ? &iid_asp64 : &iid_asp32, &asp) == S_OK && asp != NULL, "QI IActiveScriptParse");
    if (!asp) { asv->Release(as); return; }
    const TestASPVtbl *aspv = *(const TestASPVtbl **)asp;

    TestVbsHost host = { &g_vh_vtbl, 1, 0, 0 };
    TestSite site = { &g_site_vtbl, 1, &host };
    CHECK(asv->SetScriptSite(as, &site) == S_OK, "SetScriptSite");
    CHECK(aspv->InitNew(asp) == S_OK, "InitNew");
    CHECK(asv->AddNamedItem(as, L"host", 2 /* SCRIPTITEM_ISVISIBLE */) == S_OK, "AddNamedItem");

    const WCHAR *code =
        L"On Error Resume Next\r\n"
        L"Err.Clear\r\n"
        L"host.BadProp = -1\r\n"
        L"Call host.Report(Err.Number)\r\n";
    EXCEPINFO ei;
    memset(&ei, 0, sizeof(ei));
    CHECK(aspv->ParseScriptText(asp, code, NULL, NULL, NULL, 0, 0, 0, NULL, &ei) == S_OK, "ParseScriptText");
    CHECK(asv->SetScriptState(as, 2 /* SCRIPTSTATE_CONNECTED */) == S_OK, "SetScriptState(CONNECTED)");
    CHECK(host.put_called == 1 && host.ok_val == 5, "OERN caught PROPERTYPUT E_INVALIDARG: put=%d err=%d", host.put_called, host.ok_val);

    asv->Close(as);
    aspv->Release(asp);
    asv->Release(as);
}

int main(void)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    test_webservices_guid();
    test_nsi_descr_parity();
    test_httpapi_bad_request_fin();
    test_inetmib1_tables();
    test_wsdapi_discovery();
    test_itss_mk_protocol();
    test_wintrust_catopen_modes();
    test_vbscript_propput_oern();

    CoUninitialize();
    WSACleanup();

    if (g_fails == 0) {
        printf("CONF_WEB_SEC_WSD_1434 OK\n");
        return 0;
    }
    fprintf(stderr, "CONF_WEB_SEC_WSD_1434 FAILED (%d failures)\n", g_fails);
    return 1;
}
