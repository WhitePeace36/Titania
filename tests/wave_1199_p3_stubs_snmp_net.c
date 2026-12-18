/*
 * Wave 1199: Regression test for all 11 DLLs in src/snmp_net_ext.cpp
 * (317 -> 0 stubs):
 *   snmpapi, wsnmp32, inetmib1, mgmtapi, wsdapi, clusapi,
 *   ndfapi, query, mprapi, msports, traffic.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [L%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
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

typedef struct {
    T_AsnOctets dstParty;
    T_AsnOctets srcParty;
    T_AsnOctets context;
    BYTE        pduType;
    BYTE        pad[3];
    int32_t     reqId;
    int32_t     errStatus;
    int32_t     errIndex;
    T_SnmpVbl   vbl;
} T_SnmpMgmtCom;

typedef struct { uint32_t len; BYTE *ptr; } T_smiOCTETS;
typedef struct { uint32_t len; uint32_t *ptr; } T_smiOID;
typedef struct { uint32_t hipart; uint32_t lopart; } T_smiCNTR64;
typedef struct {
    uint32_t syntax;
    union {
        int32_t     sNumber;
        uint32_t    uNumber;
        T_smiCNTR64 hNumber;
        T_smiOCTETS string;
        T_smiOID    oid;
        BYTE        empty;
    } value;
} T_smiVALUE;

static void test_snmpapi_inetmib1_mgmtapi(void)
{
    HMODULE hS = LoadLibraryA("snmpapi.dll");
    HMODULE hI = LoadLibraryA("inetmib1.dll");
    HMODULE hM = LoadLibraryA("mgmtapi.dll");
    CHECK(hS && hI && hM, "load snmpapi/inetmib1/mgmtapi");
    if (!hS || !hI || !hM) return;

    typedef BOOL  (WINAPI *pfn_IsIpx)(const char *, char *, char *);
    typedef BOOL  (WINAPI *pfn_Addr2Sock)(const char *, void *);
    typedef DWORD (WINAPI *pfn_Enc)(DWORD, void *, BYTE **, UINT *);
    typedef DWORD (WINAPI *pfn_Dec)(DWORD *, void *, BYTE *, UINT, BOOL);
    typedef void  (WINAPI *pfn_Rel)(void *);
    typedef void  (WINAPI *pfn_MemFree)(void *);
    typedef void  (WINAPI *pfn_OidFree)(T_AsnOid *);
    typedef void  (WINAPI *pfn_OctFree)(T_AsnOctets *);
    typedef void  (WINAPI *pfn_VblFree)(T_SnmpVbl *);
    typedef BOOL  (WINAPI *pfn_Gen1)(DWORD);
    typedef BOOL  (WINAPI *pfn_Gen2)(DWORD, DWORD);
    typedef BOOL  (WINAPI *pfn_GenTrap)(T_AsnOid *, DWORD, DWORD, DWORD, T_SnmpVbl *);
    typedef void  (WINAPI *pfn_PrintOid)(const T_AsnOid *);
    typedef void  (WINAPI *pfn_PrintAny)(const T_AsnAny *);
    typedef void  (__cdecl *pfn_DbgPrint)(INT, const char *, ...);
    typedef void  (WINAPI *pfn_SetLvl)(INT);
    typedef void  (WINAPI *pfn_RepEv)(DWORD, DWORD, const char **, DWORD);

    pfn_IsIpx pIpx = (pfn_IsIpx)GetProcAddress(hS, "SnmpSvcAddrIsIpx");
    pfn_Addr2Sock pA2S = (pfn_Addr2Sock)GetProcAddress(hS, "SnmpSvcAddrToSocket");
    pfn_Enc pEnc = (pfn_Enc)GetProcAddress(hS, "SnmpSvcEncodeMessage");
    pfn_Dec pDec = (pfn_Dec)GetProcAddress(hS, "SnmpSvcDecodeMessage");
    pfn_Rel pRel = (pfn_Rel)GetProcAddress(hS, "SnmpSvcReleaseMessage");
    pfn_MemFree pFree = (pfn_MemFree)GetProcAddress(hS, "SnmpUtilMemFree");
    pfn_OidFree pOidFree = (pfn_OidFree)GetProcAddress(hS, "SnmpUtilOidFree");
    pfn_OctFree pOctFree = (pfn_OctFree)GetProcAddress(hS, "SnmpUtilOctetsFree");
    pfn_VblFree pVblFree = (pfn_VblFree)GetProcAddress(hS, "SnmpUtilVarBindListFree");

    char net[4] = {0}, node[6] = {0};
    CHECK(pIpx("00112233.AABBCCDDEEFF", net, node) == TRUE &&
          (BYTE)net[0] == 0x00 && (BYTE)net[3] == 0x33 &&
          (BYTE)node[0] == 0xAA && (BYTE)node[5] == 0xFF, "SnmpSvcAddrIsIpx valid");
    CHECK(pIpx("127.0.0.1", net, node) == FALSE, "SnmpSvcAddrIsIpx rejects IPv4");

    BYTE sa[16] = {0};
    CHECK(pA2S("127.0.0.1:1161", sa) == TRUE && *(WORD *)sa == 2 && sa[4] == 127 && sa[7] == 1,
          "SnmpSvcAddrToSocket IPv4:port");
    CHECK(pA2S("not..an..ip", sa) == FALSE, "SnmpSvcAddrToSocket invalid");

    /* BER encode/decode round-trip */
    T_SnmpMgmtCom msg_in;
    memset(&msg_in, 0, sizeof(msg_in));
    msg_in.context.stream = (BYTE *)"public";
    msg_in.context.length = 6;
    msg_in.pduType = 0xA0;
    msg_in.reqId = 42;
    BYTE *ber = NULL; UINT blen = 0;
    CHECK(pEnc(1, &msg_in, &ber, &blen) == 0 && ber != NULL && blen > 10 && ber[0] == 0x30,
          "SnmpSvcEncodeMessage BER");
    T_SnmpMgmtCom msg_out;
    memset(&msg_out, 0, sizeof(msg_out));
    DWORD auth_out = 99;
    CHECK(pDec(&auth_out, &msg_out, ber, blen, TRUE) == 0 && auth_out == 1 &&
          msg_out.reqId == 42 && msg_out.context.length == 6 &&
          memcmp(msg_out.context.stream, "public", 6) == 0, "SnmpSvcDecodeMessage BER round-trip");
    pRel(&msg_out);
    pFree(ber);
    BYTE junk[4] = { 0xFF, 0x01, 0x02, 0x03 };
    CHECK(pDec(&auth_out, &msg_out, junk, 4, TRUE) != 0, "SnmpSvcDecodeMessage rejects bad BER");
    /* Review #2: 4-byte BER length 0xFFFFFFFF must not wrap 32-bit size_t */
    BYTE wrap_ber[8] = { 0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF, 0x02, 0x01 };
    CHECK(pDec(&auth_out, &msg_out, wrap_ber, sizeof(wrap_ber), TRUE) != 0, "SnmpSvcDecodeMessage rejects 0xFFFFFFFF BER length");
    /* Review #3: SnmpSvcEncodeMessage rejects unreadable octet string stream */
    T_SnmpVb bad_vb; memset(&bad_vb, 0, sizeof(bad_vb));
    bad_vb.value.asnType = 0x04;
    bad_vb.value.asnValue.string.length = 16;
    bad_vb.value.asnValue.string.stream = (BYTE *)(uintptr_t)0x1;
    T_SnmpMgmtCom bad_msg = msg_in;
    bad_msg.vbl.list = &bad_vb; bad_msg.vbl.len = 1;
    BYTE *bad_ber = NULL; UINT bad_blen = 0;
    CHECK(pEnc(1, &bad_msg, &bad_ber, &bad_blen) != 0 && bad_ber == NULL, "SnmpSvcEncodeMessage rejects bad octet stream");

    /* Print / DbgPrint / ReportEvent */
    UINT oid_ids[] = { 1, 3, 6, 1 };
    T_AsnOid oid1 = { 4, oid_ids };
    T_AsnAny any1; memset(&any1, 0, sizeof(any1)); any1.asnType = 0x02; any1.asnValue.number = 77;
    ((pfn_SetLvl)GetProcAddress(hS, "SnmpSvcSetLogLevel"))(5);
    ((pfn_PrintOid)GetProcAddress(hS, "SnmpUtilPrintOid"))(&oid1);
    ((pfn_PrintAny)GetProcAddress(hS, "SnmpUtilPrintAsnAny"))(&any1);
    ((pfn_DbgPrint)GetProcAddress(hS, "SnmpUtilDbgPrint"))(3, "test %d %s", 123, "ok");
    const char *subs[2] = { "sub1", "sub2" };
    ((pfn_RepEv)GetProcAddress(hS, "SnmpSvcReportEvent"))(1, 2, subs, 0);

    /* Generate traps + dequeue via inetmib1 SnmpExtensionTrap & mgmtapi SnmpMgrGetTrap(Ex) */
    CHECK(((pfn_Gen1)GetProcAddress(hS, "SnmpSvcGenerateColdStartTrap"))(0) == TRUE, "ColdStartTrap");
    CHECK(((pfn_Gen1)GetProcAddress(hS, "SnmpSvcGenerateWarmStartTrap"))(0) == TRUE, "WarmStartTrap");
    CHECK(((pfn_Gen1)GetProcAddress(hS, "SnmpSvcGenerateAuthFailTrap"))(0) == TRUE, "AuthFailTrap");
    CHECK(((pfn_Gen2)GetProcAddress(hS, "SnmpSvcGenerateLinkDownTrap"))(0, 7) == TRUE, "LinkDownTrap");
    CHECK(((pfn_Gen2)GetProcAddress(hS, "SnmpSvcGenerateLinkUpTrap"))(0, 8) == TRUE, "LinkUpTrap");
    CHECK(((pfn_GenTrap)GetProcAddress(hS, "SnmpSvcGenerateTrap"))(&oid1, 6, 99, 1234, NULL) == TRUE, "GenerateTrap");

    typedef BOOL (WINAPI *pfn_InitEx)(T_AsnOid *);
    typedef BOOL (WINAPI *pfn_Query)(BYTE, T_SnmpVbl *, int32_t *, int32_t *);
    typedef BOOL (WINAPI *pfn_ExtTrap)(T_AsnOid *, int32_t *, int32_t *, uint32_t *, T_SnmpVbl *);

    T_AsnOid next_r = { 5, (UINT *)0x1 };
    CHECK(((pfn_InitEx)GetProcAddress(hI, "SnmpExtensionInitEx"))(&next_r) == FALSE && next_r.idLength == 0,
          "inetmib1 SnmpExtensionInitEx");

    /* Query 1.3.6.1.2.1.1.1.0: Win11 26100 inetmib1 returns NOSUCHNAME (es=2, ei=1) on GET
     * and advances to 1.3.6.1.2.1.2.1.0 (ifNumber) on GETNEXT (sweep103 s103_snmp_wsnmp_mgmt op=9
     * steps 011/044/065/126/167/170/195). */
    UINT sysdescr_ids[] = { 1, 3, 6, 1, 2, 1, 1, 1, 0 };
    T_SnmpVb qvb; memset(&qvb, 0, sizeof(qvb));
    qvb.name.idLength = 9; qvb.name.ids = sysdescr_ids;
    T_SnmpVbl qvbl = { &qvb, 1 };
    int32_t es = -1, ei = -1;
    CHECK(((pfn_Query)GetProcAddress(hI, "SnmpExtensionQuery"))(0xA0, &qvbl, &es, &ei) == TRUE &&
          es == 2 && ei == 1,
          "inetmib1 SnmpExtensionQuery GET sysDescr -> NOSUCHNAME");
    es = -1; ei = -1;
    CHECK(((pfn_Query)GetProcAddress(hI, "SnmpExtensionQuery"))(0xA1, &qvbl, &es, &ei) == TRUE &&
          es == 0 && ei == 0 && qvb.name.idLength == 9 && qvb.name.ids[6] == 2 &&
          qvb.value.asnType == 0x02,
          "inetmib1 SnmpExtensionQuery GETNEXT -> ifNumber");
    pOidFree(&qvb.name);

    /* Dequeue first trap via SnmpExtensionTrap (ColdStart = 0) */
    T_AsnOid tent = {0}; int32_t tgen = -1, tspec = -1; uint32_t tts = 0; T_SnmpVbl tvbl = {0};
    CHECK(((pfn_ExtTrap)GetProcAddress(hI, "SnmpExtensionTrap"))(&tent, &tgen, &tspec, &tts, &tvbl) == TRUE &&
          tgen == 0 && tent.idLength > 0, "inetmib1 SnmpExtensionTrap ColdStart");
    pOidFree(&tent); pVblFree(&tvbl);

    /* Dequeue remaining 5 traps via mgmtapi SnmpMgrGetTrap / SnmpMgrGetTrapEx */
    typedef BOOL   (WINAPI *pfn_GetTrap)(T_AsnOid *, T_AsnOctets *, int32_t *, int32_t *, uint32_t *, T_SnmpVbl *);
    typedef BOOL   (WINAPI *pfn_GetTrapEx)(T_AsnOid *, T_AsnOctets *, T_AsnOctets *, int32_t *, int32_t *, T_AsnOctets *, uint32_t *, T_SnmpVbl *);
    typedef HANDLE (WINAPI *pfn_MgrOpen)(const char *, const char *, INT, INT);
    typedef BOOL   (WINAPI *pfn_MgrClose)(HANDLE);
    typedef BOOL   (WINAPI *pfn_MgrCtl)(HANDLE, DWORD, void *, DWORD, void *, DWORD, DWORD *);
    pfn_GetTrap pGT = (pfn_GetTrap)GetProcAddress(hM, "SnmpMgrGetTrap");
    pfn_GetTrapEx pGTE = (pfn_GetTrapEx)GetProcAddress(hM, "SnmpMgrGetTrapEx");

    T_AsnOctets ip = {0}, src = {0}, comm = {0};
    CHECK(pGT(&tent, &ip, &tgen, &tspec, &tts, &tvbl) == TRUE && tgen == 1 && ip.length == 4, "SnmpMgrGetTrap WarmStart");
    pOidFree(&tent); pOctFree(&ip); pVblFree(&tvbl);
    for (int k = 0; k < 4; k++) {
        CHECK(pGTE(&tent, &ip, &src, &tgen, &tspec, &comm, &tts, &tvbl) == TRUE, "SnmpMgrGetTrapEx #%d", k);
        pOidFree(&tent); pOctFree(&ip); pOctFree(&src); pOctFree(&comm); pVblFree(&tvbl);
    }
    SetLastError(0);
    CHECK(pGT(&tent, &ip, &tgen, &tspec, &tts, &tvbl) == FALSE && GetLastError() == ERROR_NO_MORE_ITEMS,
          "SnmpMgrGetTrap empty -> ERROR_NO_MORE_ITEMS");

    HANDLE hsess = ((pfn_MgrOpen)GetProcAddress(hM, "SnmpMgrOpen"))("127.0.0.1", "public", 1000, 1);
    DWORD port = 1161, retb = 0;
    CHECK(hsess != NULL, "SnmpMgrOpen");
    CHECK(((pfn_MgrCtl)GetProcAddress(hM, "SnmpMgrCtl"))(hsess, 1, &port, 4, NULL, 0, &retb) == TRUE, "SnmpMgrCtl port");
    CHECK(((pfn_MgrCtl)GetProcAddress(hM, "SnmpMgrCtl"))((HANDLE)0xBAD, 1, &port, 4, NULL, 0, &retb) == FALSE &&
          GetLastError() == ERROR_INVALID_HANDLE, "SnmpMgrCtl invalid handle");
    CHECK(((pfn_MgrClose)GetProcAddress(hM, "SnmpMgrClose"))(hsess) == TRUE, "SnmpMgrClose");
}

static void test_wsnmp32(void)
{
    HMODULE h = LoadLibraryA("wsnmp32.dll");
    CHECK(h != NULL, "load wsnmp32.dll");
    if (!h) return;

    typedef DWORD  (WINAPI *pfn_Start)(DWORD *, DWORD *, DWORD *, DWORD *, DWORD *);
    typedef DWORD  (WINAPI *pfn_Clean)(void);
    typedef HANDLE (WINAPI *pfn_Open)(HWND, UINT);
    typedef DWORD  (WINAPI *pfn_Close)(HANDLE);
    typedef HANDLE (WINAPI *pfn_S2E)(HANDLE, const char *);
    typedef DWORD  (WINAPI *pfn_E2S)(HANDLE, DWORD, char *);
    typedef DWORD  (WINAPI *pfn_FreeH)(HANDLE);
    typedef DWORD  (WINAPI *pfn_SetD)(HANDLE, DWORD);
    typedef DWORD  (WINAPI *pfn_Get2)(HANDLE, DWORD *, DWORD *);
    typedef HANDLE (WINAPI *pfn_S2C)(HANDLE, const T_smiOCTETS *);
    typedef DWORD  (WINAPI *pfn_C2S)(HANDLE, T_smiOCTETS *);
    typedef HANDLE (WINAPI *pfn_CreateVbl)(HANDLE, const T_smiOID *, const T_smiVALUE *);
    typedef HANDLE (WINAPI *pfn_Dup)(HANDLE, HANDLE);
    typedef DWORD  (WINAPI *pfn_GetVb)(HANDLE, DWORD, T_smiOID *, T_smiVALUE *);
    typedef DWORD  (WINAPI *pfn_SetVb)(HANDLE, DWORD, const T_smiOID *, const T_smiVALUE *);
    typedef DWORD  (WINAPI *pfn_DelVb)(HANDLE, DWORD);
    typedef HANDLE (WINAPI *pfn_CreatePdu)(HANDLE, DWORD, DWORD, DWORD, DWORD, HANDLE);
    typedef DWORD  (WINAPI *pfn_GetPdu)(HANDLE, DWORD *, DWORD *, DWORD *, DWORD *, HANDLE *);
    typedef DWORD  (WINAPI *pfn_SetPdu)(HANDLE, const DWORD *, const DWORD *, const DWORD *, const DWORD *, const HANDLE *);
    typedef DWORD  (WINAPI *pfn_Enc)(HANDLE, HANDLE, HANDLE, HANDLE, HANDLE, T_smiOCTETS *);
    typedef DWORD  (WINAPI *pfn_Dec)(HANDLE, HANDLE *, HANDLE *, HANDLE *, HANDLE *, const T_smiOCTETS *);
    typedef DWORD  (WINAPI *pfn_Send)(HANDLE, HANDLE, HANDLE, HANDLE, HANDLE);
    typedef DWORD  (WINAPI *pfn_Recv)(HANDLE, HANDLE *, HANDLE *, HANDLE *, HANDLE *);
    typedef DWORD  (WINAPI *pfn_Reg)(HANDLE, HANDLE, HANDLE, HANDLE, const T_smiOID *, DWORD);
    typedef DWORD  (WINAPI *pfn_FreeDesc)(DWORD, void *);
    typedef DWORD  (WINAPI *pfn_Convey)(DWORD);
    typedef DWORD  (WINAPI *pfn_SetAddr)(const char *);

    DWORD maj = 0, min = 0, lvl = 0, tm = 0, rm = 0;
    CHECK(((pfn_Start)GetProcAddress(h, "SnmpStartup"))(&maj, &min, &lvl, &tm, &rm) == 1, "SnmpStartup");
    HANDLE sess = ((pfn_Open)GetProcAddress(h, "SnmpOpen"))(NULL, 0);
    CHECK(sess != NULL, "SnmpOpen");

    /* Entity lifecycle */
    HANDLE ent = ((pfn_S2E)GetProcAddress(h, "SnmpStrToEntity"))(sess, "127.0.0.1");
    CHECK(ent != NULL, "SnmpStrToEntity");
    char ebuf[32] = {0};
    CHECK(((pfn_E2S)GetProcAddress(h, "SnmpEntityToStr"))(ent, 4, ebuf) == 0, "SnmpEntityToStr small buffer fails");
    CHECK(((pfn_E2S)GetProcAddress(h, "SnmpEntityToStr"))(ent, sizeof(ebuf), ebuf) == 10 && strcmp(ebuf, "127.0.0.1") == 0,
          "SnmpEntityToStr=%s", ebuf);
    CHECK(((pfn_SetD)GetProcAddress(h, "SnmpSetPort"))(ent, 1161) == 1, "SnmpSetPort");
    CHECK(((pfn_SetD)GetProcAddress(h, "SnmpSetTimeout"))(ent, 250) == 1, "SnmpSetTimeout");
    CHECK(((pfn_SetD)GetProcAddress(h, "SnmpSetRetry"))(ent, 5) == 1, "SnmpSetRetry");
    DWORD t1 = 0, t2 = 0, r1 = 0, r2 = 0;
    CHECK(((pfn_Get2)GetProcAddress(h, "SnmpGetTimeout"))(ent, &t1, &t2) == 1 && t1 == 250, "SnmpGetTimeout");
    CHECK(((pfn_Get2)GetProcAddress(h, "SnmpGetRetry"))(ent, &r1, &r2) == 1 && r1 == 5, "SnmpGetRetry");
    CHECK(((pfn_SetD)GetProcAddress(h, "SnmpListen"))(ent, 1) == 1, "SnmpListen");

    /* Context lifecycle */
    T_smiOCTETS co = { 6, (BYTE *)"public" };
    HANDLE ctx = ((pfn_S2C)GetProcAddress(h, "SnmpStrToContext"))(sess, &co);
    CHECK(ctx != NULL, "SnmpStrToContext");
    T_smiOCTETS co_out = {0};
    CHECK(((pfn_C2S)GetProcAddress(h, "SnmpContextToStr"))(ctx, &co_out) == 1 && co_out.len == 6 &&
          memcmp(co_out.ptr, "public", 6) == 0, "SnmpContextToStr");
    ((pfn_FreeDesc)GetProcAddress(h, "SnmpFreeDescriptor"))(0x04, &co_out);

    /* VBL lifecycle */
    uint32_t ids1[] = { 1, 3, 6, 1, 2, 1, 1, 1, 0 };
    T_smiOID o1 = { 9, ids1 };
    T_smiVALUE v1; memset(&v1, 0, sizeof(v1)); v1.syntax = 0x02; v1.value.sNumber = 31337;
    HANDLE vbl = ((pfn_CreateVbl)GetProcAddress(h, "SnmpCreateVbl"))(sess, &o1, &v1);
    CHECK(vbl != NULL && ((pfn_FreeH)GetProcAddress(h, "SnmpCountVbl"))(vbl) == 1, "SnmpCreateVbl/Count");
    T_smiVALUE v2; memset(&v2, 0, sizeof(v2)); v2.syntax = 0x04; v2.value.string.len = 2; v2.value.string.ptr = (BYTE *)"hi";
    CHECK(((pfn_SetVb)GetProcAddress(h, "SnmpSetVb"))(vbl, 0, &o1, &v2) == 2, "SnmpSetVb append");
    HANDLE vbl2 = ((pfn_Dup)GetProcAddress(h, "SnmpDuplicateVbl"))(sess, vbl);
    CHECK(vbl2 != NULL && ((pfn_FreeH)GetProcAddress(h, "SnmpCountVbl"))(vbl2) == 2, "SnmpDuplicateVbl");
    T_smiOID go = {0}; T_smiVALUE gv; memset(&gv, 0, sizeof(gv));
    CHECK(((pfn_GetVb)GetProcAddress(h, "SnmpGetVb"))(vbl2, 1, &go, &gv) == 1 && go.len == 9 && gv.value.sNumber == 31337,
          "SnmpGetVb #1");
    ((pfn_FreeDesc)GetProcAddress(h, "SnmpFreeDescriptor"))(0x06, &go);
    CHECK(((pfn_DelVb)GetProcAddress(h, "SnmpDeleteVb"))(vbl2, 2) == 1 &&
          ((pfn_FreeH)GetProcAddress(h, "SnmpCountVbl"))(vbl2) == 1, "SnmpDeleteVb");

    /* PDU + Encode/Decode + Send/Recv/Cancel + Register */
    HANDLE pdu = ((pfn_CreatePdu)GetProcAddress(h, "SnmpCreatePdu"))(sess, 0xA0, 99, 0, 0, vbl2);
    CHECK(pdu != NULL, "SnmpCreatePdu");
    DWORD pt = 0, rid = 0, es = 9, ei = 9; HANDLE pvbl = NULL;
    CHECK(((pfn_GetPdu)GetProcAddress(h, "SnmpGetPduData"))(pdu, &pt, &rid, &es, &ei, &pvbl) == 1 &&
          pt == 0xA0 && rid == 99 && pvbl != NULL, "SnmpGetPduData");
    ((pfn_FreeH)GetProcAddress(h, "SnmpFreeVbl"))(pvbl);
    DWORD new_rid = 100;
    CHECK(((pfn_SetPdu)GetProcAddress(h, "SnmpSetPduData"))(pdu, NULL, &new_rid, NULL, NULL, NULL) == 1, "SnmpSetPduData");
    HANDLE pdu2 = ((pfn_Dup)GetProcAddress(h, "SnmpDuplicatePdu"))(sess, pdu);
    CHECK(pdu2 != NULL, "SnmpDuplicatePdu");

    T_smiOCTETS wire = {0};
    CHECK(((pfn_Enc)GetProcAddress(h, "SnmpEncodeMsg"))(sess, ent, ent, ctx, pdu2, &wire) > 10 && wire.ptr != NULL,
          "SnmpEncodeMsg");
    HANDLE ds = NULL, dd = NULL, dc = NULL, dp = NULL;
    CHECK(((pfn_Dec)GetProcAddress(h, "SnmpDecodeMsg"))(sess, &ds, &dd, &dc, &dp, &wire) == wire.len && dp != NULL,
          "SnmpDecodeMsg");
    ((pfn_FreeDesc)GetProcAddress(h, "SnmpFreeDescriptor"))(0x04, &wire);
    CHECK(((pfn_GetPdu)GetProcAddress(h, "SnmpGetPduData"))(dp, &pt, &rid, &es, &ei, NULL) == 1 && rid == 100,
          "SnmpDecodeMsg reqId=100");
    ((pfn_FreeH)GetProcAddress(h, "SnmpFreeEntity"))(ds);
    ((pfn_FreeH)GetProcAddress(h, "SnmpFreeEntity"))(dd);
    ((pfn_FreeH)GetProcAddress(h, "SnmpFreeContext"))(dc);
    ((pfn_FreeH)GetProcAddress(h, "SnmpFreePdu"))(dp);

    CHECK(((pfn_Send)GetProcAddress(h, "SnmpSendMsg"))(sess, ent, ent, ctx, pdu2) == 1, "SnmpSendMsg local");
    CHECK(((pfn_SetD)GetProcAddress(h, "SnmpCancelMsg"))(sess, 100) == 1, "SnmpCancelMsg cancels reqId=100");
    CHECK(((pfn_Send)GetProcAddress(h, "SnmpSendMsg"))(sess, ent, ent, ctx, pdu2) == 1, "SnmpSendMsg #2");
    CHECK(((pfn_Recv)GetProcAddress(h, "SnmpRecvMsg"))(sess, &ds, &dd, &dc, &dp) == 1 && dp != NULL, "SnmpRecvMsg");
    ((pfn_FreeH)GetProcAddress(h, "SnmpFreeEntity"))(ds);
    ((pfn_FreeH)GetProcAddress(h, "SnmpFreeEntity"))(dd);
    ((pfn_FreeH)GetProcAddress(h, "SnmpFreeContext"))(dc);
    ((pfn_FreeH)GetProcAddress(h, "SnmpFreePdu"))(dp);

    CHECK(((pfn_Reg)GetProcAddress(h, "SnmpRegister"))(sess, ent, ent, ctx, &o1, 1) == 1, "SnmpRegister ON");
    CHECK(((pfn_Reg)GetProcAddress(h, "SnmpRegister"))(sess, ent, ent, ctx, &o1, 0) == 1, "SnmpRegister OFF");
    CHECK(((pfn_Convey)GetProcAddress(h, "_SnmpConveyAgentAddress@4"))(1) == 1, "_SnmpConveyAgentAddress@4");
    CHECK(((pfn_SetAddr)GetProcAddress(h, "_SnmpSetAgentAddress@4"))("127.0.0.1") == 1, "_SnmpSetAgentAddress@4");

    CHECK(((pfn_FreeH)GetProcAddress(h, "SnmpFreePdu"))(pdu2) == 1, "SnmpFreePdu");
    CHECK(((pfn_FreeH)GetProcAddress(h, "SnmpFreePdu"))(pdu) == 1, "SnmpFreePdu #2");
    CHECK(((pfn_FreeH)GetProcAddress(h, "SnmpFreeVbl"))(vbl2) == 1, "SnmpFreeVbl");
    CHECK(((pfn_FreeH)GetProcAddress(h, "SnmpFreeVbl"))(vbl) == 1, "SnmpFreeVbl #2");
    CHECK(((pfn_FreeH)GetProcAddress(h, "SnmpFreeContext"))(ctx) == 1, "SnmpFreeContext");
    CHECK(((pfn_FreeH)GetProcAddress(h, "SnmpFreeEntity"))(ent) == 1, "SnmpFreeEntity");
    CHECK(((pfn_Close)GetProcAddress(h, "SnmpClose"))(sess) == 1, "SnmpClose");
    CHECK(((pfn_Clean)GetProcAddress(h, "SnmpCleanup"))() == 1, "SnmpCleanup");
}

static void test_wsdapi_ndf_msports(void)
{
    /* wsdapi */
    HMODULE hW = LoadLibraryA("wsdapi.dll");
    CHECK(hW != NULL, "load wsdapi.dll");
    if (hW) {
        typedef HRESULT (WINAPI *pfn_Fw)(LPCWSTR);
        typedef HRESULT (WINAPI *pfn_Notif)(void *, void **);
        typedef HRESULT (WINAPI *pfn_Cancel)(void *);
        typedef HRESULT (WINAPI *pfn_CmpEp)(const void *, const void *);
        typedef HRESULT (WINAPI *pfn_Copy)(const void *, void **);
        typedef HRESULT (WINAPI *pfn_Uri)(LPCWSTR, DWORD, LPWSTR *, DWORD *);
        typedef HRESULT (WINAPI *pfn_GetNm)(LPCWSTR, LPCWSTR, void **);
        typedef void    (WINAPI *pfn_Free)(void *);

        pfn_Fw pAddFw = (pfn_Fw)GetProcAddress(hW, "WSDAddFirewallCheck");
        pfn_Fw pRemFw = (pfn_Fw)GetProcAddress(hW, "WSDRemoveFirewallCheck");
        CHECK(pAddFw(L"Rule1") == S_OK && pRemFw(L"Rule1") == S_OK && pRemFw(L"Rule1") == S_FALSE, "WSD FirewallCheck");
        CHECK(pAddFw(NULL) == E_INVALIDARG, "WSDAddFirewallCheck NULL");

        void *nh = NULL;
        CHECK(((pfn_Notif)GetProcAddress(hW, "WSDNotifyNetworkChange"))((void *)test_wsdapi_ndf_msports, &nh) == S_OK && nh != NULL,
              "WSDNotifyNetworkChange");
        CHECK(((pfn_Cancel)GetProcAddress(hW, "WSDCancelNetworkChangeNotify"))(nh) == S_OK &&
              ((pfn_Cancel)GetProcAddress(hW, "WSDCancelNetworkChangeNotify"))(nh) == E_INVALIDARG,
              "WSDCancelNetworkChangeNotify");

        struct { LPCWSTR addr; void *p1, *p2, *p3, *p4, *p5; } ep1 = { L"urn:uuid:1234", 0,0,0,0,0 }, ep2 = { L"urn:uuid:1234", 0,0,0,0,0 }, ep3 = { L"urn:uuid:5678", 0,0,0,0,0 };
        CHECK(((pfn_CmpEp)GetProcAddress(hW, "WSDCompareEndpoints"))(&ep1, &ep2) == S_OK, "WSDCompareEndpoints equal");
        CHECK(((pfn_CmpEp)GetProcAddress(hW, "WSDCompareEndpoints"))(&ep1, &ep3) == S_FALSE, "WSDCompareEndpoints diff");
        void *ep_copy = NULL;
        CHECK(((pfn_Copy)GetProcAddress(hW, "WSDCopyEndpoint"))(&ep1, &ep_copy) == S_OK &&
              ((pfn_CmpEp)GetProcAddress(hW, "WSDCompareEndpoints"))(&ep1, ep_copy) == S_OK, "WSDCopyEndpoint");
        ((pfn_Free)GetProcAddress(hW, "WSDFreeLinkedMemory"))(ep_copy);
        /* Review #5: WSDCopyEndpoint rejects bad PortType pointer */
        struct { LPCWSTR addr; void *p1, *p2, *p3, *p4, *p5; } ep_bad = { L"urn:uuid:1234", 0, 0, (void *)(uintptr_t)0x1, 0, 0 };
        ep_copy = (void *)0x1;
        CHECK(((pfn_Copy)GetProcAddress(hW, "WSDCopyEndpoint"))(&ep_bad, &ep_copy) == E_INVALIDARG && ep_copy == NULL,
              "WSDCopyEndpoint bad PortType");

        LPWSTR enc = NULL, dec = NULL; DWORD elen = 0, dlen = 0;
        CHECK(((pfn_Uri)GetProcAddress(hW, "WSDUriEncode"))(L"http://a/b c", 0, &enc, &elen) == S_OK &&
              wcsstr(enc, L"%20") != NULL, "WSDUriEncode");
        CHECK(((pfn_Uri)GetProcAddress(hW, "WSDUriDecode"))(enc, elen, &dec, &dlen) == S_OK &&
              wcscmp(dec, L"http://a/b c") == 0, "WSDUriDecode");
        ((pfn_Free)GetProcAddress(hW, "WSDFreeLinkedMemory"))(enc);
        ((pfn_Free)GetProcAddress(hW, "WSDFreeLinkedMemory"))(dec);

        void *bn = NULL;
        CHECK(((pfn_GetNm)GetProcAddress(hW, "WSDXMLGetNameFromBuiltinNamespace"))(L"http://schemas.xmlsoap.org/ws/2005/04/discovery", L"Probe", &bn) == S_OK && bn != NULL,
              "WSDXMLGetNameFromBuiltinNamespace");
        ((pfn_Free)GetProcAddress(hW, "WSDFreeLinkedMemory"))(bn);
    }

    /* ndfapi */
    HMODULE hN = LoadLibraryA("ndfapi.dll");
    CHECK(hN != NULL, "load ndfapi.dll");
    if (hN) {
        typedef void (WINAPI *pfn_RunDll)(HWND, HINSTANCE, LPCWSTR, int);
        const char *fns[] = {
            "NdfRunDllDiagnoseIncident", "NdfRunDllDiagnoseNetConnectionIncident",
            "NdfRunDllDiagnoseWithAnswerFile", "NdfRunDllDuplicateIPDefendingSystem",
            "NdfRunDllDuplicateIPOffendingSystem", "NdfRunDllHelpTopic"
        };
        for (int i = 0; i < 6; i++) {
            pfn_RunDll p = (pfn_RunDll)GetProcAddress(hN, fns[i]);
            CHECK(p != NULL, "ndfapi %s", fns[i]);
            if (p) {
                SetLastError(99);
                p(NULL, NULL, L"test", 0);
                CHECK(GetLastError() == ERROR_SUCCESS, "ndfapi %s valid cmd", fns[i]);
                p(NULL, NULL, (LPCWSTR)(uintptr_t)0x1, 0);
                CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "ndfapi %s bad ptr", fns[i]);
            }
        }
    }

    /* msports */
    HMODULE hP = LoadLibraryA("msports.dll");
    CHECK(hP != NULL, "load msports.dll");
    if (hP) {
        typedef BOOL  (WINAPI *pfn_Prop)(const void *, void *, LPARAM);
        typedef DWORD (WINAPI *pfn_Inst)(UINT, HANDLE, const void *);
        typedef LONG  (WINAPI *pfn_Adv)(HWND, HANDLE, const void *);
        struct { DWORD cb; DWORD req; HANDLE set; void *data; } pr = { 16 + sizeof(HANDLE) + sizeof(void *), 1, (HANDLE)1, NULL };
        pr.cb = sizeof(pr);
        CHECK(((pfn_Prop)GetProcAddress(hP, "ParallelPortPropPageProvider"))(&pr, (void *)1, 0) == TRUE, "ParallelPortPropPageProvider");
        CHECK(((pfn_Prop)GetProcAddress(hP, "SerialPortPropPageProvider"))(NULL, (void *)1, 0) == FALSE, "SerialPortPropPageProvider NULL");
        DWORD devdata[8] = { 32 };
        CHECK(((pfn_Inst)GetProcAddress(hP, "PortsClassInstaller"))(1, (HANDLE)1, devdata) == 0xE000020Eu, "PortsClassInstaller");
        CHECK(((pfn_Inst)GetProcAddress(hP, "PortsClassInstaller"))(1, INVALID_HANDLE_VALUE, devdata) == ERROR_INVALID_HANDLE, "PortsClassInstaller bad handle");
        CHECK(((pfn_Adv)GetProcAddress(hP, "SerialDisplayAdvancedSettings"))(NULL, (HANDLE)1, devdata) == ERROR_NOT_SUPPORTED, "SerialDisplayAdvancedSettings");
        CHECK(((pfn_Adv)GetProcAddress(hP, "SerialDisplayAdvancedSettings"))(NULL, NULL, devdata) == ERROR_INVALID_HANDLE, "SerialDisplayAdvancedSettings NULL");
    }
}

static void test_query(void)
{
    HMODULE hQ = LoadLibraryA("query.dll");
    CHECK(hQ != NULL, "load query.dll");
    if (!hQ) return;

    typedef HRESULT (WINAPI *pfn_SetCat)(LPCWSTR, LPCWSTR, DWORD, DWORD *);
    typedef HRESULT (WINAPI *pfn_BegTx)(uintptr_t *, LPCWSTR);
    typedef HRESULT (WINAPI *pfn_EndTx)(uintptr_t, BOOL);
    typedef HRESULT (WINAPI *pfn_Setup)(LPCWSTR, LPCWSTR, const void *, DWORD, DWORD);
    typedef HRESULT (WINAPI *pfn_Sec)(LPCWSTR, LPCWSTR);
    typedef HRESULT (WINAPI *pfn_Abort)(LPCWSTR, LPCWSTR, DWORD, DWORD);
    typedef DWORD   (WINAPI *pfn_PerfInit)(LPCWSTR);
    typedef DWORD   (WINAPI *pfn_PerfCol)(LPCWSTR, void **, DWORD *, DWORD *);
    typedef DWORD   (WINAPI *pfn_PerfDone)(void);

    /* Win8+/Win11 26100 removed legacy Indexing Service query-tree exports
     * (sweep103 s103_mscms_bth_query_ndde op=7 steps 005/036/046/059/064/079). */
    CHECK(GetProcAddress(hQ, "CIBuildQueryNode") == NULL, "CIBuildQueryNode absent on Win11");
    CHECK(GetProcAddress(hQ, "CIBuildQueryTree") == NULL, "CIBuildQueryTree absent on Win11");
    CHECK(GetProcAddress(hQ, "CITextToSelectTree") == NULL, "CITextToSelectTree absent on Win11");
    CHECK(GetProcAddress(hQ, "CITextToSelectTreeEx") == NULL, "CITextToSelectTreeEx absent on Win11");
    CHECK(GetProcAddress(hQ, "CITextToFullTree") == NULL, "CITextToFullTree absent on Win11");
    CHECK(GetProcAddress(hQ, "CITextToFullTreeEx") == NULL, "CITextToFullTreeEx absent on Win11");

    DWORD oldst = 0;
    CHECK(((pfn_SetCat)GetProcAddress(hQ, "SetCatalogState"))(L"System", NULL, 0x4 /* WRITABLE */, &oldst) == S_OK && oldst == 0x1,
          "SetCatalogState set");
    CHECK(((pfn_SetCat)GetProcAddress(hQ, "SetCatalogState"))(L"System", NULL, 0x10 /* GET_STATE */, &oldst) == S_OK && oldst == 0x4,
          "SetCatalogState get");

    uintptr_t tx = 0;
    CHECK(((pfn_BegTx)GetProcAddress(hQ, "BeginCacheTransaction"))(&tx, L"System") == S_OK && tx != 0, "BeginCacheTransaction");
    CHECK(((pfn_EndTx)GetProcAddress(hQ, "EndCacheTransaction"))(tx, TRUE) == S_OK &&
          ((pfn_EndTx)GetProcAddress(hQ, "EndCacheTransaction"))(tx, TRUE) == E_INVALIDARG, "EndCacheTransaction");

    BYTE propSpec[16] = {1};
    CHECK(((pfn_Setup)GetProcAddress(hQ, "SetupCache"))(L"System", NULL, propSpec, 256, 1) == S_OK, "SetupCache");
    CHECK(((pfn_Sec)GetProcAddress(hQ, "CreateSecurityStore"))(L"System", NULL) == S_OK, "CreateSecurityStore");
    CHECK(((pfn_Abort)GetProcAddress(hQ, "_AbortMerges@16"))(L"System", NULL, 0, 0) == S_OK, "_AbortMerges@16");

    void *pdata = NULL; DWORD cb = 64, nobj = 3;
    CHECK(((pfn_PerfInit)GetProcAddress(hQ, "InitializeCIPerformanceData"))(NULL) == ERROR_SUCCESS, "InitCIPerf");
    CHECK(((pfn_PerfCol)GetProcAddress(hQ, "CollectCIPerformanceData"))(L"Global", &pdata, &cb, &nobj) == ERROR_SUCCESS && cb == 0 && nobj == 0, "CollectCIPerf");
    CHECK(((pfn_PerfDone)GetProcAddress(hQ, "DoneCIPerformanceData"))() == ERROR_SUCCESS, "DoneCIPerf");
}

static void test_traffic(void)
{
    HMODULE hT = LoadLibraryA("traffic.dll");
    CHECK(hT != NULL, "load traffic.dll");
    if (!hT) return;

    typedef ULONG (WINAPI *pfn_Reg)(ULONG, HANDLE, void *, HANDLE *);
    typedef ULONG (WINAPI *pfn_Dereg)(HANDLE);
    typedef ULONG (WINAPI *pfn_OpenW)(LPCWSTR, HANDLE, HANDLE, HANDLE *);
    typedef ULONG (WINAPI *pfn_OpenA)(LPCSTR, HANDLE, HANDLE, HANDLE *);
    typedef ULONG (WINAPI *pfn_Close)(HANDLE);
    typedef ULONG (WINAPI *pfn_AddFlow)(HANDLE, HANDLE, ULONG, void *, HANDLE *);
    typedef ULONG (WINAPI *pfn_ModFlow)(HANDLE, void *);
    typedef ULONG (WINAPI *pfn_AddFlt)(HANDLE, void *, HANDLE *);
    typedef ULONG (WINAPI *pfn_EnumFl)(HANDLE, HANDLE *, ULONG *, ULONG *, void *);
    typedef ULONG (WINAPI *pfn_GetNmW)(HANDLE, ULONG, LPWSTR);
    typedef ULONG (WINAPI *pfn_GetNmA)(HANDLE, ULONG, LPSTR);
    typedef ULONG (WINAPI *pfn_SetFlW)(LPCWSTR, const void *, ULONG, const void *);
    typedef ULONG (WINAPI *pfn_QryFlW)(LPCWSTR, const void *, ULONG *, void *);
    typedef ULONG (WINAPI *pfn_SetIfc)(HANDLE, const void *, ULONG, const void *);
    typedef ULONG (WINAPI *pfn_QryIfc)(HANDLE, const void *, BYTE, ULONG *, void *);

    void *handlers[4] = {0}; HANDLE hCli = NULL, hIfc = NULL, hFlow = NULL, hFlt = NULL;
    CHECK(((pfn_Reg)GetProcAddress(hT, "TcRegisterClient"))(2, NULL, handlers, &hCli) == ERROR_SUCCESS, "TcRegisterClient");
    CHECK(((pfn_OpenW)GetProcAddress(hT, "TcOpenInterfaceW"))(L"NoSuchNic", hCli, NULL, &hIfc) == ERROR_NOT_FOUND, "TcOpenInterfaceW unknown");
    CHECK(((pfn_OpenA)GetProcAddress(hT, "TcOpenInterfaceA"))("Loopback", hCli, NULL, &hIfc) == ERROR_SUCCESS && hIfc != NULL, "TcOpenInterfaceA Loopback");

    BYTE flow_spec[80]; memset(flow_spec, 0, sizeof(flow_spec));
    CHECK(((pfn_AddFlow)GetProcAddress(hT, "TcAddFlow"))(hIfc, NULL, 0, flow_spec, &hFlow) == ERROR_SUCCESS && hFlow != NULL, "TcAddFlow");
    CHECK(((pfn_ModFlow)GetProcAddress(hT, "TcModifyFlow"))(hFlow, flow_spec) == ERROR_SUCCESS, "TcModifyFlow");

    WCHAR fnW[64] = {0}; char fnA[64] = {0};
    CHECK(((pfn_GetNmW)GetProcAddress(hT, "TcGetFlowNameW"))(hFlow, 2, fnW) == ERROR_INSUFFICIENT_BUFFER, "TcGetFlowNameW small");
    CHECK(((pfn_GetNmW)GetProcAddress(hT, "TcGetFlowNameW"))(hFlow, 64, fnW) == ERROR_SUCCESS && fnW[0] != 0, "TcGetFlowNameW");
    CHECK(((pfn_GetNmA)GetProcAddress(hT, "TcGetFlowNameA"))(hFlow, 64, fnA) == ERROR_SUCCESS && fnA[0] != 0, "TcGetFlowNameA");

    struct { USHORT at; ULONG psz; void *pat; void *msk; } flt = { 2, 0, NULL, NULL };
    CHECK(((pfn_AddFlt)GetProcAddress(hT, "TcAddFilter"))(hFlow, &flt, &hFlt) == ERROR_SUCCESS && hFlt != NULL, "TcAddFilter");

    GUID g1 = { 0x11223344, 0x5566, 0x7788, {1,2,3,4,5,6,7,8} };
    DWORD val_in = 0xCAFEBABEu, val_out = 0; ULONG vsz = 0;
    CHECK(((pfn_SetFlW)GetProcAddress(hT, "TcSetFlowW"))(fnW, &g1, sizeof(val_in), &val_in) == ERROR_SUCCESS, "TcSetFlowW");
    CHECK(((pfn_QryFlW)GetProcAddress(hT, "TcQueryFlowW"))(fnW, &g1, &vsz, NULL) == ERROR_INSUFFICIENT_BUFFER && vsz == 4, "TcQueryFlowW size query");
    CHECK(((pfn_QryFlW)GetProcAddress(hT, "TcQueryFlowW"))(fnW, &g1, &vsz, &val_out) == ERROR_SUCCESS && val_out == 0xCAFEBABEu, "TcQueryFlowW value");

    CHECK(((pfn_SetIfc)GetProcAddress(hT, "TcSetInterface"))(hIfc, &g1, sizeof(val_in), &val_in) == ERROR_SUCCESS, "TcSetInterface");
    val_out = 0; vsz = 4;
    CHECK(((pfn_QryIfc)GetProcAddress(hT, "TcQueryInterface"))(hIfc, &g1, 0, &vsz, &val_out) == ERROR_SUCCESS && val_out == 0xCAFEBABEu, "TcQueryInterface");

    HANDLE eh = NULL; ULONG fcnt = 0, ebsz = 0;
    CHECK(((pfn_EnumFl)GetProcAddress(hT, "TcEnumerateFlows"))(hIfc, &eh, &fcnt, &ebsz, NULL) == ERROR_INSUFFICIENT_BUFFER && fcnt == 1 && ebsz > 0, "TcEnumerateFlows size query");
    /* Review #4: invalid buf fails without advancing/erasing cursor */
    CHECK(((pfn_EnumFl)GetProcAddress(hT, "TcEnumerateFlows"))(hIfc, &eh, &fcnt, &ebsz, (void *)(uintptr_t)0x1) == ERROR_INVALID_PARAMETER, "TcEnumerateFlows bad buf");
    BYTE *ebuf = (BYTE *)calloc(1, ebsz);
    CHECK(((pfn_EnumFl)GetProcAddress(hT, "TcEnumerateFlows"))(hIfc, &eh, &fcnt, &ebsz, ebuf) == ERROR_SUCCESS && fcnt == 1 && eh == NULL, "TcEnumerateFlows read after bad buf");
    free(ebuf);

    CHECK(((pfn_Close)GetProcAddress(hT, "TcDeleteFilter"))(hFlt) == ERROR_SUCCESS, "TcDeleteFilter");
    CHECK(((pfn_Close)GetProcAddress(hT, "TcDeleteFlow"))(hFlow) == ERROR_SUCCESS, "TcDeleteFlow");
    /* Review #4: empty interface with buf==NULL clears *pEnum cleanly */
    eh = NULL; fcnt = 0; ebsz = 0;
    CHECK(((pfn_EnumFl)GetProcAddress(hT, "TcEnumerateFlows"))(hIfc, &eh, &fcnt, &ebsz, NULL) == ERROR_SUCCESS &&
          eh == NULL && fcnt == 0 && ebsz == 0, "TcEnumerateFlows empty no leak");
    /* Review #4: mid-enumeration deleted flow advances cursor past deleted slot */
    HANDLE hF1 = NULL, hF2 = NULL;
    CHECK(((pfn_AddFlow)GetProcAddress(hT, "TcAddFlow"))(hIfc, NULL, 0, flow_spec, &hF1) == ERROR_SUCCESS &&
          ((pfn_AddFlow)GetProcAddress(hT, "TcAddFlow"))(hIfc, NULL, 0, flow_spec, &hF2) == ERROR_SUCCESS, "TcAddFlow x2");
    eh = NULL; fcnt = 0; ebsz = 0;
    CHECK(((pfn_EnumFl)GetProcAddress(hT, "TcEnumerateFlows"))(hIfc, &eh, &fcnt, &ebsz, NULL) == ERROR_INSUFFICIENT_BUFFER &&
          fcnt == 2 && eh != NULL, "TcEnumerateFlows snapshot 2");
    CHECK(((pfn_Close)GetProcAddress(hT, "TcDeleteFlow"))(hF1) == ERROR_SUCCESS, "TcDeleteFlow mid-enum");
    ebuf = (BYTE *)calloc(1, ebsz);
    fcnt = 2;
    CHECK(((pfn_EnumFl)GetProcAddress(hT, "TcEnumerateFlows"))(hIfc, &eh, &fcnt, &ebsz, ebuf) == ERROR_SUCCESS &&
          fcnt == 1 && eh == NULL, "TcEnumerateFlows finishes cleanly after mid-enum delete");
    free(ebuf);
    CHECK(((pfn_Close)GetProcAddress(hT, "TcDeleteFlow"))(hF2) == ERROR_SUCCESS, "TcDeleteFlow #2");
    CHECK(((pfn_Close)GetProcAddress(hT, "TcCloseInterface"))(hIfc) == ERROR_SUCCESS &&
          ((pfn_Close)GetProcAddress(hT, "TcCloseInterface"))(hIfc) == ERROR_INVALID_HANDLE, "TcCloseInterface");
    CHECK(((pfn_Dereg)GetProcAddress(hT, "TcDeregisterClient"))(hCli) == ERROR_SUCCESS, "TcDeregisterClient");
}

static void test_mprapi(void)
{
    HMODULE hM = LoadLibraryA("mprapi.dll");
    CHECK(hM != NULL, "load mprapi.dll");
    if (!hM) return;

    typedef DWORD (WINAPI *pfn_InfoCreate)(DWORD, void **);
    typedef DWORD (WINAPI *pfn_InfoAdd)(void *, DWORD, DWORD, DWORD, BYTE *, void **);
    typedef DWORD (WINAPI *pfn_InfoFind)(void *, DWORD, DWORD *, DWORD *, BYTE **);
    typedef DWORD (WINAPI *pfn_InfoRem)(void *, DWORD, void **);
    typedef DWORD (WINAPI *pfn_InfoDel)(void *);
    typedef DWORD (WINAPI *pfn_Conn)(LPCWSTR, HANDLE *);
    typedef void  (WINAPI *pfn_Disc)(HANDLE);
    typedef DWORD (WINAPI *pfn_Free)(void *);
    typedef DWORD (WINAPI *pfn_SrvInfo)(HANDLE, DWORD, BYTE **);
    typedef DWORD (WINAPI *pfn_TrCreate)(HANDLE, DWORD, LPCWSTR, const BYTE *, DWORD, const BYTE *, DWORD, LPCWSTR, HANDLE *);
    typedef DWORD (WINAPI *pfn_TrGetH)(HANDLE, DWORD, HANDLE *);
    typedef DWORD (WINAPI *pfn_TrDel)(HANDLE, HANDLE);
    typedef DWORD (WINAPI *pfn_IfCreate)(HANDLE, DWORD, BYTE *, HANDLE *);
    typedef DWORD (WINAPI *pfn_IfEnum)(HANDLE, DWORD, BYTE **, DWORD, DWORD *, DWORD *, DWORD *);
    typedef DWORD (WINAPI *pfn_IfDel)(HANDLE, HANDLE);
    typedef DWORD (WINAPI *pfn_Comp)(LPCWSTR, LPWSTR);
    typedef DWORD (WINAPI *pfn_MibCreate)(HANDLE, DWORD, DWORD, const void *, DWORD);
    typedef DWORD (WINAPI *pfn_MibGet)(HANDLE, DWORD, DWORD, const void *, DWORD, void **, DWORD *);
    typedef DWORD (WINAPI *pfn_UsrOpen)(HANDLE, LPCWSTR, HANDLE *);
    typedef DWORD (WINAPI *pfn_UsrFlagsW)(HANDLE, DWORD);
    typedef DWORD (WINAPI *pfn_UsrFlagsR)(HANDLE, DWORD *);
    typedef DWORD (WINAPI *pfn_UsrClose)(HANDLE);

    /* MprInfo* round-trip */
    void *h0 = NULL, *h1 = NULL, *h2 = NULL, *h3 = NULL;
    DWORD payload1 = 0x12345678u, payload2 = 0x87654321u;
    CHECK(((pfn_InfoCreate)GetProcAddress(hM, "MprInfoCreate"))(1, &h0) == ERROR_SUCCESS, "MprInfoCreate");
    CHECK(((pfn_InfoAdd)GetProcAddress(hM, "MprInfoBlockAdd"))(h0, 10, 4, 1, (BYTE *)&payload1, &h1) == ERROR_SUCCESS, "MprInfoBlockAdd");
    /* Win11 26100 MprInfoBlockAdd returns ERROR_INVALID_PARAMETER (87) on duplicate InfoType
     * (sweep103 s103_mprapi_ras op=1 steps 057/089/090/121/174/186). */
    CHECK(((pfn_InfoAdd)GetProcAddress(hM, "MprInfoBlockAdd"))(h1, 10, 4, 1, (BYTE *)&payload1, &h2) == ERROR_INVALID_PARAMETER, "MprInfoBlockAdd dup");
    DWORD isz = 0, icnt = 0; BYTE *idat = NULL;
    CHECK(((pfn_InfoFind)GetProcAddress(hM, "MprInfoBlockFind"))(h1, 10, &isz, &icnt, &idat) == ERROR_SUCCESS &&
          isz == 4 && icnt == 1 && *(DWORD *)idat == 0x12345678u, "MprInfoBlockFind");
    CHECK(((pfn_InfoAdd)GetProcAddress(hM, "MprInfoBlockSet"))(h1, 10, 4, 1, (BYTE *)&payload2, &h2) == ERROR_SUCCESS, "MprInfoBlockSet");
    CHECK(((pfn_InfoFind)GetProcAddress(hM, "MprInfoBlockFind"))(h2, 10, &isz, &icnt, &idat) == ERROR_SUCCESS &&
          *(DWORD *)idat == 0x87654321u, "MprInfoBlockSet updated");
    CHECK(((pfn_InfoRem)GetProcAddress(hM, "MprInfoBlockRemove"))(h2, 10, &h3) == ERROR_SUCCESS &&
          ((pfn_InfoFind)GetProcAddress(hM, "MprInfoBlockFind"))(h3, 10, &isz, &icnt, &idat) == ERROR_NOT_FOUND, "MprInfoBlockRemove");
    /* Review #1 & #2: malformed TocEntriesCount OOB guard + InfoType 0xFFFFFFFFu preservation */
    DWORD bad_hdr[7] = { 1, 28, 1024, 0, 0, 0, 0 };
    CHECK(((pfn_InfoFind)GetProcAddress(hM, "MprInfoBlockFind"))(bad_hdr, 10, &isz, &icnt, &idat) == ERROR_INVALID_PARAMETER,
          "MprInfoBlockFind rejects OOB TocEntriesCount");
    void *h_ff1 = NULL, *h_ff2 = NULL;
    CHECK(((pfn_InfoAdd)GetProcAddress(hM, "MprInfoBlockAdd"))(h0, 0xFFFFFFFFu, 4, 1, (BYTE *)&payload1, &h_ff1) == ERROR_SUCCESS &&
          ((pfn_InfoAdd)GetProcAddress(hM, "MprInfoBlockAdd"))(h_ff1, 20, 4, 1, (BYTE *)&payload2, &h_ff2) == ERROR_SUCCESS &&
          ((pfn_InfoFind)GetProcAddress(hM, "MprInfoBlockFind"))(h_ff2, 0xFFFFFFFFu, &isz, &icnt, &idat) == ERROR_SUCCESS &&
          *(DWORD *)idat == 0x12345678u, "MprInfoBlockAdd preserves InfoType 0xFFFFFFFF");
    pfn_InfoDel pDel = (pfn_InfoDel)GetProcAddress(hM, "MprInfoDelete");
    pDel(h0); pDel(h1); pDel(h2); pDel(h3); pDel(h_ff1); pDel(h_ff2);

    /* MprConfig* server + transport + interface CRUD */
    HANDLE hCfg = NULL, hTr = NULL, hTr2 = NULL, hIf = NULL;
    CHECK(((pfn_Conn)GetProcAddress(hM, "MprConfigServerConnect"))(NULL, &hCfg) == ERROR_SUCCESS && hCfg != NULL, "MprConfigServerConnect");
    BYTE *sinfo = NULL;
    CHECK(((pfn_SrvInfo)GetProcAddress(hM, "MprConfigServerGetInfo"))(hCfg, 0, &sinfo) == ERROR_SUCCESS && sinfo != NULL, "MprConfigServerGetInfo");
    ((pfn_Free)GetProcAddress(hM, "MprConfigBufferFree"))(sinfo);

    BYTE gblob[4] = { 1, 2, 3, 4 };
    CHECK(((pfn_TrCreate)GetProcAddress(hM, "MprConfigTransportCreate"))(hCfg, 0x21, L"IP", gblob, 4, NULL, 0, L"iprtrmgr.dll", &hTr) == ERROR_SUCCESS,
          "MprConfigTransportCreate");
    CHECK(((pfn_TrGetH)GetProcAddress(hM, "MprConfigTransportGetHandle"))(hCfg, 0x21, &hTr2) == ERROR_SUCCESS && hTr2 == hTr,
          "MprConfigTransportGetHandle");
    CHECK(((pfn_TrDel)GetProcAddress(hM, "MprConfigTransportDelete"))(hCfg, hTr) == ERROR_SUCCESS, "MprConfigTransportDelete");

    struct { WCHAR name[257]; HANDLE h; BOOL en; DWORD ty, st, un, err; } if0;
    memset(&if0, 0, sizeof(if0)); wcscpy(if0.name, L"WAN0"); if0.en = TRUE;
    CHECK(((pfn_IfCreate)GetProcAddress(hM, "MprConfigInterfaceCreate"))(hCfg, 0, (BYTE *)&if0, &hIf) == ERROR_SUCCESS && hIf != NULL,
          "MprConfigInterfaceCreate");
    BYTE *ebuf = NULL; DWORD er = 0, et = 0;
    CHECK(((pfn_IfEnum)GetProcAddress(hM, "MprConfigInterfaceEnum"))(hCfg, 0, &ebuf, 0xFFFFFFFFu, &er, &et, NULL) == ERROR_SUCCESS && er == 1 && et == 1,
          "MprConfigInterfaceEnum");
    ((pfn_Free)GetProcAddress(hM, "MprConfigBufferFree"))(ebuf);
    CHECK(((pfn_IfDel)GetProcAddress(hM, "MprConfigInterfaceDelete"))(hCfg, hIf) == ERROR_SUCCESS, "MprConfigInterfaceDelete");
    ((pfn_Disc)GetProcAddress(hM, "MprConfigServerDisconnect"))(hCfg);

    /* MIB + User + Phone helpers */
    HANDLE hMib = NULL;
    CHECK(((pfn_Conn)GetProcAddress(hM, "MprAdminMIBServerConnect"))(NULL, &hMib) == ERROR_SUCCESS, "MprAdminMIBServerConnect");
    DWORD mval = 0x55AAu; void *mout = NULL; DWORD msz = 0;
    CHECK(((pfn_MibCreate)GetProcAddress(hM, "MprAdminMIBEntryCreate"))(hMib, 0x21, 1, &mval, 4) == ERROR_SUCCESS, "MIBEntryCreate");
    CHECK(((pfn_MibGet)GetProcAddress(hM, "MprAdminMIBEntryGet"))(hMib, 0x21, 1, NULL, 0, &mout, &msz) == ERROR_SUCCESS &&
          msz == 4 && *(DWORD *)mout == 0x55AAu, "MIBEntryGet");
    ((pfn_Free)GetProcAddress(hM, "MprAdminMIBBufferFree"))(mout);
    ((pfn_Disc)GetProcAddress(hM, "MprAdminMIBServerDisconnect"))(hMib);

    HANDLE hUsr = NULL; DWORD pf = 0;
    CHECK(((pfn_UsrOpen)GetProcAddress(hM, "MprAdminUserOpen"))(NULL, L"Alice", &hUsr) == ERROR_SUCCESS, "MprAdminUserOpen");
    CHECK(((pfn_UsrFlagsW)GetProcAddress(hM, "MprAdminUserWriteProfFlags"))(hUsr, 0x77) == ERROR_SUCCESS &&
          ((pfn_UsrFlagsR)GetProcAddress(hM, "MprAdminUserReadProfFlags"))(hUsr, &pf) == ERROR_SUCCESS && pf == 0x77,
          "MprAdminUserProfFlags");
    CHECK(((pfn_UsrClose)GetProcAddress(hM, "MprAdminUserClose"))(hUsr) == ERROR_SUCCESS, "MprAdminUserClose");

    WCHAR cph[64] = {0};
    CHECK(((pfn_Comp)GetProcAddress(hM, "CompressPhoneNumber"))(L"(555) 123-4567", cph) == ERROR_SUCCESS &&
          wcscmp(cph, L"5551234567") == 0, "CompressPhoneNumber");
    /* Win11 26100 mprapi.dll does not export RasAdminGetErrorString
     * (sweep103 s103_mprapi_ras op=4 steps 012/027/060/081/092/097/098/107/136/143/184/189). */
    CHECK(GetProcAddress(hM, "RasAdminGetErrorString") == NULL, "RasAdminGetErrorString absent on Win11");
}

static void test_clusapi(void)
{
    HMODULE hC = LoadLibraryA("clusapi.dll");
    CHECK(hC != NULL, "load clusapi.dll");
    if (!hC) return;

    typedef HANDLE (WINAPI *pfn_CreateNotify)(HANDLE, HANDLE, DWORD, uintptr_t);
    typedef DWORD  (WINAPI *pfn_RegNotify)(HANDLE, DWORD, HANDLE, uintptr_t);
    typedef DWORD  (WINAPI *pfn_GetNotify)(HANDLE, uintptr_t *, DWORD *, LPWSTR, DWORD *, DWORD);
    typedef BOOL   (WINAPI *pfn_Close1)(HANDLE);
    typedef DWORD  (WINAPI *pfn_Dword1)(HANDLE);
    typedef DWORD  (WINAPI *pfn_State1)(HANDLE);
    typedef HANDLE (WINAPI *pfn_From1)(HANDLE);
    typedef LONG   (WINAPI *pfn_RegClose)(HANDLE);
    typedef DWORD  (WINAPI *pfn_SetName)(HANDLE, LPCWSTR);
    typedef DWORD  (WINAPI *pfn_Ctrl8)(HANDLE, HANDLE, DWORD, void *, DWORD, void *, DWORD, DWORD *);

    /* Real standalone HCHANGE notify port lifecycle: Win11 26100 requires hCluster == INVALID_HANDLE_VALUE
     * for standalone ports and fails with ERROR_INVALID_HANDLE (6) when hCluster == NULL
     * (sweep103 s103_clus_traffic_ndf op=1 steps 004/009/025/042). */
    SetLastError(0);
    CHECK(((pfn_CreateNotify)GetProcAddress(hC, "CreateClusterNotifyPort"))(INVALID_HANDLE_VALUE, NULL, 0, 0) == NULL &&
          GetLastError() == ERROR_INVALID_HANDLE, "CreateClusterNotifyPort NULL hCluster -> ERROR_INVALID_HANDLE");
    HANDLE hChg = ((pfn_CreateNotify)GetProcAddress(hC, "CreateClusterNotifyPort"))(INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE, 0, 0);
    CHECK(hChg != NULL, "CreateClusterNotifyPort standalone");
    uintptr_t nkey = 0; DWORD nflt = 0, ncch = 32; WCHAR nbuf[32] = {0};
    CHECK(((pfn_GetNotify)GetProcAddress(hC, "GetClusterNotify"))(hChg, &nkey, &nflt, nbuf, &ncch, 0) == WAIT_TIMEOUT,
          "GetClusterNotify empty -> WAIT_TIMEOUT");
    CHECK(((pfn_RegNotify)GetProcAddress(hC, "RegisterClusterNotify"))(hChg, 1, (HANDLE)0xBAD, 0) == ERROR_INVALID_HANDLE,
          "RegisterClusterNotify bad obj");
    CHECK(((pfn_Close1)GetProcAddress(hC, "CloseClusterNotifyPort"))(hChg) == TRUE, "CloseClusterNotifyPort");
    SetLastError(0);
    CHECK(((pfn_Close1)GetProcAddress(hC, "CloseClusterNotifyPort"))(hChg) == FALSE &&
          GetLastError() == ERROR_INVALID_HANDLE, "CloseClusterNotifyPort double-close");

    /* Invalid-handle and parameter validation across cluster families */
    CHECK(((pfn_SetName)GetProcAddress(hC, "SetClusterName"))((HANDLE)0xBAD, L"") == ERROR_INVALID_PARAMETER, "SetClusterName empty");
    CHECK(((pfn_SetName)GetProcAddress(hC, "SetClusterName"))((HANDLE)0xBAD, L"C1") == ERROR_INVALID_HANDLE, "SetClusterName bad handle");
    CHECK(((pfn_State1)GetProcAddress(hC, "GetClusterNodeState"))((HANDLE)0xBAD) == 0xFFFFFFFFu &&
          GetLastError() == ERROR_INVALID_HANDLE, "GetClusterNodeState bad handle");
    CHECK(((pfn_From1)GetProcAddress(hC, "GetClusterFromGroup"))((HANDLE)0xBAD) == NULL &&
          GetLastError() == ERROR_INVALID_HANDLE, "GetClusterFromGroup bad handle");
    CHECK(((pfn_Dword1)GetProcAddress(hC, "ClusterGetEnumCount"))((HANDLE)0xBAD) == 0xFFFFFFFFu &&
          GetLastError() == ERROR_INVALID_HANDLE, "ClusterGetEnumCount bad handle");
    CHECK(((pfn_RegClose)GetProcAddress(hC, "ClusterRegCloseKey"))((HANDLE)0xBAD) == ERROR_INVALID_HANDLE,
          "ClusterRegCloseKey bad handle");
    DWORD retb = 9;
    CHECK(((pfn_Ctrl8)GetProcAddress(hC, "ClusterControl"))((HANDLE)0xBAD, NULL, 1, NULL, 0, NULL, 0, &retb) == ERROR_INVALID_HANDLE,
          "ClusterControl bad handle");
}

int main(void)
{
    test_snmpapi_inetmib1_mgmtapi();
    test_wsnmp32();
    test_wsdapi_ndf_msports();
    test_query();
    test_traffic();
    test_mprapi();
    test_clusapi();
    if (g_fail) {
        fprintf(stderr, "WAVE_1199 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1199 OK\n");
    return 0;
}
