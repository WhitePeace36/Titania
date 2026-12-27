/*
 * Bug Hunt 21 Slice 5 Remaining P1 Net/Sec/HTTP/Advapi/CfgMgr + Crypto Siblings
 * Regression test covering:
 *   - ws2_32_sock.cpp:  H21-S5-23 select() > MAX_POLL_FDS (1M) cap removal + overflow guard
 *   - cfgmgr32_ext.cpp: H21-S5-18 DevCreateObjectQueryFromIdsEx >256 IDs, >256 filters/compkeys,
 *                                 >64 KiB filter value, >512 custom object props (no eviction)
 *   - wintrust_cat.cpp: H21-S5-19/24 WVTAsn1SpcStatementTypeEncode >256 OIDs,
 *                                    CryptCATPutMemberInfo/AttrInfo & SpcIndirectDataContentEncode
 *   - eventlog.cpp:     H21-S5-25 ReportEventA/W guest string TOCTOU vs PAGE_NOACCESS boundary
 *   - http/iphlpapi/activeds/advapi32/crypt_msg/crypt_asn1: functional & fault-safety checks
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <iphlpapi.h>
#include <wincrypt.h>
#include <ole2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. ws2_32_sock.cpp: select() > 1M sockets + overflow guard ---- */
static void test_ws2_select_uncapped(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(s != INVALID_SOCKET, "socket(UDP) err=%d", WSAGetLastError());
    if (s == INVALID_SOCKET) { WSACleanup(); return; }

    /* > old MAX_POLL_FDS (1 << 20 = 1048576): 1,048,577 entries all referencing s */
    const UINT N = (1u << 20) + 1u;
    size_t sz = offsetof(fd_set, fd_array) + (size_t)N * sizeof(SOCKET);
    fd_set *ws = (fd_set *)VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ws != NULL, "VirtualAlloc big fd_set");
    if (ws) {
        ws->fd_count = N;
        for (UINT i = 0; i < N; i++) ws->fd_array[i] = s;
        struct timeval tv = { 0, 0 };
        int rc = select(0, NULL, ws, NULL, &tv);
        int err = WSAGetLastError();
        CHECK(rc == 1 && ws->fd_count == 1 && ws->fd_array[0] == s,
              "select(1M+1 writefds) rc=%d err=%d out_cnt=%u", rc, err, ws->fd_count);
        VirtualFree(ws, 0, MEM_RELEASE);
    }

    /* Overflow / unreadable count must still fail cleanly with WSAEFAULT */
    fd_set tiny;
    memset(&tiny, 0, sizeof(tiny));
    tiny.fd_count = 0xFFFFFFFFu;
    tiny.fd_array[0] = s;
    struct timeval tv0 = { 0, 0 };
    int rc2 = select(0, &tiny, NULL, NULL, &tv0);
    int err2 = WSAGetLastError();
    CHECK(rc2 == SOCKET_ERROR && err2 == WSAEFAULT,
          "select(fd_count=0xFFFFFFFF) rc=%d err=%d", rc2, err2);

    closesocket(s);
    WSACleanup();
}

/* ---- 2. cfgmgr32_ext.cpp: >256 IDs, >256 filters/compkeys, >64K filter, >512 props ---- */
typedef struct { GUID fmtid; ULONG pid; } DQ_PROPKEY;
typedef struct { DQ_PROPKEY Key; DWORD Store; const WCHAR *LocaleName; } DQ_COMPKEY;
typedef struct { DQ_COMPKEY CompKey; DWORD Type; ULONG BufferSize; void *Buffer; } DQ_PROPERTY;
typedef struct { DWORD Operator; DQ_PROPERTY Property; } DQ_FILTER;
typedef struct { DWORD ObjectType; const WCHAR *pszObjectId; ULONG cPropertyCount; const DQ_PROPERTY *pProperties; } DQ_OBJECT;
typedef struct {
    DWORD Action;
    union { DWORD State; DQ_OBJECT DeviceObject; } Data;
} DQ_ACTION_DATA;
typedef void (WINAPI *DQ_CB)(HANDLE, void *, const DQ_ACTION_DATA *);

struct dq_ids_ctx {
    HANDLE done;
    LONG saw_target;
    LONG adds;
};

static void WINAPI dq_ids_cb(HANDLE hq, void *ctx, const DQ_ACTION_DATA *data)
{
    struct dq_ids_ctx *st = (struct dq_ids_ctx *)ctx;
    (void)hq;
    if (!data) return;
    if (data->Action == 1 /* DevQueryResultAdd */) {
        InterlockedIncrement(&st->adds);
        if (data->Data.DeviceObject.pszObjectId &&
            wcsstr(data->Data.DeviceObject.pszObjectId, L"H21_S5_TARGET_269")) {
            InterlockedExchange(&st->saw_target, 1);
        }
    } else if (data->Action == 0 && data->Data.State == 1 /* EnumCompleted */) {
        SetEvent(st->done);
    }
}

static void test_cfgmgr32_uncapped(void)
{
    HMODULE h = LoadLibraryA("cfgmgr32.dll");
    CHECK(h != NULL, "LoadLibrary cfgmgr32.dll");
    if (!h) return;

    typedef HRESULT (WINAPI *setp_t)(DWORD, const WCHAR *, ULONG, const DQ_PROPERTY *);
    typedef HRESULT (WINAPI *getp_t)(DWORD, const WCHAR *, ULONG, ULONG, const DQ_COMPKEY *, ULONG *, const DQ_PROPERTY **);
    typedef void    (WINAPI *freep_t)(ULONG, const DQ_PROPERTY *);
    typedef const DQ_PROPERTY *(WINAPI *findp_t)(const DQ_PROPKEY *, DWORD, const WCHAR *, ULONG, const DQ_PROPERTY *);
    typedef HRESULT (WINAPI *geto_t)(DWORD, ULONG, ULONG, const DQ_COMPKEY *, ULONG, const DQ_FILTER *, ULONG *, const DQ_OBJECT **);
    typedef void    (WINAPI *freeo_t)(ULONG, const DQ_OBJECT *);
    typedef HRESULT (WINAPI *createq_ids_ex_t)(DWORD, const WCHAR *, ULONG, ULONG, const DQ_COMPKEY *,
                                               ULONG, const DQ_FILTER *, ULONG, const void *, DQ_CB, void *, HANDLE *);
    typedef void    (WINAPI *closeq_t)(HANDLE);

    setp_t pSetP = (setp_t)(void *)GetProcAddress(h, "DevSetObjectProperties");
    getp_t pGetP = (getp_t)(void *)GetProcAddress(h, "DevGetObjectProperties");
    freep_t pFreeP = (freep_t)(void *)GetProcAddress(h, "DevFreeObjectProperties");
    findp_t pFindP = (findp_t)(void *)GetProcAddress(h, "DevFindProperty");
    geto_t pGetO = (geto_t)(void *)GetProcAddress(h, "DevGetObjects");
    freeo_t pFreeO = (freeo_t)(void *)GetProcAddress(h, "DevFreeObjects");
    createq_ids_ex_t pCreateQIdsEx = (createq_ids_ex_t)(void *)GetProcAddress(h, "DevCreateObjectQueryFromIdsEx");
    closeq_t pCloseQ = (closeq_t)(void *)GetProcAddress(h, "DevCloseObjectQuery");
    CHECK(pSetP && pGetP && pFreeP && pFindP && pGetO && pFreeO && pCreateQIdsEx && pCloseQ, "cfgmgr32 exports");
    if (!pSetP || !pGetP || !pFreeP || !pFindP || !pGetO || !pFreeO || !pCreateQIdsEx || !pCloseQ) return;

    /* 2a: >512 custom properties on one object must not evict prop #0 */
    static const WCHAR obj_id[] = L"ROOT\\H21_S5_TARGET_269\\0001";
    GUID base_guid = { 0x21550001, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
    const ULONG NPROPS = 520;
    DQ_PROPERTY *props = (DQ_PROPERTY *)calloc(NPROPS, sizeof(DQ_PROPERTY));
    DWORD *vals = (DWORD *)calloc(NPROPS, sizeof(DWORD));
    CHECK(props && vals, "calloc props");
    if (props && vals) {
        for (ULONG i = 0; i < NPROPS; i++) {
            vals[i] = 0xA0000000u + i;
            props[i].CompKey.Key.fmtid = base_guid;
            props[i].CompKey.Key.pid = 100u + i;
            props[i].CompKey.Store = 0;
            props[i].Type = 7; /* DEVPROP_TYPE_UINT32 */
            props[i].BufferSize = sizeof(DWORD);
            props[i].Buffer = &vals[i];
        }
        HRESULT hr = pSetP(3, obj_id, NPROPS, props);
        CHECK(hr == S_OK, "DevSetObjectProperties(520) hr=0x%08lx", (unsigned long)hr);

        ULONG out_cnt = 0;
        const DQ_PROPERTY *out_props = NULL;
        hr = pGetP(3, obj_id, 2 /* AllProperties */, 0, NULL, &out_cnt, &out_props);
        CHECK(hr == S_OK && out_cnt >= NPROPS && out_props != NULL,
              "DevGetObjectProperties(520) hr=0x%08lx cnt=%lu", (unsigned long)hr, out_cnt);
        if (hr == S_OK && out_props) {
            const DQ_PROPERTY *p0 = pFindP(&props[0].CompKey.Key, 0, NULL, out_cnt, out_props);
            const DQ_PROPERTY *pLast = pFindP(&props[NPROPS - 1].CompKey.Key, 0, NULL, out_cnt, out_props);
            CHECK(p0 != NULL && p0->BufferSize == 4 && *(const DWORD *)p0->Buffer == vals[0],
                  "prop #0 not evicted (p0=%p)", (const void *)p0);
            CHECK(pLast != NULL && pLast->BufferSize == 4 && *(const DWORD *)pLast->Buffer == vals[NPROPS - 1],
                  "prop #519 present (pLast=%p)", (const void *)pLast);
            pFreeP(out_cnt, out_props);
        }

        /* 2b: >256 requested compkeys in DevGetObjectProperties */
        const ULONG NKEYS = 260;
        DQ_COMPKEY *keys = (DQ_COMPKEY *)calloc(NKEYS, sizeof(DQ_COMPKEY));
        if (keys) {
            for (ULONG i = 0; i < NKEYS; i++) keys[i] = props[i].CompKey;
            out_cnt = 0; out_props = NULL;
            hr = pGetP(3, obj_id, 0, NKEYS, keys, &out_cnt, &out_props);
            CHECK(hr == S_OK && out_cnt == NKEYS,
                  "DevGetObjectProperties(260 compkeys) hr=0x%08lx cnt=%lu", (unsigned long)hr, out_cnt);
            if (out_props) pFreeP(out_cnt, out_props);
            free(keys);
        }
    }
    free(props);
    free(vals);

    /* 2c: DevCreateObjectQueryFromIdsEx with 270 IDs (target at index 269, past old 256 cap) */
    {
        const int NIDS = 270;
        size_t wcap = (size_t)NIDS * 40 + 4;
        WCHAR *msz = (WCHAR *)calloc(wcap, sizeof(WCHAR));
        CHECK(msz != NULL, "calloc multi-sz");
        if (msz) {
            WCHAR *p = msz;
            for (int i = 0; i < NIDS - 1; i++) {
                int n = swprintf(p, 40, L"ROOT\\NO_SUCH_%04d\\0001", i);
                p += n + 1;
            }
            wcscpy(p, obj_id);
            p += wcslen(obj_id) + 1;
            *p = 0;

            struct dq_ids_ctx ctx = { CreateEventA(NULL, TRUE, FALSE, NULL), 0, 0 };
            HANDLE hq = NULL;
            HRESULT hr = pCreateQIdsEx(3, msz, 2 /* AllProperties */, 0, NULL, 0, NULL, 0, NULL, dq_ids_cb, &ctx, &hq);
            CHECK(hr == S_OK && hq != NULL, "DevCreateObjectQueryFromIdsEx(270) hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK && hq) {
                DWORD wr = WaitForSingleObject(ctx.done, 3000);
                CHECK(wr == WAIT_OBJECT_0 && ctx.saw_target == 1,
                      "DevCreateObjectQueryFromIdsEx(270) wr=%lu saw=%ld adds=%ld",
                      wr, ctx.saw_target, ctx.adds);
                pCloseQ(hq);
            }
            CloseHandle(ctx.done);
            free(msz);
        }
    }

    /* 2d: >256 filter expressions & >64 KiB filter value */
    {
        const ULONG NFLT = 260;
        DQ_FILTER *flts = (DQ_FILTER *)calloc(NFLT, sizeof(DQ_FILTER));
        CHECK(flts != NULL, "calloc filters");
        if (flts) {
            for (ULONG i = 0; i < NFLT; i++) {
                flts[i].Operator = 1; /* DEVPROP_OPERATOR_EXISTS */
                flts[i].Property.CompKey.Key.fmtid = base_guid;
                flts[i].Property.CompKey.Key.pid = 100u + i;
            }
            ULONG olen = 0;
            const DQ_OBJECT *objs = NULL;
            HRESULT hr = pGetO(3, 2, 0, NULL, NFLT, flts, &olen, &objs);
            CHECK(hr == S_OK && olen >= 1 && objs != NULL,
                  "DevGetObjects(260 filters) hr=0x%08lx olen=%lu", (unsigned long)hr, olen);
            if (objs) pFreeO(olen, objs);
            free(flts);
        }

        const ULONG BIG_SZ = 70000;
        BYTE *big_val = (BYTE *)malloc(BIG_SZ);
        CHECK(big_val != NULL, "malloc 70K");
        if (big_val) {
            memset(big_val, 0x5A, BIG_SZ);
            DQ_PROPKEY bin_key = { base_guid, 999 };
            DQ_PROPERTY bp;
            memset(&bp, 0, sizeof(bp));
            bp.CompKey.Key = bin_key;
            bp.Type = 0x1003; /* DEVPROP_TYPE_BINARY */
            bp.BufferSize = BIG_SZ;
            bp.Buffer = big_val;
            CHECK(pSetP(3, obj_id, 1, &bp) == S_OK, "DevSetObjectProperties(70K binary)");

            DQ_FILTER bf;
            memset(&bf, 0, sizeof(bf));
            bf.Operator = 2; /* DEVPROP_OPERATOR_EQUALS */
            bf.Property = bp;
            ULONG olen = 0;
            const DQ_OBJECT *objs = NULL;
            HRESULT hr = pGetO(3, 2, 0, NULL, 1, &bf, &olen, &objs);
            CHECK(hr == S_OK && olen >= 1 && objs != NULL,
                  "DevGetObjects(70K filter) hr=0x%08lx olen=%lu", (unsigned long)hr, olen);
            if (objs) pFreeO(olen, objs);
            free(big_val);
        }
    }
}

/* ---- 3. wintrust_cat.cpp: >256 OIDs in WVTAsn1SpcStatementTypeEncode + CryptCATPutMemberInfo ---- */
static void test_wintrust_uncapped(void)
{
    HMODULE h = LoadLibraryA("wintrust.dll");
    CHECK(h != NULL, "LoadLibrary wintrust.dll");
    if (!h) return;

    typedef BOOL (WINAPI *enc_t)(DWORD, const char *, const void *, BYTE *, DWORD *);
    typedef BOOL (WINAPI *dec_t)(DWORD, const char *, const BYTE *, DWORD, DWORD, void *, DWORD *);
    enc_t pEncSt = (enc_t)(void *)GetProcAddress(h, "WVTAsn1SpcStatementTypeEncode");
    dec_t pDecSt = (dec_t)(void *)GetProcAddress(h, "WVTAsn1SpcStatementTypeDecode");
    enc_t pEncInd = (enc_t)(void *)GetProcAddress(h, "WVTAsn1SpcIndirectDataContentEncode");
    CHECK(pEncSt && pDecSt && pEncInd, "wintrust ASN1 exports");
    if (pEncSt && pDecSt) {
        const DWORD NOIDS = 260;
        char **oids = (char **)calloc(NOIDS, sizeof(char *));
        for (DWORD i = 0; i < NOIDS; i++) oids[i] = (char *)"1.3.6.1.4.1.311.2.1.21";
        struct { DWORD cKeyPurposeId; char **rgpszQuotedPurposeId; } st_in = { NOIDS, oids };
        DWORD dlen = 0;
        BOOL ok = pEncSt(1, NULL, &st_in, NULL, &dlen);
        CHECK(ok && dlen > NOIDS * 8, "WVTAsn1SpcStatementTypeEncode(260) size ok=%d err=%lu dlen=%lu",
              ok, GetLastError(), dlen);
        if (ok && dlen) {
            BYTE *der = (BYTE *)malloc(dlen);
            DWORD dlen2 = dlen;
            ok = pEncSt(1, NULL, &st_in, der, &dlen2);
            CHECK(ok && dlen2 == dlen, "WVTAsn1SpcStatementTypeEncode(260) fill ok=%d", ok);
            if (ok) {
                DWORD olen = 0;
                CHECK(pDecSt(1, NULL, der, dlen2, 0, NULL, &olen) && olen > 0, "SpcStatementTypeDecode(260) size");
                BYTE *obuf = (BYTE *)malloc(olen);
                DWORD olen2 = olen;
                CHECK(pDecSt(1, NULL, der, dlen2, 0, obuf, &olen2), "SpcStatementTypeDecode(260) fill");
                struct { DWORD cKeyPurposeId; char **rgpszQuotedPurposeId; } *so = (void *)obuf;
                CHECK(so->cKeyPurposeId == NOIDS && so->rgpszQuotedPurposeId &&
                      strcmp(so->rgpszQuotedPurposeId[NOIDS - 1], "1.3.6.1.4.1.311.2.1.21") == 0,
                      "SpcStatementTypeDecode(260) roundtrip cnt=%lu", so->cKeyPurposeId);
                free(obuf);
            }
            free(der);
        }
        free(oids);

        /* R1 finding #3: >256-byte OID in WVTAsn1SpcStatementTypeEncode (>400 chars, ~250-300+ DER bytes) */
        char long_oid[900];
        strcpy(long_oid, "1.3.6.1.4.1.311");
        for (int i = 0; i < 65; i++) strcat(long_oid, ".123456789");
        char *long_arr[2] = { long_oid, long_oid };
        struct { DWORD cKeyPurposeId; char **rgpszQuotedPurposeId; } st_long = { 2, long_arr };
        DWORD ldlen = 0;
        CHECK(pEncSt(1, NULL, &st_long, NULL, &ldlen) && ldlen > 500,
              "WVTAsn1SpcStatementTypeEncode(>256B OID) size ldlen=%lu err=%lu", ldlen, GetLastError());
        if (ldlen > 500) {
            BYTE *lder = (BYTE *)malloc(ldlen);
            DWORD ldlen2 = ldlen;
            CHECK(pEncSt(1, NULL, &st_long, lder, &ldlen2) && ldlen2 == ldlen, "SpcStatementTypeEncode(>256B OID) fill");
            DWORD lolen = 0;
            CHECK(pDecSt(1, NULL, lder, ldlen2, 0, NULL, &lolen) && lolen > 0, "SpcStatementTypeDecode(>256B OID) size");
            BYTE *lobuf = (BYTE *)malloc(lolen);
            DWORD lolen2 = lolen;
            CHECK(pDecSt(1, NULL, lder, ldlen2, 0, lobuf, &lolen2), "SpcStatementTypeDecode(>256B OID) fill");
            struct { DWORD cKeyPurposeId; char **rgpszQuotedPurposeId; } *lso = (void *)lobuf;
            CHECK(lso->cKeyPurposeId == 2 && lso->rgpszQuotedPurposeId &&
                  strcmp(lso->rgpszQuotedPurposeId[0], long_oid) == 0 &&
                  strcmp(lso->rgpszQuotedPurposeId[1], long_oid) == 0,
                  "SpcStatementTypeDecode(>256B OID) roundtrip");
            free(lobuf);
            free(lder);
        }
    }

    /* R1 finding #1/#2: exercise refactored WVTAsn1*Encode helpers (Opus, CatMemberInfo, CatNameValue, SpcSpAgencyInfo) */
    {
        enc_t pEncOpus = (enc_t)(void *)GetProcAddress(h, "WVTAsn1SpcSpOpusInfoEncode");
        enc_t pEncCatMem = (enc_t)(void *)GetProcAddress(h, "WVTAsn1CatMemberInfoEncode");
        enc_t pEncCatNV = (enc_t)(void *)GetProcAddress(h, "WVTAsn1CatNameValueEncode");
        if (pEncOpus) {
            struct { const WCHAR *prog; void *more; void *pub; } opus = { L"H21S5Prog", NULL, NULL };
            DWORD olen = 0;
            CHECK(pEncOpus(1, NULL, &opus, NULL, &olen) && olen > 10, "WVTAsn1SpcSpOpusInfoEncode");
        }
        if (pEncCatMem) {
            struct { const WCHAR *guid; DWORD ver; } cm = { L"{C689AAB8-8E78-11D0-8C47-00C04FC295EE}", 0x200 };
            DWORD clen = 0;
            CHECK(pEncCatMem(1, NULL, &cm, NULL, &clen) && clen > 20, "WVTAsn1CatMemberInfoEncode");
        }
        if (pEncCatNV) {
            BYTE vbuf[4] = { 1, 2, 3, 4 };
            struct { const WCHAR *tag; DWORD flags; struct { DWORD cb; BYTE *pb; } val; } nv = { L"Tag", 0x10010001u, { 4, vbuf } };
            DWORD nlen = 0;
            CHECK(pEncCatNV(1, NULL, &nv, NULL, &nlen) && nlen > 10, "WVTAsn1CatNameValueEncode");
        }
    }

    /* CryptCATOpen + CryptCATPutMemberInfo + CryptCATPutAttrInfo + CryptCATPutCatAttrInfo */
    typedef HANDLE (WINAPI *cat_open_t)(WCHAR *, DWORD, HCRYPTPROV, DWORD, DWORD);
    typedef BOOL   (WINAPI *cat_close_t)(HANDLE);
    typedef void  *(WINAPI *cat_put_mem_t)(HANDLE, WCHAR *, WCHAR *, GUID *, DWORD, DWORD, BYTE *);
    typedef void  *(WINAPI *cat_put_attr_t)(HANDLE, void *, WCHAR *, DWORD, DWORD, BYTE *);
    typedef void  *(WINAPI *cat_put_cattr_t)(HANDLE, WCHAR *, DWORD, DWORD, BYTE *);

    cat_open_t pCatOpen = (cat_open_t)(void *)GetProcAddress(h, "CryptCATOpen");
    cat_close_t pCatClose = (cat_close_t)(void *)GetProcAddress(h, "CryptCATClose");
    cat_put_mem_t pPutMem = (cat_put_mem_t)(void *)GetProcAddress(h, "CryptCATPutMemberInfo");
    cat_put_attr_t pPutAttr = (cat_put_attr_t)(void *)GetProcAddress(h, "CryptCATPutAttrInfo");
    cat_put_cattr_t pPutCAttr = (cat_put_cattr_t)(void *)GetProcAddress(h, "CryptCATPutCatAttrInfo");
    if (pCatOpen && pCatClose && pPutMem && pPutAttr && pPutCAttr) {
        WCHAR tmpdir[MAX_PATH], catpath[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        swprintf(catpath, MAX_PATH, L"%sh21_s5_%lu.cat", tmpdir, GetCurrentProcessId());
        HANDLE hc = pCatOpen(catpath, 2 /* CRYPTCAT_OPEN_CREATENEW */, 0, 0x100, 0);
        CHECK(hc != INVALID_HANDLE_VALUE && hc != NULL, "CryptCATOpen err=%lu", GetLastError());
        if (hc && hc != INVALID_HANDLE_VALUE) {
            typedef struct { DWORD cbData; BYTE *pbData; } BL;
            typedef struct { char *pszObjId; BL Value; } AT;
            typedef struct { char *pszObjId; BL Parameters; } AI;
            typedef struct { AT Data; AI DigestAlgorithm; BL Digest; } SIP_IND;
            BYTE dig[20] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20 };
            BYTE val[2] = { 0x05, 0x00 };
            SIP_IND ind;
            memset(&ind, 0, sizeof(ind));
            ind.Data.pszObjId = (char *)"1.3.6.1.4.1.311.2.1.15";
            ind.Data.Value.cbData = sizeof(val);
            ind.Data.Value.pbData = val;
            ind.DigestAlgorithm.pszObjId = (char *)"1.3.14.3.2.26";
            ind.Digest.cbData = sizeof(dig);
            ind.Digest.pbData = dig;

            GUID subj = { 0xC689AAB8, 0x8E78, 0x11D0, { 0x8C,0x47,0x00,0xC0,0x4F,0xC2,0x95,0xEE } };
            void *mem = pPutMem(hc, (WCHAR *)L"test.bin", (WCHAR *)L"TAG_H21_S5", &subj, 0x200,
                                sizeof(ind), (BYTE *)&ind);
            CHECK(mem != NULL, "CryptCATPutMemberInfo struct err=%lu", GetLastError());
            /* R1 finding #4: 0x30-prefixed SIP_INDIRECT_DATA_ struct fallback (low byte of pszObjId == 0x30) */
            {
                char oid_pool[512];
                uintptr_t p0 = (uintptr_t)oid_pool;
                char *oid_30 = oid_pool + ((0x30u - (p0 & 0xFFu)) & 0xFFu);
                strcpy(oid_30, "1.3.6.1.4.1.311.2.1.15");
                SIP_IND ind30 = ind;
                ind30.Data.pszObjId = oid_30;
                CHECK(((const BYTE *)&ind30)[0] == 0x30, "0x30-prefixed SIP_INDIRECT_DATA setup");
                void *mem30 = pPutMem(hc, (WCHAR *)L"test30.bin", (WCHAR *)L"TAG_H21_S5_30", &subj, 0x200,
                                      sizeof(ind30), (BYTE *)&ind30);
                CHECK(mem30 != NULL, "CryptCATPutMemberInfo 0x30-prefixed struct fallback err=%lu", GetLastError());
            }
            BYTE abuf[8] = { 'O',0,'K',0,0,0,0,0 };
            if (mem) {
                CHECK(pPutAttr(hc, mem, (WCHAR *)L"File", 0x10010001u, sizeof(abuf), abuf) != NULL,
                      "CryptCATPutAttrInfo err=%lu", GetLastError());
            }
            CHECK(pPutCAttr(hc, (WCHAR *)L"OS", 0x10010001u, sizeof(abuf), abuf) != NULL,
                  "CryptCATPutCatAttrInfo err=%lu", GetLastError());
            if (pEncInd) {
                DWORD elen = 0;
                CHECK(pEncInd(1, NULL, &ind, NULL, &elen) && elen > 20, "WVTAsn1SpcIndirectDataContentEncode");
            }
            pCatClose(hc);
            DeleteFileW(catpath);
        }
    }
}

/* ---- 4. eventlog.cpp: ReportEventA TOCTOU at PAGE_NOACCESS boundary ---- */
struct ev_race_ctx {
    volatile char *nul_slot;
    volatile LONG stop;
};

static DWORD WINAPI ev_flip_thread(void *arg)
{
    struct ev_race_ctx *c = (struct ev_race_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        *c->nul_slot = 'A';
        *c->nul_slot = '\0';
    }
    return 0;
}

static void test_eventlog_toctou(void)
{
    HANDLE hs = RegisterEventSourceA(NULL, "H21S5TestSource");
    CHECK(hs != NULL, "RegisterEventSourceA err=%lu", GetLastError());
    if (!hs) return;

    const char *ok_str = "H21S5 normal ANSI event";
    CHECK(ReportEventA(hs, EVENTLOG_INFORMATION_TYPE, 0, 1001, NULL, 1, 0, &ok_str, NULL),
          "ReportEventA normal err=%lu", GetLastError());

    /* Place string so its NUL byte is the exact last byte of a committed page
     * immediately followed by PAGE_NOACCESS. Flipping NUL->'A' between
     * tt_safe_cstrnlen and tt::A16(sp) crashed before the fix. */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (pages) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect PAGE_NOACCESS");
        char *s = (char *)(pages + 4096 - 65);
        memset(s, 'X', 64);
        s[64] = '\0';

        struct ev_race_ctx rctx = { (volatile char *)&s[64], 0 };
        HANDLE th = CreateThread(NULL, 0, ev_flip_thread, &rctx, 0, NULL);
        CHECK(th != NULL, "CreateThread ev_flip_thread");
        for (int i = 0; i < 600; i++) {
            const char *arr[1] = { s };
            ReportEventA(hs, EVENTLOG_INFORMATION_TYPE, 0, 1002, NULL, 1, 0, arr, NULL);
        }
        InterlockedExchange(&rctx.stop, 1);
        if (th) { WaitForSingleObject(th, 3000); CloseHandle(th); }
        VirtualFree(pages, 0, MEM_RELEASE);
    }
    DeregisterEventSource(hs);
}

/* ---- 5. Subsystem checks: http, iphlpapi, activeds, advapi32, crypt_msg ---- */
typedef struct H21_IDisp H21_IDisp;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(H21_IDisp *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(H21_IDisp *);
    ULONG   (WINAPI *Release)(H21_IDisp *);
    HRESULT (WINAPI *GetTypeInfoCount)(H21_IDisp *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(H21_IDisp *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(H21_IDisp *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(H21_IDisp *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
} H21_IDispVtbl;
struct H21_IDisp { const H21_IDispVtbl *lpVtbl; LONG refs, addrefs, releases; };

static HRESULT WINAPI dummy_qi(H21_IDisp *t, REFIID riid, void **pp) { (void)t; (void)riid; if (pp) *pp = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dummy_ar(H21_IDisp *t) { InterlockedIncrement(&t->addrefs); return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI dummy_rel(H21_IDisp *t) { InterlockedIncrement(&t->releases); return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI dummy_gtic(H21_IDisp *t, UINT *p) { (void)t; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI dummy_gti(H21_IDisp *t, UINT a, LCID b, void **p) { (void)t; (void)a; (void)b; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI dummy_gid(H21_IDisp *t, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)t; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI dummy_inv(H21_IDisp *t, DISPID d, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *u) { (void)t; (void)d; (void)r; (void)l; (void)f; (void)p; (void)v; (void)e; (void)u; return E_NOTIMPL; }
static const H21_IDispVtbl g_disp_vtbl = { dummy_qi, dummy_ar, dummy_rel, dummy_gtic, dummy_gti, dummy_gid, dummy_inv };

typedef struct H21_IADsSD H21_IADsSD;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(H21_IADsSD *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(H21_IADsSD *);
    ULONG   (WINAPI *Release)(H21_IADsSD *);
    void *g1, *g2, *g3, *g4;
    void *p1, *p2, *p3, *p4, *p5, *p6, *p7, *p8, *p9, *p10, *p11, *p12;
    HRESULT (WINAPI *get_DiscretionaryAcl)(H21_IADsSD *, IDispatch **);
    HRESULT (WINAPI *put_DiscretionaryAcl)(H21_IADsSD *, IDispatch *);
    void *gdd, *pdd;
    HRESULT (WINAPI *get_SystemAcl)(H21_IADsSD *, IDispatch **);
    HRESULT (WINAPI *put_SystemAcl)(H21_IADsSD *, IDispatch *);
} H21_IADsSDVtbl;
struct H21_IADsSD { const H21_IADsSDVtbl *lpVtbl; };

static void test_subsystems_smoke(void)
{
    /* WinHTTP session (http.cpp tt_http_share_new / box_new) */
    HINTERNET hSess = WinHttpOpen(L"H21S5/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    CHECK(hSess != NULL, "WinHttpOpen err=%lu", GetLastError());
    if (hSess) WinHttpCloseHandle(hSess);

    /* iphlpapi GetExtendedTcpTable owner lookup (iphlpapi.cpp find_owners) */
    DWORD tbl_sz = 0;
    DWORD rc = GetExtendedTcpTable(NULL, &tbl_sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    CHECK(rc == ERROR_INSUFFICIENT_BUFFER || rc == NO_ERROR, "GetExtendedTcpTable size rc=%lu", rc);
    if (tbl_sz > 0) {
        void *buf = malloc(tbl_sz + 4096);
        DWORD sz2 = tbl_sz + 4096;
        rc = GetExtendedTcpTable(buf, &sz2, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        CHECK(rc == NO_ERROR, "GetExtendedTcpTable fill rc=%lu", rc);
        free(buf);
    }

    /* activeds put_DiscretionaryAcl / put_SystemAcl refcount balance */
    HMODULE m_ads = LoadLibraryA("activeds.dll");
    if (m_ads) {
        typedef HRESULT (WINAPI *conv_t)(LPCWSTR, void *, DWORD, BYTE *, DWORD, VARIANT *);
        conv_t pConv = (conv_t)(void *)GetProcAddress(m_ads, "ConvertSecDescriptorToVariant");
        if (pConv) {
            BYTE sd_buf[SECURITY_DESCRIPTOR_MIN_LENGTH];
            InitializeSecurityDescriptor(sd_buf, SECURITY_DESCRIPTOR_REVISION);
            DWORD sr_len = 0;
            MakeSelfRelativeSD(sd_buf, NULL, &sr_len);
            BYTE *sr = (BYTE *)malloc(sr_len);
            if (sr && MakeSelfRelativeSD(sd_buf, sr, &sr_len)) {
                VARIANT v;
                VariantInit(&v);
                HRESULT hr = pConv(L"LDAP://cn=test", NULL, 0, sr, sr_len, &v);
                CHECK(hr == S_OK && v.vt == VT_DISPATCH && v.pdispVal != NULL, "ConvertSecDescriptorToVariant hr=0x%08lx", (unsigned long)hr);
                if (hr == S_OK && v.vt == VT_DISPATCH && v.pdispVal) {
                    H21_IADsSD *sd = (H21_IADsSD *)v.pdispVal;
                    H21_IDisp d1 = { &g_disp_vtbl, 1, 0, 0 }, s1 = { &g_disp_vtbl, 1, 0, 0 };
                    CHECK(sd->lpVtbl->put_DiscretionaryAcl(sd, (IDispatch *)&d1) == S_OK, "put_DiscretionaryAcl");
                    CHECK(sd->lpVtbl->put_DiscretionaryAcl(sd, NULL) == S_OK, "clear DiscretionaryAcl");
                    CHECK(d1.refs == 1 && d1.addrefs == 1 && d1.releases == 1,
                          "dacl ref balance refs=%ld ar=%ld rel=%ld", d1.refs, d1.addrefs, d1.releases);
                    CHECK(sd->lpVtbl->put_SystemAcl(sd, (IDispatch *)&s1) == S_OK, "put_SystemAcl");
                    CHECK(sd->lpVtbl->put_SystemAcl(sd, NULL) == S_OK, "clear SystemAcl");
                    CHECK(s1.refs == 1 && s1.addrefs == 1 && s1.releases == 1,
                          "sacl ref balance refs=%ld ar=%ld rel=%ld", s1.refs, s1.addrefs, s1.releases);
                }
                VariantClear(&v);
            }
            free(sr);
        }
    }

    /* advapi32_lsa_efs_safer & advapi32_sec_audit_ext bad-pointer safety */
    {
        HANDLE tok = NULL;
        CHECK(!LogonUserW((LPCWSTR)(uintptr_t)0x1000, NULL, NULL, 2, 0, &tok), "LogonUserW bad ptr");
        CHECK(!LogonUserA((LPCSTR)(uintptr_t)0x1000, NULL, NULL, 2, 0, &tok), "LogonUserA bad ptr");
        HMODULE m_adv = GetModuleHandleA("advapi32.dll");
        if (m_adv) {
            typedef BOOL (WINAPI *conv_sd_a_t)(LPCSTR, DWORD, PSECURITY_DESCRIPTOR *, PULONG);
            conv_sd_a_t pConvA = (conv_sd_a_t)(void *)GetProcAddress(m_adv, "ConvertStringSecurityDescriptorToSecurityDescriptorA");
            if (pConvA) {
                PSECURITY_DESCRIPTOR psd = NULL;
                CHECK(!pConvA((LPCSTR)(uintptr_t)0x1000, 1, &psd, NULL), "ConvertStringSDToSDA bad ptr");
            }
        }
    }

    /* crypt_msg.cpp dpapi_seal/dpapi_open round-trip via CryptProtectData/CryptUnprotectData */
    {
        const DWORD PLEN = 131072;
        BYTE *plain = (BYTE *)malloc(PLEN);
        BYTE ent[32];
        for (DWORD i = 0; i < PLEN; i++) plain[i] = (BYTE)(i * 131u + 7u);
        for (DWORD i = 0; i < sizeof(ent); i++) ent[i] = (BYTE)(0xA5u ^ i);
        DATA_BLOB in_b = { PLEN, plain }, ent_b = { sizeof(ent), ent }, enc_b = { 0, NULL }, dec_b = { 0, NULL };
        CHECK(CryptProtectData(&in_b, L"H21S5", &ent_b, NULL, NULL, 0, &enc_b) && enc_b.pbData && enc_b.cbData > PLEN,
              "CryptProtectData 128K err=%lu", GetLastError());
        if (enc_b.pbData) {
            LPWSTR desc_out = NULL;
            CHECK(CryptUnprotectData(&enc_b, &desc_out, &ent_b, NULL, NULL, 0, &dec_b) &&
                  dec_b.cbData == PLEN && memcmp(dec_b.pbData, plain, PLEN) == 0,
                  "CryptUnprotectData 128K err=%lu", GetLastError());
            if (desc_out) LocalFree(desc_out);
            if (dec_b.pbData) LocalFree(dec_b.pbData);
            LocalFree(enc_b.pbData);
        }
        free(plain);
    }
}

int main(void)
{
    test_ws2_select_uncapped();
    test_cfgmgr32_uncapped();
    test_wintrust_uncapped();
    test_eventlog_toctou();
    test_subsystems_smoke();

    if (g_fail) {
        fprintf(stderr, "TEST_H21_S5_P1_NET_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H21_S5_P1_NET_1440 OK\n");
    return 0;
}
