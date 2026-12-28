/*
 * Bug Hunt 29 regression test (w1440-h29-sec-caps-wipe):
 *   1. H29-NSRS-06 #1 & #2: PFXExportCertStoreEx (size query, undersized, unwritable,
 *      passworded + empty-password round-trip) & DH KP_X early NTE_BAD_KEY_STATE error path.
 *   2. H29-NSRS-08 #4: snmp_net_ext uncapped >64 trap queue, >64 WSNMP inbox, >4096 WSDCopyNameList + cycle rejection.
 *   3. H29-NSRS-08 #6: webauthn >256 cancelled GUIDs retained; wevtapi >32 concurrent thread extended statuses retained.
 *   4. H29-NSRS-08 #3 & H29-NSRS-03 #1: taskschd atsvc >4096 AT jobs & async COM handler action teardown/signaling.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <rpc.h>
#include <rpcdcep.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef CALG_DH_EPHEM
#define CALG_DH_EPHEM 0x0000AA02u
#endif
#ifndef CRYPT_PREGEN
#define CRYPT_PREGEN 0x00000040u
#endif
#ifndef KP_P
#define KP_P 11
#define KP_G 12
#define KP_X 14
#endif
#ifndef NTE_BAD_KEY_STATE
#define NTE_BAD_KEY_STATE ((DWORD)0x8009000Bu)
#endif
#ifndef NTE_USER_CANCELLED
#define NTE_USER_CANCELLED ((HRESULT)0x80090036u)
#endif
#ifndef MS_ENH_DSS_DH_PROV_W
#define MS_ENH_DSS_DH_PROV_W L"Microsoft Enhanced DSS and Diffie-Hellman Cryptographic Provider"
#endif

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [L%d]: " fmt " (gle=%lu)\n", __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ============================================================================
 * 1. PFXExportCertStoreEx + DH KP_X early error path (H29-NSRS-06 #1 & #2)
 * ============================================================================ */
static void test_pfx_and_dh_kpx(void)
{
    const WCHAR *cname = L"tt_h29_pfx_1440";
    HCRYPTPROV prov = 0;
    CryptAcquireContextW(&prov, cname, NULL, PROV_RSA_FULL, CRYPT_DELETEKEYSET);
    CHECK(CryptAcquireContextW(&prov, cname, NULL, PROV_RSA_FULL, CRYPT_NEWKEYSET), "CryptAcquireContextW RSA");
    if (prov) {
        HCRYPTKEY k = 0;
        CHECK(CryptGenKey(prov, AT_KEYEXCHANGE, (1024u << 16) | CRYPT_EXPORTABLE, &k), "CryptGenKey RSA 1024");
        if (k) CryptDestroyKey(k);

        BYTE subj_buf[256];
        DWORD subj_len = sizeof(subj_buf);
        CERT_NAME_BLOB subj = { 0, subj_buf };
        CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=h29pfx1440", CERT_X500_NAME_STR, NULL, subj_buf, &subj_len, NULL),
              "CertStrToNameW");
        subj.cbData = subj_len;

        CRYPT_KEY_PROV_INFO kpi;
        memset(&kpi, 0, sizeof(kpi));
        kpi.pwszContainerName = (LPWSTR)cname;
        kpi.dwProvType = PROV_RSA_FULL;
        kpi.dwKeySpec = AT_KEYEXCHANGE;

        PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(prov, &subj, 0, &kpi, NULL, NULL, NULL, NULL);
        CHECK(cert != NULL, "CertCreateSelfSignCertificate");
        if (cert) {
            HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
            CHECK(st != NULL, "CertOpenStore MEMORY");
            if (st) {
                CHECK(CertAddCertificateContextToStore(st, cert, CERT_STORE_ADD_ALWAYS, NULL), "CertAddCert");

                /* Size query -> undersized -> unwritable -> valid export (passworded & empty password) */
                CRYPT_DATA_BLOB pfx = { 0, NULL };
                CHECK(PFXExportCertStoreEx(st, &pfx, L"h29secret", NULL, EXPORT_PRIVATE_KEYS) && pfx.cbData > 64,
                      "PFXExportCertStoreEx size query cb=%lu", (unsigned long)pfx.cbData);

                BYTE tiny[4] = { 0 };
                CRYPT_DATA_BLOB small_b = { sizeof(tiny), tiny };
                SetLastError(0);
                CHECK(!PFXExportCertStoreEx(st, &small_b, L"h29secret", NULL, EXPORT_PRIVATE_KEYS) &&
                      small_b.cbData == pfx.cbData, "PFXExportCertStoreEx undersized");

                CRYPT_DATA_BLOB bad_b = { pfx.cbData, (BYTE *)(uintptr_t)0x1 };
                CHECK(!PFXExportCertStoreEx(st, &bad_b, L"h29secret", NULL, EXPORT_PRIVATE_KEYS),
                      "PFXExportCertStoreEx unwritable pbData");

                pfx.pbData = (BYTE *)malloc(pfx.cbData);
                CHECK(pfx.pbData && PFXExportCertStoreEx(st, &pfx, L"h29secret", NULL, EXPORT_PRIVATE_KEYS),
                      "PFXExportCertStoreEx passworded");
                if (pfx.pbData) {
                    CHECK(PFXVerifyPassword(&pfx, L"h29secret", 0), "PFXVerifyPassword valid");
                    HCERTSTORE imp = PFXImportCertStore(&pfx, L"h29secret", 0);
                    CHECK(imp != NULL, "PFXImportCertStore round-trip");
                    if (imp) CertCloseStore(imp, 0);
                    free(pfx.pbData);
                }

                /* Empty password export */
                CRYPT_DATA_BLOB epfx = { 0, NULL };
                CHECK(PFXExportCertStoreEx(st, &epfx, L"", NULL, EXPORT_PRIVATE_KEYS) && epfx.cbData > 64,
                      "PFXExportCertStoreEx empty-pw size");
                epfx.pbData = (BYTE *)malloc(epfx.cbData);
                CHECK(epfx.pbData && PFXExportCertStoreEx(st, &epfx, L"", NULL, EXPORT_PRIVATE_KEYS),
                      "PFXExportCertStoreEx empty-pw");
                if (epfx.pbData) {
                    CHECK(PFXVerifyPassword(&epfx, L"", 0), "PFXVerifyPassword empty-pw");
                    free(epfx.pbData);
                }
                CertCloseStore(st, 0);
            }
            CertFreeCertificateContext(cert);
        }
        CryptReleaseContext(prov, 0);
    }
    CryptAcquireContextW(&prov, cname, NULL, PROV_RSA_FULL, CRYPT_DELETEKEYSET);

    /* DH KP_X early error path (pv.empty() || gv.empty() -> NTE_BAD_KEY_STATE) + valid follow-up */
    HCRYPTPROV dhp = 0;
    CHECK(CryptAcquireContextW(&dhp, NULL, MS_ENH_DSS_DH_PROV_W, PROV_DSS_DH, CRYPT_VERIFYCONTEXT),
          "CryptAcquireContextW DH");
    if (dhp) {
        HCRYPTKEY dhk = 0;
        CHECK(CryptGenKey(dhp, CALG_DH_EPHEM, (512u << 16) | CRYPT_PREGEN, &dhk), "CryptGenKey DH pregen");
        if (dhk) {
            BYTE x_bytes[32];
            memset(x_bytes, 0x5A, sizeof(x_bytes));
            CRYPT_DATA_BLOB x_blob = { sizeof(x_bytes), x_bytes };
            SetLastError(0);
            CHECK(!CryptSetKeyParam(dhk, KP_X, (const BYTE *)&x_blob, 0) &&
                  GetLastError() == NTE_BAD_KEY_STATE,
                  "DH KP_X without KP_P/KP_G -> NTE_BAD_KEY_STATE");

            /* Now generate valid DH P and G from a second key, set KP_P/KP_G, and import KP_X */
            HCRYPTKEY src_k = 0;
            CHECK(CryptGenKey(dhp, CALG_DH_EPHEM, (512u << 16) | CRYPT_EXPORTABLE, &src_k), "CryptGenKey DH src");
            if (src_k) {
                BYTE pbuf[256], gbuf[256];
                DWORD plen = sizeof(pbuf), glen = sizeof(gbuf);
                CHECK(CryptGetKeyParam(src_k, KP_P, pbuf, &plen, 0) && plen > 0, "CryptGetKeyParam KP_P");
                CHECK(CryptGetKeyParam(src_k, KP_G, gbuf, &glen, 0) && glen > 0, "CryptGetKeyParam KP_G");
                CRYPT_DATA_BLOB pb = { plen, pbuf }, gb = { glen, gbuf };
                CHECK(CryptSetKeyParam(dhk, KP_P, (const BYTE *)&pb, 0), "CryptSetKeyParam KP_P");
                CHECK(CryptSetKeyParam(dhk, KP_G, (const BYTE *)&gb, 0), "CryptSetKeyParam KP_G");
                CHECK(CryptSetKeyParam(dhk, KP_X, (const BYTE *)&x_blob, 0), "CryptSetKeyParam KP_X valid");
                CryptDestroyKey(src_k);
            }
            CryptDestroyKey(dhk);
        }
        CryptReleaseContext(dhp, 0);
    }
}

/* ============================================================================
 * 2. snmp_net_ext: >64 trap queue, >64 WSNMP inbox, >4096 WSDCopyNameList (H29-NSRS-08 #4)
 * ============================================================================ */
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

typedef struct { uint32_t len; BYTE *ptr; } T_smiOCTETS;
typedef struct { uint32_t len; uint32_t *ptr; } T_smiOID;
typedef struct {
    uint32_t syntax;
    union {
        int32_t sNumber;
        uint32_t uNumber;
        struct { uint32_t hi, lo; } hNumber;
        T_smiOCTETS string;
        T_smiOID oid;
        BYTE empty;
    } value;
} T_smiVALUE;

typedef struct T_WSDXML_NAME {
    void *Space;
    WCHAR *LocalName;
} T_WSDXML_NAME;

typedef struct T_WSD_NAME_LIST {
    struct T_WSD_NAME_LIST *Next;
    T_WSDXML_NAME *Element;
} T_WSD_NAME_LIST;

static void test_snmp_wsd_uncapped(void)
{
    /* 2a. SNMP trap queue > 64 */
    HMODULE hS = LoadLibraryA("snmpapi.dll");
    HMODULE hM = LoadLibraryA("mgmtapi.dll");
    CHECK(hS && hM, "load snmpapi/mgmtapi");
    if (hS && hM) {
        typedef BOOL (WINAPI *pfn_GenTrap)(T_AsnOid *, DWORD, DWORD, DWORD, T_SnmpVbl *);
        typedef BOOL (WINAPI *pfn_GetTrap)(T_AsnOid *, T_AsnOctets *, int32_t *, int32_t *, uint32_t *, T_SnmpVbl *);
        typedef void (WINAPI *pfn_OidFree)(T_AsnOid *);
        typedef void (WINAPI *pfn_OctFree)(T_AsnOctets *);
        typedef void (WINAPI *pfn_VblFree)(T_SnmpVbl *);

        pfn_GenTrap pGen = (pfn_GenTrap)GetProcAddress(hS, "SnmpSvcGenerateTrap");
        pfn_GetTrap pGet = (pfn_GetTrap)GetProcAddress(hM, "SnmpMgrGetTrap");
        pfn_OidFree pOidFree = (pfn_OidFree)GetProcAddress(hS, "SnmpUtilOidFree");
        pfn_OctFree pOctFree = (pfn_OctFree)GetProcAddress(hS, "SnmpUtilOctetsFree");
        pfn_VblFree pVblFree = (pfn_VblFree)GetProcAddress(hS, "SnmpUtilVarBindListFree");

        /* Drain any pre-existing traps */
        T_AsnOid ent = { 0 }; T_AsnOctets ip = { 0 }; T_SnmpVbl vbl = { 0 };
        int32_t gen = 0, spec = 0; uint32_t ts = 0;
        while (pGet(&ent, &ip, &gen, &spec, &ts, &vbl)) {
            pOidFree(&ent); pOctFree(&ip); pVblFree(&vbl);
        }

        UINT eids[] = { 1, 3, 6, 1, 4, 1, 9999 };
        T_AsnOid eoid = { 7, eids };
        int pushed = 0;
        for (int i = 0; i < 80; i++) {
            if (pGen(&eoid, 6, (DWORD)(1000 + i), (DWORD)(5000 + i), NULL)) pushed++;
        }
        CHECK(pushed == 80, "SnmpSvcGenerateTrap pushed %d/80", pushed);

        int got = 0, order_ok = 1;
        for (int i = 0; i < 80; i++) {
            memset(&ent, 0, sizeof(ent)); memset(&ip, 0, sizeof(ip)); memset(&vbl, 0, sizeof(vbl));
            if (!pGet(&ent, &ip, &gen, &spec, &ts, &vbl)) break;
            if (spec != 1000 + i || ts != (uint32_t)(5000 + i)) order_ok = 0;
            pOidFree(&ent); pOctFree(&ip); pVblFree(&vbl);
            got++;
        }
        CHECK(got == 80 && order_ok, "SnmpMgrGetTrap got=%d/80 order_ok=%d (must not evict at 64)", got, order_ok);
        SetLastError(0);
        CHECK(!pGet(&ent, &ip, &gen, &spec, &ts, &vbl) && GetLastError() == ERROR_NO_MORE_ITEMS,
              "SnmpMgrGetTrap drained");
    }

    /* 2b. WSNMP inbox queue > 64 */
    HMODULE hW = LoadLibraryA("wsnmp32.dll");
    CHECK(hW != NULL, "load wsnmp32.dll");
    if (hW) {
        typedef DWORD  (WINAPI *pfn_Start)(DWORD *, DWORD *, DWORD *, DWORD *, DWORD *);
        typedef DWORD  (WINAPI *pfn_Clean)(void);
        typedef HANDLE (WINAPI *pfn_Open)(HWND, UINT);
        typedef DWORD  (WINAPI *pfn_Close)(HANDLE);
        typedef HANDLE (WINAPI *pfn_S2E)(HANDLE, const char *);
        typedef DWORD  (WINAPI *pfn_SetD)(HANDLE, DWORD);
        typedef HANDLE (WINAPI *pfn_S2C)(HANDLE, const T_smiOCTETS *);
        typedef HANDLE (WINAPI *pfn_CreateVbl)(HANDLE, const T_smiOID *, const T_smiVALUE *);
        typedef HANDLE (WINAPI *pfn_CreatePdu)(HANDLE, DWORD, DWORD, DWORD, DWORD, HANDLE);
        typedef DWORD  (WINAPI *pfn_GetPdu)(HANDLE, DWORD *, DWORD *, DWORD *, DWORD *, HANDLE *);
        typedef DWORD  (WINAPI *pfn_SetPdu)(HANDLE, const DWORD *, const DWORD *, const DWORD *, const DWORD *, const HANDLE *);
        typedef DWORD  (WINAPI *pfn_Send)(HANDLE, HANDLE, HANDLE, HANDLE, HANDLE);
        typedef DWORD  (WINAPI *pfn_Recv)(HANDLE, HANDLE *, HANDLE *, HANDLE *, HANDLE *);
        typedef DWORD  (WINAPI *pfn_FreeH)(HANDLE);

        DWORD maj = 0, min = 0, lvl = 0, tm = 0, rm = 0;
        CHECK(((pfn_Start)GetProcAddress(hW, "SnmpStartup"))(&maj, &min, &lvl, &tm, &rm) == 1, "SnmpStartup");
        HANDLE sess = ((pfn_Open)GetProcAddress(hW, "SnmpOpen"))(NULL, 0);
        HANDLE ent = ((pfn_S2E)GetProcAddress(hW, "SnmpStrToEntity"))(sess, "127.0.0.1");
        ((pfn_SetD)GetProcAddress(hW, "SnmpListen"))(ent, 1);
        T_smiOCTETS co = { 6, (BYTE *)"public" };
        HANDLE ctx = ((pfn_S2C)GetProcAddress(hW, "SnmpStrToContext"))(sess, &co);
        HANDLE vbl = ((pfn_CreateVbl)GetProcAddress(hW, "SnmpCreateVbl"))(sess, NULL, NULL);
        HANDLE pdu = ((pfn_CreatePdu)GetProcAddress(hW, "SnmpCreatePdu"))(sess, 0xA0, 2000, 0, 0, vbl);

        pfn_SetPdu pSetPdu = (pfn_SetPdu)GetProcAddress(hW, "SnmpSetPduData");
        pfn_GetPdu pGetPdu = (pfn_GetPdu)GetProcAddress(hW, "SnmpGetPduData");
        pfn_Send pSend = (pfn_Send)GetProcAddress(hW, "SnmpSendMsg");
        pfn_Recv pRecv = (pfn_Recv)GetProcAddress(hW, "SnmpRecvMsg");
        pfn_FreeH pFreeEnt = (pfn_FreeH)GetProcAddress(hW, "SnmpFreeEntity");
        pfn_FreeH pFreeCtx = (pfn_FreeH)GetProcAddress(hW, "SnmpFreeContext");
        pfn_FreeH pFreePdu = (pfn_FreeH)GetProcAddress(hW, "SnmpFreePdu");

        int sent = 0;
        for (int i = 0; i < 80; i++) {
            DWORD rid = (DWORD)(2000 + i);
            pSetPdu(pdu, NULL, &rid, NULL, NULL, NULL);
            if (pSend(sess, ent, ent, ctx, pdu) == 1) sent++;
        }
        CHECK(sent == 80, "SnmpSendMsg sent %d/80", sent);

        int recvd = 0, rid_ok = 1;
        for (int i = 0; i < 80; i++) {
            HANDLE ds = NULL, dd = NULL, dc = NULL, dp = NULL;
            if (pRecv(sess, &ds, &dd, &dc, &dp) != 1) break;
            DWORD pt = 0, rid = 0, es = 0, ei = 0;
            if (pGetPdu(dp, &pt, &rid, &es, &ei, NULL) != 1 || rid != (DWORD)(2000 + i)) rid_ok = 0;
            pFreeEnt(ds); pFreeEnt(dd); pFreeCtx(dc); pFreePdu(dp);
            recvd++;
        }
        CHECK(recvd == 80 && rid_ok, "SnmpRecvMsg recvd=%d/80 rid_ok=%d (must not evict at 64)", recvd, rid_ok);
        HANDLE ds = NULL, dd = NULL, dc = NULL, dp = NULL;
        CHECK(pRecv(sess, &ds, &dd, &dc, &dp) == 0, "SnmpRecvMsg drained");

        pFreePdu(pdu);
        ((pfn_FreeH)GetProcAddress(hW, "SnmpFreeVbl"))(vbl);
        pFreeCtx(ctx); pFreeEnt(ent);
        ((pfn_Close)GetProcAddress(hW, "SnmpClose"))(sess);
        ((pfn_Clean)GetProcAddress(hW, "SnmpCleanup"))();
    }

    /* 2c. WSDCopyNameList > 4096 entries + cyclic list rejection */
    HMODULE hD = LoadLibraryA("wsdapi.dll");
    CHECK(hD != NULL, "load wsdapi.dll");
    if (hD) {
        typedef HRESULT (WINAPI *pfn_CopyNL)(const T_WSD_NAME_LIST *, T_WSD_NAME_LIST **);
        typedef void    (WINAPI *pfn_FreeLM)(void *);
        pfn_CopyNL pCopyNL = (pfn_CopyNL)GetProcAddress(hD, "WSDCopyNameList");
        pfn_FreeLM pFreeLM = (pfn_FreeLM)GetProcAddress(hD, "WSDFreeLinkedMemory");

        const int N = 4200;
        T_WSD_NAME_LIST *nodes = (T_WSD_NAME_LIST *)calloc((size_t)N, sizeof(T_WSD_NAME_LIST));
        T_WSDXML_NAME name = { NULL, (WCHAR *)L"H29Name" };
        CHECK(nodes != NULL, "alloc WSD nodes");
        if (nodes) {
            for (int i = 0; i < N; i++) {
                nodes[i].Element = &name;
                nodes[i].Next = (i + 1 < N) ? &nodes[i + 1] : NULL;
            }
            T_WSD_NAME_LIST *copy = NULL;
            HRESULT hr = pCopyNL(&nodes[0], &copy);
            CHECK(hr == S_OK && copy != NULL, "WSDCopyNameList(4200) hr=0x%08lx", (unsigned long)hr);
            if (copy) {
                int cnt = 0;
                const T_WSD_NAME_LIST *p = copy;
                while (p && cnt <= N + 10) {
                    if (!p->Element || !p->Element->LocalName || wcscmp(p->Element->LocalName, L"H29Name") != 0)
                        break;
                    cnt++;
                    p = p->Next;
                }
                CHECK(cnt == N && p == NULL, "WSDCopyNameList walked %d/%d", cnt, N);
                pFreeLM(copy);
            }
            free(nodes);
        }

        /* Cyclic list must return E_INVALIDARG cleanly */
        T_WSD_NAME_LIST cyc[2];
        cyc[0].Element = &name; cyc[0].Next = &cyc[1];
        cyc[1].Element = &name; cyc[1].Next = &cyc[0];
        T_WSD_NAME_LIST *ccopy = (T_WSD_NAME_LIST *)(uintptr_t)0x1;
        CHECK(pCopyNL(&cyc[0], &ccopy) == E_INVALIDARG && ccopy == NULL, "WSDCopyNameList rejects cycle");
    }
}

/* ============================================================================
 * 3. webauthn >256 cancelled GUIDs (H29-NSRS-08 #6)
 * ============================================================================ */
typedef struct { DWORD dwVersion; const WCHAR *pwszId; const WCHAR *pwszName; const WCHAR *pwszIcon; } WA_RP_INFO;
typedef struct { DWORD dwVersion; DWORD cbId; BYTE *pbId; const WCHAR *pwszName; const WCHAR *pwszIcon; const WCHAR *pwszDisplayName; } WA_USER_INFO;
typedef struct { DWORD dwVersion; DWORD cbClientDataJSON; BYTE *pbClientDataJSON; const WCHAR *pwszHashAlgId; } WA_CLIENT_DATA;
typedef struct { DWORD dwVersion; const WCHAR *pwszCredentialType; LONG lAlg; } WA_COSE_PARAM;
typedef struct { DWORD cCredentialParameters; WA_COSE_PARAM *pCredentialParameters; } WA_COSE_PARAMS;
typedef struct { DWORD cCredentials; void *pCredentials; } WA_CREDENTIALS;
typedef struct { DWORD cExtensions; void *pExtensions; } WA_EXTENSIONS;
typedef struct {
    DWORD dwVersion;
    DWORD dwTimeoutMilliseconds;
    WA_CREDENTIALS CredentialList;
    WA_EXTENSIONS Extensions;
    DWORD dwAuthenticatorAttachment;
    BOOL bRequireResidentKey;
    DWORD dwUserVerificationRequirement;
    DWORD dwAttestationConveyancePreference;
    DWORD dwFlags;
    GUID *pCancellationId;
} WA_MAKE_CRED_OPTS_V2;

static void test_webauthn_uncapped(void)
{
    HMODULE hWA = LoadLibraryA("webauthn.dll");
    CHECK(hWA != NULL, "load webauthn.dll");
    if (!hWA) return;

    typedef HRESULT (WINAPI *pfn_GetCid)(GUID *);
    typedef HRESULT (WINAPI *pfn_Cancel)(const GUID *);
    typedef HRESULT (WINAPI *pfn_MakeCred)(HWND, const WA_RP_INFO *, const WA_USER_INFO *,
                                           const WA_COSE_PARAMS *, const WA_CLIENT_DATA *,
                                           const WA_MAKE_CRED_OPTS_V2 *, void **);
    pfn_GetCid pGetCid = (pfn_GetCid)GetProcAddress(hWA, "WebAuthNGetCancellationId");
    pfn_Cancel pCancel = (pfn_Cancel)GetProcAddress(hWA, "WebAuthNCancelCurrentOperation");
    pfn_MakeCred pMake = (pfn_MakeCred)GetProcAddress(hWA, "WebAuthNAuthenticatorMakeCredential");

    const int N = 300;
    GUID ids[300];
    int ok = 0;
    for (int i = 0; i < N; i++) {
        if (pGetCid(&ids[i]) == S_OK && pCancel(&ids[i]) == S_OK) ok++;
    }
    CHECK(ok == N, "WebAuthN cancel %d/%d", ok, N);

    BYTE uid[4] = { 1, 2, 3, 4 };
    char cd[] = "{\"type\":\"webauthn.create\",\"challenge\":\"AAAA\",\"origin\":\"https://example.com\"}";
    WA_RP_INFO rp = { 1, L"example.com", L"Example", NULL };
    WA_USER_INFO usr = { 1, sizeof(uid), uid, L"alice", NULL, L"Alice" };
    WA_COSE_PARAM cp = { 1, L"public-key", -7 };
    WA_COSE_PARAMS cps = { 1, &cp };
    WA_CLIENT_DATA cdata = { 1, (DWORD)(sizeof(cd) - 1), (BYTE *)cd, L"SHA-256" };
    WA_MAKE_CRED_OPTS_V2 opts;
    memset(&opts, 0, sizeof(opts));
    opts.dwVersion = 2;
    opts.dwTimeoutMilliseconds = 1000;

    /* First cancelled GUID (ids[0], >256 evictions ago) AND last (ids[299]) must both stay cancelled */
    HWND hw = GetDesktopWindow();
    void *att = NULL;
    opts.pCancellationId = &ids[0];
    HRESULT hr0 = pMake(hw, &rp, &usr, &cps, &cdata, &opts, &att);
    CHECK(hr0 == NTE_USER_CANCELLED, "WebAuthN ids[0] still cancelled hr=0x%08lx", (unsigned long)hr0);

    opts.pCancellationId = &ids[N - 1];
    HRESULT hrN = pMake(hw, &rp, &usr, &cps, &cdata, &opts, &att);
    CHECK(hrN == NTE_USER_CANCELLED, "WebAuthN ids[299] still cancelled hr=0x%08lx", (unsigned long)hrN);
}

/* ============================================================================
 * 4. wevtapi >32 concurrent thread extended statuses (H29-NSRS-08 #6)
 * ============================================================================ */
typedef HANDLE (WINAPI *pfn_EvtQuery)(HANDLE, LPCWSTR, LPCWSTR, DWORD);
typedef HANDLE (WINAPI *pfn_EvtCreateBookmark)(LPCWSTR);
typedef DWORD  (WINAPI *pfn_EvtGetExtendedStatus)(DWORD, LPWSTR, DWORD *);

typedef struct {
    int idx;
    pfn_EvtQuery pQuery;
    pfn_EvtCreateBookmark pBm;
    pfn_EvtGetExtendedStatus pExt;
    HANDLE go_ev;
    volatile LONG *ready_cnt;
    volatile LONG *pass_cnt;
    int total;
} EvtThreadArg;

static DWORD WINAPI evt_status_worker(void *arg)
{
    EvtThreadArg *a = (EvtThreadArg *)arg;
    const WCHAR *want;
    if ((a->idx & 1) == 0) {
        (void)a->pBm(L"<bad-bookmark");
        want = L"Malformed bookmark XML";
    } else {
        (void)a->pQuery(NULL, NULL, L"<bad-query", 1 /* EvtQueryChannelPath */);
        want = L"Malformed structured XML query";
    }
    if (InterlockedIncrement(a->ready_cnt) == a->total)
        SetEvent(a->go_ev);
    WaitForSingleObject(a->go_ev, 5000);

    WCHAR buf[256] = { 0 };
    DWORD used = 0;
    if (a->pExt(256, buf, &used) == ERROR_SUCCESS && used > 1 && wcscmp(buf, want) == 0)
        InterlockedIncrement(a->pass_cnt);
    return 0;
}

static void test_wevtapi_ext_status_uncapped(void)
{
    HMODULE hE = LoadLibraryA("wevtapi.dll");
    CHECK(hE != NULL, "load wevtapi.dll");
    if (!hE) return;

    pfn_EvtQuery pQuery = (pfn_EvtQuery)GetProcAddress(hE, "EvtQuery");
    pfn_EvtCreateBookmark pBm = (pfn_EvtCreateBookmark)GetProcAddress(hE, "EvtCreateBookmark");
    pfn_EvtGetExtendedStatus pExt = (pfn_EvtGetExtendedStatus)GetProcAddress(hE, "EvtGetExtendedStatus");
    CHECK(pQuery && pBm && pExt, "wevtapi exports");
    if (!pQuery || !pBm || !pExt) return;

    const int NT = 40;
    HANDLE go_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    volatile LONG ready_cnt = 0, pass_cnt = 0;
    HANDLE ths[40];
    EvtThreadArg args[40];
    int started = 0;
    for (int i = 0; i < NT; i++) {
        args[i].idx = i;
        args[i].pQuery = pQuery;
        args[i].pBm = pBm;
        args[i].pExt = pExt;
        args[i].go_ev = go_ev;
        args[i].ready_cnt = &ready_cnt;
        args[i].pass_cnt = &pass_cnt;
        args[i].total = NT;
        ths[i] = CreateThread(NULL, 0, evt_status_worker, &args[i], 0, NULL);
        if (ths[i]) started++;
    }
    if (started < NT) SetEvent(go_ev);
    for (int i = 0; i < NT; i++) {
        if (ths[i]) {
            WaitForSingleObject(ths[i], 5000);
            CloseHandle(ths[i]);
        }
    }
    CloseHandle(go_ev);
    CHECK(started == NT && pass_cnt == NT, "wevtapi extended status passed %ld/%d (must not evict at 32)",
          (long)pass_cnt, NT);
}

/* ============================================================================
 * 5. taskschd: atsvc >4096 AT jobs & async COM handler action teardown
 *    (H29-NSRS-08 #3 & H29-NSRS-03 #1)
 * ============================================================================ */
typedef struct { uint8_t data[2048]; size_t len; uint32_t next_ref; } NdrW;
static void nw_init(NdrW *w) { memset(w, 0, sizeof(*w)); w->next_ref = 0x00020000u; }
static uint32_t nw_ref(NdrW *w) { uint32_t r = w->next_ref; w->next_ref += 4; return r; }
static void nw_align(NdrW *w, size_t a) { while (w->len & (a - 1)) w->data[w->len++] = 0; }
static void nw_u8(NdrW *w, uint8_t v) { w->data[w->len++] = v; }
static void nw_u32(NdrW *w, uint32_t v) { nw_align(w, 4); memcpy(w->data + w->len, &v, 4); w->len += 4; }
static void nw_wstr(NdrW *w, const WCHAR *s) {
    uint32_t n = (uint32_t)wcslen(s) + 1;
    nw_u32(w, n); nw_u32(w, 0); nw_u32(w, n);
    memcpy(w->data + w->len, s, (size_t)n * 2);
    w->len += (size_t)n * 2;
}
static void nw_uwstr(NdrW *w, const WCHAR *s) {
    if (!s) { nw_u32(w, 0); return; }
    nw_u32(w, nw_ref(w));
    nw_wstr(w, s);
}

typedef struct { const uint8_t *data; size_t len, pos; int ok; } NdrR;
static void nr_init(NdrR *r, const void *p, size_t n) { r->data = (const uint8_t *)p; r->len = n; r->pos = 0; r->ok = 1; }
static void nr_align(NdrR *r, size_t a) {
    size_t p = (r->pos + a - 1) & ~(a - 1);
    if (p > r->len) { r->ok = 0; return; }
    r->pos = p;
}
static uint32_t nr_u32(NdrR *r) {
    uint32_t v = 0;
    nr_align(r, 4);
    if (!r->ok || r->pos + 4 > r->len) { r->ok = 0; return 0; }
    memcpy(&v, r->data + r->pos, 4);
    r->pos += 4;
    return v;
}
static int nr_wstr(NdrR *r, WCHAR *out, size_t cap) {
    uint32_t mx = nr_u32(r), off = nr_u32(r), act = nr_u32(r);
    if (!r->ok || act > mx || off > mx - act || (size_t)act * 2 > r->len - r->pos) { r->ok = 0; return 0; }
    if (out && cap) {
        size_t cp = act < cap ? act : cap - 1;
        memcpy(out, r->data + r->pos, cp * 2);
        out[cp] = 0;
    }
    r->pos += (size_t)act * 2;
    return 1;
}
static int nr_uwstr(NdrR *r, int *present, WCHAR *out, size_t cap) {
    uint32_t ref = nr_u32(r);
    if (!r->ok) return 0;
    if (!ref) { if (present) *present = 0; if (out && cap) out[0] = 0; return 1; }
    if (present) *present = 1;
    return nr_wstr(r, out, cap);
}

static const RPC_CLIENT_INTERFACE kAtsvcIf = {
    sizeof(RPC_CLIENT_INTERFACE),
    { { 0x1ff70682, 0x0a51, 0x30e8, { 0x07, 0x6d, 0x74, 0x0b, 0xe8, 0xce, 0xe9, 0x8b } }, { 1, 0 } },
    { { 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } }, { 2, 0 } },
    NULL, 0, NULL, 0, NULL, 0
};
static const RPC_CLIENT_INTERFACE kSchRpcIf = {
    sizeof(RPC_CLIENT_INTERFACE),
    { { 0x86d35949, 0x83c9, 0x4044, { 0xb4, 0x24, 0xdb, 0x36, 0x32, 0x31, 0xfd, 0x0c } }, { 1, 0 } },
    { { 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } }, { 2, 0 } },
    NULL, 0, NULL, 0, NULL, 0
};

static RPC_STATUS rpc_call(RPC_BINDING_HANDLE h, const RPC_CLIENT_INTERFACE *itf, unsigned proc,
                           const NdrW *req, uint8_t *rep, size_t *rep_len)
{
    RPC_MESSAGE msg;
    memset(&msg, 0, sizeof(msg));
    msg.Handle = h;
    msg.DataRepresentation = 0x10;
    msg.ProcNum = proc;
    msg.BufferLength = req ? (unsigned)req->len : 0;
    msg.RpcInterfaceInformation = (void *)itf;
    RPC_STATUS st = I_RpcGetBuffer(&msg);
    if (st != RPC_S_OK) return st;
    if (req && req->len) memcpy(msg.Buffer, req->data, req->len);
    st = I_RpcSendReceive(&msg);
    if (st == RPC_S_OK) {
        size_t n = msg.BufferLength;
        if (rep && rep_len) {
            if (n > *rep_len) n = *rep_len;
            if (n && msg.Buffer) memcpy(rep, msg.Buffer, n);
            *rep_len = n;
        }
        I_RpcFreeBuffer(&msg);
    }
    return st;
}

static void test_taskschd_at_and_com_action(void)
{
    unsigned char *sbind = NULL;
    RPC_BINDING_HANDLE h_at = NULL, h_sch = NULL;
    CHECK(RpcStringBindingComposeA(NULL, (unsigned char *)"ncalrpc", NULL, NULL, NULL, &sbind) == RPC_S_OK, "Compose");
    CHECK(RpcBindingFromStringBindingA(sbind, &h_at) == RPC_S_OK, "Bind atsvc");
    CHECK(RpcBindingFromStringBindingA(sbind, &h_sch) == RPC_S_OK, "Bind schrpc");
    RpcStringFreeA(&sbind);
    CHECK(RpcEpResolveBinding(h_sch, (RPC_IF_HANDLE)&kSchRpcIf) == RPC_S_OK, "Resolve schrpc");
    CHECK(RpcEpResolveBinding(h_at, (RPC_IF_HANDLE)&kAtsvcIf) == RPC_S_OK, "Resolve atsvc");

    uint8_t rep[4096];
    size_t rlen;
    NdrW req;
    NdrR rr;

    /* 5a. Add 4105 AT jobs (past the old 4096 cap) */
    nw_init(&req);
    nw_uwstr(&req, L".");
    nw_u32(&req, 3600000);
    nw_u32(&req, 0);
    nw_u8(&req, 0);
    nw_u8(&req, 0);
    nw_u32(&req, nw_ref(&req));
    nw_wstr(&req, L"h29at.exe");

    const int N_JOBS = 4105;
    uint32_t first_id = 0, last_id = 0;
    int added = 0;
    for (int i = 0; i < N_JOBS; i++) {
        rlen = sizeof(rep);
        RPC_STATUS st = rpc_call(h_at, &kAtsvcIf, 0 /* NetrJobAdd */, &req, rep, &rlen);
        if (st != RPC_S_OK) break;
        nr_init(&rr, rep, rlen);
        uint32_t jid = nr_u32(&rr), rc = nr_u32(&rr);
        if (!rr.ok || rc != ERROR_SUCCESS || jid == 0) break;
        if (!first_id) first_id = jid;
        last_id = jid;
        added++;
    }
    CHECK(added == N_JOBS, "atsvc NetrJobAdd added %d/%d (must exceed old 4096 cap)", added, N_JOBS);

    if (last_id) {
        /* Verify job #4105 via NetrJobGetInfo */
        nw_init(&req);
        nw_uwstr(&req, NULL);
        nw_u32(&req, last_id);
        rlen = sizeof(rep);
        RPC_STATUS st = rpc_call(h_at, &kAtsvcIf, 3 /* NetrJobGetInfo */, &req, rep, &rlen);
        nr_init(&rr, rep, rlen);
        uint32_t info_ref = nr_u32(&rr);
        WCHAR cmd[64] = { 0 };
        uint32_t rc = 999;
        if (st == RPC_S_OK && info_ref) {
            (void)nr_u32(&rr); (void)nr_u32(&rr);
            if (rr.pos + 2 <= rr.len) rr.pos += 2;
            uint32_t cref = nr_u32(&rr);
            if (cref) nr_wstr(&rr, cmd, 64);
            rc = nr_u32(&rr);
        }
        CHECK(st == RPC_S_OK && info_ref != 0 && rc == 0 && wcscmp(cmd, L"h29at.exe") == 0,
              "atsvc NetrJobGetInfo(last_id=%u) rc=%u cmd='%ls'", last_id, rc, cmd);

        /* Clean up all added AT jobs */
        nw_init(&req);
        nw_uwstr(&req, NULL);
        nw_u32(&req, first_id);
        nw_u32(&req, last_id);
        rlen = sizeof(rep);
        st = rpc_call(h_at, &kAtsvcIf, 1 /* NetrJobDel */, &req, rep, &rlen);
        nr_init(&rr, rep, rlen);
        CHECK(st == RPC_S_OK && nr_u32(&rr) == 0, "atsvc NetrJobDel(%u..%u)", first_id, last_id);
    }

    /* 5b. Async COM handler action execution & prompt done_fd teardown */
    static const WCHAR kComXml[] =
        L"<?xml version=\"1.0\"?>\n"
        L"<Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n"
        L"  <Settings><Enabled>true</Enabled><AllowStartOnDemand>true</AllowStartOnDemand></Settings>\n"
        L"  <Actions>\n"
        L"    <ComHandler>\n"
        L"      <ClassId>{11111111-2222-3333-4444-555555551440}</ClassId>\n"
        L"      <Data>h29-com-payload</Data>\n"
        L"    </ComHandler>\n"
        L"  </Actions>\n"
        L"</Task>\n";

    nw_init(&req);
    nw_uwstr(&req, L"\\H29Com1440");
    nw_wstr(&req, kComXml);
    nw_u32(&req, 6 /* TASK_CREATE_OR_UPDATE */);
    nw_uwstr(&req, NULL);
    nw_u32(&req, 0); nw_u32(&req, 0); nw_u32(&req, 0);
    rlen = sizeof(rep);
    RPC_STATUS st = rpc_call(h_sch, &kSchRpcIf, 1 /* SchRpcRegisterTask */, &req, rep, &rlen);
    nr_init(&rr, rep, rlen);
    int has_ap = 0; WCHAR ap[64] = { 0 };
    nr_uwstr(&rr, &has_ap, ap, 64);
    (void)nr_u32(&rr);
    uint32_t reg_hr = nr_u32(&rr);
    CHECK(st == RPC_S_OK && rr.ok && reg_hr == S_OK, "SchRpcRegisterTask ComHandler hr=0x%08x", reg_hr);

    if (st == RPC_S_OK && reg_hr == S_OK) {
        /* Proc 12: SchRpcRun */
        nw_init(&req);
        nw_wstr(&req, L"\\H29Com1440");
        nw_u32(&req, 0); nw_u32(&req, 0); /* n_args=0, args=NULL */
        nw_u32(&req, 0); nw_u32(&req, 0); /* flags=0, session=0 */
        nw_uwstr(&req, NULL);             /* user=NULL */
        rlen = sizeof(rep);
        st = rpc_call(h_sch, &kSchRpcIf, 12 /* SchRpcRun */, &req, rep, &rlen);
        nr_init(&rr, rep, rlen);
        /* GUID (16 bytes) + HRESULT */
        uint32_t run_hr = 0xFFFFFFFFu;
        if (st == RPC_S_OK && rlen >= 20) {
            rr.pos = 16;
            run_hr = nr_u32(&rr);
        }
        CHECK(st == RPC_S_OK && run_hr == S_OK, "SchRpcRun ComHandler hr=0x%08x", run_hr);

        /* Poll SchRpcGetTaskInfo until state returns to READY (3), proving async_action_thread signaled done_fd */
        DWORD t0 = GetTickCount();
        uint32_t state = 4;
        while (GetTickCount() - t0 < 2500) {
            nw_init(&req);
            nw_wstr(&req, L"\\H29Com1440");
            nw_u32(&req, 0x10000000u /* SCH_FLAG_STATE */);
            rlen = sizeof(rep);
            st = rpc_call(h_sch, &kSchRpcIf, 17 /* SchRpcGetTaskInfo */, &req, rep, &rlen);
            if (st == RPC_S_OK) {
                nr_init(&rr, rep, rlen);
                (void)nr_u32(&rr);
                state = nr_u32(&rr);
                if (state == 3 /* READY */) break;
            }
            Sleep(20);
        }
        CHECK(state == 3, "ComHandler task returned to READY (state=%u)", state);

        /* Proc 16: SchRpcGetLastRunInfo -> REGDB_E_CLASSNOTREG (0x80040154) */
        nw_init(&req);
        nw_wstr(&req, L"\\H29Com1440");
        rlen = sizeof(rep);
        st = rpc_call(h_sch, &kSchRpcIf, 16 /* SchRpcGetLastRunInfo */, &req, rep, &rlen);
        uint32_t last_rc = 0, lhr = 0xFFFFFFFFu;
        if (st == RPC_S_OK && rlen >= 24) {
            nr_init(&rr, rep, rlen);
            rr.pos = 16; /* SYSTEMTIME (16 bytes) */
            last_rc = nr_u32(&rr);
            lhr = nr_u32(&rr);
        }
        CHECK(st == RPC_S_OK && lhr == S_OK && last_rc == 0x80040154u,
              "ComHandler last_rc=0x%08x lhr=0x%08x", last_rc, lhr);

        /* Delete task */
        nw_init(&req);
        nw_wstr(&req, L"\\H29Com1440");
        nw_u32(&req, 0);
        rlen = sizeof(rep);
        st = rpc_call(h_sch, &kSchRpcIf, 13 /* SchRpcDelete */, &req, rep, &rlen);
        nr_init(&rr, rep, rlen);
        CHECK(st == RPC_S_OK && nr_u32(&rr) == S_OK, "SchRpcDelete ComHandler");
    }

    if (h_at) RpcBindingFree(&h_at);
    if (h_sch) RpcBindingFree(&h_sch);
}

int main(void)
{
    test_pfx_and_dh_kpx();
    test_snmp_wsd_uncapped();
    test_webauthn_uncapped();
    test_wevtapi_ext_status_uncapped();
    test_taskschd_at_and_com_action();

    if (g_fail) {
        fprintf(stderr, "TEST_H29_SEC_CAPS_WIPE_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H29_SEC_CAPS_WIPE_1440 OK\n");
    return 0;
}
