/* Regression test for PerfHunt 1 Crypto / Thread-Spawn / Page-Fault / Render-Alloc Siblings:
 *   - SIB-PH1-ALC-01: ncrypt SslEncryptPacket/SslDecryptPacket cached EVP_CIPHER_CTX + direct/stack paths + tls_prf HMAC reuse
 *   - SIB-PH1-ALC-02: dssenh & slbcsp cached EVP_CIPHER / EVP_CIPHER_CTX / EVP_MAC + stack WipedBuf
 *   - SIB-PH1-ALC-05: dnsapi pooled async worker (DnsQueryEx / DnsCancelQuery)
 *   - SIB-PH1-ALC-07: file_lock pooled/multiplexed contended async LockFileEx + CancelIoEx
 *   - SIB-PH1-ALC-12: non-faulting VM-table probe in winmm_wave, winhttp, wininet, httpapi, msacm
 *   - SIB-PH1-ALC-14: dshow_render VideoRenderer pooled FrameBuf (RGB32 top-down fast path, bottom-up, RGB24)
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <wincrypt.h>
#include <psapi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL[%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. SIB-PH1-ALC-01: ncrypt Ssl* cached EVP_CIPHER_CTX & tls_prf ---- */
typedef LONG (WINAPI *pfn_SslOpenProvider)(ULONG_PTR *, const WCHAR *, DWORD);
typedef LONG (WINAPI *pfn_SslFreeObject)(ULONG_PTR, DWORD);
typedef LONG (WINAPI *pfn_SslGeneratePreMasterKey)(ULONG_PTR, ULONG_PTR *, DWORD, DWORD, void *, DWORD, BYTE *, DWORD, DWORD *, DWORD);
typedef LONG (WINAPI *pfn_SslGenerateMasterKey)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR *, DWORD, DWORD, void *, BYTE *, DWORD, DWORD *, DWORD);
typedef LONG (WINAPI *pfn_SslGenerateSessionKeys)(ULONG_PTR, ULONG_PTR, ULONG_PTR *, ULONG_PTR *, void *, DWORD);
typedef LONG (WINAPI *pfn_SslEncryptPacket)(ULONG_PTR, ULONG_PTR, BYTE *, DWORD, BYTE *, DWORD, DWORD *, ULONGLONG, DWORD, DWORD);
typedef LONG (WINAPI *pfn_SslDecryptPacket)(ULONG_PTR, ULONG_PTR, BYTE *, DWORD, BYTE *, DWORD, DWORD *, ULONGLONG, DWORD);
typedef LONG (WINAPI *pfn_SslExportKeyingMaterial)(ULONG_PTR, ULONG_PTR, char *, BYTE *, DWORD, BYTE *, DWORD, BYTE *, DWORD, DWORD);
typedef LONG (WINAPI *pfn_SslComputeEapKeyBlock)(ULONG_PTR, ULONG_PTR, BYTE *, DWORD, BYTE *, DWORD, DWORD *, DWORD);

static void test_alc01_ssl(void)
{
    HMODULE hnc = LoadLibraryA("ncrypt.dll");
    CHECK(hnc != NULL, "LoadLibrary(ncrypt.dll)");
    if (!hnc) return;
    pfn_SslOpenProvider pOpen = (pfn_SslOpenProvider)(void *)GetProcAddress(hnc, "SslOpenProvider");
    pfn_SslFreeObject pFree = (pfn_SslFreeObject)(void *)GetProcAddress(hnc, "SslFreeObject");
    pfn_SslGeneratePreMasterKey pPmk = (pfn_SslGeneratePreMasterKey)(void *)GetProcAddress(hnc, "SslGeneratePreMasterKey");
    pfn_SslGenerateMasterKey pMk = (pfn_SslGenerateMasterKey)(void *)GetProcAddress(hnc, "SslGenerateMasterKey");
    pfn_SslGenerateSessionKeys pSk = (pfn_SslGenerateSessionKeys)(void *)GetProcAddress(hnc, "SslGenerateSessionKeys");
    pfn_SslEncryptPacket pEnc = (pfn_SslEncryptPacket)(void *)GetProcAddress(hnc, "SslEncryptPacket");
    pfn_SslDecryptPacket pDec = (pfn_SslDecryptPacket)(void *)GetProcAddress(hnc, "SslDecryptPacket");
    pfn_SslExportKeyingMaterial pExp = (pfn_SslExportKeyingMaterial)(void *)GetProcAddress(hnc, "SslExportKeyingMaterial");
    pfn_SslComputeEapKeyBlock pEap = (pfn_SslComputeEapKeyBlock)(void *)GetProcAddress(hnc, "SslComputeEapKeyBlock");
    CHECK(pOpen && pFree && pPmk && pMk && pSk && pEnc && pDec && pExp && pEap, "resolve ncrypt Ssl*");
    if (!pOpen || !pFree || !pPmk || !pMk || !pSk || !pEnc || !pDec || !pExp || !pEap) { FreeLibrary(hnc); return; }

    ULONG_PTR prov = 0;
    CHECK(pOpen(&prov, NULL, 0) == 0 && prov != 0, "SslOpenProvider");
    if (!prov) { FreeLibrary(hnc); return; }

    static const DWORD suites[2] = { 0xC02Fu /* AES-128-GCM */, 0x003Du /* AES-256-CBC */ };
    for (int si = 0; si < 2; si++) {
        ULONG_PTR pmk = 0, mk = 0, rkey = 0, wkey = 0;
        DWORD cb = 0;
        CHECK(pPmk(prov, &pmk, 0x0303, suites[si], NULL, 0, NULL, 0, &cb, 0) == 0 && pmk, "SslGeneratePreMasterKey[%d]", si);
        CHECK(pMk(prov, 0, pmk, &mk, 0x0303, suites[si], NULL, NULL, 0, &cb, 0) == 0 && mk, "SslGenerateMasterKey[%d]", si);
        CHECK(pSk(prov, mk, &rkey, &wkey, NULL, 0) == 0 && rkey && wkey, "SslGenerateSessionKeys[%d]", si);
        if (wkey) {
            /* Repeated packets (cached ctx reuse) + non-overlapping direct encrypt + stack decrypt */
            for (int i = 0; i < 64; i++) {
                BYTE plain[257], pkt[512], out[512];
                DWORD plen = (DWORD)(1 + (i * 19) % 256);
                for (DWORD j = 0; j < plen; j++) plain[j] = (BYTE)((i * 31 + j) & 0xFF);
                DWORD elen = 0, dlen = 0;
                LONG erc = pEnc(prov, wkey, plain, plen, pkt, sizeof(pkt), &elen, (ULONGLONG)(i + 1), 23u, 0);
                LONG drc = pDec(prov, wkey, pkt, elen, out, sizeof(out), &dlen, (ULONGLONG)(i + 1), 23u);
                CHECK(erc == 0 && drc == 0 && dlen == plen && memcmp(plain, out, plen) == 0,
                      "ssl[%d] pkt[%d] erc=0x%lx drc=0x%lx dlen=%lu plen=%lu", si, i, (unsigned long)erc, (unsigned long)drc, (unsigned long)dlen, (unsigned long)plen);
            }
            /* Overlapping pb_in/pb_out (in-place & shifted) */
            BYTE ov[256], ref[64], dec[128];
            for (int j = 0; j < 64; j++) ref[j] = (BYTE)(0xA0 + j);
            memcpy(ov, ref, 64);
            DWORD elen = 0, dlen = 0;
            CHECK(pEnc(prov, wkey, ov, 64, ov, sizeof(ov), &elen, 100ull, 23u, 0) == 0, "ssl[%d] in-place enc", si);
            CHECK(pDec(prov, wkey, ov, elen, dec, sizeof(dec), &dlen, 100ull, 23u) == 0 && dlen == 64 && memcmp(dec, ref, 64) == 0,
                  "ssl[%d] in-place dec", si);
            memcpy(ov + 4, ref, 64);
            CHECK(pEnc(prov, wkey, ov + 4, 64, ov, sizeof(ov), &elen, 101ull, 23u, 0) == 0, "ssl[%d] partial-overlap enc", si);
            CHECK(pDec(prov, wkey, ov, elen, dec, sizeof(dec), &dlen, 101ull, 23u) == 0 && dlen == 64 && memcmp(dec, ref, 64) == 0,
                  "ssl[%d] partial-overlap dec", si);

            /* Bad GCM tag must fail, leave pb_out untouched, and recover cleanly on the next packet */
            if (si == 0) {
                BYTE plain[48], pkt[128], out[64];
                memset(plain, 0x5A, sizeof(plain));
                memset(out, 0xCC, sizeof(out));
                DWORD elen = 0, dlen = 0;
                CHECK(pEnc(prov, wkey, plain, sizeof(plain), pkt, sizeof(pkt), &elen, 200ull, 23u, 0) == 0, "gcm pre-tamper enc");
                pkt[elen - 1] ^= 0x01;
                LONG bad = pDec(prov, wkey, pkt, elen, out, sizeof(out), &dlen, 200ull, 23u);
                CHECK(bad != 0 && out[0] == 0xCC && out[47] == 0xCC, "gcm tamper rejected without leaking plaintext");
                pkt[elen - 1] ^= 0x01;
                CHECK(pDec(prov, wkey, pkt, elen, out, sizeof(out), &dlen, 200ull, 23u) == 0 &&
                      dlen == sizeof(plain) && memcmp(out, plain, sizeof(plain)) == 0, "gcm recovery after bad tag");
            }

            /* > 16 KiB record (heap fallback) */
            const DWORD big_sz = 24576;
            BYTE *bp = (BYTE *)malloc(big_sz), *bc = (BYTE *)malloc(big_sz + 64), *bo = (BYTE *)malloc(big_sz + 64);
            CHECK(bp && bc && bo, "alloc 24 KiB ssl bufs");
            if (bp && bc && bo) {
                for (DWORD j = 0; j < big_sz; j++) bp[j] = (BYTE)(j * 7 + si);
                DWORD elen = 0, dlen = 0;
                CHECK(pEnc(prov, wkey, bp, big_sz, bc, big_sz + 64, &elen, 300ull, 23u, 0) == 0 &&
                      pDec(prov, wkey, bc, elen, bo, big_sz + 64, &dlen, 300ull, 23u) == 0 &&
                      dlen == big_sz && memcmp(bp, bo, big_sz) == 0, "ssl[%d] 24 KiB roundtrip", si);
            }
            free(bp); free(bc); free(bo);
        }
        /* Deterministic multi-block PRF (tls_prf HMAC reuse) */
        if (mk) {
            BYTE rnd[64], kb1[128], kb2[128], ekm1[96], ekm2[96];
            for (int j = 0; j < 64; j++) rnd[j] = (BYTE)(j ^ 0x55);
            DWORD r1 = 0, r2 = 0;
            CHECK(pEap(prov, mk, rnd, sizeof(rnd), kb1, sizeof(kb1), &r1, 0) == 0 && r1 == 128 &&
                  pEap(prov, mk, rnd, sizeof(rnd), kb2, sizeof(kb2), &r2, 0) == 0 && r2 == 128 &&
                  memcmp(kb1, kb2, 128) == 0, "ssl[%d] EapKeyBlock PRF deterministic", si);
            CHECK(pExp(prov, mk, (char *)"EXPORTER-test-label", rnd, sizeof(rnd), NULL, 0, ekm1, sizeof(ekm1), 0) == 0 &&
                  pExp(prov, mk, (char *)"EXPORTER-test-label", rnd, sizeof(rnd), NULL, 0, ekm2, sizeof(ekm2), 0) == 0 &&
                  memcmp(ekm1, ekm2, sizeof(ekm1)) == 0, "ssl[%d] ExportKeyingMaterial PRF deterministic", si);
        }
        if (rkey) pFree(rkey, 0);
        if (wkey) pFree(wkey, 0);
        if (mk) pFree(mk, 0);
        if (pmk) pFree(pmk, 0);
    }
    pFree(prov, 0);
    FreeLibrary(hnc);
}

/* ---- 2. SIB-PH1-ALC-02: dssenh & slbcsp cached ciphers / contexts / HMAC ---- */
typedef struct { DWORD dwVersion; void *pVerify; void *pRet; DWORD dwProvType; BYTE *pbContextInfo; DWORD cbContextInfo; char *pszProvName; } VTABLE_A_;
typedef BOOL (WINAPI *pfn_CPAcquireContext)(HCRYPTPROV *, const char *, DWORD, const VTABLE_A_ *);
typedef BOOL (WINAPI *pfn_CPReleaseContext)(HCRYPTPROV, DWORD);
typedef BOOL (WINAPI *pfn_CPGenKey)(HCRYPTPROV, ALG_ID, DWORD, HCRYPTKEY *);
typedef BOOL (WINAPI *pfn_CPDestroyKey)(HCRYPTPROV, HCRYPTKEY);
typedef BOOL (WINAPI *pfn_CPSetKeyParam)(HCRYPTPROV, HCRYPTKEY, DWORD, const BYTE *, DWORD);
typedef BOOL (WINAPI *pfn_CPEncrypt)(HCRYPTPROV, HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *, DWORD);
typedef BOOL (WINAPI *pfn_CPDecrypt)(HCRYPTPROV, HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *);
typedef BOOL (WINAPI *pfn_CPCreateHash)(HCRYPTPROV, ALG_ID, HCRYPTKEY, DWORD, HCRYPTHASH *);
typedef BOOL (WINAPI *pfn_CPDestroyHash)(HCRYPTPROV, HCRYPTHASH);
typedef BOOL (WINAPI *pfn_CPHashData)(HCRYPTPROV, HCRYPTHASH, const BYTE *, DWORD, DWORD);
typedef BOOL (WINAPI *pfn_CPGetHashParam)(HCRYPTPROV, HCRYPTHASH, DWORD, BYTE *, DWORD *, DWORD);

static void test_csp_module(const char *dll, DWORD prov_type, ALG_ID alg_blk, ALG_ID alg_rc4)
{
    HMODULE hm = LoadLibraryA(dll);
    CHECK(hm != NULL, "LoadLibrary(%s)", dll);
    if (!hm) return;
    pfn_CPAcquireContext pAcq = (pfn_CPAcquireContext)(void *)GetProcAddress(hm, "CPAcquireContext");
    pfn_CPReleaseContext pRel = (pfn_CPReleaseContext)(void *)GetProcAddress(hm, "CPReleaseContext");
    pfn_CPGenKey pGen = (pfn_CPGenKey)(void *)GetProcAddress(hm, "CPGenKey");
    pfn_CPDestroyKey pDKey = (pfn_CPDestroyKey)(void *)GetProcAddress(hm, "CPDestroyKey");
    pfn_CPSetKeyParam pSetKP = (pfn_CPSetKeyParam)(void *)GetProcAddress(hm, "CPSetKeyParam");
    pfn_CPEncrypt pEnc = (pfn_CPEncrypt)(void *)GetProcAddress(hm, "CPEncrypt");
    pfn_CPDecrypt pDec = (pfn_CPDecrypt)(void *)GetProcAddress(hm, "CPDecrypt");
    pfn_CPCreateHash pCrH = (pfn_CPCreateHash)(void *)GetProcAddress(hm, "CPCreateHash");
    pfn_CPDestroyHash pDH = (pfn_CPDestroyHash)(void *)GetProcAddress(hm, "CPDestroyHash");
    pfn_CPHashData pHD = (pfn_CPHashData)(void *)GetProcAddress(hm, "CPHashData");
    pfn_CPGetHashParam pGHP = (pfn_CPGetHashParam)(void *)GetProcAddress(hm, "CPGetHashParam");
    CHECK(pAcq && pRel && pGen && pDKey && pSetKP && pEnc && pDec && pCrH && pDH && pHD && pGHP, "resolve CP* in %s", dll);
    if (!pAcq || !pRel || !pGen || !pDKey || !pSetKP || !pEnc || !pDec || !pCrH || !pDH || !pHD || !pGHP) { FreeLibrary(hm); return; }

    VTABLE_A_ vt = { 3, NULL, NULL, prov_type, NULL, 0, NULL };
    HCRYPTPROV hp = 0;
    CHECK(pAcq(&hp, NULL, CRYPT_VERIFYCONTEXT, &vt) && hp, "%s CPAcquireContext", dll);
    if (!hp) { FreeLibrary(hm); return; }

    /* Block cipher: repeated Final=TRUE + mode switch CBC->ECB->CBC + >4 KiB heap WipedBuf + streaming */
    HCRYPTKEY hk = 0;
    CHECK(pGen(hp, alg_blk, 0, &hk) && hk, "%s CPGenKey(blk)", dll);
    if (hk) {
        BYTE iv[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
        pSetKP(hp, hk, KP_IV, iv, 0);
        for (int round = 0; round < 32; round++) {
            DWORD mode = (round % 3 == 1) ? CRYPT_MODE_ECB : CRYPT_MODE_CBC;
            CHECK(pSetKP(hp, hk, KP_MODE, (const BYTE *)&mode, 0), "%s set mode[%d]", dll, round);
            BYTE buf[128], orig[64];
            DWORD len = (DWORD)(1 + (round * 13) % 63);
            for (DWORD j = 0; j < len; j++) orig[j] = (BYTE)(round + j * 5);
            memcpy(buf, orig, len);
            DWORD dl = len;
            CHECK(pEnc(hp, hk, 0, TRUE, 0, buf, &dl, sizeof(buf)), "%s enc[%d]", dll, round);
            CHECK(pDec(hp, hk, 0, TRUE, 0, buf, &dl) && dl == len && memcmp(buf, orig, len) == 0,
                  "%s dec[%d] dl=%lu len=%lu", dll, round, (unsigned long)dl, (unsigned long)len);
        }
        /* > 4 KiB buffer (tests heap fallback in WipedBuf/ScWipedBuf) */
        BYTE big[6144], big_orig[5000];
        for (size_t j = 0; j < sizeof(big_orig); j++) big_orig[j] = (BYTE)(j * 17);
        memcpy(big, big_orig, sizeof(big_orig));
        DWORD dl = sizeof(big_orig);
        CHECK(pEnc(hp, hk, 0, TRUE, 0, big, &dl, sizeof(big)) &&
              pDec(hp, hk, 0, TRUE, 0, big, &dl) && dl == sizeof(big_orig) &&
              memcmp(big, big_orig, sizeof(big_orig)) == 0, "%s 5000B roundtrip", dll);

        /* Multi-chunk streaming (Final=FALSE then Final=TRUE) */
        DWORD mode = CRYPT_MODE_CBC;
        pSetKP(hp, hk, KP_MODE, (const BYTE *)&mode, 0);
        BYTE c1[32], c2[48], p1[32], p2[20];
        for (int j = 0; j < 32; j++) p1[j] = (BYTE)(0x10 + j);
        for (int j = 0; j < 20; j++) p2[j] = (BYTE)(0x80 + j);
        memcpy(c1, p1, 32); memcpy(c2, p2, 20);
        DWORD l1 = 32, l2 = 20;
        CHECK(pEnc(hp, hk, 0, FALSE, 0, c1, &l1, sizeof(c1)) && l1 == 32 &&
              pEnc(hp, hk, 0, TRUE, 0, c2, &l2, sizeof(c2)) && l2 >= 20, "%s stream enc", dll);
        CHECK(pDec(hp, hk, 0, FALSE, 0, c1, &l1) && l1 == 32 && memcmp(c1, p1, 32) == 0 &&
              pDec(hp, hk, 0, TRUE, 0, c2, &l2) && l2 == 20 && memcmp(c2, p2, 20) == 0, "%s stream dec", dll);

        /* Repeated HMAC using cached EVP_MAC */
        BYTE mac_ref[64] = {0};
        DWORD mac_ref_len = 0;
        for (int r = 0; r < 16; r++) {
            HCRYPTHASH hh = 0;
            BYTE mac[64] = {0};
            DWORD mlen = sizeof(mac);
            CHECK(pCrH(hp, CALG_HMAC, hk, 0, &hh) && hh, "%s CPCreateHash(HMAC)[%d]", dll, r);
            if (hh) {
                CHECK(pHD(hp, hh, (const BYTE *)"test-hmac-payload", 17, 0), "%s CPHashData[%d]", dll, r);
                CHECK(pGHP(hp, hh, HP_HASHVAL, mac, &mlen, 0) && mlen >= 16, "%s CPGetHashParam[%d]", dll, r);
                if (r == 0) { mac_ref_len = mlen; memcpy(mac_ref, mac, mlen); }
                else CHECK(mlen == mac_ref_len && memcmp(mac, mac_ref, mlen) == 0, "%s HMAC consistent[%d]", dll, r);
                pDH(hp, hh);
            }
        }
        pDKey(hp, hk);
    }

    /* RC4 repeated Final=TRUE + KP_ALGID_ truncation after encrypt (dssenh review catch #3) */
    HCRYPTKEY hrc4 = 0;
    CHECK(pGen(hp, alg_rc4, (strcmp(dll, "dssenh.dll") == 0) ? (256u << 16) : 0u, &hrc4) && hrc4, "%s CPGenKey(RC4)", dll);
    if (hrc4) {
        for (int r = 0; r < 8; r++) {
            BYTE b[40], orig[40];
            for (int j = 0; j < 40; j++) orig[j] = (BYTE)(r * 7 + j);
            memcpy(b, orig, 40);
            DWORD dl = 40;
            CHECK(pEnc(hp, hrc4, 0, TRUE, 0, b, &dl, sizeof(b)) && dl == 40 &&
                  pDec(hp, hrc4, 0, TRUE, 0, b, &dl) && dl == 40 &&
                  memcmp(b, orig, 40) == 0, "%s RC4[%d]", dll, r);
        }
        if (strcmp(dll, "dssenh.dll") == 0) {
            /* KP_ALGID_ truncates 256-bit RC4 key to 128-bit default; cached enc_cipher/dec_cipher must be invalidated */
            ALG_ID new_alg = CALG_RC4;
            CHECK(pSetKP(hp, hrc4, KP_ALGID, (const BYTE *)&new_alg, 0), "dssenh KP_ALGID after RC4 encrypt");
            BYTE b[40], orig[40];
            for (int j = 0; j < 40; j++) orig[j] = (BYTE)(0x55 ^ j);
            memcpy(b, orig, 40);
            DWORD dl = 40;
            CHECK(pEnc(hp, hrc4, 0, TRUE, 0, b, &dl, sizeof(b)) && dl == 40 &&
                  pDec(hp, hrc4, 0, TRUE, 0, b, &dl) && dl == 40 &&
                  memcmp(b, orig, 40) == 0, "dssenh RC4 roundtrip after KP_ALGID truncation");
        }
        pDKey(hp, hrc4);
    }
    pRel(hp, 0);
    FreeLibrary(hm);
}

/* ---- 3. SIB-PH1-ALC-05: dnsapi pooled async DnsQueryEx ---- */
typedef struct {
    ULONG Version;
    LONG QueryStatus;
    ULONG64 QueryOptions;
    void *pQueryRecords;
    void *pReserved;
} DNS_QUERY_RESULT_;

typedef void (WINAPI *DNS_COMPLETION_CB_)(void *, DNS_QUERY_RESULT_ *);

typedef struct {
    ULONG Version;
    const WCHAR *QueryName;
    WORD QueryType;
    ULONG64 QueryOptions;
    void *pDnsServerList;
    ULONG InterfaceIndex;
    DNS_COMPLETION_CB_ pQueryCompletionCallback;
    void *pQueryContext;
} DNS_QUERY_REQUEST_;

typedef struct { char Reserved[32]; } DNS_QUERY_CANCEL_;

typedef LONG (WINAPI *pfn_DnsQueryEx)(DNS_QUERY_REQUEST_ *, DNS_QUERY_RESULT_ *, DNS_QUERY_CANCEL_ *);
typedef LONG (WINAPI *pfn_DnsCancelQuery)(DNS_QUERY_CANCEL_ *);
typedef void (WINAPI *pfn_DnsFree)(void *, int);

static volatile LONG g_dns_done = 0;
static HANDLE g_dns_ev = NULL;
static pfn_DnsFree g_dns_free = NULL;

static void WINAPI dns_cb(void *ctx, DNS_QUERY_RESULT_ *res)
{
    int total = (int)(INT_PTR)ctx;
    if (res && res->pQueryRecords && g_dns_free) {
        g_dns_free(res->pQueryRecords, 1 /* DnsFreeRecordList */);
        res->pQueryRecords = NULL;
    }
    if (InterlockedIncrement(&g_dns_done) == total && g_dns_ev)
        SetEvent(g_dns_ev);
}

static void test_alc05_dnsapi(void)
{
    HMODULE hdns = LoadLibraryA("dnsapi.dll");
    CHECK(hdns != NULL, "LoadLibrary(dnsapi.dll)");
    if (!hdns) return;
    pfn_DnsQueryEx pQEx = (pfn_DnsQueryEx)(void *)GetProcAddress(hdns, "DnsQueryEx");
    pfn_DnsCancelQuery pCancel = (pfn_DnsCancelQuery)(void *)GetProcAddress(hdns, "DnsCancelQuery");
    g_dns_free = (pfn_DnsFree)(void *)GetProcAddress(hdns, "DnsFree");
    CHECK(pQEx && pCancel && g_dns_free, "resolve dnsapi exports");
    if (!pQEx || !pCancel || !g_dns_free) { FreeLibrary(hdns); return; }

    enum { NQ = 16 };
    DNS_QUERY_RESULT_ res[NQ];
    DNS_QUERY_CANCEL_ can[NQ];
    memset(res, 0, sizeof(res));
    memset(can, 0, sizeof(can));
    g_dns_done = 0;
    g_dns_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    SetLastError(0x12345u);
    int pending = 0;
    for (int i = 0; i < NQ; i++) {
        res[i].Version = 1;
        DNS_QUERY_REQUEST_ rq;
        memset(&rq, 0, sizeof(rq));
        rq.Version = 1;
        rq.QueryName = L"localhost";
        rq.QueryType = 1; /* DNS_TYPE_A */
        rq.QueryOptions = 0x10 /* DNS_QUERY_NO_WIRE_QUERY */;
        rq.pQueryCompletionCallback = dns_cb;
        rq.pQueryContext = (void *)(INT_PTR)NQ;
        LONG st = pQEx(&rq, &res[i], &can[i]);
        CHECK(st == 9506 /* DNS_REQUEST_PENDING */, "DnsQueryEx[%d] st=%ld", i, (long)st);
        if (st == 9506) pending++;
    }
    CHECK(GetLastError() == 0x12345u, "DnsQueryEx spawn preserved caller LastError=0x%lx", (unsigned long)GetLastError());
    CHECK(pending == NQ && WaitForSingleObject(g_dns_ev, 5000) == WAIT_OBJECT_0,
          "all %d async DnsQueryEx completed (done=%ld)", NQ, (long)g_dns_done);
    CloseHandle(g_dns_ev);
    g_dns_ev = NULL;
    FreeLibrary(hdns);
}

/* ---- 4. SIB-PH1-ALC-07: file_lock pooled/multiplexed contended async LockFileEx ---- */
static void test_alc07_file_lock(void)
{
    char tmpdir[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathA(sizeof(tmpdir), tmpdir) > 0, "GetTempPathA");
    CHECK(GetTempFileNameA(tmpdir, "flk", 0, path) != 0, "GetTempFileNameA");
    HANDLE h1 = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
    HANDLE h2 = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE, "open overlapped lock handles");
    if (h1 == INVALID_HANDLE_VALUE || h2 == INVALID_HANDLE_VALUE) {
        if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
        DeleteFileA(path);
        return;
    }

    /* Hold exclusive lock on h1[0..64) */
    OVERLAPPED ov1;
    memset(&ov1, 0, sizeof(ov1));
    ov1.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 64, 0, &ov1), "h1 lock");

    /* Queue 16 contended async shared LockFileEx calls on h2 (multiplexed off-thread on async_waiters) */
    enum { NW = 16 };
    OVERLAPPED ovs[NW];
    for (int i = 0; i < NW; i++) {
        memset(&ovs[i], 0, sizeof(ovs[i]));
        ovs[i].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        BOOL r = LockFileEx(h2, 0 /* shared blocking */, 0, 64, 0, &ovs[i]);
        CHECK(!r && GetLastError() == ERROR_IO_PENDING, "contended async LockFileEx[%d] pending (r=%d gle=%lu)",
              i, r, (unsigned long)GetLastError());
    }

    /* Cancel the first 8 waiters via CancelIoEx */
    for (int i = 0; i < NW / 2; i++) {
        CHECK(CancelIoEx(h2, &ovs[i]), "CancelIoEx[%d]", i);
        DWORD tr = 0;
        BOOL gr = GetOverlappedResult(h2, &ovs[i], &tr, TRUE);
        CHECK(!gr && GetLastError() == ERROR_OPERATION_ABORTED,
              "cancelled waiter[%d] aborted (gr=%d gle=%lu)", i, gr, (unsigned long)GetLastError());
    }

    /* Unlock h1 -> remaining 8 shared waiters must all acquire and complete */
    OVERLAPPED uov;
    memset(&uov, 0, sizeof(uov));
    CHECK(UnlockFileEx(h1, 0, 64, 0, &uov), "h1 unlock");
    for (int i = NW / 2; i < NW; i++) {
        DWORD w = WaitForSingleObject(ovs[i].hEvent, 5000);
        DWORD tr = 0;
        CHECK(w == WAIT_OBJECT_0 && GetOverlappedResult(h2, &ovs[i], &tr, FALSE),
              "remaining waiter[%d] acquired (w=%lu gle=%lu)", i, (unsigned long)w, (unsigned long)GetLastError());
        CHECK(UnlockFileEx(h2, 0, 64, 0, &uov), "h2 unlock[%d]", i);
    }

    /* Repeated contended exclusive lock/unlock bursts (worker reuse) */
    for (int round = 0; round < 24; round++) {
        ResetEvent(ov1.hEvent);
        ResetEvent(ovs[0].hEvent);
        CHECK(LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 32, 0, &ov1), "burst h1 lock[%d]", round);
        BOOL r = LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK, 0, 32, 0, &ovs[0]);
        CHECK(!r && GetLastError() == ERROR_IO_PENDING, "burst h2 pending[%d]", round);
        CHECK(UnlockFileEx(h1, 0, 32, 0, &uov), "burst h1 unlock[%d]", round);
        DWORD tr = 0;
        CHECK(WaitForSingleObject(ovs[0].hEvent, 5000) == WAIT_OBJECT_0 &&
              GetOverlappedResult(h2, &ovs[0], &tr, FALSE), "burst h2 acquired[%d]", round);
        CHECK(UnlockFileEx(h2, 0, 32, 0, &uov), "burst h2 unlock[%d]", round);
    }

    for (int i = 0; i < NW; i++) CloseHandle(ovs[i].hEvent);
    CloseHandle(ov1.hEvent);
    CloseHandle(h2);
    CloseHandle(h1);
    DeleteFileA(path);
}

/* ---- 5. SIB-PH1-ALC-12: non-faulting VM-table probe (no full-buffer page-fault storm) ---- */
typedef struct {
    WORD wFormatTag, nChannels;
    DWORD nSamplesPerSec, nAvgBytesPerSec;
    WORD nBlockAlign, wBitsPerSample, cbSize;
} WFX_;
typedef struct {
    DWORD cbStruct, fdwStatus;
    DWORD_PTR dwUser;
    BYTE *pbSrc;
    DWORD cbSrcLength, cbSrcLengthUsed;
    DWORD_PTR dwSrcUser;
    BYTE *pbDst;
    DWORD cbDstLength, cbDstLengthUsed;
    DWORD_PTR dwDstUser;
    DWORD dwReservedDriver[sizeof(void *) == 8 ? 15 : 10];
} ACMHDR_;

typedef UINT (WINAPI *pfn_acmStreamOpen)(HANDLE *, HANDLE, WFX_ *, WFX_ *, void *, DWORD_PTR, DWORD_PTR, DWORD);
typedef UINT (WINAPI *pfn_acmStreamPrepareHeader)(HANDLE, ACMHDR_ *, DWORD);
typedef UINT (WINAPI *pfn_acmStreamConvert)(HANDLE, ACMHDR_ *, DWORD);
typedef UINT (WINAPI *pfn_acmStreamUnprepareHeader)(HANDLE, ACMHDR_ *, DWORD);
typedef UINT (WINAPI *pfn_acmStreamClose)(HANDLE, DWORD);

static int page_is_valid(void *addr)
{
    PSAPI_WORKING_SET_EX_INFORMATION info;
    memset(&info, 0, sizeof(info));
    info.VirtualAddress = addr;
    if (!QueryWorkingSetEx(GetCurrentProcess(), &info, sizeof(info))) return -1;
    return info.VirtualAttributes.Valid ? 1 : 0;
}

static void test_alc12_vm_probe(void)
{
    HMODULE hacm = LoadLibraryA("msacm32.dll");
    CHECK(hacm != NULL, "LoadLibrary(msacm32.dll)");
    if (hacm) {
        pfn_acmStreamOpen pOpen = (pfn_acmStreamOpen)(void *)GetProcAddress(hacm, "acmStreamOpen");
        pfn_acmStreamPrepareHeader pPrep = (pfn_acmStreamPrepareHeader)(void *)GetProcAddress(hacm, "acmStreamPrepareHeader");
        pfn_acmStreamConvert pConv = (pfn_acmStreamConvert)(void *)GetProcAddress(hacm, "acmStreamConvert");
        pfn_acmStreamUnprepareHeader pUnp = (pfn_acmStreamUnprepareHeader)(void *)GetProcAddress(hacm, "acmStreamUnprepareHeader");
        pfn_acmStreamClose pClose = (pfn_acmStreamClose)(void *)GetProcAddress(hacm, "acmStreamClose");
        CHECK(pOpen && pPrep && pConv && pUnp && pClose, "resolve msacm32");
        if (pOpen && pPrep && pConv && pUnp && pClose) {
            WFX_ wf = { 1, 1, 44100, 88200, 2, 16, 0 };
            HANDLE has = NULL;
            CHECK(pOpen(&has, NULL, &wf, &wf, NULL, 0, 0, 0) == 0 && has, "acmStreamOpen PCM");
            if (has) {
                const SIZE_T big_sz = 4u << 20;
                BYTE *src = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                BYTE *dst = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(src && dst, "VirtualAlloc ACM buffers");
                if (src && dst) {
                    for (int i = 0; i < 256; i++) src[i] = (BYTE)(i ^ 0x3C);
                    void *tail_page = dst + (3u << 20);
                    CHECK(page_is_valid(tail_page) == 0, "tail page initially unfaulted");
                    ACMHDR_ h;
                    memset(&h, 0, sizeof(h));
                    h.cbStruct = sizeof(h);
                    h.pbSrc = src;
                    h.cbSrcLength = 256;
                    h.pbDst = dst;
                    h.cbDstLength = (DWORD)big_sz;
                    CHECK(pPrep(has, &h, 0) == 0, "acmStreamPrepareHeader 4 MiB dst");
                    CHECK(pConv(has, &h, 0) == 0 && h.cbDstLengthUsed == 256 && memcmp(dst, src, 256) == 0,
                          "acmStreamConvert 256B into 4 MiB dst");
                    CHECK(page_is_valid(tail_page) == 0, "acmStreamConvert did NOT fault untouched tail page of 4 MiB dst!");

                    /* PAGE_READONLY src must succeed, PAGE_READONLY dst must fail with MMSYSERR_INVALPARAM */
                    DWORD oldp = 0;
                    CHECK(VirtualProtect(src, 4096, PAGE_READONLY, &oldp), "VirtualProtect src RO");
                    CHECK(pConv(has, &h, 0) == 0 && h.cbDstLengthUsed == 256, "acmStreamConvert RO pbSrc succeeds");
                    CHECK(VirtualProtect(src, 4096, PAGE_READWRITE, &oldp), "restore src RW");

                    CHECK(VirtualProtect(dst, 4096, PAGE_READONLY, &oldp), "VirtualProtect dst RO");
                    CHECK(pConv(has, &h, 0) == 11 /* MMSYSERR_INVALPARAM */, "acmStreamConvert RO pbDst rejected");
                    CHECK(VirtualProtect(dst, 4096, PAGE_READWRITE, &oldp), "restore dst RW");

                    /* PAGE_GUARD dst must fail and consume the guard once; also preserve caller LastError on failed probe */
                    CHECK(VirtualProtect(dst, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect dst GUARD");
                    SetLastError(0xBEEFu);
                    CHECK(pConv(has, &h, 0) == 11 /* MMSYSERR_INVALPARAM */, "acmStreamConvert GUARD pbDst rejected");
                    CHECK(GetLastError() == 0xBEEFu, "acmStreamConvert probe preserved LastError=0x%lx", (unsigned long)GetLastError());
                    CHECK(pConv(has, &h, 0) == 0 && h.cbDstLengthUsed == 256, "acmStreamConvert succeeds after guard consumed");

                    /* Top-of-address-space wraparound pointer (void*)-1 must be rejected without clobbering LastError */
                    BYTE *saved_src = h.pbSrc;
                    DWORD saved_slen = h.cbSrcLength;
                    h.pbSrc = (BYTE *)(uintptr_t)-1;
                    h.cbSrcLength = 1;
                    SetLastError(0xCAFEu);
                    CHECK(pConv(has, &h, 0) == 11 /* MMSYSERR_INVALPARAM */, "acmStreamConvert (void*)-1 rejected");
                    CHECK(GetLastError() == 0xCAFEu, "acmStreamConvert (void*)-1 preserved LastError=0x%lx", (unsigned long)GetLastError());
                    h.pbSrc = saved_src;
                    h.cbSrcLength = saved_slen;

                    pUnp(has, &h, 0);
                }
                if (src) VirtualFree(src, 0, MEM_RELEASE);
                if (dst) VirtualFree(dst, 0, MEM_RELEASE);
                pClose(has, 0);
            }
        }
        FreeLibrary(hacm);
    }

    /* HTTP.sys: HttpReceiveHttpRequest with PAGE_NOACCESS buffer returns ERROR_NOACCESS without crashing,
     * and large committed RW buffer does not fault untouched tail pages when failing on closed/empty queue. */
    HMODULE hhttp = LoadLibraryA("httpapi.dll");
    if (hhttp) {
        typedef ULONG (WINAPI *pfn_HttpInit)(DWORD, ULONG, void *);
        typedef ULONG (WINAPI *pfn_HttpTerm)(ULONG, void *);
        typedef ULONG (WINAPI *pfn_HttpCreateQ)(HANDLE *);
        typedef ULONG (WINAPI *pfn_HttpRecvReq)(HANDLE, ULONGLONG, ULONG, void *, ULONG, ULONG *, OVERLAPPED *);
        typedef ULONG (WINAPI *pfn_HttpShutdownQ)(HANDLE);
        pfn_HttpInit pInit = (pfn_HttpInit)(void *)GetProcAddress(hhttp, "HttpInitialize");
        pfn_HttpTerm pTerm = (pfn_HttpTerm)(void *)GetProcAddress(hhttp, "HttpTerminate");
        pfn_HttpCreateQ pCrQ = (pfn_HttpCreateQ)(void *)GetProcAddress(hhttp, "HttpCreateHttpHandle");
        pfn_HttpRecvReq pRecv = (pfn_HttpRecvReq)(void *)GetProcAddress(hhttp, "HttpReceiveHttpRequest");
        pfn_HttpShutdownQ pShut = (pfn_HttpShutdownQ)(void *)GetProcAddress(hhttp, "HttpShutdownRequestQueue");
        if (pInit && pTerm && pCrQ && pRecv && pShut) {
            if (pInit(0x00000001u /* HTTPAPI_VERSION_1 */, 1 /* HTTP_INITIALIZE_SERVER */, NULL) == 0) {
                HANDLE hq = NULL;
                if (pCrQ(&hq) == 0 && hq) {
                    BYTE *noacc = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
                    BYTE *big = (BYTE *)VirtualAlloc(NULL, 4u << 20, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                    if (noacc && big) {
                        ULONG got = 0;
                        SetLastError(0xABCDu);
                        CHECK(pRecv(hq, 0, 0, noacc, 8192, &got, NULL) == ERROR_NOACCESS, "HttpReceiveHttpRequest NOACCESS -> 998");
                        CHECK(GetLastError() == 0xABCDu, "HttpReceiveHttpRequest NOACCESS preserved LastError=0x%lx", (unsigned long)GetLastError());
                        SetLastError(0xDCBAu);
                        CHECK(pRecv(hq, 0, 0, (void *)(uintptr_t)-4096, 4096, &got, NULL) == ERROR_NOACCESS,
                              "HttpReceiveHttpRequest (void*)-4096 wraparound -> 998");
                        CHECK(GetLastError() == 0xDCBAu, "HttpReceiveHttpRequest wraparound preserved LastError=0x%lx", (unsigned long)GetLastError());
                        OVERLAPPED ov;
                        memset(&ov, 0, sizeof(ov));
                        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
                        ULONG rc = pRecv(hq, 0, 0, big, 4u << 20, NULL, &ov);
                        CHECK(rc == ERROR_IO_PENDING, "HttpReceiveHttpRequest 4 MiB async -> PENDING (rc=%lu)", (unsigned long)rc);
                        CHECK(page_is_valid(big + (3u << 20)) == 0, "HttpReceiveHttpRequest did NOT fault 4 MiB tail page");
                        pShut(hq);
                        WaitForSingleObject(ov.hEvent, 2000);
                        CloseHandle(ov.hEvent);
                    }
                    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
                    if (big) VirtualFree(big, 0, MEM_RELEASE);
                    CloseHandle(hq);
                }
                pTerm(1, NULL);
            }
        }
        FreeLibrary(hhttp);
    }
}

/* ---- 6. SIB-PH1-ALC-14: dshow_render VideoRenderer FrameBuf pooling ---- */
static const GUID CLSID_VideoRenderer_ = { 0x70e102b0, 0x5556, 0x11ce, { 0x97,0xc0,0x00,0xaa,0x00,0x55,0x59,0x5a } };
static const GUID IID_IBaseFilter_     = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID IID_IBasicVideo_     = { 0x56a868b5, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID IID_IMemInputPin_    = { 0x56a8689d, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID IID_IPin_            = { 0x56a86891, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID IID_IMediaSample_    = { 0x56a8689a, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID MEDIATYPE_Video_     = { 0x73646976, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID MEDIASUBTYPE_RGB32_  = { 0xe436eb7e, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID MEDIASUBTYPE_RGB24_  = { 0xe436eb7d, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID FORMAT_VideoInfo_    = { 0x05589f80, 0xc356, 0x11ce, { 0xbf,0x01,0x00,0xaa,0x00,0x55,0x59,0x5a } };

typedef struct {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} AM_MEDIA_TYPE_;

typedef struct {
    RECT rcSource, rcTarget;
    DWORD dwBitRate, dwBitErrorRate;
    LONGLONG AvgTimePerFrame;
    BITMAPINFOHEADER bmiHeader;
} VIDEOINFOHEADER_;

/* Minimal IPin mock (out pin) & IMediaSample mock for VideoRenderer::Receive */
typedef struct { const void *lpVtbl; LONG refs; } MockPin;
static HRESULT WINAPI mp_qi(MockPin *s, REFIID r, void **o) {
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IPin_)) { *o = s; s->refs++; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mp_add(MockPin *s) { return (ULONG)++s->refs; }
static ULONG WINAPI mp_rel(MockPin *s) { return (ULONG)--s->refs; }
static HRESULT WINAPI mp_notimpl(MockPin *s, ...) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mp_querydir(MockPin *s, int *d) { (void)s; *d = 1 /* PINDIR_OUTPUT */; return S_OK; }
static const void *const g_mp_vtbl[18] = {
    mp_qi, mp_add, mp_rel, mp_notimpl, mp_notimpl, mp_notimpl, mp_notimpl, mp_notimpl,
    mp_notimpl, mp_notimpl, mp_querydir, mp_notimpl, mp_notimpl, mp_notimpl, mp_notimpl, mp_notimpl, mp_notimpl, mp_notimpl
};

typedef struct { const void *lpVtbl; LONG refs; BYTE *buf; LONG sz; LONG actual; } MockSample;
static HRESULT WINAPI ms_qi(MockSample *s, REFIID r, void **o) {
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IMediaSample_)) { *o = s; s->refs++; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ms_add(MockSample *s) { return (ULONG)++s->refs; }
static ULONG WINAPI ms_rel(MockSample *s) { return (ULONG)--s->refs; }
static HRESULT WINAPI ms_getptr(MockSample *s, BYTE **p) { *p = s->buf; return S_OK; }
static LONG WINAPI ms_getsz(MockSample *s) { return s->sz; }
static HRESULT WINAPI ms_gettime(MockSample *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return (HRESULT)0x80040249L /* VFW_E_SAMPLE_TIME_NOT_SET */; }
static HRESULT WINAPI ms_settime(MockSample *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI ms_sfalse(MockSample *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI ms_ok(MockSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static HRESULT WINAPI ms_getmt(MockSample *s, void **p) { (void)s; *p = NULL; return S_FALSE; }
static HRESULT WINAPI ms_setmt(MockSample *s, void *p) { (void)s; (void)p; return S_OK; }
static LONG WINAPI ms_getact(MockSample *s) { return s->actual; }
static HRESULT WINAPI ms_setact(MockSample *s, LONG n) { s->actual = n; return S_OK; }
static HRESULT WINAPI ms_getm(MockSample *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI ms_setm(MockSample *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return S_OK; }
static const void *const g_ms_vtbl[19] = {
    ms_qi, ms_add, ms_rel, ms_getptr, ms_getsz, ms_gettime, ms_settime,
    ms_sfalse, ms_ok, ms_sfalse, ms_ok, ms_getact, ms_setact,
    ms_getmt, ms_setmt, ms_sfalse, ms_ok, ms_getm, ms_setm
};

static void test_alc14_dshow_pool(void)
{
    HMODULE hole = LoadLibraryA("ole32.dll");
    if (!hole) return;
    typedef HRESULT (WINAPI *pfn_CoInit)(void *, DWORD);
    typedef void (WINAPI *pfn_CoUninit)(void);
    typedef HRESULT (WINAPI *pfn_CoCreate)(REFCLSID, IUnknown *, DWORD, REFIID, void **);
    pfn_CoInit pCoInit = (pfn_CoInit)(void *)GetProcAddress(hole, "CoInitializeEx");
    pfn_CoUninit pCoUninit = (pfn_CoUninit)(void *)GetProcAddress(hole, "CoUninitialize");
    pfn_CoCreate pCoCreate = (pfn_CoCreate)(void *)GetProcAddress(hole, "CoCreateInstance");
    if (!pCoInit || !pCoUninit || !pCoCreate) { FreeLibrary(hole); return; }
    pCoInit(NULL, 0 /* COINIT_MULTITHREADED */);

    void *flt = NULL;
    HRESULT hr = pCoCreate(&CLSID_VideoRenderer_, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_, &flt);
    CHECK(hr == S_OK && flt, "CoCreateInstance(CLSID_VideoRenderer) hr=0x%lx", (unsigned long)hr);
    if (flt) {
        typedef HRESULT (WINAPI *qi_t)(void *, REFIID, void **);
        typedef ULONG (WINAPI *rel_t)(void *);
        typedef HRESULT (WINAPI *findpin_t)(void *, const WCHAR *, void **);
        typedef HRESULT (WINAPI *run_t)(void *, LONGLONG);
        typedef HRESULT (WINAPI *stop_t)(void *);
        typedef HRESULT (WINAPI *recvconn_t)(void *, void *, const AM_MEDIA_TYPE_ *);
        typedef HRESULT (WINAPI *disconn_t)(void *);
        typedef HRESULT (WINAPI *receive_t)(void *, void *);
        typedef HRESULT (WINAPI *getimg_t)(void *, LONG *, LONG *);
        void **fvt = *(void ***)flt;
        void *pin = NULL, *mempin = NULL, *bv = NULL;
        CHECK(((findpin_t)fvt[11])(flt, L"In", &pin) == S_OK && pin, "IBaseFilter::FindPin(In)");
        if (pin) {
            void **pvt = *(void ***)pin;
            ((qi_t)pvt[0])(pin, &IID_IMemInputPin_, &mempin);
            ((qi_t)fvt[0])(flt, &IID_IBasicVideo_, &bv);
            CHECK(mempin && bv, "QI IMemInputPin & IBasicVideo");
            if (mempin && bv) {
                MockPin mpin = { g_mp_vtbl, 1 };
                /* Test 3 formats: top-down 32bpp (direct fast path), bottom-up 32bpp, bottom-up 24bpp */
                const int modes[3][2] = { { 32, -32 }, { 32, 32 }, { 24, 32 } };
                for (int m = 0; m < 3; m++) {
                    int bpp = modes[m][0], bh = modes[m][1];
                    int w = 64, h = 32;
                    int stride = ((w * (bpp / 8)) + 3) & ~3;
                    int total = stride * h;
                    VIDEOINFOHEADER_ vih;
                    memset(&vih, 0, sizeof(vih));
                    vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                    vih.bmiHeader.biWidth = w;
                    vih.bmiHeader.biHeight = bh;
                    vih.bmiHeader.biPlanes = 1;
                    vih.bmiHeader.biBitCount = (WORD)bpp;
                    vih.bmiHeader.biSizeImage = (DWORD)total;
                    AM_MEDIA_TYPE_ mt;
                    memset(&mt, 0, sizeof(mt));
                    mt.majortype = MEDIATYPE_Video_;
                    mt.subtype = (bpp == 32) ? MEDIASUBTYPE_RGB32_ : MEDIASUBTYPE_RGB24_;
                    mt.bFixedSizeSamples = TRUE;
                    mt.lSampleSize = (ULONG)total;
                    mt.formattype = FORMAT_VideoInfo_;
                    mt.cbFormat = sizeof(vih);
                    mt.pbFormat = (BYTE *)&vih;

                    hr = ((recvconn_t)pvt[4])(pin, &mpin, &mt);
                    CHECK(hr == S_OK, "ReceiveConnection mode=%d hr=0x%lx", m, (unsigned long)hr);
                    if (hr == S_OK) {
                        ((run_t)fvt[6])(flt, 0);
                        BYTE *fbuf = (BYTE *)malloc((size_t)total);
                        MockSample samp = { g_ms_vtbl, 1, fbuf, total, total };
                        void **mvt = *(void ***)mempin;
                        void **bvt = *(void ***)bv;
                        /* Deliver 16 frames to exercise FrameBuf pool cycling */
                        for (int f = 0; f < 16; f++) {
                            memset(fbuf, (BYTE)(0x20 + f * 7 + m), (size_t)total);
                            hr = ((receive_t)mvt[6])(mempin, &samp);
                            CHECK(hr == S_OK, "Receive mode=%d frame=%d hr=0x%lx", m, f, (unsigned long)hr);
                        }
                        ((stop_t)fvt[5])(flt); /* Pause(): Win11 GetCurrentImage requires State_Paused */
                        LONG bsz = 0;
                        hr = ((getimg_t)bvt[36])(bv, &bsz, NULL);
                        CHECK(hr == S_OK && bsz >= (LONG)(sizeof(BITMAPINFOHEADER) + total),
                              "GetCurrentImage size mode=%d hr=0x%lx bsz=%ld", m, (unsigned long)hr, (long)bsz);
                        if (hr == S_OK && bsz > (LONG)sizeof(BITMAPINFOHEADER)) {
                            BYTE *dib = (BYTE *)malloc((size_t)bsz);
                            LONG out_sz = bsz;
                            hr = ((getimg_t)bvt[36])(bv, &out_sz, (LONG *)dib);
                            BYTE expected = (BYTE)(0x20 + 15 * 7 + m);
                            BYTE *px = dib + sizeof(BITMAPINFOHEADER);
                            CHECK(hr == S_OK && px[0] == expected && px[1] == expected && px[2] == expected,
                                  "GetCurrentImage pixel mode=%d hr=0x%lx got=%02x want=%02x", m, (unsigned long)hr, px[0], expected);
                            free(dib);
                        }
                        free(fbuf);
                        ((stop_t)fvt[4])(flt);
                        ((disconn_t)pvt[5])(pin);
                    }
                }
            }
            if (mempin) ((rel_t)(*(void ***)mempin)[2])(mempin);
            if (bv) ((rel_t)(*(void ***)bv)[2])(bv);
            ((rel_t)pvt[2])(pin);
        }
        ((rel_t)fvt[2])(flt);
    }
    pCoUninit();
    FreeLibrary(hole);
}

int main(void)
{
    test_alc01_ssl();
    test_csp_module("dssenh.dll", PROV_DSS_DH, CALG_3DES, CALG_RC4);
    test_csp_module("slbcsp.dll", PROV_RSA_FULL, CALG_AES_128, CALG_RC4);
    test_alc05_dnsapi();
    test_alc07_file_lock();
    test_alc12_vm_probe();
    test_alc14_dshow_pool();
    if (g_fails) {
        printf("TEST_SIB_PH1_ALC1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_PH1_ALC1_1440 OK\n");
    return 0;
}
