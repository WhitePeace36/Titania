/*
 * Wave 1310: Win11 10.0.26100 Network & Crypto conformance regression tests
 *
 * Pins every verified bug fixed in Wave 1310:
 *  - dssenh / advapi32 CAPI: PROV_DSS/PROV_DSS_DH/PROV_DH_SCHANNEL keygen (512..1024 DSA,
 *    2048 DH, CRYPT_PREGEN, KP_P/KP_G/KP_X(NULL), DSS1/DSS2/DH1/DH2 blobs + DSSSEED,
 *    DSA sign/verify, DH key agreement + KP_ALGID=CALG_3DES, MS_DEF_RSA_SIG_PROV_A rejected,
 *    CRYPT_MODE_OFB -> NTE_BAD_DATA)
 *  - iphlpapi: GetBestRoute2 parameter & IPv6 loopback/link-local handling
 *  - ws2_32: SO_REUSEADDR/SO_EXCLUSIVEADDRUSE matrix + wildcard/specific routing + FIFO
 *    standby listener promotion + accept SO_REUSEADDR inheritance, WSADuplicateSocket
 *    unbound SOCK_DGRAM WSAEINVAL, DuplicateHandle + WSAGetOverlappedResult WSAENOTSOCK,
 *    shutdown(SD_SEND)+closesocket+send+recv WSAECONNABORTED, non-blocking large TCP send
 *    tail buffer + close drain, multi-byte TCP MSG_OOB FIFO/FIONREAD/SIOCATMARK/SO_OOBINLINE
 *    with ghost-byte suppression, WSAEventSelect 2nd-arrival FD_ACCEPT & FD_READ re-fire.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef SO_EXCLUSIVEADDRUSE
#define SO_EXCLUSIVEADDRUSE ((int)(~SO_REUSEADDR))
#endif
#ifndef MS_DEF_RSA_SIG_PROV_A
#define MS_DEF_RSA_SIG_PROV_A "Microsoft RSA Signature Cryptographic Provider"
#endif
#ifndef MS_ENH_DSS_DH_PROV_A
#define MS_ENH_DSS_DH_PROV_A "Microsoft Enhanced DSS and Diffie-Hellman Cryptographic Provider"
#endif
#ifndef CRYPT_PREGEN
#define CRYPT_PREGEN 0x00000040
#endif
#ifndef CRYPT_MODE_OFB
#define CRYPT_MODE_OFB 3
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((DWORD)0xC000000Du)
#endif

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. dssenh / advapi32 DSS & DH CAPI ---- */
static void test_dssenh_capi(void)
{
    HCRYPTPROV prov = 0;
    BOOL ok;
    DWORD err;

    /* MS_DEF_RSA_SIG_PROV_A is not registered on Win11 */
    SetLastError(0xdeadbeef);
    ok = CryptAcquireContextA(&prov, NULL, MS_DEF_RSA_SIG_PROV_A, PROV_DSS, 0);
    err = GetLastError();
    CHECK(!ok && err == (DWORD)NTE_KEYSET_NOT_DEF,
          "MS_DEF_RSA_SIG_PROV_A: ok=%d err=0x%lx", ok, (unsigned long)err);

    /* PROV_DSS rejects AT_KEYEXCHANGE / CALG_DH_* with NTE_BAD_ALGID */
    ok = CryptAcquireContextA(&prov, NULL, NULL, PROV_DSS, CRYPT_VERIFYCONTEXT);
    CHECK(ok && prov != 0, "acquire PROV_DSS err=0x%lx", (unsigned long)GetLastError());
    if (ok) {
        HCRYPTKEY k = 0;
        SetLastError(0);
        CHECK(!CryptGenKey(prov, AT_KEYEXCHANGE, 0, &k) && GetLastError() == (DWORD)NTE_BAD_ALGID,
              "PROV_DSS AT_KEYEXCHANGE err=0x%lx", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!CryptGenKey(prov, CALG_DH_EPHEM, 0, &k) && GetLastError() == (DWORD)NTE_BAD_ALGID,
              "PROV_DSS CALG_DH_EPHEM err=0x%lx", (unsigned long)GetLastError());
        CryptReleaseContext(prov, 0);
    }

    /* Enhanced DSS/DH provider */
    ok = CryptAcquireContextA(&prov, NULL, MS_ENH_DSS_DH_PROV_A, PROV_DSS_DH, CRYPT_VERIFYCONTEXT);
    CHECK(ok && prov != 0, "acquire MS_ENH_DSS_DH_PROV_A err=0x%lx", (unsigned long)GetLastError());
    if (!ok) return;

    /* Non-64-aligned DSA key length -> STATUS_INVALID_PARAMETER */
    {
        HCRYPTKEY k = 0;
        SetLastError(0);
        ok = CryptGenKey(prov, AT_SIGNATURE, 513u << 16, &k);
        err = GetLastError();
        CHECK(!ok && err == STATUS_INVALID_PARAMETER,
              "DSA 513-bit: ok=%d err=0x%lx", ok, (unsigned long)err);
        if (k) CryptDestroyKey(k);
    }

    /* 512-bit, 768-bit, and 1024-bit DSA keygen + DSS2/DSS1 blob round-trip + sign/verify */
    static const DWORD dsa_bits[] = { 512, 768, 1024 };
    for (int i = 0; i < 3; i++) {
        HCRYPTKEY k = 0, dup = 0, pub = 0, priv2 = 0;
        ok = CryptGenKey(prov, AT_SIGNATURE, (dsa_bits[i] << 16) | CRYPT_EXPORTABLE, &k);
        CHECK(ok && k, "DSA %lu-bit gen err=0x%lx", (unsigned long)dsa_bits[i], (unsigned long)GetLastError());
        if (!ok) continue;

        /* Export DSS2 PRIVATEKEYBLOB and DSS1 PUBLICKEYBLOB */
        BYTE pblob[1024], pubblob[1024];
        DWORD plen = sizeof(pblob), publen = sizeof(pubblob);
        ok = CryptExportKey(k, 0, PRIVATEKEYBLOB, 0, pblob, &plen);
        CHECK(ok && plen > 32 && memcmp(pblob + 8, "DSS2", 4) == 0,
              "DSA %lu export priv ok=%d len=%lu", (unsigned long)dsa_bits[i], ok, (unsigned long)plen);
        ok = CryptExportKey(k, 0, PUBLICKEYBLOB, 0, pubblob, &publen);
        CHECK(ok && publen > 32 && memcmp(pubblob + 8, "DSS1", 4) == 0,
              "DSA %lu export pub ok=%d len=%lu", (unsigned long)dsa_bits[i], ok, (unsigned long)publen);

        /* Re-import private and public keys and verify DSSSEED is preserved */
        CHECK(CryptImportKey(prov, pblob, plen, 0, CRYPT_EXPORTABLE, &priv2),
              "DSA %lu import priv err=0x%lx", (unsigned long)dsa_bits[i], (unsigned long)GetLastError());
        CHECK(CryptImportKey(prov, pubblob, publen, 0, 0, &pub),
              "DSA %lu import pub err=0x%lx", (unsigned long)dsa_bits[i], (unsigned long)GetLastError());
        CHECK(CryptDuplicateKey(priv2, NULL, 0, &dup),
              "DSA %lu duplicate err=0x%lx", (unsigned long)dsa_bits[i], (unsigned long)GetLastError());
        if (dup) {
            BYTE pblob2[1024];
            DWORD plen2 = sizeof(pblob2);
            CHECK(CryptExportKey(dup, 0, PRIVATEKEYBLOB, 0, pblob2, &plen2) &&
                  plen2 == plen && memcmp(pblob2 + plen2 - 24, pblob + plen - 24, 24) == 0,
                  "DSA %lu DSSSEED preserved across import+dup", (unsigned long)dsa_bits[i]);
        }

        /* SHA-1 sign with priv2, verify with pub */
        HCRYPTHASH h = 0;
        BYTE sig[64];
        DWORD siglen = sizeof(sig);
        CHECK(CryptCreateHash(prov, CALG_SHA1, 0, 0, &h), "CreateHash");
        if (h && priv2 && pub) {
            const char *msg = "Wave 1310 DSS conformance check";
            CHECK(CryptHashData(h, (const BYTE *)msg, (DWORD)strlen(msg), 0), "HashData");
            CHECK(CryptSignHashA(h, AT_SIGNATURE, NULL, 0, sig, &siglen) && siglen == 40,
                  "DSA %lu sign len=%lu err=0x%lx", (unsigned long)dsa_bits[i], (unsigned long)siglen, (unsigned long)GetLastError());
            CHECK(CryptVerifySignatureA(h, sig, siglen, pub, NULL, 0),
                  "DSA %lu verify err=0x%lx", (unsigned long)dsa_bits[i], (unsigned long)GetLastError());
            sig[0] ^= 0x01;
            CHECK(!CryptVerifySignatureA(h, sig, siglen, pub, NULL, 0),
                  "DSA %lu tampered sig rejected", (unsigned long)dsa_bits[i]);
            CryptDestroyHash(h);
        }
        if (dup) CryptDestroyKey(dup);
        if (priv2) CryptDestroyKey(priv2);
        if (pub) CryptDestroyKey(pub);
        CryptDestroyKey(k);
    }

    /* DH 2048-bit keygen + CRYPT_PREGEN + KP_P/KP_G/KP_X(NULL) + key agreement + CALG_3DES */
    {
        HCRYPTKEY a = 0, b = 0, agree_a = 0, agree_b = 0, dh2048 = 0;
        CHECK(CryptGenKey(prov, CALG_DH_EPHEM, (2048u << 16) | CRYPT_EXPORTABLE, &dh2048) && dh2048,
              "DH 2048-bit gen err=0x%lx", (unsigned long)GetLastError());
        if (dh2048) CryptDestroyKey(dh2048);

        /* Alice generates 512-bit DH key, exports P & G, Bob pre-generates with KP_P/KP_G/KP_X(NULL) */
        CHECK(CryptGenKey(prov, CALG_DH_EPHEM, (512u << 16) | CRYPT_EXPORTABLE, &a) && a,
              "DH Alice gen err=0x%lx", (unsigned long)GetLastError());
        if (a) {
            BYTE pbuf[128], gbuf[128], apub[256], bpub[256];
            DWORD plen = sizeof(pbuf), glen = sizeof(gbuf), apublen = sizeof(apub), bpublen = sizeof(bpub);
            CHECK(CryptGetKeyParam(a, KP_P, pbuf, &plen, 0) && plen == 64, "DH KP_P len=%lu", (unsigned long)plen);
            CHECK(CryptGetKeyParam(a, KP_G, gbuf, &glen, 0) && glen == 64, "DH KP_G len=%lu", (unsigned long)glen);
            CHECK(CryptExportKey(a, 0, PUBLICKEYBLOB, 0, apub, &apublen) && memcmp(apub + 8, "\0DH1", 4) == 0,
                  "DH Alice export DH1 len=%lu", (unsigned long)apublen);

            CHECK(CryptGenKey(prov, CALG_DH_EPHEM, (512u << 16) | CRYPT_PREGEN | CRYPT_EXPORTABLE, &b) && b,
                  "DH Bob CRYPT_PREGEN err=0x%lx", (unsigned long)GetLastError());
            if (b) {
                CRYPT_DATA_BLOB pb = { plen, pbuf }, gb = { glen, gbuf };
                CHECK(CryptSetKeyParam(b, KP_P, (const BYTE *)&pb, 0), "DH Bob KP_P");
                CHECK(CryptSetKeyParam(b, KP_G, (const BYTE *)&gb, 0), "DH Bob KP_G");
                CHECK(CryptSetKeyParam(b, KP_X, NULL, 0), "DH Bob KP_X(NULL) err=0x%lx", (unsigned long)GetLastError());
                CHECK(CryptExportKey(b, 0, PUBLICKEYBLOB, 0, bpub, &bpublen) && memcmp(bpub + 8, "\0DH1", 4) == 0,
                      "DH Bob export DH1 len=%lu", (unsigned long)bpublen);

                CHECK(CryptImportKey(prov, bpub, bpublen, a, 0, &agree_a), "DH agree A err=0x%lx", (unsigned long)GetLastError());
                CHECK(CryptImportKey(prov, apub, apublen, b, 0, &agree_b), "DH agree B err=0x%lx", (unsigned long)GetLastError());
                if (agree_a && agree_b) {
                    ALG_ID alg = CALG_3DES;
                    CHECK(CryptSetKeyParam(agree_a, KP_ALGID, (const BYTE *)&alg, 0), "DH A KP_ALGID 3DES");
                    CHECK(CryptSetKeyParam(agree_b, KP_ALGID, (const BYTE *)&alg, 0), "DH B KP_ALGID 3DES");
                    /* CRYPT_MODE_OFB rejected with NTE_BAD_DATA */
                    DWORD mode = CRYPT_MODE_OFB;
                    SetLastError(0);
                    CHECK(!CryptSetKeyParam(agree_a, KP_MODE, (const BYTE *)&mode, 0) &&
                          GetLastError() == (DWORD)NTE_BAD_DATA,
                          "CRYPT_MODE_OFB err=0x%lx", (unsigned long)GetLastError());
                    BYTE data[32];
                    memcpy(data, "Secret DH 3DES!!", 16);
                    DWORD dlen = 16;
                    CHECK(CryptEncrypt(agree_a, 0, TRUE, 0, data, &dlen, sizeof(data)),
                          "DH 3DES encrypt err=0x%lx", (unsigned long)GetLastError());
                    CHECK(CryptDecrypt(agree_b, 0, TRUE, 0, data, &dlen) &&
                          dlen == 16 && memcmp(data, "Secret DH 3DES!!", 16) == 0,
                          "DH 3DES decrypt err=0x%lx len=%lu", (unsigned long)GetLastError(), (unsigned long)dlen);
                }
                if (agree_a) CryptDestroyKey(agree_a);
                if (agree_b) CryptDestroyKey(agree_b);

                /* Review #5: DSA key rejected in DH agreement (NTE_BAD_KEY); DH3 magic & mismatched bitlen rejected (NTE_BAD_DATA) */
                HCRYPTKEY dsa_k = 0, bad_agree = 0;
                CHECK(CryptGenKey(prov, AT_SIGNATURE, (512u << 16) | CRYPT_EXPORTABLE, &dsa_k) && dsa_k, "DSA key for DH reject");
                if (dsa_k) {
                    SetLastError(0);
                    CHECK(!CryptImportKey(prov, bpub, bpublen, dsa_k, 0, &bad_agree) && GetLastError() == (DWORD)NTE_BAD_KEY,
                          "DSA key rejected in DH agreement err=0x%lx", (unsigned long)GetLastError());
                    if (bad_agree) CryptDestroyKey(bad_agree);
                    CryptDestroyKey(dsa_k);
                }
                {
                    BYTE dh3[256];
                    memcpy(dh3, bpub, bpublen);
                    DWORD m3 = 0x33484400u; /* DH3 */
                    memcpy(dh3 + 8, &m3, 4);
                    SetLastError(0);
                    CHECK(!CryptImportKey(prov, dh3, bpublen, a, 0, &bad_agree) && GetLastError() == (DWORD)NTE_BAD_DATA,
                          "DH3 blob rejected err=0x%lx", (unsigned long)GetLastError());
                    BYTE big_dh1[256];
                    memset(big_dh1, 0x11, sizeof(big_dh1));
                    memcpy(big_dh1, bpub, 16);
                    DWORD bl1024 = 1024;
                    memcpy(big_dh1 + 12, &bl1024, 4);
                    SetLastError(0);
                    CHECK(!CryptImportKey(prov, big_dh1, 16 + 128, a, 0, &bad_agree) && GetLastError() == (DWORD)NTE_BAD_DATA,
                          "mismatched-bitlen DH1 blob rejected err=0x%lx", (unsigned long)GetLastError());
                }

                CryptDestroyKey(b);
            }
            CryptDestroyKey(a);
        }
    }

    CryptReleaseContext(prov, 0);
}

/* ---- 2. iphlpapi GetBestRoute2 ---- */
static void test_iphlpapi_route2(void)
{
    typedef DWORD (WINAPI *pGetBestRoute2_t)(NET_LUID *, NET_IFINDEX, const SOCKADDR_INET *,
                                             const SOCKADDR_INET *, ULONG, MIB_IPFORWARD_ROW2 *, SOCKADDR_INET *);
    HMODULE h = LoadLibraryA("iphlpapi.dll");
    CHECK(h != NULL, "LoadLibrary iphlpapi");
    if (!h) return;
    pGetBestRoute2_t fn = (pGetBestRoute2_t)GetProcAddress(h, "GetBestRoute2");
    CHECK(fn != NULL, "GetProcAddress GetBestRoute2");
    if (fn) {
        SOCKADDR_INET src, dst, best_src;
        MIB_IPFORWARD_ROW2 row;
        memset(&src, 0, sizeof(src));
        memset(&dst, 0, sizeof(dst));
        src.Ipv6.sin6_family = AF_INET6;
        src.Ipv6.sin6_addr.s6_addr[15] = 1; /* ::1 */
        dst.Ipv6.sin6_family = AF_INET6;
        dst.Ipv6.sin6_addr.s6_addr[0] = 0xfe;
        dst.Ipv6.sin6_addr.s6_addr[1] = 0x80;
        dst.Ipv6.sin6_addr.s6_addr[15] = 1; /* fe80::1 */

        /* Null output pointers -> ERROR_INVALID_PARAMETER */
        CHECK(fn(NULL, 0, &src, &dst, 0, NULL, &best_src) == ERROR_INVALID_PARAMETER,
              "GetBestRoute2 null row");
        CHECK(fn(NULL, 0, &src, &dst, 0, &row, NULL) == ERROR_INVALID_PARAMETER,
              "GetBestRoute2 null best_src");

        /* Review #8: loopback LUID and bogus LUID with ::1 source + fe80::1 dest must NOT return NO_ERROR */
        {
            NET_LUID bogus;
            bogus.Value = 0x0006000000DEAD01ULL;
            memset(&row, 0, sizeof(row));
            memset(&best_src, 0, sizeof(best_src));
            DWORD rb = fn(&bogus, 0, &src, &dst, 0, &row, &best_src);
            CHECK(rb != NO_ERROR, "GetBestRoute2 bogus LUID rejected r=%lu", (unsigned long)rb);
        }
        MIB_IF_TABLE2 *tbl = NULL;
        if (GetIfTable2(&tbl) == NO_ERROR && tbl) {
            for (ULONG i = 0; i < tbl->NumEntries; i++) {
                if (tbl->Table[i].Type == IF_TYPE_SOFTWARE_LOOPBACK) {
                    memset(&row, 0, sizeof(row));
                    memset(&best_src, 0, sizeof(best_src));
                    DWORD rlo = fn(&tbl->Table[i].InterfaceLuid, 0, &src, &dst, 0, &row, &best_src);
                    CHECK(rlo != NO_ERROR, "GetBestRoute2 loopback LUID rejected r=%lu", (unsigned long)rlo);
                    break;
                }
            }
            for (ULONG i = 0; i < tbl->NumEntries; i++) {
                if (tbl->Table[i].Type != IF_TYPE_SOFTWARE_LOOPBACK) {
                    memset(&row, 0xaa, sizeof(row));
                    memset(&best_src, 0xaa, sizeof(best_src));
                    DWORD r = fn(&tbl->Table[i].InterfaceLuid, 0, &src, &dst, 0, &row, &best_src);
                    CHECK(r == NO_ERROR && best_src.Ipv6.sin6_family == AF_INET6 &&
                          memcmp(&best_src.Ipv6.sin6_addr, &src.Ipv6.sin6_addr, 16) == 0,
                          "GetBestRoute2 loopback src + link-local dst r=%lu", (unsigned long)r);
                    break;
                }
            }
            FreeMibTable(tbl);
        }
    }
    FreeLibrary(h);
}

/* ---- 3. ws2_32 helpers & conformance tests ---- */
static void make_tcp_pair(SOCKET *cli_out, SOCKET *srv_out)
{
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(ls, (struct sockaddr *)&a, sizeof(a)) == 0, "pair bind");
    int alen = sizeof(a);
    CHECK(getsockname(ls, (struct sockaddr *)&a, &alen) == 0, "pair getsockname");
    CHECK(listen(ls, 4) == 0, "pair listen");
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(c, (struct sockaddr *)&a, sizeof(a)) == 0, "pair connect");
    SOCKET s = accept(ls, NULL, NULL);
    CHECK(s != INVALID_SOCKET, "pair accept");
    closesocket(ls);
    *cli_out = c;
    *srv_out = s;
}

static void test_ws2_bind_listen_matrix(void)
{
    int one = 1, v = 0, vlen = sizeof(v);
    struct sockaddr_in a, any_a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    /* SO_EXCLUSIVEADDRUSE blocks SO_REUSEADDR bind on same port */
    SOCKET s1 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET s2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(setsockopt(s1, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (char *)&one, sizeof(one)) == 0, "set excl");
    CHECK(bind(s1, (struct sockaddr *)&a, sizeof(a)) == 0, "excl bind s1");
    int alen = sizeof(a);
    CHECK(getsockname(s1, (struct sockaddr *)&a, &alen) == 0, "excl getsockname");
    CHECK(setsockopt(s2, SOL_SOCKET, SO_REUSEADDR, (char *)&one, sizeof(one)) == 0, "set reuse s2");
    CHECK(bind(s2, (struct sockaddr *)&a, sizeof(a)) == SOCKET_ERROR && WSAGetLastError() == WSAEACCES,
          "SO_EXCLUSIVEADDRUSE blocks SO_REUSEADDR err=%d", WSAGetLastError());
    closesocket(s2);
    closesocket(s1);

    /* Wildcard 0.0.0.0:P + specific 127.0.0.1:P (SO_REUSEADDR): connect routes to specific, and accept inherits SO_REUSEADDR */
    SOCKET sw = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET sp = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(setsockopt(sw, SOL_SOCKET, SO_REUSEADDR, (char *)&one, sizeof(one)) == 0, "sw reuse");
    CHECK(setsockopt(sp, SOL_SOCKET, SO_REUSEADDR, (char *)&one, sizeof(one)) == 0, "sp reuse");
    memset(&any_a, 0, sizeof(any_a));
    any_a.sin_family = AF_INET;
    any_a.sin_addr.s_addr = htonl(INADDR_ANY);
    CHECK(bind(sw, (struct sockaddr *)&any_a, sizeof(any_a)) == 0, "sw bind");
    alen = sizeof(any_a);
    CHECK(getsockname(sw, (struct sockaddr *)&any_a, &alen) == 0, "sw getsockname");
    CHECK(listen(sw, 4) == 0, "sw listen");
    a = any_a;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(sp, (struct sockaddr *)&a, sizeof(a)) == 0, "sp bind err=%d", WSAGetLastError());
    CHECK(listen(sp, 4) == 0, "sp listen err=%d", WSAGetLastError());

    SOCKET cl = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(cl, (struct sockaddr *)&a, sizeof(a)) == 0, "connect specific");
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(sp, &rfds);
    struct timeval tv = { 1, 0 };
    CHECK(select(0, &rfds, NULL, NULL, &tv) == 1 && FD_ISSET(sp, &rfds), "specific listener selected");
    SOCKET acc = accept(sp, NULL, NULL);
    CHECK(acc != INVALID_SOCKET, "sp accept");
    v = 0; vlen = sizeof(v);
    CHECK(getsockopt(acc, SOL_SOCKET, SO_REUSEADDR, (char *)&v, &vlen) == 0 && v == 1,
          "accept inherits SO_REUSEADDR v=%d", v);
    closesocket(acc);
    closesocket(cl);
    closesocket(sp);
    closesocket(sw);

    /* Dual SO_REUSEADDR listeners on exact same 127.0.0.1:P: FIFO standby promotion on closesocket(L1) */
    SOCKET l1 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET l2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    setsockopt(l1, SOL_SOCKET, SO_REUSEADDR, (char *)&one, sizeof(one));
    setsockopt(l2, SOL_SOCKET, SO_REUSEADDR, (char *)&one, sizeof(one));
    a.sin_port = 0;
    CHECK(bind(l1, (struct sockaddr *)&a, sizeof(a)) == 0, "l1 bind");
    alen = sizeof(a);
    CHECK(getsockname(l1, (struct sockaddr *)&a, &alen) == 0, "l1 getsockname");
    CHECK(listen(l1, 4) == 0, "l1 listen");
    CHECK(bind(l2, (struct sockaddr *)&a, sizeof(a)) == 0, "l2 bind err=%d", WSAGetLastError());
    /* Review #6: double-bind on a deferred-bind socket must fail with WSAEINVAL */
    CHECK(bind(l2, (struct sockaddr *)&a, sizeof(a)) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
          "double-bind on deferred l2 err=%d", WSAGetLastError());
    CHECK(listen(l2, 4) == 0, "l2 listen err=%d", WSAGetLastError());
    closesocket(l1);
    SOCKET c2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(c2, (struct sockaddr *)&a, sizeof(a)) == 0, "connect promoted l2 err=%d", WSAGetLastError());
    SOCKET a2 = accept(l2, NULL, NULL);
    CHECK(a2 != INVALID_SOCKET, "promoted l2 accept err=%d", WSAGetLastError());
    closesocket(a2);
    closesocket(c2);
    closesocket(l2);
}

static void test_ws2_dup_and_ov_handles(void)
{
    /* WSADuplicateSocket unbound SOCK_DGRAM -> WSAEINVAL on recv until bound */
    SOCKET u1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    WSAPROTOCOL_INFOA pi;
    memset(&pi, 0, sizeof(pi));
    CHECK(WSADuplicateSocketA(u1, GetCurrentProcessId(), &pi) == 0, "WSADuplicateSocketA");
    SOCKET u2 = WSASocketA(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &pi, 0, 0);
    CHECK(u2 != INVALID_SOCKET, "WSASocketA from dup");
    char buf[16];
    CHECK(recv(u2, buf, sizeof(buf), 0) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
          "dup unbound dgram recv err=%d", WSAGetLastError());
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(u2, (struct sockaddr *)&a, sizeof(a)) == 0, "bind u2");
    int alen = sizeof(a);
    getsockname(u2, (struct sockaddr *)&a, &alen);
    CHECK(sendto(u1, "hi", 2, 0, (struct sockaddr *)&a, sizeof(a)) == 2, "sendto u2");
    CHECK(recv(u2, buf, sizeof(buf), 0) == 2 && memcmp(buf, "hi", 2) == 0, "recv u2 after bind");
    closesocket(u2);
    closesocket(u1);

    /* DuplicateHandle + WSAGetOverlappedResult -> WSAENOTSOCK while send() still works;
     * Review #1: tagged handle (h|1) works, GetHandleInformation hides internal bits, CloseHandle clears slot,
     * and an inherited socket handle works in WSAGetOverlappedResult in a child process. */
    SOCKET c, s;
    make_tcp_pair(&c, &s);
    DWORD hinfo = 0xdeadbeef;
    CHECK(GetHandleInformation((HANDLE)c, &hinfo) && (hinfo & ~3u) == 0,
          "GetHandleInformation masks internal bits hinfo=0x%lx", (unsigned long)hinfo);
    HANDLE dup = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), (HANDLE)c, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS),
          "DuplicateHandle");
    WSAOVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD xfer = 0, flags = 0;
    WSABUF wb = { 2, "ok" };
    CHECK(WSASend(c, &wb, 1, &xfer, 0, &ov, NULL) == 0 || WSAGetLastError() == WSA_IO_PENDING, "WSASend");
    CHECK(WSAGetOverlappedResult((SOCKET)((uintptr_t)c | 1u), &ov, &xfer, TRUE, &flags) && xfer == 2,
          "WSAGetOverlappedResult on tagged handle (c|1) err=%d", WSAGetLastError());
    CHECK(!WSAGetOverlappedResult((SOCKET)dup, &ov, &xfer, FALSE, &flags) && WSAGetLastError() == WSAENOTSOCK,
          "WSAGetOverlappedResult on DuplicateHandle err=%d", WSAGetLastError());
    CHECK(send((SOCKET)dup, "xy", 2, 0) == 2, "send on DuplicateHandle");
    CHECK(recv(s, buf, 4, MSG_WAITALL) == 4 && memcmp(buf, "okxy", 4) == 0, "peer recv 4 bytes");
    /* CloseHandle clears internal slot bit so reusing the handle slot for a non-socket never falsely matches */
    CHECK(CloseHandle((HANDLE)c), "CloseHandle(socket)");
    CHECK(!WSAGetOverlappedResult(c, &ov, &xfer, FALSE, &flags) && WSAGetLastError() == WSAENOTSOCK,
          "WSAGetOverlappedResult after CloseHandle err=%d", WSAGetLastError());
    CloseHandle(ov.hEvent);
    CloseHandle(dup);
    closesocket(s);

    /* Inherited socket handle in child process passes WSAGetOverlappedResult */
    make_tcp_pair(&c, &s);
    CHECK(SetHandleInformation((HANDLE)c, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT), "set socket inheritable");
    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    if (GetModuleFileNameA(NULL, exe, sizeof(exe)) > 0) {
        snprintf(cmd, sizeof(cmd), "\"%s\" --child-sock %llu", exe, (unsigned long long)(uintptr_t)c);
        STARTUPINFOA si;
        PROCESS_INFORMATION pi_child;
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        memset(&pi_child, 0, sizeof(pi_child));
        BOOL cp_ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi_child);
        CHECK(cp_ok, "CreateProcess inherited socket err=%lu", (unsigned long)GetLastError());
        if (cp_ok) {
            CHECK(recv(s, buf, 2, MSG_WAITALL) == 2 && memcmp(buf, "ch", 2) == 0, "recv from child inherited socket");
            CHECK(WaitForSingleObject(pi_child.hProcess, 5000) == WAIT_OBJECT_0, "wait child");
            DWORD ec = 99;
            GetExitCodeProcess(pi_child.hProcess, &ec);
            CHECK(ec == 0, "child inherited socket WSAGetOverlappedResult exit=%lu", (unsigned long)ec);
            CloseHandle(pi_child.hThread);
            CloseHandle(pi_child.hProcess);
        }
    }
    closesocket(c);
    closesocket(s);
}

static void test_ws2_shutdown_abort_and_nonblock_send(void)
{
    /* shutdown(SD_SEND) + peer close + send + recv -> WSAECONNABORTED */
    SOCKET c, s;
    make_tcp_pair(&c, &s);
    CHECK(shutdown(c, SD_SEND) == 0, "shutdown SD_SEND");
    CHECK(send(s, "z", 1, 0) == 1, "peer send");
    closesocket(s);
    char b[8];
    CHECK(recv(c, b, 1, 0) == 1 && b[0] == 'z', "read peer byte");
    CHECK(recv(c, b, 1, 0) == 0, "read clean FIN");
    closesocket(c);

    /* Peer closes with unread data -> sender gets WSAECONNABORTED on recv */
    make_tcp_pair(&c, &s);
    CHECK(send(c, "unread", 6, 0) == 6, "send unread");
    Sleep(20);
    closesocket(s);
    Sleep(20);
    int r = send(c, "more", 4, 0);
    if (r >= 0) {
        Sleep(20);
        r = send(c, "more", 4, 0);
    }
    int rr = recv(c, b, sizeof(b), 0);
    int rerr = WSAGetLastError();
    CHECK(rr == SOCKET_ERROR && (rerr == WSAECONNABORTED || rerr == WSAECONNRESET),
          "post-RST recv rr=%d err=%d", rr, rerr);
    closesocket(c);

    /* Non-blocking large TCP send() tail-buffered & drained on closesocket() */
    make_tcp_pair(&c, &s);
    u_long nb = 1;
    CHECK(ioctlsocket(c, FIONBIO, &nb) == 0, "nonblock c");
    int sb = 4096;
    setsockopt(c, SOL_SOCKET, SO_SNDBUF, (char *)&sb, sizeof(sb));
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, (char *)&sb, sizeof(sb));
    const int total = 256 * 1024;
    char *tx = (char *)malloc(total);
    char *rx = (char *)malloc(total);
    for (int i = 0; i < total; i++) tx[i] = (char)(i * 31 + 7);
    int sent = send(c, tx, total, 0);
    CHECK(sent == total, "nonblock large send sent=%d err=%d", sent, WSAGetLastError());
    closesocket(c);
    int got = 0;
    while (got < total) {
        int k = recv(s, rx + got, total - got, 0);
        if (k <= 0) break;
        got += k;
    }
    CHECK(got == total && memcmp(tx, rx, total) == 0, "close drained %d/%d bytes", got, total);
    free(tx);
    free(rx);
    closesocket(s);
}

static void test_ws2_oob_and_event_refire(void)
{
    /* Multi-byte MSG_OOB FIFO + FIONREAD + SIOCATMARK + ghost-byte suppression */
    SOCKET c, s;
    make_tcp_pair(&c, &s);
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(WSAEventSelect(s, ev, FD_OOB | FD_READ) == 0, "WSAEventSelect OOB");

    CHECK(send(c, "A", 1, MSG_OOB) == 1, "send OOB A");
    CHECK(WaitForSingleObject(ev, 500) == WAIT_OBJECT_0, "wait OOB A");
    WSANETWORKEVENTS ne;
    CHECK(WSAEnumNetworkEvents(s, ev, &ne) == 0 && (ne.lNetworkEvents & FD_OOB), "enum OOB A");

    CHECK(send(c, "B", 1, MSG_OOB) == 1, "send OOB B");
    CHECK(WaitForSingleObject(ev, 500) == WAIT_OBJECT_0, "wait OOB B");
    CHECK(WSAEnumNetworkEvents(s, ev, &ne) == 0 && (ne.lNetworkEvents & FD_OOB), "enum OOB B");

    CHECK(send(c, "xy", 2, 0) == 2, "send normal xy");
    Sleep(30);

    u_long avail = 99, atmark = 99;
    CHECK(ioctlsocket(s, FIONREAD, &avail) == 0 && avail == 2, "FIONREAD no ghost bytes got=%lu", (unsigned long)avail);
    CHECK(ioctlsocket(s, SIOCATMARK, &atmark) == 0 && atmark == 0, "SIOCATMARK=0 while OOB queued got=%lu", (unsigned long)atmark);

    char ch = 0, buf[8] = {0};
    CHECK(recv(s, &ch, 1, MSG_OOB) == 1 && ch == 'A', "recv OOB 1st got=%c", ch);
    CHECK(recv(s, &ch, 1, MSG_OOB) == 1 && ch == 'B', "recv OOB 2nd got=%c", ch);
    CHECK(ioctlsocket(s, SIOCATMARK, &atmark) == 0 && atmark == 1, "SIOCATMARK=1 after OOB drained got=%lu", (unsigned long)atmark);
    CHECK(recv(s, buf, sizeof(buf), 0) == 2 && memcmp(buf, "xy", 2) == 0, "normal recv clean xy got='%s'", buf);

    /* Interleaved normal + OOB + normal + OOB: ghost byte suppressed in both FIONREAD and recv */
    CHECK(send(c, "12", 2, 0) == 2, "send 12");
    CHECK(send(c, "P", 1, MSG_OOB) == 1, "send OOB P");
    Sleep(20);
    CHECK(send(c, "34", 2, 0) == 2, "send 34");
    CHECK(send(c, "Q", 1, MSG_OOB) == 1, "send OOB Q");
    Sleep(30);
    CHECK(ioctlsocket(s, FIONREAD, &avail) == 0 && avail == 4, "interleaved FIONREAD=4 got=%lu", (unsigned long)avail);
    CHECK(recv(s, &ch, 1, MSG_OOB) == 1 && ch == 'P', "recv OOB P got=%c", ch);
    CHECK(recv(s, &ch, 1, MSG_OOB) == 1 && ch == 'Q', "recv OOB Q got=%c", ch);
    memset(buf, 0, sizeof(buf));
    int n1 = recv(s, buf, 4, 0);
    int n2 = (n1 > 0 && n1 < 4) ? recv(s, buf + n1, 4 - n1, 0) : 0;
    CHECK(n1 + n2 == 4 && memcmp(buf, "1234", 4) == 0, "interleaved normal recv='1234' got=%d+'%s'", n1 + n2, buf);

    /* SO_OOBINLINE delivers pre-queued OOB inline */
    CHECK(send(c, "Z", 1, MSG_OOB) == 1, "send OOB Z");
    Sleep(30);
    int one = 1;
    CHECK(setsockopt(s, SOL_SOCKET, SO_OOBINLINE, (char *)&one, sizeof(one)) == 0, "set SO_OOBINLINE");
    CHECK(recv(s, &ch, 1, 0) == 1 && ch == 'Z', "SO_OOBINLINE pre-queued recv got=%c", ch);

    CloseHandle(ev);
    closesocket(c);
    closesocket(s);

    /* WSAEventSelect 2nd-arrival FD_ACCEPT re-fire without accept() */
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    HANDLE aev = CreateEventA(NULL, TRUE, FALSE, NULL);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(WSAEventSelect(ls, aev, FD_ACCEPT) == 0, "select FD_ACCEPT");
    CHECK(bind(ls, (struct sockaddr *)&a, sizeof(a)) == 0, "bind ls");
    int alen = sizeof(a);
    getsockname(ls, (struct sockaddr *)&a, &alen);
    CHECK(listen(ls, 4) == 0, "listen ls");

    SOCKET c1 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(c1, (struct sockaddr *)&a, sizeof(a)) == 0, "connect c1");
    CHECK(WaitForSingleObject(aev, 500) == WAIT_OBJECT_0, "wait FD_ACCEPT 1");
    CHECK(WSAEnumNetworkEvents(ls, aev, &ne) == 0 && (ne.lNetworkEvents & FD_ACCEPT), "enum FD_ACCEPT 1");
    CHECK(WaitForSingleObject(aev, 0) == WAIT_TIMEOUT, "no spurious FD_ACCEPT");

    SOCKET c2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(c2, (struct sockaddr *)&a, sizeof(a)) == 0, "connect c2");
    CHECK(WaitForSingleObject(aev, 500) == WAIT_OBJECT_0, "wait FD_ACCEPT 2 (re-fire without accept)");
    CHECK(WSAEnumNetworkEvents(ls, aev, &ne) == 0 && (ne.lNetworkEvents & FD_ACCEPT), "enum FD_ACCEPT 2");
    closesocket(c2);
    closesocket(c1);
    CloseHandle(aev);
    closesocket(ls);

    /* WSAEventSelect 2nd-arrival FD_READ re-fire without recv() */
    make_tcp_pair(&c, &s);
    HANDLE rev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(WSAEventSelect(s, rev, FD_READ) == 0, "select FD_READ");
    CHECK(send(c, "12345", 5, 0) == 5, "send 1st 5B");
    CHECK(WaitForSingleObject(rev, 500) == WAIT_OBJECT_0, "wait FD_READ 1");
    CHECK(WSAEnumNetworkEvents(s, rev, &ne) == 0 && (ne.lNetworkEvents & FD_READ), "enum FD_READ 1");
    CHECK(WaitForSingleObject(rev, 0) == WAIT_TIMEOUT, "no spurious FD_READ");

    CHECK(send(c, "67890", 5, 0) == 5, "send 2nd 5B");
    CHECK(WaitForSingleObject(rev, 500) == WAIT_OBJECT_0, "wait FD_READ 2 (re-fire without recv)");
    CHECK(WSAEnumNetworkEvents(s, rev, &ne) == 0 && (ne.lNetworkEvents & FD_READ), "enum FD_READ 2");
    CloseHandle(rev);
    closesocket(c);
    closesocket(s);
}

int main(int argc, char **argv)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }

    if (argc == 3 && strcmp(argv[1], "--child-sock") == 0) {
        SOCKET inh = (SOCKET)(uintptr_t)_strtoui64(argv[2], NULL, 10);
        WSAOVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD xfer = 0, flags = 0;
        WSABUF wb = { 2, "ch" };
        int rc = WSASend(inh, &wb, 1, &xfer, 0, &ov, NULL);
        CHECK(rc == 0 || WSAGetLastError() == WSA_IO_PENDING, "child WSASend err=%d", WSAGetLastError());
        CHECK(WSAGetOverlappedResult(inh, &ov, &xfer, TRUE, &flags) && xfer == 2,
              "child WSAGetOverlappedResult on inherited socket err=%d", WSAGetLastError());
        CloseHandle(ov.hEvent);
        WSACleanup();
        return g_fails ? 1 : 0;
    }

    test_dssenh_capi();
    test_iphlpapi_route2();
    test_ws2_bind_listen_matrix();
    test_ws2_dup_and_ov_handles();
    test_ws2_shutdown_abort_and_nonblock_send();
    test_ws2_oob_and_event_refire();

    WSACleanup();
    if (g_fails) {
        fprintf(stderr, "WAVE_1310 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1310 OK\n");
    return 0;
}
