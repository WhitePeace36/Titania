/*
 * Wave 1440 (Hunt 43/44 P1):
 *   1. H43-SNI-06 (src/crypto_cng.inc): chunked/staged guest I/O & TOCTOU safety across
 *      BCryptCreateHash, BCryptHashData, BCryptFinishHash, BCryptHash, BCryptDuplicateHash,
 *      and BCryptGetProperty (multi-chunk >4 KiB streaming, long HMAC keys >4 KiB, RW->RO
 *      multi-page fault safety without partial clobbers, concurrent VirtualProtect race).
 *   2. CLR-2 & WS-34 + guest-probe/OOM hardening (src/webservices_channel.cpp):
 *      - WS_SECURITY_DESCRIPTION clear-text refusal (SSL over http://), NULL-array & bogus
 *        credential WS_STRING OOM/NOACCESS safety.
 *      - WS-34 HTTP timeout connection teardown: slow response #1 times out (WS_E_OPERATION_TIMED_OUT),
 *        connection is closed, subsequent WsCalls #2/#3/#4 get matching answers 102/103/104
 *        with zero cross-call response bleed.
 *      - RO output pointers on WsCreate* / WsGet*Property, WsAbandonCall, and ws_extract_cert_and_key
 *        NOACCESS DER fault safety.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <webservices.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

static int g_fail = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        g_fail++; \
    } \
} while (0)

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#endif
#ifndef BCRYPT_HASH_REUSABLE_FLAG
#define BCRYPT_HASH_REUSABLE_FLAG 0x00000020
#endif

typedef NTSTATUS (WINAPI *PFN_BCryptHash)(
    BCRYPT_ALG_HANDLE, PUCHAR, ULONG, PUCHAR, ULONG, PUCHAR, ULONG);
typedef HRESULT (WINAPI *PFN_WsCreateServiceHost)(
    const void **, USHORT, const void *, ULONG, void **, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsCreateMetadata)(
    const void *, ULONG, void **, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsAbandonCall)(
    WS_SERVICE_PROXY *, ULONG, WS_ERROR *);

#define WS_E_TIMED_OUT_        ((HRESULT)0x803D0006u)
#define WS_E_ABANDONED_        ((HRESULT)0x803D0007u)
#define WS_E_BAD_URL_          ((HRESULT)0x803D0020u)
#define WS_E_SEC_SYS_FAILURE_  ((HRESULT)0x803D0023u)

/* ---- 1. H43-SNI-06 CNG hash tests ---- */
typedef struct {
    BYTE *buf;
    SIZE_T sz;
    volatile LONG stop;
    DWORD prot_toggle;
} ProtRaceCtx;

static jmp_buf g_race_jb;
static DWORD g_race_tid = 0;
static BYTE *g_race_base = NULL;
static SIZE_T g_race_len = 0;

static LONG CALLBACK race_av_veh(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION ||
        GetCurrentThreadId() != g_race_tid)
        return EXCEPTION_CONTINUE_SEARCH;
    ULONG_PTR addr = e->ExceptionRecord->ExceptionInformation[1];
    if (addr < (ULONG_PTR)g_race_base || addr >= (ULONG_PTR)g_race_base + g_race_len)
        return EXCEPTION_CONTINUE_SEARCH;
    longjmp(g_race_jb, 1);
}

static DWORD WINAPI prot_race_thread(void *arg)
{
    ProtRaceCtx *ctx = (ProtRaceCtx *)arg;
    DWORD oldp = 0;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        DWORD next = (i++ & 1) ? ctx->prot_toggle : PAGE_READWRITE;
        VirtualProtect(ctx->buf, ctx->sz, next, &oldp);
        SwitchToThread();
    }
    VirtualProtect(ctx->buf, ctx->sz, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_cng_hash_h43_sni_06(void)
{
    HMODULE hbc = LoadLibraryA("bcrypt.dll");
    PFN_BCryptHash pBCryptHash = hbc ? (PFN_BCryptHash)GetProcAddress(hbc, "BCryptHash") : NULL;
    CHECK(pBCryptHash != NULL, "GetProcAddress(BCryptHash)");

    /* SHA-256 of "" (empty) and "abc" */
    static const BYTE sha256_abc[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    BCRYPT_ALG_HANDLE hSha = NULL, hHmac = NULL, hMd2 = NULL, hCmac = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&hSha, BCRYPT_SHA256_ALGORITHM, NULL, 0) == STATUS_SUCCESS, "open SHA256");
    CHECK(BCryptOpenAlgorithmProvider(&hHmac, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG) == STATUS_SUCCESS, "open HMAC-SHA256");
    CHECK(BCryptOpenAlgorithmProvider(&hMd2, BCRYPT_MD2_ALGORITHM, NULL, 0) == STATUS_SUCCESS, "open MD2");
    CHECK(BCryptOpenAlgorithmProvider(&hCmac, L"AES-CMAC", NULL, 0) == STATUS_SUCCESS, "open AES-CMAC");

    BYTE dig1[32], dig2[32], dig3[32];
    if (pBCryptHash) {
        NTSTATUS st = pBCryptHash(hSha, NULL, 0, (PUCHAR)"abc", 3, dig1, 32);
        CHECK(st == STATUS_SUCCESS && memcmp(dig1, sha256_abc, 32) == 0, "BCryptHash SHA256('abc') st=%#lx", (unsigned long)st);
    }

    /* Multi-chunk (> 4096 B) streaming consistency: 13337 B input + 9001 B HMAC key */
    const ULONG dataLen = 13337;
    const ULONG keyLen = 9001;
    BYTE *data = (BYTE *)VirtualAlloc(NULL, 16384, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *key = (BYTE *)VirtualAlloc(NULL, 16384, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(data != NULL && key != NULL, "VirtualAlloc buffers");
    for (ULONG i = 0; i < dataLen; i++) data[i] = (BYTE)((i * 37u + 11u) & 0xFFu);
    for (ULONG i = 0; i < keyLen; i++) key[i] = (BYTE)((i * 19u + 7u) & 0xFFu);

    /* Plain SHA-256: BCryptHash vs CreateHash/HashData/FinishHash + DuplicateHash + Reusable */
    BCRYPT_HASH_HANDLE hh = NULL, hdup = NULL;
    CHECK(BCryptCreateHash(hSha, &hh, NULL, 0, NULL, 0, BCRYPT_HASH_REUSABLE_FLAG) == STATUS_SUCCESS, "CreateHash SHA256");
    CHECK(BCryptHashData(hh, data, 5000, 0) == STATUS_SUCCESS, "HashData part1");
    CHECK(BCryptDuplicateHash(hh, &hdup, NULL, 0, 0) == STATUS_SUCCESS, "DuplicateHash");
    CHECK(BCryptHashData(hh, data + 5000, dataLen - 5000, 0) == STATUS_SUCCESS, "HashData part2");
    CHECK(BCryptHashData(hdup, data + 5000, dataLen - 5000, 0) == STATUS_SUCCESS, "HashData dup part2");
    CHECK(BCryptFinishHash(hh, dig1, 32, 0) == STATUS_SUCCESS, "FinishHash 1");
    CHECK(BCryptFinishHash(hdup, dig2, 32, 0) == STATUS_SUCCESS, "FinishHash dup");
    CHECK(memcmp(dig1, dig2, 32) == 0, "dup digest matches");
    if (pBCryptHash) {
        CHECK(pBCryptHash(hSha, NULL, 0, data, dataLen, dig3, 32) == STATUS_SUCCESS, "BCryptHash 13337B");
        CHECK(memcmp(dig1, dig3, 32) == 0, "BCryptHash 13337B matches streaming");
    }
    /* Reusable hash second round */
    CHECK(BCryptHashData(hh, (PUCHAR)"abc", 3, 0) == STATUS_SUCCESS, "Reusable HashData");
    CHECK(BCryptFinishHash(hh, dig2, 32, 0) == STATUS_SUCCESS && memcmp(dig2, sha256_abc, 32) == 0, "Reusable FinishHash");
    BCryptDestroyHash(hdup);
    BCryptDestroyHash(hh);

    /* HMAC-SHA256 with > 4 KiB key: streaming vs BCryptHash */
    hh = NULL;
    CHECK(BCryptCreateHash(hHmac, &hh, NULL, 0, key, keyLen, 0) == STATUS_SUCCESS, "CreateHash HMAC 9001B key");
    CHECK(BCryptHashData(hh, data, dataLen, 0) == STATUS_SUCCESS, "HashData HMAC");
    CHECK(BCryptFinishHash(hh, dig1, 32, 0) == STATUS_SUCCESS, "FinishHash HMAC");
    BCryptDestroyHash(hh);
    if (pBCryptHash) {
        CHECK(pBCryptHash(hHmac, key, keyLen, data, dataLen, dig2, 32) == STATUS_SUCCESS, "BCryptHash HMAC 9001B key");
        CHECK(memcmp(dig1, dig2, 32) == 0, "HMAC 9001B key streaming == one-shot");
    }

    /* MD2 fallback path + AES-CMAC > 4 KiB input */
    if (pBCryptHash) {
        BYTE md2a[16], md2b[16];
        CHECK(pBCryptHash(hMd2, NULL, 0, data, dataLen, md2a, 16) == STATUS_SUCCESS, "BCryptHash MD2");
        hh = NULL;
        CHECK(BCryptCreateHash(hMd2, &hh, NULL, 0, NULL, 0, 0) == STATUS_SUCCESS, "CreateHash MD2");
        CHECK(BCryptHashData(hh, data, dataLen, 0) == STATUS_SUCCESS, "HashData MD2");
        CHECK(BCryptFinishHash(hh, md2b, 16, 0) == STATUS_SUCCESS && memcmp(md2a, md2b, 16) == 0, "MD2 match");
        BCryptDestroyHash(hh);
    }
    if (hCmac) {
        BYTE cmacKey[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
        BYTE mac1[16], mac2[16];
        hh = NULL;
        CHECK(BCryptCreateHash(hCmac, &hh, NULL, 0, cmacKey, 16, 0) == STATUS_SUCCESS, "CreateHash CMAC");
        CHECK(BCryptHashData(hh, data, dataLen, 0) == STATUS_SUCCESS, "HashData CMAC");
        CHECK(BCryptFinishHash(hh, mac1, 16, 0) == STATUS_SUCCESS, "FinishHash CMAC");
        BCryptDestroyHash(hh);
        if (pBCryptHash) {
            CHECK(pBCryptHash(hCmac, cmacKey, 16, data, dataLen, mac2, 16) == STATUS_SUCCESS && memcmp(mac1, mac2, 16) == 0, "CMAC match");
        }
    }

    /* RW->RO boundary test (2 pages: page 0 RW, page 1 RO / NOACCESS) */
    BYTE *twoPages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(twoPages != NULL, "VirtualAlloc twoPages");
    memset(twoPages, 0xA5, 8192);
    DWORD oldp = 0;
    CHECK(VirtualProtect(twoPages + 4096, 4096, PAGE_READONLY, &oldp), "protect page 1 RO");

    /* Output straddling RW->RO page boundary: must fail with zero partial clobber of page 0 */
    BYTE *straddleOut = twoPages + 4096 - 16;
    if (pBCryptHash) {
        NTSTATUS st = pBCryptHash(hSha, NULL, 0, (PUCHAR)"abc", 3, straddleOut, 32);
        CHECK(st == STATUS_INVALID_PARAMETER, "BCryptHash straddle RO out st=%#lx", (unsigned long)st);
        int clobbered = 0;
        for (int i = 0; i < 16; i++) if (straddleOut[i] != 0xA5) clobbered = 1;
        CHECK(!clobbered, "BCryptHash straddle RO out must not partially clobber RW page");
    }
    /* BCryptFinishHash with straddling RW->RO output */
    hh = NULL;
    CHECK(BCryptCreateHash(hSha, &hh, NULL, 0, NULL, 0, 0) == STATUS_SUCCESS, "CreateHash for RO finish");
    CHECK(BCryptHashData(hh, (PUCHAR)"abc", 3, 0) == STATUS_SUCCESS, "HashData for RO finish");
    CHECK(BCryptFinishHash(hh, straddleOut, 32, 0) == STATUS_INVALID_PARAMETER, "FinishHash straddle RO");
    {
        int clobbered = 0;
        for (int i = 0; i < 16; i++) if (straddleOut[i] != 0xA5) clobbered = 1;
        CHECK(!clobbered, "FinishHash straddle RO must not partially clobber RW page");
    }
    BCryptDestroyHash(hh);

    /* BCryptCreateHash / BCryptOpenAlgorithmProvider with RO out handle ptr */
    CHECK(BCryptCreateHash(hSha, (BCRYPT_HASH_HANDLE *)(twoPages + 4096), NULL, 0, NULL, 0, 0) == STATUS_INVALID_PARAMETER, "CreateHash RO out");
    CHECK(BCryptOpenAlgorithmProvider((BCRYPT_ALG_HANDLE *)(twoPages + 4096), BCRYPT_SHA256_ALGORITHM, NULL, 0) == STATUS_INVALID_PARAMETER, "OpenAlg RO out");

    /* BCryptGetProperty with RO output buffer must not clobber *pcbResult */
    {
        ULONG got = 0xDEADBEEFu;
        NTSTATUS st = BCryptGetProperty(hSha, BCRYPT_HASH_LENGTH, twoPages + 4096, 4, &got, 0);
        CHECK(st == STATUS_INVALID_PARAMETER && got == 0xDEADBEEFu, "GetProperty RO out st=%#lx got=%#lx", (unsigned long)st, (unsigned long)got);
    }

    /* Input straddling RW->NOACCESS page boundary */
    CHECK(VirtualProtect(twoPages + 4096, 4096, PAGE_NOACCESS, &oldp), "protect page 1 NOACCESS");
    hh = NULL;
    CHECK(BCryptCreateHash(hHmac, &hh, NULL, 0, twoPages + 2048, 4096, 0) == STATUS_INVALID_PARAMETER, "CreateHash HMAC key straddle NOACCESS");
    CHECK(BCryptCreateHash(hSha, &hh, NULL, 0, NULL, 0, 0) == STATUS_SUCCESS, "CreateHash for NOACCESS data");
    CHECK(BCryptHashData(hh, twoPages + 2048, 4096, 0) == STATUS_INVALID_PARAMETER, "HashData straddle NOACCESS");
    BCryptDestroyHash(hh);
    if (pBCryptHash) {
        CHECK(pBCryptHash(hSha, NULL, 0, twoPages + 2048, 4096, dig1, 32) == STATUS_INVALID_PARAMETER, "BCryptHash straddle NOACCESS");
    }

    /* Concurrent VirtualProtect TOCTOU stress race on input/key/output buffers */
    {
        g_race_tid = GetCurrentThreadId();
        g_race_base = data;
        g_race_len = 16384;
        PVOID veh = AddVectoredExceptionHandler(1, race_av_veh);
        ProtRaceCtx rctx = { data, 16384, 0, PAGE_NOACCESS };
        HANDLE th = CreateThread(NULL, 0, prot_race_thread, &rctx, 0, NULL);
        CHECK(th != NULL, "CreateThread race in");
        for (volatile int iter = 0; iter < 60; iter++) {
            BCRYPT_HASH_HANDLE rh = NULL;
            NTSTATUS st = BCryptCreateHash(hHmac, &rh, NULL, 0, data, 9001, 0);
            CHECK(st == STATUS_SUCCESS || st == STATUS_INVALID_PARAMETER, "race CreateHash HMAC st=%#lx", (unsigned long)st);
            if (st == STATUS_SUCCESS && rh) {
                if (!setjmp(g_race_jb)) {
                    NTSTATUS s2 = BCryptHashData(rh, data, 13337, 0);
                    CHECK(s2 == STATUS_SUCCESS || s2 == STATUS_INVALID_PARAMETER, "race HashData st=%#lx", (unsigned long)s2);
                }
                /* Object must remain unlocked & usable even after a mid-call guest AV */
                CHECK(BCryptHashData(rh, (PUCHAR)"ok", 2, 0) == STATUS_SUCCESS, "HashData usable after race");
                BCryptDestroyHash(rh);
            }
            if (pBCryptHash) {
                NTSTATUS s3 = pBCryptHash(hSha, NULL, 0, data, 13337, dig1, 32);
                CHECK(s3 == STATUS_SUCCESS || s3 == STATUS_INVALID_PARAMETER, "race BCryptHash in st=%#lx", (unsigned long)s3);
            }
        }
        InterlockedExchange(&rctx.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        if (veh) RemoveVectoredExceptionHandler(veh);
    }
    {
        ProtRaceCtx rctx = { key, 4096, 0, PAGE_READONLY };
        HANDLE th = CreateThread(NULL, 0, prot_race_thread, &rctx, 0, NULL);
        CHECK(th != NULL, "CreateThread race out");
        for (int iter = 0; iter < 60; iter++) {
            if (pBCryptHash) {
                NTSTATUS st = pBCryptHash(hSha, NULL, 0, (PUCHAR)"abc", 3, key, 32);
                CHECK(st == STATUS_SUCCESS || st == STATUS_INVALID_PARAMETER, "race BCryptHash out st=%#lx", (unsigned long)st);
            }
            BCRYPT_HASH_HANDLE rh = NULL;
            if (BCryptCreateHash(hSha, &rh, NULL, 0, NULL, 0, 0) == STATUS_SUCCESS) {
                BCryptHashData(rh, (PUCHAR)"abc", 3, 0);
                NTSTATUS st = BCryptFinishHash(rh, key, 32, 0);
                CHECK(st == STATUS_SUCCESS || st == STATUS_INVALID_PARAMETER, "race FinishHash out st=%#lx", (unsigned long)st);
                BCryptDestroyHash(rh);
            }
        }
        InterlockedExchange(&rctx.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }

    VirtualFree(twoPages, 0, MEM_RELEASE);
    VirtualFree(data, 0, MEM_RELEASE);
    VirtualFree(key, 0, MEM_RELEASE);
    if (hCmac) BCryptCloseAlgorithmProvider(hCmac, 0);
    BCryptCloseAlgorithmProvider(hMd2, 0);
    BCryptCloseAlgorithmProvider(hHmac, 0);
    BCryptCloseAlgorithmProvider(hSha, 0);
}

/* ---- 2. CLR-2 & WS-34 + guest-probe/OOM hardening in webservices_channel.cpp ---- */
typedef struct { WS_SECURITY_BINDING binding; void *credential; } TRANSPORT_BINDING_;
typedef struct { ULONG type; WS_STRING user, pass, domain; } WIN_CRED_;
typedef struct { ULONG type; void *cb; void *state; void *issuerCb; void *issuerState; } CUSTOM_CERT_CRED_;

static BYTE *g_noaccess_page = NULL;
static CERT_CONTEXT g_bad_der_cert;

static HRESULT WINAPI bad_der_cert_cb(void *state, const WS_ENDPOINT_ADDRESS *target,
                                      const WS_STRING *via, const void **cert, WS_ERROR *err)
{
    (void)state; (void)target; (void)via; (void)err;
    g_bad_der_cert.dwCertEncodingType = X509_ASN_ENCODING;
    g_bad_der_cert.pbCertEncoded = g_noaccess_page;
    g_bad_der_cert.cbCertEncoded = 64;
    g_bad_der_cert.pCertInfo = NULL;
    g_bad_der_cert.hCertStore = NULL;
    *cert = &g_bad_der_cert;
    return S_OK;
}

static WS_XML_STRING g_ws_act = WS_XML_STRING_VALUE("urn:h44:Op");
static WS_XML_STRING g_ws_loc = WS_XML_STRING_VALUE("Val");
static WS_XML_STRING g_ws_ns  = WS_XML_STRING_VALUE("urn:h44:ns");

typedef struct {
    SOCKET srv;
    volatile LONG conns;
    volatile LONG reqs;
    volatile LONG stop;
} Ws34Srv;

static int read_http_req(SOCKET c)
{
    char buf[4096];
    int total = 0, hdrEnd = -1, contentLen = 0;
    while (total < (int)sizeof(buf) - 1) {
        int n = recv(c, buf + total, (int)sizeof(buf) - 1 - total, 0);
        if (n <= 0) return -1;
        total += n;
        buf[total] = '\0';
        if (hdrEnd < 0) {
            char *p = strstr(buf, "\r\n\r\n");
            if (p) {
                hdrEnd = (int)(p - buf) + 4;
                char *cl = strstr(buf, "Content-Length:");
                if (!cl) cl = strstr(buf, "content-length:");
                if (cl && cl < p) contentLen = atoi(cl + 15);
            }
        }
        if (hdrEnd >= 0 && total >= hdrEnd + contentLen) return 1;
    }
    return -1;
}

static void send_soap_int(SOCKET c, int val)
{
    char body[512], resp[1024];
    int blen = snprintf(body, sizeof(body),
        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" "
        "xmlns:a=\"http://www.w3.org/2005/08/addressing\">"
        "<s:Header><a:Action s:mustUnderstand=\"1\">urn:h44:Op</a:Action></s:Header>"
        "<s:Body><Val xmlns=\"urn:h44:ns\">%d</Val></s:Body></s:Envelope>", val);
    int rlen = snprintf(resp, sizeof(resp),
        "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml; charset=utf-8\r\n"
        "Content-Length: %d\r\nConnection: keep-alive\r\n\r\n%s", blen, body);
    send(c, resp, rlen, 0);
}

typedef struct {
    Ws34Srv *s;
    SOCKET c;
} Ws34Conn;

static DWORD WINAPI ws34_conn_thread(void *arg)
{
    Ws34Conn *cc = (Ws34Conn *)arg;
    Ws34Srv *s = cc->s;
    SOCKET c = cc->c;
    free(cc);
    while (read_http_req(c) > 0) {
        LONG seq = InterlockedIncrement(&s->reqs);
        if (seq == 1) {
            /* Delay call #1 past client 100 ms receive-response timeout */
            Sleep(320);
        }
        send_soap_int(c, 100 + (int)seq);
        if (seq == 1) break;
    }
    closesocket(c);
    return 0;
}

static DWORD WINAPI ws34_server_thread(void *arg)
{
    Ws34Srv *s = (Ws34Srv *)arg;
    while (!InterlockedCompareExchange(&s->stop, 0, 0)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s->srv, &rfds);
        struct timeval tv = { 0, 100000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        SOCKET c = accept(s->srv, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        InterlockedIncrement(&s->conns);
        Ws34Conn *cc = (Ws34Conn *)malloc(sizeof(*cc));
        if (cc) {
            cc->s = s;
            cc->c = c;
            HANDLE ct = CreateThread(NULL, 0, ws34_conn_thread, cc, 0, NULL);
            if (ct) CloseHandle(ct);
            else { free(cc); closesocket(c); }
        } else {
            closesocket(c);
        }
    }
    return 0;
}

static void test_ws_channel_clr2_ws34_hardening(void)
{
    BYTE *roPage = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_noaccess_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(roPage != NULL && g_noaccess_page != NULL, "VirtualAlloc ro/noaccess");

    /* RO output pointer checks on WsCreate* */
    HMODULE hws = LoadLibraryA("webservices.dll");
    PFN_WsCreateServiceHost pWsCreateServiceHost = hws ? (PFN_WsCreateServiceHost)GetProcAddress(hws, "WsCreateServiceHost") : NULL;
    PFN_WsCreateMetadata pWsCreateMetadata = hws ? (PFN_WsCreateMetadata)GetProcAddress(hws, "WsCreateMetadata") : NULL;
    PFN_WsAbandonCall pWsAbandonCall = hws ? (PFN_WsAbandonCall)GetProcAddress(hws, "WsAbandonCall") : NULL;
    CHECK(WsCreateMessage(WS_ENVELOPE_VERSION_SOAP_1_2, WS_ADDRESSING_VERSION_1_0, NULL, 0, (WS_MESSAGE **)roPage, NULL) == E_INVALIDARG, "WsCreateMessage RO out");
    CHECK(WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, NULL, (WS_CHANNEL **)roPage, NULL) == E_INVALIDARG, "WsCreateChannel RO out");
    CHECK(WsCreateListener(WS_CHANNEL_TYPE_REPLY, WS_HTTP_CHANNEL_BINDING, NULL, 0, NULL, (WS_LISTENER **)roPage, NULL) == E_INVALIDARG, "WsCreateListener RO out");
    CHECK(WsCreateServiceProxy(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, NULL, 0, NULL, 0, (WS_SERVICE_PROXY **)roPage, NULL) == E_INVALIDARG, "WsCreateServiceProxy RO out");
    CHECK(pWsCreateServiceHost && pWsCreateServiceHost(NULL, 0, NULL, 0, (void **)roPage, NULL) == E_INVALIDARG, "WsCreateServiceHost RO out");
    CHECK(pWsCreateMetadata && pWsCreateMetadata(NULL, 0, (void **)roPage, NULL) == E_INVALIDARG, "WsCreateMetadata RO out");

    /* CLR-2: malformed NULL securityBindings / NULL properties / NOACCESS cred / huge OOM length */
    {
        WS_CHANNEL *ch = NULL;
        WS_SECURITY_DESCRIPTION badNull = { NULL, 1, NULL, 0 };
        CHECK(WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, &badNull, &ch, NULL) == E_INVALIDARG && !ch, "NULL securityBindings");

        TRANSPORT_BINDING_ sslBadProp = { { 1 /* SSL */, NULL, 1 }, NULL };
        WS_SECURITY_BINDING *bl1[1] = { &sslBadProp.binding };
        WS_SECURITY_DESCRIPTION sdBadProp = { bl1, 1, NULL, 0 };
        CHECK(WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, &sdBadProp, &ch, NULL) == E_INVALIDARG && !ch, "NULL binding properties");

        /* HTTP header auth with NOACCESS credential string */
        ULONG lvlNone = 1;
        WS_SECURITY_PROPERTY propNone = { WS_SECURITY_PROPERTY_TRANSPORT_PROTECTION_LEVEL, &lvlNone, sizeof(lvlNone) };
        WIN_CRED_ noaccCred = { 1, { 8, (WCHAR *)g_noaccess_page }, { 0, NULL }, { 0, NULL } };
        TRANSPORT_BINDING_ authBad = { { 3 /* HEADER_AUTH */, NULL, 0 }, &noaccCred };
        WS_SECURITY_BINDING *bl2[1] = { &authBad.binding };
        WS_SECURITY_DESCRIPTION sdNoacc = { bl2, 1, &propNone, 1 };
        CHECK(WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, &sdNoacc, &ch, NULL) == E_INVALIDARG && !ch, "NOACCESS auth cred");

        /* Huge bogus WS_STRING length -> E_OUTOFMEMORY or E_INVALIDARG (never abort!) */
        WIN_CRED_ hugeCred = { 1, { 0x7FFFFFFFu, (WCHAR *)roPage }, { 0, NULL }, { 0, NULL } };
        TRANSPORT_BINDING_ authHuge = { { 3 /* HEADER_AUTH */, NULL, 0 }, &hugeCred };
        WS_SECURITY_BINDING *bl3[1] = { &authHuge.binding };
        WS_SECURITY_DESCRIPTION sdHuge = { bl3, 1, &propNone, 1 };
        HRESULT hHuge = WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, &sdHuge, &ch, NULL);
        CHECK((hHuge == E_OUTOFMEMORY || hHuge == E_INVALIDARG) && !ch, "huge cred string hr=%#lx", (unsigned long)hHuge);

        /* CLR-2: SSL binding refused on http:// URL */
        TRANSPORT_BINDING_ sslOk = { { 1 /* SSL */, NULL, 0 }, NULL };
        WS_SECURITY_BINDING *bl4[1] = { &sslOk.binding };
        WS_SECURITY_DESCRIPTION sdSsl = { bl4, 1, NULL, 0 };
        CHECK(WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, &sdSsl, &ch, NULL) == S_OK && ch, "create SSL channel");
        WS_ENDPOINT_ADDRESS httpEp = { WS_STRING_VALUE(L"http://127.0.0.1:1/"), NULL, NULL, NULL };
        CHECK(WsOpenChannel(ch, &httpEp, NULL, NULL) == WS_E_BAD_URL_, "SSL channel rejects http://");
        /* RO property get check */
        CHECK(WsGetChannelProperty(ch, WS_CHANNEL_PROPERTY_STATE, roPage, sizeof(WS_CHANNEL_STATE), NULL) == E_INVALIDARG, "WsGetChannelProperty RO");
        WsFreeChannel(ch);

        /* Custom cert callback returning CERT_CONTEXT with PAGE_NOACCESS DER -> safe failure in ws_extract_cert_and_key */
        CUSTOM_CERT_CRED_ ccred = { 3 /* CUSTOM */, (void *)bad_der_cert_cb, NULL, NULL, NULL };
        TRANSPORT_BINDING_ sslCust = { { 1 /* SSL */, NULL, 0 }, &ccred };
        WS_SECURITY_BINDING *bl5[1] = { &sslCust.binding };
        WS_SECURITY_DESCRIPTION sdCust = { bl5, 1, NULL, 0 };
        ch = NULL;
        CHECK(WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, &sdCust, &ch, NULL) == S_OK && ch, "create SSL custom cert channel");
        WS_ENDPOINT_ADDRESS httpsEp = { WS_STRING_VALUE(L"https://127.0.0.1:1/"), NULL, NULL, NULL };
        HRESULT hCust = WsOpenChannel(ch, &httpsEp, NULL, NULL);
        CHECK(hCust == WS_E_SEC_SYS_FAILURE_, "custom cert NOACCESS DER hr=%#lx", (unsigned long)hCust);
        WsFreeChannel(ch);
    }

    /* WS-34: HTTP WsCall timeout closes connection; calls 2, 3, 4 get 102, 103, 104 without cross-call bleed */
    {
        SOCKET srv = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int salen = sizeof(sa);
        CHECK(srv != INVALID_SOCKET && bind(srv, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
              listen(srv, 8) == 0 && getsockname(srv, (struct sockaddr *)&sa, &salen) == 0, "WS-34 server listen");
        USHORT port = ntohs(sa.sin_port);

        Ws34Srv ctx = { srv, 0, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, ws34_server_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "WS-34 server thread");

        ULONG recvRespTo = 100;
        WS_CHANNEL_PROPERTY cprop = { WS_CHANNEL_PROPERTY_RECEIVE_RESPONSE_TIMEOUT, &recvRespTo, sizeof(recvRespTo) };
        WS_SERVICE_PROXY *px = NULL;
        CHECK(WsCreateServiceProxy(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, NULL, 0, &cprop, 1, &px, NULL) == S_OK && px, "WS-34 CreateProxy");

        WCHAR url[64];
        swprintf(url, 64, L"http://127.0.0.1:%u/", port);
        WS_ENDPOINT_ADDRESS ep = { { (ULONG)wcslen(url), url }, NULL, NULL, NULL };
        CHECK(WsOpenServiceProxy(px, &ep, NULL, NULL) == S_OK, "WS-34 OpenProxy");

        /* Test WsAbandonCall + RO property get on proxy */
        CHECK(WsGetServiceProxyProperty(px, WS_PROXY_PROPERTY_STATE, roPage, sizeof(WS_SERVICE_PROXY_STATE), NULL) == E_INVALIDARG, "WsGetServiceProxyProperty RO");
        CHECK(pWsAbandonCall && pWsAbandonCall(px, 777, NULL) == S_OK, "WsAbandonCall(777)");

        WS_ELEMENT_DESCRIPTION body = { &g_ws_loc, &g_ws_ns, WS_INT32_TYPE, NULL };
        WS_MESSAGE_DESCRIPTION md = { &g_ws_act, &body };
        WS_OPERATION_DESCRIPTION op = { 1, &md, &md, 0, 0, 2, NULL, NULL, WS_NON_RPC_LITERAL_OPERATION };
        WS_HEAP *heap = NULL;
        CHECK(WsCreateHeap(65536, 0, NULL, 0, &heap, NULL) == S_OK, "WsCreateHeap");

        /* Abandoned call ID returns WS_E_OPERATION_ABANDONED */
        {
            ULONG cid = 777;
            WS_CALL_PROPERTY cp = { WS_CALL_PROPERTY_CALL_ID, &cid, sizeof(cid) };
            INT32 inV = 0, outV = 0;
            const void *args[2] = { &inV, &outV };
            HRESULT ha = WsCall(px, &op, args, heap, &cp, 1, NULL, NULL);
            CHECK(ha == WS_E_ABANDONED_, "abandoned call hr=%#lx", (unsigned long)ha);
        }

        /* Call 1: server delays 320 ms > 100 ms timeout -> WS_E_OPERATION_TIMED_OUT */
        INT32 inV = 1, outV = 0;
        const void *args[2] = { &inV, &outV };
        HRESULT hr1 = WsCall(px, &op, args, heap, NULL, 0, NULL, NULL);
        CHECK(hr1 == WS_E_TIMED_OUT_, "WS-34 call 1 timed out: hr=%#lx", (unsigned long)hr1);

        /* Calls 2, 3, 4: must open a fresh connection and receive 102, 103, 104 (never 101!) */
        for (int k = 2; k <= 4; k++) {
            inV = k;
            outV = -1;
            HRESULT hrk = WsCall(px, &op, args, heap, NULL, 0, NULL, NULL);
            CHECK(hrk == S_OK && outV == 100 + k, "WS-34 call %d: hr=%#lx val=%d (expected %d)", k, (unsigned long)hrk, (int)outV, 100 + k);
        }
        CHECK(ctx.conns >= 2, "WS-34 expected >=2 connections after timeout teardown, got %ld", (long)ctx.conns);

        WsFreeHeap(heap);
        WsCloseServiceProxy(px, NULL, NULL);
        WsFreeServiceProxy(px);
        InterlockedExchange(&ctx.stop, 1);
        closesocket(srv);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }

    VirtualFree(roPage, 0, MEM_RELEASE);
    VirtualFree(g_noaccess_page, 0, MEM_RELEASE);
}

int main(void)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    test_cng_hash_h43_sni_06();
    test_ws_channel_clr2_ws34_hardening();

    if (g_fail) {
        printf("TEST_H44_P1_WS_CHAN_CNG_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H44_P1_WS_CHAN_CNG_1440 OK\n");
    return 0;
}
