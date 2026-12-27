/*
 * test_s122_net_cry_1440.c: Regression tests for Sweep-122 Wave A (7 confirmed Win11 26100 bugs):
 *   1. S122-OPEN-1  (S122-CSN-09): WSAIoctl(SIO_LOOPBACK_FAST_PATH) validates TCP-only (WSAEOPNOTSUPP on UDP)
 *                                  and non-NULL >= 4-byte readable input buffer (WSAEFAULT on NULL/short/bad)
 *   2. S122-OPEN-2  (S122-CSN-30): InitOnceExecuteOnce(&done, NULL, ..., &ctx) takes completed fast-path
 *                                  (TRUE, fills *ctx, preserves LastError); uninitialized + NULL fn fails 87
 *   3. S122-OPEN-13 (S122-CSN-02): CryptGenRandom(hp, 0, NULL) fails FALSE/87 while (hp, 0, bogus) succeeds 1/0
 *   4. S122-OPEN-14 (S122-CSN-02,33): BCryptHashData, BCryptFinishHash, BCryptDuplicateHash reject nonzero
 *                                  dwFlags with STATUS_INVALID_PARAMETER (0xC000000D) after handle lookup
 *   5. S122-OPEN-18 (S122-CSN-57): WSAAddressToStringW and WSAAddressToStringA clear WSAGetLastError() to 0
 *   6. S122-OPEN-19 (S122-CSN-61): WSADuplicateSocketW/A and WSASocketW/A dup path clear WSAGetLastError() to 0
 *   7. S122-OPEN-27 (S122-CSN-35): CertStrToNameA(..., NULL, ...) returns FALSE, sets *pcbEncoded=0, and
 *                                  preserves LastError (while CertStrToNameW(NULL) still succeeds 1/2/0)
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static const DWORD SEED = 0x13572468u;

#ifndef SIO_LOOPBACK_FAST_PATH
#define SIO_LOOPBACK_FAST_PATH 0x98000010u
#endif
#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE ((NTSTATUS)0xC0000008L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#endif

typedef LONG (WINAPI *fn_RtlRunOnceExecuteOnce)(PRTL_RUN_ONCE, PRTL_RUN_ONCE_INIT_FN, PVOID, PVOID *);

/* 1. S122-OPEN-1: WSAIoctl(SIO_LOOPBACK_FAST_PATH) */
static void test_sio_loopback_fast_path(void)
{
    SOCKET st = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET su = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(st != INVALID_SOCKET && su != INVALID_SOCKET, "socket tcp/udp");
    if (st == INVALID_SOCKET || su == INVALID_SOCKET) {
        if (st != INVALID_SOCKET) closesocket(st);
        if (su != INVALID_SOCKET) closesocket(su);
        return;
    }

    int opt = 1;
    DWORD cb = 0x77;
    WSASetLastError(SEED);
    int r = WSAIoctl(st, SIO_LOOPBACK_FAST_PATH, &opt, sizeof opt, NULL, 0, &cb, NULL, NULL);
    CHECK(r == 0 && cb == 0 && WSAGetLastError() == 0,
          "LFP tcp valid r=%d cb=%lu err=%d", r, (unsigned long)cb, WSAGetLastError());

    cb = 0x77;
    WSASetLastError(SEED);
    r = WSAIoctl(st, SIO_LOOPBACK_FAST_PATH, NULL, 0, NULL, 0, &cb, NULL, NULL);
    CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && cb == 0x77,
          "LFP tcp NULL r=%d cb=%lu err=%d", r, (unsigned long)cb, WSAGetLastError());

    cb = 0x77;
    WSASetLastError(SEED);
    r = WSAIoctl(st, SIO_LOOPBACK_FAST_PATH, &opt, 2, NULL, 0, &cb, NULL, NULL);
    CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && cb == 0x77,
          "LFP tcp short r=%d cb=%lu err=%d", r, (unsigned long)cb, WSAGetLastError());

    cb = 0x77;
    WSASetLastError(SEED);
    r = WSAIoctl(st, SIO_LOOPBACK_FAST_PATH, (void *)(uintptr_t)0x1234, sizeof opt, NULL, 0, &cb, NULL, NULL);
    CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "LFP tcp bad ptr r=%d err=%d", r, WSAGetLastError());

    cb = 0x77;
    WSASetLastError(SEED);
    r = WSAIoctl(su, SIO_LOOPBACK_FAST_PATH, &opt, sizeof opt, NULL, 0, &cb, NULL, NULL);
    CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSAEOPNOTSUPP && cb == 0x77,
          "LFP udp valid r=%d cb=%lu err=%d", r, (unsigned long)cb, WSAGetLastError());

    cb = 0x77;
    WSASetLastError(SEED);
    r = WSAIoctl(su, SIO_LOOPBACK_FAST_PATH, NULL, 0, NULL, 0, &cb, NULL, NULL);
    CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSAEOPNOTSUPP && cb == 0x77,
          "LFP udp NULL r=%d cb=%lu err=%d", r, (unsigned long)cb, WSAGetLastError());

    closesocket(st);
    closesocket(su);
}

/* 2. S122-OPEN-2: InitOnceExecuteOnce completed fast-path with NULL fn */
static BOOL CALLBACK init_once_retry_cb(PINIT_ONCE once, PVOID param, PVOID *ctx)
{
    (void)once;
    int *calls = (int *)param;
    (*calls)++;
    if (*calls == 1) {
        SetLastError(ERROR_GEN_FAILURE);
        return FALSE;
    }
    *ctx = (void *)(uintptr_t)0x1234;
    return TRUE;
}

static void test_initonce_completed_null_fn(void)
{
    INIT_ONCE io = INIT_ONCE_STATIC_INIT;
    void *ctx = (void *)(uintptr_t)0xDEAD;
    int calls = 0;

    /* NULL INIT_ONCE fails 87 */
    SetLastError(SEED);
    BOOL ok = InitOnceExecuteOnce(NULL, init_once_retry_cb, &calls, &ctx);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
          "InitOnce NULL once ok=%d err=%lu", ok, (unsigned long)GetLastError());

    /* Uninitialized INIT_ONCE + NULL fn fails 87 and leaves io uninitialized */
    SetLastError(SEED);
    ok = InitOnceExecuteOnce(&io, NULL, NULL, &ctx);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
          "InitOnce uninit NULL fn ok=%d err=%lu", ok, (unsigned long)GetLastError());

    /* First real attempt fails, second succeeds */
    ok = InitOnceExecuteOnce(&io, init_once_retry_cb, &calls, &ctx);
    CHECK(!ok && calls == 1, "InitOnce first fail ok=%d calls=%d", ok, calls);
    ctx = NULL;
    ok = InitOnceExecuteOnce(&io, init_once_retry_cb, &calls, &ctx);
    CHECK(ok && calls == 2 && ctx == (void *)(uintptr_t)0x1234,
          "InitOnce retry ok=%d calls=%d ctx=%p", ok, calls, ctx);

    /* Completed INIT_ONCE + NULL fn succeeds, fills *ctx, preserves LastError */
    ctx = NULL;
    SetLastError(0);
    ok = InitOnceExecuteOnce(&io, NULL, NULL, &ctx);
    CHECK(ok && GetLastError() == 0 && ctx == (void *)(uintptr_t)0x1234 && calls == 2,
          "InitOnce done NULL fn (le=0) ok=%d err=%lu ctx=%p", ok, (unsigned long)GetLastError(), ctx);

    ctx = NULL;
    SetLastError(SEED);
    ok = InitOnceExecuteOnce(&io, NULL, NULL, &ctx);
    CHECK(ok && GetLastError() == SEED && ctx == (void *)(uintptr_t)0x1234,
          "InitOnce done NULL fn (le=SEED) ok=%d err=%lu ctx=%p", ok, (unsigned long)GetLastError(), ctx);

    ok = InitOnceExecuteOnce(&io, NULL, NULL, NULL);
    CHECK(ok, "InitOnce done NULL fn & NULL ctx ok=%d", ok);

    /* Sibling: RtlRunOnceExecuteOnce on completed INIT_ONCE with NULL fn */
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    fn_RtlRunOnceExecuteOnce pRtlRunOnceExecuteOnce =
        ntdll ? (fn_RtlRunOnceExecuteOnce)GetProcAddress(ntdll, "RtlRunOnceExecuteOnce") : NULL;
    if (pRtlRunOnceExecuteOnce) {
        ctx = NULL;
        SetLastError(SEED);
        LONG st = pRtlRunOnceExecuteOnce(&io, NULL, NULL, &ctx);
        CHECK(st == 0 && ctx == (void *)(uintptr_t)0x1234 && GetLastError() == SEED,
              "RtlRunOnceExecuteOnce done NULL fn st=%08lX ctx=%p err=%lu",
              (unsigned long)st, ctx, (unsigned long)GetLastError());
    }
}

/* 3. S122-OPEN-13: CryptGenRandom(hp, 0, NULL) vs (hp, 0, bogus) */
static void test_crypt_gen_random(void)
{
    HCRYPTPROV hp = 0;
    BOOL ok = CryptAcquireContextW(&hp, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
    CHECK(ok && hp != 0, "CryptAcquireContextW ok=%d err=%lu", ok, (unsigned long)GetLastError());
    if (!ok) return;

    SetLastError(SEED);
    ok = CryptGenRandom(hp, 0, NULL);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
          "CryptGenRandom(0, NULL) ok=%d err=%lu", ok, (unsigned long)GetLastError());

    SetLastError(0);
    ok = CryptGenRandom(hp, 0, (BYTE *)(uintptr_t)0x1234);
    CHECK(ok && GetLastError() == 0,
          "CryptGenRandom(0, bogus) ok=%d err=%lu", ok, (unsigned long)GetLastError());

    SetLastError(SEED);
    ok = CryptGenRandom(hp, 16, NULL);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
          "CryptGenRandom(16, NULL) ok=%d err=%lu", ok, (unsigned long)GetLastError());

    BYTE buf[16] = {0};
    ok = CryptGenRandom(hp, sizeof buf, buf);
    CHECK(ok, "CryptGenRandom(16, valid) ok=%d err=%lu", ok, (unsigned long)GetLastError());

    CryptReleaseContext(hp, 0);
}

/* 4. S122-OPEN-14: BCryptHashData, BCryptFinishHash, BCryptDuplicateHash nonzero dwFlags */
static void test_bcrypt_hash_flags(void)
{
    BCRYPT_ALG_HANDLE ha = NULL;
    NTSTATUS st = BCryptOpenAlgorithmProvider(&ha, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    CHECK(st == STATUS_SUCCESS && ha != NULL, "BCryptOpenAlgorithmProvider st=%08lX", (unsigned long)st);
    if (st != STATUS_SUCCESS) return;

    BCRYPT_HASH_HANDLE hh = NULL;
    st = BCryptCreateHash(ha, &hh, NULL, 0, NULL, 0, 0);
    CHECK(st == STATUS_SUCCESS && hh != NULL, "BCryptCreateHash st=%08lX", (unsigned long)st);
    if (st != STATUS_SUCCESS) {
        BCryptCloseAlgorithmProvider(ha, 0);
        return;
    }

    BYTE dummy[4] = { 'a', 'b', 'c', 'd' };
    BYTE dig[32] = {0};
    BCRYPT_HASH_HANDLE hdup = NULL;

    /* Invalid handle still takes precedence over nonzero flags */
    CHECK(BCryptHashData(NULL, dummy, 0, 1) == STATUS_INVALID_HANDLE, "BCryptHashData NULL h + flag");
    CHECK(BCryptFinishHash(NULL, dig, 32, 1) == STATUS_INVALID_HANDLE, "BCryptFinishHash NULL h + flag");
    CHECK(BCryptDuplicateHash(NULL, &hdup, NULL, 0, 1) == STATUS_INVALID_HANDLE, "BCryptDuplicateHash NULL h + flag");

    /* Zero-length NULL/bogus buffer with flags==0 still succeeds */
    CHECK(BCryptHashData(hh, NULL, 0, 0) == STATUS_SUCCESS, "BCryptHashData(0, NULL, 0)");
    CHECK(BCryptHashData(hh, (BYTE *)(uintptr_t)0x1234, 0, 0) == STATUS_SUCCESS, "BCryptHashData(0, bogus, 0)");

    /* Nonzero flags fail STATUS_INVALID_PARAMETER without corrupting hash state */
    st = BCryptHashData(hh, dummy, 0, 1);
    CHECK(st == STATUS_INVALID_PARAMETER, "BCryptHashData flag=1 st=%08lX", (unsigned long)st);
    st = BCryptHashData(hh, dummy, 4, 0x80000000u);
    CHECK(st == STATUS_INVALID_PARAMETER, "BCryptHashData flag=0x80000000 st=%08lX", (unsigned long)st);

    st = BCryptDuplicateHash(hh, &hdup, NULL, 0, 1);
    CHECK(st == STATUS_INVALID_PARAMETER && hdup == NULL,
          "BCryptDuplicateHash flag=1 st=%08lX", (unsigned long)st);

    st = BCryptFinishHash(hh, dig, 32, 1);
    CHECK(st == STATUS_INVALID_PARAMETER, "BCryptFinishHash flag=1 st=%08lX", (unsigned long)st);

    /* Hash is still clean and produces empty SHA-256 (e3 b0 c4 42 ...) */
    st = BCryptFinishHash(hh, dig, 32, 0);
    CHECK(st == STATUS_SUCCESS && dig[0] == 0xe3 && dig[1] == 0xb0 && dig[2] == 0xc4 && dig[3] == 0x42,
          "BCryptFinishHash empty sha256 st=%08lX %02x%02x%02x%02x",
          (unsigned long)st, dig[0], dig[1], dig[2], dig[3]);

    /* Post-finish: double finish -> INVALID_HANDLE; finish w/ flag -> INVALID_PARAMETER; dup finished -> SUCCESS */
    CHECK(BCryptFinishHash(hh, dig, 32, 0) == STATUS_INVALID_HANDLE, "BCryptFinishHash twice");
    CHECK(BCryptFinishHash(hh, dig, 32, 1) == STATUS_INVALID_PARAMETER, "BCryptFinishHash finished + flag");
    BCRYPT_HASH_HANDLE hfin = NULL;
    st = BCryptDuplicateHash(hh, &hfin, NULL, 0, 0);
    CHECK(st == STATUS_SUCCESS && hfin != NULL, "BCryptDuplicateHash finished st=%08lX", (unsigned long)st);
    if (hfin) BCryptDestroyHash(hfin);

    /* Mid-stream duplicate fork still works */
    BCRYPT_HASH_HANDLE h1 = NULL, h2 = NULL;
    CHECK(BCryptCreateHash(ha, &h1, NULL, 0, NULL, 0, 0) == STATUS_SUCCESS, "CreateHash h1");
    if (h1) {
        BYTE a = 'a', b = 'b', c = 'c', d1[32], d2[32];
        CHECK(BCryptHashData(h1, &a, 1, 0) == STATUS_SUCCESS, "HashData a");
        CHECK(BCryptDuplicateHash(h1, &h2, NULL, 0, 0) == STATUS_SUCCESS && h2 != NULL, "DuplicateHash fork");
        if (h2) {
            CHECK(BCryptHashData(h1, &b, 1, 0) == STATUS_SUCCESS, "HashData b");
            CHECK(BCryptHashData(h2, &c, 1, 0) == STATUS_SUCCESS, "HashData c");
            CHECK(BCryptFinishHash(h1, d1, 32, 0) == STATUS_SUCCESS, "Finish h1");
            CHECK(BCryptFinishHash(h2, d2, 32, 0) == STATUS_SUCCESS, "Finish h2");
            CHECK(memcmp(d1, d2, 32) != 0, "forked hashes differ");
            BCryptDestroyHash(h2);
        }
        BCryptDestroyHash(h1);
    }

    BCryptDestroyHash(hh);
    BCryptCloseAlgorithmProvider(ha, 0);
}

/* 5. S122-OPEN-18: WSAAddressToStringW and WSAAddressToStringA clear WSAGetLastError() */
static void test_wsa_address_to_string_lasterror(void)
{
    struct sockaddr_in6 sa6;
    memset(&sa6, 0, sizeof sa6);
    INT l6 = sizeof sa6;
    CHECK(WSAStringToAddressW((LPWSTR)L"[fe80::1%5]:443", AF_INET6, NULL, (LPSOCKADDR)&sa6, &l6) == 0,
          "WSAStringToAddressW v6");

    WCHAR wbuf[64];
    DWORD wlen = 4;
    CHECK(WSAAddressToStringW((LPSOCKADDR)&sa6, sizeof sa6, NULL, wbuf, &wlen) == SOCKET_ERROR &&
          WSAGetLastError() == WSAEFAULT && wlen == 16,
          "WSAAddressToStringW short len=%lu err=%d", (unsigned long)wlen, WSAGetLastError());

    wlen = 64;
    WSASetLastError(SEED);
    int r = WSAAddressToStringW((LPSOCKADDR)&sa6, sizeof sa6, NULL, wbuf, &wlen);
    CHECK(r == 0 && WSAGetLastError() == 0 && wlen == 16 && wcscmp(wbuf, L"[fe80::1%5]:443") == 0,
          "WSAAddressToStringW v6 r=%d err=%d len=%lu", r, WSAGetLastError(), (unsigned long)wlen);

    char abuf[64];
    DWORD alen = 64;
    WSASetLastError(SEED);
    r = WSAAddressToStringA((LPSOCKADDR)&sa6, sizeof sa6, NULL, abuf, &alen);
    CHECK(r == 0 && WSAGetLastError() == 0 && alen == 16 && strcmp(abuf, "[fe80::1%5]:443") == 0,
          "WSAAddressToStringA v6 r=%d err=%d len=%lu", r, WSAGetLastError(), (unsigned long)alen);

    struct sockaddr_in sa4;
    memset(&sa4, 0, sizeof sa4);
    sa4.sin_family = AF_INET;
    sa4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa4.sin_port = htons(8080);

    wlen = 64;
    WSASetLastError(SEED);
    r = WSAAddressToStringW((LPSOCKADDR)&sa4, sizeof sa4, NULL, wbuf, &wlen);
    CHECK(r == 0 && WSAGetLastError() == 0 && wcscmp(wbuf, L"127.0.0.1:8080") == 0,
          "WSAAddressToStringW v4 r=%d err=%d", r, WSAGetLastError());

    alen = 64;
    WSASetLastError(SEED);
    r = WSAAddressToStringA((LPSOCKADDR)&sa4, sizeof sa4, NULL, abuf, &alen);
    CHECK(r == 0 && WSAGetLastError() == 0 && strcmp(abuf, "127.0.0.1:8080") == 0,
          "WSAAddressToStringA v4 r=%d err=%d", r, WSAGetLastError());
}

/* 6. S122-OPEN-19: WSADuplicateSocketW/A and WSASocketW/A dup path clear WSAGetLastError() */
static void test_wsa_duplicate_socket_lasterror(void)
{
    SOCKET lis = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(lis != INVALID_SOCKET && cli != INVALID_SOCKET, "dup sockets");
    if (lis == INVALID_SOCKET || cli == INVALID_SOCKET) {
        if (lis != INVALID_SOCKET) closesocket(lis);
        if (cli != INVALID_SOCKET) closesocket(cli);
        return;
    }

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    int sal = sizeof sa;
    CHECK(bind(lis, (struct sockaddr *)&sa, sizeof sa) == 0 &&
          getsockname(lis, (struct sockaddr *)&sa, &sal) == 0 &&
          listen(lis, 4) == 0 &&
          connect(cli, (struct sockaddr *)&sa, sizeof sa) == 0, "tcp loopback connect");
    SOCKET acc = accept(lis, NULL, NULL);
    CHECK(acc != INVALID_SOCKET, "accept");
    if (acc != INVALID_SOCKET) {
        WSAPROTOCOL_INFOW piw;
        memset(&piw, 0, sizeof piw);
        CHECK(WSADuplicateSocketW(cli, 0, &piw) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
              "WSADuplicateSocketW pid=0 err=%d", WSAGetLastError());

        WSASetLastError(SEED);
        int r = WSADuplicateSocketW(cli, GetCurrentProcessId(), &piw);
        CHECK(r == 0 && WSAGetLastError() == 0,
              "WSADuplicateSocketW r=%d err=%d", r, WSAGetLastError());

        WSASetLastError(SEED);
        SOCKET c2 = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO,
                               &piw, 0, WSA_FLAG_OVERLAPPED);
        CHECK(c2 != INVALID_SOCKET && WSAGetLastError() == 0,
              "WSASocketW dup c2=%d err=%d", c2 != INVALID_SOCKET, WSAGetLastError());
        if (c2 != INVALID_SOCKET) {
            char buf[8] = {0};
            CHECK(send(acc, "HI", 2, 0) == 2 && recv(c2, buf, 2, 0) == 2 && memcmp(buf, "HI", 2) == 0,
                  "WSASocketW dup data");
            closesocket(c2);
        }

        WSAPROTOCOL_INFOA pia;
        memset(&pia, 0, sizeof pia);
        WSASetLastError(SEED);
        r = WSADuplicateSocketA(cli, GetCurrentProcessId(), &pia);
        CHECK(r == 0 && WSAGetLastError() == 0,
              "WSADuplicateSocketA r=%d err=%d", r, WSAGetLastError());

        WSASetLastError(SEED);
        SOCKET c3 = WSASocketA(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO,
                               &pia, 0, WSA_FLAG_OVERLAPPED);
        CHECK(c3 != INVALID_SOCKET && WSAGetLastError() == 0,
              "WSASocketA dup c3=%d err=%d", c3 != INVALID_SOCKET, WSAGetLastError());
        if (c3 != INVALID_SOCKET) {
            char buf[8] = {0};
            CHECK(send(acc, "OK", 2, 0) == 2 && recv(c3, buf, 2, 0) == 2 && memcmp(buf, "OK", 2) == 0,
                  "WSASocketA dup data");
            closesocket(c3);
        }
        closesocket(acc);
    }

    closesocket(cli);
    closesocket(lis);
}

/* 7. S122-OPEN-27: CertStrToNameA(NULL) zeros *pcbEncoded and preserves LastError */
static void test_cert_str_to_name_null(void)
{
    BYTE der[64];
    DWORD cbw = sizeof der;
    SetLastError(SEED);
    BOOL ok = CertStrToNameW(X509_ASN_ENCODING, NULL, CERT_X500_NAME_STR, NULL, der, &cbw, NULL);
    CHECK(ok && cbw == 2 && der[0] == 0x30 && der[1] == 0x00 && GetLastError() == 0,
          "CertStrToNameW(NULL) ok=%d cb=%lu err=%lu", ok, (unsigned long)cbw, (unsigned long)GetLastError());

    DWORD cba = sizeof der;
    SetLastError(0);
    ok = CertStrToNameA(X509_ASN_ENCODING, NULL, CERT_X500_NAME_STR, NULL, der, &cba, NULL);
    CHECK(!ok && cba == 0 && GetLastError() == 0,
          "CertStrToNameA(NULL, le=0) ok=%d cb=%lu err=%lu", ok, (unsigned long)cba, (unsigned long)GetLastError());

    cba = sizeof der;
    const char *err_a = (const char *)(uintptr_t)0x1;
    SetLastError(SEED);
    ok = CertStrToNameA(X509_ASN_ENCODING, NULL, CERT_X500_NAME_STR, NULL, der, &cba, &err_a);
    CHECK(!ok && cba == 0 && err_a == NULL && GetLastError() == SEED,
          "CertStrToNameA(NULL, le=SEED) ok=%d cb=%lu err_a=%p err=%lu",
          ok, (unsigned long)cba, (const void *)err_a, (unsigned long)GetLastError());

    SetLastError(SEED);
    ok = CertStrToNameA(X509_ASN_ENCODING, NULL, CERT_X500_NAME_STR, NULL, der, NULL, NULL);
    CHECK(!ok && GetLastError() == SEED,
          "CertStrToNameA(NULL, len=NULL) ok=%d err=%lu", ok, (unsigned long)GetLastError());

    cba = sizeof der;
    ok = CertStrToNameA(X509_ASN_ENCODING, "CN=Test", CERT_X500_NAME_STR, NULL, der, &cba, NULL);
    CHECK(ok && cba > 2 && GetLastError() == 0,
          "CertStrToNameA(CN=Test) ok=%d cb=%lu err=%lu", ok, (unsigned long)cba, (unsigned long)GetLastError());
}

int main(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    test_sio_loopback_fast_path();
    test_initonce_completed_null_fn();
    test_crypt_gen_random();
    test_bcrypt_hash_flags();
    test_wsa_address_to_string_lasterror();
    test_wsa_duplicate_socket_lasterror();
    test_cert_str_to_name_null();

    WSACleanup();
    if (g_fail) {
        printf("TEST_S122_NET_CRY_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_S122_NET_CRY_1440 OK\n");
    return 0;
}
