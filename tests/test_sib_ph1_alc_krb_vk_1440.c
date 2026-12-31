/*
 * Regression test for PerfHunt 1 + Sibling wave w1440-sib-ph1-alc-krb-vk:
 *   1. SIB-PH1-ALC-03 (p4_satellites.cpp): Kerberos cryptdll AES-128/256 cached CBC & ECB
 *      (rem == 0 and CBC-CS3 rem != 0, in-place, multi-packet IV reset, concurrent reuse,
 *      error recovery) + HMAC-SHA1-96 single reusable EVP_MD_CTX + RFC 2104 vector.
 *   2. PH1-ABI-01 (process.cpp, clock_sync.h): QueryUnbiasedInterruptTimePrecise monotonicity,
 *      coherence with QueryInterruptTimePrecise, and live TITANIA_TEST_SUSPEND_OFFSET_MS resume
 *      tracking ("resume" mode).
 *   3. PH1-ION-13 (ws2_32_ext.cpp, ws2_32.cpp): ConnectEx loopback connect with initial payload,
 *      non-blocking async EADDRNOTAVAIL retry after DisconnectEx(TF_REUSE_SOCKET) (caller does
 *      not stall 80 ms synchronously), and CancelIoEx cancellation of pending retry.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;

typedef struct {
    ULONG CheckSumType;
    ULONG CheckSumSize;
    ULONG Attributes;
    NTSTATUS (WINAPI *Initialize)(ULONG, void **);
    NTSTATUS (WINAPI *Sum)(void *, ULONG, const BYTE *);
    NTSTATUS (WINAPI *Finalize)(void *, BYTE *);
    NTSTATUS (WINAPI *Finish)(void **);
    void *InitializeEx;
    NTSTATUS (WINAPI *InitializeEx2)(const BYTE *, ULONG, ULONG, ULONG, void **);
} CSUM_FN_;

typedef struct {
    ULONG EncryptionType;
    ULONG BlockSize;
    ULONG ExportableEncryptionType;
    ULONG KeySize;
    ULONG HeaderSize;
    ULONG PreferredCheckSum;
    ULONG Attributes;
    LPCWSTR Name;
    NTSTATUS (WINAPI *Initialize)(const BYTE *, ULONG, ULONG, void **);
    NTSTATUS (WINAPI *Encrypt)(void *, const BYTE *, ULONG, BYTE *, ULONG *);
    NTSTATUS (WINAPI *Decrypt)(void *, const BYTE *, ULONG, BYTE *, ULONG *);
    NTSTATUS (WINAPI *Finish)(void **);
} CSYS_FN_;

typedef struct {
    CSYS_FN_ *cs;
    void *ctx;
    int tid;
    volatile LONG fail;
} krb_thr_arg;

static DWORD WINAPI krb_concurrent_worker(void *arg)
{
    krb_thr_arg *a = (krb_thr_arg *)arg;
    const ULONG lens[] = { 16, 17, 31, 32, 33, 47, 64, 79 };
    for (int iter = 0; iter < 40; iter++) {
        ULONG n = lens[(iter + a->tid) % (sizeof(lens) / sizeof(lens[0]))];
        BYTE pt[128], ct[128], dec[128];
        for (ULONG i = 0; i < n; i++) pt[i] = (BYTE)((iter * 31 + a->tid * 7 + (int)i) & 0xFF);
        ULONG olen = 0;
        if (a->cs->Encrypt(a->ctx, pt, n, ct, &olen) != 0 || olen != n) {
            InterlockedIncrement(&a->fail);
            return 1;
        }
        olen = 0;
        if (a->cs->Decrypt(a->ctx, ct, n, dec, &olen) != 0 || olen != n || memcmp(dec, pt, n) != 0) {
            InterlockedIncrement(&a->fail);
            return 1;
        }
    }
    return 0;
}

static void test_kerberos_cached_ctx(void)
{
    HMODULE cd = LoadLibraryA("cryptdll.dll");
    CHECK(cd != NULL, "LoadLibraryA(cryptdll.dll)");
    if (!cd) return;

    typedef NTSTATUS (WINAPI *loc_csum_t)(ULONG, CSUM_FN_ **);
    typedef NTSTATUS (WINAPI *loc_csys_t)(ULONG, CSYS_FN_ **);
    loc_csum_t pCSum = (loc_csum_t)(void *)GetProcAddress(cd, "CDLocateCheckSum");
    loc_csys_t pCSys = (loc_csys_t)(void *)GetProcAddress(cd, "CDLocateCSystem");
    CHECK(pCSum && pCSys, "cryptdll exports");
    if (!pCSum || !pCSys) return;

    /* 1. AES-128 (etype 17) and AES-256 (etype 18): CBC + CBC-CS3 + IV reset + in-place + error recovery + concurrency */
    const ULONG etypes[2] = { 17, 18 };
    const ULONG klens[2]  = { 16, 32 };
    const ULONG sizes[]   = { 16, 17, 19, 31, 32, 33, 47, 48, 64, 65, 100, 256 };
    for (int e = 0; e < 2; e++) {
        CSYS_FN_ *cs = NULL;
        CHECK(pCSys(etypes[e], &cs) == 0 && cs != NULL, "CDLocateCSystem(%lu)", etypes[e]);
        if (!cs) continue;

        BYTE key[32];
        for (ULONG i = 0; i < klens[e]; i++) key[i] = (BYTE)(0xA0 + e * 0x10 + i);
        void *ctx = NULL;
        void *ref_ctx = NULL;
        CHECK(cs->Initialize(key, klens[e], 0, &ctx) == 0 && ctx != NULL, "AES%lu init", klens[e] * 8);
        if (!ctx) continue;

        /* Test every length twice on reused ctx and compare against a fresh reference ctx */
        for (size_t si = 0; si < sizeof(sizes) / sizeof(sizes[0]); si++) {
            ULONG n = sizes[si];
            BYTE pt[256], ct1[256], ct2[256], ct_ref[256], dec1[256], dec2[256], inplace[256];
            for (ULONG i = 0; i < n; i++) pt[i] = (BYTE)((i * 13 + si * 7 + e * 3) & 0xFF);

            ULONG o1 = 0, o2 = 0, oref = 0;
            CHECK(cs->Encrypt(ctx, pt, n, ct1, &o1) == 0 && o1 == n, "AES%lu enc1 len=%lu", klens[e] * 8, n);
            CHECK(cs->Encrypt(ctx, pt, n, ct2, &o2) == 0 && o2 == n, "AES%lu enc2 len=%lu", klens[e] * 8, n);
            CHECK(memcmp(ct1, ct2, n) == 0, "AES%lu cached IV reset len=%lu", klens[e] * 8, n);
            CHECK(memcmp(ct1, pt, n) != 0, "AES%lu ciphertext differs from plaintext len=%lu", klens[e] * 8, n);

            /* Compare against brand-new ctx to guarantee cached key schedule/IV matches fresh ctx */
            CHECK(cs->Initialize(key, klens[e], 0, &ref_ctx) == 0 && ref_ctx != NULL, "AES%lu ref init", klens[e] * 8);
            if (ref_ctx) {
                CHECK(cs->Encrypt(ref_ctx, pt, n, ct_ref, &oref) == 0 && oref == n && memcmp(ct1, ct_ref, n) == 0,
                      "AES%lu cached vs fresh parity len=%lu", klens[e] * 8, n);
                CHECK(cs->Finish(&ref_ctx) == 0 && ref_ctx == NULL, "AES%lu ref finish", klens[e] * 8);
            }

            /* Decrypt twice on reused ctx */
            o1 = o2 = 0;
            CHECK(cs->Decrypt(ctx, ct1, n, dec1, &o1) == 0 && o1 == n && memcmp(dec1, pt, n) == 0,
                  "AES%lu dec1 len=%lu", klens[e] * 8, n);
            CHECK(cs->Decrypt(ctx, ct1, n, dec2, &o2) == 0 && o2 == n && memcmp(dec2, pt, n) == 0,
                  "AES%lu dec2 len=%lu", klens[e] * 8, n);

            /* In-place encrypt & decrypt (in == out) */
            memcpy(inplace, pt, n);
            o1 = 0;
            CHECK(cs->Encrypt(ctx, inplace, n, inplace, &o1) == 0 && o1 == n && memcmp(inplace, ct1, n) == 0,
                  "AES%lu in-place enc len=%lu", klens[e] * 8, n);
            o1 = 0;
            CHECK(cs->Decrypt(ctx, inplace, n, inplace, &o1) == 0 && o1 == n && memcmp(inplace, pt, n) == 0,
                  "AES%lu in-place dec len=%lu", klens[e] * 8, n);
        }

        /* Error recovery + PAGE_GUARD/unmapped-tail fault safety (no EVP_CIPHER_CTX/KrbCtxPtr leak) */
        {
            BYTE buf[32] = { 1, 2, 3, 4 };
            BYTE ct[32] = { 0 }, dec[32] = { 0 };
            ULONG olen = 0;
            CHECK(cs->Encrypt(ctx, buf, 15, ct, &olen) == (NTSTATUS)0xC000000D, "AES short len rejected");
            CHECK(cs->Encrypt(ctx, NULL, 16, ct, &olen) == (NTSTATUS)0xC000000D, "AES NULL in rejected");
            CHECK(cs->Decrypt(ctx, buf, 16, NULL, &olen) == (NTSTATUS)0xC000000D, "AES NULL out rejected");

            BYTE *vp = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(vp != NULL, "VirtualAlloc guard test");
            if (vp) {
                DWORD oldp = 0;
                memset(vp, 0x5A, 4096);
                CHECK(VirtualProtect(vp + 4096, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect PAGE_GUARD");
                /* Straddle into PAGE_GUARD on both rem == 0 (32 B) and CBC-CS3 rem != 0 (37 B) */
                CHECK(cs->Encrypt(ctx, vp + 4096 - 16, 32, ct, &olen) == (NTSTATUS)0xC000000D, "AES PAGE_GUARD in rem==0");
                CHECK(VirtualProtect(vp + 4096, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "re-arm PAGE_GUARD 1");
                CHECK(cs->Encrypt(ctx, buf, 32, vp + 4096 - 16, &olen) == (NTSTATUS)0xC000000D, "AES PAGE_GUARD out rem==0");
                CHECK(VirtualProtect(vp + 4096, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "re-arm PAGE_GUARD 2");
                CHECK(cs->Encrypt(ctx, vp + 4096 - 16, 37, vp, &olen) == (NTSTATUS)0xC000000D, "AES PAGE_GUARD in CS3");
                CHECK(VirtualProtect(vp + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect PAGE_NOACCESS");
                CHECK(cs->Decrypt(ctx, vp + 4096 - 16, 37, vp, &olen) == (NTSTATUS)0xC000000D, "AES PAGE_NOACCESS in CS3");
                CHECK(cs->Encrypt(ctx, vp, 37, vp + 4096 - 16, &olen) == (NTSTATUS)0xC000000D, "AES PAGE_NOACCESS out CS3");
                VirtualFree(vp, 0, MEM_RELEASE);
            }

            /* Multi-chunk (> 4096 B) CBC & CBC-CS3 round-trip after faults proves cached ctx is intact */
            {
                static BYTE big_pt[5000], big_ct[5000], big_dec[5000];
                for (int bi = 0; bi < 5000; bi++) big_pt[bi] = (BYTE)((bi * 29 + e) & 0xFF);
                ULONG blen = 0;
                CHECK(cs->Encrypt(ctx, big_pt, 4128, big_ct, &blen) == 0 && blen == 4128, "AES multi-chunk CBC enc");
                CHECK(cs->Decrypt(ctx, big_ct, 4128, big_dec, &blen) == 0 && blen == 4128 && memcmp(big_dec, big_pt, 4128) == 0,
                      "AES multi-chunk CBC dec");
                CHECK(cs->Encrypt(ctx, big_pt, 4141, big_ct, &blen) == 0 && blen == 4141, "AES multi-chunk CS3 enc");
                CHECK(cs->Decrypt(ctx, big_ct, 4141, big_dec, &blen) == 0 && blen == 4141 && memcmp(big_dec, big_pt, 4141) == 0,
                      "AES multi-chunk CS3 dec");
            }

            CHECK(cs->Encrypt(ctx, buf, 19, ct, &olen) == 0 && olen == 19, "AES enc after error");
            CHECK(cs->Decrypt(ctx, ct, 19, dec, &olen) == 0 && olen == 19 && memcmp(dec, buf, 19) == 0,
                  "AES dec after error");
        }

        /* Concurrent reuse across 4 threads on the SAME KrbCtx */
        {
            HANDLE th[4];
            krb_thr_arg args[4];
            for (int t = 0; t < 4; t++) {
                args[t].cs = cs;
                args[t].ctx = ctx;
                args[t].tid = t;
                args[t].fail = 0;
                th[t] = CreateThread(NULL, 0, krb_concurrent_worker, &args[t], 0, NULL);
                CHECK(th[t] != NULL, "CreateThread krb %d", t);
            }
            WaitForMultipleObjects(4, th, TRUE, 10000);
            for (int t = 0; t < 4; t++) {
                CHECK(args[t].fail == 0, "AES%lu concurrent worker %d fail=%ld", klens[e] * 8, t, args[t].fail);
                CloseHandle(th[t]);
            }
        }

        CHECK(cs->Finish(&ctx) == 0 && ctx == NULL, "AES%lu finish", klens[e] * 8);
    }

    /* 2. HMAC-SHA1-96 (type 15 & 16): RFC 2104 vector + repeated Finalize + incremental Sum + error recovery */
    {
        CSUM_FN_ *hm = NULL;
        CHECK(pCSum(15, &hm) == 0 && hm != NULL, "CDLocateCheckSum(15)");
        if (hm) {
            /* RFC 2104 / RFC 2202 test case 2: key="Jefe", data="what do ya want for nothing?"
             * Full HMAC-SHA1 = effcdf6ae5eb2fa2d27416d5f184df9c259a7c79, truncated to 96 bits (12 bytes). */
            static const BYTE want[12] = { 0xef, 0xfc, 0xdf, 0x6a, 0xe5, 0xeb, 0x2f, 0xa2, 0xd2, 0x74, 0x16, 0xd5 };
            void *ctx = NULL;
            CHECK(hm->InitializeEx2((const BYTE *)"Jefe", 4, 0, 0, &ctx) == 0 && ctx != NULL, "HMAC init");
            if (ctx) {
                CHECK(hm->Sum(ctx, 12, (const BYTE *)"what do ya w") == 0, "HMAC sum 1");
                BYTE mid1[12] = { 0 }, mid2[12] = { 0 };
                CHECK(hm->Finalize(ctx, mid1) == 0, "HMAC mid final 1");
                CHECK(hm->Finalize(ctx, mid2) == 0 && memcmp(mid1, mid2, 12) == 0, "HMAC repeated Finalize matches");
                CHECK(hm->Finalize(ctx, NULL) == (NTSTATUS)0xC000000D, "HMAC NULL out rejected");
                /* Continue summing after Finalize: inner hash state must be intact! */
                CHECK(hm->Sum(ctx, 16, (const BYTE *)"ant for nothing?") == 0, "HMAC sum 2");
                BYTE out1[12] = { 0 }, out2[12] = { 0 };
                CHECK(hm->Finalize(ctx, out1) == 0 && memcmp(out1, want, 12) == 0, "HMAC RFC2202 vector 1");
                CHECK(hm->Finalize(ctx, out2) == 0 && memcmp(out2, want, 12) == 0, "HMAC RFC2202 vector 2 (cached scratch)");
                CHECK(hm->Finish(&ctx) == 0 && ctx == NULL, "HMAC finish");
            }
        }
    }
}

typedef VOID (WINAPI *pfn_quipt_t)(PULONGLONG);
typedef VOID (WINAPI *pfn_qipt_t)(PULONGLONG);

static void test_clock_monotonic_and_coherent(void)
{
    HMODULE kbase = GetModuleHandleA("kernelbase.dll");
    if (!kbase) kbase = GetModuleHandleA("kernel32.dll");
    pfn_quipt_t pQUIPT = (pfn_quipt_t)(void *)GetProcAddress(kbase, "QueryUnbiasedInterruptTimePrecise");
    pfn_qipt_t  pQIPT  = (pfn_qipt_t)(void *)GetProcAddress(kbase, "QueryInterruptTimePrecise");
    CHECK(pQUIPT && pQIPT, "Query*InterruptTimePrecise exports");
    if (!pQUIPT || !pQIPT) return;

    ULONGLONG prev_u = 0, prev_b = 0;
    pQUIPT(&prev_u);
    pQIPT(&prev_b);
    CHECK(prev_u > 0 && prev_b > 0, "nonzero precise interrupt times");
    for (int i = 0; i < 20000; i++) {
        ULONGLONG u = 0, b = 0;
        pQUIPT(&u);
        pQIPT(&b);
        CHECK(u >= prev_u, "unbiased regression at %d: %llu < %llu", i, (unsigned long long)u, (unsigned long long)prev_u);
        CHECK(b >= prev_b, "biased regression at %d: %llu < %llu", i, (unsigned long long)b, (unsigned long long)prev_b);
        if (u < prev_u || b < prev_b) break;
        prev_u = u;
        prev_b = b;
    }
}

static void test_clock_live_resume(void)
{
    /* Run under TITANIA_TEST_SUSPEND_OFFSET_MS=2000@600:
     * unbiased stays continuous & monotonic; biased jumps forward by ~2000 ms (20,000,000 100ns ticks). */
    HMODULE kbase = GetModuleHandleA("kernelbase.dll");
    if (!kbase) kbase = GetModuleHandleA("kernel32.dll");
    pfn_quipt_t pQUIPT = (pfn_quipt_t)(void *)GetProcAddress(kbase, "QueryUnbiasedInterruptTimePrecise");
    pfn_qipt_t  pQIPT  = (pfn_qipt_t)(void *)GetProcAddress(kbase, "QueryInterruptTimePrecise");
    CHECK(pQUIPT && pQIPT, "resume: Query*InterruptTimePrecise exports");
    if (!pQUIPT || !pQIPT) return;

    ULONGLONG u0 = 0, b0 = 0;
    pQUIPT(&u0);
    pQIPT(&b0);
    LONGLONG init_gap = (LONGLONG)b0 - (LONGLONG)u0;

    ULONGLONG prev_u = u0;
    ULONGLONG max_u_step = 0;
    ULONGLONG u_end = u0, b_end = b0;
    ULONGLONG jumped_at_u = 0;
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < 5000 && (u_end - u0) < 15000000ULL /* 1500 ms unbiased */) {
        ULONGLONG u = 0, b = 0;
        pQUIPT(&u);
        pQIPT(&b);
        CHECK(u >= prev_u, "resume: unbiased regressed %llu < %llu", (unsigned long long)u, (unsigned long long)prev_u);
        if (u < prev_u) break;
        if (u - prev_u > max_u_step) max_u_step = u - prev_u;
        prev_u = u;
        u_end = u;
        b_end = b;
        LONGLONG cur_delta_ms = (((LONGLONG)b - (LONGLONG)u) - init_gap) / 10000LL;
        if (!jumped_at_u && cur_delta_ms >= 1700) jumped_at_u = u;
        if (jumped_at_u && (u - jumped_at_u) >= 800000ULL /* 80 ms post-resume stability */) break;
        Sleep(1);
    }
    LONGLONG final_gap = (LONGLONG)b_end - (LONGLONG)u_end;
    LONGLONG gap_delta_ms = (final_gap - init_gap) / 10000LL;
    /* Gap must increase by ~2000 ms (allow [1700, 2500] ms) while unbiased never jumped by 1000+ ms */
    CHECK(gap_delta_ms >= 1700 && gap_delta_ms <= 2500, "resume: gap_delta_ms=%lld want ~2000", (long long)gap_delta_ms);
    CHECK(max_u_step < 10000000ULL, "resume: unbiased jumped %llu 100ns in one step", (unsigned long long)max_u_step);
}

typedef struct {
    SOCKET s;
    DWORD delay_ms;
} close_arg;

static DWORD WINAPI delayed_close_proc(void *p)
{
    close_arg *a = (close_arg *)p;
    Sleep(a->delay_ms);
    closesocket(a->s);
    return 0;
}

static void test_connectex_async_retry(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "listen socket");
    struct sockaddr_in lsa = { 0 };
    int lsal = sizeof lsa;
    lsa.sin_family = AF_INET;
    lsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(ls, (struct sockaddr *)&lsa, sizeof lsa) == 0 &&
          getsockname(ls, (struct sockaddr *)&lsa, &lsal) == 0 &&
          listen(ls, 8) == 0, "listen setup");

    SOCKET cs = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in bsa = { 0 };
    int bsal = sizeof bsa;
    bsa.sin_family = AF_INET;
    bsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(cs, (struct sockaddr *)&bsa, sizeof bsa) == 0 &&
          getsockname(cs, (struct sockaddr *)&bsa, &bsal) == 0, "client bind");
    USHORT orig_port = bsa.sin_port;

    GUID g_cex = WSAID_CONNECTEX, g_dex = WSAID_DISCONNECTEX;
    LPFN_CONNECTEX fn_cex = NULL;
    LPFN_DISCONNECTEX fn_dex = NULL;
    DWORD cb = 0;
    CHECK(WSAIoctl(cs, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_cex, sizeof g_cex, &fn_cex, sizeof fn_cex, &cb, NULL, NULL) == 0 && fn_cex, "get ConnectEx");
    CHECK(WSAIoctl(cs, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_dex, sizeof g_dex, &fn_dex, sizeof fn_dex, &cb, NULL, NULL) == 0 && fn_dex, "get DisconnectEx");
    if (!fn_cex || !fn_dex) { closesocket(cs); closesocket(ls); WSACleanup(); return; }

    LARGE_INTEGER freq = { 0 };
    QueryPerformanceFrequency(&freq);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    const char payload[] = "PH1-ION-13-ConnectEx";

    /* 1. Initial ConnectEx with sendbuf + accept + verify payload */
    OVERLAPPED ov = { 0 };
    ov.hEvent = ev;
    DWORD sent = 0;
    BOOL ok = fn_cex(cs, (struct sockaddr *)&lsa, lsal, (void *)payload, (DWORD)sizeof(payload), &sent, &ov);
    int ce = ok ? 0 : WSAGetLastError();
    CHECK(ok || ce == WSA_IO_PENDING, "initial ConnectEx err=%d", ce);
    if (!ok && ce == WSA_IO_PENDING) {
        DWORD tr = 0, fl = 0;
        CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0 && WSAGetOverlappedResult(cs, &ov, &tr, FALSE, &fl) && tr == sizeof(payload),
              "initial ConnectEx complete tr=%lu err=%d", tr, WSAGetLastError());
    }
    SOCKET acc = accept(ls, NULL, NULL);
    CHECK(acc != INVALID_SOCKET, "initial accept");
    char rbuf[64] = { 0 };
    int rgot = recv(acc, rbuf, sizeof(rbuf), 0);
    CHECK(rgot == (int)sizeof(payload) && memcmp(rbuf, payload, sizeof(payload)) == 0, "initial payload got=%d", rgot);

    /* 2. Delayed peer close (35 ms) + DisconnectEx(TF_REUSE_SOCKET) + immediate ConnectEx:
     *    ConnectEx MUST return WSA_IO_PENDING asynchronously without blocking 35-80 ms! */
    for (int iter = 0; iter < 5; iter++) {
        close_arg ca = { acc, 35 };
        HANDLE th = CreateThread(NULL, 0, delayed_close_proc, &ca, 0, NULL);
        CHECK(th != NULL, "CreateThread delayed_close iter=%d", iter);
        CHECK(fn_dex(cs, NULL, TF_REUSE_SOCKET, 0), "DisconnectEx iter=%d err=%d", iter, WSAGetLastError());

        memset(&ov, 0, sizeof ov);
        ov.hEvent = ev;
        ResetEvent(ev);
        LARGE_INTEGER t1 = { 0 }, t2 = { 0 };
        QueryPerformanceCounter(&t1);
        ok = fn_cex(cs, (struct sockaddr *)&lsa, lsal, (void *)payload, (DWORD)sizeof(payload), &sent, &ov);
        QueryPerformanceCounter(&t2);
        ce = ok ? 0 : WSAGetLastError();
        double call_ms = (double)(t2.QuadPart - t1.QuadPart) * 1000.0 / (double)freq.QuadPart;
        CHECK(ok || ce == WSA_IO_PENDING, "reuse ConnectEx iter=%d err=%d", iter, ce);
        /* Must not synchronously block for the 35 ms peer close! */
        CHECK(call_ms < 20.0, "reuse ConnectEx iter=%d blocked caller for %.2f ms (want < 20 ms)", iter, call_ms);
        if (!ok && ce == WSA_IO_PENDING) {
            DWORD tr = 0, fl = 0;
            CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0 && WSAGetOverlappedResult(cs, &ov, &tr, FALSE, &fl) && tr == sizeof(payload),
                  "reuse ConnectEx complete iter=%d tr=%lu err=%d", iter, tr, WSAGetLastError());
        }
        WaitForSingleObject(th, 2000);
        CloseHandle(th);

        acc = accept(ls, NULL, NULL);
        CHECK(acc != INVALID_SOCKET, "reuse accept iter=%d", iter);
        struct sockaddr_in cur = { 0 };
        int curl = sizeof cur;
        CHECK(getsockname(cs, (struct sockaddr *)&cur, &curl) == 0 && cur.sin_port == orig_port,
              "reuse local port iter=%d: %u vs %u", iter, ntohs(cur.sin_port), ntohs(orig_port));
        memset(rbuf, 0, sizeof rbuf);
        rgot = recv(acc, rbuf, sizeof(rbuf), 0);
        CHECK(rgot == (int)sizeof(payload) && memcmp(rbuf, payload, sizeof(payload)) == 0,
              "reuse payload iter=%d got=%d", iter, rgot);
    }

    /* 3. ConnectEx async retry with WSAEventSelect(FD_CONNECT) active:
     *    Must NOT spuriously flip ST_CONNECTED / signal FD_CONNECT while peer holds old 4-tuple. */
    {
        WSAEVENT wev = WSACreateEvent();
        CHECK(wev != WSA_INVALID_EVENT, "WSACreateEvent");
        close_arg ca = { acc, 40 };
        HANDLE th = CreateThread(NULL, 0, delayed_close_proc, &ca, 0, NULL);
        CHECK(th != NULL, "CreateThread delayed_close wsaev");
        CHECK(fn_dex(cs, NULL, TF_REUSE_SOCKET, 0), "DisconnectEx before WSAEventSelect err=%d", WSAGetLastError());
        CHECK(WSAEventSelect(cs, wev, FD_CONNECT) == 0, "WSAEventSelect(FD_CONNECT) err=%d", WSAGetLastError());
        WSAResetEvent(wev);

        memset(&ov, 0, sizeof ov);
        ov.hEvent = ev;
        ResetEvent(ev);
        LARGE_INTEGER t1 = { 0 }, t2 = { 0 };
        QueryPerformanceCounter(&t1);
        ok = fn_cex(cs, (struct sockaddr *)&lsa, lsal, (void *)payload, (DWORD)sizeof(payload), &sent, &ov);
        QueryPerformanceCounter(&t2);
        ce = ok ? 0 : WSAGetLastError();
        double call_ms = (double)(t2.QuadPart - t1.QuadPart) * 1000.0 / (double)freq.QuadPart;
        CHECK(!ok && ce == WSA_IO_PENDING, "WSAEventSelect ConnectEx pending err=%d", ce);
        CHECK(call_ms < 20.0, "WSAEventSelect ConnectEx blocked %.2f ms", call_ms);
        /* While peer still holds acc open (~40 ms), neither ov nor FD_CONNECT may falsely fire */
        CHECK(WaitForSingleObject(wev, 8) == WAIT_TIMEOUT, "WSAEventSelect FD_CONNECT must not fire spuriously on unconnected retry");
        DWORD tr = 0, fl = 0;
        CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0 && WSAGetOverlappedResult(cs, &ov, &tr, FALSE, &fl) && tr == sizeof(payload),
              "WSAEventSelect ConnectEx complete tr=%lu err=%d", tr, WSAGetLastError());
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
        acc = accept(ls, NULL, NULL);
        CHECK(acc != INVALID_SOCKET, "WSAEventSelect retry accept");
        memset(rbuf, 0, sizeof rbuf);
        rgot = recv(acc, rbuf, sizeof(rbuf), 0);
        CHECK(rgot == (int)sizeof(payload) && memcmp(rbuf, payload, sizeof(payload)) == 0, "WSAEventSelect retry payload got=%d", rgot);
        WSAEventSelect(cs, NULL, 0);
        WSACloseEvent(wev);
    }

    /* 4. CancelIoEx + immediate back-to-back re-ConnectEx retry (LIFO sock_op * ABA pin) */
    {
        CHECK(fn_dex(cs, NULL, TF_REUSE_SOCKET, 0), "DisconnectEx before cancel-ABA err=%d", WSAGetLastError());
        for (int round = 0; round < 5; round++) {
            memset(&ov, 0, sizeof ov);
            ov.hEvent = ev;
            ResetEvent(ev);
            ok = fn_cex(cs, (struct sockaddr *)&lsa, lsal, NULL, 0, &sent, &ov);
            ce = ok ? 0 : WSAGetLastError();
            CHECK(!ok && ce == WSA_IO_PENDING, "cancel-ABA round=%d ConnectEx pending err=%d", round, ce);
            if (!ok && ce == WSA_IO_PENDING) {
                BOOL canceled = CancelIoEx((HANDLE)cs, &ov);
                DWORD tr = 0, fl = 0;
                CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "cancel-ABA round=%d wait", round);
                BOOL res = WSAGetOverlappedResult(cs, &ov, &tr, FALSE, &fl);
                int werr = res ? 0 : WSAGetLastError();
                if (canceled) {
                    CHECK(!res && werr == WSA_OPERATION_ABORTED, "cancel-ABA round=%d err=%d want 995", round, werr);
                }
            }
        }
        /* Immediate re-ConnectEx reusing the LIFO sock_op * while old peer stays open for 30 ms */
        close_arg ca = { acc, 30 };
        HANDLE th = CreateThread(NULL, 0, delayed_close_proc, &ca, 0, NULL);
        CHECK(th != NULL, "CreateThread delayed_close ABA");
        memset(&ov, 0, sizeof ov);
        ov.hEvent = ev;
        ResetEvent(ev);
        ok = fn_cex(cs, (struct sockaddr *)&lsa, lsal, (void *)payload, (DWORD)sizeof(payload), &sent, &ov);
        ce = ok ? 0 : WSAGetLastError();
        CHECK(!ok && ce == WSA_IO_PENDING, "post-ABA ConnectEx pending err=%d", ce);
        if (!ok && ce == WSA_IO_PENDING) {
            DWORD tr = 0, fl = 0;
            CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0 && WSAGetOverlappedResult(cs, &ov, &tr, FALSE, &fl) && tr == sizeof(payload),
                  "post-ABA ConnectEx complete tr=%lu err=%d", tr, WSAGetLastError());
        }
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
        SOCKET acc2 = accept(ls, NULL, NULL);
        CHECK(acc2 != INVALID_SOCKET, "post-ABA accept");
        if (acc2 != INVALID_SOCKET) {
            memset(rbuf, 0, sizeof rbuf);
            rgot = recv(acc2, rbuf, sizeof(rbuf), 0);
            CHECK(rgot == (int)sizeof(payload) && memcmp(rbuf, payload, sizeof(payload)) == 0, "post-ABA payload got=%d", rgot);
            closesocket(acc2);
        }
    }

    CloseHandle(ev);
    closesocket(cs);
    closesocket(ls);
    WSACleanup();
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "resume") == 0) {
        test_clock_live_resume();
        if (g_fail) {
            fprintf(stderr, "TEST_SIB_PH1_ALC_KRB_VK_1440 RESUME FAILED (%d)\n", g_fail);
            return 1;
        }
        printf("TEST_SIB_PH1_ALC_KRB_VK_1440 RESUME OK\n");
        return 0;
    }

    test_kerberos_cached_ctx();
    test_clock_monotonic_and_coherent();
    test_connectex_async_retry();

    if (g_fail) {
        fprintf(stderr, "TEST_SIB_PH1_ALC_KRB_VK_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_SIB_PH1_ALC_KRB_VK_1440 OK\n");
    return 0;
}
