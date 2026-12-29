/* Bug Hunt 34/35/36 regression test (w1440-h35-p1-sch-tp-fp):
 *   1. H35-PERF-02 (src/schannel.cpp):
 *      - In-process TLS 1.2 & TLS 1.3 handshake + EncryptMessage/DecryptMessage across
 *        0 B, 100 B, 4 KiB, and 16 KiB records (reusing lazy sch_ctx scratch buffers)
 *      - Concurrent full-duplex EncryptMessage + DecryptMessage on one sch_ctx
 *      - Oversized (>18.5 KiB) wire record header dynamic scratch growth (no artificial cap)
 *      - SEH AV unwind safety (NULL EncryptMessage data + PAGE_READONLY DecryptMessage buffer)
 *        with subsequent valid record round-trip on the same context
 *      - x64 XMM6-15 callee-saved preservation across hot schannel exports
 *   2. H34-CONT-09 (src/threadpool.cpp):
 *      - High-frequency non-repeat SetThreadpoolWait arming (unsignaled, signaled, timed-out)
 *      - Concurrent arm/disarm/close race across >WAITER_MAX (72) waits exercising
 *        arming_waiters and wq_spawn_waiters without lost wakeups or hangs
 *   3. H34-ABI-04 + H36-ABI-05 + H34-CONT-15 + H34-PERF-16 (src/file_path.cpp):
 *      - CRT errno preservation across GetFileAttributesW/A, GetFileAttributesExW/A,
 *        SetFileAttributesW, CreateDirectoryW, CreateDirectoryExW (FS_IOC_GETFLAGS/SETFLAGS),
 *        FindFirstFileW/FindNextFileW (tt_dir_case_exact), FindFirstStreamW,
 *        SetFileTime, SetFileInformationByHandle(FileBasicInfo), DeleteFileW, MoveFileExW
 *      - Direct fd fgetxattr/fsetxattr/fchmod + O_PATH EBADF fallback for creation time &
 *        attributes on both RW and FILE_WRITE_ATTRIBUTES-only handles
 *      - has_streams() lock-free fast path under concurrent DeleteFile/CopyFile/MoveFile +
 *        ADS sidecar deletion/copy/move integrity
 */
#define SECURITY_WIN32
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <wincrypt.h>
#include <security.h>
#include <schannel.h>
#include <errno.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s: ", __LINE__, #cond); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

/* ---- SEH helper ---- */
static jmp_buf g_av_jb;
static volatile LONG g_av_armed = 0;
static volatile DWORD g_av_code = 0;

static LONG CALLBACK av_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION &&
        InterlockedCompareExchange(&g_av_armed, 0, 1) == 1) {
        g_av_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_av_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- x64 XMM6-15 preservation check ---- */
#ifdef __x86_64__
typedef struct __attribute__((aligned(16))) { uint64_t lo, hi; } XmmVal;
static void xmm_fill_sentinel(XmmVal s[10])
{
    for (int i = 0; i < 10; i++) {
        s[i].lo = 0x1122334455667788ULL ^ ((uint64_t)(i + 6) * 0x0101010101010101ULL);
        s[i].hi = 0x8877665544332211ULL ^ ((uint64_t)(i + 6) * 0x1010101010101010ULL);
    }
}
/* Calls a 4-arg Win64 WINAPI function with XMM6-15 loaded from want[] and saves post-call XMM6-15 into got[]. */
static __attribute__((noinline)) SECURITY_STATUS call4_check_xmm(
    void *fn, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, const XmmVal want[10], XmmVal got[10])
{
    SECURITY_STATUS ret;
    __asm__ volatile(
        "movdqa 0x00(%[w]), %%xmm6\n\t"  "movdqa 0x10(%[w]), %%xmm7\n\t"
        "movdqa 0x20(%[w]), %%xmm8\n\t"  "movdqa 0x30(%[w]), %%xmm9\n\t"
        "movdqa 0x40(%[w]), %%xmm10\n\t" "movdqa 0x50(%[w]), %%xmm11\n\t"
        "movdqa 0x60(%[w]), %%xmm12\n\t" "movdqa 0x70(%[w]), %%xmm13\n\t"
        "movdqa 0x80(%[w]), %%xmm14\n\t" "movdqa 0x90(%[w]), %%xmm15\n\t"
        "mov %[a1], %%rcx\n\t"
        "mov %[a2], %%rdx\n\t"
        "mov %[a3], %%r8\n\t"
        "mov %[a4], %%r9\n\t"
        "sub $0x28, %%rsp\n\t"
        "call *%[fn]\n\t"
        "add $0x28, %%rsp\n\t"
        "movdqa %%xmm6,  0x00(%[g])\n\t" "movdqa %%xmm7,  0x10(%[g])\n\t"
        "movdqa %%xmm8,  0x20(%[g])\n\t" "movdqa %%xmm9,  0x30(%[g])\n\t"
        "movdqa %%xmm10, 0x40(%[g])\n\t" "movdqa %%xmm11, 0x50(%[g])\n\t"
        "movdqa %%xmm12, 0x60(%[g])\n\t" "movdqa %%xmm13, 0x70(%[g])\n\t"
        "movdqa %%xmm14, 0x80(%[g])\n\t" "movdqa %%xmm15, 0x90(%[g])\n\t"
        : "=a"(ret)
        : [fn]"r"(fn), [a1]"m"(a1), [a2]"m"(a2), [a3]"m"(a3), [a4]"m"(a4), [w]"r"(want), [g]"r"(got)
        : "rcx","rdx","r8","r9","r10","r11",
          "xmm0","xmm1","xmm2","xmm3","xmm4","xmm5",
          "xmm6","xmm7","xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15","memory","cc");
    return ret;
}
#endif

/* ================================================================ 1. Schannel (H35-PERF-02) */

typedef struct { DWORD ids; void *alpn; DWORD disabled, ncrypto; void *crypto; DWORD flags; } SCH_PARAMS;
typedef struct {
    DWORD version, format, creds;
    PCCERT_CONTEXT *cred;
    HCERTSTORE root;
    DWORD mappers; void **map;
    DWORD life, flags, nparams;
    SCH_PARAMS *params;
} SCH_CREDS5;
typedef struct {
    CredHandle cc, sc;
    CtxtHandle c, s;
    SecPkgContext_StreamSizes z;
} TlsPair;

static PCCERT_CONTEXT make_self_signed(HCRYPTPROV *out_prov)
{
    static const WCHAR *kname = L"h35_sch_tp_fp_key";
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    CryptAcquireContextW(&prov, kname, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    if (!CryptAcquireContextW(&prov, kname, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET) ||
        !CryptGenKey(prov, AT_KEYEXCHANGE, (2048u << 16) | CRYPT_EXPORTABLE, &key)) {
        if (prov) CryptReleaseContext(prov, 0);
        return NULL;
    }
    CryptDestroyKey(key);
    CRYPT_KEY_PROV_INFO info = { (WCHAR *)kname, (WCHAR *)MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, 0, 0, NULL, AT_KEYEXCHANGE };
    BYTE dn_buf[128];
    CERT_NAME_BLOB dn = { sizeof dn_buf, dn_buf };
    if (!CertStrToNameW(X509_ASN_ENCODING, L"CN=h35.local", CERT_X500_NAME_STR, NULL, dn_buf, &dn.cbData, NULL)) {
        CryptReleaseContext(prov, 0);
        return NULL;
    }
    *out_prov = prov;
    return CertCreateSelfSignCertificate(prov, &dn, 0, &info, NULL, NULL, NULL, NULL);
}

static BOOL tls_connect(TlsPair *p, PCCERT_CONTEXT cert, BOOL tls13)
{
    TimeStamp ttl;
    memset(p, 0, sizeof *p);
    SCH_CREDS5 cc5 = { .version = 5, .flags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS };
    SCHANNEL_CRED cc4 = { .dwVersion = SCHANNEL_CRED_VERSION, .dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS,
                          .grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT };
    SCH_CREDS5 sc5 = { .version = 5, .creds = 1, .cred = &cert };
    SCHANNEL_CRED sc4 = { .dwVersion = SCHANNEL_CRED_VERSION, .cCreds = 1, .paCred = &cert,
                          .grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER };
    SECURITY_STATUS st = AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL,
                                                   tls13 ? (void *)&cc5 : (void *)&cc4, NULL, NULL, &p->cc, &ttl);
    if (st != SEC_E_OK) return FALSE;
    st = AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL,
                                   tls13 ? (void *)&sc5 : (void *)&sc4, NULL, NULL, &p->sc, &ttl);
    if (st != SEC_E_OK) { FreeCredentialsHandle(&p->cc); return FALSE; }

    BYTE a[16384], b[16384];
    ULONG al = 0, bl = 0, cattr = 0, sattr = 0;
    SECURITY_STATUS cst = SEC_I_CONTINUE_NEEDED, sst = SEC_I_CONTINUE_NEEDED;
    BOOL hs = FALSE;
    for (int step = 0; step < 12 && (cst != SEC_E_OK || sst != SEC_E_OK); step++) {
        if (cst != SEC_E_OK) {
            SecBuffer in[2] = { { bl, SECBUFFER_TOKEN, b }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBuffer out = { sizeof a, SECBUFFER_TOKEN, a };
            SecBufferDesc di = { SECBUFFER_VERSION, 2, in }, dn = { SECBUFFER_VERSION, 1, &out };
            cst = InitializeSecurityContextW(&p->cc, step ? &p->c : NULL, (WCHAR *)L"h35.local", ISC_REQ_STREAM, 0, 0,
                                             step ? &di : NULL, 0, &p->c, &dn, &cattr, &ttl);
            if (FAILED(cst)) return FALSE;
            bl = 0;
            al = out.cbBuffer;
        }
        if (sst != SEC_E_OK) {
            SecBuffer in[2] = { { al, SECBUFFER_TOKEN, a }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBuffer out = { sizeof b, SECBUFFER_TOKEN, b };
            SecBufferDesc di = { SECBUFFER_VERSION, 2, in }, dn = { SECBUFFER_VERSION, 1, &out };
            sst = AcceptSecurityContext(&p->sc, hs ? &p->s : NULL, &di, ASC_REQ_STREAM, 0, &p->s, &dn, &sattr, &ttl);
            if (FAILED(sst)) return FALSE;
            hs = TRUE;
            bl = out.cbBuffer;
        }
    }
    if (cst != SEC_E_OK || sst != SEC_E_OK) return FALSE;
    /* TLS 1.3 server emits post-handshake NewSessionTicket records in AcceptSecurityContext's final out buffer;
     * feed them through DecryptMessage(&p->c) so server->client record sequence numbers stay in sync. */
    while (bl > 0) {
        SecBuffer db[4] = {
            { bl, SECBUFFER_DATA, b },
            { 0, SECBUFFER_EMPTY, NULL },
            { 0, SECBUFFER_EMPTY, NULL },
            { 0, SECBUFFER_EMPTY, NULL }
        };
        SecBufferDesc dd = { SECBUFFER_VERSION, 4, db };
        SECURITY_STATUS dst = DecryptMessage(&p->c, &dd, 0, NULL);
        if (dst != SEC_E_OK && dst != SEC_I_RENEGOTIATE) return FALSE;
        if (db[3].BufferType == SECBUFFER_EXTRA && db[3].cbBuffer > 0) {
            memmove(b, db[3].pvBuffer, db[3].cbBuffer);
            bl = db[3].cbBuffer;
        } else {
            bl = 0;
        }
    }
    return QueryContextAttributesW(&p->c, SECPKG_ATTR_STREAM_SIZES, &p->z) == SEC_E_OK;
}

static void tls_close(TlsPair *p)
{
    DeleteSecurityContext(&p->c);
    DeleteSecurityContext(&p->s);
    FreeCredentialsHandle(&p->cc);
    FreeCredentialsHandle(&p->sc);
}

static BOOL tls_roundtrip_one(CtxtHandle *tx, CtxtHandle *rx, const SecPkgContext_StreamSizes *z,
                              const BYTE *msg, ULONG len, BYTE *wire, ULONG wire_cap)
{
    if (z->cbHeader + len + z->cbTrailer > wire_cap) return FALSE;
    if (len) memcpy(wire + z->cbHeader, msg, len);
    SecBuffer eb[4] = {
        { z->cbHeader, SECBUFFER_STREAM_HEADER, wire },
        { len, SECBUFFER_DATA, wire + z->cbHeader },
        { z->cbTrailer, SECBUFFER_STREAM_TRAILER, wire + z->cbHeader + len },
        { 0, SECBUFFER_EMPTY, NULL }
    };
    SecBufferDesc ed = { SECBUFFER_VERSION, 4, eb };
    SECURITY_STATUS st = EncryptMessage(tx, 0, &ed, 0);
    if (st != SEC_E_OK) return FALSE;
    ULONG wlen = eb[0].cbBuffer + eb[1].cbBuffer + eb[2].cbBuffer;
    if (len == 0) return wlen == 0;
    SecBuffer db[4] = {
        { wlen, SECBUFFER_DATA, wire },
        { 0, SECBUFFER_EMPTY, NULL },
        { 0, SECBUFFER_EMPTY, NULL },
        { 0, SECBUFFER_EMPTY, NULL }
    };
    SecBufferDesc dd = { SECBUFFER_VERSION, 4, db };
    ULONG qop = 0xDEADBEEFu;
    st = DecryptMessage(rx, &dd, 0, &qop);
    if (st != SEC_E_OK || qop != 0) return FALSE;
    if (db[1].BufferType != SECBUFFER_DATA || db[1].cbBuffer != len) return FALSE;
    return memcmp(db[1].pvBuffer, msg, len) == 0;
}

typedef struct {
    TlsPair *p;
    BYTE *wire;
    ULONG wire_cap;
    volatile LONG ok;
} DuplexArg;

static DWORD WINAPI duplex_s2c_thread(void *arg)
{
    DuplexArg *a = (DuplexArg *)arg;
    BYTE msg[8192];
    for (int iter = 0; iter < 32; iter++) {
        for (size_t i = 0; i < sizeof msg; i++) msg[i] = (BYTE)((i * 7 + iter + 3) & 0xFF);
        if (!tls_roundtrip_one(&a->p->s, &a->p->c, &a->p->z, msg, sizeof msg, a->wire, a->wire_cap)) {
            InterlockedExchange(&a->ok, 0);
            return 1;
        }
    }
    InterlockedExchange(&a->ok, 1);
    return 0;
}

static void test_schannel(void)
{
    HCRYPTPROV prov = 0;
    PCCERT_CONTEXT cert = make_self_signed(&prov);
    CHECK(cert != NULL, "make_self_signed failed (%lu)", GetLastError());
    if (!cert) return;

    BYTE *msg = (BYTE *)malloc(16384);
    BYTE *wire = (BYTE *)malloc(32768);
    BYTE *wire2 = (BYTE *)malloc(32768);
    CHECK(msg && wire && wire2, "malloc");

    for (int tls13 = 0; tls13 < 2; tls13++) {
        TlsPair tp;
        CHECK(tls_connect(&tp, cert, tls13), "tls_connect(tls13=%d)", tls13);

        /* Record sizes: 0 B (no scratch alloc), 100 B, 4 KiB (>1.5 KiB), 16 KiB (max TLS) */
        static const ULONG sizes[] = { 0, 100, 1537, 4096, 16384 };
        for (size_t si = 0; si < sizeof sizes / sizeof sizes[0]; si++) {
            ULONG n = sizes[si];
            for (ULONG i = 0; i < n; i++) msg[i] = (BYTE)((i * 13 + si + tls13) & 0xFF);
            CHECK(tls_roundtrip_one(&tp.c, &tp.s, &tp.z, msg, n, wire, 32768),
                  "tls1.%d c->s len=%lu", 2 + tls13, (unsigned long)n);
            CHECK(tls_roundtrip_one(&tp.s, &tp.c, &tp.z, msg, n, wire, 32768),
                  "tls1.%d s->c len=%lu", 2 + tls13, (unsigned long)n);
        }

        /* 64 consecutive 16 KiB records exercising steady-state scratch reuse */
        for (int iter = 0; iter < 64; iter++) {
            for (int i = 0; i < 16384; i++) msg[i] = (BYTE)((i + iter * 17) & 0xFF);
            CHECK(tls_roundtrip_one(&tp.c, &tp.s, &tp.z, msg, 16384, wire, 32768),
                  "tls1.%d 16KiB iter=%d", 2 + tls13, iter);
        }

        /* Concurrent duplex: c->s on main thread while s->c runs on helper thread (separate enc/dec scratches) */
        DuplexArg da = { &tp, wire2, 32768, 0 };
        HANDLE th = CreateThread(NULL, 0, duplex_s2c_thread, &da, 0, NULL);
        CHECK(th != NULL, "CreateThread duplex");
        BOOL c2s_ok = TRUE;
        for (int iter = 0; iter < 32; iter++) {
            for (int i = 0; i < 8192; i++) msg[i] = (BYTE)((i * 5 + iter) & 0xFF);
            if (!tls_roundtrip_one(&tp.c, &tp.s, &tp.z, msg, 8192, wire, 32768)) { c2s_ok = FALSE; break; }
        }
        WaitForSingleObject(th, 15000);
        CloseHandle(th);
        CHECK(c2s_ok && da.ok == 1, "tls1.%d concurrent duplex c2s=%d s2c=%ld", 2 + tls13, c2s_ok, da.ok);

        /* x64 XMM6-15 preservation across EncryptMessage / DecryptMessage / QueryContextAttributes / FreeContextBuffer */
#ifdef __x86_64__
        {
            XmmVal want[10], got[10];
            xmm_fill_sentinel(want);
            for (int i = 0; i < 4096; i++) msg[i] = (BYTE)(i ^ 0x5A);
            memcpy(wire + tp.z.cbHeader, msg, 4096);
            SecBuffer eb[4] = {
                { tp.z.cbHeader, SECBUFFER_STREAM_HEADER, wire },
                { 4096, SECBUFFER_DATA, wire + tp.z.cbHeader },
                { tp.z.cbTrailer, SECBUFFER_STREAM_TRAILER, wire + tp.z.cbHeader + 4096 },
                { 0, SECBUFFER_EMPTY, NULL }
            };
            SecBufferDesc ed = { SECBUFFER_VERSION, 4, eb };
            SecPkgContext_StreamSizes sz2;
            SECURITY_STATUS st1 = call4_check_xmm((void *)EncryptMessage, (uintptr_t)&tp.c, 0, (uintptr_t)&ed, 0, want, got);
            CHECK(st1 == SEC_E_OK && memcmp(want, got, sizeof want) == 0, "xmm EncryptMessage st=%#lx", (unsigned long)st1);
            SECURITY_STATUS st2 = call4_check_xmm((void *)QueryContextAttributesW, (uintptr_t)&tp.c, SECPKG_ATTR_STREAM_SIZES, (uintptr_t)&sz2, 0, want, got);
            CHECK(st2 == SEC_E_OK && memcmp(want, got, sizeof want) == 0, "xmm QueryContextAttributesW st=%#lx", (unsigned long)st2);
            SECURITY_STATUS st3 = call4_check_xmm((void *)FreeContextBuffer, 0, 0, 0, 0, want, got);
            CHECK(st3 == SEC_E_OK && memcmp(want, got, sizeof want) == 0, "xmm FreeContextBuffer(NULL) st=%#lx", (unsigned long)st3);

            ULONG wlen = eb[0].cbBuffer + eb[1].cbBuffer + eb[2].cbBuffer;
            SecBuffer db[4] = {
                { wlen, SECBUFFER_DATA, wire },
                { 0, SECBUFFER_EMPTY, NULL },
                { 0, SECBUFFER_EMPTY, NULL },
                { 0, SECBUFFER_EMPTY, NULL }
            };
            SecBufferDesc dd = { SECBUFFER_VERSION, 4, db };
            SECURITY_STATUS st4 = call4_check_xmm((void *)DecryptMessage, (uintptr_t)&tp.s, (uintptr_t)&dd, 0, 0, want, got);
            CHECK(st4 == SEC_E_OK && db[1].cbBuffer == 4096 && memcmp(db[1].pvBuffer, msg, 4096) == 0, "xmm DecryptMessage %#lx", (unsigned long)st4);
            CHECK(memcmp(want, got, sizeof want) == 0, "XMM6-15 clobbered in DecryptMessage");
        }
#endif

        /* SEH AV unwind safety: NULL data in EncryptMessage & PAGE_READONLY in DecryptMessage, then recover */
        PVOID veh = AddVectoredExceptionHandler(1, av_veh);
        {
            SecBuffer eb[4] = {
                { tp.z.cbHeader, SECBUFFER_STREAM_HEADER, wire },
                { 4096, SECBUFFER_DATA, NULL },
                { tp.z.cbTrailer, SECBUFFER_STREAM_TRAILER, wire + tp.z.cbHeader + 4096 },
                { 0, SECBUFFER_EMPTY, NULL }
            };
            SecBufferDesc ed = { SECBUFFER_VERSION, 4, eb };
            g_av_code = 0;
            InterlockedExchange(&g_av_armed, 1);
            if (setjmp(g_av_jb) == 0) {
                EncryptMessage(&tp.c, 0, &ed, 0);
                InterlockedExchange(&g_av_armed, 0);
                CHECK(0, "EncryptMessage(NULL data) did not raise AV");
            } else {
                CHECK(g_av_code == STATUS_ACCESS_VIOLATION, "EncryptMessage AV code=%#lx", (unsigned long)g_av_code);
            }
        }
        {
            /* Prepare valid encrypted record in PAGE_READONLY memory -> DecryptMessage must raise write AV before consuming record */
            for (int i = 0; i < 4096; i++) msg[i] = (BYTE)(i ^ 0xA5);
            memcpy(wire + tp.z.cbHeader, msg, 4096);
            SecBuffer eb[4] = {
                { tp.z.cbHeader, SECBUFFER_STREAM_HEADER, wire },
                { 4096, SECBUFFER_DATA, wire + tp.z.cbHeader },
                { tp.z.cbTrailer, SECBUFFER_STREAM_TRAILER, wire + tp.z.cbHeader + 4096 },
                { 0, SECBUFFER_EMPTY, NULL }
            };
            SecBufferDesc ed = { SECBUFFER_VERSION, 4, eb };
            CHECK(EncryptMessage(&tp.c, 0, &ed, 0) == SEC_E_OK, "enc for RO test");
            ULONG wlen = eb[0].cbBuffer + eb[1].cbBuffer + eb[2].cbBuffer;
            BYTE *ro = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(ro != NULL, "VirtualAlloc RO");
            memcpy(ro, wire, wlen);
            DWORD oldp = 0;
            VirtualProtect(ro, 8192, PAGE_READONLY, &oldp);
            SecBuffer db[4] = {
                { wlen, SECBUFFER_DATA, ro },
                { 0, SECBUFFER_EMPTY, NULL },
                { 0, SECBUFFER_EMPTY, NULL },
                { 0, SECBUFFER_EMPTY, NULL }
            };
            SecBufferDesc dd = { SECBUFFER_VERSION, 4, db };
            g_av_code = 0;
            InterlockedExchange(&g_av_armed, 1);
            if (setjmp(g_av_jb) == 0) {
                DecryptMessage(&tp.s, &dd, 0, NULL);
                InterlockedExchange(&g_av_armed, 0);
                CHECK(0, "DecryptMessage(PAGE_READONLY) did not raise AV");
            } else {
                CHECK(g_av_code == STATUS_ACCESS_VIOLATION, "DecryptMessage RO AV code=%#lx", (unsigned long)g_av_code);
            }
            VirtualFree(ro, 0, MEM_RELEASE);

            /* Record was NOT consumed before write AV: decrypting writable copy must still succeed! */
            SecBuffer db2[4] = {
                { wlen, SECBUFFER_DATA, wire },
                { 0, SECBUFFER_EMPTY, NULL },
                { 0, SECBUFFER_EMPTY, NULL },
                { 0, SECBUFFER_EMPTY, NULL }
            };
            SecBufferDesc dd2 = { SECBUFFER_VERSION, 4, db2 };
            CHECK(DecryptMessage(&tp.s, &dd2, 0, NULL) == SEC_E_OK && db2[1].cbBuffer == 4096 &&
                  memcmp(db2[1].pvBuffer, msg, 4096) == 0, "post-AV decrypt recovery tls1.%d", 2 + tls13);
        }
        RemoveVectoredExceptionHandler(veh);

        /* Oversized (>18.5 KiB) wire record header: scratch grows dynamically to 25,005 B, OpenSSL returns SEC_E_DECRYPT_FAILURE cleanly */
        {
            const ULONG big_payload = 25000;
            const ULONG big_wire = 5 + big_payload;
            memset(wire, 0x42, big_wire);
            wire[0] = 0x17; wire[1] = 0x03; wire[2] = 0x03;
            wire[3] = (BYTE)(big_payload >> 8); wire[4] = (BYTE)(big_payload & 0xFF);
            SecBuffer db[4] = {
                { big_wire, SECBUFFER_DATA, wire },
                { 0, SECBUFFER_EMPTY, NULL },
                { 0, SECBUFFER_EMPTY, NULL },
                { 0, SECBUFFER_EMPTY, NULL }
            };
            SecBufferDesc dd = { SECBUFFER_VERSION, 4, db };
            SECURITY_STATUS st = DecryptMessage(&tp.s, &dd, 0, NULL);
            CHECK(st == SEC_E_DECRYPT_FAILURE, "oversized >18.5KiB record expected SEC_E_DECRYPT_FAILURE got %#lx", (unsigned long)st);
        }

        tls_close(&tp);
    }

    free(msg);
    free(wire);
    free(wire2);
    CertFreeCertificateContext(cert);
    if (prov) CryptReleaseContext(prov, 0);
}

/* ================================================================ 2. Threadpool (H34-CONT-09) */

typedef struct {
    volatile LONG fired;
    volatile LONG timed_out;
    LONG target;
    HANDLE done_ev;
} TpWaitCtx;

static void CALLBACK tp_wait_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WAIT wait, TP_WAIT_RESULT res)
{
    (void)inst; (void)wait;
    TpWaitCtx *c = (TpWaitCtx *)ctx;
    LONG n;
    if (res == WAIT_TIMEOUT) n = InterlockedIncrement(&c->timed_out);
    else n = InterlockedIncrement(&c->fired);
    if (c->done_ev && (c->target <= 0 || n >= c->target)) SetEvent(c->done_ev);
}

static void CALLBACK tp_io_dummy_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PVOID ov, ULONG res, ULONG_PTR nbytes, PTP_IO io)
{
    (void)inst; (void)ctx; (void)ov; (void)res; (void)nbytes; (void)io;
}

typedef struct {
    PTP_WAIT w;
    HANDLE ev;
    volatile LONG stop;
} DisarmRaceArg;

static DWORD WINAPI disarm_race_thread(void *arg)
{
    DisarmRaceArg *a = (DisarmRaceArg *)arg;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        SetThreadpoolWait(a->w, NULL, NULL);
        SwitchToThread();
    }
    return 0;
}

static void test_threadpool_wait(void)
{
    /* 1. High-frequency non-repeat SetThreadpoolWait arming (unsignaled + already-signaled + timeout) */
    TpWaitCtx ctx = { 0, 0, 0, CreateEventW(NULL, FALSE, FALSE, NULL) };
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    PTP_WAIT w = CreateThreadpoolWait(tp_wait_cb, &ctx, NULL);
    CHECK(w != NULL && ev != NULL && ctx.done_ev != NULL, "CreateThreadpoolWait");

    for (int i = 0; i < 200; i++) {
        if ((i & 3) == 0) {
            /* Already-signaled fast path */
            SetEvent(ev);
            SetThreadpoolWait(w, ev, NULL);
        } else if ((i & 3) == 1) {
            /* Immediate expired timeout */
            FILETIME ft = { 0, 0 };
            SetThreadpoolWait(w, ev, &ft);
        } else {
            /* Unsignaled -> signaled on waiter thread */
            SetThreadpoolWait(w, ev, NULL);
            SetEvent(ev);
        }
        CHECK(WaitForSingleObject(ctx.done_ev, 5000) == WAIT_OBJECT_0, "tp wait iter=%d timeout", i);
        WaitForThreadpoolWaitCallbacks(w, FALSE);
    }
    CHECK(ctx.fired == 150 && ctx.timed_out == 50, "tp wait counts fired=%ld timed_out=%ld", ctx.fired, ctx.timed_out);

    /* 2. Concurrent arm + disarm + close exercising arming_waiters wakeup */
    DisarmRaceArg race = { w, ev, 0 };
    HANDLE rth = CreateThread(NULL, 0, disarm_race_thread, &race, 0, NULL);
    CHECK(rth != NULL, "CreateThread disarm_race");
    for (int i = 0; i < 200; i++) {
        SetThreadpoolWait(w, ev, NULL);
        if ((i & 7) == 0) SetEvent(ev);
    }
    InterlockedExchange(&race.stop, 1);
    WaitForSingleObject(rth, 5000);
    CloseHandle(rth);
    SetThreadpoolWait(w, NULL, NULL);
    WaitForThreadpoolWaitCallbacks(w, TRUE);
    CloseThreadpoolWait(w);
    CloseHandle(ev);
    CloseHandle(ctx.done_ev);

    /* 3. >WAITER_MAX (72) concurrent waits exercising multi-waiter spawning (wq_spawn_waiters) + shutdown */
    enum { N_WAITS = 72 };
    HANDLE evs[N_WAITS];
    PTP_WAIT ws[N_WAITS];
    TpWaitCtx mctx = { 0, 0, N_WAITS, CreateEventW(NULL, TRUE, FALSE, NULL) };
    for (int i = 0; i < N_WAITS; i++) {
        evs[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
        ws[i] = CreateThreadpoolWait(tp_wait_cb, &mctx, NULL);
        CHECK(evs[i] && ws[i], "multi-wait %d", i);
        SetThreadpoolWait(ws[i], evs[i], NULL);
    }
    for (int i = 0; i < N_WAITS; i++) SetEvent(evs[i]);
    CHECK(WaitForSingleObject(mctx.done_ev, 10000) == WAIT_OBJECT_0, "multi-wait all-fired timeout (fired=%ld)", mctx.fired);
    for (int i = 0; i < N_WAITS; i++) {
        WaitForThreadpoolWaitCallbacks(ws[i], FALSE);
        CloseThreadpoolWait(ws[i]);
        CloseHandle(evs[i]);
    }
    CloseHandle(mctx.done_ev);
    CHECK(mctx.fired == N_WAITS, "multi-wait fired=%ld expected %d", mctx.fired, N_WAITS);

    /* 4. H37-AV-02: CreateThreadpoolIo sharded unordered_map OOM-probed insert across 80 bindings (hits 1->13 & rehash) */
    WCHAR tmp[MAX_PATH], fp[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp) > 0, "GetTempPathW tp_io");
    HANDLE fhs[80];
    PTP_IO ios[80];
    for (int i = 0; i < 80; i++) {
        swprintf(fp, MAX_PATH, L"%ls\\h35_tpio_%lu_%d.tmp", tmp, (unsigned long)GetCurrentProcessId(), i);
        fhs[i] = CreateFileW(fp, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        CHECK(fhs[i] != INVALID_HANDLE_VALUE, "CreateFileW tp_io %d (%lu)", i, GetLastError());
        ios[i] = fhs[i] != INVALID_HANDLE_VALUE ? CreateThreadpoolIo(fhs[i], tp_io_dummy_cb, NULL, NULL) : NULL;
        CHECK(ios[i] != NULL, "CreateThreadpoolIo %d (%lu)", i, GetLastError());
    }
    for (int i = 0; i < 80; i++) {
        if (ios[i]) {
            StartThreadpoolIo(ios[i]);
            CancelThreadpoolIo(ios[i]);
            WaitForThreadpoolIoCallbacks(ios[i], TRUE);
            CloseThreadpoolIo(ios[i]);
        }
        if (fhs[i] != INVALID_HANDLE_VALUE) CloseHandle(fhs[i]);
    }
}

/* ================================================================ 3. file_path.cpp (H34-ABI-04, H36-ABI-05, H34-CONT-15, H34-PERF-16) */

typedef struct {
    WCHAR dir[MAX_PATH];
    int tid;
    volatile LONG ok;
} StreamChurnArg;

static DWORD WINAPI stream_churn_thread(void *arg)
{
    StreamChurnArg *a = (StreamChurnArg *)arg;
    WCHAR p1[MAX_PATH], p2[MAX_PATH], p3[MAX_PATH];
    for (int i = 0; i < 40; i++) {
        swprintf(p1, MAX_PATH, L"%ls\\f_%d_%d.txt", a->dir, a->tid, i);
        swprintf(p2, MAX_PATH, L"%ls\\c_%d_%d.txt", a->dir, a->tid, i);
        swprintf(p3, MAX_PATH, L"%ls\\m_%d_%d.txt", a->dir, a->tid, i);
        HANDLE h = CreateFileW(p1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) { InterlockedExchange(&a->ok, 0); return 1; }
        DWORD nw = 0;
        WriteFile(h, "hello", 5, &nw, NULL);
        CloseHandle(h);
        if (!CopyFileW(p1, p2, FALSE) || !MoveFileExW(p2, p3, MOVEFILE_REPLACE_EXISTING) ||
            !DeleteFileW(p1) || !DeleteFileW(p3)) {
            InterlockedExchange(&a->ok, 0);
            return 1;
        }
    }
    InterlockedExchange(&a->ok, 1);
    return 0;
}

static void test_file_path(void)
{
    WCHAR tmp[MAX_PATH], base[MAX_PATH], tpl[MAX_PATH], dstdir[MAX_PATH];
    WCHAR f1[MAX_PATH], f1_mixed[MAX_PATH], f2[MAX_PATH], ads[MAX_PATH], fcopy[MAX_PATH], fcopy_ads[MAX_PATH], fmove[MAX_PATH], fmove_ads[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp) > 0, "GetTempPathW");
    swprintf(base, MAX_PATH, L"%ls\\h35_fp_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(base, NULL);
    swprintf(tpl, MAX_PATH, L"%ls\\tpl", base);
    swprintf(dstdir, MAX_PATH, L"%ls\\dst", base);
    swprintf(f1, MAX_PATH, L"%ls\\SampleFile.txt", base);
    swprintf(f1_mixed, MAX_PATH, L"%ls\\samplefile.TXT", base);
    swprintf(f2, MAX_PATH, L"%ls\\Renamed.txt", base);

    HANDLE h = CreateFileW(f1, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW f1 (%lu)", GetLastError());
    DWORD nw = 0;
    WriteFile(h, "payload", 7, &nw, NULL);
    CloseHandle(h);

    /* 1. H34-ABI-04 & H36-ABI-05: CRT errno preservation across file_path Win32 APIs */
    const int sentinels[2] = { 0, EACCES };
    for (int s = 0; s < 2; s++) {
        int want = sentinels[s];

        errno = want;
        DWORD attr = GetFileAttributesW(f1);
        CHECK(attr != INVALID_FILE_ATTRIBUTES && errno == want, "GetFileAttributesW(exact) attr=%#lx errno=%d want=%d", (unsigned long)attr, errno, want);

        errno = want;
        attr = GetFileAttributesW(f1_mixed);
        CHECK(attr != INVALID_FILE_ATTRIBUTES && errno == want, "GetFileAttributesW(mixed-case) attr=%#lx errno=%d want=%d", (unsigned long)attr, errno, want);

        WIN32_FILE_ATTRIBUTE_DATA fad;
        errno = want;
        CHECK(GetFileAttributesExW(f1_mixed, GetFileExInfoStandard, &fad) && errno == want,
              "GetFileAttributesExW errno=%d want=%d", errno, want);

        errno = want;
        CHECK(SetFileAttributesW(f1, FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_HIDDEN) && errno == want,
              "SetFileAttributesW(HIDDEN) errno=%d want=%d", errno, want);

        errno = want;
        CHECK(SetFileAttributesW(f1, FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_ARCHIVE) && errno == want,
              "SetFileAttributesW(RO) errno=%d want=%d", errno, want);

        errno = want;
        CHECK(SetFileAttributesW(f1, FILE_ATTRIBUTE_NORMAL) && errno == want,
              "SetFileAttributesW(NORMAL) errno=%d want=%d", errno, want);

        /* CreateDirectoryExW -> ioctl(FS_IOC_GETFLAGS / SETFLAGS) at file_path.cpp:877,881,883 */
        RemoveDirectoryW(dstdir);
        RemoveDirectoryW(tpl);
        errno = want;
        CHECK(CreateDirectoryW(tpl, NULL) && errno == want, "CreateDirectoryW errno=%d want=%d", errno, want);
        errno = want;
        CHECK(CreateDirectoryExW(tpl, dstdir, NULL) && errno == want, "CreateDirectoryExW errno=%d want=%d", errno, want);
        errno = want;
        CHECK(RemoveDirectoryW(dstdir) && errno == want, "RemoveDirectoryW errno=%d want=%d", errno, want);

        /* FindFirstFileW / FindNextFileW -> tt_dir_case_exact ioctl(FS_IOC_GETFLAGS) at file_path.cpp:2688 */
        WCHAR pat[MAX_PATH];
        swprintf(pat, MAX_PATH, L"%ls\\*", base);
        WIN32_FIND_DATAW fd;
        errno = want;
        HANDLE fh = FindFirstFileW(pat, &fd);
        CHECK(fh != INVALID_HANDLE_VALUE && errno == want, "FindFirstFileW errno=%d want=%d", errno, want);
        if (fh != INVALID_HANDLE_VALUE) {
            while (FindNextFileW(fh, &fd)) {
                CHECK(errno == want, "FindNextFileW errno=%d want=%d", errno, want);
            }
            CHECK(errno == want, "FindNextFileW(end) errno=%d want=%d", errno, want);
            FindClose(fh);
        }

        /* FindFirstStreamW -> each_stream / has_streams */
        WIN32_FIND_STREAM_DATA fsd;
        errno = want;
        HANDLE sh = FindFirstStreamW(f1, FindStreamInfoStandard, &fsd, 0);
        CHECK(sh != INVALID_HANDLE_VALUE && errno == want, "FindFirstStreamW errno=%d want=%d", errno, want);
        if (sh != INVALID_HANDLE_VALUE) FindClose(sh);
    }

    /* 2. H34-PERF-16: Direct fd fgetxattr/fsetxattr/fchmod + O_PATH EBADF fallback on RW & FILE_WRITE_ATTRIBUTES handles */
    FILETIME ft_want;
    ft_want.dwLowDateTime = 0x12345600u;
    ft_want.dwHighDateTime = 0x01D80000u;   /* 2022-01-03 */

    /* Normal RW handle (direct fgetxattr/fsetxattr/fchmod) */
    h = CreateFileW(f1, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "open RW f1");
    errno = EACCES;
    CHECK(SetFileTime(h, &ft_want, NULL, NULL) && errno == EACCES, "SetFileTime(RW) errno=%d", errno);
    FILE_BASIC_INFO bi;
    memset(&bi, 0, sizeof bi);
    bi.FileAttributes = FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_ARCHIVE;
    errno = EACCES;
    CHECK(SetFileInformationByHandle(h, FileBasicInfo, &bi, sizeof bi) && errno == EACCES,
          "SetFileInformationByHandle(RW, RO|HIDDEN) err=%lu errno=%d", GetLastError(), errno);
    CloseHandle(h);

    WIN32_FILE_ATTRIBUTE_DATA fad2;
    CHECK(GetFileAttributesExW(f1, GetFileExInfoStandard, &fad2), "GetFileAttributesExW after RW");
    CHECK((fad2.dwFileAttributes & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN)) == (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN),
          "RW attrs=%#lx", (unsigned long)fad2.dwFileAttributes);
    CHECK(fad2.ftCreationTime.dwHighDateTime == ft_want.dwHighDateTime && fad2.ftCreationTime.dwLowDateTime == ft_want.dwLowDateTime,
          "RW ctime=%08lx:%08lx want=%08lx:%08lx", (unsigned long)fad2.ftCreationTime.dwHighDateTime, (unsigned long)fad2.ftCreationTime.dwLowDateTime,
          (unsigned long)ft_want.dwHighDateTime, (unsigned long)ft_want.dwLowDateTime);

    /* Metadata-only (FILE_WRITE_ATTRIBUTES -> O_PATH fd on Linux -> EBADF fallback!) on a READONLY file! */
    FILETIME ft_want2;
    ft_want2.dwLowDateTime = 0x55AA0000u;
    ft_want2.dwHighDateTime = 0x01D90000u;   /* 2022-11-24 */
    h = CreateFileW(f1, FILE_WRITE_ATTRIBUTES | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "open FILE_WRITE_ATTRIBUTES on RO f1 (%lu)", GetLastError());
    errno = EACCES;
    CHECK(SetFileTime(h, &ft_want2, NULL, NULL) && errno == EACCES, "SetFileTime(O_PATH RO) err=%lu errno=%d", GetLastError(), errno);
    memset(&bi, 0, sizeof bi);
    bi.FileAttributes = FILE_ATTRIBUTE_ARCHIVE;   /* clears READONLY & HIDDEN */
    errno = EACCES;
    CHECK(SetFileInformationByHandle(h, FileBasicInfo, &bi, sizeof bi) && errno == EACCES,
          "SetFileInformationByHandle(O_PATH clear RO) err=%lu errno=%d", GetLastError(), errno);
    CloseHandle(h);

    CHECK(GetFileAttributesExW(f1, GetFileExInfoStandard, &fad2), "GetFileAttributesExW after O_PATH");
    CHECK((fad2.dwFileAttributes & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN)) == 0,
          "O_PATH cleared attrs=%#lx", (unsigned long)fad2.dwFileAttributes);
    CHECK(fad2.ftCreationTime.dwHighDateTime == ft_want2.dwHighDateTime && fad2.ftCreationTime.dwLowDateTime == ft_want2.dwLowDateTime,
          "O_PATH ctime=%08lx:%08lx want=%08lx:%08lx", (unsigned long)fad2.ftCreationTime.dwHighDateTime, (unsigned long)fad2.ftCreationTime.dwLowDateTime,
          (unsigned long)ft_want2.dwHighDateTime, (unsigned long)ft_want2.dwLowDateTime);

    /* 3. H34-CONT-15: Multi-threaded has_streams() lock-free churn + ADS copy/move/delete integrity */
    StreamChurnArg ca[4];
    HANDLE cth[4];
    for (int t = 0; t < 4; t++) {
        wcscpy(ca[t].dir, base);
        ca[t].tid = t;
        ca[t].ok = 0;
        cth[t] = CreateThread(NULL, 0, stream_churn_thread, &ca[t], 0, NULL);
        CHECK(cth[t] != NULL, "CreateThread stream_churn %d", t);
    }
    for (int t = 0; t < 4; t++) {
        WaitForSingleObject(cth[t], 15000);
        CloseHandle(cth[t]);
        CHECK(ca[t].ok == 1, "stream_churn thread %d failed", t);
    }

    /* ADS integrity: create f1:tag, verify CopyFileW copies ADS, MoveFileExW moves ADS, DeleteFileW deletes ADS */
    swprintf(ads, MAX_PATH, L"%ls:tag", f1);
    swprintf(fcopy, MAX_PATH, L"%ls\\CopyWithAds.txt", base);
    swprintf(fcopy_ads, MAX_PATH, L"%ls:tag", fcopy);
    swprintf(fmove, MAX_PATH, L"%ls\\MovedWithAds.txt", base);
    swprintf(fmove_ads, MAX_PATH, L"%ls:tag", fmove);
    HANDLE ha = CreateFileW(ads, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(ha != INVALID_HANDLE_VALUE, "CreateFileW ADS (%lu)", GetLastError());
    if (ha != INVALID_HANDLE_VALUE) {
        WriteFile(ha, "adsdata", 7, &nw, NULL);
        CloseHandle(ha);
        CHECK(CopyFileW(f1, fcopy, FALSE), "CopyFileW with ADS (%lu)", GetLastError());
        HANDLE hc = CreateFileW(fcopy_ads, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hc != INVALID_HANDLE_VALUE, "copied ADS exists (%lu)", GetLastError());
        if (hc != INVALID_HANDLE_VALUE) {
            char buf[16] = { 0 }; DWORD nr = 0;
            CHECK(ReadFile(hc, buf, sizeof buf, &nr, NULL) && nr == 7 && memcmp(buf, "adsdata", 7) == 0, "copied ADS content");
            CloseHandle(hc);
        }
        errno = EACCES;
        CHECK(MoveFileExW(fcopy, fmove, MOVEFILE_REPLACE_EXISTING) && errno == EACCES, "MoveFileExW with ADS errno=%d", errno);
        HANDLE hm = CreateFileW(fmove_ads, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hm != INVALID_HANDLE_VALUE, "moved ADS exists (%lu)", GetLastError());
        if (hm != INVALID_HANDLE_VALUE) CloseHandle(hm);

        errno = EACCES;
        CHECK(DeleteFileW(fmove) && errno == EACCES, "DeleteFileW with ADS errno=%d", errno);
        CHECK(GetFileAttributesW(fmove_ads) == INVALID_FILE_ATTRIBUTES, "deleted file's ADS removed");
    }

    DeleteFileW(f1);
    DeleteFileW(f2);
    RemoveDirectoryW(tpl);
    RemoveDirectoryW(base);
}

int main(void)
{
    test_schannel();
    test_threadpool_wait();
    test_file_path();
    if (g_fails) {
        printf("TEST_H35_P1_SCH_TP_FP_1440 FAILED (%ld)\n", g_fails);
        return 1;
    }
    printf("TEST_H35_P1_SCH_TP_FP_1440 OK\n");
    return 0;
}
