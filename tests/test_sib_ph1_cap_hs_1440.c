/* Regression test for SIB-PH1-CAP-06 (hbroker.cpp + schannel.cpp):
 *  1. HBroker vq_cache: >4 concurrent remote PIDs (10 children) queried round-robin
 *     stay cached without thrashing IPC RPCs, remain coherent on VirtualProtect/exit,
 *     and clean up cleanly on process exit + CloseHandle.
 *  2. Schannel sess_cache: >64 concurrent TLS targets (80 distinct hostnames) remain
 *     resident in the session cache (entries 0..19 all resume with YES, which would
 *     all be LRU-evicted under the old MAX_SESS_CACHE=64), and honor targeted
 *     SslEmptyCacheW and FreeCredentialsHandle cleanup.
 *
 * Usage:
 *   test_sib_ph1_cap_hs_1440.exe <tls_port>
 *   test_sib_ph1_cap_hs_1440.exe child_vq     (internal child worker)
 */
#define _WIN32_WINNT 0x0A00
#define SECURITY_WIN32
#include <winsock2.h>
#include <windows.h>
#include <schannel.h>
#include <security.h>
#include <sspi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ============================================================================
 * Part 1: >4 concurrent remote-PID VirtualQueryEx vq_cache
 * ============================================================================ */
#define VQ_CHILDREN 10
#define VQ_NREG     16
#define VQ_STEP     0x10000u
#define VQ_ROUNDS   40

typedef struct {
    PROCESS_INFORMATION pi;
    HANDLE in_wr;
    HANDLE out_rd;
    uintptr_t base;
} child_proc;

static BOOL spawn_child(const char *exe, const char *args, child_proc *cp)
{
    memset(cp, 0, sizeof *cp);
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE in_rd = NULL, in_wr = NULL, out_rd = NULL, out_wr = NULL;
    if (!CreatePipe(&in_rd, &in_wr, &sa, 0)) return FALSE;
    if (!CreatePipe(&out_rd, &out_wr, &sa, 0)) { CloseHandle(in_rd); CloseHandle(in_wr); return FALSE; }
    SetHandleInformation(in_wr, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(out_rd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in_rd;
    si.hStdOutput = out_wr;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);

    char cmd[2048];
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, args);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &cp->pi);
    CloseHandle(in_rd);
    CloseHandle(out_wr);
    if (!ok) {
        CloseHandle(in_wr);
        CloseHandle(out_rd);
        return FALSE;
    }
    cp->in_wr = in_wr;
    cp->out_rd = out_rd;
    return TRUE;
}

static BOOL read_line(HANDLE rd, char *buf, size_t cap)
{
    size_t n = 0;
    while (n + 1 < cap) {
        char c = 0;
        DWORD got = 0;
        if (!ReadFile(rd, &c, 1, &got, NULL) || got == 0) break;
        if (c == '\r') continue;
        if (c == '\n') { buf[n] = '\0'; return TRUE; }
        buf[n++] = c;
    }
    buf[n] = '\0';
    return n > 0;
}

static int run_child_vq(void)
{
    unsigned char *base = (unsigned char *)VirtualAlloc(NULL, (SIZE_T)VQ_NREG * VQ_STEP, MEM_RESERVE, PAGE_READWRITE);
    if (!base) return 2;
    for (int i = 0; i < VQ_NREG; i++) {
        DWORD prot = (i & 1) ? PAGE_READONLY : PAGE_READWRITE;
        if (!VirtualAlloc(base + (SIZE_T)i * VQ_STEP, VQ_STEP, MEM_COMMIT, prot)) return 3;
    }
    printf("READY %llx\n", (unsigned long long)(uintptr_t)base);
    fflush(stdout);

    HANDLE hin = GetStdHandle(STD_INPUT_HANDLE);
    for (;;) {
        char cmd = 0;
        DWORD got = 0;
        if (!ReadFile(hin, &cmd, 1, &got, NULL) || got == 0 || cmd == 'q') break;
        if (cmd == 'p') {
            DWORD old = 0;
            VirtualProtect(base + 4u * VQ_STEP, VQ_STEP, PAGE_READONLY, &old);
            printf("K\n");
            fflush(stdout);
        }
    }
    VirtualFree(base, 0, MEM_RELEASE);
    return 0;
}

static void send_cmd_wait(child_proc *cp, char cmd)
{
    DWORD wr = 0;
    CHECK(WriteFile(cp->in_wr, &cmd, 1, &wr, NULL) && wr == 1, "write cmd '%c'", cmd);
    char line[64] = "";
    CHECK(read_line(cp->out_rd, line, sizeof line) && line[0] == 'K', "ack '%c' got '%s'", cmd, line);
}

static void stop_child(child_proc *cp)
{
    if (cp->in_wr) {
        char q = 'q';
        DWORD wr = 0;
        WriteFile(cp->in_wr, &q, 1, &wr, NULL);
        CloseHandle(cp->in_wr);
        cp->in_wr = NULL;
    }
    if (cp->pi.hProcess) {
        DWORD w = WaitForSingleObject(cp->pi.hProcess, 10000);
        CHECK(w == WAIT_OBJECT_0, "child wait=%lu", (unsigned long)w);
    }
}

static void close_child(child_proc *cp)
{
    if (cp->in_wr) { CloseHandle(cp->in_wr); cp->in_wr = NULL; }
    if (cp->out_rd) { CloseHandle(cp->out_rd); cp->out_rd = NULL; }
    if (cp->pi.hThread) { CloseHandle(cp->pi.hThread); cp->pi.hThread = NULL; }
    if (cp->pi.hProcess) { CloseHandle(cp->pi.hProcess); cp->pi.hProcess = NULL; }
}

static void test_hbroker_multi_pid_vq(const char *self_exe)
{
    child_proc ch[VQ_CHILDREN];
    memset(ch, 0, sizeof ch);
    for (int c = 0; c < VQ_CHILDREN; c++) {
        CHECK(spawn_child(self_exe, "child_vq", &ch[c]), "spawn child %d err=%lu", c, GetLastError());
    }
    for (int c = 0; c < VQ_CHILDREN; c++) {
        if (!ch[c].out_rd) continue;
        char line[128] = "";
        unsigned long long b = 0;
        CHECK(read_line(ch[c].out_rd, line, sizeof line) && sscanf(line, "READY %llx", &b) == 1 && b != 0,
              "child %d READY line='%s'", c, line);
        ch[c].base = (uintptr_t)b;
    }
    if (g_fail) goto cleanup;

    MEMORY_BASIC_INFORMATION mbi;
    /* Warm all 10 slots (1 RPC each; each batch fetches all 16 regions in 1 shot) */
    for (int c = 0; c < VQ_CHILDREN; c++) {
        SIZE_T r = VirtualQueryEx(ch[c].pi.hProcess, (const void *)ch[c].base, &mbi, sizeof mbi);
        CHECK(r == sizeof mbi && mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READWRITE,
              "warm child %d r=%lu st=%#lx prot=%#lx", c, (unsigned long)r, (unsigned long)mbi.State, (unsigned long)mbi.Protect);
        DWORD hcnt = 0;
        CHECK(GetProcessHandleCount(ch[c].pi.hProcess, &hcnt) && hcnt > 0, "warm hcount child %d", c);
    }

    /* Round-robin across all 10 children x 16 regions x 40 rounds = 6400 VirtualQueryEx calls.
     * With VQ_CACHE_SLOTS=4 this thrashes 100% on every round (evicting every PID before reuse).
     * With VQ_CACHE_SLOTS=64 all 10 PIDs stay resident -> 0 IPC RPCs during the entire loop. */
    LARGE_INTEGER freq, t0, t1, t2;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);
    for (int round = 0; round < VQ_ROUNDS; round++) {
        for (int c = 0; c < VQ_CHILDREN; c++) {
            for (int i = 0; i < VQ_NREG; i++) {
                uintptr_t a = ch[c].base + (uintptr_t)i * VQ_STEP;
                SIZE_T r = VirtualQueryEx(ch[c].pi.hProcess, (const void *)a, &mbi, sizeof mbi);
                DWORD want = (i & 1) ? PAGE_READONLY : PAGE_READWRITE;
                if (r != sizeof mbi || (uintptr_t)mbi.BaseAddress != a || mbi.RegionSize != VQ_STEP ||
                    mbi.State != MEM_COMMIT || mbi.Protect != want) {
                    CHECK(0, "rr mismatch round=%d c=%d i=%d r=%lu prot=%#lx want=%#lx",
                          round, c, i, (unsigned long)r, (unsigned long)mbi.Protect, (unsigned long)want);
                    goto after_rr;
                }
            }
        }
    }
after_rr:
    QueryPerformanceCounter(&t1);

    /* Measure uncached single-RPC baseline on the same 10 children */
    const int rpc_calls = VQ_ROUNDS * VQ_CHILDREN; /* 400 RPCs */
    for (int round = 0; round < VQ_ROUNDS; round++) {
        for (int c = 0; c < VQ_CHILDREN; c++) {
            DWORD hcnt = 0;
            if (!GetProcessHandleCount(ch[c].pi.hProcess, &hcnt)) {
                CHECK(0, "hcount failed round=%d c=%d", round, c);
                break;
            }
        }
    }
    QueryPerformanceCounter(&t2);

    double vq_per_call = (double)(t1.QuadPart - t0.QuadPart) / (double)(VQ_ROUNDS * VQ_CHILDREN * VQ_NREG);
    double rpc_per_call = (double)(t2.QuadPart - t1.QuadPart) / (double)rpc_calls;
    double speedup = vq_per_call > 0.0 ? rpc_per_call / vq_per_call : 0.0;
    CHECK(speedup >= 4.0, "multi-PID vq_cache speedup too low: %.2fx (want >=4.0x)", speedup);

    /* Coherence on earliest (#0) and latest (#9) slots while middle (#5) stays untouched */
    send_cmd_wait(&ch[0], 'p');
    send_cmd_wait(&ch[VQ_CHILDREN - 1], 'p');
    CHECK(VirtualQueryEx(ch[0].pi.hProcess, (const void *)(ch[0].base + 4u * VQ_STEP), &mbi, sizeof mbi) == sizeof mbi &&
          mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READONLY,
          "child 0 coherence prot=%#lx want RO", (unsigned long)mbi.Protect);
    CHECK(VirtualQueryEx(ch[VQ_CHILDREN - 1].pi.hProcess, (const void *)(ch[VQ_CHILDREN - 1].base + 4u * VQ_STEP), &mbi, sizeof mbi) == sizeof mbi &&
          mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READONLY,
          "child %d coherence prot=%#lx want RO", VQ_CHILDREN - 1, (unsigned long)mbi.Protect);
    CHECK(VirtualQueryEx(ch[5].pi.hProcess, (const void *)(ch[5].base + 4u * VQ_STEP), &mbi, sizeof mbi) == sizeof mbi &&
          mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READWRITE,
          "child 5 untouched prot=%#lx want RW", (unsigned long)mbi.Protect);

    /* Exit first half (children 0..4), verify dead-peer cache eviction + remaining children 5..9 intact */
    for (int c = 0; c < VQ_CHILDREN / 2; c++) stop_child(&ch[c]);
    CHECK(VirtualQueryEx(ch[0].pi.hProcess, (const void *)ch[0].base, &mbi, sizeof mbi) == 0,
          "exited child 0 must not serve stale vq_cache entry");
    for (int c = 0; c < VQ_CHILDREN / 2; c++) close_child(&ch[c]);
    for (int c = VQ_CHILDREN / 2; c < VQ_CHILDREN; c++) {
        SIZE_T r = VirtualQueryEx(ch[c].pi.hProcess, (const void *)(ch[c].base + 2u * VQ_STEP), &mbi, sizeof mbi);
        CHECK(r == sizeof mbi && mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READWRITE,
              "live child %d after half-forget r=%lu prot=%#lx", c, (unsigned long)r, (unsigned long)mbi.Protect);
    }

cleanup:
    for (int c = 0; c < VQ_CHILDREN; c++) {
        stop_child(&ch[c]);
        close_child(&ch[c]);
    }
}

/* ============================================================================
 * Part 2: >64 Schannel TLS session cache entries (MAX_SESS_CACHE = 1024)
 * ============================================================================ */
#define SESS_COUNT  80
#define SESS_CHECK  20

typedef struct {
    DWORD dwFlags;
    DWORD cbSessionId;
    BYTE rgbSessionId[32];
} SessionInfo_;

typedef BOOL (WINAPI *pSslEmptyCacheW_t)(LPWSTR pszTargetName, DWORD dwFlags);

static char g_rbuf[1 << 16];
static int g_rlen;

static SOCKET tls_dial(int port)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((u_short)port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(s, (struct sockaddr *)&a, sizeof a)) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

static int send_all(SOCKET s, const void *p, int n)
{
    for (int k = 0; k < n; ) {
        int r = send(s, (const char *)p + k, n - k, 0);
        if (r <= 0) return 0;
        k += r;
    }
    return 1;
}

static int recv_more(SOCKET s)
{
    int r = recv(s, g_rbuf + g_rlen, (int)sizeof g_rbuf - g_rlen, 0);
    if (r > 0) g_rlen += r;
    return r;
}

static SECURITY_STATUS tls_handshake(SOCKET s, CredHandle *cred, CtxtHandle *ctx, const char *host)
{
    DWORD req = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY |
                ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM;
    DWORD attr = 0;
    SecBuffer ob = { 0, SECBUFFER_TOKEN, NULL };
    SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
    SECURITY_STATUS st = InitializeSecurityContextA(cred, NULL, (SEC_CHAR *)host, req, 0, 0, NULL, 0, ctx, &od, &attr, NULL);
    if (st != SEC_I_CONTINUE_NEEDED) return st;
    if (!send_all(s, ob.pvBuffer, (int)ob.cbBuffer)) { FreeContextBuffer(ob.pvBuffer); return -1; }
    FreeContextBuffer(ob.pvBuffer);
    g_rlen = 0;
    int need_read = 1;
    for (;;) {
        if (need_read && recv_more(s) <= 0) return -1;
        SecBuffer ib[2] = { { (ULONG)g_rlen, SECBUFFER_TOKEN, g_rbuf }, { 0, SECBUFFER_EMPTY, NULL } };
        SecBufferDesc id = { SECBUFFER_VERSION, 2, ib };
        ob.cbBuffer = 0; ob.pvBuffer = NULL; ob.BufferType = SECBUFFER_TOKEN;
        st = InitializeSecurityContextA(cred, ctx, (SEC_CHAR *)host, req, 0, 0, &id, 0, NULL, &od, &attr, NULL);
        if (st == SEC_E_INCOMPLETE_MESSAGE) { need_read = 1; continue; }
        if (ob.cbBuffer && ob.pvBuffer) {
            int ok = send_all(s, ob.pvBuffer, (int)ob.cbBuffer);
            FreeContextBuffer(ob.pvBuffer);
            if (!ok) return -1;
        }
        if (ib[1].BufferType == SECBUFFER_EXTRA) {
            memmove(g_rbuf, g_rbuf + g_rlen - ib[1].cbBuffer, ib[1].cbBuffer);
            g_rlen = (int)ib[1].cbBuffer;
        } else {
            g_rlen = 0;
        }
        if (st != SEC_I_CONTINUE_NEEDED) return st;
        need_read = (g_rlen == 0);
    }
}

/* Sends "RESUMED?" through the TLS connection (also marks manual session accepted!) and reads YES/NO. */
static int tls_query_resumed(SOCKET s, CtxtHandle *ctx)
{
    SecPkgContext_StreamSizes sz;
    if (QueryContextAttributesA(ctx, SECPKG_ATTR_STREAM_SIZES, &sz) != SEC_E_OK) return -1;
    char out[512];
    memcpy(out + sz.cbHeader, "RESUMED?", 8);
    SecBuffer b[4] = {
        { sz.cbHeader, SECBUFFER_STREAM_HEADER, out },
        { 8, SECBUFFER_DATA, out + sz.cbHeader },
        { sz.cbTrailer, SECBUFFER_STREAM_TRAILER, out + sz.cbHeader + 8 },
        { 0, SECBUFFER_EMPTY, NULL }
    };
    SecBufferDesc d = { SECBUFFER_VERSION, 4, b };
    if (EncryptMessage(ctx, 0, &d, 0) != SEC_E_OK ||
        !send_all(s, out, (int)(b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer)))
        return -1;
    for (;;) {
        if (!g_rlen && recv_more(s) <= 0) return -1;
        SecBuffer r[4] = {
            { (ULONG)g_rlen, SECBUFFER_DATA, g_rbuf },
            { 0, SECBUFFER_EMPTY, NULL },
            { 0, SECBUFFER_EMPTY, NULL },
            { 0, SECBUFFER_EMPTY, NULL }
        };
        SecBufferDesc rd = { SECBUFFER_VERSION, 4, r };
        SECURITY_STATUS st = DecryptMessage(ctx, &rd, 0, NULL);
        if (st == SEC_E_INCOMPLETE_MESSAGE) { if (recv_more(s) <= 0) return -1; continue; }
        if (st != SEC_E_OK) return -1;
        SecBuffer *data = NULL, *extra = NULL;
        for (int i = 0; i < 4; i++) {
            if (r[i].BufferType == SECBUFFER_DATA) data = &r[i];
            if (r[i].BufferType == SECBUFFER_EXTRA) extra = &r[i];
        }
        int ans = -1;
        if (data && data->cbBuffer == 3 && !memcmp(data->pvBuffer, "YES", 3)) ans = 1;
        if (data && data->cbBuffer == 2 && !memcmp(data->pvBuffer, "NO", 2)) ans = 0;
        if (extra) {
            memmove(g_rbuf, g_rbuf + g_rlen - extra->cbBuffer, extra->cbBuffer);
            g_rlen = (int)extra->cbBuffer;
        } else {
            g_rlen = 0;
        }
        if (data && data->cbBuffer) return ans;
    }
}

static int tls_connect_check(int port, CredHandle *cred, const char *host, DWORD *si_flags_out)
{
    SOCKET s = tls_dial(port);
    if (s == INVALID_SOCKET) return -2;
    CtxtHandle ctx;
    memset(&ctx, 0, sizeof ctx);
    SECURITY_STATUS st = tls_handshake(s, cred, &ctx, host);
    if (st != SEC_E_OK) {
        closesocket(s);
        return -3;
    }
    SessionInfo_ si;
    memset(&si, 0, sizeof si);
    if (si_flags_out) {
        SECURITY_STATUS qst = QueryContextAttributesA(&ctx, SECPKG_ATTR_SESSION_INFO, &si);
        CHECK(qst == SEC_E_OK, "SECPKG_ATTR_SESSION_INFO(%s) st=%#lx", host, (unsigned long)qst);
        *si_flags_out = si.dwFlags;
    }
    int res = tls_query_resumed(s, &ctx);
    DeleteSecurityContext(&ctx);
    closesocket(s);
    return res;
}

static void test_schannel_sess_cache(int port)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    SCHANNEL_CRED sc;
    memset(&sc, 0, sizeof sc);
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS;
    CredHandle cred;
    memset(&cred, 0, sizeof cred);
    SECURITY_STATUS st = AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND,
                                                   NULL, &sc, NULL, NULL, &cred, NULL);
    CHECK(st == SEC_E_OK, "AcquireCredentialsHandleA st=%#lx", (unsigned long)st);
    if (st != SEC_E_OK) { WSACleanup(); return; }

    /* Populate 80 (> old MAX_SESS_CACHE=64) distinct targets under one CredHandle */
    for (int i = 0; i < SESS_COUNT; i++) {
        char host[64];
        snprintf(host, sizeof host, "cap-hs-%03d.test", i);
        DWORD flags = 99;
        int r = tls_connect_check(port, &cred, host, &flags);
        CHECK(r == 0 && flags == 0, "initial connect %s res=%d flags=%#lx", host, r, (unsigned long)flags);
        if (r < 0) break;
    }

    /* Earliest 20 targets (0..15 were guaranteed LRU-evicted at cap 64) MUST still resume! */
    for (int i = 0; i < SESS_CHECK; i++) {
        char host[64];
        snprintf(host, sizeof host, "cap-hs-%03d.test", i);
        DWORD flags = 0;
        int r = tls_connect_check(port, &cred, host, &flags);
        CHECK(r == 1 && (flags & 1u) != 0, "resumed connect %s res=%d flags=%#lx (want 1)", host, r, (unsigned long)flags);
    }

    /* Targeted SslEmptyCacheW evicts only the requested target */
    HMODULE hsec = GetModuleHandleA("secur32.dll");
    if (!hsec) hsec = LoadLibraryA("secur32.dll");
    pSslEmptyCacheW_t pEmpty = hsec ? (pSslEmptyCacheW_t)(void *)GetProcAddress(hsec, "SslEmptyCacheW") : NULL;
    CHECK(pEmpty != NULL, "SslEmptyCacheW export missing");
    if (pEmpty) {
        CHECK(pEmpty((LPWSTR)L"cap-hs-000.test", 0), "SslEmptyCacheW(cap-hs-000.test)");
        DWORD f0 = 99, f1 = 0;
        int r0 = tls_connect_check(port, &cred, "cap-hs-000.test", &f0);
        int r1 = tls_connect_check(port, &cred, "cap-hs-001.test", &f1);
        CHECK(r0 == 0 && f0 == 0, "purged target must not resume: r0=%d f0=%#lx", r0, (unsigned long)f0);
        CHECK(r1 == 1 && (f1 & 1u) != 0, "sibling target must still resume: r1=%d f1=%#lx", r1, (unsigned long)f1);
    }

    /* FreeCredentialsHandle purges all sessions for that CredHandle */
    FreeCredentialsHandle(&cred);
    CredHandle cred2;
    memset(&cred2, 0, sizeof cred2);
    st = AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND,
                                   NULL, &sc, NULL, NULL, &cred2, NULL);
    CHECK(st == SEC_E_OK, "AcquireCredentialsHandleA #2 st=%#lx", (unsigned long)st);
    if (st == SEC_E_OK) {
        DWORD f = 99;
        int r = tls_connect_check(port, &cred2, "cap-hs-001.test", &f);
        CHECK(r == 0 && f == 0, "fresh CredHandle must not resume freed cred session: r=%d f=%#lx", r, (unsigned long)f);
        if (pEmpty) CHECK(pEmpty(NULL, 0), "SslEmptyCacheW(NULL)");
        FreeCredentialsHandle(&cred2);
    }
    WSACleanup();
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "child_vq"))
        return run_child_vq();
    if (argc < 2) {
        fprintf(stderr, "usage: %s <tls_port>\n", argv[0]);
        return 2;
    }
    int port = atoi(argv[1]);
    CHECK(port > 0 && port < 65536, "bad port '%s'", argv[1]);

    char self[MAX_PATH] = "";
    CHECK(GetModuleFileNameA(NULL, self, sizeof self) > 0, "GetModuleFileNameA");
    if (!g_fail) {
        test_hbroker_multi_pid_vq(self);
        test_schannel_sess_cache(port);
    }
    if (g_fail) {
        fprintf(stderr, "TEST_SIB_PH1_CAP_HS_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_SIB_PH1_CAP_HS_1440 OK\n");
    return 0;
}
