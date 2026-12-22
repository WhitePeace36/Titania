/* Performance Storm Benchmark Suite 7b: process spawn/open, tokens & ACLs, WinHTTP, SChannel, device enumeration, WMI
 * Structured output per storm:
 *   STORM <name> threads=<N> ops=<K> wall_ms=<M> ns_op=<X> p50_ns=<P50> p99_ns=<P99> ops_s=<R>
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define SECURITY_WIN32
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <sddl.h>
#include <winhttp.h>
#include <wincrypt.h>
#include <schannel.h>
#include <security.h>
#include <setupapi.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemcli.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypt32_fixtures.h"

#ifndef SP_PROT_TLS1_3_CLIENT
#define SP_PROT_TLS1_3_CLIENT 0x00002000
#endif

#define MAX_THREADS 8
#define MAX_SAMPLES 256

static volatile LONG g_checks;
static volatile LONG g_fails;
static volatile LONG g_fail_prints;
static double g_qpc_ns_per_tick;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        if (InterlockedIncrement(&g_fail_prints) <= 32) { \
            printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        } \
    } \
} while (0)

static inline LONGLONG qpc_now(void)
{
    LARGE_INTEGER c;
    QueryPerformanceCounter(&c);
    return c.QuadPart;
}

static int cmp_double(const void *a, const void *b)
{
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

typedef void (*storm_fn_t)(int tid, int iter_start, int count, void *ctx);

typedef struct {
    storm_fn_t fn;
    void *ctx;
    int tid;
    int iters;
    int ops_per_iter;
    int batch;
    volatile LONG *ready;
    volatile LONG *go;
    double samples[MAX_SAMPLES];
    int nsamples;
} storm_worker_t;

static DWORD WINAPI storm_worker_proc(LPVOID param)
{
    storm_worker_t *w = (storm_worker_t *)param;
    int batch = w->batch > 0 ? w->batch : 1;
    int chunks = (w->iters + batch - 1) / batch;
    int stride = chunks / MAX_SAMPLES;
    if (stride < 1) stride = 1;

    /* 1-batch warmup before timed barrier */
    w->fn(w->tid, 0, batch < w->iters ? batch : w->iters, w->ctx);

    InterlockedIncrement(w->ready);
    while (InterlockedCompareExchange(w->go, 0, 0) == 0)
        YieldProcessor();

    int done = 0;
    int chunk = 0;
    int nsamples = 0;
    while (done < w->iters) {
        int n = w->iters - done;
        if (n > batch) n = batch;
        if ((chunk % stride) == 0 && nsamples < MAX_SAMPLES) {
            LONGLONG t0 = qpc_now();
            w->fn(w->tid, done, n, w->ctx);
            LONGLONG t1 = qpc_now();
            double dt_ns = (double)(t1 - t0) * g_qpc_ns_per_tick;
            w->samples[nsamples++] = dt_ns / (double)(n * w->ops_per_iter);
        } else {
            w->fn(w->tid, done, n, w->ctx);
        }
        done += n;
        chunk++;
    }
    w->nsamples = nsamples;
    return 0;
}

static void print_storm(const char *name, int nthreads, unsigned long total_ops,
                        double wall_ns, double *samples, int nsamples)
{
    double p50 = 0.0, p99 = 0.0;
    if (nsamples > 0) {
        qsort(samples, (size_t)nsamples, sizeof(double), cmp_double);
        int i50 = (nsamples * 50) / 100;
        int i99 = (nsamples * 99) / 100;
        if (i50 >= nsamples) i50 = nsamples - 1;
        if (i99 >= nsamples) i99 = nsamples - 1;
        p50 = samples[i50];
        p99 = samples[i99];
    }
    double wall_ms = wall_ns / 1e6;
    double ns_op = (total_ops > 0) ? (wall_ns / (double)total_ops) : 0.0;
    double ops_s = (wall_ns > 0.0) ? ((double)total_ops * 1e9 / wall_ns) : 0.0;
    printf("STORM %-20s threads=%d ops=%lu wall_ms=%.2f ns_op=%.1f p50_ns=%.1f p99_ns=%.1f ops_s=%.0f\n",
           name, nthreads, total_ops, wall_ms, ns_op, p50, p99, ops_s);
    fflush(stdout);
}

static void run_storm(const char *name, int nthreads, int iters_per_thread,
                      int ops_per_iter, int batch, storm_fn_t fn, void *ctx)
{
    storm_worker_t workers[MAX_THREADS];
    HANDLE th[MAX_THREADS];
    volatile LONG ready = 0;
    volatile LONG go = 0;

    for (int i = 0; i < nthreads; i++) {
        memset(&workers[i], 0, sizeof(workers[i]));
        workers[i].fn = fn;
        workers[i].ctx = ctx;
        workers[i].tid = i;
        workers[i].iters = iters_per_thread;
        workers[i].ops_per_iter = ops_per_iter;
        workers[i].batch = batch;
        workers[i].ready = &ready;
        workers[i].go = &go;
        th[i] = CreateThread(NULL, 0, storm_worker_proc, &workers[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread failed for %s tid=%d", name, i);
    }

    while (InterlockedCompareExchange(&ready, 0, 0) < nthreads)
        Sleep(0);

    LONGLONG t0 = qpc_now();
    InterlockedExchange(&go, 1);
    DWORD wr = WaitForMultipleObjects((DWORD)nthreads, th, TRUE, INFINITE);
    LONGLONG t1 = qpc_now();
    CHECK(wr == WAIT_OBJECT_0, "WaitForMultipleObjects failed for %s wr=%lu", name, (unsigned long)wr);

    double all_samples[MAX_THREADS * MAX_SAMPLES];
    int nsamples = 0;
    for (int i = 0; i < nthreads; i++) {
        CloseHandle(th[i]);
        for (int j = 0; j < workers[i].nsamples; j++)
            all_samples[nsamples++] = workers[i].samples[j];
    }

    unsigned long total_ops = (unsigned long)nthreads * (unsigned long)iters_per_thread * (unsigned long)ops_per_iter;
    double wall_ns = (double)(t1 - t0) * g_qpc_ns_per_tick;
    print_storm(name, nthreads, total_ops, wall_ns, all_samples, nsamples);
}

/* ================================================================ 1. proc_spawn_exit */
static WCHAR g_exe[MAX_PATH];

static void fn_proc_spawn_exit(int tid, int start, int count, void *vctx)
{
    (void)vctx;
    for (int i = 0; i < count; i++) {
        DWORD want = 1000u + (DWORD)tid * 100u + (DWORD)(start + i); /* never STILL_ACTIVE (259) */
        WCHAR cmd[MAX_PATH + 40];
        swprintf(cmd, MAX_PATH + 40, L"\"%s\" --child-exit %lu", g_exe, (unsigned long)want);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        BOOL ok = CreateProcessW(g_exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcessW gle=%lu", (unsigned long)GetLastError());
        if (!ok) continue;
        DWORD wr = WaitForSingleObject(pi.hProcess, 30000);
        CHECK(wr == WAIT_OBJECT_0, "child wait wr=%lu", (unsigned long)wr);
        DWORD code = 0;
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == want,
              "child exit code %lu, want %lu", (unsigned long)code, (unsigned long)want);
        CHECK(CloseHandle(pi.hThread) && CloseHandle(pi.hProcess), "CloseHandle(child)");
    }
}

/* ================================================================ 2. sec_token_acl */
typedef struct {
    HANDLE imp;               /* impersonation token for AccessCheck */
    PSID everyone, stranger;
    PSECURITY_DESCRIPTOR sd;  /* Everyone: FILE_GENERIC_READ only */
    BYTE user[SECURITY_MAX_SID_SIZE];
    DWORD ngroups;
} sec_ctx_t;

static void fn_sec_token_acl(int tid, int start, int count, void *vctx)
{
    (void)tid; (void)start;
    sec_ctx_t *c = (sec_ctx_t *)vctx;
    GENERIC_MAPPING map = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
    union { TOKEN_USER u; TOKEN_GROUPS g; BYTE b[8192]; } buf;
    int bad = 0;
    for (int i = 0; i < count; i++) {
        HANDLE tok = NULL;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) { bad++; continue; }
        DWORD len = 0;
        if (!GetTokenInformation(tok, TokenUser, &buf, sizeof(buf), &len) || !EqualSid(buf.u.User.Sid, c->user)) bad++;
        if (!GetTokenInformation(tok, TokenGroups, &buf, sizeof(buf), &len) || buf.g.GroupCount != c->ngroups) bad++;
        if (!CloseHandle(tok)) bad++;

        BOOL in = FALSE, out = TRUE;
        if (!CheckTokenMembership(NULL, c->everyone, &in) || !in) bad++;
        if (!CheckTokenMembership(NULL, c->stranger, &out) || out) bad++;

        PRIVILEGE_SET ps;
        DWORD plen = sizeof(ps), granted = 0;
        BOOL st = FALSE;
        if (!AccessCheck(c->sd, c->imp, FILE_GENERIC_READ, &map, &ps, &plen, &granted, &st) ||
            !st || granted != FILE_GENERIC_READ) bad++;
        plen = sizeof(ps);
        st = TRUE;
        if (!AccessCheck(c->sd, c->imp, FILE_WRITE_DATA, &map, &ps, &plen, &granted, &st) ||
            st || granted != 0 || GetLastError() != ERROR_ACCESS_DENIED) bad++;
    }
    if (bad) CHECK(0, "sec_token_acl mismatch count=%d", bad);
}

/* ================================================================ 3. proc_open_query */
static void fn_proc_open_query(int tid, int start, int count, void *vctx)
{
    (void)tid; (void)start; (void)vctx;
    int bad = 0;
    for (int i = 0; i < count; i++) {
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
        if (!h) { bad++; continue; }
        WCHAR path[MAX_PATH];
        DWORD n = MAX_PATH;
        if (!QueryFullProcessImageNameW(h, 0, path, &n) || n == 0 || n != wcslen(path) || _wcsicmp(path, g_exe) != 0)
            bad++;
        if (!CloseHandle(h)) bad++;
    }
    if (bad) CHECK(0, "proc_open_query mismatch count=%d", bad);
}

/* ================================================================ 4a. http_loopback */
#define HTTP_BODY "TitaniaStorm7b"

typedef struct {
    SOCKET lst;
    USHORT port;
    volatile LONG stop;
    volatile LONG conns;
    HINTERNET con;
} http_ctx_t;

typedef struct { http_ctx_t *h; SOCKET s; } http_conn_t;

/* one keep-alive connection: answers every GET until the client closes */
static DWORD WINAPI http_conn_proc(LPVOID param)
{
    http_conn_t *c = (http_conn_t *)param;
    static const char resp[] = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 14\r\n\r\n" HTTP_BODY;
    char req[4096];
    int have = 0, r;
    while (have < (int)sizeof(req) - 1 && (r = recv(c->s, req + have, (int)sizeof(req) - 1 - have, 0)) > 0) {
        have += r;
        req[have] = 0;
        if (!strstr(req, "\r\n\r\n")) continue;
        CHECK(strncmp(req, "GET /storm HTTP/1.1\r\n", 21) == 0, "http server: unexpected request");
        have = 0;
        if (send(c->s, resp, (int)sizeof(resp) - 1, 0) != (int)sizeof(resp) - 1) break;
    }
    closesocket(c->s);
    InterlockedDecrement(&c->h->conns);
    free(c);
    return 0;
}

static DWORD WINAPI http_accept_proc(LPVOID param)
{
    http_ctx_t *h = (http_ctx_t *)param;
    for (;;) {
        SOCKET s = accept(h->lst, NULL, NULL);
        if (s == INVALID_SOCKET || h->stop) {
            CHECK(h->stop, "http accept failed wsa=%d", WSAGetLastError());
            if (s != INVALID_SOCKET) closesocket(s);
            return 0;
        }
        int one = 1;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
        http_conn_t *c = (http_conn_t *)malloc(sizeof(*c));
        c->h = h;
        c->s = s;
        InterlockedIncrement(&h->conns);
        HANDLE t = CreateThread(NULL, 0, http_conn_proc, c, 0, NULL);
        CHECK(t != NULL, "CreateThread http connection");
        if (t) CloseHandle(t);
    }
}

/* connects to the listener: the loopback probe, and the wake-up of accept() at shutdown */
static int http_poke(USHORT port)
{
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = port;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return WSAGetLastError();
    int err = connect(s, (struct sockaddr *)&sa, sizeof(sa)) == 0 ? 0 : WSAGetLastError();
    closesocket(s);
    return err;
}

static int http_listen(http_ctx_t *h)
{
    struct sockaddr_in sa;
    int slen = sizeof(sa);
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    h->lst = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (h->lst == INVALID_SOCKET || bind(h->lst, (struct sockaddr *)&sa, sizeof(sa)) != 0 ||
        listen(h->lst, SOMAXCONN) != 0 || getsockname(h->lst, (struct sockaddr *)&sa, &slen) != 0)
        return WSAGetLastError();
    h->port = sa.sin_port;
    return http_poke(h->port);
}

static void fn_http_loopback(int tid, int start, int count, void *vctx)
{
    (void)tid; (void)start;
    http_ctx_t *h = (http_ctx_t *)vctx;
    for (int i = 0; i < count; i++) {
        HINTERNET r = WinHttpOpenRequest(h->con, L"GET", L"/storm", NULL, WINHTTP_NO_REFERER,
                                         WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
        BOOL ok = r && WinHttpSendRequest(r, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                  WinHttpReceiveResponse(r, NULL);
        CHECK(ok, "WinHTTP request failed gle=%lu", (unsigned long)GetLastError());
        if (ok) {
            DWORD status = 0, cb = sizeof(status), got = 0, n = 0;
            char body[64];
            CHECK(WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                      WINHTTP_HEADER_NAME_BY_INDEX, &status, &cb, WINHTTP_NO_HEADER_INDEX) &&
                  status == 200, "http status %lu", (unsigned long)status);
            while (got < sizeof(body) && WinHttpReadData(r, body + got, (DWORD)sizeof(body) - got, &n) && n)
                got += n;
            CHECK(got == sizeof(HTTP_BODY) - 1 && memcmp(body, HTTP_BODY, got) == 0, "http body len=%lu", (unsigned long)got);
        }
        if (r) CHECK(WinHttpCloseHandle(r), "WinHttpCloseHandle(request)");
    }
}

static void storm_http(void)
{
    WSADATA wsa;
    int wr = WSAStartup(MAKEWORD(2, 2), &wsa);
    CHECK(wr == 0, "WSAStartup failed=%d", wr);
    if (wr != 0) return;

    http_ctx_t h;
    memset(&h, 0, sizeof(h));
    int err = http_listen(&h);
    if (err == WSAENETUNREACH || err == WSAEADDRNOTAVAIL) {
        printf("STORM http_loopback        SKIPPED (loopback unavailable, wsa=%d)\n", err);
        fflush(stdout);
    } else {
        CHECK(err == 0, "loopback listener failed wsa=%d", err);
        HANDLE t = err ? NULL : CreateThread(NULL, 0, http_accept_proc, &h, 0, NULL);
        CHECK(t != NULL, "CreateThread http accept");
        HINTERNET ses = WinHttpOpen(L"TitaniaStorm7b/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        h.con = ses ? WinHttpConnect(ses, L"127.0.0.1", ntohs(h.port), 0) : NULL;
        CHECK(h.con != NULL, "WinHttpOpen/Connect gle=%lu", (unsigned long)GetLastError());
        if (t && h.con) {
            run_storm("http_loopback", 1, 300, 1, 1, fn_http_loopback, &h);
            run_storm("http_loopback", 8, 100, 1, 1, fn_http_loopback, &h);
        }
        if (h.con) WinHttpCloseHandle(h.con);
        if (ses) WinHttpCloseHandle(ses);
        if (t) {
            h.stop = 1;
            CHECK(http_poke(h.port) == 0, "http accept wake-up failed");
            CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0, "http accept thread did not stop");
            CloseHandle(t);
            /* closing the session closes its pooled connections; the server threads use `h` until then */
            for (int i = 0; i < 1000 && InterlockedCompareExchange(&h.conns, 0, 0) != 0; i++)
                Sleep(10);
            CHECK(h.conns == 0, "%ld http connections still open after WinHttpCloseHandle", (long)h.conns);
        }
    }
    if (h.lst != INVALID_SOCKET) closesocket(h.lst);
    WSACleanup();
}

/* ================================================================ 4b. schannel_tls_loopback */
/* moves one SSPI output token to the peer's input buffer */
static int tls_push(SecBuffer *ob, BYTE *dst, DWORD *dst_len, DWORD cap)
{
    int ok = 1;
    if (ob->cbBuffer && ob->pvBuffer) {
        ok = *dst_len + ob->cbBuffer <= cap;
        if (ok) {
            memcpy(dst + *dst_len, ob->pvBuffer, ob->cbBuffer);
            *dst_len += ob->cbBuffer;
        }
    }
    if (ob->pvBuffer) FreeContextBuffer(ob->pvBuffer);
    return ok;
}

/* drops the input a call consumed, keeps SECBUFFER_EXTRA or an incomplete record */
static void tls_consume(const SecBuffer *ib, SECURITY_STATUS st, BYTE *buf, DWORD *len)
{
    if (st == SEC_E_INCOMPLETE_MESSAGE) return;
    DWORD ex = ib[1].BufferType == SECBUFFER_EXTRA && ib[1].cbBuffer <= *len ? ib[1].cbBuffer : 0;
    memmove(buf, buf + *len - ex, ex);
    *len = ex;
}

static SECURITY_STATUS tls_handshake(CredHandle *ccred, CredHandle *scred, CtxtHandle *cctx, CtxtHandle *sctx,
                                     int *c_started, int *s_started)
{
    BYTE c2s[32768], s2c[32768];
    DWORD c2s_len = 0, s2c_len = 0, attr;
    int c_done = 0, s_done = 0;
    for (int iter = 0; iter < 16 && !(c_done && s_done); iter++) {
        if (!c_done) {
            SecBuffer ib[2] = { { s2c_len, SECBUFFER_TOKEN, s2c }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBuffer ob = { 0, SECBUFFER_TOKEN, NULL };
            SecBufferDesc id = { SECBUFFER_VERSION, 2, ib }, od = { SECBUFFER_VERSION, 1, &ob };
            SECURITY_STATUS st = InitializeSecurityContextW(
                ccred, *c_started ? cctx : NULL, (SEC_WCHAR *)L"localhost",
                ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_CONFIDENTIALITY | ISC_REQ_STREAM, 0, 0,
                *c_started ? &id : NULL, 0, *c_started ? NULL : cctx, &od, &attr, NULL);
            if (st != SEC_E_OK && st != SEC_I_CONTINUE_NEEDED && st != SEC_E_INCOMPLETE_MESSAGE) return st;
            *c_started = 1;
            tls_consume(ib, st, s2c, &s2c_len);
            if (!tls_push(&ob, c2s, &c2s_len, sizeof(c2s))) return SEC_E_BUFFER_TOO_SMALL;
            c_done = st == SEC_E_OK;
        }
        if (!s_done && c2s_len) {
            SecBuffer ib[2] = { { c2s_len, SECBUFFER_TOKEN, c2s }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBuffer ob = { 0, SECBUFFER_TOKEN, NULL };
            SecBufferDesc id = { SECBUFFER_VERSION, 2, ib }, od = { SECBUFFER_VERSION, 1, &ob };
            SECURITY_STATUS st = AcceptSecurityContext(
                scred, *s_started ? sctx : NULL, &id,
                ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_CONFIDENTIALITY | ASC_REQ_STREAM, 0,
                *s_started ? NULL : sctx, &od, &attr, NULL);
            if (st != SEC_E_OK && st != SEC_I_CONTINUE_NEEDED && st != SEC_E_INCOMPLETE_MESSAGE) return st;
            if (st != SEC_E_INCOMPLETE_MESSAGE) *s_started = 1;
            tls_consume(ib, st, c2s, &c2s_len);
            if (!tls_push(&ob, s2c, &s2c_len, sizeof(s2c))) return SEC_E_BUFFER_TOO_SMALL;
            s_done = st == SEC_E_OK;
        }
    }
    return c_done && s_done ? SEC_E_OK : SEC_E_INTERNAL_ERROR;
}

static void fn_schannel_tls(int tid, int start, int count, void *vctx)
{
    (void)tid; (void)start;
    PCCERT_CONTEXT cert = (PCCERT_CONTEXT)vctx;
    for (int i = 0; i < count; i++) {
        SCHANNEL_CRED sc, cc;
        memset(&sc, 0, sizeof(sc));
        sc.dwVersion = SCHANNEL_CRED_VERSION;
        sc.cCreds = 1;
        sc.paCred = &cert;
        memset(&cc, 0, sizeof(cc));
        cc.dwVersion = SCHANNEL_CRED_VERSION;
        cc.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS;
        CredHandle scred, ccred;
        SECURITY_STATUS ss = AcquireCredentialsHandleW(NULL, (SEC_WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND,
                                                       NULL, &sc, NULL, NULL, &scred, NULL);
        SECURITY_STATUS cs = AcquireCredentialsHandleW(NULL, (SEC_WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND,
                                                       NULL, &cc, NULL, NULL, &ccred, NULL);
        CHECK(ss == SEC_E_OK && cs == SEC_E_OK, "AcquireCredentialsHandleW srv=0x%08lx cli=0x%08lx",
              (unsigned long)ss, (unsigned long)cs);
        if (ss == SEC_E_OK && cs == SEC_E_OK) {
            CtxtHandle cctx, sctx;
            int c_started = 0, s_started = 0;
            SECURITY_STATUS st = tls_handshake(&ccred, &scred, &cctx, &sctx, &c_started, &s_started);
            CHECK(st == SEC_E_OK, "TLS handshake st=0x%08lx", (unsigned long)st);
            if (st == SEC_E_OK) {
                SecPkgContext_ConnectionInfo ci, si;
                memset(&ci, 0, sizeof(ci));
                memset(&si, 0, sizeof(si));
                SECURITY_STATUS q1 = QueryContextAttributesW(&cctx, SECPKG_ATTR_CONNECTION_INFO, &ci);
                SECURITY_STATUS q2 = QueryContextAttributesW(&sctx, SECPKG_ATTR_CONNECTION_INFO, &si);
                /* SP_PROT_*_CLIENT is the matching _SERVER bit << 1 */
                CHECK(q1 == SEC_E_OK && q2 == SEC_E_OK && ci.dwProtocol == si.dwProtocol << 1 &&
                      (ci.dwProtocol == SP_PROT_TLS1_2_CLIENT || ci.dwProtocol == SP_PROT_TLS1_3_CLIENT) &&
                      ci.aiCipher == si.aiCipher && ci.dwCipherStrength >= 128,
                      "TLS connection info cli=0x%lx srv=0x%lx bits=%lu", (unsigned long)ci.dwProtocol,
                      (unsigned long)si.dwProtocol, (unsigned long)ci.dwCipherStrength);
            }
            if (c_started) CHECK(DeleteSecurityContext(&cctx) == SEC_E_OK, "DeleteSecurityContext(client)");
            if (s_started) CHECK(DeleteSecurityContext(&sctx) == SEC_E_OK, "DeleteSecurityContext(server)");
        }
        if (ss == SEC_E_OK) CHECK(FreeCredentialsHandle(&scred) == SEC_E_OK, "FreeCredentialsHandle(server)");
        if (cs == SEC_E_OK) CHECK(FreeCredentialsHandle(&ccred) == SEC_E_OK, "FreeCredentialsHandle(client)");
    }
}

/* ================================================================ 5. dev_enum_disp_setup */
typedef struct { int displays, devices; } dev_ctx_t;

static int scan_displays(void)
{
    DISPLAY_DEVICEW dd;
    int n = 0;
    for (;; n++) {
        memset(&dd, 0, sizeof(dd));
        dd.cb = sizeof(dd);
        if (!EnumDisplayDevicesW(NULL, (DWORD)n, &dd, 0)) return n;
        if (!dd.DeviceName[0]) return -1;
    }
}

static int scan_devices(void)
{
    HDEVINFO set = SetupDiGetClassDevsW(NULL, NULL, NULL, DIGCF_ALLCLASSES | DIGCF_PRESENT);
    if (set == INVALID_HANDLE_VALUE) return -1;
    SP_DEVINFO_DATA di;
    int n = 0;
    for (;; n++) {
        memset(&di, 0, sizeof(di));
        di.cbSize = sizeof(di);
        if (!SetupDiEnumDeviceInfo(set, (DWORD)n, &di)) break;
    }
    if (GetLastError() != ERROR_NO_MORE_ITEMS) n = -1;
    if (!SetupDiDestroyDeviceInfoList(set)) n = -1;
    return n;
}

static void fn_dev_enum(int tid, int start, int count, void *vctx)
{
    (void)tid; (void)start;
    dev_ctx_t *c = (dev_ctx_t *)vctx;
    int bad = 0;
    for (int i = 0; i < count; i++) {
        if (scan_displays() != c->displays) bad++;
        if (scan_devices() != c->devices) bad++;
    }
    if (bad) CHECK(0, "dev_enum_disp_setup mismatch count=%d", bad);
}

/* ================================================================ 6. wmi_exec_query */
typedef struct { BSTR ns, wql, query; } wmi_ctx_t;

static void fn_wmi_exec_query(int tid, int start, int count, void *vctx)
{
    (void)tid; (void)start;
    wmi_ctx_t *c = (wmi_ctx_t *)vctx;
    for (int i = 0; i < count; i++) {
        HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
        CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
        if (FAILED(hr)) continue;
        IWbemLocator *loc = NULL;
        IWbemServices *svc = NULL;
        IEnumWbemClassObject *en = NULL;
        hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
        CHECK(hr == S_OK && loc, "CoCreateInstance(WbemLocator) hr=0x%08lx", (unsigned long)hr);
        if (loc) {
            hr = IWbemLocator_ConnectServer(loc, c->ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
            CHECK(hr == S_OK && svc, "ConnectServer hr=0x%08lx", (unsigned long)hr);
        }
        if (svc) {
            hr = IWbemServices_ExecQuery(svc, c->wql, c->query,
                                         WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
            CHECK(hr == S_OK && en, "ExecQuery hr=0x%08lx", (unsigned long)hr);
        }
        if (en) {
            int rows = 0;
            for (;;) {
                IWbemClassObject *obj = NULL;
                ULONG got = 0;
                hr = IEnumWbemClassObject_Next(en, 10000, 1, &obj, &got);
                if (hr != S_OK || got != 1 || !obj) break;
                VARIANT v;
                VariantInit(&v);
                HRESULT hg = IWbemClassObject_Get(obj, L"Name", 0, &v, NULL, NULL);
                CHECK(hg == S_OK && V_VT(&v) == VT_BSTR && SysStringLen(V_BSTR(&v)) > 0,
                      "Win32_OperatingSystem.Name hr=0x%08lx vt=%d", (unsigned long)hg, (int)V_VT(&v));
                VariantClear(&v);
                IWbemClassObject_Release(obj);
                rows++;
            }
            CHECK(rows == 1 && hr == WBEM_S_FALSE, "Win32_OperatingSystem rows=%d end hr=0x%08lx", rows, (unsigned long)hr);
            IEnumWbemClassObject_Release(en);
        }
        if (svc) IWbemServices_Release(svc);
        if (loc) IWbemLocator_Release(loc);
        CoUninitialize();
    }
}

/* ================================================================ main */
int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "--child-exit") == 0)
        ExitProcess((UINT)strtoul(argv[2], NULL, 10));

    LARGE_INTEGER freq;
    CHECK(QueryPerformanceFrequency(&freq) && freq.QuadPart > 0, "QPF failed");
    g_qpc_ns_per_tick = 1e9 / (double)freq.QuadPart;
    DWORD n = GetModuleFileNameW(NULL, g_exe, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameW n=%lu", (unsigned long)n);

    /* 1. proc_spawn_exit: few iterations, a process start costs ~150 ms of CPU (plus one warmup each) */
    run_storm("proc_spawn_exit", 1, 4, 1, 1, fn_proc_spawn_exit, NULL);
    run_storm("proc_spawn_exit", 4, 1, 1, 1, fn_proc_spawn_exit, NULL);

    /* 2. sec_token_acl */
    {
        sec_ctx_t c;
        memset(&c, 0, sizeof(c));
        union { TOKEN_USER u; TOKEN_GROUPS g; BYTE b[8192]; } buf;
        HANDLE tok = NULL;
        DWORD len = 0;
        BOOL ok = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &tok) &&
                  DuplicateToken(tok, SecurityImpersonation, &c.imp) &&
                  ConvertStringSidToSidW(L"S-1-1-0", &c.everyone) &&
                  ConvertStringSidToSidW(L"S-1-5-21-1440-7-2-1000", &c.stranger) &&
                  ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAG:BAD:(A;;FR;;;WD)", SDDL_REVISION_1,
                                                                       &c.sd, NULL) &&
                  GetTokenInformation(tok, TokenUser, &buf, sizeof(buf), &len) &&
                  CopySid(sizeof(c.user), c.user, buf.u.User.Sid) &&
                  GetTokenInformation(tok, TokenGroups, &buf, sizeof(buf), &len);
        CHECK(ok, "sec_token_acl setup gle=%lu", (unsigned long)GetLastError());
        if (ok) {
            c.ngroups = buf.g.GroupCount;
            CHECK(c.ngroups > 0, "token has no groups");
            run_storm("sec_token_acl", 1, 5000, 1, 4, fn_sec_token_acl, &c);
            run_storm("sec_token_acl", 8, 2000, 1, 4, fn_sec_token_acl, &c);
        }
        if (c.sd) LocalFree(c.sd);
        if (c.stranger) LocalFree(c.stranger);
        if (c.everyone) LocalFree(c.everyone);
        if (c.imp) CloseHandle(c.imp);
        if (tok) CloseHandle(tok);
    }

    /* 3. proc_open_query */
    run_storm("proc_open_query", 1, 10000, 1, 4, fn_proc_open_query, NULL);
    run_storm("proc_open_query", 8, 5000, 1, 4, fn_proc_open_query, NULL);

    /* 4. http_loopback & schannel_tls_loopback */
    storm_http();
    {
        CRYPT_DATA_BLOB pfx = { (DWORD)sizeof(fx_leaf_pfx), (BYTE *)fx_leaf_pfx };
        HCERTSTORE st = PFXImportCertStore(&pfx, L"titania", PKCS12_NO_PERSIST_KEY);
        PCCERT_CONTEXT cert = st ? CertFindCertificateInStore(st, X509_ASN_ENCODING, 0, CERT_FIND_HAS_PRIVATE_KEY,
                                                              NULL, NULL) : NULL;
        CHECK(cert != NULL, "PFX import: no certificate with a private key gle=%lu", (unsigned long)GetLastError());
        if (cert) {
            run_storm("schannel_tls_loopback", 1, 60, 1, 1, fn_schannel_tls, (void *)cert);
            run_storm("schannel_tls_loopback", 8, 30, 1, 1, fn_schannel_tls, (void *)cert);
            CertFreeCertificateContext(cert);
        }
        if (st) CertCloseStore(st, 0);
    }

    /* 5. dev_enum_disp_setup */
    {
        dev_ctx_t c;
        c.displays = scan_displays();
        c.devices = scan_devices();
        CHECK(c.displays > 0 && c.devices > 0, "displays=%d devices=%d", c.displays, c.devices);
        run_storm("dev_enum_disp_setup", 1, 50, 1, 1, fn_dev_enum, &c);
        run_storm("dev_enum_disp_setup", 8, 20, 1, 1, fn_dev_enum, &c);
    }

    /* 6. wmi_exec_query: main holds the MTA so the storm measures WMI, not the last CoUninitialize's teardown */
    {
        HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
        CHECK(hr == S_OK, "CoInitializeEx(main) hr=0x%08lx", (unsigned long)hr);
        wmi_ctx_t c = { SysAllocString(L"ROOT\\CIMV2"), SysAllocString(L"WQL"),
                        SysAllocString(L"SELECT Name FROM Win32_OperatingSystem") };
        run_storm("wmi_exec_query", 1, 100, 1, 1, fn_wmi_exec_query, &c);
        run_storm("wmi_exec_query", 8, 50, 1, 1, fn_wmi_exec_query, &c);
        SysFreeString(c.query);
        SysFreeString(c.wql);
        SysFreeString(c.ns);
        if (SUCCEEDED(hr)) CoUninitialize();
    }

    printf("checks=%ld fails=%ld\n", (long)g_checks, (long)g_fails);
    if (g_fails == 0) {
        printf("TEST_PERF_STORM_PROC_NET_WMI_1440 OK\n");
        return 0;
    }
    return 1;
}
