/*
 * Focused dual-arch regression test for Bug Hunt 34 P1/P2 pipe.cpp fixes (w1440-h34-p1-pipe-cont-cio):
 *   1. H34-CONT-01: sharded Bloom-gated anonymous pipe size map (custom sizes, >32 live pipes,
 *      partial close + Bloom rebuild retention, full drain + pointer reuse, concurrent multi-thread
 *      file/pipe churn + PIPE_NOWAIT quota checks, and cross-process handle inheritance).
 *   2. H34-CIO-02 + H34-CIO-07: EINTR-safe eventfd signal/drain under continuous SuspendThread/
 *      ResumeThread signal storm across:
 *      (a) message-mode partial reads with multiple sleeping readers (p->rest_fd / p->rest_told),
 *      (b) in-process oversized sync writes & blocking reads (sync_pw->sync_efd, efd, rd_efd),
 *      (c) cross-process shared message pipe concurrent writers (msg_wq_head->efd, mqw.efd, side_wake),
 *      (d) alertable blocking pipe read with QueueUserAPC wake (pipe_sio_poll_n efd).
 *   3. H34-PERF-13: PeekNamedPipe parity across invalid handles, write-only ACCESS_DENIED,
 *      byte/message named pipes, anonymous pipes (non-consuming tee), EOF broken pipe, and bad out ptrs.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

typedef struct {
    volatile LONG stop;
    HANDLE targets[6];
    int ntargets;
} SuspendStormCtx;

static DWORD WINAPI suspend_storm_thread(LPVOID arg)
{
    SuspendStormCtx *ctx = (SuspendStormCtx *)arg;
    unsigned iter = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        HANDLE th = ctx->targets[iter % (unsigned)ctx->ntargets];
        if (th && SuspendThread(th) != (DWORD)-1) {
            ResumeThread(th);
        }
        if ((iter & 15u) == 15u) Sleep(1);
        iter++;
    }
    return 0;
}

static void start_storm(SuspendStormCtx *ctx, HANDLE *storm_out)
{
    ctx->stop = 0;
    *storm_out = CreateThread(NULL, 0, suspend_storm_thread, ctx, 0, NULL);
    CHECK(*storm_out != NULL, "CreateThread suspend_storm failed err=%lu", (unsigned long)GetLastError());
}

static void stop_storm(SuspendStormCtx *ctx, HANDLE storm)
{
    InterlockedExchange(&ctx->stop, 1);
    if (storm) {
        CHECK(WaitForSingleObject(storm, 10000) == WAIT_OBJECT_0, "storm thread join timed out");
        CloseHandle(storm);
    }
}

/* ============================================================================
 * Child helpers (for cross-process inheritance & shared message-pipe tests)
 * ============================================================================ */
static int run_anon_inherit_child(const char *arg)
{
    HANDLE h = (HANDLE)(uintptr_t)strtoull(arg, NULL, 16);
    DWORD flags = 0, out_sz = 0, in_sz = 0, max_inst = 0;
    if (!GetNamedPipeInfo(h, &flags, &out_sz, &in_sz, &max_inst)) return 10;
    if (out_sz != 32768 || in_sz != 32768) return 11;
    DWORD state = 0;
    if (!GetNamedPipeHandleStateA(h, &state, NULL, NULL, NULL, NULL, 0)) return 12;
    if ((state & PIPE_NOWAIT) == 0) return 13;
    /* Oversized PIPE_NOWAIT write (> 32768) must succeed with 0 bytes written */
    char *big = (char *)malloc(40000);
    if (!big) return 14;
    memset(big, 'Z', 40000);
    DWORD wr = 999;
    BOOL ok = WriteFile(h, big, 40000, &wr, NULL);
    free(big);
    if (!ok || wr != 0) return 15;
    /* Small write must succeed */
    const char msg[] = "INHERIT_OK";
    wr = 0;
    if (!WriteFile(h, msg, sizeof(msg) - 1, &wr, NULL) || wr != sizeof(msg) - 1) return 16;
    CloseHandle(h);
    return 0;
}

static int run_xproc_msg_reader_child(const char *pipe_name, const char *nmsgs_str, const char *msglen_str)
{
    int nmsgs = atoi(nmsgs_str);
    DWORD msglen = (DWORD)strtoul(msglen_str, NULL, 10);
    HANDLE h = CreateFileA(pipe_name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 20;
    DWORD mode = PIPE_READMODE_MESSAGE;
    if (!SetNamedPipeHandleState(h, &mode, NULL, NULL)) { CloseHandle(h); return 21; }
    BYTE *buf = (BYTE *)malloc(msglen + 16);
    if (!buf) { CloseHandle(h); return 22; }
    for (int i = 0; i < nmsgs; i++) {
        DWORD got = 0;
        if (!ReadFile(h, buf, msglen + 16, &got, NULL) || got != msglen) {
            free(buf); CloseHandle(h); return 23;
        }
        BYTE tag = buf[0];
        if (buf[msglen - 1] != (BYTE)(tag ^ 0x5Au)) {
            free(buf); CloseHandle(h); return 24;
        }
        /* Every 4th message, briefly pause so writers queue up on msg_wq */
        if ((i & 3) == 0) Sleep(2);
    }
    free(buf);
    CloseHandle(h);
    return 0;
}

/* ============================================================================
 * 1. H34-CONT-01: Sharded Bloom-gated anonymous pipe size map
 * ============================================================================ */
typedef struct {
    int tid;
    char tmp_dir[MAX_PATH];
} ChurnArg;

static DWORD WINAPI file_pipe_churn_thread(LPVOID arg)
{
    ChurnArg *ca = (ChurnArg *)arg;
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "%s\\h34_churn_%lu_%d.tmp",
             ca->tmp_dir, (unsigned long)GetCurrentProcessId(), ca->tid);

    for (int i = 0; i < 200; i++) {
        /* Regular file create/write/close (exercises anon_sz_skip fast path) */
        HANDLE hf = CreateFileA(path, GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, "abcd", 4, &wr, NULL);
            CloseHandle(hf);
        }
        /* Default-size anonymous pipe */
        HANDLE r0 = NULL, w0 = NULL;
        if (CreatePipe(&r0, &w0, NULL, 0)) {
            DWORD out_sz = 0, in_sz = 0;
            CHECK(GetNamedPipeInfo(r0, NULL, &out_sz, &in_sz, NULL) && out_sz == 4096 && in_sz == 4096,
                  "default pipe size mismatch: out=%lu in=%lu", (unsigned long)out_sz, (unsigned long)in_sz);
            CloseHandle(r0);
            CloseHandle(w0);
        }
        /* Custom-size anonymous pipe with PIPE_NOWAIT toggle */
        DWORD want = 8192u + (DWORD)((ca->tid * 7 + i) % 8) * 4096u;
        HANDLE rc = NULL, wc = NULL;
        if (CreatePipe(&rc, &wc, NULL, want)) {
            DWORD out_sz = 0, in_sz = 0;
            DWORD m = PIPE_NOWAIT;
            CHECK(SetNamedPipeHandleState(wc, &m, NULL, NULL), "SetNamedPipeHandleState(NOWAIT) failed");
            CHECK(GetNamedPipeInfo(wc, NULL, &out_sz, &in_sz, NULL) && out_sz == want && in_sz == want,
                  "custom pipe size mismatch: got=%lu/%lu want=%lu",
                  (unsigned long)out_sz, (unsigned long)in_sz, (unsigned long)want);
            m = PIPE_WAIT;
            CHECK(SetNamedPipeHandleState(wc, &m, NULL, NULL), "SetNamedPipeHandleState(WAIT) failed");
            CHECK(GetNamedPipeInfo(rc, NULL, &out_sz, &in_sz, NULL) && out_sz == want && in_sz == want,
                  "custom pipe read-end size mismatch after mode toggle");
            CloseHandle(rc);
            CloseHandle(wc);
        }
    }
    DeleteFileA(path);
    return 0;
}

static void test_anon_pipe_sizes(void)
{
    /* 1a. 80 live custom-size pipes (>32 across shards -> exercises Bloom populate, partial erase rebuild, full drain) */
    enum { N = 80 };
    HANDLE r[N], w[N];
    DWORD szs[N];
    for (int i = 0; i < N; i++) {
        szs[i] = 8192u + (DWORD)(i * 1024u);
        r[i] = w[i] = NULL;
        CHECK(CreatePipe(&r[i], &w[i], NULL, szs[i]), "CreatePipe(%lu) failed", (unsigned long)szs[i]);
    }
    for (int i = 0; i < N; i++) {
        DWORD out_sz = 0, in_sz = 0;
        CHECK(GetNamedPipeInfo(r[i], NULL, &out_sz, &in_sz, NULL) && out_sz == szs[i] && in_sz == szs[i],
              "pipe[%d] read end size got=%lu/%lu want=%lu", i, (unsigned long)out_sz, (unsigned long)in_sz, (unsigned long)szs[i]);
        CHECK(GetNamedPipeInfo(w[i], NULL, &out_sz, &in_sz, NULL) && out_sz == szs[i] && in_sz == szs[i],
              "pipe[%d] write end size got=%lu/%lu want=%lu", i, (unsigned long)out_sz, (unsigned long)in_sz, (unsigned long)szs[i]);
    }
    /* Close even indices; odd indices must keep exact sizes after Bloom rebuilds */
    for (int i = 0; i < N; i += 2) {
        CloseHandle(r[i]); r[i] = NULL;
        CloseHandle(w[i]); w[i] = NULL;
    }
    for (int i = 1; i < N; i += 2) {
        DWORD out_sz = 0, in_sz = 0;
        CHECK(GetNamedPipeInfo(r[i], NULL, &out_sz, &in_sz, NULL) && out_sz == szs[i] && in_sz == szs[i],
              "surviving pipe[%d] size lost after sibling closes", i);
    }
    for (int i = 1; i < N; i += 2) {
        CloseHandle(r[i]);
        CloseHandle(w[i]);
    }
    /* Re-create default & custom pipes after full drain (reused object addresses) */
    HANDLE rd = NULL, wd = NULL;
    CHECK(CreatePipe(&rd, &wd, NULL, 0), "CreatePipe default after drain failed");
    DWORD out_sz = 0, in_sz = 0;
    CHECK(GetNamedPipeInfo(rd, NULL, &out_sz, &in_sz, NULL) && out_sz == 4096 && in_sz == 4096,
          "default pipe after drain got stale custom size %lu/%lu", (unsigned long)out_sz, (unsigned long)in_sz);
    CloseHandle(rd); CloseHandle(wd);

    /* 1b. Concurrent multi-thread churn (regular files + default pipes + custom pipes) */
    HANDLE keep_r = NULL, keep_w = NULL;
    CHECK(CreatePipe(&keep_r, &keep_w, NULL, 24576), "CreatePipe keep failed");
    char tmp_dir[MAX_PATH] = ".";
    GetTempPathA(MAX_PATH, tmp_dir);
    ChurnArg args[4];
    HANDLE ths[4];
    for (int t = 0; t < 4; t++) {
        args[t].tid = t;
        snprintf(args[t].tmp_dir, sizeof(args[t].tmp_dir), "%s", tmp_dir);
        ths[t] = CreateThread(NULL, 0, file_pipe_churn_thread, &args[t], 0, NULL);
        CHECK(ths[t] != NULL, "CreateThread churn %d failed", t);
    }
    CHECK(WaitForMultipleObjects(4, ths, TRUE, 30000) == WAIT_OBJECT_0, "churn threads timed out");
    for (int t = 0; t < 4; t++) CloseHandle(ths[t]);
    out_sz = in_sz = 0;
    CHECK(GetNamedPipeInfo(keep_r, NULL, &out_sz, &in_sz, NULL) && out_sz == 24576 && in_sz == 24576,
          "long-lived custom pipe size corrupted after churn: %lu/%lu", (unsigned long)out_sz, (unsigned long)in_sz);
    CloseHandle(keep_r); CloseHandle(keep_w);

    /* 1c. Cross-process inheritance of custom-size anonymous pipe + PIPE_NOWAIT */
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE ir = NULL, iw = NULL;
    CHECK(CreatePipe(&ir, &iw, &sa, 32768), "CreatePipe inherit failed");
    SetHandleInformation(ir, HANDLE_FLAG_INHERIT, 0);
    DWORD mode = PIPE_NOWAIT;
    CHECK(SetNamedPipeHandleState(iw, &mode, NULL, NULL), "SetNamedPipeHandleState inherit failed");
    char self_exe[MAX_PATH];
    CHECK(GetModuleFileNameA(NULL, self_exe, MAX_PATH) > 0, "GetModuleFileNameA failed");
    char cmd[MAX_PATH + 64];
    snprintf(cmd, sizeof(cmd), "\"%s\" child_anon %llx", self_exe, (unsigned long long)(uintptr_t)iw);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        CloseHandle(iw); iw = NULL;
        CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "anon inherit child timed out");
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "anon inherit child failed exit=%lu", (unsigned long)ec);
        char buf[32] = {0};
        DWORD got = 0;
        CHECK(ReadFile(ir, buf, sizeof(buf) - 1, &got, NULL) && got == 10 && memcmp(buf, "INHERIT_OK", 10) == 0,
              "anon inherit read failed got=%lu buf='%s'", (unsigned long)got, buf);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else {
        CHECK(0, "CreateProcessA anon inherit failed err=%lu", (unsigned long)GetLastError());
    }
    if (iw) CloseHandle(iw);
    CloseHandle(ir);
}

/* ============================================================================
 * 2A. H34-CIO-02: p->rest_fd / p->rest_told under SuspendThread storm
 * ============================================================================ */
typedef struct {
    HANDLE h;
    volatile LONG total_bytes;
    volatile LONG bad_bytes;
} RestReaderArg;

static DWORD WINAPI rest_reader_thread(LPVOID arg)
{
    RestReaderArg *ra = (RestReaderArg *)arg;
    BYTE chunk[4];
    for (;;) {
        DWORD got = 0;
        BOOL ok = ReadFile(ra->h, chunk, sizeof(chunk), &got, NULL);
        DWORD err = ok ? 0 : GetLastError();
        if (!ok && err != ERROR_MORE_DATA) {
            if (err != ERROR_BROKEN_PIPE && err != ERROR_PIPE_NOT_CONNECTED) {
                CHECK(0, "rest_reader unexpected err=%lu", (unsigned long)err);
            }
            break;
        }
        if (got == 0) break;
        /* Every 4-byte aligned chunk in our test pattern has all 4 bytes identical */
        if (got != 4 || chunk[0] != chunk[1] || chunk[0] != chunk[2] || chunk[0] != chunk[3]) {
            InterlockedIncrement(&ra->bad_bytes);
        }
        InterlockedAdd(&ra->total_bytes, (LONG)got);
    }
    return 0;
}

typedef struct {
    HANDLE h;
    int nmsgs;
} RestWriterArg;

static DWORD WINAPI rest_writer_thread(LPVOID arg)
{
    RestWriterArg *wa = (RestWriterArg *)arg;
    BYTE msg[64];
    for (int i = 0; i < wa->nmsgs; i++) {
        for (int b = 0; b < 64; b += 4) {
            BYTE v = (BYTE)((i * 17 + (b / 4)) & 0xFF);
            msg[b] = msg[b + 1] = msg[b + 2] = msg[b + 3] = v;
        }
        DWORD wr = 0;
        if (!WriteFile(wa->h, msg, sizeof(msg), &wr, NULL) || wr != sizeof(msg)) {
            CHECK(0, "rest_writer WriteFile %d failed err=%lu wr=%lu", i, (unsigned long)GetLastError(), (unsigned long)wr);
            break;
        }
        if ((i & 3) == 0) Sleep(1);
    }
    return 0;
}

static void test_rest_fd_eintr_storm(void)
{
    char pname[128];
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\h34_rest_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                  1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipe rest failed err=%lu", (unsigned long)GetLastError());
    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFile rest client failed err=%lu", (unsigned long)GetLastError());
    DWORD mode = PIPE_READMODE_MESSAGE;
    CHECK(SetNamedPipeHandleState(cli, &mode, NULL, NULL), "SetNamedPipeHandleState rest failed");

    /* Two readers share cli so one always sleeps on p->rest_fd while the other creates leftover (p->left) */
    RestReaderArg ra = { cli, 0, 0 };
    RestWriterArg wa = { srv, 80 };
    HANDLE r1 = CreateThread(NULL, 0, rest_reader_thread, &ra, 0, NULL);
    HANDLE r2 = CreateThread(NULL, 0, rest_reader_thread, &ra, 0, NULL);
    Sleep(15); /* Let both readers enter blocking sleep and allocate p->rest_fd */
    HANDLE wt = CreateThread(NULL, 0, rest_writer_thread, &wa, 0, NULL);

    SuspendStormCtx sctx;
    memset(&sctx, 0, sizeof(sctx));
    sctx.targets[0] = r1;
    sctx.targets[1] = r2;
    sctx.targets[2] = wt;
    sctx.ntargets = 3;
    HANDLE storm = NULL;
    start_storm(&sctx, &storm);

    CHECK(WaitForSingleObject(wt, 15000) == WAIT_OBJECT_0, "rest writer timed out");
    CloseHandle(srv); /* triggers EOF once all buffered data & p->left drain */
    HANDLE readers[2] = { r1, r2 };
    CHECK(WaitForMultipleObjects(2, readers, TRUE, 15000) == WAIT_OBJECT_0, "rest readers hung (p->rest_fd lost wake)");
    stop_storm(&sctx, storm);

    CHECK(ra.total_bytes == 80 * 64, "rest total_bytes=%ld expected=%d", (long)ra.total_bytes, 80 * 64);
    CHECK(ra.bad_bytes == 0, "rest bad_bytes=%ld", (long)ra.bad_bytes);
    CloseHandle(r1);
    CloseHandle(r2);
    CloseHandle(wt);
    CloseHandle(cli);
}

/* ============================================================================
 * 2B. H34-CIO-02 + H34-CIO-07: In-process conn_transfer sync_efd / efd / rd_efd
 * ============================================================================ */
typedef struct {
    HANDLE h;
    DWORD total;
    DWORD chunk;
} SyncTransferArg;

static DWORD WINAPI sync_big_writer(LPVOID arg)
{
    SyncTransferArg *a = (SyncTransferArg *)arg;
    BYTE *buf = (BYTE *)malloc(a->chunk);
    if (!buf) return 1;
    DWORD off = 0;
    while (off < a->total) {
        DWORD n = a->total - off < a->chunk ? a->total - off : a->chunk;
        for (DWORD i = 0; i < n; i++) buf[i] = (BYTE)((off + i) & 0xFF);
        DWORD wr = 0;
        if (!WriteFile(a->h, buf, n, &wr, NULL) || wr != n) {
            CHECK(0, "sync_big_writer failed off=%lu wr=%lu err=%lu", (unsigned long)off, (unsigned long)wr, (unsigned long)GetLastError());
            break;
        }
        off += wr;
    }
    free(buf);
    return 0;
}

static DWORD WINAPI sync_small_reader(LPVOID arg)
{
    SyncTransferArg *a = (SyncTransferArg *)arg;
    BYTE *buf = (BYTE *)malloc(a->chunk);
    if (!buf) return 1;
    DWORD off = 0;
    while (off < a->total) {
        DWORD got = 0;
        if (!ReadFile(a->h, buf, a->chunk, &got, NULL) || got == 0) {
            CHECK(0, "sync_small_reader failed off=%lu err=%lu", (unsigned long)off, (unsigned long)GetLastError());
            break;
        }
        for (DWORD i = 0; i < got; i++) {
            if (buf[i] != (BYTE)((off + i) & 0xFF)) {
                CHECK(0, "sync_small_reader corruption at %lu", (unsigned long)(off + i));
                free(buf);
                return 2;
            }
        }
        off += got;
    }
    free(buf);
    return 0;
}

static void test_conn_sync_efd_eintr_storm(void)
{
    /* Small 4 KiB pipe buffer + 64 KiB sync writes -> forces sync_pw->sync_efd (msg) and efd/rd_efd (byte) */
    for (int msg_mode = 0; msg_mode <= 1; msg_mode++) {
        char pname[128];
        snprintf(pname, sizeof(pname), "\\\\.\\pipe\\h34_sync_%d_%lu", msg_mode, (unsigned long)GetCurrentProcessId());
        DWORD ptype = msg_mode ? (PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT)
                               : (PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT);
        HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX, ptype, 1, 4096, 4096, 0, NULL);
        CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipe sync_%d failed", msg_mode);
        HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE, "CreateFile sync_%d failed", msg_mode);
        if (msg_mode) {
            DWORD m = PIPE_READMODE_MESSAGE;
            SetNamedPipeHandleState(cli, &m, NULL, NULL);
        }

        const DWORD total = msg_mode ? (16u * 32768u) : (256u * 1024u);
        SyncTransferArg wa = { srv, total, msg_mode ? 32768u : 65536u };
        SyncTransferArg ra = { cli, total, msg_mode ? 32768u : 1024u };
        HANDLE rt = CreateThread(NULL, 0, sync_small_reader, &ra, 0, NULL);
        Sleep(10); /* Let reader enter rd_efd blocking wait */
        HANDLE wt = CreateThread(NULL, 0, sync_big_writer, &wa, 0, NULL);

        SuspendStormCtx sctx;
        memset(&sctx, 0, sizeof(sctx));
        sctx.targets[0] = rt;
        sctx.targets[1] = wt;
        sctx.ntargets = 2;
        HANDLE storm = NULL;
        start_storm(&sctx, &storm);

        HANDLE both[2] = { wt, rt };
        CHECK(WaitForMultipleObjects(2, both, TRUE, 15000) == WAIT_OBJECT_0,
              "conn sync transfer (msg=%d) hung under SuspendThread storm", msg_mode);
        stop_storm(&sctx, storm);
        CloseHandle(wt);
        CloseHandle(rt);
        CloseHandle(cli);
        CloseHandle(srv);
    }
}

/* ============================================================================
 * 2C. H34-CIO-02 + H34-CIO-07: Cross-process shared pipe concurrent writers (msg_wq / mqw.efd / side_wake)
 * ============================================================================ */
typedef struct {
    HANDLE h;
    int count;
    DWORD len;
    BYTE base_tag;
} MsgWqWriterArg;

static DWORD WINAPI msg_wq_writer_thread(LPVOID arg)
{
    MsgWqWriterArg *a = (MsgWqWriterArg *)arg;
    BYTE *buf = (BYTE *)malloc(a->len);
    if (!buf) return 1;
    for (int i = 0; i < a->count; i++) {
        BYTE tag = (BYTE)(a->base_tag + i);
        memset(buf, tag, a->len);
        buf[a->len - 1] = (BYTE)(tag ^ 0x5Au);
        DWORD wr = 0;
        if (!WriteFile(a->h, buf, a->len, &wr, NULL) || wr != a->len) {
            CHECK(0, "msg_wq_writer failed i=%d wr=%lu err=%lu", i, (unsigned long)wr, (unsigned long)GetLastError());
            break;
        }
    }
    free(buf);
    return 0;
}

static void test_xproc_msg_wq_eintr_storm(void)
{
    char pname[128];
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\h34_mwq_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                  1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipe msg_wq failed");

    const int nwriters = 4;
    const int per_writer = 8;
    const DWORD msglen = 80000; /* > PIPE_MSG_CHUNK (64 KiB) -> forces msg_wq + long_msg / sidecar */

    char self_exe[MAX_PATH];
    GetModuleFileNameA(NULL, self_exe, MAX_PATH);
    char cmd[MAX_PATH + 192];
    snprintf(cmd, sizeof(cmd), "\"%s\" child_xproc_msg %s %d %lu",
             self_exe, pname, nwriters * per_writer, (unsigned long)msglen);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        CHECK(0, "CreateProcessA msg_wq child failed err=%lu", (unsigned long)GetLastError());
        CloseHandle(srv);
        return;
    }

    CHECK(ConnectNamedPipe(srv, NULL) || GetLastError() == ERROR_PIPE_CONNECTED,
          "ConnectNamedPipe msg_wq failed err=%lu", (unsigned long)GetLastError());

    MsgWqWriterArg wa[4];
    HANDLE wt[4];
    for (int i = 0; i < nwriters; i++) {
        wa[i].h = srv;
        wa[i].count = per_writer;
        wa[i].len = msglen;
        wa[i].base_tag = (BYTE)(i * 32 + 1);
        wt[i] = CreateThread(NULL, 0, msg_wq_writer_thread, &wa[i], 0, NULL);
        CHECK(wt[i] != NULL, "CreateThread msg_wq writer %d failed", i);
    }

    SuspendStormCtx sctx;
    memset(&sctx, 0, sizeof(sctx));
    for (int i = 0; i < nwriters; i++) sctx.targets[i] = wt[i];
    sctx.ntargets = nwriters;
    HANDLE storm = NULL;
    start_storm(&sctx, &storm);

    CHECK(WaitForMultipleObjects(nwriters, wt, TRUE, 20000) == WAIT_OBJECT_0,
          "msg_wq writers hung under SuspendThread storm");
    stop_storm(&sctx, storm);
    CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "msg_wq child timed out");
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == 0, "msg_wq child failed exit=%lu", (unsigned long)ec);

    for (int i = 0; i < nwriters; i++) CloseHandle(wt[i]);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(srv);
}

/* ============================================================================
 * 2D. H34-CIO-02 + H34-CIO-07: Alertable pipe wait (pipe_sio_poll_n efd + QueueUserAPC)
 * ============================================================================ */
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} USTR_;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OATTR_;

typedef struct {
    union { LONG Status; PVOID Pointer; };
    ULONG_PTR Information;
} IOSB_;

typedef LONG (NTAPI *NtOpenFile_fn)(HANDLE *, ACCESS_MASK, OATTR_ *, IOSB_ *, ULONG, ULONG);
typedef LONG (NTAPI *NtReadFile_fn)(HANDLE, HANDLE, PVOID, PVOID, IOSB_ *, PVOID, ULONG, PLARGE_INTEGER, PULONG);

static volatile LONG g_apc_ran = 0;
static void CALLBACK test_user_apc(ULONG_PTR p)
{
    InterlockedAdd(&g_apc_ran, (LONG)p);
}

typedef struct {
    HANDLE h;
    HANDLE ready_ev;
    NtReadFile_fn pNtReadFile;
    LONG last_st;
    volatile LONG wakes;
} AlertReaderArg;

static DWORD WINAPI alertable_pipe_reader(LPVOID arg)
{
    AlertReaderArg *a = (AlertReaderArg *)arg;
    BYTE buf[32];
    SetEvent(a->ready_ev);
    for (int i = 0; i < 16; i++) {
        IOSB_ iosb = { {0}, 0 };
        LONG st = a->pNtReadFile(a->h, NULL, NULL, NULL, &iosb, buf, sizeof(buf), NULL, NULL);
        a->last_st = st;
        if (st == (LONG)0xC0000120L /* STATUS_CANCELLED (alertable APC break) */ ||
            st == 0x000000C0L /* STATUS_USER_APC */) {
            InterlockedIncrement(&a->wakes);
        } else if (st == 0) {
            break;
        } else {
            CHECK(0, "alertable NtReadFile unexpected status=0x%08lx", (unsigned long)st);
            break;
        }
    }
    return 0;
}

static void test_alertable_pipe_eintr_storm(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    NtOpenFile_fn pNtOpenFile = (NtOpenFile_fn)GetProcAddress(ntdll, "NtOpenFile");
    NtReadFile_fn pNtReadFile = (NtReadFile_fn)GetProcAddress(ntdll, "NtReadFile");
    if (!pNtOpenFile || !pNtReadFile) return;

    char pname[128];
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\h34_alert_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipe alert failed");

    WCHAR ntpath[160];
    swprintf(ntpath, 160, L"\\??\\pipe\\h34_alert_%lu", (unsigned long)GetCurrentProcessId());
    USTR_ us = { (USHORT)(wcslen(ntpath) * sizeof(WCHAR)), (USHORT)((wcslen(ntpath) + 1) * sizeof(WCHAR)), ntpath };
    OATTR_ oa = { sizeof(oa), NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    IOSB_ iosb = { {0}, 0 };
    HANDLE cli = NULL;
    /* FILE_SYNCHRONOUS_IO_ALERT = 0x10 */
    LONG st = pNtOpenFile(&cli, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb,
                          FILE_SHARE_READ | FILE_SHARE_WRITE, 0x10u);
    CHECK(st == 0 && cli != NULL, "NtOpenFile(FILE_SYNCHRONOUS_IO_ALERT) failed st=0x%08lx", (unsigned long)st);
    if (st != 0 || !cli) { CloseHandle(srv); return; }

    g_apc_ran = 0;
    HANDLE ready_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    AlertReaderArg aa = { cli, ready_ev, pNtReadFile, 0, 0 };
    HANDLE rt = CreateThread(NULL, 0, alertable_pipe_reader, &aa, 0, NULL);
    CHECK(rt != NULL, "CreateThread alertable_pipe_reader failed");
    WaitForSingleObject(ready_ev, 5000);
    Sleep(20); /* Let rt enter blocking pipe_sio_poll_n before starting storm */

    SuspendStormCtx sctx;
    memset(&sctx, 0, sizeof(sctx));
    sctx.targets[0] = rt;
    sctx.ntargets = 1;
    HANDLE storm = NULL;
    start_storm(&sctx, &storm);

    for (int i = 0; i < 10; i++) {
        Sleep(15);
        CHECK(QueueUserAPC(test_user_apc, rt, 1) != 0, "QueueUserAPC %d failed", i);
    }
    /* Wait for all 10 APCs to be delivered before unblocking with data */
    for (int w = 0; w < 200 && InterlockedCompareExchange(&g_apc_ran, 0, 0) < 10; w++) Sleep(10);
    DWORD wr = 0;
    CHECK(WriteFile(srv, "DONE", 4, &wr, NULL) && wr == 4, "WriteFile alertable done failed");
    CHECK(WaitForSingleObject(rt, 15000) == WAIT_OBJECT_0, "alertable pipe reader hung");
    stop_storm(&sctx, storm);

    CHECK(g_apc_ran == 10, "g_apc_ran=%ld expected=10", (long)g_apc_ran);
    CHECK(aa.wakes >= 1, "alertable reader did not observe APC break wakes=%ld", (long)aa.wakes);
    CloseHandle(ready_ev);
    CloseHandle(rt);
    CloseHandle(cli);
    CloseHandle(srv);
}

/* ============================================================================
 * 3. H34-PERF-13: PeekNamedPipe parity (TT_NOSP + WINAPI peek_pipe/peek_fd)
 * ============================================================================ */
static void test_peek_named_pipe_parity(void)
{
    DWORD rd = 0, av = 0, lf = 0;
    char buf[64];

    /* 3a. Invalid handle */
    SetLastError(0);
    CHECK(!PeekNamedPipe(INVALID_HANDLE_VALUE, buf, sizeof(buf), &rd, &av, &lf) &&
          GetLastError() == ERROR_INVALID_HANDLE,
          "PeekNamedPipe(INVALID) err=%lu", (unsigned long)GetLastError());

    /* 3b. Write-only named pipe handle -> ERROR_ACCESS_DENIED */
    char pname[128];
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\h34_peek_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_INBOUND,
                                  PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                  1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipe peek failed");
    HANDLE cli_wo = CreateFileA(pname, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli_wo != INVALID_HANDLE_VALUE, "CreateFile peek wo failed");

    SetLastError(0);
    CHECK(!PeekNamedPipe(cli_wo, buf, sizeof(buf), &rd, &av, &lf) &&
          GetLastError() == ERROR_ACCESS_DENIED,
          "PeekNamedPipe(write-only) err=%lu", (unsigned long)GetLastError());

    /* 3c. Named message pipe: empty, populated (partial + full), bad out ptr, broken pipe */
    rd = av = lf = 99;
    CHECK(PeekNamedPipe(srv, NULL, 0, &rd, &av, &lf) && rd == 0 && av == 0 && lf == 0,
          "PeekNamedPipe empty mismatch rd=%lu av=%lu lf=%lu", (unsigned long)rd, (unsigned long)av, (unsigned long)lf);

    DWORD wr = 0;
    CHECK(WriteFile(cli_wo, "HelloPipe", 9, &wr, NULL) && wr == 9, "WriteFile peek msg1 failed");
    CHECK(WriteFile(cli_wo, "World", 5, &wr, NULL) && wr == 5, "WriteFile peek msg2 failed");

    memset(buf, 0, sizeof(buf));
    CHECK(PeekNamedPipe(srv, buf, 5, &rd, &av, &lf) &&
          rd == 5 && av == 14 && lf == 4 && memcmp(buf, "Hello", 5) == 0,
          "PeekNamedPipe msg partial rd=%lu av=%lu lf=%lu buf='%s'",
          (unsigned long)rd, (unsigned long)av, (unsigned long)lf, buf);

    /* Non-consuming check: second full peek sees same first message */
    memset(buf, 0, sizeof(buf));
    CHECK(PeekNamedPipe(srv, buf, sizeof(buf), &rd, &av, &lf) &&
          rd == 9 && av == 14 && lf == 0 && memcmp(buf, "HelloPipe", 9) == 0,
          "PeekNamedPipe msg full rd=%lu av=%lu lf=%lu", (unsigned long)rd, (unsigned long)av, (unsigned long)lf);

    /* Faulting out-pointer -> ERROR_NOACCESS */
    SetLastError(0);
    CHECK(!PeekNamedPipe(srv, buf, 4, (DWORD *)(uintptr_t)0x10, &av, &lf) &&
          GetLastError() == ERROR_NOACCESS,
          "PeekNamedPipe bad out ptr err=%lu", (unsigned long)GetLastError());

    /* Drain both messages, close writer -> ERROR_BROKEN_PIPE */
    CHECK(ReadFile(srv, buf, sizeof(buf), &rd, NULL) && rd == 9, "ReadFile msg1 failed");
    CHECK(ReadFile(srv, buf, sizeof(buf), &rd, NULL) && rd == 5, "ReadFile msg2 failed");
    CloseHandle(cli_wo);
    SetLastError(0);
    CHECK(!PeekNamedPipe(srv, buf, sizeof(buf), &rd, &av, &lf) &&
          GetLastError() == ERROR_BROKEN_PIPE,
          "PeekNamedPipe after EOF err=%lu", (unsigned long)GetLastError());
    CloseHandle(srv);

    /* 3d. Anonymous pipe peek (non-consuming tee) + EOF */
    HANDLE ar = NULL, aw = NULL;
    CHECK(CreatePipe(&ar, &aw, NULL, 16384), "CreatePipe peek failed");
    CHECK(PeekNamedPipe(ar, NULL, 0, &rd, &av, &lf) && rd == 0 && av == 0,
          "PeekNamedPipe anon empty failed");
    CHECK(WriteFile(aw, "AnonPeek123", 11, &wr, NULL) && wr == 11, "WriteFile anon peek failed");
    memset(buf, 0, sizeof(buf));
    CHECK(PeekNamedPipe(ar, buf, 8, &rd, &av, &lf) &&
          rd == 8 && av == 11 && memcmp(buf, "AnonPeek", 8) == 0,
          "PeekNamedPipe anon partial rd=%lu av=%lu", (unsigned long)rd, (unsigned long)av);
    memset(buf, 0, sizeof(buf));
    CHECK(ReadFile(ar, buf, sizeof(buf), &rd, NULL) &&
          rd == 11 && memcmp(buf, "AnonPeek123", 11) == 0,
          "ReadFile after anon peek consumed data! rd=%lu", (unsigned long)rd);
    CloseHandle(aw);
    SetLastError(0);
    CHECK(!PeekNamedPipe(ar, buf, sizeof(buf), &rd, &av, &lf) &&
          GetLastError() == ERROR_BROKEN_PIPE,
          "PeekNamedPipe anon EOF err=%lu", (unsigned long)GetLastError());
    CloseHandle(ar);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "child_anon") == 0) {
        return run_anon_inherit_child(argv[2]);
    }
    if (argc >= 5 && strcmp(argv[1], "child_xproc_msg") == 0) {
        return run_xproc_msg_reader_child(argv[2], argv[3], argv[4]);
    }

    test_anon_pipe_sizes();
    test_rest_fd_eintr_storm();
    test_conn_sync_efd_eintr_storm();
    test_xproc_msg_wq_eintr_storm();
    test_alertable_pipe_eintr_storm();
    test_peek_named_pipe_parity();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H34_P1_PIPE_CONT_CIO_1440 FAILED (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H34_P1_PIPE_CONT_CIO_1440 OK\n");
    return 0;
}
