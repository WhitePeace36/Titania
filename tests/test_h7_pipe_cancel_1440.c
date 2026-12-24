/*
 * Regression tests for H7-B5-PIPE-CANCEL-RAW:
 *   - DLS-3 (P1): cross-process xpw_q cancel/close missing tt_completing barrier +
 *     xpw_signal_cancel 500 ms early bailout on wait_op (guest OVERLAPPED UAF).
 *   - DLS-10 (P2): tt_pipe_raw_read missing EINTR retry loop on SOCK_SEQPACKET poll().
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <conio.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define QUOTA 4096
#define BIG_WRITE (512 * 1024)
#define SOON 4000

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
        return; \
    } \
} while (0)

static BYTE g_buf[BIG_WRITE];

static void make_pipe_name(char *out, size_t n, const char *tag)
{
    static LONG seq = 0;
    LONG id = InterlockedIncrement(&seq);
    snprintf(out, n, "\\\\.\\pipe\\tt_h7_pc_%lu_%ld_%s", (unsigned long)GetCurrentProcessId(), (long)id, tag);
}

static HANDLE spawn_child(const char *args, HANDLE h_stdin_override, HANDLE *in_w, HANDLE *out_r)
{
    char me[MAX_PATH], cmd[640];
    HANDLE r_in = INVALID_HANDLE_VALUE, w_out = INVALID_HANDLE_VALUE;
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    if (!GetModuleFileNameA(NULL, me, sizeof me)) return NULL;
    snprintf(cmd, sizeof cmd, "\"%s\" %s", me, args);

    if (in_w) {
        if (!CreatePipe(&r_in, in_w, &sa, 0)) return NULL;
        SetHandleInformation(*in_w, HANDLE_FLAG_INHERIT, 0);
    }
    if (!CreatePipe(out_r, &w_out, &sa, 0)) {
        if (in_w) { CloseHandle(r_in); CloseHandle(*in_w); }
        return NULL;
    }
    SetHandleInformation(*out_r, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = h_stdin_override ? h_stdin_override : r_in;
    si.hStdOutput = w_out;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        if (in_w) { CloseHandle(r_in); CloseHandle(*in_w); }
        CloseHandle(*out_r);
        CloseHandle(w_out);
        return NULL;
    }
    CloseHandle(pi.hThread);
    if (in_w) CloseHandle(r_in);
    CloseHandle(w_out);
    return pi.hProcess;
}

static BOOL hear(HANDLE h, char want)
{
    char c = 0;
    DWORD n = 0;
    return ReadFile(h, &c, 1, &n, NULL) && n == 1 && c == want;
}

static void tell(HANDLE h, char c)
{
    DWORD n = 0;
    WriteFile(h, &c, 1, &n, NULL);
}

/* Child: connects to named pipe, stays open and reads on command ('r' = QUOTA*2, 'c' = close). */
static int child_client(const char *name)
{
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE h = CreateFileA(name, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    tell(out, h != INVALID_HANDLE_VALUE ? 'o' : '-');
    if (h == INVALID_HANDLE_VALUE) return 1;
    char c = 0;
    DWORD n = 0;
    while (ReadFile(in, &c, 1, &n, NULL) && n == 1) {
        if (c == 'r') {
            DWORD got = 0;
            while (got < QUOTA * 2) {
                DWORD k = 0;
                if (!ReadFile(h, g_buf, QUOTA * 2 - got, &k, NULL) || k == 0) break;
                got += k;
            }
            tell(out, got == QUOTA * 2 ? 'r' : '-');
        } else if (c == 'c') {
            CloseHandle(h);
            h = INVALID_HANDLE_VALUE;
            tell(out, 'c');
            break;
        }
    }
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    return 0;
}

/* Child for DLS-10: reads 8 bytes from SOCK_SEQPACKET stdin via _getch() under SuspendThread bursts. */
struct getch_ctx {
    char got[16];
    int count;
    int err;
    HANDLE started;
};

static DWORD WINAPI getch_worker(void *arg)
{
    struct getch_ctx *ctx = (struct getch_ctx *)arg;
    SetEvent(ctx->started);
    for (int i = 0; i < 8; i++) {
        int ch = _getch();
        if (ch < 0) {
            ctx->err = i + 1;
            return 1;
        }
        ctx->got[i] = (char)ch;
        ctx->count = i + 1;
    }
    return 0;
}

static int child_raw_getch(void)
{
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    struct getch_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.started = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, getch_worker, &ctx, 0, NULL);
    if (!th) { tell(out, '-'); return 1; }
    WaitForSingleObject(ctx.started, SOON);
    Sleep(20);
    /* Deliver SIG_SUSPEND -> EINTR while worker blocks inside tt_pipe_raw_read poll(). */
    for (int i = 0; i < 15; i++) {
        if (SuspendThread(th) != (DWORD)-1) {
            Sleep(2);
            ResumeThread(th);
        }
        Sleep(2);
    }
    /* Ask parent to send 2 messages of 4 bytes each. */
    tell(out, 'w');
    while (WaitForSingleObject(th, 5) == WAIT_TIMEOUT) {
        if (SuspendThread(th) != (DWORD)-1) {
            Sleep(1);
            ResumeThread(th);
        }
    }
    CloseHandle(th);
    CloseHandle(ctx.started);
    int ok = (ctx.err == 0 && ctx.count == 8 && memcmp(ctx.got, "ABCDEFGH", 8) == 0);
    tell(out, ok ? 'k' : '-');
    return ok ? 0 : 1;
}

struct cancel_arg {
    HANDLE h;
    OVERLAPPED *ov;
    BOOL ok;
    DWORD err;
};

static DWORD WINAPI cancel_thread_fn(void *p)
{
    struct cancel_arg *a = (struct cancel_arg *)p;
    a->ok = CancelIoEx(a->h, a->ov);
    a->err = a->ok ? 0 : GetLastError();
    return 0;
}

static HANDLE open_xproc_pipe(const char *tag, DWORD pipe_mode, HANDLE *in_w, HANDLE *out_r, HANDLE *child_p)
{
    char name[128], args[200];
    make_pipe_name(name, sizeof name, tag);
    HANDLE s = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                pipe_mode, 4, QUOTA, QUOTA, 1000, NULL);
    if (s == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
    OVERLAPPED ovc = { 0 };
    ovc.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    BOOL conn_ok = ConnectNamedPipe(s, &ovc);
    DWORD conn_err = conn_ok ? 0 : GetLastError();
    snprintf(args, sizeof args, "client %s", name);
    *child_p = spawn_child(args, NULL, in_w, out_r);
    if (!*child_p || !hear(*out_r, 'o')) {
        CloseHandle(ovc.hEvent);
        CloseHandle(s);
        return INVALID_HANDLE_VALUE;
    }
    if (!conn_ok && conn_err == ERROR_IO_PENDING) {
        DWORD n = 0;
        if (!GetOverlappedResult(s, &ovc, &n, TRUE)) {
            CloseHandle(ovc.hEvent);
            CloseHandle(s);
            return INVALID_HANDLE_VALUE;
        }
    }
    CloseHandle(ovc.hEvent);
    return s;
}

/*
 * DLS-3 Part 1: xpw_q completing barrier.
 * With TITANIA_TEST_IO_PAUSE place 11 = 650ms:
 *   Write 1 (ov1, hEvent|1) -> p->xpw sidecar (no IOCP pause)
 *   Write 2 (ov2, hEvent)   -> p->xpw_q (posts IOCP -> pauses 650ms in flush_pipe_done!)
 *   Write 3 (ov3, hEvent|1) -> p->xpw_q behind ov2 (NOT YET TOUCHED while ov2 pauses!)
 * Thread A calls CancelIoEx(s, NULL), erases ov2 & ov3 from p->xpw_q, sets ov2.hEvent, then pauses 650ms.
 * Main waits for ov2.hEvent, then calls CancelIoEx(s, &ov3).
 * CancelIoEx(s, &ov3) MUST wait until Thread A finishes flushing ov3 (no early return while ov3 is STATUS_PENDING).
 */
static void test_dls3_xpw_q_barrier(void)
{
    HANDLE in_w = NULL, out_r = NULL, cp = NULL;
    HANDLE s = open_xproc_pipe("xpwq", PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, &in_w, &out_r, &cp);
    CHECK(s != INVALID_HANDLE_VALUE, "open_xproc_pipe xpwq");

    HANDLE port = CreateIoCompletionPort(s, NULL, 0x1111, 0);
    CHECK(port != NULL, "CreateIoCompletionPort: %lu", GetLastError());

    HANDLE ev1 = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ev2 = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ev3 = CreateEventA(NULL, TRUE, FALSE, NULL);
    OVERLAPPED ov1 = { 0 }, ov2 = { 0 }, ov3 = { 0 };
    ov1.hEvent = (HANDLE)((ULONG_PTR)ev1 | 1);
    ov2.hEvent = ev2; /* triggers IOCP post -> 650ms pause at place 11 */
    ov3.hEvent = (HANDLE)((ULONG_PTR)ev3 | 1);

    CHECK(!WriteFile(s, g_buf, QUOTA * 2, NULL, &ov1) && GetLastError() == ERROR_IO_PENDING,
          "Write 1 pend: %lu", GetLastError());
    CHECK(!WriteFile(s, g_buf, QUOTA * 2, NULL, &ov2) && GetLastError() == ERROR_IO_PENDING,
          "Write 2 pend: %lu", GetLastError());
    CHECK(!WriteFile(s, g_buf, QUOTA * 2, NULL, &ov3) && GetLastError() == ERROR_IO_PENDING,
          "Write 3 pend: %lu", GetLastError());

    struct cancel_arg ca = { s, NULL, FALSE, 0 };
    HANDLE th = CreateThread(NULL, 0, cancel_thread_fn, &ca, 0, NULL);
    CHECK(th != NULL, "CreateThread");

    /* Wait until Thread A has completed ov2's event and is paused at place 11 BEFORE touching ov3. */
    CHECK(WaitForSingleObject(ev2, SOON) == WAIT_OBJECT_0, "ov2 event signaled");

    /* Concurrent CancelIoEx(s, &ov3) MUST NOT return before flush_pipe_done finishes ov3! */
    CancelIoEx(s, &ov3);
    DWORD st3 = (DWORD)ov3.Internal;
    DWORD w3 = WaitForSingleObject(ev3, 0);

    CHECK(st3 == 0xC0000120u, "DLS-3 xpw_q barrier broken: ov3.Internal=0x%08lx right after CancelIoEx (expected STATUS_CANCELLED)", (unsigned long)st3);
    CHECK(w3 == WAIT_OBJECT_0, "DLS-3 xpw_q barrier broken: ov3 event not signaled right after CancelIoEx");

    CHECK(WaitForSingleObject(th, SOON) == WAIT_OBJECT_0, "cancel thread finish");
    DWORD nb = 0; ULONG_PTR key = 0; LPOVERLAPPED pov = NULL;
    BOOL got = GetQueuedCompletionStatus(port, &nb, &key, &pov, 0);
    CHECK(!got && pov == &ov2 && key == 0x1111 && GetLastError() == ERROR_OPERATION_ABORTED,
          "ov2 IOCP packet: got=%d pov=%p err=%lu", got, (void *)pov, GetLastError());
    CHECK((DWORD)ov1.Internal == 0xC0000120u && (DWORD)ov2.Internal == 0xC0000120u,
          "ov1=0x%lx ov2=0x%lx", (unsigned long)ov1.Internal, (unsigned long)ov2.Internal);

    CloseHandle(th);
    tell(in_w, 'c'); hear(out_r, 'c');
    CloseHandle(s); CloseHandle(port);
    CloseHandle(ev1); CloseHandle(ev2); CloseHandle(ev3);
    WaitForSingleObject(cp, SOON);
    CloseHandle(cp); CloseHandle(in_w); CloseHandle(out_r);
}

/*
 * DLS-3 Part 2a: wait_op barrier on active xpw sidecar (op->ov) MUST wait past 500ms.
 * With place 11 = 650ms, xpw_watcher pauses 650ms inside tt_overlapped_complete -> tt_iocp_post_announced
 * BEFORE clearing op->ov = nullptr.
 * Old 500ms bailout makes CancelIoEx return at 500ms before the IOCP packet is posted!
 */
static void test_dls3_wait_op_over_500ms(void)
{
    HANDLE in_w = NULL, out_r = NULL, cp = NULL;
    HANDLE s = open_xproc_pipe("wop1", PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, &in_w, &out_r, &cp);
    CHECK(s != INVALID_HANDLE_VALUE, "open_xproc_pipe wop1");

    HANDLE port = CreateIoCompletionPort(s, NULL, 0x2222, 0);
    CHECK(port != NULL, "CreateIoCompletionPort: %lu", GetLastError());

    /* hEvent == NULL so skip_done == false and tt_pipe_transfer_done(s) runs only AFTER tt_overlapped_complete (650ms). */
    OVERLAPPED ov1 = { 0 };

    CHECK(!WriteFile(s, g_buf, QUOTA * 2, NULL, &ov1) && GetLastError() == ERROR_IO_PENDING,
          "Write 1 pend: %lu", GetLastError());

    BOOL ok = CancelIoEx(s, &ov1);
    CHECK(ok, "CancelIoEx(ov1): %lu", GetLastError());

    /* Right after CancelIoEx returns, xpw_watcher MUST have finished tt_pipe_transfer_done(s) -> s signaled. */
    DWORD ws = WaitForSingleObject(s, 0);
    CHECK(ws == WAIT_OBJECT_0,
          "DLS-3 wait_op 500ms bailout: CancelIoEx returned before xpw_watcher finished completing ov1 (WFSO(s,0)=%lu)", ws);
    DWORD nb = 0; ULONG_PTR key = 0; LPOVERLAPPED pov = NULL;
    BOOL got = GetQueuedCompletionStatus(port, &nb, &key, &pov, 0);
    CHECK(!got && pov == &ov1 && key == 0x2222 && GetLastError() == ERROR_OPERATION_ABORTED,
          "ov1 IOCP packet: got=%d pov=%p err=%lu", got, (void *)pov, GetLastError());
    CHECK((DWORD)ov1.Internal == 0xC0000120u, "ov1.Internal=0x%lx", (unsigned long)ov1.Internal);

    tell(in_w, 'c'); hear(out_r, 'c');
    CloseHandle(s); CloseHandle(port);
    WaitForSingleObject(cp, SOON);
    CloseHandle(cp); CloseHandle(in_w); CloseHandle(out_r);
}

/*
 * DLS-3 Part 2b: wait_op barrier on active Phase-2 cur_d (op->cur_d) MUST wait past 500ms.
 * Write 1 (ov1, QUOTA*2, hEvent|1) -> sidecar; Write 2 (ov2, BIG_WRITE, hEvent) -> xpw_q.
 * Child reads Write 1 -> xpw_watcher pops ov2 into op->cur_d and blocks waiting for socket space.
 * Main cancels ov2 -> xpw_watcher pauses 650ms inside tt_overlapped_complete before clearing op->cur_d.
 */
static void test_dls3_wait_cur_d_over_500ms(void)
{
    HANDLE in_w = NULL, out_r = NULL, cp = NULL;
    HANDLE s = open_xproc_pipe("curd", PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, &in_w, &out_r, &cp);
    CHECK(s != INVALID_HANDLE_VALUE, "open_xproc_pipe curd");

    HANDLE port = CreateIoCompletionPort(s, NULL, 0x3333, 0);
    CHECK(port != NULL, "CreateIoCompletionPort: %lu", GetLastError());

    HANDLE ev1 = CreateEventA(NULL, TRUE, FALSE, NULL);
    OVERLAPPED ov1 = { 0 }, ov2 = { 0 };
    ov1.hEvent = (HANDLE)((ULONG_PTR)ev1 | 1);
    /* ov2.hEvent == NULL so skip_done == false and tt_pipe_transfer_done(s) runs only AFTER 650ms IOCP pause. */

    CHECK(!WriteFile(s, g_buf, QUOTA * 2, NULL, &ov1) && GetLastError() == ERROR_IO_PENDING,
          "Write 1 pend: %lu", GetLastError());
    CHECK(!WriteFile(s, g_buf, BIG_WRITE, NULL, &ov2) && GetLastError() == ERROR_IO_PENDING,
          "Write 2 pend: %lu", GetLastError());

    /* Child drains Write 1 so xpw_watcher advances to Phase 2 (op->cur_d = ov2). */
    tell(in_w, 'r');
    CHECK(hear(out_r, 'r') && WaitForSingleObject(ev1, SOON) == WAIT_OBJECT_0, "Write 1 drained");
    Sleep(30); /* let xpw_watcher pop ov2 into op->cur_d and hit socket backpressure */

    BOOL ok = CancelIoEx(s, &ov2);
    CHECK(ok, "CancelIoEx(ov2): %lu", GetLastError());

    DWORD ws = WaitForSingleObject(s, 0);
    CHECK(ws == WAIT_OBJECT_0,
          "DLS-3 wait_cur_d 500ms bailout: CancelIoEx returned before xpw_watcher finished completing cur_d (WFSO(s,0)=%lu)", ws);
    DWORD nb = 0; ULONG_PTR key = 0; LPOVERLAPPED pov = NULL;
    BOOL got = GetQueuedCompletionStatus(port, &nb, &key, &pov, 0);
    CHECK(!got && pov == &ov2 && key == 0x3333 && GetLastError() == ERROR_OPERATION_ABORTED,
          "ov2 IOCP packet: got=%d pov=%p err=%lu", got, (void *)pov, GetLastError());
    CHECK((DWORD)ov2.Internal == 0xC0000120u, "ov2.Internal=0x%lx", (unsigned long)ov2.Internal);

    tell(in_w, 'c'); hear(out_r, 'c');
    CloseHandle(s); CloseHandle(port); CloseHandle(ev1);
    WaitForSingleObject(cp, SOON);
    CloseHandle(cp); CloseHandle(in_w); CloseHandle(out_r);
}

/* Stress: concurrent CancelIoEx + immediate VirtualFree of OVERLAPPED pages + rapid write reuse (ABA). */
static void test_dls3_stress(void)
{
    HANDLE in_w = NULL, out_r = NULL, cp = NULL;
    HANDLE s = open_xproc_pipe("str", PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, &in_w, &out_r, &cp);
    CHECK(s != INVALID_HANDLE_VALUE, "open_xproc_pipe str");

    HANDLE port = CreateIoCompletionPort(s, NULL, 0x4444, 0);
    CHECK(port != NULL, "CreateIoCompletionPort: %lu", GetLastError());

    for (int round = 0; round < 32; round++) {
        OVERLAPPED *ovs = (OVERLAPPED *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ovs != NULL, "VirtualAlloc");
        HANDLE evs[5];
        for (int i = 0; i < 5; i++) {
            evs[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
            ovs[i].hEvent = evs[i];
            CHECK(!WriteFile(s, g_buf, QUOTA * 2, NULL, &ovs[i]) && GetLastError() == ERROR_IO_PENDING,
                  "round %d write %d: %lu", round, i, GetLastError());
        }
        struct cancel_arg ca = { s, NULL, FALSE, 0 };
        HANDLE th = CreateThread(NULL, 0, cancel_thread_fn, &ca, 0, NULL);
        CHECK(th != NULL, "CreateThread");
        CancelIoEx(s, &ovs[4]);
        CancelIoEx(s, &ovs[2]);
        WaitForSingleObject(th, SOON);
        CloseHandle(th);
        for (int i = 0; i < 5; i++) {
            CHECK((DWORD)ovs[i].Internal == 0xC0000120u, "round %d ov[%d] Internal=0x%lx", round, i, (unsigned long)ovs[i].Internal);
            DWORD nb = 0; ULONG_PTR key = 0; LPOVERLAPPED pov = NULL;
            BOOL got = GetQueuedCompletionStatus(port, &nb, &key, &pov, 0);
            CHECK(!got && pov != NULL && key == 0x4444 && GetLastError() == ERROR_OPERATION_ABORTED,
                  "round %d GQCS %d: got=%d pov=%p err=%lu", round, i, got, (void *)pov, GetLastError());
            CloseHandle(evs[i]);
        }
        /* Free immediately after cancel returns — any post-return write triggers UAF fault. */
        CHECK(VirtualFree(ovs, 0, MEM_RELEASE), "VirtualFree");
    }

    tell(in_w, 'c'); hear(out_r, 'c');
    CloseHandle(s); CloseHandle(port);
    WaitForSingleObject(cp, SOON);
    CloseHandle(cp); CloseHandle(in_w); CloseHandle(out_r);
}

/* DLS-10: SOCK_SEQPACKET message pipe stdin + _getch() (tt_pipe_raw_read) under SuspendThread EINTR. */
static void test_dls10_raw_read_eintr(void)
{
    char name[128];
    make_pipe_name(name, sizeof name, "raw");
    HANDLE s = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX,
                                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                2, QUOTA, QUOTA, 1000, NULL);
    CHECK(s != INVALID_HANDLE_VALUE, "CreateNamedPipe msg: %lu", GetLastError());

    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE c = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, &sa, OPEN_EXISTING, 0, NULL);
    CHECK(c != INVALID_HANDLE_VALUE, "CreateFile msg client: %lu", GetLastError());

    HANDLE out_r = NULL;
    HANDLE cp = spawn_child("raw_getch", c, NULL, &out_r);
    CloseHandle(c);
    CHECK(cp != NULL, "spawn raw_getch");

    CHECK(hear(out_r, 'w'), "child ready for messages");
    DWORD wr = 0;
    CHECK(WriteFile(s, "ABCD", 4, &wr, NULL) && wr == 4, "Write msg 1: %lu", GetLastError());
    Sleep(15);
    CHECK(WriteFile(s, "EFGH", 4, &wr, NULL) && wr == 4, "Write msg 2: %lu", GetLastError());

    CHECK(hear(out_r, 'k'), "DLS-10 raw_getch failed under SuspendThread signals");
    CHECK(WaitForSingleObject(cp, SOON) == WAIT_OBJECT_0, "child exit");
    DWORD code = 1;
    CHECK(GetExitCodeProcess(cp, &code) && code == 0, "child code=%lu", code);

    CloseHandle(cp);
    CloseHandle(out_r);
    CloseHandle(s);
}

int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc == 3 && !strcmp(what, "client")) return child_client(argv[2]);
    if (!strcmp(what, "raw_getch")) return child_raw_getch();

    memset(g_buf, 0x5A, sizeof g_buf);

    if (!strcmp(what, "barrier")) {
        test_dls3_xpw_q_barrier();
        test_dls3_wait_op_over_500ms();
        test_dls3_wait_cur_d_over_500ms();
        if (g_fail) return 1;
        printf("H7_PIPE_CANCEL barrier OK\n");
        return 0;
    }
    if (!strcmp(what, "stress")) {
        test_dls3_stress();
        test_dls10_raw_read_eintr();
        if (g_fail) return 1;
        printf("H7_PIPE_CANCEL stress OK\n");
        return 0;
    }

    fprintf(stderr, "usage: %s barrier|stress\n", argv[0]);
    return 2;
}
