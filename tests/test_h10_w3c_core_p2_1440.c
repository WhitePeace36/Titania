/*
 * Regression tests for Hunt-10 Wave 3C (Core P2):
 *   H10K-12: FlsFree() SEH unwind / longjmp / ExitThread out of guest callback must not leak vals
 *            or leave slot permanently stuck at FLS_CB_FREEING_ (and wraps callback in tt::AppCall).
 *   H10K-13: NtSignalAndWaitForSingleObject() finite timeouts >= 49.7 days (0xFFFFFFFF ms) must not
 *            wrap to INFINITE (no timeout) in timeout_val_ms().
 *   H10K-15: NtCopyFileChunk() pwrite() ENOSPC (/dev/full) and EFBIG (RLIMIT_FSIZE) must return
 *            STATUS_DISK_FULL (0xC000007F) instead of STATUS_IO_DEVICE_ERROR (0xC0000185).
 *   H10K-16: RtlQueryProcessDebugInformation(RTL_QUERY_PROCESS_MODULES) must snapshot under striped
 *            tt::ModListRead (never blocking on exclusive tt_loader_lock held by another thread).
 */
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "linux_id.h"

static LONG g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct {
    union { NTSTATUS_ Status; void *Pointer; };
    ULONG_PTR Information;
} IOSB_;

/* ---- Cross-arch SEH helper (matches tests/callback_exceptions_1440.c) ---- */
struct seh_ctx {
    DWORD code;
};

#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_ctx *ctx = *(struct seh_ctx **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    ctx->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame32 {
    struct seh_frame32 *prev;
    void *handler;
    struct seh_ctx *ctx;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->ctx->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx)
{
    volatile int caught = 0;
    volatile struct seh_frame32 f;
    f.prev = (struct seh_frame32 *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.ctx = ctx;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

/* ================================================================== H10K-12: FlsFree SEH/longjmp/ExitThread */

static volatile LONG g_fls_cb_hits = 0;
static jmp_buf g_fls_jb;

static void WINAPI fls_raise_cb(void *val)
{
    (void)val;
    InterlockedIncrement(&g_fls_cb_hits);
    RaiseException(0xE0001440u, 0, 0, NULL);
}

static void WINAPI fls_longjmp_cb(void *val)
{
    (void)val;
    InterlockedIncrement(&g_fls_cb_hits);
    longjmp(g_fls_jb, 1);
}

static void WINAPI fls_exit_cb(void *val)
{
    (void)val;
    InterlockedIncrement(&g_fls_cb_hits);
    ExitThread(77);
}

static void WINAPI fls_normal_cb(void *val)
{
    if (val) InterlockedIncrement(&g_fls_cb_hits);
}

static void call_fls_free(void *p)
{
    FlsFree((DWORD)(uintptr_t)p);
}

struct fls_exit_arg {
    DWORD slot;
    HANDLE ready;
    HANDLE go;
};

static DWORD WINAPI fls_exit_worker(void *p)
{
    struct fls_exit_arg *a = (struct fls_exit_arg *)p;
    DWORD idx = FlsAlloc(fls_exit_cb);
    a->slot = idx;
    if (idx != FLS_OUT_OF_INDEXES) {
        FlsSetValue(idx, (void *)(uintptr_t)0xCAFE);
        FlsFree(idx); /* callback calls ExitThread(77) */
    }
    return 99;
}

static DWORD WINAPI fls_normal_worker(void *p)
{
    struct fls_exit_arg *a = (struct fls_exit_arg *)p;
    FlsSetValue(a->slot, (void *)(uintptr_t)0x2222);
    SetEvent(a->ready);
    WaitForSingleObject(a->go, 5000);
    return 0;
}

static HANDLE g_fls_pause_in_cb = NULL;
static HANDLE g_fls_pause_release = NULL;

static void WINAPI fls_pause_cb(void *val)
{
    if (val == (void *)(uintptr_t)0xB0B0) {
        SetEvent(g_fls_pause_in_cb);
        WaitForSingleObject(g_fls_pause_release, 5000);
    }
}

struct fls_term_arg {
    DWORD slot;
    HANDLE started;
    volatile unsigned long linux_tid;
};

static DWORD WINAPI fls_pause_exit_worker(void *p)
{
    DWORD slot = (DWORD)(uintptr_t)p;
    FlsSetValue(slot, (void *)(uintptr_t)0xB0B0);
    return 0; /* triggers fls_run_callbacks -> fls_pause_cb */
}

static DWORD WINAPI fls_free_waiter_worker(void *p)
{
    struct fls_term_arg *a = (struct fls_term_arg *)p;
    a->linux_tid = linux_id(GetCurrentThreadId());
    SetEvent(a->started);
    FlsFree(a->slot); /* blocks inside fls_wait_runs() until terminated */
    return 0;
}

static int read_futex_timeout_ptr(unsigned long ltid, unsigned long long *op_out, unsigned long long *ts_ptr_out);

static void test_h10k12_fls_terminate_in_wait(DWORD want_slot, int with_ctx)
{
    g_fls_pause_in_cb = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_fls_pause_release = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD s = FlsAlloc(fls_pause_cb);
    CHECK(s == want_slot, "term_wait(ctx=%d): FlsAlloc got %lu want %lu",
          with_ctx, (unsigned long)s, (unsigned long)want_slot);
    if (with_ctx) {
        /* Main thread holds a value on s so FlsFree allocates ctx (n > 0) before fls_wait_runs */
        CHECK(FlsSetValue(s, (void *)(uintptr_t)0xA0A0), "term_wait(ctx=1): FlsSetValue");
    }

    HANDLE hB = CreateThread(NULL, 0, fls_pause_exit_worker, (void *)(uintptr_t)s, 0, NULL);
    CHECK(hB != NULL && WaitForSingleObject(g_fls_pause_in_cb, 3000) == WAIT_OBJECT_0,
          "term_wait(ctx=%d): worker B did not enter FLS callback", with_ctx);

    struct fls_term_arg ta = { s, CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
    HANDLE hA = CreateThread(NULL, 0, fls_free_waiter_worker, &ta, 0, NULL);
    CHECK(hA != NULL && WaitForSingleObject(ta.started, 3000) == WAIT_OBJECT_0 && ta.linux_tid != 0,
          "term_wait(ctx=%d): worker A did not start", with_ctx);

    /* Wait until worker A is actually blocked in fls_wait_runs (SYS_futex / SYS_futex_waitv, untimed) */
    unsigned long long op = 0, ts_ptr = 0;
    CHECK(read_futex_timeout_ptr(ta.linux_tid, &op, &ts_ptr) == 1 && ts_ptr == 0,
          "term_wait(ctx=%d): worker A did not block in SYS_futex/SYS_futex_waitv", with_ctx);

    CHECK(TerminateThread(hA, 0xDEAD), "term_wait(ctx=%d): TerminateThread failed gle=%lu",
          with_ctx, GetLastError());
    CHECK(WaitForSingleObject(hA, 3000) == WAIT_OBJECT_0,
          "term_wait(ctx=%d): worker A did not terminate", with_ctx);
    CloseHandle(hA);
    CloseHandle(ta.started);

    SetEvent(g_fls_pause_release);
    if (hB) { WaitForSingleObject(hB, 3000); CloseHandle(hB); }
    CloseHandle(g_fls_pause_in_cb);
    CloseHandle(g_fls_pause_release);
    g_fls_pause_in_cb = NULL;
    g_fls_pause_release = NULL;

    /* Slot must be released (not wedged at FLS_CB_FREEING_) and immediately reusable */
    DWORD reused = FlsAlloc(NULL);
    CHECK(reused == s, "term_wait(ctx=%d): slot wedged after TerminateThread in fls_wait_runs: got %lu want %lu",
          with_ctx, (unsigned long)reused, (unsigned long)s);
    if (reused != FLS_OUT_OF_INDEXES) FlsFree(reused);
}

static void test_h10k12_fls_unwind(void)
{
    /* 1a. SEH RaiseException out of FlsFree callback must clear FLS_CB_FREEING_ and decrement ch->count */
    g_fls_cb_hits = 0;
    DWORD idx0 = FlsAlloc(fls_raise_cb);
    CHECK(idx0 != FLS_OUT_OF_INDEXES, "FlsAlloc(raise) failed gle=%lu", GetLastError());
    CHECK(FlsSetValue(idx0, (void *)(uintptr_t)0x1111), "FlsSetValue failed");

    struct seh_ctx ctx = { 0 };
    int caught = seh_call(call_fls_free, (void *)(uintptr_t)idx0, &ctx);
    CHECK(caught == 1 && ctx.code == 0xE0001440u && g_fls_cb_hits == 1,
          "SEH caught=%d code=0x%lx hits=%ld", caught, (unsigned long)ctx.code, (long)g_fls_cb_hits);

    /* Slot must already be freed (not stuck at FLS_CB_FREEING_), so FlsAlloc reuses idx0 immediately */
    SetLastError(0);
    CHECK(!FlsFree(idx0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "double FlsFree after SEH unwind gle=%lu", GetLastError());
    DWORD reused = FlsAlloc(NULL);
    CHECK(reused == idx0, "slot leaked/stuck after SEH unwind: got %lu want %lu",
          (unsigned long)reused, (unsigned long)idx0);
    if (reused != FLS_OUT_OF_INDEXES) FlsFree(reused);

    /* 1b. Repeated longjmp out of FlsFree callback (32x) must reuse the exact same slot every time */
    for (int iter = 0; iter < 32; iter++) {
        DWORD s = FlsAlloc(fls_longjmp_cb);
        CHECK(s == idx0, "longjmp iter %d: got slot %lu want %lu",
              iter, (unsigned long)s, (unsigned long)idx0);
        if (s == FLS_OUT_OF_INDEXES) break;
        CHECK(FlsSetValue(s, (void *)(uintptr_t)(0x3000 + iter)), "FlsSetValue iter %d", iter);
        volatile int jumped = 0;
        if (!setjmp(g_fls_jb)) {
            FlsFree(s);
        } else {
            jumped = 1;
        }
        CHECK(jumped == 1, "longjmp iter %d did not jump", iter);
    }
    DWORD after_lj = FlsAlloc(NULL);
    CHECK(after_lj == idx0, "slot after 32 longjmps: got %lu want %lu",
          (unsigned long)after_lj, (unsigned long)idx0);
    if (after_lj != FLS_OUT_OF_INDEXES) FlsFree(after_lj);

    /* 1c. ExitThread inside FlsFree callback (at_end=true) must also release slot */
    struct fls_exit_arg ea = { FLS_OUT_OF_INDEXES, NULL, NULL };
    HANDLE th = CreateThread(NULL, 0, fls_exit_worker, &ea, 0, NULL);
    CHECK(th != NULL, "CreateThread exit_worker failed");
    if (th) {
        DWORD wr = WaitForSingleObject(th, 5000);
        DWORD ec = 0;
        GetExitCodeThread(th, &ec);
        CloseHandle(th);
        CHECK(wr == WAIT_OBJECT_0 && ec == 77 && ea.slot == idx0,
              "exit_worker wr=%lu ec=%lu slot=%lu want %lu",
              (unsigned long)wr, (unsigned long)ec, (unsigned long)ea.slot, (unsigned long)idx0);
        DWORD after_exit = FlsAlloc(NULL);
        CHECK(after_exit == idx0, "slot stuck after ExitThread in FlsFree cb: got %lu want %lu",
              (unsigned long)after_exit, (unsigned long)idx0);
        if (after_exit != FLS_OUT_OF_INDEXES) FlsFree(after_exit);
    }

    /* 1d. Normal multi-thread FlsFree runs callback for every thread's value and frees slot */
    g_fls_cb_hits = 0;
    DWORD norm = FlsAlloc(fls_normal_cb);
    CHECK(norm == idx0, "normal FlsAlloc got %lu want %lu", (unsigned long)norm, (unsigned long)idx0);
    CHECK(FlsSetValue(norm, (void *)(uintptr_t)0x1111), "FlsSetValue main");
    struct fls_exit_arg na = { norm, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL) };
    HANDLE nth = CreateThread(NULL, 0, fls_normal_worker, &na, 0, NULL);
    CHECK(nth != NULL && WaitForSingleObject(na.ready, 5000) == WAIT_OBJECT_0, "normal worker ready");
    CHECK(FlsFree(norm) && g_fls_cb_hits == 2, "normal FlsFree hits=%ld want 2", (long)g_fls_cb_hits);
    SetEvent(na.go);
    if (nth) { WaitForSingleObject(nth, 5000); CloseHandle(nth); }
    CloseHandle(na.ready);
    CloseHandle(na.go);
    DWORD after_norm = FlsAlloc(NULL);
    CHECK(after_norm == idx0, "normal reuse got %lu want %lu", (unsigned long)after_norm, (unsigned long)idx0);
    if (after_norm != FLS_OUT_OF_INDEXES) FlsFree(after_norm);

    /* 1e. TerminateThread while FlsFree is blocked in fls_wait_runs (both ctx!=NULL and ctx==NULL) */
    test_h10k12_fls_terminate_in_wait(idx0, 1);
    test_h10k12_fls_terminate_in_wait(idx0, 0);
}

/* ================================================================== H10K-13: NtSignalAndWaitForSingleObject timeout wrap */

typedef NTSTATUS_ (WINAPI *pNtSignalAndWaitForSingleObject_t)(HANDLE, HANDLE, BOOLEAN, const LARGE_INTEGER *);

struct saw_arg {
    pNtSignalAndWaitForSingleObject_t fn;
    HANDLE sig;
    HANDLE wait;
    HANDLE cmd_ev;
    HANDLE done_ev;
    volatile unsigned long linux_tid;
    int has_timeout;
    LARGE_INTEGER timeout;
    volatile NTSTATUS_ status;
    volatile int stop;
};

static DWORD WINAPI saw_worker(void *p)
{
    struct saw_arg *a = (struct saw_arg *)p;
    a->linux_tid = linux_id(GetCurrentThreadId());
    SetEvent(a->done_ev);
    for (;;) {
        WaitForSingleObject(a->cmd_ev, INFINITE);
        ResetEvent(a->cmd_ev);
        if (a->stop) break;
        a->status = a->fn(a->sig, a->wait, FALSE, a->has_timeout ? &a->timeout : NULL);
        SetEvent(a->done_ev);
    }
    return 0;
}

static int read_futex_timeout_ptr(unsigned long ltid, unsigned long long *op_out, unsigned long long *ts_ptr_out)
{
    char path[128];
    snprintf(path, sizeof path, "Z:\\proc\\self\\task\\%lu\\syscall", ltid);
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < 1500) {
        HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            char buf[256];
            DWORD rd = 0;
            BOOL ok = ReadFile(h, buf, sizeof(buf) - 1, &rd, NULL);
            CloseHandle(h);
            if (ok && rd > 0) {
                buf[rd] = '\0';
                long nr = -1;
                unsigned long long a0 = 0, a1 = 0, a2 = 0, a3 = 0;
                if (sscanf(buf, "%ld %llx %llx %llx %llx", &nr, &a0, &a1, &a2, &a3) == 5) {
                    /* x86_64 SYS_futex=202; i386 SYS_futex=240, SYS_futex_time64=422; both SYS_futex_waitv=449 */
                    if (nr == 202 || nr == 240 || nr == 422 || nr == 449) {
                        *op_out = a1;
                        *ts_ptr_out = a3;
                        return 1;
                    }
                }
            }
        }
        SwitchToThread();
    }
    return 0;
}

static void check_saw_case(struct saw_arg *a, const char *label, int has_to, LONGLONG val, int want_finite)
{
    ResetEvent(a->sig);
    ResetEvent(a->wait);
    ResetEvent(a->done_ev);
    a->has_timeout = has_to;
    a->timeout.QuadPart = val;
    SetEvent(a->cmd_ev);

    /* Wait until NtSignalAndWaitForSingleObject has signaled a->sig and queued onto a->wait */
    DWORD wr = WaitForSingleObject(a->sig, 2000);
    CHECK(wr == WAIT_OBJECT_0, "%s: sig not signaled wr=%lu", label, (unsigned long)wr);

    unsigned long long op = 0, ts_ptr = 0;
    int got = read_futex_timeout_ptr(a->linux_tid, &op, &ts_ptr);
    CHECK(got == 1, "%s: worker never entered SYS_futex (ltid=%lu)", label, a->linux_tid);
    if (got) {
        if (want_finite) {
            CHECK(ts_ptr != 0, "%s: finite NT timeout wrapped to INFINITE (futex op=0x%llx ts_ptr=0x%llx)",
                  label, op, ts_ptr);
        } else {
            CHECK(ts_ptr == 0, "%s: NULL timeout should be infinite (futex op=0x%llx ts_ptr=0x%llx)",
                  label, op, ts_ptr);
        }
    }

    SetEvent(a->wait);
    wr = WaitForSingleObject(a->done_ev, 2000);
    CHECK(wr == WAIT_OBJECT_0 && a->status == 0, "%s: wake wr=%lu st=0x%lx",
          label, (unsigned long)wr, (unsigned long)a->status);
}

static void test_h10k13_saw_timeout(HMODULE ntdll)
{
    pNtSignalAndWaitForSingleObject_t pSAWSO =
        (pNtSignalAndWaitForSingleObject_t)GetProcAddress(ntdll, "NtSignalAndWaitForSingleObject");
    CHECK(pSAWSO != NULL, "GetProcAddress(NtSignalAndWaitForSingleObject)");
    if (!pSAWSO) return;

    struct saw_arg a;
    memset(&a, 0, sizeof a);
    a.fn = pSAWSO;
    a.sig = CreateEventA(NULL, TRUE, FALSE, NULL);
    a.wait = CreateEventA(NULL, TRUE, FALSE, NULL);
    a.cmd_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    a.done_ev = CreateEventA(NULL, TRUE, FALSE, NULL);

    HANDLE th = CreateThread(NULL, 0, saw_worker, &a, 0, NULL);
    CHECK(th != NULL && WaitForSingleObject(a.done_ev, 2000) == WAIT_OBJECT_0 && a.linux_tid != 0,
          "saw_worker init ltid=%lu", a.linux_tid);

    if (th && a.linux_tid) {
        /* Control: NULL timeout -> truly infinite (ts_ptr == 0) */
        check_saw_case(&a, "NULL", 0, 0, 0);
        /* Boundary: exactly 0xFFFFFFFF ms (49.71 days) must stay finite (ts_ptr != 0) */
        check_saw_case(&a, "0xFFFFFFFF_ms", 1, -(LONGLONG)0xFFFFFFFFULL * 10000LL, 1);
        /* > 49.7 days: 50 days relative must stay finite */
        check_saw_case(&a, "50_days_rel", 1, -(LONGLONG)50LL * 86400LL * 10000000LL, 1);
        /* Far-future positive absolute FILETIME (INT64_MAX) must stay finite */
        check_saw_case(&a, "abs_INT64_MAX", 1, 0x7FFFFFFFFFFFFFFFLL, 1);
        /* Short finite timeout returns STATUS_TIMEOUT (0x102) */
        ResetEvent(a.sig);
        ResetEvent(a.wait);
        LARGE_INTEGER short_to;
        short_to.QuadPart = -100000LL; /* 10 ms */
        NTSTATUS_ st = pSAWSO(a.sig, a.wait, FALSE, &short_to);
        CHECK(st == 0x102 && WaitForSingleObject(a.sig, 0) == WAIT_OBJECT_0,
              "short timeout st=0x%lx", (unsigned long)st);
    }

    a.stop = 1;
    SetEvent(a.cmd_ev);
    if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
    CloseHandle(a.sig);
    CloseHandle(a.wait);
    CloseHandle(a.cmd_ev);
    CloseHandle(a.done_ev);
}

/* ================================================================== H10K-15: NtCopyFileChunk STATUS_DISK_FULL */

typedef NTSTATUS_ (WINAPI *pNtCopyFileChunk_t)(
    HANDLE, HANDLE, HANDLE, IOSB_ *, ULONG, const LARGE_INTEGER *, const LARGE_INTEGER *,
    const ULONG *, const ULONG *, ULONG);

static void test_h10k15_copy_disk_full(HMODULE ntdll)
{
    pNtCopyFileChunk_t pCopy = (pNtCopyFileChunk_t)GetProcAddress(ntdll, "NtCopyFileChunk");
    CHECK(pCopy != NULL, "GetProcAddress(NtCopyFileChunk)");
    if (!pCopy) return;

    char tmpdir[MAX_PATH], src_path[MAX_PATH], dst_path[MAX_PATH];
    DWORD n = GetTempPathA(sizeof tmpdir, tmpdir);
    CHECK(n > 0 && n < sizeof tmpdir - 64, "GetTempPathA failed");
    DWORD pid = GetCurrentProcessId();
    snprintf(src_path, sizeof src_path, "%sh10k15_src_%lu.bin", tmpdir, (unsigned long)pid);
    snprintf(dst_path, sizeof dst_path, "%sh10k15_dst_%lu.bin", tmpdir, (unsigned long)pid);

    HANDLE hSrc = CreateFileA(src_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    HANDLE hDst = CreateFileA(dst_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(hSrc != INVALID_HANDLE_VALUE && hDst != INVALID_HANDLE_VALUE,
          "open temp files gle=%lu", GetLastError());
    if (hSrc == INVALID_HANDLE_VALUE || hDst == INVALID_HANDLE_VALUE) {
        if (hSrc != INVALID_HANDLE_VALUE) CloseHandle(hSrc);
        if (hDst != INVALID_HANDLE_VALUE) CloseHandle(hDst);
        return;
    }

    /* Seed 128 KiB source data */
    const DWORD SRC_SZ = 131072u;
    BYTE *data = (BYTE *)malloc(SRC_SZ);
    CHECK(data != NULL, "malloc");
    if (data) {
        memset(data, 0xA5, SRC_SZ);
        DWORD wr = 0;
        CHECK(WriteFile(hSrc, data, SRC_SZ, &wr, NULL) && wr == SRC_SZ, "seed src");
    }

    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    LARGE_INTEGER soff = { { 0 } }, doff = { { 0 } };
    IOSB_ iosb;

    /* 3a. Normal copy succeeds and signals event */
    memset(&iosb, 0xCC, sizeof iosb);
    NTSTATUS_ st = pCopy(hSrc, hDst, ev, &iosb, 4096, &soff, &doff, NULL, NULL, 0);
    CHECK(st == 0 && iosb.Status == 0 && iosb.Information == 4096 &&
          WaitForSingleObject(ev, 0) == WAIT_OBJECT_0,
          "normal copy st=0x%lx iosb=(0x%lx,%lu)",
          (unsigned long)st, (unsigned long)iosb.Status, (unsigned long)iosb.Information);

    /* 3b. ENOSPC via Z:\dev\full -> STATUS_DISK_FULL (0xC000007F) */
    HANDLE hFull = CreateFileA("Z:\\dev\\full", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hFull != INVALID_HANDLE_VALUE, "open Z:\\dev\\full gle=%lu", GetLastError());
    if (hFull != INVALID_HANDLE_VALUE) {
        SetEvent(ev); /* NtCopyFileChunk must reset event and NOT re-signal on error */
        memset(&iosb, 0xCC, sizeof iosb);
        soff.QuadPart = 0;
        doff.QuadPart = 0;
        st = pCopy(hSrc, hFull, ev, &iosb, 4096, &soff, &doff, NULL, NULL, 0);
        CHECK((ULONG)st == 0xC000007Fu && (ULONG)iosb.Status == 0xC000007Fu &&
              iosb.Information == 0 && WaitForSingleObject(ev, 0) == WAIT_TIMEOUT,
              "ENOSPC /dev/full: st=0x%08lx iosb=(0x%08lx,%lu) want 0xC000007F",
              (unsigned long)st, (unsigned long)iosb.Status, (unsigned long)iosb.Information);
        CloseHandle(hFull);
    }

    /* 3c. EFBIG via RLIMIT_FSIZE=4 GiB (offset at 4 GiB, and partial straddling 4 GiB) */
    {
        const LONGLONG LIM = (LONGLONG)(4ULL * 1024ULL * 1024ULL * 1024ULL);
        SetEvent(ev);
        memset(&iosb, 0xCC, sizeof iosb);
        soff.QuadPart = 0;
        doff.QuadPart = LIM;
        st = pCopy(hSrc, hDst, ev, &iosb, 4096, &soff, &doff, NULL, NULL, 0);
        CHECK((ULONG)st == 0xC000007Fu && (ULONG)iosb.Status == 0xC000007Fu &&
              iosb.Information == 0 && WaitForSingleObject(ev, 0) == WAIT_TIMEOUT,
              "EFBIG at 4GiB: st=0x%08lx iosb=(0x%08lx,%lu) want 0xC000007F",
              (unsigned long)st, (unsigned long)iosb.Status, (unsigned long)iosb.Information);

        SetEvent(ev);
        memset(&iosb, 0xCC, sizeof iosb);
        soff.QuadPart = 0;
        doff.QuadPart = LIM - 65536LL;
        st = pCopy(hSrc, hDst, ev, &iosb, 131072u, &soff, &doff, NULL, NULL, 0);
        CHECK((ULONG)st == 0xC000007Fu && (ULONG)iosb.Status == 0xC000007Fu &&
              iosb.Information == 65536u && WaitForSingleObject(ev, 0) == WAIT_TIMEOUT,
              "EFBIG partial straddle: st=0x%08lx iosb=(0x%08lx,%lu) want 0xC000007F/65536",
              (unsigned long)st, (unsigned long)iosb.Status, (unsigned long)iosb.Information);
    }

    free(data);
    CloseHandle(ev);
    CloseHandle(hSrc);
    CloseHandle(hDst);
}

/* ================================================================== H10K-16: RtlQueryProcessDebugInformation ModListRead */

struct rtl_dbg_buf {
    HANDLE sec_client; void *view_client, *view_target; ULONG_PTR delta;
    HANDLE ep_client, ep_target, target_pid, target_thread;
    ULONG flags; SIZE_T offset_free, commit_sz, view_sz;
    void *modules, *backtraces, *heaps, *locks;
    void *specific_heap; HANDLE target_proc; void *verifier, *proc_heap;
    HANDLE cs_handle, cs_owner; void *reserved[4];
};
struct rtl_proc_mod {
    void *sec, *mapped_base, *image_base;
    ULONG image_size, flags;
    USHORT load_idx, init_idx, load_cnt, name_off;
    char full_path[256];
};
struct rtl_proc_mods {
    ULONG count;
    struct rtl_proc_mod mods[1];
};

typedef struct rtl_dbg_buf *(WINAPI *pRtlCreateQueryDebugBuffer_t)(ULONG, BOOLEAN);
typedef NTSTATUS_ (WINAPI *pRtlDestroyQueryDebugBuffer_t)(struct rtl_dbg_buf *);
typedef NTSTATUS_ (WINAPI *pRtlQueryProcessDebugInformation_t)(ULONG, ULONG, struct rtl_dbg_buf *);
typedef NTSTATUS_ (WINAPI *pLdrLockLoaderLock_t)(ULONG, ULONG *, ULONG_PTR *);
typedef NTSTATUS_ (WINAPI *pLdrUnlockLoaderLock_t)(ULONG, ULONG_PTR);

struct dbg_query_arg {
    pRtlQueryProcessDebugInformation_t fn;
    struct rtl_dbg_buf *db;
    HANDLE ready_ev;
    HANDLE go_ev;
    HANDLE done_ev;
    volatile NTSTATUS_ status;
};

static DWORD WINAPI dbg_query_worker(void *p)
{
    struct dbg_query_arg *a = (struct dbg_query_arg *)p;
    SetEvent(a->ready_ev);
    WaitForSingleObject(a->go_ev, 5000);
    a->status = a->fn(0, 0x00000001u /* RTL_QUERY_PROCESS_MODULES */, a->db);
    SetEvent(a->done_ev);
    return 0;
}

static void test_h10k16_dbg_modules_lockfree(HMODULE ntdll)
{
    pRtlCreateQueryDebugBuffer_t pCreate = (pRtlCreateQueryDebugBuffer_t)GetProcAddress(ntdll, "RtlCreateQueryDebugBuffer");
    pRtlDestroyQueryDebugBuffer_t pDestroy = (pRtlDestroyQueryDebugBuffer_t)GetProcAddress(ntdll, "RtlDestroyQueryDebugBuffer");
    pRtlQueryProcessDebugInformation_t pQuery = (pRtlQueryProcessDebugInformation_t)GetProcAddress(ntdll, "RtlQueryProcessDebugInformation");
    pLdrLockLoaderLock_t pLock = (pLdrLockLoaderLock_t)GetProcAddress(ntdll, "LdrLockLoaderLock");
    pLdrUnlockLoaderLock_t pUnlock = (pLdrUnlockLoaderLock_t)GetProcAddress(ntdll, "LdrUnlockLoaderLock");
    CHECK(pCreate && pDestroy && pQuery && pLock && pUnlock, "ntdll exports missing");
    if (!pCreate || !pDestroy || !pQuery || !pLock || !pUnlock) return;

    struct rtl_dbg_buf *db = pCreate(0, FALSE);
    CHECK(db != NULL, "RtlCreateQueryDebugBuffer failed");
    if (!db) return;

    struct dbg_query_arg a = {
        pQuery, db,
        CreateEventA(NULL, TRUE, FALSE, NULL),
        CreateEventA(NULL, TRUE, FALSE, NULL),
        CreateEventA(NULL, TRUE, FALSE, NULL),
        (NTSTATUS_)0xC0000001u
    };
    HANDLE th = CreateThread(NULL, 0, dbg_query_worker, &a, 0, NULL);
    CHECK(th != NULL && WaitForSingleObject(a.ready_ev, 2000) == WAIT_OBJECT_0,
          "CreateThread dbg_query_worker failed");
    if (th) {
        /* Hold exclusive tt_loader_lock on main thread while worker (already past DLL_THREAD_ATTACH) queries modules */
        ULONG_PTR cookie = 0;
        NTSTATUS_ lst = pLock(0, NULL, &cookie);
        CHECK(lst == 0 && cookie != 0, "LdrLockLoaderLock st=0x%lx", (unsigned long)lst);

        SetEvent(a.go_ev);
        DWORD wr = WaitForSingleObject(a.done_ev, 1000);
        CHECK(wr == WAIT_OBJECT_0,
              "RtlQueryProcessDebugInformation blocked on tt_loader_lock (wr=%lu)", (unsigned long)wr);

        if (lst == 0) {
            NTSTATUS_ ust = pUnlock(0, cookie);
            CHECK(ust == 0, "LdrUnlockLoaderLock st=0x%lx", (unsigned long)ust);
        }
        WaitForSingleObject(th, 3000);
        CloseHandle(th);

        CHECK(a.status == 0 && db->modules != NULL,
              "query st=0x%lx modules=%p", (unsigned long)a.status, db->modules);
        if (a.status == 0 && db->modules) {
            struct rtl_proc_mods *pm = (struct rtl_proc_mods *)db->modules;
            CHECK(pm->count >= 2, "module count=%lu", (unsigned long)pm->count);
            int saw_exe = 0, saw_ntdll = 0, bad_path = 0;
            void *exe_base = (void *)GetModuleHandleA(NULL);
            for (ULONG i = 0; i < pm->count; i++) {
                const char *fp = pm->mods[i].full_path;
                USHORT off = pm->mods[i].name_off;
                if (pm->mods[i].image_base == exe_base) saw_exe = 1;
                if (pm->mods[i].image_base == (void *)ntdll) saw_ntdll = 1;
                if (off >= 256 || fp[off] == '\0' || fp[0] == '/') bad_path = 1;
            }
            CHECK(saw_exe && saw_ntdll && !bad_path,
                  "saw_exe=%d saw_ntdll=%d bad_path=%d", saw_exe, saw_ntdll, bad_path);
        }
    }

    CloseHandle(a.ready_ev);
    CloseHandle(a.go_ev);
    CloseHandle(a.done_ev);
    CHECK(pDestroy(db) == 0, "RtlDestroyQueryDebugBuffer");
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "GetModuleHandleA(ntdll.dll)");
    if (!ntdll) return 1;

    test_h10k12_fls_unwind();
    test_h10k13_saw_timeout(ntdll);
    test_h10k15_copy_disk_full(ntdll);
    test_h10k16_dbg_modules_lockfree(ntdll);

    if (g_fails != 0) {
        printf("TEST_H10_W3C_CORE_P2_1440 FAILED (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H10_W3C_CORE_P2_1440 OK\n");
    return 0;
}
