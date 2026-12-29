/*
 * Regression test for Hunt 42 P1 core/sync/SEH/Winsock fixes:
 *  - H42-CSP-02: InitOnceExecuteOnce / RtlRunOnceExecuteOnce Win11 NEVER_BACK parity on SEH unwind /
 *    TerminateThread (remains in-progress; explicit InitOnceComplete(INIT_ONCE_INIT_FAILED) recovers)
 *    + fault-safe CAS / *ctx read/write & bad once pointer.
 *  - H42-CSP-08: WSAAccept (accept_common) accepted fd UnwindUndo across LPCONDITIONPROC
 *    (SEH unwind + TerminateThread -> peer sees prompt RST/EOF, no fd leak) + ns->emu inheritance.
 *  - H42-CSP-03: sock_teardown outer tt_nosuspend across wait_reactor_finishing() + port/fd cleanup.
 *  - H42-CSP-05: seh.cpp / seh32.cpp tt_unwind_guard signal fences.
 *  - H42-CSP-09: OOM-safe STL mutations under locks (sync, ws2_32_sock, seh dynamic tables).
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

/* Dual-arch SEH try/except helper (mirrors callback_exceptions_1440.c) */
struct seh_node {
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

typedef LONG (WINAPI *pfn_RtlRunOnceExecuteOnce)(PRTL_RUN_ONCE, PRTL_RUN_ONCE_INIT_FN, PVOID, PVOID *);

/* ---- Test 1: H42-CSP-02 InitOnceExecuteOnce / RtlRunOnceExecuteOnce ---- */
typedef struct {
    INIT_ONCE once;
    HANDLE ev_in_cb;
    HANDLE ev_release;
    volatile LONG cb_calls;
    void *result_ctx;
    BOOL use_ntdll;
    void **bad_ctx;
    INIT_ONCE *bad_once;
} once_test_t;

static BOOL WINAPI once_cb_raise(PINIT_ONCE once, PVOID param, PVOID *ctx)
{
    once_test_t *t = (once_test_t *)param;
    (void)once; (void)ctx;
    InterlockedIncrement(&t->cb_calls);
    if (t->ev_in_cb) SetEvent(t->ev_in_cb);
    if (t->ev_release) WaitForSingleObject(t->ev_release, 5000);
    RaiseException(0xE0004202u, 0, 0, NULL);
    return TRUE;
}

static BOOL WINAPI once_cb_block_forever(PINIT_ONCE once, PVOID param, PVOID *ctx)
{
    once_test_t *t = (once_test_t *)param;
    (void)once; (void)ctx;
    InterlockedIncrement(&t->cb_calls);
    SetEvent(t->ev_in_cb);
    for (;;) Sleep(1000);
    return TRUE;
}

static BOOL WINAPI once_cb_ok(PINIT_ONCE once, PVOID param, PVOID *ctx)
{
    once_test_t *t = (once_test_t *)param;
    (void)once;
    InterlockedIncrement(&t->cb_calls);
    if (ctx) *ctx = (void *)(ULONG_PTR)0x420200u;
    return TRUE;
}

static BOOL WINAPI once_cb_fail_err(PINIT_ONCE once, PVOID param, PVOID *ctx)
{
    (void)once; (void)param; (void)ctx;
    SetLastError(0x1357u);
    return FALSE;
}

static void call_once_raise(void *arg)
{
    once_test_t *t = (once_test_t *)arg;
    void *ctx = NULL;
    if (t->use_ntdll) {
        pfn_RtlRunOnceExecuteOnce fn = (pfn_RtlRunOnceExecuteOnce)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlRunOnceExecuteOnce");
        fn((PRTL_RUN_ONCE)&t->once, (PRTL_RUN_ONCE_INIT_FN)once_cb_raise, t, &ctx);
    } else {
        InitOnceExecuteOnce(&t->once, once_cb_raise, t, &ctx);
    }
}

static void call_once_bad_ctx(void *arg)
{
    once_test_t *t = (once_test_t *)arg;
    InitOnceExecuteOnce(&t->once, once_cb_ok, t, t->bad_ctx);
}

static void call_once_bad_ptr(void *arg)
{
    once_test_t *t = (once_test_t *)arg;
    InitOnceExecuteOnce(t->bad_once, once_cb_ok, t, NULL);
}

static DWORD WINAPI once_waiter_thread(void *arg)
{
    once_test_t *t = (once_test_t *)arg;
    void *ctx = NULL;
    BOOL ok = InitOnceExecuteOnce(&t->once, once_cb_ok, t, &ctx);
    t->result_ctx = ctx;
    return ok ? 1 : 0;
}

static DWORD WINAPI once_blocker_thread(void *arg)
{
    once_test_t *t = (once_test_t *)arg;
    void *ctx = NULL;
    InitOnceExecuteOnce(&t->once, once_cb_block_forever, t, &ctx);
    return 0;
}

static void test_init_once_unwind(void)
{
    /* 1a: Win11 26100 NEVER_BACK parity: SEH exception out of InitFn leaves INIT_ONCE in-progress
     * (state 1), blocking subsequent callers until explicit InitOnceComplete(INIT_ONCE_INIT_FAILED). */
    for (int mode = 0; mode < 2; mode++) {
        once_test_t t;
        memset(&t, 0, sizeof t);
        InitOnceInitialize(&t.once);
        t.use_ntdll = (mode == 1);
        t.ev_in_cb = CreateEventA(NULL, TRUE, FALSE, NULL);
        t.ev_release = CreateEventA(NULL, TRUE, FALSE, NULL);

        struct seh_node n = { 0 };
        SetEvent(t.ev_release);
        int caught = seh_call(call_once_raise, &t, &n);
        CHECK(caught == 1 && n.code == 0xE0004202u, "mode=%d caught=%d code=%#lx", mode, caught, (unsigned long)n.code);
        CHECK(t.once.Ptr == (void *)1, "mode=%d once.Ptr=%p (expected 1)", mode, t.once.Ptr);

        BOOL pending = TRUE;
        CHECK(!InitOnceBeginInitialize(&t.once, INIT_ONCE_CHECK_ONLY, &pending, NULL) &&
              GetLastError() == ERROR_GEN_FAILURE, "mode=%d CHECK_ONLY after unwind", mode);
        CHECK(!InitOnceBeginInitialize(&t.once, INIT_ONCE_ASYNC, &pending, NULL) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "mode=%d ASYNC after unwind", mode);

        /* Waiter thread must remain blocked until explicit InitOnceComplete(INIT_ONCE_INIT_FAILED) */
        HANDLE hWait = CreateThread(NULL, 0, once_waiter_thread, &t, 0, NULL);
        CHECK(hWait != NULL, "mode=%d CreateThread waiter", mode);
        CHECK(WaitForSingleObject(hWait, 100) == WAIT_TIMEOUT, "mode=%d waiter should block (Win11 NEVER_BACK)", mode);

        CHECK(InitOnceComplete(&t.once, INIT_ONCE_INIT_FAILED, NULL), "mode=%d explicit INIT_FAILED", mode);
        DWORD wrc = WaitForSingleObject(hWait, 5000);
        CHECK(wrc == WAIT_OBJECT_0, "mode=%d waiter woke after explicit INIT_FAILED (wrc=%lu)", mode, (unsigned long)wrc);
        DWORD exit_code = 0;
        GetExitCodeThread(hWait, &exit_code);
        CHECK(exit_code == 1 && t.result_ctx == (void *)(ULONG_PTR)0x420200u,
              "mode=%d waiter completed once: exit=%lu ctx=%p", mode, (unsigned long)exit_code, t.result_ctx);
        CHECK(t.cb_calls == 2, "mode=%d cb_calls=%ld", mode, (long)t.cb_calls);
        CloseHandle(hWait);

        CloseHandle(t.ev_in_cb);
        CloseHandle(t.ev_release);
    }

    /* 1b: Win11 26100 parity: TerminateThread inside InitFn leaves INIT_ONCE in-progress (no owner
     * thread / kernel cleanup); explicit InitOnceComplete(INIT_ONCE_INIT_FAILED) recovers and wakes waiter. */
    {
        once_test_t t;
        memset(&t, 0, sizeof t);
        InitOnceInitialize(&t.once);
        t.ev_in_cb = CreateEventA(NULL, TRUE, FALSE, NULL);

        HANDLE hBlk = CreateThread(NULL, 0, once_blocker_thread, &t, 0, NULL);
        CHECK(hBlk != NULL, "CreateThread blocker");
        CHECK(WaitForSingleObject(t.ev_in_cb, 5000) == WAIT_OBJECT_0, "blocker entered InitFn");

        HANDLE hWait = CreateThread(NULL, 0, once_waiter_thread, &t, 0, NULL);
        CHECK(hWait != NULL, "CreateThread waiter");
        Sleep(40);
        CHECK(WaitForSingleObject(hWait, 0) == WAIT_TIMEOUT, "waiter should be blocked on pending once");

        CHECK(TerminateThread(hBlk, 99), "TerminateThread blocker");
        CHECK(WaitForSingleObject(hBlk, 5000) == WAIT_OBJECT_0, "blocker exited");
        CloseHandle(hBlk);

        CHECK(t.once.Ptr == (void *)1, "once.Ptr=%p after TerminateThread (expected 1)", t.once.Ptr);
        CHECK(WaitForSingleObject(hWait, 100) == WAIT_TIMEOUT, "waiter stays blocked after TerminateThread (Win11 parity)");

        CHECK(InitOnceComplete(&t.once, INIT_ONCE_INIT_FAILED, NULL), "explicit INIT_FAILED after TerminateThread");
        DWORD wrc = WaitForSingleObject(hWait, 5000);
        CHECK(wrc == WAIT_OBJECT_0, "waiter woke after explicit INIT_FAILED (wrc=%lu)", (unsigned long)wrc);
        DWORD exit_code = 0;
        GetExitCodeThread(hWait, &exit_code);
        CHECK(exit_code == 1 && t.result_ctx == (void *)(ULONG_PTR)0x420200u,
              "waiter completed once: exit=%lu ctx=%p", (unsigned long)exit_code, t.result_ctx);
        CloseHandle(hWait);
        CloseHandle(t.ev_in_cb);
    }

    /* 1c: PAGE_NOACCESS ctx faults cleanly and does NOT leave once stuck in pending */
    {
        void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(na && ro, "VirtualAlloc na=%p ro=%p", na, ro);

        once_test_t t;
        memset(&t, 0, sizeof t);
        InitOnceInitialize(&t.once);
        t.bad_ctx = (void **)na;
        struct seh_node n = { 0 };
        int caught = seh_call(call_once_bad_ctx, &t, &n);
        CHECK(caught == 1 && n.code == STATUS_ACCESS_VIOLATION,
              "PAGE_NOACCESS ctx: caught=%d code=%#lx", caught, (unsigned long)n.code);
        CHECK(t.cb_calls == 0, "cb should not run when *ctx read faults, calls=%ld", (long)t.cb_calls);

        /* Retry with valid ctx must succeed (not deadlocked) */
        void *ctx = NULL;
        BOOL ok = InitOnceExecuteOnce(&t.once, once_cb_ok, &t, &ctx);
        CHECK(ok && ctx == (void *)(ULONG_PTR)0x420200u, "retry after bad ctx: ok=%d ctx=%p", (int)ok, ctx);

        /* PAGE_READONLY ctx on already-completed once faults cleanly */
        n.code = 0;
        t.bad_ctx = (void **)ro;
        caught = seh_call(call_once_bad_ctx, &t, &n);
        CHECK(caught == 1 && n.code == STATUS_ACCESS_VIOLATION,
              "PAGE_READONLY ctx (done): caught=%d code=%#lx", caught, (unsigned long)n.code);

        /* PAGE_READONLY ctx on fresh once: InitFn runs, completes, then writeback faults cleanly */
        InitOnceInitialize(&t.once);
        t.cb_calls = 0;
        n.code = 0;
        caught = seh_call(call_once_bad_ctx, &t, &n);
        CHECK(caught == 1 && n.code == STATUS_ACCESS_VIOLATION,
              "PAGE_READONLY ctx (fresh): caught=%d code=%#lx", caught, (unsigned long)n.code);
        CHECK(t.cb_calls == 1, "fresh PAGE_READONLY ctx ran InitFn once, calls=%ld", (long)t.cb_calls);
        ctx = NULL;
        ok = InitOnceExecuteOnce(&t.once, once_cb_ok, &t, &ctx);
        CHECK(ok && ctx == (void *)(ULONG_PTR)0x420200u && t.cb_calls == 1,
              "fresh PAGE_READONLY ctx left once completed: ok=%d ctx=%p calls=%ld", (int)ok, ctx, (long)t.cb_calls);

        /* PAGE_NOACCESS and PAGE_READONLY once pointers fault cleanly */
        t.bad_once = (INIT_ONCE *)na;
        n.code = 0;
        caught = seh_call(call_once_bad_ptr, &t, &n);
        CHECK(caught == 1 && n.code == STATUS_ACCESS_VIOLATION,
              "PAGE_NOACCESS once: caught=%d code=%#lx", caught, (unsigned long)n.code);

        t.bad_once = (INIT_ONCE *)ro;
        n.code = 0;
        caught = seh_call(call_once_bad_ptr, &t, &n);
        CHECK(caught == 1 && n.code == STATUS_ACCESS_VIOLATION,
              "PAGE_READONLY once: caught=%d code=%#lx", caught, (unsigned long)n.code);

        VirtualFree(na, 0, MEM_RELEASE);
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* 1d: InitFn returning FALSE preserves LastError and allows retry */
    {
        INIT_ONCE once = INIT_ONCE_STATIC_INIT;
        SetLastError(0);
        BOOL ok = InitOnceExecuteOnce(&once, once_cb_fail_err, NULL, NULL);
        CHECK(!ok && GetLastError() == 0x1357u, "fail LastError=%#lx", (unsigned long)GetLastError());
        once_test_t t;
        memset(&t, 0, sizeof t);
        void *ctx = NULL;
        ok = InitOnceExecuteOnce(&once, once_cb_ok, &t, &ctx);
        CHECK(ok && ctx == (void *)(ULONG_PTR)0x420200u, "retry after FALSE ok=%d ctx=%p", (int)ok, ctx);
    }
}

/* ---- Test 2: H42-CSP-08 WSAAccept LPCONDITIONPROC unwind + TerminateThread + CF_DEFER + emu ---- */
typedef struct {
    SOCKET ls;
    HANDLE ev_in_cond;
} wsa_acc_test_t;

static int CALLBACK cond_raise(LPWSABUF caller_id, LPWSABUF caller_data, LPQOS sqos, LPQOS gqos,
                               LPWSABUF callee_id, LPWSABUF callee_data, GROUP *g, DWORD_PTR data)
{
    (void)caller_id; (void)caller_data; (void)sqos; (void)gqos;
    (void)callee_id; (void)callee_data; (void)g; (void)data;
    RaiseException(0xE0004208u, 0, 0, NULL);
    return CF_ACCEPT;
}

static int CALLBACK cond_block_forever(LPWSABUF caller_id, LPWSABUF caller_data, LPQOS sqos, LPQOS gqos,
                                       LPWSABUF callee_id, LPWSABUF callee_data, GROUP *g, DWORD_PTR data)
{
    wsa_acc_test_t *t = (wsa_acc_test_t *)(ULONG_PTR)data;
    (void)caller_id; (void)caller_data; (void)sqos; (void)gqos;
    (void)callee_id; (void)callee_data; (void)g;
    SetEvent(t->ev_in_cond);
    for (;;) Sleep(1000);
    return CF_ACCEPT;
}

static int CALLBACK cond_defer(LPWSABUF a, LPWSABUF b, LPQOS c, LPQOS d, LPWSABUF e, LPWSABUF f, GROUP *g, DWORD_PTR data)
{
    (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)data;
    return CF_DEFER;
}

static int CALLBACK cond_accept(LPWSABUF a, LPWSABUF b, LPQOS c, LPQOS d, LPWSABUF e, LPWSABUF f, GROUP *g, DWORD_PTR data)
{
    (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)data;
    return CF_ACCEPT;
}

static void call_wsa_accept_raise(void *arg)
{
    wsa_acc_test_t *t = (wsa_acc_test_t *)arg;
    WSAAccept(t->ls, NULL, NULL, cond_raise, 0);
}

static DWORD WINAPI wsa_accept_blocker(void *arg)
{
    wsa_acc_test_t *t = (wsa_acc_test_t *)arg;
    WSAAccept(t->ls, NULL, NULL, cond_block_forever, (DWORD_PTR)t);
    return 0;
}

static SOCKET connect_loopback(USHORT port)
{
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (c == INVALID_SOCKET) return INVALID_SOCKET;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = port;
    if (connect(c, (struct sockaddr *)&sa, sizeof sa) != 0) {
        closesocket(c);
        return INVALID_SOCKET;
    }
    return c;
}

static void check_peer_closed_promptly(SOCKET c, const char *label)
{
    DWORD rto = 2000;
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof rto);
    char buf[16];
    int n = recv(c, buf, sizeof buf, 0);
    int werr = n < 0 ? WSAGetLastError() : 0;
    CHECK(n == 0 || (n == SOCKET_ERROR && (werr == WSAECONNRESET || werr == WSAECONNABORTED)),
          "%s: peer should see reset/EOF (not leaked ESTABLISHED), n=%d werr=%d", label, n, werr);
}

static void test_wsa_accept_unwind(void)
{
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "socket listener");

    /* Set emulated options on listener to exercise ns->emu inheritance */
    int opt = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof opt);
    int rbuf = 65536;
    setsockopt(ls, SOL_SOCKET, SO_RCVBUF, (const char *)&rbuf, sizeof rbuf);

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0, "bind listener err=%d", WSAGetLastError());
    int salen = sizeof sa;
    CHECK(getsockname(ls, (struct sockaddr *)&sa, &salen) == 0, "getsockname");
    CHECK(listen(ls, 16) == 0, "listen");

    /* 2a: SEH unwind out of LPCONDITIONPROC closes accepted fd (peer gets prompt RST/EOF) */
    {
        SOCKET c = connect_loopback(sa.sin_port);
        CHECK(c != INVALID_SOCKET, "connect 2a");
        wsa_acc_test_t t = { ls, NULL };
        struct seh_node n = { 0 };
        int caught = seh_call(call_wsa_accept_raise, &t, &n);
        CHECK(caught == 1 && n.code == 0xE0004208u, "WSAAccept SEH caught=%d code=%#lx", caught, (unsigned long)n.code);
        check_peer_closed_promptly(c, "WSAAccept SEH unwind");
        closesocket(c);
    }

    /* 2b: TerminateThread inside LPCONDITIONPROC closes accepted fd via at_end=true UnwindUndo */
    {
        SOCKET c = connect_loopback(sa.sin_port);
        CHECK(c != INVALID_SOCKET, "connect 2b");
        wsa_acc_test_t t = { ls, CreateEventA(NULL, TRUE, FALSE, NULL) };
        HANDLE h = CreateThread(NULL, 0, wsa_accept_blocker, &t, 0, NULL);
        CHECK(h != NULL, "CreateThread wsa_accept_blocker");
        CHECK(WaitForSingleObject(t.ev_in_cond, 5000) == WAIT_OBJECT_0, "entered LPCONDITIONPROC");
        CHECK(TerminateThread(h, 77), "TerminateThread wsa_accept_blocker");
        CHECK(WaitForSingleObject(h, 5000) == WAIT_OBJECT_0, "wsa_accept_blocker exited");
        CloseHandle(h);
        CloseHandle(t.ev_in_cond);
        check_peer_closed_promptly(c, "WSAAccept TerminateThread");
        closesocket(c);
    }

    /* 2c: Multiple CF_DEFER connections exercise g_deferred_q overflow + CF_ACCEPT + emu inheritance */
    {
        SOCKET c1 = connect_loopback(sa.sin_port);
        SOCKET c2 = connect_loopback(sa.sin_port);
        CHECK(c1 != INVALID_SOCKET && c2 != INVALID_SOCKET, "connect 2c");
        SOCKET r1 = WSAAccept(ls, NULL, NULL, cond_defer, 0);
        CHECK(r1 == INVALID_SOCKET && WSAGetLastError() == WSATRY_AGAIN, "defer 1 err=%d", WSAGetLastError());
        /* Accept first deferred, defer second, then accept second */
        SOCKET a1 = WSAAccept(ls, NULL, NULL, cond_accept, 0);
        CHECK(a1 != INVALID_SOCKET, "accept deferred 1 err=%d", WSAGetLastError());
        SOCKET r2 = WSAAccept(ls, NULL, NULL, cond_defer, 0);
        CHECK(r2 == INVALID_SOCKET && WSAGetLastError() == WSATRY_AGAIN, "defer 2 err=%d", WSAGetLastError());
        SOCKET a2 = WSAAccept(ls, NULL, NULL, cond_accept, 0);
        CHECK(a2 != INVALID_SOCKET, "accept deferred 2 err=%d", WSAGetLastError());
        int got_reuse = 0, gl = sizeof got_reuse;
        CHECK(getsockopt(a1, SOL_SOCKET, SO_REUSEADDR, (char *)&got_reuse, &gl) == 0 && got_reuse != 0,
              "inherited SO_REUSEADDR=%d", got_reuse);
        closesocket(a1);
        closesocket(a2);
        closesocket(c1);
        closesocket(c2);
    }

    closesocket(ls);
}

/* ---- Test 3: H42-CSP-03 sock_teardown + H42-CSP-09 excl_bind/named/FLS/dyn_table ---- */
typedef struct {
    volatile LONG stop;
    HANDLE target_thread;
} susp_ctx_t;

static DWORD WINAPI suspend_storm_thread(void *arg)
{
    susp_ctx_t *sc = (susp_ctx_t *)arg;
    while (!InterlockedCompareExchange(&sc->stop, 0, 0)) {
        DWORD prev = SuspendThread(sc->target_thread);
        if (prev != (DWORD)-1) {
            Sleep(0);
            ResumeThread(sc->target_thread);
        }
        Sleep(1);
    }
    return 0;
}

static volatile LONG g_fls_cb_hits;
static VOID WINAPI fls_test_cb(PVOID p)
{
    if (p) InterlockedIncrement(&g_fls_cb_hits);
}

static void test_teardown_and_stl_paths(void)
{
    /* 3a: SO_EXCLUSIVEADDRUSE bind/close under SuspendThread/ResumeThread storm */
    HANDLE self_dup = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &self_dup, 0, FALSE, DUPLICATE_SAME_ACCESS),
          "DuplicateHandle self");
    susp_ctx_t sc = { 0, self_dup };
    HANDLE hStorm = CreateThread(NULL, 0, suspend_storm_thread, &sc, 0, NULL);
    CHECK(hStorm != NULL, "CreateThread suspend_storm");

    USHORT port = 0;
    for (int iter = 0; iter < 40; iter++) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(s != INVALID_SOCKET, "iter %d socket", iter);
        int one = 1;
        setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof one);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = port;
        int rc = bind(s, (struct sockaddr *)&sa, sizeof sa);
        CHECK(rc == 0, "iter %d bind port=%u err=%d", iter, (unsigned)ntohs(port), WSAGetLastError());
        if (iter == 0 && rc == 0) {
            int sl = sizeof sa;
            getsockname(s, (struct sockaddr *)&sa, &sl);
            port = sa.sin_port;
        }
        closesocket(s);
    }

    InterlockedExchange(&sc.stop, 1);
    WaitForSingleObject(hStorm, 5000);
    CloseHandle(hStorm);
    CloseHandle(self_dup);

    /* 3b: Named objects (tt_named_insert) + FLS callback (fls_run_begin) */
    {
        HANDLE evs[16];
        for (int i = 0; i < 16; i++) {
            char nm[64];
            sprintf(nm, "Local\\h42_csp_sync_ws2_ev_%lu_%d", (unsigned long)GetCurrentProcessId(), i);
            evs[i] = CreateEventA(NULL, TRUE, FALSE, nm);
            CHECK(evs[i] != NULL, "CreateEventA %d", i);
        }
        for (int i = 0; i < 16; i++) CloseHandle(evs[i]);

        DWORD fls = FlsAlloc(fls_test_cb);
        CHECK(fls != FLS_OUT_OF_INDEXES, "FlsAlloc");
        CHECK(FlsSetValue(fls, (PVOID)(ULONG_PTR)1), "FlsSetValue");
        CHECK(FlsFree(fls), "FlsFree");
        CHECK(g_fls_cb_hits == 1, "fls_cb_hits=%ld", (long)g_fls_cb_hits);
    }

    /* 3c: x64 dynamic function table add/delete/compact (dyn_add_locked / dyn_compact_locked) */
#ifdef __x86_64__
    {
        RUNTIME_FUNCTION rf[8];
        memset(rf, 0, sizeof rf);
        for (int i = 0; i < 8; i++) {
            rf[i].BeginAddress = (DWORD)(0x100 + i * 0x20);
            rf[i].EndAddress = (DWORD)(0x110 + i * 0x20);
            CHECK(RtlAddFunctionTable(&rf[i], 1, 0x0000000140000000ULL + (DWORD64)i * 0x10000ULL),
                  "RtlAddFunctionTable %d", i);
        }
        for (int i = 0; i < 8; i++) {
            CHECK(RtlDeleteFunctionTable(&rf[i]), "RtlDeleteFunctionTable %d", i);
        }
    }
#endif
}

int main(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");
    test_init_once_unwind();
    test_wsa_accept_unwind();
    test_teardown_and_stl_paths();
    WSACleanup();
    if (g_fails) {
        printf("TEST_H42_P1_CSP_SYNC_WS2_1440 FAILED (%ld)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H42_P1_CSP_SYNC_WS2_1440 OK\n");
    return 0;
}
