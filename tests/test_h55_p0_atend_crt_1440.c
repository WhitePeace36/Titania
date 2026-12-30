/*
 * test_h55_p0_atend_crt_1440:
 *   1. RCU at_end=true UnwindUndo lock-free retire (src/ntdll_proc_rtl.cpp: rcu_domain_release_cb)
 *      via RtlRcuAllocate + RtlRcuReadLock + RtlRcuSynchronize + RtlRcuFree + TerminateThread
 *   2. ws2_32 async DNS request & cancel smoke (src/ws2_32_dns.cpp: async_start_undo)
 *   3. FLS FlsFree fls_wait_runs TerminateThread waiter-counter unwind (src/sync.cpp: H55-DLK-04)
 *   4. NtCreateMailslotFile OBJ_PERMANENT & ACCESS_SYSTEM_SECURITY privilege checks (src/ntdll_syscalls_ext.cpp: H55-ABI-03)
 *   5. ucrtbase!_o__cgetws + console_input headless() KeepErrno (no Linux ENOTTY/e25 leak on 1st or later calls)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} UNICODE_STRING_;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;

typedef struct {
    union {
        LONG Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;

/* ---- 1. RCU domain last-ref release in at_end=true UnwindUndo ---- */
typedef PVOID (WINAPI *pRtlRcuAllocate_t)(SIZE_T);
typedef VOID  (WINAPI *pRtlRcuFree_t)(PVOID);
typedef PVOID (WINAPI *pRtlRcuReadLock_t)(PVOID);
typedef VOID  (WINAPI *pRtlRcuReadUnlock_t)(PVOID, PVOID);
typedef VOID  (WINAPI *pRtlRcuSynchronize_t)(PVOID);

typedef struct {
    pRtlRcuSynchronize_t sync_fn;
    PVOID dom;
    HANDLE entered;
} rcu_sync_arg;

static DWORD WINAPI rcu_sync_thread(PVOID p)
{
    rcu_sync_arg *a = (rcu_sync_arg *)p;
    SetEvent(a->entered);
    a->sync_fn(a->dom);
    return 0;
}

static void test_rcu_at_end_retire(HMODULE ntdll)
{
    pRtlRcuAllocate_t r_alloc = (pRtlRcuAllocate_t)(void *)GetProcAddress(ntdll, "RtlRcuAllocate");
    pRtlRcuFree_t r_free = (pRtlRcuFree_t)(void *)GetProcAddress(ntdll, "RtlRcuFree");
    pRtlRcuReadLock_t r_rlock = (pRtlRcuReadLock_t)(void *)GetProcAddress(ntdll, "RtlRcuReadLock");
    pRtlRcuReadUnlock_t r_runlock = (pRtlRcuReadUnlock_t)(void *)GetProcAddress(ntdll, "RtlRcuReadUnlock");
    pRtlRcuSynchronize_t r_sync = (pRtlRcuSynchronize_t)(void *)GetProcAddress(ntdll, "RtlRcuSynchronize");
    CHECK(r_alloc && r_free && r_rlock && r_runlock && r_sync, "RtlRcu* exports missing");
    if (!r_alloc || !r_free || !r_rlock || !r_runlock || !r_sync) return;

    for (int iter = 0; iter < 6; iter++) {
        PVOID dom = r_alloc(64);
        CHECK(dom != NULL, "RtlRcuAllocate iter %d", iter);
        if (!dom) break;

        PVOID tok = r_rlock(dom);
        CHECK(tok != NULL, "RtlRcuReadLock iter %d", iter);

        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        rcu_sync_arg arg = { r_sync, dom, ev };
        HANDLE th = CreateThread(NULL, 0, rcu_sync_thread, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread rcu_sync iter %d", iter);
        if (th) {
            WaitForSingleObject(ev, 5000);
            Sleep(25); /* let sync thread enter RtlRcuSynchronize and block in drain() */
            /* Drop map ownership while sync thread holds the last ref on RcuDomain */
            r_free(dom);
            /* Terminate sync thread: at_end=true rcu_domain_release_cb hits refs==0 under tt_nosuspend>=1 */
            CHECK(TerminateThread(th, 0) != 0, "TerminateThread rcu_sync iter %d", iter);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "wait terminated rcu_sync iter %d", iter);
            CloseHandle(th);
        } else {
            r_runlock(dom, tok);
            r_free(dom);
        }
        CloseHandle(ev);

        /* Trigger rcu_drain_retired() on subsequent allocate/free */
        PVOID dom2 = r_alloc(32);
        CHECK(dom2 != NULL, "post-retire RtlRcuAllocate iter %d", iter);
        if (dom2) {
            PVOID tok2 = r_rlock(dom2);
            r_runlock(dom2, tok2);
            r_sync(dom2);
            r_free(dom2);
        }
    }
}

/* ---- 2. ws2_32 async DNS request/cancel smoke ---- */
static void test_ws2_async_smoke(void)
{
    HMODULE ws2 = LoadLibraryA("ws2_32.dll");
    CHECK(ws2 != NULL, "LoadLibraryA(ws2_32.dll)");
    if (!ws2) return;
    typedef int (WINAPI *pWSAStartup_t)(WORD, void *);
    typedef int (WINAPI *pWSACleanup_t)(void);
    typedef HANDLE (WINAPI *pWSAAsyncGetHostByName_t)(HWND, UINT, const char *, char *, int);
    typedef int (WINAPI *pWSACancelAsyncRequest_t)(HANDLE);
    pWSAStartup_t pStartup = (pWSAStartup_t)(void *)GetProcAddress(ws2, "WSAStartup");
    pWSACleanup_t pCleanup = (pWSACleanup_t)(void *)GetProcAddress(ws2, "WSACleanup");
    pWSAAsyncGetHostByName_t pAsync = (pWSAAsyncGetHostByName_t)(void *)GetProcAddress(ws2, "WSAAsyncGetHostByName");
    pWSACancelAsyncRequest_t pCancel = (pWSACancelAsyncRequest_t)(void *)GetProcAddress(ws2, "WSACancelAsyncRequest");
    CHECK(pStartup && pCleanup && pAsync && pCancel, "ws2_32 async exports missing");
    if (!pStartup || !pCleanup || !pAsync || !pCancel) { FreeLibrary(ws2); return; }

    BYTE wsa[512];
    memset(wsa, 0, sizeof wsa);
    CHECK(pStartup(0x0202, wsa) == 0, "WSAStartup");
    char hostbuf[1024];
    HANDLE h = pAsync((HWND)(ULONG_PTR)0x1234, WM_USER + 1, "localhost", hostbuf, (int)sizeof hostbuf);
    CHECK(h != NULL, "WSAAsyncGetHostByName returned handle");
    if (h) pCancel(h);
    Sleep(20);
    pCleanup();
    FreeLibrary(ws2);
}

/* ---- 3. FLS FlsFree fls_wait_runs TerminateThread unwind ---- */
typedef struct {
    DWORD slot;
    HANDLE in_cb;
    HANDLE release_cb;
    volatile LONG cb_done;
} fls_test_ctx;

static VOID WINAPI fls_blocking_cb(PVOID p)
{
    fls_test_ctx *c = (fls_test_ctx *)p;
    if (!c) return;
    SetEvent(c->in_cb);
    WaitForSingleObject(c->release_cb, 5000);
    InterlockedIncrement(&c->cb_done);
}

static DWORD WINAPI fls_holder_thread(PVOID p)
{
    fls_test_ctx *c = (fls_test_ctx *)p;
    FlsSetValue(c->slot, c);
    /* Exiting thread runs fls_blocking_cb under fls_runs */
    return 0;
}

static DWORD WINAPI fls_freer_thread(PVOID p)
{
    fls_test_ctx *c = (fls_test_ctx *)p;
    FlsFree(c->slot);
    return 0;
}

static void test_fls_wait_terminate(void)
{
    for (int iter = 0; iter < 6; iter++) {
        DWORD slot = FlsAlloc(fls_blocking_cb);
        CHECK(slot != FLS_OUT_OF_INDEXES, "FlsAlloc iter %d", iter);
        if (slot == FLS_OUT_OF_INDEXES) break;

        fls_test_ctx ctx;
        ctx.slot = slot;
        ctx.in_cb = CreateEventA(NULL, TRUE, FALSE, NULL);
        ctx.release_cb = CreateEventA(NULL, TRUE, FALSE, NULL);
        ctx.cb_done = 0;

        HANDLE hHolder = CreateThread(NULL, 0, fls_holder_thread, &ctx, 0, NULL);
        CHECK(hHolder != NULL, "CreateThread fls_holder iter %d", iter);
        CHECK(WaitForSingleObject(ctx.in_cb, 5000) == WAIT_OBJECT_0, "wait fls cb entered iter %d", iter);

        HANDLE hFreer = CreateThread(NULL, 0, fls_freer_thread, &ctx, 0, NULL);
        CHECK(hFreer != NULL, "CreateThread fls_freer iter %d", iter);
        Sleep(30); /* let hFreer block in fls_wait_runs -> tt_cond_wait_look */

        /* Terminate hFreer while blocked in fls_wait_runs: fls_wait_undo must decrement fls_waits and fls_free_finish must release slot */
        CHECK(TerminateThread(hFreer, 0) != 0, "TerminateThread fls_freer iter %d", iter);
        CHECK(WaitForSingleObject(hFreer, 5000) == WAIT_OBJECT_0, "wait terminated fls_freer iter %d", iter);
        CloseHandle(hFreer);

        SetEvent(ctx.release_cb);
        CHECK(WaitForSingleObject(hHolder, 5000) == WAIT_OBJECT_0, "wait fls_holder exit iter %d", iter);
        CloseHandle(hHolder);
        CHECK(ctx.cb_done == 1, "fls callback completed iter %d (got %ld)", iter, (long)ctx.cb_done);

        CloseHandle(ctx.in_cb);
        CloseHandle(ctx.release_cb);

        /* Verify FLS table is healthy and new slots can be allocated/freed */
        DWORD s2 = FlsAlloc(NULL);
        CHECK(s2 != FLS_OUT_OF_INDEXES, "post-terminate FlsAlloc iter %d", iter);
        if (s2 != FLS_OUT_OF_INDEXES) CHECK(FlsFree(s2) != 0, "post-terminate FlsFree iter %d", iter);
    }
}

/* ---- 4. NtCreateMailslotFile OBJ_PERMANENT & ACCESS_SYSTEM_SECURITY checks ---- */
static void test_mailslot_privs(HMODULE ntdll)
{
    typedef LONG (WINAPI *pNtCreateMailslotFile_t)(
        HANDLE *, ULONG, OBJECT_ATTRIBUTES_ *, IO_STATUS_BLOCK_ *,
        ULONG, ULONG, ULONG, const LONGLONG *);
    pNtCreateMailslotFile_t pCreate = (pNtCreateMailslotFile_t)(void *)GetProcAddress(ntdll, "NtCreateMailslotFile");
    CHECK(pCreate != NULL, "NtCreateMailslotFile export missing");
    if (!pCreate) return;

    WCHAR namebuf[128];
    swprintf(namebuf, 128, L"\\Device\\Mailslot\\h55_priv_%lu", (unsigned long)GetCurrentProcessId());
    UNICODE_STRING_ us;
    us.Length = (USHORT)(wcslen(namebuf) * sizeof(WCHAR));
    us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
    us.Buffer = namebuf;

    OBJECT_ATTRIBUTES_ oa;
    memset(&oa, 0, sizeof oa);
    oa.Length = sizeof oa;
    oa.ObjectName = &us;
    IO_STATUS_BLOCK_ iosb;
    LONGLONG to = -1;
    HANDLE h = NULL;

    const LONG ST_PRIV_NOT_HELD = (LONG)0xC0000061;
    const LONG ST_ACC_DENIED = (LONG)0xC0000022;

    /* 4a: OBJ_PERMANENT without SeCreatePermanentPrivilege -> STATUS_PRIVILEGE_NOT_HELD */
    oa.Attributes = 0x40u /* OBJ_CASE_INSENSITIVE */ | 0x10u /* OBJ_PERMANENT */;
    memset(&iosb, 0, sizeof iosb);
    h = (HANDLE)(ULONG_PTR)0xdead;
    LONG st = pCreate(&h, GENERIC_READ | SYNCHRONIZE, &oa, &iosb, 0, 0, 0, &to);
    CHECK(st == ST_PRIV_NOT_HELD, "OBJ_PERMANENT expected 0xC0000061, got 0x%08lX", (unsigned long)st);

    /* 4b: OBJ_PERMANENT with access == 0 still returns STATUS_PRIVILEGE_NOT_HELD (matches sibling NtCreate*) */
    st = pCreate(&h, 0, &oa, &iosb, 0, 0, 0, &to);
    CHECK(st == ST_PRIV_NOT_HELD, "OBJ_PERMANENT+access=0 expected 0xC0000061, got 0x%08lX", (unsigned long)st);

    /* 4c: ACCESS_SYSTEM_SECURITY without SeSecurityPrivilege -> STATUS_PRIVILEGE_NOT_HELD */
    oa.Attributes = 0x40u;
    st = pCreate(&h, 0x01000000u /* ACCESS_SYSTEM_SECURITY */ | GENERIC_READ, &oa, &iosb, 0, 0, 0, &to);
    CHECK(st == ST_PRIV_NOT_HELD, "ACCESS_SYSTEM_SECURITY expected 0xC0000061, got 0x%08lX", (unsigned long)st);

    /* 4d: access == 0 without OBJ_PERMANENT -> STATUS_ACCESS_DENIED */
    st = pCreate(&h, 0, &oa, &iosb, 0, 0, 0, &to);
    CHECK(st == ST_ACC_DENIED, "access=0 expected 0xC0000022, got 0x%08lX", (unsigned long)st);

    /* 4e: normal creation succeeds (proving rejected calls didn't leave a colliding slot) */
    h = NULL;
    st = pCreate(&h, GENERIC_READ | SYNCHRONIZE, &oa, &iosb, 0, 0, 0, &to);
    CHECK(st == 0 && h != NULL && h != INVALID_HANDLE_VALUE, "normal NtCreateMailslotFile failed: st=0x%08lX h=%p", (unsigned long)st, h);
    if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h);
}

/* ---- 5. ucrtbase!_o__cgetws KeepErrno (no ENOTTY / e25 leak on 1st or later calls) ---- */
static int run_cgetws_child(void)
{
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    if (!ucrt) return 10;
    typedef WCHAR *(__cdecl *p_o_cgetws_t)(WCHAR *);
    typedef int *(__cdecl *p_errno_t)(void);
    p_o_cgetws_t fn = (p_o_cgetws_t)(void *)GetProcAddress(ucrt, "_o__cgetws");
    p_errno_t p_err = (p_errno_t)(void *)GetProcAddress(ucrt, "_errno");
    p_errno_t p_oerr = (p_errno_t)(void *)GetProcAddress(ucrt, "_o__errno");
    if (!fn || !p_err || !p_oerr) return 11;

    /* Valid buffer on NUL stdin: 5 consecutive calls including 1st call must all return NULL with errno untouched (77) */
    for (int i = 0; i < 5; i++) {
        WCHAR buf[32];
        memset(buf, 0, sizeof buf);
        buf[0] = L'a';
        *p_err() = 77;
        *p_oerr() = 77;
        WCHAR *r = fn(buf);
        if (r != NULL) return 20 + i;
        if (*p_oerr() != 77) return 30 + i;
        if (*p_err() != 77) return 40 + i;
    }

    /* NULL arg -> NULL, _o__errno == EINVAL(22), plain _errno untouched (77) */
    *p_err() = 77;
    *p_oerr() = 77;
    if (fn(NULL) != NULL || *p_oerr() != 22 || *p_err() != 77) return 50;

    /* buf[0] == 0 -> NULL, _o__errno == EINVAL(22), plain _errno untouched (77) */
    WCHAR zbuf[4] = { 0, 0, 0, 0 };
    *p_err() = 77;
    *p_oerr() = 77;
    if (fn(zbuf) != NULL || *p_oerr() != 22 || *p_err() != 77) return 51;

    return 0;
}

static void test_o_cgetws_parent(void)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE nul = CreateFileA("NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);
    CHECK(nul != INVALID_HANDLE_VALUE, "open NUL");
    if (nul == INVALID_HANDLE_VALUE) return;

    char exe[MAX_PATH] = { 0 };
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof cmd, "\"%s\" --cgetws", exe);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = nul;
    si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(nul);
    CHECK(ok != 0, "CreateProcessA --cgetws");
    if (ok) {
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "wait --cgetws child");
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CHECK(ec == 0, "_o__cgetws child failed with ec=%lu", (unsigned long)ec);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--cgetws") == 0)
        return run_cgetws_child();

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "GetModuleHandleA(ntdll.dll)");
    if (!ntdll) return 1;

    test_rcu_at_end_retire(ntdll);
    test_ws2_async_smoke();
    test_fls_wait_terminate();
    test_mailslot_privs(ntdll);
    test_o_cgetws_parent();

    if (g_fail) {
        printf("TEST_H55_P0_ATEND_CRT_1440 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H55_P0_ATEND_CRT_1440 OK\n");
    return 0;
}
