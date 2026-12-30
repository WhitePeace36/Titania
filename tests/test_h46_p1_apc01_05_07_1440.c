/*
 * Regression test for Hunt 46 P1/P2 remaining items:
 * - H46-RMW-09: zero-RMW seqlock fast paths for GetExitCodeThread, GetThreadId, GetProcessId
 *   (pseudo-handles, live/exited threads, access-rights parity, invalid-handle vs AV precedence,
 *   concurrent handle create/close/query stress)
 * - H46-APC-07: msvcrt _lock/_unlock trailing tt_blocked_futex signal fence under suspend/resume stress
 * - H46-NLS-07: CRT setlocale/_wsetlocale/_create_locale/_wcreate_locale C & no-op fast paths,
 *   widened ASCII + long (>256B) + non-ASCII strcoll/_stricoll/strxfrm, _tolower_l/_toupper_l,
 *   towupper/towlower, _ismbb*_l
 * - H46-APC-01: Winsock WSARecv completion APC delivery-time tt_code_callable guard (RW / VirtualFree)
 */
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <locale.h>

static int failures = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

/* ---- VEH helper for AV precedence checks ---- */
static volatile LONG g_expect_av = 0;
static volatile DWORD g_av_code = 0;
static jmp_buf g_av_jmp;

static LONG CALLBACK veh_handler(PEXCEPTION_POINTERS ep)
{
    if (g_expect_av && ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_av_code = ep->ExceptionRecord->ExceptionCode;
        g_expect_av = 0;
        longjmp(g_av_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static BOOL call_get_exit_code_expect_av(HANDLE h, DWORD *out)
{
    g_av_code = 0;
    if (setjmp(g_av_jmp) == 0) {
        g_expect_av = 1;
        BOOL r = GetExitCodeThread(h, out);
        g_expect_av = 0;
        return r;
    }
    return FALSE;
}

/* ---- 1. H46-RMW-09: GetExitCodeThread / GetThreadId / GetProcessId ---- */
static DWORD WINAPI worker_wait_and_exit(LPVOID param)
{
    HANDLE ev = (HANDLE)param;
    WaitForSingleObject(ev, 5000);
    return 0x13572468u;
}

typedef struct {
    volatile LONG stop;
    volatile HANDLE shared_thr;
    volatile DWORD expected_tid;
    volatile HANDLE shared_proc;
    volatile DWORD expected_pid;
    volatile LONG bad;
} StressCtx;

static DWORD WINAPI stress_reader_thread(LPVOID param)
{
    StressCtx *ctx = (StressCtx *)param;
    for (int i = 0; !ctx->stop && i < 20000; i++) {
        HANDLE th = ctx->shared_thr;
        if (th) {
            DWORD ec = 0;
            if (GetExitCodeThread(th, &ec)) {
                if (ec != STILL_ACTIVE && ec != 0x24681357u) InterlockedIncrement(&ctx->bad);
            }
            DWORD tid = GetThreadId(th);
            DWORD exp_t = ctx->expected_tid;
            if (tid != 0 && exp_t != 0 && tid != exp_t) InterlockedIncrement(&ctx->bad);
        }
        HANDLE ph = ctx->shared_proc;
        if (ph) {
            DWORD pid = GetProcessId(ph);
            if (pid != 0 && pid != ctx->expected_pid) InterlockedIncrement(&ctx->bad);
        }
    }
    return 0;
}

static DWORD WINAPI quick_exit_worker(LPVOID param)
{
    (void)param;
    return 0x24681357u;
}

static void test_rmw09_handle_queries(void)
{
    DWORD self_pid = GetCurrentProcessId();
    DWORD self_tid = GetCurrentThreadId();
    CHECK(self_pid != 0 && self_tid != 0, "self pid=%lu tid=%lu", (unsigned long)self_pid, (unsigned long)self_tid);

    /* Pseudo-handles */
    CHECK(GetProcessId(GetCurrentProcess()) == self_pid, "GetProcessId(-1) mismatch");
    CHECK(GetThreadId(GetCurrentThread()) == self_tid, "GetThreadId(-2) mismatch");
    DWORD ec = 0;
    CHECK(GetExitCodeThread(GetCurrentThread(), &ec) && ec == STILL_ACTIVE,
          "GetExitCodeThread(-2) ec=%lu", (unsigned long)ec);

    /* Real process handle: full query vs denied vs limited query */
    HANDLE hp_full = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, self_pid);
    CHECK(hp_full != NULL, "OpenProcess(QUERY_INFORMATION) gle=%lu", (unsigned long)GetLastError());
    if (hp_full) {
        CHECK(GetProcessId(hp_full) == self_pid, "GetProcessId(full) mismatch");
        CloseHandle(hp_full);
    }
    HANDLE hp_lim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, self_pid);
    CHECK(hp_lim != NULL, "OpenProcess(QUERY_LIMITED) gle=%lu", (unsigned long)GetLastError());
    if (hp_lim) {
        CHECK(GetProcessId(hp_lim) == self_pid, "GetProcessId(limited) mismatch");
        CloseHandle(hp_lim);
    }
    HANDLE hp_noq = OpenProcess(SYNCHRONIZE, FALSE, self_pid);
    CHECK(hp_noq != NULL, "OpenProcess(SYNCHRONIZE) gle=%lu", (unsigned long)GetLastError());
    if (hp_noq) {
        SetLastError(0);
        CHECK(GetProcessId(hp_noq) == 0 && GetLastError() == ERROR_ACCESS_DENIED,
              "GetProcessId(no-query) expected ACCESS_DENIED, gle=%lu", (unsigned long)GetLastError());
        CloseHandle(hp_noq);
    }
    SetLastError(0);
    CHECK(GetProcessId((HANDLE)(uintptr_t)0xDEAD0) == 0 && GetLastError() == ERROR_INVALID_HANDLE,
          "GetProcessId(0xDEAD0) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(GetProcessId(NULL) == 0 && GetLastError() == ERROR_INVALID_HANDLE,
          "GetProcessId(NULL) gle=%lu", (unsigned long)GetLastError());

    /* Real thread handle: running -> exited + rights checks */
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEvent failed");
    DWORD wtid = 0;
    HANDLE ht = CreateThread(NULL, 0, worker_wait_and_exit, ev, 0, &wtid);
    CHECK(ht != NULL && wtid != 0, "CreateThread failed");

    CHECK(GetThreadId(ht) == wtid, "GetThreadId(running) got=%lu want=%lu",
          (unsigned long)GetThreadId(ht), (unsigned long)wtid);
    ec = 0;
    CHECK(GetExitCodeThread(ht, &ec) && ec == STILL_ACTIVE,
          "GetExitCodeThread(running) ec=%lu", (unsigned long)ec);

    HANDLE ht_lim = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, wtid);
    CHECK(ht_lim != NULL, "OpenThread(LIMITED) gle=%lu", (unsigned long)GetLastError());
    if (ht_lim) {
        CHECK(GetThreadId(ht_lim) == wtid, "GetThreadId(limited) mismatch");
        ec = 0;
        CHECK(GetExitCodeThread(ht_lim, &ec) && ec == STILL_ACTIVE, "GetExitCodeThread(limited) failed");
        CloseHandle(ht_lim);
    }

    HANDLE ht_noq = OpenThread(SYNCHRONIZE, FALSE, wtid);
    CHECK(ht_noq != NULL, "OpenThread(SYNCHRONIZE) gle=%lu", (unsigned long)GetLastError());
    if (ht_noq) {
        SetLastError(0);
        CHECK(GetThreadId(ht_noq) == 0 && GetLastError() == ERROR_ACCESS_DENIED,
              "GetThreadId(no-query) gle=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!GetExitCodeThread(ht_noq, &ec) && GetLastError() == ERROR_ACCESS_DENIED,
              "GetExitCodeThread(no-query) gle=%lu", (unsigned long)GetLastError());
        /* Rights check MUST precede NULL output pointer AV */
        SetLastError(0);
        CHECK(!GetExitCodeThread(ht_noq, NULL) && GetLastError() == ERROR_ACCESS_DENIED,
              "GetExitCodeThread(no-query, NULL) must fail ACCESS_DENIED without AV, gle=%lu", (unsigned long)GetLastError());
        CloseHandle(ht_noq);
    }

    /* Invalid handle check MUST precede NULL output pointer AV */
    SetLastError(0);
    CHECK(!GetExitCodeThread(INVALID_HANDLE_VALUE, NULL) && GetLastError() == ERROR_INVALID_HANDLE,
          "GetExitCodeThread(INVALID, NULL) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(GetThreadId(INVALID_HANDLE_VALUE) == 0 && GetLastError() == ERROR_INVALID_HANDLE,
          "GetThreadId(INVALID) gle=%lu", (unsigned long)GetLastError());

    /* Valid handle + NULL / PAGE_READONLY output MUST raise ACCESS_VIOLATION */
    PVOID veh = AddVectoredExceptionHandler(1, veh_handler);
    call_get_exit_code_expect_av(GetCurrentThread(), NULL);
    CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "GetExitCodeThread(-2, NULL) did not raise AV");
    call_get_exit_code_expect_av(ht, NULL);
    CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "GetExitCodeThread(ht, NULL) did not raise AV");

    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc RO failed");
    if (ro) {
        call_get_exit_code_expect_av(ht, (DWORD *)ro);
        CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "GetExitCodeThread(ht, RO) did not raise AV");
        VirtualFree(ro, 0, MEM_RELEASE);
    }
    if (veh) RemoveVectoredExceptionHandler(veh);

    /* Signal worker to exit and verify exited code on zero-RMW fast path */
    SetEvent(ev);
    CHECK(WaitForSingleObject(ht, 5000) == WAIT_OBJECT_0, "worker join failed");
    ec = 0;
    CHECK(GetExitCodeThread(ht, &ec) && ec == 0x13572468u,
          "GetExitCodeThread(exited) ec=0x%lx", (unsigned long)ec);
    CHECK(GetThreadId(ht) == wtid, "GetThreadId(exited) mismatch");
    CloseHandle(ht);
    CloseHandle(ev);

    /* Concurrent create/exit/close + multi-reader stress (seqlock & ABA safety) */
    StressCtx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.expected_pid = self_pid;
    HANDLE readers[3];
    for (int i = 0; i < 3; i++)
        readers[i] = CreateThread(NULL, 0, stress_reader_thread, &ctx, 0, NULL);

    for (int round = 0; round < 60; round++) {
        DWORD ttid = 0;
        HANDLE t = CreateThread(NULL, 0, quick_exit_worker, NULL, 0, &ttid);
        HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, self_pid);
        ctx.expected_tid = 0;
        ctx.shared_thr = t;
        ctx.expected_tid = ttid;
        ctx.shared_proc = p;
        if (t) WaitForSingleObject(t, 5000);
        ctx.shared_thr = NULL;
        ctx.shared_proc = NULL;
        if (t) CloseHandle(t);
        if (p) CloseHandle(p);
    }
    ctx.stop = 1;
    WaitForMultipleObjects(3, readers, TRUE, 10000);
    for (int i = 0; i < 3; i++) CloseHandle(readers[i]);
    CHECK(ctx.bad == 0, "stress_reader saw %ld inconsistent values", (long)ctx.bad);
}

/* ---- 2. H46-APC-07: msvcrt _lock/_unlock under contention + suspend/resume ---- */
typedef void (__cdecl *fn_lock_t)(int);
typedef struct {
    fn_lock_t p_lock;
    fn_lock_t p_unlock;
    volatile LONG stop;
    volatile LONG iters;
} CrtLockCtx;

static DWORD WINAPI crt_lock_worker(LPVOID param)
{
    CrtLockCtx *c = (CrtLockCtx *)param;
    while (!c->stop) {
        c->p_lock(12);
        InterlockedIncrement(&c->iters);
        Sleep(0);
        c->p_unlock(12);
    }
    return 0;
}

static void test_apc07_msvcrt_lock_suspend(void)
{
    HMODULE msvcrt = LoadLibraryA("msvcrt.dll");
    CHECK(msvcrt != NULL, "LoadLibraryA(msvcrt.dll) failed");
    if (!msvcrt) return;
    fn_lock_t p_lock = (fn_lock_t)GetProcAddress(msvcrt, "_lock");
    fn_lock_t p_unlock = (fn_lock_t)GetProcAddress(msvcrt, "_unlock");
    CHECK(p_lock && p_unlock, "msvcrt _lock/_unlock missing");
    if (!p_lock || !p_unlock) return;

    CrtLockCtx ctx = { p_lock, p_unlock, 0, 0 };
    HANDLE w[3];
    for (int i = 0; i < 3; i++)
        w[i] = CreateThread(NULL, 0, crt_lock_worker, &ctx, 0, NULL);

    /* Repeatedly suspend/resume contended _lock waiters to exercise tt_blocked_futex restore fence */
    for (int round = 0; round < 30; round++) {
        HANDLE victim = w[round % 3];
        if (SuspendThread(victim) != (DWORD)-1) {
            Sleep(1);
            ResumeThread(victim);
        }
    }
    ctx.stop = 1;
    CHECK(WaitForMultipleObjects(3, w, TRUE, 10000) == WAIT_OBJECT_0,
          "crt_lock_worker hung after suspend/resume");
    for (int i = 0; i < 3; i++) CloseHandle(w[i]);
    CHECK(ctx.iters > 0, "crt_lock_worker made no progress");
}

/* ---- 3. H46-NLS-07: CRT locale fast paths (msvcrt + ucrtbase) ---- */
typedef char *(__cdecl *fn_setlocale_t)(int, const char *);
typedef wchar_t *(__cdecl *fn_wsetlocale_t)(int, const wchar_t *);
typedef void *(__cdecl *fn_create_locale_t)(int, const char *);
typedef void *(__cdecl *fn_wcreate_locale_t)(int, const wchar_t *);
typedef void (__cdecl *fn_free_locale_t)(void *);
typedef int (__cdecl *fn_tolower_l_t)(int, void *);
typedef int (__cdecl *fn_strcoll_l_t)(const char *, const char *, void *);
typedef int (__cdecl *fn_stricoll_l_t)(const char *, const char *, void *);
typedef size_t (__cdecl *fn_strxfrm_l_t)(char *, const char *, size_t, void *);
typedef wchar_t (__cdecl *fn_towcase_l_t)(wchar_t, void *);
typedef int (__cdecl *fn_ismbb_l_t)(unsigned int, void *);

static void test_nls07_dll(const char *dll_name, const char *non_c_name)
{
    HMODULE mod = LoadLibraryA(dll_name);
    CHECK(mod != NULL, "LoadLibraryA(%s) failed", dll_name);
    if (!mod) return;

    fn_setlocale_t p_setlocale = (fn_setlocale_t)GetProcAddress(mod, "setlocale");
    fn_wsetlocale_t p_wsetlocale = (fn_wsetlocale_t)GetProcAddress(mod, "_wsetlocale");
    fn_create_locale_t p_create = (fn_create_locale_t)GetProcAddress(mod, "_create_locale");
    fn_wcreate_locale_t p_wcreate = (fn_wcreate_locale_t)GetProcAddress(mod, "_wcreate_locale");
    fn_free_locale_t p_free = (fn_free_locale_t)GetProcAddress(mod, "_free_locale");
    fn_tolower_l_t p_tol = (fn_tolower_l_t)GetProcAddress(mod, "_tolower_l");
    fn_tolower_l_t p_tou = (fn_tolower_l_t)GetProcAddress(mod, "_toupper_l");
    fn_strcoll_l_t p_strcoll_l = (fn_strcoll_l_t)GetProcAddress(mod, "_strcoll_l");
    fn_stricoll_l_t p_stricoll_l = (fn_stricoll_l_t)GetProcAddress(mod, "_stricoll_l");
    fn_strxfrm_l_t p_strxfrm_l = (fn_strxfrm_l_t)GetProcAddress(mod, "_strxfrm_l");
    fn_towcase_l_t p_towupper_l = (fn_towcase_l_t)GetProcAddress(mod, "_towupper_l");
    fn_towcase_l_t p_towlower_l = (fn_towcase_l_t)GetProcAddress(mod, "_towlower_l");
    fn_ismbb_l_t p_ismbbalnum_l = (fn_ismbb_l_t)GetProcAddress(mod, "_ismbbalnum_l");

    CHECK(p_setlocale && p_wsetlocale && p_create && p_wcreate && p_free, "%s missing locale exports", dll_name);
    if (!p_setlocale || !p_wsetlocale || !p_create || !p_wcreate || !p_free) return;

    /* C fast paths & repeated no-op setlocale / _wsetlocale */
    char *r = p_setlocale(LC_ALL, "C");
    CHECK(r && strcmp(r, "C") == 0, "%s setlocale(LC_ALL, C) -> %s", dll_name, r ? r : "(null)");
    wchar_t *wr = p_wsetlocale(LC_ALL, L"C");
    CHECK(wr && wcscmp(wr, L"C") == 0, "%s _wsetlocale(LC_ALL, C) failed", dll_name);

    /* Mixed categories: set non-C on LC_CTYPE, verify no-op LC_NUMERIC="C" and no-op same-string */
    char *r_en = p_setlocale(LC_CTYPE, non_c_name);
    CHECK(r_en != NULL, "%s setlocale(LC_CTYPE, %s) failed", dll_name, non_c_name);
    if (r_en) {
        char saved_ct[128];
        strncpy(saved_ct, r_en, sizeof(saved_ct) - 1);
        saved_ct[sizeof(saved_ct) - 1] = 0;

        char *r_num = p_setlocale(LC_NUMERIC, "C");
        CHECK(r_num && strcmp(r_num, "C") == 0, "%s mixed LC_NUMERIC=C failed", dll_name);
        char *r_noop = p_setlocale(LC_CTYPE, saved_ct);
        CHECK(r_noop && strcmp(r_noop, saved_ct) == 0, "%s no-op LC_CTYPE failed", dll_name);
        char *r_all_cur = p_setlocale(LC_ALL, NULL);
        CHECK(r_all_cur != NULL, "%s query LC_ALL failed", dll_name);
        if (r_all_cur) {
            char saved_all[512];
            strncpy(saved_all, r_all_cur, sizeof(saved_all) - 1);
            saved_all[sizeof(saved_all) - 1] = 0;
            char *r_all_noop = p_setlocale(LC_ALL, saved_all);
            CHECK(r_all_noop && strcmp(r_all_noop, saved_all) == 0, "%s no-op LC_ALL failed", dll_name);
        }
    }
    CHECK(p_setlocale(LC_ALL, "C") && strcmp(p_setlocale(LC_ALL, NULL), "C") == 0, "%s restore C failed", dll_name);

    /* _create_locale / _wcreate_locale C & non-C */
    void *loc_c = p_create(LC_ALL, "C");
    void *loc_wc = p_wcreate(LC_ALL, L"C");
    void *loc_en = p_create(LC_ALL, non_c_name);
    CHECK(loc_c && loc_wc && loc_en, "%s _create_locale/_wcreate_locale failed", dll_name);

    if (loc_c && p_tol && p_tou) {
        CHECK(p_tol('A', loc_c) == 'a' && p_tou('z', loc_c) == 'Z', "%s _tolower_l/_toupper_l C", dll_name);
    }
    if (loc_en && p_tol && p_tou) {
        CHECK(p_tol('Q', loc_en) == 'q' && p_tou('m', loc_en) == 'M', "%s _tolower_l/_toupper_l en", dll_name);
    }
    if (loc_c && loc_en && p_towupper_l && p_towlower_l) {
        CHECK(p_towupper_l(0x00E9, loc_c) == 0x00E9, "%s towupper_l C must not map non-ASCII", dll_name);
        CHECK(p_towupper_l(0x00E9, loc_en) == 0x00C9, "%s towupper_l en 0x00E9 -> 0x%x", dll_name, (unsigned)p_towupper_l(0x00E9, loc_en));
        CHECK(p_towlower_l(0x00C9, loc_en) == 0x00E9, "%s towlower_l en 0x00C9 -> 0x%x", dll_name, (unsigned)p_towlower_l(0x00C9, loc_en));
    }
    if (loc_en && p_strcoll_l && p_stricoll_l && p_strxfrm_l) {
        /* ASCII fast path in widened */
        CHECK(p_strcoll_l("apple", "banana", loc_en) < 0, "%s strcoll_l ASCII <", dll_name);
        CHECK(p_strcoll_l("same", "same", loc_en) == 0, "%s strcoll_l ASCII ==", dll_name);
        CHECK(p_stricoll_l("Hello_World", "hello_world", loc_en) == 0, "%s stricoll_l ASCII ==", dll_name);

        /* Long (>256B) pure-ASCII string hitting heap path in widened + xfrm */
        char big1[400], big2[400];
        memset(big1, 'a', 350); big1[350] = 'b'; big1[351] = 0;
        memset(big2, 'a', 350); big2[350] = 'c'; big2[351] = 0;
        CHECK(p_strcoll_l(big1, big2, loc_en) < 0, "%s strcoll_l >256B ASCII <", dll_name);

        char x1[64], x2[64];
        size_t n1 = p_strxfrm_l(x1, "alpha", sizeof(x1), loc_en);
        size_t n2 = p_strxfrm_l(x2, "beta", sizeof(x2), loc_en);
        CHECK(n1 > 0 && n1 < sizeof(x1) && n2 > 0 && n2 < sizeof(x2) && strcmp(x1, x2) < 0,
              "%s strxfrm_l ASCII ordering failed n1=%lu n2=%lu", dll_name, (unsigned long)n1, (unsigned long)n2);

        /* Non-ASCII CP1252 / UTF-8 fallback in widened (e.g. 0xE9 = e-acute in 1252, UTF-8 C3 A9 in UCRT) */
        const char *na = (strcmp(dll_name, "ucrtbase.dll") == 0) ? "\xC3\xA9" : "\xE9";
        int rc = p_strcoll_l(na, "f", loc_en);
        CHECK(rc < 0, "%s strcoll_l non-ASCII e-acute < f got=%d", dll_name, rc);

        /* EBCDIC CP1047 (in 850..1361) must NOT hit ASCII fast path:
         * 0x61 is '/' in EBCDIC ('a' in ASCII), 0x5A is '!' in EBCDIC ('Z' in ASCII).
         * Under en-US collation: '!' < '/' (> 0), whereas ASCII 'a' < 'Z' (< 0). */
        void *loc_ebcdic = p_create(LC_ALL, "English_United States.1047");
        CHECK(loc_ebcdic != NULL, "%s _create_locale(.1047) failed", dll_name);
        if (loc_ebcdic) {
            int ecmp = p_strcoll_l("\x61", "\x5A", loc_ebcdic);
            CHECK(ecmp > 0, "%s EBCDIC 1047 strcoll_l(0x61 '/', 0x5A '!') expected >0 got=%d", dll_name, ecmp);
            char ex1[64], ex2[64];
            size_t en1 = p_strxfrm_l(ex1, "\x61", sizeof(ex1), loc_ebcdic);
            size_t en2 = p_strxfrm_l(ex2, "\x5A", sizeof(ex2), loc_ebcdic);
            CHECK(en1 > 0 && en1 < sizeof(ex1) && en2 > 0 && en2 < sizeof(ex2) && strcmp(ex1, ex2) > 0,
                  "%s EBCDIC 1047 strxfrm_l ordering failed en1=%lu en2=%lu", dll_name, (unsigned long)en1, (unsigned long)en2);
            p_free(loc_ebcdic);
        }
    }
    if (loc_c && p_ismbbalnum_l) {
        CHECK(p_ismbbalnum_l('A', loc_c) != 0 && p_ismbbalnum_l('!', loc_c) == 0, "%s _ismbbalnum_l", dll_name);
    }

    if (loc_c) p_free(loc_c);
    if (loc_wc) p_free(loc_wc);
    if (loc_en) p_free(loc_en);
}

/* ---- 4. H46-APC-01: Winsock completion APC delivery-time tt_code_callable guard ---- */
static void test_apc01_ws2_nonexec_cb(void)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        CHECK(0, "WSAStartup failed");
        return;
    }
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "listen socket failed");
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(ls, (struct sockaddr *)&addr, sizeof addr) == 0, "bind failed");
    int alen = (int)sizeof addr;
    CHECK(getsockname(ls, (struct sockaddr *)&addr, &alen) == 0, "getsockname failed");
    CHECK(listen(ls, 2) == 0, "listen failed");

    for (int mode = 0; mode < 2; mode++) {
        SOCKET c = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
        CHECK(c != INVALID_SOCKET, "WSASocketA failed");
        CHECK(connect(c, (struct sockaddr *)&addr, sizeof addr) == 0, "connect failed");
        SOCKET s = accept(ls, NULL, NULL);
        CHECK(s != INVALID_SOCKET, "accept failed");

        /* Allocate a tiny valid stub (ret / ret 16 on i386), queue WSARecv with it,
         * then make it PAGE_READWRITE (mode 0) or VirtualFree it (mode 1) BEFORE alertable wait. */
        unsigned char *stub = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        CHECK(stub != NULL, "VirtualAlloc RWX failed");
#ifdef _WIN64
        stub[0] = 0xC3; /* ret */
#else
        stub[0] = 0xC2; stub[1] = 0x10; stub[2] = 0x00; /* ret 16 (stdcall 4 args) */
#endif
        FlushInstructionCache(GetCurrentProcess(), stub, 16);

        char rbuf[16];
        WSABUF wb = { sizeof(rbuf), rbuf };
        DWORD flags = 0, recvd = 0;
        WSAOVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        int rc = WSARecv(c, &wb, 1, &recvd, &flags, &ov, (LPWSAOVERLAPPED_COMPLETION_ROUTINE)(void *)stub);
        int err = rc == 0 ? 0 : WSAGetLastError();
        CHECK(rc == 0 || err == WSA_IO_PENDING, "WSARecv mode=%d rc=%d err=%d", mode, rc, err);

        const char msg[4] = "hey";
        CHECK(send(s, msg, 4, 0) == 4, "send failed");

        /* Give completion time to queue APC before rendering stub non-executable/unmapped */
        Sleep(15);
        if (mode == 0) {
            DWORD oldp = 0;
            CHECK(VirtualProtect(stub, 4096, PAGE_READWRITE, &oldp), "VirtualProtect RW failed");
        } else {
            CHECK(VirtualFree(stub, 0, MEM_RELEASE), "VirtualFree failed");
            stub = NULL;
        }

        /* Alertable wait delivers the APC; tt_code_callable must skip cleanly without faulting host .text */
        SleepEx(30, TRUE);
        if (stub) VirtualFree(stub, 0, MEM_RELEASE);
        closesocket(s);
        closesocket(c);
    }

    closesocket(ls);
    WSACleanup();
}

int main(void)
{
    test_rmw09_handle_queries();
    test_apc07_msvcrt_lock_suspend();
    test_nls07_dll("msvcrt.dll", "English_United States.1252");
    test_nls07_dll("ucrtbase.dll", "en-US.utf8");
    test_apc01_ws2_nonexec_cb();

    if (failures) {
        fprintf(stderr, "TEST_H46_P1_APC01_05_07_1440 FAILED (%d)\n", failures);
        return 1;
    }
    printf("TEST_H46_P1_APC01_05_07_1440 OK\n");
    return 0;
}
