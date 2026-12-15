/*
 * oracle_pass17.h: Oracle Pass 17 — Deep Sync/FS/Pipe/Registry/Security Probes
 *   p17.sync.*  APC delivery, InitOnce, Barriers, Legacy Threadpool, CancelSynchronousIo, Job IOCP
 *   p17.fs.*    NTFS ADS, DOS reserved names/dots/spaces, wildcards, POSIX delete, ReadDirectoryChangesW, sparse/reparse
 *   p17.pipe.*  Message-mode pipes, zero-byte messages, Transact/CallNamedPipe, overlapped connect, impersonation
 *   p17.reg.*   Registry symlinks, RegCopyTreeW, RegLoadAppKeyW, NtQueryValueKey/NtQueryKey buffer-size splits
 *   p17.sec.*   Restricted tokens, Authz, CNG RSA/PBKDF2/HKDF/AES, ephemeral NCrypt, Cert chains/PKCS7/Catalogs, NTLM SSPI
 *
 * Included by errcode_oracle.c right before main(). Entry point:
 *   probe_pass17_all()
 */

#define P17_N(a) (sizeof(a) / sizeof((a)[0]))
#define P17_FN(dll, ret, name, args) ret (WINAPI *name##_) args = (ret (WINAPI *) args)gpa(dll, #name)
#define P17_NT(ret, name, args) ret (NTAPI *name##_) args = (ret (NTAPI *) args)gpa("ntdll.dll", #name)

static void p17_skip(const char *id, const char *reason)
{
    printf("%s\tSKIP\t-\t-\t%s\n", id, reason ? reason : "");
    fflush(stdout);
}

static void p17_rm_tree(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH + 32];
    WIN32_FIND_DATAW fd;
    HANDLE hf;
    swprintf(pat, P17_N(pat), L"%ls\\*", dir);
    hf = FindFirstFileW(pat, &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            WCHAR sub[MAX_PATH + 64];
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
                continue;
            swprintf(sub, P17_N(sub), L"%ls\\%ls", dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
                    RemoveDirectoryW(sub);
                else
                    p17_rm_tree(sub);
            } else {
                SetFileAttributesW(sub, FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(sub);
            }
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    SetFileAttributesW(dir, FILE_ATTRIBUTE_NORMAL);
    RemoveDirectoryW(dir);
}

static BOOL p17_write_all(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD nw = 0;
    BOOL ok;
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    ok = (len == 0) ? TRUE : (WriteFile(h, data, len, &nw, NULL) && nw == len);
    CloseHandle(h);
    return ok;
}

static int p17_read_all(const WCHAR *path, void *buf, DWORD cap, DWORD *out_n)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD nr = 0;
    BOOL ok;
    if (out_n) *out_n = 0;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = ReadFile(h, buf, cap, &nr, NULL);
    CloseHandle(h);
    if (out_n) *out_n = nr;
    return ok ? 1 : 0;
}

/* ================================================================== 1. p17.sync */

typedef struct {
    volatile LONG count;
    volatile LONG seq;
    HANDLE ev_done;
} P17_APC_STATE;

typedef struct {
    P17_APC_STATE *st;
    LONG tag;
} P17_APC_ITEM;

static VOID CALLBACK p17_apc_record_cb(ULONG_PTR param)
{
    P17_APC_ITEM *it = (P17_APC_ITEM *)(uintptr_t)param;
    if (it && it->st) {
        it->st->seq = it->st->seq * 10 + it->tag;
        InterlockedIncrement(&it->st->count);
        if (it->st->ev_done) SetEvent(it->st->ev_done);
    }
}

typedef struct {
    HANDLE ev_ready;
    HANDLE ev_go;
    P17_APC_STATE *st;
    LONG   pre_cnt;
    DWORD  wait_ret;
    int    mode; /* 0=SleepEx alertable, 1=WFSOEx alertable, 2=non-alertable WFSO, 3=suspended instant */
} P17_APC_THR;

static DWORD WINAPI p17_apc_worker(LPVOID arg)
{
    P17_APC_THR *t = (P17_APC_THR *)arg;
    if (t->st) t->pre_cnt = t->st->count;
    if (t->ev_ready) SetEvent(t->ev_ready);
    if (t->mode == 0) {
        if (t->ev_go) WaitForSingleObject(t->ev_go, 1500);
        t->wait_ret = SleepEx(1500, TRUE);
    } else if (t->mode == 1) {
        t->wait_ret = WaitForSingleObjectEx(t->ev_go, 1500, TRUE);
    } else if (t->mode == 2) {
        t->wait_ret = WaitForSingleObject(t->ev_go, 1500);
    } else {
        t->wait_ret = SleepEx(0, TRUE);
    }
    return 0;
}

static DWORD WINAPI p17_nop_worker(LPVOID arg)
{
    (void)arg;
    return 0;
}

typedef struct {
    volatile LONG calls;
    int succeed_on;
} P17_IO_CTX;

static BOOL CALLBACK p17_initonce_fn(PINIT_ONCE io, PVOID param, PVOID *ctx)
{
    P17_IO_CTX *c = (P17_IO_CTX *)param;
    LONG n;
    (void)io;
    n = InterlockedIncrement(&c->calls);
    if (n < c->succeed_on) {
        SetLastError(ERROR_BAD_ENVIRONMENT);
        return FALSE;
    }
    if (ctx) *ctx = (PVOID)(uintptr_t)0x1710u;
    return TRUE;
}

typedef struct {
    DWORD Reserved1;
    DWORD Reserved2;
    ULONG_PTR Reserved3[2];
    DWORD Reserved4;
    DWORD Reserved5;
} P17_SYNCHRONIZATION_BARRIER;

typedef BOOL (WINAPI *fn_p17_InitBarrier)(P17_SYNCHRONIZATION_BARRIER *, LONG, LONG);
typedef BOOL (WINAPI *fn_p17_EnterBarrier)(P17_SYNCHRONIZATION_BARRIER *, DWORD);
typedef BOOL (WINAPI *fn_p17_DelBarrier)(P17_SYNCHRONIZATION_BARRIER *);

typedef struct {
    P17_SYNCHRONIZATION_BARRIER *bar;
    fn_p17_EnterBarrier enter_fn;
    volatile LONG true_p1;
    volatile LONG true_p2;
    volatile LONG false_p1;
    volatile LONG false_p2;
} P17_BAR_CTX;

static DWORD WINAPI p17_barrier_worker(LPVOID arg)
{
    P17_BAR_CTX *c = (P17_BAR_CTX *)arg;
    if (c->enter_fn(c->bar, 0)) InterlockedIncrement(&c->true_p1);
    else InterlockedIncrement(&c->false_p1);
    if (c->enter_fn(c->bar, 0)) InterlockedIncrement(&c->true_p2);
    else InterlockedIncrement(&c->false_p2);
    return 0;
}

typedef struct {
    HANDLE ev_fired;
    volatile LONG count;
    volatile LONG last_timeout;
} P17_WT_CTX;

static VOID CALLBACK p17_wt_cb(PVOID param, BOOLEAN timed_out)
{
    P17_WT_CTX *c = (P17_WT_CTX *)param;
    InterlockedIncrement(&c->count);
    InterlockedExchange(&c->last_timeout, timed_out ? 1 : 0);
    if (c->ev_fired) SetEvent(c->ev_fired);
}

typedef struct {
    HANDLE hPipe;
    HANDLE ev_ready;
    BOOL   read_ok;
    DWORD  read_gle;
} P17_CANCEL_CTX;

static DWORD WINAPI p17_cancel_reader(LPVOID arg)
{
    P17_CANCEL_CTX *c = (P17_CANCEL_CTX *)arg;
    char buf[16];
    DWORD nr = 0;
    SetEvent(c->ev_ready);
    SetLastError(GLE_SENTINEL);
    c->read_ok = ReadFile(c->hPipe, buf, sizeof(buf), &nr, NULL);
    c->read_gle = GetLastError();
    return 0;
}

static DWORD WINAPI p17_idle_waiter(LPVOID arg)
{
    HANDLE *evs = (HANDLE *)arg;
    SetEvent(evs[0]);
    WaitForSingleObject(evs[1], 1500);
    return 0;
}

typedef struct {
    PVOID CompletionKey;
    HANDLE CompletionPort;
} P17_JOBOBJECT_ASSOC_CP;

typedef struct {
    LARGE_INTEGER TotalUserTime;
    LARGE_INTEGER TotalKernelTime;
    LARGE_INTEGER ThisPeriodTotalUserTime;
    LARGE_INTEGER ThisPeriodTotalKernelTime;
    DWORD TotalPageFaultCount;
    DWORD TotalProcesses;
    DWORD ActiveProcesses;
    DWORD TotalTerminatedProcesses;
} P17_JOBOBJECT_BASIC_ACCT;

typedef struct {
    LARGE_INTEGER PerProcessUserTimeLimit;
    LARGE_INTEGER PerJobUserTimeLimit;
    DWORD LimitFlags;
    SIZE_T MinimumWorkingSetSize;
    SIZE_T MaximumWorkingSetSize;
    DWORD ActiveProcessLimit;
    ULONG_PTR Affinity;
    DWORD PriorityClass;
    DWORD SchedulingClass;
} P17_JOBOBJECT_BASIC_LIMIT;

static void p17_sync_apc(void)
{
    P17_NT(NTSTATUS, NtTestAlert, (void));
    P17_NT(NTSTATUS, NtAlertThread, (HANDLE));
    typedef BOOL (WINAPI *fn_QueueUserAPC2)(PAPCFUNC, HANDLE, ULONG_PTR, ULONG);
    fn_QueueUserAPC2 pQApc2 = (fn_QueueUserAPC2)gpa("kernel32.dll", "QueueUserAPC2");
    if (!pQApc2) pQApc2 = (fn_QueueUserAPC2)gpa("kernelbase.dll", "QueueUserAPC2");

    /* 1-2. QueueUserAPC 3-item FIFO order */
    {
        P17_APC_STATE st;
        P17_APC_ITEM it1, it2, it3;
        P17_APC_THR thr;
        HANDLE ht;
        DWORD q1 = 0, q2 = 0, q3 = 0;
        memset(&st, 0, sizeof(st));
        memset(&thr, 0, sizeof(thr));
        it1.st = &st; it1.tag = 1;
        it2.st = &st; it2.tag = 2;
        it3.st = &st; it3.tag = 3;
        thr.ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        thr.ev_go = CreateEventW(NULL, TRUE, FALSE, NULL);
        thr.mode = 0;
        ht = CreateThread(NULL, 0, p17_apc_worker, &thr, 0, NULL);
        if (ht) {
            WaitForSingleObject(thr.ev_ready, 1500);
            PROBE_BEGIN("p17.sync.apc.fifo3");
                q1 = QueueUserAPC(p17_apc_record_cb, ht, (ULONG_PTR)&it1);
                q2 = QueueUserAPC(p17_apc_record_cb, ht, (ULONG_PTR)&it2);
                q3 = QueueUserAPC(p17_apc_record_cb, ht, (ULONG_PTR)&it3);
                SetEvent(thr.ev_go);
                WaitForSingleObject(ht, 1500);
                _ret = (q1 && q2 && q3 && thr.wait_ret == WAIT_IO_COMPLETION) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "w=0x%lx", (unsigned long)thr.wait_ret);
                SetLastError(GLE_SENTINEL);
            PROBE_END();
            PROBE_BEGIN("p17.sync.apc.fifo3_order");
                _ret = (st.count == 3 && st.seq == 123) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "cnt=%ld seq=%ld", (long)st.count, (long)st.seq);
                SetLastError(GLE_SENTINEL);
            PROBE_END();
            CloseHandle(ht);
        }
        CloseHandle(thr.ev_ready);
        CloseHandle(thr.ev_go);
    }

    /* 3. QueueUserAPC on suspended thread delivered on ResumeThread (LdrInitializeThunk / alertable wait) */
    {
        P17_APC_STATE st;
        P17_APC_ITEM it;
        P17_APC_THR thr;
        HANDLE ht;
        memset(&st, 0, sizeof(st));
        memset(&thr, 0, sizeof(thr));
        it.st = &st; it.tag = 5;
        thr.st = &st;
        thr.mode = 3;
        ht = CreateThread(NULL, 0, p17_apc_worker, &thr, CREATE_SUSPENDED, NULL);
        PROBE_BEGIN("p17.sync.apc.suspended_resume");
            DWORD q = ht ? QueueUserAPC(p17_apc_record_cb, ht, (ULONG_PTR)&it) : 0;
            if (ht) {
                ResumeThread(ht);
                WaitForSingleObject(ht, 1500);
            }
            _ret = (q != 0 && st.count == 1 && st.seq == 5) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "q=%lu pre=%ld cnt=%ld",
                     (unsigned long)q, (long)thr.pre_cnt, (long)st.count);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
        if (ht) CloseHandle(ht);
    }

    /* 4-5. NtTestAlert empty and draining queued APC without blocking */
    if (NtTestAlert_) {
        PROBE_BEGIN("p17.sync.apc.nttestalert_empty");
            _ret = (uint32_t)NtTestAlert_();
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.sync.apc.nttestalert_drains");
            P17_APC_STATE st;
            P17_APC_ITEM it;
            memset(&st, 0, sizeof(st));
            it.st = &st; it.tag = 4;
            QueueUserAPC(p17_apc_record_cb, GetCurrentThread(), (ULONG_PTR)&it);
            _ret = (uint32_t)NtTestAlert_();
            snprintf(_extra, sizeof(_extra), "cnt=%ld seq=%ld", (long)st.count, (long)st.seq);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    } else {
        p17_skip("p17.sync.apc.nttestalert_empty", "no NtTestAlert");
        p17_skip("p17.sync.apc.nttestalert_drains", "no NtTestAlert");
    }

    /* 6-7. NtAlertThread waking alertable wait with 0 APCs */
    if (NtAlertThread_) {
        P17_APC_THR thr;
        HANDLE ht;
        NTSTATUS ast = -1;
        memset(&thr, 0, sizeof(thr));
        thr.ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        thr.ev_go = CreateEventW(NULL, TRUE, FALSE, NULL);
        thr.mode = 1;
        ht = CreateThread(NULL, 0, p17_apc_worker, &thr, 0, NULL);
        if (ht) {
            WaitForSingleObject(thr.ev_ready, 1500);
            Sleep(20);
            PROBE_BEGIN("p17.sync.apc.ntalertthread_return");
                ast = NtAlertThread_(ht);
                _ret = (uint32_t)ast;
                SetLastError(GLE_SENTINEL);
            PROBE_END();
            WaitForSingleObject(ht, 1500);
            SetEvent(thr.ev_go);
            WaitForSingleObject(ht, 500);
            PROBE_BEGIN("p17.sync.apc.ntalertthread");
                _ret = (thr.wait_ret == WAIT_IO_COMPLETION) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "w=0x%lx", (unsigned long)thr.wait_ret);
                SetLastError(GLE_SENTINEL);
            PROBE_END();
            CloseHandle(ht);
        }
        CloseHandle(thr.ev_ready);
        CloseHandle(thr.ev_go);
    } else {
        p17_skip("p17.sync.apc.ntalertthread_return", "no NtAlertThread");
        p17_skip("p17.sync.apc.ntalertthread", "no NtAlertThread");
    }

    /* 8-9. QueueUserAPC2 special user APC + bad flags */
    if (pQApc2) {
        P17_APC_STATE st;
        P17_APC_ITEM it;
        P17_APC_THR thr;
        HANDLE ht;
        memset(&st, 0, sizeof(st));
        memset(&thr, 0, sizeof(thr));
        it.st = &st; it.tag = 7;
        thr.ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        thr.ev_go = CreateEventW(NULL, TRUE, FALSE, NULL);
        thr.mode = 2; /* non-alertable WFSO */
        ht = CreateThread(NULL, 0, p17_apc_worker, &thr, 0, NULL);
        if (ht) {
            WaitForSingleObject(thr.ev_ready, 1500);
            PROBE_BEGIN("p17.sync.apc.queue2_special");
                BOOL ok = pQApc2(p17_apc_record_cb, ht, (ULONG_PTR)&it, 1u /* SPECIAL_USER_APC */);
                DWORD gle = ok ? GLE_SENTINEL : GetLastError();
                SetEvent(thr.ev_go);
                WaitForSingleObject(ht, 1500);
                _ret = (ok && st.count == 1 && st.seq == 7) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "ok=%d cnt=%ld", ok ? 1 : 0, (long)st.count);
                SetLastError(gle);
            PROBE_END();
            CloseHandle(ht);
        }
        CloseHandle(thr.ev_ready);
        CloseHandle(thr.ev_go);

        PROBE_BEGIN("p17.sync.apc.queue2_bad_flags");
            BOOL ok = pQApc2(p17_apc_record_cb, GetCurrentThread(), 0, 0x100u);
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();
    } else {
        p17_skip("p17.sync.apc.queue2_special", "no QueueUserAPC2");
        p17_skip("p17.sync.apc.queue2_bad_flags", "no QueueUserAPC2");
    }

    /* 10. QueueUserAPC on exited thread */
    {
        HANDLE ht = CreateThread(NULL, 0, p17_nop_worker, NULL, 0, NULL);
        if (ht) {
            WaitForSingleObject(ht, 1500);
            PROBE_BEGIN("p17.sync.apc.queue_exited_thread");
                DWORD r = QueueUserAPC(p17_apc_record_cb, ht, 0);
                _ret = r ? 1u : 0u;
                if (r) SetLastError(GLE_SENTINEL);
            PROBE_END();
            CloseHandle(ht);
        }
    }

    /* 11. QueueUserAPC on bogus handle */
    PROBE_BEGIN("p17.sync.apc.queue_bogus_handle");
        DWORD r = QueueUserAPC(p17_apc_record_cb, g_bogus_h, 0);
        _ret = r ? 1u : 0u;
        if (r) SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* 12. QueueUserAPC on wrong object type (event) */
    {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        PROBE_BEGIN("p17.sync.apc.queue_wrong_obj");
            DWORD r = QueueUserAPC(p17_apc_record_cb, ev, 0);
            _ret = r ? 1u : 0u;
            if (r) SetLastError(GLE_SENTINEL);
        PROBE_END();
        CloseHandle(ev);
    }

    /* 13. QueueUserAPC non-alertable SleepEx does not fire, alertable SleepEx drains */
    PROBE_BEGIN("p17.sync.apc.non_alertable_no_fire");
        P17_APC_STATE st;
        P17_APC_ITEM it;
        DWORD r1, r2;
        LONG c1;
        memset(&st, 0, sizeof(st));
        it.st = &st; it.tag = 6;
        QueueUserAPC(p17_apc_record_cb, GetCurrentThread(), (ULONG_PTR)&it);
        r1 = SleepEx(5, FALSE);
        c1 = st.count;
        r2 = SleepEx(0, TRUE);
        _ret = (r1 == 0 && c1 == 0 && r2 == WAIT_IO_COMPLETION && st.count == 1) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "r1=%lu c1=%ld r2=0x%lx c2=%ld",
                 (unsigned long)r1, (long)c1, (unsigned long)r2, (long)st.count);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* 14. NtAlertThread on bogus handle */
    if (NtAlertThread_) {
        PROBE_BEGIN("p17.sync.apc.ntalertthread_bogus");
            _ret = (uint32_t)NtAlertThread_(g_bogus_h);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    } else {
        p17_skip("p17.sync.apc.ntalertthread_bogus", "no NtAlertThread");
    }
}

static void p17_sync_initonce_barrier(void)
{
    P17_FN("kernel32.dll", BOOL, InitOnceExecuteOnce, (PINIT_ONCE, PINIT_ONCE_FN, PVOID, LPVOID *));
    P17_FN("kernel32.dll", BOOL, InitOnceBeginInitialize, (LPINIT_ONCE, DWORD, PBOOL, LPVOID *));
    P17_FN("kernel32.dll", BOOL, InitOnceComplete, (LPINIT_ONCE, DWORD, LPVOID));
    fn_p17_InitBarrier pInitBar = (fn_p17_InitBarrier)gpa("kernel32.dll", "InitializeSynchronizationBarrier");
    fn_p17_EnterBarrier pEnterBar = (fn_p17_EnterBarrier)gpa("kernel32.dll", "EnterSynchronizationBarrier");
    fn_p17_DelBarrier pDelBar = (fn_p17_DelBarrier)gpa("kernel32.dll", "DeleteSynchronizationBarrier");

    if (InitOnceExecuteOnce_ && InitOnceBeginInitialize_ && InitOnceComplete_) {
        /* 15. InitOnceExecuteOnce success */
        PROBE_BEGIN("p17.sync.initonce.exec_ok");
            INIT_ONCE io = INIT_ONCE_STATIC_INIT;
            P17_IO_CTX c = {0, 1};
            LPVOID ctx1 = NULL, ctx2 = NULL;
            BOOL r1 = InitOnceExecuteOnce_(&io, p17_initonce_fn, &c, &ctx1);
            BOOL r2 = InitOnceExecuteOnce_(&io, p17_initonce_fn, &c, &ctx2);
            _ret = (r1 && r2 && c.calls == 1 && ctx1 == (PVOID)(uintptr_t)0x1710u && ctx2 == ctx1) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "calls=%ld", (long)c.calls);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        /* 16. InitOnceExecuteOnce failure then retry succeeds */
        PROBE_BEGIN("p17.sync.initonce.exec_fail_retry");
            INIT_ONCE io = INIT_ONCE_STATIC_INIT;
            P17_IO_CTX c = {0, 2};
            LPVOID ctx = NULL;
            BOOL r1 = InitOnceExecuteOnce_(&io, p17_initonce_fn, &c, &ctx);
            DWORD gle1 = GetLastError();
            BOOL r2 = InitOnceExecuteOnce_(&io, p17_initonce_fn, &c, &ctx);
            _ret = (!r1 && gle1 == ERROR_BAD_ENVIRONMENT && r2 && c.calls == 2 && ctx == (PVOID)(uintptr_t)0x1710u) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "gle1=0x%lx calls=%ld", (unsigned long)gle1, (long)c.calls);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        /* 17-19. InitOnceBeginInitialize CHECK_ONLY uninit -> begin+complete -> CHECK_ONLY done */
        {
            INIT_ONCE io = INIT_ONCE_STATIC_INIT;
            BOOL pend = FALSE;
            LPVOID ctx = NULL;
            PROBE_BEGIN("p17.sync.initonce.begin_check_uninit");
                BOOL ok = InitOnceBeginInitialize_(&io, INIT_ONCE_CHECK_ONLY, &pend, &ctx);
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "pend=%d", pend ? 1 : 0);
                if (ok) SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.sync.initonce.begin_complete");
                BOOL b = InitOnceBeginInitialize_(&io, 0, &pend, &ctx);
                BOOL cm = b ? InitOnceComplete_(&io, 0, (PVOID)(uintptr_t)0x1720u) : FALSE;
                _ret = (b && pend && cm) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.sync.initonce.check_after_complete");
                BOOL ok = InitOnceBeginInitialize_(&io, INIT_ONCE_CHECK_ONLY, &pend, &ctx);
                _ret = (ok && !pend && ctx == (PVOID)(uintptr_t)0x1720u) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        }

        /* 20. InitOnceBeginInitialize -> INIT_ONCE_INIT_FAILED resets state */
        PROBE_BEGIN("p17.sync.initonce.begin_fail_reset");
            INIT_ONCE io = INIT_ONCE_STATIC_INIT;
            BOOL pend = FALSE;
            LPVOID ctx = NULL;
            BOOL b = InitOnceBeginInitialize_(&io, 0, &pend, &ctx);
            BOOL f = b ? InitOnceComplete_(&io, INIT_ONCE_INIT_FAILED, NULL) : FALSE;
            BOOL chk = InitOnceBeginInitialize_(&io, INIT_ONCE_CHECK_ONLY, &pend, &ctx);
            _ret = (b && f && !chk) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        /* 21. INIT_ONCE_ASYNC flow */
        PROBE_BEGIN("p17.sync.initonce.async_ok");
            INIT_ONCE io = INIT_ONCE_STATIC_INIT;
            BOOL p1 = FALSE, p2 = FALSE;
            LPVOID c1 = NULL, c2 = NULL;
            BOOL b1 = InitOnceBeginInitialize_(&io, INIT_ONCE_ASYNC, &p1, &c1);
            BOOL cm = b1 ? InitOnceComplete_(&io, INIT_ONCE_ASYNC, (PVOID)(uintptr_t)0x1730u) : FALSE;
            BOOL b2 = InitOnceBeginInitialize_(&io, INIT_ONCE_ASYNC, &p2, &c2);
            _ret = (b1 && p1 && cm && b2 && !p2 && c2 == (PVOID)(uintptr_t)0x1730u) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        /* 22. InitOnceComplete invalid flag combination */
        PROBE_BEGIN("p17.sync.initonce.complete_bad_flags");
            INIT_ONCE io = INIT_ONCE_STATIC_INIT;
            BOOL pend = FALSE;
            LPVOID ctx = NULL;
            InitOnceBeginInitialize_(&io, 0, &pend, &ctx);
            SetLastError(GLE_SENTINEL);
            BOOL ok = InitOnceComplete_(&io, INIT_ONCE_ASYNC | INIT_ONCE_INIT_FAILED, NULL);
            DWORD gle = ok ? GLE_SENTINEL : GetLastError();
            InitOnceComplete_(&io, INIT_ONCE_INIT_FAILED, NULL);
            _ret = ok ? 1u : 0u;
            SetLastError(gle);
        PROBE_END();
    } else {
        p17_skip("p17.sync.initonce.exec_ok", "no InitOnce");
        p17_skip("p17.sync.initonce.exec_fail_retry", "no InitOnce");
        p17_skip("p17.sync.initonce.begin_check_uninit", "no InitOnce");
        p17_skip("p17.sync.initonce.begin_complete", "no InitOnce");
        p17_skip("p17.sync.initonce.check_after_complete", "no InitOnce");
        p17_skip("p17.sync.initonce.begin_fail_reset", "no InitOnce");
        p17_skip("p17.sync.initonce.async_ok", "no InitOnce");
        p17_skip("p17.sync.initonce.complete_bad_flags", "no InitOnce");
    }

    /* 23-27. Synchronization Barrier */
    if (pInitBar && pEnterBar && pDelBar) {
        P17_SYNCHRONIZATION_BARRIER bar;
        memset(&bar, 0, sizeof(bar));
        PROBE_BEGIN("p17.sync.barrier.init_zero");
            BOOL ok = pInitBar(&bar, 0, -1);
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.sync.barrier.init_neg_spin");
            BOOL ok = pInitBar(&bar, 2, -2);
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        BOOL bar_ok = FALSE;
        PROBE_BEGIN("p17.sync.barrier.init_ok");
            bar_ok = pInitBar(&bar, 3, -1);
            _ret = bar_ok ? 1u : 0u;
            if (bar_ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (bar_ok) {
            P17_BAR_CTX bc;
            HANDLE th[2];
            memset(&bc, 0, sizeof(bc));
            bc.bar = &bar;
            bc.enter_fn = pEnterBar;
            th[0] = CreateThread(NULL, 0, p17_barrier_worker, &bc, 0, NULL);
            th[1] = CreateThread(NULL, 0, p17_barrier_worker, &bc, 0, NULL);
            PROBE_BEGIN("p17.sync.barrier.enter_3threads");
                if (th[0] && th[1]) {
                    if (pEnterBar(&bar, 0)) InterlockedIncrement(&bc.true_p1);
                    else InterlockedIncrement(&bc.false_p1);
                    if (pEnterBar(&bar, 0)) InterlockedIncrement(&bc.true_p2);
                    else InterlockedIncrement(&bc.false_p2);
                    WaitForMultipleObjects(2, th, TRUE, 1500);
                }
                _ret = (bc.true_p1 == 1 && bc.false_p1 == 2 && bc.true_p2 == 1 && bc.false_p2 == 2) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "p1=%ld/%ld p2=%ld/%ld",
                         (long)bc.true_p1, (long)bc.false_p1, (long)bc.true_p2, (long)bc.false_p2);
                SetLastError(GLE_SENTINEL);
            PROBE_END();
            if (th[0]) CloseHandle(th[0]);
            if (th[1]) CloseHandle(th[1]);

            PROBE_BEGIN("p17.sync.barrier.delete");
                BOOL ok = pDelBar(&bar);
                _ret = ok ? 1u : 0u;
                if (ok) SetLastError(GLE_SENTINEL);
            PROBE_END();
        } else {
            p17_skip("p17.sync.barrier.enter_3threads", "init failed");
            p17_skip("p17.sync.barrier.delete", "init failed");
        }
    } else {
        p17_skip("p17.sync.barrier.init_zero", "no Barrier");
        p17_skip("p17.sync.barrier.init_neg_spin", "no Barrier");
        p17_skip("p17.sync.barrier.init_ok", "no Barrier");
        p17_skip("p17.sync.barrier.enter_3threads", "no Barrier");
        p17_skip("p17.sync.barrier.delete", "no Barrier");
    }
}

static void p17_sync_tp_cancel_gorex(void)
{
    P17_FN("kernel32.dll", BOOL, CancelSynchronousIo, (HANDLE));
    P17_FN("kernel32.dll", BOOL, GetOverlappedResultEx, (HANDLE, LPOVERLAPPED, LPDWORD, DWORD, BOOL));
    P17_FN("kernel32.dll", BOOL, CancelIoEx, (HANDLE, LPOVERLAPPED));

    /* 28-31. RegisterWaitForSingleObject + UnregisterWaitEx */
    {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE hw = NULL;
        P17_WT_CTX wc;
        memset(&wc, 0, sizeof(wc));
        wc.ev_fired = CreateEventW(NULL, TRUE, FALSE, NULL);
        PROBE_BEGIN("p17.sync.rwait.signal_once");
            BOOL ok = RegisterWaitForSingleObject(&hw, ev, p17_wt_cb, &wc, 1500, WT_EXECUTEONLYONCE);
            DWORD wr = WAIT_FAILED;
            if (ok) {
                SetEvent(ev);
                wr = WaitForSingleObject(wc.ev_fired, 1500);
            }
            _ret = (ok && wr == WAIT_OBJECT_0 && wc.count == 1 && wc.last_timeout == 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "wr=%lu cnt=%ld to=%ld",
                     (unsigned long)wr, (long)wc.count, (long)wc.last_timeout);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.sync.rwait.unregister_sync");
            BOOL ok = hw ? UnregisterWaitEx(hw, INVALID_HANDLE_VALUE) : FALSE;
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        ResetEvent(ev);
        ResetEvent(wc.ev_fired);
        wc.count = 0;
        wc.last_timeout = -1;
        hw = NULL;
        PROBE_BEGIN("p17.sync.rwait.timeout_once");
            BOOL ok = RegisterWaitForSingleObject(&hw, ev, p17_wt_cb, &wc, 25, WT_EXECUTEONLYONCE);
            DWORD wr = ok ? WaitForSingleObject(wc.ev_fired, 1500) : WAIT_FAILED;
            if (hw) UnregisterWaitEx(hw, INVALID_HANDLE_VALUE);
            _ret = (ok && wr == WAIT_OBJECT_0 && wc.count == 1 && wc.last_timeout == 1) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "wr=%lu cnt=%ld to=%ld",
                     (unsigned long)wr, (long)wc.count, (long)wc.last_timeout);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.sync.rwait.unregister_null");
            BOOL ok = UnregisterWaitEx(NULL, INVALID_HANDLE_VALUE);
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        CloseHandle(wc.ev_fired);
        CloseHandle(ev);
    }

    /* 32-35. TimerQueue */
    {
        HANDLE hq = NULL, ht = NULL;
        P17_WT_CTX wc;
        memset(&wc, 0, sizeof(wc));
        wc.ev_fired = CreateEventW(NULL, TRUE, FALSE, NULL);
        PROBE_BEGIN("p17.sync.tqueue.create");
            hq = CreateTimerQueue();
            _ret = hq ? 1u : 0u;
            if (hq) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.sync.tqueue.oneshot");
            BOOL ok = hq ? CreateTimerQueueTimer(&ht, hq, p17_wt_cb, &wc, 20, 0, WT_EXECUTEONLYONCE) : FALSE;
            DWORD wr = ok ? WaitForSingleObject(wc.ev_fired, 1500) : WAIT_FAILED;
            _ret = (ok && wr == WAIT_OBJECT_0 && wc.count == 1 && wc.last_timeout == 1) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "wr=%lu cnt=%ld", (unsigned long)wr, (long)wc.count);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.sync.tqueue.delete_timer");
            BOOL ok = (hq && ht) ? DeleteTimerQueueTimer(hq, ht, INVALID_HANDLE_VALUE) : FALSE;
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.sync.tqueue.delete_queue");
            BOOL ok = hq ? DeleteTimerQueueEx(hq, INVALID_HANDLE_VALUE) : FALSE;
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        CloseHandle(wc.ev_fired);
    }

    /* 36-39. CancelSynchronousIo */
    if (CancelSynchronousIo_) {
        WCHAR pname[128];
        HANDLE hs, hc;
        swprintf(pname, P17_N(pname), L"\\\\.\\pipe\\tt_p17_csync_%lu", (unsigned long)GetCurrentProcessId());
        hs = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                              1, 256, 256, 0, NULL);
        hc = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (hs != INVALID_HANDLE_VALUE && hc != INVALID_HANDLE_VALUE) {
            P17_CANCEL_CTX cc;
            HANDLE ht;
            memset(&cc, 0, sizeof(cc));
            cc.hPipe = hc;
            cc.ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
            ht = CreateThread(NULL, 0, p17_cancel_reader, &cc, 0, NULL);
            if (ht) {
                WaitForSingleObject(cc.ev_ready, 1500);
                PROBE_BEGIN("p17.sync.cancel_sync.pipe_read");
                    BOOL ok = FALSE;
                    DWORD gle = 0;
                    int tries;
                    for (tries = 0; tries < 30; tries++) {
                        Sleep(10);
                        SetLastError(GLE_SENTINEL);
                        ok = CancelSynchronousIo_(ht);
                        gle = GetLastError();
                        if (ok || gle != ERROR_NOT_FOUND) break;
                    }
                    if (!ok) {
                        DWORD nw = 0;
                        WriteFile(hs, "x", 1, &nw, NULL);
                    }
                    WaitForSingleObject(ht, 1500);
                    _ret = ok ? 1u : 0u;
                    SetLastError(ok ? GLE_SENTINEL : gle);
                PROBE_END();

                PROBE_BEGIN("p17.sync.cancel_sync.pipe_read_gle");
                    _ret = (!cc.read_ok && cc.read_gle == ERROR_OPERATION_ABORTED) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "ok=%d gle=0x%lx", cc.read_ok ? 1 : 0, (unsigned long)cc.read_gle);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();
                CloseHandle(ht);
            }
            CloseHandle(cc.ev_ready);
        } else {
            p17_skip("p17.sync.cancel_sync.pipe_read", "pipe setup failed");
            p17_skip("p17.sync.cancel_sync.pipe_read_gle", "pipe setup failed");
        }
        if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
        if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);

        /* Idle thread waiting on event -> ERROR_NOT_FOUND */
        {
            HANDLE evs[2];
            HANDLE ht;
            evs[0] = CreateEventW(NULL, TRUE, FALSE, NULL);
            evs[1] = CreateEventW(NULL, TRUE, FALSE, NULL);
            ht = CreateThread(NULL, 0, p17_idle_waiter, evs, 0, NULL);
            if (ht) {
                WaitForSingleObject(evs[0], 1500);
                Sleep(15);
                PROBE_BEGIN("p17.sync.cancel_sync.idle_thread");
                    BOOL ok = CancelSynchronousIo_(ht);
                    _ret = ok ? 1u : 0u;
                    if (ok) SetLastError(GLE_SENTINEL);
                PROBE_END();
                SetEvent(evs[1]);
                WaitForSingleObject(ht, 1500);
                CloseHandle(ht);
            }
            CloseHandle(evs[0]);
            CloseHandle(evs[1]);
        }

        PROBE_BEGIN("p17.sync.cancel_sync.bogus_handle");
            BOOL ok = CancelSynchronousIo_(g_bogus_h);
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();
    } else {
        p17_skip("p17.sync.cancel_sync.pipe_read", "no CancelSynchronousIo");
        p17_skip("p17.sync.cancel_sync.pipe_read_gle", "no CancelSynchronousIo");
        p17_skip("p17.sync.cancel_sync.idle_thread", "no CancelSynchronousIo");
        p17_skip("p17.sync.cancel_sync.bogus_handle", "no CancelSynchronousIo");
    }

    /* 40-42. GetOverlappedResultEx (0ms incomplete, timeout, alertable APC) */
    if (GetOverlappedResultEx_) {
        WCHAR pname[128];
        HANDLE hs, hc;
        swprintf(pname, P17_N(pname), L"\\\\.\\pipe\\tt_p17_gorex_%lu", (unsigned long)GetCurrentProcessId());
        hs = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                              PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 256, 256, 0, NULL);
        hc = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (hs != INVALID_HANDLE_VALUE && hc != INVALID_HANDLE_VALUE) {
            OVERLAPPED ov;
            char rbuf[16];
            DWORD nr = 0;
            memset(&ov, 0, sizeof(ov));
            ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            ReadFile(hc, rbuf, sizeof(rbuf), NULL, &ov);

            PROBE_BEGIN("p17.sync.gor_ex.nowait_incomplete");
                BOOL ok = GetOverlappedResultEx_(hc, &ov, &nr, 0, FALSE);
                _ret = ok ? 1u : 0u;
                if (ok) SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.sync.gor_ex.timeout");
                BOOL ok = GetOverlappedResultEx_(hc, &ov, &nr, 25, FALSE);
                _ret = ok ? 1u : 0u;
                if (ok) SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.sync.gor_ex.alertable_apc");
                P17_APC_STATE st;
                P17_APC_ITEM it;
                memset(&st, 0, sizeof(st));
                it.st = &st; it.tag = 3;
                QueueUserAPC(p17_apc_record_cb, GetCurrentThread(), (ULONG_PTR)&it);
                SetLastError(GLE_SENTINEL);
                BOOL ok = GetOverlappedResultEx_(hc, &ov, &nr, 1000, TRUE);
                DWORD gle = ok ? GLE_SENTINEL : GetLastError();
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "cnt=%ld", (long)st.count);
                SetLastError(gle);
            PROBE_END();

            if (CancelIoEx_) CancelIoEx_(hc, &ov);
            else CancelIo(hc);
            WaitForSingleObject(ov.hEvent, 500);
            CloseHandle(ov.hEvent);
        } else {
            p17_skip("p17.sync.gor_ex.nowait_incomplete", "pipe setup failed");
            p17_skip("p17.sync.gor_ex.timeout", "pipe setup failed");
            p17_skip("p17.sync.gor_ex.alertable_apc", "pipe setup failed");
        }
        if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
        if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);
    } else {
        p17_skip("p17.sync.gor_ex.nowait_incomplete", "no GetOverlappedResultEx");
        p17_skip("p17.sync.gor_ex.timeout", "no GetOverlappedResultEx");
        p17_skip("p17.sync.gor_ex.alertable_apc", "no GetOverlappedResultEx");
    }

    /* 43. SwitchToThread */
    PROBE_BEGIN("p17.sync.switch_to_thread");
        BOOL r = SwitchToThread();
        _ret = (r == 0 || r == 1) ? 1u : 0u;
    PROBE_END();
}

static void p17_sync_job_iocp(void)
{
    WCHAR self_path[MAX_PATH];
    HANDLE hJob = NULL, hIocp = NULL;
    ULONG_PTR key = 0x1717u;
    GetModuleFileNameW(NULL, self_path, MAX_PATH);

    /* 44. CreateJobObjectW */
    PROBE_BEGIN("p17.sync.job.create");
        hJob = CreateJobObjectW(NULL, NULL);
        _ret = hJob ? 1u : 0u;
        if (hJob) SetLastError(GLE_SENTINEL);
    PROBE_END();

    hIocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    if (!hJob || !hIocp) {
        if (hJob) CloseHandle(hJob);
        if (hIocp) CloseHandle(hIocp);
        p17_skip("p17.sync.job.assoc_iocp", "job/iocp setup failed");
        p17_skip("p17.sync.job.assoc_iocp_twice", "job/iocp setup failed");
        p17_skip("p17.sync.job.set_active_limit1", "job/iocp setup failed");
        p17_skip("p17.sync.job.assign_child1", "job/iocp setup failed");
        p17_skip("p17.sync.job.msg_new_process", "job/iocp setup failed");
        p17_skip("p17.sync.job.assign_child2_blocked", "job/iocp setup failed");
        p17_skip("p17.sync.job.accounting_active", "job/iocp setup failed");
        p17_skip("p17.sync.job.terminate_child1_msgs", "job/iocp setup failed");
        p17_skip("p17.sync.job.msg_active_zero", "job/iocp setup failed");
        p17_skip("p17.sync.job.accounting_after_exit", "job/iocp setup failed");
        p17_skip("p17.sync.job.assign_bogus", "job/iocp setup failed");
        return;
    }

    /* 45-46. Associate completion port (1st succeeds, 2nd fails) */
    {
        P17_JOBOBJECT_ASSOC_CP acp;
        acp.CompletionKey = (PVOID)key;
        acp.CompletionPort = hIocp;
        PROBE_BEGIN("p17.sync.job.assoc_iocp");
            BOOL ok = SetInformationJobObject(hJob, JobObjectAssociateCompletionPortInformation, &acp, sizeof(acp));
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.sync.job.assoc_iocp_twice");
            BOOL ok = SetInformationJobObject(hJob, JobObjectAssociateCompletionPortInformation, &acp, sizeof(acp));
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();
    }

    /* 47. ActiveProcessLimit = 1 */
    {
        P17_JOBOBJECT_BASIC_LIMIT lim;
        memset(&lim, 0, sizeof(lim));
        lim.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        lim.ActiveProcessLimit = 1;
        PROBE_BEGIN("p17.sync.job.set_active_limit1");
            BOOL ok = SetInformationJobObject(hJob, JobObjectBasicLimitInformation, &lim, sizeof(lim));
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();
    }

    /* 48-54. Spawn suspended children, verify NEW_PROCESS, ActiveProcessLimit=1 block, accounting, EXIT_PROCESS, ACTIVE_PROCESS_ZERO */
    {
        STARTUPINFOW si1, si2;
        PROCESS_INFORMATION pi1, pi2;
        BOOL c1 = FALSE, a1 = FALSE;
        memset(&si1, 0, sizeof(si1)); si1.cb = sizeof(si1);
        memset(&si2, 0, sizeof(si2)); si2.cb = sizeof(si2);
        memset(&pi1, 0, sizeof(pi1));
        memset(&pi2, 0, sizeof(pi2));
        c1 = CreateProcessW(self_path, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &si1, &pi1);

        PROBE_BEGIN("p17.sync.job.assign_child1");
            a1 = c1 ? AssignProcessToJobObject(hJob, pi1.hProcess) : FALSE;
            _ret = a1 ? 1u : 0u;
            if (a1) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.sync.job.msg_new_process");
            DWORD msg = 0;
            ULONG_PTR rk = 0;
            LPOVERLAPPED rov = NULL;
            BOOL ok = a1 ? GetQueuedCompletionStatus(hIocp, &msg, &rk, &rov, 1500) : FALSE;
            int pid_ok = (rov == (LPOVERLAPPED)(ULONG_PTR)pi1.dwProcessId) ? 1 : 0;
            _ret = (ok && rk == key && msg == 6u /* JOB_OBJECT_MSG_NEW_PROCESS */ && pid_ok) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "msg=%lu pid=%d", (unsigned long)msg, pid_ok);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        {
            BOOL c2 = CreateProcessW(self_path, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &si2, &pi2);
            PROBE_BEGIN("p17.sync.job.assign_child2_blocked");
                BOOL a2 = c2 ? AssignProcessToJobObject(hJob, pi2.hProcess) : FALSE;
                _ret = a2 ? 1u : 0u;
                if (a2) SetLastError(GLE_SENTINEL);
            PROBE_END();
            if (c2) {
                TerminateProcess(pi2.hProcess, 0);
                WaitForSingleObject(pi2.hProcess, 1500);
                CloseHandle(pi2.hThread);
                CloseHandle(pi2.hProcess);
            }
        }

        PROBE_BEGIN("p17.sync.job.accounting_active");
            P17_JOBOBJECT_BASIC_ACCT acct;
            DWORD rl = 0;
            memset(&acct, 0, sizeof(acct));
            BOOL ok = QueryInformationJobObject(hJob, JobObjectBasicAccountingInformation, &acct, sizeof(acct), &rl);
            _ret = (ok && acct.TotalProcesses == 1 && acct.ActiveProcesses == 1) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "tot=%lu act=%lu",
                     (unsigned long)acct.TotalProcesses, (unsigned long)acct.ActiveProcesses);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        {
            unsigned mask = 0;
            int exit_pid_ok = 0;
            if (c1) {
                TerminateProcess(pi1.hProcess, 0);
                WaitForSingleObject(pi1.hProcess, 1500);
            }
            if (a1) {
                int i;
                for (i = 0; i < 4; i++) {
                    DWORD msg = 0;
                    ULONG_PTR rk = 0;
                    LPOVERLAPPED rov = NULL;
                    if (!GetQueuedCompletionStatus(hIocp, &msg, &rk, &rov, (mask == ((1u << 4) | (1u << 7))) ? 50 : 1000))
                        break;
                    if (rk == key && msg < 32) {
                        mask |= (1u << msg);
                        if (msg == 7u && rov == (LPOVERLAPPED)(ULONG_PTR)pi1.dwProcessId)
                            exit_pid_ok = 1;
                    }
                }
            }
            PROBE_BEGIN("p17.sync.job.terminate_child1_msgs");
                _ret = ((mask & (1u << 7)) && exit_pid_ok) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "mask=0x%x pid=%d", mask, exit_pid_ok);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.sync.job.msg_active_zero");
                _ret = (mask & (1u << 4)) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        }

        if (c1) {
            CloseHandle(pi1.hThread);
            CloseHandle(pi1.hProcess);
        }

        PROBE_BEGIN("p17.sync.job.accounting_after_exit");
            P17_JOBOBJECT_BASIC_ACCT acct;
            DWORD rl = 0;
            memset(&acct, 0, sizeof(acct));
            BOOL ok = QueryInformationJobObject(hJob, JobObjectBasicAccountingInformation, &acct, sizeof(acct), &rl);
            _ret = (ok && acct.TotalProcesses == 1 && acct.ActiveProcesses == 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "tot=%lu act=%lu",
                     (unsigned long)acct.TotalProcesses, (unsigned long)acct.ActiveProcesses);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    }

    /* 55. AssignProcessToJobObject bogus handle */
    PROBE_BEGIN("p17.sync.job.assign_bogus");
        BOOL ok = AssignProcessToJobObject(hJob, g_bogus_h);
        _ret = ok ? 1u : 0u;
        if (ok) SetLastError(GLE_SENTINEL);
    PROBE_END();

    CloseHandle(hIocp);
    CloseHandle(hJob);
}

/* ================================================================== 2. p17.fs */

typedef struct {
    LARGE_INTEGER StreamSize;
    WCHAR cStreamName[MAX_PATH + 36];
} P17_FIND_STREAM_DATA;

typedef struct {
    DWORD Flags;
} P17_FILE_DISPOSITION_INFO_EX;

typedef struct {
    LARGE_INTEGER FileOffset;
    LARGE_INTEGER BeyondFinalZero;
} P17_FILE_ZERO_DATA_INFO;

typedef struct {
    LARGE_INTEGER FileOffset;
    LARGE_INTEGER Length;
} P17_FILE_ALLOC_RANGE;

#define P17_FSCTL_SET_SPARSE             0x000900C4u
#define P17_FSCTL_SET_ZERO_DATA          0x000980C8u
#define P17_FSCTL_QUERY_ALLOCATED_RANGES 0x000940CFu
#define P17_FSCTL_GET_REPARSE_POINT      0x000900A8u
#define P17_FileDispositionInfoEx        21

static unsigned p17_wild_mask(const WCHAR *wdir, const WCHAR *pat, DWORD *out_gle)
{
    WCHAR full[MAX_PATH + 64];
    WIN32_FIND_DATAW fd;
    HANDLE hf;
    unsigned mask = 0;
    swprintf(full, P17_N(full), L"%ls\\%ls", wdir, pat);
    SetLastError(GLE_SENTINEL);
    hf = FindFirstFileExW(full, FindExInfoBasic, &fd, FindExSearchNameMatch, NULL, 0);
    if (out_gle) *out_gle = GetLastError();
    if (hf == INVALID_HANDLE_VALUE) return 0x80000000u;
    do {
        if (_wcsicmp(fd.cFileName, L"foo") == 0) mask |= (1u << 0);
        else if (_wcsicmp(fd.cFileName, L"foo.txt") == 0) mask |= (1u << 1);
        else if (_wcsicmp(fd.cFileName, L"a.txt") == 0) mask |= (1u << 2);
        else if (_wcsicmp(fd.cFileName, L"ab.txt") == 0) mask |= (1u << 3);
        else if (_wcsicmp(fd.cFileName, L"foo.bar.txt") == 0) mask |= (1u << 4);
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);
    return mask;
}

static void p17_fs_all(void)
{
    P17_FN("kernel32.dll", HANDLE, FindFirstStreamW, (LPCWSTR, DWORD, LPVOID, DWORD));
    P17_FN("kernel32.dll", BOOL, FindNextStreamW, (HANDLE, LPVOID));
    P17_FN("kernel32.dll", BOOL, SetFileInformationByHandle, (HANDLE, DWORD, LPVOID, DWORD));
    P17_FN("kernel32.dll", BOOL, CancelIoEx, (HANDLE, LPOVERLAPPED));
    P17_FN("kernel32.dll", BOOLEAN, CreateSymbolicLinkW, (LPCWSTR, LPCWSTR, DWORD));

    WCHAR dir[MAX_PATH];
    swprintf(dir, P17_N(dir), L"%ls\\tt_p17_fs_%lu", g_tmp_dir, (unsigned long)GetCurrentProcessId());
    p17_rm_tree(dir);
    CreateDirectoryW(dir, NULL);

    /* ---- 1. Alternate Data Streams (10 probes) ---- */
    {
        WCHAR pmain[MAX_PATH + 48], ps1[MAX_PATH + 64], ps1d[MAX_PATH + 64], ps2[MAX_PATH + 64], pbad[MAX_PATH + 64];
        swprintf(pmain, P17_N(pmain), L"%ls\\ads.txt", dir);
        swprintf(ps1,   P17_N(ps1),   L"%ls\\ads.txt:stream1", dir);
        swprintf(ps1d,  P17_N(ps1d),  L"%ls\\ads.txt:stream1:$DATA", dir);
        swprintf(ps2,   P17_N(ps2),   L"%ls\\ads.txt:s2", dir);
        swprintf(pbad,  P17_N(pbad),  L"%ls\\ads.txt:bad:$BOGUSTYPE", dir);

        PROBE_BEGIN("p17.fs.ads.create_main");
            BOOL ok = p17_write_all(pmain, "MAIN1234", 8);
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.fs.ads.write_stream1");
            BOOL ok = p17_write_all(ps1, "STREAM_ONE_DATA", 15);
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.fs.ads.read_stream1_explicit_data");
            char buf[32];
            DWORD nr = 0;
            int ok = p17_read_all(ps1d, buf, sizeof(buf), &nr);
            _ret = (ok && nr == 15 && memcmp(buf, "STREAM_ONE_DATA", 15) == 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "nr=%lu", (unsigned long)nr);
            if (_ret) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.fs.ads.main_unchanged");
            char buf[32];
            DWORD nr = 0;
            int ok = p17_read_all(pmain, buf, sizeof(buf), &nr);
            _ret = (ok && nr == 8 && memcmp(buf, "MAIN1234", 8) == 0) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.fs.ads.write_stream2");
            BOOL ok = p17_write_all(ps2, "XY", 2);
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (FindFirstStreamW_ && FindNextStreamW_) {
            PROBE_BEGIN("p17.fs.ads.enum_streams");
                P17_FIND_STREAM_DATA fsd;
                HANDLE hf;
                unsigned mask = 0;
                int cnt = 0;
                memset(&fsd, 0, sizeof(fsd));
                hf = FindFirstStreamW_(pmain, 0 /* FindStreamInfoStandard */, &fsd, 0);
                if (hf != INVALID_HANDLE_VALUE) {
                    do {
                        cnt++;
                        if (_wcsicmp(fsd.cStreamName, L"::$DATA") == 0 && fsd.StreamSize.QuadPart == 8)
                            mask |= 1u;
                        else if (_wcsicmp(fsd.cStreamName, L":stream1:$DATA") == 0 && fsd.StreamSize.QuadPart == 15)
                            mask |= 2u;
                        else if (_wcsicmp(fsd.cStreamName, L":s2:$DATA") == 0 && fsd.StreamSize.QuadPart == 2)
                            mask |= 4u;
                    } while (FindNextStreamW_(hf, &fsd));
                    FindClose(hf);
                }
                _ret = (cnt == 3 && mask == 7u) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "cnt=%d mask=0x%x", cnt, mask);
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        } else {
            p17_skip("p17.fs.ads.enum_streams", "no FindFirstStreamW");
        }

        PROBE_BEGIN("p17.fs.ads.getattr_stream");
            DWORD attr = GetFileAttributesW(ps1);
            _ret = (attr != INVALID_FILE_ATTRIBUTES) ? 1u : 0u;
            if (attr != INVALID_FILE_ATTRIBUTES) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.fs.ads.delete_stream");
            BOOL del = DeleteFileW(ps2);
            HANDLE h2 = CreateFileW(ps2, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
            DWORD gle2 = (h2 == INVALID_HANDLE_VALUE) ? GetLastError() : 0;
            DWORD ma = GetFileAttributesW(pmain);
            if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
            _ret = (del && h2 == INVALID_HANDLE_VALUE && gle2 == ERROR_FILE_NOT_FOUND && ma != INVALID_FILE_ATTRIBUTES) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "gle2=0x%lx", (unsigned long)gle2);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.fs.ads.delete_main_removes_ads");
            BOOL del = DeleteFileW(pmain);
            HANDLE hs = CreateFileW(ps1, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
            DWORD gles = (hs == INVALID_HANDLE_VALUE) ? GetLastError() : 0;
            if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);
            _ret = (del && hs == INVALID_HANDLE_VALUE && gles == ERROR_FILE_NOT_FOUND) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "gles=0x%lx", (unsigned long)gles);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        p17_write_all(pmain, "X", 1);
        PROBE_BEGIN("p17.fs.ads.bad_type_name");
            HANDLE hb = CreateFileW(pbad, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            _ret = (hb != INVALID_HANDLE_VALUE) ? 1u : 0u;
            if (hb != INVALID_HANDLE_VALUE) { CloseHandle(hb); SetLastError(GLE_SENTINEL); }
        PROBE_END();
        DeleteFileW(pmain);
    }

    /* ---- 2. DOS Reserved Names, Trailing Dots/Spaces, Case Preservation (14 probes) ---- */
    {
        WCHAR p[MAX_PATH + 64], extp[MAX_PATH + 80];

        PROBE_BEGIN("p17.fs.dos.open_nul");
            HANDLE h = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            _ret = (h != INVALID_HANDLE_VALUE) ? 1u : 0u;
            if (h != INVALID_HANDLE_VALUE) { CloseHandle(h); SetLastError(GLE_SENTINEL); }
        PROBE_END();

        swprintf(p, P17_N(p), L"%ls\\NUL", dir);
        PROBE_BEGIN("p17.fs.dos.open_dir_nul");
            HANDLE h = CreateFileW(p, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            _ret = (h != INVALID_HANDLE_VALUE) ? 1u : 0u;
            if (h != INVALID_HANDLE_VALUE) { CloseHandle(h); SetLastError(GLE_SENTINEL); }
        PROBE_END();

        swprintf(p, P17_N(p), L"%ls\\NUL.txt", dir);
        PROBE_BEGIN("p17.fs.dos.open_nul_ext");
            HANDLE h = CreateFileW(p, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            _ret = (h != INVALID_HANDLE_VALUE) ? 1u : 0u;
            if (h != INVALID_HANDLE_VALUE) { CloseHandle(h); SetLastError(GLE_SENTINEL); }
        PROBE_END();

        /* GetFileAttributesW on reserved DOS device names inside dir */
        {
            static const struct { const char *id; const WCHAR *dev; } devs[] = {
                {"p17.fs.dos.getattr_con",  L"CON"},
                {"p17.fs.dos.getattr_prn",  L"PRN"},
                {"p17.fs.dos.getattr_aux",  L"AUX"},
                {"p17.fs.dos.getattr_com1", L"COM1"},
                {"p17.fs.dos.getattr_lpt1", L"LPT1"},
            };
            size_t i;
            for (i = 0; i < P17_N(devs); i++) {
                swprintf(p, P17_N(p), L"%ls\\%ls", dir, devs[i].dev);
                PROBE_BEGIN(devs[i].id);
                    DWORD a = GetFileAttributesW(p);
                    _ret = (a == INVALID_FILE_ATTRIBUTES) ? 0xFFFFFFFFu : a;
                    if (a != INVALID_FILE_ATTRIBUTES) SetLastError(GLE_SENTINEL);
                PROBE_END();
            }
        }

        /* \\?\dir\NUL literal bypass */
        swprintf(extp, P17_N(extp), L"\\\\?\\%ls\\NUL", dir);
        PROBE_BEGIN("p17.fs.dos.ext_bypass_nul");
            HANDLE h = CreateFileW(extp, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
            DWORD nw = 0, nr = 0;
            char rb[8] = {0};
            BOOL ok = FALSE;
            if (h != INVALID_HANDLE_VALUE) {
                WriteFile(h, "NUL!", 4, &nw, NULL);
                SetFilePointer(h, 0, NULL, FILE_BEGIN);
                ReadFile(h, rb, 4, &nr, NULL);
                CloseHandle(h);
                ok = (nw == 4 && nr == 4 && memcmp(rb, "NUL!", 4) == 0);
                DeleteFileW(extp);
            }
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        /* Trailing dots & spaces stripped by Win32 */
        swprintf(p, P17_N(p), L"%ls\\trail.txt", dir);
        p17_write_all(p, "TRAIL", 5);
        swprintf(extp, P17_N(extp), L"%ls\\trail.txt...", dir);
        PROBE_BEGIN("p17.fs.dos.trailing_dots_strip");
            char rb[16];
            DWORD nr = 0;
            int ok = p17_read_all(extp, rb, sizeof(rb), &nr);
            _ret = (ok && nr == 5 && memcmp(rb, "TRAIL", 5) == 0) ? 1u : 0u;
            if (_ret) SetLastError(GLE_SENTINEL);
        PROBE_END();

        swprintf(extp, P17_N(extp), L"%ls\\trail.txt   ", dir);
        PROBE_BEGIN("p17.fs.dos.trailing_spaces_strip");
            char rb[16];
            DWORD nr = 0;
            int ok = p17_read_all(extp, rb, sizeof(rb), &nr);
            _ret = (ok && nr == 5 && memcmp(rb, "TRAIL", 5) == 0) ? 1u : 0u;
            if (_ret) SetLastError(GLE_SENTINEL);
        PROBE_END();
        DeleteFileW(p);

        /* \\?\ preserves trailing dots & spaces as distinct files */
        swprintf(extp, P17_N(extp), L"\\\\?\\%ls\\dots.txt...", dir);
        swprintf(p, P17_N(p), L"%ls\\dots.txt", dir);
        PROBE_BEGIN("p17.fs.dos.ext_preserve_dots");
            HANDLE h = CreateFileW(extp, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
            DWORD a_plain = INVALID_FILE_ATTRIBUTES;
            BOOL ok = FALSE;
            if (h != INVALID_HANDLE_VALUE) {
                DWORD nw = 0;
                WriteFile(h, "DOTS", 4, &nw, NULL);
                CloseHandle(h);
                a_plain = GetFileAttributesW(p);
                ok = (nw == 4 && a_plain == INVALID_FILE_ATTRIBUTES);
                DeleteFileW(extp);
            }
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        swprintf(extp, P17_N(extp), L"\\\\?\\%ls\\spc.txt   ", dir);
        swprintf(p, P17_N(p), L"%ls\\spc.txt", dir);
        PROBE_BEGIN("p17.fs.dos.ext_preserve_spaces");
            HANDLE h = CreateFileW(extp, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
            DWORD a_plain = INVALID_FILE_ATTRIBUTES;
            BOOL ok = FALSE;
            if (h != INVALID_HANDLE_VALUE) {
                DWORD nw = 0;
                WriteFile(h, "SPCS", 4, &nw, NULL);
                CloseHandle(h);
                a_plain = GetFileAttributesW(p);
                ok = (nw == 4 && a_plain == INVALID_FILE_ATTRIBUTES);
                DeleteFileW(extp);
            }
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        /* Case preservation on create + case-insensitive reopen */
        swprintf(p, P17_N(p), L"%ls\\MiXeD_CaSe.TxT", dir);
        swprintf(extp, P17_N(extp), L"%ls\\mixed_case.txt", dir);
        p17_write_all(p, "CASE", 4);
        PROBE_BEGIN("p17.fs.case.preserve_and_reopen");
            char rb[8];
            DWORD nr = 0;
            WIN32_FIND_DATAW fd;
            HANDLE hf;
            int ro = p17_read_all(extp, rb, sizeof(rb), &nr);
            int exact_case = 0;
            memset(&fd, 0, sizeof(fd));
            hf = FindFirstFileW(extp, &fd);
            if (hf != INVALID_HANDLE_VALUE) {
                exact_case = (wcscmp(fd.cFileName, L"MiXeD_CaSe.TxT") == 0);
                FindClose(hf);
            }
            _ret = (ro && nr == 4 && memcmp(rb, "CASE", 4) == 0 && exact_case) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "ro=%d case=%d", ro, exact_case);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
        DeleteFileW(p);
    }

    /* ---- 3. DOS Wildcards (FindFirstFileExW) (9 probes) ---- */
    {
        WCHAR wdir[MAX_PATH + 32], fp[MAX_PATH + 64];
        static const WCHAR *wfiles[] = { L"foo", L"foo.txt", L"a.txt", L"ab.txt", L"foo.bar.txt" };
        static const struct { const char *id; const WCHAR *pat; } wcases[] = {
            {"p17.fs.wild.star_dot",      L"*."},
            {"p17.fs.wild.foo_dot_star",  L"foo.*"},
            {"p17.fs.wild.q_txt",         L"?.txt"},
            {"p17.fs.wild.qq_txt",        L"??.txt"},
            {"p17.fs.wild.dos_star",      L"foo<"},
            {"p17.fs.wild.dos_qm",        L"a>.txt"},
            {"p17.fs.wild.dos_dot",       L"foo\"txt"},
            {"p17.fs.wild.star_dot_star", L"*.*"},
        };
        size_t i;
        swprintf(wdir, P17_N(wdir), L"%ls\\wild", dir);
        CreateDirectoryW(wdir, NULL);
        for (i = 0; i < P17_N(wfiles); i++) {
            swprintf(fp, P17_N(fp), L"%ls\\%ls", wdir, wfiles[i]);
            p17_write_all(fp, "w", 1);
        }
        for (i = 0; i < P17_N(wcases); i++) {
            PROBE_BEGIN(wcases[i].id);
                DWORD gle = 0;
                unsigned m = p17_wild_mask(wdir, wcases[i].pat, &gle);
                _ret = m;
                SetLastError((m == 0x80000000u) ? gle : GLE_SENTINEL);
            PROBE_END();
        }
        PROBE_BEGIN("p17.fs.wild.nomatch");
            DWORD gle = 0;
            unsigned m = p17_wild_mask(wdir, L"zzz_*.nomatch", &gle);
            _ret = (m == 0x80000000u) ? 0u : 1u;
            SetLastError((m == 0x80000000u) ? gle : GLE_SENTINEL);
        PROBE_END();
    }

    /* ---- 4. POSIX Delete (FileDispositionInfoEx) (7 probes) ---- */
    if (SetFileInformationByHandle_) {
        WCHAR p1[MAX_PATH + 48], p2[MAX_PATH + 48], pro[MAX_PATH + 48];
        HANDLE h1, h2;
        swprintf(p1,  P17_N(p1),  L"%ls\\pdel.txt", dir);
        swprintf(p2,  P17_N(p2),  L"%ls\\pdel_classic.txt", dir);
        swprintf(pro, P17_N(pro), L"%ls\\pdel_ro.txt", dir);

        p17_write_all(p1, "OLD", 3);
        h1 = CreateFileW(p1, DELETE | GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        h2 = CreateFileW(p1, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        PROBE_BEGIN("p17.fs.posixdel.unlink_while_open");
            P17_FILE_DISPOSITION_INFO_EX di = { 0x1u | 0x2u /* DELETE | POSIX_SEMANTICS */ };
            BOOL ok = (h1 != INVALID_HANDLE_VALUE) ? SetFileInformationByHandle_(h1, P17_FileDispositionInfoEx, &di, sizeof(di)) : FALSE;
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();
        if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);

        PROBE_BEGIN("p17.fs.posixdel.recreate_immediately");
            HANDLE hn = CreateFileW(p1, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hn != INVALID_HANDLE_VALUE) {
                DWORD nw = 0;
                WriteFile(hn, "NEW", 3, &nw, NULL);
                CloseHandle(hn);
                _ret = 1u;
                SetLastError(GLE_SENTINEL);
            } else {
                _ret = 0u;
            }
        PROBE_END();

        PROBE_BEGIN("p17.fs.posixdel.old_handle_readable");
            char ob[8] = {0}, nb[8] = {0};
            DWORD on = 0, nn = 0;
            BOOL r_old = (h2 != INVALID_HANDLE_VALUE) ? ReadFile(h2, ob, 3, &on, NULL) : FALSE;
            int r_new = p17_read_all(p1, nb, 3, &nn);
            _ret = (r_old && on == 3 && memcmp(ob, "OLD", 3) == 0 && r_new && nn == 3 && memcmp(nb, "NEW", 3) == 0) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
        DeleteFileW(p1);

        /* Contrast: classic delete leaves file in delete-pending while h2 open */
        p17_write_all(p2, "CLS", 3);
        h1 = CreateFileW(p2, DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        h2 = CreateFileW(p2, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        if (h1 != INVALID_HANDLE_VALUE) {
            P17_FILE_DISPOSITION_INFO_EX di = { 0x1u /* DELETE only */ };
            SetFileInformationByHandle_(h1, P17_FileDispositionInfoEx, &di, sizeof(di));
            CloseHandle(h1);
        }
        PROBE_BEGIN("p17.fs.posixdel.classic_delete_pending");
            HANDLE hn = CreateFileW(p2, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
            _ret = (hn != INVALID_HANDLE_VALUE) ? 1u : 0u;
            if (hn != INVALID_HANDLE_VALUE) { CloseHandle(hn); SetLastError(GLE_SENTINEL); }
        PROBE_END();
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
        DeleteFileW(p2);

        /* Readonly file blocked without IGNORE_READONLY_ATTRIBUTE, allowed with it */
        p17_write_all(pro, "RO", 2);
        SetFileAttributesW(pro, FILE_ATTRIBUTE_READONLY);
        h1 = CreateFileW(pro, DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        PROBE_BEGIN("p17.fs.posixdel.readonly_blocked");
            P17_FILE_DISPOSITION_INFO_EX di = { 0x1u };
            BOOL ok = (h1 != INVALID_HANDLE_VALUE) ? SetFileInformationByHandle_(h1, P17_FileDispositionInfoEx, &di, sizeof(di)) : FALSE;
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.fs.posixdel.ignore_readonly");
            P17_FILE_DISPOSITION_INFO_EX di = { 0x1u | 0x10u /* DELETE | IGNORE_READONLY_ATTRIBUTE */ };
            BOOL ok = (h1 != INVALID_HANDLE_VALUE) ? SetFileInformationByHandle_(h1, P17_FileDispositionInfoEx, &di, sizeof(di)) : FALSE;
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.fs.posixdel.bad_flags");
            P17_FILE_DISPOSITION_INFO_EX di = { 0x80000000u };
            BOOL ok = (h1 != INVALID_HANDLE_VALUE) ? SetFileInformationByHandle_(h1, P17_FileDispositionInfoEx, &di, sizeof(di)) : FALSE;
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();
        if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
        SetFileAttributesW(pro, FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(pro);
    } else {
        p17_skip("p17.fs.posixdel.unlink_while_open", "no SetFileInformationByHandle");
        p17_skip("p17.fs.posixdel.recreate_immediately", "no SetFileInformationByHandle");
        p17_skip("p17.fs.posixdel.old_handle_readable", "no SetFileInformationByHandle");
        p17_skip("p17.fs.posixdel.classic_delete_pending", "no SetFileInformationByHandle");
        p17_skip("p17.fs.posixdel.readonly_blocked", "no SetFileInformationByHandle");
        p17_skip("p17.fs.posixdel.ignore_readonly", "no SetFileInformationByHandle");
        p17_skip("p17.fs.posixdel.bad_flags", "no SetFileInformationByHandle");
    }

    /* ---- 5. ReadDirectoryChangesW (7 probes, isolated subdirs to prevent cross-probe bleed) ---- */
    {
        DWORD filter = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE;
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD buf[256];
        OVERLAPPED ov;
        DWORD br = 0;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = ev;

        if (ev) {
            WCHAR wd[MAX_PATH + 48], fa[MAX_PATH + 96], fb[MAX_PATH + 96];
            HANDLE hd;

            /* ADDED */
            swprintf(wd, P17_N(wd), L"%ls\\w_add", dir); CreateDirectoryW(wd, NULL);
            swprintf(fa, P17_N(fa), L"%ls\\a.txt", wd);
            hd = CreateFileW(wd, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
            PROBE_BEGIN("p17.fs.rdc.added");
                int found = 0;
                if (hd != INVALID_HANDLE_VALUE) {
                    ResetEvent(ev); memset(buf, 0, sizeof(buf));
                    BOOL st = ReadDirectoryChangesW(hd, buf, sizeof(buf), FALSE, filter, NULL, &ov, NULL);
                    p17_write_all(fa, "A", 1);
                    DWORD wr = st ? WaitForSingleObject(ev, 1500) : WAIT_FAILED;
                    BOOL gor = (wr == WAIT_OBJECT_0) ? GetOverlappedResult(hd, &ov, &br, FALSE) : FALSE;
                    if (gor && br >= sizeof(FILE_NOTIFY_INFORMATION)) {
                        const BYTE *p = (const BYTE *)buf;
                        for (;;) {
                            const FILE_NOTIFY_INFORMATION *fni = (const FILE_NOTIFY_INFORMATION *)p;
                            if (fni->Action == FILE_ACTION_ADDED && fni->FileNameLength == 10 &&
                                _wcsnicmp(fni->FileName, L"a.txt", 5) == 0) found = 1;
                            if (!fni->NextEntryOffset) break;
                            p += fni->NextEntryOffset;
                        }
                    } else if (st) {
                        if (CancelIoEx_) CancelIoEx_(hd, &ov); else CancelIo(hd);
                        WaitForSingleObject(ev, 300);
                    }
                    CloseHandle(hd);
                }
                _ret = found ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            /* MODIFIED */
            swprintf(wd, P17_N(wd), L"%ls\\w_mod", dir); CreateDirectoryW(wd, NULL);
            swprintf(fa, P17_N(fa), L"%ls\\a.txt", wd);
            p17_write_all(fa, "A", 1);
            hd = CreateFileW(wd, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
            PROBE_BEGIN("p17.fs.rdc.modified");
                int found = 0;
                if (hd != INVALID_HANDLE_VALUE) {
                    ResetEvent(ev); memset(buf, 0, sizeof(buf));
                    BOOL st = ReadDirectoryChangesW(hd, buf, sizeof(buf), FALSE, filter, NULL, &ov, NULL);
                    {
                        HANDLE hf = CreateFileW(fa, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                        if (hf != INVALID_HANDLE_VALUE) {
                            DWORD nw = 0;
                            WriteFile(hf, "MODIFIED_DATA", 13, &nw, NULL);
                            CloseHandle(hf);
                        }
                    }
                    DWORD wr = st ? WaitForSingleObject(ev, 1500) : WAIT_FAILED;
                    BOOL gor = (wr == WAIT_OBJECT_0) ? GetOverlappedResult(hd, &ov, &br, FALSE) : FALSE;
                    if (gor && br >= sizeof(FILE_NOTIFY_INFORMATION)) {
                        const BYTE *p = (const BYTE *)buf;
                        for (;;) {
                            const FILE_NOTIFY_INFORMATION *fni = (const FILE_NOTIFY_INFORMATION *)p;
                            if (fni->Action == FILE_ACTION_MODIFIED && fni->FileNameLength == 10 &&
                                _wcsnicmp(fni->FileName, L"a.txt", 5) == 0) found = 1;
                            if (!fni->NextEntryOffset) break;
                            p += fni->NextEntryOffset;
                        }
                    } else if (st) {
                        if (CancelIoEx_) CancelIoEx_(hd, &ov); else CancelIo(hd);
                        WaitForSingleObject(ev, 300);
                    }
                    CloseHandle(hd);
                }
                _ret = found ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            /* RENAMED_OLD_NAME -> RENAMED_NEW_NAME */
            swprintf(wd, P17_N(wd), L"%ls\\w_ren", dir); CreateDirectoryW(wd, NULL);
            swprintf(fa, P17_N(fa), L"%ls\\a.txt", wd);
            swprintf(fb, P17_N(fb), L"%ls\\b.txt", wd);
            p17_write_all(fa, "R", 1);
            hd = CreateFileW(wd, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
            PROBE_BEGIN("p17.fs.rdc.renamed");
                int saw_old = 0, saw_new = 0, order_ok = 0;
                if (hd != INVALID_HANDLE_VALUE) {
                    ResetEvent(ev); memset(buf, 0, sizeof(buf));
                    BOOL st = ReadDirectoryChangesW(hd, buf, sizeof(buf), FALSE, filter, NULL, &ov, NULL);
                    MoveFileW(fa, fb);
                    DWORD wr = st ? WaitForSingleObject(ev, 1500) : WAIT_FAILED;
                    BOOL gor = (wr == WAIT_OBJECT_0) ? GetOverlappedResult(hd, &ov, &br, FALSE) : FALSE;
                    if (gor && br >= sizeof(FILE_NOTIFY_INFORMATION)) {
                        const BYTE *p = (const BYTE *)buf;
                        for (;;) {
                            const FILE_NOTIFY_INFORMATION *fni = (const FILE_NOTIFY_INFORMATION *)p;
                            if (fni->Action == FILE_ACTION_RENAMED_OLD_NAME && fni->FileNameLength == 10 &&
                                _wcsnicmp(fni->FileName, L"a.txt", 5) == 0) saw_old = 1;
                            else if (fni->Action == FILE_ACTION_RENAMED_NEW_NAME && fni->FileNameLength == 10 &&
                                     _wcsnicmp(fni->FileName, L"b.txt", 5) == 0) {
                                saw_new = 1;
                                if (saw_old) order_ok = 1;
                            }
                            if (!fni->NextEntryOffset) break;
                            p += fni->NextEntryOffset;
                        }
                    } else if (st) {
                        if (CancelIoEx_) CancelIoEx_(hd, &ov); else CancelIo(hd);
                        WaitForSingleObject(ev, 300);
                    }
                    CloseHandle(hd);
                }
                _ret = (saw_old && saw_new && order_ok) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "old=%d new=%d ord=%d", saw_old, saw_new, order_ok);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            /* REMOVED */
            swprintf(wd, P17_N(wd), L"%ls\\w_rem", dir); CreateDirectoryW(wd, NULL);
            swprintf(fb, P17_N(fb), L"%ls\\b.txt", wd);
            p17_write_all(fb, "D", 1);
            hd = CreateFileW(wd, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
            PROBE_BEGIN("p17.fs.rdc.removed");
                int found = 0;
                if (hd != INVALID_HANDLE_VALUE) {
                    ResetEvent(ev); memset(buf, 0, sizeof(buf));
                    BOOL st = ReadDirectoryChangesW(hd, buf, sizeof(buf), FALSE, filter, NULL, &ov, NULL);
                    DeleteFileW(fb);
                    DWORD wr = st ? WaitForSingleObject(ev, 1500) : WAIT_FAILED;
                    BOOL gor = (wr == WAIT_OBJECT_0) ? GetOverlappedResult(hd, &ov, &br, FALSE) : FALSE;
                    if (gor && br >= sizeof(FILE_NOTIFY_INFORMATION)) {
                        const BYTE *p = (const BYTE *)buf;
                        for (;;) {
                            const FILE_NOTIFY_INFORMATION *fni = (const FILE_NOTIFY_INFORMATION *)p;
                            if (fni->Action == FILE_ACTION_REMOVED && fni->FileNameLength == 10 &&
                                _wcsnicmp(fni->FileName, L"b.txt", 5) == 0) found = 1;
                            if (!fni->NextEntryOffset) break;
                            p += fni->NextEntryOffset;
                        }
                    } else if (st) {
                        if (CancelIoEx_) CancelIoEx_(hd, &ov); else CancelIo(hd);
                        WaitForSingleObject(ev, 300);
                    }
                    CloseHandle(hd);
                }
                _ret = found ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            /* Small buffer overflow -> BytesReturned == 0 */
            swprintf(wd, P17_N(wd), L"%ls\\w_ovf", dir); CreateDirectoryW(wd, NULL);
            swprintf(fa, P17_N(fa), L"%ls\\long_overflow_filename_123456.txt", wd);
            hd = CreateFileW(wd, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
            PROBE_BEGIN("p17.fs.rdc.small_buf_overflow");
                DWORD tiny[4];
                BOOL gor = FALSE;
                br = 0xdead;
                if (hd != INVALID_HANDLE_VALUE) {
                    ResetEvent(ev); memset(tiny, 0, sizeof(tiny));
                    BOOL st = ReadDirectoryChangesW(hd, tiny, sizeof(tiny), FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL);
                    p17_write_all(fa, "O", 1);
                    DWORD wr = st ? WaitForSingleObject(ev, 1500) : WAIT_FAILED;
                    gor = (wr == WAIT_OBJECT_0) ? GetOverlappedResult(hd, &ov, &br, FALSE) : FALSE;
                    if (wr != WAIT_OBJECT_0 && st) {
                        if (CancelIoEx_) CancelIoEx_(hd, &ov); else CancelIo(hd);
                        WaitForSingleObject(ev, 300);
                    }
                    CloseHandle(hd);
                }
                DeleteFileW(fa);
                _ret = (gor && br == 0) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "gor=%d br=%lu", gor ? 1 : 0, (unsigned long)br);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            /* CancelIoEx teardown + Invalid filter */
            swprintf(wd, P17_N(wd), L"%ls\\w_can", dir); CreateDirectoryW(wd, NULL);
            hd = CreateFileW(wd, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
            PROBE_BEGIN("p17.fs.rdc.cancel_io_ex");
                BOOL cok = FALSE, gor = TRUE;
                DWORD wr = WAIT_FAILED, gle = 0;
                if (hd != INVALID_HANDLE_VALUE) {
                    ResetEvent(ev);
                    BOOL st = ReadDirectoryChangesW(hd, buf, sizeof(buf), FALSE, filter, NULL, &ov, NULL);
                    cok = (st && CancelIoEx_) ? CancelIoEx_(hd, &ov) : (st ? CancelIo(hd) : FALSE);
                    wr = cok ? WaitForSingleObject(ev, 500) : WAIT_FAILED;
                    if (wr == WAIT_OBJECT_0) {
                        SetLastError(GLE_SENTINEL);
                        gor = GetOverlappedResult(hd, &ov, &br, FALSE);
                        gle = gor ? 0 : GetLastError();
                    }
                }
                _ret = (cok && wr == WAIT_OBJECT_0 && !gor && gle == ERROR_OPERATION_ABORTED) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "wr=%lu gle=0x%lx", (unsigned long)wr, (unsigned long)gle);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.fs.rdc.invalid_filter");
                ResetEvent(ev);
                BOOL ok = (hd != INVALID_HANDLE_VALUE) ? ReadDirectoryChangesW(hd, buf, sizeof(buf), FALSE, 0, NULL, &ov, NULL) : FALSE;
                _ret = ok ? 1u : 0u;
                if (ok) SetLastError(GLE_SENTINEL);
            PROBE_END();

            if (hd != INVALID_HANDLE_VALUE) CloseHandle(hd);
            CloseHandle(ev);
        } else {
            p17_skip("p17.fs.rdc.added", "event failed");
            p17_skip("p17.fs.rdc.modified", "event failed");
            p17_skip("p17.fs.rdc.renamed", "event failed");
            p17_skip("p17.fs.rdc.removed", "event failed");
            p17_skip("p17.fs.rdc.small_buf_overflow", "event failed");
            p17_skip("p17.fs.rdc.cancel_io_ex", "event failed");
            p17_skip("p17.fs.rdc.invalid_filter", "event failed");
        }
    }

    /* ---- 6. Sparse Files, Reparse FSCTL, CreateSymbolicLinkW (8 probes) ---- */
    {
        WCHAR psp[MAX_PATH + 48], pnorm[MAX_PATH + 48], plink[MAX_PATH + 48];
        HANDLE hs, hn;
        swprintf(psp,   P17_N(psp),   L"%ls\\sparse.bin", dir);
        swprintf(pnorm, P17_N(pnorm), L"%ls\\normal.txt", dir);
        swprintf(plink, P17_N(plink), L"%ls\\sym.txt", dir);
        p17_write_all(pnorm, "SYMTARGET", 9);

        hs = CreateFileW(psp, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        PROBE_BEGIN("p17.fs.sparse.set");
            DWORD br = 0;
            BOOL ok = (hs != INVALID_HANDLE_VALUE) ? DeviceIoControl(hs, P17_FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &br, NULL) : FALSE;
            DWORD a = ok ? GetFileAttributesW(psp) : 0;
            _ret = (ok && (a & FILE_ATTRIBUTE_SPARSE_FILE)) ? 1u : 0u;
            if (_ret) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.fs.sparse.write_and_zero");
            BYTE *blk = (BYTE *)malloc(65536);
            BOOL ok = FALSE;
            if (hs != INVALID_HANDLE_VALUE && blk) {
                int i;
                DWORD nw = 0, br = 0;
                P17_FILE_ZERO_DATA_INFO zd;
                memset(blk, 0x5A, 65536);
                for (i = 0; i < 4; i++) WriteFile(hs, blk, 65536, &nw, NULL);
                zd.FileOffset.QuadPart = 65536;
                zd.BeyondFinalZero.QuadPart = 196608;
                ok = DeviceIoControl(hs, P17_FSCTL_SET_ZERO_DATA, &zd, sizeof(zd), NULL, 0, &br, NULL);
            }
            free(blk);
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.fs.sparse.read_zero_hole");
            BYTE b0[16], b1[16], b2[16];
            DWORD n0 = 0, n1 = 0, n2 = 0;
            int z_ok = 1, s_ok = 1, i;
            memset(b0, 0, sizeof(b0)); memset(b1, 0xFF, sizeof(b1)); memset(b2, 0, sizeof(b2));
            if (hs != INVALID_HANDLE_VALUE) {
                SetFilePointer(hs, 0, NULL, FILE_BEGIN);      ReadFile(hs, b0, 16, &n0, NULL);
                SetFilePointer(hs, 65536, NULL, FILE_BEGIN);  ReadFile(hs, b1, 16, &n1, NULL);
                SetFilePointer(hs, 196608, NULL, FILE_BEGIN); ReadFile(hs, b2, 16, &n2, NULL);
            }
            for (i = 0; i < 16; i++) {
                if (b0[i] != 0x5A || b2[i] != 0x5A) s_ok = 0;
                if (b1[i] != 0x00) z_ok = 0;
            }
            _ret = (n0 == 16 && n1 == 16 && n2 == 16 && s_ok && z_ok) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.fs.sparse.query_ranges");
            P17_FILE_ALLOC_RANGE qr;
            P17_FILE_ALLOC_RANGE out[8];
            DWORD br = 0;
            qr.FileOffset.QuadPart = 0;
            qr.Length.QuadPart = 262144;
            memset(out, 0, sizeof(out));
            BOOL ok = (hs != INVALID_HANDLE_VALUE) ? DeviceIoControl(hs, P17_FSCTL_QUERY_ALLOCATED_RANGES,
                                                                     &qr, sizeof(qr), out, sizeof(out), &br, NULL) : FALSE;
            DWORD n = br / sizeof(P17_FILE_ALLOC_RANGE);
            int exact = (ok && n == 2 &&
                         out[0].FileOffset.QuadPart == 0 && out[0].Length.QuadPart == 65536 &&
                         out[1].FileOffset.QuadPart == 196608 && out[1].Length.QuadPart == 65536);
            _ret = exact ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "ok=%d n=%lu", ok ? 1 : 0, (unsigned long)n);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
        if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);

        hn = CreateFileW(pnorm, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                         FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        PROBE_BEGIN("p17.fs.reparse.get_normal");
            BYTE rp[256];
            DWORD br = 0;
            BOOL ok = (hn != INVALID_HANDLE_VALUE) ? DeviceIoControl(hn, P17_FSCTL_GET_REPARSE_POINT, NULL, 0, rp, sizeof(rp), &br, NULL) : FALSE;
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.fs.reparse.bad_outbuf");
            DWORD br = 0;
            BOOL ok = (hn != INVALID_HANDLE_VALUE) ? DeviceIoControl(hn, P17_FSCTL_GET_REPARSE_POINT, NULL, 0, NULL, 0, &br, NULL) : FALSE;
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();
        if (hn != INVALID_HANDLE_VALUE) CloseHandle(hn);

        if (CreateSymbolicLinkW_) {
            int sym_created = 0;
            int sym_priv_denied = 0;
            PROBE_BEGIN("p17.fs.symlink.create");
                BOOLEAN ok = CreateSymbolicLinkW_(plink, pnorm, 0x2u /* SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE */);
                DWORD gle = ok ? 0 : GetLastError();
                if (ok) {
                    sym_created = 1;
                    _ret = 1u;
                    snprintf(_extra, sizeof(_extra), "ok=1");
                } else if (gle == ERROR_PRIVILEGE_NOT_HELD) {
                    sym_priv_denied = 1;
                    _ret = 1u; /* normalized across unprivileged vs elevated machines */
                    snprintf(_extra, sizeof(_extra), "ok=1");
                } else {
                    _ret = 0u;
                    snprintf(_extra, sizeof(_extra), "gle=0x%lx", (unsigned long)gle);
                }
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.fs.symlink.follow_or_priv");
                if (sym_created) {
                    char rb[16] = {0};
                    DWORD nr = 0;
                    DWORD attr = GetFileAttributesW(plink);
                    int ro = p17_read_all(plink, rb, sizeof(rb), &nr);
                    int rp = (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT)) ? 1 : 0;
                    _ret = (ro && nr == 9 && memcmp(rb, "SYMTARGET", 9) == 0 && rp) ? 1u : 0u;
                    if (!_ret) snprintf(_extra, sizeof(_extra), "ro=%d rp=%d", ro, rp);
                    DeleteFileW(plink);
                } else if (sym_priv_denied) {
                    _ret = 1u;
                } else {
                    _ret = 0u;
                }
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        } else {
            p17_skip("p17.fs.symlink.create", "no CreateSymbolicLinkW");
            p17_skip("p17.fs.symlink.follow_or_priv", "no CreateSymbolicLinkW");
        }
    }

    p17_rm_tree(dir);
}

/* ================================================================== 3. p17.pipe */

typedef struct {
    WCHAR pname[128];
    HANDLE ev_ready;
    const char *reply;
    DWORD reply_len;
    int   rounds;
} P17_PIPE_SRV;

static DWORD WINAPI p17_pipe_transact_srv(LPVOID arg)
{
    P17_PIPE_SRV *s = (P17_PIPE_SRV *)arg;
    HANDLE hs = CreateNamedPipeW(s->pname, PIPE_ACCESS_DUPLEX,
                                 PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                 1, 512, 512, 1000, NULL);
    int r;
    if (hs == INVALID_HANDLE_VALUE) {
        SetEvent(s->ev_ready);
        return 1;
    }
    SetEvent(s->ev_ready);
    for (r = 0; r < s->rounds; r++) {
        if (!ConnectNamedPipe(hs, NULL) && GetLastError() != ERROR_PIPE_CONNECTED)
            break;
        for (;;) {
            char ib[64];
            DWORD nr = 0, nw = 0;
            if (!ReadFile(hs, ib, sizeof(ib), &nr, NULL))
                break;
            WriteFile(hs, s->reply, s->reply_len, &nw, NULL);
            FlushFileBuffers(hs);
            if (s->rounds > 1) break; /* CallNamedPipe closes after 1 transaction per connect */
        }
        DisconnectNamedPipe(hs);
    }
    CloseHandle(hs);
    return 0;
}

static void p17_pipe_all(void)
{
    DWORD pid = GetCurrentProcessId();
    WCHAR pmsg[128], pbyte[128], ptran[128], pcall[128], pconn[128], pbusy[128], pimp[128];

    swprintf(pmsg,  P17_N(pmsg),  L"\\\\.\\pipe\\tt_p17_msg_%lu",  (unsigned long)pid);
    swprintf(pbyte, P17_N(pbyte), L"\\\\.\\pipe\\tt_p17_byte_%lu", (unsigned long)pid);
    swprintf(ptran, P17_N(ptran), L"\\\\.\\pipe\\tt_p17_tran_%lu", (unsigned long)pid);
    swprintf(pcall, P17_N(pcall), L"\\\\.\\pipe\\tt_p17_call_%lu", (unsigned long)pid);
    swprintf(pconn, P17_N(pconn), L"\\\\.\\pipe\\tt_p17_conn_%lu", (unsigned long)pid);
    swprintf(pbusy, P17_N(pbusy), L"\\\\.\\pipe\\tt_p17_busy_%lu", (unsigned long)pid);
    swprintf(pimp,  P17_N(pimp),  L"\\\\.\\pipe\\tt_p17_imp_%lu",  (unsigned long)pid);

    /* ---- 1. Message Mode & Zero-Byte Writes (9 probes) ---- */
    {
        HANDLE hs = INVALID_HANDLE_VALUE, hc = INVALID_HANDLE_VALUE;
        PROBE_BEGIN("p17.pipe.msg.create");
            hs = CreateNamedPipeW(pmsg, PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                  1, 1024, 1024, 1000, NULL);
            _ret = (hs != INVALID_HANDLE_VALUE) ? 1u : 0u;
            if (hs != INVALID_HANDLE_VALUE) SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (hs != INVALID_HANDLE_VALUE)
            hc = CreateFileW(pmsg, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);

        if (hs != INVALID_HANDLE_VALUE && hc != INVALID_HANDLE_VALUE) {
            DWORD nw = 0, nr = 0;
            char rb[32];

            WriteFile(hc, "HELLO_WORLD!", 12, &nw, NULL);
            PROBE_BEGIN("p17.pipe.msg.partial_more_data");
                memset(rb, 0, sizeof(rb));
                BOOL ok = ReadFile(hs, rb, 5, &nr, NULL);
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "nr=%lu eq=%d", (unsigned long)nr, (nr == 5 && memcmp(rb, "HELLO", 5) == 0));
                if (ok) SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.pipe.msg.tail_read");
                memset(rb, 0, sizeof(rb));
                BOOL ok = ReadFile(hs, rb, 16, &nr, NULL);
                _ret = (ok && nr == 7 && memcmp(rb, "_WORLD!", 7) == 0) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "nr=%lu", (unsigned long)nr);
                if (ok) SetLastError(GLE_SENTINEL);
            PROBE_END();

            WriteFile(hc, "AAA", 3, &nw, NULL);
            WriteFile(hc, "BBBB", 4, &nw, NULL);
            PROBE_BEGIN("p17.pipe.msg.two_messages_separate");
                char b1[16], b2[16];
                DWORD n1 = 0, n2 = 0;
                BOOL r1 = ReadFile(hs, b1, sizeof(b1), &n1, NULL);
                BOOL r2 = ReadFile(hs, b2, sizeof(b2), &n2, NULL);
                _ret = (r1 && r2 && n1 == 3 && n2 == 4 && memcmp(b1, "AAA", 3) == 0 && memcmp(b2, "BBBB", 4) == 0) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "n1=%lu n2=%lu", (unsigned long)n1, (unsigned long)n2);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.pipe.msg.zero_byte_write");
                nw = 99;
                BOOL ok = WriteFile(hc, "", 0, &nw, NULL);
                _ret = (ok && nw == 0) ? 1u : 0u;
                if (ok) SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.pipe.msg.zero_byte_read");
                nr = 99;
                BOOL ok = ReadFile(hs, rb, 16, &nr, NULL);
                _ret = (ok && nr == 0) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "nr=%lu", (unsigned long)nr);
                if (ok) SetLastError(GLE_SENTINEL);
            PROBE_END();

            WriteFile(hc, "PEEKME", 6, &nw, NULL);
            PROBE_BEGIN("p17.pipe.msg.peek");
                char pb[8] = {0};
                DWORD pbr = 0, avail = 0, left = 0;
                BOOL pok = PeekNamedPipe(hs, pb, 3, &pbr, &avail, &left);
                BOOL rok = ReadFile(hs, rb, 16, &nr, NULL);
                _ret = (pok && pbr == 3 && avail == 6 && left == 3 && memcmp(pb, "PEE", 3) == 0 &&
                        rok && nr == 6 && memcmp(rb, "PEEKME", 6) == 0) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "pbr=%lu av=%lu lf=%lu",
                         (unsigned long)pbr, (unsigned long)avail, (unsigned long)left);
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        } else {
            p17_skip("p17.pipe.msg.partial_more_data", "pipe setup failed");
            p17_skip("p17.pipe.msg.tail_read", "pipe setup failed");
            p17_skip("p17.pipe.msg.two_messages_separate", "pipe setup failed");
            p17_skip("p17.pipe.msg.zero_byte_write", "pipe setup failed");
            p17_skip("p17.pipe.msg.zero_byte_read", "pipe setup failed");
            p17_skip("p17.pipe.msg.peek", "pipe setup failed");
        }
        if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
        if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);

        /* Byte-mode zero-byte write is a no-op */
        hs = CreateNamedPipeW(pbyte, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                              1, 512, 512, 1000, NULL);
        hc = CreateFileW(pbyte, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        PROBE_BEGIN("p17.pipe.byte.zero_byte_noop");
            DWORD nw = 0, nr = 0;
            char rb[16] = {0};
            BOOL ok = FALSE;
            if (hs != INVALID_HANDLE_VALUE && hc != INVALID_HANDLE_VALUE) {
                WriteFile(hc, "", 0, &nw, NULL);
                WriteFile(hc, "OK", 2, &nw, NULL);
                ok = ReadFile(hs, rb, sizeof(rb), &nr, NULL) && nr == 2 && memcmp(rb, "OK", 2) == 0;
            }
            _ret = ok ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();
        if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
        if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);

        PROBE_BEGIN("p17.pipe.msg.bad_name");
            HANDLE hb = CreateNamedPipeW(L"bad_no_prefix", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 64, 64, 0, NULL);
            _ret = (hb != INVALID_HANDLE_VALUE) ? 1u : 0u;
            if (hb != INVALID_HANDLE_VALUE) { CloseHandle(hb); SetLastError(GLE_SENTINEL); }
        PROBE_END();
    }

    /* ---- 2. TransactNamedPipe & CallNamedPipeW (7 probes) ---- */
    {
        P17_PIPE_SRV srv;
        HANDLE ht, hc;
        memset(&srv, 0, sizeof(srv));
        wcscpy(srv.pname, ptran);
        srv.ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        srv.reply = "PONG1234";
        srv.reply_len = 8;
        srv.rounds = 1;
        ht = CreateThread(NULL, 0, p17_pipe_transact_srv, &srv, 0, NULL);
        WaitForSingleObject(srv.ev_ready, 1500);
        Sleep(15);
        hc = CreateFileW(ptran, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (hc != INVALID_HANDLE_VALUE) {
            DWORD mode = PIPE_READMODE_MESSAGE;
            SetNamedPipeHandleState(hc, &mode, NULL, NULL);

            PROBE_BEGIN("p17.pipe.transact.ok");
                char ob[32] = {0};
                DWORD nr = 0;
                BOOL ok = TransactNamedPipe(hc, (LPVOID)"PING", 4, ob, sizeof(ob), &nr, NULL);
                _ret = (ok && nr == 8 && memcmp(ob, "PONG1234", 8) == 0) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "nr=%lu", (unsigned long)nr);
                if (ok) SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.pipe.transact.more_data");
                char ob[4] = {0}, tail[16] = {0};
                DWORD nr = 0, nt = 0;
                BOOL ok = TransactNamedPipe(hc, (LPVOID)"PING", 4, ob, 4, &nr, NULL);
                DWORD gle = ok ? GLE_SENTINEL : GetLastError();
                BOOL tr = (!ok && gle == ERROR_MORE_DATA) ? ReadFile(hc, tail, sizeof(tail), &nt, NULL) : FALSE;
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "nr=%lu tr=%d nt=%lu", (unsigned long)nr, tr ? 1 : 0, (unsigned long)nt);
                SetLastError(gle);
            PROBE_END();

            CloseHandle(hc);
        } else {
            p17_skip("p17.pipe.transact.ok", "client connect failed");
            p17_skip("p17.pipe.transact.more_data", "client connect failed");
        }
        if (ht) { WaitForSingleObject(ht, 1500); CloseHandle(ht); }
        CloseHandle(srv.ev_ready);

        /* Byte-mode TransactNamedPipe error */
        {
            HANDLE hs = CreateNamedPipeW(pbyte, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                         1, 256, 256, 1000, NULL);
            HANDLE hb = CreateFileW(pbyte, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            PROBE_BEGIN("p17.pipe.transact.byte_mode_err");
                char ob[16];
                DWORD nr = 0;
                BOOL ok = (hb != INVALID_HANDLE_VALUE) ? TransactNamedPipe(hb, (LPVOID)"A", 1, ob, sizeof(ob), &nr, NULL) : FALSE;
                _ret = ok ? 1u : 0u;
                if (ok) SetLastError(GLE_SENTINEL);
            PROBE_END();
            if (hb != INVALID_HANDLE_VALUE) CloseHandle(hb);
            if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);
        }

        /* CallNamedPipeW ok + more_data */
        memset(&srv, 0, sizeof(srv));
        wcscpy(srv.pname, pcall);
        srv.ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        srv.reply = "CALL_REPLY_12345";
        srv.reply_len = 16;
        srv.rounds = 2;
        ht = CreateThread(NULL, 0, p17_pipe_transact_srv, &srv, 0, NULL);
        WaitForSingleObject(srv.ev_ready, 1500);
        Sleep(15);

        PROBE_BEGIN("p17.pipe.call.ok");
            char ob[32] = {0};
            DWORD nr = 0;
            BOOL ok = CallNamedPipeW(pcall, (LPVOID)"REQ", 3, ob, sizeof(ob), &nr, 1000);
            _ret = (ok && nr == 16 && memcmp(ob, "CALL_REPLY_12345", 16) == 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "nr=%lu", (unsigned long)nr);
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.pipe.call.more_data");
            char ob[4] = {0};
            DWORD nr = 0;
            BOOL ok = CallNamedPipeW(pcall, (LPVOID)"REQ", 3, ob, 4, &nr, 1000);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "nr=%lu", (unsigned long)nr);
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (ht) { WaitForSingleObject(ht, 1500); CloseHandle(ht); }
        CloseHandle(srv.ev_ready);

        PROBE_BEGIN("p17.pipe.call.missing");
            char ob[16];
            DWORD nr = 0;
            BOOL ok = CallNamedPipeW(L"\\\\.\\pipe\\tt_p17_no_such_pipe_999", (LPVOID)"A", 1, ob, sizeof(ob), &nr, 50);
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        /* Busy single-instance pipe -> ERROR_SEM_TIMEOUT */
        {
            HANDLE hs = CreateNamedPipeW(pbusy, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                         1, 256, 256, 50, NULL);
            HANDLE hb = CreateFileW(pbusy, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            PROBE_BEGIN("p17.pipe.call.busy_timeout");
                char ob[16];
                DWORD nr = 0;
                BOOL ok = CallNamedPipeW(pbusy, (LPVOID)"A", 1, ob, sizeof(ob), &nr, 40);
                _ret = ok ? 1u : 0u;
                if (ok) SetLastError(GLE_SENTINEL);
            PROBE_END();
            if (hb != INVALID_HANDLE_VALUE) CloseHandle(hb);
            if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);
        }
    }

    /* ---- 3. Overlapped ConnectNamedPipe, DisconnectNamedPipe & Reuse (7 probes) ---- */
    {
        HANDLE hs = CreateNamedPipeW(pconn, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                     PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                     1, 512, 512, 1000, NULL);
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (hs != INVALID_HANDLE_VALUE && ov.hEvent) {
            /* Client connects first -> ConnectNamedPipe returns FALSE, ERROR_PIPE_CONNECTED */
            HANDLE hc = CreateFileW(pconn, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            PROBE_BEGIN("p17.pipe.connect.already_connected");
                BOOL ok = ConnectNamedPipe(hs, &ov);
                _ret = ok ? 1u : 0u;
                if (ok) SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.pipe.disconnect.ok");
                BOOL ok = DisconnectNamedPipe(hs);
                _ret = ok ? 1u : 0u;
                if (ok) SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.pipe.disconnect.client_broken");
                char rb[8];
                DWORD nr = 0;
                BOOL ok = (hc != INVALID_HANDLE_VALUE) ? ReadFile(hc, rb, sizeof(rb), &nr, NULL) : FALSE;
                _ret = ok ? 1u : 0u;
                if (ok) SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.pipe.disconnect.client_write_no_data");
                DWORD nw = 0;
                BOOL ok = (hc != INVALID_HANDLE_VALUE) ? WriteFile(hc, "X", 1, &nw, NULL) : FALSE;
                _ret = ok ? 1u : 0u;
                if (ok) SetLastError(GLE_SENTINEL);
            PROBE_END();
            if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);

            /* Overlapped ConnectNamedPipe before client connects -> ERROR_IO_PENDING, then client connects -> reuse */
            ResetEvent(ov.hEvent);
            PROBE_BEGIN("p17.pipe.connect.io_pending");
                BOOL ok = ConnectNamedPipe(hs, &ov);
                DWORD gle = ok ? GLE_SENTINEL : GetLastError();
                _ret = ok ? 1u : 0u;
                SetLastError(gle);
            PROBE_END();

            hc = CreateFileW(pconn, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            PROBE_BEGIN("p17.pipe.disconnect.server_reuse");
                DWORD tr = 0, nw = 0, nr = 0;
                char rb[16] = {0};
                DWORD wr = WaitForSingleObject(ov.hEvent, 1500);
                BOOL gor = (wr == WAIT_OBJECT_0) ? GetOverlappedResult(hs, &ov, &tr, FALSE) : FALSE;
                BOOL rw = FALSE;
                if (gor && hc != INVALID_HANDLE_VALUE) {
                    WriteFile(hc, "REUSE", 5, &nw, NULL);
                    ResetEvent(ov.hEvent);
                    BOOL rok = ReadFile(hs, rb, 5, &nr, &ov);
                    if (!rok && GetLastError() == ERROR_IO_PENDING) {
                        if (WaitForSingleObject(ov.hEvent, 1500) == WAIT_OBJECT_0)
                            rok = GetOverlappedResult(hs, &ov, &nr, FALSE);
                        else
                            CancelIo(hs);
                    }
                    rw = rok && nr == 5 && memcmp(rb, "REUSE", 5) == 0;
                }
                _ret = (gor && rw) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            PROBE_END();
            if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
        } else {
            p17_skip("p17.pipe.connect.already_connected", "pipe setup failed");
            p17_skip("p17.pipe.disconnect.ok", "pipe setup failed");
            p17_skip("p17.pipe.disconnect.client_broken", "pipe setup failed");
            p17_skip("p17.pipe.disconnect.client_write_no_data", "pipe setup failed");
            p17_skip("p17.pipe.connect.io_pending", "pipe setup failed");
            p17_skip("p17.pipe.disconnect.server_reuse", "pipe setup failed");
        }
        if (ov.hEvent) CloseHandle(ov.hEvent);
        if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);

        /* Sync handle already connected */
        hs = CreateNamedPipeW(pconn, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                              1, 256, 256, 1000, NULL);
        {
            HANDLE hc = CreateFileW(pconn, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            PROBE_BEGIN("p17.pipe.connect.sync_handle_no_ov");
                BOOL ok = (hs != INVALID_HANDLE_VALUE) ? ConnectNamedPipe(hs, NULL) : FALSE;
                _ret = ok ? 1u : 0u;
                if (ok) SetLastError(GLE_SENTINEL);
            PROBE_END();
            if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
            if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);
        }
    }

    /* ---- 4. WaitNamedPipeW, SetNamedPipeHandleState, ImpersonateNamedPipeClient (12 probes) ---- */
    {
        HANDLE hs = CreateNamedPipeW(pbusy, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                     1, 256, 256, 50, NULL);
        PROBE_BEGIN("p17.pipe.wait.available");
            BOOL ok = WaitNamedPipeW(pbusy, 200);
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.pipe.wait.missing");
            BOOL ok = WaitNamedPipeW(L"\\\\.\\pipe\\tt_p17_no_such_wait_999", 50);
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        {
            HANDLE hc = CreateFileW(pbusy, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            PROBE_BEGIN("p17.pipe.wait.busy_timeout");
                BOOL ok = WaitNamedPipeW(pbusy, 40);
                _ret = ok ? 1u : 0u;
                if (ok) SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.pipe.wait.nowait_busy");
                BOOL ok = WaitNamedPipeW(pbusy, NMPWAIT_NOWAIT);
                _ret = ok ? 1u : 0u;
                if (ok) SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.pipe.state.set_msg_mode");
                DWORD m = PIPE_READMODE_MESSAGE, cur = 0;
                BOOL ok = (hc != INVALID_HANDLE_VALUE) ? SetNamedPipeHandleState(hc, &m, NULL, NULL) : FALSE;
                BOOL gok = ok ? GetNamedPipeHandleStateW(hc, &cur, NULL, NULL, NULL, NULL, 0) : FALSE;
                _ret = (ok && gok && (cur & PIPE_READMODE_MESSAGE)) ? 1u : 0u;
                if (_ret) SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.pipe.state.set_byte_mode_back");
                DWORD m = PIPE_READMODE_BYTE | PIPE_WAIT;
                BOOL ok = (hc != INVALID_HANDLE_VALUE) ? SetNamedPipeHandleState(hc, &m, NULL, NULL) : FALSE;
                _ret = ok ? 1u : 0u;
                if (ok) SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.pipe.state.nowait_empty_read");
                DWORD m = PIPE_NOWAIT;
                char rb[8];
                DWORD nr = 0;
                BOOL sok = (hs != INVALID_HANDLE_VALUE) ? SetNamedPipeHandleState(hs, &m, NULL, NULL) : FALSE;
                SetLastError(GLE_SENTINEL);
                BOOL rok = sok ? ReadFile(hs, rb, sizeof(rb), &nr, NULL) : TRUE;
                _ret = rok ? 1u : 0u;
                if (rok) SetLastError(GLE_SENTINEL);
            PROBE_END();

            if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
        }
        if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);

        /* Set PIPE_READMODE_MESSAGE on byte-type pipe -> ERROR_INVALID_PARAMETER */
        hs = CreateNamedPipeW(pbyte, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                              1, 256, 256, 1000, NULL);
        {
            HANDLE hc = CreateFileW(pbyte, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            PROBE_BEGIN("p17.pipe.state.set_msg_on_byte_fail");
                DWORD m = PIPE_READMODE_MESSAGE;
                BOOL ok = (hc != INVALID_HANDLE_VALUE) ? SetNamedPipeHandleState(hc, &m, NULL, NULL) : FALSE;
                _ret = ok ? 1u : 0u;
                if (ok) SetLastError(GLE_SENTINEL);
            PROBE_END();
            if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
            if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);
        }

        /* ImpersonateNamedPipeClient before read vs after read + thread token + RevertToSelf */
        hs = CreateNamedPipeW(pimp, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                              1, 256, 256, 1000, NULL);
        {
            HANDLE hc = CreateFileW(pimp, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            PROBE_BEGIN("p17.pipe.impersonate.before_read");
                BOOL ok = (hs != INVALID_HANDLE_VALUE) ? ImpersonateNamedPipeClient(hs) : FALSE;
                _ret = ok ? 1u : 0u;
                if (ok) { RevertToSelf(); SetLastError(GLE_SENTINEL); }
            PROBE_END();

            if (hs != INVALID_HANDLE_VALUE && hc != INVALID_HANDLE_VALUE) {
                DWORD nw = 0, nr = 0;
                char b = 0;
                WriteFile(hc, "I", 1, &nw, NULL);
                ReadFile(hs, &b, 1, &nr, NULL);
            }
            BOOL imp_ok = FALSE;
            PROBE_BEGIN("p17.pipe.impersonate.after_read");
                imp_ok = (hs != INVALID_HANDLE_VALUE) ? ImpersonateNamedPipeClient(hs) : FALSE;
                _ret = imp_ok ? 1u : 0u;
                if (imp_ok) SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.pipe.impersonate.thread_token");
                HANDLE ht = NULL;
                DWORD tt = 0, rl = 0;
                BOOL ok = imp_ok ? OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &ht) : FALSE;
                if (ok && ht) {
                    GetTokenInformation(ht, TokenType, &tt, sizeof(tt), &rl);
                    CloseHandle(ht);
                }
                _ret = (ok && tt == TokenImpersonation) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "tt=%lu", (unsigned long)tt);
                if (_ret) SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.pipe.impersonate.revert");
                BOOL rev = RevertToSelf();
                HANDLE ht = NULL;
                SetLastError(GLE_SENTINEL);
                BOOL ott = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &ht);
                DWORD gle = ott ? 0 : GetLastError();
                if (ht) CloseHandle(ht);
                _ret = (rev && !ott && gle == ERROR_NO_TOKEN) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "gle=0x%lx", (unsigned long)gle);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
            if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);
        }
    }
}

/* ================================================================== 4. p17.reg */

typedef struct {
    LARGE_INTEGER LastWriteTime;
    ULONG TitleIndex;
    ULONG NameLength;
    WCHAR Name[1];
} P17_KEY_BASIC_INFO;

typedef struct {
    LARGE_INTEGER LastWriteTime;
    ULONG TitleIndex;
    ULONG ClassOffset;
    ULONG ClassLength;
    ULONG SubKeys;
    ULONG MaxNameLen;
    ULONG MaxClassLen;
    ULONG Values;
    ULONG MaxValueNameLen;
    ULONG MaxValueDataLen;
    WCHAR Class[1];
} P17_KEY_FULL_INFO;

typedef struct {
    ULONG NameLength;
    WCHAR Name[1];
} P17_KEY_NAME_INFO;

typedef struct {
    ULONG TitleIndex;
    ULONG Type;
    ULONG NameLength;
    WCHAR Name[1];
} P17_KV_BASIC_INFO;

typedef struct {
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataOffset;
    ULONG DataLength;
    ULONG NameLength;
    WCHAR Name[1];
} P17_KV_FULL_INFO;

typedef struct {
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataLength;
    UCHAR Data[1];
} P17_KV_PARTIAL_INFO;

static void p17_reg_all(void)
{
    P17_NT(NTSTATUS, NtQueryKey, (HANDLE, ULONG, PVOID, ULONG, PULONG));
    P17_NT(NTSTATUS, NtQueryValueKey, (HANDLE, TT_UNICODE_STRING *, ULONG, PVOID, ULONG, PULONG));
    P17_NT(NTSTATUS, NtEnumerateValueKey, (HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG));
    P17_NT(NTSTATUS, NtDeleteKey, (HANDLE));
    P17_FN("advapi32.dll", LSTATUS, RegCopyTreeW, (HKEY, LPCWSTR, HKEY));
    P17_FN("advapi32.dll", LSTATUS, RegDeleteTreeW, (HKEY, LPCWSTR));
    P17_FN("advapi32.dll", LSTATUS, RegLoadAppKeyW, (LPCWSTR, PHKEY, REGSAM, DWORD, DWORD));

    WCHAR root_sub[128];
    HKEY hRoot = NULL;
    swprintf(root_sub, P17_N(root_sub), L"Software\\tt_p17_reg_%lu", (unsigned long)GetCurrentProcessId());
    if (RegDeleteTreeW_) RegDeleteTreeW_(HKEY_CURRENT_USER, root_sub);
    if (RegCreateKeyExW(HKEY_CURRENT_USER, root_sub, 0, NULL, REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, NULL, &hRoot, NULL) != ERROR_SUCCESS) {
        p17_skip("p17.reg.all", "HKCU create failed");
        return;
    }

    /* ---- 1. Registry Symbolic Links (9 probes) ---- */
    {
        HKEY hTgt = NULL, hLnk = NULL;
        BYTE kn_buf[1024];
        ULONG kn_rl = 0;
        NTSTATUS kn_st = -1;
        const P17_KEY_NAME_INFO *kni = (const P17_KEY_NAME_INFO *)kn_buf;

        PROBE_BEGIN("p17.reg.link.create_target");
            LSTATUS st = RegCreateKeyExW(hRoot, L"target", 0, NULL, REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, NULL, &hTgt, NULL);
            if (st == ERROR_SUCCESS)
                st = RegSetValueExW(hTgt, L"V", 0, REG_SZ, (const BYTE *)L"TARGET_VAL", sizeof(L"TARGET_VAL"));
            _ret = (uint32_t)st;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (hTgt && NtQueryKey_) {
            memset(kn_buf, 0, sizeof(kn_buf));
            kn_st = NtQueryKey_(hTgt, 3 /* KeyNameInformation */, kn_buf, sizeof(kn_buf), &kn_rl);
        }

        PROBE_BEGIN("p17.reg.link.create_link");
            LSTATUS st = RegCreateKeyExW(hRoot, L"link", 0, NULL, REG_OPTION_CREATE_LINK | REG_OPTION_VOLATILE,
                                         KEY_ALL_ACCESS, NULL, &hLnk, NULL);
            _ret = (uint32_t)st;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.reg.link.set_target_val");
            LSTATUS st = ERROR_GEN_FAILURE;
            if (hLnk && kn_st == 0 && kni->NameLength > 0) {
                /* REG_LINK SymbolicLinkValue MUST NOT include a trailing NUL */
                st = RegSetValueExW(hLnk, L"SymbolicLinkValue", 0, REG_LINK,
                                    (const BYTE *)kni->Name, kni->NameLength);
            }
            _ret = (uint32_t)st;
            SetLastError(GLE_SENTINEL);
        PROBE_END();
        if (hLnk) { RegCloseKey(hLnk); hLnk = NULL; }

        PROBE_BEGIN("p17.reg.link.open_transparent");
            HKEY ho = NULL;
            WCHAR vb[32] = {0};
            DWORD cb = sizeof(vb), ty = 0;
            LSTATUS st = RegOpenKeyExW(hRoot, L"link", 0, KEY_READ, &ho);
            LSTATUS qst = (st == ERROR_SUCCESS) ? RegQueryValueExW(ho, L"V", NULL, &ty, (BYTE *)vb, &cb) : st;
            if (ho) RegCloseKey(ho);
            _ret = (st == ERROR_SUCCESS && qst == ERROR_SUCCESS && ty == REG_SZ && wcscmp(vb, L"TARGET_VAL") == 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "st=%lu qst=%lu", (unsigned long)st, (unsigned long)qst);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.reg.link.write_through");
            HKEY ho = NULL;
            DWORD wv = 0x1717u, rv = 0, cb = sizeof(rv), ty = 0;
            LSTATUS st = RegOpenKeyExW(hRoot, L"link", 0, KEY_ALL_ACCESS, &ho);
            if (st == ERROR_SUCCESS) {
                st = RegSetValueExW(ho, L"W", 0, REG_DWORD, (const BYTE *)&wv, sizeof(wv));
                RegCloseKey(ho);
            }
            LSTATUS qst = (st == ERROR_SUCCESS && hTgt) ? RegQueryValueExW(hTgt, L"W", NULL, &ty, (BYTE *)&rv, &cb) : st;
            _ret = (st == ERROR_SUCCESS && qst == ERROR_SUCCESS && rv == 0x1717u) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.reg.link.open_link_direct");
            HKEY hr = NULL;
            BYTE slb[1024];
            DWORD cb = sizeof(slb), ty = 0, cb2 = 32;
            WCHAR dummy[16];
            LSTATUS st = RegOpenKeyExW(hRoot, L"link", REG_OPTION_OPEN_LINK, KEY_READ, &hr);
            LSTATUS q1 = (st == ERROR_SUCCESS) ? RegQueryValueExW(hr, L"SymbolicLinkValue", NULL, &ty, slb, &cb) : st;
            LSTATUS q2 = (st == ERROR_SUCCESS) ? RegQueryValueExW(hr, L"V", NULL, NULL, (BYTE *)dummy, &cb2) : 0;
            if (hr) RegCloseKey(hr);
            _ret = (st == ERROR_SUCCESS && q1 == ERROR_SUCCESS && ty == REG_LINK && q2 == ERROR_FILE_NOT_FOUND) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "ty=%lu q2=%lu", (unsigned long)ty, (unsigned long)q2);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.reg.link.delete_link_safe");
            HKEY hd = NULL;
            NTSTATUS dst = -1;
            LSTATUS ost = RegOpenKeyExW(hRoot, L"link", REG_OPTION_OPEN_LINK, DELETE, &hd);
            if (ost == ERROR_SUCCESS && NtDeleteKey_) dst = NtDeleteKey_(hd);
            if (hd) RegCloseKey(hd);
            HKEY chk = NULL;
            LSTATUS cst = RegOpenKeyExW(hRoot, L"link", REG_OPTION_OPEN_LINK, KEY_READ, &chk);
            if (chk) RegCloseKey(chk);
            _ret = (ost == ERROR_SUCCESS && dst == 0 && cst == ERROR_FILE_NOT_FOUND) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "dst=0x%lx cst=%lu", (unsigned long)(uint32_t)dst, (unsigned long)cst);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.reg.link.target_preserved");
            HKEY ht2 = NULL;
            WCHAR vb[32] = {0};
            DWORD cb = sizeof(vb);
            LSTATUS st = RegOpenKeyExW(hRoot, L"target", 0, KEY_READ, &ht2);
            LSTATUS qst = (st == ERROR_SUCCESS) ? RegQueryValueExW(ht2, L"V", NULL, NULL, (BYTE *)vb, &cb) : st;
            if (ht2) RegCloseKey(ht2);
            _ret = (st == ERROR_SUCCESS && qst == ERROR_SUCCESS && wcscmp(vb, L"TARGET_VAL") == 0) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        /* Dangling symlink -> transparent open fails, OPEN_LINK succeeds, then unlink */
        PROBE_BEGIN("p17.reg.link.dangling");
            HKEY hdl = NULL, htr = NULL, hol = NULL;
            const WCHAR *bad_nt = L"\\REGISTRY\\USER\\tt_p17_nonexistent_target_key";
            LSTATUS cs = RegCreateKeyExW(hRoot, L"dlink", 0, NULL, REG_OPTION_CREATE_LINK | REG_OPTION_VOLATILE,
                                         KEY_ALL_ACCESS, NULL, &hdl, NULL);
            if (cs == ERROR_SUCCESS) {
                RegSetValueExW(hdl, L"SymbolicLinkValue", 0, REG_LINK,
                               (const BYTE *)bad_nt, (DWORD)(wcslen(bad_nt) * sizeof(WCHAR)));
                RegCloseKey(hdl);
            }
            LSTATUS ts = RegOpenKeyExW(hRoot, L"dlink", 0, KEY_READ, &htr);
            LSTATUS os = RegOpenKeyExW(hRoot, L"dlink", REG_OPTION_OPEN_LINK, DELETE | KEY_READ, &hol);
            if (htr) RegCloseKey(htr);
            if (hol) {
                if (NtDeleteKey_) NtDeleteKey_(hol);
                RegCloseKey(hol);
            }
            _ret = (cs == ERROR_SUCCESS && ts == ERROR_FILE_NOT_FOUND && os == ERROR_SUCCESS) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "ts=%lu os=%lu", (unsigned long)ts, (unsigned long)os);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (hTgt) RegCloseKey(hTgt);
    }

    /* ---- 2. RegCopyTreeW (5 probes) ---- */
    if (RegCopyTreeW_) {
        HKEY hSrc = NULL, hSrcSub = NULL, hDst = NULL, hDst2 = NULL;
        DWORD dw = 0xCAFEu;
        RegCreateKeyExW(hRoot, L"ct_src", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hSrc, NULL);
        RegCreateKeyExW(hSrc, L"sub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hSrcSub, NULL);
        RegSetValueExW(hSrc, L"Top", 0, REG_DWORD, (const BYTE *)&dw, sizeof(dw));
        RegSetValueExW(hSrcSub, L"Leaf", 0, REG_SZ, (const BYTE *)L"COPIED", sizeof(L"COPIED"));
        RegCreateKeyExW(hRoot, L"ct_dst", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hDst, NULL);
        RegCreateKeyExW(hRoot, L"ct_dst2", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hDst2, NULL);

        PROBE_BEGIN("p17.reg.copytree.ok");
            LSTATUS st = RegCopyTreeW_(hSrc, NULL, hDst);
            HKEY hs = NULL;
            WCHAR vb[16] = {0};
            DWORD cb = sizeof(vb), rv = 0, rcb = sizeof(rv);
            LSTATUS q1 = RegQueryValueExW(hDst, L"Top", NULL, NULL, (BYTE *)&rv, &rcb);
            LSTATUS o2 = RegOpenKeyExW(hDst, L"sub", 0, KEY_READ, &hs);
            LSTATUS q2 = (o2 == ERROR_SUCCESS) ? RegQueryValueExW(hs, L"Leaf", NULL, NULL, (BYTE *)vb, &cb) : o2;
            if (hs) RegCloseKey(hs);
            _ret = (st == ERROR_SUCCESS && q1 == ERROR_SUCCESS && rv == 0xCAFEu &&
                    q2 == ERROR_SUCCESS && wcscmp(vb, L"COPIED") == 0) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.reg.copytree.subkey_param");
            LSTATUS st = RegCopyTreeW_(hRoot, L"ct_src", hDst2);
            DWORD rv = 0, rcb = sizeof(rv);
            LSTATUS q1 = RegQueryValueExW(hDst2, L"Top", NULL, NULL, (BYTE *)&rv, &rcb);
            _ret = (st == ERROR_SUCCESS && q1 == ERROR_SUCCESS && rv == 0xCAFEu) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.reg.copytree.missing_src");
            _ret = (uint32_t)RegCopyTreeW_(hRoot, L"no_such_subkey_p17", hDst);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.reg.copytree.self_cycle");
            _ret = (uint32_t)RegCopyTreeW_(hSrc, NULL, hSrc);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.reg.copytree.descendant_cycle");
            _ret = (uint32_t)RegCopyTreeW_(hSrc, NULL, hSrcSub);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (hDst2) RegCloseKey(hDst2);
        if (hDst) RegCloseKey(hDst);
        if (hSrcSub) RegCloseKey(hSrcSub);
        if (hSrc) RegCloseKey(hSrc);
    } else {
        p17_skip("p17.reg.copytree.ok", "no RegCopyTreeW");
        p17_skip("p17.reg.copytree.subkey_param", "no RegCopyTreeW");
        p17_skip("p17.reg.copytree.missing_src", "no RegCopyTreeW");
        p17_skip("p17.reg.copytree.self_cycle", "no RegCopyTreeW");
        p17_skip("p17.reg.copytree.descendant_cycle", "no RegCopyTreeW");
    }

    /* ---- 3. RegLoadAppKeyW (5 probes) ---- */
    if (RegLoadAppKeyW_) {
        WCHAR hive[MAX_PATH];
        HKEY hApp = NULL;
        swprintf(hive, P17_N(hive), L"%ls\\tt_p17_app_%lu.hiv", g_tmp_dir, (unsigned long)GetCurrentProcessId());
        DeleteFileW(hive);

        PROBE_BEGIN("p17.reg.appkey.create_new");
            LSTATUS st = RegLoadAppKeyW_(hive, &hApp, KEY_ALL_ACCESS, 1u /* REG_PROCESS_APPKEY */, 0);
            _ret = (uint32_t)st;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.reg.appkey.rw_values");
            HKEY hSub = NULL;
            DWORD wv = 0x55AAu, rv = 0, cb = sizeof(rv);
            LSTATUS s1 = hApp ? RegCreateKeyExW(hApp, L"AppSub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hSub, NULL) : ERROR_INVALID_HANDLE;
            LSTATUS s2 = (s1 == ERROR_SUCCESS) ? RegSetValueExW(hSub, L"K", 0, REG_DWORD, (const BYTE *)&wv, sizeof(wv)) : s1;
            LSTATUS s3 = (s2 == ERROR_SUCCESS) ? RegQueryValueExW(hSub, L"K", NULL, NULL, (BYTE *)&rv, &cb) : s2;
            if (hSub) RegCloseKey(hSub);
            _ret = (s3 == ERROR_SUCCESS && rv == 0x55AAu) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (hApp) { RegCloseKey(hApp); hApp = NULL; }

        PROBE_BEGIN("p17.reg.appkey.close_and_reopen");
            LSTATUS st = RegLoadAppKeyW_(hive, &hApp, KEY_ALL_ACCESS, 1u, 0);
            HKEY hSub = NULL;
            DWORD rv = 0, cb = sizeof(rv);
            LSTATUS s2 = (st == ERROR_SUCCESS) ? RegOpenKeyExW(hApp, L"AppSub", 0, KEY_READ, &hSub) : st;
            LSTATUS s3 = (s2 == ERROR_SUCCESS) ? RegQueryValueExW(hSub, L"K", NULL, NULL, (BYTE *)&rv, &cb) : s2;
            if (hSub) RegCloseKey(hSub);
            if (hApp) { RegCloseKey(hApp); hApp = NULL; }
            _ret = (s3 == ERROR_SUCCESS && rv == 0x55AAu) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.reg.appkey.cleanup_delete");
            BOOL del = DeleteFileW(hive);
            _ret = del ? 1u : 0u;
            if (del) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.reg.appkey.bad_flags");
            HKEY hb = NULL;
            LSTATUS st = RegLoadAppKeyW_(hive, &hb, KEY_ALL_ACCESS, 0xFFFFu, 0);
            if (hb) RegCloseKey(hb);
            _ret = (uint32_t)st;
            SetLastError(GLE_SENTINEL);
        PROBE_END();
        DeleteFileW(hive);
    } else {
        p17_skip("p17.reg.appkey.create_new", "no RegLoadAppKeyW");
        p17_skip("p17.reg.appkey.rw_values", "no RegLoadAppKeyW");
        p17_skip("p17.reg.appkey.close_and_reopen", "no RegLoadAppKeyW");
        p17_skip("p17.reg.appkey.cleanup_delete", "no RegLoadAppKeyW");
        p17_skip("p17.reg.appkey.bad_flags", "no RegLoadAppKeyW");
    }

    /* ---- 4. NtQueryValueKey / NtEnumerateValueKey / NtQueryKey (11 probes) ---- */
    if (NtQueryKey_ && NtQueryValueKey_ && NtEnumerateValueKey_) {
        HKEY hNtk = NULL, hSub = NULL;
        DWORD dw = 0x12345678u;
        BYTE buf[512];
        ULONG rl = 0;
        WCHAR vala_str[] = L"ValA";
        TT_UNICODE_STRING us_vala;
        us_vala.Buffer = vala_str;
        us_vala.Length = (USHORT)(4 * sizeof(WCHAR));
        us_vala.MaximumLength = (USHORT)(5 * sizeof(WCHAR));

        RegCreateKeyExW(hRoot, L"p17ntk", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hNtk, NULL);
        RegCreateKeyExW(hNtk, L"Sub1", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hSub, NULL);
        if (hSub) RegCloseKey(hSub);
        RegSetValueExW(hNtk, L"ValA", 0, REG_SZ, (const BYTE *)L"HelloReg", sizeof(L"HelloReg")); /* 18 bytes */
        RegSetValueExW(hNtk, L"NumB", 0, REG_DWORD, (const BYTE *)&dw, sizeof(dw));

        PROBE_BEGIN("p17.reg.ntqvk.basic_too_small");
            rl = 0;
            _ret = (uint32_t)NtQueryValueKey_(hNtk, &us_vala, 0, buf, 4, &rl);
            snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.reg.ntqvk.basic_overflow");
            P17_KV_BASIC_INFO *bi = (P17_KV_BASIC_INFO *)buf;
            memset(buf, 0, sizeof(buf));
            rl = 0;
            _ret = (uint32_t)NtQueryValueKey_(hNtk, &us_vala, 0, buf, 14, &rl);
            snprintf(_extra, sizeof(_extra), "rl=%lu ty=%lu nl=%lu",
                     (unsigned long)rl, (unsigned long)bi->Type, (unsigned long)bi->NameLength);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.reg.ntqvk.basic_ok");
            P17_KV_BASIC_INFO *bi = (P17_KV_BASIC_INFO *)buf;
            memset(buf, 0, sizeof(buf));
            rl = 0;
            NTSTATUS st = NtQueryValueKey_(hNtk, &us_vala, 0, buf, 64, &rl);
            int nm_ok = (bi->NameLength == 8 && wcsncmp(bi->Name, L"ValA", 4) == 0);
            _ret = (uint32_t)st;
            snprintf(_extra, sizeof(_extra), "rl=%lu nm=%d", (unsigned long)rl, nm_ok);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.reg.ntqvk.full_overflow");
            memset(buf, 0, sizeof(buf));
            rl = 0;
            _ret = (uint32_t)NtQueryValueKey_(hNtk, &us_vala, 1, buf, 22, &rl);
            snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.reg.ntqvk.full_ok");
            P17_KV_FULL_INFO *fi = (P17_KV_FULL_INFO *)buf;
            memset(buf, 0, sizeof(buf));
            rl = 0;
            NTSTATUS st = NtQueryValueKey_(hNtk, &us_vala, 1, buf, 128, &rl);
            int data_ok = (st == 0 && fi->DataLength == 18 && fi->NameLength == 8 &&
                           memcmp(buf + fi->DataOffset, L"HelloReg", 18) == 0);
            _ret = (uint32_t)st;
            snprintf(_extra, sizeof(_extra), "dl=%lu ok=%d", (unsigned long)fi->DataLength, data_ok);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.reg.ntqvk.partial_too_small");
            rl = 0;
            _ret = (uint32_t)NtQueryValueKey_(hNtk, &us_vala, 2, buf, 8, &rl);
            snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.reg.ntqvk.partial_overflow");
            P17_KV_PARTIAL_INFO *pi = (P17_KV_PARTIAL_INFO *)buf;
            memset(buf, 0, sizeof(buf));
            rl = 0;
            _ret = (uint32_t)NtQueryValueKey_(hNtk, &us_vala, 2, buf, 16, &rl);
            snprintf(_extra, sizeof(_extra), "rl=%lu dl=%lu", (unsigned long)rl, (unsigned long)pi->DataLength);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.reg.ntevk.enum_and_eof");
            unsigned mask = 0;
            ULONG idx;
            NTSTATUS eof_st = 0;
            for (idx = 0; idx < 4; idx++) {
                P17_KV_BASIC_INFO *bi = (P17_KV_BASIC_INFO *)buf;
                memset(buf, 0, sizeof(buf));
                rl = 0;
                NTSTATUS st = NtEnumerateValueKey_(hNtk, idx, 0, buf, 128, &rl);
                if (st != 0) { eof_st = st; break; }
                if (bi->NameLength == 8 && wcsncmp(bi->Name, L"ValA", 4) == 0) mask |= 1u;
                else if (bi->NameLength == 8 && wcsncmp(bi->Name, L"NumB", 4) == 0) mask |= 2u;
            }
            _ret = (uint32_t)eof_st;
            snprintf(_extra, sizeof(_extra), "mask=0x%x idx=%lu", mask, (unsigned long)idx);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.reg.ntqk.basic_split");
            ULONG rl1 = 0, rl2 = 0;
            P17_KEY_BASIC_INFO *kbi = (P17_KEY_BASIC_INFO *)buf;
            NTSTATUS s1 = NtQueryKey_(hNtk, 0, buf, 8, &rl1);
            memset(buf, 0, sizeof(buf));
            NTSTATUS s2 = NtQueryKey_(hNtk, 0, buf, 18, &rl2);
            _ret = (s1 == (NTSTATUS)0xC0000023 && s2 == (NTSTATUS)0x80000005 && rl1 == 28 && rl2 == 28 && kbi->NameLength == 12) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "s1=0x%lx s2=0x%lx rl=%lu",
                     (unsigned long)(uint32_t)s1, (unsigned long)(uint32_t)s2, (unsigned long)rl2);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.reg.ntqk.full_ok");
            P17_KEY_FULL_INFO *kfi = (P17_KEY_FULL_INFO *)buf;
            memset(buf, 0, sizeof(buf));
            rl = 0;
            NTSTATUS st = NtQueryKey_(hNtk, 2, buf, 128, &rl);
            _ret = (st == 0 && kfi->SubKeys == 1 && kfi->Values == 2 &&
                    kfi->MaxNameLen == 8 && kfi->MaxValueNameLen == 8 && kfi->MaxValueDataLen == 18) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "sk=%lu v=%lu mn=%lu mvn=%lu mvd=%lu",
                     (unsigned long)kfi->SubKeys, (unsigned long)kfi->Values,
                     (unsigned long)kfi->MaxNameLen, (unsigned long)kfi->MaxValueNameLen,
                     (unsigned long)kfi->MaxValueDataLen);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.reg.ntqk.name_split");
            ULONG rl1 = 0, rl2 = 0, rl3 = 0;
            P17_KEY_NAME_INFO *kni = (P17_KEY_NAME_INFO *)buf;
            NTSTATUS s1 = NtQueryKey_(hNtk, 3, buf, 2, &rl1);
            NTSTATUS s2 = NtQueryKey_(hNtk, 3, buf, 8, &rl2);
            memset(buf, 0, sizeof(buf));
            NTSTATUS s3 = NtQueryKey_(hNtk, 3, buf, sizeof(buf), &rl3);
            int ends_ok = 0;
            if (s3 == 0 && kni->NameLength >= 14) {
                size_t chars = kni->NameLength / sizeof(WCHAR);
                if (chars >= 7 && _wcsnicmp(kni->Name + chars - 7, L"\\p17ntk", 7) == 0)
                    ends_ok = 1;
            }
            _ret = (s1 == (NTSTATUS)0xC0000023 && s2 == (NTSTATUS)0x80000005 && s3 == 0 &&
                    rl1 == rl3 && rl2 == rl3 && rl3 == 4 + kni->NameLength && ends_ok) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "s1=0x%lx s2=0x%lx end=%d",
                     (unsigned long)(uint32_t)s1, (unsigned long)(uint32_t)s2, ends_ok);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (hNtk) RegCloseKey(hNtk);
    } else {
        p17_skip("p17.reg.ntqvk.basic_too_small", "no NtQueryKey/ValueKey");
        p17_skip("p17.reg.ntqvk.basic_overflow", "no NtQueryKey/ValueKey");
        p17_skip("p17.reg.ntqvk.basic_ok", "no NtQueryKey/ValueKey");
        p17_skip("p17.reg.ntqvk.full_overflow", "no NtQueryKey/ValueKey");
        p17_skip("p17.reg.ntqvk.full_ok", "no NtQueryKey/ValueKey");
        p17_skip("p17.reg.ntqvk.partial_too_small", "no NtQueryKey/ValueKey");
        p17_skip("p17.reg.ntqvk.partial_overflow", "no NtQueryKey/ValueKey");
        p17_skip("p17.reg.ntevk.enum_and_eof", "no NtQueryKey/ValueKey");
        p17_skip("p17.reg.ntqk.basic_split", "no NtQueryKey/ValueKey");
        p17_skip("p17.reg.ntqk.full_ok", "no NtQueryKey/ValueKey");
        p17_skip("p17.reg.ntqk.name_split", "no NtQueryKey/ValueKey");
    }

    RegCloseKey(hRoot);
    if (RegDeleteTreeW_) RegDeleteTreeW_(HKEY_CURRENT_USER, root_sub);
}

/* ================================================================== 5. p17.sec */

typedef struct {
    ACCESS_MASK DesiredAccess;
    PSID PrincipalSelfSid;
    POBJECT_TYPE_LIST ObjectTypeList;
    DWORD ObjectTypeListLength;
    PVOID OptionalArguments;
} P17_AUTHZ_REQUEST;

typedef struct {
    DWORD ResultListLength;
    PACCESS_MASK GrantedAccessMask;
    PDWORD SaclEvaluationResults;
    PDWORD Error;
} P17_AUTHZ_REPLY;

typedef struct {
    LPCWSTR pszAlgId;
    PUCHAR pbLabel;
    ULONG cbLabel;
} P17_BCRYPT_OAEP;

typedef struct {
    LPCWSTR pszAlgId;
    ULONG cbSalt;
} P17_BCRYPT_PSS;

typedef struct {
    LPCWSTR pszAlgId;
} P17_BCRYPT_PKCS1;

typedef struct {
    ULONG cbBuffer;
    ULONG BufferType;
    PVOID pvBuffer;
} P17_BCryptBuffer;

typedef struct {
    ULONG ulVersion;
    ULONG cBuffers;
    P17_BCryptBuffer *pBuffers;
} P17_BCryptBufferDesc;

typedef struct {
    DWORD cbData;
    BYTE *pbData;
} P17_CRYPTOAPI_BLOB;

typedef struct {
    LPSTR pszObjId;
    P17_CRYPTOAPI_BLOB Parameters;
} P17_CRYPT_ALG_ID;

typedef struct {
    DWORD dwCertEncodingType;
    BYTE *pbCertEncoded;
    DWORD cbCertEncoded;
    PVOID pCertInfo;
    PVOID hCertStore;
} P17_CERT_CONTEXT;

typedef struct {
    DWORD cUsageIdentifier;
    LPSTR *rgpszUsageIdentifier;
} P17_CTL_USAGE;

typedef struct {
    DWORD dwType;
    P17_CTL_USAGE Usage;
} P17_CERT_USAGE_MATCH;

typedef struct {
    DWORD cbSize;
    P17_CERT_USAGE_MATCH RequestedUsage;
} P17_CERT_CHAIN_PARA;

typedef struct {
    DWORD dwErrorStatus;
    DWORD dwInfoStatus;
} P17_CERT_TRUST_STATUS;

typedef struct {
    DWORD cbSize;
    P17_CERT_TRUST_STATUS TrustStatus;
} P17_CERT_CHAIN_CONTEXT_HDR;

typedef struct {
    DWORD cbSize;
    DWORD dwFlags;
    void *pvExtraPolicyPara;
} P17_CERT_CHAIN_POLICY_PARA;

typedef struct {
    DWORD cbSize;
    DWORD dwError;
    LONG lChainIndex;
    LONG lElementIndex;
    void *pvExtraPolicyStatus;
} P17_CERT_CHAIN_POLICY_STATUS;

typedef struct {
    DWORD cbSize;
    PVOID pCertInfo;
    ULONG_PTR hCryptProv;
    DWORD dwKeySpec;
    P17_CRYPT_ALG_ID HashAlgorithm;
    void *pvHashAuxInfo;
    DWORD cAuthAttr;
    PVOID rgAuthAttr;
    DWORD cUnauthAttr;
    PVOID rgUnauthAttr;
} P17_CMSG_SIGNER_ENCODE_INFO;

typedef struct {
    DWORD cbSize;
    DWORD cSigners;
    P17_CMSG_SIGNER_ENCODE_INFO *rgSigners;
    DWORD cCertEncoded;
    P17_CRYPTOAPI_BLOB *rgCertEncoded;
    DWORD cCrlEncoded;
    P17_CRYPTOAPI_BLOB *rgCrlEncoded;
} P17_CMSG_SIGNED_ENCODE_INFO;

typedef struct {
    ULONG_PTR dwLower;
    ULONG_PTR dwUpper;
} P17_SecHandle;

typedef struct {
    ULONG cbBuffer;
    ULONG BufferType;
    void *pvBuffer;
} P17_SecBuffer;

typedef struct {
    ULONG ulVersion;
    ULONG cBuffers;
    P17_SecBuffer *pBuffers;
} P17_SecBufferDesc;

typedef struct {
    ULONG cbMaxToken;
    ULONG cbMaxSignature;
    ULONG cbBlockSize;
    ULONG cbSecurityTrailer;
} P17_SecPkgContext_Sizes;

static void p17_sec_tokens_authz(void)
{
    P17_FN("advapi32.dll", BOOL, CreateRestrictedToken,
           (HANDLE, DWORD, DWORD, PSID_AND_ATTRIBUTES, DWORD, PLUID_AND_ATTRIBUTES, DWORD, PSID_AND_ATTRIBUTES, PHANDLE));
    P17_FN("advapi32.dll", BOOL, IsTokenRestricted, (HANDLE));

    HANDLE hTok = NULL;
    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID pWorldSid = NULL;
    OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &hTok);
    if (!hTok) OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ADJUST_PRIVILEGES, &hTok);
    AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &pWorldSid);

    /* ---- 1. Tokens & Restricted Tokens (11 probes) ---- */
    if (hTok && CreateRestrictedToken_ && IsTokenRestricted_) {
        PROBE_BEGIN("p17.sec.tok.restrict_disable_priv");
            HANDLE hr = NULL;
            BOOL ok = CreateRestrictedToken_(hTok, 0x1u /* DISABLE_MAX_PRIVILEGE */, 0, NULL, 0, NULL, 0, NULL, &hr);
            BOOL isr = ok ? IsTokenRestricted_(hr) : FALSE;
            if (hr) CloseHandle(hr);
            _ret = (ok && !isr) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "ok=%d isr=%d", ok ? 1 : 0, isr ? 1 : 0);
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.sec.tok.restrict_with_sid");
            HANDLE hr = NULL;
            SID_AND_ATTRIBUTES sa;
            sa.Sid = pWorldSid;
            sa.Attributes = 0;
            BOOL ok = CreateRestrictedToken_(hTok, 0x2u /* SANDBOX_INERT */, 0, NULL, 0, NULL, 1, &sa, &hr);
            BOOL isr = ok ? IsTokenRestricted_(hr) : FALSE;
            if (hr) CloseHandle(hr);
            _ret = (ok && isr) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "ok=%d isr=%d", ok ? 1 : 0, isr ? 1 : 0);
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.sec.tok.restrict_lua");
            HANDLE hr = NULL;
            BOOL ok = CreateRestrictedToken_(hTok, 0x4u /* LUA_TOKEN */, 0, NULL, 0, NULL, 0, NULL, &hr);
            if (hr) CloseHandle(hr);
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.sec.tok.is_restricted_normal");
            BOOL isr = IsTokenRestricted_(hTok);
            _ret = isr ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    } else {
        p17_skip("p17.sec.tok.restrict_disable_priv", "no CreateRestrictedToken");
        p17_skip("p17.sec.tok.restrict_with_sid", "no CreateRestrictedToken");
        p17_skip("p17.sec.tok.restrict_lua", "no CreateRestrictedToken");
        p17_skip("p17.sec.tok.is_restricted_normal", "no IsTokenRestricted");
    }

    if (hTok) {
        PROBE_BEGIN("p17.sec.tok.info_integrity");
            BYTE buf[128];
            DWORD rl = 0;
            BOOL ok = GetTokenInformation(hTok, (TOKEN_INFORMATION_CLASS)25 /* TokenIntegrityLevel */, buf, sizeof(buf), &rl);
            int valid = 0;
            if (ok) {
                const TOKEN_MANDATORY_LABEL *tml = (const TOKEN_MANDATORY_LABEL *)buf;
                if (tml->Label.Sid && IsValidSid(tml->Label.Sid) && *GetSidSubAuthorityCount(tml->Label.Sid) == 1) {
                    DWORD rid = *GetSidSubAuthority(tml->Label.Sid, 0);
                    if (rid <= 0x5000u) valid = 1;
                }
            }
            _ret = (ok && valid) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.sec.tok.info_elevation");
            DWORD elev = 99, etype = 99, rl1 = 0, rl2 = 0;
            BOOL o1 = GetTokenInformation(hTok, (TOKEN_INFORMATION_CLASS)20 /* TokenElevation */, &elev, sizeof(elev), &rl1);
            BOOL o2 = GetTokenInformation(hTok, (TOKEN_INFORMATION_CLASS)18 /* TokenElevationType */, &etype, sizeof(etype), &rl2);
            _ret = (o1 && o2 && (elev == 0 || elev == 1) && etype >= 1 && etype <= 3) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.sec.tok.info_appcontainer");
            DWORD is_ac = 99, rl1 = 0, rl2 = 0;
            BYTE acb[64];
            memset(acb, 0xCC, sizeof(acb));
            BOOL o1 = GetTokenInformation(hTok, (TOKEN_INFORMATION_CLASS)29 /* TokenIsAppContainer */, &is_ac, sizeof(is_ac), &rl1);
            BOOL o2 = GetTokenInformation(hTok, (TOKEN_INFORMATION_CLASS)31 /* TokenAppContainerSid */, acb, sizeof(acb), &rl2);
            PSID ac_sid = o2 ? *(PSID *)acb : (PSID)(uintptr_t)1u;
            _ret = (o1 && o2 && is_ac == 0 && ac_sid == NULL) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p17.sec.tok.info_stats_session");
            TOKEN_STATISTICS ts;
            DWORD sid = 0, rl1 = 0, rl2 = 0;
            memset(&ts, 0, sizeof(ts));
            BOOL o1 = GetTokenInformation(hTok, TokenStatistics, &ts, sizeof(ts), &rl1);
            BOOL o2 = GetTokenInformation(hTok, TokenSessionId, &sid, sizeof(sid), &rl2);
            _ret = (o1 && o2 && ts.TokenType == TokenPrimary && ts.GroupCount > 0 && rl2 == sizeof(DWORD)) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        {
            HANDLE hDup = NULL;
            DuplicateTokenEx(hTok, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, NULL, SecurityImpersonation, TokenImpersonation, &hDup);
            PROBE_BEGIN("p17.sec.tok.adjust_bogus_luid");
                TOKEN_PRIVILEGES tp;
                tp.PrivilegeCount = 1;
                tp.Privileges[0].Luid.LowPart = 0x7777u;
                tp.Privileges[0].Luid.HighPart = 0;
                tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
                BOOL ok = hDup ? AdjustTokenPrivileges(hDup, FALSE, &tp, 0, NULL, NULL) : FALSE;
                _ret = ok ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p17.sec.tok.adjust_valid_disable");
                TOKEN_PRIVILEGES tp;
                LUID luid;
                BOOL lok = LookupPrivilegeValueW(NULL, L"SeChangeNotifyPrivilege", &luid);
                tp.PrivilegeCount = 1;
                tp.Privileges[0].Luid = luid;
                tp.Privileges[0].Attributes = 0;
                SetLastError(GLE_SENTINEL);
                BOOL ok = (hDup && lok) ? AdjustTokenPrivileges(hDup, FALSE, &tp, 0, NULL, NULL) : FALSE;
                _ret = ok ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p17.sec.tok.adjust_disable_all");
                BOOL ok = hDup ? AdjustTokenPrivileges(hDup, TRUE, NULL, 0, NULL, NULL) : FALSE;
                _ret = ok ? 1u : 0u;
            PROBE_END();
            if (hDup) CloseHandle(hDup);
        }
    } else {
        p17_skip("p17.sec.tok.info_integrity", "no process token");
        p17_skip("p17.sec.tok.info_elevation", "no process token");
        p17_skip("p17.sec.tok.info_appcontainer", "no process token");
        p17_skip("p17.sec.tok.info_stats_session", "no process token");
        p17_skip("p17.sec.tok.adjust_bogus_luid", "no process token");
        p17_skip("p17.sec.tok.adjust_valid_disable", "no process token");
        p17_skip("p17.sec.tok.adjust_disable_all", "no process token");
    }

    /* ---- 2. authz.dll (6 probes) ---- */
    {
        P17_FN("authz.dll", BOOL, AuthzInitializeResourceManager, (DWORD, PVOID, PVOID, PVOID, PCWSTR, HANDLE *));
        P17_FN("authz.dll", BOOL, AuthzInitializeContextFromToken, (DWORD, HANDLE, HANDLE, PLARGE_INTEGER, LUID, PVOID, HANDLE *));
        P17_FN("authz.dll", BOOL, AuthzAccessCheck, (DWORD, HANDLE, P17_AUTHZ_REQUEST *, HANDLE, PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR *, DWORD, P17_AUTHZ_REPLY *, HANDLE *));
        P17_FN("authz.dll", BOOL, AuthzGetInformationFromContext, (HANDLE, DWORD, DWORD, PDWORD, PVOID));
        P17_FN("authz.dll", BOOL, AuthzFreeContext, (HANDLE));
        P17_FN("authz.dll", BOOL, AuthzFreeResourceManager, (HANDLE));

        if (AuthzInitializeResourceManager_ && AuthzInitializeContextFromToken_ && AuthzAccessCheck_ &&
            AuthzGetInformationFromContext_ && AuthzFreeContext_ && AuthzFreeResourceManager_ && hTok && pWorldSid) {
            HANDLE hRm = NULL, hCtx = NULL;
            LUID zero_luid = {0, 0};

            PROBE_BEGIN("p17.sec.authz.init_rm");
                BOOL ok = AuthzInitializeResourceManager_(1u /* AUTHZ_RM_FLAG_NO_AUDIT */, NULL, NULL, NULL, L"p17rm", &hRm);
                _ret = ok ? 1u : 0u;
                if (ok) SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.sec.authz.ctx_from_token");
                BOOL ok = hRm ? AuthzInitializeContextFromToken_(0, hTok, hRm, NULL, zero_luid, NULL, &hCtx) : FALSE;
                _ret = ok ? 1u : 0u;
                if (ok) SetLastError(GLE_SENTINEL);
            PROBE_END();

            /* Build SD with Everyone allow 0x3, then Everyone deny 0x2 + allow 0x3 */
            {
                SECURITY_DESCRIPTOR sd;
                BYTE acl_buf[256];
                PACL pAcl = (PACL)acl_buf;
                InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
                SetSecurityDescriptorOwner(&sd, pWorldSid, FALSE);
                SetSecurityDescriptorGroup(&sd, pWorldSid, FALSE);
                InitializeAcl(pAcl, sizeof(acl_buf), ACL_REVISION);
                AddAccessAllowedAce(pAcl, ACL_REVISION, 0x0003u, pWorldSid);
                SetSecurityDescriptorDacl(&sd, TRUE, pAcl, FALSE);

                PROBE_BEGIN("p17.sec.authz.check_grant");
                    P17_AUTHZ_REQUEST req;
                    P17_AUTHZ_REPLY rep;
                    ACCESS_MASK granted = 0;
                    DWORD err = 0xdead;
                    memset(&req, 0, sizeof(req));
                    req.DesiredAccess = 0x0001u;
                    memset(&rep, 0, sizeof(rep));
                    rep.ResultListLength = 1;
                    rep.GrantedAccessMask = &granted;
                    rep.Error = &err;
                    BOOL ok = hCtx ? AuthzAccessCheck_(0, hCtx, &req, NULL, &sd, NULL, 0, &rep, NULL) : FALSE;
                    _ret = (ok && err == 0 && granted == 0x0001u) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "err=%lu gr=0x%lx", (unsigned long)err, (unsigned long)granted);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                InitializeAcl(pAcl, sizeof(acl_buf), ACL_REVISION);
                AddAccessDeniedAce(pAcl, ACL_REVISION, 0x0002u, pWorldSid);
                AddAccessAllowedAce(pAcl, ACL_REVISION, 0x0003u, pWorldSid);
                SetSecurityDescriptorDacl(&sd, TRUE, pAcl, FALSE);

                PROBE_BEGIN("p17.sec.authz.check_deny");
                    P17_AUTHZ_REQUEST req;
                    P17_AUTHZ_REPLY rep;
                    ACCESS_MASK granted = 0xFF;
                    DWORD err = 0;
                    memset(&req, 0, sizeof(req));
                    req.DesiredAccess = 0x0002u;
                    memset(&rep, 0, sizeof(rep));
                    rep.ResultListLength = 1;
                    rep.GrantedAccessMask = &granted;
                    rep.Error = &err;
                    BOOL ok = hCtx ? AuthzAccessCheck_(0, hCtx, &req, NULL, &sd, NULL, 0, &rep, NULL) : FALSE;
                    _ret = (ok && err == ERROR_ACCESS_DENIED && granted == 0) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "err=%lu gr=0x%lx", (unsigned long)err, (unsigned long)granted);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();
            }

            PROBE_BEGIN("p17.sec.authz.get_info_user_sid");
                BYTE ibuf[256];
                DWORD need = 0;
                BOOL o1 = hCtx ? AuthzGetInformationFromContext_(hCtx, 1 /* UserSid */, 0, &need, NULL) : FALSE;
                DWORD g1 = o1 ? 0 : GetLastError();
                BOOL o2 = (hCtx && need > 0 && need <= sizeof(ibuf)) ? AuthzGetInformationFromContext_(hCtx, 1, need, &need, ibuf) : FALSE;
                const TOKEN_USER *tu = (const TOKEN_USER *)ibuf;
                _ret = (!o1 && g1 == ERROR_INSUFFICIENT_BUFFER && o2 && tu->User.Sid && IsValidSid(tu->User.Sid)) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "g1=0x%lx o2=%d", (unsigned long)g1, o2 ? 1 : 0);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.sec.authz.get_info_bad_class");
                DWORD need = 0;
                BOOL ok = hCtx ? AuthzGetInformationFromContext_(hCtx, 999, 0, &need, NULL) : FALSE;
                _ret = ok ? 1u : 0u;
                if (ok) SetLastError(GLE_SENTINEL);
            PROBE_END();

            if (hCtx) AuthzFreeContext_(hCtx);
            if (hRm) AuthzFreeResourceManager_(hRm);
        } else {
            p17_skip("p17.sec.authz.init_rm", "no authz.dll");
            p17_skip("p17.sec.authz.ctx_from_token", "no authz.dll");
            p17_skip("p17.sec.authz.check_grant", "no authz.dll");
            p17_skip("p17.sec.authz.check_deny", "no authz.dll");
            p17_skip("p17.sec.authz.get_info_user_sid", "no authz.dll");
            p17_skip("p17.sec.authz.get_info_bad_class", "no authz.dll");
        }
    }

    if (pWorldSid) FreeSid(pWorldSid);
    if (hTok) CloseHandle(hTok);
}

static void p17_sec_bcrypt_ncrypt(void)
{
    /* ---- 3. bcrypt.dll Extended (13 probes) ---- */
    {
        P17_FN("bcrypt.dll", NTSTATUS, BCryptOpenAlgorithmProvider, (PVOID *, LPCWSTR, LPCWSTR, ULONG));
        P17_FN("bcrypt.dll", NTSTATUS, BCryptCloseAlgorithmProvider, (PVOID, ULONG));
        P17_FN("bcrypt.dll", NTSTATUS, BCryptGenerateKeyPair, (PVOID, PVOID *, ULONG, ULONG));
        P17_FN("bcrypt.dll", NTSTATUS, BCryptFinalizeKeyPair, (PVOID, ULONG));
        P17_FN("bcrypt.dll", NTSTATUS, BCryptDestroyKey, (PVOID));
        P17_FN("bcrypt.dll", NTSTATUS, BCryptEncrypt, (PVOID, PUCHAR, ULONG, PVOID, PUCHAR, ULONG, PUCHAR, ULONG, ULONG *, ULONG));
        P17_FN("bcrypt.dll", NTSTATUS, BCryptDecrypt, (PVOID, PUCHAR, ULONG, PVOID, PUCHAR, ULONG, PUCHAR, ULONG, ULONG *, ULONG));
        P17_FN("bcrypt.dll", NTSTATUS, BCryptSignHash, (PVOID, PVOID, PUCHAR, ULONG, PUCHAR, ULONG, ULONG *, ULONG));
        P17_FN("bcrypt.dll", NTSTATUS, BCryptVerifySignature, (PVOID, PVOID, PUCHAR, ULONG, PUCHAR, ULONG, ULONG));
        P17_FN("bcrypt.dll", NTSTATUS, BCryptExportKey, (PVOID, PVOID, LPCWSTR, PUCHAR, ULONG, ULONG *, ULONG));
        P17_FN("bcrypt.dll", NTSTATUS, BCryptImportKeyPair, (PVOID, PVOID, LPCWSTR, PVOID *, PUCHAR, ULONG, ULONG));
        P17_FN("bcrypt.dll", NTSTATUS, BCryptDeriveKeyPBKDF2, (PVOID, PUCHAR, ULONG, PUCHAR, ULONG, ULONGLONG, PUCHAR, ULONG, ULONG));
        P17_FN("bcrypt.dll", NTSTATUS, BCryptGenerateSymmetricKey, (PVOID, PVOID *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG));
        P17_FN("bcrypt.dll", NTSTATUS, BCryptSetProperty, (PVOID, LPCWSTR, PUCHAR, ULONG, ULONG));
        P17_FN("bcrypt.dll", NTSTATUS, BCryptKeyDerivation, (PVOID, P17_BCryptBufferDesc *, PUCHAR, ULONG, ULONG *, ULONG));

        if (BCryptOpenAlgorithmProvider_ && BCryptGenerateKeyPair_ && BCryptFinalizeKeyPair_ &&
            BCryptEncrypt_ && BCryptDecrypt_ && BCryptSignHash_ && BCryptVerifySignature_ &&
            BCryptExportKey_ && BCryptImportKeyPair_ && BCryptDestroyKey_ && BCryptCloseAlgorithmProvider_) {
            PVOID hRsa = NULL, hKey = NULL;
            UCHAR digest[32];
            UCHAR pkcs_sig[512];
            ULONG pkcs_sig_len = 0;
            int i;
            for (i = 0; i < 32; i++) digest[i] = (UCHAR)(0xA0u + i);

            PROBE_BEGIN("p17.sec.bcrypt.rsa_keygen");
                NTSTATUS s1 = BCryptOpenAlgorithmProvider_(&hRsa, L"RSA", NULL, 0);
                NTSTATUS s2 = (s1 == 0) ? BCryptGenerateKeyPair_(hRsa, &hKey, 2048, 0) : s1;
                NTSTATUS s3 = (s2 == 0) ? BCryptFinalizeKeyPair_(hKey, 0) : s2;
                _ret = (uint32_t)s3;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            if (hKey) {
                UCHAR pt[] = "BCRYPT_OAEP_SECRET_PAYLOAD";
                UCHAR ct[512], dec[512];
                ULONG ct_len = 0, dec_len = 0;
                P17_BCRYPT_OAEP oaep = { L"SHA256", NULL, 0 };

                PROBE_BEGIN("p17.sec.bcrypt.rsa_oaep_roundtrip");
                    NTSTATUS se = BCryptEncrypt_(hKey, pt, sizeof(pt) - 1, &oaep, NULL, 0, ct, sizeof(ct), &ct_len, 0x4u /* BCRYPT_PAD_OAEP */);
                    NTSTATUS sd = (se == 0) ? BCryptDecrypt_(hKey, ct, ct_len, &oaep, NULL, 0, dec, sizeof(dec), &dec_len, 0x4u) : se;
                    _ret = (se == 0 && sd == 0 && dec_len == sizeof(pt) - 1 && memcmp(dec, pt, dec_len) == 0) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "se=0x%lx sd=0x%lx", (unsigned long)(uint32_t)se, (unsigned long)(uint32_t)sd);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p17.sec.bcrypt.rsa_oaep_tamper");
                    if (ct_len > 0) ct[ct_len / 2] ^= 0x01u;
                    _ret = (uint32_t)BCryptDecrypt_(hKey, ct, ct_len, &oaep, NULL, 0, dec, sizeof(dec), &dec_len, 0x4u);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                {
                    P17_BCRYPT_PSS pss = { L"SHA256", 32 };
                    UCHAR sig[512];
                    ULONG sl = 0;
                    PROBE_BEGIN("p17.sec.bcrypt.rsa_pss_sign_verify");
                        NTSTATUS ss = BCryptSignHash_(hKey, &pss, digest, 32, sig, sizeof(sig), &sl, 0x8u /* BCRYPT_PAD_PSS */);
                        NTSTATUS sv = (ss == 0) ? BCryptVerifySignature_(hKey, &pss, digest, 32, sig, sl, 0x8u) : ss;
                        _ret = (uint32_t)sv;
                        SetLastError(GLE_SENTINEL);
                    PROBE_END();

                    PROBE_BEGIN("p17.sec.bcrypt.rsa_pss_tamper");
                        if (sl > 0) sig[0] ^= 0x80u;
                        _ret = (uint32_t)BCryptVerifySignature_(hKey, &pss, digest, 32, sig, sl, 0x8u);
                        SetLastError(GLE_SENTINEL);
                    PROBE_END();
                }

                {
                    P17_BCRYPT_PKCS1 pk1 = { L"SHA256" };
                    PROBE_BEGIN("p17.sec.bcrypt.rsa_pkcs1_sign_verify");
                        NTSTATUS ss = BCryptSignHash_(hKey, &pk1, digest, 32, pkcs_sig, sizeof(pkcs_sig), &pkcs_sig_len, 0x2u /* BCRYPT_PAD_PKCS1 */);
                        NTSTATUS sv = (ss == 0) ? BCryptVerifySignature_(hKey, &pk1, digest, 32, pkcs_sig, pkcs_sig_len, 0x2u) : ss;
                        UCHAR bad_d[32];
                        memcpy(bad_d, digest, 32);
                        bad_d[0] ^= 1u;
                        NTSTATUS st = (sv == 0) ? BCryptVerifySignature_(hKey, &pk1, bad_d, 32, pkcs_sig, pkcs_sig_len, 0x2u) : 0;
                        _ret = (ss == 0 && sv == 0 && st == (NTSTATUS)0xC000A000) ? 1u : 0u;
                        snprintf(_extra, sizeof(_extra), "st=0x%lx", (unsigned long)(uint32_t)st);
                        SetLastError(GLE_SENTINEL);
                    PROBE_END();

                    PROBE_BEGIN("p17.sec.bcrypt.rsa_export_import");
                        UCHAR blob[1024];
                        ULONG bl = 0;
                        PVOID hPub = NULL;
                        NTSTATUS se = BCryptExportKey_(hKey, NULL, L"RSAPUBLICBLOB", blob, sizeof(blob), &bl, 0);
                        NTSTATUS si = (se == 0) ? BCryptImportKeyPair_(hRsa, NULL, L"RSAPUBLICBLOB", &hPub, blob, bl, 0) : se;
                        NTSTATUS sv = (si == 0 && pkcs_sig_len > 0) ? BCryptVerifySignature_(hPub, &pk1, digest, 32, pkcs_sig, pkcs_sig_len, 0x2u) : si;
                        if (hPub) BCryptDestroyKey_(hPub);
                        _ret = (uint32_t)sv;
                        SetLastError(GLE_SENTINEL);
                    PROBE_END();
                }

                BCryptDestroyKey_(hKey);
            } else {
                p17_skip("p17.sec.bcrypt.rsa_oaep_roundtrip", "keygen failed");
                p17_skip("p17.sec.bcrypt.rsa_oaep_tamper", "keygen failed");
                p17_skip("p17.sec.bcrypt.rsa_pss_sign_verify", "keygen failed");
                p17_skip("p17.sec.bcrypt.rsa_pss_tamper", "keygen failed");
                p17_skip("p17.sec.bcrypt.rsa_pkcs1_sign_verify", "keygen failed");
                p17_skip("p17.sec.bcrypt.rsa_export_import", "keygen failed");
            }
            if (hRsa) BCryptCloseAlgorithmProvider_(hRsa, 0);

            /* PBKDF2 RFC 6070 */
            if (BCryptDeriveKeyPBKDF2_) {
                PROBE_BEGIN("p17.sec.bcrypt.pbkdf2_rfc6070");
                    static const UCHAR exp1[20] = {
                        0x0c,0x60,0xc8,0x0f,0x96,0x1f,0x0e,0x71,0xf3,0xa9,
                        0xb5,0x24,0xaf,0x60,0x12,0x06,0x2f,0xe0,0x37,0xa6
                    };
                    static const UCHAR exp2[20] = {
                        0xea,0x6c,0x01,0x4d,0xc7,0x2d,0x6f,0x8c,0xcd,0x1e,
                        0xd9,0x2a,0xce,0x1d,0x41,0xf0,0xd8,0xde,0x89,0x57
                    };
                    PVOID hPrf = NULL;
                    UCHAR dk1[20], dk2[20];
                    NTSTATUS s0 = BCryptOpenAlgorithmProvider_(&hPrf, L"SHA1", NULL, 0x8u /* BCRYPT_ALG_HANDLE_HMAC_FLAG */);
                    NTSTATUS s1 = (s0 == 0) ? BCryptDeriveKeyPBKDF2_(hPrf, (PUCHAR)"password", 8, (PUCHAR)"salt", 4, 1, dk1, 20, 0) : s0;
                    NTSTATUS s2 = (s1 == 0) ? BCryptDeriveKeyPBKDF2_(hPrf, (PUCHAR)"password", 8, (PUCHAR)"salt", 4, 2, dk2, 20, 0) : s1;
                    if (hPrf) BCryptCloseAlgorithmProvider_(hPrf, 0);
                    _ret = (s1 == 0 && s2 == 0 && memcmp(dk1, exp1, 20) == 0 && memcmp(dk2, exp2, 20) == 0) ? 1u : 0u;
                    SetLastError(GLE_SENTINEL);
                PROBE_END();
            } else {
                p17_skip("p17.sec.bcrypt.pbkdf2_rfc6070", "no BCryptDeriveKeyPBKDF2");
            }

            /* HKDF RFC 5869 TC1 */
            if (BCryptGenerateSymmetricKey_ && BCryptSetProperty_ && BCryptKeyDerivation_) {
                PROBE_BEGIN("p17.sec.bcrypt.hkdf_rfc5869");
                    static const UCHAR exp_okm[42] = {
                        0x3c,0xb2,0x5f,0x25,0xfa,0xac,0xd5,0x7a,0x90,0x43,0x4f,0x64,0xd0,0x36,0x2f,0x2a,
                        0x2d,0x2d,0x0a,0x90,0xcf,0x1a,0x5a,0x4c,0x5d,0xb0,0x2d,0x56,0xec,0xc4,0xc5,0xbf,
                        0x34,0x00,0x72,0x08,0xd5,0xb8,0x87,0x18,0x58,0x65
                    };
                    UCHAR ikm[22], salt[13], info[10], okm[42];
                    PVOID hAlg = NULL, hHk = NULL;
                    ULONG cb = 0;
                    memset(ikm, 0x0b, sizeof(ikm));
                    for (i = 0; i < 13; i++) salt[i] = (UCHAR)i;
                    for (i = 0; i < 10; i++) info[i] = (UCHAR)(0xf0 + i);
                    NTSTATUS st = BCryptOpenAlgorithmProvider_(&hAlg, L"HKDF", NULL, 0);
                    if (st == 0) st = BCryptGenerateSymmetricKey_(hAlg, &hHk, NULL, 0, ikm, sizeof(ikm), 0);
                    if (st == 0) st = BCryptSetProperty_(hHk, L"HkdfHashAlgorithm", (PUCHAR)L"SHA256", sizeof(L"SHA256"), 0);
                    if (st == 0) st = BCryptSetProperty_(hHk, L"HkdfSaltAndFinalize", salt, sizeof(salt), 0);
                    if (st == 0) {
                        P17_BCryptBuffer pbuf = { sizeof(info), 0x14u /* KDF_HKDF_INFO */, info };
                        P17_BCryptBufferDesc desc = { 0, 1, &pbuf };
                        st = BCryptKeyDerivation_(hHk, &desc, okm, sizeof(okm), &cb, 0);
                    }
                    if (hHk) BCryptDestroyKey_(hHk);
                    if (hAlg) BCryptCloseAlgorithmProvider_(hAlg, 0);
                    _ret = (st == 0 && cb == 42 && memcmp(okm, exp_okm, 42) == 0) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "st=0x%lx", (unsigned long)(uint32_t)st);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();
            } else {
                p17_skip("p17.sec.bcrypt.hkdf_rfc5869", "no BCryptKeyDerivation");
            }

            /* AES-CBC padding & block-size errors + AES-ECB FIPS-197 vector */
            if (BCryptGenerateSymmetricKey_ && BCryptSetProperty_) {
                PVOID hAes = NULL, hK = NULL;
                UCHAR key[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
                UCHAR iv1[16], iv2[16];
                UCHAR pt[20] = "19_BYTE_AES_CBC_MSG";
                UCHAR ct[64], dec[64];
                ULONG ctl = 0, dl = 0;

                BCryptOpenAlgorithmProvider_(&hAes, L"AES", NULL, 0);
                if (hAes) {
                    BCryptSetProperty_(hAes, L"ChainingMode", (PUCHAR)L"ChainingModeCBC", sizeof(L"ChainingModeCBC"), 0);
                    BCryptGenerateSymmetricKey_(hAes, &hK, NULL, 0, key, 16, 0);
                }

                PROBE_BEGIN("p17.sec.bcrypt.aes_cbc_pad_roundtrip");
                    memset(iv1, 0x11, 16);
                    memset(iv2, 0x11, 16);
                    NTSTATUS se = hK ? BCryptEncrypt_(hK, pt, 19, NULL, iv1, 16, ct, sizeof(ct), &ctl, 1u /* BCRYPT_BLOCK_PADDING */) : -1;
                    NTSTATUS sd = (se == 0) ? BCryptDecrypt_(hK, ct, ctl, NULL, iv2, 16, dec, sizeof(dec), &dl, 1u) : se;
                    _ret = (se == 0 && sd == 0 && ctl == 32 && dl == 19 && memcmp(dec, pt, 19) == 0) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "ctl=%lu dl=%lu", (unsigned long)ctl, (unsigned long)dl);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p17.sec.bcrypt.aes_cbc_nopad_badlen");
                    memset(iv1, 0x11, 16);
                    ULONG cl = 0;
                    _ret = (uint32_t)(hK ? BCryptEncrypt_(hK, pt, 19, NULL, iv1, 16, dec, sizeof(dec), &cl, 0) : -1);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p17.sec.bcrypt.aes_cbc_bad_pad_decrypt");
                    UCHAR bad_ct[32];
                    memset(iv2, 0x11, 16);
                    memcpy(bad_ct, ct, 32);
                    bad_ct[31] ^= 0xFFu;
                    _ret = (uint32_t)(hK ? BCryptDecrypt_(hK, bad_ct, 32, NULL, iv2, 16, dec, sizeof(dec), &dl, 1u) : -1);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();
                if (hK) { BCryptDestroyKey_(hK); hK = NULL; }

                PROBE_BEGIN("p17.sec.bcrypt.aes_ecb_roundtrip");
                    static const UCHAR fips_pt[16] = {
                        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
                    };
                    static const UCHAR fips_ct[16] = {
                        0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a
                    };
                    UCHAR out_ct[16], out_pt[16];
                    ULONG o1 = 0, o2 = 0;
                    NTSTATUS st = hAes ? BCryptSetProperty_(hAes, L"ChainingMode", (PUCHAR)L"ChainingModeECB", sizeof(L"ChainingModeECB"), 0) : -1;
                    if (st == 0) st = BCryptGenerateSymmetricKey_(hAes, &hK, NULL, 0, key, 16, 0);
                    if (st == 0) st = BCryptEncrypt_(hK, (PUCHAR)fips_pt, 16, NULL, NULL, 0, out_ct, 16, &o1, 0);
                    if (st == 0) st = BCryptDecrypt_(hK, out_ct, 16, NULL, NULL, 0, out_pt, 16, &o2, 0);
                    if (hK) BCryptDestroyKey_(hK);
                    _ret = (st == 0 && o1 == 16 && o2 == 16 &&
                            memcmp(out_ct, fips_ct, 16) == 0 && memcmp(out_pt, fips_pt, 16) == 0) ? 1u : 0u;
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                if (hAes) BCryptCloseAlgorithmProvider_(hAes, 0);
            } else {
                p17_skip("p17.sec.bcrypt.aes_cbc_pad_roundtrip", "no BCryptGenerateSymmetricKey");
                p17_skip("p17.sec.bcrypt.aes_cbc_nopad_badlen", "no BCryptGenerateSymmetricKey");
                p17_skip("p17.sec.bcrypt.aes_cbc_bad_pad_decrypt", "no BCryptGenerateSymmetricKey");
                p17_skip("p17.sec.bcrypt.aes_ecb_roundtrip", "no BCryptGenerateSymmetricKey");
            }
        } else {
            p17_skip("p17.sec.bcrypt.rsa_keygen", "no bcrypt.dll");
            p17_skip("p17.sec.bcrypt.rsa_oaep_roundtrip", "no bcrypt.dll");
            p17_skip("p17.sec.bcrypt.rsa_oaep_tamper", "no bcrypt.dll");
            p17_skip("p17.sec.bcrypt.rsa_pss_sign_verify", "no bcrypt.dll");
            p17_skip("p17.sec.bcrypt.rsa_pss_tamper", "no bcrypt.dll");
            p17_skip("p17.sec.bcrypt.rsa_pkcs1_sign_verify", "no bcrypt.dll");
            p17_skip("p17.sec.bcrypt.rsa_export_import", "no bcrypt.dll");
            p17_skip("p17.sec.bcrypt.pbkdf2_rfc6070", "no bcrypt.dll");
            p17_skip("p17.sec.bcrypt.hkdf_rfc5869", "no bcrypt.dll");
            p17_skip("p17.sec.bcrypt.aes_cbc_pad_roundtrip", "no bcrypt.dll");
            p17_skip("p17.sec.bcrypt.aes_cbc_nopad_badlen", "no bcrypt.dll");
            p17_skip("p17.sec.bcrypt.aes_cbc_bad_pad_decrypt", "no bcrypt.dll");
            p17_skip("p17.sec.bcrypt.aes_ecb_roundtrip", "no bcrypt.dll");
        }
    }

    /* ---- 4. ncrypt.dll Ephemeral (pszKeyName = NULL) (6 probes) ---- */
    {
        P17_FN("ncrypt.dll", LONG, NCryptOpenStorageProvider, (ULONG_PTR *, LPCWSTR, DWORD));
        P17_FN("ncrypt.dll", LONG, NCryptCreatePersistedKey, (ULONG_PTR, ULONG_PTR *, LPCWSTR, LPCWSTR, DWORD, DWORD));
        P17_FN("ncrypt.dll", LONG, NCryptFinalizeKey, (ULONG_PTR, DWORD));
        P17_FN("ncrypt.dll", LONG, NCryptSignHash, (ULONG_PTR, PVOID, PBYTE, DWORD, PBYTE, DWORD, DWORD *, DWORD));
        P17_FN("ncrypt.dll", LONG, NCryptVerifySignature, (ULONG_PTR, PVOID, PBYTE, DWORD, PBYTE, DWORD, DWORD));
        P17_FN("ncrypt.dll", LONG, NCryptGetProperty, (ULONG_PTR, LPCWSTR, PBYTE, DWORD, DWORD *, DWORD));
        P17_FN("ncrypt.dll", LONG, NCryptExportKey, (ULONG_PTR, ULONG_PTR, LPCWSTR, PVOID, PBYTE, DWORD, DWORD *, DWORD));
        P17_FN("ncrypt.dll", LONG, NCryptFreeObject, (ULONG_PTR));

        if (NCryptOpenStorageProvider_ && NCryptCreatePersistedKey_ && NCryptFinalizeKey_ &&
            NCryptSignHash_ && NCryptVerifySignature_ && NCryptGetProperty_ && NCryptExportKey_ && NCryptFreeObject_) {
            ULONG_PTR hProv = 0, hRsa = 0, hEc = 0;
            BYTE hash[32];
            int i;
            for (i = 0; i < 32; i++) hash[i] = (BYTE)(0x30 + i);

            PROBE_BEGIN("p17.sec.ncrypt.open_prov");
                _ret = (uint32_t)NCryptOpenStorageProvider_(&hProv, L"Microsoft Software Key Storage Provider", 0);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            if (hProv) {
                PROBE_BEGIN("p17.sec.ncrypt.rsa_ephemeral_sign");
                    P17_BCRYPT_PKCS1 pk1 = { L"SHA256" };
                    BYTE sig[512];
                    DWORD sl = 0;
                    LONG s1 = NCryptCreatePersistedKey_(hProv, &hRsa, L"RSA", NULL, 0, 0);
                    LONG s2 = (s1 == 0) ? NCryptFinalizeKey_(hRsa, 0) : s1;
                    LONG s3 = (s2 == 0) ? NCryptSignHash_(hRsa, &pk1, hash, 32, sig, sizeof(sig), &sl, 0x2u /* BCRYPT_PAD_PKCS1 */) : s2;
                    LONG s4 = (s3 == 0) ? NCryptVerifySignature_(hRsa, &pk1, hash, 32, sig, sl, 0x2u) : s3;
                    if (s4 == 0 && sl > 0) sig[0] ^= 0x01u;
                    LONG s5 = (s4 == 0) ? NCryptVerifySignature_(hRsa, &pk1, hash, 32, sig, sl, 0x2u) : 0;
                    _ret = (s4 == 0 && s5 != 0) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "s4=0x%lx s5=0x%lx", (unsigned long)(uint32_t)s4, (unsigned long)(uint32_t)s5);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p17.sec.ncrypt.rsa_getprop_export");
                    WCHAR alg[32] = {0};
                    DWORD len_bits = 0, cb1 = 0, cb2 = 0, cbe = 0;
                    BYTE pub[1024];
                    LONG p1 = hRsa ? NCryptGetProperty_(hRsa, L"Algorithm Name", (PBYTE)alg, sizeof(alg), &cb1, 0) : -1;
                    LONG p2 = hRsa ? NCryptGetProperty_(hRsa, L"Length", (PBYTE)&len_bits, sizeof(len_bits), &cb2, 0) : -1;
                    LONG pe = hRsa ? NCryptExportKey_(hRsa, 0, L"RSAPUBLICBLOB", NULL, pub, sizeof(pub), &cbe, 0) : -1;
                    _ret = (p1 == 0 && wcscmp(alg, L"RSA") == 0 && p2 == 0 && len_bits >= 1024 && pe == 0 && cbe > 24) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "bits=%lu", (unsigned long)len_bits);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();
                if (hRsa) NCryptFreeObject_(hRsa);

                PROBE_BEGIN("p17.sec.ncrypt.ecdsa_p256_sign");
                    BYTE sig[128];
                    DWORD sl = 0;
                    LONG s1 = NCryptCreatePersistedKey_(hProv, &hEc, L"ECDSA_P256", NULL, 0, 0);
                    LONG s2 = (s1 == 0) ? NCryptFinalizeKey_(hEc, 0) : s1;
                    LONG s3 = (s2 == 0) ? NCryptSignHash_(hEc, NULL, hash, 32, sig, sizeof(sig), &sl, 0) : s2;
                    LONG s4 = (s3 == 0) ? NCryptVerifySignature_(hEc, NULL, hash, 32, sig, sl, 0) : s3;
                    if (s4 == 0 && sl > 0) sig[0] ^= 0x01u;
                    LONG s5 = (s4 == 0) ? NCryptVerifySignature_(hEc, NULL, hash, 32, sig, sl, 0) : 0;
                    _ret = (s4 == 0 && sl == 64 && s5 != 0) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "sl=%lu s5=0x%lx", (unsigned long)sl, (unsigned long)(uint32_t)s5);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p17.sec.ncrypt.ecdsa_export");
                    BYTE pub[128];
                    DWORD cbe = 0;
                    LONG pe = hEc ? NCryptExportKey_(hEc, 0, L"ECCPUBLICBLOB", NULL, pub, sizeof(pub), &cbe, 0) : -1;
                    _ret = (pe == 0 && cbe == 72) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "pe=0x%lx cb=%lu", (unsigned long)(uint32_t)pe, (unsigned long)cbe);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();
                if (hEc) NCryptFreeObject_(hEc);

                PROBE_BEGIN("p17.sec.ncrypt.bad_alg");
                    ULONG_PTR hb = 0;
                    _ret = (uint32_t)NCryptCreatePersistedKey_(hProv, &hb, L"NO_SUCH_ALG_P17", NULL, 0, 0);
                    if (hb) NCryptFreeObject_(hb);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                NCryptFreeObject_(hProv);
            } else {
                p17_skip("p17.sec.ncrypt.rsa_ephemeral_sign", "open prov failed");
                p17_skip("p17.sec.ncrypt.rsa_getprop_export", "open prov failed");
                p17_skip("p17.sec.ncrypt.ecdsa_p256_sign", "open prov failed");
                p17_skip("p17.sec.ncrypt.ecdsa_export", "open prov failed");
                p17_skip("p17.sec.ncrypt.bad_alg", "open prov failed");
            }
        } else {
            p17_skip("p17.sec.ncrypt.open_prov", "no ncrypt.dll");
            p17_skip("p17.sec.ncrypt.rsa_ephemeral_sign", "no ncrypt.dll");
            p17_skip("p17.sec.ncrypt.rsa_getprop_export", "no ncrypt.dll");
            p17_skip("p17.sec.ncrypt.ecdsa_p256_sign", "no ncrypt.dll");
            p17_skip("p17.sec.ncrypt.ecdsa_export", "no ncrypt.dll");
            p17_skip("p17.sec.ncrypt.bad_alg", "no ncrypt.dll");
        }
    }
}

static void p17_sec_cert_cat_sspi(void)
{
    /* ---- 5. crypt32.dll & wintrust.dll (8 probes) ---- */
    {
        P17_FN("advapi32.dll", BOOL, CryptAcquireContextW, (ULONG_PTR *, LPCWSTR, LPCWSTR, DWORD, DWORD));
        P17_FN("advapi32.dll", BOOL, CryptGenKey, (ULONG_PTR, DWORD, DWORD, ULONG_PTR *));
        P17_FN("advapi32.dll", BOOL, CryptDestroyKey, (ULONG_PTR));
        P17_FN("advapi32.dll", BOOL, CryptReleaseContext, (ULONG_PTR, DWORD));
        P17_FN("crypt32.dll", BOOL, CertStrToNameW, (DWORD, LPCWSTR, DWORD, PVOID, BYTE *, DWORD *, LPCWSTR *));
        P17_FN("crypt32.dll", P17_CERT_CONTEXT *, CertCreateSelfSignCertificate, (ULONG_PTR, P17_CRYPTOAPI_BLOB *, DWORD, PVOID, P17_CRYPT_ALG_ID *, PSYSTEMTIME, PSYSTEMTIME, PVOID));
        P17_FN("crypt32.dll", BOOL, CertFreeCertificateContext, (const P17_CERT_CONTEXT *));
        P17_FN("crypt32.dll", BOOL, CertGetCertificateChain, (PVOID, const P17_CERT_CONTEXT *, LPFILETIME, PVOID, P17_CERT_CHAIN_PARA *, DWORD, PVOID, const P17_CERT_CHAIN_CONTEXT_HDR **));
        P17_FN("crypt32.dll", BOOL, CertVerifyCertificateChainPolicy, (LPCSTR, const P17_CERT_CHAIN_CONTEXT_HDR *, P17_CERT_CHAIN_POLICY_PARA *, P17_CERT_CHAIN_POLICY_STATUS *));
        P17_FN("crypt32.dll", void, CertFreeCertificateChain, (const P17_CERT_CHAIN_CONTEXT_HDR *));
        P17_FN("crypt32.dll", PVOID, CryptMsgOpenToEncode, (DWORD, DWORD, DWORD, const void *, LPSTR, PVOID));
        P17_FN("crypt32.dll", PVOID, CryptMsgOpenToDecode, (DWORD, DWORD, DWORD, ULONG_PTR, PVOID, PVOID));
        P17_FN("crypt32.dll", BOOL, CryptMsgUpdate, (PVOID, const BYTE *, DWORD, BOOL));
        P17_FN("crypt32.dll", BOOL, CryptMsgGetParam, (PVOID, DWORD, DWORD, PVOID, DWORD *));
        P17_FN("crypt32.dll", BOOL, CryptMsgControl, (PVOID, DWORD, DWORD, const void *));
        P17_FN("crypt32.dll", BOOL, CryptMsgClose, (PVOID));

        ULONG_PTR hProv = 0, hKey = 0;
        P17_CERT_CONTEXT *pCert = NULL;
        const P17_CERT_CHAIN_CONTEXT_HDR *pChain = NULL;

        if (CryptAcquireContextW_ && CryptGenKey_ && CryptDestroyKey_ && CryptReleaseContext_ &&
            CertStrToNameW_ && CertCreateSelfSignCertificate_ && CertFreeCertificateContext_ &&
            CertGetCertificateChain_ && CertVerifyCertificateChainPolicy_ && CertFreeCertificateChain_) {
            PROBE_BEGIN("p17.sec.cert.selfsign");
                BYTE name_der[256];
                DWORD cb_name = sizeof(name_der);
                SYSTEMTIME st0, st1;
                P17_CRYPTOAPI_BLOB subj;
                P17_CRYPT_ALG_ID sig_alg;
                memset(&st0, 0, sizeof(st0)); st0.wYear = 2020; st0.wMonth = 1; st0.wDay = 1;
                memset(&st1, 0, sizeof(st1)); st1.wYear = 2040; st1.wMonth = 1; st1.wDay = 1;
                memset(&sig_alg, 0, sizeof(sig_alg));
                sig_alg.pszObjId = (LPSTR)"1.2.840.113549.1.1.11"; /* sha256RSA */
                BOOL ok = CryptAcquireContextW_(&hProv, NULL, L"Microsoft Enhanced RSA and AES Cryptographic Provider",
                                                24 /* PROV_RSA_AES */, 0xF0000000u /* CRYPT_VERIFYCONTEXT */);
                if (ok) ok = CryptGenKey_(hProv, 2 /* AT_SIGNATURE */, (2048u << 16) | 1u, &hKey);
                if (ok) ok = CertStrToNameW_(1 /* X509_ASN_ENCODING */, L"CN=TitaniaP17Test", 3 /* CERT_X500_NAME_STR */,
                                             NULL, name_der, &cb_name, NULL);
                if (ok) {
                    subj.cbData = cb_name;
                    subj.pbData = name_der;
                    pCert = CertCreateSelfSignCertificate_(hProv, &subj, 0, NULL, &sig_alg, &st0, &st1, NULL);
                }
                _ret = pCert ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.sec.cert.chain_build");
                SYSTEMTIME st_chk;
                FILETIME ft_chk;
                P17_CERT_CHAIN_PARA cp;
                memset(&st_chk, 0, sizeof(st_chk)); st_chk.wYear = 2026; st_chk.wMonth = 6; st_chk.wDay = 1;
                SystemTimeToFileTime(&st_chk, &ft_chk);
                memset(&cp, 0, sizeof(cp));
                cp.cbSize = sizeof(cp);
                BOOL ok = pCert ? CertGetCertificateChain_(NULL, pCert, &ft_chk, NULL, &cp, 0, NULL, &pChain) : FALSE;
                DWORD es = (ok && pChain) ? pChain->TrustStatus.dwErrorStatus : 0;
                _ret = (ok && pChain && (es & 0x20u /* CERT_TRUST_IS_UNTRUSTED_ROOT */)) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "untrusted=%d", (es & 0x20u) ? 1 : 0);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.sec.cert.policy_untrusted");
                P17_CERT_CHAIN_POLICY_PARA pp;
                P17_CERT_CHAIN_POLICY_STATUS ps;
                memset(&pp, 0, sizeof(pp)); pp.cbSize = sizeof(pp);
                memset(&ps, 0, sizeof(ps)); ps.cbSize = sizeof(ps);
                BOOL ok = pChain ? CertVerifyCertificateChainPolicy_((LPCSTR)(uintptr_t)1u /* BASE */, pChain, &pp, &ps) : FALSE;
                _ret = ok ? ps.dwError : 0xFFFFFFFFu;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.sec.cert.policy_allow_unknown_ca");
                P17_CERT_CHAIN_POLICY_PARA pp;
                P17_CERT_CHAIN_POLICY_STATUS ps;
                memset(&pp, 0, sizeof(pp)); pp.cbSize = sizeof(pp); pp.dwFlags = 0x10u /* ALLOW_UNKNOWN_CA_FLAG */;
                memset(&ps, 0, sizeof(ps)); ps.cbSize = sizeof(ps);
                BOOL ok = pChain ? CertVerifyCertificateChainPolicy_((LPCSTR)(uintptr_t)1u, pChain, &pp, &ps) : FALSE;
                _ret = ok ? ps.dwError : 0xFFFFFFFFu;
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        } else {
            p17_skip("p17.sec.cert.selfsign", "no crypt32/advapi32");
            p17_skip("p17.sec.cert.chain_build", "no crypt32");
            p17_skip("p17.sec.cert.policy_untrusted", "no crypt32");
            p17_skip("p17.sec.cert.policy_allow_unknown_ca", "no crypt32");
        }

        if (pCert && CryptMsgOpenToEncode_ && CryptMsgOpenToDecode_ && CryptMsgUpdate_ &&
            CryptMsgGetParam_ && CryptMsgControl_ && CryptMsgClose_) {
            P17_CMSG_SIGNER_ENCODE_INFO si;
            P17_CMSG_SIGNED_ENCODE_INFO sei;
            P17_CRYPTOAPI_BLOB cblob;
            const BYTE msg_data[] = "PKCS7_ATTACHED_PAYLOAD";
            DWORD msg_len = sizeof(msg_data) - 1;
            memset(&si, 0, sizeof(si));
            si.cbSize = sizeof(si);
            si.pCertInfo = pCert->pCertInfo;
            si.hCryptProv = hProv;
            si.dwKeySpec = 2; /* AT_SIGNATURE */
            si.HashAlgorithm.pszObjId = (LPSTR)"2.16.840.1.101.3.4.2.1"; /* SHA256 */
            cblob.cbData = pCert->cbCertEncoded;
            cblob.pbData = pCert->pbCertEncoded;
            memset(&sei, 0, sizeof(sei));
            sei.cbSize = sizeof(sei);
            sei.cSigners = 1;
            sei.rgSigners = &si;
            sei.cCertEncoded = 1;
            sei.rgCertEncoded = &cblob;

            PROBE_BEGIN("p17.sec.pkcs7.attached_roundtrip");
                BYTE enc[4096], dec[64];
                DWORD cb_enc = sizeof(enc), cb_dec = sizeof(dec);
                PVOID he = CryptMsgOpenToEncode_(0x10001u, 0, 2 /* CMSG_SIGNED */, &sei, NULL, NULL);
                BOOL ok = he && CryptMsgUpdate_(he, msg_data, msg_len, TRUE) &&
                          CryptMsgGetParam_(he, 2 /* CMSG_CONTENT_PARAM */, 0, enc, &cb_enc);
                if (he) CryptMsgClose_(he);
                BOOL v_ok = FALSE;
                if (ok) {
                    PVOID hd = CryptMsgOpenToDecode_(0x10001u, 0, 0, 0, NULL, NULL);
                    if (hd) {
                        if (CryptMsgUpdate_(hd, enc, cb_enc, TRUE) &&
                            CryptMsgGetParam_(hd, 2, 0, dec, &cb_dec) &&
                            cb_dec == msg_len && memcmp(dec, msg_data, msg_len) == 0 &&
                            CryptMsgControl_(hd, 0, 1 /* CMSG_CTRL_VERIFY_SIGNATURE */, pCert->pCertInfo))
                            v_ok = TRUE;
                        CryptMsgClose_(hd);
                    }
                }
                _ret = v_ok ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p17.sec.pkcs7.detached_roundtrip");
                BYTE enc[4096];
                DWORD cb_enc = sizeof(enc);
                PVOID he = CryptMsgOpenToEncode_(0x10001u, 0x4u /* CMSG_DETACHED_FLAG */, 2, &sei, NULL, NULL);
                BOOL ok = he && CryptMsgUpdate_(he, msg_data, msg_len, TRUE) &&
                          CryptMsgGetParam_(he, 2, 0, enc, &cb_enc);
                if (he) CryptMsgClose_(he);
                BOOL v_good = FALSE, v_bad = TRUE;
                if (ok) {
                    PVOID hd = CryptMsgOpenToDecode_(0x10001u, 0x4u, 0, 0, NULL, NULL);
                    if (hd) {
                        if (CryptMsgUpdate_(hd, enc, cb_enc, TRUE) && CryptMsgUpdate_(hd, msg_data, msg_len, TRUE))
                            v_good = CryptMsgControl_(hd, 0, 1, pCert->pCertInfo);
                        CryptMsgClose_(hd);
                    }
                    hd = CryptMsgOpenToDecode_(0x10001u, 0x4u, 0, 0, NULL, NULL);
                    if (hd) {
                        if (CryptMsgUpdate_(hd, enc, cb_enc, TRUE) && CryptMsgUpdate_(hd, (const BYTE *)"WRONG_DATA", 10, TRUE))
                            v_bad = CryptMsgControl_(hd, 0, 1, pCert->pCertInfo);
                        CryptMsgClose_(hd);
                    }
                }
                _ret = (v_good && !v_bad) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        } else {
            p17_skip("p17.sec.pkcs7.attached_roundtrip", "no cert/CryptMsg");
            p17_skip("p17.sec.pkcs7.detached_roundtrip", "no cert/CryptMsg");
        }

        if (pChain && CertFreeCertificateChain_) CertFreeCertificateChain_(pChain);
        if (pCert && CertFreeCertificateContext_) CertFreeCertificateContext_(pCert);
        if (hKey && CryptDestroyKey_) CryptDestroyKey_(hKey);
        if (hProv && CryptReleaseContext_) CryptReleaseContext_(hProv, 0);

        /* wintrust.dll Catalog Admin */
        {
            P17_FN("wintrust.dll", BOOL, CryptCATAdminAcquireContext2, (HANDLE *, const GUID *, LPCWSTR, PVOID, DWORD));
            P17_FN("wintrust.dll", BOOL, CryptCATAdminReleaseContext, (HANDLE, DWORD));
            P17_FN("wintrust.dll", BOOL, CryptCATAdminCalcHashFromFileHandle2, (HANDLE, HANDLE, DWORD *, BYTE *, DWORD));
            P17_FN("wintrust.dll", HANDLE, CryptCATAdminEnumCatalogFromHash, (HANDLE, BYTE *, DWORD, DWORD, HANDLE *));
            P17_FN("wintrust.dll", BOOL, CryptCATAdminReleaseCatalogContext, (HANDLE, HANDLE, DWORD));

            if (CryptCATAdminAcquireContext2_ && CryptCATAdminReleaseContext_ &&
                CryptCATAdminCalcHashFromFileHandle2_ && CryptCATAdminEnumCatalogFromHash_ &&
                CryptCATAdminReleaseCatalogContext_) {
                HANDLE hCatAdm = NULL;
                BYTE hash[64];
                DWORD cbHash = sizeof(hash);
                BOOL hash_ok = FALSE;

                PROBE_BEGIN("p17.sec.cat.acquire_calc_hash");
                    WCHAR ntdll_p[MAX_PATH];
                    BOOL aok = CryptCATAdminAcquireContext2_(&hCatAdm, NULL, L"SHA256", NULL, 0);
                    HANDLE hf = INVALID_HANDLE_VALUE;
                    if (aok && GetSystemDirectoryW(ntdll_p, MAX_PATH)) {
                        wcscat(ntdll_p, L"\\ntdll.dll");
                        hf = CreateFileW(ntdll_p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                         NULL, OPEN_EXISTING, 0, NULL);
                    }
                    if (hf != INVALID_HANDLE_VALUE) {
                        hash_ok = CryptCATAdminCalcHashFromFileHandle2_(hCatAdm, hf, &cbHash, hash, 0);
                        CloseHandle(hf);
                    }
                    int nz = 0;
                    DWORD j;
                    for (j = 0; hash_ok && j < cbHash; j++) if (hash[j]) nz = 1;
                    _ret = (aok && hash_ok && cbHash == 32 && nz) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "cb=%lu nz=%d", (unsigned long)cbHash, nz);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p17.sec.cat.enum_hash");
                    BYTE bogus[32];
                    memset(bogus, 0xFF, sizeof(bogus));
                    HANDLE hc_good = (hCatAdm && hash_ok) ? CryptCATAdminEnumCatalogFromHash_(hCatAdm, hash, cbHash, 0, NULL) : NULL;
                    if (hc_good) CryptCATAdminReleaseCatalogContext_(hCatAdm, hc_good, 0);
                    SetLastError(GLE_SENTINEL);
                    HANDLE hc_bad = hCatAdm ? CryptCATAdminEnumCatalogFromHash_(hCatAdm, bogus, 32, 0, NULL) : NULL;
                    DWORD gle_bad = hc_bad ? 0 : GetLastError();
                    if (hc_bad) CryptCATAdminReleaseCatalogContext_(hCatAdm, hc_bad, 0);
                    _ret = (hc_bad == NULL && gle_bad == ERROR_NOT_FOUND) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "ntdll=%d badgle=0x%lx", hc_good ? 1 : 0, (unsigned long)gle_bad);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                if (hCatAdm) CryptCATAdminReleaseContext_(hCatAdm, 0);
            } else {
                p17_skip("p17.sec.cat.acquire_calc_hash", "no wintrust.dll");
                p17_skip("p17.sec.cat.enum_hash", "no wintrust.dll");
            }
        }
    }

    /* ---- 6. secur32.dll Local Loopback NTLM SSPI (6 probes) ---- */
    {
        P17_FN("secur32.dll", LONG, AcquireCredentialsHandleW, (LPWSTR, LPWSTR, ULONG, void *, void *, void *, void *, P17_SecHandle *, LARGE_INTEGER *));
        P17_FN("secur32.dll", LONG, FreeCredentialsHandle, (P17_SecHandle *));
        P17_FN("secur32.dll", LONG, InitializeSecurityContextW, (P17_SecHandle *, P17_SecHandle *, LPWSTR, ULONG, ULONG, ULONG, P17_SecBufferDesc *, ULONG, P17_SecHandle *, P17_SecBufferDesc *, ULONG *, LARGE_INTEGER *));
        P17_FN("secur32.dll", LONG, AcceptSecurityContext, (P17_SecHandle *, P17_SecHandle *, P17_SecBufferDesc *, ULONG, ULONG, P17_SecHandle *, P17_SecBufferDesc *, ULONG *, LARGE_INTEGER *));
        P17_FN("secur32.dll", LONG, DeleteSecurityContext, (P17_SecHandle *));
        P17_FN("secur32.dll", LONG, QueryContextAttributesW, (P17_SecHandle *, ULONG, void *));
        P17_FN("secur32.dll", LONG, MakeSignature, (P17_SecHandle *, ULONG, P17_SecBufferDesc *, ULONG));
        P17_FN("secur32.dll", LONG, VerifySignature, (P17_SecHandle *, P17_SecBufferDesc *, ULONG, ULONG *));
        P17_FN("secur32.dll", LONG, EncryptMessage, (P17_SecHandle *, ULONG, P17_SecBufferDesc *, ULONG));
        P17_FN("secur32.dll", LONG, DecryptMessage, (P17_SecHandle *, P17_SecBufferDesc *, ULONG, ULONG *));

        if (AcquireCredentialsHandleW_ && FreeCredentialsHandle_ && InitializeSecurityContextW_ &&
            AcceptSecurityContext_ && DeleteSecurityContext_ && QueryContextAttributesW_ &&
            MakeSignature_ && VerifySignature_ && EncryptMessage_ && DecryptMessage_) {
            P17_SecHandle cCred = {0, 0}, sCred = {0, 0}, cCtx = {0, 0}, sCtx = {0, 0};
            LARGE_INTEGER exp = {0};
            int has_creds = 0, has_ctxs = 0;

            PROBE_BEGIN("p17.sec.sspi.acquire_creds");
                LONG s1 = AcquireCredentialsHandleW_(NULL, (LPWSTR)L"NTLM", 2u /* OUTBOUND */, NULL, NULL, NULL, NULL, &cCred, &exp);
                LONG s2 = AcquireCredentialsHandleW_(NULL, (LPWSTR)L"NTLM", 1u /* INBOUND */,  NULL, NULL, NULL, NULL, &sCred, &exp);
                has_creds = (s1 == 0 && s2 == 0);
                _ret = has_creds ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "s1=0x%lx s2=0x%lx", (unsigned long)(uint32_t)s1, (unsigned long)(uint32_t)s2);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            if (has_creds) {
                BYTE *t1 = (BYTE *)malloc(16384);
                BYTE *t2 = (BYTE *)malloc(16384);
                BYTE *t3 = (BYTE *)malloc(16384);
                ULONG req = 0x10u | 0x10000u | 0x4u | 0x8u; /* CONF | INTEG | REPLAY | SEQ */
                ULONG cattr = 0, sattr = 0;
                LONG l1 = -1, l2 = -1, l3 = -1, l4 = -1;

                PROBE_BEGIN("p17.sec.sspi.ntlm_handshake_3leg");
                    if (t1 && t2 && t3) {
                        P17_SecBuffer b1 = { 16384, 2 /* TOKEN */, t1 };
                        P17_SecBufferDesc d1 = { 0, 1, &b1 };
                        l1 = InitializeSecurityContextW_(&cCred, NULL, NULL, req, 0, 0x10u, NULL, 0, &cCtx, &d1, &cattr, &exp);
                        if (l1 == 0x00090312L /* SEC_I_CONTINUE_NEEDED */) {
                            P17_SecBuffer b2 = { 16384, 2, t2 };
                            P17_SecBufferDesc d2 = { 0, 1, &b2 };
                            l2 = AcceptSecurityContext_(&sCred, NULL, &d1, req, 0x10u, &sCtx, &d2, &sattr, &exp);
                            if (l2 == 0x00090312L) {
                                P17_SecBuffer b3 = { 16384, 2, t3 };
                                P17_SecBufferDesc d3 = { 0, 1, &b3 };
                                l3 = InitializeSecurityContextW_(&cCred, &cCtx, NULL, req, 0, 0x10u, &d2, 0, &cCtx, &d3, &cattr, &exp);
                                if (l3 == 0) {
                                    P17_SecBuffer bout = { 0, 2, NULL };
                                    P17_SecBufferDesc dout = { 0, 1, &bout };
                                    l4 = AcceptSecurityContext_(&sCred, &sCtx, &d3, req, 0x10u, &sCtx, &dout, &sattr, &exp);
                                }
                            }
                        }
                    }
                    has_ctxs = (l1 == 0x00090312L && l2 == 0x00090312L && l3 == 0 && l4 == 0);
                    _ret = has_ctxs ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "l1=0x%lx l2=0x%lx l3=0x%lx l4=0x%lx",
                             (unsigned long)(uint32_t)l1, (unsigned long)(uint32_t)l2,
                             (unsigned long)(uint32_t)l3, (unsigned long)(uint32_t)l4);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();
                free(t1); free(t2); free(t3);

                if (has_ctxs) {
                    P17_SecPkgContext_Sizes sz;
                    memset(&sz, 0, sizeof(sz));
                    QueryContextAttributesW_(&cCtx, 0 /* SECPKG_ATTR_SIZES */, &sz);

                    {
                        BYTE msg[32] = "SSPI_SIGN_MSG";
                        BYTE sig[256];
                        ULONG qop = 0;
                        P17_SecBuffer bufs[2];
                        P17_SecBufferDesc desc = { 0, 2, bufs };
                        bufs[0].cbBuffer = 13; bufs[0].BufferType = 1 /* DATA */; bufs[0].pvBuffer = msg;
                        bufs[1].cbBuffer = (sz.cbMaxSignature && sz.cbMaxSignature <= sizeof(sig)) ? sz.cbMaxSignature : sizeof(sig);
                        bufs[1].BufferType = 2 /* TOKEN */; bufs[1].pvBuffer = sig;

                        PROBE_BEGIN("p17.sec.sspi.sign_verify");
                            LONG sm = MakeSignature_(&cCtx, 0, &desc, 0);
                            LONG sv = (sm == 0) ? VerifySignature_(&sCtx, &desc, 0, &qop) : sm;
                            _ret = (uint32_t)sv;
                            SetLastError(GLE_SENTINEL);
                        PROBE_END();

                        PROBE_BEGIN("p17.sec.sspi.sign_tamper");
                            bufs[1].cbBuffer = (sz.cbMaxSignature && sz.cbMaxSignature <= sizeof(sig)) ? sz.cbMaxSignature : sizeof(sig);
                            LONG sm = MakeSignature_(&cCtx, 0, &desc, 1);
                            msg[0] ^= 0x01u;
                            LONG sv = (sm == 0) ? VerifySignature_(&sCtx, &desc, 1, &qop) : sm;
                            _ret = (uint32_t)sv;
                            SetLastError(GLE_SENTINEL);
                        PROBE_END();
                    }

                    PROBE_BEGIN("p17.sec.sspi.encrypt_decrypt");
                        const char *orig = "SSPI_SECRET_DATA";
                        BYTE data[32], trl[256];
                        ULONG qop = 0;
                        P17_SecBuffer bufs[2];
                        P17_SecBufferDesc desc = { 0, 2, bufs };
                        memcpy(data, orig, 16);
                        bufs[0].cbBuffer = (sz.cbSecurityTrailer && sz.cbSecurityTrailer <= sizeof(trl)) ? sz.cbSecurityTrailer : sizeof(trl);
                        bufs[0].BufferType = 2 /* TOKEN */; bufs[0].pvBuffer = trl;
                        bufs[1].cbBuffer = 16; bufs[1].BufferType = 1 /* DATA */; bufs[1].pvBuffer = data;
                        LONG se = EncryptMessage_(&cCtx, 0, &desc, 2);
                        int changed = (memcmp(data, orig, 16) != 0);
                        LONG sd = (se == 0) ? DecryptMessage_(&sCtx, &desc, 2, &qop) : se;
                        _ret = (se == 0 && changed && sd == 0 && memcmp(data, orig, 16) == 0) ? 1u : 0u;
                        snprintf(_extra, sizeof(_extra), "se=0x%lx chg=%d sd=0x%lx",
                                 (unsigned long)(uint32_t)se, changed, (unsigned long)(uint32_t)sd);
                        SetLastError(GLE_SENTINEL);
                    PROBE_END();
                } else {
                    p17_skip("p17.sec.sspi.sign_verify", "handshake failed");
                    p17_skip("p17.sec.sspi.sign_tamper", "handshake failed");
                    p17_skip("p17.sec.sspi.encrypt_decrypt", "handshake failed");
                }

                if (cCtx.dwLower || cCtx.dwUpper) DeleteSecurityContext_(&cCtx);
                if (sCtx.dwLower || sCtx.dwUpper) DeleteSecurityContext_(&sCtx);
            } else {
                p17_skip("p17.sec.sspi.ntlm_handshake_3leg", "acquire creds failed");
                p17_skip("p17.sec.sspi.sign_verify", "acquire creds failed");
                p17_skip("p17.sec.sspi.sign_tamper", "acquire creds failed");
                p17_skip("p17.sec.sspi.encrypt_decrypt", "acquire creds failed");
            }
            if (cCred.dwLower || cCred.dwUpper) FreeCredentialsHandle_(&cCred);
            if (sCred.dwLower || sCred.dwUpper) FreeCredentialsHandle_(&sCred);

            PROBE_BEGIN("p17.sec.sspi.bad_package");
                P17_SecHandle bc = {0, 0};
                _ret = (uint32_t)AcquireCredentialsHandleW_(NULL, (LPWSTR)L"NO_SUCH_SSP_P17", 2u, NULL, NULL, NULL, NULL, &bc, &exp);
                if (bc.dwLower || bc.dwUpper) FreeCredentialsHandle_(&bc);
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        } else {
            p17_skip("p17.sec.sspi.acquire_creds", "no secur32.dll");
            p17_skip("p17.sec.sspi.ntlm_handshake_3leg", "no secur32.dll");
            p17_skip("p17.sec.sspi.sign_verify", "no secur32.dll");
            p17_skip("p17.sec.sspi.sign_tamper", "no secur32.dll");
            p17_skip("p17.sec.sspi.encrypt_decrypt", "no secur32.dll");
            p17_skip("p17.sec.sspi.bad_package", "no secur32.dll");
        }
    }
}

static void probe_pass17_all(void)
{
    p17_sync_apc();
    p17_sync_initonce_barrier();
    p17_sync_tp_cancel_gorex();
    p17_sync_job_iocp();
    p17_fs_all();
    p17_pipe_all();
    p17_reg_all();
    p17_sec_tokens_authz();
    p17_sec_bcrypt_ncrypt();
    p17_sec_cert_cat_sspi();
}
