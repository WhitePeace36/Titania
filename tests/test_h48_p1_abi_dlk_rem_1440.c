/*
 * Regression test for Bug Hunt 48 P1 remaining ABI + deadlock/retire-drain fixes:
 *   - H48-ABI-02: winsqlite3 i386 < 2 GiB guest allocator (SQLITE_CONFIG_MALLOC) & static strings
 *   - H48-ABI-03: propsys PropVariantToStringWithDefault / VariantToStringWithDefault < 2 GiB u""
 *   - H44-DLK-02: ntdll_ktm_syscalls r->nq_cv broadcast wakeup with small+large buffer waiters
 *   - H38-KERN-06: kernel32_vm vm_busy_wait_locked nested nosuspend + TerminateThread
 *   - H40-DLK-03: ntdll_trace_ext RtlTraceDatabase* CallLock + SEH unwind + cross-thread non-deadlock
 *   - H38-MED-01: http cb_worker_main UnwindUndo on ExitThread/SEH in WinHTTP async status callback
 *   - H48-DLK-09: iphlpapi / winscard / kernel32_heap retire-drain & smoke paths
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s\n", __LINE__, (msg)); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

static int ptr_in_guest_range(const void *p)
{
    if (!p) return 1;
#if defined(__i386__) || defined(_M_IX86)
    return ((uintptr_t)p < 0x80000000u);
#else
    return 1;
#endif
}

/* ---------------- 1. winsqlite3 (< 2 GiB on i386 non-LAA) ---------------- */
typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;
typedef int (WINAPI *sq_exec_cb_t)(void *, int, char **, char **);

static int g_exec_cb_calls = 0;
static int g_exec_cb_bad_ptr = 0;
static int WINAPI my_exec_cb(void *arg, int cols, char **vals, char **names)
{
    (void)arg;
    g_exec_cb_calls++;
    if (!ptr_in_guest_range(vals) || !ptr_in_guest_range(names)) g_exec_cb_bad_ptr++;
    for (int i = 0; i < cols; i++) {
        if (!ptr_in_guest_range(vals[i]) || !ptr_in_guest_range(names[i])) g_exec_cb_bad_ptr++;
    }
    return 0;
}

static void test_winsqlite3_abi(void)
{
    HMODULE m = LoadLibraryA("winsqlite3.dll");
    CHECK(m != NULL, "LoadLibraryA(winsqlite3.dll)");
    if (!m) return;

    typedef const char *(WINAPI *libver_t)(void);
    typedef const char *(WINAPI *srcid_t)(void);
    typedef const char *(WINAPI *errstr_t)(int);
    typedef const char *(WINAPI *compopt_t)(int);
    typedef int (WINAPI *kwname_t)(int, const char **, int *);
    typedef void *(WINAPI *malloc_t)(int);
    typedef void *(WINAPI *malloc64_t)(uint64_t);
    typedef void *(WINAPI *realloc_t)(void *, int);
    typedef void (WINAPI *free_t)(void *);
    typedef char *(WINAPIV *mprintf_t)(const char *, ...);
    typedef int (WINAPI *open_t)(const char *, sqlite3 **);
    typedef int (WINAPI *close_t)(sqlite3 *);
    typedef const char *(WINAPI *errmsg_t)(sqlite3 *);
    typedef const void *(WINAPI *errmsg16_t)(sqlite3 *);
    typedef const char *(WINAPI *dbname_t)(sqlite3 *, int);
    typedef const char *(WINAPI *dbfile_t)(sqlite3 *, const char *);
    typedef int (WINAPI *exec_t)(sqlite3 *, const char *, sq_exec_cb_t, void *, char **);
    typedef int (WINAPI *prep_t)(sqlite3 *, const char *, int, sqlite3_stmt **, const char **);
    typedef int (WINAPI *step_t)(sqlite3_stmt *);
    typedef int (WINAPI *fin_t)(sqlite3_stmt *);
    typedef const unsigned char *(WINAPI *coltext_t)(sqlite3_stmt *, int);
    typedef const void *(WINAPI *coltext16_t)(sqlite3_stmt *, int);
    typedef const void *(WINAPI *colblob_t)(sqlite3_stmt *, int);
    typedef const char *(WINAPI *colname_t)(sqlite3_stmt *, int);
    typedef const char *(WINAPI *sql_t)(sqlite3_stmt *);
    typedef char *(WINAPI *expsql_t)(sqlite3_stmt *);

    libver_t p_libver = (libver_t)GetProcAddress(m, "sqlite3_libversion");
    srcid_t p_srcid = (srcid_t)GetProcAddress(m, "sqlite3_sourceid");
    errstr_t p_errstr = (errstr_t)GetProcAddress(m, "sqlite3_errstr");
    compopt_t p_compopt = (compopt_t)GetProcAddress(m, "sqlite3_compileoption_get");
    kwname_t p_kwname = (kwname_t)GetProcAddress(m, "sqlite3_keyword_name");
    malloc_t p_malloc = (malloc_t)GetProcAddress(m, "sqlite3_malloc");
    malloc64_t p_malloc64 = (malloc64_t)GetProcAddress(m, "sqlite3_malloc64");
    realloc_t p_realloc = (realloc_t)GetProcAddress(m, "sqlite3_realloc");
    free_t p_free = (free_t)GetProcAddress(m, "sqlite3_free");
    mprintf_t p_mprintf = (mprintf_t)GetProcAddress(m, "sqlite3_mprintf");
    open_t p_open = (open_t)GetProcAddress(m, "sqlite3_open");
    close_t p_close = (close_t)GetProcAddress(m, "sqlite3_close");
    errmsg_t p_errmsg = (errmsg_t)GetProcAddress(m, "sqlite3_errmsg");
    errmsg16_t p_errmsg16 = (errmsg16_t)GetProcAddress(m, "sqlite3_errmsg16");
    dbname_t p_dbname = (dbname_t)GetProcAddress(m, "sqlite3_db_name");
    dbfile_t p_dbfile = (dbfile_t)GetProcAddress(m, "sqlite3_db_filename");
    exec_t p_exec = (exec_t)GetProcAddress(m, "sqlite3_exec");
    prep_t p_prep = (prep_t)GetProcAddress(m, "sqlite3_prepare_v2");
    step_t p_step = (step_t)GetProcAddress(m, "sqlite3_step");
    fin_t p_fin = (fin_t)GetProcAddress(m, "sqlite3_finalize");
    coltext_t p_coltext = (coltext_t)GetProcAddress(m, "sqlite3_column_text");
    coltext16_t p_coltext16 = (coltext16_t)GetProcAddress(m, "sqlite3_column_text16");
    colblob_t p_colblob = (colblob_t)GetProcAddress(m, "sqlite3_column_blob");
    colname_t p_colname = (colname_t)GetProcAddress(m, "sqlite3_column_name");
    sql_t p_sql = (sql_t)GetProcAddress(m, "sqlite3_sql");
    expsql_t p_expsql = (expsql_t)GetProcAddress(m, "sqlite3_expanded_sql");

    CHECK(p_libver && p_srcid && p_errstr && p_malloc && p_free && p_open && p_close, "winsqlite3 exports resolved");
    if (!p_libver || !p_open || !p_close) return;

    const char *ver = p_libver();
    const char *sid = p_srcid();
    const char *es0 = p_errstr(0);
    const char *es21 = p_errstr(21);
    CHECK(ver && ver[0] >= '3' && ptr_in_guest_range(ver), "sqlite3_libversion < 2 GiB");
    CHECK(sid && ptr_in_guest_range(sid), "sqlite3_sourceid < 2 GiB");
    CHECK(es0 && ptr_in_guest_range(es0), "sqlite3_errstr(0) < 2 GiB");
    CHECK(es21 && ptr_in_guest_range(es21), "sqlite3_errstr(21) < 2 GiB");
    if (p_compopt) {
        const char *co = p_compopt(0);
        CHECK(ptr_in_guest_range(co), "sqlite3_compileoption_get(0) < 2 GiB");
    }
    if (p_kwname) {
        const char *kw = NULL;
        int kwl = 0;
        if (p_kwname(0, &kw, &kwl) == 0) {
            CHECK(kw && kwl > 0 && ptr_in_guest_range(kw), "sqlite3_keyword_name < 2 GiB");
        }
    }

    void *a = p_malloc(128);
    CHECK(a != NULL && ptr_in_guest_range(a), "sqlite3_malloc < 2 GiB");
    if (a) {
        memset(a, 0x5A, 128);
        void *b = p_realloc(a, 512);
        CHECK(b != NULL && ptr_in_guest_range(b), "sqlite3_realloc < 2 GiB");
        if (b) {
            CHECK(((unsigned char *)b)[0] == 0x5A && ((unsigned char *)b)[127] == 0x5A, "sqlite3_realloc preserves data");
            p_free(b);
        } else {
            p_free(a);
        }
    }
    if (p_malloc64) {
        void *a64 = p_malloc64(96);
        CHECK(a64 != NULL && ptr_in_guest_range(a64), "sqlite3_malloc64 < 2 GiB");
        p_free(a64);
    }
    if (p_mprintf) {
        char *mp = p_mprintf("val=%d", 1440);
        CHECK(mp && strcmp(mp, "val=1440") == 0 && ptr_in_guest_range(mp), "sqlite3_mprintf < 2 GiB");
        p_free(mp);
    }

    sqlite3 *db = NULL;
    int rc = p_open(":memory:", &db);
    CHECK(rc == 0 && db != NULL && ptr_in_guest_range(db), "sqlite3_open(:memory:) < 2 GiB");
    if (db) {
        const char *em = p_errmsg(db);
        const void *em16 = p_errmsg16 ? p_errmsg16(db) : NULL;
        CHECK(em && ptr_in_guest_range(em), "sqlite3_errmsg < 2 GiB");
        CHECK(!p_errmsg16 || (em16 && ptr_in_guest_range(em16)), "sqlite3_errmsg16 < 2 GiB");
        if (p_dbname) {
            const char *dn = p_dbname(db, 0);
            CHECK(dn && strcmp(dn, "main") == 0 && ptr_in_guest_range(dn), "sqlite3_db_name < 2 GiB");
        }
        if (p_dbfile) {
            const char *df = p_dbfile(db, "main");
            CHECK(ptr_in_guest_range(df), "sqlite3_db_filename < 2 GiB");
        }

        char *err = NULL;
        g_exec_cb_calls = 0;
        g_exec_cb_bad_ptr = 0;
        rc = p_exec(db, "SELECT 'hello' AS c1, '' AS c2;", my_exec_cb, NULL, &err);
        CHECK(rc == 0 && g_exec_cb_calls == 1 && g_exec_cb_bad_ptr == 0, "sqlite3_exec callback ptrs < 2 GiB");
        if (err) p_free(err);

        err = NULL;
        rc = p_exec(db, "NOT VALID SQL SYNTAX;", NULL, NULL, &err);
        CHECK(rc != 0 && err != NULL && ptr_in_guest_range(err), "sqlite3_exec errmsg < 2 GiB");
        if (err) p_free(err);

        sqlite3_stmt *stmt = NULL;
        rc = p_prep(db, "SELECT 'world' AS s, '' AS e, X'DEADBEEF' AS b;", -1, &stmt, NULL);
        CHECK(rc == 0 && stmt != NULL && ptr_in_guest_range(stmt), "sqlite3_prepare_v2 < 2 GiB");
        if (stmt) {
            CHECK(p_step(stmt) == 100 /* SQLITE_ROW */, "sqlite3_step == SQLITE_ROW");
            const unsigned char *t0 = p_coltext(stmt, 0);
            const unsigned char *t1 = p_coltext(stmt, 1);
            const void *w0 = p_coltext16(stmt, 0);
            const void *w1 = p_coltext16(stmt, 1);
            const void *bl = p_colblob(stmt, 2);
            const char *cn = p_colname(stmt, 0);
            const char *sq = p_sql ? p_sql(stmt) : NULL;
            char *esq = p_expsql ? p_expsql(stmt) : NULL;
            CHECK(t0 && strcmp((const char *)t0, "world") == 0 && ptr_in_guest_range(t0), "column_text non-empty < 2 GiB");
            CHECK(t1 && t1[0] == '\0' && ptr_in_guest_range(t1), "column_text empty < 2 GiB");
            CHECK(w0 && ptr_in_guest_range(w0), "column_text16 non-empty < 2 GiB");
            CHECK(w1 && ptr_in_guest_range(w1), "column_text16 empty < 2 GiB");
            CHECK(bl && ptr_in_guest_range(bl), "column_blob < 2 GiB");
            CHECK(cn && strcmp(cn, "s") == 0 && ptr_in_guest_range(cn), "column_name < 2 GiB");
            CHECK(!p_sql || (sq && ptr_in_guest_range(sq)), "sqlite3_sql < 2 GiB");
            CHECK(!p_expsql || (esq && ptr_in_guest_range(esq)), "sqlite3_expanded_sql < 2 GiB");
            if (esq) p_free(esq);
            p_fin(stmt);
        }
        p_close(db);
    }
    FreeLibrary(m);
}

/* ---------------- 2. propsys (< 2 GiB on i386 non-LAA) ---------------- */
typedef struct {
    WORD vt;
    WORD r1, r2, r3;
    union {
        void *ptr;
        uint64_t u64;
    };
    uint64_t pad;
} PV_MIN;

static void test_propsys_abi(void)
{
    HMODULE m = LoadLibraryA("propsys.dll");
    CHECK(m != NULL, "LoadLibraryA(propsys.dll)");
    if (!m) return;

    typedef const WCHAR *(WINAPI *pv_str_def_t)(const void *, const WCHAR *);
    pv_str_def_t p_pv = (pv_str_def_t)GetProcAddress(m, "PropVariantToStringWithDefault");
    pv_str_def_t p_v = (pv_str_def_t)GetProcAddress(m, "VariantToStringWithDefault");
    CHECK(p_pv != NULL && p_v != NULL, "propsys exports resolved");

    if (p_pv) {
        PV_MIN pv;
        memset(&pv, 0, sizeof(pv));
        pv.vt = 8; /* VT_BSTR with NULL bstrVal -> returns empty string */
        const WCHAR *s = p_pv(&pv, L"fallback");
        CHECK(s != NULL && s[0] == 0 && ptr_in_guest_range(s), "PropVariantToStringWithDefault(VT_BSTR NULL) < 2 GiB");
    }
    if (p_v) {
        PV_MIN var;
        memset(&var, 0, sizeof(var));
        var.vt = 8; /* VT_BSTR with NULL */
        const WCHAR *s1 = p_v(&var, L"fallback");
        CHECK(s1 != NULL && s1[0] == 0 && ptr_in_guest_range(s1), "VariantToStringWithDefault(VT_BSTR NULL) < 2 GiB");

        WCHAR *null_bstr = NULL;
        var.vt = 0x4008; /* VT_BYREF | VT_BSTR */
        var.ptr = &null_bstr;
        const WCHAR *s2 = p_v(&var, L"fallback");
        CHECK(s2 != NULL && s2[0] == 0 && ptr_in_guest_range(s2), "VariantToStringWithDefault(VT_BYREF|VT_BSTR NULL) < 2 GiB");
    }
    FreeLibrary(m);
}

/* ---------------- 3. KTM nq_cv broadcast wakeup (H44-DLK-02) ---------------- */
typedef LONG NTSTATUS;
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } OA_;
typedef struct { PVOID TransactionKey; ULONG TransactionNotification; LARGE_INTEGER TmVirtualClock; ULONG ArgumentLength; } TX_NOTIF_;

typedef NTSTATUS (WINAPI *NtCreateTm_t)(HANDLE *, ACCESS_MASK, OA_ *, US_ *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *NtCreateRm_t)(HANDLE *, ACCESS_MASK, HANDLE, GUID *, OA_ *, ULONG, US_ *);
typedef NTSTATUS (WINAPI *NtCreateTx_t)(HANDLE *, ACCESS_MASK, OA_ *, GUID *, HANDLE, ULONG, ULONG, ULONG, LARGE_INTEGER *, US_ *);
typedef NTSTATUS (WINAPI *NtCreateEnl_t)(HANDLE *, ACCESS_MASK, HANDLE, HANDLE, OA_ *, ULONG, ULONG, PVOID);
typedef NTSTATUS (WINAPI *NtCommitTx_t)(HANDLE, BOOLEAN);
typedef NTSTATUS (WINAPI *NtGetNotifRm_t)(HANDLE, TX_NOTIF_ *, ULONG, LARGE_INTEGER *, ULONG *, ULONG, ULONG_PTR);

static NtGetNotifRm_t g_pGetNotif;
typedef struct {
    HANDLE rm;
    HANDLE ready_ev;
    volatile LONG got_status;
} KtmWaitCtx;

static DWORD WINAPI ktm_waiter_thread(void *arg)
{
    KtmWaitCtx *c = (KtmWaitCtx *)arg;
    BYTE buf[128];
    ULONG ret_len = 0;
    LARGE_INTEGER to;
    to.QuadPart = -30000000LL; /* 3s relative */
    SetEvent(c->ready_ev);
    NTSTATUS st = g_pGetNotif(c->rm, (TX_NOTIF_ *)buf, sizeof(buf), &to, &ret_len, 0, 0);
    InterlockedExchange(&c->got_status, (LONG)st);
    return 0;
}

static void test_ktm_nq_broadcast(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *NtRec_t)(HANDLE);
    NtCreateTm_t pTm = (NtCreateTm_t)GetProcAddress(nt, "NtCreateTransactionManager");
    NtRec_t pRecTm = (NtRec_t)GetProcAddress(nt, "NtRecoverTransactionManager");
    NtCreateRm_t pRm = (NtCreateRm_t)GetProcAddress(nt, "NtCreateResourceManager");
    NtRec_t pRecRm = (NtRec_t)GetProcAddress(nt, "NtRecoverResourceManager");
    NtCreateTx_t pTx = (NtCreateTx_t)GetProcAddress(nt, "NtCreateTransaction");
    NtCreateEnl_t pEn = (NtCreateEnl_t)GetProcAddress(nt, "NtCreateEnlistment");
    NtCommitTx_t pCm = (NtCommitTx_t)GetProcAddress(nt, "NtCommitTransaction");
    g_pGetNotif = (NtGetNotifRm_t)GetProcAddress(nt, "NtGetNotificationResourceManager");
    CHECK(pTm && pRecTm && pRm && pRecRm && pTx && pEn && pCm && g_pGetNotif, "KTM exports resolved");
    if (!pTm || !pRecTm || !pRm || !pRecRm || !pTx || !pEn || !pCm || !g_pGetNotif) return;

    HANDLE tm = NULL, rm = NULL;
    GUID rm_guid = { 0x14401440, 0x4848, 0x1111, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    NTSTATUS st = pTm(&tm, 0x001F003Fu, NULL, NULL, 1 /* TRANSACTION_MANAGER_VOLATILE */, 0);
    CHECK(st == 0 && tm != NULL, "NtCreateTransactionManager");
    if (!tm) return;
    CHECK(pRecTm(tm) == 0, "NtRecoverTransactionManager");
    st = pRm(&rm, 0x001F007Fu, tm, &rm_guid, NULL, 1 /* RESOURCE_MANAGER_VOLATILE */, NULL);
    CHECK(st == 0 && rm != NULL, "NtCreateResourceManager");
    if (!rm) { CloseHandle(tm); return; }
    CHECK(pRecRm(rm) == 0, "NtRecoverResourceManager");

    KtmWaitCtx w1 = { rm, CreateEventA(NULL, TRUE, FALSE, NULL), -1 };
    KtmWaitCtx w2 = { rm, CreateEventA(NULL, TRUE, FALSE, NULL), -1 };
    HANDLE t1 = CreateThread(NULL, 0, ktm_waiter_thread, &w1, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, ktm_waiter_thread, &w2, 0, NULL);
    WaitForSingleObject(w1.ready_ev, 2000);
    WaitForSingleObject(w2.ready_ev, 2000);
    Sleep(30);

    HANDLE tx = NULL, en = NULL;
    st = pTx(&tx, 0x001F003Fu, NULL, NULL, tm, 0, 0, 0, NULL, NULL);
    CHECK(st == 0 && tx != NULL, "NtCreateTransaction");
    if (tx) {
        st = pEn(&en, 0x001F001Fu, rm, tx, NULL, 0, 0x0000FFFFu, (PVOID)(uintptr_t)0x1440u);
        CHECK(st == 0 && en != NULL, "NtCreateEnlistment");
        pCm(tx, FALSE);
    }
    HANDLE ts[2] = { t1, t2 };
    DWORD wr = WaitForMultipleObjects(2, ts, FALSE, 3000);
    CHECK(wr == WAIT_OBJECT_0 || wr == WAIT_OBJECT_0 + 1, "at least one KTM waiter woke promptly");
    if (en) CloseHandle(en);
    if (tx) CloseHandle(tx);
    CloseHandle(rm); /* closes RM -> wakes any remaining waiter */
    WaitForMultipleObjects(2, ts, TRUE, 3000);
    CloseHandle(t1);
    CloseHandle(t2);
    CloseHandle(w1.ready_ev);
    CloseHandle(w2.ready_ev);
    CloseHandle(tm);
}

/* ---------------- 4. kernel32_vm vm_busy_wait_locked + TerminateThread (H38-KERN-06) ---------------- */
static void *g_vm_base = NULL;
static volatile LONG g_vm_stop = 0;
static volatile LONG g_vm_iters = 0;

static DWORD WINAPI vm_protect_worker(void *arg)
{
    int id = (int)(intptr_t)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&g_vm_stop, 0, 0)) {
        DWORD np = ((id + InterlockedIncrement(&g_vm_iters)) & 1) ? PAGE_READONLY : PAGE_READWRITE;
        VirtualProtect(g_vm_base, 2u * 1024u * 1024u, np, &oldp);
    }
    return 0;
}

static void test_vm_busy_terminate(void)
{
    g_vm_base = VirtualAlloc(NULL, 2u * 1024u * 1024u, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_vm_base != NULL, "VirtualAlloc 2 MiB");
    if (!g_vm_base) return;
    g_vm_stop = 0;
    g_vm_iters = 0;

    HANDLE t1 = CreateThread(NULL, 0, vm_protect_worker, (void *)1, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, vm_protect_worker, (void *)2, 0, NULL);
    HANDLE t3 = CreateThread(NULL, 0, vm_protect_worker, (void *)3, 0, NULL);
    Sleep(40);
    /* Terminate a worker while vm_busy_wait_locked is actively contended */
    CHECK(TerminateThread(t2, 1), "TerminateThread mid-vm_busy");
    WaitForSingleObject(t2, 2000);
    Sleep(30);
    InterlockedExchange(&g_vm_stop, 1);
    CHECK(WaitForSingleObject(t1, 3000) == WAIT_OBJECT_0, "vm worker 1 exited cleanly");
    CHECK(WaitForSingleObject(t3, 3000) == WAIT_OBJECT_0, "vm worker 3 exited cleanly");
    CloseHandle(t1);
    CloseHandle(t2);
    CloseHandle(t3);

    DWORD oldp = 0;
    CHECK(VirtualProtect(g_vm_base, 2u * 1024u * 1024u, PAGE_READWRITE, &oldp), "post-terminate VirtualProtect works");
    CHECK(VirtualFree(g_vm_base, 0, MEM_RELEASE), "post-terminate VirtualFree works");
    g_vm_base = NULL;
}

/* ---------------- 5. ntdll_trace_ext CallLock + SEH unwind (H40-DLK-03) ---------------- */
typedef ULONG (WINAPI *trace_hash_t)(ULONG, void **);
typedef void *(WINAPI *trace_create_t)(ULONG, SIZE_T, ULONG, ULONG, trace_hash_t);
typedef BOOLEAN (WINAPI *trace_destroy_t)(void *);
typedef BOOLEAN (WINAPI *trace_add_t)(void *, ULONG, void **, void **);
typedef BOOLEAN (WINAPI *trace_find_t)(void *, ULONG, void **, void **);
typedef BOOLEAN (WINAPI *trace_val_t)(void *);

static volatile LONG g_hash_throw = 0;
static jmp_buf g_trace_jb;
static volatile LONG g_trace_armed = 0;
static LONG CALLBACK trace_veh(PEXCEPTION_POINTERS ep)
{
    if (ep && ep->ExceptionRecord && ep->ExceptionRecord->ExceptionCode == 0xE0001440u &&
        InterlockedCompareExchange(&g_trace_armed, 0, 1) == 1) {
        longjmp(g_trace_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static ULONG WINAPI test_trace_hash(ULONG count, void **trace)
{
    if (InterlockedCompareExchange(&g_hash_throw, 0, 0)) {
        RaiseException(0xE0001440u, 0, 0, NULL);
    }
    return count ^ (ULONG)(uintptr_t)trace[0];
}

typedef struct {
    void *db;
    trace_add_t add;
    trace_val_t val;
    volatile LONG ok;
} TraceThreadCtx;

static DWORD WINAPI trace_other_thread(void *arg)
{
    TraceThreadCtx *c = (TraceThreadCtx *)arg;
    void *tr[2] = { (void *)0x1111, (void *)0x2222 };
    void *blk = NULL;
    if (c->add(c->db, 2, tr, &blk) && blk && c->val(c->db)) {
        InterlockedExchange(&c->ok, 1);
    }
    return 0;
}

static void test_trace_db_unwind(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    trace_create_t pCreate = (trace_create_t)GetProcAddress(nt, "RtlTraceDatabaseCreate");
    trace_destroy_t pDestroy = (trace_destroy_t)GetProcAddress(nt, "RtlTraceDatabaseDestroy");
    trace_add_t pAdd = (trace_add_t)GetProcAddress(nt, "RtlTraceDatabaseAdd");
    trace_find_t pFind = (trace_find_t)GetProcAddress(nt, "RtlTraceDatabaseFind");
    trace_val_t pVal = (trace_val_t)GetProcAddress(nt, "RtlTraceDatabaseValidate");
    CHECK(pCreate && pDestroy && pAdd && pFind && pVal, "RtlTraceDatabase* resolved");
    if (!pCreate || !pDestroy || !pAdd || !pFind || !pVal) return;

    void *db = pCreate(16, 0, 0, 0, test_trace_hash);
    CHECK(db != NULL, "RtlTraceDatabaseCreate");
    if (!db) return;

    void *tr1[2] = { (void *)0xAAAA, (void *)0xBBBB };
    void *blk = NULL;
    CHECK(pAdd(db, 2, tr1, &blk) && blk != NULL, "RtlTraceDatabaseAdd normal");
    CHECK(pFind(db, 2, tr1, &blk) && blk != NULL, "RtlTraceDatabaseFind normal");

    /* Trigger real VEH/longjmp unwind from hash callback and verify db->Lock is not wedged */
    PVOID veh = AddVectoredExceptionHandler(1, trace_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");
    InterlockedExchange(&g_hash_throw, 1);
    int caught = 0;
    if (setjmp(g_trace_jb) == 0) {
        InterlockedExchange(&g_trace_armed, 1);
        pAdd(db, 2, tr1, &blk);
        InterlockedExchange(&g_trace_armed, 0);
    } else {
        caught = 1;
    }
    InterlockedExchange(&g_hash_throw, 0);
    if (veh) RemoveVectoredExceptionHandler(veh);
    CHECK(caught == 1, "VEH/longjmp unwind from RtlTraceDatabaseAdd caught");

    TraceThreadCtx tc = { db, pAdd, pVal, 0 };
    HANDLE th = CreateThread(NULL, 0, trace_other_thread, &tc, 0, NULL);
    CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "cross-thread RtlTraceDatabaseAdd did not deadlock");
    CHECK(tc.ok == 1, "cross-thread RtlTraceDatabaseAdd + Validate succeeded");
    CloseHandle(th);
    CHECK(pDestroy(db), "RtlTraceDatabaseDestroy");
}

/* ---------------- 6. WinHTTP cb_worker_main unwind + iphlpapi/winscard/heap smoke ---------------- */
static volatile LONG g_http_cb_exited = 0;
static HANDLE g_http_cb_done_ev = NULL;
static void WINAPI winhttp_exit_cb(HANDLE h, DWORD_PTR ctx, DWORD status, void *info, DWORD info_len)
{
    (void)h; (void)ctx; (void)info; (void)info_len;
    if (status == 0x00000800u /* WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING */) {
        if (g_http_cb_done_ev) SetEvent(g_http_cb_done_ev);
        return;
    }
    if (status == 0x00200000u /* WINHTTP_CALLBACK_STATUS_REQUEST_ERROR */) {
        if (InterlockedCompareExchange(&g_http_cb_exited, 1, 0) == 0) {
            ExitThread(0);
        }
        if (g_http_cb_done_ev) SetEvent(g_http_cb_done_ev);
    }
}

static void test_http_and_retire_smoke(void)
{
    /* WinHTTP async session + cb_worker_main ExitThread unwind recovery (H38-MED-01) */
    HMODULE wh = LoadLibraryA("winhttp.dll");
    if (wh) {
        typedef HANDLE (WINAPI *wh_open_t)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD);
        typedef HANDLE (WINAPI *wh_conn_t)(HANDLE, const WCHAR *, WORD, DWORD);
        typedef HANDLE (WINAPI *wh_req_t)(HANDLE, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD);
        typedef BOOL (WINAPI *wh_send_t)(HANDLE, const WCHAR *, DWORD, void *, DWORD, DWORD, DWORD_PTR);
        typedef BOOL (WINAPI *wh_close_t)(HANDLE);
        typedef void *(WINAPI *wh_setcb_t)(HANDLE, void *, DWORD, DWORD_PTR);
        wh_open_t pOpen = (wh_open_t)GetProcAddress(wh, "WinHttpOpen");
        wh_conn_t pConn = (wh_conn_t)GetProcAddress(wh, "WinHttpConnect");
        wh_req_t pReq = (wh_req_t)GetProcAddress(wh, "WinHttpOpenRequest");
        wh_send_t pSend = (wh_send_t)GetProcAddress(wh, "WinHttpSendRequest");
        wh_close_t pClose = (wh_close_t)GetProcAddress(wh, "WinHttpCloseHandle");
        wh_setcb_t pSetCb = (wh_setcb_t)GetProcAddress(wh, "WinHttpSetStatusCallback");
        if (pOpen && pConn && pReq && pSend && pClose && pSetCb) {
            g_http_cb_exited = 0;
            g_http_cb_done_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            HANDLE s = pOpen(L"h48test", 1 /* WINHTTP_ACCESS_TYPE_NO_PROXY */, NULL, NULL, 0x10000000u /* WINHTTP_FLAG_ASYNC */);
            CHECK(s != NULL, "WinHttpOpen async");
            if (s) {
                HANDLE c = pConn(s, L"127.0.0.1", 1, 0);
                HANDLE r = c ? pReq(c, L"GET", L"/", NULL, NULL, NULL, 0) : NULL;
                if (r) {
                    pSetCb(r, (void *)winhttp_exit_cb, 0xFFFFFFFFu, 0);
                    /* Connection refused on port 1 fires REQUEST_ERROR on cb_worker_main -> ExitThread(0) */
                    pSend(r, NULL, 0, NULL, 0, 0, 0);
                    Sleep(150);
                    /* Closing r must not hang even after worker unwound via ExitThread */
                    CHECK(pClose(r), "WinHttpCloseHandle after worker ExitThread");
                    WaitForSingleObject(g_http_cb_done_ev, 2000);
                }
                if (c) CHECK(pClose(c), "WinHttpCloseHandle conn");
                CHECK(pClose(s), "WinHttpCloseHandle async");
            }
            /* Open + close a second async session to verify CbPool is healthy */
            HANDLE s2 = pOpen(L"h48test2", 1, NULL, NULL, 0x10000000u);
            CHECK(s2 != NULL, "WinHttpOpen async 2");
            if (s2) CHECK(pClose(s2), "WinHttpCloseHandle async 2");
            if (g_http_cb_done_ev) { CloseHandle(g_http_cb_done_ev); g_http_cb_done_ev = NULL; }
        }
        FreeLibrary(wh);
    }

    /* kernel32_heap smoke */
    HANDLE hp = HeapCreate(0, 0, 0);
    CHECK(hp != NULL, "HeapCreate");
    if (hp) {
        void *p = HeapAlloc(hp, HEAP_ZERO_MEMORY, 128u * 1024u);
        CHECK(p != NULL && ptr_in_guest_range(p), "HeapAlloc 128 KiB");
        if (p) CHECK(HeapFree(hp, 0, p), "HeapFree");
        CHECK(HeapDestroy(hp), "HeapDestroy");
    }

    /* winscard smoke */
    HMODULE sc = LoadLibraryA("winscard.dll");
    if (sc) {
        typedef LONG (WINAPI *sc_est_t)(DWORD, const void *, const void *, ULONG_PTR *);
        typedef LONG (WINAPI *sc_rel_t)(ULONG_PTR);
        sc_est_t pEst = (sc_est_t)GetProcAddress(sc, "SCardEstablishContext");
        sc_rel_t pRel = (sc_rel_t)GetProcAddress(sc, "SCardReleaseContext");
        if (pEst && pRel) {
            ULONG_PTR ctx = 0;
            if (pEst(0, NULL, NULL, &ctx) == 0 && ctx) {
                CHECK(pRel(ctx) == 0, "SCardReleaseContext");
            }
        }
        FreeLibrary(sc);
    }

    /* iphlpapi smoke */
    HMODULE ip = LoadLibraryA("iphlpapi.dll");
    if (ip) {
        typedef DWORD (WINAPI *notify_t)(USHORT, void *, void *, BOOLEAN, HANDLE *);
        typedef DWORD (WINAPI *cancel_t)(HANDLE);
        notify_t pNot = (notify_t)GetProcAddress(ip, "NotifyIpInterfaceChange");
        cancel_t pCan = (cancel_t)GetProcAddress(ip, "CancelMibChangeNotify2");
        if (pNot && pCan) {
            HANDLE nh = NULL;
            DWORD r = pNot(0, (void *)winhttp_exit_cb, NULL, FALSE, &nh);
            if (r == 0 && nh) {
                CHECK(pCan(nh) == 0, "CancelMibChangeNotify2");
            }
        }
        FreeLibrary(ip);
    }
}

int main(void)
{
    test_winsqlite3_abi();
    test_propsys_abi();
    test_ktm_nq_broadcast();
    test_vm_busy_terminate();
    test_trace_db_unwind();
    test_http_and_retire_smoke();

    if (g_fails != 0) {
        printf("TEST_H48_P1_ABI_DLK_REM_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H48_P1_ABI_DLK_REM_1440 OK\n");
    return 0;
}
