/* Regression test for Hunt 68 P0/P1 concurrency & deadlock fixes:
 *  1. H68-DLK-01 (P0): tt_blocked_futex on 3 FUTEX_WAKE(1) contended locks:
 *     - ntdll!RtlRcuSynchronize (d->sync_lock): SuspendThread & TerminateThread on one waiter
 *       must forward FUTEX_WAKE(1) so sibling waiters never strand on unlocked word 0.
 *     - mf!IMFASFMutualExclusion (AsfLock): contended lock under SuspendThread & TerminateThread.
 *     - evr!MFCreateVideoMixer (MfLock): contended lock under SuspendThread & TerminateThread.
 *  2. H68-DLK-03 (P1): esent!wait_db_io_idle() without tt_ns_blocked++ across io->saving.wait():
 *     - Concurrent JetCommitTransaction (holding io->saving) + JetDefragmentW (wait_db_io_idle)
 *       under SuspendThread/ResumeThread + concurrent heap churn must never deadlock.
 *  3. H68-DLK-06 (P1): webservices!MessageUse fiber-keyed ownership + at_end=true PlainLock:
 *     - Same-thread cross-fiber exclusion returns WS_E_INVALID_OPERATION.
 *     - Cross-thread fiber SEH unwind (longjmp on another OS thread) releases MessageUse.
 *     - DeleteFiber inside MessageUse releases MessageUse (both live & deferred WsFreeMessage).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fails = 0;
#define CHECK(c) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s\n", __LINE__, #c); \
        fflush(stdout); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

/* ================================================================== 1a. RtlRcuSynchronize */

typedef void *(WINAPI *pfn_RtlRcuAllocate)(SIZE_T);
typedef void  (WINAPI *pfn_RtlRcuFree)(void *);
typedef void *(WINAPI *pfn_RtlRcuReadLock)(void *);
typedef void  (WINAPI *pfn_RtlRcuReadUnlock)(void *, void *);
typedef void  (WINAPI *pfn_RtlRcuSynchronize)(void *);

struct rcu_ctx {
    pfn_RtlRcuSynchronize sync_fn;
    void *dom;
    HANDLE started;
    volatile LONG done;
};

static DWORD WINAPI rcu_sync_worker(void *arg)
{
    struct rcu_ctx *c = (struct rcu_ctx *)arg;
    SetEvent(c->started);
    c->sync_fn(c->dom);
    InterlockedExchange(&c->done, 1);
    return 0;
}

static void test_rcu_sync_futex_wake(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL);
    pfn_RtlRcuAllocate    f_alloc  = (pfn_RtlRcuAllocate)GetProcAddress(nt, "RtlRcuAllocate");
    pfn_RtlRcuFree        f_free   = (pfn_RtlRcuFree)GetProcAddress(nt, "RtlRcuFree");
    pfn_RtlRcuReadLock    f_rlock  = (pfn_RtlRcuReadLock)GetProcAddress(nt, "RtlRcuReadLock");
    pfn_RtlRcuReadUnlock  f_runlk  = (pfn_RtlRcuReadUnlock)GetProcAddress(nt, "RtlRcuReadUnlock");
    pfn_RtlRcuSynchronize f_sync   = (pfn_RtlRcuSynchronize)GetProcAddress(nt, "RtlRcuSynchronize");
    CHECK(f_alloc && f_free && f_rlock && f_runlk && f_sync);
    if (!f_alloc || !f_free || !f_rlock || !f_runlk || !f_sync) return;

    void *dom = f_alloc(64);
    CHECK(dom != NULL);
    if (!dom) return;

    /* mode 0: SuspendThread on waiter B; mode 1: TerminateThread on waiter B */
    for (int mode = 0; mode < 2; mode++) {
        for (int iter = 0; iter < 6; iter++) {
            void *tok = f_rlock(dom);
            CHECK(tok != NULL);

            struct rcu_ctx ca = { f_sync, dom, CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
            struct rcu_ctx cb = { f_sync, dom, CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
            struct rcu_ctx cc = { f_sync, dom, CreateEventA(NULL, TRUE, FALSE, NULL), 0 };

            HANDLE ta = CreateThread(NULL, 0, rcu_sync_worker, &ca, 0, NULL);
            CHECK(ta != NULL);
            WaitForSingleObject(ca.started, 2000);
            Sleep(8); /* let A acquire sync_lock and block in drain() */

            HANDLE tb = CreateThread(NULL, 0, rcu_sync_worker, &cb, 0, NULL);
            HANDLE tc = CreateThread(NULL, 0, rcu_sync_worker, &cc, 0, NULL);
            CHECK(tb != NULL && tc != NULL);
            WaitForSingleObject(cb.started, 2000);
            WaitForSingleObject(cc.started, 2000);
            Sleep(12); /* let B and C both enter FUTEX_WAIT(&d->sync_lock, 2u) */

            if (mode == 0) {
                CHECK(SuspendThread(tb) != (DWORD)-1);
                f_runlk(dom, tok);
                /* Without tt_blocked_futex, C strands forever on word 0 when A's FUTEX_WAKE(1) hits suspended B */
                CHECK(WaitForSingleObject(ta, 3000) == WAIT_OBJECT_0);
                CHECK(WaitForSingleObject(tc, 3000) == WAIT_OBJECT_0);
                CHECK(ca.done == 1 && cc.done == 1);
                CHECK(ResumeThread(tb) != (DWORD)-1);
                CHECK(WaitForSingleObject(tb, 3000) == WAIT_OBJECT_0);
                CHECK(cb.done == 1);
            } else {
                CHECK(TerminateThread(tb, 0));
                CHECK(WaitForSingleObject(tb, 3000) == WAIT_OBJECT_0);
                f_runlk(dom, tok);
                CHECK(WaitForSingleObject(ta, 3000) == WAIT_OBJECT_0);
                CHECK(WaitForSingleObject(tc, 3000) == WAIT_OBJECT_0);
                CHECK(ca.done == 1 && cc.done == 1);
            }

            CloseHandle(ta); CloseHandle(tb); CloseHandle(tc);
            CloseHandle(ca.started); CloseHandle(cb.started); CloseHandle(cc.started);
        }
    }

    f_free(dom);
}

/* ================================================================== 1b. AsfLock (mf.dll) */

typedef HRESULT (WINAPI *pfn_MFCreateASFProfile)(void **out);

static HRESULT com_release(void *obj)
{
    void **vt = *(void ***)obj;
    ULONG (WINAPI *rel)(void *) = (ULONG (WINAPI *)(void *))vt[2];
    rel(obj);
    return S_OK;
}

static HRESULT asf_profile_create_mutex(void *profile, void **out_me)
{
    /* IUnknown(3) + IMFAttributes(30) = 33; CreateMutualExclusion is slot 33+10 = 43 */
    void **vt = *(void ***)profile;
    HRESULT (WINAPI *fn)(void *, void **) = (HRESULT (WINAPI *)(void *, void **))vt[43];
    return fn(profile, out_me);
}

static HRESULT asf_me_get_record_count(void *me, DWORD *n)
{
    void **vt = *(void ***)me;
    HRESULT (WINAPI *fn)(void *, DWORD *) = (HRESULT (WINAPI *)(void *, DWORD *))vt[5];
    return fn(me, n);
}

static HRESULT asf_me_add_record(void *me, DWORD *idx)
{
    void **vt = *(void ***)me;
    HRESULT (WINAPI *fn)(void *, DWORD *) = (HRESULT (WINAPI *)(void *, DWORD *))vt[10];
    return fn(me, idx);
}

static HRESULT asf_me_remove_record(void *me, DWORD idx)
{
    void **vt = *(void ***)me;
    HRESULT (WINAPI *fn)(void *, DWORD) = (HRESULT (WINAPI *)(void *, DWORD))vt[9];
    return fn(me, idx);
}

struct lock_stress_ctx {
    void *obj;
    int kind; /* 0 = AsfLock, 1 = MfLock */
    volatile LONG stop;
    volatile LONG iters;
};

static HRESULT mft_get_stream_count(void *mft, DWORD *in_cnt, DWORD *out_cnt)
{
    /* IUnknown(3) + GetStreamLimits(3) -> GetStreamCount is slot 4 */
    void **vt = *(void ***)mft;
    HRESULT (WINAPI *fn)(void *, DWORD *, DWORD *) = (HRESULT (WINAPI *)(void *, DWORD *, DWORD *))vt[4];
    return fn(mft, in_cnt, out_cnt);
}

static DWORD WINAPI lock_stress_worker(void *arg)
{
    struct lock_stress_ctx *c = (struct lock_stress_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (c->kind == 0) {
            DWORD cnt = 0, idx = 0;
            asf_me_get_record_count(c->obj, &cnt);
            if (SUCCEEDED(asf_me_add_record(c->obj, &idx)))
                asf_me_remove_record(c->obj, 0);
        } else {
            DWORD ic = 0, oc = 0;
            mft_get_stream_count(c->obj, &ic, &oc);
        }
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

static void run_contended_lock_stress(void *obj, int kind)
{
    struct lock_stress_ctx ctx[3];
    HANDLE th[3];
    for (int i = 0; i < 3; i++) {
        ctx[i].obj = obj;
        ctx[i].kind = kind;
        ctx[i].stop = 0;
        ctx[i].iters = 0;
        th[i] = CreateThread(NULL, 0, lock_stress_worker, &ctx[i], 0, NULL);
        CHECK(th[i] != NULL);
    }
    Sleep(10);

    /* Suspend/Resume worker 0 while workers 1 & 2 contend on the same lock */
    for (int r = 0; r < 30; r++) {
        CHECK(SuspendThread(th[0]) != (DWORD)-1);
        LONG before = InterlockedCompareExchange(&ctx[1].iters, 0, 0);
        DWORD t0 = GetTickCount();
        while (InterlockedCompareExchange(&ctx[1].iters, 0, 0) == before && GetTickCount() - t0 < 2000)
            Sleep(1);
        CHECK(InterlockedCompareExchange(&ctx[1].iters, 0, 0) > before);
        CHECK(ResumeThread(th[0]) != (DWORD)-1);
        Sleep(1);
    }

    /* Spawn & TerminateThread contended waiters while workers 0..2 continue */
    for (int r = 0; r < 8; r++) {
        struct lock_stress_ctx victim = { obj, kind, 0, 0 };
        HANDLE tv = CreateThread(NULL, 0, lock_stress_worker, &victim, 0, NULL);
        CHECK(tv != NULL);
        Sleep(2);
        CHECK(TerminateThread(tv, 0));
        CHECK(WaitForSingleObject(tv, 3000) == WAIT_OBJECT_0);
        CloseHandle(tv);
        LONG before = InterlockedCompareExchange(&ctx[2].iters, 0, 0);
        DWORD t0 = GetTickCount();
        while (InterlockedCompareExchange(&ctx[2].iters, 0, 0) == before && GetTickCount() - t0 < 2000)
            Sleep(1);
        CHECK(InterlockedCompareExchange(&ctx[2].iters, 0, 0) > before);
    }

    for (int i = 0; i < 3; i++) InterlockedExchange(&ctx[i].stop, 1);
    for (int i = 0; i < 3; i++) {
        CHECK(WaitForSingleObject(th[i], 3000) == WAIT_OBJECT_0);
        CloseHandle(th[i]);
    }
}

static void test_asf_and_mf_locks(void)
{
    HMODULE mf = LoadLibraryA("mf.dll");
    CHECK(mf != NULL);
    if (mf) {
        pfn_MFCreateASFProfile f_prof = (pfn_MFCreateASFProfile)GetProcAddress(mf, "MFCreateASFProfile");
        CHECK(f_prof != NULL);
        if (f_prof) {
            void *profile = NULL, *me = NULL;
            CHECK(f_prof(&profile) == S_OK && profile != NULL);
            if (profile) {
                CHECK(asf_profile_create_mutex(profile, &me) == S_OK && me != NULL);
                if (me) {
                    run_contended_lock_stress(me, 0);
                    com_release(me);
                }
                com_release(profile);
            }
        }
    }

    HMODULE evr = LoadLibraryA("evr.dll");
    CHECK(evr != NULL);
    if (evr) {
        typedef HRESULT (WINAPI *pfn_MFCreateVideoMixer)(void *, const GUID *, const GUID *, void **);
        pfn_MFCreateVideoMixer f_mix = (pfn_MFCreateVideoMixer)GetProcAddress(evr, "MFCreateVideoMixer");
        CHECK(f_mix != NULL);
        if (f_mix) {
            static const GUID IID_IDirect3DDevice9_evr = {
                0xd0223b96u, 0xbf7a, 0x43fd, { 0x92, 0xbd, 0xa4, 0x3b, 0x0d, 0x82, 0xb9, 0xeb }
            };
            static const GUID IID_IMFTransform_loc = {
                0xbf94c121u, 0x5b05, 0x4e6f, { 0x80, 0x00, 0xba, 0x59, 0x89, 0x61, 0x41, 0x4d }
            };
            void *mixer = NULL;
            CHECK(f_mix(NULL, &IID_IDirect3DDevice9_evr, &IID_IMFTransform_loc, &mixer) == S_OK && mixer != NULL);
            if (mixer) {
                run_contended_lock_stress(mixer, 1);
                com_release(mixer);
            }
        }
    }
}

/* ================================================================== 2. H68-DLK-03 (esent) */

typedef struct {
    ULONG cbStruct, columnid, coltyp;
    USHORT wCountry, langid, cp, wCollate;
    ULONG cbMax, grbit;
} JCOLDEF;

typedef LONG (WINAPI *pfn_JetCreateInstanceW)(ULONG_PTR *, const WCHAR *);
typedef LONG (WINAPI *pfn_JetInit)(ULONG_PTR *);
typedef LONG (WINAPI *pfn_JetTerm)(ULONG_PTR);
typedef LONG (WINAPI *pfn_JetBeginSessionW)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *);
typedef LONG (WINAPI *pfn_JetEndSession)(ULONG_PTR, ULONG);
typedef LONG (WINAPI *pfn_JetCreateDatabaseW)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
typedef LONG (WINAPI *pfn_JetOpenDatabaseW)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
typedef LONG (WINAPI *pfn_JetCloseDatabase)(ULONG_PTR, ULONG, ULONG);
typedef LONG (WINAPI *pfn_JetCreateTableW)(ULONG_PTR, ULONG, const WCHAR *, ULONG, ULONG, ULONG_PTR *);
typedef LONG (WINAPI *pfn_JetAddColumnW)(ULONG_PTR, ULONG_PTR, const WCHAR *, const JCOLDEF *, const void *, ULONG, ULONG *);
typedef LONG (WINAPI *pfn_JetCloseTable)(ULONG_PTR, ULONG_PTR);
typedef LONG (WINAPI *pfn_JetBeginTransaction)(ULONG_PTR);
typedef LONG (WINAPI *pfn_JetCommitTransaction)(ULONG_PTR, ULONG);
typedef LONG (WINAPI *pfn_JetPrepareUpdate)(ULONG_PTR, ULONG_PTR, ULONG);
typedef LONG (WINAPI *pfn_JetSetColumn)(ULONG_PTR, ULONG_PTR, ULONG, const void *, ULONG, ULONG, const void *);
typedef LONG (WINAPI *pfn_JetUpdate)(ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG *);
typedef LONG (WINAPI *pfn_JetDefragmentW)(ULONG_PTR, ULONG, const WCHAR *, ULONG *, ULONG *, ULONG);

struct esent_ctx {
    ULONG_PTR inst;
    ULONG_PTR ses_w, ses_d;
    ULONG_PTR tbl;
    ULONG dbid_w, dbid_d;
    ULONG col_blob;
    BYTE *blob;
    DWORD blob_sz;
    pfn_JetBeginTransaction  f_begin;
    pfn_JetPrepareUpdate     f_prep;
    pfn_JetSetColumn         f_set;
    pfn_JetUpdate            f_upd;
    pfn_JetCommitTransaction f_commit;
    pfn_JetDefragmentW       f_defrag;
    volatile LONG stop;
    volatile LONG commits;
    volatile LONG defrags;
};

static DWORD WINAPI esent_writer_thread(void *arg)
{
    struct esent_ctx *e = (struct esent_ctx *)arg;
    while (!InterlockedCompareExchange(&e->stop, 0, 0)) {
        if (e->f_begin(e->ses_w) == 0) {
            e->f_prep(e->ses_w, e->tbl, 0);
            e->blob[0] = (BYTE)(e->commits & 0xff);
            e->f_set(e->ses_w, e->tbl, e->col_blob, e->blob, e->blob_sz, 0, NULL);
            e->f_upd(e->ses_w, e->tbl, NULL, 0, NULL);
            e->f_commit(e->ses_w, 0);
            InterlockedIncrement(&e->commits);
        }
    }
    return 0;
}

static DWORD WINAPI esent_defrag_thread(void *arg)
{
    struct esent_ctx *e = (struct esent_ctx *)arg;
    while (!InterlockedCompareExchange(&e->stop, 0, 0)) {
        ULONG passes = 0, secs = 0;
        if (e->f_defrag(e->ses_d, e->dbid_d, NULL, &passes, &secs, 0) == 0)
            InterlockedIncrement(&e->defrags);
    }
    return 0;
}

static DWORD WINAPI esent_alloc_thread(void *arg)
{
    volatile LONG *stop = (volatile LONG *)arg;
    while (!InterlockedCompareExchange(stop, 0, 0)) {
        void *p = malloc(128);
        void *q = realloc(p, 512);
        free(q ? q : p);
    }
    return 0;
}

static void test_esent_wait_db_io_idle_suspend(void)
{
    HMODULE m = LoadLibraryA("esent.dll");
    CHECK(m != NULL);
    if (!m) return;
#define EP(t, n) pfn_##n f_##n = (pfn_##n)GetProcAddress(m, #n); CHECK(f_##n != NULL)
    EP(pfn_JetCreateInstanceW, JetCreateInstanceW);
    EP(pfn_JetInit, JetInit);
    EP(pfn_JetTerm, JetTerm);
    EP(pfn_JetBeginSessionW, JetBeginSessionW);
    EP(pfn_JetEndSession, JetEndSession);
    EP(pfn_JetCreateDatabaseW, JetCreateDatabaseW);
    EP(pfn_JetOpenDatabaseW, JetOpenDatabaseW);
    EP(pfn_JetCloseDatabase, JetCloseDatabase);
    EP(pfn_JetCreateTableW, JetCreateTableW);
    EP(pfn_JetAddColumnW, JetAddColumnW);
    EP(pfn_JetCloseTable, JetCloseTable);
    EP(pfn_JetBeginTransaction, JetBeginTransaction);
    EP(pfn_JetCommitTransaction, JetCommitTransaction);
    EP(pfn_JetPrepareUpdate, JetPrepareUpdate);
    EP(pfn_JetSetColumn, JetSetColumn);
    EP(pfn_JetUpdate, JetUpdate);
    EP(pfn_JetDefragmentW, JetDefragmentW);
#undef EP
    if (g_fails) return;

    WCHAR tmp[MAX_PATH], dir[MAX_PATH], db[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(dir, L"%stt_h68_esent_%lu", tmp, GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    wsprintfW(db, L"%s\\d.edb", dir);

    struct esent_ctx e;
    memset(&e, 0, sizeof e);
    e.blob_sz = 128 * 1024;
    e.blob = (BYTE *)malloc(e.blob_sz);
    CHECK(e.blob != NULL);
    if (!e.blob) return;
    memset(e.blob, 0x5A, e.blob_sz);

    CHECK(f_JetCreateInstanceW(&e.inst, L"tt_h68_esent") == 0);
    CHECK(f_JetInit(&e.inst) == 0);
    CHECK(f_JetBeginSessionW(e.inst, &e.ses_w, NULL, NULL) == 0);
    CHECK(f_JetBeginSessionW(e.inst, &e.ses_d, NULL, NULL) == 0);
    CHECK(f_JetCreateDatabaseW(e.ses_w, db, NULL, &e.dbid_w, 0) == 0);
    CHECK(f_JetOpenDatabaseW(e.ses_d, db, NULL, &e.dbid_d, 0) == 0);
    CHECK(f_JetCreateTableW(e.ses_w, e.dbid_w, L"T", 1, 80, &e.tbl) == 0);
    JCOLDEF cd = { sizeof cd, 0, 11 /* LongBinary */, 0, 0, 0, 0, 0, 0 };
    CHECK(f_JetAddColumnW(e.ses_w, e.tbl, L"B", &cd, NULL, 0, &e.col_blob) == 0);

    e.f_begin  = f_JetBeginTransaction;
    e.f_prep   = f_JetPrepareUpdate;
    e.f_set    = f_JetSetColumn;
    e.f_upd    = f_JetUpdate;
    e.f_commit = f_JetCommitTransaction;
    e.f_defrag = f_JetDefragmentW;

    HANDLE tw = CreateThread(NULL, 0, esent_writer_thread, &e, 0, NULL);
    HANDLE td = CreateThread(NULL, 0, esent_defrag_thread, &e, 0, NULL);
    HANDLE ta = CreateThread(NULL, 0, esent_alloc_thread, (void *)&e.stop, 0, NULL);
    CHECK(tw && td && ta);

    for (int i = 0; i < 40; i++) {
        Sleep(2);
        CHECK(SuspendThread(td) != (DWORD)-1);
        /* Verify allocator & writer keep running (no glibc malloc arena deadlock!) */
        void *probe = malloc(256);
        CHECK(probe != NULL);
        free(probe);
        CHECK(ResumeThread(td) != (DWORD)-1);
    }

    InterlockedExchange(&e.stop, 1);
    CHECK(WaitForSingleObject(tw, 5000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(td, 5000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(ta, 5000) == WAIT_OBJECT_0);
    CHECK(e.commits > 0 && e.defrags > 0);
    CloseHandle(tw); CloseHandle(td); CloseHandle(ta);

    CHECK(f_JetCloseTable(e.ses_w, e.tbl) == 0);
    CHECK(f_JetCloseDatabase(e.ses_d, e.dbid_d, 0) == 0);
    CHECK(f_JetCloseDatabase(e.ses_w, e.dbid_w, 0) == 0);
    CHECK(f_JetEndSession(e.ses_d, 0) == 0);
    CHECK(f_JetEndSession(e.ses_w, 0) == 0);
    CHECK(f_JetTerm(e.inst) == 0);
    DeleteFileW(db);
    RemoveDirectoryW(dir);
    free(e.blob);
}

/* ================================================================== 3. H68-DLK-06 (webservices) */

#define WS_E_INVALID_OPERATION_ ((HRESULT)0x803d0003u)

typedef struct { ULONG length; BYTE *bytes; void *dictionary; ULONG id; } WS_XML_STRING_;
typedef struct { ULONG encodingType; } WS_XML_WRITER_ENCODING_;
typedef struct { WS_XML_WRITER_ENCODING_ encoding; ULONG charSet; } WS_XML_WRITER_TEXT_ENCODING_;
typedef struct { ULONG outputType; } WS_XML_WRITER_OUTPUT_;
typedef struct { WS_XML_WRITER_OUTPUT_ output; } WS_XML_WRITER_BUFFER_OUTPUT_;
typedef HRESULT (WINAPI *pfn_WS_WRITE_TYPE_CALLBACK)(void *writer, ULONG mapping, const void *descData,
                                                     const void *val, ULONG valSz, void *err);
typedef struct {
    ULONG size;
    ULONG alignment;
    void *readCallback;
    pfn_WS_WRITE_TYPE_CALLBACK writeCallback;
    void *descriptionData;
    void *isDefaultValueCallback;
} WS_CUSTOM_TYPE_DESCRIPTION_;
typedef struct {
    WS_XML_STRING_ *localName;
    WS_XML_STRING_ *ns;
    ULONG type;
    void *typeDescription;
} WS_ELEMENT_DESCRIPTION_;

typedef HRESULT (WINAPI *pfn_WsCreateMessage)(ULONG, ULONG, const void *, ULONG, void **, void *);
typedef void    (WINAPI *pfn_WsFreeMessage)(void *);
typedef HRESULT (WINAPI *pfn_WsResetMessage)(void *, void *);
typedef HRESULT (WINAPI *pfn_WsInitializeMessage)(void *, ULONG, void *, void *);
typedef HRESULT (WINAPI *pfn_WsGetMessageProperty)(void *, ULONG, void *, ULONG, void *);
typedef HRESULT (WINAPI *pfn_WsCreateWriter)(const void *, ULONG, void **, void *);
typedef void    (WINAPI *pfn_WsFreeWriter)(void *);
typedef HRESULT (WINAPI *pfn_WsSetOutput)(void *, const void *, const void *, const void *, ULONG, void *);
typedef HRESULT (WINAPI *pfn_WsWriteEnvelopeStart)(void *, void *, void *, void *, void *);
typedef HRESULT (WINAPI *pfn_WsWriteBody)(void *, const void *, ULONG, const void *, ULONG, void *);

static pfn_WsCreateMessage      f_WsCreateMessage;
static pfn_WsFreeMessage        f_WsFreeMessage;
static pfn_WsResetMessage       f_WsResetMessage;
static pfn_WsInitializeMessage  f_WsInitializeMessage;
static pfn_WsGetMessageProperty f_WsGetMessageProperty;
static pfn_WsCreateWriter       f_WsCreateWriter;
static pfn_WsFreeWriter         f_WsFreeWriter;
static pfn_WsSetOutput          f_WsSetOutput;
static pfn_WsWriteEnvelopeStart f_WsWriteEnvelopeStart;
static pfn_WsWriteBody          f_WsWriteBody;

struct ws_fiber_ctx {
    void *msg;
    void *writer;
    void *volatile main_f;
    void *volatile other_main_f;
    void *volatile work_f;
    int mode; /* 0: return S_OK after switch; 1: longjmp on Thread B; 2: park for DeleteFiber */
    jmp_buf jbuf;
    volatile int cb_entered;
    volatile int jumped;
};

static HRESULT WINAPI ws_custom_write_cb(void *writer, ULONG mapping, const void *descData,
                                         const void *val, ULONG valSz, void *err)
{
    (void)writer; (void)mapping; (void)val; (void)valSz; (void)err;
    struct ws_fiber_ctx *ctx = (struct ws_fiber_ctx *)descData;
    ctx->cb_entered = 1;
    SwitchToFiber(ctx->main_f);
    if (ctx->mode == 1) {
        /* Now running on Thread B (different OS thread!) -> SEH unwind out of WsWriteBody */
        longjmp(ctx->jbuf, 1);
    }
    return S_OK;
}

static void WINAPI ws_worker_fiber_proc(void *arg)
{
    struct ws_fiber_ctx *ctx = (struct ws_fiber_ctx *)arg;
    static BYTE loc[] = "Item";
    static BYTE ns[]  = "urn:h68";
    WS_XML_STRING_ sLoc = { 4, loc, NULL, 0 };
    WS_XML_STRING_ sNs  = { 7, ns, NULL, 0 };
    WS_CUSTOM_TYPE_DESCRIPTION_ cdesc = { sizeof(int), sizeof(int), NULL, ws_custom_write_cb, ctx, NULL };
    WS_ELEMENT_DESCRIPTION_ edesc = { &sLoc, &sNs, 27 /* WS_CUSTOM_TYPE */, &cdesc };
    int v = 42;

    if (setjmp(ctx->jbuf) == 0) {
        HRESULT hr = f_WsWriteBody(ctx->msg, &edesc, 1 /* WS_WRITE_REQUIRED_VALUE */, &v, sizeof(v), NULL);
        if (ctx->mode == 0) CHECK(hr == S_OK);
    } else {
        ctx->jumped = 1;
    }

    SwitchToFiber(ctx->mode == 1 ? ctx->other_main_f : ctx->main_f);
}

static DWORD WINAPI ws_thread_b_proc(void *arg)
{
    struct ws_fiber_ctx *ctx = (struct ws_fiber_ctx *)arg;
    void *fb = ConvertThreadToFiber(NULL);
    CHECK(fb != NULL);
    ctx->other_main_f = fb;
    SwitchToFiber(ctx->work_f);
    CHECK(ctx->jumped == 1);

    /* After cross-thread SEH unwind on Thread B, MessageUse MUST be released! */
    ULONG st = 0;
    CHECK(f_WsGetMessageProperty(ctx->msg, 0 /* WS_MESSAGE_PROPERTY_STATE */, &st, sizeof(st), NULL) == S_OK);
    CHECK(f_WsResetMessage(ctx->msg, NULL) == S_OK);

    DeleteFiber(ctx->work_f);
    ctx->work_f = NULL;
    CHECK(ConvertFiberToThread());
    return 0;
}

static void ws_prepare_msg(void **out_msg, void **out_writer)
{
    void *msg = NULL, *w = NULL;
    WS_XML_WRITER_TEXT_ENCODING_ enc = { { 1 /* TEXT */ }, 1 /* UTF8 */ };
    WS_XML_WRITER_BUFFER_OUTPUT_ out = { { 1 /* BUFFER */ } };
    CHECK(f_WsCreateMessage(2 /* SOAP_1_2 */, 2 /* ADDR_1_0 */, NULL, 0, &msg, NULL) == S_OK);
    CHECK(f_WsInitializeMessage(msg, 0 /* BLANK */, NULL, NULL) == S_OK);
    CHECK(f_WsCreateWriter(NULL, 0, &w, NULL) == S_OK);
    CHECK(f_WsSetOutput(w, &enc, &out, NULL, 0, NULL) == S_OK);
    CHECK(f_WsWriteEnvelopeStart(msg, w, NULL, NULL, NULL) == S_OK);
    *out_msg = msg;
    *out_writer = w;
}

static void test_webservices_message_use_fibers(void)
{
    HMODULE ws = LoadLibraryA("webservices.dll");
    CHECK(ws != NULL);
    if (!ws) return;
#define WP(n) f_##n = (pfn_##n)GetProcAddress(ws, #n); CHECK(f_##n != NULL)
    WP(WsCreateMessage); WP(WsFreeMessage); WP(WsResetMessage);
    WP(WsInitializeMessage); WP(WsGetMessageProperty);
    WP(WsCreateWriter); WP(WsFreeWriter); WP(WsSetOutput);
    WP(WsWriteEnvelopeStart); WP(WsWriteBody);
#undef WP
    if (g_fails) return;

    void *main_f = ConvertThreadToFiber(NULL);
    CHECK(main_f != NULL);
    if (!main_f) return;

    /* 3a: Same-thread cross-fiber exclusion (fiber-keyed busyFid) */
    {
        struct ws_fiber_ctx ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.main_f = main_f;
        ctx.mode = 0;
        ws_prepare_msg(&ctx.msg, &ctx.writer);
        ctx.work_f = CreateFiber(0, ws_worker_fiber_proc, &ctx);
        CHECK(ctx.work_f != NULL);
        SwitchToFiber(ctx.work_f);
        CHECK(ctx.cb_entered == 1);

        ULONG st = 0;
        /* Different fiber on the SAME OS thread must see WS_E_INVALID_OPERATION */
        CHECK(f_WsGetMessageProperty(ctx.msg, 0, &st, sizeof(st), NULL) == WS_E_INVALID_OPERATION_);

        /* Resume fiber so WsWriteBody finishes normally */
        SwitchToFiber(ctx.work_f);
        CHECK(f_WsGetMessageProperty(ctx.msg, 0, &st, sizeof(st), NULL) == S_OK);
        CHECK(f_WsResetMessage(ctx.msg, NULL) == S_OK);
        DeleteFiber(ctx.work_f);
        f_WsFreeMessage(ctx.msg);
        f_WsFreeWriter(ctx.writer);
    }

    /* 3b: Cross-thread fiber migration + SEH unwind (longjmp on Thread B) */
    {
        struct ws_fiber_ctx ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.main_f = main_f;
        ctx.mode = 1;
        ws_prepare_msg(&ctx.msg, &ctx.writer);
        ctx.work_f = CreateFiber(0, ws_worker_fiber_proc, &ctx);
        CHECK(ctx.work_f != NULL);
        SwitchToFiber(ctx.work_f);
        CHECK(ctx.cb_entered == 1);

        HANDLE tb = CreateThread(NULL, 0, ws_thread_b_proc, &ctx, 0, NULL);
        CHECK(tb != NULL);
        CHECK(WaitForSingleObject(tb, 5000) == WAIT_OBJECT_0);
        CloseHandle(tb);

        /* Also usable back on Thread A */
        ULONG st = 0;
        CHECK(f_WsGetMessageProperty(ctx.msg, 0, &st, sizeof(st), NULL) == S_OK);
        f_WsFreeMessage(ctx.msg);
        f_WsFreeWriter(ctx.writer);
    }

    /* 3c: DeleteFiber inside MessageUse (live message becomes usable again) */
    {
        struct ws_fiber_ctx ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.main_f = main_f;
        ctx.mode = 2;
        ws_prepare_msg(&ctx.msg, &ctx.writer);
        ctx.work_f = CreateFiber(0, ws_worker_fiber_proc, &ctx);
        CHECK(ctx.work_f != NULL);
        SwitchToFiber(ctx.work_f);
        CHECK(ctx.cb_entered == 1);

        ULONG st = 0;
        CHECK(f_WsGetMessageProperty(ctx.msg, 0, &st, sizeof(st), NULL) == WS_E_INVALID_OPERATION_);
        DeleteFiber(ctx.work_f);
        CHECK(f_WsGetMessageProperty(ctx.msg, 0, &st, sizeof(st), NULL) == S_OK);
        CHECK(f_WsResetMessage(ctx.msg, NULL) == S_OK);
        f_WsFreeMessage(ctx.msg);
        f_WsFreeWriter(ctx.writer);
    }

    /* 3d: DeleteFiber inside MessageUse after concurrent WsFreeMessage (deferred retire + drain) */
    for (int i = 0; i < 16; i++) {
        struct ws_fiber_ctx ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.main_f = main_f;
        ctx.mode = 2;
        ws_prepare_msg(&ctx.msg, &ctx.writer);
        ctx.work_f = CreateFiber(0, ws_worker_fiber_proc, &ctx);
        CHECK(ctx.work_f != NULL);
        SwitchToFiber(ctx.work_f);
        CHECK(ctx.cb_entered == 1);

        f_WsFreeMessage(ctx.msg); /* deferred while busyFid != 0 */
        DeleteFiber(ctx.work_f);  /* at_end=true unwind_release retires msg cleanly */

        ULONG st = 0;
        CHECK(f_WsGetMessageProperty(ctx.msg, 0, &st, sizeof(st), NULL) == E_INVALIDARG);
        f_WsFreeWriter(ctx.writer);
    }

    CHECK(ConvertFiberToThread());
}

int main(void)
{
    test_rcu_sync_futex_wake();
    test_asf_and_mf_locks();
    test_esent_wait_db_io_idle_suspend();
    test_webservices_message_use_fibers();
    if (g_fails) {
        printf("TEST_H68_P0_DLK1_1440 FAILED (%ld)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H68_P0_DLK1_1440 OK\n");
    return 0;
}
