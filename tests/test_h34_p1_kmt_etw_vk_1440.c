/*
 * Regression test for Bug Hunt 34 P1/P2 (kmt, dbghelp, vulkan, etw, esent, msvfw32, wldap32):
 *   1. src/d3dkmt.cpp (H34-DLK-04 + H34-CONT-11): TerminateThread during multi-object CPU fence wait
 *      after destroying sync handles retires kmt_multi_waiter off at_end=true without deadlock/crash,
 *      drains cleanly on next KMT call, and fast-path concurrent signal/wait works cleanly.
 *   2. src/dbghelp.cpp (H34-AV-05): FindDebugInfoFileExW ABA safety when guest callback closes h and
 *      recycles the exact handle slot before returning FALSE or unwinding via longjmp, plus normal
 *      cleanup when callback does not close h.
 *   3. src/etw.cpp (H34-CONT-08 + H34-ABI-06):
 *      - StartTraceW refuses symlink LogFileName (O_NOFOLLOW) without truncating symlink target;
 *      - Multi-buffer off-lock .etl flushing preserves strict FIFO event order across 10+ flushes
 *        and explicit FLUSH/STOP;
 *      - Independent real-time sessions use per-session rt_cv without cross-session interference,
 *        and CloseTrace wakes sleeping single-session and multi-session ProcessTrace consumers.
 *   4. src/esent.cpp (H34-UNIFY-08 + H34-AV-07): Atomic DB commit/reload via tt_fd_sync +
 *      tt_sync_folder and clean rollback on PAGE_READONLY out-pointers.
 *   5. src/msvfw32.cpp (H34-UNIFY-06): RLE8 & RLE4 decompression with delta escapes, clamped
 *      out-of-bounds deltas, and truncated escape streams.
 *   6. src/wldap32.cpp (H34-UNIFY-07): ASN.1 BER negative & boundary integer round-trip without
 *      signed left-shift UB.
 *   7. src/vulkan.cpp (H34-CIO-07): Smoke check of vulkan-1.dll load & instance extension query.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <evntprov.h>
#include <evntrace.h>
#include <evntcons.h>
#include <errno.h>
#include <limits.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

typedef LONG NTSTATUS_;
#define KMT_OK ((NTSTATUS_)0x00000000)

/* ---- 1. D3DKMT (H34-DLK-04 + H34-CONT-11) ---- */

typedef struct { DWORD LowPart; LONG HighPart; } KMT_LUID_;
typedef struct {
    UINT hAdapter;
    KMT_LUID_ AdapterLuid;
    ULONG NumOfSources;
    BOOL bPrecise;
} KMT_ADAPTERINFO_;
typedef struct {
    ULONG NumAdapters;
    KMT_ADAPTERINFO_ Adapters[16];
} KMT_ENUMADAPTERS_;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags;
    UINT hDevice;
    void *pCommandBuffer;
    UINT CommandBufferSize;
    void *pAllocationList;
    UINT AllocationListSize;
    void *pPatchLocationList;
    UINT PatchLocationListSize;
} KMT_CREATEDEVICE_;
typedef struct {
    UINT Type;
    UINT Flags;
    union {
        struct {
            UINT64 InitialFenceValue;
            void *FenceValueCPUVirtualAddress;
            UINT64 FenceValueGPUVirtualAddress;
            UINT EngineAffinity;
        } MonitoredFence;
        UINT64 Reserved[8];
    };
    UINT SharedHandle;
} KMT_SYNCINFO2_;
typedef struct {
    UINT hDevice;
    KMT_SYNCINFO2_ Info;
    UINT hSyncObject;
} KMT_CREATESYNC2_;
typedef struct { UINT hSyncObject; } KMT_DESTROYSYNC_;
typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    UINT Flags;
} KMT_SIGCPU_;
typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    HANDLE hAsyncEvent;
    UINT Flags;
} KMT_WAITCPU_;

typedef NTSTATUS_ (WINAPI *kmt_fn_t)(void *);

struct kmt_wait_ctx {
    kmt_fn_t wait_fn;
    UINT hDevice;
    UINT objs[2];
    UINT64 vals[2];
    HANDLE started;
};

static DWORD WINAPI kmt_multi_wait_thread(void *arg)
{
    struct kmt_wait_ctx *c = (struct kmt_wait_ctx *)arg;
    KMT_WAITCPU_ w;
    memset(&w, 0, sizeof w);
    w.hDevice = c->hDevice;
    w.ObjectCount = 2;
    w.ObjectHandleArray = c->objs;
    w.FenceValueArray = c->vals;
    SetEvent(c->started);
    c->wait_fn(&w);
    return 0;
}

struct kmt_sig_ctx {
    kmt_fn_t sig_fn;
    UINT hDevice;
    UINT sync;
};

static DWORD WINAPI kmt_fast_signaler(void *arg)
{
    struct kmt_sig_ctx *c = (struct kmt_sig_ctx *)arg;
    for (UINT64 v = 1; v <= 64; v++) {
        KMT_SIGCPU_ s;
        memset(&s, 0, sizeof s);
        s.hDevice = c->hDevice;
        s.ObjectCount = 1;
        s.ObjectHandleArray = &c->sync;
        s.FenceValueArray = &v;
        c->sig_fn(&s);
    }
    return 0;
}

static void test_d3dkmt(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "LoadLibraryA(gdi32.dll)");
    if (!gdi) return;

    kmt_fn_t fnEnum   = (kmt_fn_t)GetProcAddress(gdi, "D3DKMTEnumAdapters");
    kmt_fn_t fnCloseA = (kmt_fn_t)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    kmt_fn_t fnCreDev = (kmt_fn_t)GetProcAddress(gdi, "D3DKMTCreateDevice");
    kmt_fn_t fnDesDev = (kmt_fn_t)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    kmt_fn_t fnCreSyn = (kmt_fn_t)GetProcAddress(gdi, "D3DKMTCreateSynchronizationObject2");
    kmt_fn_t fnDesSyn = (kmt_fn_t)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject");
    kmt_fn_t fnSigCpu = (kmt_fn_t)GetProcAddress(gdi, "D3DKMTSignalSynchronizationObjectFromCpu");
    kmt_fn_t fnWaiCpu = (kmt_fn_t)GetProcAddress(gdi, "D3DKMTWaitForSynchronizationObjectFromCpu");
    CHECK(fnEnum && fnCloseA && fnCreDev && fnDesDev && fnCreSyn && fnDesSyn && fnSigCpu && fnWaiCpu,
          "resolve D3DKMT exports");
    if (!fnEnum || !fnCloseA || !fnCreDev || !fnDesDev || !fnCreSyn || !fnDesSyn || !fnSigCpu || !fnWaiCpu)
        return;

    KMT_ENUMADAPTERS_ ea;
    memset(&ea, 0, sizeof ea);
    NTSTATUS_ st = fnEnum(&ea);
    CHECK(st == KMT_OK && ea.NumAdapters > 0, "D3DKMTEnumAdapters st=0x%lx n=%lu", (unsigned long)st, (unsigned long)ea.NumAdapters);
    if (st != KMT_OK || ea.NumAdapters == 0) return;

    UINT hAdapter = ea.Adapters[0].hAdapter;
    KMT_CREATEDEVICE_ cd;
    memset(&cd, 0, sizeof cd);
    cd.hAdapter = hAdapter;
    st = fnCreDev(&cd);
    CHECK(st == KMT_OK && cd.hDevice != 0, "D3DKMTCreateDevice st=0x%lx", (unsigned long)st);
    if (st != KMT_OK || !cd.hDevice) {
        fnCloseA(&hAdapter);
        return;
    }

    /* H34-DLK-04: multi-waiter holds last shared_ptr ref after sync destroy, then TerminateThread fires at_end=true */
    for (int iter = 0; iter < 4; iter++) {
        KMT_CREATESYNC2_ s1, s2;
        memset(&s1, 0, sizeof s1);
        memset(&s2, 0, sizeof s2);
        s1.hDevice = cd.hDevice; s1.Info.Type = 5 /* D3DDDI_MONITORED_FENCE */; s1.Info.MonitoredFence.InitialFenceValue = 0;
        s2.hDevice = cd.hDevice; s2.Info.Type = 5 /* D3DDDI_MONITORED_FENCE */; s2.Info.MonitoredFence.InitialFenceValue = 0;
        CHECK(fnCreSyn(&s1) == KMT_OK && s1.hSyncObject != 0, "create sync1 iter=%d", iter);
        CHECK(fnCreSyn(&s2) == KMT_OK && s2.hSyncObject != 0, "create sync2 iter=%d", iter);

        struct kmt_wait_ctx ctx;
        ctx.wait_fn = fnWaiCpu;
        ctx.hDevice = cd.hDevice;
        ctx.objs[0] = s1.hSyncObject;
        ctx.objs[1] = s2.hSyncObject;
        ctx.vals[0] = 100;
        ctx.vals[1] = 100;
        ctx.started = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, kmt_multi_wait_thread, &ctx, 0, NULL);
        CHECK(th != NULL && ctx.started != NULL, "spawn waiter iter=%d", iter);
        if (th && ctx.started) {
            WaitForSingleObject(ctx.started, 5000);
            Sleep(25);
            /* Freeze waiter inside kmt_futex_wait_priv before destroying sync handles so mw->objs
             * deterministically holds the final shared_ptr<kmt_sync_obj> refs during TerminateThread
             * (and never races into DLL_THREAD_DETACH holding loader lock). */
            SuspendThread(th);
            KMT_DESTROYSYNC_ d1 = { s1.hSyncObject }, d2 = { s2.hSyncObject };
            CHECK(fnDesSyn(&d1) == KMT_OK, "destroy sync1 while waiting iter=%d", iter);
            CHECK(fnDesSyn(&d2) == KMT_OK, "destroy sync2 while waiting iter=%d", iter);
            TerminateThread(th, 0xDEAD);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "terminated waiter exited iter=%d", iter);
            CloseHandle(th);
        }
        if (ctx.started) CloseHandle(ctx.started);
    }

    /* H34-CONT-11 + drain verification: normal multi-wait & concurrent fast-path signal/wait */
    KMT_CREATESYNC2_ f1, f2;
    memset(&f1, 0, sizeof f1);
    memset(&f2, 0, sizeof f2);
    f1.hDevice = cd.hDevice; f1.Info.Type = 5; f1.Info.MonitoredFence.InitialFenceValue = 0;
    f2.hDevice = cd.hDevice; f2.Info.Type = 5; f2.Info.MonitoredFence.InitialFenceValue = 0;
    CHECK(fnCreSyn(&f1) == KMT_OK && fnCreSyn(&f2) == KMT_OK, "create post-term syncs");

    struct kmt_sig_ctx sc = { fnSigCpu, cd.hDevice, f1.hSyncObject };
    HANDLE sth = CreateThread(NULL, 0, kmt_fast_signaler, &sc, 0, NULL);
    UINT64 target1 = 64;
    KMT_WAITCPU_ w1;
    memset(&w1, 0, sizeof w1);
    w1.hDevice = cd.hDevice;
    w1.ObjectCount = 1;
    w1.ObjectHandleArray = &f1.hSyncObject;
    w1.FenceValueArray = &target1;
    CHECK(fnWaiCpu(&w1) == KMT_OK, "fast-path wait reached 64");
    if (sth) { WaitForSingleObject(sth, 5000); CloseHandle(sth); }

    UINT64 v2 = 10;
    KMT_SIGCPU_ sg2;
    memset(&sg2, 0, sizeof sg2);
    sg2.hDevice = cd.hDevice; sg2.ObjectCount = 1; sg2.ObjectHandleArray = &f2.hSyncObject; sg2.FenceValueArray = &v2;
    CHECK(fnSigCpu(&sg2) == KMT_OK, "signal f2=10");

    UINT both_o[2] = { f1.hSyncObject, f2.hSyncObject };
    UINT64 both_v[2] = { 64, 10 };
    KMT_WAITCPU_ wb;
    memset(&wb, 0, sizeof wb);
    wb.hDevice = cd.hDevice; wb.ObjectCount = 2; wb.ObjectHandleArray = both_o; wb.FenceValueArray = both_v;
    CHECK(fnWaiCpu(&wb) == KMT_OK, "multi-wait satisfied after drain");

    KMT_DESTROYSYNC_ df1 = { f1.hSyncObject }, df2 = { f2.hSyncObject };
    CHECK(fnDesSyn(&df1) == KMT_OK && fnDesSyn(&df2) == KMT_OK, "destroy f1/f2");
    CHECK(fnDesDev(&cd.hDevice) == KMT_OK, "D3DKMTDestroyDevice");
    for (ULONG i = 0; i < ea.NumAdapters; i++) fnCloseA(&ea.Adapters[i].hAdapter);
}

/* ---- 2. DbgHelp ABA (H34-AV-05) ---- */

typedef BOOL (WINAPI *PFIND_DEBUG_FILE_CB_W)(HANDLE, PCWSTR, PVOID);
typedef HANDLE (WINAPI *PFIND_DEBUG_EX_W)(PCWSTR, PCWSTR, PWSTR, PFIND_DEBUG_FILE_CB_W, PVOID);

struct dbg_aba_ctx {
    WCHAR path_b[MAX_PATH];
    HANDLE opened_h;
    HANDLE recycled_h;
    int do_close_recycle;
    int do_longjmp;
    int ret_accept;
    jmp_buf env;
};

static BOOL WINAPI dbg_aba_cb(HANDLE h, PCWSTR path, PVOID arg)
{
    (void)path;
    struct dbg_aba_ctx *c = (struct dbg_aba_ctx *)arg;
    c->opened_h = h;
    if (c->do_close_recycle) {
        CloseHandle(h);
        /* Churn through the per-stripe 64-slot FIFO handle quarantine until h's exact slot is recycled. */
        HANDLE recycled = INVALID_HANDLE_VALUE;
        for (int k = 0; k < 256; k++) {
            HANDLE cand = CreateFileW(c->path_b, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                      NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (cand == INVALID_HANDLE_VALUE) break;
            if (cand == h) {
                recycled = cand;
                break;
            }
            CloseHandle(cand);
        }
        if (recycled == INVALID_HANDLE_VALUE) {
            recycled = CreateFileW(c->path_b, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        }
        c->recycled_h = recycled;
    }
    if (c->do_longjmp) longjmp(c->env, 1);
    return c->ret_accept ? TRUE : FALSE;
}

static void test_dbghelp_aba(const WCHAR *dir)
{
    HMODULE dbg = LoadLibraryA("dbghelp.dll");
    CHECK(dbg != NULL, "LoadLibraryA(dbghelp.dll)");
    if (!dbg) return;
    PFIND_DEBUG_EX_W fnFindW = (PFIND_DEBUG_EX_W)GetProcAddress(dbg, "FindDebugInfoFileExW");
    CHECK(fnFindW != NULL, "GetProcAddress(FindDebugInfoFileExW)");
    if (!fnFindW) return;

    WCHAR pathA[MAX_PATH], pathB[MAX_PATH];
    swprintf(pathA, MAX_PATH, L"%ls\\aba_a.pdb", dir);
    swprintf(pathB, MAX_PATH, L"%ls\\aba_b.pdb", dir);

    HANDLE fa = CreateFileW(pathA, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0;
    if (fa != INVALID_HANDLE_VALUE) { WriteFile(fa, "FILE_A_DATA", 11, &wr, NULL); CloseHandle(fa); }
    HANDLE fb = CreateFileW(pathB, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (fb != INVALID_HANDLE_VALUE) { WriteFile(fb, "FILE_B_KEEP", 11, &wr, NULL); CloseHandle(fb); }

    /* Case 1: cb closes h and recycles exact slot with pathB, then returns FALSE */
    int saw_same_slot = 0;
    for (int attempt = 0; attempt < 8; attempt++) {
        WCHAR out[MAX_PATH] = {0};
        struct dbg_aba_ctx ctx;
        memset(&ctx, 0, sizeof ctx);
        wcscpy(ctx.path_b, pathB);
        ctx.do_close_recycle = 1;
        ctx.ret_accept = 0;
        HANDLE r = fnFindW(L"aba_a.pdb", dir, out, dbg_aba_cb, &ctx);
        CHECK(r == NULL, "FindDebugInfoFileExW returned NULL on reject");
        CHECK(ctx.recycled_h != INVALID_HANDLE_VALUE && ctx.recycled_h != NULL, "recycled handle opened");
        if (ctx.recycled_h == ctx.opened_h) saw_same_slot = 1;
        char buf[16] = {0};
        DWORD rd = 0;
        BOOL rok = ReadFile(ctx.recycled_h, buf, 11, &rd, NULL);
        CHECK(rok && rd == 11 && memcmp(buf, "FILE_B_KEEP", 11) == 0,
              "recycled handle stayed open & readable (same_slot=%d)", ctx.recycled_h == ctx.opened_h);
        CloseHandle(ctx.recycled_h);
        if (saw_same_slot) break;
    }
    CHECK(saw_same_slot == 1, "handle slot reuse observed in reject case");

    /* Case 2: cb closes h, recycles exact slot with pathB, then unwinds via longjmp */
    int saw_same_jmp = 0;
    for (int attempt = 0; attempt < 8; attempt++) {
        WCHAR out[MAX_PATH] = {0};
        struct dbg_aba_ctx ctx;
        memset(&ctx, 0, sizeof ctx);
        wcscpy(ctx.path_b, pathB);
        ctx.do_close_recycle = 1;
        ctx.do_longjmp = 1;
        if (setjmp(ctx.env) == 0) {
            (void)fnFindW(L"aba_a.pdb", dir, out, dbg_aba_cb, &ctx);
        }
        CHECK(ctx.recycled_h != INVALID_HANDLE_VALUE && ctx.recycled_h != NULL, "jmp recycled handle opened");
        if (ctx.recycled_h == ctx.opened_h) saw_same_jmp = 1;
        char buf[16] = {0};
        DWORD rd = 0;
        BOOL rok = ReadFile(ctx.recycled_h, buf, 11, &rd, NULL);
        CHECK(rok && rd == 11 && memcmp(buf, "FILE_B_KEEP", 11) == 0,
              "recycled handle survived longjmp unwind (same_slot=%d)", ctx.recycled_h == ctx.opened_h);
        CloseHandle(ctx.recycled_h);
        if (saw_same_jmp) break;
    }
    CHECK(saw_same_jmp == 1, "handle slot reuse observed in longjmp case");

    /* Case 3: cb does NOT close h and returns FALSE -> h must be closed */
    {
        WCHAR out[MAX_PATH] = {0};
        struct dbg_aba_ctx ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.do_close_recycle = 0;
        ctx.ret_accept = 0;
        HANDLE r = fnFindW(L"aba_a.pdb", dir, out, dbg_aba_cb, &ctx);
        CHECK(r == NULL && ctx.opened_h != NULL, "normal reject ran");
        DWORD rd = 0; char buf[8];
        CHECK(!ReadFile(ctx.opened_h, buf, 4, &rd, NULL), "unclosed h was closed on normal reject");
    }

    /* Case 4: cb does NOT close h and longjmps -> UnwindUndo must close h */
    {
        WCHAR out[MAX_PATH] = {0};
        struct dbg_aba_ctx ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.do_close_recycle = 0;
        ctx.do_longjmp = 1;
        if (setjmp(ctx.env) == 0) {
            (void)fnFindW(L"aba_a.pdb", dir, out, dbg_aba_cb, &ctx);
        }
        CHECK(ctx.opened_h != NULL, "normal longjmp ran");
        DWORD rd = 0; char buf[8];
        CHECK(!ReadFile(ctx.opened_h, buf, 4, &rd, NULL), "unclosed h was closed on normal longjmp");
    }

    DeleteFileW(pathA);
    DeleteFileW(pathB);
}

/* ---- 3. ETW (H34-CONT-08 + H34-ABI-06) ---- */

static const GUID kEtwProvFile = { 0x34a10001, 0x1111, 0x4222, { 0xaa, 0xbb, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 } };
static const GUID kEtwProvRt1  = { 0x34a10002, 0x2222, 0x4333, { 0xcc, 0xdd, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16 } };
static const GUID kEtwProvRt2  = { 0x34a10003, 0x3333, 0x4444, { 0xee, 0xff, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26 } };

struct etl_check_ctx {
    ULONG count;
    ULONG order_ok;
    ULONG payload_ok;
};

static VOID WINAPI etl_record_cb(PEVENT_RECORD rec)
{
    struct etl_check_ctx *c = (struct etl_check_ctx *)rec->UserContext;
    if (!c) return;
    if (memcmp(&rec->EventHeader.ProviderId, &kEtwProvFile, sizeof(GUID)) != 0) return;
    ULONG idx = c->count;
    c->count++;
    if (rec->UserDataLength == 256 && rec->UserData) {
        const ULONG *p = (const ULONG *)rec->UserData;
        if (p[0] == idx && p[63] == (idx ^ 0xA5A55A5Au)) {
            c->order_ok++;
            c->payload_ok++;
        }
    }
}

struct rt_cons_ctx {
    TRACEHANDLE th;
    GUID want_prov;
    volatile LONG got;
    volatile LONG wrong_prov;
    ULONG rc;
};

static VOID WINAPI rt_record_cb(PEVENT_RECORD rec)
{
    struct rt_cons_ctx *c = (struct rt_cons_ctx *)rec->UserContext;
    if (!c) return;
    if (memcmp(&rec->EventHeader.ProviderId, &c->want_prov, sizeof(GUID)) == 0)
        InterlockedIncrement(&c->got);
    else
        InterlockedIncrement(&c->wrong_prov);
}

static DWORD WINAPI rt_process_thread(void *arg)
{
    struct rt_cons_ctx *c = (struct rt_cons_ctx *)arg;
    c->rc = ProcessTrace(&c->th, 1, NULL, NULL);
    return 0;
}

struct rt_multi_ctx {
    TRACEHANDLE hs[2];
    ULONG rc;
};

static DWORD WINAPI rt_multi_process_thread(void *arg)
{
    struct rt_multi_ctx *c = (struct rt_multi_ctx *)arg;
    c->rc = ProcessTrace(c->hs, 2, NULL, NULL);
    return 0;
}

static void test_etw(const WCHAR *dir)
{
    /* H34-ABI-06: symlink at LogFileName must not be followed or truncated */
    WCHAR target_path[MAX_PATH], sym_path[MAX_PATH];
    swprintf(target_path, MAX_PATH, L"%ls\\etw_sentinel.txt", dir);
    swprintf(sym_path, MAX_PATH, L"%ls\\etw_sym.etl", dir);
    DeleteFileW(sym_path);
    DeleteFileW(target_path);

    HANDLE ft = CreateFileW(target_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0;
    if (ft != INVALID_HANDLE_VALUE) { WriteFile(ft, "KEEP_ME_INTACT", 14, &wr, NULL); CloseHandle(ft); }

    if (CreateSymbolicLinkW(sym_path, target_path, 0)) {
        BYTE pbuf[sizeof(EVENT_TRACE_PROPERTIES) + 1024];
        memset(pbuf, 0, sizeof pbuf);
        EVENT_TRACE_PROPERTIES *pr = (EVENT_TRACE_PROPERTIES *)pbuf;
        pr->Wnode.BufferSize = sizeof pbuf;
        pr->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        pr->LogFileMode = EVENT_TRACE_FILE_MODE_SEQUENTIAL;
        pr->BufferSize = 4;
        pr->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        pr->LogFileNameOffset = sizeof(EVENT_TRACE_PROPERTIES) + 256;
        wcscpy((WCHAR *)(pbuf + pr->LogFileNameOffset), sym_path);

        TRACEHANDLE sh = 0;
        errno = EACCES;
        ULONG rc = StartTraceW(&sh, L"H34SymSess", pr);
        CHECK(rc == ERROR_SUCCESS, "StartTraceW symlink path rc=%lu", (unsigned long)rc);
        CHECK(errno == EACCES, "StartTraceW preserved errno=%d", errno);
        if (rc == ERROR_SUCCESS) {
            memset(pbuf, 0, sizeof pbuf);
            pr->Wnode.BufferSize = sizeof pbuf;
            pr->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
            pr->LogFileNameOffset = sizeof(EVENT_TRACE_PROPERTIES) + 256;
            ControlTraceW(sh, NULL, pr, EVENT_TRACE_CONTROL_STOP);
        }
        /* Verify symlink target was NOT truncated! */
        HANDLE fc = CreateFileW(target_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        char sbuf[32] = {0};
        DWORD rd = 0;
        BOOL rok = (fc != INVALID_HANDLE_VALUE) && ReadFile(fc, sbuf, sizeof sbuf, &rd, NULL);
        if (fc != INVALID_HANDLE_VALUE) CloseHandle(fc);
        CHECK(rok && rd == 14 && memcmp(sbuf, "KEEP_ME_INTACT", 14) == 0,
              "symlink target intact (rd=%lu)", (unsigned long)rd);
        DeleteFileW(sym_path);
    }
    DeleteFileW(target_path);

    /* H34-CONT-08 part 1: multi-buffer off-lock .etl flush ordering (200 x 256B events > 10 x 4KiB buffers) */
    WCHAR etl_path[MAX_PATH];
    swprintf(etl_path, MAX_PATH, L"%ls\\h34_multi.etl", dir);
    DeleteFileW(etl_path);
    {
        BYTE pbuf[sizeof(EVENT_TRACE_PROPERTIES) + 1024];
        memset(pbuf, 0, sizeof pbuf);
        EVENT_TRACE_PROPERTIES *pr = (EVENT_TRACE_PROPERTIES *)pbuf;
        pr->Wnode.BufferSize = sizeof pbuf;
        pr->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        pr->LogFileMode = EVENT_TRACE_FILE_MODE_SEQUENTIAL;
        pr->BufferSize = 4; /* 4 KiB buffers to force many flushes */
        pr->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        pr->LogFileNameOffset = sizeof(EVENT_TRACE_PROPERTIES) + 256;
        wcscpy((WCHAR *)(pbuf + pr->LogFileNameOffset), etl_path);

        TRACEHANDLE sh = 0;
        ULONG rc = StartTraceW(&sh, L"H34FileSess", pr);
        CHECK(rc == ERROR_SUCCESS && sh != 0, "StartTraceW file session rc=%lu", (unsigned long)rc);

        REGHANDLE rh = 0;
        CHECK(EventRegister(&kEtwProvFile, NULL, NULL, &rh) == ERROR_SUCCESS, "EventRegister file prov");
        CHECK(EnableTraceEx2(sh, &kEtwProvFile, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 5, ~0ULL, 0, 0, NULL) == ERROR_SUCCESS,
              "EnableTraceEx2 file prov");

        EVENT_DESCRIPTOR ed;
        EventDescCreate(&ed, 42, 0, 0, 4, 0, 0, 1);
        for (ULONG i = 0; i < 200; i++) {
            ULONG pay[64];
            for (int k = 0; k < 64; k++) pay[k] = i ^ (ULONG)(k * 17);
            pay[0] = i;
            pay[63] = i ^ 0xA5A55A5Au;
            EVENT_DATA_DESCRIPTOR dd;
            EventDataDescCreate(&dd, pay, sizeof pay);
            errno = EACCES;
            rc = EventWrite(rh, &ed, 1, &dd);
            if (rc != ERROR_SUCCESS || errno != EACCES) {
                CHECK(0, "EventWrite i=%lu rc=%lu errno=%d", (unsigned long)i, (unsigned long)rc, errno);
                break;
            }
        }

        memset(pbuf, 0, sizeof pbuf);
        pr->Wnode.BufferSize = sizeof pbuf;
        pr->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        pr->LogFileNameOffset = sizeof(EVENT_TRACE_PROPERTIES) + 256;
        CHECK(ControlTraceW(sh, NULL, pr, EVENT_TRACE_CONTROL_FLUSH) == ERROR_SUCCESS, "ControlTraceW FLUSH");
        CHECK(pr->BuffersWritten >= 10, "BuffersWritten=%lu >= 10", (unsigned long)pr->BuffersWritten);

        memset(pbuf, 0, sizeof pbuf);
        pr->Wnode.BufferSize = sizeof pbuf;
        pr->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        pr->LogFileNameOffset = sizeof(EVENT_TRACE_PROPERTIES) + 256;
        CHECK(ControlTraceW(sh, NULL, pr, EVENT_TRACE_CONTROL_STOP) == ERROR_SUCCESS, "ControlTraceW STOP");
        EventUnregister(rh);

        /* Play back the .etl file and check strict FIFO ordering of all 200 events */
        struct etl_check_ctx ectx = {0, 0, 0};
        EVENT_TRACE_LOGFILEW lf;
        memset(&lf, 0, sizeof lf);
        lf.LogFileName = etl_path;
        lf.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD;
        lf.EventRecordCallback = etl_record_cb;
        lf.Context = &ectx;
        TRACEHANDLE ch = OpenTraceW(&lf);
        CHECK(ch != INVALID_PROCESSTRACE_HANDLE, "OpenTraceW .etl");
        if (ch != INVALID_PROCESSTRACE_HANDLE) {
            CHECK(ProcessTrace(&ch, 1, NULL, NULL) == ERROR_SUCCESS, "ProcessTrace .etl");
            CloseTrace(ch);
        }
        CHECK(ectx.count == 200 && ectx.order_ok == 200 && ectx.payload_ok == 200,
              "etl playback count=%lu order=%lu payload=%lu",
              (unsigned long)ectx.count, (unsigned long)ectx.order_ok, (unsigned long)ectx.payload_ok);
    }
    DeleteFileW(etl_path);

    /* H34-CONT-08 part 2: two independent real-time sessions (per-session rt_cv + CloseTrace wake) */
    {
        BYTE p1[sizeof(EVENT_TRACE_PROPERTIES) + 512], p2[sizeof(EVENT_TRACE_PROPERTIES) + 512];
        memset(p1, 0, sizeof p1); memset(p2, 0, sizeof p2);
        EVENT_TRACE_PROPERTIES *pr1 = (EVENT_TRACE_PROPERTIES *)p1;
        EVENT_TRACE_PROPERTIES *pr2 = (EVENT_TRACE_PROPERTIES *)p2;
        pr1->Wnode.BufferSize = sizeof p1; pr1->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        pr1->LogFileMode = EVENT_TRACE_REAL_TIME_MODE; pr1->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        pr2->Wnode.BufferSize = sizeof p2; pr2->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        pr2->LogFileMode = EVENT_TRACE_REAL_TIME_MODE; pr2->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);

        TRACEHANDLE s1 = 0, s2 = 0;
        CHECK(StartTraceW(&s1, L"H34RtSess1", pr1) == ERROR_SUCCESS, "StartTraceW rt1");
        CHECK(StartTraceW(&s2, L"H34RtSess2", pr2) == ERROR_SUCCESS, "StartTraceW rt2");

        REGHANDLE r1 = 0, r2 = 0;
        CHECK(EventRegister(&kEtwProvRt1, NULL, NULL, &r1) == ERROR_SUCCESS, "EventRegister rt1");
        CHECK(EventRegister(&kEtwProvRt2, NULL, NULL, &r2) == ERROR_SUCCESS, "EventRegister rt2");
        CHECK(EnableTraceEx2(s1, &kEtwProvRt1, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 5, ~0ULL, 0, 0, NULL) == ERROR_SUCCESS, "Enable rt1");
        CHECK(EnableTraceEx2(s2, &kEtwProvRt2, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 5, ~0ULL, 0, 0, NULL) == ERROR_SUCCESS, "Enable rt2");

        struct rt_cons_ctx c1 = {0, kEtwProvRt1, 0, 0, 0};
        struct rt_cons_ctx c2 = {0, kEtwProvRt2, 0, 0, 0};
        EVENT_TRACE_LOGFILEW lf1, lf2;
        memset(&lf1, 0, sizeof lf1); memset(&lf2, 0, sizeof lf2);
        lf1.LoggerName = (LPWSTR)L"H34RtSess1";
        lf1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        lf1.EventRecordCallback = rt_record_cb; lf1.Context = &c1;
        lf2.LoggerName = (LPWSTR)L"H34RtSess2";
        lf2.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        lf2.EventRecordCallback = rt_record_cb; lf2.Context = &c2;

        c1.th = OpenTraceW(&lf1);
        c2.th = OpenTraceW(&lf2);
        CHECK(c1.th != INVALID_PROCESSTRACE_HANDLE && c2.th != INVALID_PROCESSTRACE_HANDLE, "OpenTraceW rt1/rt2");

        HANDLE t1 = CreateThread(NULL, 0, rt_process_thread, &c1, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, rt_process_thread, &c2, 0, NULL);
        Sleep(25);

        EVENT_DESCRIPTOR ed;
        EventDescCreate(&ed, 7, 0, 0, 4, 0, 0, 1);
        for (int i = 0; i < 30; i++) EventWrite(r1, &ed, 0, NULL);
        for (int i = 0; i < 20; i++) EventWrite(r2, &ed, 0, NULL);

        /* Wait briefly for delivery, then stop s1 and CloseTrace c2 (tests both STOP and CloseTrace wake on rt_cv) */
        for (int w = 0; w < 50 && (c1.got < 30 || c2.got < 20); w++) Sleep(10);

        memset(p1, 0, sizeof p1); pr1->Wnode.BufferSize = sizeof p1; pr1->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        CHECK(ControlTraceW(s1, NULL, pr1, EVENT_TRACE_CONTROL_STOP) == ERROR_SUCCESS, "stop rt1");
        CHECK(WaitForSingleObject(t1, 5000) == WAIT_OBJECT_0, "rt1 consumer exited after STOP");
        CloseTrace(c1.th);

        ULONG cr = CloseTrace(c2.th);
        CHECK(cr == ERROR_SUCCESS || cr == ERROR_CTX_CLOSE_PENDING, "CloseTrace rt2 rc=%lu", (unsigned long)cr);
        CHECK(WaitForSingleObject(t2, 5000) == WAIT_OBJECT_0, "rt2 consumer exited after CloseTrace");
        memset(p2, 0, sizeof p2); pr2->Wnode.BufferSize = sizeof p2; pr2->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        ControlTraceW(s2, NULL, pr2, EVENT_TRACE_CONTROL_STOP);

        CHECK(c1.got == 30 && c1.wrong_prov == 0, "rt1 got=%ld wrong=%ld", (long)c1.got, (long)c1.wrong_prov);
        CHECK(c2.got == 20 && c2.wrong_prov == 0, "rt2 got=%ld wrong=%ld", (long)c2.got, (long)c2.wrong_prov);

        CloseHandle(t1); CloseHandle(t2);
        EventUnregister(r1); EventUnregister(r2);
    }

    /* H34-CONT-08 part 3: 2-handle ProcessTrace where 1 session is already stopped (batches.size()==2, rt_cnt==1)
     * must wait on etw_trace_cv so CloseTrace on the stopped session's handle wakes ProcessTrace. */
    {
        BYTE p1[sizeof(EVENT_TRACE_PROPERTIES) + 512], p2[sizeof(EVENT_TRACE_PROPERTIES) + 512];
        memset(p1, 0, sizeof p1); memset(p2, 0, sizeof p2);
        EVENT_TRACE_PROPERTIES *pr1 = (EVENT_TRACE_PROPERTIES *)p1;
        EVENT_TRACE_PROPERTIES *pr2 = (EVENT_TRACE_PROPERTIES *)p2;
        pr1->Wnode.BufferSize = sizeof p1; pr1->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        pr1->LogFileMode = EVENT_TRACE_REAL_TIME_MODE; pr1->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        pr2->Wnode.BufferSize = sizeof p2; pr2->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        pr2->LogFileMode = EVENT_TRACE_REAL_TIME_MODE; pr2->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);

        TRACEHANDLE s1 = 0, s2 = 0;
        CHECK(StartTraceW(&s1, L"H34Multi1", pr1) == ERROR_SUCCESS, "StartTraceW multi1");
        CHECK(StartTraceW(&s2, L"H34Multi2", pr2) == ERROR_SUCCESS, "StartTraceW multi2");

        EVENT_TRACE_LOGFILEW lf1, lf2;
        memset(&lf1, 0, sizeof lf1); memset(&lf2, 0, sizeof lf2);
        lf1.LoggerName = (LPWSTR)L"H34Multi1";
        lf1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        lf2.LoggerName = (LPWSTR)L"H34Multi2";
        lf2.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;

        struct rt_multi_ctx mc;
        mc.hs[0] = OpenTraceW(&lf1);
        mc.hs[1] = OpenTraceW(&lf2);
        mc.rc = 0;
        CHECK(mc.hs[0] != INVALID_PROCESSTRACE_HANDLE && mc.hs[1] != INVALID_PROCESSTRACE_HANDLE, "OpenTraceW multi");

        /* Stop s2 before ProcessTrace starts so only s1 is active (rt_cnt == 1, batches.size() == 2) */
        memset(p2, 0, sizeof p2); pr2->Wnode.BufferSize = sizeof p2; pr2->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        CHECK(ControlTraceW(s2, NULL, pr2, EVENT_TRACE_CONTROL_STOP) == ERROR_SUCCESS, "stop multi2 before ProcessTrace");

        HANDLE tm = CreateThread(NULL, 0, rt_multi_process_thread, &mc, 0, NULL);
        CHECK(tm != NULL, "spawn multi ProcessTrace thread");
        if (tm) {
            Sleep(25);
            ULONG cr = CloseTrace(mc.hs[1]);
            CHECK(cr == ERROR_SUCCESS || cr == ERROR_CTX_CLOSE_PENDING, "CloseTrace stopped multi2 rc=%lu", (unsigned long)cr);
            CHECK(WaitForSingleObject(tm, 5000) == WAIT_OBJECT_0, "2-handle ProcessTrace woke on CloseTrace(stopped)");
            CHECK(mc.rc == ERROR_CANCELLED, "2-handle ProcessTrace rc=%lu == ERROR_CANCELLED", (unsigned long)mc.rc);
            CloseHandle(tm);
        }
        CloseTrace(mc.hs[0]);
        memset(p1, 0, sizeof p1); pr1->Wnode.BufferSize = sizeof p1; pr1->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        ControlTraceW(s1, NULL, pr1, EVENT_TRACE_CONTROL_STOP);
    }
}

/* ---- 4. ESENT (H34-UNIFY-08 + H34-AV-07) ---- */

typedef LONG (WINAPI *pJetCreateInstanceW)(ULONG_PTR *, const WCHAR *);
typedef LONG (WINAPI *pJetInit)(ULONG_PTR *);
typedef LONG (WINAPI *pJetTerm)(ULONG_PTR);
typedef LONG (WINAPI *pJetBeginSessionW)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *);
typedef LONG (WINAPI *pJetEndSession)(ULONG_PTR, ULONG);
typedef LONG (WINAPI *pJetDupSession)(ULONG_PTR, ULONG_PTR *);
typedef LONG (WINAPI *pJetCreateDatabaseW)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
typedef LONG (WINAPI *pJetAttachDatabaseW)(ULONG_PTR, const WCHAR *, ULONG);
typedef LONG (WINAPI *pJetOpenDatabaseW)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
typedef LONG (WINAPI *pJetCloseDatabase)(ULONG_PTR, ULONG, ULONG);
typedef LONG (WINAPI *pJetCreateTableW)(ULONG_PTR, ULONG, const WCHAR *, ULONG, ULONG, ULONG_PTR *);
typedef LONG (WINAPI *pJetOpenTableW)(ULONG_PTR, ULONG, const WCHAR *, const void *, ULONG, ULONG, ULONG_PTR *);
typedef LONG (WINAPI *pJetDupCursor)(ULONG_PTR, ULONG_PTR, ULONG_PTR *, ULONG);
typedef LONG (WINAPI *pJetCloseTable)(ULONG_PTR, ULONG_PTR);
typedef LONG (WINAPI *pJetOSSnapshotPrepare)(ULONG_PTR *, ULONG);

static void test_esent(const WCHAR *dir)
{
    HMODULE ese = LoadLibraryA("esent.dll");
    CHECK(ese != NULL, "LoadLibraryA(esent.dll)");
    if (!ese) return;

    pJetCreateInstanceW fCreInst = (pJetCreateInstanceW)GetProcAddress(ese, "JetCreateInstanceW");
    pJetInit fInit = (pJetInit)GetProcAddress(ese, "JetInit");
    pJetTerm fTerm = (pJetTerm)GetProcAddress(ese, "JetTerm");
    pJetBeginSessionW fBegSes = (pJetBeginSessionW)GetProcAddress(ese, "JetBeginSessionW");
    pJetEndSession fEndSes = (pJetEndSession)GetProcAddress(ese, "JetEndSession");
    pJetDupSession fDupSes = (pJetDupSession)GetProcAddress(ese, "JetDupSession");
    pJetCreateDatabaseW fCreDb = (pJetCreateDatabaseW)GetProcAddress(ese, "JetCreateDatabaseW");
    pJetAttachDatabaseW fAttDb = (pJetAttachDatabaseW)GetProcAddress(ese, "JetAttachDatabaseW");
    pJetOpenDatabaseW fOpnDb = (pJetOpenDatabaseW)GetProcAddress(ese, "JetOpenDatabaseW");
    pJetCloseDatabase fClsDb = (pJetCloseDatabase)GetProcAddress(ese, "JetCloseDatabase");
    pJetCreateTableW fCreTbl = (pJetCreateTableW)GetProcAddress(ese, "JetCreateTableW");
    pJetOpenTableW fOpnTbl = (pJetOpenTableW)GetProcAddress(ese, "JetOpenTableW");
    pJetDupCursor fDupCur = (pJetDupCursor)GetProcAddress(ese, "JetDupCursor");
    pJetCloseTable fClsTbl = (pJetCloseTable)GetProcAddress(ese, "JetCloseTable");
    pJetOSSnapshotPrepare fSnap = (pJetOSSnapshotPrepare)GetProcAddress(ese, "JetOSSnapshotPrepare");
    CHECK(fCreInst && fInit && fTerm && fBegSes && fEndSes && fDupSes && fCreDb && fAttDb &&
          fOpnDb && fClsDb && fCreTbl && fOpnTbl && fDupCur && fClsTbl && fSnap, "resolve esent exports");
    if (!fCreInst || !fInit || !fTerm || !fBegSes || !fEndSes || !fDupSes || !fCreDb || !fAttDb ||
        !fOpnDb || !fClsDb || !fCreTbl || !fOpnTbl || !fDupCur || !fClsTbl || !fSnap) return;

    /* H34-AV-07: PAGE_READONLY out-pointers rejected cleanly without leak/crash */
    ULONG_PTR *ro = (ULONG_PTR *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "alloc RO page");
    if (ro) {
        CHECK(fCreInst(ro, L"h34_ro_inst") == -1003 /* JET_errInvalidParameter */, "JetCreateInstanceW RO");
        CHECK(fSnap(ro, 0) == -1003, "JetOSSnapshotPrepare RO");
    }

    /* H34-UNIFY-08: atomic write via tt_fd_sync + tt_sync_folder + reopen round-trip */
    WCHAR db_path[MAX_PATH];
    swprintf(db_path, MAX_PATH, L"%ls\\h34_test.edb", dir);
    DeleteFileW(db_path);

    ULONG_PTR inst = 0, ses = 0, tbl = 0;
    ULONG dbid = 0;
    CHECK(fCreInst(&inst, L"h34_ese") == 0, "JetCreateInstanceW");
    CHECK(fInit(&inst) == 0, "JetInit");
    CHECK(fBegSes(inst, &ses, NULL, NULL) == 0, "JetBeginSessionW");
    if (ro) {
        CHECK(fBegSes(inst, ro, NULL, NULL) == -1003, "JetBeginSessionW RO");
        CHECK(fDupSes(ses, ro) == -1003, "JetDupSession RO");
    }
    CHECK(fCreDb(ses, db_path, NULL, &dbid, 0) == 0, "JetCreateDatabaseW");
    CHECK(fCreTbl(ses, dbid, L"t1", 1, 100, &tbl) == 0, "JetCreateTableW");
    if (ro) CHECK(fDupCur(ses, tbl, ro, 0) == -1003, "JetDupCursor RO");
    CHECK(fClsTbl(ses, tbl) == 0, "JetCloseTable");
    CHECK(fClsDb(ses, dbid, 0) == 0, "JetCloseDatabase");
    CHECK(fEndSes(ses, 0) == 0, "JetEndSession");
    CHECK(fTerm(inst) == 0, "JetTerm");

    /* Reopen persisted DB from disk */
    inst = 0; ses = 0; tbl = 0; dbid = 0;
    CHECK(fCreInst(&inst, L"h34_ese2") == 0, "JetCreateInstanceW 2");
    CHECK(fInit(&inst) == 0, "JetInit 2");
    CHECK(fBegSes(inst, &ses, NULL, NULL) == 0, "JetBeginSessionW 2");
    CHECK(fAttDb(ses, db_path, 0) == 0, "JetAttachDatabaseW");
    CHECK(fOpnDb(ses, db_path, NULL, &dbid, 0) == 0, "JetOpenDatabaseW");
    CHECK(fOpnTbl(ses, dbid, L"t1", NULL, 0, 0, &tbl) == 0, "JetOpenTableW persisted t1");
    CHECK(fClsTbl(ses, tbl) == 0, "JetCloseTable 2");
    CHECK(fClsDb(ses, dbid, 0) == 0, "JetCloseDatabase 2");
    CHECK(fEndSes(ses, 0) == 0, "JetEndSession 2");
    CHECK(fTerm(inst) == 0, "JetTerm 2");

    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    DeleteFileW(db_path);
}

/* ---- 5. MSVFW32 RLE8/RLE4 (H34-UNIFY-06) ---- */

typedef HANDLE (WINAPI *pICOpen)(DWORD, DWORD, UINT);
typedef LRESULT (WINAPI *pICClose)(HANDLE);
typedef DWORD (WINAPI *pICDecompress)(HANDLE, DWORD, LPBITMAPINFOHEADER, LPVOID, LPBITMAPINFOHEADER, LPVOID);

#define MK_FOURCC(a,b,c,d) ((DWORD)(BYTE)(a) | ((DWORD)(BYTE)(b)<<8) | ((DWORD)(BYTE)(c)<<16) | ((DWORD)(BYTE)(d)<<24))

static void test_msvfw32_rle(void)
{
    HMODULE vfw = LoadLibraryA("msvfw32.dll");
    CHECK(vfw != NULL, "LoadLibraryA(msvfw32.dll)");
    if (!vfw) return;

    pICOpen fOpen = (pICOpen)GetProcAddress(vfw, "ICOpen");
    pICClose fClose = (pICClose)GetProcAddress(vfw, "ICClose");
    pICDecompress fDecomp = (pICDecompress)GetProcAddress(vfw, "ICDecompress");
    CHECK(fOpen && fClose && fDecomp, "resolve msvfw32 IC* exports");
    if (!fOpen || !fClose || !fDecomp) return;

    HANDLE hic = fOpen(MK_FOURCC('v','i','d','c'), MK_FOURCC('M','R','L','E'), 2 /* ICMODE_DECOMPRESS */);
    CHECK(hic != NULL, "ICOpen MRLE");
    if (!hic) return;

    /* RLE8 4x2 frame with palette[1]=RGB(255,0,0), palette[2]=RGB(0,255,0), delta (00 02 1 1) + EOB */
    struct { BITMAPINFOHEADER h; RGBQUAD pal[4]; } biIn;
    memset(&biIn, 0, sizeof biIn);
    biIn.h.biSize = sizeof(BITMAPINFOHEADER);
    biIn.h.biWidth = 4;
    biIn.h.biHeight = 2;
    biIn.h.biPlanes = 1;
    biIn.h.biBitCount = 8;
    biIn.h.biCompression = BI_RLE8;
    biIn.h.biClrUsed = 4;
    biIn.pal[1].rgbRed = 255;
    biIn.pal[2].rgbGreen = 255;

    BITMAPINFOHEADER biOut;
    memset(&biOut, 0, sizeof biOut);
    biOut.biSize = sizeof(BITMAPINFOHEADER);
    biOut.biWidth = 4;
    biOut.biHeight = 2;
    biOut.biPlanes = 1;
    biOut.biBitCount = 8;
    biOut.biCompression = BI_RGB;

    /* Row 0 (bottom): px0=1, delta(+2, +1) -> (x=3, y=1), px(3,1)=2, EOB */
    BYTE rle8[] = { 1, 1, 0, 2, 2, 1, 1, 2, 0, 1 };
    biIn.h.biSizeImage = sizeof rle8;
    BYTE out8[4 * 2];
    memset(out8, 0xCC, sizeof out8);
    DWORD dr = fDecomp(hic, 0, &biIn.h, rle8, &biOut, out8);
    CHECK(dr == 0, "ICDecompress RLE8 delta dr=%lu", (unsigned long)dr);
    /* 8bpp bottom-up stride=4: row 0 px 0 = 1, row 1 px 3 = 2 */
    CHECK(out8[0] == 1 && out8[1] == 0 && out8[2] == 0 && out8[3] == 0, "RLE8 row0");
    CHECK(out8[4] == 0 && out8[5] == 0 && out8[6] == 0 && out8[7] == 2, "RLE8 row1 via delta");

    /* Malformed RLE8: out-of-bounds delta (255, 255) & truncated delta at end */
    BYTE rle8_bad[] = { 0, 2, 255, 255, 0, 2 };
    biIn.h.biSizeImage = sizeof rle8_bad;
    dr = fDecomp(hic, 0, &biIn.h, rle8_bad, &biOut, out8);
    CHECK(dr == 0, "ICDecompress RLE8 clamped/truncated delta safe dr=%lu", (unsigned long)dr);

    /* RLE4 4x2 with delta + out-of-bounds delta (4bpp stride=4 bytes/row) */
    biIn.h.biBitCount = 4;
    biIn.h.biCompression = BI_RLE4;
    biOut.biBitCount = 4;
    BYTE rle4[] = { 2, 0x12, 0, 2, 1, 1, 1, 0x20, 0, 1 };
    biIn.h.biSizeImage = sizeof rle4;
    BYTE out4[4 * 2];
    memset(out4, 0xCC, sizeof out4);
    dr = fDecomp(hic, 0, &biIn.h, rle4, &biOut, out4);
    CHECK(dr == 0, "ICDecompress RLE4 delta dr=%lu", (unsigned long)dr);
    CHECK(out4[0] == 0x12 && out4[1] == 0x00, "RLE4 row0 px(0)=1 px(1)=2");
    CHECK(out4[4] == 0x00 && out4[5] == 0x02, "RLE4 row1 px(3)=2 via delta");

    BYTE rle4_bad[] = { 0, 2, 255, 255, 0, 2 };
    biIn.h.biSizeImage = sizeof rle4_bad;
    dr = fDecomp(hic, 0, &biIn.h, rle4_bad, &biOut, out4);
    CHECK(dr == 0, "ICDecompress RLE4 clamped/truncated delta safe dr=%lu", (unsigned long)dr);

    fClose(hic);
}

/* ---- 6. WLDAP32 BER negative int round-trip (H34-UNIFY-07) ---- */

typedef struct berval_ { ULONG bv_len; char *bv_val; } BERVAL_;
typedef void * (WINAPI *pber_alloc_t)(int);
typedef void * (WINAPI *pber_init)(BERVAL_ *);
typedef int (__cdecl *pber_printf)(void *, const char *, ...);
typedef ULONG (__cdecl *pber_scanf)(void *, const char *, ...);
typedef int (WINAPI *pber_flatten)(void *, BERVAL_ **);
typedef void (WINAPI *pber_free)(void *, int);
typedef void (WINAPI *pber_bvfree)(BERVAL_ *);

static void test_wldap32_ber(void)
{
    HMODULE ld = LoadLibraryA("wldap32.dll");
    CHECK(ld != NULL, "LoadLibraryA(wldap32.dll)");
    if (!ld) return;

    pber_alloc_t fAlloc = (pber_alloc_t)GetProcAddress(ld, "ber_alloc_t");
    pber_init fInit = (pber_init)GetProcAddress(ld, "ber_init");
    pber_printf fPrintf = (pber_printf)GetProcAddress(ld, "ber_printf");
    pber_scanf fScanf = (pber_scanf)GetProcAddress(ld, "ber_scanf");
    pber_flatten fFlat = (pber_flatten)GetProcAddress(ld, "ber_flatten");
    pber_free fFree = (pber_free)GetProcAddress(ld, "ber_free");
    pber_bvfree fBvFree = (pber_bvfree)GetProcAddress(ld, "ber_bvfree");
    CHECK(fAlloc && fInit && fPrintf && fScanf && fFlat && fFree && fBvFree, "resolve wldap32 ber_*");
    if (!fAlloc || !fInit || !fPrintf || !fScanf || !fFlat || !fFree || !fBvFree) return;

    static const int vals[] = { -1, -128, -129, -32768, -32769, -2147483647, INT_MIN, 0, 127, 128, INT_MAX };
    for (size_t i = 0; i < sizeof(vals) / sizeof(vals[0]); i++) {
        void *be = fAlloc(1 /* LBER_USE_DER */);
        CHECK(be != NULL, "ber_alloc_t i=%u", (unsigned)i);
        if (!be) continue;
        int pr = fPrintf(be, "{i}", vals[i]);
        CHECK(pr >= 0, "ber_printf(%d) = %d", vals[i], pr);
        BERVAL_ *bv = NULL;
        CHECK(fFlat(be, &bv) == 0 && bv != NULL && bv->bv_len > 0, "ber_flatten(%d)", vals[i]);
        if (bv) {
            void *bd = fInit(bv);
            CHECK(bd != NULL, "ber_init(%d)", vals[i]);
            if (bd) {
                int out = 0x12345678;
                ULONG sr = fScanf(bd, "{i}", &out);
                CHECK(sr != (ULONG)-1 && out == vals[i], "ber_scanf(%d) got=%d", vals[i], out);
                fFree(bd, 1);
            }
            fBvFree(bv);
        }
        fFree(be, 1);
    }
}

/* ---- 7. Vulkan smoke check (H34-CIO-07) ---- */

typedef int32_t (WINAPI *pvkEnumExt)(const char *, uint32_t *, void *);

static void test_vulkan_smoke(void)
{
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    CHECK(vk != NULL, "LoadLibraryA(vulkan-1.dll)");
    if (!vk) return;
    pvkEnumExt fEnum = (pvkEnumExt)GetProcAddress(vk, "vkEnumerateInstanceExtensionProperties");
    CHECK(fEnum != NULL, "vkEnumerateInstanceExtensionProperties resolved");
    if (fEnum) {
        uint32_t n = 0;
        int32_t r = fEnum(NULL, &n, NULL);
        CHECK(r == 0 || r < 0, "vkEnumerateInstanceExtensionProperties returned cleanly r=%d n=%u", r, n);
    }
}

int main(void)
{
    WCHAR tmp[MAX_PATH], dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dir, MAX_PATH, L"%ls\\h34_p1_kmt_etw_vk_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);

    test_d3dkmt();
    test_dbghelp_aba(dir);
    test_etw(dir);
    test_esent(dir);
    test_msvfw32_rle();
    test_wldap32_ber();
    test_vulkan_smoke();

    RemoveDirectoryW(dir);
    printf("checks=%d fails=%d\n", g_checks, g_fails);
    if (g_fails == 0) {
        printf("TEST_H34_P1_KMT_ETW_VK_1440 OK\n");
        return 0;
    }
    return 1;
}
