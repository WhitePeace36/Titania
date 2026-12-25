/*
 * Wave 1391 (Hunt-3B): Multi-core lock contention, sharding, false sharing & thundering herd
 * correctness and concurrency stress test:
 *   1. threadpool.cpp: sharded tp_reg rwlocks + io_lock rwlock (work + overlapped pipe TP_IO)
 *   2. ntdll.cpp:      per-cursor dir_cursor->mu (concurrent NtQueryDirectoryFile + close)
 *   3. oleaut32.cpp:   per-thread BSTR cache + thread-exit destructor cleanup
 *   4. process_env.cpp: rwlock env_rwlock & cwd_lock concurrent readers + writers
 *   5. kernel32_vm.cpp: off-lock VirtualAlloc(MEM_RESET) + concurrent VM alloc/free
 *   6. file_lock.cpp:  per-inode tt_flocks::wait_gen (concurrent distinct-file lock/unlock + cancel)
 *   7. d3dkmt.cpp:     kmt_state::lock rwlock + per-object wake_seq futex on count==1 shared fences
 *   8. winhttp/wininet/http: hmap_mu rwlocks + off-lock URL cache stream open/purge
 *   9. rpc_rt/sync:    g_bind_lock rwlock + CAS release, cache-line separated handle/object pools
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <oleauto.h>
#include <wininet.h>
#include <rpc.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        InterlockedIncrement(&g_fail); \
    } \
} while (0)

/* ---- 1. Threadpool work & TP_IO stress ---- */
typedef struct {
    volatile LONG count;
} TpWorkCtx;

static void CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)work;
    TpWorkCtx *c = (TpWorkCtx *)ctx;
    InterlockedIncrement(&c->count);
}

static DWORD WINAPI tp_work_thread(LPVOID arg)
{
    int id = (int)(INT_PTR)arg;
    TpWorkCtx ctx = { 0 };
    const int ITERS = 60;
    for (int i = 0; i < ITERS; i++) {
        PTP_WORK w = CreateThreadpoolWork(tp_work_cb, &ctx, NULL);
        CHECK(w != NULL, "tp_work[%d]: CreateThreadpoolWork failed", id);
        if (!w) break;
        SubmitThreadpoolWork(w);
        SubmitThreadpoolWork(w);
        WaitForThreadpoolWorkCallbacks(w, FALSE);
        CloseThreadpoolWork(w);
    }
    CHECK(ctx.count == ITERS * 2, "tp_work[%d]: count=%ld expected=%d", id, (long)ctx.count, ITERS * 2);
    return 0;
}

typedef struct {
    volatile LONG done;
    HANDLE ev;
} TpIoCtx;

static void CALLBACK tp_io_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PVOID ov,
                              ULONG result, ULONG_PTR bytes, PTP_IO io)
{
    (void)inst; (void)ov; (void)io;
    TpIoCtx *c = (TpIoCtx *)ctx;
    if (result == 0 && bytes == 4) InterlockedIncrement(&c->done);
    SetEvent(c->ev);
}

static DWORD WINAPI tp_io_thread(LPVOID arg)
{
    int id = (int)(INT_PTR)arg;
    char pname[96];
    snprintf(pname, sizeof pname, "\\\\.\\pipe\\tt_w1391_tpio_%lu_%d", (unsigned long)GetCurrentProcessId(), id);
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "tp_io[%d]: CreateNamedPipe failed (%lu)", id, (unsigned long)GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return 0;
    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "tp_io[%d]: CreateFile pipe failed (%lu)", id, (unsigned long)GetLastError());
    if (cli == INVALID_HANDLE_VALUE) { CloseHandle(srv); return 0; }

    TpIoCtx ctx = { 0, CreateEventA(NULL, FALSE, FALSE, NULL) };
    PTP_IO tio = CreateThreadpoolIo(srv, tp_io_cb, &ctx, NULL);
    CHECK(tio != NULL, "tp_io[%d]: CreateThreadpoolIo failed (%lu)", id, (unsigned long)GetLastError());
    if (tio) {
        for (int i = 0; i < 40; i++) {
            /* Also exercise Start + Cancel pair */
            StartThreadpoolIo(tio);
            CancelThreadpoolIo(tio);

            OVERLAPPED ov;
            memset(&ov, 0, sizeof ov);
            DWORD rbuf = 0, got = 0;
            StartThreadpoolIo(tio);
            BOOL ok = ReadFile(srv, &rbuf, 4, &got, &ov);
            DWORD err = GetLastError();
            if (!ok && err != ERROR_IO_PENDING) {
                CancelThreadpoolIo(tio);
                CHECK(0, "tp_io[%d]: ReadFile failed err=%lu", id, (unsigned long)err);
                break;
            }
            DWORD wval = (DWORD)(0x13910000u + (id << 8) + i), wr = 0;
            CHECK(WriteFile(cli, &wval, 4, &wr, NULL) && wr == 4, "tp_io[%d]: WriteFile failed", id);
            DWORD w = WaitForSingleObject(ctx.ev, 5000);
            CHECK(w == WAIT_OBJECT_0, "tp_io[%d]: wait timeout i=%d", id, i);
            CHECK(rbuf == wval, "tp_io[%d]: data mismatch got=%#lx want=%#lx", id, (unsigned long)rbuf, (unsigned long)wval);
        }
        WaitForThreadpoolIoCallbacks(tio, FALSE);
        CloseThreadpoolIo(tio);
    }
    CHECK(ctx.done == 40, "tp_io[%d]: done=%ld expected=40", id, (long)ctx.done);
    CloseHandle(ctx.ev);
    CloseHandle(cli);
    CloseHandle(srv);
    return 0;
}

static void test_threadpool(void)
{
    HANDLE th[12];
    for (int i = 0; i < 6; i++) th[i] = CreateThread(NULL, 0, tp_work_thread, (LPVOID)(INT_PTR)i, 0, NULL);
    for (int i = 0; i < 6; i++) th[6 + i] = CreateThread(NULL, 0, tp_io_thread, (LPVOID)(INT_PTR)i, 0, NULL);
    DWORD w = WaitForMultipleObjects(12, th, TRUE, 20000);
    CHECK(w == WAIT_OBJECT_0, "test_threadpool: wait returned %lu", (unsigned long)w);
    for (int i = 0; i < 12; i++) if (th[i]) CloseHandle(th[i]);
}

/* ---- 2. Concurrent NtQueryDirectoryFile stress ---- */
typedef LONG NTSTATUS;
typedef struct {
    union { NTSTATUS Status; PVOID Pointer; };
    ULONG_PTR Information;
} MY_IOSB;
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} MY_USTR;
typedef NTSTATUS (WINAPI *PFN_NtQueryDirectoryFile)(
    HANDLE, HANDLE, PVOID, PVOID, MY_IOSB *, PVOID, ULONG, ULONG, BOOLEAN, MY_USTR *, BOOLEAN);

static PFN_NtQueryDirectoryFile pNtQueryDirectoryFile;
static WCHAR g_dir_path[MAX_PATH];

static DWORD WINAPI dir_enum_thread(LPVOID arg)
{
    int id = (int)(INT_PTR)arg;
    BYTE buf[4096];
    for (int round = 0; round < 30; round++) {
        HANDLE h = CreateFileW(g_dir_path, FILE_LIST_DIRECTORY | SYNCHRONIZE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "dir[%d]: open failed (%lu)", id, (unsigned long)GetLastError());
        if (h == INVALID_HANDLE_VALUE) break;
        int seen = 0;
        BOOLEAN first = TRUE;
        for (;;) {
            MY_IOSB iosb = { { 0 }, 0 };
            NTSTATUS st = pNtQueryDirectoryFile(h, NULL, NULL, NULL, &iosb, buf, sizeof buf,
                                                12 /* FileNamesInformation */, (round & 1) ? TRUE : FALSE, NULL, first);
            first = FALSE;
            if (st == (NTSTATUS)0x80000006 /* STATUS_NO_MORE_FILES */) break;
            CHECK(st == 0, "dir[%d]: NtQueryDirectoryFile st=%#lx", id, (unsigned long)st);
            if (st != 0) break;
            ULONG off = 0;
            for (;;) {
                ULONG next = *(ULONG *)(buf + off);
                seen++;
                if (!next) break;
                off += next;
            }
        }
        /* 20 created files + "." + ".." = 22 entries */
        CHECK(seen == 22, "dir[%d]: round=%d seen=%d expected=22", id, round, seen);
        CloseHandle(h);
    }
    return 0;
}

static void test_dir_query(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtQueryDirectoryFile = (PFN_NtQueryDirectoryFile)GetProcAddress(nt, "NtQueryDirectoryFile");
    CHECK(pNtQueryDirectoryFile != NULL, "missing NtQueryDirectoryFile");
    if (!pNtQueryDirectoryFile) return;

    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(g_dir_path, L"%stt_w1391_dir_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(g_dir_path, NULL);
    for (int i = 0; i < 20; i++) {
        WCHAR fp[MAX_PATH];
        wsprintfW(fp, L"%s\\file_%02d.txt", g_dir_path, i);
        HANDLE f = CreateFileW(fp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    }

    HANDLE th[8];
    for (int i = 0; i < 8; i++) th[i] = CreateThread(NULL, 0, dir_enum_thread, (LPVOID)(INT_PTR)i, 0, NULL);
    DWORD w = WaitForMultipleObjects(8, th, TRUE, 20000);
    CHECK(w == WAIT_OBJECT_0, "test_dir_query: wait returned %lu", (unsigned long)w);
    for (int i = 0; i < 8; i++) if (th[i]) CloseHandle(th[i]);

    for (int i = 0; i < 20; i++) {
        WCHAR fp[MAX_PATH];
        wsprintfW(fp, L"%s\\file_%02d.txt", g_dir_path, i);
        DeleteFileW(fp);
    }
    RemoveDirectoryW(g_dir_path);
}

/* ---- 3. Per-thread BSTR cache + thread-exit cleanup ---- */
static DWORD WINAPI bstr_thread(LPVOID arg)
{
    int id = (int)(INT_PTR)arg;
    const UINT lens[5] = { 6, 22, 50, 110, 200 }; /* covers all 4 buckets (32/64/128/256) + uncached (>256) */
    WCHAR src[256];
    for (int i = 0; i < 255; i++) src[i] = (WCHAR)(L'A' + ((i + id) % 26));
    src[255] = 0;

    for (int iter = 0; iter < 150; iter++) {
        BSTR arr[8];
        for (int k = 0; k < 8; k++) {
            UINT n = lens[(iter + k) % 5];
            arr[k] = SysAllocStringLen(src, n);
            CHECK(arr[k] != NULL, "bstr[%d]: alloc failed", id);
            if (arr[k]) {
                CHECK(SysStringLen(arr[k]) == n, "bstr[%d]: len mismatch", id);
                CHECK(memcmp(arr[k], src, n * sizeof(WCHAR)) == 0 && arr[k][n] == 0, "bstr[%d]: content mismatch", id);
            }
        }
        for (int k = 0; k < 8; k++) SysFreeString(arr[k]);
    }
    /* Fill all 4x6 slots and exit thread immediately to exercise pthread_key destructor */
    for (int b = 0; b < 4; b++) {
        BSTR hold[6];
        for (int k = 0; k < 6; k++) hold[k] = SysAllocStringLen(src, lens[b]);
        for (int k = 0; k < 6; k++) SysFreeString(hold[k]);
    }
    return 0;
}

static void test_bstr_tls(void)
{
    /* Run two waves of short-lived threads so thread-exit destructors run repeatedly */
    for (int wave = 0; wave < 2; wave++) {
        HANDLE th[8];
        for (int i = 0; i < 8; i++) th[i] = CreateThread(NULL, 0, bstr_thread, (LPVOID)(INT_PTR)(wave * 8 + i), 0, NULL);
        DWORD w = WaitForMultipleObjects(8, th, TRUE, 15000);
        CHECK(w == WAIT_OBJECT_0, "test_bstr_tls: wave %d wait=%lu", wave, (unsigned long)w);
        for (int i = 0; i < 8; i++) if (th[i]) CloseHandle(th[i]);
    }
}

/* ---- 4. Concurrent env & CWD readers + writers ---- */
static volatile LONG g_env_stop = 0;

static DWORD WINAPI env_reader_thread(LPVOID arg)
{
    (void)arg;
    WCHAR wbuf[256];
    char abuf[256];
    for (int i = 0; i < 500 && !InterlockedCompareExchange(&g_env_stop, 0, 0); i++) {
        DWORD n = GetEnvironmentVariableW(L"TT_W1391_STATIC", wbuf, 256);
        CHECK(n == 5 && wcscmp(wbuf, L"hello") == 0, "env_reader: static var mismatch n=%lu", (unsigned long)n);
        DWORD na = GetEnvironmentVariableA("TT_W1391_STATIC", abuf, 256);
        CHECK(na == 5 && strcmp(abuf, "hello") == 0, "env_reader: static A mismatch na=%lu", (unsigned long)na);
        GetEnvironmentVariableW(L"TT_W1391_CHURN", wbuf, 256);
        if ((i & 31) == 0) {
            LPWCH env = GetEnvironmentStringsW();
            CHECK(env != NULL, "GetEnvironmentStringsW failed");
            if (env) FreeEnvironmentStringsW(env);
        }
        DWORD cn = GetCurrentDirectoryW(256, wbuf);
        CHECK(cn > 0 && cn < 256, "GetCurrentDirectoryW failed cn=%lu", (unsigned long)cn);
    }
    return 0;
}

static DWORD WINAPI env_writer_thread(LPVOID arg)
{
    int id = (int)(INT_PTR)arg;
    WCHAR val[64];
    for (int i = 0; i < 150; i++) {
        wsprintfW(val, L"val_%d_%d", id, i);
        CHECK(SetEnvironmentVariableW(L"TT_W1391_CHURN", val), "SetEnvironmentVariableW failed");
    }
    return 0;
}

static void test_env_cwd(void)
{
    WCHAR orig_cwd[MAX_PATH];
    DWORD orig_n = GetCurrentDirectoryW(MAX_PATH, orig_cwd);
    CHECK(orig_n > 0, "orig GetCurrentDirectoryW failed");
    CHECK(SetEnvironmentVariableW(L"TT_W1391_STATIC", L"hello"), "set static env failed");
    CHECK(SetEnvironmentVariableW(L"TT_W1391_CHURN", L"init"), "set churn env failed");
    g_env_stop = 0;

    HANDLE readers[6], writers[2];
    for (int i = 0; i < 6; i++) readers[i] = CreateThread(NULL, 0, env_reader_thread, NULL, 0, NULL);
    for (int i = 0; i < 2; i++) writers[i] = CreateThread(NULL, 0, env_writer_thread, (LPVOID)(INT_PTR)i, 0, NULL);
    WaitForMultipleObjects(2, writers, TRUE, 15000);
    InterlockedExchange(&g_env_stop, 1);
    WaitForMultipleObjects(6, readers, TRUE, 15000);
    for (int i = 0; i < 6; i++) if (readers[i]) CloseHandle(readers[i]);
    for (int i = 0; i < 2; i++) if (writers[i]) CloseHandle(writers[i]);
    SetEnvironmentVariableW(L"TT_W1391_STATIC", NULL);
    SetEnvironmentVariableW(L"TT_W1391_CHURN", NULL);
    if (orig_n > 0) SetCurrentDirectoryW(orig_cwd);
}

/* ---- 5. Chunked VirtualAlloc(MEM_RESET) + concurrent free/realloc VA-reuse race ---- */
static DWORD WINAPI vm_reset_thread(LPVOID arg)
{
    int id = (int)(INT_PTR)arg;
    /* 1 MiB = 256 pages = 4 chunks of 64 pages so multi-chunk yield/re-check runs on every iter */
    SIZE_T sz = 1024 * 1024;
    for (int i = 0; i < 20; i++) {
        BYTE *p = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(p != NULL, "vm[%d]: VirtualAlloc failed", id);
        if (!p) break;
        for (SIZE_T off = 0; off < sz; off += 4096) p[off] = (BYTE)(0xA0 + id);
        void *r = VirtualAlloc(p, sz, MEM_RESET, PAGE_READWRITE);
        CHECK(r == p, "vm[%d]: MEM_RESET returned %p expected %p", id, r, p);
        /* Pages remain committed and writable after MEM_RESET */
        p[0] = 0x55;
        p[sz - 1] = 0xAA;
        CHECK(p[0] == 0x55 && p[sz - 1] == 0xAA, "vm[%d]: post-reset write failed", id);
        CHECK(VirtualFree(p, 0, MEM_RELEASE), "vm[%d]: VirtualFree failed", id);
    }
    return 0;
}

typedef struct {
    void *volatile ptr;
    SIZE_T sz;
    volatile LONG stop;
} VmRaceCtx;

static DWORD WINAPI vm_reset_racer_thread(LPVOID arg)
{
    VmRaceCtx *c = (VmRaceCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        void *p = InterlockedCompareExchangePointer(&c->ptr, NULL, NULL);
        if (p) {
            /* May succeed or fail with ERROR_INVALID_ADDRESS if freed concurrently — must never crash or corrupt */
            VirtualAlloc(p, c->sz, MEM_RESET, PAGE_READWRITE);
        }
    }
    return 0;
}

static void test_vm_reset(void)
{
    HANDLE th[6];
    for (int i = 0; i < 6; i++) th[i] = CreateThread(NULL, 0, vm_reset_thread, (LPVOID)(INT_PTR)i, 0, NULL);
    DWORD w = WaitForMultipleObjects(6, th, TRUE, 15000);
    CHECK(w == WAIT_OBJECT_0, "test_vm_reset: wait=%lu", (unsigned long)w);
    for (int i = 0; i < 6; i++) if (th[i]) CloseHandle(th[i]);

    /* Regression test (review #510): multi-chunk MEM_RESET racing against VirtualFree(MEM_RELEASE)
     * + VirtualAlloc at the same VA + live writes (vm_unmap_gen must stop stale MADV_FREE). */
    VmRaceCtx rctx = { NULL, 2 * 1024 * 1024, 0 };
    HANDLE racer = CreateThread(NULL, 0, vm_reset_racer_thread, &rctx, 0, NULL);
    for (int i = 0; i < 60; i++) {
        BYTE *p = (BYTE *)VirtualAlloc(NULL, rctx.sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(p != NULL, "vm_race: alloc %d failed", i);
        if (!p) break;
        p[0] = (BYTE)(i + 1);
        p[rctx.sz - 4096] = (BYTE)(i + 2);
        InterlockedExchangePointer(&rctx.ptr, p);
        Sleep(0);
        CHECK(VirtualFree(p, 0, MEM_RELEASE), "vm_race: free %d failed", i);
        /* Immediately reallocate at same size (likely reusing VA) and verify live writes stay intact */
        BYTE *q = (BYTE *)VirtualAlloc(p, rctx.sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!q) q = (BYTE *)VirtualAlloc(NULL, rctx.sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(q != NULL, "vm_race: realloc %d failed", i);
        if (q) {
            BYTE pat = (BYTE)(0x5A ^ (i & 0xFF));
            for (SIZE_T off = 0; off < rctx.sz; off += 4096) q[off] = pat;
            for (SIZE_T off = 0; off < rctx.sz; off += 4096) {
                if (q[off] != pat) { CHECK(0, "vm_race: corrupted byte at off=%zu", (size_t)off); break; }
            }
            InterlockedExchangePointer(&rctx.ptr, NULL);
            CHECK(VirtualFree(q, 0, MEM_RELEASE), "vm_race: free2 %d failed", i);
        } else {
            InterlockedExchangePointer(&rctx.ptr, NULL);
        }
    }
    InterlockedExchange(&rctx.stop, 1);
    WaitForSingleObject(racer, 5000);
    CloseHandle(racer);
}

/* ---- 6. Per-inode file_lock wait_gen ---- */
typedef struct {
    char path[MAX_PATH];
    HANDLE ready_ev;
    HANDLE release_ev;
    volatile LONG acquired;
} FlockCtx;

static DWORD WINAPI flock_waiter_thread(LPVOID arg)
{
    FlockCtx *c = (FlockCtx *)arg;
    HANDLE h = CreateFileA(c->path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "flock waiter open failed");
    if (h == INVALID_HANDLE_VALUE) return 0;
    SetEvent(c->ready_ev);
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    BOOL ok = LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK, 0, 64, 0, &ov);
    CHECK(ok, "flock waiter LockFileEx failed (%lu)", (unsigned long)GetLastError());
    if (ok) {
        InterlockedExchange(&c->acquired, 1);
        CHECK(UnlockFileEx(h, 0, 64, 0, &ov), "flock waiter UnlockFileEx failed");
    }
    CloseHandle(h);
    return 0;
}

static void test_file_locks(void)
{
    char tmp[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp);
    FlockCtx ctx[4];
    HANDLE holders[4], waiters[4];
    for (int i = 0; i < 4; i++) {
        memset(&ctx[i], 0, sizeof ctx[i]);
        snprintf(ctx[i].path, sizeof ctx[i].path, "%stt_w1391_fl_%lu_%d.bin", tmp, (unsigned long)GetCurrentProcessId(), i);
        ctx[i].ready_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        holders[i] = CreateFileA(ctx[i].path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(holders[i] != INVALID_HANDLE_VALUE, "flock holder[%d] open failed", i);
        DWORD wr = 0;
        BYTE z[64] = { 0 };
        WriteFile(holders[i], z, sizeof z, &wr, NULL);
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        CHECK(LockFileEx(holders[i], LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 64, 0, &ov),
              "flock holder[%d] lock failed", i);
        waiters[i] = CreateThread(NULL, 0, flock_waiter_thread, &ctx[i], 0, NULL);
        WaitForSingleObject(ctx[i].ready_ev, 5000);
    }
    Sleep(20);
    /* Unlock files one by one in reverse order and verify each specific waiter acquires cleanly */
    for (int i = 3; i >= 0; i--) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        CHECK(UnlockFileEx(holders[i], 0, 64, 0, &ov), "flock holder[%d] unlock failed", i);
        DWORD w = WaitForSingleObject(waiters[i], 5000);
        CHECK(w == WAIT_OBJECT_0 && ctx[i].acquired == 1, "flock waiter[%d] failed to acquire", i);
        /* Remaining locked files must still not have acquired */
        for (int j = 0; j < i; j++)
            CHECK(ctx[j].acquired == 0, "flock waiter[%d] acquired prematurely", j);
    }
    for (int i = 0; i < 4; i++) {
        CloseHandle(waiters[i]);
        CloseHandle(holders[i]);
        CloseHandle(ctx[i].ready_ev);
        DeleteFileA(ctx[i].path);
    }
}

/* ---- 7. D3DKMT rwlock + per-object wake_seq for count==1 local & shared fences ---- */
typedef NTSTATUS (WINAPI *PFN_KMT)(void *);
typedef NTSTATUS (WINAPI *PFN_KMT_SHARE)(UINT, const UINT *, void *, DWORD, HANDLE *);

typedef struct { DWORD LowPart; LONG HighPart; } MY_KMT_LUID;
typedef struct { UINT hAdapter; MY_KMT_LUID AdapterLuid; ULONG NumOfSources; BOOL bPrecisePresentRegionsPreferred; } MY_KMT_ADAPTERINFO;
typedef struct { ULONG NumAdapters; MY_KMT_ADAPTERINFO Adapters[16]; } MY_KMT_ENUMADAPTERS;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags; UINT hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} MY_KMT_CREATEDEVICE;
typedef struct { UINT hDevice; } MY_KMT_DESTROYDEVICE;
typedef struct { UINT hAdapter; } MY_KMT_CLOSEADAPTER;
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
} MY_KMT_SYNCINFO2;
typedef struct {
    UINT hDevice;
    MY_KMT_SYNCINFO2 Info;
    UINT hSyncObject;
} MY_KMT_CREATESYNC2;
typedef struct { UINT hSyncObject; } MY_KMT_DESTROYSYNC;
typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    UINT Flags;
} MY_KMT_SIGNAL_CPU;
typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    HANDLE hAsyncEvent;
    UINT Flags;
} MY_KMT_WAIT_CPU;

typedef struct {
    PFN_KMT pWait;
    PFN_KMT pSignal;
    UINT hDevice;
    UINT hSync;
    int rounds;
    int expect_dead;
    NTSTATUS last_st;
} KmtFenceCtx;

static DWORD WINAPI kmt_fence_waiter(LPVOID arg)
{
    KmtFenceCtx *c = (KmtFenceCtx *)arg;
    for (int r = 1; r <= c->rounds; r++) {
        UINT64 target = (UINT64)r;
        MY_KMT_WAIT_CPU wd;
        memset(&wd, 0, sizeof wd);
        wd.hDevice = c->hDevice;
        wd.ObjectCount = 1;
        wd.ObjectHandleArray = &c->hSync;
        wd.FenceValueArray = &target;
        c->last_st = c->pWait(&wd);
        if (c->expect_dead) break;
        CHECK(c->last_st == 0, "kmt_wait failed st=%#lx round=%d", (unsigned long)c->last_st, r);
        if (c->last_st != 0) break;
    }
    return 0;
}

static void test_d3dkmt(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "LoadLibraryA(gdi32.dll) gle=%lu", (unsigned long)GetLastError());
    if (!gdi) return;
    PFN_KMT pEnum = (PFN_KMT)GetProcAddress(gdi, "D3DKMTEnumAdapters");
    PFN_KMT pCloseAd = (PFN_KMT)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    PFN_KMT pCreateDev = (PFN_KMT)GetProcAddress(gdi, "D3DKMTCreateDevice");
    PFN_KMT pDestroyDev = (PFN_KMT)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    PFN_KMT pCreateSync2 = (PFN_KMT)GetProcAddress(gdi, "D3DKMTCreateSynchronizationObject2");
    PFN_KMT pDestroySync = (PFN_KMT)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject");
    PFN_KMT pSignal = (PFN_KMT)GetProcAddress(gdi, "D3DKMTSignalSynchronizationObjectFromCpu");
    PFN_KMT pWait = (PFN_KMT)GetProcAddress(gdi, "D3DKMTWaitForSynchronizationObjectFromCpu");
    CHECK(pEnum && pCloseAd && pCreateDev && pDestroyDev && pCreateSync2 && pDestroySync && pSignal && pWait, "gdi32 D3DKMT exports");
    if (!pEnum || !pCloseAd || !pCreateDev || !pDestroyDev || !pCreateSync2 || !pDestroySync || !pSignal || !pWait) return;

    MY_KMT_ENUMADAPTERS ea;
    memset(&ea, 0, sizeof ea);
    if (pEnum(&ea) != 0 || ea.NumAdapters == 0) return;
    UINT hAdapter = ea.Adapters[0].hAdapter;
    for (ULONG i = 1; i < ea.NumAdapters; i++) {
        MY_KMT_CLOSEADAPTER ca = { ea.Adapters[i].hAdapter };
        pCloseAd(&ca);
    }

    MY_KMT_CREATEDEVICE cd;
    memset(&cd, 0, sizeof cd);
    cd.hAdapter = hAdapter;
    CHECK(pCreateDev(&cd) == 0 && cd.hDevice != 0, "D3DKMTCreateDevice failed");
    if (!cd.hDevice) { MY_KMT_CLOSEADAPTER ca = { hAdapter }; pCloseAd(&ca); return; }

    /* Create 2 process-local + 2 NT-shared monitored fences and drive concurrent count==1 waits */
    UINT hSync[4] = { 0 };
    KmtFenceCtx fctx[4];
    HANDLE th[4] = { 0 };
    for (int i = 0; i < 4; i++) {
        MY_KMT_CREATESYNC2 cs;
        memset(&cs, 0, sizeof cs);
        cs.hDevice = cd.hDevice;
        cs.Info.Type = 5 /* D3DDDI_MONITORED_FENCE */;
        cs.Info.Flags = (i >= 2) ? (0x1u /* Shared */ | 0x200u /* NtSecuritySharing */) : 0u;
        cs.Info.MonitoredFence.InitialFenceValue = 0;
        NTSTATUS st = pCreateSync2(&cs);
        CHECK(st == 0 && cs.hSyncObject != 0, "CreateSync2[%d] failed st=%#lx", i, (unsigned long)st);
        hSync[i] = cs.hSyncObject;
        fctx[i].pWait = pWait;
        fctx[i].pSignal = pSignal;
        fctx[i].hDevice = cd.hDevice;
        fctx[i].hSync = hSync[i];
        fctx[i].rounds = 30;
        fctx[i].expect_dead = 0;
        fctx[i].last_st = 0;
        th[i] = CreateThread(NULL, 0, kmt_fence_waiter, &fctx[i], 0, NULL);
    }
    for (int r = 1; r <= 30; r++) {
        for (int i = 0; i < 4; i++) {
            UINT64 v = (UINT64)r;
            MY_KMT_SIGNAL_CPU sd;
            memset(&sd, 0, sizeof sd);
            sd.hDevice = cd.hDevice;
            sd.ObjectCount = 1;
            sd.ObjectHandleArray = &hSync[i];
            sd.FenceValueArray = &v;
            NTSTATUS st = pSignal(&sd);
            CHECK(st == 0, "Signal[%d] r=%d failed st=%#lx", i, r, (unsigned long)st);
        }
    }
    DWORD w = WaitForMultipleObjects(4, th, TRUE, 15000);
    CHECK(w == WAIT_OBJECT_0, "kmt fence waiters timeout w=%lu", (unsigned long)w);
    for (int i = 0; i < 4; i++) {
        if (th[i]) CloseHandle(th[i]);
        MY_KMT_DESTROYSYNC ds = { hSync[i] };
        pDestroySync(&ds);
    }

    /* Verify SuspendThread/ResumeThread on a thread blocked in kmt_futex_wait_priv (Hunt-3A P0-2) */
    MY_KMT_CREATESYNC2 cs_susp;
    memset(&cs_susp, 0, sizeof cs_susp);
    cs_susp.hDevice = cd.hDevice;
    cs_susp.Info.Type = 5;
    if (pCreateSync2(&cs_susp) == 0 && cs_susp.hSyncObject) {
        KmtFenceCtx sctx = { pWait, pSignal, cd.hDevice, cs_susp.hSyncObject, 1, 0, 0 };
        HANDLE sth = CreateThread(NULL, 0, kmt_fence_waiter, &sctx, 0, NULL);
        Sleep(20);
        DWORD sc = SuspendThread(sth);
        CHECK(sc != (DWORD)-1, "SuspendThread on kmt_futex_wait_priv failed (%lu)", (unsigned long)GetLastError());
        Sleep(10);
        DWORD rc = ResumeThread(sth);
        CHECK(rc != (DWORD)-1, "ResumeThread on kmt_futex_wait_priv failed (%lu)", (unsigned long)GetLastError());
        UINT64 v = 1;
        MY_KMT_SIGNAL_CPU sd = { cd.hDevice, 1, &cs_susp.hSyncObject, &v, 0 };
        CHECK(pSignal(&sd) == 0, "Signal after suspend/resume failed");
        DWORD sw = WaitForSingleObject(sth, 5000);
        CHECK(sw == WAIT_OBJECT_0 && sctx.last_st == 0, "waiter failed after suspend/resume sw=%lu st=%#lx",
              (unsigned long)sw, (unsigned long)sctx.last_st);
        CloseHandle(sth);
        MY_KMT_DESTROYSYNC ds = { cs_susp.hSyncObject };
        pDestroySync(&ds);
    }

    /* Verify destroying a shared fence wakes a blocked count==1 waiter with STATUS_INVALID_HANDLE */
    MY_KMT_CREATESYNC2 cs;
    memset(&cs, 0, sizeof cs);
    cs.hDevice = cd.hDevice;
    cs.Info.Type = 5;
    cs.Info.Flags = 0x1u | 0x200u;
    if (pCreateSync2(&cs) == 0 && cs.hSyncObject) {
        KmtFenceCtx dctx = { pWait, pSignal, cd.hDevice, cs.hSyncObject, 1, 1, 0 };
        HANDLE dth = CreateThread(NULL, 0, kmt_fence_waiter, &dctx, 0, NULL);
        Sleep(25);
        MY_KMT_DESTROYSYNC ds = { cs.hSyncObject };
        CHECK(pDestroySync(&ds) == 0, "DestroySync(shared) failed");
        DWORD dw = WaitForSingleObject(dth, 5000);
        CHECK(dw == WAIT_OBJECT_0, "shared fence destroy did not wake waiter");
        CHECK(dctx.last_st == (NTSTATUS)0xC0000008, "expected STATUS_INVALID_HANDLE got %#lx", (unsigned long)dctx.last_st);
        CloseHandle(dth);
    }

    MY_KMT_DESTROYDEVICE dd = { cd.hDevice };
    pDestroyDev(&dd);
    MY_KMT_CLOSEADAPTER ca = { hAdapter };
    pCloseAd(&ca);
}

/* ---- 8. Concurrent WinHTTP, WinINet handle rwlocks & URL cache stream/purge ---- */
typedef HINTERNET (WINAPI *PFN_WinHttpOpen)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
typedef HINTERNET (WINAPI *PFN_WinHttpConnect)(HINTERNET, LPCWSTR, WORD, DWORD);
typedef HINTERNET (WINAPI *PFN_WinHttpOpenRequest)(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
typedef BOOL (WINAPI *PFN_WinHttpQueryOption)(HINTERNET, DWORD, LPVOID, LPDWORD);
typedef BOOL (WINAPI *PFN_WinHttpCloseHandle)(HINTERNET);
typedef BOOL (WINAPI *PFN_FreeUrlCacheSpaceA)(LPCSTR, DWORD, DWORD);

static PFN_WinHttpOpen pWinHttpOpen;
static PFN_WinHttpConnect pWinHttpConnect;
static PFN_WinHttpOpenRequest pWinHttpOpenRequest;
static PFN_WinHttpQueryOption pWinHttpQueryOption;
static PFN_WinHttpCloseHandle pWinHttpCloseHandle;

static DWORD WINAPI winhttp_thread(LPVOID arg)
{
    int id = (int)(INT_PTR)arg;
    HINTERNET ses = pWinHttpOpen(L"TitaniaW1391/1.0", 1 /* WINHTTP_ACCESS_TYPE_NO_PROXY */, NULL, NULL, 0);
    CHECK(ses != NULL, "winhttp[%d]: WinHttpOpen failed", id);
    if (!ses) return 0;
    for (int i = 0; i < 30; i++) {
        DWORD val = 0, sz = sizeof val;
        CHECK(pWinHttpQueryOption(ses, 3 /* WINHTTP_OPTION_CONNECT_TIMEOUT */, &val, &sz), "winhttp[%d]: QueryOption failed", id);
        HINTERNET con = pWinHttpConnect(ses, L"example.invalid", 80, 0);
        CHECK(con != NULL, "winhttp[%d]: WinHttpConnect failed", id);
        if (con) {
            HINTERNET req = pWinHttpOpenRequest(con, L"GET", L"/", NULL, NULL, NULL, 0);
            CHECK(req != NULL, "winhttp[%d]: WinHttpOpenRequest failed", id);
            if (req) pWinHttpCloseHandle(req);
            pWinHttpCloseHandle(con);
        }
    }
    pWinHttpCloseHandle(ses);
    return 0;
}

static DWORD WINAPI wininet_thread(LPVOID arg)
{
    int id = (int)(INT_PTR)arg;
    HINTERNET ses = InternetOpenA("TitaniaW1391/1.0", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    CHECK(ses != NULL, "wininet[%d]: InternetOpenA failed", id);
    if (ses) {
        for (int i = 0; i < 40; i++) {
            DWORD val = 0, sz = sizeof val;
            CHECK(InternetQueryOptionA(ses, INTERNET_OPTION_CONNECT_TIMEOUT, &val, &sz), "wininet[%d]: QueryOption failed", id);
        }
        InternetCloseHandle(ses);
    }
    /* Concurrent URL cache commit + retrieve stream (off-lock open/fstat/fcntl) + unlock + delete */
    for (int i = 0; i < 15; i++) {
        char url[128], fname[MAX_PATH];
        snprintf(url, sizeof url, "http://w1391.local/t%d/item_%d.txt", id, i);
        if (CreateUrlCacheEntryA(url, 16, "txt", fname, 0)) {
            HANDLE f = CreateFileA(fname, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (f != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(f, "0123456789abcdef", 16, &wr, NULL);
                CloseHandle(f);
            }
            FILETIME zft = { 0, 0 };
            CHECK(CommitUrlCacheEntryA(url, fname, zft, zft, NORMAL_CACHE_ENTRY, NULL, 0, "txt", NULL),
                  "wininet[%d]: CommitUrlCacheEntryA failed (%lu)", id, (unsigned long)GetLastError());
            BYTE ibuf[2048];
            DWORD cb = sizeof ibuf;
            HANDLE st = RetrieveUrlCacheEntryStreamA(url, (LPINTERNET_CACHE_ENTRY_INFOA)ibuf, &cb, FALSE, 0);
            CHECK(st != NULL, "wininet[%d]: RetrieveUrlCacheEntryStreamA failed (%lu)", id, (unsigned long)GetLastError());
            if (st) {
                char rbuf[32] = { 0 };
                DWORD got = 16;
                CHECK(ReadUrlCacheEntryStream(st, 0, rbuf, &got, 0) && got == 16 && memcmp(rbuf, "0123456789abcdef", 16) == 0,
                      "wininet[%d]: ReadUrlCacheEntryStream mismatch", id);
                CHECK(UnlockUrlCacheEntryStream(st, 0), "wininet[%d]: UnlockUrlCacheEntryStream failed", id);
            }
            DeleteUrlCacheEntryA(url);
        }
    }
    return 0;
}

static void test_http_inet(void)
{
    HMODULE wh = LoadLibraryA("winhttp.dll");
    CHECK(wh != NULL, "LoadLibraryA(winhttp.dll) failed");
    if (wh) {
        pWinHttpOpen = (PFN_WinHttpOpen)GetProcAddress(wh, "WinHttpOpen");
        pWinHttpConnect = (PFN_WinHttpConnect)GetProcAddress(wh, "WinHttpConnect");
        pWinHttpOpenRequest = (PFN_WinHttpOpenRequest)GetProcAddress(wh, "WinHttpOpenRequest");
        pWinHttpQueryOption = (PFN_WinHttpQueryOption)GetProcAddress(wh, "WinHttpQueryOption");
        pWinHttpCloseHandle = (PFN_WinHttpCloseHandle)GetProcAddress(wh, "WinHttpCloseHandle");
    }
    HANDLE th[10];
    int n = 0;
    if (pWinHttpOpen && pWinHttpConnect && pWinHttpOpenRequest && pWinHttpQueryOption && pWinHttpCloseHandle) {
        for (int i = 0; i < 5; i++) th[n++] = CreateThread(NULL, 0, winhttp_thread, (LPVOID)(INT_PTR)i, 0, NULL);
    }
    for (int i = 0; i < 5; i++) th[n++] = CreateThread(NULL, 0, wininet_thread, (LPVOID)(INT_PTR)i, 0, NULL);
    DWORD w = WaitForMultipleObjects((DWORD)n, th, TRUE, 20000);
    CHECK(w == WAIT_OBJECT_0, "test_http_inet: wait=%lu", (unsigned long)w);
    for (int i = 0; i < n; i++) if (th[i]) CloseHandle(th[i]);
    /* Exercise off-lock unlink during FreeUrlCacheSpace */
    HMODULE wi = GetModuleHandleA("wininet.dll");
    PFN_FreeUrlCacheSpaceA pFree = wi ? (PFN_FreeUrlCacheSpaceA)GetProcAddress(wi, "FreeUrlCacheSpaceA") : NULL;
    if (pFree) pFree(NULL, 100, 0);
}

/* ---- 9. RPC binding rwlock + CAS release & sync handle/object pools ---- */
static RPC_BINDING_HANDLE g_shared_bind = NULL;

static DWORD WINAPI rpc_sync_thread(LPVOID arg)
{
    int id = (int)(INT_PTR)arg;
    for (int i = 0; i < 100; i++) {
        RPC_CSTR sb = NULL;
        RPC_STATUS st = RpcBindingToStringBindingA(g_shared_bind, &sb);
        CHECK(st == RPC_S_OK && sb != NULL, "rpc[%d]: ToStringBinding st=%ld", id, (long)st);
        if (sb) RpcStringFreeA(&sb);

        RPC_BINDING_HANDLE dup = NULL;
        st = RpcBindingCopy(g_shared_bind, &dup);
        CHECK(st == RPC_S_OK && dup != NULL, "rpc[%d]: BindingCopy st=%ld", id, (long)st);
        if (dup) CHECK(RpcBindingFree(&dup) == RPC_S_OK, "rpc[%d]: BindingFree failed", id);
    }
    /* Hammer sync handle table + object free-list across threads */
    for (int i = 0; i < 300; i++) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(ev != NULL, "sync[%d]: CreateEvent failed", id);
        if (ev) {
            SetEvent(ev);
            CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "sync[%d]: Wait failed", id);
            CloseHandle(ev);
        }
    }
    return 0;
}

static void test_rpc_and_sync(void)
{
    RPC_CSTR sb = NULL;
    RPC_STATUS st = RpcStringBindingComposeA(NULL, (RPC_CSTR)"ncalrpc", NULL, (RPC_CSTR)"tt_w1391_ep", NULL, &sb);
    CHECK(st == RPC_S_OK && sb != NULL, "RpcStringBindingComposeA failed st=%ld", (long)st);
    if (st == RPC_S_OK && sb) {
        st = RpcBindingFromStringBindingA(sb, &g_shared_bind);
        RpcStringFreeA(&sb);
        CHECK(st == RPC_S_OK && g_shared_bind != NULL, "RpcBindingFromStringBindingA failed st=%ld", (long)st);
        if (g_shared_bind) {
            HANDLE th[6];
            for (int i = 0; i < 6; i++) th[i] = CreateThread(NULL, 0, rpc_sync_thread, (LPVOID)(INT_PTR)i, 0, NULL);
            DWORD w = WaitForMultipleObjects(6, th, TRUE, 15000);
            CHECK(w == WAIT_OBJECT_0, "test_rpc_and_sync: wait=%lu", (unsigned long)w);
            for (int i = 0; i < 6; i++) if (th[i]) CloseHandle(th[i]);
            CHECK(RpcBindingFree(&g_shared_bind) == RPC_S_OK, "final RpcBindingFree failed");
        }
    }
}

int main(void)
{
    test_threadpool();
    test_dir_query();
    test_bstr_tls();
    test_env_cwd();
    test_vm_reset();
    test_file_locks();
    test_d3dkmt();
    test_http_inet();
    test_rpc_and_sync();

    if (g_fail == 0) {
        printf("WAVE_1391_H3B_CORE_LOCKS OK\n");
        return 0;
    }
    printf("WAVE_1391_H3B_CORE_LOCKS FAIL (%ld)\n", (long)g_fail);
    return 1;
}
