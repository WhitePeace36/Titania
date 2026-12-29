/* Regression test for Bug Hunt 41 P1/P2 (file.cpp, p3_nobuiltin_a.cpp, process.cpp, ws2_32_dns.cpp):
 *  - H41-NIV-01 (src/file.cpp): WriteFile on directory (with write access) and overlapped WriteFile
 *    io_uring failures complete OVERLAPPED::Internal (with InternalHigh=0) and wake
 *    GetOverlappedResult(..., TRUE) waiters, while preserving Win11 parity for locked-range and
 *    negative-offset WriteFile (STATUS_PENDING).
 *  - H41-PCA-03 (src/file.cpp): tt_dir_mark_dosattrib* / tt_dir_dosattrib_mode cached dev_fs_get
 *    paths preserve DOS attribute persistence and directory enumeration parity across local files.
 *  - H41-DRS-02 (src/p3_nobuiltin_a.cpp): at_end=true fe_raw_cleanup_host skips guest tt_poke_zero
 *    on st->buf when defer (tt_unwind_ending || tt_nosuspend) is set during TerminateThread.
 *  - H41-DRS-03 (src/process.cpp): tt_thread_id futex wait under ScopedRdLock(tt_threads_lock)
 *    uses nested tt_nosuspend_enter() + tt_ns_blocked++ so SuspendThread never stalls.
 *  - H41-DRS-04 (src/ws2_32_dns.cpp): normal-path locks inside active tt_nosuspend regions use
 *    ScopedLock (tt_mutex_lock_blocked) so SuspendThread never stalls under DNS lock contention.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <errno.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

#ifndef STATUS_PENDING
#define STATUS_PENDING 0x00000103UL
#endif
#ifndef STATUS_INVALID_DEVICE_REQUEST
#define STATUS_INVALID_DEVICE_REQUEST 0xC0000010UL
#endif

/* ------------------------------------------------------------------ H41-NIV-01 */

struct ov_wait_ctx {
    HANDLE h;
    OVERLAPPED *ov;
    volatile LONG started;
    BOOL ok;
    DWORD bytes;
    DWORD err;
};

static DWORD WINAPI ov_waiter_fn(void *p)
{
    struct ov_wait_ctx *c = (struct ov_wait_ctx *)p;
    InterlockedExchange(&c->started, 1);
    c->bytes = 0x5555;
    SetLastError(0);
    c->ok = GetOverlappedResult(c->h, c->ov, &c->bytes, TRUE);
    c->err = GetLastError();
    return 0;
}

static void test_h41_niv_01_writefile_ov(void)
{
    char tmp[MAX_PATH], dir[MAX_PATH], fpath[MAX_PATH];
    GetTempPathA(sizeof tmp, tmp);
    snprintf(dir, sizeof dir, "%sh41_niv01_dir_%lu", tmp, (unsigned long)GetCurrentProcessId());
    snprintf(fpath, sizeof fpath, "%sh41_niv01_f_%lu.bin", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(dir, NULL);

    char payload[4096];
    memset(payload, 'A', sizeof payload);

    /* 1. Win11 OVA-4 parity (sweep379:2): WriteFile on a directory opened with GENERIC_WRITE |
     *    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED fails ERROR_INVALID_FUNCTION, resets
     *    ov.hEvent, and leaves ov.Internal == STATUS_PENDING. */
    {
        HANDLE dh = CreateFileA(dir, GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING,
                                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
        CHECK(dh != INVALID_HANDLE_VALUE, "open dir err=%lu", (unsigned long)GetLastError());
        if (dh != INVALID_HANDLE_VALUE) {
            HANDLE ev = CreateEventA(NULL, TRUE, TRUE, NULL);
            OVERLAPPED ov;
            DWORD n = 0x77;
            memset(&ov, 0, sizeof ov);
            ov.hEvent = ev;
            SetLastError(0);
            BOOL ok = WriteFile(dh, payload, 16, &n, &ov);
            CHECK(!ok && GetLastError() == ERROR_INVALID_FUNCTION && n == 0 &&
                  (DWORD)ov.Internal == STATUS_PENDING && WaitForSingleObject(ev, 0) == WAIT_TIMEOUT,
                  "dir WriteFile OVA-4 parity ok=%d err=%lu n=%lu Int=0x%lx",
                  ok, (unsigned long)GetLastError(), (unsigned long)n, (unsigned long)ov.Internal);
            CloseHandle(ev);
            CloseHandle(dh);
        }
    }

    /* 2. H41-NIV-01: Overlapped regular-file WriteFile (io_uring path) failing at huge positive
     *    offset (0x7FFFFFFF_FFFFF000 + 4096 > INT64_MAX -> EINVAL/EFBIG) must complete ov.Internal,
     *    zero ov.InternalHigh, and wake concurrent GetOverlappedResult(..., TRUE) waiters. */
    HANDLE fh = CreateFileA(fpath, GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, CREATE_ALWAYS,
                            FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE, "open overlapped file err=%lu", (unsigned long)GetLastError());
    if (fh != INVALID_HANDLE_VALUE) {
        OVERLAPPED ov;
        DWORD n = 0x55;
        memset(&ov, 0, sizeof ov);
        ov.InternalHigh = 0x9999;
        ov.Offset = 0xFFFFF000u;
        ov.OffsetHigh = 0x7FFFFFFFu;
        SetLastError(0);
        BOOL ok = WriteFile(fh, payload, sizeof payload, &n, &ov);
        DWORD err = GetLastError();
        CHECK(!ok && err != ERROR_IO_PENDING && err != 0 && n == 0,
              "overlapped WriteFile huge pos offset ok=%d err=%lu n=%lu", ok, (unsigned long)err, (unsigned long)n);
        CHECK((DWORD)ov.Internal != STATUS_PENDING && (LONG)(DWORD)ov.Internal < 0 && ov.InternalHigh == 0,
              "overlapped WriteFile huge pos offset Internal=0x%lx InternalHigh=0x%lx",
              (unsigned long)ov.Internal, (unsigned long)ov.InternalHigh);

        /* GetOverlappedResult(..., TRUE) returns promptly without hanging */
        n = 0x88;
        SetLastError(0);
        BOOL gor = GetOverlappedResult(fh, &ov, &n, TRUE);
        CHECK(!gor && n == 0 && GetLastError() != ERROR_IO_INCOMPLETE,
              "GetOverlappedResult after overlapped WriteFile error gor=%d n=%lu err=%lu",
              gor, (unsigned long)n, (unsigned long)GetLastError());

        /* Concurrent waiter */
        memset(&ov, 0, sizeof ov);
        ov.Internal = STATUS_PENDING;
        ov.InternalHigh = 0x2222;
        ov.Offset = 0xFFFFF000u;
        ov.OffsetHigh = 0x7FFFFFFFu;
        struct ov_wait_ctx wctx = { fh, &ov, 0, TRUE, 0, 0 };
        HANDLE wt = CreateThread(NULL, 0, ov_waiter_fn, &wctx, 0, NULL);
        CHECK(wt != NULL, "create file ov waiter");
        if (wt) {
            while (!InterlockedCompareExchange(&wctx.started, 0, 0)) Sleep(1);
            Sleep(15);
            ok = WriteFile(fh, payload, sizeof payload, &n, &ov);
            CHECK(!ok, "overlapped WriteFile waiter trigger");
            DWORD wr = WaitForSingleObject(wt, 3000);
            CHECK(wr == WAIT_OBJECT_0, "overlapped WriteFile waiter woke wr=%lu", (unsigned long)wr);
            if (wr == WAIT_OBJECT_0) {
                CHECK(!wctx.ok && wctx.bytes == 0, "overlapped WriteFile waiter ok=%d bytes=%lu",
                      wctx.ok, (unsigned long)wctx.bytes);
            } else {
                TerminateThread(wt, 1);
            }
            CloseHandle(wt);
        }

        /* 3. Win11 parity: negative offset keeps STATUS_PENDING */
        memset(&ov, 0, sizeof ov);
        ov.OffsetHigh = 0x80000000u;
        SetLastError(0);
        ok = WriteFile(fh, payload, 16, &n, &ov);
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER && (DWORD)ov.Internal == STATUS_PENDING,
              "neg-offset WriteFile parity ok=%d err=%lu Int=0x%lx",
              ok, (unsigned long)GetLastError(), (unsigned long)ov.Internal);

        /* 4. Win11 URR-2 parity: locked range keeps STATUS_PENDING and resets hEvent */
        HANDLE f2 = CreateFileA(fpath, GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(f2 != INVALID_HANDLE_VALUE, "open second handle for lock parity");
        if (f2 != INVALID_HANDLE_VALUE) {
            HANDLE ev = CreateEventA(NULL, TRUE, TRUE, NULL);
            CHECK(LockFile(fh, 0, 0, 64, 0), "LockFile");
            memset(&ov, 0, sizeof ov);
            ov.hEvent = ev;
            SetLastError(0);
            ok = WriteFile(f2, payload, 16, &n, &ov);
            CHECK(!ok && GetLastError() == ERROR_LOCK_VIOLATION && (DWORD)ov.Internal == STATUS_PENDING &&
                  WaitForSingleObject(ev, 0) == WAIT_TIMEOUT,
                  "locked WriteFile URR-2 parity ok=%d err=%lu Int=0x%lx",
                  ok, (unsigned long)GetLastError(), (unsigned long)ov.Internal);
            UnlockFile(fh, 0, 0, 64, 0);
            CloseHandle(ev);
            CloseHandle(f2);
        }
        CloseHandle(fh);
    }

    RemoveDirectoryA(dir);
}

/* ------------------------------------------------------------------ H41-PCA-03 */

static void test_h41_pca_03_dosattrib_cache(void)
{
    WCHAR tmp[MAX_PATH], dir[MAX_PATH], fpath[MAX_PATH], pat[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(dir, MAX_PATH, L"%sh41_pca03_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(dir, NULL), "CreateDirectoryW pca03");

    for (int i = 0; i < 32; i++) {
        _snwprintf(fpath, MAX_PATH, L"%s\\f_%02d.dat", dir, i);
        DWORD want = (i & 1) ? (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_ARCHIVE) : FILE_ATTRIBUTE_ARCHIVE;
        errno = 42;
        HANDLE h = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, want, NULL);
        CHECK(errno == 42, "CreateFileW preserved CRT errno (got %d)", errno);
        CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW pca03 i=%d", i);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(h, "abc", 3, &w, NULL);
            CloseHandle(h);
        }
        if (i % 4 == 0) {
            errno = 42;
            CHECK(SetFileAttributesW(fpath, FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_ARCHIVE),
                  "SetFileAttributesW i=%d", i);
            CHECK(errno == 42, "SetFileAttributesW preserved CRT errno (got %d)", errno);
        }
    }

    _snwprintf(pat, MAX_PATH, L"%s\\*", dir);
    WIN32_FIND_DATAW fd;
    errno = 42;
    HANDLE hf = FindFirstFileW(pat, &fd);
    CHECK(errno == 42, "FindFirstFileW preserved CRT errno (got %d)", errno);
    CHECK(hf != INVALID_HANDLE_VALUE, "FindFirstFileW pca03");
    int seen = 0, hidden_cnt = 0, sys_cnt = 0;
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (fd.cFileName[0] == L'.') continue;
            seen++;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_HIDDEN) hidden_cnt++;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_SYSTEM) sys_cnt++;
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    CHECK(seen == 32, "pca03 enum seen=%d (expected 32)", seen);
    CHECK(hidden_cnt == 16, "pca03 hidden_cnt=%d (expected 16)", hidden_cnt);
    CHECK(sys_cnt == 8, "pca03 sys_cnt=%d (expected 8)", sys_cnt);

    for (int i = 0; i < 32; i++) {
        _snwprintf(fpath, MAX_PATH, L"%s\\f_%02d.dat", dir, i);
        SetFileAttributesW(fpath, FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(fpath);
    }
    RemoveDirectoryW(dir);
}

/* ------------------------------------------------------------------ H41-DRS-02 */

typedef DWORD (WINAPI *pEfsOpen)(LPCWSTR, ULONG, void **);
typedef DWORD (WINAPI *pEfsRead)(DWORD (WINAPI *)(PBYTE, PVOID, ULONG), PVOID, PVOID);
typedef DWORD (WINAPI *pEfsWrite)(DWORD (WINAPI *)(PBYTE, PVOID, PULONG), PVOID, PVOID);
typedef void  (WINAPI *pEfsClose)(PVOID);

struct efs_term_ctx {
    pEfsRead fn_read;
    pEfsWrite fn_write;
    void *efs_ctx;
    HANDLE ready_ev;
    void *protected_page;
    DWORD old_prot;
    int is_write;
};

static DWORD WINAPI efs_export_term_cb(PBYTE pbData, PVOID pvCtx, ULONG ulLen)
{
    struct efs_term_ctx *c = (struct efs_term_ctx *)pvCtx;
    (void)ulLen;
    /* Interior page inside 64 KiB guest heap buffer (never touches heap header or adjacent blocks). */
    uintptr_t p = ((uintptr_t)pbData + 8192u) & ~(uintptr_t)4095u;
    *(unsigned char *)p = 0xA5;
    DWORD oldp = 0;
    if (VirtualProtect((void *)p, 4096, PAGE_NOACCESS, &oldp)) {
        c->protected_page = (void *)p;
        c->old_prot = oldp;
    }
    SetEvent(c->ready_ev);
    Sleep(60000);
    return ERROR_SUCCESS;
}

static DWORD WINAPI efs_import_term_cb(PBYTE pbData, PVOID pvCtx, PULONG pulLen)
{
    struct efs_term_ctx *c = (struct efs_term_ctx *)pvCtx;
    (void)pulLen;
    uintptr_t p = ((uintptr_t)pbData + 8192u) & ~(uintptr_t)4095u;
    *(unsigned char *)p = 0x5A;
    DWORD oldp = 0;
    if (VirtualProtect((void *)p, 4096, PAGE_NOACCESS, &oldp)) {
        c->protected_page = (void *)p;
        c->old_prot = oldp;
    }
    SetEvent(c->ready_ev);
    Sleep(60000);
    return ERROR_SUCCESS;
}

static DWORD WINAPI efs_worker_fn(void *p)
{
    struct efs_term_ctx *c = (struct efs_term_ctx *)p;
    if (c->is_write) return c->fn_write(efs_import_term_cb, c, c->efs_ctx);
    return c->fn_read(efs_export_term_cb, c, c->efs_ctx);
}

static DWORD WINAPI efs_noop_export_cb(PBYTE pbData, PVOID pvCtx, ULONG ulLen)
{
    DWORD *total = (DWORD *)pvCtx;
    (void)pbData;
    *total += ulLen;
    return ERROR_SUCCESS;
}

static DWORD WINAPI efs_noop_import_cb(PBYTE pbData, PVOID pvCtx, PULONG pulLen)
{
    int *done = (int *)pvCtx;
    if (*done) { *pulLen = 0; return ERROR_SUCCESS; }
    *done = 1;
    memcpy(pbData, "EFS_OK", 6);
    *pulLen = 6;
    return ERROR_SUCCESS;
}

static void test_h41_drs_02_feclient_terminate(void)
{
    HMODULE mod = LoadLibraryA("feclient.dll");
    CHECK(mod != NULL, "LoadLibraryA(feclient.dll) err=%lu", (unsigned long)GetLastError());
    if (!mod) return;

    pEfsOpen fnOpen = (pEfsOpen)GetProcAddress(mod, "EfsClientOpenFileRaw");
    pEfsRead fnRead = (pEfsRead)GetProcAddress(mod, "EfsClientReadFileRaw");
    pEfsWrite fnWrite = (pEfsWrite)GetProcAddress(mod, "EfsClientWriteFileRaw");
    pEfsClose fnClose = (pEfsClose)GetProcAddress(mod, "EfsClientCloseFileRaw");
    CHECK(fnOpen && fnRead && fnWrite && fnClose, "feclient exports");
    if (!fnOpen || !fnRead || !fnWrite || !fnClose) { FreeLibrary(mod); return; }

    WCHAR tmp[MAX_PATH], rpath[MAX_PATH], wpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(rpath, MAX_PATH, L"%sh41_drs02_r_%lu.bin", tmp, (unsigned long)GetCurrentProcessId());
    _snwprintf(wpath, MAX_PATH, L"%sh41_drs02_w_%lu.bin", tmp, (unsigned long)GetCurrentProcessId());

    HANDLE hf = CreateFileW(rpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create drs02 seed file");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(hf, "0123456789ABCDEF", 16, &w, NULL);
        CloseHandle(hf);
    }

    /* Test TerminateThread during both EfsClientReadFileRaw and EfsClientWriteFileRaw while an interior
     * page of st->buf is PAGE_NOACCESS: fe_raw_cleanup_host (at_end=true) must skip tt_poke_zero. */
    for (int mode = 0; mode < 2; mode++) {
        void *efs = NULL;
        DWORD rc = fnOpen(mode ? wpath : rpath, mode ? 1u /* CREATE_FOR_IMPORT */ : 0u, &efs);
        CHECK(rc == ERROR_SUCCESS && efs != NULL, "EfsClientOpenFileRaw mode=%d rc=%lu", mode, (unsigned long)rc);
        if (rc != ERROR_SUCCESS || !efs) continue;

        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        struct efs_term_ctx ctx = { fnRead, fnWrite, efs, ev, NULL, 0, mode };
        HANDLE th = CreateThread(NULL, 0, efs_worker_fn, &ctx, 0, NULL);
        CHECK(th != NULL, "create efs worker mode=%d", mode);
        if (th) {
            CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "efs worker entered callback mode=%d", mode);
            CHECK(ctx.protected_page != NULL, "interior buf page protected mode=%d", mode);
            CHECK(TerminateThread(th, 0x41u + (DWORD)mode), "TerminateThread efs worker mode=%d", mode);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "efs worker exited mode=%d", mode);
            DWORD ec = 0;
            CHECK(GetExitCodeThread(th, &ec) && ec == (0x41u + (DWORD)mode),
                  "efs worker exit code mode=%d ec=0x%lx", mode, (unsigned long)ec);
            CloseHandle(th);
        }
        if (ctx.protected_page) {
            DWORD dummy = 0;
            CHECK(VirtualProtect(ctx.protected_page, 4096, ctx.old_prot, &dummy), "restore page mode=%d", mode);
            unsigned char got = *(unsigned char *)ctx.protected_page;
            unsigned char exp = mode ? 0x5A : 0xA5;
            CHECK(got == exp, "at_end fe_raw_cleanup_host must not poke guest buf mode=%d got=0x%02x exp=0x%02x",
                  mode, got, exp);
        }
        CloseHandle(ev);

        fnClose(efs);

        /* Follow-up fresh open + normal call drains g_fe_retired and succeeds cleanly */
        void *efs2 = NULL;
        rc = fnOpen(mode ? wpath : rpath, mode ? 1u /* CREATE_FOR_IMPORT */ : 0u, &efs2);
        CHECK(rc == ERROR_SUCCESS && efs2 != NULL, "follow-up EfsClientOpenFileRaw mode=%d rc=%lu", mode, (unsigned long)rc);
        if (rc == ERROR_SUCCESS && efs2) {
            if (!mode) {
                DWORD total = 0;
                CHECK(fnRead(efs_noop_export_cb, &total, efs2) == ERROR_SUCCESS && total == 16,
                      "follow-up EfsClientReadFileRaw total=%lu", (unsigned long)total);
            } else {
                int done = 0;
                CHECK(fnWrite(efs_noop_import_cb, &done, efs2) == ERROR_SUCCESS && done == 1,
                      "follow-up EfsClientWriteFileRaw done=%d", done);
            }
            fnClose(efs2);
        }
    }

    DeleteFileW(rpath);
    DeleteFileW(wpath);
    FreeLibrary(mod);
}

/* ------------------------------------------------------------------ H41-DRS-03 */

static volatile LONG g_drs03_stop = 0;

static DWORD WINAPI drs03_noop_thread(void *p) { (void)p; return 0; }

static DWORD WINAPI drs03_spawner(void *p)
{
    (void)p;
    while (!InterlockedCompareExchange(&g_drs03_stop, 0, 0)) {
        HANDLE hs[8];
        int n = 0;
        for (int i = 0; i < 8; i++) {
            hs[i] = CreateThread(NULL, 0, drs03_noop_thread, NULL, 0, NULL);
            if (hs[i]) n++;
        }
        if (n) WaitForMultipleObjects(n, hs, TRUE, 5000);
        for (int i = 0; i < 8; i++) if (hs[i]) CloseHandle(hs[i]);
    }
    return 0;
}

static DWORD WINAPI drs03_snapper(void *p)
{
    (void)p;
    while (!InterlockedCompareExchange(&g_drs03_stop, 0, 0)) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            THREADENTRY32 te;
            te.dwSize = sizeof te;
            if (Thread32First(snap, &te)) {
                while (Thread32Next(snap, &te)) { }
            }
            CloseHandle(snap);
        }
    }
    return 0;
}

static void test_h41_drs_03_thread_id_suspend(void)
{
    InterlockedExchange(&g_drs03_stop, 0);
    HANDLE sp = CreateThread(NULL, 0, drs03_spawner, NULL, 0, NULL);
    HANDLE sn = CreateThread(NULL, 0, drs03_snapper, NULL, 0, NULL);
    CHECK(sp && sn, "create drs03 threads");
    if (sp && sn) {
        DWORD max_ms = 0;
        for (int i = 0; i < 40; i++) {
            DWORD t0 = GetTickCount();
            DWORD prev = SuspendThread(sn);
            DWORD dt = GetTickCount() - t0;
            if (dt > max_ms) max_ms = dt;
            CHECK(prev != (DWORD)-1, "SuspendThread(snapper) i=%d err=%lu", i, (unsigned long)GetLastError());
            if (prev != (DWORD)-1) {
                DWORD r = ResumeThread(sn);
                CHECK(r != (DWORD)-1, "ResumeThread(snapper) i=%d", i);
            }
            Sleep(2);
        }
        CHECK(max_ms < 2000, "SuspendThread(snapper) max latency=%lu ms", (unsigned long)max_ms);
    }
    InterlockedExchange(&g_drs03_stop, 1);
    if (sp) { CHECK(WaitForSingleObject(sp, 5000) == WAIT_OBJECT_0, "drs03 spawner exit"); CloseHandle(sp); }
    if (sn) { CHECK(WaitForSingleObject(sn, 5000) == WAIT_OBJECT_0, "drs03 snapper exit"); CloseHandle(sn); }
}

/* ------------------------------------------------------------------ H41-DRS-04 */

typedef int (WINAPI *pWSAStartup)(WORD, void *);
typedef int (WINAPI *pWSACleanup)(void);
typedef int (WINAPI *pGetAddrInfoExW)(LPCWSTR, LPCWSTR, DWORD, void *, const void *, void **, void *, LPOVERLAPPED, void *, LPHANDLE);
typedef int (WINAPI *pGetAddrInfoExCancel)(LPHANDLE);
typedef void (WINAPI *pFreeAddrInfoExW)(void *);
typedef HANDLE (WINAPI *pWSAAsyncGetHostByName)(HWND, UINT, const char *, char *, int);
typedef int (WINAPI *pWSACancelAsyncRequest)(HANDLE);

struct drs04_ctx {
    pGetAddrInfoExW gai;
    pGetAddrInfoExCancel gai_cancel;
    pFreeAddrInfoExW gai_free;
    pWSAAsyncGetHostByName async_ghbn;
    pWSACancelAsyncRequest async_cancel;
    volatile LONG stop;
};

static DWORD WINAPI drs04_dns_worker(void *p)
{
    struct drs04_ctx *c = (struct drs04_ctx *)p;
    char buf[1024];
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int iter = 0; !InterlockedCompareExchange(&c->stop, 0, 0) && iter < 120; iter++) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = ev;
        ResetEvent(ev);
        void *res = NULL;
        HANDLE cancel = NULL;
        int rc = c->gai(L"127.0.0.1", L"80", 0, NULL, NULL, &res, NULL, &ov, NULL, &cancel);
        if (rc == 997 /* WSA_IO_PENDING */) {
            if ((iter & 1) && cancel) c->gai_cancel(&cancel);
            WaitForSingleObject(ev, 3000);
            if (res) c->gai_free(res);
        } else if (rc == 0 && res) {
            c->gai_free(res);
        }
        if (c->async_ghbn && c->async_cancel) {
            HANDLE ah = c->async_ghbn((HWND)(uintptr_t)0x1234, WM_USER + 7, "127.0.0.1", buf, sizeof buf);
            if (ah) c->async_cancel(ah);
        }
    }
    CloseHandle(ev);
    return 0;
}

static void test_h41_drs_04_dns_nosuspend_locks(void)
{
    HMODULE ws2 = LoadLibraryA("ws2_32.dll");
    CHECK(ws2 != NULL, "LoadLibraryA(ws2_32.dll)");
    if (!ws2) return;

    pWSAStartup fnStartup = (pWSAStartup)GetProcAddress(ws2, "WSAStartup");
    pWSACleanup fnCleanup = (pWSACleanup)GetProcAddress(ws2, "WSACleanup");
    struct drs04_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.gai = (pGetAddrInfoExW)GetProcAddress(ws2, "GetAddrInfoExW");
    ctx.gai_cancel = (pGetAddrInfoExCancel)GetProcAddress(ws2, "GetAddrInfoExCancel");
    ctx.gai_free = (pFreeAddrInfoExW)GetProcAddress(ws2, "FreeAddrInfoExW");
    ctx.async_ghbn = (pWSAAsyncGetHostByName)GetProcAddress(ws2, "WSAAsyncGetHostByName");
    ctx.async_cancel = (pWSACancelAsyncRequest)GetProcAddress(ws2, "WSACancelAsyncRequest");
    CHECK(fnStartup && fnCleanup && ctx.gai && ctx.gai_cancel && ctx.gai_free, "ws2_32 DNS exports");
    if (!fnStartup || !fnCleanup || !ctx.gai || !ctx.gai_cancel || !ctx.gai_free) { FreeLibrary(ws2); return; }

    unsigned char wsa[512];
    CHECK(fnStartup(0x0202, wsa) == 0, "WSAStartup");

    HANDLE workers[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) {
        workers[i] = CreateThread(NULL, 0, drs04_dns_worker, &ctx, 0, NULL);
        CHECK(workers[i] != NULL, "create drs04 worker %d", i);
    }

    DWORD max_ms = 0;
    for (int round = 0; round < 36; round++) {
        HANDLE t = workers[round % 3];
        if (!t) continue;
        DWORD t0 = GetTickCount();
        DWORD prev = SuspendThread(t);
        DWORD dt = GetTickCount() - t0;
        if (dt > max_ms) max_ms = dt;
        if (prev != (DWORD)-1) ResumeThread(t);
        Sleep(2);
    }
    CHECK(max_ms < 2000, "SuspendThread(dns_worker) max latency=%lu ms", (unsigned long)max_ms);

    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < 3; i++) {
        if (workers[i]) {
            CHECK(WaitForSingleObject(workers[i], 5000) == WAIT_OBJECT_0, "drs04 worker %d exit", i);
            CloseHandle(workers[i]);
        }
    }

    fnCleanup();
    FreeLibrary(ws2);
}

int main(void)
{
    test_h41_niv_01_writefile_ov();
    test_h41_pca_03_dosattrib_cache();
    test_h41_drs_02_feclient_terminate();
    test_h41_drs_03_thread_id_suspend();
    test_h41_drs_04_dns_nosuspend_locks();

    if (fails) {
        fprintf(stderr, "TEST_H41_P1_FILE_P3A_DRS_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_H41_P1_FILE_P3A_DRS_1440 OK\n");
    return 0;
}
